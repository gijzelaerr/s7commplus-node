import { createCipheriv, createHash, createHmac } from "node:crypto";
import { type U128, advanceCounter, gfMultiply, u128Bytes, u128From, xor128 } from "./checksum.js";
import { fingerprint } from "./fingerprint.js";
import { putLE32 } from "./le.js";
import type { Random } from "./random.js";
import { type BlobKeys, deriveKeys, preSeed, seedLength, writeSeed } from "./seed.js";

/** A public-key family a PLC advertises. */
export type Family = number;
/** The real-PLC families: HarpoS7's Family 0 algorithm serves both. */
export const FamilyS71500: Family = 0x00;
export const FamilyS71200: Family = 0x01;
/** S7-PLCSIM's family. */
export const FamilyPlcsim: Family = 0x03;

export const blobLength = 180;
export const metadataLength = 48;

export function aesEcb(key: Uint8Array, block: Uint8Array): Uint8Array {
  const cipher = createCipheriv(`aes-${key.length * 8}-ecb`, key, null);
  cipher.setAutoPadding(false);
  return new Uint8Array(Buffer.concat([cipher.update(block), cipher.final()]));
}

/**
 * Builds the encrypted part of a SessionKey or legitimation blob (HarpoS7's Family0 RealPlcAuthenticator, via
 * s7commplus real_plc/authenticator.py): AES-ECB of a counter masks the challenge and key2, the counter advances
 * by a multiplication by x, and a GHASH-style checksum over the ciphertext is encrypted under a second key.
 */
export class Authenticator {
  readonly key1: Uint8Array;
  readonly key2: Uint8Array;
  private iv: U128;
  private keys: BlobKeys | undefined;
  private checksum: U128 = { lo: 0n, hi: 0n };
  private encryptedBytes = 0n;

  /** Draws, from random and in this order, key2 (when not given), key1 (when not given) and the IV. */
  constructor(key1: Uint8Array | undefined, key2: Uint8Array | undefined, random: Random) {
    this.key2 = key2 ?? random(24);
    this.key1 = key1 ?? random(24);
    this.iv = u128From(random(16));
  }

  writeSeed(dst: Uint8Array, offset: number, publicKey: Uint8Array, random: Random): number {
    const pre = preSeed(this.key1);
    writeSeed(dst, offset, publicKey, pre, random);
    this.keys = deriveKeys(pre);
    this.checksum = gfMultiply(this.iv, this.keys.hashKey);
    return seedLength;
  }

  private encryptBlock(dst: Uint8Array, offset: number, plain: Uint8Array): void {
    const mask = aesEcb(this.keys!.challengeKey, u128Bytes(this.iv));
    const ct = new Uint8Array(16);
    for (let i = 0; i < 16; i++) ct[i] = mask[i]! ^ plain[i]!;
    dst.set(ct, offset);
    this.encryptedBytes += 16n;
    this.iv = advanceCounter(this.iv);
    this.checksum = gfMultiply(xor128(this.checksum, u128From(ct)), this.keys!.hashKey);
  }

  /** Writes the IV, the challenge's bytes 2..17 and key2's full blocks. */
  encryptFullBlocks(dst: Uint8Array, offset: number, challenge: Uint8Array): number {
    const start = offset;
    dst.set(u128Bytes(this.iv), offset);
    offset += 16;
    this.encryptBlock(dst, offset, challenge.subarray(2, 18));
    offset += 16;
    for (let i = 0; i + 16 <= this.key2.length; i += 16) {
      this.encryptBlock(dst, offset, this.key2.subarray(i, i + 16));
      offset += 16;
    }
    return offset - start;
  }

  leftover(): number {
    return this.key2.length % 16;
  }

  /** Writes key2's last partial block and the encrypted checksum. */
  encryptFinalBlock(dst: Uint8Array, offset: number): number {
    const n = this.leftover();
    const start = this.key2.length - n;
    const mask = aesEcb(this.keys!.challengeKey, u128Bytes(this.iv));
    const padded = new Uint8Array(16);
    for (let i = 0; i < n; i++) padded[i] = mask[i]! ^ this.key2[start + i]!;
    dst.set(padded.subarray(0, n), offset);
    this.encryptedBytes += BigInt(n);
    this.checksum = gfMultiply(xor128(this.checksum, u128From(padded)), this.keys!.hashKey);
    const final = gfMultiply(
      xor128(this.checksum, { lo: 0n, hi: (this.encryptedBytes << 32n) & ((1n << 64n) - 1n) }),
      this.keys!.hashKey,
    );
    dst.set(aesEcb(this.keys!.checksumKey, u128Bytes(final)), offset + n);
    return n + 16;
  }
}

/** The 8-byte id of a key: SHA-256 of its first 24 bytes and "DERIVE". */
export function keyID(key: Uint8Array): Uint8Array {
  const h = createHash("sha256").update(key.subarray(0, 24)).update("DERIVE").digest();
  return new Uint8Array(h.subarray(0, 8));
}

function writeMetadata(blob: Uint8Array, publicKey: Uint8Array, symmetricKey: Uint8Array, family: Family): void {
  putLE32(blob, 0, 0xfee1dead);
  putLE32(blob, 4, blobLength);
  putLE32(blob, 8, 1);
  putLE32(blob, 12, 1);
  blob.set(keyID(symmetricKey), 16);
  putLE32(blob, 24, (family << 8) | 0x001);
  putLE32(blob, 28, 0);
  blob.set(keyID(publicKey), 32);
  putLE32(blob, 40, (family << 8) | 0x010);
  putLE32(blob, 44, 0);
}

/**
 * Builds the 180-byte SecurityKeyEncryptedKey blob for a 20-byte challenge and a 40-byte family 00 or 01 public
 * key, and derives the 24-byte session key. It draws key2, key1, the IV and the seed's entropy from random.
 * With blobKeySigns the session key is key2 itself, as a CPU 1215C on FW V4.0 verifies its frames.
 */
export function authenticate(
  challenge: Uint8Array,
  publicKey: Uint8Array,
  family: Family,
  random: Random,
  key2?: Uint8Array,
  blobKeySigns = false,
): { blob: Uint8Array; sessionKey: Uint8Array } {
  if (family !== FamilyS71500 && family !== FamilyS71200) {
    throw new Error(`sessionkey: key family ${family.toString(16).padStart(2, "0").toUpperCase()} is not supported`);
  }
  if (challenge.length < 20 || publicKey.length < 40) {
    throw new Error(
      `sessionkey: challenge (${challenge.length} bytes) or public key (${publicKey.length} bytes) too short`,
    );
  }
  if (key2 !== undefined && key2.length !== 24) throw new Error("sessionkey: key2 must be 24 bytes");
  const a = new Authenticator(undefined, key2, random);
  const blob = new Uint8Array(blobLength);
  writeMetadata(blob, publicKey, a.key2, family);
  let offset = metadataLength;
  offset += a.writeSeed(blob, offset, publicKey, random);
  offset += a.encryptFullBlocks(blob, offset, challenge);
  a.encryptFinalBlock(blob, offset);
  return { blob, sessionKey: blobKeySigns ? a.key2.slice(0, 24) : deriveSessionKey(a.key2, challenge) };
}

/** HMAC-SHA256(key2[:24], fingerprint(challenge) || challenge[2:18])[:24]. */
export function deriveSessionKey(key2: Uint8Array, challenge: Uint8Array): Uint8Array {
  const mac = createHmac("sha256", key2.subarray(0, 24));
  mac.update(fingerprint(challenge));
  mac.update(challenge.subarray(2, 18));
  return new Uint8Array(mac.digest().subarray(0, 24));
}
