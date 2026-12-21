import { createCipheriv, createECDH, createHash } from "node:crypto";
import { type Family, deriveSessionKey, keyID } from "./authenticator.js";
import {
  beefFragmentMetadataLen,
  beefSeedMetadataLen,
  deadbeef,
  deriveLegitimationChallengeKey,
  writeFragmentMetadata,
} from "./legitimation.js";
import { putLE32 } from "./le.js";
import type { Random } from "./random.js";

// The V1 SessionKey handshake for S7-PLCSIM (key family 03): the 216-byte SecurityKey blob and the 284-byte
// answer to the password legitimation challenge.
//
// PLCSIM's keys are NIST P-256 points. The blob carries an ECIES seed (an ephemeral point and a challenge key
// sealed under the ECDH secret) and the challenge and key1 sealed with HarpoS7's AES-GCM variant, whose counter
// wraps in its last three bytes.
//
// Ported from s7commplus v1_session_key/plcsim/, aes_gcm.py, ghash.py and
// legitimation.solve_legitimate_challenge_plcsim, which port bonk-dev/HarpoS7 (MIT, Copyright © 2024 bonk; see
// LICENSE-HarpoS7), and checked against the s7commplus-lean corpus kinds gcm24, plcsimblob and plcsimlegit.

/** The length of a family 03 public key: the big-endian x and y of a P-256 point. */
export const PlcsimPublicKeyLength = 64;
/** The length of the PLCSIM SessionKey blob. */
export const PlcsimBlobLength = 216;
/** The length of the PLCSIM legitimation answer. */
export const PlcsimLegitimationLength = 284;

const plcsimSeedLength = 96;
const plcsimSymmetricFlags = 0x301;
const plcsimPublicFlags = 0x310;
const p256Order = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;

export class PlcsimKeyError extends Error {
  constructor() {
    super("sessionkey: PLCSIM public key or scalar is invalid");
  }
}

function be128(b: Uint8Array): bigint {
  let v = 0n;
  for (const x of b) v = (v << 8n) | BigInt(x);
  return v;
}

function bytes128(v: bigint): Uint8Array {
  const out = new Uint8Array(16);
  for (let i = 15; i >= 0; i--) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}

/** GCM's multiplication in GF(2^128), blocks read big-endian. */
function gcmMultiply(a: bigint, b: bigint): bigint {
  let p = 0n;
  let v = b;
  const r = 0xe1n << 120n;
  for (let i = 127; i >= 0; i--) {
    if (((a >> BigInt(i)) & 1n) === 1n) p ^= v;
    const lsb = v & 1n;
    v >>= 1n;
    if (lsb === 1n) v ^= r;
  }
  return p;
}

function aesBlock(key: Uint8Array, block: Uint8Array): Uint8Array {
  const cipher = createCipheriv("aes-128-ecb", key, null);
  cipher.setAutoPadding(false);
  return new Uint8Array(Buffer.concat([cipher.update(block), cipher.final()]));
}

/**
 * Seals plaintext with HarpoS7's AES-GCM under a 16-byte key and an IV of whole 16-byte blocks: GHASH over the IV
 * gives the pre-counter block, the counter increments only its last three bytes, and there is no associated
 * data. It returns the ciphertext and the 16-byte tag.
 */
export function gcm24Encrypt(
  key: Uint8Array,
  iv: Uint8Array,
  plaintext: Uint8Array,
): { sealed: Uint8Array; tag: Uint8Array } {
  if (key.length !== 16) throw new Error("sessionkey: AES-GCM key must be 16 bytes");
  const h = be128(aesBlock(key, new Uint8Array(16)));
  const fold = (g: bigint, data: Uint8Array): bigint => {
    const block = new Uint8Array(16);
    block.set(data.subarray(0, 16));
    return gcmMultiply(g ^ be128(block), h);
  };
  const lengthBlock = (n: number): Uint8Array => bytes128(BigInt(8 * n));
  let j0 = 0n;
  for (let i = 0; i + 16 <= iv.length; i += 16) j0 = fold(j0, iv.subarray(i, i + 16));
  j0 = fold(j0, lengthBlock(iv.length));

  const counter = bytes128(j0);
  const sealed = new Uint8Array(plaintext.length);
  let ghash = 0n;
  for (let i = 0; i < plaintext.length; i += 16) {
    const low = (((counter[13]! << 16) | (counter[14]! << 8) | counter[15]!) + 1) >>> 0;
    counter[13] = (low >>> 16) & 0xff;
    counter[14] = (low >>> 8) & 0xff;
    counter[15] = low & 0xff;
    const stream = aesBlock(key, counter);
    const end = Math.min(i + 16, plaintext.length);
    for (let j = i; j < end; j++) sealed[j] = plaintext[j]! ^ stream[j - i]!;
    ghash = fold(ghash, sealed.subarray(i, end));
  }
  ghash = fold(ghash, lengthBlock(sealed.length));
  const mask = be128(aesBlock(key, bytes128(j0)));
  return { sealed, tag: bytes128(ghash ^ mask) };
}

/** SHA-256 of the first 24 key bytes and 01 02 .. 0F 00, cut to the 16-byte AES key that seals the challenge. */
export function deriveChallengeEncryptionKey(key: Uint8Array): Uint8Array {
  const h = createHash("sha256")
    .update(key.subarray(0, 24))
    .update(Uint8Array.from([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 0]))
    .digest();
  return new Uint8Array(h.subarray(0, 16));
}

/** The 96-byte ECIES seed that carries challengeKey to the holder of publicKey, the ephemeral scalar big-endian. */
function plcsimSeed(publicKey: Uint8Array, challengeKey: Uint8Array, scalar: Uint8Array): Uint8Array {
  if (publicKey.length !== PlcsimPublicKeyLength || scalar.length !== 32) throw new PlcsimKeyError();
  const k = be128(scalar);
  if (k === 0n || k >= p256Order) throw new PlcsimKeyError();
  let shared: Buffer;
  let ephemeral: Uint8Array;
  try {
    const ecdh = createECDH("prime256v1");
    ecdh.setPrivateKey(scalar);
    shared = ecdh.computeSecret(Buffer.concat([Buffer.from([4]), publicKey]));
    ephemeral = new Uint8Array(ecdh.getPublicKey().subarray(1));
  } catch {
    throw new PlcsimKeyError();
  }
  const digest = (counter: number): Uint8Array =>
    new Uint8Array(
      createHash("sha256").update(shared.subarray(0, 32)).update(ephemeral).update(Uint8Array.of(counter)).digest(),
    );
  const { sealed, tag } = gcm24Encrypt(digest(0).subarray(0, 16), digest(32).subarray(0, 16), challengeKey);
  const seed = new Uint8Array(plcsimSeedLength);
  seed.set(ephemeral, 0);
  seed.set(sealed, 64);
  seed.set(tag, 64 + sealed.length);
  return seed;
}

/**
 * Builds the 216-byte PLCSIM SecurityKey blob and the 24-byte session key from the simulator's 64-byte public
 * key, its challenge (at least 18 bytes) and the draws: key1 and key2 (24 bytes each), the IV (16) and the
 * seed's ephemeral P-256 scalar (32, big-endian, in 1..n-1).
 */
export function plcsimBlob(
  publicKey: Uint8Array,
  challenge: Uint8Array,
  key1: Uint8Array,
  key2: Uint8Array,
  iv: Uint8Array,
  scalar: Uint8Array,
): { blob: Uint8Array; sessionKey: Uint8Array } {
  if (challenge.length < 18 || key1.length !== 24 || key2.length !== 24 || iv.length !== 16) {
    throw new Error("sessionkey: PLCSIM blob input has the wrong size");
  }
  const challengeKey = deriveChallengeEncryptionKey(key2);
  const seed = plcsimSeed(publicKey, challengeKey, scalar);
  const blob = new Uint8Array(PlcsimBlobLength);
  putLE32(blob, 0, 0xfee1dead);
  putLE32(blob, 4, PlcsimBlobLength);
  putLE32(blob, 8, 1);
  putLE32(blob, 12, 1);
  blob.set(keyID(key1), 16);
  putLE32(blob, 24, plcsimSymmetricFlags);
  blob.set(keyID(publicKey), 32);
  putLE32(blob, 40, plcsimPublicFlags);
  let offset = 48;
  blob.set(seed, offset);
  offset += seed.length;
  blob.set(iv, offset);
  offset += 16;
  const plain = new Uint8Array(16 + 24);
  plain.set(challenge.subarray(2, 18), 0);
  plain.set(key1, 16);
  const { sealed, tag } = gcm24Encrypt(challengeKey, iv, plain);
  blob.set(sealed, offset);
  offset += sealed.length;
  blob.set(tag, offset);
  return { blob, sessionKey: deriveSessionKey(key1, challenge) };
}

/**
 * Builds the 284-byte answer to a PLCSIM password legitimation challenge (at least 20 bytes): the same ECIES seed
 * as the handshake, carrying a key derived from the 24-byte session key, then SHA-1 of the password and the
 * challenge sealed with AES-GCM under the IV (16 bytes), in fragments.
 */
export function plcsimLegitimation(
  publicKey: Uint8Array,
  challenge: Uint8Array,
  sessionKey: Uint8Array,
  password: Uint8Array,
  iv: Uint8Array,
  scalar: Uint8Array,
): Uint8Array {
  if (challenge.length < 20 || sessionKey.length < 24 || iv.length !== 16) {
    throw new Error("sessionkey: PLCSIM legitimation input has the wrong size");
  }
  const symmetricKey = deriveLegitimationChallengeKey(sessionKey);
  const challengeKey = deriveChallengeEncryptionKey(symmetricKey);
  const seed = plcsimSeed(publicKey, challengeKey, scalar);
  const blob = new Uint8Array(PlcsimLegitimationLength);
  putLE32(blob, 0, deadbeef);
  putLE32(blob, 4, beefSeedMetadataLen + plcsimSeedLength);
  putLE32(blob, 8, 1);
  putLE32(blob, 12, 2);
  blob[0x15] = 0x04;
  blob.set(keyID(publicKey), 0x1c);
  putLE32(blob, 0x24, plcsimPublicFlags);
  blob.set(keyID(symmetricKey), 0x2c);
  putLE32(blob, 0x34, plcsimSymmetricFlags);
  putLE32(blob, 0x3c, plcsimSeedLength);
  let offset = beefSeedMetadataLen;
  blob.set(seed, offset);
  offset += seed.length;

  const plain = new Uint8Array(56);
  plain.set(createHash("sha1").update(password).digest(), 16);
  plain.set(challenge.subarray(0, 20), 36);
  const { sealed, tag } = gcm24Encrypt(challengeKey, iv, plain);
  const put = (b: Uint8Array): void => {
    blob.set(b, offset);
    offset += b.length;
  };
  const fragment = (index: number, length: number): void => {
    writeFragmentMetadata(blob, offset, index, length);
    offset += beefFragmentMetadataLen;
  };
  fragment(0, 0x40);
  put(iv);
  put(sealed.subarray(0, 48));
  fragment(1, 0x18);
  put(sealed.subarray(48, 56));
  put(tag);
  fragment(2, 0);
  return blob;
}

/** The seed's ephemeral P-256 scalar: 32 random big-endian bytes, drawn again until they lie in 1..n-1. */
function readScalar(random: Random): Uint8Array {
  for (let i = 0; i < 64; i++) {
    const scalar = random(32);
    const k = be128(scalar);
    if (k !== 0n && k < p256Order) return scalar;
  }
  throw new Error("sessionkey: no valid P-256 scalar in 64 draws");
}

/**
 * Builds the PLCSIM SecurityKey blob with fresh draws, in HarpoS7's order: key1, key2, the IV and the scalar.
 * key1, when given (tests against an emulator), replaces the drawn key1, the draw the session key derives from.
 */
export function authenticatePlcsim(
  challenge: Uint8Array,
  publicKey: Uint8Array,
  random: Random,
  key1?: Uint8Array,
): { blob: Uint8Array; sessionKey: Uint8Array } {
  if (key1 !== undefined && key1.length !== 24) throw new Error("sessionkey: key1 must be 24 bytes");
  const draws = random(64);
  const scalar = readScalar(random);
  return plcsimBlob(
    publicKey,
    challenge,
    key1 ?? draws.subarray(0, 24),
    draws.subarray(24, 48),
    draws.subarray(48, 64),
    scalar,
  );
}

/** Answers a PLCSIM password legitimation challenge with a fresh IV and scalar. */
export function solvePlcsimLegitimation(
  challenge: Uint8Array,
  publicKey: Uint8Array,
  sessionKey: Uint8Array,
  password: string,
  random: Random,
): Uint8Array {
  const iv = random(16);
  const scalar = readScalar(random);
  return plcsimLegitimation(
    publicKey,
    challenge,
    sessionKey,
    new Uint8Array(Buffer.from(password, "utf8")),
    iv,
    scalar,
  );
}

export type { Family };
