import { createHash } from "node:crypto";
import { Authenticator, type Family, keyID } from "./authenticator.js";
import { putLE32 } from "./le.js";
import type { Random } from "./random.js";
import { seedLength } from "./seed.js";

export const deadbeef = 0xdeadbeef;
export const beefFragmentMetadataLen = 12;
export const beefSeedMetadataLen = 0x40;
const legitimationBlobLength = 180 + 68;
const legitimationSymmetricFlag = 0x1;

/** SHA-256(sessionKey[:24] || "MISTRUST")[4:28]. */
export function deriveLegitimationChallengeKey(sessionKey: Uint8Array): Uint8Array {
  const h = createHash("sha256").update(sessionKey.subarray(0, 24)).update("MISTRUST").digest();
  return new Uint8Array(h.subarray(4, 28));
}

export function writeFragmentMetadata(b: Uint8Array, offset: number, index: number, length: number): void {
  putLE32(b, offset, deadbeef);
  putLE32(b, offset + 4, index);
  putLE32(b, offset + 8, length);
}

/**
 * Builds the 248-byte blob that answers a V1 legitimation challenge (the 20 bytes read from address 303 after the
 * SessionKey setup) for a real PLC: a second authenticator run keyed by the session key, with SHA-1 of the
 * password and the challenge as key2 (HarpoS7's LegitimateScheme).
 */
export function solveLegitimation(
  challenge: Uint8Array,
  publicKey: Uint8Array,
  family: Family,
  sessionKey: Uint8Array,
  password: string,
  random: Random,
): Uint8Array {
  const passwordHash = createHash("sha1").update(Buffer.from(password, "utf8")).digest();
  const challengeKey = deriveLegitimationChallengeKey(sessionKey);
  const key2 = new Uint8Array(40);
  key2.set(passwordHash, 0);
  key2.set(challenge.subarray(0, 20), 20);
  const blob = new Uint8Array(legitimationBlobLength);
  putLE32(blob, 0, deadbeef);
  putLE32(blob, 4, beefSeedMetadataLen + seedLength);
  putLE32(blob, 8, 1);
  putLE32(blob, 12, 2);
  blob[0x15] = 0x04;
  blob.set(keyID(publicKey), 0x1c);
  putLE32(blob, 0x24, (family << 8) | 0x010);
  blob.set(keyID(challengeKey), 0x2c);
  putLE32(blob, 0x34, legitimationSymmetricFlag);
  putLE32(blob, 0x3c, seedLength);

  const a = new Authenticator(challengeKey, key2, random);
  let offset = beefSeedMetadataLen;
  offset += a.writeSeed(blob, offset, publicKey, random);
  writeFragmentMetadata(blob, offset, 0, 0x10 + 0x30);
  offset += beefFragmentMetadataLen;
  offset += a.encryptFullBlocks(blob, offset, new Uint8Array(20));
  writeFragmentMetadata(blob, offset, 1, a.leftover() + 16);
  offset += beefFragmentMetadataLen;
  offset += a.encryptFinalBlock(blob, offset);
  writeFragmentMetadata(blob, offset, 2, 0);
  return blob;
}
