import { type U128, u128From } from "./checksum.js";
import { generatorX, ladderScalar, leBytes20, leInt, xMultiply } from "./curve.js";
import { le64, putLE64 } from "./le.js";
import { type Key80, encryptBlocks, keyHalves, presentEncrypt } from "./present.js";
import type { Random } from "./random.js";

// The encrypted seed and the blob's three keys (s7commplus v1_session_key/real_plc/seed.py): HarpoS7's PreSeed,
// Seed, Transform13 and KeyDerivation transforms are PRESENT-80 and an ECDH on the curve in curve.ts.

export const seedLength = 0x3c;

const preSeedKey: Key80 = { hi: 0xa98d, lo: 0xe7c5164ad032538fn };
const keyPlaintexts = [
  0xeffcb975bc8864fdn,
  0x20b6407af0433f14n,
  0x610806efe0358644n,
  0xff78c6d5c660cedcn,
  0xc5e88fdb01af4ae1n,
  0x2ae2ba517c0d93f6n,
];
const seedMaskPlaintexts = [0xf5ea1e69cbdf8ef1n, 0xf4c52febc1c01d1an, 0xadf3602156a724den];

/** key1's three blocks encrypted under preSeedKey. */
export function preSeed(key1: Uint8Array): Uint8Array {
  return encryptBlocks([le64(key1, 0), le64(key1, 8), le64(key1, 16)], [preSeedKey, preSeedKey, preSeedKey]);
}

/** Transform13: the fixed blocks under the low, low and high 80 bits of the shared secret. */
export function seedMask(shared: Uint8Array): Uint8Array {
  const [low, high] = keyHalves(shared);
  return encryptBlocks(seedMaskPlaintexts, [low, low, high]);
}

/**
 * Writes the 60-byte seed field: the masked pre-seed, the ephemeral x and 20 blinding bytes. It reads 20
 * blinding bytes, then 20 bytes per scalar it tries.
 */
export function writeSeed(
  dst: Uint8Array,
  offset: number,
  publicKey: Uint8Array,
  pre: Uint8Array,
  random: Random,
): void {
  const blinding = random(20);
  let scalar = 0n;
  let ephemeral = 0n;
  while (ephemeral === 0n) {
    scalar = ladderScalar(random(20));
    ephemeral = xMultiply(scalar, generatorX);
  }
  const shared = leBytes20(xMultiply(scalar, leInt(publicKey.subarray(0, 20))));
  const mask = seedMask(shared);
  for (let i = 0; i < 20; i++) dst[offset + i] = pre[i]! ^ mask[i]!;
  dst.set(leBytes20(ephemeral), offset + 20);
  dst.set(blinding, offset + 40);
}

/** The challenge key, the checksum key and the checksum's hash key. */
export interface BlobKeys {
  challengeKey: Uint8Array;
  checksumKey: Uint8Array;
  hashKey: U128;
}

/** KeyDerivationTransform: three blocks under the pre-seed's low 80 bits, three under its high 80 bits. */
export function deriveKeys(pre: Uint8Array): BlobKeys {
  const [low, high] = keyHalves(pre);
  const derived = new Uint8Array(48);
  keyPlaintexts.forEach((block, i) => putLE64(derived, 8 * i, presentEncrypt(block, i >= 3 ? high : low)));
  return { challengeKey: derived.slice(0, 16), checksumKey: derived.slice(16, 32), hashKey: u128From(derived, 32) };
}
