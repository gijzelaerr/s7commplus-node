import { MASK64, putLE64, reverseBytes64 } from "./le.js";

// The PRESENT-80 variant behind the real-PLC seed and keys (s7commplus v1_session_key/real_plc/present.py):
// HarpoS7's Monolith9 is PRESENT-80 on a byte-reversed little-endian block, and Monolith10 lays out its round
// keys with three fixed deviations from the standard schedule.

/** An 80-bit PRESENT key register: hi holds bits 64..79. */
export interface Key80 {
  hi: number;
  lo: bigint;
}

const xorKey = (a: Key80, b: Key80): Key80 => ({ hi: a.hi ^ b.hi, lo: a.lo ^ b.lo });

/** The top 64 bits of the register: the round key. */
const top64 = (k: Key80): bigint => (BigInt(k.hi) << 48n) | (k.lo >> 16n);

const presentKeyOffset: Key80 = { hi: 0x87ca, lo: 0x995217ba31853dcen };
const firstRoundKeyOffset = 0x0000081000000000n;
const presentSbox = [0xc, 0x5, 0x6, 0xb, 0x9, 0x0, 0xa, 0xd, 0x3, 0xe, 0xf, 0x8, 0x4, 0x7, 0x1, 0x2];

const spTables: bigint[][] = (() => {
  const pBit = (bit: number): number => (bit === 63 ? 63 : (16 * bit) % 63);
  const tables: bigint[][] = [];
  for (let b = 0; b < 8; b++) {
    const table: bigint[] = [];
    for (let v = 0; v < 256; v++) {
      const s = (presentSbox[v >> 4]! << 4) | presentSbox[v & 15]!;
      let out = 0n;
      for (let bit = 0; bit < 8; bit++) out |= BigInt((s >> bit) & 1) << BigInt(pBit(8 * b + bit));
      table.push(out);
    }
    tables.push(table);
  }
  return tables;
})();

/** The PRESENT-80 key-register update: rotate left 61, S-box the top nibble, add the round counter. */
function update(k: Key80, counter: bigint): Key80 {
  // rotate the 80-bit value left by 61 = right by 19
  const lo = ((k.lo >> 19n) | (BigInt(k.hi) << 45n) | (k.lo << 61n)) & MASK64;
  let hi = Number((k.lo >> 3n) & 0xffffn);
  hi = (presentSbox[hi >> 12]! << 12) | (hi & 0x0fff);
  return { hi, lo: lo ^ ((counter << 15n) & MASK64) };
}

/**
 * The 32 round keys Monolith10 lays out: round key 0 from the key itself, the rest of the schedule on key ^
 * presentKeyOffset, and bit 6 flipped after the second update.
 */
function roundKeys(key: Key80): bigint[] {
  const keys: bigint[] = [top64(key) ^ firstRoundKeyOffset];
  let register = update(xorKey(key, presentKeyOffset), 1n);
  for (let counter = 1; counter < 32; counter++) {
    keys.push(top64(register));
    register = update(register, BigInt(counter + 1));
    if (counter === 1) register.lo ^= 0x40n;
  }
  return keys;
}

function presentRounds(state: bigint, keys: bigint[]): bigint {
  // Split the 64-bit state into numbers for the table lookups.
  for (let r = 0; r < 31; r++) {
    state ^= keys[r]!;
    const lo = Number(state & 0xffffffffn);
    const hi = Number(state >> 32n);
    state =
      spTables[0]![lo & 0xff]! |
      spTables[1]![(lo >>> 8) & 0xff]! |
      spTables[2]![(lo >>> 16) & 0xff]! |
      spTables[3]![lo >>> 24]! |
      spTables[4]![hi & 0xff]! |
      spTables[5]![(hi >>> 8) & 0xff]! |
      spTables[6]![(hi >>> 16) & 0xff]! |
      spTables[7]![hi >>> 24]!;
  }
  return state ^ keys[31]!;
}

/** Monolith9. */
export function presentEncrypt(block: bigint, key: Key80): bigint {
  return reverseBytes64(presentRounds(reverseBytes64(block), roundKeys(key)));
}

/** The key registers of the low and high 80 bits of a 160-bit little-endian value, each read as big-endian bytes. */
export function keyHalves(v: Uint8Array): [Key80, Key80] {
  const reg = (o: number): Key80 => {
    let lo = 0n;
    for (let i = 2; i < 10; i++) lo = (lo << 8n) | BigInt(v[o + i]!);
    return { hi: (v[o]! << 8) | v[o + 1]!, lo };
  };
  return [reg(0), reg(10)];
}

/** Concatenates three encryptions into a 160-bit little-endian value. */
export function encryptBlocks(blocks: bigint[], keys: Key80[]): Uint8Array {
  const buf = new Uint8Array(24);
  for (let i = 0; i < 3; i++) putLE64(buf, 8 * i, presentEncrypt(blocks[i]!, keys[i]!));
  return buf.slice(0, 20);
}
