/**
 * The variable-length quantities of S7CommPlus.
 *
 * The rules follow s7commplus-lean (LeanS7CommPlus/Vlq.lean, VlqSigned.lean): seven-bit groups, most
 * significant first, the high bit marking a continuation. 32-bit values take at most five groups. 64-bit
 * values take at most eight groups and then, when all eight continue, a ninth byte carrying eight bits.
 * Signed values are the two's-complement pattern over the groups read, or over 64 bits for the nine-byte
 * form. The encoders write the shortest form, as s7commplus (vlq.py) and s7commplus-lean do.
 */

export class VlqError extends Error {}
export const ErrTruncated = "vlq: input ends inside the value";
export const ErrTooLong = "vlq: more groups than the type allows";
export const ErrRange = "vlq: value does not fit the type";

/** A decoded value and the number of bytes it took. */
export type Decoded<T> = [value: T, length: number];

function readGroupsThenByte(data: Uint8Array, offset: number): Decoded<bigint> {
  // Seven groups are 49 bits, which a number holds exactly; most values end within them.
  let short = 0;
  for (let index = 0; index < 7; index++) {
    if (offset + index >= data.length) throw new VlqError(ErrTruncated);
    const b = data[offset + index]!;
    short = short * 128 + (b & 0x7f);
    if (b < 0x80) return [BigInt(short), index + 1];
  }
  if (offset + 7 >= data.length) throw new VlqError(ErrTruncated);
  const b = data[offset + 7]!;
  const accumulator = BigInt(short) * 128n + BigInt(b & 0x7f);
  if (b < 0x80) return [accumulator, 8];
  if (data.length - offset < 9) throw new VlqError(ErrTruncated);
  return [accumulator * 256n + BigInt(data[offset + 8]!), 9];
}

/** Decodes an unsigned 32-bit VLQ at offset. */
export function decodeUint32(data: Uint8Array, offset = 0): Decoded<number> {
  // Five groups hold at most 35 bits: plain numbers are exact.
  let accumulator = 0;
  for (let index = 0; index < 5; index++) {
    if (offset + index >= data.length) throw new VlqError(ErrTruncated);
    const b = data[offset + index]!;
    accumulator = accumulator * 128 + (b & 0x7f);
    if (b < 0x80) {
      if (accumulator > 0xffffffff) throw new VlqError(ErrRange);
      return [accumulator, index + 1];
    }
  }
  throw new VlqError(ErrTooLong);
}

/** Decodes an unsigned 64-bit VLQ at offset. */
export function decodeUint64(data: Uint8Array, offset = 0): Decoded<bigint> {
  return readGroupsThenByte(data, offset);
}

/** Decodes a signed 32-bit VLQ at offset. */
export function decodeInt32(data: Uint8Array, offset = 0): Decoded<number> {
  const [raw, n] = decodeUint32Raw(data, offset);
  const width = 2 ** (7 * n);
  let value = raw;
  if (2 * value >= width) value -= width;
  if (value < -(2 ** 31) || value >= 2 ** 31) throw new VlqError(ErrRange);
  return [value, n];
}

function decodeUint32Raw(data: Uint8Array, offset: number): Decoded<number> {
  let accumulator = 0;
  for (let index = 0; index < 5; index++) {
    if (offset + index >= data.length) throw new VlqError(ErrTruncated);
    const b = data[offset + index]!;
    accumulator = accumulator * 128 + (b & 0x7f);
    if (b < 0x80) return [accumulator, index + 1];
  }
  throw new VlqError(ErrTooLong);
}

/** Decodes a signed 64-bit VLQ at offset. */
export function decodeInt64(data: Uint8Array, offset = 0): Decoded<bigint> {
  const [raw, n] = readGroupsThenByte(data, offset);
  if (n === 9) return [BigInt.asIntN(64, raw), n];
  const width = 1n << BigInt(7 * n);
  let value = raw;
  if (2n * value >= width) value -= width;
  return [value, n];
}

/** The seven-bit groups of a value below 2^53. */
function shortGroupsOf(value: number, groups: number): number[] {
  const out = new Array<number>(groups);
  for (let index = groups - 1; index >= 0; index--) {
    out[index] = (value % 128) | (index === groups - 1 ? 0 : 0x80);
    value = Math.floor(value / 128);
  }
  return out;
}

function groupsOf(value: bigint, groups: number): number[] {
  const out: number[] = [];
  for (let index = groups - 1; index > 0; index--) out.push(Number((value >> BigInt(7 * index)) & 0x7fn) | 0x80);
  out.push(Number(value & 0x7fn));
  return out;
}

function nineBytes(value: bigint): number[] {
  const high = value >> 8n;
  const out: number[] = [];
  for (let index = 7; index >= 0; index--) out.push(Number((high >> BigInt(7 * index)) & 0x7fn) | 0x80);
  out.push(Number(value & 0xffn));
  return out;
}

function bitLength(value: bigint): number {
  return value === 0n ? 0 : value.toString(2).length;
}

function unsignedGroups(value: bigint): number {
  const length = bitLength(value);
  return length === 0 ? 1 : Math.floor((length + 6) / 7);
}

function signedGroups(value: bigint): number {
  const magnitude = value < 0n ? -value - 1n : value;
  return Math.floor(bitLength(magnitude) / 7) + 1;
}

/** The VLQ of an unsigned 32-bit value. */
export function encodeUint32(value: number): number[] {
  const v = value >>> 0;
  return v < 128 ? [v] : shortGroupsOf(v, Math.floor((38 - Math.clz32(v)) / 7));
}

/** The VLQ of an unsigned 64-bit value. */
export function encodeUint64(value: bigint): number[] {
  if (value >= 0n && value <= 0xffffffffn) return encodeUint32(Number(value));
  const v = BigInt.asUintN(64, value);
  const groups = unsignedGroups(v);
  return groups <= 8 ? groupsOf(v, groups) : nineBytes(v);
}

/** The VLQ of a signed 32-bit value. */
export function encodeInt32(value: number): number[] {
  const v = value | 0;
  const groups = Math.floor((32 - Math.clz32(v < 0 ? ~v : v)) / 7) + 1;
  return shortGroupsOf(v < 0 ? v + 128 ** groups : v, groups);
}

/** The VLQ of a signed 64-bit value. */
export function encodeInt64(value: bigint): number[] {
  if (value >= -0x80000000n && value <= 0x7fffffffn) return encodeInt32(Number(value));
  const v = BigInt.asIntN(64, value);
  const groups = signedGroups(v);
  return groups <= 8 ? groupsOf(BigInt.asUintN(64, v), groups) : nineBytes(BigInt.asUintN(64, v));
}
