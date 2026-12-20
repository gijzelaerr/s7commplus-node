import { MASK64, le64, putLE64 } from "./le.js";

/** A 128-bit value read little-endian from 16 bytes: bit i is the coefficient of x^i in the checksum field. */
export interface U128 {
  lo: bigint;
  hi: bigint;
}

export const u128From = (b: Uint8Array, offset = 0): U128 => ({ lo: le64(b, offset), hi: le64(b, offset + 8) });

export function u128Bytes(v: U128): Uint8Array {
  const out = new Uint8Array(16);
  putLE64(out, 0, v.lo);
  putLE64(out, 8, v.hi);
  return out;
}

export const xor128 = (a: U128, b: U128): U128 => ({ lo: a.lo ^ b.lo, hi: a.hi ^ b.hi });

const reduction = (1n << 32n) | (1n << 15n) | (1n << 2n) | 1n;

/**
 * a * b in GF(2)[x] modulo x^128 + x^32 + x^15 + x^2 + 1, the field of the blob's GHASH-style checksum
 * (s7commplus v1_session_key/real_plc/checksum.py). It is not AES-GCM's field or bit order.
 */
export function gfMultiply(a: U128, b: U128): U128 {
  let p: U128 = { lo: 0n, hi: 0n };
  while ((b.lo | b.hi) !== 0n) {
    if ((b.lo & 1n) !== 0n) p = xor128(p, a);
    b = { lo: (b.lo >> 1n) | ((b.hi << 63n) & MASK64), hi: b.hi >> 1n };
    const carry = a.hi >> 63n;
    a = { lo: (a.lo << 1n) & MASK64, hi: ((a.hi << 1n) & MASK64) | (a.lo >> 63n) };
    if (carry !== 0n) a.lo ^= reduction;
  }
  return p;
}

/** Multiplies the little-endian counter by x in GCM's bit-reflected field (HarpoS7's RotateLeft31). */
export function advanceCounter(v: U128): U128 {
  const odd = v.lo & 1n;
  const out = { lo: (v.lo >> 1n) | ((v.hi << 63n) & MASK64), hi: v.hi >> 1n };
  if (odd !== 0n) out.hi ^= 0xe1n << 56n;
  return out;
}
