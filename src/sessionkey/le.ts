// Little-endian helpers over bigint for the 64-bit SessionKey primitives.

export const MASK64 = (1n << 64n) - 1n;

export function le64(b: Uint8Array, offset = 0): bigint {
  let v = 0n;
  for (let i = 7; i >= 0; i--) v = (v << 8n) | BigInt(b[offset + i]!);
  return v;
}

export function putLE64(b: Uint8Array, offset: number, v: bigint): void {
  for (let i = 0; i < 8; i++) b[offset + i] = Number((v >> BigInt(8 * i)) & 0xffn);
}

export function putLE32(b: Uint8Array, offset: number, v: number): void {
  b[offset] = v & 0xff;
  b[offset + 1] = (v >>> 8) & 0xff;
  b[offset + 2] = (v >>> 16) & 0xff;
  b[offset + 3] = (v >>> 24) & 0xff;
}

export function reverseBytes64(v: bigint): bigint {
  let out = 0n;
  for (let i = 0; i < 8; i++) {
    out = (out << 8n) | (v & 0xffn);
    v >>= 8n;
  }
  return out;
}
