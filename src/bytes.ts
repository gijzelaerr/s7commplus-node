/** Byte helpers shared by the codecs. */

export function hexOf(b: Uint8Array): string {
  return Buffer.from(b.buffer, b.byteOffset, b.byteLength).toString("hex");
}

export function fromHex(text: string): Uint8Array {
  return new Uint8Array(Buffer.from(text, "hex"));
}

export function utf8(text: string): Uint8Array {
  return new Uint8Array(Buffer.from(text, "utf8"));
}

const strictDecoder = new TextDecoder("utf-8", { fatal: true });
const lenientDecoder = new TextDecoder("utf-8");

/** Whether b is valid UTF-8. */
export function validUtf8(b: Uint8Array): boolean {
  try {
    strictDecoder.decode(b);
    return true;
  } catch {
    return false;
  }
}

/** b as text, replacing invalid sequences with U+FFFD (as Go's string conversion keeps them as bytes). */
export function textOf(b: Uint8Array): string {
  return lenientDecoder.decode(b);
}

/** b as text, or undefined when it is not valid UTF-8. */
export function strictText(b: Uint8Array): string | undefined {
  try {
    return strictDecoder.decode(b);
  } catch {
    return undefined;
  }
}

export function concat(...parts: (Uint8Array | number[])[]): Uint8Array {
  let length = 0;
  for (const p of parts) length += p.length;
  const out = new Uint8Array(length);
  let offset = 0;
  for (const p of parts) {
    out.set(p, offset);
    offset += p.length;
  }
  return out;
}

export function equalBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

export function be16(v: number): number[] {
  return [(v >>> 8) & 0xff, v & 0xff];
}

export function be32(v: number): number[] {
  return [(v >>> 24) & 0xff, (v >>> 16) & 0xff, (v >>> 8) & 0xff, v & 0xff];
}

export function be64(v: bigint): number[] {
  const u = BigInt.asUintN(64, v);
  return [...be32(Number(u >> 32n)), ...be32(Number(u & 0xffffffffn))];
}

export function readU16(b: Uint8Array, offset = 0): number {
  return ((b[offset]! << 8) | b[offset + 1]!) >>> 0;
}

export function readU32(b: Uint8Array, offset = 0): number {
  return ((b[offset]! << 24) | (b[offset + 1]! << 16) | (b[offset + 2]! << 8) | b[offset + 3]!) >>> 0;
}

export function readU64(b: Uint8Array, offset = 0): bigint {
  return (BigInt(readU32(b, offset)) << 32n) | BigInt(readU32(b, offset + 4));
}

/** A growable byte buffer for encoders. */
export class ByteWriter {
  private buf: number[] = [];

  get length(): number {
    return this.buf.length;
  }

  u8(v: number): this {
    this.buf.push(v & 0xff);
    return this;
  }

  u16(v: number): this {
    this.buf.push(...be16(v));
    return this;
  }

  u32(v: number): this {
    this.buf.push(...be32(v));
    return this;
  }

  u64(v: bigint): this {
    this.buf.push(...be64(v));
    return this;
  }

  bytes(b: Uint8Array | number[]): this {
    for (const x of b) this.buf.push(x);
    return this;
  }

  toBytes(): Uint8Array {
    return Uint8Array.from(this.buf);
  }
}

/** Appends every byte of b to out (spread arguments overflow the stack for large inputs). */
export function pushAll(out: number[], b: ArrayLike<number>): void {
  for (let i = 0; i < b.length; i++) out.push(b[i]!);
}

/** Compares strings by their UTF-8 bytes, as Go's sort.Strings orders them. */
export function compareUtf8(a: string, b: string): number {
  return Buffer.compare(Buffer.from(a, "utf8"), Buffer.from(b, "utf8"));
}
