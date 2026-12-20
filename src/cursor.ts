import { DecodeError } from "./errors.js";
import { readU16, readU32, readU64 } from "./bytes.js";
import { VlqError, decodeInt32, decodeInt64, decodeUint32, decodeUint64 } from "./vlq.js";

/**
 * Reads untrusted bytes; every read is bounds-checked and throws a DecodeError instead of reading past the
 * end, as s7-lean's bounded cursor does.
 */
export class Cursor {
  constructor(
    readonly data: Uint8Array,
    public offset = 0,
  ) {}

  fail(reason: string): DecodeError {
    return new DecodeError(this.offset, reason);
  }

  remaining(): number {
    return this.data.length - this.offset;
  }

  rest(): Uint8Array {
    return this.data.subarray(this.offset);
  }

  need(n: number): void {
    if (n < 0 || this.remaining() < n) throw this.fail("input ends early");
  }

  peek(): number {
    this.need(1);
    return this.data[this.offset]!;
  }

  u8(): number {
    this.need(1);
    return this.data[this.offset++]!;
  }

  u16(): number {
    this.need(2);
    const v = readU16(this.data, this.offset);
    this.offset += 2;
    return v;
  }

  u32(): number {
    this.need(4);
    const v = readU32(this.data, this.offset);
    this.offset += 4;
    return v;
  }

  u64(): bigint {
    this.need(8);
    const v = readU64(this.data, this.offset);
    this.offset += 8;
    return v;
  }

  bytes(n: number): Uint8Array {
    this.need(n);
    const out = this.data.subarray(this.offset, this.offset + n);
    this.offset += n;
    return out;
  }

  private vlq<T>(read: (data: Uint8Array, offset: number) => [T, number]): T {
    try {
      const [v, n] = read(this.data, this.offset);
      this.offset += n;
      return v;
    } catch (e) {
      if (e instanceof VlqError) throw this.fail(e.message);
      throw e;
    }
  }

  vu32(): number {
    return this.vlq(decodeUint32);
  }

  vu64(): bigint {
    return this.vlq(decodeUint64);
  }

  vi32(): number {
    return this.vlq(decodeInt32);
  }

  vi64(): bigint {
    return this.vlq(decodeInt64);
  }
}
