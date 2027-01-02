import { Cursor } from "./cursor.js";
import { DecodeError } from "./errors.js";
import { be32, be64, concat, pushAll, readU32, readU64 } from "./bytes.js";
import * as P from "./protocol.js";
import { encodeInt32, encodeInt64, encodeUint32, encodeUint64 } from "./vlq.js";

// The decoders here accept what s7commplus-lean's PValue.lean and Tree.lean accept: scalar PValues (flags
// 0x00, or 0x80 as a CPU 1512SP F-1 PN FW V1.8.4 sends), fixed-size arrays of fixed-width elements and
// arrays of BLOBs (flags 0x10, or 0x90), and sparse arrays of BLOBs or WSTRINGs (flags 0x40). Arrays of VLQ
// elements and packed structs are refused until their wire format is pinned (gijzelaerr/s7commplus-python#147
// and #150).

/** How a Value is laid out. */
export enum ValueKind {
  /** One PValue. */
  Scalar,
  /** A fixed-size array of fixed-width elements. */
  Array,
  /** An array of BLOBs. */
  BlobArray,
  /** A sparse array of BLOBs or WSTRINGs keyed by a nonzero number. */
  Sparse,
}

/** One element of a sparse array. */
export interface SparseEntry {
  key: number;
  value: Value;
}

/** A decoded attribute or variable value. */
export class Value {
  kind: ValueKind = ValueKind.Scalar;
  datatype = 0;
  /**
   * The value's bytes as s7commplus decode_pvalue_to_bytes returns them: fixed-width scalars big-endian in
   * their width, VLQ scalars widened to 4 or 8 bytes, a BLOB's or WSTRING's data, an array's elements. Blob
   * arrays and sparse arrays keep their elements in elements and entries.
   */
  raw: Uint8Array = new Uint8Array(0);
  /** A BLOB's root id, and for a type-safe BLOB (root id 2 or more) its eight-byte header and flags. */
  blobRoot = 0;
  blobHeader = 0n;
  blobFlags = 0;
  elements: Value[] = [];
  entries: SparseEntry[] = [];

  constructor(init?: Partial<Value>) {
    if (init) Object.assign(this, init);
  }

  /** The value's bytes as decode_pvalue_to_bytes returns them; array elements are joined in order. */
  bytes(): Uint8Array {
    switch (this.kind) {
      case ValueKind.BlobArray:
        return concat(...this.elements.map((e) => e.raw));
      case ValueKind.Sparse:
        return concat(...this.entries.map((e) => e.value.raw));
    }
    return this.raw;
  }

  /** An unsigned scalar's value, or undefined. */
  uint(): bigint | undefined {
    if (this.kind !== ValueKind.Scalar) return undefined;
    switch (this.datatype) {
      case P.TypeBool:
      case P.TypeUSInt:
      case P.TypeByte:
      case P.TypeUInt:
      case P.TypeWord:
      case P.TypeUDInt:
      case P.TypeDWord:
      case P.TypeRID:
      case P.TypeAID:
      case P.TypeULInt:
      case P.TypeLWord:
      case P.TypeTimestamp: {
        let out = 0n;
        for (const b of this.raw) out = (out << 8n) | BigInt(b);
        return out;
      }
    }
    return undefined;
  }

  /** A WSTRING's bytes as text, or undefined. */
  text(): string | undefined {
    if (this.kind !== ValueKind.Scalar || this.datatype !== P.TypeWString) return undefined;
    return Buffer.from(this.raw).toString("utf8");
  }

  /** The value's wire form. */
  encode(): Uint8Array {
    const out: number[] = [];
    this.appendEncoded(out);
    return Uint8Array.from(out);
  }

  /** Appends the value's wire form. */
  appendEncoded(out: number[]): void {
    switch (this.kind) {
      case ValueKind.Array:
        out.push(0x10, this.datatype, ...encodeUint32(this.raw.length / arrayElementSize(this.datatype)));
        pushAll(out, this.raw);
        return;
      case ValueKind.BlobArray:
        out.push(0x10, P.TypeBlob, ...encodeUint32(this.elements.length));
        for (const e of this.elements) e.appendBody(out);
        return;
      case ValueKind.Sparse:
        out.push(0x40, this.datatype);
        for (const e of this.entries) {
          out.push(...encodeUint32(e.key));
          e.value.appendBody(out);
        }
        out.push(...encodeUint32(0));
        return;
    }
    out.push(0x00, this.datatype);
    this.appendBody(out);
  }

  /** Appends a scalar's value bytes after its flags and datatype. */
  appendBody(out: number[]): void {
    const raw = this.raw;
    switch (this.datatype) {
      case P.TypeNull:
        return;
      case P.TypeUDInt:
      case P.TypeAID:
        out.push(...encodeUint32(readU32(raw)));
        return;
      case P.TypeULInt:
        out.push(...encodeUint64(readU64(raw)));
        return;
      case P.TypeDInt:
        out.push(...encodeInt32(readU32(raw) | 0));
        return;
      case P.TypeLInt:
      case P.TypeTimespan:
        out.push(...encodeInt64(BigInt.asIntN(64, readU64(raw))));
        return;
      case P.TypeBlob:
        out.push(...encodeUint32(this.blobRoot));
        if (this.blobRoot > 1) out.push(...be64(this.blobHeader), ...encodeUint32(this.blobFlags));
        if (this.blobRoot > 1 && this.blobFlags === 0) {
          pushAll(out, raw); // members, ended by key 0
          out.push(0);
          return;
        }
        out.push(...encodeUint32(raw.length));
        pushAll(out, raw);
        return;
      case P.TypeWString:
        out.push(...encodeUint32(raw.length));
        pushAll(out, raw);
        return;
    }
    pushAll(out, raw);
  }
}

/** A plain BLOB scalar (root id 0). */
export function blobValue(data: Uint8Array): Value {
  return new Value({ kind: ValueKind.Scalar, datatype: P.TypeBlob, raw: data });
}

/**
 * A scalar of a datatype from its big-endian bytes, as s7commplus encode_pvalue_typed takes them:
 * fixed-width types in their width (VLQ types too: UDINT, AID and DINT in four bytes, ULINT, LINT and
 * TIMESPAN in eight), BLOB and WSTRING any length.
 */
export function scalarValue(datatype: number, raw: Uint8Array): Value {
  const size = scalarWidth(datatype);
  if (size !== undefined && raw.length !== size) {
    throw new Error(`s7commplus: datatype 0x${hex2(datatype)} needs ${size} bytes, got ${raw.length}`);
  }
  if (size === undefined && datatype !== P.TypeBlob && datatype !== P.TypeWString) {
    throw new Error(`s7commplus: unsupported datatype 0x${hex2(datatype)}`);
  }
  return new Value({ kind: ValueKind.Scalar, datatype, raw });
}

/** A fixed-size array of fixed-width elements, as s7commplus encode_pvalue_array takes it. */
export function arrayValue(element: number, data: Uint8Array): Value {
  const size = arrayElementSize(element);
  if (size === 0) throw new Error(`s7commplus: arrays of datatype 0x${hex2(element)} are not supported`);
  if (data.length % size !== 0) {
    throw new Error(`s7commplus: array data must be a multiple of ${size} bytes, got ${data.length}`);
  }
  return new Value({ kind: ValueKind.Array, datatype: element, raw: data });
}

function hex2(v: number): string {
  return v.toString(16).toUpperCase().padStart(2, "0");
}

export function scalarWidth(datatype: number): number | undefined {
  switch (datatype) {
    case P.TypeNull:
      return 0;
    case P.TypeBool:
    case P.TypeUSInt:
    case P.TypeByte:
    case P.TypeSInt:
      return 1;
    case P.TypeUInt:
    case P.TypeWord:
    case P.TypeInt:
      return 2;
    case P.TypeUDInt:
    case P.TypeDWord:
    case P.TypeDInt:
    case P.TypeReal:
    case P.TypeRID:
    case P.TypeAID:
      return 4;
    case P.TypeULInt:
    case P.TypeLWord:
    case P.TypeLInt:
    case P.TypeLReal:
    case P.TypeTimestamp:
    case P.TypeTimespan:
      return 8;
  }
  return undefined;
}

/** The element size of the array datatypes s7commplus-lean accepts, or 0. */
export function arrayElementSize(datatype: number): number {
  switch (datatype) {
    case P.TypeBool:
    case P.TypeUSInt:
    case P.TypeByte:
    case P.TypeSInt:
      return 1;
    case P.TypeUInt:
    case P.TypeWord:
    case P.TypeInt:
      return 2;
    case P.TypeReal:
    case P.TypeRID:
      return 4;
    case P.TypeLReal:
    case P.TypeTimestamp:
      return 8;
  }
  return 0;
}

const validTypedBlobFlags = (flags: number): boolean => flags === 0x02 || flags === 0x03 || flags === 0x83;

function decodeBlobBody(c: Cursor): Value {
  const v = new Value({ kind: ValueKind.Scalar, datatype: P.TypeBlob });
  v.blobRoot = c.vu32();
  if (v.blobRoot > 1) {
    v.blobHeader = c.u64();
    v.blobFlags = c.vu32();
    if (v.blobFlags === 0) {
      v.raw = decodeBlobMembers(c);
      return v;
    }
    if (!validTypedBlobFlags(v.blobFlags)) throw c.fail(`unsupported type-safe BLOB flags ${v.blobFlags}`);
  }
  v.raw = decodeBytes(c);
  return v;
}

/**
 * What a type-safe BLOB with flags 0 holds instead of a length and bytes: members, each a key and a plain BLOB, up to the
 * key 0. They are returned as sent, without that key. Attribute 7921 of the CPU object of a CPU 1211C FW V4.7, a CPU
 * 1511-1 PN FW V2.9.9 and a CPU 1512SP F-1 PN FW V4.1.6 is such a BLOB.
 */
function decodeBlobMembers(c: Cursor): Uint8Array {
  const from = c.rest();
  for (;;) {
    const end = from.length - c.remaining();
    if (c.vu32() === 0) return from.slice(0, end);
    if (c.u16() !== P.TypeBlob || c.vu32() > 1) throw c.fail("unsupported member of a type-safe BLOB");
    decodeBytes(c);
  }
}

export function decodeBytes(c: Cursor): Uint8Array {
  const length = c.vu32();
  if (length > c.remaining()) throw c.fail("length runs past the end");
  return c.bytes(length);
}

/** Reads a scalar's value bytes after its datatype byte. */
export function decodePValueBody(datatype: number, c: Cursor): Value {
  const v = new Value({ kind: ValueKind.Scalar, datatype });
  switch (datatype) {
    case P.TypeNull:
      v.raw = new Uint8Array(0);
      break;
    case P.TypeBool:
    case P.TypeUSInt:
    case P.TypeByte:
    case P.TypeSInt:
    case P.TypeUInt:
    case P.TypeWord:
    case P.TypeInt:
    case P.TypeDWord:
    case P.TypeReal:
    case P.TypeRID:
    case P.TypeLWord:
    case P.TypeLReal:
    case P.TypeTimestamp:
      v.raw = c.bytes(scalarWidth(datatype)!);
      break;
    case P.TypeUDInt:
    case P.TypeAID:
      v.raw = Uint8Array.from(be32(c.vu32()));
      break;
    case P.TypeULInt:
      v.raw = Uint8Array.from(be64(c.vu64()));
      break;
    case P.TypeDInt:
      v.raw = Uint8Array.from(be32(c.vi32()));
      break;
    case P.TypeLInt:
    case P.TypeTimespan:
      v.raw = Uint8Array.from(be64(c.vi64()));
      break;
    case P.TypeBlob:
      return decodeBlobBody(c);
    case P.TypeWString:
      v.raw = decodeBytes(c);
      break;
    default:
      throw c.fail(`unsupported PValue datatype ${datatype}`);
  }
  return v;
}

/** Decodes a scalar PValue and returns it with the bytes read. */
export function decodePValue(data: Uint8Array): [Value, number] {
  const c = new Cursor(data);
  const v = readPValue(c);
  return [v, c.offset];
}

export function readPValue(c: Cursor): Value {
  const flags = c.u8();
  if (flags !== 0x00 && flags !== 0x80) throw new DecodeError(c.offset - 1, `unsupported PValue flags ${flags}`);
  const datatype = c.u8();
  return decodePValueBody(datatype, c);
}

/** Decodes a scalar, an array, a BLOB array or a sparse array and returns it with the bytes read. */
export function decodeValue(data: Uint8Array): [Value, number] {
  const c = new Cursor(data);
  const v = readValue(c);
  return [v, c.offset];
}

export function readValue(c: Cursor): Value {
  const flags = c.peek();
  switch (flags) {
    case 0x10:
    case 0x20: // an address array: an S7-1500 sends its project languages so
    case 0x90: {
      c.offset++;
      const datatype = c.u8();
      const count = c.vu32();
      if (datatype === P.TypeBlob) {
        const v = new Value({ kind: ValueKind.BlobArray, datatype: P.TypeBlob });
        // every element takes at least two bytes, so a count beyond the input fails here
        for (let i = 0; i < count; i++) v.elements.push(decodeBlobBody(c));
        return v;
      }
      const size = arrayElementSize(datatype);
      if (size === 0) throw c.fail(`unsupported array element datatype ${datatype}`);
      if (count * size > c.remaining()) throw c.fail("array runs past the end");
      return new Value({ kind: ValueKind.Array, datatype, raw: c.bytes(count * size) });
    }
    case 0x40: {
      c.offset++;
      const datatype = c.u8();
      if (datatype !== P.TypeBlob && datatype !== P.TypeWString) {
        throw new DecodeError(c.offset - 1, `unsupported sparse array datatype ${datatype}`);
      }
      const v = new Value({ kind: ValueKind.Sparse, datatype });
      for (;;) {
        const key = c.vu32();
        if (key === 0) return v;
        v.entries.push({ key, value: decodePValueBody(datatype, c) });
      }
    }
  }
  return readPValue(c);
}
