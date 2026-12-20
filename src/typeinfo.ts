import { Cursor } from "./cursor.js";
import { DecodeError } from "./errors.js";

// The vartype (0xAB) and varname (0xAC) lists of a type object, as s7commplus-lean TypeInfo.lean reads
// them: blocked lists, each block a big-endian 16-bit byte length and its elements, ended by a block of
// length 0. The first block of a vartype list starts with a four-byte FirstId. An element must end exactly
// at its block's end, and a name must be followed by a zero byte.

/** The byte size of each POffsetInfoType (s7commplus parse_offset_info). */
const offsetInfoSizes = [104, 4, 12, 20, 68, 32, 48, 96, 4, 12, 20, 68, 32, 48, 96, 40];

const le32 = (b: Uint8Array, i: number): number =>
  (b[i]! | (b[i + 1]! << 8) | (b[i + 2]! << 16) | (b[i + 3]! << 24)) >>> 0;

/** One member of a type object. */
export class VartypeElement {
  constructor(
    /** 12 bytes. */
    readonly header: Uint8Array,
    readonly offsetInfo: Uint8Array,
  ) {}

  /** The member's LID. */
  lid(): number {
    return le32(this.header, 0);
  }

  /** The member's symbol CRC. */
  symbolCRC(): number {
    return le32(this.header, 4);
  }

  /** The member's software datatype. */
  softDatatype(): number {
    return this.header[8]!;
  }

  /** The member's attribute flags. */
  attributeFlags(): number {
    return (this.header[9]! << 8) | this.header[10]!;
  }

  /** The member's bit-offset flags. */
  bitOffsetFlags(): number {
    return this.header[11]!;
  }

  /** The POffsetInfoType selector: bits 12-15 of the attribute flags. */
  kind(): number {
    return this.header[9]! >> 4;
  }
}

function decodeVartypeElement(c: Cursor): VartypeElement {
  const header = c.bytes(12);
  const info = c.bytes(offsetInfoSizes[header[9]! >> 4]!);
  return new VartypeElement(header, info);
}

function decodeVarname(c: Cursor): Uint8Array {
  const length = c.u8();
  const name = c.bytes(length);
  const zero = c.u8();
  if (zero !== 0) throw new DecodeError(c.offset - 1, "name not followed by a zero byte");
  return name;
}

function decodeBlocked<T>(c: Cursor, prefix: number, element: (c: Cursor) => T): T[] {
  const out: T[] = [];
  let first = true;
  for (;;) {
    const length = c.u16();
    if (length === 0) return out;
    const body = c.bytes(length);
    const inner = new Cursor(body);
    if (first) {
      if (body.length < prefix) throw c.fail("list block shorter than its prefix");
      inner.offset = prefix;
      first = false;
    }
    while (inner.remaining() > 0) out.push(element(inner));
  }
}

export function readVartypeList(c: Cursor): VartypeElement[] {
  return decodeBlocked(c, 4, decodeVartypeElement);
}

export function readVarnameList(c: Cursor): Uint8Array[] {
  return decodeBlocked(c, 0, decodeVarname);
}

/** Decodes a vartype list (after its 0xAB tag) and returns its elements with the bytes read. */
export function decodeVartypeList(data: Uint8Array): [VartypeElement[], number] {
  const c = new Cursor(data);
  return [readVartypeList(c), c.offset];
}

/** Decodes a varname list (after its 0xAC tag) and returns its names with the bytes read. */
export function decodeVarnameList(data: Uint8Array): [Uint8Array[], number] {
  const c = new Cursor(data);
  return [readVarnameList(c), c.offset];
}
