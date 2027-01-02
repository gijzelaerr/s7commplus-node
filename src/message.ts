import { Cursor } from "./cursor.js";
import { DecodeError, type ProtocolError, ReturnValueError, S7CommPlusError, protocolError } from "./errors.js";
import { be16, be32, pushAll, readU16 } from "./bytes.js";
import * as P from "./protocol.js";
import { Value, readValue } from "./value.js";
import { VlqError, decodeUint64, encodeUint32 } from "./vlq.js";

/**
 * Wraps data in an S7CommPlus frame: 0x72, the version, the big-endian length, the data and the trailer
 * 0x72, the version and a zero word.
 */
export function encodeFrame(version: number, data: Uint8Array): Uint8Array {
  const out = new Uint8Array(data.length + 8);
  out.set([P.ProtocolID, version, ...be16(data.length)], 0);
  out.set(data, 4);
  out.set([P.ProtocolID, version, 0, 0], 4 + data.length);
  return out;
}

/**
 * The 14-byte request header: opcode 0x31, a reserved word, the function code, a reserved word, the
 * sequence number, the session id and the transport flags.
 */
export function encodeRequestHeader(fn: number, sequence: number, session: number, transportFlags: number): number[] {
  return [P.OpcodeRequest, 0, 0, ...be16(fn), 0, 0, ...be16(sequence), ...be32(session), transportFlags];
}

/** The 10-byte header of a reply. */
export interface ResponseHeader {
  opcode: number;
  function: number;
  sequence: number;
  transportFlags: number;
}

export function decodeResponseHeader(data: Uint8Array): ResponseHeader {
  if (data.length < 10) throw protocolError(`response too short (${data.length} bytes)`);
  const h: ResponseHeader = {
    opcode: data[0]!,
    function: readU16(data, 3),
    sequence: readU16(data, 7),
    transportFlags: data[9]!,
  };
  if (h.opcode !== P.OpcodeResponse && h.opcode !== P.OpcodeResponse2) {
    throw protocolError(`unexpected response opcode 0x${h.opcode.toString(16).toUpperCase().padStart(2, "0")}`);
  }
  return h;
}

/**
 * The ObjectQualifier of read and write requests. A V1 session writes the KeyQualifier as a fixed word,
 * later versions as a VLQ and a zero byte.
 */
export function encodeObjectQualifier(out: number[], keyQualifier: number, fixed: boolean): void {
  out.push(...be32(P.IDObjectQualifier));
  out.push(...encodeUint32(P.IDParentRID), 0x00, P.TypeRID, 0, 0, 0, 0);
  out.push(...encodeUint32(P.IDCompositionAID), 0x00, P.TypeAID, ...encodeUint32(0));
  out.push(...encodeUint32(P.IDKeyQualifier), 0x00, P.TypeUDInt);
  if (fixed) {
    out.push(...be32(keyQualifier));
    return;
  }
  out.push(...encodeUint32(keyQualifier), 0x00);
}

/**
 * A variable's address: its access area, its LID path and a symbol CRC (0: no layout check). A data
 * block's area is 0x8A0E0000 plus its number; I, Q and M are 80, 81 and 82. An absolute range is the path
 * [3, start, size].
 */
export interface Address {
  area: number;
  lids: number[];
  symbolCRC: number;
  /** The size in bytes the value must have; set by dbAddress and areaAddress. */
  size?: number;
}

/** The address of size bytes at start in data block db. */
export function dbAddress(db: number, start: number, size: number): Address {
  if (!Number.isInteger(db) || db < 1 || db > 0xffff) {
    throw new S7CommPlusError(`s7commplus: data block number ${db} is not in 1..65535`);
  }
  checkRange(start, size);
  return { area: P.IDDBAccessAreaBase + db, lids: [P.LIDClassicBlob, start, size], symbolCRC: 0, size };
}

/** The address of size bytes at start in a controller area (I, Q, M). */
export function areaAddress(area: number, start: number, size: number): Address {
  checkRange(start, size);
  return { area, lids: [P.LIDClassicBlob, start, size], symbolCRC: 0, size };
}

/** The result, or an error if its value is not the size the address asked for. */
export function checkSize(address: Address, result: ItemResult): ItemResult {
  if (!result.value || address.size === undefined) return result;
  const { length } = result.value.bytes();
  if (length === address.size) return result;
  return { error: protocolError(`the PLC returned ${length} bytes for a read of ${address.size}`) };
}

function checkRange(start: number, size: number): void {
  for (const n of [start, size]) {
    if (!Number.isInteger(n) || n < 0 || n > 0xffffffff) {
      throw new S7CommPlusError(`s7commplus: ${n} is not a byte offset or size`);
    }
  }
}

export function subAreaOf(a: Address): number {
  return a.area >= P.IDDBAccessAreaBase ? P.IDDBValueActual : P.IDControllerAreaValueActual;
}

export function fieldCount(a: Address): number {
  return 4 + a.lids.length;
}

export function appendAddress(out: number[], a: Address): void {
  out.push(...encodeUint32(a.symbolCRC), ...encodeUint32(a.area), ...encodeUint32(a.lids.length + 1));
  out.push(...encodeUint32(subAreaOf(a)));
  for (const lid of a.lids) out.push(...encodeUint32(lid));
}

export function appendAddresses(out: number[], addresses: Address[]): void {
  let fields = 0;
  for (const a of addresses) fields += fieldCount(a);
  out.push(0, 0, 0, 0, ...encodeUint32(addresses.length), ...encodeUint32(fields));
  for (const a of addresses) appendAddress(out, a);
}

/** A GetMultiVariables payload (s7commplus _build_read_payload and _build_multi_symbolic_read_payload). */
export function buildReadPayload(addresses: Address[], fixedQualifier: boolean): Uint8Array {
  const out: number[] = [];
  appendAddresses(out, addresses);
  encodeObjectQualifier(out, 0, fixedQualifier);
  out.push(0, 0, 0, 0);
  return Uint8Array.from(out);
}

/** One variable to write: its address and value. */
export interface WriteItem {
  address: Address;
  value: Value;
}

/** A SetMultiVariables payload (s7commplus _build_write_payload). */
export function buildWritePayload(items: WriteItem[], fixedQualifier: boolean): Uint8Array {
  const out: number[] = [];
  appendAddresses(
    out,
    items.map((it) => it.address),
  );
  items.forEach((it, i) => {
    out.push(...encodeUint32(i + 1));
    it.value.appendEncoded(out);
  });
  out.push(0x00);
  encodeObjectQualifier(out, 0, fixedQualifier);
  out.push(0, 0, 0, 0);
  return Uint8Array.from(out);
}

/**
 * An EXPLORE of an object asking for attributes (s7commplus _build_explore_request); the IntegrityId goes
 * before the last five bytes.
 */
export function buildExplorePayload(exploreID: number, attributes: number[]): Uint8Array {
  const out: number[] = [...be32(exploreID), ...encodeUint32(0), 1, 1, 0, 0, ...encodeUint32(attributes.length)];
  for (const a of attributes) out.push(...encodeUint32(a));
  out.push(0, 0, 0, 0, 0);
  return Uint8Array.from(out);
}

/**
 * Reads one attribute of an object (s7commplus _build_get_var_substreamed_payload); the IntegrityId goes
 * before the last four bytes.
 */
export function buildGetVarSubstreamedPayload(object: number, address: number, fixedQualifier: boolean): Uint8Array {
  return buildGetVarSubstreamedPath(object, [address], fixedQualifier);
}

/** The object and an address that goes on below its variable, as TIA Portal reads the values of a data block. */
function addressPath(object: number, address: number[]): number[] {
  return [
    ...be32(object),
    0x20,
    P.TypeUDInt,
    ...encodeUint32(address.length),
    ...address.flatMap((a) => encodeUint32(a)),
  ];
}

/** buildGetVarSubstreamedPayload for an address that goes on below the variable. */
export function buildGetVarSubstreamedPath(object: number, address: number[], fixedQualifier: boolean): Uint8Array {
  const out = addressPath(object, address);
  encodeObjectQualifier(out, 0, fixedQualifier);
  out.push(0, 1, 0, 0, 0, 0);
  return Uint8Array.from(out);
}

/**
 * Writes an encoded value to such an address (s7commplus _build_set_var_substreamed_payload); the IntegrityId goes
 * before the last four bytes.
 */
export function buildSetVarSubstreamedPayload(object: number, address: number[], value: Uint8Array): Uint8Array {
  const out = addressPath(object, address);
  encodeObjectQualifier(out, 0, false);
  out.push(0, 1);
  pushAll(out, value);
  out.push(0, 0, 0, 0);
  return Uint8Array.from(out);
}

/**
 * Writes one attribute of an object (s7commplus _build_set_variable_payload); the IntegrityId goes before
 * the last four bytes.
 */
export function buildSetVariablePayload(object: number, address: number, value: Uint8Array): Uint8Array {
  const out: number[] = [...be32(object), ...encodeUint32(1), ...encodeUint32(address)];
  pushAll(out, value);
  encodeObjectQualifier(out, 0, false);
  out.push(0x00, 0, 0, 0, 0);
  return Uint8Array.from(out);
}

/** The outcome of one item of a multi-item read: a value, or the PLC's error for the item. */
export type ItemResult =
  { value: Value; error?: undefined } | { value?: undefined; error: ReturnValueError | ProtocolError };

/** A decoded GetMultiVariables reply (s7commplus-lean decodeReadReply). */
export class ReadReply {
  returnValue = 0n;
  values = new Map<number, Value>();
  valueOrder: number[] = [];
  errors = new Map<number, bigint>();

  /**
   * Matches a reply to count items, as s7commplus _parse_read_items does: each item is answered once, with a
   * value or an error; an empty value next to an error (how an S7-1500 answers a missing DB,
   * gijzelaerr/s7commplus-python#130) is the error. A reply with a non-zero return value whose lists name no
   * failed item refuses the request as a whole.
   */
  results(count: number, operation: string): ItemResult[] {
    if (this.returnValue !== 0n && this.errors.size === 0) throw new ReturnValueError(operation, this.returnValue);
    for (const [item, v] of this.values) {
      if (item > count) throw protocolError(`read reply names item ${item} of ${count}`);
      if (this.errors.has(item) && v.bytes().length !== 0) {
        throw protocolError(`read reply gives item ${item} a value and an error`);
      }
    }
    for (const item of this.errors.keys()) {
      if (item > count) throw protocolError(`read reply names item ${item} of ${count}`);
    }
    const out: ItemResult[] = [];
    for (let i = 1; i <= count; i++) {
      const code = this.errors.get(i);
      const v = this.values.get(i);
      if (code !== undefined) out.push({ error: new ReturnValueError(`item ${i}`, code) });
      else if (v !== undefined) out.push({ value: v });
      else throw protocolError(`read reply does not answer item ${i} of ${count}`);
    }
    return out;
  }
}

export function decodeReadReply(payload: Uint8Array): ReadReply {
  const c = new Cursor(payload);
  const r = new ReadReply();
  r.returnValue = c.vu64();
  for (;;) {
    const item = c.vu32();
    if (item === 0) break;
    const v = readValue(c);
    if (r.values.has(item)) throw protocolError(`read reply names item ${item} twice`);
    r.values.set(item, v);
    r.valueOrder.push(item);
  }
  for (;;) {
    const item = c.vu32();
    if (item === 0) break;
    const code = c.vu64();
    if (r.errors.has(item)) throw protocolError(`read reply names item ${item} twice in its error list`);
    r.errors.set(item, code);
  }
  return r;
}

/** The code of a SetMultiVariables reply that lists the items it refused (gijzelaerr/s7commplus-python#193). */
export const serviceExecutedWithPartialError = 19;

/**
 * The PLC's error for each refused item, numbered from 1, as s7commplus _write_errors_or_refusal reads a
 * SetMultiVariables reply: a request refused as a whole refuses each of its count items with the request's
 * return value.
 *
 * With afterBody (a SessionKey reply that carries its IntegrityId after the body) a return value of 0 ends
 * the reply: what follows is the IntegrityId.
 */
export function decodeWriteReply(payload: Uint8Array, count: number, afterBody: boolean): Map<number, bigint> {
  const c = new Cursor(payload);
  const rv = c.vu64();
  let errors = new Map<number, bigint>();
  const readList = (): void => {
    for (;;) {
      const item = c.vu32();
      if (item === 0) return;
      const code = c.vu64();
      if (item > count) throw protocolError(`write reply names item ${item} of ${count}`);
      if (errors.has(item)) throw protocolError(`write reply names item ${item} twice`);
      errors.set(item, code);
    }
  };
  if (rv === 0n) {
    if (c.remaining() === 0 || afterBody) return errors;
    readList();
    return errors;
  }
  const source = (rv >> 32n) & 0xffn;
  if (source === 0n && BigInt.asIntN(16, rv) === BigInt(serviceExecutedWithPartialError)) {
    let ok = true;
    try {
      readList();
    } catch {
      ok = false;
    }
    if (ok && errors.size > 0) return errors;
  }
  errors = new Map();
  for (let i = 1; i <= count; i++) errors.set(i, rv);
  return errors;
}

/** A reply's leading return value. */
export function returnValueOf(payload: Uint8Array): bigint {
  try {
    return decodeUint64(payload)[0];
  } catch (e) {
    if (e instanceof VlqError) throw new DecodeError(0, "return value: " + e.message);
    throw e;
  }
}
