import { DecodeError, ProtocolError, ReturnValueError, protocolError } from "./errors.js";
import { Cursor } from "./cursor.js";
import { buildSetVariablePayload } from "./message.js";
import * as P from "./protocol.js";
import { Item, ItemKind } from "./tree.js";
import { Value, ValueKind, readValue } from "./value.js";
import { be64, readU16, readU32 } from "./bytes.js";
import { encodeInt32 } from "./vlq.js";

/** Objects and attributes of the identification, clock and operating-state requests. */
export const IDNativeTheIMData = 49;
export const IDNativeTheCPUCommon = 50;
export const IDIM0Data = 3753;
export const IDIM1Data = 4063;
export const IDIM2Data = 4064;
export const IDIM3Data = 4065;
export const IDCPUCommonTime = 2421;
export const idOperatingStateRequest = 0x877;

const im0BlockType = 0x0020;
const im1BlockType = 0x0021;
const im2BlockType = 0x0022;
const im3BlockType = 0x0023;
const imHeader = 6;

/** The identification of a CPU from its I&M records; undefined for a record the PLC refused or left empty. */
export interface Identification {
  /** I&M0, e.g. "6ES7 211-1AE40-0XB0". */
  orderNumber?: string;
  /** I&M0. */
  serialNumber?: string;
  /** I&M0. */
  hardwareRevision?: number;
  /** I&M0, with its prefix, e.g. "V4.5.2". */
  firmware?: string;
  /** I&M1 tag function. */
  plantDesignation?: string;
  /** I&M1 tag location. */
  location?: string;
  /** I&M2, as TIA wrote it, e.g. "2026-11-26 11:28". */
  installationDate?: string;
  /** I&M3 descriptor. */
  additionalInformation?: string;
  /** The CPU's name in the TIA project. */
  moduleName?: string;
}

/** An I&M text field: ASCII, other bytes as U+FFFD, without surrounding spaces and NULs. */
function imText(record: Uint8Array, start: number, length: number): string {
  let s = "";
  for (const c of record.subarray(start, start + length)) s += c < 0x80 ? String.fromCharCode(c) : "\ufffd";
  return s.replace(/^[ \x00]+|[ \x00]+$/g, "");
}

const hex4 = (v: number): string => v.toString(16).toUpperCase().padStart(4, "0");

function checkIMRecord(record: Uint8Array, blockType: number, size: number): void {
  if (record.length < size) {
    throw new Error(`I&M record 0x${hex4(blockType)} is ${record.length} bytes, expected at least ${size}`);
  }
  const found = readU16(record, 0);
  if (found !== blockType) throw new Error(`expected I&M block type 0x${hex4(blockType)}, got 0x${hex4(found)}`);
}

/**
 * Reads the I&M record of the given attribute into id; throws an Error for a malformed record. An empty I&M1 to I&M3
 * record, which a CPU with no project loaded returns, leaves its fields undefined.
 */
export function decodeIMRecord(id: Identification, address: number, record: Uint8Array): void {
  if (record.length === 0 && address !== IDIM0Data) return;
  switch (address) {
    case IDIM0Data: {
      checkIMRecord(record, im0BlockType, imHeader + 54);
      const prefix = record[imHeader + 40]!;
      if (!"VRPUT".includes(String.fromCharCode(prefix)) || prefix === 0) {
        throw new Error(`unknown firmware revision prefix 0x${prefix.toString(16).toUpperCase().padStart(2, "0")}`);
      }
      id.orderNumber = imText(record, imHeader + 2, 20);
      id.serialNumber = imText(record, imHeader + 22, 16);
      id.hardwareRevision = readU16(record, imHeader + 38);
      id.firmware = `${String.fromCharCode(prefix)}${record[imHeader + 41]}.${record[imHeader + 42]}.${record[imHeader + 43]}`;
      break;
    }
    case IDIM1Data:
      checkIMRecord(record, im1BlockType, imHeader + 54);
      id.plantDesignation = imText(record, imHeader, 32);
      id.location = imText(record, imHeader + 32, 22);
      break;
    case IDIM2Data:
      checkIMRecord(record, im2BlockType, imHeader + 16);
      id.installationDate = imText(record, imHeader, 16);
      break;
    case IDIM3Data:
      checkIMRecord(record, im3BlockType, imHeader + 54);
      id.additionalInformation = imText(record, imHeader, 54);
      break;
    default:
      break;
  }
}

/**
 * Reads the value of a GetVarSubstreamed or GetVariable reply body: the return value, an optional zero byte and a
 * PValue. A nonzero return value throws a ReturnValueError.
 */
export function variableReply(body: Uint8Array, operation: string): Value {
  const c = new Cursor(body);
  let rv: bigint;
  try {
    rv = c.vu64();
  } catch {
    throw protocolError(`${operation}: truncated ReturnValue`);
  }
  if (rv !== 0n) throw new ReturnValueError(operation, rv);
  const supported = (flags: number, datatype: number): boolean =>
    flags === 0 && (datatype === P.TypeBlob || datatype === P.TypeWString || datatype === P.TypeTimestamp);
  if (
    !(c.remaining() >= 2 && supported(c.data[c.offset]!, c.data[c.offset + 1]!)) &&
    c.remaining() > 0 &&
    c.data[c.offset] === 0
  ) {
    c.offset++;
  }
  if (c.remaining() < 2) throw protocolError(`${operation}: missing PValue header`);
  try {
    return readValue(c);
  } catch (e) {
    if (e instanceof DecodeError || e instanceof ProtocolError) throw protocolError(`${operation}: ${e.message}`);
    throw e;
  }
}

/** The SetVariable payload that sets the PLC clock to ns nanoseconds since 1970 UTC. */
export function buildClockWritePayload(ns: bigint): Uint8Array {
  if (ns < 0n) throw new RangeError("s7commplus: the PLC time must be from 1970-01-01 UTC on");
  const value = Uint8Array.from([0x00, P.TypeTimestamp, ...be64(ns)]);
  return buildSetVariablePayload(IDNativeTheCPUCommon, IDCPUCommonTime, value);
}

/** An operating-state request. Only STOP and RUN have been validated on a PLC. */
export enum OperatingStateRequest {
  /** Switch the CPU to STOP. */
  Stop = 1,
  /** Switch the CPU to RUN. */
  Run = 3,
}

export function buildOperatingStatePayload(state: OperatingStateRequest): Uint8Array {
  const value = Uint8Array.from([0x00, P.TypeDInt, ...encodeInt32(state)]);
  return buildSetVariablePayload(P.IDNativeTheCPUExecUnit, idOperatingStateRequest, value);
}

/** The operating state of a CPU. */
export enum CPUState {
  Unknown = "UNKNOWN",
  Run = "RUN",
  Stop = "STOP",
}

const operatingStateAttribute = 0x8bd;
const operatingStateStructID = 0xd99;
const operatingStateMember = 0xd9e;
const executingAttribute = 0x1f80;
const operatingModeAttribute = 0x1f81;
const operatingStateRun = 8;
const operatingStateStop = 4;

/**
 * The operating state an EXPLORE of the CPU execution unit reports: the operating-state member of its state struct,
 * else the executing and operating-mode attributes.
 */
export function cpuStateOf(items: Item[]): CPUState {
  const codes: number[] = [];
  const frames: boolean[] = [];
  const executing: bigint[] = [];
  const mode: bigint[] = [];
  for (const it of items) {
    switch (it.kind) {
      case ItemKind.AttributeStruct:
        frames.push(it.id === operatingStateAttribute && it.target === operatingStateStructID);
        break;
      case ItemKind.MemberStruct:
        frames.push(false);
        break;
      case ItemKind.StructEnd:
        frames.pop();
        break;
      case ItemKind.Member: {
        const n = frames.length;
        if (n > 0 && frames[n - 1] && it.id === operatingStateMember) {
          frames[n - 1] = false;
          const v = it.value;
          if (v.kind === ValueKind.Scalar && v.datatype === P.TypeDInt && v.raw.length === 4)
            codes.push(readU32(v.raw, 0) | 0);
        }
        break;
      }
      case ItemKind.Attribute:
        if (it.value.kind === ValueKind.Scalar && it.value.datatype === P.TypeUInt) {
          const v = it.value.uint() ?? 0n;
          if (it.id === executingAttribute) executing.push(v);
          else if (it.id === operatingModeAttribute) mode.push(v);
        }
        break;
      default:
        break;
    }
  }
  const all = (values: bigint[], want: bigint): boolean => values.length > 0 && values.every((v) => v === want);
  if (codes.length > 0) {
    if (codes.every((c) => c === operatingStateRun)) return CPUState.Run;
    if (codes.every((c) => c === operatingStateStop)) return CPUState.Stop;
    return CPUState.Unknown;
  }
  if (all(executing, 1n) && all(mode, 7n)) return CPUState.Run;
  if (all(executing, 0n) && all(mode, 0n)) return CPUState.Stop;
  return CPUState.Unknown;
}
