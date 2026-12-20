// Typed tag values: the JavaScript value of a tag's raw bytes and back, as the Python
// s7commplus client's values module reads and writes them, and the structs and arrays
// built from their leaves.

import { S7CommPlusError } from "./errors.js";
import * as P from "./protocol.js";
import { Value, arrayValue, scalarValue } from "./value.js";

/** Software datatypes of PLC tags (s7commplus typeinfo.Softdatatype). */
export const SoftBool = 1;
export const SoftByte = 2;
export const SoftChar = 3;
export const SoftWord = 4;
export const SoftInt = 5;
export const SoftDWord = 6;
export const SoftDInt = 7;
export const SoftReal = 8;
export const SoftDate = 9;
export const SoftTimeOfDay = 10;
export const SoftTime = 11;
export const SoftS5Time = 12;
export const SoftDateAndTime = 14;
export const SoftString = 19;
export const SoftBBool = 40;
export const SoftLReal = 48;
export const SoftULInt = 49;
export const SoftLInt = 50;
export const SoftLWord = 51;
export const SoftUSInt = 52;
export const SoftUInt = 53;
export const SoftUDInt = 54;
export const SoftSInt = 55;
export const SoftWChar = 61;
export const SoftWString = 62;
export const SoftLTime = 64;
export const SoftLTOD = 65;
export const SoftLDT = 66;
export const SoftDTL = 67;

const nsPerMs = 1_000_000n;
const msPerDay = 86_400_000n;
const nsPerDay = 86_400_000_000_000n;
const maxInt64 = (1n << 63n) - 1n;
const minInt64 = -(1n << 63n);
const stringMax = 254;
const wstringMax = 16382;
const dateMaxDays = 65378; // 2168-12-31 counted from 1990-01-01
const epoch1990Days = 7305; // 1990-01-01 counted from 1970-01-01
const s5Bases = [10n, 100n, 1000n, 10000n];

/**
 * A point in time in UTC with nanoseconds: DATE, DATE_AND_TIME, LDT and DTL values,
 * which store no time zone.
 */
export class DateTime {
  constructor(readonly epochNanos: bigint) {}

  /** The DateTime of a JavaScript Date. */
  static fromDate(d: Date): DateTime {
    return new DateTime(BigInt(d.getTime()) * nsPerMs);
  }

  /** The DateTime of a UTC calendar date and time, undefined where the date does not exist. */
  static utc(
    year: number,
    month: number,
    day: number,
    hour = 0,
    minute = 0,
    second = 0,
    nanosecond = 0,
  ): DateTime | undefined {
    return validDate(year, month, day, hour, minute, second, nanosecond);
  }

  /** The time as a JavaScript Date, in whole milliseconds. */
  toDate(): Date {
    return new Date(Number(floorDiv(this.epochNanos, nsPerMs)));
  }

  /** The UTC calendar fields; weekday counts 0 = Sunday. */
  fields(): {
    year: number;
    month: number;
    day: number;
    hour: number;
    minute: number;
    second: number;
    nanosecond: number;
    weekday: number;
  } {
    const days = floorDiv(this.epochNanos, nsPerDay);
    const rest = this.epochNanos - days * nsPerDay;
    const [year, month, day] = civilFromDays(Number(days));
    const secs = Number(rest / 1_000_000_000n);
    return {
      year,
      month,
      day,
      hour: Math.floor(secs / 3600),
      minute: Math.floor(secs / 60) % 60,
      second: secs % 60,
      nanosecond: Number(rest % 1_000_000_000n),
      weekday: (((Number(days) + 4) % 7) + 7) % 7,
    };
  }

  /** ISO 8601 with nanoseconds where there are any, and Z. */
  toISOString(): string {
    const f = this.fields();
    const p = (n: number, w = 2) => String(n).padStart(w, "0");
    const frac = f.nanosecond === 0 ? "" : "." + p(f.nanosecond, 9).replace(/0+$/, "");
    return `${p(f.year, 4)}-${p(f.month)}-${p(f.day)}T${p(f.hour)}:${p(f.minute)}:${p(f.second)}${frac}Z`;
  }

  toString(): string {
    return this.toISOString();
  }
}

/** A TIME, LTIME or S5TIME value: a signed span of time in nanoseconds. */
export class Duration {
  constructor(readonly nanoseconds: bigint) {}

  static ofMillis(ms: number | bigint): Duration {
    return new Duration(BigInt(ms) * nsPerMs);
  }

  toString(): string {
    return `${this.nanoseconds}ns`;
  }
}

/** A TIME_OF_DAY or LTOD value: the time since midnight in nanoseconds. */
export class TimeOfDay {
  constructor(readonly nanoseconds: bigint) {}

  static ofMillis(ms: number | bigint): TimeOfDay {
    return new TimeOfDay(BigInt(ms) * nsPerMs);
  }

  toString(): string {
    const ns = this.nanoseconds;
    const secs = Number(ns / 1_000_000_000n);
    const p = (n: number) => String(n).padStart(2, "0");
    const frac = ns % 1_000_000_000n;
    const tail = frac === 0n ? "" : "." + String(frac).padStart(9, "0").replace(/0+$/, "");
    return `${p(Math.floor(secs / 3600))}:${p(Math.floor(secs / 60) % 60)}:${p(secs % 60)}${tail}`;
  }
}

/**
 * The value of a tag, struct or array: boolean; number for integers of up to 32 bits and
 * for REAL and LREAL; bigint for 64-bit integers; string for CHAR, WCHAR, STRING and
 * WSTRING; DateTime, Duration or TimeOfDay for the time types; Uint8Array for bytes that
 * do not decode; an object keyed by member name for a struct; an array for an array.
 */
export type TagValue =
  | boolean
  | number
  | bigint
  | string
  | Uint8Array
  | DateTime
  | Duration
  | TimeOfDay
  | TagValue[]
  | { [member: string]: TagValue };

/** A value of the wrong JavaScript type for a tag (Python's TypeError). */
export class ValueTypeError extends S7CommPlusError {}

/** A value of the right type that the tag cannot hold (Python's ValueError). */
export class ValueRangeError extends S7CommPlusError {}

const typeErr = (m: string) => new ValueTypeError(`s7commplus: ${m}`);
const rangeErr = (m: string) => new ValueRangeError(`s7commplus: ${m}`);

// Integer layouts: the width in bytes and whether the type is signed. The system types
// (HW_*, OB_*, EVENT_*, CONN_*, DB_*, PORT, RTM, PIP, AOM_IDENT, the OPC UA types) are
// integers too, OB_* signed (s7commplus values._FORMATS).
const integerTypes = new Map<number, [number, boolean]>([
  [SoftByte, [1, false]],
  [SoftWord, [2, false]],
  [SoftDWord, [4, false]],
  [SoftLWord, [8, false]],
  [SoftSInt, [1, true]],
  [SoftInt, [2, true]],
  [SoftDInt, [4, true]],
  [SoftLInt, [8, true]],
  [SoftUSInt, [1, false]],
  [SoftUInt, [2, false]],
  [SoftUDInt, [4, false]],
  [SoftULInt, [8, false]],
  ...[128, 129, 130, 134].map((s) => [s, [4, false]] as [number, [number, boolean]]), // AOM_IDENT, EVENT_*
  ...[144, 145, 146, 147, 148, 149, 150, 151, 152, 153, 154, 155, 156].map(
    (s) => [s, [2, false]] as [number, [number, boolean]], // HW_*
  ),
  ...[160, 161, 162, 163, 164, 192, 193, 195, 196, 197].map((s) => [s, [2, true]] as [number, [number, boolean]]), // OB_*
  [168, [2, false]],
  [169, [2, false]],
  [170, [2, false]],
  [171, [4, false]], // CONN_*
  [173, [2, false]],
  [174, [2, false]],
  [175, [2, false]], // PORT, RTM, PIP
  [200, [1, false]], // OPC_UA_LOCALIZEDTEXTENCODINGMASK
  [201, [4, false]], // OPC_UA_BYTESTRINGACTUALLENGTH
  [208, [2, false]],
  [209, [2, false]],
  [210, [2, false]], // DB_ANY, DB_WWW, DB_DYN
]);

// The PValue type a tag of each software datatype is written as (s7commplus
// catalog._WIRE_TYPES); the system integer types follow their width and sign.
const wireTypes = new Map<number, number>([
  [SoftBool, P.TypeBool],
  [SoftBBool, P.TypeBool],
  [SoftByte, P.TypeByte],
  [SoftWord, P.TypeWord],
  [SoftInt, P.TypeInt],
  [SoftDWord, P.TypeDWord],
  [SoftDInt, P.TypeDInt],
  [SoftReal, P.TypeReal],
  [SoftDate, P.TypeUInt],
  [SoftTimeOfDay, P.TypeUDInt],
  [SoftTime, P.TypeDInt],
  [SoftS5Time, P.TypeWord],
  [SoftLReal, P.TypeLReal],
  [SoftULInt, P.TypeULInt],
  [SoftLInt, P.TypeLInt],
  [SoftLWord, P.TypeLWord],
  [SoftUSInt, P.TypeUSInt],
  [SoftUInt, P.TypeUInt],
  [SoftUDInt, P.TypeUDInt],
  [SoftSInt, P.TypeSInt],
  [SoftWChar, P.TypeUInt],
  [SoftLTime, P.TypeTimespan],
  [SoftLTOD, P.TypeULInt],
  [SoftLDT, P.TypeTimestamp],
  ...[128, 129, 130, 134, 171].map((s) => [s, P.TypeDWord] as [number, number]),
  ...[144, 145, 146, 147, 148, 149, 150, 151, 152, 153, 154, 155, 156, 168, 169, 170].map(
    (s) => [s, P.TypeWord] as [number, number],
  ),
  ...[160, 161, 162, 163, 164, 192, 193, 195, 196, 197].map((s) => [s, P.TypeInt] as [number, number]),
  ...[173, 174, 175, 208, 209, 210].map((s) => [s, P.TypeUInt] as [number, number]),
  [200, P.TypeByte],
  [201, P.TypeUDInt],
]);

/**
 * The PValue that writes a tag's raw bytes, in the forms s7commplus write_tags sends
 * (catalog._WRITE_FORMS): a CHAR as a USINT, a STRING and a DATE_AND_TIME as a USINT
 * array, a WSTRING as a UINT array.
 */
export function tagPValue(soft: number, raw: Uint8Array): Value {
  switch (soft) {
    case SoftChar:
      return scalarValue(P.TypeUSInt, raw);
    case SoftString:
    case SoftDateAndTime:
      return arrayValue(P.TypeUSInt, raw);
    case SoftWString:
      return arrayValue(P.TypeUInt, raw);
  }
  const wire = wireTypes.get(soft);
  if (wire === undefined) throw new S7CommPlusError(`no S7CommPlus wire datatype for ${softName(soft)}`);
  return scalarValue(wire, raw);
}

const softNames = new Map<number, string>([
  [SoftBool, "BOOL"],
  [SoftByte, "BYTE"],
  [SoftChar, "CHAR"],
  [SoftWord, "WORD"],
  [SoftInt, "INT"],
  [SoftDWord, "DWORD"],
  [SoftDInt, "DINT"],
  [SoftReal, "REAL"],
  [SoftDate, "DATE"],
  [SoftTimeOfDay, "TIMEOFDAY"],
  [SoftTime, "TIME"],
  [SoftS5Time, "S5TIME"],
  [SoftDateAndTime, "DATEANDTIME"],
  [SoftString, "STRING"],
  [SoftBBool, "BBOOL"],
  [SoftLReal, "LREAL"],
  [SoftULInt, "ULINT"],
  [SoftLInt, "LINT"],
  [SoftLWord, "LWORD"],
  [SoftUSInt, "USINT"],
  [SoftUInt, "UINT"],
  [SoftUDInt, "UDINT"],
  [SoftSInt, "SINT"],
  [SoftWChar, "WCHAR"],
  [SoftWString, "WSTRING"],
  [SoftLTime, "LTIME"],
  [SoftLTOD, "LTOD"],
  [SoftLDT, "LDT"],
  [SoftDTL, "DTL"],
]);

/** The name of a software datatype, such as "DINT". */
export function softName(soft: number): string {
  return softNames.get(soft) ?? `softdatatype ${soft}`;
}

function floorDiv(a: bigint, b: bigint): bigint {
  const q = a / b;
  return a % b !== 0n && a < 0n !== b < 0n ? q - 1n : q;
}

// Days since 1970-01-01 of a proleptic Gregorian date, and back (H. Hinnant's algorithms).
function daysFromCivil(y: number, m: number, d: number): number {
  y -= m <= 2 ? 1 : 0;
  const era = Math.floor(y / 400);
  const yoe = y - era * 400;
  const doy = Math.floor((153 * (m + (m > 2 ? -3 : 9)) + 2) / 5) + d - 1;
  const doe = yoe * 365 + Math.floor(yoe / 4) - Math.floor(yoe / 100) + doy;
  return era * 146097 + doe - 719468;
}

function civilFromDays(z: number): [number, number, number] {
  z += 719468;
  const era = Math.floor(z / 146097);
  const doe = z - era * 146097;
  const yoe = Math.floor((doe - Math.floor(doe / 1460) + Math.floor(doe / 36524) - Math.floor(doe / 146096)) / 365);
  const doy = doe - (365 * yoe + Math.floor(yoe / 4) - Math.floor(yoe / 100));
  const mp = Math.floor((5 * doy + 2) / 153);
  const d = doy - Math.floor((153 * mp + 2) / 5) + 1;
  const m = mp + (mp < 10 ? 3 : -9);
  return [yoe + era * 400 + (m <= 2 ? 1 : 0), m, d];
}

function isLeap(y: number): boolean {
  return (y % 4 === 0 && y % 100 !== 0) || y % 400 === 0;
}

const monthDays = [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];

/** The time a calendar date names, undefined where Python's datetime refuses it. */
function validDate(
  year: number,
  month: number,
  day: number,
  hour: number,
  minute: number,
  second: number,
  nanos: number,
): DateTime | undefined {
  if (
    year < 1 ||
    year > 9999 ||
    month < 1 ||
    month > 12 ||
    day < 1 ||
    hour < 0 ||
    hour > 23 ||
    minute < 0 ||
    minute > 59 ||
    second < 0 ||
    second > 59 ||
    nanos < 0 ||
    nanos >= 1e9
  ) {
    return undefined;
  }
  const last = month === 2 && isLeap(year) ? 29 : monthDays[month - 1]!;
  if (day > last) return undefined;
  const days = BigInt(daysFromCivil(year, month, day));
  return new DateTime(days * nsPerDay + BigInt((hour * 60 + minute) * 60 + second) * 1_000_000_000n + BigInt(nanos));
}

function bcd(b: number): number | undefined {
  const hi = b >> 4;
  const lo = b & 0x0f;
  return hi > 9 || lo > 9 ? undefined : hi * 10 + lo;
}

const toBCD = (v: number) => (Math.floor(v / 10) << 4) | (v % 10);

const latin1 = (b: Uint8Array) => String.fromCharCode(...b);

function decodeUTF16BE(raw: Uint8Array): string | undefined {
  const units: number[] = [];
  for (let i = 0; i + 1 < raw.length; i += 2) units.push((raw[i]! << 8) | raw[i + 1]!);
  for (let i = 0; i < units.length; i++) {
    const u = units[i]!;
    if (u >= 0xd800 && u < 0xdc00) {
      const next = units[i + 1];
      if (next === undefined || next < 0xdc00 || next >= 0xe000) return undefined;
      i++;
    } else if (u >= 0xdc00 && u < 0xe000) {
      return undefined;
    }
  }
  let s = "";
  for (let i = 0; i < units.length; i += 4096) s += String.fromCharCode(...units.slice(i, i + 4096));
  return s;
}

function u16(b: Uint8Array, i: number): number {
  return (b[i]! << 8) | b[i + 1]!;
}

function bigBE(b: Uint8Array): bigint {
  let u = 0n;
  for (const x of b) u = (u << 8n) | BigInt(x);
  return u;
}

function decodeTagValueOrUndefined(soft: number, raw: Uint8Array): TagValue | undefined {
  if (soft === SoftBool || soft === SoftBBool) return raw.length === 1 ? raw[0] !== 0 : undefined;
  const layout = integerTypes.get(soft);
  if (layout) {
    const [width, signed] = layout;
    if (raw.length !== width) return undefined;
    const u = bigBE(raw);
    if (width === 8) return signed ? BigInt.asIntN(64, u) : u;
    const n = Number(u);
    return signed && n >= 2 ** (8 * width - 1) ? n - 2 ** (8 * width) : n;
  }
  const view = new DataView(raw.buffer, raw.byteOffset, raw.byteLength);
  switch (soft) {
    case SoftReal:
      return raw.length === 4 ? view.getFloat32(0) : undefined;
    case SoftLReal:
      return raw.length === 8 ? view.getFloat64(0) : undefined;
    case SoftChar:
      return raw.length === 1 ? latin1(raw) : undefined;
    case SoftWChar:
      return raw.length === 2 ? decodeUTF16BE(raw) : undefined;
    case SoftString:
      if (raw.length < 2 || raw[0]! > stringMax || raw[1]! > raw[0]! || 2 + raw[1]! > raw.length) return undefined;
      return latin1(raw.subarray(2, 2 + raw[1]!));
    case SoftWString: {
      if (raw.length < 4) return undefined;
      const maximum = u16(raw, 0);
      const length = u16(raw, 2);
      if (maximum > wstringMax || length > maximum || 4 + 2 * length > raw.length) return undefined;
      return decodeUTF16BE(raw.subarray(4, 4 + 2 * length));
    }
    case SoftDate: {
      if (raw.length !== 2) return undefined;
      const days = u16(raw, 0);
      if (days > dateMaxDays) return undefined;
      return new DateTime(BigInt(epoch1990Days + days) * nsPerDay);
    }
    case SoftTime:
      return raw.length === 4 ? new Duration(BigInt(view.getInt32(0)) * nsPerMs) : undefined;
    case SoftLTime:
      return raw.length === 8 ? new Duration(view.getBigInt64(0)) : undefined;
    case SoftTimeOfDay: {
      if (raw.length !== 4) return undefined;
      const ms = BigInt(view.getUint32(0));
      return ms >= msPerDay ? undefined : new TimeOfDay(ms * nsPerMs);
    }
    case SoftLTOD: {
      if (raw.length !== 8) return undefined;
      const ns = view.getBigUint64(0);
      return ns >= nsPerDay ? undefined : new TimeOfDay(ns);
    }
    case SoftLDT: {
      if (raw.length !== 8) return undefined;
      const ns = view.getBigInt64(0);
      return ns < 0n ? undefined : new DateTime(ns);
    }
    case SoftDateAndTime: {
      if (raw.length !== 8) return undefined;
      const f: number[] = [];
      for (let i = 0; i < 6; i++) {
        const v = bcd(raw[i]!);
        if (v === undefined) return undefined;
        f.push(v);
      }
      if (raw[7]! >> 4 > 9) return undefined;
      const centis = bcd(raw[6]!);
      if (centis === undefined) return undefined;
      const ms = centis * 10 + (raw[7]! >> 4);
      const year = f[0]! >= 90 ? f[0]! + 1900 : f[0]! + 2000;
      return validDate(year, f[1]!, f[2]!, f[3]!, f[4]!, f[5]!, ms * 1_000_000);
    }
    case SoftS5Time: {
      if (raw.length !== 2) return undefined;
      const word = u16(raw, 0);
      const hundreds = bcd((word >> 8) & 0x0f);
      const rest = bcd(word & 0xff);
      if (hundreds === undefined || rest === undefined) return undefined;
      return new Duration(BigInt(hundreds * 100 + rest) * s5Bases[(word >> 12) & 3]! * nsPerMs);
    }
  }
  return undefined;
}

/**
 * The JavaScript value of a tag's raw bytes, by its software datatype, as s7commplus
 * values.decode reads them (see TagValue). DATE, DATE_AND_TIME and LDT give a DateTime in
 * UTC; TIME, LTIME and S5TIME a Duration; TIME_OF_DAY and LTOD a TimeOfDay. Unlike
 * s7commplus, nanosecond types keep their nanoseconds. Bytes of the wrong length or
 * outside the type's range are returned unchanged, as a Uint8Array.
 */
export function decodeTagValue(softDatatype: number, raw: Uint8Array): TagValue {
  return decodeTagValueOrUndefined(softDatatype, raw) ?? raw.slice();
}

function typeName(v: unknown): string {
  if (v === null) return "null";
  if (Array.isArray(v)) return "array";
  if (v instanceof Uint8Array) return "Uint8Array";
  if (typeof v === "object") return (v as object).constructor?.name ?? "object";
  if (typeof v === "number" && !Number.isInteger(v)) return "float";
  return typeof v;
}

function show(v: unknown): string {
  if (typeof v === "string") return JSON.stringify(v);
  return String(v);
}

/** An integer as a bigint: a bigint, or a number without a fraction. */
function asBigInt(v: unknown): bigint | undefined {
  if (typeof v === "bigint") return v;
  if (typeof v === "number" && Number.isInteger(v)) return BigInt(v);
  return undefined;
}

function be(width: number, u: bigint): Uint8Array {
  const out = new Uint8Array(width);
  for (let i = width - 1; i >= 0; i--) {
    out[i] = Number(u & 0xffn);
    u >>= 8n;
  }
  return out;
}

function toNanos(v: unknown): bigint | undefined {
  if (v instanceof DateTime) return v.epochNanos;
  if (v instanceof Date) return BigInt(v.getTime()) * nsPerMs;
  return undefined;
}

/**
 * The raw bytes of v for a tag of a software datatype, as s7commplus values.encode
 * builds them. It takes what decodeTagValue returns, and also: 0 or 1 for a BOOL; a
 * number or bigint for integers, REAL and LREAL; an integer in the type's own unit for
 * time types (milliseconds for TIME, TIME_OF_DAY and S5TIME, nanoseconds for LTIME, LTOD
 * and LDT); a Duration for TIME_OF_DAY and LTOD; a JavaScript Date for DATE,
 * DATE_AND_TIME and LDT. stringLength is the declared length of a STRING or WSTRING
 * (SymbolInfo.stringLength), which they are padded to; 0 (unknown) fails for these two
 * types. A ValueTypeError reports a value of the wrong type, a ValueRangeError a value
 * out of range.
 */
export function encodeTagValue(softDatatype: number, v: unknown, stringLength = 0): Uint8Array {
  const soft = softDatatype;
  const name = softName(soft);
  if (soft === SoftBool || soft === SoftBBool) {
    if (typeof v === "boolean") return Uint8Array.of(v ? 1 : 0);
    const n = asBigInt(v);
    if (n === undefined) throw typeErr(`${name} takes a boolean, got ${typeName(v)}`);
    if (n !== 0n && n !== 1n) throw rangeErr(`${name} takes a boolean, 0 or 1, got ${n}`);
    return Uint8Array.of(Number(n));
  }
  const layout = integerTypes.get(soft);
  if (layout) {
    const [width, signed] = layout;
    if (typeof v === "number" && !Number.isSafeInteger(v) && Number.isInteger(v)) {
      throw rangeErr(`${v} is not a safe integer; give a bigint for a ${name}`);
    }
    const n = asBigInt(v);
    if (n === undefined) throw typeErr(`${name} takes an integer, got ${typeName(v)}`);
    const bits = BigInt(8 * width);
    const ok = signed ? n >= -(1n << (bits - 1n)) && n < 1n << (bits - 1n) : n >= 0n && n < 1n << bits;
    if (!ok) throw rangeErr(`${n} does not fit a ${name}`);
    return be(width, BigInt.asUintN(8 * width, n));
  }
  switch (soft) {
    case SoftReal:
    case SoftLReal: {
      let f: number;
      if (typeof v === "number") f = v;
      else if (typeof v === "bigint") f = Number(v);
      else throw typeErr(`${name} takes a number, got ${typeName(v)}`);
      if (soft === SoftReal) {
        if (Number.isFinite(f) && !Number.isFinite(Math.fround(f))) throw rangeErr(`${f} does not fit a REAL`);
        const out = new Uint8Array(4);
        new DataView(out.buffer).setFloat32(0, f);
        return out;
      }
      const out = new Uint8Array(8);
      new DataView(out.buffer).setFloat64(0, f);
      return out;
    }
    case SoftChar:
    case SoftWChar: {
      if (typeof v !== "string" || [...v].length !== 1) {
        throw typeErr(`${name} takes a one-character string, got ${typeof v === "string" ? show(v) : typeName(v)}`);
      }
      const r = v.codePointAt(0)!;
      if (soft === SoftChar) {
        if (r > 0xff) throw rangeErr(`${show(v)} cannot be stored in a CHAR`);
        return Uint8Array.of(r);
      }
      if (r > 0xffff || (r >= 0xd800 && r < 0xe000)) throw rangeErr(`${show(v)} cannot be stored in a WCHAR`);
      return Uint8Array.of(r >> 8, r & 0xff);
    }
    case SoftString:
    case SoftWString: {
      if (typeof v !== "string") throw typeErr(`${name} takes a string, got ${typeName(v)}`);
      const wide = soft === SoftWString;
      const limit = wide ? wstringMax : stringMax;
      if (stringLength === 0) {
        throw rangeErr(`a ${name} is written with its declared length, which is unknown (string length 0)`);
      }
      if (!Number.isInteger(stringLength) || stringLength < 1 || stringLength > limit) {
        throw rangeErr(`a ${name} is declared with 1 to ${limit} characters, got ${stringLength}`);
      }
      const chars: number[] = [];
      let length = 0;
      for (const ch of v) {
        const r = ch.codePointAt(0)!;
        if (!wide) {
          if (r > 0xff) throw rangeErr(`${show(v)} cannot be stored in a STRING`);
          chars.push(r);
          length++;
          continue;
        }
        if (r >= 0xd800 && r < 0xe000) throw rangeErr(`${show(v)} cannot be stored in a WSTRING`);
        for (let i = 0; i < ch.length; i++) {
          const u = ch.charCodeAt(i);
          chars.push(u >> 8, u & 0xff);
          length++;
        }
      }
      if (length > stringLength) {
        throw rangeErr(`${name}[${stringLength}] holds at most ${stringLength} characters, got ${length}`);
      }
      if (wide) {
        const out = new Uint8Array(4 + 2 * stringLength);
        out.set([stringLength >> 8, stringLength & 0xff, length >> 8, length & 0xff], 0);
        out.set(chars, 4);
        return out;
      }
      const out = new Uint8Array(2 + stringLength);
      out.set([stringLength, length], 0);
      out.set(chars, 2);
      return out;
    }
    case SoftDate: {
      const ns = toNanos(v);
      if (ns === undefined) throw typeErr(`DATE takes a DateTime or Date, got ${typeName(v)}`);
      if (ns % nsPerDay !== 0n) throw rangeErr(`DATE holds a date only, got ${new DateTime(ns)}`);
      const days = Number(floorDiv(ns, nsPerDay)) - epoch1990Days;
      if (days < 0 || days > dateMaxDays) {
        throw rangeErr(`DATE holds 1990-01-01 to 2168-12-31, got ${new DateTime(ns).toISOString().slice(0, 10)}`);
      }
      return Uint8Array.of(days >> 8, days & 0xff);
    }
    case SoftTime:
    case SoftLTime:
    case SoftS5Time: {
      let amount: bigint;
      if (v instanceof Duration) {
        if (soft === SoftLTime) amount = v.nanoseconds;
        else {
          if (v.nanoseconds % nsPerMs !== 0n) throw rangeErr(`${name} holds whole milliseconds, got ${v}`);
          amount = v.nanoseconds / nsPerMs;
        }
      } else {
        const n = asBigInt(v);
        if (n === undefined) throw typeErr(`${name} takes a Duration or an integer, got ${typeName(v)}`);
        amount = n;
      }
      if (amount < minInt64 || amount > maxInt64) throw rangeErr(`${amount} does not fit a ${name}`);
      if (soft === SoftTime) {
        if (amount < -(1n << 31n) || amount >= 1n << 31n) throw rangeErr(`${amount} does not fit a TIME`);
        return be(4, BigInt.asUintN(32, amount));
      }
      if (soft === SoftLTime) return be(8, BigInt.asUintN(64, amount));
      for (let i = 0; i < s5Bases.length; i++) {
        const base = s5Bases[i]!;
        if (amount >= 0n && amount % base === 0n && amount / base <= 999n) {
          const count = Number(amount / base);
          const word = (i << 12) | (Math.floor(count / 100) << 8) | toBCD(count % 100);
          return Uint8Array.of(word >> 8, word & 0xff);
        }
      }
      throw rangeErr(`S5TIME cannot hold ${amount} ms (0 to 9990 s, in steps of its time base)`);
    }
    case SoftTimeOfDay:
    case SoftLTOD: {
      const nanos = soft === SoftLTOD;
      let amount: bigint;
      if (v instanceof TimeOfDay || v instanceof Duration) {
        if (nanos) amount = v.nanoseconds;
        else {
          if (v.nanoseconds % nsPerMs !== 0n) throw rangeErr(`TIME_OF_DAY holds whole milliseconds, got ${v}`);
          amount = v.nanoseconds / nsPerMs;
        }
      } else {
        const n = asBigInt(v);
        if (n === undefined) throw typeErr(`${name} takes a TimeOfDay, Duration or integer, got ${typeName(v)}`);
        amount = n;
      }
      if (amount < 0n || amount >= (nanos ? nsPerDay : msPerDay)) {
        throw rangeErr(`${name} must be within one day, got ${amount}`);
      }
      return nanos ? be(8, amount) : be(4, amount);
    }
    case SoftLDT: {
      let amount = toNanos(v);
      if (amount === undefined) {
        amount = asBigInt(v);
        if (amount === undefined) throw typeErr(`LDT takes a DateTime, Date or an integer, got ${typeName(v)}`);
      }
      if (amount < 0n || amount > maxInt64) {
        throw rangeErr(`LDT holds 1970-01-01 to 2262-04-11 23:47:16.854775807, got ${show(v)}`);
      }
      return be(8, amount);
    }
    case SoftDateAndTime: {
      const ns = toNanos(v);
      if (ns === undefined) throw typeErr(`DATE_AND_TIME takes a DateTime or Date, got ${typeName(v)}`);
      const t = new DateTime(ns).fields();
      if (t.year < 1990 || t.year > 2089) throw rangeErr(`DATE_AND_TIME holds 1990 to 2089, got ${t.year}`);
      if (t.nanosecond % 1_000_000 !== 0) {
        throw rangeErr(`DATE_AND_TIME holds whole milliseconds, got ${new DateTime(ns)}`);
      }
      const ms = t.nanosecond / 1_000_000;
      return Uint8Array.of(
        toBCD(t.year % 100),
        toBCD(t.month),
        toBCD(t.day),
        toBCD(t.hour),
        toBCD(t.minute),
        toBCD(t.second),
        toBCD(Math.floor(ms / 10)),
        ((ms % 10) << 4) | (t.weekday + 1),
      );
    }
  }
  throw typeErr(`writing ${name} values is not supported`);
}

// Structs and arrays.

/** A member name, or an array index (one number per dimension). */
interface PathStep {
  member?: string;
  indices?: number[];
}

function stepKey(s: PathStep): string {
  return s.indices ? `[${s.indices.join(",")}]` : "." + s.member!;
}

const memberToken = /^(?:\.([^.[\]]+)|\[(-?\d+(?:,-?\d+)*)\])/;

/** Splits the part of name after prefix into member names and indices. */
function memberPath(prefix: string, name: string): PathStep[] {
  let rest = name.slice(prefix.length);
  const path: PathStep[] = [];
  while (rest !== "") {
    const m = memberToken.exec(rest);
    if (!m)
      throw new S7CommPlusError(`s7commplus: cannot split ${JSON.stringify(name)} below ${JSON.stringify(prefix)}`);
    if (m[1] !== undefined) path.push({ member: m[1] });
    else path.push({ indices: m[2]!.split(",").map((p) => Number.parseInt(p, 10)) });
    rest = rest.slice(m[0].length);
  }
  return path;
}

/** Whether name is a member or element below prefix. */
export function isMember(prefix: string, name: string): boolean {
  return name.length > prefix.length && name.startsWith(prefix) && ".[".includes(name[prefix.length]!);
}

/** A decoded leaf of a struct or array, by its full name. */
export interface LeafValue {
  name: string;
  value: TagValue;
}

class Node {
  steps: PathStep[] = [];
  children = new Map<string, TagValue | Node>();

  set(step: PathStep, v: TagValue | Node): void {
    const k = stepKey(step);
    if (!this.children.has(k)) this.steps.push(step);
    this.children.set(k, v);
  }
}

const dtlMembers = ["YEAR", "MONTH", "DAY", "WEEKDAY", "HOUR", "MINUTE", "SECOND", "NANOSECOND"];

function setMember(o: { [k: string]: TagValue }, k: string, v: TagValue): void {
  Object.defineProperty(o, k, { value: v, enumerable: true, writable: true, configurable: true });
}

function compareIndices(a: number[], b: number[]): number {
  for (let i = 0; i < a.length && i < b.length; i++) if (a[i] !== b[i]) return a[i]! - b[i]!;
  return a.length - b.length;
}

function finish(v: TagValue | Node): TagValue {
  if (!(v instanceof Node)) return v;
  if (v.steps.length > 0 && v.steps.every((s) => s.indices)) {
    type Element = { indices: number[]; value: TagValue };
    const nest = (es: Element[]): TagValue[] => {
      es = [...es].sort((a, b) => compareIndices(a.indices, b.indices));
      if (es.every((e) => e.indices.length === 1)) return es.map((e) => e.value);
      const groups = new Map<number, Element[]>();
      for (const e of es) {
        const g = groups.get(e.indices[0]!) ?? [];
        g.push({ indices: e.indices.slice(1), value: e.value });
        groups.set(e.indices[0]!, g);
      }
      return [...groups.keys()].sort((a, b) => a - b).map((f) => nest(groups.get(f)!));
    };
    return nest(v.steps.map((s) => ({ indices: s.indices!, value: finish(v.children.get(stepKey(s))!) })));
  }
  const members: { [k: string]: TagValue } = {};
  for (const s of v.steps) setMember(members, s.indices ? stepKey(s) : s.member!, finish(v.children.get(stepKey(s))!));
  const keys = Object.keys(members);
  if (keys.length === dtlMembers.length && dtlMembers.every((m) => keys.includes(m))) {
    const t = dtlTime(members);
    if (t) return t;
  }
  return members;
}

function dtlTime(m: { [k: string]: TagValue }): DateTime | undefined {
  const f: number[] = [];
  for (const name of ["YEAR", "MONTH", "DAY", "HOUR", "MINUTE", "SECOND", "NANOSECOND"]) {
    const x = m[name];
    let n: number;
    if (typeof x === "number" && Number.isInteger(x)) n = x;
    else if (typeof x === "bigint" && x >= minInt64 && x <= maxInt64) n = Number(x);
    else return undefined;
    f.push(n);
  }
  if (f[6]! < 0 || f[6]! >= 1e9 || f[0]! > 9999) return undefined;
  // Python's datetime keeps microseconds; the PLC's nanoseconds are kept here.
  return validDate(f[0]!, f[1]!, f[2]!, f[3]!, f[4]!, f[5]!, f[6]!);
}

/**
 * The struct (an object keyed by member name) or array (in index order, nested per
 * dimension) at prefix built from its decoded leaves, as s7commplus values.assemble
 * does. A struct whose members are exactly a DTL's becomes a DateTime in UTC (one with an
 * invalid date stays an object).
 */
export function assembleValue(prefix: string, leaves: LeafValue[]): TagValue {
  const root = new Node();
  for (const leaf of leaves) {
    const path = memberPath(prefix, leaf.name);
    if (path.length === 0) {
      throw new S7CommPlusError(`s7commplus: ${JSON.stringify(leaf.name)} is not inside ${JSON.stringify(prefix)}`);
    }
    let n = root;
    for (const step of path.slice(0, -1)) {
      let child = n.children.get(stepKey(step));
      if (child === undefined) {
        child = new Node();
        n.set(step, child);
      }
      if (!(child instanceof Node)) {
        throw new S7CommPlusError(`s7commplus: ${JSON.stringify(leaf.name)} nests below the leaf ${stepKey(step)}`);
      }
      n = child;
    }
    const last = path[path.length - 1]!;
    if (n.children.has(stepKey(last))) {
      throw new S7CommPlusError(`s7commplus: ${JSON.stringify(leaf.name)} names a leaf twice or below another leaf`);
    }
    n.set(last, leaf.value);
  }
  return finish(root);
}

/** A DTL's members for t (s7commplus values._dtl_members). */
function dtlMemberValues(ns: bigint): { [k: string]: TagValue } {
  if (ns < 0n || ns > maxInt64) {
    throw rangeErr(`DTL holds 1970-01-01 to 2262-04-11 23:47:16.854775807, got ${new DateTime(ns)}`);
  }
  const f = new DateTime(ns).fields();
  return {
    YEAR: f.year,
    MONTH: f.month,
    DAY: f.day,
    WEEKDAY: f.weekday + 1,
    HOUR: f.hour,
    MINUTE: f.minute,
    SECOND: f.second,
    NANOSECOND: f.nanosecond,
  };
}

function isPlainObject(v: unknown): v is { [k: string]: unknown } {
  if (typeof v !== "object" || v === null || Array.isArray(v)) return false;
  const proto = Object.getPrototypeOf(v) as unknown;
  return proto === Object.prototype || proto === null;
}

function renderPath(path: PathStep[]): string {
  return path.map(stepKey).join("");
}

/** Whether a key names one of the steps: a member name, an index as "[i,j]", or a one-dimensional index as "i". */
function hasChild(steps: PathStep[], key: string): boolean {
  return steps.some(
    (s) =>
      (!s.indices && s.member === key) ||
      (s.indices && stepKey(s) === key) ||
      (s.indices && s.indices.length === 1 && String(s.indices[0]) === key),
  );
}

function isDTLStep(steps: PathStep[]): boolean {
  return steps.length === dtlMembers.length && dtlMembers.every((m) => hasChild(steps, m));
}

function pickElement(list: unknown[], step: number[], known: PathStep[], where: string): unknown {
  let current: unknown = list;
  for (let dim = 0; dim < step.length; dim++) {
    const values = [
      ...new Set(
        known
          .filter(
            (k) =>
              k.indices && k.indices.length > dim && compareIndices(k.indices.slice(0, dim), step.slice(0, dim)) === 0,
          )
          .map((k) => k.indices![dim]!),
      ),
    ].sort((a, b) => a - b);
    if (!Array.isArray(current))
      throw typeErr(`${where} dimension ${dim + 1} must be an array, got ${typeName(current)}`);
    if (current.length !== values.length) {
      throw rangeErr(`${where} dimension ${dim + 1} has ${values.length} elements, got ${current.length}`);
    }
    current = current[values.indexOf(step[dim]!)];
  }
  return current;
}

/**
 * Maps v for the struct or array at prefix onto its leaf names, the inverse of
 * assembleValue: an object may give only some members (the others are not written) but
 * no unknown ones; an array must give every element (nested arrays for a
 * multi-dimensional one). A DateTime or Date is taken for a DTL, and only for a DTL.
 */
export function splitValue(prefix: string, v: unknown, leafNames: string[]): Map<string, unknown> {
  const paths = leafNames.map((name) => memberPath(prefix, name));
  const children = new Map<string, PathStep[]>();
  for (const path of paths) {
    path.forEach((step, depth) => {
      const here = renderPath(path.slice(0, depth));
      const known = children.get(here) ?? [];
      if (!known.some((k) => stepKey(k) === stepKey(step))) known.push(step);
      children.set(here, known);
    });
  }
  const checked = new Set<string>();
  const result = new Map<string, unknown>();
  leafNames.forEach((name, i) => {
    const path = paths[i]!;
    let current: unknown = v;
    let given = true;
    for (let depth = 0; depth < path.length; depth++) {
      const step = path[depth]!;
      const here = renderPath(path.slice(0, depth));
      const where = prefix + here;
      const ns = toNanos(current);
      if (ns !== undefined && isDTLStep(children.get(here) ?? [])) current = dtlMemberValues(ns);
      if (isPlainObject(current)) {
        if (!checked.has(here)) {
          for (const k of Object.keys(current)) {
            if (!hasChild(children.get(here) ?? [], k)) {
              throw rangeErr(`${where} has no member or element ${JSON.stringify(k)}`);
            }
          }
          checked.add(here);
        }
        const k = step.indices ? stepKey(step) : step.member!;
        let found = Object.prototype.hasOwnProperty.call(current, k);
        let child = found ? current[k] : undefined;
        if (!found && step.indices && step.indices.length === 1) {
          const alt = String(step.indices[0]);
          found = Object.prototype.hasOwnProperty.call(current, alt);
          child = found ? current[alt] : undefined;
        }
        if (!found) given = false;
        current = child;
      } else if (Array.isArray(current)) {
        if (!step.indices) throw typeErr(`${where} is a struct; give an object, got ${typeName(current)}`);
        current = pickElement(current, step.indices, children.get(here) ?? [], where);
      } else if (step.indices) {
        throw typeErr(`${where} is an array; give an array, got ${typeName(current)}`);
      } else {
        throw typeErr(`${where} is a struct; give an object, got ${typeName(current)}`);
      }
      if (!given) break;
    }
    if (given) result.set(name, current);
  });
  return result;
}
