import { Cursor } from "./cursor.js";
import { ReturnValueError } from "./errors.js";
import { strictText } from "./bytes.js";
import * as P from "./protocol.js";
import { decodeBytes } from "./value.js";

/** The password exchange a PLC's firmware expects. */
export enum LegitimationMode {
  /** The firmware does not support legitimation. */
  None,
  /** SHA-1 of the password XORed with the challenge. */
  Legacy,
  /** The AES-encrypted exchange keyed from the TLS session. */
  New,
}

export function legitimationModeName(m: LegitimationMode): string {
  switch (m) {
    case LegitimationMode.Legacy:
      return "legacy";
    case LegitimationMode.New:
      return "new";
  }
  return "none";
}

/**
 * The device string of a ServerSessionVersion, such as "1;6ES7 512-1CK01-0AB0;V2.9": the first place where the
 * PAOM string element (319, VLQ 82 3f) is followed by a WString that is valid UTF-8, as s7commplus
 * extract_session_version_string and s7commplus-lean sessionVersionString find it.
 */
export function sessionVersionString(raw: Uint8Array): string | undefined {
  for (let index = 0; index + 2 <= raw.length; index++) {
    if (raw[index] !== 0x82 || raw[index + 1] !== 0x3f) continue;
    const c = new Cursor(raw, index + 2);
    try {
      c.u8();
      if (c.u8() !== P.TypeWString) continue;
      const length = c.vu32();
      if (length > c.remaining()) continue;
      const text = strictText(c.bytes(length));
      if (text !== undefined) return text;
    } catch {
      continue;
    }
  }
  return undefined;
}

const isASCIISpace = (r: string): boolean =>
  r === " " || r === "\t" || r === "\n" || r === "\r" || r === "\x0b" || r === "\x0c" || (r >= "\x1c" && r <= "\x1f");

const isASCIIDigit = (r: string | undefined): boolean => r !== undefined && r.length === 1 && r >= "0" && r <= "9";

const isASCIILetter = (r: string | undefined): boolean =>
  r !== undefined && r.length === 1 && ((r >= "A" && r <= "Z") || (r >= "a" && r <= "z"));

/**
 * The series digit of the last model number in an order number: the first of three digits after a 1 or 7 and
 * optional whitespace.
 */
function modelSeries(field: string[]): string | undefined {
  let found: string | undefined;
  for (let i = 0; i < field.length; i++) {
    if (field[i] !== "1" && field[i] !== "7") continue;
    let j = i + 1;
    while (j < field.length && isASCIISpace(field[j]!)) j++;
    if (field.length - j >= 3 && isASCIIDigit(field[j]) && isASCIIDigit(field[j + 1]) && isASCIIDigit(field[j + 2])) {
      found = field[j];
    }
  }
  return found;
}

function digits(rs: string[]): number {
  let v = 0;
  for (const r of rs) v = v * 10 + (r.charCodeAt(0) - 48);
  return v;
}

function firmwareNumber(field: string[]): number | undefined {
  if (field.length === 0 || !"VvSs".includes(field[0]!) || field[0]!.length !== 1) return undefined;
  const rest = field.slice(1);
  let major = 0;
  while (major < rest.length && isASCIIDigit(rest[major])) major++;
  if (major < 1 || major > 2 || major >= rest.length || rest[major] !== ".") return undefined;
  const minor = rest.slice(major + 1);
  if (minor.length < 1 || minor.length > 4) return undefined;
  if (!minor.every(isASCIIDigit)) return undefined;
  return digits(rest.slice(0, major)) * 100 + digits(minor);
}

function parsePaom(text: string): [string, number] | undefined {
  if (text.includes("\n")) return undefined;
  const fields = text.split(";");
  if (fields.length < 3) return undefined;
  const series = orderNumberSeries([...fields[1]!]);
  if (series === undefined) return undefined;
  const firmware = firmwareNumber([...fields[fields.length - 1]!]);
  if (firmware === undefined) return undefined;
  return [series, firmware];
}

/** Removes the upper-case ASCII prefix from field, matched in any case. */
function dropPrefixAnyCase(field: string[], prefix: string): string[] | undefined {
  if (field.length < prefix.length) return undefined;
  for (let i = 0; i < prefix.length; i++) {
    let c = field[i]!;
    if (c.length === 1 && c >= "a" && c <= "z") c = c.toUpperCase();
    if (c !== prefix[i]) return undefined;
  }
  return field.slice(prefix.length);
}

function trimSpaces(field: string[]): string[] {
  let i = 0;
  while (i < field.length && isASCIISpace(field[i]!)) i++;
  return field.slice(i);
}

/**
 * The series digit of an order number as s7commplus _parse_paom_string picks it: 5 for a SINUMERIK ONE (6FC5
 * 5xx, 6FC5 317), the 2 or 5 after 6AG2 for a SIPLUS RAIL number, else modelSeries.
 */
function orderNumberSeries(field: string[]): string | undefined {
  let rest = dropPrefixAnyCase(field, "6FC5");
  if (rest) {
    rest = trimSpaces(rest);
    if (
      rest.length >= 3 &&
      ((rest[0] === "5" && isASCIIDigit(rest[1]) && isASCIIDigit(rest[2])) ||
        (rest[0] === "3" && rest[1] === "1" && rest[2] === "7"))
    ) {
      return "5";
    }
  }
  rest = dropPrefixAnyCase(trimSpaces(field), "6AG2");
  if (rest) {
    rest = trimSpaces(rest);
    if (rest.length >= 3 && (rest[0] === "2" || rest[0] === "5") && isASCIIDigit(rest[1]) && isASCIIDigit(rest[2])) {
      return rest[0];
    }
  }
  return modelSeries(field);
}

/**
 * Whether an order number is an S7-1200 G2's, as s7commplus _S7_1200_G2_ORDER_NUMBER matches it: an S7-1200
 * number (21x) whose second group has a 5 in its fourth place.
 */
function isS71200G2(input: string[]): boolean {
  const field = trimSpaces(input);
  if (field.length === 0 || field[0] !== "6") return false;
  let rest = dropPrefixAnyCase(field.slice(1), "ES7");
  if (!rest) {
    rest = dropPrefixAnyCase(field.slice(1), "AG");
    if (!rest || rest.length === 0 || !isASCIIDigit(rest[0])) return false;
    rest = rest.slice(1);
  }
  const p = trimSpaces(rest);
  return (
    p.length >= 10 &&
    p[0] === "2" &&
    p[1] === "1" &&
    isASCIIDigit(p[2]) &&
    p[3] === "-" &&
    isASCIIDigit(p[4]) &&
    isASCIILetter(p[5]) &&
    isASCIILetter(p[6]) &&
    p[7] === "5" &&
    isASCIIDigit(p[8]) &&
    p[9] === "-"
  );
}

/**
 * The exchange the firmware of a device string expects, as s7commplus decide_legitimation_mode and
 * s7commplus-lean decideLegitimationMode decide.
 */
export function decideLegitimationMode(text: string): LegitimationMode {
  const paom = parsePaom(text);
  if (!paom) return LegitimationMode.None;
  const [series, firmware] = paom;
  if (series === "5") {
    if (firmware < 209) return LegitimationMode.None;
    return firmware < 301 ? LegitimationMode.Legacy : LegitimationMode.New;
  }
  if (series === "2" && isS71200G2([...text.split(";")[1]!])) return LegitimationMode.New;
  if (series === "2") {
    if (firmware < 403) return LegitimationMode.None;
    return firmware < 407 ? LegitimationMode.Legacy : LegitimationMode.New;
  }
  if (series === "6") return firmware < 2109 ? LegitimationMode.None : LegitimationMode.Legacy;
  return LegitimationMode.None;
}

/**
 * Moves to where a value starts after a GetVarSubstreamed return value, as s7commplus _response_pvalue_offset
 * finds it: at the cursor when its flags and datatype match header, else after a zero marker.
 */
function valueStart(c: Cursor, header: (flags: number, datatype: number) => boolean): void {
  if (c.remaining() < 2) return;
  const flags = c.data[c.offset]!;
  const datatype = c.data[c.offset + 1]!;
  if (!header(flags, datatype) && flags === 0) c.offset++;
}

/**
 * The challenge of a GetVarSubstreamed reply: the return value, an optional zero marker, then a BLOB or a
 * USINT array.
 */
export function decodeLegitimationChallenge(payload: Uint8Array): Uint8Array {
  const c = new Cursor(payload);
  const rv = c.vu64();
  if (rv !== 0n) throw new ReturnValueError("GetVarSubstreamed", rv);
  valueStart(c, (flags, datatype) => datatype === P.TypeBlob || (datatype === P.TypeUSInt && (flags & 0x10) !== 0));
  const flags = c.u8();
  const datatype = c.u8();
  if (datatype === P.TypeBlob) c.vu32();
  else if (!(datatype === P.TypeUSInt && (flags & 0x10) !== 0)) throw c.fail("unexpected challenge value");
  return decodeBytes(c);
}

/**
 * The effective protection level of a GetVarSubstreamed reply: the return value, an optional zero marker, then
 * a scalar UDInt. Lower is more privileged: 0 no protection, 1 full access, 2 read access, 3 HMI access, 4 no
 * access.
 */
export function decodeProtectionLevel(payload: Uint8Array): number {
  const c = new Cursor(payload);
  const rv = c.vu64();
  if (rv !== 0n) throw new ReturnValueError("GetVarSubstreamed for the protection level", rv);
  const header = (flags: number, datatype: number): boolean => datatype === P.TypeUDInt && (flags & 0x10) === 0;
  valueStart(c, header);
  const flags = c.u8();
  const datatype = c.u8();
  if (!header(flags, datatype)) throw c.fail("expected a scalar UDInt");
  return c.vu32();
}
