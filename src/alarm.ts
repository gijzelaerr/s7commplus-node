import { Cursor } from "./cursor.js";
import { ReturnValueError, protocolError } from "./errors.js";
import { be64, readU16, readU32 } from "./bytes.js";
import * as P from "./protocol.js";
import {
  IDAlarmAllStatesInfo,
  IDAlarmCPUAlarmID,
  IDAlarmDomain,
  IDAlarmMessageType,
  IDAlarmSequenceCounter,
  decodeAlarmNotification,
  isAlarmObject,
  pythonInt,
  subscriptionIDOf,
} from "./notification.js";
import { type PyValue, pythonPercent } from "./pyformat.js";
import type { TextLists } from "./textlibrary.js";
import { type Item, ItemKind, decodeTrees, frameStruct, step } from "./tree.js";
import { Value, ValueKind } from "./value.js";

// Alarm object attributes and the alarm subscription's ids (s7commplus protocol.Ids).
export const IDNativeAlarmSubsystem = 8;
export const idAlarmUpdateRelevantDAI = 2667;
export const IDAlarmComing = 2673;
export const IDAlarmGoing = 2677;
export const IDAlarmTexts = 2715;
export const IDAlarmHMIInfo = 7813;

// Members of an alarm's Coming or Going struct.
const idAlarmStateTimestamp = 3475;
const idAlarmStateAssociatedValues = 3476;
const idAlarmStateAcknowledged = 3646;

/** An alarm's texts in one language. */
export interface AlarmTexts {
  languageID: number;
  infoText: string;
  alarmText: string;
  /** The additional texts 1 to 9. */
  additionalTexts: string[];
}

/** What an alarm tells a display, decoded from Alarm.hmiInfo by alarmHMIInfo. */
export interface AlarmHMIInfo {
  /** The layout: 256 up to the priority, 258 and more with every field. */
  syntaxID: number;
  version: number;
  /** The number TIA Portal gives the alarm. */
  clientAlarmID: number;
  priority: number;
  /**
   * The id of its class (see Client.alarmClasses), e.g. 34 for "No Acknowledgement". This and the fields below are
   * undefined when the PLC sends an older layout without them.
   */
  alarmClass: number | undefined;
  /** The kind of producer, e.g. 5 for a motion control alarm. */
  producer: number | undefined;
  /** Its acknowledgement group. */
  groupID: number | undefined;
  /** Of unknown meaning. */
  flags: number | undefined;
}

/** Decodes Alarm.hmiInfo; undefined when it is cut short or has an unknown layout. */
export function alarmHMIInfo(data: Uint8Array): AlarmHMIInfo | undefined {
  if (data.length < 9) return undefined;
  const syntaxID = readU16(data);
  const full = syntaxID >= 258;
  if (syntaxID < 256 || (full && data.length < 17)) return undefined;
  return {
    syntaxID,
    version: readU16(data, 2),
    clientAlarmID: readU32(data, 4),
    priority: data[8]!,
    alarmClass: full ? readU16(data, 12) : undefined,
    producer: full ? data[14] : undefined,
    groupID: full ? data[15] : undefined,
    flags: full ? data[16] : undefined,
  };
}

/** The state of a PLC alarm, as s7commplus's Alarm reads it from an alarm object. */
export interface Alarm {
  cpuAlarmID: bigint;
  allStatesInfo: bigint;
  domain: bigint;
  messageType: bigint;
  sequenceCounter: bigint;
  name: string;
  /** "coming", "going" or "unknown". */
  state: string;
  timestamp: bigint | undefined;
  acknowledgeTimestamp: bigint | undefined;
  hmiInfo: Uint8Array;
  associatedValues: Uint8Array[];
  /** Texts by language id, with the associated values filled in. */
  texts: Map<number, AlarmTexts>;
}

/** An alarm notification with its alarms decoded. */
export interface AlarmEvent {
  subscriptionID: number;
  creditTick: number;
  sequenceNumber: number;
  changeCounter: number;
  timestamp: bigint | undefined;
  alarms: Alarm[];
}

interface AlarmMember {
  key: number;
  value: Value | undefined;
}

/** A top-level attribute of an alarm object: a value, or a struct's direct members in order. */
interface AlarmAttribute {
  value: Value | undefined;
  members: AlarmMember[];
}

/** The value of the last member with key, as s7commplus's dictionary keeps it. */
function memberOf(a: AlarmAttribute, key: number): { value: Value | undefined } | undefined {
  for (let i = a.members.length - 1; i >= 0; i--) if (a.members[i]!.key === key) return { value: a.members[i]!.value };
  return undefined;
}

/** Splits decoded trees into their outermost objects. */
export function splitObjects(items: Item[]): Item[][] {
  const objects: Item[][] = [];
  let stack: number[] = [];
  let start = 0;
  for (let i = 0; i < items.length; i++) {
    if (stack.length === 0) start = i;
    const next = step(stack, items[i]!);
    if (next === undefined) return objects;
    stack = next;
    if (stack.length === 0) objects.push(items.slice(start, i + 1));
  }
  return objects;
}

/** An object's top-level attributes, the last of two with the same id kept, as s7commplus's dictionary does. */
function alarmAttributes(items: Item[]): Map<number, AlarmAttribute> {
  const out = new Map<number, AlarmAttribute>();
  let stack: number[] = [];
  let current = 0;
  for (const it of items) {
    if (stack.length === 1 && it.kind === ItemKind.Attribute) {
      out.set(it.id, { value: it.value, members: [] });
    } else if (stack.length === 1 && it.kind === ItemKind.AttributeStruct) {
      current = it.id;
      out.set(it.id, { value: undefined, members: [] });
    } else if (stack.length === 2 && stack[1] === frameStruct && it.kind === ItemKind.Member) {
      out.get(current)?.members.push({ key: it.id, value: it.value });
    } else if (stack.length === 2 && stack[1] === frameStruct && it.kind === ItemKind.MemberStruct) {
      out.get(current)?.members.push({ key: it.id, value: undefined }); // not a value s7commplus reads
    }
    const next = step(stack, it);
    if (next === undefined) break;
    stack = next;
  }
  return out;
}

function alarmInt(attrs: Map<number, AlarmAttribute>, id: number): bigint {
  const a = attrs.get(id);
  if (!a) return 0n;
  if (a.value === undefined) throw new Error(`alarm attribute ${id} is a struct`);
  const n = pythonInt(a.value);
  if (n === undefined) throw new Error(`alarm attribute ${id} is not an integer`);
  return n;
}

/** Decodes UTF-8 with U+FFFD for each invalid byte. */
export function pythonUTF8(b: Uint8Array): string {
  let out = "";
  let i = 0;
  while (i < b.length) {
    const c = b[i]!;
    let size = 0;
    let cp = 0;
    if (c < 0x80) {
      size = 1;
      cp = c;
    } else if (c >= 0xc2 && c <= 0xdf) {
      size = 2;
      cp = c & 0x1f;
    } else if (c >= 0xe0 && c <= 0xef) {
      size = 3;
      cp = c & 0x0f;
    } else if (c >= 0xf0 && c <= 0xf4) {
      size = 4;
      cp = c & 0x07;
    }
    let ok = size > 0 && i + size <= b.length;
    for (let k = 1; ok && k < size; k++) {
      const x = b[i + k]!;
      if ((x & 0xc0) !== 0x80) ok = false;
      else cp = (cp << 6) | (x & 0x3f);
    }
    if (ok && size === 3 && (cp < 0x800 || (cp >= 0xd800 && cp < 0xe000))) ok = false;
    if (ok && size === 4 && (cp < 0x10000 || cp > 0x10ffff)) ok = false;
    if (!ok) {
      out += "\ufffd";
      i++;
      continue;
    }
    out += String.fromCodePoint(cp);
    i += size;
  }
  return out;
}

/** Whether a value is a BLOB scalar; s7commplus ignores anything else where it expects one. */
const isBlob = (v: Value): boolean => v.kind === ValueKind.Scalar && v.datatype === P.TypeBlob;

/** The texts of one language as the alarm object carries them: text ids 1 to 11, as UTF-8 bytes. */
export interface AlarmTextsRaw {
  language: number;
  texts: Uint8Array[];
}

/** An alarm object as s7commplus _alarm_from_object reads it, before its texts are decoded (AlarmRecord). */
export interface AlarmRecord {
  cpuAlarmID: bigint;
  allStatesInfo: bigint;
  domain: bigint;
  messageType: bigint;
  sequenceCounter: bigint;
  /** Undefined when attribute 233 holds a value that is not a WString. */
  name: Uint8Array | undefined;
  state: string;
  timestamp: bigint | undefined;
  acknowledgeTimestamp: bigint | undefined;
  hmiInfo: Uint8Array;
  associated: Value[];
  texts: AlarmTextsRaw[];
}

/** Reads an alarm object; throws when one of the five integer fields is not an integer. */
export function alarmRecordOf(items: Item[]): AlarmRecord {
  const attrs = alarmAttributes(items);
  const r: AlarmRecord = {
    cpuAlarmID: alarmInt(attrs, IDAlarmCPUAlarmID),
    allStatesInfo: alarmInt(attrs, IDAlarmAllStatesInfo),
    domain: alarmInt(attrs, IDAlarmDomain),
    messageType: alarmInt(attrs, IDAlarmMessageType),
    sequenceCounter: alarmInt(attrs, IDAlarmSequenceCounter),
    name: new Uint8Array(0),
    state: "unknown",
    timestamp: undefined,
    acknowledgeTimestamp: undefined,
    hmiInfo: new Uint8Array(0),
    associated: [],
    texts: [],
  };
  const name = attrs.get(P.IDObjectVariableTypeName);
  if (name) {
    r.name = undefined;
    if (name.value && name.value.kind === ValueKind.Scalar && name.value.datatype === P.TypeWString)
      r.name = name.value.raw;
  }
  let stateID = IDAlarmComing;
  let state = "coming";
  if (!attrs.has(IDAlarmComing)) {
    stateID = IDAlarmGoing;
    state = "going";
  }
  const s = attrs.get(stateID);
  if (s && !(s.value && s.value.kind === ValueKind.Scalar && s.value.datatype === P.TypeNull)) {
    r.state = state;
    const memberInt = (key: number): bigint | undefined => {
      const m = memberOf(s, key);
      return m?.value ? pythonInt(m.value) : undefined;
    };
    if (s.value === undefined) {
      r.timestamp = memberInt(idAlarmStateTimestamp);
      r.acknowledgeTimestamp = memberInt(idAlarmStateAcknowledged);
      const m = memberOf(s, idAlarmStateAssociatedValues);
      if (m?.value && m.value.kind === ValueKind.BlobArray)
        for (const e of m.value.elements) if (isBlob(e)) r.associated.push(e);
    }
  }
  const h = attrs.get(IDAlarmHMIInfo);
  if (h?.value && isBlob(h.value)) r.hmiInfo = h.value.raw;
  r.texts = alarmTextsOf(attrs.get(IDAlarmTexts) ?? { value: new Value({ datatype: -1 }), members: [] });
  return r;
}

/**
 * Groups the BLOB entries of an alarm's texts attribute, a sparse array or a struct keyed by language << 16 |
 * text id, by language in the order the languages first appear (s7commplus _alarm_texts).
 */
function alarmTextsOf(a: AlarmAttribute): AlarmTextsRaw[] {
  interface Entry {
    key: number;
    data: Uint8Array;
    ok: boolean;
  }
  const entries: Entry[] = [];
  if (a.value && a.value.kind === ValueKind.Sparse) {
    for (const e of a.value.entries) entries.push({ key: e.key, data: e.value.raw, ok: isBlob(e.value) });
  } else if (a.value === undefined) {
    // A struct's dict has its struct id under key 0 first, which is no BLOB.
    entries.push({ key: 0, data: new Uint8Array(0), ok: false });
    for (const m of a.members) {
      const ok = m.value !== undefined && isBlob(m.value);
      entries.push({ key: m.key, data: ok ? m.value!.raw : new Uint8Array(0), ok });
    }
  }
  // A repeated key keeps its first position and takes its last value.
  const last = new Map<number, Entry>();
  for (const e of entries) last.set(e.key, e);
  const out: AlarmTextsRaw[] = [];
  const index = new Map<number, number>();
  for (const [k, e] of last) {
    if (!e.ok) continue;
    const language = k >>> 16;
    const id = k & 0xffff;
    let i = index.get(language);
    if (i === undefined) {
      i = out.length;
      index.set(language, i);
      out.push({ language, texts: Array.from({ length: 11 }, () => new Uint8Array(0)) });
    }
    if (id >= 1 && id <= 11) out[i]!.texts[id - 1] = e.data;
  }
  return out;
}

const int64Min = -(1n << 63n);
const int64Max = (1n << 63n) - 1n;
const uint64Max = (1n << 64n) - 1n;

function smallInt(n: bigint, id: number): bigint {
  if (n < int64Min || n > int64Max) throw new Error(`alarm attribute ${id} is out of range`);
  return n;
}

/** The language id of alarm texts that hold for every language. */
const invariantLanguage = 127;

/**
 * Adds the texts for every language, which only text lists translate, once for each project language without texts of
 * its own.
 */
function translateInvariant(all: AlarmTextsRaw[], languages: number[]): AlarmTextsRaw[] {
  const invariant = all.find((t) => t.language === invariantLanguage);
  if (!invariant) return all;
  const missing = new Set(languages.filter((l) => !all.some((t) => t.language === l)));
  return [...all, ...[...missing].map((language) => ({ language, texts: invariant.texts }))];
}

/**
 * Reads an alarm object as s7commplus _alarm_from_object does. languages filters the texts (undefined: all); lists fills
 * in the texts of text lists.
 */
export function decodeAlarm(items: Item[], languages?: number[], lists?: TextLists): Alarm {
  const r = alarmRecordOf(items);
  if (r.cpuAlarmID < 0n || r.cpuAlarmID > uint64Max) throw new Error("alarm id is out of range");
  const stamp = (n: bigint | undefined): bigint | undefined =>
    n === undefined || n < 0n || n > uint64Max ? undefined : n;
  const a: Alarm = {
    cpuAlarmID: r.cpuAlarmID,
    allStatesInfo: smallInt(r.allStatesInfo, IDAlarmAllStatesInfo),
    domain: smallInt(r.domain, IDAlarmDomain),
    messageType: smallInt(r.messageType, IDAlarmMessageType),
    sequenceCounter: smallInt(r.sequenceCounter, IDAlarmSequenceCounter),
    name: pythonUTF8(r.name ?? new Uint8Array(0)),
    state: r.state,
    timestamp: stamp(r.timestamp),
    acknowledgeTimestamp: stamp(r.acknowledgeTimestamp),
    hmiInfo: r.hmiInfo,
    associatedValues: r.associated.map((v) => v.raw),
    texts: new Map(),
  };
  for (const t of lists ? translateInvariant(r.texts, lists.languages) : r.texts) {
    if (languages !== undefined && !languages.includes(t.language)) continue;
    const text = (i: number): string => fillAlarmText(pythonUTF8(t.texts[i]!), r.associated, lists, t.language);
    a.texts.set(t.language, {
      languageID: t.language,
      infoText: text(0),
      alarmText: text(1),
      additionalTexts: Array.from({ length: 9 }, (_, i) => text(2 + i)),
    });
  }
  return a;
}

// Softdatatype root ids of associated values (s7commplus alarm._SOFTDATATYPE_*).
const sdBool = 0x02000001;
const sdByte = 0x02000002;
const sdChar = 0x02000003;
const sdWord = 0x02000004;
const sdInt = 0x02000005;
const sdDWord = 0x02000006;
const sdDInt = 0x02000007;
const sdReal = 0x02000008;
const sdString = 0x02000013;
const sdLReal = 0x02000030;
const sdUSInt = 0x02000034;
const sdUInt = 0x02000035;
const sdUDInt = 0x02000036;
const sdSInt = 0x02000037;
const sdWChar = 0x0200003d;
const sdWString = 0x0200003e;

/** Decodes an associated value by its softdatatype; undefined when it cannot. */
export function associatedValue(v: Value): PyValue | undefined {
  const root = v.blobRoot;
  const b = v.raw;
  const int = (n: number | bigint): PyValue => ({ int: BigInt(n) });
  if (root === sdString || root >>> 16 === 0x020a) {
    if (b.length < 2) return undefined;
    if (b.length < 2 + b[1]!) return { str: latin1(b.subarray(2)) };
    return { str: latin1(b.subarray(2, 2 + b[1]!)) };
  }
  if (root === sdWString || root >>> 16 === 0x020b) {
    if (b.length < 4) return undefined;
    const size = readU16(b, 2);
    return { str: utf16BE(b.subarray(4, Math.min(4 + 2 * size, b.length))) };
  }
  switch (root) {
    case sdBool:
      return b.length < 1 ? undefined : { bool: b[0] !== 0 };
    case sdByte:
    case sdUSInt:
      return b.length < 1 ? undefined : int(b[0]!);
    case sdChar:
      return { str: latin1(b.subarray(0, Math.min(1, b.length))) };
    case sdSInt:
      return b.length !== 1 ? undefined : int((b[0]! << 24) >> 24);
    case sdWord:
    case sdUInt:
      return b.length !== 2 ? undefined : int(readU16(b));
    case sdInt:
      return b.length !== 2 ? undefined : int((readU16(b) << 16) >> 16);
    case sdDWord:
    case sdUDInt:
      return b.length !== 4 ? undefined : int(readU32(b));
    case sdDInt:
      return b.length !== 4 ? undefined : int(readU32(b) | 0);
    case sdReal:
      return b.length !== 4 ? undefined : { float: Buffer.from(b).readFloatBE(0) };
    case sdLReal:
      return b.length !== 8 ? undefined : { float: Buffer.from(b).readDoubleBE(0) };
    case sdWChar:
      return { str: utf16BE(b.subarray(0, Math.min(2, b.length))) };
  }
  return undefined;
}

function latin1(b: Uint8Array): string {
  let s = "";
  for (const c of b) s += String.fromCharCode(c);
  return s;
}

/**
 * Decodes UTF-16BE as Python's errors="replace" does, closely enough for alarm texts: an odd trailing byte or
 * a lone surrogate becomes U+FFFD.
 */
function utf16BE(b: Uint8Array): string {
  let s = "";
  for (let i = 0; i < b.length; i += 2) {
    if (i + 1 >= b.length) {
      s += "\ufffd";
      break;
    }
    let u = readU16(b, i);
    if (u >= 0xd800 && u < 0xdc00 && i + 3 < b.length) {
      const lo = readU16(b, i + 2);
      if (lo >= 0xdc00 && lo < 0xe000) {
        s += String.fromCodePoint(0x10000 + ((u - 0xd800) << 10) + (lo - 0xdc00));
        i += 2;
        continue;
      }
    }
    if (u >= 0xd800 && u < 0xe000) u = 0xfffd;
    s += String.fromCharCode(u);
  }
  return s;
}

// What a token in an alarm text may be (s7commplus alarm.py).
const associatedValueToken = /@(\d{1,9})([BCDIORTWXY]?)(%[^@]+)@/g;
const textListConversion = /^%\d*t#(.+)$/s;
const textListNumber = /^(\d{1,9})([BCDIWXYK]?)$/;
const hexOrBinary = /^%(\d{0,3})([xXb])$/;
const anyConversion = /%[-+ #0]*\d*(?:\.\d*)?[hlL]?([a-zA-Z])/;
/** A width or precision of four digits or more: no alarm text has one, and it would make a string of that size. */
const hugeConversion = /%[^%a-zA-Z]*\d{4}/;

/** How deep texts of text lists may use other text lists, and how many texts one alarm text may look up. */
const maxTextListDepth = 8;
const maxTextListLookups = 1000;

/** The size of each element type a token can name, as in @5W%d@. */
const elementSizes: { [element: string]: number } = { B: 1, C: 1, Y: 1, W: 2, I: 2, D: 4, X: 4, R: 4, O: 8 };

const unsignedOf = (b: Uint8Array): bigint => b.reduce((n, x) => (n << 8n) | BigInt(x), 0n);

/** An associated value, or the bytes of an integer or of an element of the packed values. */
type TokenValue = PyValue | Uint8Array;

/**
 * Fills the tokens of one alarm text. An alarm of a Program_Alarm has one typed value per number, as in @1%d@. A system
 * diagnostics alarm has one block of bytes instead: untyped BLOBs, of which the second holds them, and @3W%d@ is its
 * third word.
 */
class AlarmFiller {
  private readonly packed: Uint8Array | undefined;
  private lookups = 0;

  constructor(
    private readonly values: Value[],
    private readonly lists: TextLists | undefined,
    private readonly language: number,
  ) {
    if (values.length > 1 && values.every((v) => v.blobRoot === 0)) this.packed = values[1]!.raw;
  }

  fill(text: string, depth: number): string {
    return text.replace(associatedValueToken, (token, n: string, element: string, conversion: string) => {
      const index = Number(n);
      const list = textListConversion.exec(conversion);
      if (list) return this.listed(index, element, list[1]!, depth) ?? token;
      const v = this.value(index, element);
      return (v === undefined ? undefined : this.show(v, index, element, conversion)) ?? token;
    });
  }

  private value(index: number, element: string): TokenValue | undefined {
    const size = elementSizes[element];
    if (this.packed) {
      if (size === undefined || index < 1 || index * size > this.packed.length) return undefined;
      return this.packed.subarray((index - 1) * size, index * size);
    }
    if (index >= this.values.length) return undefined;
    const v = associatedValue(this.values[index]!);
    if (size === undefined || v === undefined || !("int" in v || "bool" in v)) return v;
    return Uint8Array.from(be64("int" in v ? v.int : BigInt(v.bool))).subarray(8 - size);
  }

  /** A value as the unsigned number of its bytes; undefined for one that is no integer. */
  private unsigned(v: TokenValue | undefined, index: number): bigint | undefined {
    if (v === undefined) return undefined;
    if (v instanceof Uint8Array) return unsignedOf(v);
    if ("bool" in v) return BigInt(v.bool);
    return "int" in v ? BigInt.asUintN(8 * this.values[index]!.raw.length, v.int) : undefined;
  }

  private listed(index: number, element: string, name: string, depth: number): string | undefined {
    const value = this.unsigned(this.value(index, element), index);
    if (!this.lists || value === undefined || depth >= maxTextListDepth || this.lookups >= maxTextListLookups)
      return undefined;
    this.lookups++;
    let list: string | number = name;
    const m = textListNumber.exec(name);
    if (m) {
      list = Number(m[1]);
      if (m[2] !== "" && m[2] !== "K") {
        const number = this.unsigned(this.value(list, m[2]!), list);
        if (number === undefined) return undefined;
        list = Number(number);
      }
    }
    const text = this.lists.find(list, value, this.language);
    return text === undefined ? undefined : this.fill(text, depth + 1);
  }

  /** A value as the conversion of a token shows it. */
  private show(v: TokenValue, index: number, element: string, conversion: string): string | undefined {
    const kind = anyConversion.exec(conversion)?.[1];
    if (kind === undefined || hugeConversion.test(conversion)) return undefined;
    const n = this.unsigned(v, index);
    if (n !== undefined && "xXbuo".includes(kind)) {
      // Padded with zeros: system diagnostics texts show a MAC address as @35Y%2X@-@36Y%2X@.
      const m = hexOrBinary.exec(conversion);
      if (!m) return pythonPercent(conversion, { int: n });
      const digits = n.toString(m[2] === "b" ? 2 : 16).padStart(Number(m[1]), "0");
      return m[2] === "X" ? digits.toUpperCase() : digits;
    }
    if (!(v instanceof Uint8Array)) return pythonPercent(conversion, v);
    if ("eEfFgG".includes(kind)) {
      const b = Buffer.from(v);
      if (element === "O") return pythonPercent(conversion, { float: b.readDoubleBE(0) });
      return "RXD".includes(element) ? pythonPercent(conversion, { float: b.readFloatBE(0) }) : undefined;
    }
    if (kind === "s") {
      const shown = latin1(v).replace(/[\x00-\x1f\x7f-\xa0\xad]/g, " ");
      return pythonPercent(conversion, { str: shown.replace(/^ +| +$/g, "") });
    }
    return pythonPercent(conversion, { int: "di".includes(kind) ? BigInt.asIntN(8 * v.length, n!) : n! });
  }
}

/**
 * Replaces the tokens of a text by the associated values they name, and with lists those that name a text list by its
 * text, which may hold tokens itself: @1%t#280K@ uses list 280, @1W%t#7W@ the list whose number is in word 7 and
 * @1%t#Name@ a named one. A token that cannot be filled in stays as it is (s7commplus _interpolate_associated_values).
 */
export function fillAlarmText(text: string, values: Value[], lists: TextLists | undefined, language: number): string {
  return new AlarmFiller(values, lists, language).fill(text, 0);
}

/** Decodes an alarm notification message into its alarms, each as decodeAlarm does. */
export function decodeAlarmEvent(message: Uint8Array, languages?: number[], lists?: TextLists): AlarmEvent {
  const [n] = decodeAlarmNotification(message);
  const e: AlarmEvent = {
    subscriptionID: subscriptionIDOf(n),
    creditTick: n.head.creditTick,
    sequenceNumber: n.head.sequenceNumber,
    changeCounter: n.head.changeCounter,
    timestamp: n.head.timestamp,
    alarms: [],
  };
  for (const object of n.objects) if (isAlarmObject(object)) e.alarms.push(decodeAlarm(object, languages, lists));
  return e;
}

/**
 * Reads the alarms of an alarm-subsystem EXPLORE reply body, as s7commplus parse_alarm_explore_response does:
 * the ExploreId and any IntegrityId come before the objects (the s7commplus emulator starts the objects right
 * away).
 */
export function decodeAlarmExplore(body: Uint8Array, languages?: number[], lists?: TextLists): Alarm[] {
  const c = new Cursor(body);
  const rv = c.vu64();
  if (rv !== 0n) throw new ReturnValueError("alarm browse", rv);
  if (c.remaining() > 0 && c.data[c.offset] !== P.ElementStartOfObject) {
    c.u32();
    while (c.remaining() > 0 && c.data[c.offset] !== P.ElementStartOfObject) c.vu32();
  }
  const items = decodeTrees(c.rest());
  const alarms: Alarm[] = [];
  for (const object of splitObjects(items)) {
    if (!isAlarmObject(object)) continue;
    try {
      alarms.push(decodeAlarm(object, languages, lists));
    } catch (e) {
      throw protocolError(`alarm EXPLORE: ${(e as Error).message}`);
    }
  }
  return alarms;
}
