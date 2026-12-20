import { Cursor } from "./cursor.js";
import { ReturnValueError, protocolError } from "./errors.js";
import { readU16, readU32 } from "./bytes.js";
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

/** Reads an alarm object as s7commplus _alarm_from_object does. languages filters the texts (undefined: all). */
export function decodeAlarm(items: Item[], languages?: number[]): Alarm {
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
  for (const t of r.texts) {
    if (languages !== undefined && !languages.includes(t.language)) continue;
    const text = (i: number): string => interpolateAssociatedValues(pythonUTF8(t.texts[i]!), r.associated);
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

/**
 * Fills in @N%fmt@ tokens with the alarm's associated values, as s7commplus does; a token it cannot fill stays
 * as it is.
 */
export function interpolateAssociatedValues(text: string, values: Value[]): string {
  return text.replace(/@(\d+)(%[^@]+)@/g, (token, n: string, format: string) => {
    const index = Number(n);
    if (!Number.isSafeInteger(index) || index >= values.length) return token;
    const v = associatedValue(values[index]!);
    if (v === undefined) return token;
    return pythonPercent(format, v) ?? token;
  });
}

/** Decodes an alarm notification message into its alarms; languages filters the alarm texts (undefined: all). */
export function decodeAlarmEvent(message: Uint8Array, languages?: number[]): AlarmEvent {
  const [n] = decodeAlarmNotification(message);
  const e: AlarmEvent = {
    subscriptionID: subscriptionIDOf(n),
    creditTick: n.head.creditTick,
    sequenceNumber: n.head.sequenceNumber,
    changeCounter: n.head.changeCounter,
    timestamp: n.head.timestamp,
    alarms: [],
  };
  for (const object of n.objects) if (isAlarmObject(object)) e.alarms.push(decodeAlarm(object, languages));
  return e;
}

/**
 * Reads the alarms of an alarm-subsystem EXPLORE reply body, as s7commplus parse_alarm_explore_response does:
 * the ExploreId and any IntegrityId come before the objects (the s7commplus emulator starts the objects right
 * away).
 */
export function decodeAlarmExplore(body: Uint8Array, languages?: number[]): Alarm[] {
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
      alarms.push(decodeAlarm(object, languages));
    } catch (e) {
      throw protocolError(`alarm EXPLORE: ${(e as Error).message}`);
    }
  }
  return alarms;
}
