/**
 * Answers the cases of the s7commplus-lean conformance corpus (conformance/v1). It exists for the
 * s7commplus-decode-oracle command; the results are test output, not an API.
 */
import { AlarmRecord, alarmRecordOf, splitObjects } from "./alarm.js";
import {
  type BlockInterface,
  type InterfaceMember,
  parseBlockInterface,
  parseTagInterface,
  resolveIDPath,
} from "./blockinterface.js";
import { BlockProperties, type Text, blockDetails, decodeBlockProperties } from "./blockprops.js";
import { hexOf, readU16, readU32, readU64, strictText, utf8, validUtf8 } from "./bytes.js";
import {
  CommentCollector,
  IDFBClass,
  commentCandidates,
  lineCommentsOf,
  type CommentText,
  blockCommentsFor,
  areaCommentsFor,
} from "./comments.js";
import { Cursor } from "./cursor.js";
import { parseDeviceString } from "./devices.js";
import { ProtocolError, ReturnValueError, protocolError } from "./errors.js";
import { exploreItems, hasObject } from "./explore.js";
import { type ZlibDictionaries, findAndDecompressStrict, presetHeader, presetIdentities } from "./explorexml.js";
import { decodeIMRecord, cpuStateOf, variableReply, type Identification } from "./identification.js";
import { adler32, inflateRaw } from "./inflate.js";
import { decodeReadReply, serviceExecutedWithPartialError } from "./message.js";
import {
  decodeAlarmNotification,
  alarmText,
  decodeNotification,
  isAlarmObject,
  notificationText,
} from "./notification.js";
import { legacySystemOMSEcho, patchPlcsimServerSessionVersion } from "./plcsimecho.js";
import { collectProgramObjects } from "./program.js";
import { programOracles } from "./oracleprogram.js";
import { parseNetworkParameters, parseStationName } from "./network.js";
import * as P from "./protocol.js";
import { Session } from "./session.js";
import { sessionOMSVersion } from "./sessioninfo.js";
import { gcm24Encrypt, plcsimBlob, plcsimLegitimation } from "./sessionkey/plcsim.js";
import {
  LegitimationMode,
  decideLegitimationMode,
  decodeLegitimationChallenge,
  decodeProtectionLevel,
  legitimationModeName,
  sessionVersionString,
} from "./sessionversion.js";
import {
  PduStream,
  checkSystemEvent,
  classifyIncoming,
  incomingNotification,
  incomingReply,
  incomingStale,
  plainFragment,
} from "./stream.js";
import { ItemKind, decodeTrees, decodeTreesAt } from "./tree.js";
import { decodeVartypeList, decodeVarnameList } from "./typeinfo.js";
import { decodePValue } from "./value.js";
import { decodeInt32, decodeInt64, decodeUint32, decodeUint64 } from "./vlq.js";
import { type XmlNode, parseXML } from "./xmltree.js";
import { IDDBClass } from "./protocol.js";

/** The oracle's answer for a case the Lean oracle rejects. */
class Rejected extends Error {}

const reject = (): never => {
  throw new Rejected("rejected");
};

const hexText = (s: string): string => hexOf(utf8(s));

/** Text of UTF-8 bytes; rejects bytes that are not UTF-8. */
function text(b: Uint8Array): string {
  const t = strictText(b);
  if (t === undefined) return reject();
  return t;
}

const optUint = (v: bigint | number | undefined): string => (v === undefined ? "-" : v.toString());
const bit = (b: boolean): number => (b ? 1 : 0);

/**
 * Answers one case: kind names the decoder and data is its input. Returns the result and the number of bytes
 * consumed as s7commplus-lean's DecodeMain.lean prints them, or undefined where the Lean oracle answers `err`.
 */
export async function decodeOracle(kind: string, data: Uint8Array): Promise<[string, number] | undefined> {
  try {
    return await answer(kind, data);
  } catch {
    return undefined;
  }
}

async function answer(kind: string, data: Uint8Array): Promise<[string, number]> {
  const program = programOracles[kind];
  if (program) return [program(data), 0];
  switch (kind) {
    case "u32": {
      const [v, n] = decodeUint32(data);
      return [v.toString(), n];
    }
    case "u64": {
      const [v, n] = decodeUint64(data);
      return [v.toString(), n];
    }
    case "i32": {
      const [v, n] = decodeInt32(data);
      return [v.toString(), n];
    }
    case "i64": {
      const [v, n] = decodeInt64(data);
      return [v.toString(), n];
    }
    case "pvalue": {
      const [v, n] = decodePValue(data);
      return [hexOf(v.bytes()), n];
    }
    case "challenge":
      return [hexOf(decodeLegitimationChallenge(data)), 0];
    case "level":
      return [decodeProtectionLevel(data).toString(), 0];
    case "mode": {
      const t = sessionVersionString(data);
      return [legitimationModeName(t === undefined ? LegitimationMode.None : decideLegitimationMode(t)), 0];
    }
    case "vartypes": {
      const [list, n] = decodeVartypeList(data);
      const parts = list.map(
        (e) => `${e.lid()}:${e.symbolCRC()}:${e.softDatatype()}:${e.attributeFlags()}:${e.bitOffsetFlags()}`,
      );
      return [parts.join(";"), n];
    }
    case "varnames": {
      const [list, n] = decodeVarnameList(data);
      return [list.map(hexOf).join(","), n];
    }
    case "notification": {
      const [note, n] = decodeNotification(data);
      return [notificationText(note), n];
    }
    case "alarm": {
      const [alarm, n] = decodeAlarmNotification(data);
      if (n !== data.length) reject();
      const t = alarmText(alarm);
      if (t === undefined) reject();
      return [t!, n];
    }
    case "sessioninfo": {
      let oms = "-";
      const v = sessionOMSVersion(data);
      if (v) oms = `${v.system}/${v.project === undefined ? "-" : v.project}`;
      let device = "-";
      const t = sessionVersionString(data);
      const info = t === undefined ? undefined : parseDeviceString(t);
      if (info) {
        const name = info.name !== "" ? hexText(info.name) : "-";
        const family = info.family !== "" ? info.family : "-";
        device = `${hexText(info.orderNumber)}/${hexText(info.firmware)}/${name}/${family}`;
      }
      return [`${oms}|${device}`, 0];
    }
    case "varreply": {
      const v = variableReply(data, "oracle");
      return [`${v.datatype}/${hexOf(v.bytes())}`, 0];
    }
    case "clock": {
      const v = variableReply(data, "oracle");
      if (v.kind !== 0 || v.datatype !== P.TypeTimestamp || v.raw.length !== 8) reject();
      return [(readU64(v.raw, 0) / 1000n).toString(), 0];
    }
    case "im0":
    case "im1":
    case "im2":
    case "im3":
      return oracleIM(kind, data);
    case "readreply": {
      if (data.length < 1 || data[0] === 0) reject();
      const r = decodeReadReply(data.subarray(1));
      let results;
      try {
        results = r.results(data[0]!, "oracle");
      } catch (e) {
        if (e instanceof ReturnValueError && e.operation === "oracle") return ["refused", 0];
        throw e;
      }
      return [results.map((res) => (res.error ? "-" : "v" + hexOf(res.value.bytes()))).join(","), 0];
    }
    case "writereply": {
      if (data.length < 1 || data[0] === 0) reject();
      const count = data[0]!;
      const errs = writeReplyErrors(data.subarray(1), count);
      if (errs === "refused") return ["refused", 0];
      const parts: string[] = [];
      for (let i = 1; i <= count; i++) parts.push(errs.has(i) ? errs.get(i)!.toString() : "-");
      return [parts.join(","), 0];
    }
    case "cpustate": {
      const items = exploreItems(data, true, true);
      if (!hasObject(items, P.IDNativeTheCPUExecUnit)) reject();
      return [cpuStateOf(items), 0];
    }
    case "blockprops": {
      if (data.length < 4) reject();
      const items = exploreItems(data.subarray(4), true, true);
      return [blockPropsText(decodeBlockProperties(readU32(data, 0), items)), 0];
    }
    case "station": {
      const name = parseStationName(exploreItems(data, true, true));
      return [name === undefined ? "-" : hexText(name), 0];
    }
    case "network": {
      const p = parseNetworkParameters(exploreItems(data, true, true));
      const device = p.deviceName === undefined ? "-" : hexText(p.deviceName);
      return [`${p.address}/${p.subnetMask}/${p.router}/${device}`, 0];
    }
    case "createobj": {
      const s = new Session();
      s.applyCreateObjectReply(P.VersionV1, data);
      const fingerprint = s.fingerprint !== "" ? hexText(s.fingerprint) : "-";
      const challenge = s.challenge !== undefined ? hexOf(s.challenge) : "-";
      return [`${hexOf(s.serverSessionVersion)}/${fingerprint}/${challenge}/${optUint(s.role)}/${optUint(s.roles)}`, 0];
    }
    case "incoming":
      if (data.length < 2) reject();
      return [sortIncoming(readU16(data, 0), data.subarray(2)), 0];
    case "reassemble": {
      const [version, message] = await reassembleMessage(data);
      return [`${version}:${hexOf(message)}`, 0];
    }
    case "reflist": {
      const [counter, items, n] = decodeReferenceList(data);
      if (n !== data.length) reject();
      const parts = items.map((it) => `${it.reference}/${it.area}/${it.lids.join(".")}`);
      return [`${counter}|${parts.join(",")}`, n];
    }
    case "xml":
      return [xmlText(parseXML(text(data))), 0];
    case "identes":
      return [oracleIdentES(data), 0];
    case "programobjects": {
      const [, n] = decodeUint64(data);
      const [items, end] = decodeTreesAt(data.subarray(n));
      if (data.subarray(n + end).some((x) => x !== 0)) reject();
      for (const it of items) {
        if (it.kind === ItemKind.Relation || it.kind === ItemKind.Vartypes || it.kind === ItemKind.Varnames) reject();
      }
      const parts = collectProgramObjects(items).map(
        (o) =>
          `${o.relationID}:${o.classID}:${hexText(o.name)}:${optUint(o.language)}:${bit(o.knowhowProtected)}:` +
          `${bit(o.unlinked)}:${optUint(o.blockNumber)}`,
      );
      return [parts.length === 0 ? "none" : parts.join(";"), 0];
    }
    case "commentobjects": {
      const [, n] = decodeUint64(data);
      if (n < data.length && data[n] !== P.ElementStartOfObject && data.subarray(n).includes(P.ElementStartOfObject)) {
        reject();
      }
      const items = decodeTrees(data.subarray(n));
      const parts = commentCandidates(items).map((o) =>
        [o.rid.toString(), o.classID.toString(), hexText(o.name), bit(o.area).toString(), bit(o.root).toString()]
          .concat(o.documents.map(hexOf))
          .join(":"),
      );
      return [parts.length === 0 ? "none" : parts.join(";"), 0];
    }
    case "linecomments": {
      if (data.length < 1) reject();
      const k = data[0]!;
      if (1 + k > data.length) reject();
      const key = text(data.subarray(1, 1 + k));
      const root = parseXML(text(data.subarray(1 + k)));
      const m = lineCommentsOf([root], key);
      if (m.names.length === 0) return ["none", 0];
      return [m.names.map((name) => `${hexText(name)}=${textsText(m.byKey.get(name)!)}`).join(";"), 0];
    }
    case "interface": {
      if (data.length < 3) reject();
      const doc = text(data.subarray(3));
      return [interfaceText(parseBlockInterface(doc, readU16(data, 0), data[2]!)), 0];
    }
    case "tagxml":
      return [interfaceText(parseTagInterface([text(data)])), 0];
    case "idpath":
      return [oracleIDPath(data), 0];
    case "resolve":
      return [oracleResolve(data), 0];
    case "gcm24": {
      if (data.length < 32) reject();
      const { sealed, tag } = gcm24Encrypt(data.subarray(0, 16), data.subarray(16, 32), data.subarray(32));
      return [`${hexOf(sealed)}/${hexOf(tag)}`, 0];
    }
    case "plcsimecho": {
      const patched = patchPlcsimServerSessionVersion(data);
      return [patched.length === 0 ? "-" : hexOf(patched), 0];
    }
    case "legacyoms": {
      const echo = legacySystemOMSEcho(data);
      return [echo.length === 0 ? "-" : hexOf(echo), 0];
    }
    case "plcsimblob": {
      if (data.length !== 20 + 24 + 24 + 16 + 32 + 64) reject();
      const { blob, sessionKey } = plcsimBlob(
        data.subarray(116, 180),
        data.subarray(0, 20),
        data.subarray(20, 44),
        data.subarray(44, 68),
        data.subarray(68, 84),
        data.subarray(84, 116),
      );
      return [`${hexOf(blob)}/${hexOf(sessionKey)}`, 0];
    }
    case "plcsimlegit": {
      if (data.length < 20 + 24 + 16 + 32 + 64 || !validUtf8(data.subarray(156))) reject();
      const blob = plcsimLegitimation(
        data.subarray(92, 156),
        data.subarray(0, 20),
        data.subarray(20, 44),
        data.subarray(156),
        data.subarray(44, 60),
        data.subarray(60, 92),
      );
      return [hexOf(blob), 0];
    }
    case "alarmrecords": {
      const [items, end] = decodeTreesAt(data);
      const records: string[] = [];
      for (const object of splitObjects(items)) {
        if (!isAlarmObject(object)) continue;
        records.push(alarmRecordText(alarmRecordOf(object)));
      }
      return [records.join(";"), end];
    }
    case "presets": {
      const parts: string[] = [];
      for (let pos = 0; pos < data.length; pos++) {
        const id = presetHeader(data, pos);
        if (id === undefined) continue;
        const p = presetIdentities.get(id);
        if (p) parts.push(`${pos}:${p.kind.replaceAll(" ", "_")}:${p.version.toString(16).padStart(8, "0")}`);
      }
      return [parts.length === 0 ? "none" : parts.join(";"), 0];
    }
    case "inflate": {
      const [dict, stream] = splitDictionary(data);
      const r = inflateRaw(stream, dict);
      return [r.truncated ? "truncated" : hexOf(r.out), 0];
    }
    case "explorexml": {
      const [dict, reply] = splitDictionary(data);
      const dicts: ZlibDictionaries = new Map();
      if (dict.length > 0) dicts.set(adler32(dict), { kind: "", version: 0, data: dict });
      const t = findAndDecompressStrict(reply, dicts);
      return [t === undefined ? "none" : "t" + hexText(t), 0];
    }
    default:
      return reject();
  }
}

/** An element as (TAG,NAME=VALUE,...,TEXT,CHILD,...,TAIL), strings in hex. */
function xmlText(n: XmlNode): string {
  const opt = (s: string, ok: boolean): string => (ok ? "t" + hexText(s) : "-");
  let b = "(" + hexText(n.tag);
  for (const a of n.attrs) b += "," + hexText(a.name) + "=" + hexText(a.value);
  b += "," + opt(n.text, n.hasText);
  for (const c of n.children) b += "," + xmlText(c);
  return b + "," + opt(n.tail, n.hasTail) + ")";
}

function textsText(t: CommentText[]): string {
  return t.map((x) => `${hexText(x.language)}:${hexText(x.text)}`).join(",");
}

function memberText(m: InterfaceMember): string {
  const referenced = m.referencedType !== "" ? hexText(m.referencedType) : "-";
  let b =
    "(" +
    [
      hexText(m.name),
      hexText(m.dataType),
      m.lid.toString(),
      m.offset.toString(),
      m.rid.toString(),
      hexText(m.section),
      m.id.toString(),
      referenced,
    ].join(":");
  for (const f of m.fields) b += "," + memberText(f);
  return b + ")";
}

function interfaceText(i: BlockInterface): string {
  const source = i.source !== "" ? hexText(i.source) : "-";
  const kind = i.kind !== "" ? hexText(i.kind) : "-";
  return `[${i.members.map(memberText).join("")}];${source};${kind};${i.references.map(hexText).join(",")}`;
}

/** Splits a UInt16 length, a dictionary and the rest. */
function splitDictionary(data: Uint8Array): [Uint8Array, Uint8Array] {
  if (data.length < 2) reject();
  const n = readU16(data, 0);
  if (2 + n > data.length) reject();
  return [data.subarray(2, 2 + n), data.subarray(2 + n)];
}

const imHeader = 6;

function oracleIM(kind: string, data: Uint8Array): [string, number] {
  const spec: Record<string, [number, number[]]> = {
    im0: [0x20, [2, 20, 16, 2, 4, 10]],
    im1: [0x21, [32, 22]],
    im2: [0x22, [16]],
    im3: [0x23, [54]],
  };
  const [blockType, widths] = spec[kind]!;
  const size = imHeader + widths.reduce((a, b) => a + b, 0);
  if (data.length < size || readU16(data, 0) !== blockType) reject();
  if (kind === "im0") {
    const id: Identification = {};
    decodeIMRecord(id, 3753, data);
    const fw = `${String.fromCharCode(data[imHeader + 40]!)}${data[imHeader + 41]}.${data[imHeader + 42]}.${data[imHeader + 43]}`;
    return [
      `${hexOf(data.subarray(imHeader + 2, imHeader + 22))}/${hexOf(data.subarray(imHeader + 22, imHeader + 38))}/${id.hardwareRevision}/${fw}`,
      0,
    ];
  }
  const parts: string[] = [];
  let offset = imHeader;
  for (const w of widths) {
    parts.push(hexOf(data.subarray(offset, offset + w)));
    offset += w;
  }
  return [parts.join("/"), 0];
}

function blockPropsText(p: BlockProperties): string {
  const texts = (list: Text[]): string => list.map((t) => `${t.lcid}=${hexOf(t.text)}`).join(",");
  const or = (s: string): string => (s === "" ? "-" : s);
  let kind = p.dataBlockKind();
  if (kind === "" && p.blockType() === "DB") kind = "?";
  return [
    or(p.blockType()),
    p.name !== undefined ? hexOf(p.name) : "-",
    optUint(p.number),
    optUint(p.language),
    optUint(p.loadMemory),
    optUint(p.workMemory),
    optUint(p.codeModified),
    optUint(p.interfaceModified),
    optUint(p.dataModified),
    optUint(p.lastLoaded),
    texts(p.title),
    texts(p.comment),
    optUint(p.typeInfoRID),
    or(kind),
  ].join("/");
}

function oracleIdentES(data: Uint8Array): string {
  if (data.length < 9 || !validUtf8(data.subarray(9))) reject();
  const p = new BlockProperties(data[0]! & 1 ? IDDBClass : IDFBClass);
  p.hasIdentES = true;
  if (data[0]! & 2) p.typeInfoRID = readU32(data, 1);
  if (data[0]! & 4) p.number = BigInt(readU32(data, 5));
  let root: XmlNode | undefined;
  if (data.length > 9) {
    try {
      root = parseXML(text(data.subarray(9)));
    } catch {
      root = undefined;
    }
  }
  const d = blockDetails(p, root);
  const str = (s: string | undefined): string => (s === undefined ? "-" : hexText(s));
  return [
    str(d.author),
    str(d.family),
    str(d.userDefinedID),
    str(d.version),
    str(d.dataBlockType),
    d.dataBlockKind !== "" ? d.dataBlockKind : "-",
    str(d.typeName),
    d.typeNumber !== undefined ? d.typeNumber.toString() : "-",
  ].join("/");
}

/**
 * Reads a SetMultiVariables reply for count items as s7commplus-lean WriteReply.itemErrors does: "refused" for a
 * request refused as a whole.
 */
function writeReplyErrors(payload: Uint8Array, count: number): Map<number, bigint> | "refused" {
  const c = new Cursor(payload);
  const rv = c.vu64();
  const errs = new Map<number, bigint>();
  let outside = false;
  for (;;) {
    const item = c.vu32();
    if (item === 0) break;
    const code = c.vu64();
    if (errs.has(item) || item > count) outside = true;
    errs.set(item, code);
  }
  const perItem =
    rv === 0n ||
    (((rv >> 32n) & 0xffn) === 0n && (rv & 0xffffn) === BigInt(serviceExecutedWithPartialError) && errs.size > 0);
  if (!perItem) return "refused";
  if (outside) reject();
  return errs;
}

/** What a reply wait does with frame, the first fragment of a message, while it waits for reply `expected`. */
function sortIncoming(expected: number, frame: Uint8Array): string {
  if (frame.length >= 4 && frame[0] === P.ProtocolID && frame[1] === P.VersionSystemEvent) {
    const end = Math.min(4 + readU16(frame, 2), frame.length);
    checkSystemEvent(frame.subarray(4, end));
    return "skip";
  }
  if (frame.length < 4 || frame[0] !== P.ProtocolID) reject();
  const data = frame.subarray(4, Math.min(4 + readU16(frame, 2), frame.length));
  const message = plainFragment(frame[1]!, data);
  switch (classifyIncoming(message, expected)) {
    case incomingNotification:
      return "note:" + hexOf(message);
    case incomingStale:
      return "stale";
    case incomingReply:
      return "reply";
    default:
      return reject();
  }
}

/** Reads one whole message from data, which must hold nothing else. */
async function reassembleMessage(data: Uint8Array): Promise<[number, Uint8Array]> {
  let pending: Uint8Array | undefined = data;
  const s = new PduStream({
    receive: async () => {
      if (pending === undefined) throw protocolError("end of input");
      const d = pending;
      pending = undefined;
      return d;
    },
  });
  const [version, message] = await s.next(0, (_v, d) => d);
  if (version === P.VersionSystemEvent || s.buf.length !== 0) reject();
  return [version, message];
}

interface RefItem {
  reference: number;
  area: number;
  crc: number;
  subArea: number;
  lids: number[];
}

/**
 * Reads a subscription's reference list attribute value, a UDInt array of a list header and one record per item, as
 * the subscription request builder writes it.
 */
export function decodeReferenceList(data: Uint8Array): [number, RefItem[], number] {
  const c = new Cursor(data);
  const flags = c.u8();
  const datatype = c.u8();
  if (flags !== 0x20 || datatype !== P.TypeUDInt) reject();
  const count = c.vu32();
  const values: number[] = [];
  for (let i = 0; i < count; i++) values.push(c.vu32());
  if (values.length < 3 || (values[0]! & 0xffff) !== 0 || values[0]! >>> 24 !== 0x80 || values[1] !== 0) reject();
  const counter = (values[0]! >>> 16) & 0xff;
  let n = values[2]!;
  let rest = values.slice(3);
  const items: RefItem[] = [];
  for (; n > 0; n--) {
    if (rest.length < 6) reject();
    const header = rest[0]!;
    const ids = header & 0xffff;
    if (header >>> 16 !== 0x8004 || ids < 2 || rest[2] !== 0 || ids - 1 > rest.length - 6) reject();
    items.push({
      reference: rest[1]!,
      area: rest[3]!,
      crc: rest[4]!,
      subArea: rest[5]!,
      lids: rest.slice(6, 6 + ids - 1),
    });
    rest = rest.slice(6 + ids - 1);
  }
  if (rest.length !== 0) reject();
  return [counter, items, c.offset];
}

function oracleIDPath(data: Uint8Array): string {
  if (data.length < 1) reject();
  const n = data[0]!;
  if (1 + n + 2 > data.length) reject();
  const path = text(data.subarray(1, 1 + n));
  const m = readU16(data, 1 + n);
  const start = 3 + n;
  if (start + m > data.length) reject();
  const mainText = text(data.subarray(start, start + m));
  const restText = text(data.subarray(start + m));
  const main = parseBlockInterface(mainText, 250_000, 64);
  const types = new Map<string, InterfaceMember[]>();
  if (data.length > start + m) {
    const t = parseBlockInterface(restText, 250_000, 64);
    for (const r of main.references) types.set(r, t.members);
  }
  const name = resolveIDPath(main.members, path, types);
  return name === undefined ? "none" : hexText(name);
}

const areaRIDs = [80, 81, 82, 84, 83];

/** Feeds CommentCollector the blocks and process areas of the input and resolves their comments. */
function oracleResolve(data: Uint8Array): string {
  if (data.length < 6) reject();
  const maxComments = readU32(data, 0);
  const maxDepth = data[4]!;
  const count = data[5]!;
  let pos = 6;
  const str16 = (): string => {
    if (pos + 2 > data.length) reject();
    const n = readU16(data, pos);
    if (pos + 2 + n > data.length) reject();
    const t = text(data.subarray(pos + 2, pos + 2 + n));
    pos += 2 + n;
    return t;
  };
  const cc = new CommentCollector(new Map());
  const streamsOf = (kinds: [string, string], texts: [string, string]) =>
    texts.flatMap((t, i) => (t !== "" ? [{ kind: kinds[i]!, version: 0, text: t }] : []));
  for (let k = 0; k < count; k++) {
    if (pos >= data.length) reject();
    const kind = data[pos++]!;
    if (kind <= 1) {
      const docs = [str16(), str16(), str16()];
      const name = docs[0]!;
      if (name === "") continue;
      if (kind === 0) cc.addRoot(name);
      if (docs[1] === "" && docs[2] === "") continue;
      try {
        cc.setBlock(name, blockCommentsFor(streamsOf(["IntfDesc", "LineComm"], [docs[1]!, docs[2]!])));
      } catch {
        // a corrupt document is skipped
      }
    } else if (kind === 2) {
      if (pos >= data.length) reject();
      const index = data[pos++]!;
      const tags = str16();
      const lines = str16();
      if (index >= areaRIDs.length) reject();
      if (tags === "" && lines === "") continue;
      try {
        cc.setArea(areaRIDs[index]!, areaCommentsFor(streamsOf(["IntfDescTag", "TagLineComm"], [tags, lines])));
      } catch {
        // a corrupt document is skipped
      }
    } else {
      reject();
    }
  }
  if (pos >= data.length) reject();
  const queryCount = data[pos++]!;
  const queries: [string, string][] = [];
  for (let k = 0; k < queryCount; k++) queries.push([str16(), str16()]);
  const comments = cc.resolve(maxComments, maxDepth);
  const entries = comments.names().map((name) => `${hexText(name)}=${textsText(comments.texts(name))}`);
  const languages = comments.languagesPresent.map(hexText);
  const answers = queries.map(([name, language]) => {
    const t = comments.find(name, language);
    return `${t === undefined ? "-" : hexText(t)}/${textsText(comments.languages(name))}`;
  });
  return `${entries.join(";")}|${languages.join(",")}|${answers.join(",")}`;
}

function alarmRecordText(r: AlarmRecord): string {
  const opt = (n: bigint | undefined): string => (n === undefined ? "-" : n.toString());
  const texts = r.texts.map((t) => `${t.language}=${t.texts.map(hexOf).join("/")}`);
  return [
    r.cpuAlarmID.toString(),
    r.allStatesInfo.toString(),
    r.domain.toString(),
    r.messageType.toString(),
    r.sequenceCounter.toString(),
    r.name !== undefined ? hexOf(r.name) : "?",
    r.state,
    opt(r.timestamp),
    opt(r.acknowledgeTimestamp),
    hexOf(r.hmiInfo),
    r.associated.map((v) => hexOf(v.raw)).join(","),
    texts.join(","),
  ].join("|");
}

/** Parses a hex line the way Go's hex.DecodeString does: even length, hex digits only. */
export function strictHex(s: string): Uint8Array | undefined {
  if (s.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(s)) return undefined;
  return new Uint8Array(Buffer.from(s, "hex"));
}

/** Answers one line of the oracle protocol: `KIND HEX` -> `ok RESULT CONSUMED` or `err`. */
export async function answerLine(line: string): Promise<string> {
  line = line.replace(/[\r ]+$/, "");
  const cut = line.indexOf(" ");
  const kind = cut < 0 ? line : line.slice(0, cut);
  const hexed = cut < 0 ? "" : line.slice(cut + 1);
  if (hexed.includes(" ")) return "err";
  const data = strictHex(hexed);
  if (!data) return "err";
  const r = await decodeOracle(kind, data);
  return r === undefined ? "err" : `ok ${r[0]} ${r[1]}`;
}

void ProtocolError;
