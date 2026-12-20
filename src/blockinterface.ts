import { compareUtf8 } from "./bytes.js";
import { goTrimSpace } from "./devices.js";
import { type XmlNode, parseXML } from "./xmltree.js";

// The kinds of the preset dictionaries the interface and comment documents use.
export const kindDebugInfoIntfDesc = "DebugInfo IntfDesc";
export const kindIntfDesc = "IntfDesc";
export const kindLineComments = "LineComm";
export const kindTagComments = "TagLineComm";
export const kindTagInterface = "IntfDescTag";

/**
 * The interface kinds, most preferred first: DebugInfo IntfDesc carries the optimized (symbolic-access) interface,
 * IntfDesc the standard one.
 */
export const interfaceKinds = [kindDebugInfoIntfDesc, kindIntfDesc];

/** A quoted UDT or FB name a member type is, bare or as an array's element type. */
const typeBlockPattern = /^(?:Array\[.*\] of )?"([^"]+)"$/;
/** The bounds of an array type, up to its element type. */
const arrayPrefixPattern = /^Array\[[^\]]*\] of /;
/** One segment of a LineComm path: a member id and, for an element, its indexes. */
const idPathSegmentPattern = /^(\d{1,10})(\[-?\d{1,10}(?:,-?\d{1,10})*\])?$/;

/** A block's interface or comment document that is not well-formed XML. */
export class BlockInterfaceError extends Error {}

const minInt64 = -(1n << 63n);
const maxInt64 = (1n << 63n) - 1n;

/** A variable of a block interface (s7commplus block_interface.Member). */
export class InterfaceMember {
  name = "";
  /** The readable type: a SoftDataType name or the type the XML gives. */
  dataType = "";
  lid = 0n;
  /** The standard (non-optimized) byte offset. */
  offset = 0n;
  rid = 0n;
  /** Input, Output, InOut, Static, Temp, Constant or Return for a code block, "" in a DB or UDT. */
  section = "";
  fields: InterfaceMember[] = [];
  /** The interface id, unique among siblings; 0 when the XML has none. */
  id = 0n;
  /** The type a SubPartIndex references without embedding it. */
  referencedType = "";

  /** The type of the member, or of each element of an array member, without bounds or quotes. */
  elementType(): string {
    let t = this.dataType;
    const m = arrayPrefixPattern.exec(t);
    if (m) t = t.slice(m[0].length);
    return t.replace(/^"+|"+$/g, "");
  }

  /** The UDT, FB or library type the member (or each element) is declared with. */
  typedBlock(): string | undefined {
    if (this.referencedType !== "") return this.referencedType;
    return typeBlockPattern.exec(this.dataType)?.[1];
  }
}

/** A parsed BlockInterface document (s7commplus BlockInterface). */
export interface BlockInterface {
  members: InterfaceMember[];
  /**
   * The block whose interface a DB copies: the FB of an instance DB or the UDT of a DB declared of a UDT; "" for
   * a block's own interface.
   */
  source: string;
  /** The other types the interface names, sorted. */
  references: string[];
  /** The kind of source's part: BlockSource or DataTypeSource. */
  kind: string;
}

/** Parses a decompressed BlockInterface document, expanding at most maxMembers members and maxDepth levels. */
export function parseBlockInterface(text: string, maxMembers: number, maxDepth: number): BlockInterface {
  let root: XmlNode;
  try {
    root = parseXML(text);
  } catch (e) {
    throw new BlockInterfaceError(
      `malformed block document: block interface XML is not well-formed: ${(e as Error).message}`,
    );
  }
  const refs = new Set<string>();
  for (const part of root.iter("Part")) refs.add(part.getDefault("Block", ""));
  for (const ext of root.iter("ExternalType")) refs.add(ext.getDefault("Name", ""));
  for (const m of root.iter("Member")) {
    const sub = typeBlockPattern.exec(m.getDefault("Type", ""));
    if (sub) refs.add(sub[1]!);
  }
  let primary = root.find("Part");
  if (primary) refs.delete(primary.getDefault("Block", ""));
  refs.delete("");
  let source = "";
  let kind = "";
  if (primary && primary.getDefault("Kind", "") === "Values") {
    // A DB declared of another type embeds it below its Values part; a part of another kind (a system type's
    // reference) is not a source.
    primary = primary.find("SubParts/Part");
    if (primary) {
      source = primary.getDefault("Block", "");
      if (source !== "") {
        const partKind = primary.getDefault("Kind", "");
        if (partKind === "BlockSource" || partKind === "DataTypeSource") {
          kind = partKind;
          refs.delete(source);
        } else {
          source = "";
        }
      }
    }
  }
  const bi: BlockInterface = { members: [], source, kind, references: [] };
  if (primary) bi.members = parseSourcePart(primary, "", new Set(), { maxMembers, maxDepth, used: 0 });
  bi.references = [...refs].sort(compareUtf8);
  return bi;
}

/** Reads the IntfDescTag documents of a process area: each tag is a member whose id is its LID. */
export function parseTagInterface(texts: string[]): BlockInterface {
  const tags: InterfaceMember[] = [];
  const refs = new Set<string>();
  for (const text of texts) {
    let root: XmlNode;
    try {
      root = parseXML(text);
    } catch (e) {
      throw new BlockInterfaceError(
        `malformed block document: tag interface XML is not well-formed: ${(e as Error).message}`,
      );
    }
    for (const ident of root.iter("Ident")) {
      const name = ident.getDefault("Name", "");
      const lid = ident.getDefault("LID", "");
      if (name === "" || !isDecimal(lid)) continue;
      const n = pyIntSaturating(lid);
      const tag = new InterfaceMember();
      tag.name = name;
      tag.lid = n;
      tag.id = n;
      const udt = ident.find("UserDataType");
      if (udt && udt.text !== "") {
        tag.dataType = '"' + udt.text + '"';
        refs.add(tag.elementType());
      }
      tags.push(tag);
    }
  }
  return { members: tags, source: "", kind: "", references: [...refs].sort(compareUtf8) };
}

const isDecimal = (s: string): boolean => /^[0-9]+$/.test(s);

/** A decimal number known to be digits; one too large for an int64 becomes MinInt64, which matches no id. */
function pyIntSaturating(s: string): bigint {
  const n = BigInt(s);
  return n > maxInt64 ? minInt64 : n;
}

/** A number as Python's int() reads it (surrounding whitespace, a sign); out of int64 range becomes MinInt64. */
export function pyInt(s: string, base: number): bigint {
  let t = goTrimSpace(s);
  let neg = false;
  if (t.startsWith("-") || t.startsWith("+")) {
    neg = t[0] === "-";
    t = t.slice(1);
  }
  if (base === 16 && (t.startsWith("0x") || t.startsWith("0X"))) t = t.slice(2);
  const valid = base === 16 ? /^[0-9a-fA-F]+$/ : /^[0-9]+$/;
  if (!valid.test(t)) throw new Error(`invalid literal for int() with base ${base}: "${s}"`);
  const n = BigInt(base === 16 ? "0x" + t : t);
  if (n > maxInt64) return minInt64;
  return neg ? -n : n;
}

interface ExpansionLimits {
  maxMembers: number;
  maxDepth: number;
  used: number;
}

function takeMember(l: ExpansionLimits): void {
  if (l.used === l.maxMembers) throw new Error(`block interface expands to more than ${l.maxMembers} members`);
  l.used++;
}

function checkDepth(l: ExpansionLimits, path: Set<XmlNode>): void {
  if (path.size >= l.maxDepth) throw new Error(`block interface nests deeper than ${l.maxDepth} levels`);
}

const withNode = (seen: Set<XmlNode>, n: XmlNode): Set<XmlNode> => new Set([...seen, n]);

/** Go's %08X of an int64. */
function goHex8(v: bigint): string {
  if (v < 0n) return "-" + (-v).toString(16).toUpperCase().padStart(7, "0");
  return v.toString(16).toUpperCase().padStart(8, "0");
}

function memberType(m: XmlNode, target: XmlNode | undefined): string {
  const explicit = m.getDefault("Type", "");
  if (explicit !== "") return explicit;
  if (target && target.getDefault("Kind", "") === "Structure") return "Struct";
  let ridText = m.getDefault("RID", "0");
  if (ridText === "") ridText = "0";
  let rid: bigint;
  try {
    rid = pyInt(ridText, 16);
  } catch {
    return "";
  }
  if ((rid & 0xffff0000n) === 0x02000000n) {
    const code = Number(rid & 0xffffn);
    return softDataTypeNames.get(code) ?? `SoftType#${code}`;
  }
  return "0x" + goHex8(rid);
}

function parseSourcePart(
  part: XmlNode,
  section: string,
  seen: Set<XmlNode>,
  limits: ExpansionLimits,
): InterfaceMember[] {
  const subparts = part.find("SubParts")?.children ?? [];
  const members = buildMembers(part.findAll("Payload/Root"), section, subparts, seen, limits);
  const read = new Set<XmlNode>();
  for (const header of part.findAll("Payload/Root/Member")) {
    if (header.get("RID") !== undefined) continue;
    members.push(...buildMembers([header], header.getDefault("Name", ""), subparts, seen, limits));
    const target = subpart(header, subparts, seen);
    const kind = target ? target.getDefault("Kind", "") : "";
    if (target && !read.has(target) && kind.endsWith("Section")) {
      read.add(target);
      members.push(
        ...buildMembers(target.findAll("Payload/Member"), kind.slice(0, -"Section".length), subparts, seen, limits),
      );
    }
  }
  for (const sp of subparts) {
    const kind = sp.getDefault("Kind", "");
    if (!read.has(sp) && kind.endsWith("Section")) {
      members.push(
        ...buildMembers(sp.findAll("Payload/Member"), kind.slice(0, -"Section".length), subparts, seen, limits),
      );
    }
  }
  return members;
}

function buildMembers(
  containers: XmlNode[],
  section: string,
  subparts: XmlNode[],
  seen: Set<XmlNode>,
  limits: ExpansionLimits,
): InterfaceMember[] {
  const out: InterfaceMember[] = [];
  for (const c of containers) {
    for (const m of c.children) {
      if (m.tag !== "Member" || m.get("RID") === undefined) continue;
      out.push(buildMember(m, section, subparts, seen, limits));
    }
  }
  return out;
}

function buildMember(
  m: XmlNode,
  section: string,
  subparts: XmlNode[],
  seen: Set<XmlNode>,
  limits: ExpansionLimits,
): InterfaceMember {
  takeMember(limits);
  const target = subpart(m, subparts, seen);
  const member = new InterfaceMember();
  member.name = m.getDefault("Name", "");
  member.dataType = memberType(m, target);
  member.section = section;
  member.lid = pyInt(m.getDefault("LID", "0"), 10);
  member.offset = pyInt(m.getDefault("StdO", "0"), 10);
  let rid = m.getDefault("RID", "0");
  if (rid === "") rid = "0";
  member.rid = pyInt(rid, 16);
  member.fields = memberFields(target, section, subparts, seen, limits);
  member.id = pyInt(m.getDefault("ID", "0"), 10);
  if (target && target.getDefault("Kind", "") === "") member.referencedType = target.getDefault("Block", "");
  return member;
}

function subpart(m: XmlNode, subparts: XmlNode[], seen: Set<XmlNode>): XmlNode | undefined {
  const idx = pyInt(m.getDefault("SubPartIndex", "-1"), 10);
  if (idx < 0n || idx >= BigInt(subparts.length)) return undefined;
  const sp = subparts[Number(idx)]!;
  return seen.has(sp) ? undefined : sp;
}

function memberFields(
  target: XmlNode | undefined,
  section: string,
  subparts: XmlNode[],
  seen: Set<XmlNode>,
  limits: ExpansionLimits,
): InterfaceMember[] {
  if (!target) return [];
  checkDepth(limits, seen);
  const kind = target.getDefault("Kind", "");
  if (kind.endsWith("Source")) return parseSourcePart(target, section, withNode(seen, target), limits);
  if (kind === "Structure")
    return buildMembers(target.findAll("Payload/Member"), section, subparts, withNode(seen, target), limits);
  return [];
}

/**
 * Turns a LineComm id path ("60:51[2]") into the dotted member names it refers to; types holds the members of
 * types the interface does not embed. Undefined when a segment is malformed or names no member.
 */
export function resolveIDPath(
  members: InterfaceMember[],
  idPath: string,
  types: Map<string, InterfaceMember[]>,
  find: (members: InterfaceMember[], id: bigint) => InterfaceMember | undefined = firstWithID,
): string | undefined {
  const names: string[] = [];
  for (const segment of idPath.split(":")) {
    const sub = idPathSegmentPattern.exec(segment);
    if (!sub) return undefined;
    const id = BigInt(sub[1]!);
    if (id === 0n) return undefined;
    const entry = find(members, id);
    if (!entry) return undefined;
    const prefix = arrayPrefixPattern.exec(entry.dataType)?.[0] ?? "";
    const dimensions = prefix !== "" ? prefix.split(",").length : 0;
    const index = sub[2] ?? "";
    if (index !== "" && index.split(",").length !== dimensions) return undefined;
    names.push(entry.name + index);
    if (entry.fields.length > 0 || entry.dataType.slice(prefix.length) === "Struct") {
      members = entry.fields;
    } else {
      const name = entry.referencedType !== "" ? entry.referencedType : entry.elementType();
      members = types.get(name) ?? [];
    }
  }
  return names.join(".");
}

export function firstWithID(members: InterfaceMember[], id: bigint): InterfaceMember | undefined {
  return members.find((m) => m.id === id);
}

/** Finds a member by id, indexing each member list once; the first member with an id wins. */
export class IdIndex {
  private index = new Map<InterfaceMember, Map<bigint, InterfaceMember>>();

  find = (members: InterfaceMember[], id: bigint): InterfaceMember | undefined => {
    if (members.length === 0) return undefined;
    let index = this.index.get(members[0]!);
    if (!index) {
      index = new Map();
      for (const m of members) if (!index.has(m.id)) index.set(m.id, m);
      this.index.set(members[0]!, index);
    }
    return index.get(id);
  };
}

export const softDataTypeNames: ReadonlyMap<number, string> = new Map(
  Object.entries({
    0: "Void",
    1: "Bool",
    2: "Byte",
    3: "Char",
    4: "Word",
    5: "Int",
    6: "DWord",
    7: "DInt",
    8: "Real",
    9: "Date",
    10: "TimeOfDay",
    11: "Time",
    12: "S5Time",
    13: "S5Count",
    14: "DateAndTime",
    15: "InternetTime",
    16: "Array",
    17: "Struct",
    18: "EndStruct",
    19: "String",
    20: "Pointer",
    21: "MultiFB",
    22: "Any",
    23: "BlockFB",
    24: "BlockFC",
    25: "BlockDB",
    26: "BlockSDB",
    28: "Counter",
    29: "Timer",
    30: "IEC_COUNTER",
    31: "IEC_TIMER",
    37: "BlockUDT",
    40: "BBool",
    48: "LReal",
    49: "ULInt",
    50: "LInt",
    51: "LWord",
    52: "USInt",
    53: "UInt",
    54: "UDInt",
    55: "SInt",
    61: "WChar",
    62: "WString",
    63: "Variant",
    64: "LTime",
    65: "LTimeOfDay",
    66: "LDT",
    67: "DTL",
    68: "IEC_LTIMER",
    69: "IEC_SCOUNTER",
    70: "IEC_DCOUNTER",
    71: "IEC_LCOUNTER",
    72: "IEC_UCOUNTER",
    73: "IEC_USCOUNTER",
    74: "IEC_UDCOUNTER",
    75: "IEC_ULCOUNTER",
    96: "Remote",
    97: "ErrorStruct",
    98: "NREF",
    101: "CREF",
    128: "AOM_IDENT",
    129: "EVENT_ANY",
    130: "EVENT_ATT",
    134: "EVENT_HWINT",
    144: "HW_ANY",
    145: "HW_IOSYSTEM",
    146: "HW_DPMASTER",
    147: "HW_DEVICE",
    148: "HW_DPSLAVE",
    149: "HW_IO",
    150: "HW_MODULE",
    151: "HW_SUBMODULE",
    152: "HW_HSC",
    153: "HW_PWM",
    154: "HW_PTO",
    155: "HW_INTERFACE",
    156: "HW_IEPORT",
    160: "OB_ANY",
    161: "OB_DELAY",
    162: "OB_TOD",
    163: "OB_CYCLIC",
    164: "OB_ATT",
    168: "CONN_ANY",
    169: "CONN_PRG",
    170: "CONN_OUC",
    171: "CONN_R_ID",
    173: "PORT",
    174: "RTM",
    175: "PIP",
    192: "OB_PCYCLE",
    193: "OB_HWINT",
    195: "OB_DIAG",
    196: "OB_TIMEERROR",
    197: "OB_STARTUP",
    200: "OPC_UA_LocalizedTextEncodingMask",
    201: "OPC_UA_ByteStringActualLength",
    208: "DB_ANY",
    209: "DB_WWW",
    210: "DB_DYN",
  }).map(([k, v]) => [Number(k), v]),
);
