import { protocolError } from "./errors.js";
import { type ZlibDictionaries, presetStreams } from "./explorexml.js";
import { pyInt } from "./blockinterface.js";
import { type BlockType, IDBlockLanguage, blockTypeOf, failsafeClassFlag } from "./program.js";
import * as P from "./protocol.js";
import { Item, ItemKind } from "./tree.js";
import { Value, ValueKind } from "./value.js";
import { type XmlNode, parseXML } from "./xmltree.js";

export { IDBlockLanguage };

/** Attribute ids of a block that blockProperties reads (s7commplus protocol.Ids). */
export const IDBlockIdentES = 2449;
export const IDBlockWorkMemory = 2451;
export const IDBlockCodeModified = 2453;
export const IDBlockLoadMemory = 2454;
export const IDBlockDataModified = 2529;
export const IDBlockInterfaceModified = 2543;
export const IDBlockLastLoaded = 8067;
export const IDObjectESTitle = 4287;
export const IDObjectESComment = 4288;
export const IDDBTypeInfoRID = 7833;

/** The attributes blockProperties explores a block with. */
export const BlockPropertyAttributes = [
  P.IDObjectVariableTypeName,
  P.IDBlockBlockNumber,
  IDBlockLanguage,
  IDBlockLoadMemory,
  IDBlockWorkMemory,
  IDBlockCodeModified,
  IDBlockInterfaceModified,
  IDBlockDataModified,
  IDBlockLastLoaded,
  IDObjectESTitle,
  IDObjectESComment,
  IDBlockIdentES,
  IDDBTypeInfoRID,
];

/** A text in one language, keyed by its LCID. */
export interface Text {
  lcid: number;
  /** UTF-8. */
  text: Uint8Array;
}

/** The properties of a block as an EXPLORE of it returns them; undefined for an attribute the reply lacks. */
export class BlockProperties {
  /** UTF-8. */
  name: Uint8Array | undefined;
  number: bigint | undefined;
  language: bigint | undefined;
  loadMemory: bigint | undefined;
  workMemory: bigint | undefined;
  /** Nanoseconds since 1970. */
  codeModified: bigint | undefined;
  interfaceModified: bigint | undefined;
  dataModified: bigint | undefined;
  lastLoaded: bigint | undefined;
  title: Text[] = [];
  comment: Text[] = [];
  typeInfoRID: number | undefined;
  hasIdentES = false;
  /** The compressed IdentES document. */
  identES: Uint8Array = new Uint8Array(0);

  constructor(
    public classID: number,
    public relationID = 0,
    public classFlags = 0,
  ) {}

  /** The type of the block, "" for a class not seen for a block. */
  blockType(): BlockType | "" {
    return blockTypeOf(this.classID, this.relationID);
  }

  /** Whether this is a failsafe block. */
  isFailsafe(): boolean {
    return (this.classFlags & failsafeClassFlag) !== 0;
  }

  /**
   * For a data block without an IdentES document, its kind from the type-info RID: global, instance (0x9300, or
   * 0x0205 for instance DBs of system FBs such as the F-runtime's), udt, technology_object (0x0204) or unknown; ""
   * for other blocks and for a DB with the document (see details).
   */
  dataBlockKind(): string {
    if (this.blockType() !== "DB" || this.hasIdentES) return "";
    if (this.typeInfoRID === undefined) return "unknown";
    const rid = this.typeInfoRID;
    const high = rid >>> 16;
    if (high === 0x9200 && this.number !== undefined && this.number === BigInt(rid & 0xffff)) return "global";
    if (high === 0x9300 || high === 0x0205) return "instance";
    if (high === 0x91fd || high === 0x91ff) return "udt";
    if (high === 0x0204) return "technology_object"; // a SpeedAxis, the only technology object seen
    return "unknown";
  }

  /** The block's IdentES details, decompressing its document with dicts. */
  details(dicts: ZlibDictionaries): BlockDetails {
    let root: XmlNode | undefined;
    for (const s of presetStreams(this.identES, dicts)) {
      if (s.kind === "IdentES") {
        try {
          root = parseXML(s.text);
        } catch {
          root = undefined;
        }
        break;
      }
    }
    return blockDetails(this, root);
  }

  clone(): BlockProperties {
    return Object.assign(new BlockProperties(this.classID), this);
  }
}

interface Attribute {
  id: number;
  value: Value;
}

/** The start and own attributes of the object with relationID; undefined when the items hold none. */
export function objectAttributes(relationID: number, items: Item[]): [Item, Attribute[]] | undefined {
  for (let i = 0; i < items.length; i++) {
    const it = items[i]!;
    if (it.kind !== ItemKind.ObjectStart || it.relationID !== relationID) continue;
    const out: Attribute[] = [];
    let depth = 0;
    for (const inner of items.slice(i + 1)) {
      switch (inner.kind) {
        case ItemKind.ObjectEnd:
          if (depth === 0) return [it, out];
          depth--;
          break;
        case ItemKind.ObjectStart:
        case ItemKind.AttributeStruct:
        case ItemKind.MemberStruct:
          depth++;
          break;
        case ItemKind.StructEnd:
          if (depth > 0) depth--;
          break;
        case ItemKind.Attribute:
          if (depth === 0) out.push({ id: inner.id, value: inner.value });
          break;
        default:
          break;
      }
    }
    return [it, out];
  }
  return undefined;
}

function scalarOf(attrs: Attribute[], id: number, types: number[]): Value | undefined {
  const a = attrs.find((x) => x.id === id);
  if (!a || a.value.kind !== ValueKind.Scalar || !types.includes(a.value.datatype)) return undefined;
  return a.value;
}

function uintOf(attrs: Attribute[], id: number, types: number[]): bigint | undefined {
  return scalarOf(attrs, id, types)?.uint();
}

function textsOf(attrs: Attribute[], id: number): Text[] {
  const a = attrs.find((x) => x.id === id);
  if (!a || a.value.kind !== ValueKind.Sparse || a.value.datatype !== P.TypeWString) return [];
  const out: Text[] = [];
  for (const e of a.value.entries) {
    if (e.value.datatype === P.TypeWString && e.value.raw.length > 0)
      out.push({ lcid: (e.key - 1) >>> 0, text: e.value.raw });
  }
  return out;
}

/** Reads the properties of the block relationID from the items of an EXPLORE of it. */
export function decodeBlockProperties(relationID: number, items: Item[]): BlockProperties {
  const found = objectAttributes(relationID, items);
  if (!found) throw protocolError(`EXPLORE reply holds no object ${relationID}`);
  const [block, attrs] = found;
  const p = new BlockProperties(block.classID, relationID, block.classFlags);
  const name = scalarOf(attrs, P.IDObjectVariableTypeName, [P.TypeWString]);
  if (name) p.name = name.raw;
  const unsigned = [P.TypeUSInt, P.TypeUInt, P.TypeUDInt, P.TypeULInt];
  const times = [P.TypeULInt, P.TypeTimestamp];
  p.number = uintOf(attrs, P.IDBlockBlockNumber, unsigned);
  p.language = uintOf(attrs, IDBlockLanguage, unsigned);
  p.loadMemory = uintOf(attrs, IDBlockLoadMemory, unsigned);
  p.workMemory = uintOf(attrs, IDBlockWorkMemory, unsigned);
  p.codeModified = uintOf(attrs, IDBlockCodeModified, times);
  p.interfaceModified = uintOf(attrs, IDBlockInterfaceModified, times);
  p.dataModified = uintOf(attrs, IDBlockDataModified, times);
  p.lastLoaded = uintOf(attrs, IDBlockLastLoaded, times);
  p.title = textsOf(attrs, IDObjectESTitle);
  p.comment = textsOf(attrs, IDObjectESComment);
  const rid = uintOf(attrs, IDDBTypeInfoRID, [P.TypeRID]);
  if (rid !== undefined) p.typeInfoRID = Number(rid & 0xffffffffn);
  const ident = scalarOf(attrs, IDBlockIdentES, [P.TypeBlob]);
  if (ident) {
    p.hasIdentES = true;
    p.identES = ident.raw;
  }
  return p;
}

/** What a block's IdentES document says about it; undefined for what it does not say. */
export interface BlockDetails {
  author: string | undefined;
  family: string | undefined;
  userDefinedID: string | undefined;
  version: string | undefined;
  /** The DatablockType type attribute of a DB. */
  dataBlockType: string | undefined;
  /** global, instance, udt or unknown for a DB; "" otherwise. */
  dataBlockKind: string;
  /** The FB or UDT of an instance or UDT data block. */
  typeName: string | undefined;
  typeNumber: bigint | undefined;
}

export function blockDetails(p: BlockProperties, root: XmlNode | undefined): BlockDetails {
  const element = (tag: string): XmlNode | undefined => root?.iter(tag).find((n) => n !== root);
  const attr = (n: XmlNode | undefined, name: string): string | undefined => n?.get(name);
  const header = element("HeaderData");
  const d: BlockDetails = {
    author: attr(header, "Author"),
    family: attr(header, "Family"),
    userDefinedID: attr(header, "Name"),
    version: attr(header, "Version"),
    dataBlockType: undefined,
    dataBlockKind: "",
    typeName: undefined,
    typeNumber: undefined,
  };
  if (p.blockType() !== "DB") return d;
  const datablock = element("DatablockType");
  d.dataBlockType = attr(datablock, "type");
  if (d.dataBlockType === undefined) {
    const withoutDocument = p.clone();
    withoutDocument.hasIdentES = false;
    d.dataBlockKind = withoutDocument.dataBlockKind();
  } else {
    const ofType = attr(datablock, "oftype");
    const t = d.dataBlockType;
    if (t === "SharedDB") d.dataBlockKind = "global";
    else if (t === "IDBofFB" && ofType === "FB") d.dataBlockKind = "instance";
    else if (t === "DBOfType" && ofType === "UDT") d.dataBlockKind = "udt";
    else if (t === "IDBofFBT" && ofType === "FBT") d.dataBlockKind = "technology_object";
    else d.dataBlockKind = "unknown";
  }
  if (d.dataBlockKind === "instance" || d.dataBlockKind === "udt") {
    d.typeName = attr(datablock, "ofname");
    const n = attr(datablock, "ofnumber");
    if (n !== undefined) {
      try {
        d.typeNumber = pyInt(n, 10);
      } catch {
        // not a number: no type number
      }
    }
  }
  return d;
}
