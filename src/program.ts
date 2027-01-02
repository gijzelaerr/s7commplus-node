import { strictText } from "./bytes.js";
import { S7CommPlusError } from "./errors.js";
import {
  IDBlockBlockNumber,
  isDataBlockClass,
  IDDBAccessAreaBase,
  IDDBClass,
  IDTechnologyObjectClass,
  IDObjectVariableTypeName,
  TypeStruct,
  TypeUDInt,
  TypeUInt,
  TypeUSInt,
  TypeWord,
  TypeByte,
  TypeDWord,
} from "./protocol.js";
import { Item, ItemKind } from "./tree.js";
import { ValueKind } from "./value.js";

/** Marks the blocks of a safety program (s7commplus block_properties.py). */
export const failsafeClassFlag = 0x40000000;

/** The type of a block. A system function block or function is an SFB or SFC. */
export type BlockType = "DB" | "FB" | "FC" | "OB" | "SFB" | "SFC";

/**
 * Names the type of a block, "" for an object that is none: a system function block or function has the class of an FB or
 * FC and a relation id in an area of its own.
 */
export function blockTypeOf(classID: number, relationID: number): BlockType | "" {
  switch (classID) {
    case IDDBClass:
    case IDTechnologyObjectClass:
      return "DB";
    case 2578:
      return relationID >>> 16 === 0x8a20 ? "SFB" : "FB";
    case 2579:
      return relationID >>> 16 === 0x8a21 ? "SFC" : "FC";
    case 2640: // cyclic interrupt
    case 2647: // program cycle
    case 4637: // MC_Servo
    case 4639: // MC_Interpolator
      return "OB";
  }
  return "";
}

/** Block attribute ids that programObjects reads when the controller sends them (s7commplus protocol.Ids). */
export const IDBlockLanguage = 2523;
export const IDBlockKnowhowProtected = 2524;
export const IDBlockUnlinked = 2527;

/** The high half of a data block's RelationId (0x8A0E0001 is DB1). */
export const IDDBClassRelationArea = 0x8a0e;

/**
 * Reads an object name (ObjectVariableTypeName), such as a block name, as s7commplus decode_object_name does:
 * UTF-16BE when it holds a zero byte (the emulator), else UTF-8 (an S7-1214C sends "Fußboden" as 46 75 C3 9F ...,
 * gijzelaerr/s7commplus-python#325), or one character per byte when it is not valid UTF-8; without trailing NULs.
 */
export function decodeObjectName(b: Uint8Array): string {
  let s: string;
  if (b.includes(0)) s = utf16BEReplace(b);
  else s = strictText(b) ?? Buffer.from(b).toString("latin1");
  return s.replace(/\x00+$/, "");
}

/**
 * Python's bytes.decode("utf-16-be", errors="replace"): a lone surrogate is U+FFFD, and so is a byte left over,
 * together with a high surrogate just before it.
 */
export function utf16BEReplace(b: Uint8Array): string {
  const isHigh = (u: number): boolean => 0xd800 <= u && u < 0xdc00;
  const isLow = (u: number): boolean => 0xdc00 <= u && u < 0xe000;
  let odd = b.length % 2 === 1;
  const units: number[] = [];
  for (let i = 0; i + 1 < b.length; i += 2) units.push((b[i]! << 8) | b[i + 1]!);
  let out = "";
  for (let i = 0; i < units.length; i++) {
    const u = units[i]!;
    if (isHigh(u) && i + 1 < units.length && isLow(units[i + 1]!)) {
      out += String.fromCharCode(u, units[i + 1]!);
      i++;
    } else if (isHigh(u) && i + 1 === units.length) {
      out += "\ufffd";
      odd = false;
    } else if (isHigh(u) || isLow(u)) {
      out += "\ufffd";
    } else {
      out += String.fromCharCode(u);
    }
  }
  if (odd) out += "\ufffd";
  return out;
}

/** An object of the PLC program tree: a block, a UDT or an object that contains them. */
export class ProgramObject {
  /** The ObjectVariableTypeName, "" when the object carries none. */
  name = "";
  /** The block language code, undefined when the reply carries none. */
  language: number | undefined;
  /** The reply carries Block.KnowhowProtected. */
  knowhowProtected = false;
  /** Block.Unlinked, false when the reply does not carry it. */
  unlinked = false;
  /** Block.BlockNumber as the controller sent it, undefined for objects that are not blocks. */
  blockNumber: number | undefined;

  constructor(
    public relationID: number,
    public classID: number,
    /** The flags of the object's class, as the controller sent them. */
    public classFlags = 0,
  ) {}

  /** The type of the block, "" for an object that is none. */
  blockType(): BlockType | "" {
    return blockTypeOf(this.classID, this.relationID);
  }

  /** Whether the object is a failsafe block. */
  isFailsafe(): boolean {
    return (this.classFlags & failsafeClassFlag) !== 0;
  }

  /**
   * Whether the object is a data block: class DB, or the class of a technology object's DB, and a RelationId in the
   * data block area.
   */
  isDataBlock(): boolean {
    return isDataBlockClass(this.classID) && this.relationID >>> 16 === IDDBClassRelationArea;
  }

  /**
   * The block number: blockNumber when the controller sent it, else for a data block the low 16 bits of its
   * RelationId; undefined for objects that are not blocks.
   */
  number(): number | undefined {
    if (this.blockNumber !== undefined) return this.blockNumber;
    if (this.isDataBlock()) return this.relationID & 0xffff;
    return undefined;
  }

  /** The conventional name of the block language, "" when unknown to the reply. */
  languageName(): string {
    return this.language === undefined ? "" : blockLanguageName(this.language);
  }
}

const blockTypes: readonly string[] = ["DB", "FB", "FC", "OB", "SFB", "SFC"] satisfies BlockType[];

/**
 * The relation id of a block among the objects of a program, by its type and its name or number. A system block is also
 * found as an FB or FC when no other block has the name or number.
 */
export function findBlock(objects: ProgramObject[], type: BlockType, block: string | number): number {
  if (!blockTypes.includes(type)) {
    throw new S7CommPlusError(`s7commplus: block type ${JSON.stringify(type)} is not DB, FB, FC, OB, SFB or SFC`);
  }
  if (typeof block === "number") {
    if (!Number.isInteger(block) || block < 1 || block > 0xffff) {
      throw new S7CommPlusError(`s7commplus: ${type} number ${block} is not 1 to 65535`);
    }
    if (type === "DB") return IDDBAccessAreaBase + block;
  }
  for (const wanted of [type, "S" + type]) {
    const found = objects.find(
      (o) =>
        (type === "DB" ? o.isDataBlock() : o.blockType() === wanted) &&
        (typeof block === "number" ? o.blockNumber : o.name) === block,
    );
    if (found) return found.relationID;
  }
  throw new S7CommPlusError(`s7commplus: no ${type} ${JSON.stringify(block)}`);
}

const blockLanguages: ReadonlyMap<number, string> = new Map(
  Object.entries({
    0: "UNDEF",
    1: "STL",
    2: "LAD",
    3: "FBD",
    4: "SCL",
    5: "DB",
    6: "GRAPH",
    7: "SDB",
    8: "CPU_DB",
    17: "CPU_SDB",
    21: "C_FOR_S7",
    22: "HIGRAPH",
    23: "CFC",
    24: "SFC",
    29: "S7_PDIAG",
    31: "RSE",
    32: "F_STL",
    33: "F_LAD",
    34: "F_FBD",
    35: "F_DB",
    36: "F_CALL",
    37: "TECHNO_DB",
    38: "F_LAD_LIB",
    39: "F_FDB_LIB",
    41: "CLASSIC_ENCRYPTION",
    50: "FCP",
    100: "LAD_IEC",
    101: "FBD_IEC",
    102: "FLD",
    201: "MOTION_DB",
    300: "GRAPH_ACTIONS",
    301: "GRAPH_SEQUENCE",
    303: "GRAPH_ADDINFOS",
    310: "GRAPH_PLUS",
    400: "MC7PLUS",
  }).map(([k, v]) => [Number(k), v]),
);

/** Names a block language code as s7commplus does: "language N" for a code it does not know. */
export function blockLanguageName(code: number): string {
  return blockLanguages.get(code) ?? `language ${code}`;
}

/**
 * Lists each object when it closes, with the attributes it holds itself (not those of the objects inside it), as
 * s7commplus _parse_program_objects and s7commplus-lean programObjects read them. A struct attribute's value is
 * the bytes of its members.
 */
export function collectProgramObjects(items: Item[]): ProgramObject[] {
  const out: ProgramObject[] = [];
  const stack: ProgramObject[] = [];
  let structID = 0;
  let structDepth = 0;
  let structBytes: number[] = [];
  const apply = (id: number, array: boolean, datatype: number, raw: Uint8Array): void => {
    const top = stack[stack.length - 1];
    if (top) applyProgramAttribute(top, id, array, datatype, raw);
  };
  for (const it of items) {
    switch (it.kind) {
      case ItemKind.ObjectStart:
        stack.push(new ProgramObject(it.relationID, it.classID, it.classFlags));
        break;
      case ItemKind.ObjectEnd:
        if (stack.length > 0) out.push(stack.pop()!);
        break;
      case ItemKind.Attribute:
        apply(
          it.id,
          it.value.kind === ValueKind.Array || it.value.kind === ValueKind.BlobArray,
          it.value.datatype,
          it.value.bytes(),
        );
        break;
      case ItemKind.AttributeStruct:
        structID = it.id;
        structDepth = 1;
        structBytes = [];
        break;
      case ItemKind.MemberStruct:
        if (structDepth > 0) structDepth++;
        break;
      case ItemKind.Member:
        if (structDepth > 0) for (const x of it.value.bytes()) structBytes.push(x);
        break;
      case ItemKind.StructEnd:
        if (structDepth === 1) apply(structID, false, TypeStruct, Uint8Array.from(structBytes));
        if (structDepth > 0) structDepth--;
        break;
      default:
        break;
    }
  }
  return out;
}

/**
 * The datatypes whose Block.KnowhowProtected value counts by being zero or not; any other value marks the block by
 * being there.
 */
const knowhowIntegers = [TypeUSInt, TypeUInt, TypeUDInt, TypeByte, TypeWord, TypeDWord];

function bigEndian(b: Uint8Array): number {
  let n = 0;
  for (const x of b) n = ((n << 8) | x) >>> 0;
  return n;
}

function applyProgramAttribute(o: ProgramObject, id: number, array: boolean, datatype: number, raw: Uint8Array): void {
  switch (id) {
    case IDObjectVariableTypeName:
      o.name = decodeObjectName(raw);
      break;
    case IDBlockLanguage:
      // A fixed-width USINT or UINT, never a VLQ.
      if (!array && raw.length >= 1 && datatype === TypeUSInt) o.language = bigEndian(raw.subarray(0, 1));
      else if (!array && raw.length >= 2 && (datatype === TypeUInt || datatype === TypeWord)) {
        o.language = bigEndian(raw.subarray(0, 2));
      }
      break;
    case IDBlockKnowhowProtected:
      o.knowhowProtected = !array && knowhowIntegers.includes(datatype) ? raw.some((x) => x !== 0) : true;
      break;
    case IDBlockUnlinked:
      if (raw.length > 0) o.unlinked = raw[0] !== 0;
      break;
    case IDBlockBlockNumber:
      if (raw.length > 0 && !array && (datatype === TypeUInt || datatype === TypeUDInt)) o.blockNumber = bigEndian(raw);
      break;
    default:
      break;
  }
}
