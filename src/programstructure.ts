import { pythonUTF8 } from "./alarm.js";
import { pyInt } from "./blockinterface.js";
import { readU16, readU32 } from "./bytes.js";
import { protocolError } from "./errors.js";
import { exploredObject } from "./explored.js";
import { adler32, inflateRaw } from "./inflate.js";
import type { Item } from "./tree.js";
import { type XmlNode, parseXML } from "./xmltree.js";

// The blocks of a PLC program in the folders of the TIA project, from an EXPLORE reply. The object 0x8A11FFFF holds a
// zlib stream with an XML document, without zlib's last block and checksum; s7commplus program_structure.py describes it
// and says on which CPUs it was seen.

export const idESInfo = 0x8a11ffff;
export const idConstantsGlobalSymbolics = 4275;
const maxDocument = 64 << 20;

/** A block or PLC data type of the program. */
export interface StructureBlock {
  relationID: number;
  name: string;
  number: bigint;
  /** "OB", "FB", "FC", "DB" or "UDT", as the PLC sends it. */
  blockType: string;
  /** A finer type, e.g. "OB.ProgramCycle" or "DB.Safety". */
  subtype: string;
  /** Its programming language, e.g. "SCL" or "DB"; "" for a data type. */
  language: string;
  /** When it was last changed, in UTC, as the PLC writes it (ISO 8601 with seven decimals). */
  modified: string;
  /** The names of the folders it is in, the outermost first; empty outside any. */
  folder: string[];
}

/** A tag table of the program. */
export interface StructureTagTable {
  name: string;
  /** As StructureBlock.modified. */
  modified: string;
  folder: string[];
}

/** The blocks, data types and tag tables of a PLC program with their folders. */
export interface ProgramStructure {
  /** In the order the PLC lists them. */
  blocks: StructureBlock[];
  /** An S7-1200 lists none. */
  tagTables: StructureTagTable[];
  /** The document they were read from, which also has fingerprints of each block. */
  xml: string;
}

/** Decompresses a zlib stream without a preset dictionary that may end before its last block. */
function inflateOpenEnded(data: Uint8Array): Uint8Array {
  if (data.length < 2) return new Uint8Array(0);
  if ((data[0]! & 0x0f) !== 8 || data[0]! >> 4 > 7 || readU16(data) % 31 !== 0 || (data[1]! & 0x20) !== 0) {
    throw protocolError("the program structure is no zlib stream");
  }
  let r;
  try {
    r = inflateRaw(data.subarray(2), new Uint8Array(0), maxDocument);
  } catch (e) {
    throw protocolError(`the program structure cannot be unpacked: ${(e as Error).message}`);
  }
  const trailer = data.subarray(2 + r.consumed);
  if (!r.truncated && trailer.length >= 4 && readU32(trailer) !== adler32(r.out)) {
    throw protocolError("the program structure has a wrong checksum");
  }
  return r.out;
}

/** Undoes the _xHHHH_ escapes of an XML name. */
const unescapeXMLName = (text: string): string =>
  text.replace(/_x([0-9A-Fa-f]{4})_/g, (_, code: string) => String.fromCharCode(parseInt(code, 16)));

/**
 * The folder of each online id. One listed twice is in the last, in the order s7commplus reads them: of the folders side
 * by side the last one first.
 */
function structureFolders(target: XmlNode): Map<string, string[]> {
  const folders = new Map<string, string[]>();
  for (const unit of target.findAll("GroupStructureV2/Unit")) {
    const name = unit.getDefault("Name", "");
    const top = name === "" ? [] : [name];
    const pending = unit.children.flatMap((s) => s.findAll("Group")).map((group) => ({ group, parent: top }));
    for (let next = pending.pop(); next; next = pending.pop()) {
      const path = [...next.parent, next.group.getDefault("Name", "")];
      for (const id of next.group.findAll("OnlineId")) folders.set(unescapeXMLName(id.text), path);
      for (const group of next.group.findAll("Group")) pending.push({ group, parent: path });
    }
  }
  return folders;
}

export function parseProgramStructure(items: Item[]): ProgramStructure {
  const blob = exploredObject(items, idESInfo).blob(idConstantsGlobalSymbolics);
  if (!blob) throw protocolError("the reply does not carry the program structure");
  const xml = pythonUTF8(inflateOpenEnded(blob));
  let root: XmlNode;
  try {
    root = parseXML(xml);
  } catch {
    throw protocolError("the program structure is not XML");
  }
  const entities = root.findAll("Entity");
  const target = entities.find((e) => e.get("Id") === "Target");
  const folders = target ? structureFolders(target) : new Map<string, string[]>();
  const number = (text: string, what: string): bigint => {
    try {
      return pyInt(text, 10);
    } catch {
      throw protocolError(`the program structure has a block with the ${what} ${JSON.stringify(text)}`);
    }
  };
  const blocks: StructureBlock[] = [];
  for (const e of entities) {
    const header = e.find("Header");
    if (e.get("Id") !== "Block" || !header) continue;
    const text = e.getDefault("Rid", "");
    const rid = number(text, "RID");
    if (rid < 0n || rid > 0xffffffffn) throw protocolError(`the program structure has a block with the RID ${rid}`);
    blocks.push({
      relationID: Number(rid),
      name: header.getDefault("Name", ""),
      number: number(header.getDefault("Number", ""), "number"),
      blockType: header.getDefault("Type", ""),
      subtype: header.getDefault("SubType", ""),
      language: header.getDefault("ProgrammingLanguage", ""),
      modified: header.getDefault("LastModified", ""),
      folder: folders.get(text) ?? [],
    });
  }
  const tagTables = (target?.iter("TagTable") ?? []).map((t) => {
    const name = t.getDefault("Name", "");
    return { name, modified: t.getDefault("LoadRelevantModifiedTime", ""), folder: folders.get(name) ?? [] };
  });
  return { blocks, tagTables, xml };
}
