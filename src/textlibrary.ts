import { type AlarmTexts, pythonUTF8 } from "./alarm.js";
import { pyInt } from "./blockinterface.js";
import { readU16, readU32, strictText } from "./bytes.js";
import { protocolError } from "./errors.js";
import { type ExploredObject, exploredObject, sparseBlobs } from "./explored.js";
import { pythonInt } from "./notification.js";
import * as P from "./protocol.js";
import { le32At } from "./symbols.js";
import type { Item } from "./tree.js";
import { Value, ValueKind, arrayElementSize } from "./value.js";
import { type XmlNode, parseXML } from "./xmltree.js";

// The text lists, project languages, configured alarm texts and alarm classes a PLC holds, from EXPLORE replies.
// s7commplus text_library.py and alarm.py describe the layouts and say on which CPUs they were seen.

export const idNativeTheTextContainer = 114;
export const idTextContainerLanguages = 2717;
const idTextLibraryOffsets = 608;
const idTextLibraryStrings = 609;
/** Plus the LCID. */
export const idAlarmTextsBase = 0x8a360000;
/** Plus the LCID, or 0 for the texts of no language. */
export const idTextListsBase = 0x8a370000;
const idLanguageTextsBase = 0x8a380000;
export const idSystemDiagnostics = 0x8a7e0000;
export const idTextListNames = 3613;
export const idBlockAlarmDescription = 7853;

const textLibraryVersion = 2;
const textTableHeaderSize = 16;
const lastAdditionalTextKind = 10;

/** A text list of the PLC in one language. */
export interface TextList {
  /** The number alarm texts use as %t#<number>K. */
  number: number;
  /** The Windows LCID of the texts, 0 for texts of no language. */
  languageID: number;
  /** The text of each value. */
  texts: Map<number, string>;
}

/**
 * The numbers TIA Portal gives the text lists of ProDiag supervisions.
 * Source: dotnetprojects/S7CommPlusDriver, S7CommPlusTextLists.cs.
 */
export const proDiagTextLists: readonly (readonly [string, number])[] = [
  ["SYSTEM_Global_ProDiag_SupervisionCategories", 0x8200],
  ["SYSTEM_Global_ProDiag_SupervisionSubCategories1", 0x8201],
  ["SYSTEM_Global_ProDiag_SupervisionSubCategories2", 0x8202],
  ["SYSTEM_Global_ProDiag_SupervisionTypes", 0x8203],
];

/** The text lists of a PLC. */
export class TextLists {
  /**
   * The numbers of the lists with a known name. The PLC names only its system diagnostics lists; add the names of your
   * own lists to have %t#<name> filled in.
   */
  readonly names = new Map<string, number>(proDiagTextLists);

  constructor(
    /** The LCIDs of the project languages. */
    readonly languages: number[] = [],
    readonly lists: TextList[] = [],
  ) {}

  /**
   * The text of value in the list with a number or name. A text missing in the language is looked up in the list of no
   * language.
   */
  find(list: number | string, value: number | bigint, languageID: number): string | undefined {
    const number = typeof list === "string" ? this.names.get(list) : list;
    for (const language of [languageID, 0]) {
      const text = this.lists.find((l) => l.number === number && l.languageID === language)?.texts.get(Number(value));
      if (text !== undefined) return text;
    }
    return undefined;
  }
}

const hex8 = (rid: number): string => "0x" + rid.toString(16).toUpperCase().padStart(8, "0");

/** The index tables and texts of a text library object. */
class TextLibrary {
  private readonly tables: Uint8Array[];
  private readonly texts: Uint8Array;
  /**
   * How many bytes of each table indexes may still use. Indexes that do not overlap fit in their table, so a reply
   * cannot ask for more work.
   */
  private readonly left: number[];

  constructor(o: ExploredObject, tables: number) {
    const what = `text library ${hex8(o.relationID)}`;
    const v = o.attributes.get(idTextLibraryOffsets);
    this.tables = v?.kind === ValueKind.BlobArray ? v.elements.map((e) => e.raw) : [];
    this.left = this.tables.map((t) => t.length);
    const texts = o.blob(idTextLibraryStrings);
    if (this.tables.length !== tables || !texts) throw protocolError(`${what} has no ${tables} index tables and texts`);
    this.texts = texts;
    const sized = (data: Uint8Array, size: number): boolean =>
      data.length >= size + 4 && le32At(data, 0) === textLibraryVersion && le32At(data, size) === data.length;
    if (!this.tables.every((t) => sized(t, 12))) throw protocolError(`${what} has an unknown index table`);
    if (!sized(texts, 4)) throw protocolError(`${what} has unknown texts`);
  }

  /** The records of the index at offset of a table, each a key of keySize bytes and an offset. */
  records(table: number, offset: number, keySize: number): [key: number, offset: number][] {
    const data = this.tables[table]!;
    if (offset + 4 > data.length)
      throw protocolError(`text library table of ${data.length} bytes has no index at ${offset}`);
    const count = le32At(data, offset);
    const size = keySize + 4;
    const start = offset + 4;
    if (start + count * size > data.length || 4 + count * size > this.left[table]!) {
      throw protocolError(`text library index of ${count} records does not fit in its table of ${data.length} bytes`);
    }
    this.left[table]! -= 4 + count * size;
    return Array.from({ length: count }, (_, i) => {
      const at = start + i * size;
      let key = 0;
      for (let b = keySize - 1; b >= 0; b--) key = key * 256 + data[at + b]!;
      return [key, le32At(data, at + keySize)];
    });
  }

  text(offset: number): string {
    const start = offset + 2;
    if (start <= this.texts.length) {
      const end = start + this.texts[offset]! + 256 * this.texts[offset + 1]!;
      if (end <= this.texts.length) return pythonUTF8(this.texts.subarray(start, end));
    }
    throw protocolError(`the text at ${offset} does not fit in the text library of ${this.texts.length} bytes`);
  }
}

export function parseTextLists(items: Item[], languageID: number): TextList[] {
  const lib = new TextLibrary(exploredObject(items, idTextListsBase + languageID), 2);
  return lib.records(0, textTableHeaderSize, 2).map(([number, index]) => ({
    number,
    languageID,
    texts: new Map(lib.records(1, index, 2).map(([value, text]) => [value, lib.text(text)])),
  }));
}

/** The texts of each alarm by its id, as Alarm.cpuAlarmID. */
export function parseAlarmTexts(items: Item[], languageID: number): Map<bigint, AlarmTexts> {
  const lib = new TextLibrary(exploredObject(items, idAlarmTextsBase + languageID), 3);
  const out = new Map<bigint, AlarmTexts>();
  for (const [block, alarms] of lib.records(0, textTableHeaderSize, 4)) {
    for (const [alarm, kinds] of lib.records(1, alarms, 2)) {
      const texts = new Array<string>(lastAdditionalTextKind + 1).fill("");
      for (const [kind, text] of lib.records(2, kinds, 1)) {
        // 255 is no text but a number of unknown meaning.
        if (kind <= lastAdditionalTextKind) texts[kind] = lib.text(text);
      }
      const [infoText, alarmText, ...additionalTexts] = texts as [string, string, ...string[]];
      out.set((BigInt(block) << 32n) | BigInt(alarm * 65536), { languageID, infoText, alarmText, additionalTexts });
    }
  }
  return out;
}

export function parseLanguages(items: Item[]): number[] {
  const container = exploredObject(items, idNativeTheTextContainer);
  const found = new Set<number>();
  const v = container.attributes.get(idTextContainerLanguages);
  if (v) {
    let elements = [v];
    if (v.kind === ValueKind.Array) {
      const size = arrayElementSize(v.datatype);
      elements = Array.from(
        { length: v.raw.length / size },
        (_, i) => new Value({ datatype: v.datatype, raw: v.raw.subarray(i * size, (i + 1) * size) }),
      );
    }
    for (const e of elements) {
      const n = pythonInt(e);
      if (n !== undefined && n >= 0n && n <= 0xffffffffn) found.add(Number(n));
    }
  }
  for (const child of container.children)
    if (child.relationID >>> 16 === idLanguageTextsBase >>> 16) found.add(child.relationID & 0xffff);
  found.delete(0);
  return [...found];
}

export function parseTextListNames(items: Item[]): Map<string, number> {
  const out = new Map<string, number>();
  const data = exploredObject(items, idSystemDiagnostics).blob(idTextListNames);
  if (!data || data.length === 0) return out;
  const count = data.length < 4 ? 1 : readU32(data);
  const names = 4 + 4 * count;
  if (names > data.length) throw protocolError(`the text list names do not fit in ${data.length} bytes`);
  for (let at = 4; at < names; at += 4) {
    const number = readU16(data, at);
    const start = names + readU16(data, at + 2);
    const end = data.indexOf(0, start);
    if (end < 0 || start > data.length) throw protocolError(`the name of text list ${number} has no end`);
    out.set(pythonUTF8(data.subarray(start, end)), number);
  }
  return out;
}

/** An alarm class of the TIA project. */
export interface AlarmClass {
  /** The id alarms use for it (AlarmHMIInfo.alarmClass). */
  id: bigint;
  name: string;
  /** Undefined when the PLC does not say. */
  priority: bigint | undefined;
  /** Whether its alarms must be acknowledged; undefined when the PLC does not say. */
  acknowledge: boolean | undefined;
  /** Its names by LCID. */
  displayNames: Map<number, string>;
  shortNames: Map<number, string>;
}

function alarmClassOf(element: XmlNode): AlarmClass {
  const priority = element.get("Prio");
  const acknowledge = element.get("Ack");
  const names = (tag: string): Map<number, string> =>
    new Map(
      element.findAll(tag).map((text) => {
        const languageID = pyInt(text.getDefault("LCID", "0"), 10);
        if (languageID < 0n || languageID > 0xffffffffn) throw new Error(`${languageID} is not an LCID`);
        return [Number(languageID), text.text];
      }),
    );
  return {
    id: pyInt(element.getDefault("Id", ""), 10),
    name: element.getDefault("Name", ""),
    priority: priority === undefined ? undefined : pyInt(priority, 10),
    acknowledge: acknowledge === undefined ? undefined : acknowledge.toLowerCase() === "true" || acknowledge === "1",
    displayNames: names("DisplayName"),
    shortNames: names("ShortName"),
  };
}

/** The classes every TIA project has. A PLC lists only the classes its blocks use. */
const standardAlarmClasses = (): AlarmClass[] =>
  (
    [
      [33n, "Acknowledgement", true],
      [34n, "No Acknowledgement", false],
    ] as const
  ).map(([id, name, acknowledge]) => ({
    id,
    name,
    priority: 0n,
    acknowledge,
    displayNames: new Map(),
    shortNames: new Map(),
  }));

/**
 * The classes of the blocks' attribute 7853, a sparse array of XML documents of which one is an AlarmClassList, by id.
 * Of a class listed twice the last one counts, with the names of both.
 */
export function parseAlarmClasses(items: Item[]): AlarmClass[] {
  const classes = new Map(standardAlarmClasses().map((c) => [c.id, c]));
  for (const o of exploredObject(items, P.IDNativeThePLCProgram).walk()) {
    for (const document of sparseBlobs(o.attributes.get(idBlockAlarmDescription))) {
      if (!Buffer.from(document).includes("<AlarmClassList")) continue;
      try {
        for (const element of parseXML(strictText(document) ?? "").findAll("AlarmClass")) {
          const found = alarmClassOf(element);
          const known = classes.get(found.id);
          if (known) {
            found.displayNames = new Map([...known.displayNames, ...found.displayNames]);
            found.shortNames = new Map([...known.shortNames, ...found.shortNames]);
          }
          classes.set(found.id, found);
        }
      } catch (e) {
        throw protocolError(`the alarm classes of block ${hex8(o.relationID)}: ${(e as Error).message}`);
      }
    }
  }
  return [...classes.values()].sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
}
