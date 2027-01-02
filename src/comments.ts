import {
  BlockInterfaceError,
  IdIndex,
  type BlockInterface,
  type InterfaceMember,
  interfaceKinds,
  kindLineComments,
  kindTagComments,
  kindTagInterface,
  parseBlockInterface,
  parseTagInterface,
  resolveIDPath,
} from "./blockinterface.js";
import { Cursor } from "./cursor.js";
import { type PresetStream, type ZlibDictionaries, presetStreams } from "./explorexml.js";
import { decodeObjectName, IDDBClassRelationArea } from "./program.js";
import { ElementStartOfObject, IDDBClass, IDObjectVariableTypeName } from "./protocol.js";
import { Item, ItemKind, decodeTrees } from "./tree.js";
import { protocolError } from "./errors.js";
import { type XmlNode, parseXML } from "./xmltree.js";

/** Attribute ids of the interface and comment documents of a block. */
export const IDDataInterfaceInterfaceDescription = 2544;
export const IDDataInterfaceLineComments = 2546;
export const IDFBClass = 2578;
export const IDFCClass = 2579;
export const IDUDTClass = 3932;

/** The attributes getComments explores the program with: each object's name, interface and comments. */
export const CommentAttributes = [
  IDObjectVariableTypeName,
  IDDataInterfaceInterfaceDescription,
  IDDataInterfaceLineComments,
];

/** The name browse() gives the tags of each process area, by the area's RelationId. */
const processAreaNames: ReadonlyMap<number, string> = new Map([
  [80, "IArea"],
  [81, "QArea"],
  [82, "MArea"],
  [84, "S7Timers"],
  [83, "S7Counters"],
]);

/** A comment in one language, e.g. {language: "en-US", text: "Motor speed"}. */
export interface CommentText {
  language: string;
  text: string;
}

/** An ordered {language: text} map; a language set again keeps its place. */
type Texts = CommentText[];

function withTexts(t: Texts | undefined, more: Texts): Texts {
  const out = (t ?? []).map((x) => ({ ...x }));
  for (const m of more) {
    const found = out.find((x) => x.language === m.language);
    if (found) found.text = m.text;
    else out.push({ ...m });
  }
  return out;
}

/** An ordered {name: texts} map. */
export class CommentMap {
  names: string[] = [];
  byKey = new Map<string, Texts>();

  set(name: string, t: Texts): void {
    if (!this.byKey.has(name)) this.names.push(name);
    this.byKey.set(name, t);
  }
}

export interface BlockComments {
  iface: BlockInterface;
  /** The LineComm texts by id path; a process area's TagLineComm texts by LID. */
  lineComments: CommentMap;
}

export function blockCommentsFor(streams: PresetStream[]): BlockComments {
  let iface: BlockInterface = { members: [], source: "", references: [], kind: "" };
  for (const kind of interfaceKinds) {
    const s = streams.find((x) => x.kind === kind);
    if (s) {
      iface = parseBlockInterface(s.text, 250_000, 64);
      break;
    }
  }
  return { iface, lineComments: parseComments(streams, kindLineComments, "Path") };
}

export function areaCommentsFor(streams: PresetStream[]): BlockComments {
  const docs = streams.filter((s) => s.kind === kindTagInterface).map((s) => s.text);
  const tags = parseTagInterface(docs);
  return { iface: tags, lineComments: parseComments(streams, kindTagComments, "RefID") };
}

/**
 * Reads {key: {language: text}} from the Comment entries of the documents of kind; an entry without key, or a
 * DictEntry without text, is skipped.
 */
function parseComments(streams: PresetStream[], kind: string, key: string): CommentMap {
  const docs = [];
  for (const s of streams) {
    if (s.kind !== kind) continue;
    try {
      docs.push(parseXML(s.text));
    } catch (e) {
      throw new BlockInterfaceError(
        `malformed block document: ${kind} document is not well-formed XML: ${(e as Error).message}`,
      );
    }
  }
  return lineCommentsOf(docs, key);
}

/** Reads {key: {language: text}} from the Comment entries of docs, in order. */
export function lineCommentsOf(docs: XmlNode[], key: string): CommentMap {
  const out = new CommentMap();
  for (const root of docs) {
    for (const comment of root.iter("Comment")) {
      const value = comment.get(key);
      if (value === undefined) continue;
      let t: Texts = [];
      for (const entry of comment.iter("DictEntry")) {
        if (entry.hasText) t = withTexts(t, [{ language: entry.getDefault("Language", ""), text: entry.text }]);
      }
      if (t.length > 0) out.set(value, withTexts(out.byKey.get(value), t));
    }
  }
  return out;
}

interface ExploreObject {
  rid: number;
  classID: number;
  attributes: Map<number, Uint8Array>;
  children: ExploreObject[];
}

/** Builds the object trees of decoded items. */
function exploreObjects(items: Item[]): ExploreObject[] {
  const top: ExploreObject[] = [];
  const stack: ExploreObject[] = [];
  let depth = 0;
  for (const it of items) {
    switch (it.kind) {
      case ItemKind.ObjectStart: {
        const o: ExploreObject = { rid: it.relationID, classID: it.classID, attributes: new Map(), children: [] };
        const parent = stack[stack.length - 1];
        if (parent) parent.children.push(o);
        else top.push(o);
        stack.push(o);
        break;
      }
      case ItemKind.ObjectEnd:
        stack.pop();
        break;
      case ItemKind.Attribute:
        if (depth === 0 && stack.length > 0) stack[stack.length - 1]!.attributes.set(it.id, it.value.bytes());
        break;
      case ItemKind.AttributeStruct:
      case ItemKind.MemberStruct:
        depth++;
        break;
      case ItemKind.StructEnd:
        depth--;
        break;
      default:
        break;
    }
  }
  return top;
}

/** An object add takes: a process area, or a data block, FB or UDT with a name. */
interface CommentCandidate {
  rid: number;
  classID: number;
  name: string;
  /** A process area, whatever its class. */
  area: boolean;
  /** A data block, which resolve starts from. */
  root: boolean;
  /** The bytes of CommentAttributes, empty for one the object lacks. */
  documents: Uint8Array[];
}

/** Lists the objects add takes from decoded items, breadth first. */
export function commentCandidates(items: Item[]): CommentCandidate[] {
  const out: CommentCandidate[] = [];
  let objects = exploreObjects(items);
  while (objects.length > 0) {
    const obj = objects[0]!;
    objects = [...objects.slice(1), ...obj.children];
    const name = decodeObjectName(obj.attributes.get(IDObjectVariableTypeName) ?? new Uint8Array(0));
    const isArea = processAreaNames.has(obj.rid);
    const isBlock = obj.classID === IDDBClass || obj.classID === IDFBClass || obj.classID === IDUDTClass;
    if (!isArea && !(name !== "" && isBlock)) continue;
    out.push({
      rid: obj.rid,
      classID: obj.classID,
      name,
      area: isArea,
      root: obj.classID === IDDBClass && obj.rid >>> 16 === IDDBClassRelationArea,
      documents: CommentAttributes.map((a) => obj.attributes.get(a) ?? new Uint8Array(0)),
    });
  }
  return out;
}

const hex8 = (v: number): string => v.toString(16).toUpperCase().padStart(8, "0");

/**
 * Gathers the names, interfaces and comments of blocks and process areas from EXPLORE replies, and resolves the
 * comments onto the variable names browse gives (s7commplus CommentCollector). It does no I/O.
 */
export class CommentCollector {
  private roots: string[] = [];
  private rootSeen = new Set<string>();
  private blocks = new Map<string, BlockComments>();
  private areaOrder: number[] = [];
  private areas = new Map<number, BlockComments>();
  /** The objects whose interface or comment document is corrupt. */
  skipped: Error[] = [];

  constructor(private dicts: ZlibDictionaries) {}

  /** Records a data block that resolve starts from (the oracle's direct feed). */
  addRoot(name: string): void {
    if (!this.rootSeen.has(name)) {
      this.rootSeen.add(name);
      this.roots.push(name);
    }
  }

  /** Sets the comments of a block (the oracle's direct feed). */
  setBlock(name: string, bc: BlockComments): void {
    this.blocks.set(name, bc);
  }

  /** Sets the comments of a process area (the oracle's direct feed). */
  setArea(rid: number, bc: BlockComments): void {
    if (!this.areas.has(rid)) this.areaOrder.push(rid);
    this.areas.set(rid, bc);
  }

  /**
   * Takes the blocks and process areas of an EXPLORE reply (its payload, starting with the return value), at any
   * depth. An object added again with its documents replaces the one added before. A malformed reply adds nothing.
   */
  add(payload: Uint8Array): void {
    const c = new Cursor(payload);
    let candidates: CommentCandidate[] = [];
    try {
      c.vu64();
      const start = payload.subarray(c.offset).indexOf(ElementStartOfObject);
      if (start >= 0) candidates = commentCandidates(decodeTrees(payload.subarray(c.offset + start)));
    } catch (e) {
      throw protocolError(`EXPLORE payload is truncated or malformed: ${(e as Error).message}`);
    }
    for (const obj of candidates) {
      const name = obj.name;
      if (obj.root && !this.rootSeen.has(name)) {
        this.rootSeen.add(name);
        this.roots.push(name);
      }
      const streams: PresetStream[] = [];
      for (const document of obj.documents) streams.push(...presetStreams(document, this.dicts));
      if (streams.length === 0) continue;
      try {
        if (obj.area) {
          const bc = areaCommentsFor(streams);
          if (!this.areas.has(obj.rid)) this.areaOrder.push(obj.rid);
          this.areas.set(obj.rid, bc);
        } else {
          this.blocks.set(name, blockCommentsFor(streams));
        }
      } catch (e) {
        this.skipped.push(new Error(`comments of object 0x${hex8(obj.rid)}: ${(e as Error).message}`));
      }
    }
  }

  /**
   * Resolves the comments of the data blocks and process areas added so far onto variable names. A member typed
   * with a UDT or FB takes that block's comments, and a DB those of its FB or UDT; the block's own comments win,
   * language by language. Every typed member gets a copy, so maxComments bounds the names over every block and
   * copy and maxDepth the nesting of blocks typed with blocks.
   */
  resolve(maxComments: number, maxDepth: number): Comments {
    const r = new CommentResolver(this.blocks, maxComments, maxDepth);
    const result = new CommentMap();
    for (const name of this.roots) {
      if (!this.blocks.has(name)) continue;
      const block = r.block(name);
      for (const path of block.names) result.set(`${name}.${path}`, block.byKey.get(path)!);
    }
    for (const rid of this.areaOrder) {
      const area = r.comments(this.areas.get(rid)!);
      for (const path of area.names) r.merge(result, `${processAreaNames.get(rid)}.${path}`, area.byKey.get(path)!);
    }
    return new Comments(result);
  }
}

class CommentResolver {
  private types = new Map<string, InterfaceMember[]>();
  private find = new IdIndex().find;
  private count = 0;
  private resolving: string[] = [];
  private resolved = new Map<string, CommentMap>();

  constructor(
    private blocks: Map<string, BlockComments>,
    private maxComments: number,
    private maxDepth: number,
  ) {
    for (const [name, b] of blocks) this.types.set(name, b.iface.members);
  }

  merge(comments: CommentMap, name: string, t: Texts): void {
    if (!comments.byKey.has(name)) {
      this.count++;
      if (this.count > this.maxComments) throw protocolError(`comments resolve to more than ${this.maxComments} names`);
    }
    comments.set(name, withTexts(comments.byKey.get(name), t));
  }

  block(name: string): CommentMap {
    const done = this.resolved.get(name);
    if (done) return done;
    if (this.resolving.length > this.maxDepth) {
      throw protocolError(`blocks typed with blocks nest deeper than ${this.maxDepth} levels`);
    }
    this.resolving.push(name);
    let m: CommentMap;
    try {
      m = this.comments(this.blocks.get(name)!);
    } finally {
      this.resolving.pop();
    }
    this.resolved.set(name, m);
    return m;
  }

  comments(b: BlockComments): CommentMap {
    const out = new CommentMap();
    const walk = (members: InterfaceMember[], prefix: string): void => {
      for (const m of members) {
        const path = prefix + m.name;
        const typed = m.typedBlock();
        if (typed !== undefined && this.blocks.has(typed) && !this.resolving.includes(typed)) {
          const typedComments = this.block(typed);
          for (const p of typedComments.names) this.merge(out, `${path}.${p}`, typedComments.byKey.get(p)!);
        }
        // The fields of an inline Struct are the block's own; those of a typed member belong to its type.
        if (typed === undefined && m.elementType() === "Struct") walk(m.fields, path + ".");
      }
    };
    walk(b.iface.members, "");
    const sources: CommentMap[] = [];
    const src = b.iface.source !== "" ? this.blocks.get(b.iface.source) : undefined;
    if (src) sources.push(src.lineComments);
    sources.push(b.lineComments);
    for (const lc of sources) {
      for (const idPath of lc.names) {
        const name = resolveIDPath(b.iface.members, idPath, this.types, this.find);
        if (name !== undefined && name !== "") this.merge(out, name, lc.byKey.get(idPath)!);
      }
    }
    return out;
  }
}

interface IndexAt {
  offset: number;
  index: string;
}

/** Splits "DB.m[1].s[2,3]" into "DB.m.s" and each index with its offset in that shape. */
function splitIndexes(name: string): [string, IndexAt[]] {
  let shape = "";
  const indexes: IndexAt[] = [];
  let last = 0;
  for (const m of name.matchAll(/\[[^\]]*\]/g)) {
    shape += name.slice(last, m.index);
    indexes.push({ offset: shape.length, index: m[0] });
    last = m.index + m[0].length;
  }
  shape += name.slice(last);
  return [shape, indexes];
}

/** The comments of a program keyed by the variable names browse returns, e.g. "Motors.speed[1]" or "IArea.Start". */
export class Comments {
  /** The languages any comment has, in the order first seen; the first is the default. */
  languagesPresent: string[] = [];
  private nameList: string[] = [];
  private entries = new Map<string, Texts>();
  private layouts = new Map<string, Map<string, number[]>>();

  constructor(m: CommentMap) {
    const rank = new Map<string, number>();
    for (const name of m.names) {
      for (const t of m.byKey.get(name)!) {
        if (!rank.has(t.language)) {
          rank.set(t.language, this.languagesPresent.length);
          this.languagesPresent.push(t.language);
        }
      }
    }
    for (const name of m.names) {
      const t = m.byKey.get(name)!;
      if (t.length === 0) continue;
      const sorted = [...t].sort((a, b) => rank.get(a.language)! - rank.get(b.language)!);
      this.nameList.push(name);
      this.entries.set(name, sorted);
      const [shape, indexes] = splitIndexes(name);
      const layout = [...new Set(indexes.map((ix) => ix.offset))].sort((a, b) => a - b);
      let byLayout = this.layouts.get(shape);
      if (!byLayout) this.layouts.set(shape, (byLayout = new Map()));
      byLayout.set(layout.join(","), layout);
    }
  }

  /** The names that have a comment, in the order they were resolved. */
  names(): string[] {
    return [...this.nameList];
  }

  get size(): number {
    return this.nameList.length;
  }

  /** The name's own comment in the first of languagesPresent it has. */
  get(name: string): string | undefined {
    return this.entries.get(name)?.[0]?.text;
  }

  /** The name's own comment in each language, in the order of languagesPresent. */
  texts(name: string): CommentText[] {
    return (this.entries.get(name) ?? []).map((x) => ({ ...x }));
  }

  /** The text find returns for each language. */
  languages(name: string): CommentText[] {
    const merged: CommentText[] = [];
    const seen = new Set<string>();
    for (const candidate of this.candidates(name)) {
      for (const t of this.entries.get(candidate) ?? []) {
        if (!seen.has(t.language)) {
          seen.add(t.language);
          merged.push({ ...t });
        }
      }
    }
    return merged;
  }

  /**
   * The comment of a variable, of the array it is an element of, or of its field in every element: "DB.values[3]"
   * falls back to "DB.values" and "DB.motors[1].speed" to "DB.motors.speed", dropping the fewest indexes first, the
   * innermost first. Without a language, the first language of languagesPresent any of these names has wins.
   */
  find(name: string, language = ""): string | undefined {
    const t = this.languages(name);
    if (language !== "") return t.find((x) => x.language === language)?.text;
    for (const present of this.languagesPresent) {
      const x = t.find((y) => y.language === present);
      if (x) return x.text;
    }
    return undefined;
  }

  /** The names find tries for name, best first. */
  candidates(name: string): string[] {
    const [shape, indexes] = splitIndexes(name);
    const offsets = indexes.map((ix) => ix.offset);
    const has = new Set(offsets);
    const layouts: { layout: Set<number>; size: number; dropped: number[] }[] = [];
    for (const layout of this.layouts.get(shape)?.values() ?? []) {
      if (!layout.every((o) => has.has(o))) continue;
      const set = new Set(layout);
      const dropped: number[] = [];
      offsets.forEach((o, i) => {
        if (!set.has(o)) dropped.push(offsets.length - 1 - i);
      });
      dropped.sort((a, b) => a - b);
      layouts.push({ layout: set, size: layout.length, dropped });
    }
    layouts.sort((a, b) => {
      if (a.size !== b.size) return b.size - a.size;
      for (let k = 0; k < a.dropped.length && k < b.dropped.length; k++) {
        if (a.dropped[k] !== b.dropped[k]) return a.dropped[k]! - b.dropped[k]!;
      }
      return a.dropped.length - b.dropped.length;
    });
    return layouts.map((l) => {
      let out = "";
      let last = 0;
      for (const ix of indexes) {
        if (l.layout.has(ix.offset)) {
          out += shape.slice(last, ix.offset) + ix.index;
          last = ix.offset;
        }
      }
      return out + shape.slice(last);
    });
  }
}
