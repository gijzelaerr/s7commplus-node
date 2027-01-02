import { S7CommPlusError } from "./errors.js";
import { type Item, ItemKind } from "./tree.js";
import { type TypeObject, isBrowsedType, leaves, type DeclaredFlags } from "./symbols.js";

/** The default of ClientOptions.tagCheckInterval: 10 seconds. */
export const defaultTagCheckInterval = 10_000;

/** VARIABLE_TYPE_STRUCT_MODIFICATION_TIME (s7commplus protocol.py), which changes when a type object does. */
export const idTypeModificationTime = 529;

/** A data block of the PLC program. */
export interface DataBlock {
  relationID: number;
  name: string;
  number: number;
}

/** A controller area that symbols() lists after the data blocks, and the type-info id of its tags. */
export interface ProcessArea {
  name: string;
  area: number;
  typeInfo: number;
}

/** The areas s7commplus browse() adds after the data blocks, with their synthetic type-info ids (typeinfo.PROCESS_AREAS). */
export const ProcessAreas: readonly ProcessArea[] = [
  { name: "IArea", area: 80, typeInfo: 0x90010000 },
  { name: "QArea", area: 81, typeInfo: 0x90020000 },
  { name: "MArea", area: 82, typeInfo: 0x90030000 },
  { name: "S7Timers", area: 84, typeInfo: 0x90050000 },
  { name: "S7Counters", area: 83, typeInfo: 0x90060000 },
];

/** A tag of a data block or process area, as symbols() lists it. */
export interface SymbolInfo {
  name: string;
  area: number;
  lids: number[];
  softDatatype: number;
  stringLength: number;
  /** What TIA Portal's block editor shows for the tag. */
  declared: DeclaredFlags;
}

/** The tags of a data block or process area that are of a type s7commplus browse() lists. */
export function rootSymbols(name: string, area: number, typeID: number, types: TypeObject[]): SymbolInfo[] {
  return leaves(types, typeID)
    .filter((leaf) => isBrowsedType(leaf.softDatatype))
    .map((leaf) => ({
      name: name + leaf.name,
      area,
      lids: leaf.lids,
      softDatatype: leaf.softDatatype,
      stringLength: leaf.stringLength,
      declared: leaf.declared,
    }));
}

/** Reads what tag names are resolved from. */
export interface TagSource {
  dataBlocks(): Promise<DataBlock[]>;
  /** The type objects and, by relation id, the modification time of each that reports one. */
  typeObjects(): Promise<{ types: TypeObject[]; times: Map<number, string> }>;
  /** The type-info id of each access area, or its error. */
  typeIDs(areas: number[]): Promise<(number | Error)[]>;
  /** One type object's modification time; undefined when the PLC does not give it. */
  typeTime(typeID: number): Promise<string | undefined>;
}

/** A data block or process area in the catalog. */
export interface TagRoot {
  readonly name: string;
  readonly area: number;
  readonly process: boolean;
  /** Read when the root is first used, or why it could not be; process areas have a fixed one. */
  typeID?: number | Error;
  /** When the root was last compared with the PLC (performance.now()). */
  checked: number;
  symbols?: SymbolInfo[];
}

type Match = (root: TagRoot) => boolean;

/**
 * Keeps what tag names resolve to, so that a name does not cost an EXPLORE of the PLC's type information each time.
 * A name's address says nothing about the program it was read from, and the PLC does not check it: after a download
 * it may be another variable's. So the blocks a call names are compared with the PLC again: before every write, and
 * before a read when the last comparison is older than the interval.
 *
 * What is compared is the data-block list, each named block's type-info id and the modification time of its type
 * object; when the PLC does not give that time, all type information is read again. As in s7commplus, a change that
 * shows in none of them (such as one in a nested type alone) goes unseen until refreshTagCatalog.
 *
 * It has no lock: the client runs one use at a time.
 */
export class TagCatalog {
  types: TypeObject[] = [];
  private loaded = false;
  private generation = 0;
  private listed = 0;
  private blocks = "";
  private roots: TagRoot[] = [];
  private times = new Map<number, string>();
  /**
   * The types whose time the PLC gives in the whole type information but not when asked for it alone. A comparison
   * that needs one reads everything again.
   */
  private silent = new Set<number>();

  constructor(private readonly src: TagSource) {}

  /** Makes the next use read everything again. */
  clear(): void {
    this.loaded = false;
    this.silent.clear();
  }

  private async load(): Promise<void> {
    this.loaded = false;
    const blocks = await this.src.dataBlocks();
    const now = performance.now();
    const { types, times } = await this.src.typeObjects();
    this.blocks = JSON.stringify(blocks);
    this.types = types;
    this.times = times;
    this.listed = now;
    this.roots = [
      ...blocks
        .filter((b) => b.number !== 0 && b.relationID !== 0)
        .map((b) => ({ name: b.name, area: b.relationID, process: false, checked: now })),
      ...ProcessAreas.map((a) => ({ name: a.name, area: a.area, process: true, typeID: a.typeInfo, checked: now })),
    ];
    this.loaded = true;
  }

  /**
   * The roots that match says a call needs, after loading the catalog or comparing them with the PLC when the last
   * comparison is older than maxAge (negative: never). fresh says that everything returned was read or compared in
   * this call.
   */
  async use(generation: number, maxAge: number, match: Match): Promise<{ roots: TagRoot[]; fresh: boolean }> {
    let fresh = false;
    if (!this.loaded) {
      this.generation = generation;
      await this.load();
      fresh = true;
    } else if (maxAge >= 0) {
      const reconnected = this.generation !== generation;
      // The PLC may have been given another program while it was gone.
      if (reconnected) maxAge = 0;
      const changed = await this.changed(maxAge, match);
      if (changed) await this.load();
      fresh = changed || maxAge === 0;
      if (reconnected) {
        for (const r of this.roots) if (!match(r)) r.checked = -Infinity;
        this.generation = generation;
      }
    }
    const roots = this.roots.filter(match);
    await this.readTypeIDs(roots);
    return { roots, fresh };
  }

  /** Compares the block list and the matching roots with the PLC. */
  private async changed(maxAge: number, match: Match): Promise<boolean> {
    const due = (last: number) => performance.now() - last >= maxAge;
    if (due(this.listed)) {
      if (JSON.stringify(await this.src.dataBlocks()) !== this.blocks) return true;
      this.listed = performance.now();
    }
    const roots = this.roots.filter((r) => match(r) && due(r.checked));
    const known = roots.filter((r) => !r.process && typeof r.typeID === "number");
    if (known.length > 0) {
      const ids = await this.src.typeIDs(known.map((r) => r.area));
      if (known.some((r, i) => r.typeID !== ids[i])) return true;
    }
    await this.readTypeIDs(roots);
    for (const r of roots) {
      if (typeof r.typeID === "number") {
        const seen = this.times.get(r.typeID);
        if (seen === undefined || this.silent.has(r.typeID)) return true;
        const current = await this.src.typeTime(r.typeID);
        if (current !== seen) {
          if (current === undefined) this.silent.add(r.typeID);
          return true;
        }
      }
      r.checked = performance.now();
    }
    return false;
  }

  /** Reads the type-info ids not known yet. */
  private async readTypeIDs(roots: TagRoot[]): Promise<void> {
    const unknown = roots.filter((r) => typeof r.typeID !== "number");
    if (unknown.length === 0) return;
    const ids = await this.src.typeIDs(unknown.map((r) => r.area));
    unknown.forEach((r, i) => (r.typeID = ids[i]!));
  }

  /** A root's tags; they are kept. */
  symbolsOf(r: TagRoot): SymbolInfo[] {
    if (r.symbols) return r.symbols;
    if (typeof r.typeID !== "number" || r.typeID === 0) return [];
    return (r.symbols = rootSymbols(r.name, r.area, r.typeID, this.types));
  }

  /**
   * Runs find on the roots that match, and once more on roots just compared with the PLC when it fails on older ones.
   */
  async find<T>(generation: () => number, maxAge: number, match: Match, find: (roots: TagRoot[]) => T): Promise<T> {
    const { roots, fresh } = await this.use(generation(), maxAge, match);
    try {
      return find(roots);
    } catch (e) {
      if (fresh || maxAge < 0 || !(e instanceof S7CommPlusError)) throw e;
    }
    return find((await this.use(generation(), 0, match)).roots);
  }
}

/**
 * The modification time of each object that has one, by relation id: its datatype and bytes, which are only compared.
 */
export function typeTimes(items: Item[]): Map<number, string> {
  const times = new Map<number, string>();
  const stack: number[] = [];
  for (const it of items) {
    if (it.kind === ItemKind.ObjectStart) stack.push(it.relationID);
    else if (it.kind === ItemKind.ObjectEnd) stack.pop();
    else if (it.kind === ItemKind.Attribute && it.id === idTypeModificationTime && stack.length > 0) {
      times.set(stack.at(-1)!, `${it.value.datatype}:${Buffer.from(it.value.bytes()).toString("hex")}`);
    }
  }
  return times;
}

/** Whether a tag, struct or array name lies in the root called root. */
export function inRoot(name: string, root: string): boolean {
  return name.startsWith(root) && (name.length === root.length || ".[".includes(name[root.length]!));
}
