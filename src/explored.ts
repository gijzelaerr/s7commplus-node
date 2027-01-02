import { pythonUTF8 } from "./alarm.js";
import { protocolError } from "./errors.js";
import { pythonInt } from "./notification.js";
import * as P from "./protocol.js";
import { type Item, ItemKind } from "./tree.js";
import { type Value, ValueKind } from "./value.js";

/** Whether a value is a BLOB scalar; s7commplus ignores anything else where it expects one. */
export const isBlob = (v: Value | undefined): v is Value =>
  v !== undefined && v.kind === ValueKind.Scalar && v.datatype === P.TypeBlob;

/** The BLOBs of a sparse array by key; of a repeated key the last one counts. */
export function sparseBlobs(v: Value | undefined): Uint8Array[] {
  if (v === undefined || v.kind !== ValueKind.Sparse) return [];
  const last = new Map(v.entries.map((e) => [e.key, e.value]));
  return [...last]
    .filter(([, value]) => isBlob(value))
    .sort(([a], [b]) => a - b)
    .map(([, value]) => value.raw);
}

/** An object of an EXPLORE reply with its own attributes and the objects in it. */
export class ExploredObject {
  /** The values of its attributes; undefined for a struct. */
  readonly attributes = new Map<number, Value | undefined>();
  readonly children: ExploredObject[] = [];

  constructor(
    readonly relationID: number,
    readonly classID: number,
  ) {}

  /** The object and everything in it, each object before its children. */
  *walk(): Generator<ExploredObject> {
    yield this;
    for (const c of this.children) yield* c.walk();
  }

  /** A BLOB attribute. */
  blob(id: number): Uint8Array | undefined {
    const v = this.attributes.get(id);
    return isBlob(v) ? v.raw : undefined;
  }

  /** A BLOB attribute, or the first BLOB of a sparse array that holds something; empty without one. */
  firstBlob(id: number): Uint8Array {
    return this.blob(id) ?? sparseBlobs(this.attributes.get(id)).find((b) => b.length > 0) ?? new Uint8Array(0);
  }

  /** An unsigned or positive integer attribute. */
  uint(id: number): bigint | undefined {
    const v = this.attributes.get(id);
    if (v === undefined || v.datatype === P.TypeBool) return undefined;
    const n = pythonInt(v);
    return n !== undefined && n >= 0n ? n : undefined;
  }

  bool(id: number): boolean | undefined {
    const v = this.attributes.get(id);
    if (v === undefined || v.kind !== ValueKind.Scalar || v.datatype !== P.TypeBool) return undefined;
    return v.raw[0] !== 0;
  }

  /** A WString attribute; "" without one. */
  text(id: number): string {
    const v = this.attributes.get(id);
    return v !== undefined && v.kind === ValueKind.Scalar && v.datatype === P.TypeWString ? pythonUTF8(v.raw) : "";
  }

  /**
   * A timestamp attribute in nanoseconds since 1970 UTC; undefined without it or for a zero. Like s7commplus it drops
   * the part of a microsecond.
   */
  time(id: number): bigint | undefined {
    const n = this.uint(id);
    return n ? (n / 1000n) * 1000n : undefined;
  }
}

/** The outermost objects of decoded trees. */
function objectTree(items: Item[]): ExploredObject[] {
  const roots: ExploredObject[] = [];
  const open: ExploredObject[] = [];
  for (const it of items) {
    const top = open[open.length - 1];
    if (it.kind === ItemKind.ObjectStart) {
      const o = new ExploredObject(it.relationID, it.classID);
      (top?.children ?? roots).push(o);
      open.push(o);
    } else if (it.kind === ItemKind.ObjectEnd) open.pop();
    else if (it.kind === ItemKind.Attribute) top?.attributes.set(it.id, it.value);
    else if (it.kind === ItemKind.AttributeStruct) top?.attributes.set(it.id, undefined);
  }
  return roots;
}

/** Finds an object by its relation id in the items of an EXPLORE reply. */
export function exploredObject(items: Item[], relationID: number): ExploredObject {
  for (const root of objectTree(items)) for (const o of root.walk()) if (o.relationID === relationID) return o;
  throw protocolError(`EXPLORE reply holds no object 0x${relationID.toString(16).toUpperCase().padStart(8, "0")}`);
}
