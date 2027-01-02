import { ItemKind, type Item } from "./tree.js";
import type { VartypeElement } from "./typeinfo.js";
import { validUtf8 } from "./bytes.js";

// Tag names to LID paths, as s7commplus-lean Symbols.lean and s7commplus typeinfo build_tree and
// build_flat_list resolve them. A symbolic read addresses a variable by its access area and a path of LIDs.
// The type information gives, for each type object, its members' LIDs, names and offset-info selectors; a
// data block's LID 1 holds the relation id of the type object that describes it.
//
//   - a member contributes its LID;
//   - a struct member (offset-info selectors 5, 12, 15 and 0) continues in the type object its offset info
//     names;
//   - an array element (selectors 3, 10, 4, 11 and, for arrays of structs, 6, 13, 7, 14) contributes its
//     access id: the element's position, counted from 0 with the first dimension fastest; rows of a
//     multi-dimensional BOOL array start on a multiple of 8;
//   - an element of an array of structs contributes its access id and 1, then continues in the struct's
//     type object.

/**
 * A type object of the type-information container: its relation id (the type-info id a data block's LID 1
 * holds) and its members, in the order of its vartype and varname lists.
 */
export interface TypeObject {
  relationID: number;
  vartypes: VartypeElement[];
  varnames: Uint8Array[];
}

/** Every object of the trees that carries a vartype list, in the order the objects close. */
export function collectTypeObjects(items: Item[]): TypeObject[] {
  const stack: TypeObject[] = [];
  const done: TypeObject[] = [];
  for (const it of items) {
    const top = stack[stack.length - 1];
    switch (it.kind) {
      case ItemKind.ObjectStart:
        stack.push({ relationID: it.relationID, vartypes: [], varnames: [] });
        break;
      case ItemKind.Vartypes:
        if (top) top.vartypes = it.vartypes;
        break;
      case ItemKind.Varnames:
        if (top) top.varnames = it.varnames;
        break;
      case ItemKind.ObjectEnd:
        if (top) {
          if (top.vartypes.length > 0) done.push(top);
          stack.pop();
        }
    }
  }
  return done;
}

/**
 * A name as text: UTF-8, or, when it is not UTF-8, each byte above 0x7F shown as U+FFFD (s7commplus-lean
 * nameText).
 */
export function nameText(name: Uint8Array): string {
  if (validUtf8(name)) return Buffer.from(name).toString("utf8");
  let out = "";
  for (const c of name) out += c < 0x80 ? String.fromCharCode(c) : "\ufffd";
  return out;
}

interface Member {
  element: VartypeElement;
  name: string;
}

/** A type object's vartypes paired with its names; a member without a name is "". */
function membersOf(t: TypeObject): Member[] {
  return t.vartypes.map((element, i) => ({ element, name: i < t.varnames.length ? nameText(t.varnames[i]!) : "" }));
}

interface Dimension {
  lower: number;
  count: number;
}

enum ShapeKind {
  Scalar,
  Struct,
  Array,
  Unsupported,
}

/** What a member is, as its offset-info selector says. */
interface Shape {
  kind: ShapeKind;
  /** Struct: its type object. */
  typeID: number;
  dimensions: Dimension[];
  total: number;
  /** The element type object of an array of structs. */
  elementType: number | undefined;
  selector: number;
}

export function le32At(b: Uint8Array, i: number): number {
  if (i + 4 > b.length) return 0;
  return (b[i]! | (b[i + 1]! << 8) | (b[i + 2]! << 16) | (b[i + 3]! << 24)) >>> 0;
}

const leInt32 = (b: Uint8Array, i: number): number => le32At(b, i) | 0;

/**
 * The dimensions in use of a multi-dimensional array: six lower bounds from byte 20 and six counts from
 * byte 44, of which the nonzero ones count.
 */
function multiDimensions(info: Uint8Array): Dimension[] {
  const all: Dimension[] = [];
  let used = 0;
  for (let axis = 0; axis < 6; axis++) {
    all.push({ lower: leInt32(info, 20 + 4 * axis), count: le32At(info, 44 + 4 * axis) });
    if (all[axis]!.count > 0) used++;
  }
  return all.slice(0, used);
}

function shapeOf(e: VartypeElement): Shape {
  const info = e.offsetInfo;
  const one = [{ lower: leInt32(info, 12), count: le32At(info, 16) }];
  const total = le32At(info, 16);
  const base: Shape = {
    kind: ShapeKind.Scalar,
    typeID: 0,
    dimensions: [],
    total: 0,
    elementType: undefined,
    selector: 0,
  };
  const k = e.kind();
  switch (k) {
    case 1:
    case 8:
    case 2:
    case 9:
      return base;
    case 3:
    case 10:
      return { ...base, kind: ShapeKind.Array, dimensions: one, total };
    case 4:
    case 11:
      return { ...base, kind: ShapeKind.Array, dimensions: multiDimensions(info), total };
    case 5:
    case 12:
    case 15:
    case 0:
      return { ...base, kind: ShapeKind.Struct, typeID: le32At(info, 12) };
    case 6:
    case 13:
      return { ...base, kind: ShapeKind.Array, dimensions: one, total, elementType: le32At(info, 28) };
    case 7:
    case 14:
      return {
        ...base,
        kind: ShapeKind.Array,
        dimensions: multiDimensions(info),
        total,
        elementType: le32At(info, 76),
      };
  }
  return { ...base, kind: ShapeKind.Unsupported, selector: k };
}

/** BOOL and BBOOL, whose multi-dimensional rows are padded to 8. */
/**
 * Whether symbols() lists a leaf of this software datatype as a readable tag (s7commplus
 * typeinfo.SUPPORTED_SOFTDATATYPES). Containers and markers, such as a MultiFB (21) member that a technology
 * object's DB holds, and leaves such as TIMER, COUNTER or a BLOCK_* type are left out.
 */
export function isBrowsedType(c: number): boolean {
  return (
    (c >= 1 && c <= 14 && c !== 13) ||
    [19, 20, 22, 40, 61, 62, 134, 192, 193, 200, 201].includes(c) ||
    (c >= 48 && c <= 55) ||
    (c >= 64 && c <= 66) ||
    (c >= 128 && c <= 130) ||
    (c >= 144 && c <= 156) ||
    (c >= 160 && c <= 164) ||
    (c >= 168 && c <= 171) ||
    (c >= 173 && c <= 175) ||
    (c >= 195 && c <= 197) ||
    (c >= 208 && c <= 210)
  );
}

const isBoolType = (softDatatype: number): boolean => softDatatype === 1 || softDatatype === 40;

function rowWidth(padded: boolean, dims: Dimension[]): number {
  if (dims.length >= 2) {
    const count = dims[0]!.count;
    return padded && count % 8 !== 0 ? Math.floor((count + 7) / 8) * 8 : count;
  }
  return dims.length === 1 ? dims[0]!.count : 0;
}

/**
 * The access id of the element at positions (each counted from 0, first dimension first): the first
 * dimension fastest, rows rowWidth apart.
 */
function accessID(padded: boolean, dims: Dimension[], positions: number[]): number {
  if (dims.length === 0 || positions.length === 0) return 0;
  let value = 0;
  let stride = 1;
  for (let i = 1; i < dims.length && i < positions.length; i++) {
    value += positions[i]! * stride;
    stride *= dims[i]!.count;
  }
  return (positions[0]! + rowWidth(padded, dims) * value) >>> 0;
}

function findType(types: TypeObject[], id: number): TypeObject | undefined {
  return types.find((t) => t.relationID === id);
}

interface NameStep {
  name: string;
  indices: number[];
}

/**
 * Splits A.B[1].C[2,3] into steps. A step may be empty: s7commplus names a member without a name "", so its
 * tags read Alarm..Id.
 */
function parseName(text: string): NameStep[] | undefined {
  const steps: NameStep[] = [];
  for (const part of text.split(".")) {
    const pieces = part.split("[");
    if (pieces.length === 1) {
      steps.push({ name: part, indices: [] });
    } else if (pieces.length === 2) {
      const rest = pieces[1]!;
      if (!rest.endsWith("]")) return undefined;
      const step: NameStep = { name: pieces[0]!, indices: [] };
      for (let index of rest.slice(0, -1).split(",")) {
        index = index.trim();
        if (!/^-?[0-9]+$/.test(index)) return undefined;
        const n = Number(index);
        if (!Number.isSafeInteger(n)) return undefined;
        step.indices.push(n);
      }
      steps.push(step);
    } else {
      return undefined;
    }
  }
  return steps;
}

/** Places indices, written last dimension first as s7commplus labels them, in dims. */
function positionsOf(dims: Dimension[], indices: number[]): number[] | undefined {
  if (indices.length !== dims.length) return undefined;
  const out: number[] = [];
  for (let i = 0; i < dims.length; i++) {
    const d = dims[i]!;
    const p = indices[indices.length - 1 - i]! - d.lower;
    if (p < 0 || p >= d.count) return undefined;
    out.push(p);
  }
  return out;
}

function resolveSteps(types: TypeObject[], fuel: number, typeID: number, steps: NameStep[]): number[] {
  if (fuel === 0) throw new Error("tag name nests too deep");
  if (steps.length === 0) throw new Error("empty tag name");
  const t = findType(types, typeID);
  if (!t) throw new Error(`no type object ${typeID}`);
  const st = steps[0]!;
  const rest = steps.slice(1);
  const m = membersOf(t).find((m) => m.name === st.name);
  if (!m) throw new Error(`no member ${st.name}`);
  const element = m.element;
  const continueIn = (head: number[], next: number): number[] => {
    if (rest.length === 0) {
      if (findType(types, next)) throw new Error(`${st.name} is a struct`);
      return head;
    }
    return [...head, ...resolveSteps(types, fuel - 1, next, rest)];
  };
  const sh = shapeOf(element);
  if (sh.kind === ShapeKind.Unsupported) throw new Error(`${st.name} has offset-info selector ${sh.selector}`);
  if (sh.kind === ShapeKind.Scalar && st.indices.length === 0) {
    if (rest.length !== 0) throw new Error(`${st.name} has no members`);
    return [element.lid()];
  }
  if (sh.kind === ShapeKind.Struct && st.indices.length === 0) return continueIn([element.lid()], sh.typeID);
  if (sh.kind === ShapeKind.Array && st.indices.length > 0) {
    const places = positionsOf(sh.dimensions, st.indices);
    if (!places) throw new Error(`index out of range for ${st.name}`);
    const padded = sh.dimensions.length > 1 && isBoolType(element.softDatatype());
    const id = accessID(padded, sh.dimensions, places);
    if (sh.elementType === undefined) {
      if (rest.length !== 0) throw new Error(`${st.name} has no members`);
      return [element.lid(), id];
    }
    return continueIn([element.lid(), id, 1], sh.elementType);
  }
  if (sh.kind === ShapeKind.Array) throw new Error(`${st.name} is an array: give an index`);
  throw new Error(`${st.name} is not an array`);
}

/** The LIDs of a tag inside the data block (or other area) whose type object is typeID. */
export function resolveName(types: TypeObject[], typeID: number, name: string): number[] {
  const steps = parseName(name);
  if (!steps) throw new Error(`cannot parse tag name ${name}`);
  return resolveSteps(types, steps.length + 1, typeID, steps);
}

/** A leaf of a data block's symbol tree: its name below the block, its LIDs and its software datatype. */
export interface Leaf {
  name: string;
  lids: number[];
  softDatatype: number;
  /** The declared length of a STRING or WSTRING (0: unknown). */
  stringLength: number;
  /** The flags of the block's own member that holds the leaf. */
  declared: DeclaredFlags;
}

/**
 * What TIA Portal's block editor shows for a member's declaration. For a leaf inside a struct, UDT, array or FB instance
 * they are those of the block's own member, whatever the flags in the reusable type say.
 */
export interface DeclaredFlags {
  /** The value is kept when the CPU loses power. */
  retain: boolean;
  /** "Accessible from HMI/OPC UA/Web API". */
  accessible: boolean;
  /** "Writable from HMI/OPC UA/Web API". The PLC does not refuse a write without it. */
  writable: boolean;
  /** "Visible in HMI engineering". */
  visible: boolean;
}

function declaredFlags(e: VartypeElement): DeclaredFlags {
  const attributes = e.attributeFlags();
  return {
    retain: (e.bitOffsetFlags() & 0x80) !== 0,
    accessible: (attributes & 0x200) !== 0,
    writable: (attributes & 0x600) === 0x200,
    visible: (attributes & 0xa00) === 0xa00,
  };
}

/**
 * The declared length a member's offset info gives (s7commplus OffsetInfo.unspecified1): the struct-member
 * String form (2) sends its two u16 fields swapped, and the plain form (1, 8) has none.
 */
function stringLength(e: VartypeElement): number {
  const info = e.offsetInfo;
  let at = 0;
  switch (e.kind()) {
    case 1:
    case 8:
      return 0;
    case 2:
      at = 2;
  }
  if (at + 2 > info.length) return 0;
  return info[at]! | (info[at + 1]! << 8);
}

/** The label of an array element: the indices, last dimension first. */
function elementLabel(dims: Dimension[], places: number[]): string {
  const parts: string[] = new Array(dims.length);
  dims.forEach((d, i) => {
    parts[dims.length - 1 - i] = String(d.lower + places[i]!);
  });
  return "[" + parts.join(",") + "]";
}

/** Every element position of an array, the first dimension fastest, at most limit of them. */
function allPositions(dims: Dimension[], limit: number): number[][] {
  if (dims.length === 0) return [[]];
  const out: number[][] = [];
  for (const rest of allPositions(dims.slice(1), -1)) {
    for (let i = 0; i < dims[0]!.count; i++) {
      if (limit >= 0 && out.length >= limit) return out;
      out.push([i, ...rest]);
    }
  }
  return out;
}

function leavesOf(
  types: TypeObject[],
  fuel: number,
  typeID: number,
  prefix: string,
  lidPrefix: number[],
  outer?: DeclaredFlags,
): Leaf[] {
  if (fuel === 0) return [];
  const t = findType(types, typeID);
  if (!t) return [];
  const out: Leaf[] = [];
  for (const m of membersOf(t)) {
    const e = m.element;
    const path = prefix + "." + m.name;
    const lids = [...lidPrefix, e.lid()];
    const declared = outer ?? declaredFlags(e);
    const leaf = (name: string, lids: number[]): Leaf => ({
      name,
      lids,
      softDatatype: e.softDatatype(),
      stringLength: stringLength(e),
      declared,
    });
    const into = (next: number, name: string, lids: number[]): Leaf[] =>
      findType(types, next) ? leavesOf(types, fuel - 1, next, name, lids, declared) : [leaf(name, lids)];
    const sh = shapeOf(e);
    switch (sh.kind) {
      case ShapeKind.Scalar:
      case ShapeKind.Unsupported:
        out.push(leaf(path, lids));
        break;
      case ShapeKind.Struct:
        out.push(...into(sh.typeID, path, lids));
        break;
      case ShapeKind.Array: {
        const places = allPositions(sh.dimensions, sh.total);
        if (places.length === 0) {
          out.push(leaf(path, lids));
          continue;
        }
        const padded = sh.dimensions.length > 1 && isBoolType(e.softDatatype());
        for (const place of places) {
          const label = path + elementLabel(sh.dimensions, place);
          const id = accessID(padded, sh.dimensions, place);
          if (sh.elementType === undefined) out.push(leaf(label, [...lids, id]));
          else for (const l of into(sh.elementType, label, [...lids, id, 1])) out.push(l);
        }
      }
    }
  }
  return out;
}

/** Every leaf of a data block whose type object is typeID, in s7commplus's order; names start with ".". */
export function leaves(types: TypeObject[], typeID: number): Leaf[] {
  return leavesOf(types, types.length + 1, typeID, "", []);
}

/** An access area and LIDs as s7commplus browse() writes them: in upper-case hex, dotted. */
export function accessSequence(area: number, lids: number[]): string {
  return [area, ...lids].map((v) => v.toString(16).toUpperCase()).join(".");
}
