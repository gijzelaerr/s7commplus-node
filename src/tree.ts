import { Cursor } from "./cursor.js";
import { DecodeError } from "./errors.js";
import * as P from "./protocol.js";
import { type VartypeElement, readVarnameList, readVartypeList } from "./typeinfo.js";
import { Value, readValue } from "./value.js";

// The object tree, as s7commplus-lean Tree.lean reads it: a flat sequence of items with a stack of open
// objects and structs.
//
//   A1 relation id (big-endian), class id, class flags, attribute id (VLQs) and, when the attribute id is
//      not 0, its flags: start of an object
//   A2: end of an object
//   A3 attribute id and a value: an attribute (a struct value opens a struct)
//   A4 relation id (VLQ) and a big-endian target: a relation
//   AB, AC: the vartype and varname lists of a type object
//   inside a struct: a nonzero key and a value, or 0x00 to close it

/** What a tree Item is. */
export enum ItemKind {
  /** A StartOfObject (A1). */
  ObjectStart,
  /** A TerminatingObject (A2). */
  ObjectEnd,
  /** An attribute and its value. */
  Attribute,
  /** An attribute whose value is a struct. */
  AttributeStruct,
  /** A relation to another object. */
  Relation,
  /** A type object's vartype list. */
  Vartypes,
  /** A type object's varname list. */
  Varnames,
  /** A struct member and its value. */
  Member,
  /** A struct member that is a struct. */
  MemberStruct,
  /** The end of a struct. */
  StructEnd,
}

/** One element of an object tree. */
export class Item {
  kind: ItemKind = ItemKind.ObjectStart;
  /** ObjectStart: the relation id, class id, class flags, attribute id and its flags. */
  relationID = 0;
  classID = 0;
  classFlags = 0;
  attributeID = 0;
  attributeFlags = 0;
  /** Attribute, AttributeStruct, Relation, Member, MemberStruct: the attribute id, relation id or member key. */
  id = 0;
  /** Relation: the target. AttributeStruct, MemberStruct: the struct id. */
  target = 0;
  value: Value = new Value();
  vartypes: VartypeElement[] = [];
  varnames: Uint8Array[] = [];
  /** Offsets into the decoded input: where an attribute's or member's value starts and where the item ends. */
  valueStart = 0;
  end = 0;

  constructor(init?: Partial<Item>) {
    if (init) Object.assign(this, init);
  }
}

export const frameObject = 0;
export const frameStruct = 1;

type Slot = { isStruct: true; structID: number } | { isStruct: false; value: Value };

/** Reads the value after an attribute id or member key: a struct header (0x00 0x17 id) opens a struct. */
function decodeSlot(c: Cursor): Slot {
  if (c.remaining() >= 2 && c.data[c.offset] === 0x00 && c.data[c.offset + 1] === P.TypeStruct) {
    c.offset += 2;
    return { isStruct: true, structID: c.u32() };
  }
  return { isStruct: false, value: readValue(c) };
}

function decodeItem(top: number, c: Cursor): Item {
  const it = decodeItemAt(top, c);
  it.end = c.offset;
  return it;
}

function decodeItemAt(top: number, c: Cursor): Item {
  if (top === frameStruct) {
    const first = c.peek();
    if (first === 0x00) {
      c.offset++;
      return new Item({ kind: ItemKind.StructEnd });
    }
    const key = c.vu32();
    if (key === 0) throw c.fail("struct member key 0");
    const start = c.offset;
    const slot = decodeSlot(c);
    if (slot.isStruct)
      return new Item({ kind: ItemKind.MemberStruct, id: key, target: slot.structID, valueStart: start });
    return new Item({ kind: ItemKind.Member, id: key, value: slot.value, valueStart: start });
  }
  const tag = c.u8();
  switch (tag) {
    case P.ElementStartOfObject: {
      const it = new Item({ kind: ItemKind.ObjectStart });
      it.relationID = c.u32();
      it.classID = c.vu32();
      it.classFlags = c.vu32();
      it.attributeID = c.vu32();
      if (it.attributeID !== 0) it.attributeFlags = c.vu32();
      return it;
    }
    case P.ElementTerminatingObject:
      return new Item({ kind: ItemKind.ObjectEnd });
    case P.ElementAttribute: {
      const id = c.vu32();
      const start = c.offset;
      const slot = decodeSlot(c);
      if (slot.isStruct)
        return new Item({ kind: ItemKind.AttributeStruct, id, target: slot.structID, valueStart: start });
      return new Item({ kind: ItemKind.Attribute, id, value: slot.value, valueStart: start });
    }
    case P.ElementRelation: {
      const id = c.vu32();
      return new Item({ kind: ItemKind.Relation, id, target: c.u32() });
    }
    case P.ElementVartypeList:
      return new Item({ kind: ItemKind.Vartypes, vartypes: readVartypeList(c) });
    case P.ElementVarnameList:
      return new Item({ kind: ItemKind.Varnames, varnames: readVarnameList(c) });
  }
  throw new DecodeError(c.offset - 1, `unsupported object element ${tag}`);
}

/** The stack after an item, or undefined when the item cannot follow. */
export function step(stack: number[], it: Item): number[] | undefined {
  if (stack.length === 0) return it.kind === ItemKind.ObjectStart ? [frameObject] : undefined;
  const top = stack[stack.length - 1];
  if (top === frameObject) {
    switch (it.kind) {
      case ItemKind.ObjectStart:
        return [...stack, frameObject];
      case ItemKind.ObjectEnd:
        return stack.slice(0, -1);
      case ItemKind.Attribute:
      case ItemKind.Relation:
      case ItemKind.Vartypes:
      case ItemKind.Varnames:
        return stack;
      case ItemKind.AttributeStruct:
        return [...stack, frameStruct];
    }
    return undefined;
  }
  switch (it.kind) {
    case ItemKind.Member:
      return stack;
    case ItemKind.MemberStruct:
      return [...stack, frameStruct];
    case ItemKind.StructEnd:
      return stack.slice(0, -1);
  }
  return undefined;
}

/** Reads one complete object tree, from its A1 to the A2 that closes it. */
export function readTree(c: Cursor): Item[] {
  const items: Item[] = [];
  let stack: number[] = [];
  for (;;) {
    const top = stack.length > 0 ? stack[stack.length - 1]! : frameObject;
    const it = decodeItem(top, c);
    const next = step(stack, it);
    if (next === undefined) throw c.fail("object tree element out of place");
    items.push(it);
    if (next.length === 0) return items;
    stack = next;
  }
}

/**
 * Reads object trees back to back, as long as the next byte starts one (A1); it does not read what follows
 * them, such as a reply's IntegrityId and fill.
 */
export function decodeTrees(data: Uint8Array): Item[] {
  return decodeTreesAt(data)[0];
}

/** decodeTrees that also returns the offset after the trees. */
export function decodeTreesAt(data: Uint8Array): [Item[], number] {
  const c = new Cursor(data);
  const items: Item[] = [];
  while (c.remaining() > 0 && c.data[c.offset] === P.ElementStartOfObject) for (const it of readTree(c)) items.push(it);
  return [items, c.offset];
}

/**
 * The wire bytes of the last value of attribute id in items decoded from data: a value's own bytes, or a
 * struct's from its header to its terminator. The emulator sends ServerSessionVersion twice; like
 * s7commplus, the last one counts.
 */
export function attributeBytes(id: number, items: Item[], data: Uint8Array): Uint8Array | undefined {
  for (let i = items.length - 1; i >= 0; i--) {
    const it = items[i]!;
    if (it.id !== id) continue;
    switch (it.kind) {
      case ItemKind.Attribute:
        return data.subarray(it.valueStart, it.end);
      case ItemKind.AttributeStruct: {
        let depth = 1;
        for (let j = i + 1; j < items.length; j++) {
          switch (items[j]!.kind) {
            case ItemKind.MemberStruct:
              depth++;
              break;
            case ItemKind.StructEnd:
              depth--;
              if (depth === 0) return data.subarray(it.valueStart, items[j]!.end);
          }
        }
        return undefined;
      }
    }
  }
  return undefined;
}
