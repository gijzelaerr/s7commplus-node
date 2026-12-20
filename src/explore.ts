import { Cursor } from "./cursor.js";
import { ReturnValueError, protocolError } from "./errors.js";
import * as P from "./protocol.js";
import { Item, ItemKind, decodeTreesAt } from "./tree.js";
import { decodeUint32 } from "./vlq.js";

const prefixed = (what: string, e: unknown): Error => protocolError(`${what}: ${(e as Error).message}`);

/**
 * Reads the object trees of an EXPLORE reply payload after checking its return value. header says whether an
 * ExploreId (and, with integrityID, an IntegrityId) precedes the objects; undefined guesses it from the first byte.
 */
export function exploreItems(payload: Uint8Array, header: boolean | undefined, integrityID: boolean): Item[] {
  const c = new Cursor(payload);
  let rv: bigint;
  try {
    rv = c.vu64();
  } catch (e) {
    throw prefixed("EXPLORE reply", e);
  }
  if (rv !== 0n) throw new ReturnValueError("EXPLORE", rv);
  const hasHeader = header ?? (c.remaining() > 0 && c.data[c.offset] !== P.ElementStartOfObject);
  if (hasHeader) {
    try {
      c.u32();
    } catch (e) {
      throw prefixed("EXPLORE id", e);
    }
    if (integrityID) {
      try {
        c.vu32();
      } catch (e) {
        throw prefixed("EXPLORE IntegrityId", e);
      }
    }
  }
  const rest = c.rest();
  let items: Item[];
  let n: number;
  try {
    [items, n] = decodeTreesAt(rest);
  } catch (e) {
    throw prefixed("EXPLORE tree", e);
  }
  // A controller ends its objects with zero bytes, or with an IntegrityId and zero bytes. Other bytes after them,
  // such as the rest of an object a damaged byte closed early, are refused rather than ignored (s7commplus-lean
  // exploreItems).
  if (hasHeader && !zeroTrailer(rest.subarray(n))) throw protocolError("EXPLORE reply: bytes after its objects");
  return items;
}

/** Whether rest is only zero bytes, or a VLQ and zero bytes. */
export function zeroTrailer(rest: Uint8Array): boolean {
  const zeros = (b: Uint8Array): boolean => b.every((x) => x === 0);
  if (zeros(rest)) return true;
  try {
    const [, n] = decodeUint32(rest);
    return zeros(rest.subarray(n));
  } catch {
    return false;
  }
}

/** Whether items hold the object relationID. */
export function hasObject(items: Item[], relationID: number): boolean {
  return items.some((it) => it.kind === ItemKind.ObjectStart && it.relationID === relationID);
}
