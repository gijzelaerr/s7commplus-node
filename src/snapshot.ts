import { Cursor } from "./cursor.js";
import { ReturnValueError, protocolError } from "./errors.js";
import { decodePValueBody } from "./value.js";

// Snapshots of a data block's values and its start values, as TIA Portal's "Snapshot of the actual values" and "Load
// snapshots as actual values" move them (s7commplus snapshot.py, which has the captures this comes from). The PLC keeps
// the values in up to three parts below the block: 3 those with a fixed place, all of a standard-access block's, 4 the
// retentive and 5 the other ones of an optimized block.

export const idDBValueInitial = 2548;
export const idSessionCollaborationToken = 1845;
export const snapshotTypeInfo = 1;
export const snapshotLayoutStamp = 6;
export const snapshotSize = 0xfffffff9;

export const snapshotParts = [
  [3, "classic"],
  [4, "retain"],
  [5, "volatile"],
] as const;

/**
 * All values of a data block at one moment. They are the PLC's own bytes, which only fit a data block with the same
 * number and layout.
 */
export interface DataBlockSnapshot {
  number: number;
  /** With layoutStamp it tells whether a block still has the layout of the snapshot. */
  typeInfoRID: number;
  layoutStamp: bigint;
  /** The values with a fixed place: all of a block with standard access. */
  classic: Uint8Array;
  /** The retentive values of a block with optimized access. */
  retain: Uint8Array;
  /** The other values of a block with optimized access. */
  volatile: Uint8Array;
}

/** The value of a GetVarSubStreamed reply: the return value, a zero byte and one scalar of datatype. */
export function snapshotValue(body: Uint8Array, datatype: number, operation: string): Uint8Array {
  const c = new Cursor(body);
  const rv = c.vu64();
  if (rv !== 0n) throw new ReturnValueError(operation, rv);
  const [zero, flags, type] = c.bytes(3);
  if (zero !== 0 || flags !== 0 || type !== datatype)
    throw protocolError(`${operation}: expected datatype ${datatype}`);
  return decodePValueBody(datatype, c).raw;
}
