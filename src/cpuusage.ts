import { be32, pushAll } from "./bytes.js";
import { Cursor } from "./cursor.js";
import { ReturnValueError, protocolError } from "./errors.js";
import { encodeObjectQualifier } from "./message.js";
import { pythonInt } from "./notification.js";
import * as P from "./protocol.js";
import { ValueKind, readValue } from "./value.js";
import { encodeUint32 } from "./vlq.js";

// The CPU's cycle time and memory usage, and what it lets its clients ask for, each from one read of several variables
// of one object (s7commplus cpu_usage.py and cpu_limits.py, which say on which CPUs they were seen).

export const idNativeTheCardReaderWriter = 51;
const idObjectRoot = 201;
const idSystemLimits = 1037;
const idFreeItems = 1081;

// The variables of theCPUexecUnit, theCPUcommon and the card reader/writer, in the order TIA Portal asks for them.
export const cycleTimeVariables = [2171, 2172, 2173, 2174, 2175];
export const memoryVariables = [2343, 2344, 2416, 2417, 2418, 2419, 4554, 4555, 4556, 4557];
export const memoryCardVariables = [2116, 2117];
/** The array and element of each field of CommunicationLimits. */
export const limitVariables = [
  [idSystemLimits, 1000],
  [idSystemLimits, 1001],
  [idSystemLimits, 0],
  [idFreeItems, 0],
  [idSystemLimits, 1],
  [idFreeItems, 1],
  [idSystemLimits, 2],
  [idFreeItems, 2],
] as const;

/** The cycle time of the CPU in nanoseconds. A value the PLC did not send is undefined. */
export interface CycleTime {
  /** The current or last cycle. */
  current: number | undefined;
  /** The shortest and longest cycle measured. */
  shortest: number | undefined;
  longest: number | undefined;
  /** The configured minimum cycle time, 0 when none is set. */
  minimum: number | undefined;
  /** The configured cycle monitoring time. */
  monitoring: number | undefined;
}

/** The size of one of the CPU's memories and how much of it is in use, in bytes. */
export interface MemoryArea {
  total: number;
  used: number;
  free: number;
}

/** How much of the CPU's memories is in use. A memory the PLC does not report is undefined. */
export interface MemoryUsage {
  /** The memory card of an S7-1500. */
  load: MemoryArea | undefined;
  /** On an S7-1500 code and data together. */
  work: MemoryArea | undefined;
  /** The two parts of an S7-1500's work memory. */
  code: MemoryArea | undefined;
  data: MemoryArea | undefined;
  retain: MemoryArea | undefined;
}

/** What a CPU lets its clients ask for. A limit the PLC did not send is undefined. */
export interface CommunicationLimits {
  /** The most tags in one request. */
  tagsPerRead: number | undefined;
  tagsPerWrite: number | undefined;
  /**
   * The subscriptions of all clients together, the tags in them and their memory in bytes: the most there may be, and
   * how many are free.
   */
  subscriptions: number | undefined;
  subscriptionsFree: number | undefined;
  subscribedTags: number | undefined;
  subscribedTagsFree: number | undefined;
  subscriptionMemory: number | undefined;
  subscriptionMemoryFree: number | undefined;
}

export function buildVariablesReadPayload(object: number, variables: number[], fixedQualifier: boolean): Uint8Array {
  const count = encodeUint32(variables.length);
  const out: number[] = [...be32(object), ...count, ...count];
  for (const v of variables) pushAll(out, encodeUint32(v));
  encodeObjectQualifier(out, 0, fixedQualifier);
  out.push(0, 0, 0, 0);
  return Uint8Array.from(out);
}

export function buildLimitsReadPayload(fixedQualifier: boolean): Uint8Array {
  const out: number[] = [
    0,
    0,
    0,
    0,
    ...encodeUint32(limitVariables.length),
    ...encodeUint32(5 * limitVariables.length),
  ];
  for (const [array, element] of limitVariables)
    for (const field of [0, idObjectRoot, 2, array, element]) pushAll(out, encodeUint32(field));
  encodeObjectQualifier(out, 0, fixedQualifier);
  out.push(0, 0, 0, 0);
  return Uint8Array.from(out);
}

const variableTypes: readonly number[] = [P.TypeUDInt, P.TypeDInt, P.TypeULInt, P.TypeTimespan];

/**
 * The integers a reply holds by the index of their variable. A variable the PLC refused is left out; when it answered
 * none, the refusal is thrown, if there is an operation to name.
 */
export function variablesFromReply(body: Uint8Array, count: number, operation?: string): Map<number, bigint> {
  const c = new Cursor(body);
  const rv = c.vu64();
  const values = new Map<number, bigint>();
  for (;;) {
    const item = c.vu32();
    if (item === 0) break;
    if (item > count) throw protocolError(`read of CPU variables: unexpected item ${item}`);
    const v = readValue(c);
    const n = pythonInt(v);
    if (n === undefined || v.kind !== ValueKind.Scalar || !variableTypes.includes(v.datatype)) {
      throw protocolError(`read of CPU variables: variable ${item} has datatype ${v.datatype}`);
    }
    values.set(item - 1, n);
  }
  if (values.size === 0 && operation !== undefined && rv !== 0n) throw new ReturnValueError(operation, rv);
  return values;
}

const numberAt = (values: Map<number, bigint>, i: number): number | undefined => {
  const n = values.get(i);
  return n === undefined ? undefined : Number(n);
};

export function cycleTimeOf(values: Map<number, bigint>): CycleTime {
  const at = (i: number): number | undefined => numberAt(values, i);
  return { current: at(4), shortest: at(3), longest: at(2), minimum: at(1), monitoring: at(0) };
}

export function memoryUsageOf(values: Map<number, bigint>, card: Map<number, bigint>): MemoryUsage {
  const area = (from: Map<number, bigint>, size: number, inUse: number): MemoryArea | undefined => {
    const total = numberAt(from, size);
    const used = numberAt(from, inUse);
    // An S7-1200 answers 0 for the size of a memory it does not have.
    return total && used !== undefined ? { total, used, free: total - used } : undefined;
  };
  const code = area(values, 6, 9);
  return {
    load: (code && area(card, 0, 1)) ?? area(values, 0, 1),
    work: area(values, 4, 5),
    code,
    data: area(values, 7, 8),
    retain: area(values, 2, 3),
  };
}

export function communicationLimitsOf(values: Map<number, bigint>): CommunicationLimits {
  const at = (i: number): number | undefined => numberAt(values, i);
  return {
    tagsPerRead: at(0),
    tagsPerWrite: at(1),
    subscriptions: at(2),
    subscriptionsFree: at(3),
    subscribedTags: at(4),
    subscribedTagsFree: at(5),
    subscriptionMemory: at(6),
    subscriptionMemoryFree: at(7),
  };
}
