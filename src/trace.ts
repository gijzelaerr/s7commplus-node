import { be32, pushAll, readU32 } from "./bytes.js";
import { S7CommPlusError } from "./errors.js";
import { exploredObject } from "./explored.js";
import { type Notification, itemFailed } from "./notification.js";
import * as P from "./protocol.js";
import {
  alarmSubscriptionRelation,
  appendAttribute,
  appendUDIntArray,
  idClassSubscription,
  idSubscriptionActive,
  idSubscriptionCount,
  idSubscriptionCreditLimit,
  idSubscriptionCycleTime,
  idSubscriptionDisabled,
  idSubscriptionFunctionClass,
  idSubscriptionMissedSendings,
  idSubscriptionReferenceList,
  idSubscriptionRouteMode,
  idSubscriptionSubsystemError,
  idSubscriptionTicks,
  idSubscriptionTriggerMode,
  wstring,
} from "./subscription.js";
import type { Item } from "./tree.js";
import { encodeUint32 } from "./vlq.js";

// Trace jobs and block watch jobs of a PLC (experimental, as in s7commplus trace.py, which has the sources; only the
// reads of a PLC without trace jobs were tested on PLCs).
//
// A trace job records tags in the PLC when its trigger comes; TIA Portal's trace editor shows it. A watch job reports the
// values inside a block while it runs; TIA Portal's "Monitoring on" in the block editor uses one. What a job records, and
// when, is in byte strings of an unpublished format: the request and the trigger, and for a trace the interpretation,
// which tells how to read its samples. They are sent and returned as they are. Take them from a trace that TIA Portal
// made or from a recording of TIA Portal.

export const idTISJobContainer = 7;
export const idMeasurements = 116;
const idTraceJobClass = 8138;
const idMeasurementClass = 8143;
const idWatchJobClass = 2709;
const idWatchRefClass = 2712;
const idWatchRefJob = 2697;
export const idWatchRefAddCredit = 2711;

export const idJobEnabledConfigured = 2687;
const idJobEnabled = 2688;
const idJobContinuing = 2689;
const idJobCreated = 2690;
const idJobModifying = 2691;
const idJobCredit = 2692;
const idJobRequest = 2693;
const idJobTrigger = 2694;
const idJobResult = 2695;
const idJobBufferSize = 7647;
const idJobClientData = 7648;
const idJobInterpretation = 8140;
const idJobSamples = 8142;

const idMeasurementActivated = 8145;
const idMeasurementInterpretation = 8147;
const idMeasurementSamples = 8148;
const idMeasurementBufferSize = 8149;
const idMeasurementSequence = 8150;
const idMeasurementRequest = 8151;
const idMeasurementResult = 8152;
const idMeasurementSaved = 8153;
const idMeasurementTrigger = 8154;

const watchResultReference = 9;
const watchCreditReference = 10;
const watchEnabledReference = 11;

export const traceAttributes = [
  P.IDObjectVariableTypeName,
  idJobEnabledConfigured,
  idJobEnabled,
  idJobContinuing,
  idJobCreated,
  idJobRequest,
  idJobTrigger,
  idJobBufferSize,
  idJobClientData,
  idJobInterpretation,
];
export const traceResultAttributes = [idJobResult, idJobSamples];
export const measurementAttributes = [
  P.IDObjectVariableTypeName,
  idMeasurementActivated,
  idMeasurementInterpretation,
  idMeasurementBufferSize,
  idMeasurementSequence,
  idMeasurementRequest,
  idMeasurementSaved,
  idMeasurementTrigger,
];
export const measurementResultAttributes = [idMeasurementResult, idMeasurementSamples];

/** A trace job in a PLC. */
export interface Trace {
  /** The object it is in the PLC, which setTraceEnabled and deleteTrace take. */
  objectID: number;
  name: string;
  /** Whether it waits for its trigger or records; undefined when the PLC does not say. */
  enabled: boolean | undefined;
  /** Whether it stays when the connection that made it ends; undefined when the PLC does not say. */
  permanent: boolean | undefined;
  /** In nanoseconds since 1970 UTC. */
  created: bigint | undefined;
  /** The bytes reserved for its samples. */
  bufferSize: bigint | undefined;
  /** What it records, as the PLC holds it. */
  request: Uint8Array;
  /** When it records. */
  trigger: Uint8Array;
  /** How to read its samples. */
  interpretation: Uint8Array;
  /** What the program that made it stored with it. */
  clientData: Uint8Array;
  /** The state of the recording, as the PLC holds it; empty unless it was read. */
  result: Uint8Array;
  /** What it recorded; empty unless it was read. */
  samples: Uint8Array;
  /** Whether the trigger came and the recording ended, by the first bytes of result. */
  completed: boolean;
}

/** A trace measurement saved on the memory card of a PLC. The byte strings are as in Trace. */
export interface StoredTrace {
  /** The object it is in the PLC, which deleteStoredTrace takes. */
  objectID: number;
  name: string;
  /** When its trace job was enabled, in nanoseconds since 1970 UTC. */
  activated: bigint | undefined;
  saved: bigint | undefined;
  /** Its number among those of the same trace. */
  sequenceNumber: bigint | undefined;
  bufferSize: bigint | undefined;
  request: Uint8Array;
  trigger: Uint8Array;
  interpretation: Uint8Array;
  result: Uint8Array;
  samples: Uint8Array;
}

/** One report of a block watch job. */
export interface BlockWatchResult {
  /** The watch that createBlockWatch returned. */
  watchID: number;
  sequenceNumber: number;
  /** Whether the job is enabled; undefined when the PLC did not send it. */
  enabled: boolean | undefined;
  /** The values, at the offsets its request gave them. */
  data: Uint8Array;
}

/**
 * The watch point at an offset of a report: how often it was reached, and its result of logic operation, undefined when
 * it was not reached.
 */
export function watchPoint(r: BlockWatchResult, offset: number): { executions: number; rlo: boolean | undefined } {
  if (!Number.isInteger(offset) || offset < 0 || offset + 4 > r.data.length) {
    throw new S7CommPlusError(`s7commplus: no watch point at ${offset} in ${r.data.length} bytes`);
  }
  const word = readU32(r.data, offset);
  return { executions: word & 0x3fffffff, rlo: word === 0 ? undefined : word >>> 31 !== 0 };
}

export function parseTraces(items: Item[]): Trace[] {
  return (
    [...exploredObject(items, idTISJobContainer).walk()]
      // The class of a trace job is said to differ by firmware.
      .filter((o) => o.classID === idTraceJobClass || o.attributes.has(idJobInterpretation))
      .map((o) => {
        const result = o.firstBlob(idJobResult);
        return {
          objectID: o.relationID,
          name: o.text(P.IDObjectVariableTypeName),
          enabled: o.bool(idJobEnabled) ?? o.bool(idJobEnabledConfigured),
          permanent: o.bool(idJobContinuing),
          created: o.time(idJobCreated),
          bufferSize: o.uint(idJobBufferSize),
          request: o.firstBlob(idJobRequest),
          trigger: o.firstBlob(idJobTrigger),
          interpretation: o.firstBlob(idJobInterpretation),
          clientData: o.firstBlob(idJobClientData),
          result,
          samples: o.firstBlob(idJobSamples),
          completed: result.length > 18 && result[0] === 0x0c && result.subarray(16, 19).every((x) => x !== 0),
        };
      })
  );
}

export function parseStoredTraces(items: Item[]): StoredTrace[] {
  return [...exploredObject(items, idMeasurements).walk()]
    .filter((o) => o.classID === idMeasurementClass)
    .map((o) => ({
      objectID: o.relationID,
      name: o.text(P.IDObjectVariableTypeName),
      activated: o.time(idMeasurementActivated),
      saved: o.time(idMeasurementSaved),
      sequenceNumber: o.uint(idMeasurementSequence),
      bufferSize: o.uint(idMeasurementBufferSize),
      request: o.firstBlob(idMeasurementRequest),
      trigger: o.firstBlob(idMeasurementTrigger),
      interpretation: o.firstBlob(idMeasurementInterpretation),
      result: o.firstBlob(idMeasurementResult),
      samples: o.firstBlob(idMeasurementSamples),
    }));
}

const appendName = (out: number[], name: string): void =>
  appendAttribute(out, P.IDObjectVariableTypeName, P.TypeWString, wstring(name));

/** An attribute with an untyped BLOB. */
function appendBlob(out: number[], id: number, value: Uint8Array): void {
  appendAttribute(out, id, P.TypeBlob, [0, ...encodeUint32(value.length)]);
  pushAll(out, value);
}

/** A CreateObject payload of one object in parent. Its IntegrityId tail is length-11. */
function createObjectPayload(
  parent: number,
  relationID: number,
  classID: number,
  classFlags: number,
  body: number[],
): Uint8Array {
  const out: number[] = [...be32(parent), 0, P.TypeUDInt, 0, 0, 0, 0, 0, P.ElementStartOfObject, ...be32(relationID)];
  out.push(...encodeUint32(classID), ...encodeUint32(classFlags), 0);
  pushAll(out, body);
  out.push(P.ElementTerminatingObject, 0, 0, 0, 0);
  return Uint8Array.from(out);
}

function checkJobBytes(job: { [name: string]: Uint8Array }): void {
  for (const [name, bytes] of Object.entries(job)) {
    if (!(bytes instanceof Uint8Array) || bytes.length === 0)
      throw new S7CommPlusError(`s7commplus: a job needs a ${name}`);
  }
}

/** What createTrace installs. */
export interface TraceJob {
  name: string;
  /**
   * What to record, when, and how to read the samples: the bytes of a trace that TIA Portal made, e.g. of traces().
   */
  request: Uint8Array;
  trigger: Uint8Array;
  interpretation: Uint8Array;
  /** The bytes to reserve for the samples. */
  bufferSize: number;
  /** Anything to store with the job. */
  clientData?: Uint8Array;
  /** false: remove the job when this connection ends. Default true. */
  permanent?: boolean;
  /** false: do not wait for the trigger until setTraceEnabled. Default true. */
  enabled?: boolean;
}

export function tracePayload(job: TraceJob): Uint8Array {
  const { request, trigger, interpretation } = job;
  checkJobBytes({ request, trigger, interpretation });
  if (!Number.isInteger(job.bufferSize) || job.bufferSize < 0 || job.bufferSize > 0xffffffff) {
    throw new S7CommPlusError(`s7commplus: ${job.bufferSize} is not a buffer size`);
  }
  const body: number[] = [];
  appendName(body, job.name);
  appendBlob(body, idJobRequest, request);
  appendBlob(body, idJobTrigger, trigger);
  appendAttribute(body, idJobBufferSize, P.TypeUDInt, encodeUint32(job.bufferSize));
  appendBlob(body, idJobInterpretation, interpretation);
  if (job.clientData) appendBlob(body, idJobClientData, job.clientData);
  // A trace job is permanent unless told otherwise.
  if (job.permanent === false) appendAttribute(body, idJobContinuing, P.TypeBool, [0]);
  return createObjectPayload(idTISJobContainer, P.IDGetNewRIDOnServer, idTraceJobClass, 0x20, body);
}

export function watchPayload(session: number, name: string, request: Uint8Array, trigger: Uint8Array): Uint8Array {
  checkJobBytes({ request, trigger });
  const body: number[] = [];
  appendName(body, name);
  appendBlob(body, idJobRequest, request);
  appendBlob(body, idJobTrigger, trigger);
  appendAttribute(body, idJobModifying, P.TypeBool, [0]);
  return createObjectPayload(session, P.IDGetNewRIDOnServer, idWatchJobClass, 0, body);
}

/** The subscription to a block watch job with its reference object. */
export function watchSubscriptionPayload(container: number, session: number, job: number, name: string): Uint8Array {
  const references = [
    [watchResultReference, idJobResult],
    [watchCreditReference, idJobCredit],
    [watchEnabledReference, idJobEnabled],
  ].flatMap(([reference, attribute]) => [0x80120001, reference!, session, job, 0, attribute!]);
  const body: number[] = [];
  appendName(body, "Subscription_" + name);
  appendAttribute(body, idSubscriptionFunctionClass, P.TypeUSInt, [1]);
  appendAttribute(body, idSubscriptionMissedSendings, P.TypeUInt, [0, 0]);
  appendAttribute(body, idSubscriptionSubsystemError, P.TypeLInt, [0]);
  appendAttribute(body, idSubscriptionRouteMode, P.TypeUSInt, [1]);
  appendAttribute(body, idSubscriptionActive, P.TypeBool, [1]);
  body.push(P.ElementAttribute, ...encodeUint32(idSubscriptionReferenceList));
  appendUDIntArray(body, 0x20, [0x80010000, 0, 3, ...references]);
  appendAttribute(body, idSubscriptionCycleTime, P.TypeUDInt, [0]);
  appendAttribute(body, idSubscriptionDisabled, P.TypeUSInt, [0]);
  appendAttribute(body, idSubscriptionCount, P.TypeUSInt, [0]);
  appendAttribute(body, idSubscriptionCreditLimit, P.TypeInt, [0xff, 0xff]);
  appendAttribute(body, idSubscriptionTicks, P.TypeUInt, [0xff, 0xff]);
  appendAttribute(body, 1055, P.TypeUSInt, [0]);
  body.push(P.ElementStartOfObject, ...be32(P.IDGetNewRIDOnServer), ...encodeUint32(idWatchRefClass), 0, 0);
  appendName(body, "TisSubscriptionRef_" + name);
  appendAttribute(body, idSubscriptionTriggerMode, P.TypeUSInt, [1]);
  appendAttribute(body, idWatchRefAddCredit, P.TypeUSInt, [0]);
  body.push(P.ElementRelation, ...encodeUint32(idWatchRefJob), ...be32(job), P.ElementTerminatingObject);
  return createObjectPayload(container, alarmSubscriptionRelation, idClassSubscription, 0, body);
}

export function watchResult(n: Notification): BlockWatchResult {
  const r: BlockWatchResult = {
    watchID: n.subscriptionID,
    sequenceNumber: n.sequenceNumber,
    enabled: undefined,
    data: new Uint8Array(0),
  };
  for (const item of n.items) {
    if (itemFailed(item)) continue;
    const bytes = item.value.bytes();
    if (item.reference === watchEnabledReference) r.enabled = bytes.length > 0 ? bytes[0] !== 0 : undefined;
    else if (item.reference === watchResultReference) r.data = bytes;
  }
  return r;
}
