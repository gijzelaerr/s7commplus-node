import { be16, be32, pushAll, readU32, utf8 } from "./bytes.js";
import { Cursor } from "./cursor.js";
import {
  IDNativeAlarmSubsystem,
  IDAlarmComing,
  IDAlarmGoing,
  IDAlarmHMIInfo,
  IDAlarmTexts,
  idAlarmUpdateRelevantDAI,
} from "./alarm.js";
import { type Address, encodeObjectQualifier } from "./message.js";
import {
  decodeAlarmNotification,
  subscriptionIDOf,
  IDAlarmCPUAlarmID,
  IDAlarmAllStatesInfo,
  IDAlarmDomain,
  IDAlarmMessageType,
  IDAlarmSequenceCounter,
} from "./notification.js";
import * as P from "./protocol.js";
import { encodeUint32 } from "./vlq.js";

// Subscription object attributes (s7commplus protocol.Ids).
export const idClassSubscription = 1001;
export const idSubscriptionMissedSendings = 1002;
export const idSubscriptionSubsystemError = 1003;
export const idSubscriptionTriggerMode = 1005;
export const idSubscriptionRouteMode = 1040;
export const idSubscriptionActive = 1041;
export const idSubscriptionReferenceList = 1048;
export const idSubscriptionCycleTime = 1049;
export const idSubscriptionDelayTime = 1050;
export const idSubscriptionDisabled = 1051;
export const idSubscriptionCount = 1052;
export const idSubscriptionCreditLimit = 1053;
export const idSubscriptionTicks = 1054;
export const idSubscriptionFunctionClass = 1082;
const idAlarmRefClass = 2662;
const idAlarmRefDomain = 2659;
const idAlarmRefSubsystem = 2660;
const idAlarmRefDomainFilter = 7731;
const idAlarmRefSendTexts = 8173;
const idAlarmRefTextLanguages = 8181;
export const alarmSubscriptionRelation = 0x7fffc001;
const alarmReferenceRelation = 0x51010001;

/** One variable of a data subscription. */
export interface SubscriptionItem {
  area: number;
  lids: number[];
  /** 0 for the area's default: DB.ValueActual for a data block, ControllerArea.ValueActual otherwise. */
  subArea?: number;
  symbolCRC?: number;
  /** The id notifications report the item by; 0 numbers the items from 1. */
  referenceID?: number;
}

export function subscriptionItemOf(a: Address): SubscriptionItem {
  return { area: a.area, lids: a.lids, symbolCRC: a.symbolCRC };
}

function subAreaOf(i: SubscriptionItem): number {
  if (i.subArea) return i.subArea;
  if ((i.area & 0xffff0000) >>> 0 === P.IDDBAccessAreaBase) return P.IDDBValueActual;
  return P.IDControllerAreaValueActual;
}

export function appendAttribute(out: number[], id: number, datatype: number, value: number[]): void {
  out.push(P.ElementAttribute);
  pushAll(out, encodeUint32(id));
  out.push(0x00, datatype);
  pushAll(out, value);
}

export function wstring(text: string): number[] {
  const b = utf8(text);
  return [...encodeUint32(b.length), ...b];
}

function objectHeader(out: number[], container: number): void {
  pushAll(out, be32(container));
  out.push(0x00, P.TypeUDInt);
  pushAll(out, encodeUint32(0));
  pushAll(out, be32(0));
}

export function appendUDIntArray(out: number[], flags: number, values: number[]): void {
  out.push(flags, P.TypeUDInt);
  pushAll(out, encodeUint32(values.length));
  for (const v of values) pushAll(out, encodeUint32(v));
}

function appendUIntArray(out: number[], flags: number, values: number[]): void {
  out.push(flags, P.TypeUInt);
  pushAll(out, encodeUint32(values.length));
  for (const v of values) pushAll(out, be16(v));
}

const int16Bytes = (v: number): number[] => [(v >> 8) & 0xff, v & 0xff];

/**
 * The CreateObject payload of a data subscription (s7commplus _build_subscription_request), and the length of its
 * request set, which the integrity tail follows.
 */
export function buildSubscriptionPayload(
  container: number,
  items: SubscriptionItem[],
  cycleMs: number,
  creditLimit: number,
  changeCounter: number,
  relationID: number,
): [Uint8Array, number] {
  if (items.length === 0) throw new Error("s7commplus: a subscription needs at least one item");
  const out: number[] = [];
  objectHeader(out, container);
  const requestSet = out.length;
  out.push(P.ElementStartOfObject);
  pushAll(out, be32(relationID));
  pushAll(out, encodeUint32(idClassSubscription));
  pushAll(out, encodeUint32(0));
  pushAll(out, encodeUint32(0));
  appendAttribute(out, P.IDObjectVariableTypeName, P.TypeWString, wstring(`Subscription_${relationID}`));
  appendAttribute(out, idSubscriptionFunctionClass, P.TypeUSInt, [0]);
  appendAttribute(out, idSubscriptionMissedSendings, P.TypeUInt, [0, 0]);
  appendAttribute(out, idSubscriptionSubsystemError, P.TypeLInt, [0]);
  appendAttribute(out, idSubscriptionRouteMode, P.TypeUSInt, [0x14]);
  appendAttribute(out, idSubscriptionActive, P.TypeBool, [1]);
  const values: number[] = [(0x80000000 | (changeCounter << 16)) >>> 0, 0, items.length];
  const used = new Set<number>();
  items.forEach((item, i) => {
    if (item.lids.length === 0) throw new Error("s7commplus: a subscription item needs at least one LID");
    const ref = item.referenceID || i + 1;
    if (used.has(ref)) throw new Error(`s7commplus: duplicate subscription reference id ${ref}`);
    used.add(ref);
    values.push(
      (0x80040000 | (1 + item.lids.length)) >>> 0,
      ref,
      0,
      item.area >>> 0,
      (item.symbolCRC ?? 0) >>> 0,
      subAreaOf(item),
    );
    values.push(...item.lids);
  });
  out.push(P.ElementAttribute);
  pushAll(out, encodeUint32(idSubscriptionReferenceList));
  appendUDIntArray(out, 0x20, values);
  appendAttribute(out, idSubscriptionCycleTime, P.TypeUDInt, encodeUint32(cycleMs));
  appendAttribute(out, idSubscriptionDisabled, P.TypeUSInt, [0]);
  appendAttribute(out, idSubscriptionCount, P.TypeUSInt, [0]);
  appendAttribute(out, idSubscriptionCreditLimit, P.TypeInt, int16Bytes(creditLimit));
  appendAttribute(out, idSubscriptionTicks, P.TypeUInt, [0xff, 0xff]);
  appendAttribute(out, 1055, P.TypeUSInt, [0]);
  out.push(P.ElementTerminatingObject, 0, 0, 0, 0);
  return [Uint8Array.from(out), out.length - requestSet];
}

/** The return value and the object ids of a CreateObject reply. */
export function objectIDsOf(payload: Uint8Array): [bigint, number[]] {
  const c = new Cursor(payload);
  const rv = c.vu64();
  const count = c.u8();
  const ids: number[] = [];
  for (let i = 0; i < count; i++) ids.push(c.vu32());
  return [rv, ids];
}

/** The DeleteObject payload of a subscription. */
export function buildDeleteSubscriptionPayload(id: number, fixedQualifier: boolean): Uint8Array {
  const out: number[] = [...be32(id), 0x00];
  encodeObjectQualifier(out, 0, fixedQualifier);
  pushAll(out, be32(0));
  return Uint8Array.from(out);
}

/** The CreateObject payload of an alarm subscription (s7commplus _build_alarm_subscription_request). */
export function buildAlarmSubscriptionPayload(
  container: number,
  languages: number[] | undefined,
  domains: number[] | undefined,
  creditLimit: number,
  textsAndDomainFilter: boolean,
): Uint8Array {
  if (creditLimit < -1 || creditLimit > 255) {
    throw new Error("s7commplus: the alarm credit limit must be -1 (unlimited) or 0 to 255");
  }
  if (!textsAndDomainFilter && (languages !== undefined || domains !== undefined)) {
    throw new Error(
      "s7commplus: this PLC refuses the alarm domain filter and text languages in an alarm subscription; pass no languages and no domains",
    );
  }
  const out: number[] = [];
  objectHeader(out, container);
  out.push(P.ElementStartOfObject);
  pushAll(out, be32(alarmSubscriptionRelation));
  pushAll(out, encodeUint32(idClassSubscription));
  pushAll(out, encodeUint32(0));
  pushAll(out, encodeUint32(0));
  appendAttribute(out, P.IDObjectVariableTypeName, P.TypeWString, wstring(`Subscription_${alarmSubscriptionRelation}`));
  appendAttribute(out, idSubscriptionFunctionClass, P.TypeUSInt, [2]);
  appendAttribute(out, idSubscriptionMissedSendings, P.TypeUInt, [0, 0]);
  appendAttribute(out, idSubscriptionSubsystemError, P.TypeLInt, [0]);
  appendAttribute(out, idSubscriptionRouteMode, P.TypeUSInt, [2]);
  appendAttribute(out, idSubscriptionActive, P.TypeBool, [1]);
  out.push(P.ElementAttribute);
  pushAll(out, encodeUint32(idSubscriptionReferenceList));
  appendUDIntArray(out, 0x20, [0x80010000, 0, 0]);
  appendAttribute(out, idSubscriptionCycleTime, P.TypeUDInt, [0]);
  appendAttribute(out, idSubscriptionDelayTime, P.TypeUDInt, [0]);
  appendAttribute(out, idSubscriptionDisabled, P.TypeUSInt, [0]);
  appendAttribute(out, idSubscriptionCount, P.TypeUSInt, [0]);
  appendAttribute(out, idSubscriptionCreditLimit, P.TypeInt, int16Bytes(creditLimit));
  appendAttribute(out, idSubscriptionTicks, P.TypeUInt, [0xff, 0xff]);
  out.push(P.ElementStartOfObject);
  pushAll(out, be32(alarmReferenceRelation));
  pushAll(out, encodeUint32(idAlarmRefClass));
  pushAll(out, encodeUint32(0));
  pushAll(out, encodeUint32(0));
  appendAttribute(out, P.IDObjectVariableTypeName, P.TypeWString, wstring("S7pDriver_Alarming"));
  appendAttribute(out, idSubscriptionTriggerMode, P.TypeUSInt, [3]);
  out.push(P.ElementAttribute);
  pushAll(out, encodeUint32(idAlarmRefDomain));
  appendUIntArray(out, 0x10, new Array<number>(10).fill(0));
  if (textsAndDomainFilter) {
    out.push(P.ElementAttribute);
    pushAll(out, encodeUint32(idAlarmRefDomainFilter));
    appendUIntArray(out, 0x20, domains ?? [0xffff]);
    out.push(P.ElementAttribute);
    pushAll(out, encodeUint32(idAlarmRefTextLanguages));
    appendUDIntArray(out, 0x20, languages ?? []);
    appendAttribute(out, idAlarmRefSendTexts, P.TypeBool, [1]);
  }
  out.push(P.ElementRelation);
  pushAll(out, encodeUint32(idAlarmRefSubsystem));
  pushAll(out, be32(IDNativeAlarmSubsystem));
  out.push(P.ElementTerminatingObject, P.ElementTerminatingObject);
  pushAll(out, be32(0));
  return Uint8Array.from(out);
}

/** The EXPLORE of the alarm subsystem that lists the pending alarms (s7commplus _build_alarm_browse_request). */
export function buildAlarmExplorePayload(): Uint8Array {
  const attributes = [
    IDAlarmCPUAlarmID,
    IDAlarmAllStatesInfo,
    IDAlarmDomain,
    IDAlarmComing,
    IDAlarmGoing,
    IDAlarmMessageType,
    IDAlarmHMIInfo,
    P.IDObjectVariableTypeName,
    IDAlarmSequenceCounter,
    IDAlarmTexts,
  ];
  const out: number[] = [
    ...be32(IDNativeAlarmSubsystem),
    ...encodeUint32(idAlarmUpdateRelevantDAI),
    0x01,
    0x01,
    0x00,
    0x00,
  ];
  pushAll(out, encodeUint32(attributes.length));
  for (const a of attributes) pushAll(out, encodeUint32(a));
  pushAll(out, be32(0));
  out.push(0x00);
  return Uint8Array.from(out);
}

/** The subscription a notification belongs to: its header's id, or an alarm notification's. */
export function notificationSubscription(message: Uint8Array): number {
  if (message.length < 5) return 0;
  const id = readU32(message, 1);
  if (id !== 0) return id;
  try {
    return subscriptionIDOf(decodeAlarmNotification(message)[0]);
  } catch {
    return 0;
  }
}
