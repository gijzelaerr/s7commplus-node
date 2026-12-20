import { Cursor } from "./cursor.js";
import { hexOf } from "./bytes.js";
import * as P from "./protocol.js";
import { type Item, ItemKind, frameObject, readTree, step } from "./tree.js";
import { Value, ValueKind, readValue } from "./value.js";

// Notifications (opcode 0x33) a PLC sends for a subscription, as s7commplus-lean Notification.lean and
// Alarm.lean decode them (layout from s7commplus subscription.parse_subscription_notification and
// alarm.parse_alarm_notification):
//
//   - the opcode, the subscription object id (u32), three reserved words, the credit tick (one byte) and the
//     sequence number (VLQ);
//   - either a change counter (one nonzero byte), or an eight-byte big-endian timestamp in microseconds whose
//     first byte is 0, then the change counter;
//   - the items, each a status byte and its body, ending with status 0x00: 0x92 an item reference (u32) and
//     a value, 0x9B a VLQ item reference and a value, 0x03 or 0x13 an item reference (u32) whose read failed.
//
// An alarm notification has no items; when the next byte is present and not 0, the alarm part follows: the
// alarm subscription id (u32), a reserved word, the return value 0x81, then the alarm objects, each an
// object tree, as long as the next byte is 0xA1.

/** One item of a notification: a value, or the status of an item whose read failed. */
export interface NotificationItem {
  /** 0x92, 0x9B (VLQ reference), 0x03 or 0x13 (failed). */
  status: number;
  reference: number;
  value: Value;
}

/** Whether the item carries no value. */
export const itemFailed = (i: NotificationItem): boolean => i.status === 0x03 || i.status === 0x13;

/** A decoded subscription notification. */
export interface Notification {
  subscriptionID: number;
  reserved: [number, number, number];
  creditTick: number;
  sequenceNumber: number;
  /** In microseconds, when the PLC sent one. */
  timestamp: bigint | undefined;
  changeCounter: number;
  items: NotificationItem[];
}

const maxNotificationItems = 1 << 16;

export function readNotification(c: Cursor): Notification {
  const op = c.u8();
  if (op !== P.OpcodeNotification) {
    c.offset--;
    throw c.fail(`expected a notification, got opcode ${op}`);
  }
  const n: Notification = {
    subscriptionID: c.u32(),
    reserved: [c.u16(), c.u16(), c.u16()],
    creditTick: c.u8(),
    sequenceNumber: c.vu32(),
    timestamp: undefined,
    changeCounter: 0,
    items: [],
  };
  if (c.peek() === 0) n.timestamp = c.u64();
  n.changeCounter = c.u8();
  for (;;) {
    if (n.items.length >= maxNotificationItems) throw c.fail("notification item list is too long");
    const status = c.u8();
    const item: NotificationItem = { status, reference: 0, value: new Value() };
    switch (status) {
      case 0x00:
        return n;
      case 0x92:
        item.reference = c.u32();
        item.value = readValue(c);
        break;
      case 0x9b:
        item.reference = c.vu32();
        item.value = readValue(c);
        break;
      case 0x03:
      case 0x13:
        item.reference = c.u32();
        break;
      default:
        c.offset--;
        throw c.fail(`unsupported notification item status ${status}`);
    }
    n.items.push(item);
  }
}

/** Decodes a notification from its opcode to the end of its item list and returns how many bytes it took. */
export function decodeNotification(data: Uint8Array): [Notification, number] {
  const c = new Cursor(data);
  const n = readNotification(c);
  return [n, c.offset];
}

/** The class of an alarm object (s7commplus Ids.ALARM_DAI_CLASS_RID). */
export const AlarmObjectClass = 2681;

/** A decoded alarm notification: its head, and the alarm part when there is one. */
export interface AlarmNotification {
  head: Notification;
  /** Whether the alarm part is present. */
  hasAlarms: boolean;
  alarmSubscriptionID: number;
  reserved: number;
  /** The alarm objects, each as its object-tree items. */
  objects: Item[][];
}

/** Decodes an alarm notification and returns how many bytes it took. */
export function decodeAlarmNotification(data: Uint8Array): [AlarmNotification, number] {
  const c = new Cursor(data);
  const head = readNotification(c);
  const a: AlarmNotification = { head, hasAlarms: false, alarmSubscriptionID: 0, reserved: 0, objects: [] };
  if (head.items.length > 0) throw c.fail("alarm notification with data-change values");
  if (c.remaining() === 0 || c.peek() === 0) return [a, c.offset];
  a.hasAlarms = true;
  a.alarmSubscriptionID = c.u32();
  a.reserved = c.u16();
  const rv = c.u8();
  if (rv !== 0x81) {
    c.offset--;
    throw c.fail(`unsupported alarm return value ${rv}`);
  }
  while (c.remaining() > 0 && c.peek() === P.ElementStartOfObject) a.objects.push(readTree(c));
  return [a, c.offset];
}

/**
 * The subscription the alarm notification belongs to: the head's, or the alarm part's when the head's is 0,
 * as s7commplus reads it.
 */
export function subscriptionIDOf(a: AlarmNotification): number {
  return a.hasAlarms && a.head.subscriptionID === 0 ? a.alarmSubscriptionID : a.head.subscriptionID;
}

// Alarm attribute ids (s7commplus Ids).
export const IDAlarmCPUAlarmID = 2670;
export const IDAlarmAllStatesInfo = 2671;
export const IDAlarmDomain = 2672;
export const IDAlarmMessageType = 4079;
export const IDAlarmSequenceCounter = 7917;
export const IDAlarmAlarmTexts = 7859;
export const IDAlarmAssociatedValues = 7860;

/** An attribute of an object; a struct attribute has no value. */
export interface TopAttribute {
  id: number;
  value: Value | undefined;
}

/** The attributes of an object tree's outermost object, in order; a struct attribute has no value. */
export function topAttributes(items: Item[]): TopAttribute[] {
  const out: TopAttribute[] = [];
  let stack: number[] = [];
  for (const it of items) {
    if (stack.length === 1 && stack[0] === frameObject) {
      if (it.kind === ItemKind.Attribute) out.push({ id: it.id, value: it.value });
      else if (it.kind === ItemKind.AttributeStruct) out.push({ id: it.id, value: undefined });
    }
    stack = step(stack, it) ?? [];
  }
  return out;
}

/**
 * The integer Python's int() gives a value of an integer datatype, as s7commplus reads alarm attributes;
 * undefined for other values.
 */
export function pythonInt(v: Value): bigint | undefined {
  if (v.kind !== ValueKind.Scalar || v.raw.length === 0 || v.raw.length > 8) return undefined;
  let u = 0n;
  for (const b of v.raw) u = (u << 8n) | BigInt(b);
  const width = v.raw.length * 8;
  switch (v.datatype) {
    case P.TypeBool:
      return u !== 0n ? 1n : 0n;
    case P.TypeUSInt:
    case P.TypeByte:
    case P.TypeUInt:
    case P.TypeWord:
    case P.TypeUDInt:
    case P.TypeAID:
    case P.TypeDWord:
    case P.TypeRID:
    case P.TypeULInt:
    case P.TypeLWord:
    case P.TypeTimestamp:
      return u;
    case P.TypeSInt:
    case P.TypeInt:
    case P.TypeDInt:
    case P.TypeLInt:
    case P.TypeTimespan:
      return BigInt.asIntN(width, u);
  }
  return undefined;
}

/**
 * s7commplus's view of an alarm object: CpuAlarmId, AllStatesInfo, Domain, MessageType and SequenceCounter as
 * int() reads them (0 when absent), or undefined when one is not an integer.
 */
function alarmView(items: Item[]): string | undefined {
  const attrs = topAttributes(items);
  const fields: string[] = [];
  for (const id of [
    IDAlarmCPUAlarmID,
    IDAlarmAllStatesInfo,
    IDAlarmDomain,
    IDAlarmMessageType,
    IDAlarmSequenceCounter,
  ]) {
    let text = "0";
    for (let i = attrs.length - 1; i >= 0; i--) {
      const a = attrs[i]!;
      if (a.id !== id) continue;
      if (a.value === undefined) return undefined;
      const n = pythonInt(a.value);
      if (n === undefined) return undefined;
      text = n.toString();
      break;
    }
    fields.push(text);
  }
  return fields.join("/");
}

export function isAlarmObject(items: Item[]): boolean {
  return items.length > 0 && items[0]!.kind === ItemKind.ObjectStart && items[0]!.classID === AlarmObjectClass;
}

const timestampText = (t: bigint | undefined): string => (t === undefined ? "-" : t.toString());

/**
 * The decode oracle's view of a notification (s7commplus-lean DecodeMain notificationText):
 * ID:TICK:SEQUENCE:TIMESTAMP:COUNTER:VALUES:ERRORS, VALUES as REF=HEX and ERRORS as REF=STATUS, each sorted by
 * reference, the last of two items with the same reference kept, as s7commplus's dictionaries do.
 */
export function notificationText(n: Notification): string {
  const values = new Map<number, string>();
  const errors = new Map<number, string>();
  for (const it of n.items) {
    if (itemFailed(it)) errors.set(it.reference, String(it.status));
    else values.set(it.reference, hexOf(it.value.bytes()));
  }
  const render = (m: Map<number, string>): string =>
    [...m.keys()]
      .sort((a, b) => a - b)
      .map((k) => `${k}=${m.get(k)}`)
      .join(",");
  return `${n.subscriptionID}:${n.creditTick}:${n.sequenceNumber}:${timestampText(n.timestamp)}:${n.changeCounter}:${render(values)}:${render(errors)}`;
}

/**
 * The decode oracle's view of an alarm notification (s7commplus-lean DecodeMain alarmText):
 * ID:TICK:SEQUENCE:TIMESTAMP:COUNTER:ALARMS, ALARMS the alarm view of each alarm-class object, joined by
 * commas; undefined when an alarm field is not an integer.
 */
export function alarmText(a: AlarmNotification): string | undefined {
  const views: string[] = [];
  for (const object of a.objects) {
    if (!isAlarmObject(object)) continue;
    const view = alarmView(object);
    if (view === undefined) return undefined;
    views.push(view);
  }
  const h = a.head;
  return `${subscriptionIDOf(a)}:${h.creditTick}:${h.sequenceNumber}:${timestampText(h.timestamp)}:${h.changeCounter}:${views.join(",")}`;
}
