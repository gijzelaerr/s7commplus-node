/**
 * A native TypeScript implementation of the Siemens S7CommPlus protocol of S7-1200 and S7-1500 PLCs.
 *
 * This is an unofficial implementation, not a Siemens product. Use it only with an isolated,
 * non-safety-critical controller.
 */

// The client and its options.
export {
  Client,
  type ClientOptions,
  type Limits,
  type SubscribeOptions,
  type AlarmSubscribeOptions,
  type LegitimationReport,
} from "./client.js";
export { type TLSOptions } from "./transport.js";

// Errors.
export {
  S7CommPlusError,
  AuthenticationError,
  CertificateError,
  ConnectionError,
  IntegrityError,
  PLCError,
  ProtocolError,
  ReturnValueError,
  TimeoutError,
} from "./errors.js";
export { WriteError } from "./client.js";

// Addresses and values.
export { type Address, type WriteItem, type ItemResult, areaAddress, dbAddress } from "./message.js";
export { AreaInputs, AreaMarkers, AreaOutputs } from "./protocol.js";
export { Value, ValueKind, arrayValue, blobValue, scalarValue } from "./value.js";
export { Datatype, SoftDatatype } from "./datatypes.js";
export {
  DateTime,
  Duration,
  type TagValue,
  TimeOfDay,
  ValueRangeError,
  ValueTypeError,
  decodeTagValue,
} from "./values.js";

// The PLC program and its tags.
export { symbolAddress } from "./client.js";
export { type DataBlock, type SymbolInfo } from "./tagcatalog.js";
export { type DeclaredFlags } from "./symbols.js";
export { type BlockType, type ProgramObject, findBlock } from "./program.js";
export { type ProgramStructure, type StructureBlock, type StructureTagTable } from "./programstructure.js";
export { type DataBlockSnapshot } from "./snapshot.js";
export { type BlockProperties } from "./blockprops.js";
export { type CommentText, type Comments } from "./comments.js";
export { type ZlibDictionaries, type ZlibDictionary, loadZlibDictionaries } from "./explorexml.js";
export { type Item, ItemKind } from "./tree.js";
export { type TypeObject } from "./symbols.js";
export { type VartypeElement } from "./typeinfo.js";

// Subscriptions and alarms.
export { type SubscriptionItem, subscriptionItemOf } from "./subscription.js";
export { type Notification, type NotificationItem, itemFailed } from "./notification.js";
export { type Alarm, type AlarmEvent, type AlarmHMIInfo, type AlarmTexts, alarmHMIInfo } from "./alarm.js";
export { type AlarmClass, type TextList, TextLists } from "./textlibrary.js";

// Trace jobs and block watches.
export { type BlockWatchResult, type StoredTrace, type Trace, type TraceJob, watchPoint } from "./trace.js";

// The CPU and the session.
export { type CommunicationLimits, type CycleTime, type MemoryArea, type MemoryUsage } from "./cpuusage.js";
export { type NetworkParameters } from "./network.js";
export { CPUState, type Identification, OperatingStateRequest } from "./identification.js";
export { type DeviceInfo } from "./devices.js";
export { LegitimationMode } from "./sessionversion.js";
export { type OMSVersion } from "./sessioninfo.js";
