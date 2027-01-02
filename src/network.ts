import { objectAttributes } from "./blockprops.js";
import { readU16 } from "./bytes.js";
import { protocolError } from "./errors.js";
import { decodeObjectName } from "./program.js";
import * as P from "./protocol.js";
import type { Item } from "./tree.js";
import { ValueKind } from "./value.js";

// The station name and the settings of the PROFINET interface X1, read from EXPLORE replies as s7commplus's network
// module and s7commplus-lean Network.lean read them (gijzelaerr/s7commplus-python#298). The layouts come from replies
// of a CPU 1211C FW V4.7, a CPU 1512SP F-1 PN FW V1.8.4, a CPU 1511-1 PN FW V2.9.9 and a CPU 1512SP F-1 PN FW V4.1.6.

/** The CPU object, whose name is the station name. */
export const idStation = 0x30;
/** The interface X1 and the sparse array of its records. */
export const idNetworkParameters = 0x4d;
export const idNetworkParametersAttribute = 3586;
const ipRecord = 4097;
const nameRecord = 4100;

/** The settings of a PLC's PROFINET interface X1. */
export interface NetworkParameters {
  address: string;
  subnetMask: string;
  /** The default gateway, "0.0.0.0" when none is set. */
  router: string;
  /** The PROFINET device name, when the PLC sent one. */
  deviceName?: string;
}

/** The station name, or undefined when the CPU object does not carry it. */
export function parseStationName(items: Item[]): string | undefined {
  const found = objectAttributes(idStation, items);
  if (!found) throw protocolError("EXPLORE reply holds no CPU object");
  const name = found[1].find((a) => a.id === P.IDObjectVariableTypeName);
  return name && decodeObjectName(name.value.bytes());
}

const startsWith = (b: Uint8Array, prefix: number[], at = 0): boolean => prefix.every((x, i) => b[at + i] === x);

/**
 * The name in a record of type 0xA201: its length, 01 00 00 00, the length of the name, two bytes sent as zero, the
 * ASCII name and zeros up to four bytes.
 */
function deviceName(r: Uint8Array): string | undefined {
  if (r.length < 12 || !startsWith(r, [0xa2, 0x01]) || readU16(r, 2) !== r.length - 4) return undefined;
  const size = readU16(r, 8);
  const name = r.subarray(12, 12 + size);
  if (!startsWith(r, [1, 0, 0, 0], 4) || name.length !== size || name.some((x) => x >= 0x80)) return undefined;
  return r.subarray(12 + size).some((x) => x !== 0) ? undefined : Buffer.from(name).toString("latin1");
}

/** The settings in the reply to an EXPLORE of the interface. */
export function parseNetworkParameters(items: Item[]): NetworkParameters {
  const records = objectAttributes(idNetworkParameters, items)?.[1].find(
    (a) => a.id === idNetworkParametersAttribute,
  )?.value;
  if (!records || records.kind !== ValueKind.Sparse || records.datatype !== P.TypeBlob)
    throw protocolError("EXPLORE reply does not carry the network parameters");
  const record = (key: number) => records.entries.find((e) => e.key === key)?.value.raw;
  const ip = record(ipRecord);
  if (!ip || ip.length !== 20 || !startsWith(ip, [0x30, 0, 0, 16, 1, 0, 0, 0]))
    throw protocolError("network parameters without a well-formed IP record");
  const address = (at: number) => ip.subarray(at, at + 4).join(".");
  const out: NetworkParameters = { address: address(8), subnetMask: address(12), router: address(16) };
  const named = record(nameRecord);
  if (named) {
    out.deviceName = deviceName(named);
    if (out.deviceName === undefined) throw protocolError("network parameters with a malformed name record");
  }
  return out;
}
