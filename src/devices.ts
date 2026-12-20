import { deviceNames } from "./devicesTable.js";

/** What a PLC's ServerSessionVersion says about it. */
export interface DeviceInfo {
  /** The PAOM string as sent, e.g. "1;6ES7 512-1SK01-0AB0;V1.8". */
  deviceString: string;
  /** e.g. "6ES7 512-1SK01-0AB0". */
  orderNumber: string;
  /** As sent, e.g. "V1.8". */
  firmware: string;
  /** The module name from s7commplus's device table, "" when unknown. */
  name: string;
  /** deviceFamily of the order number, "" when unknown. */
  family: string;
}

/**
 * Python's str.isspace, whose str.strip s7commplus applies: Unicode white space and the separators U+001C to
 * U+001F.
 */
export function isPythonSpace(r: string): boolean {
  const c = r.codePointAt(0)!;
  return (
    (c >= 0x09 && c <= 0x0d) ||
    (c >= 0x1c && c <= 0x20) ||
    c === 0x85 ||
    c === 0xa0 ||
    c === 0x1680 ||
    (c >= 0x2000 && c <= 0x200a) ||
    c === 0x2028 ||
    c === 0x2029 ||
    c === 0x202f ||
    c === 0x205f ||
    c === 0x3000
  );
}

export function pythonStrip(s: string): string {
  const rs = [...s];
  let start = 0;
  let end = rs.length;
  while (start < end && isPythonSpace(rs[start]!)) start++;
  while (end > start && isPythonSpace(rs[end - 1]!)) end--;
  return rs.slice(start, end).join("");
}

/** Go's strings.TrimSpace: Unicode white space (without U+001C to U+001F). */
export function goTrimSpace(s: string): string {
  const rs = [...s];
  const space = (r: string): boolean => isPythonSpace(r) && !(r >= "\x1c" && r <= "\x1f");
  let start = 0;
  let end = rs.length;
  while (start < end && space(rs[start]!)) start++;
  while (end > start && space(rs[end - 1]!)) end--;
  return rs.slice(start, end).join("");
}

/**
 * Splits a PAOM device string, "<series>;<order number>;<firmware>" with optional padding around the fields, as
 * s7commplus parse_device_string does; undefined when it has fewer than three fields or no order number.
 */
export function parseDeviceString(s: string): DeviceInfo | undefined {
  const fields = s.split(";").map(pythonStrip);
  if (fields.length < 3 || fields[1] === "") return undefined;
  const order = fields[1]!;
  return {
    deviceString: s,
    orderNumber: order,
    firmware: fields[fields.length - 1]!,
    name: deviceName(order),
    family: deviceFamily(order),
  };
}

/** The module name of an order number, "" when unknown. The middle field of a whole PAOM string resolves too. */
export function deviceName(orderNumber: string): string {
  let key = goTrimSpace(orderNumber);
  if (key.includes(";")) {
    const fields = key.split(";");
    if (fields.length >= 2) key = goTrimSpace(fields[1]!);
  }
  return deviceNames.get(key) ?? "";
}

const softwareOrSP = /\b1\d{3}SP|\b15\d\dS\b/;

/**
 * Classifies an order number: "s7-1200", "s7-1500", "s7-1500-sp" (the SP and software controllers), "plcsim" or
 * "et200"; "" when the order number is unknown or not a controller.
 */
export function deviceFamily(orderNumber: string): string {
  const name = deviceName(orderNumber);
  if (name === "") return "";
  const upper = name.toUpperCase();
  if (upper.includes("ET200")) return "et200";
  if (upper.includes("SIM")) return "plcsim";
  if (softwareOrSP.test(upper)) return "s7-1500-sp";
  if (upper.includes("CPU 15")) return "s7-1500";
  if (upper.includes("CPU 12")) return "s7-1200";
  return "";
}
