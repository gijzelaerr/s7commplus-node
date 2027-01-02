#!/usr/bin/env node
// s7commplus-cli: a command-line S7CommPlus client with the commands and output of
// s7commplus-lean's s7commplus-lean-cli, so that the same integration tests drive both:
//
//   s7commplus-cli [--emulator] [--timeout SECONDS] [--session-role N] [--max-items N] [--max-request-bytes N]
//       [--sessionkey] [--session-key-fingerprint FF:KEYID] [--test-key2 HEX] [--renew]
//       [--pin SHA256HEX | --insecure | --tls-ca PEM] [--tls-cert PEM --tls-key PEM]
//       [--password PW [--user NAME]] HOST PORT COMMAND...
//
// The commands and their output are those of s7commplus-go's s7commplus-cli: see the
// usage line below and README.md. The multi-item commands print one line per item, the
// value or "error 0xCODE", and exit 0 when some items fail. --max-items and
// --max-request-bytes set the batch limits (defaults 50 and 900; 0 turns a limit off).
// --emulator says the peer is the s7commplus emulator. --test-key2 HEX uses that key2
// instead of a random one, so the session key matches the one an emulator holds.
// Commands that install, load or delete something in the PLC need --allow-control; loading
// a snapshot or the start values also needs --session-role 1, which asks for that role.
// --pin, --insecure and --tls-ca run the session over TLS. Areas and LIDs are decimal or
// 0x hex; codes print as 0x and upper-case hex.

import { readFileSync } from "node:fs";
import { hexOf } from "../src/bytes.js";
import { type ClientOptions, Client, WriteError } from "../src/client.js";
import { ReturnValueError, showCode } from "../src/errors.js";
import { loadZlibDictionaries } from "../src/explorexml.js";
import { OperatingStateRequest } from "../src/identification.js";
import type { Alarm } from "../src/alarm.js";
import type { BlockProperties } from "../src/blockprops.js";
import { type Address, type WriteItem, dbAddress } from "../src/message.js";
import { itemFailed } from "../src/notification.js";
import { LegitimationMode, legitimationModeName } from "../src/sessionversion.js";
import { type SubscriptionItem, subscriptionItemOf } from "../src/subscription.js";
import { accessSequence, nameText } from "../src/symbols.js";
import type { TLSOptions } from "../src/transport.js";
import { type Parsers, parseProgramCommand, programUsage } from "./program.js";
import { DateTime, Duration, type TagValue, TimeOfDay } from "../src/values.js";
import { type Value, blobValue } from "../src/value.js";

const usage =
  "usage: s7commplus-cli [--emulator] [--timeout SECONDS] [--session-role N] [--max-items N] [--max-request-bytes N] [--sessionkey] " +
  "[--session-key-fingerprint FF:KEYID] [--test-key2 HEX] [--renew] " +
  "[--pin SHA256HEX | --insecure | --tls-ca PEM] [--tls-cert PEM --tls-key PEM] [--password PW [--user NAME]] HOST PORT " +
  "(info | read DB START SIZE | write DB START HEX | browse | cpu-state | block-properties RID | read-lids AREA LID... | " +
  "type-of AREA | type-info | symbols | read-tag BLOCK.TAG | read-tags BLOCK.TAG... | " +
  "read-multi DB:START:SIZE... | write-multi DB:START:HEX... | read-lids-multi AREA:LID:LID... | " +
  "write-lids-multi AREA:LID:LID=HEX... | subscribe COUNT AREA:LID:LID... | alarms | subscribe-alarms COUNT | " +
  "identification | plc-time | set-plc-time UNIX_NS | operating-state stop|run | read-value NAME | " +
  "write-value NAME JSON | device-info | program-objects | explore-xml DICTDIR RID [ATTR...] | comments DICTDIR | session-info | " +
  programUsage +
  ")";

class UsageError extends Error {
  constructor(message = "usage") {
    super(message);
  }
}

const out = (line: string): void => void process.stdout.write(line + "\n");
const err = (line: string): void => void process.stderr.write(line + "\n");

function parseUint(text: string, radix: 10 | 16, bits: number): number {
  const digits = radix === 16 ? /^[0-9a-fA-F]+$/ : /^[0-9]+$/;
  if (!digits.test(text)) throw new UsageError();
  const n = BigInt(radix === 16 ? "0x" + text : text);
  if (n >= 1n << BigInt(bits)) throw new UsageError();
  return Number(n);
}

function parseBig(text: string, bits: number): bigint {
  if (!/^[0-9]+$/.test(text)) throw new UsageError();
  const n = BigInt(text);
  if (n >= 1n << BigInt(bits)) throw new UsageError();
  return n;
}

/** Decimal, or hex after 0x. */
function parseNumber(text: string, bits = 32): number {
  if (text.startsWith("0x") || text.startsWith("0X")) return parseUint(text.slice(2), 16, bits);
  return parseUint(text, 10, bits);
}

const parseDecimal = (text: string, bits: number) => parseUint(text, 10, bits);

function parseHex(text: string): Uint8Array {
  if (!/^(?:[0-9a-fA-F]{2})*$/.test(text)) throw new UsageError();
  return new Uint8Array(Buffer.from(text, "hex"));
}

/** DB:START:REST. */
function parseItem(text: string): [number, number, string] {
  const parts = text.split(":");
  if (parts.length !== 3) throw new UsageError();
  return [parseDecimal(parts[0]!, 16), parseDecimal(parts[1]!, 32), parts[2]!];
}

function parseLids(area: string, lids: string[]): Address {
  return { area: parseNumber(area), lids: lids.map((l) => parseNumber(l)), symbolCRC: 0 };
}

/** AREA:LID:LID.... */
function parsePath(text: string): Address {
  const parts = text.split(":");
  if (parts.length < 2) throw new UsageError();
  return parseLids(parts[0]!, parts.slice(1));
}

const valueLine = (v: Value) => `0x${v.datatype.toString(16).padStart(2, "0")} ${hexOf(v.bytes())}`;

function errorLine(e: Error): string {
  return e instanceof ReturnValueError ? "error " + showCode(e.code) : "error " + e.message;
}

/** JSON as Python's json.dumps writes it: non-ASCII characters escaped. */
function pyJSON(s: string): string {
  return JSON.stringify(s).replace(/[\u007f-\uffff]/g, (c) =>
    c === "\u007f" ? c : "\\u" + c.charCodeAt(0).toString(16).padStart(4, "0"),
  );
}

/** UTF-8 text, or its bytes as hex when they are not UTF-8. */
function textOf(b: Uint8Array): string {
  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(b);
  } catch {
    return hexOf(b);
  }
}

/**
 * One "field value" line per property the block sent, then its type info and, for a data
 * block without an IdentES document, its kind (s7commplus-lean blockPropertiesLines).
 */
function blockPropertiesLines(p: BlockProperties): string[] {
  const kind = p.blockType() || `class ${p.classID}`;
  const lines = ["type " + kind];
  if (p.name !== undefined) lines.push("name " + textOf(p.name));
  const fields: [string, bigint | undefined][] = [
    ["number", p.number],
    ["language", p.language],
    ["load-memory", p.loadMemory],
    ["work-memory", p.workMemory],
    ["code-modified", p.codeModified],
    ["interface-modified", p.interfaceModified],
    ["data-modified", p.dataModified],
    ["last-loaded", p.lastLoaded],
  ];
  for (const [field, value] of fields) if (value !== undefined) lines.push(`${field} ${value}`);
  for (const t of p.title) lines.push(`title ${t.lcid} ${textOf(t.text)}`);
  for (const t of p.comment) lines.push(`comment ${t.lcid} ${textOf(t.text)}`);
  if (p.typeInfoRID !== undefined) lines.push("type-info " + showCode(BigInt(p.typeInfoRID)));
  const dbKind = p.dataBlockKind();
  if (dbKind) lines.push("db-kind " + dbKind);
  return lines;
}

/** An alarm as ID STATE DOMAIN SEQUENCE NAME, then its texts by language. */
function alarmLine(a: Alarm): string {
  let line = `0x${a.cpuAlarmID.toString(16).toUpperCase().padStart(16, "0")} ${a.state} ${a.domain} ${a.sequenceCounter} ${a.name}`;
  for (const l of [...a.texts.keys()].sort((x, y) => x - y))
    line += ` ${l}=${JSON.stringify(a.texts.get(l)!.alarmText)}`;
  return line;
}

function writtenLines(n: number, e: unknown): void {
  let refused = new Map<number, bigint>();
  if (e instanceof WriteError) refused = e.refused;
  else if (e !== undefined) throw e;
  for (let i = 0; i < n; i++) {
    const code = refused.get(i);
    out(code === undefined ? "ok" : "error " + showCode(code));
  }
}

async function written(n: number, op: Promise<void>): Promise<void> {
  let failure: unknown;
  try {
    await op;
  } catch (e) {
    failure = e;
  }
  writtenLines(n, failure);
}

/** A typed value as JSON: 64-bit integers as numbers, times as ISO 8601 or nanoseconds, bytes as hex. */
function valueJSON(v: TagValue): string {
  if (typeof v === "bigint") return String(v);
  if (typeof v === "number") return Number.isFinite(v) ? JSON.stringify(v) : JSON.stringify(String(v));
  if (typeof v === "boolean" || typeof v === "string") return JSON.stringify(v);
  if (v instanceof Uint8Array) return JSON.stringify(hexOf(v));
  if (v instanceof DateTime) return JSON.stringify(v.toISOString());
  if (v instanceof Duration || v instanceof TimeOfDay) return String(v.nanoseconds);
  if (Array.isArray(v)) return "[" + v.map(valueJSON).join(",") + "]";
  return (
    "{" +
    Object.keys(v)
      .sort()
      .map((k) => JSON.stringify(k) + ":" + valueJSON(v[k]!))
      .join(",") +
    "}"
  );
}

/** Parsed JSON with integers kept exact: integers beyond 2^53 become bigints. */
function parseJSONValue(text: string): unknown {
  const big = new Map<string, bigint>();
  let counter = 0;
  // Quote long integers outside strings so that JSON.parse keeps them.
  const marked = text.replace(
    /("(?:[^"\\]|\\.)*")|(-?\d{16,})(?![.eE\d])/g,
    (m, str: string | undefined, num: string | undefined) => {
      if (str !== undefined || num === undefined) return m;
      const key = `\u0000big${counter++}`;
      big.set(key, BigInt(num));
      return JSON.stringify(key);
    },
  );
  return JSON.parse(marked, (_k, v: unknown) => {
    if (typeof v === "string" && big.has(v)) {
      const n = big.get(v)!;
      return Number.isSafeInteger(Number(n)) ? Number(n) : n;
    }
    return v;
  });
}

type Command = (c: Client) => Promise<void>;

const parsers: Parsers = {
  decimal: parseDecimal,
  number: parseNumber,
  big: (text) => {
    if (!/^(?:0[xX][0-9a-fA-F]+|[0-9]+)$/.test(text)) throw new UsageError();
    const n = BigInt(text);
    if (n >= 1n << 64n) throw new UsageError();
    return n;
  },
  hex: parseHex,
  usage: () => {
    throw new UsageError();
  },
};

function parseCommand(args: string[]): Command {
  if (args.length === 0) throw new UsageError();
  const [name, ...a] = args as [string, ...string[]];
  const program = parseProgramCommand(name, a, parsers);
  if (program) {
    return async (c) => {
      for await (const line of await program(c)) out(line);
    };
  }
  switch (name) {
    case "read":
      if (a.length === 3) {
        const [db, start, size] = [parseDecimal(a[0]!, 16), parseDecimal(a[1]!, 32), parseDecimal(a[2]!, 32)];
        return async (c) => out(hexOf(await c.readDB(db, start, size)));
      }
      break;
    case "write":
      if (a.length === 3) {
        const [db, start, data] = [parseDecimal(a[0]!, 16), parseDecimal(a[1]!, 32), parseHex(a[2]!)];
        return (c) => c.writeDB(db, start, data);
      }
      break;
    case "browse":
      if (a.length === 0) {
        return async (c) => {
          for (const b of await c.listDataBlocks()) out(`${b.number} ${b.name}`);
        };
      }
      break;
    case "cpu-state":
      if (a.length === 0) return async (c) => out(await c.cpuState());
      break;
    case "read-lids":
      if (a.length >= 2) {
        const address = parseLids(a[0]!, a.slice(1));
        return async (c) => out(valueLine(await c.read(address)));
      }
      break;
    case "block-properties":
      if (a.length === 1) {
        const rid = parseNumber(a[0]!);
        return async (c) => {
          for (const line of blockPropertiesLines(await c.blockProperties(rid))) out(line);
        };
      }
      break;
    case "subscribe":
      if (a.length >= 2) {
        const count = parseDecimal(a[0]!, 16);
        if (count === 0) throw new UsageError();
        const items: SubscriptionItem[] = a.slice(1).map((p) => subscriptionItemOf(parsePath(p)));
        return async (c) => {
          const id = await c.subscribe(items, { cycle: 100 });
          for (let i = 0; i < count; i++) {
            const n = await c.receiveNotification(5000);
            out(
              n.items
                .map((it) =>
                  itemFailed(it) ? `${it.reference}=error ${it.status}` : `${it.reference}=${hexOf(it.value.bytes())}`,
                )
                .join(" "),
            );
          }
          await c.unsubscribe(id);
        };
      }
      break;
    case "program-objects":
      if (a.length === 0) {
        return async (c) => {
          for (const o of await c.programObjects()) {
            const number = o.number();
            out(
              `${o.relationID.toString(16).padStart(8, "0")} ${o.classID} ${number === undefined ? "-" : number} ${o.name}`,
            );
          }
        };
      }
      break;
    case "explore-xml":
      if (a.length >= 2) {
        const rid = parseNumber(a[1]!);
        const attributes = a.slice(2).map((x) => parseNumber(x));
        return async (c) => {
          const xml = await c.exploreXML(rid, attributes, loadZlibDictionaries(a[0]!));
          if (xml === undefined) throw new Error("no zlib stream in the reply");
          process.stdout.write(xml);
        };
      }
      break;
    case "comments":
      if (a.length === 1) {
        return async (c) => {
          const comments = await c.getComments(loadZlibDictionaries(a[0]!), 1_000_000, 64);
          for (const n of comments.names()) out(`${n} ${pyJSON(comments.get(n) ?? "")}`);
        };
      }
      break;
    case "info":
      if (a.length === 0) {
        return async (c) => {
          out(`session 0x${c.sessionID.toString(16).padStart(8, "0")}`);
          out(`version ${c.protocolVersion}`);
          out(`tls ${c.tlsVersion !== ""}`);
          if (c.sessionKeyFingerprint !== undefined) out(`session-key ${c.sessionKeyFingerprint}`);
          out(c.protectionLevel === undefined ? "protection-level none" : `protection-level ${c.protectionLevel}`);
          if (c.deviceString !== undefined) out(`device ${c.deviceString}`);
        };
      }
      break;
    case "session-info":
      if (a.length === 0) {
        return async (c) => {
          out(`secured ${c.securedSession}`);
          out(`roles ${c.serverSessionRoles ?? "-"}`);
          const oms = c.sessionOMSVersion;
          out(oms === undefined ? "oms -" : `oms ${oms.system} ${oms.project ?? "-"}`);
          out(`session-key ${c.sessionKeyFingerprint ?? "-"}`);
        };
      }
      break;
    case "device-info":
      if (a.length === 0) {
        return async (c) => {
          const info = c.deviceInfo;
          if (!info) throw new Error("the PLC sent no device string");
          out(`${info.orderNumber}\n${info.firmware}\n${info.name}\n${info.family}`);
        };
      }
      break;
    case "read-value":
      if (a.length === 1) return async (c) => out(valueJSON(await c.readValue(a[0]!)));
      break;
    case "write-value":
      if (a.length === 2) {
        let value: unknown;
        try {
          value = parseJSONValue(a[1]!);
        } catch {
          throw new UsageError();
        }
        return (c) => c.writeValue(a[0]!, value);
      }
      break;
    case "identification":
      if (a.length === 0) {
        return async (c) => {
          const id = await c.readIdentification();
          const field = (label: string, value: string | undefined) =>
            out(value === undefined ? `${label} -` : `${label} ${pyJSON(value)}`);
          field("order-number", id.orderNumber);
          field("serial-number", id.serialNumber);
          out(`hardware-revision ${id.hardwareRevision ?? "-"}`);
          field("firmware", id.firmware);
          field("plant-designation", id.plantDesignation);
          field("location", id.location);
          field("installation-date", id.installationDate);
          field("additional-information", id.additionalInformation);
          field("module-name", id.moduleName);
        };
      }
      break;
    case "plc-time":
      if (a.length === 0) {
        return async (c) => {
          const ns = await c.plcTimeNanos();
          out(`${ns} ${new DateTime(ns).toISOString()}`);
        };
      }
      break;
    case "set-plc-time":
      if (a.length === 1) {
        const ns = parseBig(a[0]!, 63);
        return (c) => c.setPLCTime(ns);
      }
      break;
    case "operating-state":
      if (a.length === 1) {
        const state = { stop: OperatingStateRequest.Stop, run: OperatingStateRequest.Run }[a[0]!];
        if (state === undefined) throw new UsageError();
        return async (c) => {
          await c.setOperatingState(state, 20_000);
          out(await c.cpuState());
        };
      }
      break;
    case "alarms":
      if (a.length === 0) {
        return async (c) => {
          for (const alarm of await c.readAlarms()) out(alarmLine(alarm));
        };
      }
      break;
    case "subscribe-alarms":
      if (a.length === 1) {
        const count = parseDecimal(a[0]!, 16);
        return async (c) => {
          const id = await c.subscribeAlarms();
          for (let i = 0; i < count; i++) {
            const e = await c.receiveAlarms(5000);
            for (const alarm of e.alarms) out(alarmLine(alarm));
          }
          await c.unsubscribeAlarms(id);
        };
      }
      break;
    case "type-of":
      if (a.length === 1) {
        const area = parseNumber(a[0]!);
        return async (c) => out(String(await c.typeInfoID(area)));
      }
      break;
    case "type-info":
      if (a.length === 0) {
        return async (c) => {
          for (const t of await c.typeInformation()) {
            out(`type ${t.relationID}`);
            t.vartypes.forEach((e, i) =>
              out(`  ${e.lid()} ${e.softDatatype()} ${e.kind()} ${nameText(t.varnames[i] ?? new Uint8Array(0))}`),
            );
          }
        };
      }
      break;
    case "symbols":
      if (a.length === 0) {
        return async (c) => {
          for (const s of await c.symbols()) out(`${s.name} ${accessSequence(s.area, s.lids)} ${s.softDatatype}`);
        };
      }
      break;
    case "read-tag":
      if (a.length === 1) return async (c) => out(valueLine(await c.readTag(a[0]!)));
      break;
    case "read-tags":
      if (a.length > 0) {
        return async (c) => {
          for (const r of await c.readTags(a)) out(r.error ? errorLine(r.error) : valueLine(r.value));
        };
      }
      break;
    case "read-multi":
      if (a.length > 0) {
        const addresses = a.map((x) => {
          const [db, start, rest] = parseItem(x);
          return dbAddress(db, start, parseDecimal(rest, 32));
        });
        return async (c) => {
          for (const r of await c.readMulti(addresses)) out(r.error ? errorLine(r.error) : hexOf(r.value.bytes()));
        };
      }
      break;
    case "write-multi":
      if (a.length > 0) {
        const items: WriteItem[] = a.map((x) => {
          const [db, start, rest] = parseItem(x);
          const data = parseHex(rest);
          return { address: dbAddress(db, start, data.length), value: blobValue(data) };
        });
        return (c) => written(items.length, c.writeMulti(items));
      }
      break;
    case "read-lids-multi":
      if (a.length > 0) {
        const addresses = a.map(parsePath);
        return async (c) => {
          for (const r of await c.readMulti(addresses)) out(r.error ? errorLine(r.error) : valueLine(r.value));
        };
      }
      break;
    case "write-lids-multi":
      if (a.length > 0) {
        const items: WriteItem[] = a.map((x) => {
          const parts = x.split("=");
          if (parts.length !== 2) throw new UsageError();
          return { address: parsePath(parts[0]!), value: blobValue(parseHex(parts[1]!)) };
        });
        return (c) => written(items.length, c.writeMulti(items));
      }
      break;
  }
  throw new UsageError();
}

/** Removes "flag N" from args and returns N, or def when absent. */
function takeOption(args: string[], flag: string, def: number): [number, string[]] {
  const i = args.indexOf(flag);
  if (i < 0) return [def, args];
  if (i + 1 >= args.length) throw new UsageError();
  const n = parseDecimal(args[i + 1]!, 31);
  return [n, [...args.slice(0, i), ...args.slice(i + 2)]];
}

/**
 * Legitimates a TLS session after it opens and says what it did, as
 * s7commplus-lean-tls-cli does: the legacy exchange has no user name, so --user is then
 * left out with a warning.
 */
async function legitimate(client: Client, password: string, user: string): Promise<void> {
  const legacy = client.legitimationMode === LegitimationMode.Legacy;
  const report = await client.authenticate(password, legacy ? "" : user);
  if (!report) {
    err(`not legitimated: the PLC grants full access (protection level ${client.protectionLevel ?? 0})`);
    return;
  }
  err(`legitimated (${legitimationModeName(report.mode)}), protection level ${report.before} -> ${report.after}`);
  if (report.mode === LegitimationMode.Legacy && user !== "") {
    err("warning: the legacy legitimation has no user name; --user was not sent");
  }
}

async function run(argv: string[]): Promise<number> {
  const emulator = argv.includes("--emulator");
  let rest = argv.filter((x) => x !== "--emulator");
  let maxItems: number;
  let maxBytes: number;
  [maxItems, rest] = takeOption(rest, "--max-items", 50);
  [maxBytes, rest] = takeOption(rest, "--max-request-bytes", 900);
  const limit = (n: number) => (n === 0 ? -1 : n);
  const opts: ClientOptions = { limits: { maxItems: limit(maxItems), maxRequestBytes: limit(maxBytes) }, emulator };
  let tls: TLSOptions | undefined;
  let user = "";
  let certFile = "";
  let keyFile = "";
  let renew = false;
  let hasPassword = false;
  let hasUser = false;
  while (rest.length > 0 && rest[0]!.startsWith("--")) {
    const [flag, value] = [rest[0]!, rest[1]];
    if (flag === "--pin" && value !== undefined) {
      const pin = parseHex(value.replaceAll(":", ""));
      if (pin.length !== 32 || tls) throw new UsageError();
      tls = { certFingerprint: pin };
      rest = rest.slice(2);
    } else if (flag === "--insecure") {
      if (tls) throw new UsageError();
      tls = { insecureSkipVerify: true };
      rest = rest.slice(1);
    } else if (flag === "--tls-ca" && value !== undefined) {
      const pem = readFileSync(value, "utf8");
      if (!pem.includes("-----BEGIN CERTIFICATE-----") || tls) throw new UsageError();
      tls = { ca: pem };
      rest = rest.slice(2);
    } else if (flag === "--tls-cert" && value !== undefined) {
      certFile = value;
      rest = rest.slice(2);
    } else if (flag === "--tls-key" && value !== undefined) {
      keyFile = value;
      rest = rest.slice(2);
    } else if (flag === "--user" && value !== undefined && !hasUser) {
      user = value;
      hasUser = true;
      rest = rest.slice(2);
    } else if (flag === "--timeout" && value !== undefined) {
      const seconds = Number(value);
      if (!/^[0-9.eE+-]+$/.test(value) || !(seconds > 0) || seconds > 3600) throw new UsageError();
      opts.timeout = seconds * 1000;
      rest = rest.slice(2);
    } else if (flag === "--session-role" && value !== undefined) {
      opts.sessionRole = parseNumber(value);
      rest = rest.slice(2);
    } else if (flag === "--renew") {
      renew = true;
      rest = rest.slice(1);
    } else if (flag === "--sessionkey") {
      // SessionKey sessions start whenever the PLC asks for one.
      rest = rest.slice(1);
    } else if (flag === "--session-key-fingerprint" && value !== undefined) {
      opts.sessionKeyFingerprint = value;
      rest = rest.slice(2);
    } else if (flag === "--test-key2" && value !== undefined) {
      const key2 = parseHex(value);
      if (key2.length !== 24) throw new UsageError();
      opts.testKey2 = key2;
      rest = rest.slice(2);
    } else if (flag === "--password" && value !== undefined && !hasPassword) {
      opts.password = value;
      hasPassword = true;
      rest = rest.slice(2);
    } else {
      throw new UsageError(`${flag} is not supported`);
    }
  }
  if (hasUser && !hasPassword) throw new UsageError("--user needs --password");
  opts.username = user;
  if ((certFile === "") !== (keyFile === "") || (certFile !== "" && !tls)) throw new UsageError();
  if (tls && certFile !== "") {
    tls.cert = readFileSync(certFile);
    tls.key = readFileSync(keyFile);
  }
  if (rest.length < 3) throw new UsageError();
  const port = parseDecimal(rest[1]!, 16);
  const cmd = parseCommand(rest.slice(2));
  if (tls?.insecureSkipVerify) err("warning: --insecure accepts any certificate");
  // Over TLS the CLI legitimates after the session opens, to report it.
  let password = "";
  if (tls) {
    opts.tls = tls;
    password = opts.password ?? "";
    opts.password = "";
    opts.username = "";
  }
  const client = await Client.connect(rest[0]!, port, opts);
  try {
    if (renew) await client.renewSessionKey();
    if (tls) {
      err(`connected over ${client.tlsVersion}`);
      if (password !== "") await legitimate(client, password, user);
    }
    await cmd(client);
  } finally {
    await client.close();
  }
  return 0;
}

let code: number;
try {
  code = await run(process.argv.slice(2));
} catch (e) {
  if (e instanceof UsageError) {
    err(e.message === "usage" ? usage : `error: ${e.message}`);
    code = 2;
  } else {
    err(`error: ${e instanceof Error ? e.message : String(e)}`);
    code = 1;
  }
}
process.stdout.write("", () => process.stderr.write("", () => process.exit(code)));
