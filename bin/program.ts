import { type Alarm, alarmHMIInfo } from "../src/alarm.js";
import { hexOf } from "../src/bytes.js";
import type { Client } from "../src/client.js";
import type { CommunicationLimits, CycleTime, MemoryUsage } from "../src/cpuusage.js";
import type { ProgramStructure } from "../src/programstructure.js";
import type { DataBlockSnapshot } from "../src/snapshot.js";
import type { SymbolInfo } from "../src/tagcatalog.js";
import type { NetworkParameters } from "../src/network.js";
import type { AlarmClass, TextLists } from "../src/textlibrary.js";
import type { StoredTrace, Trace } from "../src/trace.js";

// The commands on the program, its texts, the CPU and its jobs, with the output of s7commplus-lean-cli: the fields of a
// line separated by tabs, tabs, line ends and backslashes in a text escaped, and "-" for an absent value or no bytes.

export const programUsage =
  "tag-details | languages | text-lists [LCID...] | alarm-texts [LCID...] | alarm-classes | alarm-messages | " +
  "program-structure | station-name | network-parameters | cycle-time | memory-usage | limits | snapshot DB | traces | stored-traces | " +
  "(load-snapshot DB TYPE_INFO LAYOUT_STAMP CLASSIC RETAIN VOLATILE | reset-to-start-values DB | " +
  "create-trace NAME REQUEST TRIGGER INTERPRETATION SIZE | enable-trace ID on|off | delete-trace ID | " +
  "delete-stored-trace ID | watch-block COUNT NAME REQUEST TRIGGER) --allow-control";

/** What a command prints, in lines. */
type Lines = Iterable<string> | AsyncIterable<string>;
type Command = (c: Client) => Lines | Promise<Lines>;

/** The parsers of the arguments; each throws the usage error. */
export interface Parsers {
  decimal(text: string, bits: number): number;
  number(text: string, bits?: number): number;
  big(text: string): bigint;
  hex(text: string): Uint8Array;
  usage(): never;
}

type Field = string | number | bigint | boolean | Uint8Array | undefined;

const escapes: { [c: string]: string } = { "\\": "\\\\", "\t": "\\t", "\n": "\\n", "\r": "\\r" };

function shown(f: Field): string {
  if (f === undefined) return "-";
  if (typeof f === "boolean") return f ? "yes" : "no";
  if (f instanceof Uint8Array) return hexOf(f) || "-";
  return String(f).replace(/[\\\t\n\r]/g, (c) => escapes[c]!);
}

const row = (...fields: Field[]): string => fields.map(shown).join("\t");
const hexID = (id: number | bigint): string => "0x" + id.toString(16).toUpperCase();

function* textListLines(t: TextLists): Iterable<string> {
  for (const [name, number] of t.names) yield row("name", name, number);
  for (const l of t.lists) for (const [value, text] of l.texts) yield row(l.number, l.languageID, value, text);
}

async function* alarmTextLines(c: Client, languages?: number[]): AsyncIterable<string> {
  const texts = await c.alarmTexts(languages);
  for (const language of languages ?? (await c.languages())) {
    for (const [id, byLanguage] of texts) {
      const t = byLanguage.get(language);
      if (!t) continue;
      if (t.infoText) yield row(id, language, "info", t.infoText);
      if (t.alarmText) yield row(id, language, "alarm", t.alarmText);
      for (const [i, text] of t.additionalTexts.entries())
        if (text) yield row(id, language, `additional${i + 1}`, text);
    }
  }
}

function* alarmClassLines(classes: AlarmClass[]): Iterable<string> {
  for (const c of classes) {
    yield row("class", c.id, c.name, c.priority, c.acknowledge);
    for (const [language, text] of c.displayNames) yield row("display-name", c.id, language, text);
    for (const [language, text] of c.shortNames) yield row("short-name", c.id, language, text);
  }
}

function* alarmMessageLines(alarms: Alarm[]): Iterable<string> {
  for (const a of alarms) {
    const info = alarmHMIInfo(a.hmiInfo);
    yield row("alarm", a.cpuAlarmID, a.state, info?.alarmClass, info?.producer, info?.priority);
    for (const [language, t] of [...a.texts].sort(([x], [y]) => x - y)) {
      if (t.infoText) yield row("info", a.cpuAlarmID, language, t.infoText);
      if (t.alarmText) yield row("alarm", a.cpuAlarmID, language, t.alarmText);
    }
  }
}

function* structureLines(p: ProgramStructure): Iterable<string> {
  for (const b of p.blocks) {
    const { relationID, blockType, number, name, subtype, language, modified, folder } = b;
    yield row("block", relationID, blockType, number, name, subtype, language, modified, folder.join("/"));
  }
  for (const t of p.tagTables) yield row("tag-table", t.name, t.modified, t.folder.join("/"));
}

/** NAME VALUE of the fields that have a value, in the order of their interface. */
const fieldLines = (found: CycleTime | CommunicationLimits): string[] =>
  Object.entries(found)
    .filter(([, value]) => value !== undefined)
    .map(([name, value]) => `${name.replace(/[A-Z]/g, (c) => "-" + c.toLowerCase())} ${value}`);

const networkLines = (p: NetworkParameters): string[] => [
  `address ${p.address}`,
  `mask ${p.subnetMask}`,
  `router ${p.router}`,
  ...(p.deviceName === undefined ? [] : [`device-name ${p.deviceName}`]),
];

const memoryLines = (u: MemoryUsage): string[] =>
  (["load", "work", "code", "data", "retain"] as const).flatMap((name) => {
    const area = u[name];
    return area ? [`${name} ${area.total} ${area.used}`] : [];
  });

const snapshotLines = (s: DataBlockSnapshot): string[] => [
  `type-info ${hexID(s.typeInfoRID)}`,
  `layout-stamp ${hexID(s.layoutStamp)}`,
  `classic ${shown(s.classic)}`,
  `retain ${shown(s.retain)}`,
  `volatile ${shown(s.volatile)}`,
];

const traceLine = (t: Trace): string =>
  row(
    ...[hexID(t.objectID), t.name, t.enabled, t.permanent, t.created, t.bufferSize, t.completed],
    ...[t.request, t.trigger, t.interpretation, t.samples],
  );

const storedTraceLine = (t: StoredTrace): string =>
  row(
    ...[hexID(t.objectID), t.name, t.activated, t.saved, t.sequenceNumber, t.bufferSize],
    ...[t.request, t.trigger, t.interpretation, t.samples],
  );

const tagLine = ({ name, declared: d }: SymbolInfo): string => row(name, d.retain, d.accessible, d.writable, d.visible);

/** The commands that only read and take no arguments. */
const readCommands: { [name: string]: Command } = {
  "tag-details": async (c) => (await c.symbols()).map(tagLine),
  languages: async (c) => (await c.languages()).map(String),
  "alarm-classes": async (c) => alarmClassLines(await c.alarmClasses()),
  "alarm-messages": async (c) => alarmMessageLines(await c.readAlarms(undefined, await c.textLists())),
  "program-structure": async (c) => structureLines(await c.programStructure()),
  "station-name": async (c) => [row((await c.stationName()) ?? "")],
  "network-parameters": async (c) => networkLines(await c.networkParameters()),
  "cycle-time": async (c) => fieldLines(await c.cycleTime()),
  "memory-usage": async (c) => memoryLines(await c.memoryUsage()),
  limits: async (c) => fieldLines(await c.communicationLimits()),
  traces: async (c) => (await c.traces(true)).map(traceLine),
  "stored-traces": async (c) => (await c.storedTraces(true)).map(storedTraceLine),
};

/** A command that changes the PLC and prints nothing. */
const quiet =
  (change: (c: Client) => Promise<void>): Command =>
  async (c) => {
    await change(c);
    return [];
  };

/** The commands that change the PLC, by name, with how many arguments they take. */
const controlCommands: { [name: string]: [number, (a: string[], p: Parsers) => Command] } = {
  "load-snapshot": [
    6,
    (a, p) => {
      const [number, typeInfoRID, layoutStamp] = [p.decimal(a[0]!, 16), p.number(a[1]!), p.big(a[2]!)];
      const [classic, retain, volatile] = bytesArgs(a.slice(3), p) as [Uint8Array, Uint8Array, Uint8Array];
      return quiet((c) => c.loadSnapshot({ number, typeInfoRID, layoutStamp, classic, retain, volatile }));
    },
  ],
  "reset-to-start-values": [
    1,
    (a, p) => {
      const db = p.decimal(a[0]!, 16);
      return quiet((c) => c.resetToStartValues(db));
    },
  ],
  "create-trace": [
    5,
    (a, p) => {
      const [request, trigger, interpretation] = bytesArgs(a.slice(1, 4), p) as [Uint8Array, Uint8Array, Uint8Array];
      const job = { name: a[0]!, request, trigger, interpretation, bufferSize: p.decimal(a[4]!, 32) };
      return async (c) => [hexID(await c.createTrace(job))];
    },
  ],
  "enable-trace": [
    2,
    (a, p) => {
      const id = p.number(a[0]!);
      if (a[1] !== "on" && a[1] !== "off") p.usage();
      return quiet((c) => c.setTraceEnabled(id, a[1] === "on"));
    },
  ],
  "delete-trace": [
    1,
    (a, p) => {
      const id = p.number(a[0]!);
      return quiet((c) => c.deleteTrace(id));
    },
  ],
  "delete-stored-trace": [
    1,
    (a, p) => {
      const id = p.number(a[0]!);
      return quiet((c) => c.deleteStoredTrace(id));
    },
  ],
  "watch-block": [
    4,
    (a, p) => {
      const count = p.decimal(a[0]!, 16);
      const [request, trigger] = bytesArgs(a.slice(2), p) as [Uint8Array, Uint8Array];
      return (c) => watchLines(c, count, a[1]!, request, trigger);
    },
  ],
};

async function* watchLines(
  c: Client,
  count: number,
  name: string,
  request: Uint8Array,
  trigger: Uint8Array,
): AsyncIterable<string> {
  const id = await c.createBlockWatch(name, request, trigger);
  try {
    for (let i = 0; i < count; i++) {
      const r = await c.receiveBlockWatchResult(id, 5000);
      yield `${r.sequenceNumber} ${shown(r.enabled)} ${shown(r.data)}`;
    }
  } finally {
    await c.deleteBlockWatch(id);
  }
}

/** Hex arguments, "-" for no bytes. */
const bytesArgs = (args: string[], p: Parsers): Uint8Array[] => args.map((a) => p.hex(a === "-" ? "" : a));

/** Parses the commands of this file; undefined for another one. */
export function parseProgramCommand(name: string, args: string[], p: Parsers): Command | undefined {
  if (name === "text-lists" || name === "alarm-texts") {
    const languages = args.length > 0 ? args.map((a) => p.decimal(a, 16)) : undefined;
    if (name === "text-lists") return async (c) => textListLines(await c.textLists(languages));
    return (c) => alarmTextLines(c, languages);
  }
  if (name === "snapshot") {
    if (args.length !== 1) p.usage();
    const db = p.decimal(args[0]!, 16);
    return async (c) => snapshotLines(await c.takeSnapshot(db));
  }
  if (Object.hasOwn(readCommands, name)) return args.length === 0 ? readCommands[name] : p.usage();
  if (!Object.hasOwn(controlCommands, name)) return undefined;
  const [count, parse] = controlCommands[name]!;
  const rest = args.filter((a) => a !== "--allow-control");
  if (rest.length !== count) p.usage();
  const command = parse(rest, p);
  if (rest.length === args.length) throw new Error(`${name} changes the PLC; add --allow-control to run it`);
  return command;
}
