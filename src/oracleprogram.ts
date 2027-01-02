import { alarmHMIInfo, fillAlarmText, pythonUTF8 } from "./alarm.js";
import { hexOf, readU32, readU64, strictText, utf8 } from "./bytes.js";
import {
  buildLimitsReadPayload,
  buildVariablesReadPayload,
  cycleTimeVariables,
  limitVariables,
  memoryCardVariables,
  memoryUsageOf,
  memoryVariables,
  variablesFromReply,
} from "./cpuusage.js";
import { Cursor } from "./cursor.js";
import { exploreItems } from "./explore.js";
import { exploredObject } from "./explored.js";
import { buildGetVarSubstreamedPath, buildSetVarSubstreamedPayload } from "./message.js";
import { decodeNotification } from "./notification.js";
import { type BlockType, ProgramObject, findBlock } from "./program.js";
import { parseProgramStructure } from "./programstructure.js";
import * as P from "./protocol.js";
import { snapshotValue } from "./snapshot.js";
import type { TypeObject } from "./symbols.js";
import { type SymbolInfo, rootSymbols } from "./tagcatalog.js";
import {
  TextLists,
  idNativeTheTextContainer,
  idTextContainerLanguages,
  parseAlarmClasses,
  parseAlarmTexts,
  parseLanguages,
  parseTextListNames,
  parseTextLists,
} from "./textlibrary.js";
import {
  type TraceJob,
  parseStoredTraces,
  parseTraces,
  tracePayload,
  watchPayload,
  watchPoint,
  watchResult,
  watchSubscriptionPayload,
} from "./trace.js";
import type { Item } from "./tree.js";
import { readVarnameList, readVartypeList } from "./typeinfo.js";
import { Value, ValueKind } from "./value.js";

// The conformance corpus's kinds of a program's texts, alarm classes, folders, tag flags, limits, snapshots, traces and
// block watches; s7commplus-lean's DecodeMain.lean describes what each answer holds. Where s7commplus-lean refuses more
// than the client does, the difference is made here.

const reject = (): never => {
  throw new Error("rejected");
};

/** Reads the numbers and texts of a case, one after another. */
class Spec extends Cursor {
  raw(): Uint8Array {
    return this.bytes(this.u16());
  }

  text(): string {
    return strictText(this.raw()) ?? reject();
  }

  /** count u8, then that many of what read returns. */
  list<T>(read: () => T): T[] {
    return Array.from({ length: this.u8() }, read);
  }

  done(): void {
    if (this.remaining() > 0) reject();
  }
}

const opt = (v: boolean | number | bigint | undefined): string =>
  v === undefined ? "-" : `${typeof v === "boolean" ? Number(v) : v}`;
const hexText = (s: string): string => hexOf(utf8(s));
const hexes = (...blobs: Uint8Array[]): string => blobs.map(hexOf).join("/");
const hexTexts = (separator: string, texts: string[]): string => texts.map(hexText).join(separator);
const micros = (ns: bigint | undefined): bigint | undefined => (ns === undefined ? undefined : ns / 1000n);
const reply = (data: Uint8Array): Item[] => exploreItems(data, true, true);

const byKey = <K extends number | bigint, V>(m: Map<K, V>): [K, V][] => [...m].sort(([a], [b]) => (a < b ? -1 : 1));
const byLanguage = (m: Map<number, string>): string => [...m].map(([l, t]) => `${l}=${hexText(t)}`).join(",");

export const programOracles: { [kind: string]: (data: Uint8Array) => string } = {
  textlists: (data) => {
    const language = new Spec(data).u16();
    return parseTextLists(reply(data.subarray(2)), language)
      .map((l) => `${l.number}/${l.languageID}/` + byLanguage(new Map(byKey(l.texts))))
      .join(";");
  },
  alarmtexts: (data) => {
    const language = new Spec(data).u16();
    return byKey(parseAlarmTexts(reply(data.subarray(2)), language))
      .map(([id, t]) => `${id}/${hexTexts("/", [t.infoText, t.alarmText, ...t.additionalTexts])}`)
      .join(";");
  },
  languages: (data) => {
    const items = reply(data);
    // s7commplus-lean reads only an array of UInt, as PLCs send it.
    const { attributes } = exploredObject(items, idNativeTheTextContainer);
    const v = attributes.get(idTextContainerLanguages);
    if (attributes.has(idTextContainerLanguages) && !(v?.kind === ValueKind.Array && v.datatype === P.TypeUInt))
      reject();
    return parseLanguages(items).join(",");
  },
  listnames: (data) => [...parseTextListNames(reply(data))].map(([name, n]) => `${hexText(name)}=${n}`).join(","),
  alarmclasses: (data) =>
    parseAlarmClasses(reply(data))
      .map((c) =>
        [
          c.id,
          hexText(c.name),
          opt(c.priority),
          opt(c.acknowledge),
          byLanguage(c.displayNames),
          byLanguage(c.shortNames),
        ].join("/"),
      )
      .join(";"),
  hmiinfo: (data) => {
    const i = alarmHMIInfo(data) ?? reject();
    const { syntaxID, version, clientAlarmID, priority, alarmClass, producer, groupID, flags } = i;
    return [syntaxID, version, clientAlarmID, priority, alarmClass, producer, groupID, flags].map(opt).join("/");
  },
  listtext: (data) => {
    const r = new Spec(data);
    const language = r.u16();
    const lists = new TextLists();
    r.list(() => lists.names.set(r.text(), r.u16()));
    r.list(() =>
      lists.lists.push({ number: r.u16(), languageID: r.u16(), texts: new Map([[r.u16(), pythonUTF8(r.raw())]]) }),
    );
    const values = r.list(() => new Value({ datatype: P.TypeBlob, blobRoot: r.u32(), raw: r.raw() }));
    return hexText(fillAlarmText(pythonUTF8(r.rest()), values, lists, language));
  },
  program: (data) => {
    const p = parseProgramStructure(reply(data));
    if (p.xml.includes("\ufffd")) reject(); // s7commplus-lean refuses a document that is not UTF-8
    const blocks = p.blocks.map((b) => {
      const texts = hexTexts("/", [b.name, b.blockType, b.subtype, b.language, b.modified]);
      return `${b.relationID}/${b.number}/${texts}/${hexTexts(">", b.folder)}`;
    });
    const tables = p.tagTables.map((t) => `${hexTexts("/", [t.name, t.modified])}/${hexTexts(">", t.folder)}`);
    return `${blocks.join(";")}|${tables.join(";")}`;
  },
  cpuvars: (data) => {
    const r = new Spec(data);
    const what = r.u8();
    if (what === 2) {
      const values = variablesFromReply(r.raw(), memoryVariables.length, "read");
      const u = memoryUsageOf(values, variablesFromReply(r.rest(), memoryCardVariables.length));
      return [u.load, u.work, u.code, u.data, u.retain].map((a) => (a ? `${a.total}:${a.used}` : "-")).join("/");
    }
    if (what > 2) reject();
    const values = variablesFromReply(r.rest(), what === 0 ? cycleTimeVariables.length : limitVariables.length, "read");
    return (what === 0 ? [4, 3, 2, 1, 0] : [0, 1, 2, 3, 4, 5, 6, 7]).map((i) => opt(values.get(i))).join("/");
  },
  snapvalue: (data) => {
    const r = new Spec(data);
    const datatype = [P.TypeRID, P.TypeULInt, P.TypeBlob, P.TypeUDInt][r.u8()] ?? reject();
    const raw = snapshotValue(r.rest(), datatype, "oracle");
    if (datatype === P.TypeBlob) return hexOf(raw);
    return `${datatype === P.TypeULInt ? readU64(raw) : readU32(raw)}`;
  },
  traces: (data) =>
    parseTraces(reply(data))
      .map((t) => {
        const blobs = hexes(t.request, t.trigger, t.interpretation, t.clientData, t.result, t.samples);
        const facts = [t.enabled, t.permanent, micros(t.created), t.bufferSize].map(opt).join("/");
        return `${t.objectID}/${hexText(t.name)}/${facts}/${blobs}/${opt(t.completed)}`;
      })
      .join(";"),
  measurements: (data) =>
    parseStoredTraces(reply(data))
      .map((t) => {
        const facts = [micros(t.activated), micros(t.saved), t.sequenceNumber, t.bufferSize].map(opt).join("/");
        const blobs = hexes(t.request, t.trigger, t.interpretation, t.result, t.samples);
        return `${t.objectID}/${hexText(t.name)}/${facts}/${blobs}`;
      })
      .join(";"),
  watch: (data) => {
    const r = new Spec(data);
    const offset = r.u16();
    const result = watchResult(decodeNotification(r.rest())[0]);
    let point = "end/end";
    if (offset + 4 <= result.data.length) {
      const { rlo, executions } = watchPoint(result, offset);
      point = `${opt(rlo)}/${executions}`;
    }
    return `${result.sequenceNumber}/${opt(result.enabled)}/${hexOf(result.data)}/${point}`;
  },
  jobrequest: (data) => hexOf(jobRequest(new Spec(data))),
  blocktype: (data) => {
    const r = new Spec(data);
    const [classID, relationID, classFlags] = [r.u32(), r.u32(), r.u32()];
    r.done();
    const o = new ProgramObject(relationID, classID, classFlags);
    return `${o.blockType() || "-"}/${opt(o.isFailsafe())}`;
  },
  tagflags: tagFlags,
  findblock: (data) => {
    const r = new Spec(data);
    const objects = r.list(() => {
      const o = new ProgramObject(r.u32(), r.u32());
      o.name = r.text();
      o.blockNumber = r.u32() || undefined;
      return o;
    });
    const types: BlockType[] = ["DB", "FB", "FC", "OB", "SFB", "SFC"];
    const type = types[r.u8()] ?? "OB";
    const block = r.u8() === 0 ? r.text() : r.u32();
    r.done();
    return `${findBlock(objects, type, block)}`;
  },
};

function jobRequest(r: Spec): Uint8Array {
  const version = (): boolean => {
    const v = r.u8();
    return v > 1 ? reject() : v === 0;
  };
  const path = (): [number, number[]] => [r.u32(), r.list(() => r.u32())];
  const build = (): Uint8Array => {
    switch (r.u8()) {
      case 0: {
        const fixed = version();
        return buildVariablesReadPayload(...path(), fixed);
      }
      case 1:
        return buildGetVarSubstreamedPath(...path(), false);
      case 2:
        return buildSetVarSubstreamedPayload(...path(), r.bytes(r.remaining()));
      case 3:
        return buildLimitsReadPayload(version());
      case 4: {
        const job: TraceJob = {
          name: r.text(),
          request: r.raw(),
          trigger: r.raw(),
          interpretation: r.raw(),
          bufferSize: r.u32(),
        };
        const flags = r.u8();
        if (flags > 3) reject();
        if (flags & 1) job.clientData = r.raw();
        job.permanent = (flags & 2) !== 0;
        return tracePayload(job);
      }
      case 5:
        return watchPayload(r.u32(), r.text(), r.raw(), r.raw());
      case 6:
        return watchSubscriptionPayload(r.u32(), r.u32(), r.u32(), r.text());
    }
    return reject();
  };
  const payload = build();
  r.done();
  return payload;
}

/** Retain, accessible, writable and visible of every tag of a small program. */
function tagFlags(data: Uint8Array): string {
  const r = new Spec(data);
  const types = r
    .list((): TypeObject => {
      const relationID = r.u32();
      r.u32(); // its size
      return { relationID, vartypes: readVartypeList(r), varnames: readVarnameList(r) };
    })
    .filter((t) => t.vartypes.length > 0); // as collectTypeObjects
  const roots = r.list(() => {
    const name = r.text();
    r.u32(); // its access area
    return [name, r.u32()] as const;
  });
  r.list(() => r.text()); // the names to find
  for (const t of types) {
    for (const e of t.vartypes) {
      const count = [3, 10, 4, 11, 6, 13, 7, 14].includes(e.kind())
        ? new DataView(e.offsetInfo.slice().buffer).getUint32(16, true)
        : 0;
      if (count > 1000) reject();
    }
  }
  const tags: SymbolInfo[] = roots.flatMap(([name, typeID]) => rootSymbols(name, 0, typeID, types));
  if (tags.length > 1000) reject();
  return tags
    .map(
      ({ name, declared: d }) =>
        `${hexText(name)}/` + [d.retain, d.accessible, d.writable, d.visible].map(opt).join(""),
    )
    .join(";");
}
