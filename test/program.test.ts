import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { fillAlarmText } from "../src/alarm.js";
import { concat, fromHex } from "../src/bytes.js";
import { exploreItems } from "../src/explore.js";
import { inflateRaw } from "../src/inflate.js";
import { programOracles } from "../src/oracleprogram.js";
import { TypeBlob } from "../src/protocol.js";
import { TextLists, parseLanguages } from "../src/textlibrary.js";
import { parseTraces } from "../src/trace.js";
import { Value } from "../src/value.js";

/** Replies of real CPUs, by CPU and what they are. */
const file = JSON.parse(readFileSync(new URL("../../testdata/lab_program.json", import.meta.url), "utf8")) as {
  replies: { cpu: string; what: string; hex: string }[];
};
const replies = new Map(file.replies.map((r) => [`${r.cpu} ${r.what}`, fromHex(r.hex)]));
const reply = (name: string): Uint8Array => replies.get(name) ?? assert.fail(`no reply ${name}`);

test("the state of real CPUs", () => {
  const read = (...data: Uint8Array[]): string => programOracles.cpuvars!(concat(...data));
  assert.equal(read(Uint8Array.of(1), reply("CPU 1511-1 PN limits and what is free")), "250/2000/524288/-/-/-/-/-");
  assert.equal(read(Uint8Array.of(1), reply("CPU 1211C limits")), "40/400/102400/-/50/50/-/-");
  assert.equal(read(Uint8Array.of(0), reply("CPU 1211C cycle time")), "1000000/1000000/2000000/0/150000000");
  const memory = (cpu: string): string => {
    const values = reply(`${cpu} memory`);
    return read(Uint8Array.of(2, values.length >> 8, values.length & 0xff), values, reply(`${cpu} memory card`));
  };
  assert.equal(memory("CPU 1211C"), "1048576:250183/76800:28801/-/-/14336:1656");
  assert.match(memory("CPU 1511-1 PN"), /^4204544:/);
});

// An S7-1500 sends its languages as an array with the flags 0x20, an S7-1200 only as the objects of their texts.
test("the languages and trace jobs of real CPUs", () => {
  const items = (name: string) => exploreItems(reply(name), true, true);
  assert.deepEqual(parseLanguages(items("CPU 1211C languages")), [1031]);
  assert.deepEqual(parseLanguages(items("CPU 1511-1 PN languages")), [1031, 1033]);
  assert.deepEqual(parseTraces(items("CPU 1511-1 PN trace jobs")), []);
});

test("text lists in alarm texts", () => {
  const list = (number: number, languageID: number, texts: [number, string][]) => ({
    number,
    languageID,
    texts: new Map(texts),
  });
  const lists = new TextLists(
    [1031],
    [
      list(2, 1031, [
        [4, "STOP"],
        [8, "RUN @1%d@"],
      ]),
      list(3, 0, [[8, "@1%t#3@"]]),
    ],
  );
  lists.names.set("Modes", 2);
  const values = [new Value({ datatype: TypeBlob, blobRoot: 0x02000004, raw: Uint8Array.of(0, 8) })];
  const fill = (text: string): string => fillAlarmText(text, values, lists, 1031);
  for (const [text, want] of [
    ["@1%t#2K@ @1%t#Modes@", "@1%t#2K@ @1%t#Modes@"],
    ["@0%t#2K@, @0%t#Modes@", "RUN @1%d@, RUN @1%d@"],
    ["@0%t#9@", "@0%t#9@"],
    ["@0%04x@ @0%99999d@", "0008 @0%99999d@"],
  ] as const)
    assert.equal(fill(text), want);
  // A list whose text uses the list itself ends at the greatest depth.
  lists.lists[1]!.texts.set(8, "@0%t#3@");
  assert.equal(fill("@0%t#3@"), "@0%t#3@");
});

test("an inflated text over the limit is refused", () => {
  // A fixed block of one literal and copies of it.
  const block = Uint8Array.of(0x4b, 0x4c, 0x1c, 0x05, 0xc3, 0x0c, 0x00);
  inflateRaw(block, new Uint8Array(0), 1 << 20);
  assert.throws(() => inflateRaw(block, new Uint8Array(0), 2));
});
