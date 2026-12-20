import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { fromHex, hexOf } from "../src/bytes.js";
import {
  DateTime,
  Duration,
  type LeafValue,
  SoftDate,
  type TagValue,
  TimeOfDay,
  ValueTypeError,
  assembleValue,
  decodeTagValue,
  encodeTagValue,
  softName,
  splitValue,
} from "../src/values.js";

// testdata/values.json is written by s7commplus-go's integration/value_vectors.py from the
// Python s7commplus client: values are tagged with their Python type.
type Tagged = { [kind: string]: any };
const vectors = JSON.parse(readFileSync(new URL("../../testdata/values.json", import.meta.url), "utf8"));

const nsPerDay = 86_400_000_000_000n;

function floatOfHex(h: string): number {
  return new DataView(fromHex(h).buffer).getFloat64(0);
}

/** The JavaScript value of a tagged Python value. */
function fromTagged(t: Tagged): unknown {
  const [kind, raw] = Object.entries(t)[0]!;
  switch (kind) {
    case "bool":
    case "str":
      return raw;
    case "int": {
      const n = BigInt(raw);
      return n >= -(2n ** 31n) && n < 2n ** 32n ? Number(n) : n;
    }
    case "float":
      return floatOfHex(raw);
    case "bytes":
      return fromHex(raw);
    case "date_days":
      return new DateTime(BigInt(raw) * nsPerDay);
    case "datetime_us":
      return new DateTime(BigInt(raw) * 1000n);
    case "us":
      return new Duration(BigInt(raw) * 1000n);
    case "tod_us":
      return new TimeOfDay(BigInt(raw) * 1000n);
    case "dict":
      return Object.fromEntries(Object.entries(raw as Record<string, Tagged>).map(([k, v]) => [k, fromTagged(v)]));
    case "list":
      return (raw as Tagged[]).map(fromTagged);
  }
  throw new Error(`unknown tagged value ${JSON.stringify(t)}`);
}

const floorDiv = (a: bigint, b: bigint) => (a % b !== 0n && a < 0n ? a / b - 1n : a / b);

/**
 * A JavaScript value as the Python value it stands for, with Python's precision
 * (nanoseconds truncated to microseconds). An integral float tags as an int, since
 * JavaScript numbers do not tell them apart; normalise does the same to Python's side.
 */
function toTagged(v: unknown, soft: number): Tagged {
  if (typeof v === "boolean") return { bool: v };
  if (typeof v === "bigint") return { int: String(v) };
  if (typeof v === "number") {
    if (Number.isInteger(v)) return { int: String(v) };
    const b = new Uint8Array(8);
    new DataView(b.buffer).setFloat64(0, v);
    return { float: hexOf(b) };
  }
  if (typeof v === "string") return { str: v };
  if (v instanceof Uint8Array) return { bytes: hexOf(v) };
  if (v instanceof DateTime) {
    if (soft === SoftDate) return { date_days: Number(floorDiv(v.epochNanos, nsPerDay)) };
    return { datetime_us: Number(floorDiv(v.epochNanos, 1000n)) };
  }
  if (v instanceof Duration) return { us: Number(v.nanoseconds / 1000n) };
  if (v instanceof TimeOfDay) return { tod_us: Number(v.nanoseconds / 1000n) };
  if (Array.isArray(v)) return { list: v.map((x) => toTagged(x, 0)) };
  if (typeof v === "object" && v !== null) {
    return { dict: Object.fromEntries(Object.entries(v).map(([k, x]) => [k, toTagged(x, 0)])) };
  }
  return { unknown: String(v) };
}

function normalise(t: Tagged): Tagged {
  const [kind, raw] = Object.entries(t)[0]!;
  switch (kind) {
    case "float": {
      const f = floatOfHex(raw);
      return Number.isInteger(f) ? { int: String(f) } : { float: Number.isNaN(f) ? "nan" : raw };
    }
    case "int":
      return { int: String(BigInt(raw)) };
    case "dict":
      return {
        dict: Object.fromEntries(Object.entries(raw as Record<string, Tagged>).map(([k, v]) => [k, normalise(v)])),
      };
    case "list":
      return { list: (raw as Tagged[]).map(normalise) };
  }
  return t;
}

const same = (got: Tagged, want: Tagged, message: string) => assert.deepEqual(normalise(got), normalise(want), message);

test("tag values decode as Python decodes them", () => {
  assert.ok(vectors.decodes.length >= 60);
  for (const c of vectors.decodes) {
    same(toTagged(decodeTagValue(c.soft, fromHex(c.raw)), c.soft), c.value, `${softName(c.soft)} ${c.raw}`);
  }
});

test("tag values encode as Python encodes them", () => {
  assert.ok(vectors.encodes.length >= 70);
  let integralFloats = 0;
  for (const c of vectors.encodes) {
    const value = fromTagged(c.value);
    const what = `${softName(c.soft)} ${JSON.stringify(c.value)}`;
    let raw: Uint8Array | undefined;
    let err: unknown;
    try {
      raw = encodeTagValue(c.soft, value, c.string_length ?? 0);
    } catch (e) {
      err = e;
    }
    if (c.ok !== null && c.ok !== undefined) {
      assert.equal(err, undefined, `${what}: fails (${String(err)}), Python gives ${c.ok}`);
      assert.equal(hexOf(raw!), c.ok, what);
      continue;
    }
    if (err === undefined && "float" in c.value && Number.isInteger(value)) {
      // Python refuses a float such as 2.0 where an int is wanted; a JavaScript number
      // cannot say whether it was written as 2 or 2.0.
      integralFloats++;
      continue;
    }
    assert.notEqual(err, undefined, `${what}: gives ${raw && hexOf(raw)}, Python fails with a ${c.error} error`);
    assert.equal(
      err instanceof ValueTypeError,
      c.error === "type",
      `${what}: fails with ${String(err)}, Python with a ${c.error} error`,
    );
  }
  assert.ok(integralFloats <= 3, `${integralFloats} integral-float cases skipped`);
});

test("structs and arrays assemble as Python assembles them", () => {
  for (const c of vectors.assembles) {
    const leaves: LeafValue[] = (c.leaves as [string, Tagged][]).map(([name, v]) => ({
      name,
      value: fromTagged(v) as TagValue,
    }));
    same(toTagged(assembleValue(c.prefix, leaves), 0), c.value, c.prefix);
  }
  assert.throws(() =>
    assembleValue("DB1.s", [
      { name: "DB1.s.a", value: 1 },
      { name: "DB1.s.a", value: 2 },
    ]),
  );
});

test("structs and arrays split as Python splits them", () => {
  for (const c of vectors.splits) {
    const what = `${c.prefix} ${JSON.stringify(c.value)}`;
    let got: Map<string, unknown> | undefined;
    let err: unknown;
    try {
      got = splitValue(c.prefix, fromTagged(c.value), c.names);
    } catch (e) {
      err = e;
    }
    if (c.ok !== null && c.ok !== undefined) {
      assert.equal(err, undefined, `${what}: fails (${String(err)})`);
      const tagged = Object.fromEntries([...got!].map(([k, v]) => [k, toTagged(v, 0)]));
      same({ dict: tagged }, { dict: c.ok }, what);
      continue;
    }
    assert.notEqual(err, undefined, `${what}: Python fails with a ${c.error} error`);
    assert.equal(
      err instanceof ValueTypeError,
      c.error === "type",
      `${what}: fails with ${String(err)}, Python with a ${c.error} error`,
    );
  }
});

test("decoded values encode back to the same value", () => {
  const cases: [number, string, number][] = [
    [19, "0a03616263000000000000000000", 10],
    [14, "2612310859591234", 0],
    [62, "0002000100410000", 2],
    [67 - 1, "16f0a1b2c3d4e5f6", 0],
    [65, "00000a0b0c0d0e0f", 0],
  ];
  for (const [soft, hex, length] of cases) {
    const v = decodeTagValue(soft, fromHex(hex));
    if (v instanceof Uint8Array) continue;
    const back = encodeTagValue(soft, v, length);
    same(toTagged(decodeTagValue(soft, back), soft), toTagged(v, soft), `${softName(soft)} ${hex}`);
  }
});
