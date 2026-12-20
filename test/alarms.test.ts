import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { fromHex, hexOf } from "../src/bytes.js";
import { type Alarm, decodeAlarmEvent, decodeAlarmExplore } from "../src/alarm.js";
import { ReturnValueError } from "../src/errors.js";
import { buildAlarmExplorePayload, buildAlarmSubscriptionPayload } from "../src/subscription.js";

// testdata/alarms.json is written by integration/alarm_vectors.py from the Python
// s7commplus client. Integers of 16 digits or more are read as strings, so that 64-bit
// values keep every digit; every integer is compared as its decimal text.
const text = readFileSync(new URL("../../testdata/alarms.json", import.meta.url), "utf8");
const vectors = JSON.parse(text.replace(/(?<=[:\[,\s])(-?\d{16,})(?=[,\]}\s])/g, '"$1"'));

/** Integers as decimal text, recursively. */
function norm(v: unknown): unknown {
  if (typeof v === "number" || typeof v === "bigint") return String(v);
  if (Array.isArray(v)) return v.map(norm);
  if (v !== null && typeof v === "object") return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, norm(x)]));
  return v;
}

function alarmJSON(a: Alarm): unknown {
  const texts: Record<string, unknown> = {};
  for (const [language, t] of a.texts) {
    texts[String(language)] = { info: t.infoText, alarm: t.alarmText, additional: t.additionalTexts };
  }
  return {
    cpu_alarm_id: a.cpuAlarmID,
    all_states_info: a.allStatesInfo,
    domain: a.domain,
    message_type: a.messageType,
    sequence_counter: a.sequenceCounter,
    name: a.name,
    state: a.state,
    timestamp: a.timestamp ?? null,
    acknowledge_timestamp: a.acknowledgeTimestamp ?? null,
    hmi_info: hexOf(a.hmiInfo),
    associated_values: a.associatedValues.map(hexOf),
    texts,
  };
}

test("alarm requests are byte-exact with the Python client's", () => {
  assert.ok(vectors.requests.length >= 4);
  for (const c of vectors.requests) {
    const got =
      c.name === "explore"
        ? buildAlarmExplorePayload()
        : buildAlarmSubscriptionPayload(
            0x70000123,
            c.languages ?? undefined,
            c.domains ?? undefined,
            c.credit_limit,
            c.full,
          );
    assert.equal(hexOf(got), c.hex, c.name);
  }
  assert.throws(() => buildAlarmSubscriptionPayload(1, [1031], undefined, 10, false));
  assert.throws(() => buildAlarmSubscriptionPayload(1, undefined, undefined, 256, true));
});

test("alarms decode as Python decodes them", () => {
  assert.ok(vectors.decodes.length >= 10);
  for (const c of vectors.decodes) {
    const data = fromHex(c.hex);
    const languages: number[] | undefined = c.languages ?? undefined;
    let alarms: Alarm[];
    if (c.kind === "explore") {
      alarms = decodeAlarmExplore(data, languages);
    } else {
      const e = decodeAlarmEvent(data, languages);
      assert.deepEqual(
        norm([e.subscriptionID, e.creditTick, e.sequenceNumber, e.changeCounter, e.timestamp ?? null]),
        norm([c.subscription_id, c.credit_tick, c.sequence_number, c.change_counter, c.timestamp ?? null]),
        `${c.name}: head`,
      );
      alarms = e.alarms;
    }
    assert.deepEqual(norm(alarms.map(alarmJSON)), norm(c.alarms ?? []), c.name);
  }
});

test("a refused alarm EXPLORE is a return value error", () => {
  assert.throws(() => decodeAlarmExplore(fromHex("c08895b080e6a5fff4000000000e00000000")), ReturnValueError);
});
