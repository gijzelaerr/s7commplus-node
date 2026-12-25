/**
 * The stress client integration/stress.py runs: node dist/test/stress.js HOST PORT SECONDS SEED. It writes and
 * reads back data, reads several items at once and asks for CPU information until SECONDS have passed, connects
 * again when the connection is gone, and prints what happened as one line of JSON.
 */

import { setTimeout as sleep } from "node:timers/promises";
import { Client, type ClientOptions, dbAddress, PLCError, S7CommPlusError } from "../src/index.js";

const DB = 2;
const DB_SIZE = 65536;
const LONGEST = 700;

const [host, port, seconds, seed] = process.argv.slice(2);
if (seed === undefined) {
  console.error("usage: stress.js HOST PORT SECONDS SEED");
  process.exit(2);
}

let state = (Number(seed) * 2654435761) >>> 0 || 1;
function below(bound: number): number {
  state ^= state << 13;
  state ^= state >>> 17;
  state ^= state << 5;
  return (state >>> 0) % bound;
}

const result = {
  ok: 0,
  errors: 0,
  connects: 0,
  mismatches: 0,
  wrong_size: 0,
  unexpected: [] as string[],
  slowest_ms: 0,
  recovered: false,
};
let start = 0;
/** What the last successful write left at `start`. */
let written = Buffer.alloc(0);

function compare(got: Uint8Array, want: Uint8Array): void {
  if (got.length !== want.length) result.wrong_size++;
  else if (Buffer.compare(got, want) !== 0) result.mismatches++;
}

async function writeAndRead(client: Client): Promise<void> {
  written = Buffer.alloc(0);
  const data = Buffer.from(Array.from({ length: 1 + below(LONGEST) }, () => below(256)));
  start = below(DB_SIZE - data.length);
  await client.writeDB(DB, start, data);
  written = data;
  compare(await client.readDB(DB, start, data.length), data);
}

async function readItems(client: Client): Promise<void> {
  if (written.length < 8) return writeAndRead(client);
  const items = Array.from({ length: 5 }, () => {
    const size = 1 + below(Math.min(200, written.length));
    return { offset: below(written.length - size + 1), size };
  });
  const got = await client.readMulti(items.map(({ offset, size }) => dbAddress(DB, start + offset, size)));
  if (got.length !== items.length) {
    result.wrong_size++;
    return;
  }
  items.forEach(({ offset, size }, i) => {
    const { value, error } = got[i];
    if (value === undefined) throw error;
    compare(value.bytes(), written.subarray(offset, offset + size));
  });
}

async function information(client: Client): Promise<void> {
  const calls = [() => client.cpuState(), () => client.plcTime(), () => client.listDataBlocks()];
  await calls[below(calls.length)]();
}

/** The options of the session STRESS_SESSION names: plain, sessionkey or tls:SHA256. */
function options(): ClientOptions {
  const [kind, fingerprint] = (process.env.STRESS_SESSION ?? "plain").split(":");
  return {
    timeout: 2000,
    requestTimeout: 500,
    limits: { maxItems: 1 }, // so that one read has several requests on their way at once
    exploreTimeout: 500,
    emulator: true,
    tls: kind === "tls" ? { certFingerprint: Buffer.from(fingerprint, "hex") } : undefined,
    testKey2: kind === "sessionkey" ? Uint8Array.from({ length: 24 }, (_, i) => 100 + i) : undefined,
  };
}

let client: Client | undefined;
const end = performance.now() + Number(seconds) * 1000;
while (performance.now() < end) {
  const began = performance.now();
  try {
    if (client === undefined) {
      result.connects++;
      client = await Client.connect(host, Number(port), options());
    } else {
      const choice = below(500);
      if (choice === 0) {
        await client.close();
        client = undefined;
      } else if (choice < 250) await writeAndRead(client);
      else if (choice < 400) await readItems(client);
      else await information(client);
    }
    result.ok++;
    result.recovered = true;
  } catch (e) {
    result.errors++;
    result.recovered = false;
    console.error(String(e));
    if (!(e instanceof S7CommPlusError)) result.unexpected.push(e instanceof Error ? String(e.stack) : String(e));
    // a connection that is gone refuses every request
    if (client !== undefined && !(e instanceof PLCError)) {
      await client.close();
      client = undefined;
    }
    await sleep(10);
  }
  result.slowest_ms = Math.max(result.slowest_ms, Math.round(performance.now() - began));
}
await client?.close();
console.log(JSON.stringify(result));
