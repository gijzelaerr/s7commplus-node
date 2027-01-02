import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { type Socket, connect, createServer } from "node:net";
import { createInterface } from "node:readline";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { Client } from "../src/client.js";
import { ConnectionError, TimeoutError } from "../src/errors.js";
import { IDDBAccessAreaBase } from "../src/protocol.js";
import { subscriptionItemOf } from "../src/subscription.js";

// These tests run against the Python emulator when integration/run.py gives its address
// in S7COMMPLUS_EMULATOR.
const address = process.env.S7COMMPLUS_EMULATOR ?? "";
const skip = address === "" ? "S7COMMPLUS_EMULATOR is not set; integration/run.py sets it" : false;
const [host, port] =
  address === ""
    ? ["", 0]
    : [address.slice(0, address.lastIndexOf(":")), Number(address.slice(address.lastIndexOf(":") + 1))];

// The tests run from dist/test.
const emulatorScript = fileURLToPath(new URL("../../integration/emulator.py", import.meta.url));

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

/** Closes the TCP connection under the client, as a PLC that resets it. */
function dropConnection(c: Client): void {
  (c as unknown as { iso: { socket: Socket } }).iso.socket.destroy();
}

const item = subscriptionItemOf({ area: IDDBAccessAreaBase + 1, lids: [3, 0, 4], symbolCRC: 0 });

test("reconnect sets up a new session and resubscribe brings back a data subscription", { skip }, async () => {
  const c = await Client.connect(host, port, { emulator: true });
  try {
    const before = c.sessionID;
    const old = await c.subscribe([item], { cycle: 20 });
    await c.receiveNotification(5000);
    await c.reconnect();
    assert.notEqual(c.sessionID, before, "the session id stayed the same after reconnect");
    await c.readDB(1, 0, 4);
    const renewed = await c.resubscribe();
    assert.equal(renewed.size, 1);
    const id = renewed.get(old);
    assert.notEqual(id, undefined);
    const n = await c.receiveNotification(5000);
    assert.equal(n.subscriptionID, id);
    assert.equal(n.items.length, 1);
    assert.equal((await c.resubscribe()).size, 0);
  } finally {
    await c.close();
  }
});

test("auto-reconnect replays reads only, not within the interval, nor with a subscription", { skip }, async () => {
  const c = await Client.connect(host, port, { emulator: true, autoReconnect: true, autoReconnectMinInterval: 300 });
  try {
    const want = await c.readDB(1, 0, 4);

    dropConnection(c);
    assert.deepEqual(await c.readDB(1, 0, 4), want);
    assert.equal(c.connectionGeneration, 1);

    // Within the minimum interval the drop reaches the caller.
    dropConnection(c);
    await assert.rejects(c.readValues([]), ConnectionError);
    await sleep(350);
    await c.cpuState();

    // A write is never replayed; the next read reconnects.
    await sleep(350);
    dropConnection(c);
    await assert.rejects(c.writeDB(1, 0, want), ConnectionError);
    const generation = c.connectionGeneration;
    await c.readIdentification();
    assert.equal(c.connectionGeneration, generation + 1);

    // A live subscription stands auto-reconnect down.
    await sleep(350);
    await c.subscribe([item], { cycle: 20 });
    dropConnection(c);
    await assert.rejects(
      c.readDB(1, 0, 4),
      (e: Error) => e instanceof ConnectionError && /resubscribe/i.test(e.message),
    );
    await c.reconnect();
    await c.resubscribe();

    // Turned off, or after close, nothing reconnects.
    c.autoReconnect = false;
    await sleep(350);
    dropConnection(c);
    await assert.rejects(c.readDB(1, 0, 4), ConnectionError);
    c.autoReconnect = true;
    await c.close();
    await assert.rejects(c.readDB(1, 0, 4), ConnectionError);
  } finally {
    await c.close();
  }
});

test("other operations run while a notification is waited for", { skip }, async () => {
  const c = await Client.connect(host, port, { emulator: true });
  try {
    const id = await c.subscribe([item], { cycle: 20 });
    await c.receiveNotification(5000);
    const original = await c.readDB(1, 0, 4);

    // Nothing changes, so nothing arrives: reads must not wait for the wait to end.
    const idle = assert.rejects(c.receiveNotification(1500), TimeoutError);
    const started = Date.now();
    for (let i = 0; i < 20; i++) await c.readDB(1, 0, 4);
    assert.ok(Date.now() - started < 1000, `20 reads took ${Date.now() - started} ms during a wait`);
    await idle;

    // A change arrives at the wait although reads and writes go on.
    const wait = c.receiveNotification(5000);
    await c.writeDB(
      1,
      0,
      original.map((b) => b ^ 0xff),
    );
    assert.equal((await wait).subscriptionID, id);
    await c.writeDB(1, 0, original);

    // Closing ends the waits, both of them, at once.
    await sleep(100);
    while (await c.receiveNotification(200).catch(() => undefined));
    const ended = Promise.all([
      assert.rejects(c.receiveNotification(30_000), ConnectionError),
      assert.rejects(c.receiveAlarms(30_000), ConnectionError),
    ]);
    await sleep(50);
    const closing = Date.now();
    await c.close();
    await ended;
    assert.ok(Date.now() - closing < 1000, "close waited for the notification waits");
  } finally {
    await c.close();
  }
});

/** Forwards to the emulator, holding back each reply until delay after the client's last frame. */
async function slowProxy(delay: number): Promise<{ port: number; close: () => void }> {
  const sockets: Socket[] = [];
  const server = createServer((client) => {
    const upstream = connect(port, host);
    sockets.push(client, upstream);
    let asked = 0;
    let chain = Promise.resolve();
    client.on("data", (d) => {
      asked = Date.now();
      upstream.write(d);
    });
    upstream.on("data", (d) => {
      const due = asked + delay;
      chain = chain.then(async () => {
        await sleep(Math.max(0, due - Date.now()));
        if (!client.destroyed) client.write(d);
      });
    });
    client.on("close", () => upstream.destroy());
    upstream.on("close", () => client.destroy());
    client.on("error", () => upstream.destroy());
    upstream.on("error", () => client.destroy());
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const a = server.address();
  if (a === null || typeof a === "string") throw new Error("no proxy port");
  return {
    port: a.port,
    close: () => {
      for (const s of sockets) s.destroy();
      server.close();
    },
  };
}

// The timeout bounds each step of the session setup, not the whole setup, which on a CPU
// 1211C with TLS and a login takes longer than the 5 s default while every step takes less.
test("the timeout bounds each setup step, not the whole setup", { skip }, async () => {
  const proxy = await slowProxy(600);
  try {
    const c = await Client.connect("127.0.0.1", proxy.port, { emulator: true, timeout: 1000 });
    try {
      await c.readDB(1, 0, 4);
    } finally {
      await c.close();
    }
  } finally {
    proxy.close();
  }
});

test("notifications are read with for await until the client closes", { skip }, async () => {
  let ended = false;
  {
    await using c = await Client.connect(host, port, { emulator: true });
    await assert.rejects(c.notifications().next(), /no subscription/);

    const id = await c.subscribe([item], { cycle: 20 });
    const original = await c.readDB(1, 0, 4);
    const seen: Uint8Array[] = [];
    for await (const n of c.notifications()) {
      assert.equal(n.subscriptionID, id);
      seen.push(n.items[0]!.value.bytes());
      if (seen.length === 2) break;
      // A quiet PLC does not end the loop: the change comes after more than one turn of its wait.
      setTimeout(
        () =>
          void c.writeDB(
            1,
            0,
            original.map((b) => b ^ 0xff),
          ),
        1300,
      );
    }
    assert.notDeepEqual(seen[0], seen[1]);
    await c.writeDB(1, 0, original);

    // An aborted signal ends a wait at once.
    const stop = new AbortController();
    const aborted = assert.rejects(
      (async () => {
        for await (const n of c.notifications({ signal: stop.signal })) assert.ok(n);
      })(),
      { name: "AbortError" },
    );
    await sleep(100);
    const started = Date.now();
    stop.abort();
    await aborted;
    assert.ok(Date.now() - started < 500);

    // So does the end of the last subscription, without an error.
    const all = (async () => {
      for await (const n of c.notifications()) assert.ok(n);
    })();
    await c.unsubscribe(id);
    await all;

    // And a closed client; a dropped connection is an error.
    await c.subscribe([item], { cycle: 20 });
    const dropped = (async () => {
      for await (const n of c.notifications()) assert.ok(n);
    })();
    const failed = assert.rejects(dropped, ConnectionError);
    await sleep(100);
    dropConnection(c);
    await failed;
    await c.reconnect();
    await c.resubscribe();
    void (async () => {
      for await (const n of c.notifications()) assert.ok(n);
      ended = true;
    })();
    await sleep(100);
  }
  await sleep(50);
  assert.ok(ended, "the loop goes on after the client closed");
});

/** Starts an emulator of its own with the Python that integration/run.py names, and changes its program. */
async function tagCatalogCheck(writeRequests: number, ...flags: string[]): Promise<void> {
  const emulator = spawn(process.env.S7COMMPLUS_PYTHON!, [emulatorScript, ...flags], {
    stdio: ["pipe", "pipe", "inherit"],
  });
  const lines = createInterface({ input: emulator.stdout })[Symbol.asyncIterator]();
  const change = async (command: string) => {
    emulator.stdin.write(`${command}\n`);
    assert.equal((await lines.next()).value, "ok");
  };
  let c: Client | undefined;
  try {
    const client = await Client.connect("127.0.0.1", Number((await lines.next()).value), {
      emulator: true,
      tagCheckInterval: 3_600_000,
    });
    c = client;
    const session = (client as unknown as { s: { sequence: number } }).s;
    /** How many requests op takes. */
    const requests = async (op: () => Promise<unknown>) => {
      const before = session.sequence;
      await op();
      return session.sequence - before;
    };
    const read = (tag: string, want: number) => () =>
      client.readValue(tag).then((got) => assert.equal(Number(got), want, tag));

    assert.equal(await requests(read("DB6.count", 7)), 4, "the first read");
    assert.equal(await requests(read("DB6.limit", 100)), 1, "the next read");
    assert.equal(await requests(() => client.readTag("DB6.count")), 1, "readTag");
    assert.equal(await requests(() => client.writeValue("DB6.count", 8)), writeRequests, "a write");
    assert.equal(await requests(read("DB6.count", 8)), 1, "the read after it");

    // The new program has another member where count was: a write by name must not land on it.
    await change("move-tags");
    await client.writeValue("DB6.count", 42);
    assert.equal(await requests(read("DB6.added", 99)), 1);
    assert.equal(await requests(read("DB6.count", 42)), 1);
    assert.equal(await requests(read("DB6.limit", 100)), 1);

    // A name the kept list does not have is looked for in the PLC.
    await change("add-db 9 4");
    await assert.rejects(client.readTag("DB9.x"), (e: Error) => !e.message.includes("no data block"));
    await client.refreshTagCatalog();
    assert.equal(await requests(read("DB6.count", 42)), 2, "a read after refreshTagCatalog");
  } finally {
    await c?.close();
    emulator.stdin.end();
    await once(emulator, "exit");
  }
}

test("tag names are kept, and checked against the program before a write", { skip }, () =>
  tagCatalogCheck(4, "--tags"),
);

test("tag names are checked on a PLC that gives no modification time", { skip }, () =>
  tagCatalogCheck(7, "--tags", "--no-type-times"),
);
