import assert from "node:assert/strict";
import { type Socket, connect, createServer } from "node:net";
import { test } from "node:test";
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
