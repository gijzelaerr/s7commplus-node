import assert from "node:assert/strict";
import { type Socket, createServer } from "node:net";
import { test } from "node:test";
import { fromHex } from "../src/bytes.js";
import { Client } from "../src/client.js";
import { dbAddress } from "../src/message.js";

/** What s7commplus's emulator answers: COTP confirm, CreateObject, SessionSetup, protection level (refused). */
const setupReplies = [
  "0300000e09d00001000100c0010a",
  "0300004002f0807201003132000004ca00000000000002018780808001a100000001000000a38231000401a38232000201a38232000401a20000000072010000",
  "0300001c02f0807201000d3200000542000000010000000072010000",
  "0300001f02f080720100103200000586000000020000001002000072010000",
];

function value(sequence: number, first: number): Uint8Array {
  const reply = fromHex("0300002602f08072010017320000054c00000003000001001400040001020300000072010000");
  reply[19] = sequence;
  reply[27] = first;
  return reply;
}

function refusal(sequence: number): Uint8Array {
  const reply = fromHex("0300001d02f0807201000e320000054c00000003001100000072010000");
  reply[19] = sequence;
  return reply;
}

/** A client with two requests of one item in flight; onRequest gets the number of read requests that came. */
async function play(
  onRequest: (count: number, socket: Socket) => void,
  run: (client: Client) => Promise<void>,
): Promise<void> {
  const server = createServer((socket) => {
    let data = Buffer.alloc(0);
    let count = 0;
    socket.on("error", () => socket.destroy());
    socket.on("data", (d) => {
      data = Buffer.concat([data, d]);
      while (data.length >= 4 && data.length >= data.readUInt16BE(2)) {
        data = data.subarray(data.readUInt16BE(2));
        const reply = setupReplies[count++];
        if (reply !== undefined) socket.write(fromHex(reply));
        else onRequest(count - setupReplies.length, socket);
      }
    });
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  if (address === null || typeof address === "string") throw new Error("no port");
  const client = await Client.connect("127.0.0.1", address.port, { maxParallel: 2, limits: { maxItems: 1 } });
  try {
    await run(client);
  } finally {
    await client.close();
    server.close();
  }
}

test("a large read sends at most maxParallel requests ahead", async () => {
  let ahead = 0;
  await play(
    (count, socket) => {
      ahead = count;
      if (count === 2) {
        setTimeout(() => {
          assert.equal(ahead, 2);
          socket.write(value(3, 10));
        }, 100);
      } else if (count === 3) {
        socket.write(value(4, 11));
        socket.write(value(5, 12));
      }
    },
    async (client) => {
      const results = await client.readMulti([dbAddress(1, 0, 4), dbAddress(1, 4, 4), dbAddress(1, 8, 4)]);
      assert.deepEqual(
        results.map((r) => r.value?.raw[0]),
        [10, 11, 12],
      );
    },
  );
});

test("a refused request leaves the session usable", async () => {
  await play(
    (count, socket) => {
      if (count === 2) {
        socket.write(refusal(3));
        socket.write(value(4, 11));
      } else if (count === 3) socket.write(value(5, 12));
    },
    async (client) => {
      const results = await client.readMulti([dbAddress(1, 0, 4), dbAddress(1, 4, 4)]);
      assert.ok(results[0]!.error);
      assert.equal(results[1]!.value?.raw[0], 11);
      assert.equal((await client.readDB(1, 8, 4))[0], 12);
    },
  );
});
