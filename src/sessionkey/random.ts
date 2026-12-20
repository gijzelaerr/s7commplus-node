import { randomBytes } from "node:crypto";

/** A source of random bytes: returns n bytes. crypto.randomBytes in use; fixed streams in tests. */
export type Random = (n: number) => Uint8Array;

export const cryptoRandom: Random = (n) => new Uint8Array(randomBytes(n));

/** A Random that replays bytes and fails when they run out, as io.ReadFull on a fixed reader does. */
export function replayRandom(data: Uint8Array): Random {
  let offset = 0;
  return (n) => {
    if (offset + n > data.length) throw new Error("sessionkey: random source exhausted");
    const out = data.slice(offset, offset + n);
    offset += n;
    return out;
  };
}
