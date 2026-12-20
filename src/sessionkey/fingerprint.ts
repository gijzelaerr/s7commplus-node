import { fromHex } from "../bytes.js";

// The challenge fingerprint behind the session key (s7commplus v1_session_key/real_plc/fingerprint.py): HarpoS7
// computes it with a white-boxed gate network that is, underneath, a fixed-key substitution-permutation network
// on AES's inverse S-box. Every constant was recovered from HarpoS7's gate network.

const invSbox = fromHex(
  "52096ad53036a538bf40a39e81f3d7fb7ce339829b2fff87348e4344c4dee9cb547b9432a6c2233dee4c950b42fac34e082ea16628d924b2765ba2496d8bd12572f8f66486689816d4a45ccc5d65b6926c704850fdedb9da5e154657a78d9d8490d8ab008cbcd30af7e45805b8b34506d02c1e8fca3f0f02c1afbd0301138a6b3a9111414f67dcea97f2cfcef0b4e67396ac7422e7ad3585e2f937e81c75df6e47f11a711d29c5896fb7620eaa18be1bfc563e4bc6d279209adbc0fe78cd5af41fdda8338807c731b11210592780ec5f60517fa919b54a0d2de57a9f93c99cefa0e03b4dae2af5b0c8ebbb3c83539961172b047eba77d626e169146355210c7d",
);
const fingerprintInputKey = fromHex("84bf37e056af421191579ebc641c9fb3");
const fingerprintRoundKeys = [
  "3be4b25d87bcc3db",
  "ad4c460f7324d5cf",
  "643ee25f3892b80e",
  "d352fe09ba330dea",
  "2525c6a827cee55b",
  "71f7c262b60c0900",
  "54f7229eba99cbc6",
  "40a2f2cad7bfe29d",
  "bda945cd3d9beef6",
  "d2a3717b0ee1b5a4",
  "daa465fa78e749e0",
  "7600329783ca7cfe",
  "fe5240529c64dfd6",
].map(fromHex);

/** Per round, for each new state byte, the crumb and its four source bytes, low crumb first. */
const fingerprintWiring: [number, number[]][][] = [
  [
    [1, [7, 6, 5, 4]],
    [0, [3, 2, 1, 0]],
    [0, [7, 6, 5, 4]],
    [1, [3, 2, 1, 0]],
    [2, [7, 6, 5, 4]],
    [2, [3, 2, 1, 0]],
    [3, [7, 6, 5, 4]],
    [3, [3, 2, 1, 0]],
  ],
  [
    [2, [2, 1, 0, 3]],
    [3, [2, 1, 0, 3]],
    [1, [2, 1, 0, 3]],
    [0, [2, 1, 0, 3]],
    [2, [4, 5, 6, 7]],
    [3, [4, 5, 6, 7]],
    [1, [4, 5, 6, 7]],
    [0, [4, 5, 6, 7]],
  ],
  [
    [3, [0, 4, 1, 5]],
    [2, [0, 4, 1, 5]],
    [0, [0, 4, 1, 5]],
    [1, [0, 4, 1, 5]],
    [3, [3, 7, 2, 6]],
    [2, [3, 7, 2, 6]],
    [0, [3, 7, 2, 6]],
    [1, [3, 7, 2, 6]],
  ],
  [
    [2, [5, 1, 4, 0]],
    [1, [5, 1, 4, 0]],
    [0, [5, 1, 4, 0]],
    [3, [5, 1, 4, 0]],
    [2, [6, 2, 7, 3]],
    [3, [6, 2, 7, 3]],
    [1, [6, 2, 7, 3]],
    [0, [6, 2, 7, 3]],
  ],
  [
    [3, [4, 0, 5, 3]],
    [2, [4, 0, 5, 3]],
    [1, [4, 0, 5, 3]],
    [0, [4, 0, 5, 3]],
    [0, [7, 2, 6, 1]],
    [1, [7, 2, 6, 1]],
    [3, [7, 2, 6, 1]],
    [2, [7, 2, 6, 1]],
  ],
  [
    [1, [4, 3, 5, 2]],
    [3, [4, 3, 5, 2]],
    [0, [4, 3, 5, 2]],
    [2, [4, 3, 5, 2]],
    [2, [7, 1, 6, 0]],
    [0, [7, 1, 6, 0]],
    [1, [7, 1, 6, 0]],
    [3, [7, 1, 6, 0]],
  ],
  [
    [0, [3, 4, 1, 7]],
    [2, [2, 5, 0, 6]],
    [3, [2, 5, 0, 6]],
    [2, [3, 4, 1, 7]],
    [1, [3, 4, 1, 7]],
    [3, [3, 4, 1, 7]],
    [1, [2, 5, 0, 6]],
    [0, [2, 5, 0, 6]],
  ],
  [
    [3, [1, 3, 2, 5]],
    [2, [1, 3, 2, 5]],
    [0, [1, 3, 2, 5]],
    [2, [7, 0, 6, 4]],
    [1, [1, 3, 2, 5]],
    [0, [7, 0, 6, 4]],
    [1, [7, 0, 6, 4]],
    [3, [7, 0, 6, 4]],
  ],
  [
    [0, [5, 2, 6, 4]],
    [1, [3, 1, 7, 0]],
    [1, [5, 2, 6, 4]],
    [3, [3, 1, 7, 0]],
    [2, [5, 2, 6, 4]],
    [2, [3, 1, 7, 0]],
    [3, [5, 2, 6, 4]],
    [0, [3, 1, 7, 0]],
  ],
  [
    [2, [0, 7, 2, 1]],
    [0, [4, 5, 6, 3]],
    [3, [0, 7, 2, 1]],
    [1, [4, 5, 6, 3]],
    [3, [4, 5, 6, 3]],
    [1, [0, 7, 2, 1]],
    [2, [4, 5, 6, 3]],
    [0, [0, 7, 2, 1]],
  ],
  [
    [2, [0, 6, 2, 4]],
    [3, [0, 6, 2, 4]],
    [0, [0, 6, 2, 4]],
    [3, [7, 1, 5, 3]],
    [2, [7, 1, 5, 3]],
    [1, [7, 1, 5, 3]],
    [1, [0, 6, 2, 4]],
    [0, [7, 1, 5, 3]],
  ],
  [
    [3, [4, 0, 3, 1]],
    [0, [4, 0, 3, 1]],
    [2, [4, 0, 3, 1]],
    [1, [7, 2, 5, 6]],
    [2, [7, 2, 5, 6]],
    [0, [7, 2, 5, 6]],
    [3, [7, 2, 5, 6]],
    [1, [4, 0, 3, 1]],
  ],
  [
    [3, [4, 2, 6, 0]],
    [1, [4, 2, 6, 0]],
    [2, [5, 1, 3, 7]],
    [2, [4, 2, 6, 0]],
    [0, [4, 2, 6, 0]],
    [1, [5, 1, 3, 7]],
    [3, [5, 1, 3, 7]],
    [0, [5, 1, 3, 7]],
  ],
];

/** For each fingerprint nibble, most significant first, the crumb and the bytes a and b. */
const fingerprintOutputCrumbs = [
  [3, 0, 6],
  [3, 3, 2],
  [3, 1, 5],
  [3, 4, 7],
  [2, 0, 6],
  [2, 3, 2],
  [2, 1, 5],
  [2, 4, 7],
  [1, 0, 6],
  [1, 3, 2],
  [1, 1, 5],
  [1, 4, 7],
  [0, 0, 6],
  [0, 3, 2],
  [0, 1, 5],
  [0, 4, 7],
];

/** For each fingerprint nibble, its value per crumb pair. */
const fingerprintOutputEncoding = [
  "39fc6a4710bed285",
  "d3e086192cb475fa",
  "4813eb0752dfa9c6",
  "8f5ac7219d406e3b",
  "16d9f3e4ab25c870",
  "687c139af052dbe4",
  "5cb2ad73680e49f1",
  "d9a42f187b65e03c",
  "1c3e92d587bfa406",
  "218bd470a3cfe659",
  "14af6dbe970c5832",
  "2085fde91ca376b4",
  "f2d5a8961be3c704",
  "814e0635d9cf7ab2",
  "3ec4715b2680fad9",
  "e87d946c2a5b03f1",
];

/** Bits j and j+4 of v as a 2-bit value. */
const crumb = (v: number, j: number): number => ((v >> j) & 1) | (((v >> (j + 4)) & 1) << 1);

/** The 8-byte HarpoFingerprint of a challenge (its bytes 2..17 are used). */
export function fingerprint(challenge: Uint8Array): Uint8Array {
  const y = new Uint8Array(16);
  for (let i = 0; i < 16; i++) y[i] = invSbox[challenge[2 + i]! ^ fingerprintInputKey[i]!]!;
  let state = new Uint8Array(8);
  for (let i = 0; i < 8; i++) state[i] = y[i]! ^ y[i + 8]!;
  fingerprintWiring.forEach((round, r) => {
    const keys = fingerprintRoundKeys[r]!;
    const next = new Uint8Array(8);
    round.forEach(([c, sources], s) => {
      let v = 0;
      sources.forEach((src, k) => {
        v |= crumb(state[src]!, c) << (2 * k);
      });
      next[s] = invSbox[v ^ keys[s]!]!;
    });
    state = next;
  });
  const nibble = (n: number): number => {
    const [c, a, b] = fingerprintOutputCrumbs[n]!;
    const index = crumb(state[a!]!, c!) | (crumb(state[b!]!, c!) << 2);
    return parseInt(fingerprintOutputEncoding[n]![index]!, 16);
  };
  const out = new Uint8Array(8);
  for (let i = 0; i < 8; i++) out[i] = (nibble(2 * i) << 4) | nibble(2 * i + 1);
  return out;
}
