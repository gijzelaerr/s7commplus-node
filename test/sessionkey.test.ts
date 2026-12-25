import assert from "node:assert/strict";
import { createHmac } from "node:crypto";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { fromHex, hexOf } from "../src/bytes.js";
import { FragmentVerifier } from "../src/keyed.js";
import { authenticate } from "../src/sessionkey/authenticator.js";
import { u128Bytes } from "../src/sessionkey/checksum.js";
import { ladderScalar, leBytes20, leInt, xMultiply } from "../src/sessionkey/curve.js";
import { fingerprint } from "../src/sessionkey/fingerprint.js";
import { publicKey } from "../src/sessionkey/keys.js";
import { solveLegitimation } from "../src/sessionkey/legitimation.js";
import { replayRandom } from "../src/sessionkey/random.js";
import { deriveKeys, preSeed, seedLength, seedMask, writeSeed } from "../src/sessionkey/seed.js";

const data = (name: string): any =>
  JSON.parse(readFileSync(new URL(`../../testdata/sessionkey/${name}`, import.meta.url), "utf8"));

/** A lowercase hex integer as 20 little-endian bytes. */
const int160 = (s: string): Uint8Array => fromHex(s.padStart(40, "0")).reverse();

const replay = (entropy: string[]) => replayRandom(fromHex(entropy.join("")));

// The answers s7commplus records from the retired HarpoS7 ports (tests/fixtures/family0/reference_vectors.json).
test("SessionKey primitives and blobs match the reference vectors", () => {
  const v = data("reference_vectors.json");
  for (const c of v.fingerprint) assert.equal(hexOf(fingerprint(fromHex(c.challenge))), c.fingerprint);
  for (const c of v.pre_seed) assert.deepEqual(preSeed(fromHex(c.key1)), int160(c.pre_seed));
  for (const c of v.key_derivation) {
    const k = deriveKeys(int160(c.pre_seed));
    assert.equal(hexOf(k.challengeKey) + hexOf(k.checksumKey) + hexOf(u128Bytes(k.hashKey)), c.derived);
  }
  for (const c of v.seed_mask) assert.deepEqual(seedMask(int160(c.shared_x)), int160(c.seed_mask));
  for (const c of v.transform7_ladder) {
    const got = leBytes20(xMultiply(ladderScalar(fromHex(c.prng2)), leInt(fromHex(c.source).subarray(0, 20))));
    assert.deepEqual(got, int160(c.x));
  }
  for (const c of v.write_seed) {
    const dst = new Uint8Array(seedLength);
    writeSeed(dst, 0, fromHex(c.public_key), int160(c.pre_seed), replay(c.entropy));
    assert.equal(hexOf(dst), c.seed);
  }
  assert.ok(v.authentication.length > 0 && v.fingerprint.length > 0);
  for (const c of v.authentication) {
    const { key, family } = publicKey(c.fingerprint);
    const { blob, sessionKey } = authenticate(fromHex(c.challenge), key, family, replay(c.entropy));
    assert.equal(hexOf(blob), c.blob, `${c.family} ${c.challenge}`);
    assert.equal(hexOf(sessionKey), c.session_key);
  }
});

test("V1 legitimation matches Python", () => {
  const cases = data("legitimation.json");
  assert.equal(cases.length, 3);
  for (const c of cases) {
    const { key, family } = publicKey(c.fingerprint);
    const blob = solveLegitimation(
      fromHex(c.challenge),
      key,
      family,
      fromHex(c.session_key),
      c.password,
      replay(c.entropy),
    );
    assert.equal(hexOf(blob), c.blob, c.fingerprint);
  }
});

test("only an S7-1200 continues a reply with independent HMACs", () => {
  const key = new Uint8Array(24).fill(3);
  const mac = (...parts: Uint8Array[]): Uint8Array => {
    const m = createHmac("sha256", key);
    for (const p of parts) m.update(p);
    return m.digest();
  };
  const sealed = (tag: Uint8Array, body: Uint8Array): Uint8Array => Buffer.concat([Buffer.of(32), tag, body]);
  const [one, two] = [Buffer.from("one"), Buffer.from("two")];
  for (const family of [0x00, 0x01, 0x03] as const) {
    const independent = new FragmentVerifier(key, family);
    independent.verify(sealed(mac(one), one));
    if (family === 0x01) assert.deepEqual(Buffer.from(independent.verify(sealed(mac(two), two))), two);
    else assert.throws(() => independent.verify(sealed(mac(two), two)), /integrity/);
    const forward = new FragmentVerifier(key, family);
    forward.verify(sealed(mac(one), one));
    assert.deepEqual(Buffer.from(forward.verify(sealed(mac(mac(one), two), two))), two);
  }
});
