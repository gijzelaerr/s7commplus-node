import assert from "node:assert/strict";
import { test } from "node:test";
import { ReplyIntegrity, responseIntegrity } from "../src/keyed.js";
import * as P from "../src/protocol.js";
import { FamilyPlcsim, deriveSessionKey } from "../src/sessionkey/authenticator.js";
import { publicKey } from "../src/sessionkey/keys.js";
import {
  PlcsimBlobLength,
  PlcsimLegitimationLength,
  authenticatePlcsim,
  plcsimBlob,
  plcsimLegitimation,
  solvePlcsimLegitimation,
} from "../src/sessionkey/plcsim.js";
import { replayRandom } from "../src/sessionkey/random.js";

const challenge = Uint8Array.from({ length: 20 }, (_, i) => i);
const draws = Uint8Array.from({ length: 96 }, (_, i) => 0x40 + i);

test("the bundled family-03 keys are PLCSIM's 64-byte P-256 keys", () => {
  const { key, family } = publicKey("03:09013727CCBFBF3C");
  assert.equal(family, FamilyPlcsim);
  assert.equal(key.length, 64);
});

test("authenticatePlcsim draws key1, key2, the IV and the scalar in HarpoS7's order", () => {
  const { key } = publicKey("03:09013727CCBFBF3C");
  const got = authenticatePlcsim(challenge, key, replayRandom(draws));
  const want = plcsimBlob(
    key,
    challenge,
    draws.subarray(0, 24),
    draws.subarray(24, 48),
    draws.subarray(48, 64),
    draws.subarray(64, 96),
  );
  assert.equal(got.blob.length, PlcsimBlobLength);
  assert.deepEqual(got.blob, want.blob);
  assert.deepEqual(got.sessionKey, want.sessionKey);
  const key1 = new Uint8Array(24).fill(7);
  const fixed = authenticatePlcsim(challenge, key, replayRandom(draws), key1);
  assert.deepEqual(fixed.sessionKey, deriveSessionKey(key1, challenge));
});

test("solvePlcsimLegitimation draws the IV and the scalar", () => {
  const { key } = publicKey("03:09013727CCBFBF3C");
  const sessionKey = new Uint8Array(24).fill(9);
  const got = solvePlcsimLegitimation(challenge, key, sessionKey, "secret", replayRandom(draws.subarray(0, 48)));
  const want = plcsimLegitimation(
    key,
    challenge,
    sessionKey,
    new TextEncoder().encode("secret"),
    draws.subarray(0, 16),
    draws.subarray(16, 48),
  );
  assert.equal(got.length, PlcsimLegitimationLength);
  assert.deepEqual(got, want);
});

test("PLCSIM puts every reply's IntegrityId after the body; the emulator leads with it", () => {
  for (const fn of [
    P.FunctionGetMultiVariables,
    P.FunctionSetMultiVariables,
    P.FunctionSetVariable,
    P.FunctionCreateObject,
    P.FunctionDeleteObject,
    P.FunctionGetVarSubstreamed,
    P.FunctionExplore,
  ]) {
    assert.deepEqual(responseIntegrity(false, FamilyPlcsim, fn), [ReplyIntegrity.AfterBody, 0]);
  }
  assert.deepEqual(responseIntegrity(true, FamilyPlcsim, P.FunctionSetVariable), [ReplyIntegrity.Leading, 0]);
});
