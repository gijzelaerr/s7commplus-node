import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { fromHex, hexOf } from "../src/bytes.js";
import { ProtocolError, ReturnValueError, S7CommPlusError } from "../src/errors.js";
import {
  IDCPUCommonTime,
  IDIM0Data,
  IDIM1Data,
  IDIM2Data,
  IDIM3Data,
  IDNativeTheCPUCommon,
  IDNativeTheIMData,
  type Identification,
  type OperatingStateRequest,
  buildClockWritePayload,
  buildOperatingStatePayload,
  decodeIMRecord,
  variableReply,
} from "../src/identification.js";
import {
  buildActivationPayload,
  buildChallengeReadPayload,
  buildLegacyLegitimationPayload,
  buildLegitimationPayload,
  buildNewLegitimationPayload,
  encodeSecurityKey,
  legacyLegitimationResponse,
  newLegitimationResponse,
} from "../src/keyed.js";
import {
  type Address,
  type WriteItem,
  areaAddress,
  buildExplorePayload,
  buildGetVarSubstreamedPayload,
  buildReadPayload,
  buildSetVariablePayload,
  buildWritePayload,
  checkSize,
  dbAddress,
} from "../src/message.js";
import * as P from "../src/protocol.js";
import { Session } from "../src/session.js";
import { publicKey } from "../src/sessionkey/keys.js";
import {
  type SubscriptionItem,
  buildDeleteSubscriptionPayload,
  buildSubscriptionPayload,
  idSubscriptionCreditLimit,
} from "../src/subscription.js";
import { blobValue } from "../src/value.js";

// testdata/requests.json is written by integration/request_vectors.py from the Python
// s7commplus client: each case is a request and the bytes Python builds for it.
const cases: any[] = JSON.parse(readFileSync(new URL("../../testdata/requests.json", import.meta.url), "utf8"));

function session(c: any, ssv = false): Session {
  const s = new Session();
  s.id = c.session;
  s.sequence = c.sequence;
  s.version = P.VersionV1;
  if (ssv) s.serverSessionVersion = fromHex(c.ssv);
  return s;
}

function build(c: any): Uint8Array {
  switch (c.name) {
    case "read fixed=true":
    case "read fixed=True":
    case "read fixed=False":
      return buildReadPayload(
        (c.reads as number[][]).map(([db, start, size]) => dbAddress(db!, start!, size!)),
        c.fixed,
      );
    case "write fixed=True":
    case "write fixed=False":
      return buildWritePayload(
        (c.writes as [number, number, string][]).map(([db, start, data]): WriteItem => {
          const raw = fromHex(data);
          return { address: dbAddress(db, start, raw.length), value: blobValue(raw) };
        }),
        c.fixed,
      );
    case "area read fixed=True":
    case "area read fixed=False":
      return buildReadPayload([areaAddress(c.area[0], c.area[1], c.area[2])], c.fixed);
    case "symbolic read fixed=True":
    case "symbolic read fixed=False":
      return buildReadPayload(
        (c.symbolic as [number, number[], number][]).map(([area, lids, crc]): Address => ({
          area,
          lids,
          symbolCRC: crc,
        })),
        c.fixed,
      );
    case "get var substreamed fixed=True":
    case "get var substreamed fixed=False":
      return buildGetVarSubstreamedPayload(c.object, c.address, c.fixed);
    case "explore":
    case "explore no attributes":
      return buildExplorePayload(c.object, c.attributes ?? []);
    case "create object":
    case "create object role 1":
      return new Session().encodeCreateObject(c.role || undefined).frame;
    case "session setup":
      return session(c, true).encodeSessionSetup(undefined).frame;
    case "delete session":
      return session(c).encodeDeleteSession();
    case "activation":
      return buildActivationPayload(c.session, c.sequence);
    case "legitimation":
      return buildLegitimationPayload(c.session, fromHex(c.blob));
    case "init ssl":
      return new Session().encodeInitSSL().frame;
    case "tls challenge read":
      return buildGetVarSubstreamedPayload(c.session, P.IDServerSessionRequest, false);
    case "legacy legitimation":
      return buildLegacyLegitimationPayload(c.session, legacyLegitimationResponse(c.password, fromHex(c.challenge)));
    case "subscription create": {
      const items: SubscriptionItem[] = (c.items as [number, number[], number, number, number][]).map(
        ([area, lids, subArea, symbolCRC, referenceID]) => ({ area, lids, subArea, symbolCRC, referenceID }),
      );
      const [payload, tail] = buildSubscriptionPayload(
        c.container,
        items,
        c.cycle_ms,
        c.credit_limit,
        c.change_counter,
        0x7fffc001,
      );
      assert.equal(tail, c.tail, "subscription create: IntegrityId tail");
      return payload;
    }
    case "subscription delete fixed=True":
    case "subscription delete fixed=False":
      return buildDeleteSubscriptionPayload(c.object, c.fixed);
    case "clock read":
      return buildGetVarSubstreamedPayload(IDNativeTheCPUCommon, IDCPUCommonTime, false);
    case "clock write":
      return buildClockWritePayload(BigInt(c.unix_ns));
    case "operating state 1":
    case "operating state 3":
      return buildOperatingStatePayload(c.state as OperatingStateRequest);
    case "subscription credit":
      return session(c).encodeRequestFlags(
        P.FunctionSetVariable,
        buildSetVariablePayload(c.object, idSubscriptionCreditLimit, Uint8Array.of(0x00, P.TypeInt, 0, 15)),
        4,
        0x74,
      ).frame;
    case "new legitimation user=":
    case "new legitimation user=admin":
      return buildNewLegitimationPayload(
        c.session,
        newLegitimationResponse(c.password, c.username, fromHex(c.challenge), fromHex(c.oms)),
      );
  }
  const name: string = c.name;
  if (name.startsWith("security key ")) {
    const pk = publicKey(c.fingerprint);
    return encodeSecurityKey(pk.key, pk.family, fromHex(c.blob), fromHex(c.session_key));
  }
  if (name.startsWith("keyed session setup ")) {
    const pk = publicKey(c.fingerprint);
    return session(c, true).encodeSessionSetup(
      encodeSecurityKey(pk.key, pk.family, fromHex(c.blob), fromHex(c.session_key)),
    ).frame;
  }
  if (name.startsWith("identification read ")) {
    const object = c.address === P.IDObjectVariableTypeName ? IDNativeTheCPUCommon : IDNativeTheIMData;
    return buildGetVarSubstreamedPayload(object, c.address, false);
  }
  if (name.startsWith("challenge read ")) {
    return buildChallengeReadPayload(publicKey(c.fingerprint).family, c.session, c.sequence)[0];
  }
  throw new Error(`no builder for case ${JSON.stringify(name)}`);
}

test("requests are byte-exact with the Python client's", () => {
  let seen = 0;
  for (const c of cases) {
    assert.equal(hexOf(build(c)), c.hex, c.name);
    seen++;
  }
  assert.ok(seen >= 42, `only ${seen} request cases ran`);
});

test("addresses outside a data block's range are refused before anything is sent", () => {
  for (const db of [0, -1, 65536, 1.5, NaN]) assert.throws(() => dbAddress(db, 0, 1), S7CommPlusError);
  for (const start of [-1, 0.5, 2 ** 32]) {
    assert.throws(() => dbAddress(1, start, 1), S7CommPlusError);
    assert.throws(() => areaAddress(82, 0, start), S7CommPlusError);
  }
});

test("a read value of another size than asked for is an error", () => {
  const result = { value: blobValue(Uint8Array.of(1, 2, 3, 4)) };
  for (const address of [
    dbAddress(1, 0, 4),
    areaAddress(82, 0, 4),
    { area: 0x8a0e0001, lids: [3, 0, 5], symbolCRC: 0 },
  ]) {
    assert.equal(checkSize(address, result), result);
  }
  for (const size of [0, 3, 5]) {
    for (const address of [dbAddress(1, 0, size), areaAddress(82, 0, size)]) {
      assert.ok(checkSize(address, result).error instanceof ProtocolError);
    }
  }
  const refused = { error: new ReturnValueError("item 1", 5n) };
  assert.equal(checkSize(dbAddress(1, 0, 4), refused), refused);
});

// The replies of a CPU 1214C (firmware V4.7.3) with no project loaded (gijzelaerr/s7commplus-python#352).
test("an empty I&M1 to I&M3 record leaves its fields undefined", () => {
  const replies: [number, string][] = [
    [IDIM1Data, "0000001400000900000000"],
    [IDIM2Data, "0000001400000b00000000"],
    [IDIM3Data, "0000001400000d00000000"],
  ];
  const id: Identification = {};
  for (const [address, reply] of replies) {
    decodeIMRecord(id, address, variableReply(fromHex(reply), "read").raw);
    assert.throws(() => decodeIMRecord(id, address, Uint8Array.of(0)));
  }
  assert.deepEqual(id, {});
  assert.throws(() => decodeIMRecord(id, IDIM0Data, new Uint8Array()));
});

// With role 1 an S7-1200 was reported to refuse the client while TIA Portal is online (gijzelaerr/s7commplus-python#11).
test("CreateObject carries ServerSession.Role only when asked for", () => {
  const hex = (role?: number): string => Buffer.from(new Session().encodeCreateObject(role).frame).toString("hex");
  assert.ok(!hex().includes("a3822b"));
  assert.ok(hex(2).includes("a3822b000402"));
});
