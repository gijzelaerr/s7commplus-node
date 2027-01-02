import { createHash, createHmac, timingSafeEqual, createCipheriv } from "node:crypto";
import { be32, pushAll, utf8 } from "./bytes.js";
import {
  DecodeError,
  authenticationError,
  connectionError,
  integrityError,
  protocolError,
  showCode,
} from "./errors.js";
import { buildGetVarSubstreamedPayload, buildSetVariablePayload, encodeObjectQualifier } from "./message.js";
import * as P from "./protocol.js";
import { type Family, FamilyPlcsim, FamilyS71200, FamilyS71500, keyID } from "./sessionkey/authenticator.js";
import { decodeUint32, decodeUint64, encodeUint32, encodeUint64 } from "./vlq.js";

export const idSessionActivation = 323;
export const idLegitimate = 1846;
const idStructSecurityKey = 1800;
const idSecurityKeyID = 1825;
const sessionActivationValue = 5;

/** Where a reply carries its IntegrityId. */
export enum ReplyIntegrity {
  None,
  Leading,
  Trailing,
  AfterBody,
}

/** A VLQ length and the bytes (s7commplus's BLOB and USInt-array layout). */
export function appendBytes(out: number[], data: Uint8Array): void {
  pushAll(out, encodeUint32(data.length));
  pushAll(out, data);
}

/**
 * Where a V1 SessionKey reply to function carries its IntegrityId, and the zero fill after a trailing one, as the
 * emulator or a controller of the key family sends it (s7commplus _response_integrity_layout).
 */
export function responseIntegrity(emulator: boolean, family: Family, fn: number): [ReplyIntegrity, number] {
  const s71200 = family === FamilyS71200;
  const s71500 = family === FamilyS71500;
  // The return value comes first, as in checkLegitimationReply.
  if (fn === P.FunctionSetVarSubstreamed) return [ReplyIntegrity.AfterBody, 0];
  if (emulator) {
    if (fn === P.FunctionGetMultiVariables && s71500) return [ReplyIntegrity.Trailing, 4];
    if (fn === P.FunctionGetMultiVariables) return [ReplyIntegrity.Trailing, 0];
    if (fn === P.FunctionExplore) return [ReplyIntegrity.AfterBody, 0];
    if (s71200 && fn === P.FunctionSetMultiVariables) return [ReplyIntegrity.Trailing, 4];
    if (
      (s71200 || s71500) &&
      (fn === P.FunctionSetVariable ||
        fn === P.FunctionGetVarSubstreamed ||
        fn === P.FunctionCreateObject ||
        (s71500 && fn === P.FunctionSetMultiVariables))
    ) {
      return [ReplyIntegrity.AfterBody, 0];
    }
    return [ReplyIntegrity.Leading, 0];
  }
  // PLCSIM puts every reply's IntegrityId after the body (s7commplus _integrity_id_follows_body).
  if (family === FamilyPlcsim) return [ReplyIntegrity.AfterBody, 0];
  if (fn === P.FunctionGetMultiVariables) return [ReplyIntegrity.Trailing, 4];
  if (fn === P.FunctionExplore) return [ReplyIntegrity.AfterBody, 0];
  if (
    s71200 &&
    (fn === P.FunctionCreateObject ||
      fn === P.FunctionSetMultiVariables ||
      fn === P.FunctionSetVariable ||
      fn === P.FunctionGetVarSubstreamed)
  ) {
    return [ReplyIntegrity.AfterBody, 0];
  }
  if (
    s71500 &&
    (fn === P.FunctionSetMultiVariables ||
      fn === P.FunctionSetVariable ||
      fn === P.FunctionCreateObject ||
      fn === P.FunctionDeleteObject ||
      fn === P.FunctionGetVarSubstreamed)
  ) {
    return [ReplyIntegrity.AfterBody, 0];
  }
  return [ReplyIntegrity.Leading, 0];
}

/** Where a TLS reply carries its IntegrityId (s7commplus _TLS_RESPONSE_INTEGRITY). */
export function tlsResponseIntegrity(fn: number): [ReplyIntegrity, number] {
  if (fn === P.FunctionGetMultiVariables || fn === P.FunctionSetMultiVariables) return [ReplyIntegrity.Trailing, 4];
  return [ReplyIntegrity.AfterBody, 0];
}

/** The reply payload without a leading or trailing IntegrityId (and fill); after-body ones stay. */
export function stripIntegrity(kind: ReplyIntegrity, fill: number, payload: Uint8Array): Uint8Array {
  switch (kind) {
    case ReplyIntegrity.Leading: {
      try {
        const [, n] = decodeUint32(payload);
        return payload.subarray(n);
      } catch (e) {
        throw new DecodeError(0, `reply IntegrityId: ${(e as Error).message}`);
      }
    }
    case ReplyIntegrity.Trailing: {
      const end = payload.length - fill;
      if (end < 1) throw protocolError("reply too short for its IntegrityId");
      if (payload.subarray(end).some((b) => b !== 0)) throw protocolError("reply IntegrityId fill is not zero");
      let start = end - 1;
      if (payload[start]! & 0x80) throw protocolError("reply does not end with an IntegrityId");
      while (start > 0 && end - start < 5 && payload[start - 1]! & 0x80) start--;
      return payload.subarray(0, start);
    }
    default:
      return payload;
  }
}

function le64(b: Uint8Array): bigint {
  let v = 0n;
  for (let i = 7; i >= 0; i--) v = (v << 8n) | BigInt(b[i]!);
  return v;
}

/** The SecurityKey struct of SessionSetup and SessionKey renewal (s7commplus _encode_security_key). */
export function encodeSecurityKey(
  publicKey: Uint8Array,
  family: Family,
  blob: Uint8Array,
  sessionKey: Uint8Array,
): Uint8Array {
  const out: number[] = [];
  const udint = (v: number): void => {
    out.push(0, P.TypeUDInt);
    pushAll(out, encodeUint32(v));
  };
  const structBegin = (id: number): void => {
    out.push(0, P.TypeStruct);
    pushAll(out, be32(id));
  };
  const key = (id: number): void => pushAll(out, encodeUint32(id));
  const descriptor = (id: Uint8Array, flags: number): void => {
    structBegin(idSecurityKeyID);
    key(1826);
    out.push(0, P.TypeULInt);
    pushAll(out, encodeUint64(le64(id)));
    key(1827);
    udint(flags);
    key(1828);
    udint(0);
    out.push(0);
  };
  structBegin(idStructSecurityKey);
  key(1801);
  udint(0);
  key(1802);
  out.push(0, P.TypeUSInt, 0);
  key(1803);
  descriptor(keyID(publicKey), ((family << 8) | 0x010) >>> 0);
  key(1804);
  descriptor(keyID(sessionKey), ((family << 8) | 0x001 | 0x10000) >>> 0);
  key(1805);
  out.push(0, P.TypeBlob, 0);
  appendBytes(out, blob);
  out.push(0);
  return Uint8Array.from(out);
}

/** The SetVariable that activates a SessionKey session (ServerSessionActivation = 5). */
export function buildActivationPayload(session: number, sequence: number): Uint8Array {
  const out: number[] = [...be32(session), ...encodeUint32(1), ...encodeUint32(idSessionActivation)];
  out.push(0, P.TypeUSInt);
  pushAll(out, encodeUint32(sessionActivationValue));
  encodeObjectQualifier(out, sequence, true);
  out.push(0, 0, 0);
  return Uint8Array.from(out);
}

/** The request for the legitimation challenge of a SessionKey session, and its integrity tail. */
export function buildChallengeReadPayload(family: Family, session: number, sequence: number): [Uint8Array, number] {
  if (family === FamilyS71200) {
    const out: number[] = [
      ...be32(session),
      0x20,
      P.TypeUDInt,
      ...encodeUint32(1),
      ...encodeUint32(P.IDServerSessionRequest),
    ];
    encodeObjectQualifier(out, sequence, true);
    pushAll(out, encodeUint32(1));
    out.push(0, 0, 0);
    return [Uint8Array.from(out), 3];
  }
  return [buildGetVarSubstreamedPayload(session, P.IDServerSessionRequest, false), 4];
}

/** The SetVarSubstreamed that sends a V1 legitimation blob. */
export function buildLegitimationPayload(session: number, blob: Uint8Array): Uint8Array {
  const out: number[] = [...be32(session), 0x20, 0x04, 0x01, ...encodeUint32(idLegitimate)];
  encodeObjectQualifier(out, 1, true);
  out.push(0, P.TypeBlob, 0);
  appendBytes(out, blob);
  out.push(0, 0, 0, 0);
  return Uint8Array.from(out);
}

const serviceSessionDelegitimated = 22n;
const serviceSessionDelegitimatedLegacy = -118n;
const genericSessionDelegitimated = 25n;

const int16 = (v: bigint): bigint => BigInt.asIntN(16, v);

/** Throws when a V1 legitimation reply refuses the password or the legitimation. */
export function checkLegitimationReply(body: Uint8Array, raw: Uint8Array): void {
  const rejected = (code: bigint): boolean =>
    code === serviceSessionDelegitimated || code === serviceSessionDelegitimatedLegacy;
  for (const candidate of [raw, body]) {
    if (candidate.length === 0) continue;
    let rv: bigint;
    try {
      [rv] = decodeUint64(candidate);
    } catch {
      continue;
    }
    const source = (rv >> 32n) & 0xffn;
    const code = int16(rv);
    if (source === 0n && ((rv >> 40n) & 0x7fn) === genericSessionDelegitimated && rejected(code)) {
      throw authenticationError(`PLC rejected the password (return value ${showCode(rv)})`);
    }
    if (BigInt.asIntN(64, rv) < 0n) {
      if (rejected(code)) throw authenticationError(`PLC rejected the password (return value ${showCode(rv)})`);
      throw connectionError(`PLC rejected the legitimation (return value ${showCode(rv)})`);
    }
  }
  if (body.length > 0) {
    let rv: bigint | undefined;
    try {
      [rv] = decodeUint64(body);
    } catch {
      rv = undefined;
    }
    if (rv !== undefined && rejected(BigInt.asIntN(64, rv)))
      throw authenticationError(`PLC rejected the password (return value ${showCode(rv)})`);
  }
}

export function errNoSessionKey(reason: string): Error {
  return connectionError(`the PLC needs a V1 SessionKey session: ${reason}`);
}

// TLS legitimation (s7commplus legitimation.py).

export const idServerSessionResponse = 304;
const idLegitimationPayloadStruct = 40400;
const idLegitimationPayloadType = 40401;
const idLegitimationPayloadUser = 40402;
const idLegitimationPayloadPass = 40403;

/** The legacy answer: SHA-1 of the password XOR the 20-byte challenge. */
export function legacyLegitimationResponse(password: string, challenge: Uint8Array): Uint8Array {
  if (challenge.length !== 20)
    throw protocolError(`unexpected legacy legitimation challenge length: ${challenge.length}`);
  const digest = createHash("sha1").update(utf8(password)).digest();
  return challenge.map((c, i) => c ^ digest[i]!);
}

function legitimationPlaintext(password: string, username: string): Uint8Array {
  let kind = 1;
  let secret: Uint8Array;
  if (username !== "") {
    kind = 2;
    secret = utf8(password);
  } else {
    secret = new Uint8Array(createHash("sha1").update(utf8(password)).digest());
  }
  const out: number[] = [0, P.TypeStruct, ...be32(idLegitimationPayloadStruct)];
  pushAll(out, encodeUint32(idLegitimationPayloadType));
  out.push(0, P.TypeUDInt);
  pushAll(out, encodeUint32(kind));
  pushAll(out, encodeUint32(idLegitimationPayloadUser));
  out.push(0, P.TypeBlob, 0);
  appendBytes(out, utf8(username));
  pushAll(out, encodeUint32(idLegitimationPayloadPass));
  out.push(0, P.TypeBlob, 0);
  appendBytes(out, secret);
  out.push(0);
  return Uint8Array.from(out);
}

/** The new-mode answer: the legitimation struct, AES-256-CBC under SHA-256(OMS secret), IV the challenge's first 16 bytes. */
export function newLegitimationResponse(
  password: string,
  username: string,
  challenge: Uint8Array,
  omsSecret: Uint8Array,
): Uint8Array {
  if (challenge.length < 16) throw protocolError(`legitimation challenge has ${challenge.length} bytes, fewer than 16`);
  const key = createHash("sha256").update(omsSecret).digest();
  const cipher = createCipheriv("aes-256-cbc", key, challenge.subarray(0, 16));
  return new Uint8Array(Buffer.concat([cipher.update(legitimationPlaintext(password, username)), cipher.final()]));
}

export function buildLegacyLegitimationPayload(session: number, response: Uint8Array): Uint8Array {
  const value: number[] = [0x10, P.TypeUSInt];
  appendBytes(value, response);
  return buildSetVariablePayload(session, idServerSessionResponse, Uint8Array.from(value));
}

export function buildNewLegitimationPayload(session: number, response: Uint8Array): Uint8Array {
  const value: number[] = [0x00, P.TypeBlob, 0x00];
  appendBytes(value, response);
  return buildSetVariablePayload(session, idLegitimate, Uint8Array.from(value));
}

const errorSourceSecurity = 24n;
const genericAccessDenied = 3n;

/** Throws when a TLS legitimation reply refuses the password or the legitimation. */
export function checkTLSLegitimationReply(payload: Uint8Array): void {
  if (payload.length === 0) throw connectionError("SetVariable response is empty");
  let rv: bigint;
  try {
    [rv] = decodeUint64(payload);
  } catch (e) {
    throw protocolError(`malformed SetVariable response: ${(e as Error).message}`);
  }
  const source = (rv >> 32n) & 0xffn;
  const generic = (rv >> 40n) & 0x7fn;
  const code = source !== 0n ? BigInt.asIntN(32, rv) : int16(rv);
  if (
    code === serviceSessionDelegitimated ||
    code === serviceSessionDelegitimatedLegacy ||
    (source === errorSourceSecurity && generic === genericAccessDenied)
  ) {
    throw authenticationError(`legitimation rejected by the PLC (wrong password): return value ${showCode(rv)}`);
  }
  if (rv & 0x8000n) throw connectionError(`legitimation rejected by the PLC: return value ${showCode(rv)}`);
}

// V3 reply fragments of a SessionKey session.

const equal = (a: Uint8Array, b: Uint8Array): boolean => a.length === b.length && timingSafeEqual(a, b);

/**
 * Checks the HMAC-SHA256 of the fragments of SessionKey replies. A reply split into several fragments chains their
 * MACs in one of three ways (independent, accepted from an S7-1200 only, the state-resumed HMAC, or feed-forward of
 * the last MAC); the first continuation decides which.
 */
export class FragmentVerifier {
  private key: Uint8Array;
  private inner: Uint8Array = new Uint8Array(32);
  private outer: Uint8Array = new Uint8Array(32);
  private innerCount = 64n;
  private outerCount = 64n;
  private last: Uint8Array = new Uint8Array(0);
  private started = false;
  private mode = 0; // 0 undecided, 1 independent, 2 state-resume, 3 feed-forward

  constructor(
    sessionKey: Uint8Array,
    private readonly family: Family,
  ) {
    this.key = sessionKey.subarray(0, 24);
  }

  private mac(...parts: Uint8Array[]): Uint8Array {
    const m = createHmac("sha256", this.key);
    for (const p of parts) m.update(p);
    return new Uint8Array(m.digest());
  }

  verify(protectedData: Uint8Array): Uint8Array {
    if (protectedData.length < 33 || protectedData[0] !== 32) throw integrityError("invalid V3 HMAC prefix");
    const received = protectedData.subarray(1, 33);
    const data = protectedData.subarray(33);
    if (!this.started) {
      const independent = this.mac(data);
      if (!equal(received, independent)) throw integrityError("reply integrity check failed");
      const ipad = new Uint8Array(64);
      ipad.set(this.key);
      for (let i = 0; i < 64; i++) ipad[i]! ^= 0x36;
      this.inner = new Uint8Array(createHash("sha256").update(ipad).update(data).digest());
      this.outer = independent;
      this.innerCount += BigInt(data.length);
      this.outerCount += 32n;
      this.last = received.slice();
      this.started = true;
      return data;
    }
    if (this.mode === 1) {
      if (!equal(received, this.mac(data))) throw integrityError("reply continuation integrity check failed");
    } else if (this.mode === 3) {
      if (!equal(received, this.mac(this.last, data)))
        throw integrityError("reply continuation integrity check failed");
    } else {
      const innerCount = this.innerCount + BigInt(data.length);
      const outerCount = this.outerCount + 32n;
      const inner = continueSHA256(this.inner, data, innerCount);
      const outer = continueSHA256(this.outer, inner, outerCount);
      if (this.mode === 2) {
        if (!equal(received, outer)) throw integrityError("reply continuation integrity check failed");
      } else if (this.family === FamilyS71200 && equal(received, this.mac(data))) this.mode = 1;
      else if (equal(received, outer)) this.mode = 2;
      else if (equal(received, this.mac(this.last, data))) this.mode = 3;
      else throw integrityError("reply continuation integrity check failed");
      if (this.mode === 2) {
        this.inner = inner;
        this.outer = outer;
        this.innerCount = innerCount;
        this.outerCount = outerCount;
      }
    }
    this.last = received.slice();
    return data;
  }
}

const sha256K = [
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98,
  0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
  0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8,
  0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
  0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819,
  0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
  0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
  0xc67178f2,
];

const rotr = (x: number, n: number): number => (x >>> n) | (x << (32 - n));

/**
 * Finishes a SHA-256 whose state after `total - data.length` bytes is digest: hashes data and the padding for total
 * bytes. It resumes an HMAC the way the PLC's state-resume chain does.
 */
export function continueSHA256(digest: Uint8Array, data: Uint8Array, total: bigint): Uint8Array {
  const h = Array.from(
    { length: 8 },
    (_, i) =>
      ((digest[4 * i]! << 24) | (digest[4 * i + 1]! << 16) | (digest[4 * i + 2]! << 8) | digest[4 * i + 3]!) >>> 0,
  );
  const padLength = (55 - (data.length % 64) + 64) % 64;
  const raw = new Uint8Array(data.length + 1 + padLength + 8);
  raw.set(data);
  raw[data.length] = 0x80;
  const bitsTotal = total * 8n;
  for (let i = 0; i < 8; i++) raw[raw.length - 1 - i] = Number((bitsTotal >> BigInt(8 * i)) & 0xffn);
  const w = new Array<number>(64);
  for (let off = 0; off < raw.length; off += 64) {
    for (let j = 0; j < 16; j++) {
      w[j] =
        ((raw[off + 4 * j]! << 24) |
          (raw[off + 4 * j + 1]! << 16) |
          (raw[off + 4 * j + 2]! << 8) |
          raw[off + 4 * j + 3]!) >>>
        0;
    }
    for (let j = 16; j < 64; j++) {
      const a = w[j - 15]!;
      const b = w[j - 2]!;
      const s0 = rotr(a, 7) ^ rotr(a, 18) ^ (a >>> 3);
      const s1 = rotr(b, 17) ^ rotr(b, 19) ^ (b >>> 10);
      w[j] = (w[j - 16]! + s0 + w[j - 7]! + s1) >>> 0;
    }
    let [a, b, c, d, e, f, g, z] = h as [number, number, number, number, number, number, number, number];
    for (let j = 0; j < 64; j++) {
      const t1 = (z + (rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)) + ((e & f) ^ (~e & g)) + sha256K[j]! + w[j]!) >>> 0;
      const t2 = ((rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)) + ((a & b) ^ (a & c) ^ (b & c))) >>> 0;
      z = g;
      g = f;
      f = e;
      e = (d + t1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (t1 + t2) >>> 0;
    }
    const add = [a, b, c, d, e, f, g, z];
    for (let i = 0; i < 8; i++) h[i] = (h[i]! + add[i]!) >>> 0;
  }
  const out = new Uint8Array(32);
  h.forEach((v, i) => out.set(be32(v), 4 * i));
  return out;
}
