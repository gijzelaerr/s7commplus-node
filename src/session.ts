import { createHmac } from "node:crypto";
import { Cursor } from "./cursor.js";
import { ReturnValueError, protocolError } from "./errors.js";
import { be32, concat, pushAll, strictText } from "./bytes.js";
import {
  type ResponseHeader,
  decodeResponseHeader,
  encodeFrame,
  encodeObjectQualifier,
  encodeRequestHeader,
} from "./message.js";
import * as P from "./protocol.js";
import type { Family } from "./sessionkey/authenticator.js";
import { ItemKind, attributeBytes, readTree } from "./tree.js";
import { ValueKind } from "./value.js";
import { VlqError, decodeUint32, encodeUint32 } from "./vlq.js";

/** A request that encodeRequest framed, for sending and checking its reply. */
export interface Pending {
  function: number;
  sequence: number;
  frame: Uint8Array;
  /** The IntegrityId counter the request used: 0 none, 1 read, 2 write. */
  counter: number;
}

/**
 * The state of an S7CommPlus session and the I/O-free steps of its request path, as s7commplus SessionCore keeps
 * them: request numbering and framing, the IntegrityId counters and the checks of a reply.
 */
export class Session {
  id = 0;
  sequence = 0;
  /** The frame version of data requests: the version of the CreateObject reply, V2 over TLS. */
  version = 0;
  tls = false;
  /**
   * Set once a V1 SessionKey setup is accepted: requests are then V3 frames with an HMAC-SHA256 under its first
   * 24 bytes.
   */
  sessionKey: Uint8Array | undefined;
  withIntegrity = false;
  integrityRead = 0;
  integrityWrite = 0;

  /** The SessionKey's key family and the PLC public key. */
  family: Family = 0;
  publicKey: Uint8Array | undefined;

  createReturnValue = 0n;
  subscriptionID = 0;
  serverSessionVersion: Uint8Array = new Uint8Array(0);
  /** The public key the PLC advertised: a full key id "FF:HHHHHHHHHHHHHHHH", only its key family "FF", or "". */
  fingerprint = "";
  /** The public key the session's SecurityKey used. */
  keyFingerprint = "";
  challenge: Uint8Array | undefined;
  role: number | undefined;
  roles: number | undefined;

  nextSequence(): number {
    const seq = this.sequence;
    this.sequence = (this.sequence + 1) & 0xffff;
    return seq;
  }

  usesIntegrityID(): boolean {
    return this.withIntegrity && (this.version >= P.VersionV2 || this.sessionKey !== undefined);
  }

  /**
   * Whether the key inside the SecurityKey blob signs the V3 frames, not the one derived from it: on an S7-1200 that
   * names no public key. A CPU 1215C (6ES7 215-1HG40-0XB0) on FW V4.0 resets the connection on the derived key
   * (gijzelaerr/s7commplus-python#335); the only CPU seen to do so.
   */
  blobKeySigns = false;

  /** How read and write requests write their KeyQualifier: fixed in a V1 session, a VLQ in V2 or SessionKey. */
  fixedQualifier(): boolean {
    return this.version === P.VersionV1 && this.sessionKey === undefined;
  }

  /**
   * Numbers and frames a request. With IntegrityId tracking the IntegrityId goes before the payload's last
   * integrityTail bytes (its fill).
   */
  encodeRequest(fn: number, payload: Uint8Array, integrityTail: number): Pending {
    const flags = this.sessionKey !== undefined || P.flags34Function(fn) ? 0x34 : 0x36;
    return this.encodeRequestFlags(fn, payload, integrityTail, flags);
  }

  /** encodeRequest with the transport flags given. */
  encodeRequestFlags(fn: number, payload: Uint8Array, integrityTail: number, flags: number): Pending {
    const seq = this.nextSequence();
    const request = encodeRequestHeader(fn, seq, this.id, flags);
    const p: Pending = { function: fn, sequence: seq, frame: new Uint8Array(0), counter: 0 };
    if (this.usesIntegrityID()) {
      let id: number;
      if (P.readFunction(fn)) {
        id = this.integrityRead;
        p.counter = 1;
      } else {
        id = this.integrityWrite;
        p.counter = 2;
      }
      if (payload.length >= integrityTail) {
        pushAll(request, payload.subarray(0, payload.length - integrityTail));
        request.push(...encodeUint32(id));
        pushAll(request, payload.subarray(payload.length - integrityTail));
      } else {
        request.push(...encodeUint32(id));
        pushAll(request, payload);
      }
    } else {
      pushAll(request, payload);
    }
    p.frame = frameRequest(Uint8Array.from(request), this.version, this.sessionKey);
    return p;
  }

  /** Advances the IntegrityId counter the request used. */
  requestSent(p: Pending): void {
    if (p.counter === 1) this.integrityRead = (this.integrityRead + 1) >>> 0;
    else if (p.counter === 2) this.integrityWrite = (this.integrityWrite + 1) >>> 0;
  }

  /**
   * How many bytes a request frame adds to its payload: the frame header and trailer, the request header, and in
   * a session with IntegrityIds the IntegrityId (at most five bytes), in a SessionKey session also the HMAC
   * envelope.
   */
  requestFrameOverhead(): number {
    let overhead = 4 + 14 + 4;
    if (this.usesIntegrityID()) overhead += 5;
    if (this.sessionKey !== undefined) overhead += 33;
    return overhead;
  }

  /** Checks that a reply message answers p and returns its header and payload. */
  checkReply(p: Pending, message: Uint8Array): [ResponseHeader, Uint8Array] {
    const h = decodeResponseHeader(message);
    if (h.function !== p.function && h.function !== P.FunctionError) {
      throw protocolError(`reply function 0x${hex4(h.function)} does not answer function 0x${hex4(p.function)}`);
    }
    if (h.sequence !== p.sequence)
      throw protocolError(`reply sequence ${h.sequence} does not answer sequence ${p.sequence}`);
    return [h, message.subarray(10)];
  }

  /**
   * Frames the CreateObject that opens a session: a NullServerSession with the TIA-Portal-style client
   * identification s7commplus sends (V1-initial S7-1200 firmware returns its ServerSessionVersion only for that,
   * gijzelaerr/python-snap7#712). `role` is the ServerSession.Role to ask for; undefined sends none.
   */
  encodeCreateObject(role?: number): Pending {
    const seq = this.nextSequence();
    const r = encodeRequestHeader(P.FunctionCreateObject, seq, P.IDObjectNullServerSession, 0x36);
    r.push(...be32(P.IDObjectServerSessionContainer), 0x00, P.TypeUDInt, ...encodeUint32(0), 0, 0, 0, 0);
    r.push(P.ElementStartOfObject, ...be32(P.IDGetNewRIDOnServer), ...encodeUint32(P.IDClassServerSession));
    r.push(...encodeUint32(0), ...encodeUint32(0));
    const wstring = (id: number, text: string): void => {
      const b = Buffer.from(text, "utf8");
      r.push(P.ElementAttribute, ...encodeUint32(id), 0x00, P.TypeWString, ...encodeUint32(b.length));
      pushAll(r, b);
    };
    const client = "s7commplus";
    wstring(233, client);
    wstring(289, "1:::6.0::" + client);
    wstring(296, client);
    wstring(297, "");
    wstring(298, client);
    if (role !== undefined) {
      r.push(P.ElementAttribute, ...encodeUint32(P.IDServerSessionRole), 0x00, P.TypeUDInt, ...encodeUint32(role));
    }
    r.push(P.ElementAttribute, ...encodeUint32(P.IDServerSessionClientRID), 0x00, P.TypeRID, 0x80, 0xc3, 0xc9, 0x01);
    wstring(301, "");
    r.push(P.ElementStartOfObject, ...be32(P.IDGetNewRIDOnServer), ...encodeUint32(P.IDClassSubscriptions));
    r.push(...encodeUint32(0), ...encodeUint32(0));
    wstring(233, "SubscriptionContainer");
    r.push(P.ElementTerminatingObject, P.ElementTerminatingObject, 0, 0, 0, 0);
    return {
      function: P.FunctionCreateObject,
      sequence: seq,
      frame: encodeFrame(P.VersionV1, Uint8Array.from(r)),
      counter: 0,
    };
  }

  /**
   * Takes the session id, the protocol version and the session attributes from the CreateObject reply
   * (s7commplus-lean decodeCreateObjectReply).
   */
  applyCreateObjectReply(version: number, payload: Uint8Array): void {
    const c = new Cursor(payload);
    const rv = c.vu64();
    this.createReturnValue = rv;
    const count = c.u8();
    if (count === 0) {
      if (rv !== 0n) throw new ReturnValueError("CreateObject", rv);
      throw protocolError("CreateObject reply carries no object id");
    }
    const ids: number[] = [];
    for (let i = 0; i < count; i++) ids.push(c.vu32());
    // Only the sign bit of the low 16 bits marks a refusal: a CPU 1512SP F-1 PN FW V2.6 answers a usable
    // CreateObject with 0x4000800000000011.
    if ((rv & 0x8000n) !== 0n) throw new ReturnValueError("CreateObject", rv);
    const items = readTree(c);
    const ssv = attributeBytes(P.IDServerSessionVersion, items, payload);
    if (ssv === undefined) {
      throw protocolError("CreateObject reply has no ServerSessionVersion; S7CommPlus session setup cannot continue");
    }
    this.id = ids[0]!;
    if (ids.length > 1) this.subscriptionID = ids[1]!;
    this.version = version;
    this.serverSessionVersion = ssv.slice();
    for (const it of items) {
      if (it.kind !== ItemKind.Attribute || it.value.kind === ValueKind.Sparse) continue;
      if (it.id === P.IDObjectVariableTypeName && this.fingerprint === "") {
        // A full key id, or only the key family, as older PLCs advertise it (s7commplus parse_family_identifier).
        if (it.value.kind === ValueKind.Scalar && it.value.datatype === P.TypeWString) {
          const text = strictText(it.value.raw);
          if (text !== undefined && (isKeyID(text) || isKeyFamily(text))) this.fingerprint = text;
        }
      } else if (
        it.id === P.IDServerSessionRequest &&
        this.challenge === undefined &&
        it.value.kind === ValueKind.Array &&
        it.value.datatype === P.TypeUSInt
      ) {
        this.challenge = it.value.raw.slice();
      } else if (
        (it.id === P.IDServerSessionRole || it.id === P.IDServerSessionRoles) &&
        it.value.kind === ValueKind.Scalar &&
        it.value.datatype === P.TypeUDInt
      ) {
        const v = Number(it.value.uint()! & 0xffffffffn);
        if (it.id === P.IDServerSessionRole) this.role = v;
        else this.roles = v;
      }
    }
  }

  /**
   * Frames the SetMultiVariables that echoes the ServerSessionVersion, and in a V1 SessionKey setup writes the
   * SecurityKey to address 1830 as well. It is always a V2 frame with transport flags 0x34 and no IntegrityId.
   */
  encodeSessionSetup(securityKey: Uint8Array | undefined, echo?: Uint8Array): Pending {
    const seq = this.nextSequence();
    const r = encodeRequestHeader(P.FunctionSetMultiVariables, seq, this.id, 0x34);
    r.push(...be32(this.id));
    if (securityKey !== undefined) {
      r.push(...encodeUint32(2), ...encodeUint32(2), ...encodeUint32(P.IDSessionSetupLegitimation));
      r.push(...encodeUint32(P.IDServerSessionVersion), ...encodeUint32(1));
      pushAll(r, securityKey);
      r.push(...encodeUint32(2));
    } else {
      r.push(...encodeUint32(1), ...encodeUint32(1), ...encodeUint32(P.IDServerSessionVersion), ...encodeUint32(1));
    }
    pushAll(r, echo ?? stripPaomString(this.serverSessionVersion));
    r.push(0x00);
    // TIA Portal sends the V2 qualifier with blobKeySigns; that CPU is only tested with it.
    encodeObjectQualifier(r, 0, this.version === P.VersionV1 && !(securityKey !== undefined && this.blobKeySigns));
    r.push(0, 0, 0, 0);
    return {
      function: P.FunctionSetMultiVariables,
      sequence: seq,
      frame: encodeFrame(P.VersionV2, Uint8Array.from(r)),
      counter: 0,
    };
  }

  /** Frames the InitSSL request that announces TLS. */
  encodeInitSSL(): Pending {
    const seq = this.nextSequence();
    const r = encodeRequestHeader(P.FunctionInitSSL, seq, 0, 0x30);
    r.push(0, 0, 0, 0);
    return {
      function: P.FunctionInitSSL,
      sequence: seq,
      frame: encodeFrame(P.VersionV1, Uint8Array.from(r)),
      counter: 0,
    };
  }

  /** Frames the DeleteObject that ends the session. */
  encodeDeleteSession(): Uint8Array {
    const seq = this.nextSequence();
    const r = encodeRequestHeader(P.FunctionDeleteObject, seq, this.id, 0x34);
    r.push(0, 0, 0, 0);
    return encodeFrame(this.version, Uint8Array.from(r));
  }
}

const hex4 = (v: number): string => v.toString(16).toUpperCase().padStart(4, "0");

/** Wraps a request in its frame: V3 with the HMAC envelope in a SessionKey session, the session's version otherwise. */
export function frameRequest(request: Uint8Array, version: number, sessionKey: Uint8Array | undefined): Uint8Array {
  if (sessionKey !== undefined) {
    const mac = createHmac("sha256", sessionKey.subarray(0, 24)).update(request).digest();
    return encodeFrame(P.VersionV3, concat([0x20], mac, request));
  }
  return encodeFrame(version, request);
}

/**
 * Empties the PAOM device string (element 319) of a ServerSessionVersion before it is echoed: real PLCs reject
 * the echo with it, and TIA Portal strips it too (s7commplus _strip_paom_string_in_session_version).
 */
export function stripPaomString(ssv: Uint8Array): Uint8Array {
  const needle = [0x82, 0x3f, 0x00, P.TypeWString];
  for (let i = 0; i + needle.length <= ssv.length; i++) {
    if (!needle.every((b, k) => ssv[i + k] === b)) continue;
    const after = i + needle.length;
    let length: number;
    let n: number;
    try {
      [length, n] = decodeUint32(ssv, after);
    } catch (e) {
      if (e instanceof VlqError) return ssv;
      throw e;
    }
    if (after + n + length > ssv.length) return ssv;
    return concat(ssv.subarray(0, after), [0x00], ssv.subarray(after + n + length));
  }
  return ssv;
}

/** Whether text is a full public key id "FF:HHHHHHHHHHHHHHHH". */
export const isKeyID = (text: string): boolean => {
  const rs = [...text];
  return rs.length === 19 && rs[2] === ":";
};

/** Whether text names only a key family: two hex digits. */
export const isKeyFamily = (text: string): boolean => /^[0-9a-fA-F]{2}$/.test(text);
