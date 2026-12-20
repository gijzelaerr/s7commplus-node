import { connectionError, protocolError } from "./errors.js";
import { concat, hexOf, readU16, readU32, readU64 } from "./bytes.js";
import * as P from "./protocol.js";

/** Delivers the bytes of the S7CommPlus stream in the pieces the transport received them. */
export interface ChunkSource {
  receive(deadline: number): Promise<Uint8Array>;
}

export const maxReassembledBytes = 16 * 1024 * 1024;
export const maxReassembledFragments = 4096;
export const maxSystemEventsPerReply = 16;
export const maxStaleRepliesPerWait = 16;

/** Checks and unwraps each fragment's data (the V3 integrity envelope); it is called in order. */
export type FragmentFn = (version: number, data: Uint8Array) => Uint8Array;

const isTrailer = (b: Uint8Array, version: number): boolean =>
  b.length >= 4 && b[0] === P.ProtocolID && b[1] === version && b[2] === 0 && b[3] === 0;

/**
 * Reads S7CommPlus PDUs from a ChunkSource. A PDU is 0x72, a version byte, a big-endian length and that many
 * bytes. A reply larger than the PLC's frame size comes as several such fragments, and only the last is followed
 * by the trailer 0x72, the version and a zero word (s7commplus SessionCore._reassemble).
 */
export class PduStream {
  buf: Uint8Array = new Uint8Array(0);

  constructor(readonly source: ChunkSource) {}

  private async fill(n: number, deadline: number): Promise<void> {
    while (this.buf.length < n) {
      const chunk = await this.source.receive(deadline);
      this.buf = this.buf.length === 0 ? chunk : concat(this.buf, chunk);
    }
  }

  private drop(n: number): void {
    this.buf = this.buf.subarray(n);
  }

  /**
   * Reads one message: a SystemEvent (version 0xFE) with its payload, or a reply or notification reassembled from
   * its fragments.
   */
  async next(deadline: number, fragment: FragmentFn): Promise<[number, Uint8Array]> {
    await this.fill(4, deadline);
    if (this.buf[0] !== P.ProtocolID) {
      throw connectionError(`expected an S7CommPlus header (0x72), got 0x${hex2(this.buf[0]!)}`);
    }
    const version = this.buf[1]!;
    if (version === P.VersionSystemEvent) return [P.VersionSystemEvent, await this.systemEvent(deadline)];
    const pieces: Uint8Array[] = [];
    let total = 0;
    let fragments = 0;
    let events = 0;
    for (;;) {
      await this.fill(4, deadline);
      if (this.buf[0] !== P.ProtocolID) {
        throw connectionError(`expected an S7CommPlus fragment header (0x72), got 0x${hex2(this.buf[0]!)}`);
      }
      if (this.buf[1] === P.VersionSystemEvent) {
        // PLCs interleave SystemEvents between the fragments of a large reply.
        checkSystemEvent(await this.systemEvent(deadline));
        if (++events > maxSystemEventsPerReply) throw protocolError("too many SystemEvents during reply reassembly");
        continue;
      }
      if (this.buf[1] !== version)
        throw protocolError(`reply changed fragment version from ${version} to ${this.buf[1]}`);
      const length = readU16(this.buf, 2);
      if (length === 0) {
        this.drop(4); // a standalone trailer
        break;
      }
      await this.fill(4 + length, deadline);
      const piece = fragment(version, this.buf.slice(4, 4 + length));
      this.drop(4 + length);
      pieces.push(piece);
      total += piece.length;
      if (++fragments > maxReassembledFragments || total > maxReassembledBytes) {
        throw connectionError(
          `reassembled reply exceeds ${maxReassembledFragments} fragments or ${maxReassembledBytes} bytes`,
        );
      }
      await this.fill(4, deadline);
      if (isTrailer(this.buf, version)) {
        this.drop(4);
        break;
      }
    }
    return [version, concat(...pieces)];
  }

  /** Reads a SystemEvent PDU at the head of the buffer, and its trailer when the bytes received hold one. */
  private async systemEvent(deadline: number): Promise<Uint8Array> {
    const length = readU16(this.buf, 2);
    await this.fill(4 + length, deadline);
    const event = this.buf.slice(4, 4 + length);
    this.drop(4 + length);
    if (isTrailer(this.buf, P.VersionSystemEvent)) this.drop(4);
    return event;
  }
}

const hex2 = (v: number): string => v.toString(16).toUpperCase().padStart(2, "0");

const systemEventReturnValueID = 40305;

const systemEventSizes = new Map<number, number>([
  [P.TypeBool, 1],
  [P.TypeUSInt, 1],
  [P.TypeUInt, 2],
  [P.TypeUDInt, 4],
  [P.TypeULInt, 8],
  [P.TypeSInt, 1],
  [P.TypeInt, 2],
  [P.TypeDInt, 4],
  [P.TypeLInt, 8],
  [P.TypeByte, 1],
  [P.TypeWord, 2],
  [P.TypeDWord, 4],
  [P.TypeLWord, 8],
  [P.TypeReal, 4],
  [P.TypeLReal, 8],
  [P.TypeTimestamp, 8],
  [P.TypeTimespan, 8],
  [P.TypeRID, 4],
  [P.TypeAID, 4],
]);

/**
 * The return value of a SystemEvent, if it carries one, as s7commplus _system_event_return_value reads it.
 */
export function systemEventReturnValue(payload: Uint8Array): bigint | undefined {
  if (payload.length < 16) throw protocolError(`malformed SystemEvent ${hexOf(payload)}`);
  if (payload.length === 16 || payload.length < 20 || readU32(payload, 16) !== P.TypeStruct) {
    return undefined; // informational, such as LOGOUT
  }
  if (payload.length < 24) throw protocolError(`malformed SystemEvent struct ${hexOf(payload)}`);
  let offset = 24;
  while (offset + 4 <= payload.length) {
    const member = readU32(payload, offset);
    offset += 4;
    if (member === 0) break;
    if (offset + 4 > payload.length) throw protocolError(`malformed SystemEvent member ${hexOf(payload)}`);
    const flags = payload[offset + 1]!;
    const datatype = payload[offset + 3]!;
    offset += 4;
    if (flags !== 0) throw protocolError(`unsupported SystemEvent member flags 0x${hex2(flags)}`);
    const size = systemEventSizes.get(datatype);
    if (size === undefined || offset + size > payload.length) {
      throw protocolError(`unsupported or truncated SystemEvent datatype 0x${hex2(datatype)}`);
    }
    if (member === systemEventReturnValueID) {
      if (datatype !== P.TypeLInt) throw protocolError("malformed SystemEvent return value");
      return BigInt.asIntN(64, readU64(payload, offset));
    }
    offset += size;
  }
  throw protocolError("SystemEvent struct has no return value");
}

/** Throws for a fatal or malformed SystemEvent. */
export function checkSystemEvent(payload: Uint8Array): void {
  const rv = systemEventReturnValue(payload);
  if (rv !== undefined && rv < 0n) throw protocolError(`fatal SystemEvent, return value ${rv}`);
}

/**
 * The application data of a fragment without a session key: after the integrity envelope of a V3 frame, which
 * nothing verifies.
 */
export function plainFragment(version: number, data: Uint8Array): Uint8Array {
  if (version === P.VersionV3 && data.length > 0) {
    const n = data[0]!;
    if (data.length <= 1 + n) throw protocolError("truncated S7CommPlus V3 integrity envelope");
    return data.subarray(1 + n);
  }
  return data;
}

// What a reply wait does with a message (s7commplus SessionCore._sort_incoming).
export const incomingReply = 0;
export const incomingNotification = 1;
export const incomingStale = 2;
export const incomingUnexpected = 3;

/**
 * Sorts a message that arrives while waiting for the reply with sequence number expected: a notification is
 * queued, a response to one of the 32767 requests before it is stale, any other response (or a message shorter
 * than a response header) is the reply, and any other opcode is unexpected.
 */
export function classifyIncoming(message: Uint8Array, expected: number): number {
  if (message.length < 10) return incomingReply;
  switch (message[0]) {
    case P.OpcodeNotification:
      return incomingNotification;
    case P.OpcodeResponse:
    case P.OpcodeResponse2: {
      const seq = readU16(message, 7);
      const d = (expected - seq) & 0xffff;
      return d !== 0 && d < 0x8000 ? incomingStale : incomingReply;
    }
  }
  return incomingUnexpected;
}
