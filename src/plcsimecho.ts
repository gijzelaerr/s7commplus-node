import { pushAll } from "./bytes.js";
import * as P from "./protocol.js";
import { decodeUint32 } from "./vlq.js";

/**
 * What PLCSIM's echoed ServerSessionVersion holds in place of the PLC's value for the struct elements 315 to 318
 * (s7commplus _patch_plcsim_server_session_version); undefined for other keys.
 */
function plcsimEchoRewrite(key: number): number[] | undefined {
  switch (key) {
    case 315:
    case 316:
      return [0x84, 0x00];
    case 317:
    case 318:
      return [0x84, 0x81, 0x82, 0x40];
    default:
      return undefined;
  }
}

/** One element of a ServerSessionVersion struct: its key and the span of its value after flags and datatype. */
export interface StructElement {
  key: number;
  start: number;
  stop: number;
}

/** The elements of a ServerSessionVersion struct value, up to the first one it cannot read. */
export function structElements(raw: Uint8Array): StructElement[] {
  if (raw.length < 2 || raw[1] !== P.TypeStruct) return [];
  const out: StructElement[] = [];
  let offset = 6;
  while (offset < raw.length) {
    let key: number;
    let n: number;
    try {
      [key, n] = decodeUint32(raw, offset);
    } catch {
      break;
    }
    if (key === 0) break;
    const pos = offset + n;
    if (pos + 2 > raw.length) break;
    const flags = raw[pos]!;
    const datatype = raw[pos + 1]!;
    const start = pos + 2;
    if (flags & 0x10) break;
    let value: number;
    let m: number;
    try {
      [value, m] = decodeUint32(raw, start);
    } catch {
      break;
    }
    if (datatype === P.TypeUDInt) {
      offset = start + m;
    } else if (datatype === P.TypeWString || datatype === P.TypeBlob || datatype === P.TypeS7String) {
      offset = start + m + value;
      if (offset > raw.length) return out;
    } else {
      return out;
    }
    out.push({ key, start, stop: offset });
  }
  return out;
}

/** The ServerSessionVersion echo PLCSIM expects in SessionSetup: elements 315 to 318 rewritten. */
export function patchPlcsimServerSessionVersion(raw: Uint8Array): Uint8Array {
  const out: number[] = [];
  let cursor = 0;
  for (const e of structElements(raw)) {
    const replacement = plcsimEchoRewrite(e.key);
    if (replacement) {
      pushAll(out, raw.subarray(cursor, e.start));
      pushAll(out, replacement);
      cursor = e.stop;
    }
  }
  pushAll(out, raw.subarray(cursor));
  return Uint8Array.from(out);
}
