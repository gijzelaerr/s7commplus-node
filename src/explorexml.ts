import { readdirSync, readFileSync } from "node:fs";
import { basename, join } from "node:path";
import { readU16, readU32, strictText } from "./bytes.js";
import { adler32, inflateRaw } from "./inflate.js";

/** A zlib preset dictionary and the kind of document it compresses, e.g. "LineComm" or "DebugInfo IntfDesc". */
export interface ZlibDictionary {
  kind: string;
  version: number;
  data: Uint8Array;
}

/**
 * Maps the Adler-32 of a zlib preset dictionary to the dictionary.
 *
 * S7-1200/1500 controllers compress XML metadata (interfaces, comments, ...) against Siemens preset dictionaries.
 * This package ships none: the known ones come from thomas-v2/S7CommPlusDriver under the LGPL-3.0. Load them with
 * loadZlibDictionaries, e.g. from the zlib_dicts directory of the s7commplus Python package.
 */
export type ZlibDictionaries = Map<number, ZlibDictionary>;

const hex8 = (v: number): string => v.toString(16).padStart(8, "0");

/** Parses an unsigned hexadecimal 32-bit number as Go's strconv.ParseUint(s, 16, 32) does. */
function parseHex32(s: string): number | undefined {
  if (!/^[0-9a-fA-F]+$/.test(s)) return undefined;
  const v = BigInt("0x" + s);
  return v > 0xffffffffn ? undefined : Number(v);
}

/**
 * Reads every *.xml file of dir as a preset dictionary, without the file's trailing newlines. Files are named as in
 * s7commplus, {adler32}_{kind}_{version}.xml (an underscore in the kind stands for a space); the Adler-32 must match
 * the name. A file named otherwise is keyed by its checksum and has no kind.
 */
export function loadZlibDictionaries(dir: string): ZlibDictionaries {
  const out: ZlibDictionaries = new Map();
  const names = readdirSync(dir)
    .filter((n) => n.endsWith(".xml"))
    .sort();
  for (const name of names) {
    let data = new Uint8Array(readFileSync(join(dir, name)));
    let end = data.length;
    while (end > 0 && data[end - 1] === 0x0a) end--;
    data = data.slice(0, end);
    const sum = adler32(data);
    const base = basename(name);
    const d: ZlibDictionary = { kind: "", version: 0, data };
    const stem = base.slice(0, -4);
    const cut = stem.indexOf("_");
    if (cut >= 0) {
      const named = parseHex32(stem.slice(0, cut));
      const rest = stem.slice(cut + 1);
      if (named !== undefined) {
        if (named !== sum)
          throw new Error(`zlib dictionary ${base}: Adler-32 is ${hex8(sum)}, not ${stem.slice(0, cut)}`);
        const i = rest.lastIndexOf("_");
        if (i >= 0) {
          const v = parseHex32(rest.slice(i + 1));
          if (v !== undefined) {
            d.kind = rest.slice(0, i).replaceAll("_", " ");
            d.version = v;
          }
        }
      }
    }
    if (out.has(sum)) throw new Error(`zlib dictionary ${base} repeats Adler-32 ${hex8(sum)}`);
    out.set(sum, d);
  }
  return out;
}

/** Thrown for a zlib stream compressed against a preset dictionary that is not loaded. */
export class UnknownDictionaryError extends Error {}

/** A preset-dictionary stream whose input ends before its final block. */
export class TruncatedStreamError extends Error {}

/** Inflates a zlib stream without a preset dictionary, checking its header and Adler-32 (Go compress/zlib). */
function inflateZlib(data: Uint8Array): Uint8Array {
  if (data.length < 2) throw new Error("zlib: unexpected EOF");
  const cmf = data[0]!;
  const flg = data[1]!;
  if ((cmf & 0x0f) !== 8 || cmf >> 4 > 7 || ((cmf << 8) | flg) % 31 !== 0) throw new Error("zlib: invalid header");
  if (flg & 0x20) throw new Error("zlib: invalid dictionary");
  const { out, truncated, consumed } = inflateRaw(data.subarray(2), new Uint8Array(0));
  if (truncated) throw new Error("zlib: unexpected EOF");
  const at = 2 + consumed;
  if (at + 4 > data.length) throw new Error("zlib: unexpected EOF");
  if (readU32(data, at) !== adler32(out)) throw new Error("zlib: invalid checksum");
  return out;
}

/**
 * Decompresses the zlib stream at the start of data, supplying the preset dictionary when the stream names one
 * (s7commplus decompress_blob). The text must be UTF-8.
 */
export function decompressBlob(data: Uint8Array, dicts: ZlibDictionaries): string {
  let out: Uint8Array;
  if (data.length >= 6 && data[0] === 0x78 && (data[1]! & 0x20) !== 0) {
    const id = readU32(data, 2);
    const dict = dicts.get(id);
    if (!dict) throw new UnknownDictionaryError(`unknown zlib preset dictionary: adler32=0x${hex8(id)}`);
    // The trailing Adler-32 is not checked, as zlib's decompressobj does not; a stream cut short is refused
    // rather than read in part (s7commplus-lean ExploreXml.attempt).
    const r = inflateRaw(data.subarray(6), dict.data);
    if (r.truncated) throw new TruncatedStreamError("zlib stream is cut short");
    out = r.out;
  } else {
    out = inflateZlib(data);
  }
  const text = strictText(out);
  if (text === undefined) throw new Error("decompressed blob is not UTF-8");
  return text;
}

/**
 * The preset dictionaries s7commplus knows, by Adler-32: the kind and version in the names of its zlib_dicts files
 * (from thomas-v2/S7CommPlusDriver).
 */
export const presetIdentities: ReadonlyMap<number, { kind: string; version: number }> = new Map([
  [0x1398a37f, { kind: "CompilerSettings", version: 0x90000001 }],
  [0x1bac39f0, { kind: "DebugInfo", version: 0x90000001 }],
  [0x3c55436a, { kind: "LineComm", version: 0x98000001 }],
  [0x4b8416f0, { kind: "IntfDesc", version: 0x90000001 }],
  [0x5814b03b, { kind: "IdentES", version: 0x98000001 }],
  [0x66052b13, { kind: "DebugInfo IntfDesc", version: 0x98000001 }],
  [0x79b2bda3, { kind: "LineComm", version: 0x90000001 }],
  [0x81d8db20, { kind: "IdentES", version: 0x90000002 }],
  [0x845fc605, { kind: "NWT", version: 0x98000001 }],
  [0x9b6a3a92, { kind: "ExtRefData", version: 0x90000001 }],
  [0xab6fa31e, { kind: "NWC", version: 0x90000001 }],
  [0xb0155ff8, { kind: "IntRefData", version: 0x98000001 }],
  [0xc5d26ac3, { kind: "NWC", version: 0x98000001 }],
  [0xce9b821b, { kind: "IntfDescTag", version: 0x90000001 }],
  [0xda4a88f4, { kind: "IntRefData", version: 0x90000001 }],
  [0xdf91b6bb, { kind: "IdentES", version: 0x90000001 }],
  [0xe2729ea1, { kind: "TagLineComm", version: 0x90000001 }],
  [0xefaeae49, { kind: "BodyDesc", version: 0x90000001 }],
  [0xfd69ac74, { kind: "NWT", version: 0x90000001 }],
]);

/** The dictionary Adler-32 of the preset-dictionary zlib header at pos: CMF 0x78, the FDICT flag and a valid FCHECK. */
export function presetHeader(data: Uint8Array, pos: number): number | undefined {
  if (pos + 6 > data.length || data[pos] !== 0x78 || (data[pos + 1]! & 0x20) === 0 || readU16(data, pos) % 31 !== 0) {
    return undefined;
  }
  return readU32(data, pos + 2);
}

/** A decompressed preset-dictionary zlib stream. */
export interface PresetStream {
  kind: string;
  version: number;
  text: string;
}

/**
 * Decompresses every preset-dictionary zlib stream in data that names a dictionary of dicts, in order (s7commplus
 * iter_preset_streams). A header that does not decode, often one inside compressed data, and an empty document are
 * skipped.
 */
export function presetStreams(data: Uint8Array, dicts: ZlibDictionaries): PresetStream[] {
  const out: PresetStream[] = [];
  for (let pos = 0; pos + 6 <= data.length; pos++) {
    const id = presetHeader(data, pos);
    if (id === undefined) continue;
    const d = dicts.get(id);
    if (!d) continue;
    let text: string;
    try {
      text = decompressBlob(data.subarray(pos), dicts);
    } catch {
      continue;
    }
    if (text === "") continue;
    out.push({ kind: d.kind, version: d.version, text });
  }
  return out;
}

function indexOf2(data: Uint8Array, a: number, b: number): number {
  for (let i = 0; i + 1 < data.length; i++) if (data[i] === a && data[i + 1] === b) return i;
  return -1;
}

/**
 * Decompresses the first zlib stream found in an EXPLORE reply: a preset-dictionary stream (78 7D) first, then the
 * standard headers 78 01, 78 5E, 78 9C and 78 DA, as s7commplus find_and_decompress does. Undefined when none decodes
 * or a preset-dictionary stream is cut short.
 */
export function findAndDecompress(data: Uint8Array, dicts: ZlibDictionaries): string | undefined {
  try {
    return findAndDecompressStrict(data, dicts);
  } catch {
    return undefined;
  }
}

/**
 * findAndDecompress that throws TruncatedStreamError for a preset-dictionary stream cut short instead of trying the
 * next magic (s7commplus-lean ExploreXml.findAndDecompress).
 */
export function findAndDecompressStrict(data: Uint8Array, dicts: ZlibDictionaries): string | undefined {
  for (const second of [0x7d, 0x01, 0x5e, 0x9c, 0xda]) {
    const pos = indexOf2(data, 0x78, second);
    if (pos < 0) continue;
    try {
      return decompressBlob(data.subarray(pos), dicts);
    } catch (e) {
      if (e instanceof TruncatedStreamError) throw e;
    }
  }
  return undefined;
}
