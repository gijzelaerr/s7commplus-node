// A raw DEFLATE (RFC 1951) decoder in the style of Mark Adler's puff.c, with zlib's acceptance rules where they
// differ, ported from s7commplus-lean's Inflate module. s7commplus reads preset-dictionary streams with
// zlib.decompressobj(wbits=-15, zdict=...), and other decoders refuse some streams zlib reads (an empty
// code-length code, which zlib reads as zero lengths, one bit each), so this decoder decides those:
//
//   - a Huffman code may be incomplete only when it is a single code of length 1, or empty; an over-subscribed
//     code is refused;
//   - a symbol of an incomplete code that has no code is refused after the bits zlib reads for it; an empty
//     code-length code reads every symbol as a zero length;
//   - the literal/length code must give symbol 256 a length; more than 286 literal/length or 30 distance codes
//     are refused; symbols 286, 287, 30 and 31 are refused;
//   - a distance may reach into the dictionary but not before it.

export class InflateError extends Error {}

class Truncated extends Error {}

class BitReader {
  pos = 0;

  constructor(readonly data: Uint8Array) {}

  bit(): number {
    const at = this.pos >>> 3;
    if (at >= this.data.length) throw new Truncated();
    const v = (this.data[at]! >> (this.pos & 7)) & 1;
    this.pos++;
    return v;
  }

  read(n: number): number {
    let v = 0;
    for (let i = 0; i < n; i++) v |= this.bit() << i;
    return v;
  }
}

/** A growable byte buffer for the decoded output. */
class History {
  buf: Uint8Array;
  length = 0;

  constructor(initial: Uint8Array) {
    this.buf = new Uint8Array(Math.max(1024, initial.length * 2));
    this.buf.set(initial);
    this.length = initial.length;
  }

  private grow(n: number): void {
    if (this.length + n <= this.buf.length) return;
    let size = this.buf.length * 2;
    while (size < this.length + n) size *= 2;
    const next = new Uint8Array(size);
    next.set(this.buf.subarray(0, this.length));
    this.buf = next;
  }

  push(b: number): void {
    this.grow(1);
    this.buf[this.length++] = b;
  }

  append(b: Uint8Array): void {
    this.grow(b.length);
    this.buf.set(b, this.length);
    this.length += b.length;
  }

  copy(distance: number, length: number): void {
    this.grow(length);
    for (let k = 0; k < length; k++) {
      this.buf[this.length] = this.buf[this.length - distance]!;
      this.length++;
    }
  }
}

class Huffman {
  counts: number[] = new Array(16).fill(0);
  /** longer[l]: the number of codes longer than l. */
  longer: number[] = new Array(17).fill(0);
  symbols: number[] = [];

  decode(b: BitReader): number {
    let code = 0;
    let first = 0;
    let index = 0;
    for (let l = 1; l < 16; l++) {
      code |= b.bit();
      const count = this.counts[l]!;
      if (code < first + count) return this.symbols[index + code - first]!;
      if (this.longer[l] === 0) break;
      index += count;
      first = (first + count) << 1;
      code <<= 1;
    }
    throw new InflateError("inflate: invalid code");
  }
}

/** The canonical code of the given lengths, or undefined when over-subscribed or wrongly incomplete. */
function buildHuffman(lengths: number[], codeLengths: boolean): Huffman | undefined {
  const h = new Huffman();
  for (const l of lengths) if (l < 16) h.counts[l]!++;
  let maxLen = 0;
  for (let l = 1; l < 16; l++) if (h.counts[l]! > 0) maxLen = l;
  let left = 1;
  for (let l = 1; l < 16; l++) {
    left = 2 * left - h.counts[l]!;
    if (left < 0) return undefined;
  }
  if (maxLen > 0 && left > 0 && (codeLengths || maxLen !== 1)) return undefined;
  for (let l = 1; l < 16; l++) lengths.forEach((sl, s) => sl === l && h.symbols.push(s));
  h.counts[0] = 0;
  for (let l = 15; l >= 1; l--) h.longer[l] = h.longer[l + 1]! + (l + 1 < 16 ? h.counts[l + 1]! : 0);
  return h;
}

const lengthBase = [
  3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258,
];
const lengthExtra = [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0];
const distBase = [
  1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145,
  8193, 12289, 16385, 24577,
];
const distExtra = [0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13];
const codeLengthOrder = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];

const fixed = (() => {
  const lengths = Array.from({ length: 288 }, (_, i) => (i < 144 ? 8 : i < 256 ? 9 : i < 280 ? 7 : 8));
  return { lit: buildHuffman(lengths, false)!, dist: buildHuffman(new Array(32).fill(5), false)! };
})();

/** Decodes the symbols of one Huffman block until the end of the block. */
function inflateCodes(lit: Huffman, dist: Huffman, b: BitReader, history: History, limit: number): void {
  for (;;) {
    const sym = lit.decode(b);
    if (history.length >= limit && sym !== 256) throw new InflateError("inflate: the output is too large");
    if (sym < 256) {
      history.push(sym);
      continue;
    }
    if (sym === 256) return;
    const i = sym - 257;
    if (i >= 29) throw new InflateError("inflate: invalid literal/length code");
    const length = lengthBase[i]! + b.read(lengthExtra[i]!);
    const dsym = dist.decode(b);
    if (dsym >= 30) throw new InflateError("inflate: invalid distance code");
    const distance = distBase[dsym]! + b.read(distExtra[dsym]!);
    if (distance > history.length) throw new InflateError("inflate: invalid distance too far back");
    history.copy(distance, length);
  }
}

/** Reads count code lengths with the code-length code (undefined: the empty code, a zero length per bit). */
function readCodeLengths(clen: Huffman | undefined, count: number, b: BitReader): number[] {
  const lengths: number[] = [];
  while (lengths.length < count) {
    let sym = 0;
    if (clen) sym = clen.decode(b);
    else b.bit();
    if (sym < 16) {
      lengths.push(sym);
      continue;
    }
    let value = 0;
    let repeatBits = 7;
    let repeatBase = 11;
    if (sym === 16) {
      if (lengths.length === 0) throw new InflateError("inflate: invalid bit length repeat");
      value = lengths[lengths.length - 1]!;
      repeatBits = 2;
      repeatBase = 3;
    } else if (sym === 17) {
      repeatBits = 3;
      repeatBase = 3;
    }
    const n = repeatBase + b.read(repeatBits);
    if (lengths.length + n > count) throw new InflateError("inflate: invalid bit length repeat");
    for (let k = 0; k < n; k++) lengths.push(value);
  }
  return lengths;
}

function dynamicCodes(b: BitReader): { lit: Huffman; dist: Huffman } {
  const nlen = b.read(5) + 257;
  const ndist = b.read(5) + 1;
  const ncode = b.read(4) + 4;
  if (nlen > 286 || ndist > 30) throw new InflateError("inflate: too many length or distance symbols");
  const clens = new Array(19).fill(0);
  let empty = true;
  for (let i = 0; i < ncode; i++) {
    const l = b.read(3);
    clens[codeLengthOrder[i]!] = l;
    if (l !== 0) empty = false;
  }
  let clen: Huffman | undefined;
  if (!empty) {
    clen = buildHuffman(clens, true);
    if (!clen) throw new InflateError("inflate: invalid code lengths set");
  }
  const lengths = readCodeLengths(clen, nlen + ndist, b);
  if (lengths[256] === 0) throw new InflateError("inflate: invalid code -- missing end-of-block");
  const lit = buildHuffman(lengths.slice(0, nlen), false);
  if (!lit) throw new InflateError("inflate: invalid literal/lengths set");
  const dist = buildHuffman(lengths.slice(nlen), false);
  if (!dist) throw new InflateError("inflate: invalid distances set");
  return { lit, dist };
}

function storedBlock(b: BitReader, history: History): void {
  const at = (b.pos + 7) >>> 3;
  if (at + 4 > b.data.length) throw new Truncated();
  const n = b.data[at]! | (b.data[at + 1]! << 8);
  const complement = b.data[at + 2]! | (b.data[at + 3]! << 8);
  if (n + complement !== 0xffff) throw new InflateError("inflate: invalid stored block lengths");
  if (at + 4 + n > b.data.length) throw new Truncated();
  b.pos = 8 * (at + 4 + n);
  history.append(b.data.subarray(at + 4, at + 4 + n));
}

/**
 * Inflates a raw DEFLATE stream with a preset dictionary. truncated reports that the input ended before the final
 * block did, which zlib's decompressobj answers with the output so far and no error. Throws InflateError for a
 * stream it refuses. consumed is the number of input bytes the stream took.
 */
export function inflateRaw(
  stream: Uint8Array,
  dict: Uint8Array,
  limit = Infinity,
): { out: Uint8Array; truncated: boolean; consumed: number } {
  const b = new BitReader(stream);
  const history = new History(dict);
  limit += dict.length;
  let complete = dict.length;
  try {
    for (;;) {
      complete = history.length;
      const last = b.bit();
      const kind = b.read(2);
      switch (kind) {
        case 0:
          storedBlock(b, history);
          break;
        case 1:
          inflateCodes(fixed.lit, fixed.dist, b, history, limit);
          break;
        case 2: {
          const { lit, dist } = dynamicCodes(b);
          inflateCodes(lit, dist, b, history, limit);
          break;
        }
        default:
          throw new InflateError("inflate: invalid block type");
      }
      if (last === 1) {
        return { out: history.buf.slice(dict.length, history.length), truncated: false, consumed: (b.pos + 7) >>> 3 };
      }
    }
  } catch (e) {
    if (e instanceof Truncated) {
      return { out: history.buf.slice(dict.length, complete), truncated: true, consumed: stream.length };
    }
    throw e;
  }
}

/** The Adler-32 checksum of data. */
export function adler32(data: Uint8Array): number {
  let a = 1;
  let b = 0;
  for (let i = 0; i < data.length;) {
    const end = Math.min(i + 3800, data.length);
    for (; i < end; i++) {
      a += data[i]!;
      b += a;
    }
    a %= 65521;
    b %= 65521;
  }
  return ((b << 16) | a) >>> 0;
}
