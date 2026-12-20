// The elliptic curve behind HarpoS7's SeedTransform (s7commplus v1_session_key/real_plc/curve.py):
// y^2 = x^3 - x + B over GF(2^160 - 47), walked with an x-only Montgomery ladder. SeedTransform is an ECDH: the
// ephemeral x(k*G) goes into the blob and the shared x(k*public key) masks the pre-seed.

const curveP = 0xffffffffffffffffffffffffffffffffffffffd1n;
const curveB = 0xfdec56a0f1a148a7ca6f04463a24f5f56c3f3a4fn;
export const generatorX = 0x7d2ed8e2846e58d74a7a613285471707a39d0c8en;
const scalarMask = 0xf8e62e8673b79ca477a1d36333b1c0de6c706448n;

interface Projective {
  x: bigint;
  z: bigint;
}

const mod = (v: bigint): bigint => ((v % curveP) + curveP) % curveP;

/** Doubling with A = -1. */
function double(p: Projective): Projective {
  const xx = mod(p.x * p.x);
  const zz = mod(p.z * p.z);
  let t = xx + zz;
  t = t * t - 8n * curveB * p.x * p.z * zz;
  const u = 4n * p.z * (p.x * xx - p.x * zz + curveB * p.z * zz);
  return { x: mod(t), z: mod(u) };
}

/** x(P1 + P2) from x(P1), x(P2) and the affine x(P1 - P2). */
function add(p1: Projective, p2: Projective, difference: bigint): Projective {
  const cross = p1.x * p2.z - p2.x * p1.z;
  const cross2 = cross * cross;
  const s = p1.x * p2.z + p2.x * p1.z;
  const t = p1.x * p2.x - p1.z * p2.z;
  const zz = p1.z * p2.z;
  const x = 2n * s * t + 4n * curveB * zz * zz - difference * cross2;
  return { x: mod(x), z: mod(cross2) };
}

function modInverse(a: bigint, m: bigint): bigint {
  let [oldR, r] = [mod(a), m];
  let [oldS, s] = [1n, 0n];
  while (r !== 0n) {
    const q = oldR / r;
    [oldR, r] = [r, oldR - q * r];
    [oldS, s] = [s, oldS - q * s];
  }
  return ((oldS % m) + m) % m;
}

/** The affine x(scalar * Q) for the point Q with x-coordinate x, or 0 for the point at infinity. */
export function xMultiply(scalar: bigint, x: bigint): bigint {
  const xm = mod(x);
  let low: Projective = { x: 1n, z: 0n };
  let high: Projective = { x: xm, z: 1n };
  for (let bit = scalar.toString(2).length - 1; bit >= 0 && scalar > 0n; bit--) {
    const total = add(low, high, xm);
    if (((scalar >> BigInt(bit)) & 1n) === 1n) {
      low = total;
      high = double(high);
    } else {
      high = total;
      low = double(low);
    }
  }
  if (low.z === 0n) return 0n;
  return mod(low.x * modInverse(low.z, curveP));
}

/** The scalar the ladder walks for 20 random bytes. */
export const ladderScalar = (prng: Uint8Array): bigint => leInt(prng.subarray(0, 20)) ^ scalarMask;

export function leInt(b: Uint8Array): bigint {
  let v = 0n;
  for (let i = b.length - 1; i >= 0; i--) v = (v << 8n) | BigInt(b[i]!);
  return v;
}

export function leBytes20(v: bigint): Uint8Array {
  const out = new Uint8Array(20);
  for (let i = 0; i < 20 && v > 0n; i++) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}
