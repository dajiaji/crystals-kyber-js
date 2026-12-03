/**
 * This implementation is based on https://github.com/antontutoveanu/crystals-kyber-javascript,
 * which was developed under the MIT licence below:
 * https://github.com/antontutoveanu/crystals-kyber-javascript/blob/main/LICENSE
 */
import { N, NTT_ZETAS, NTT_ZETAS_INV, Q, Q_INV } from "./consts.ts";
import { byte, byteopsLoad24, byteopsLoad32, int16, uint16 } from "./utils.ts";

// The arithmetic and the encodings of polynomials (FIPS 203, Section 4).
// They are functions rather than methods, so that a bundler drops the ones
// which an application does not use.

/** A polynomial of 256 coefficients. */
export type Poly = Int16Array;

export function newPolyVec(n: number): Poly[] {
  const v = new Array<Poly>(n);
  for (let i = 0; i < n; i++) {
    v[i] = new Int16Array(N);
  }
  return v;
}

export function zeroPolyVec(v: Poly[]): void {
  for (let i = 0; i < v.length; i++) {
    v[i].fill(0);
  }
}

/** ByteEncode_12 of a polynomial, into `out` at `outOffset`. */
export function polyToBytes(
  out: Uint8Array,
  outOffset: number,
  a: Poly,
): void {
  let t0, t1;
  for (let i = 0; i < N / 2; i++) {
    // inline subtractQ: a - q if a >= q, else a
    t0 = a[2 * i] - Q;
    t0 += (t0 >> 31) & Q;
    t1 = a[2 * i + 1] - Q;
    t1 += (t1 >> 31) & Q;
    out[outOffset + 3 * i + 0] = byte(t0);
    out[outOffset + 3 * i + 1] = byte(t0 >> 8) | byte(t1 << 4);
    out[outOffset + 3 * i + 2] = byte(t1 >> 4);
  }
}

/** ByteDecode_12 of the 384 octets of `a` at `aOffset`, into `out`. */
export function polyFromBytes(
  out: Poly,
  a: Uint8Array,
  aOffset: number,
): void {
  for (let i = 0; i < N / 2; i++) {
    out[2 * i] = int16(
      ((uint16(a[aOffset + 3 * i + 0]) >> 0) |
        (uint16(a[aOffset + 3 * i + 1]) << 8)) & 0xFFF,
    );
    out[2 * i + 1] = int16(
      ((uint16(a[aOffset + 3 * i + 1]) >> 4) |
        (uint16(a[aOffset + 3 * i + 2]) << 4)) & 0xFFF,
    );
  }
}

/**
 * Rejection sampling of SampleNTT (FIPS 203, Algorithm 7) on `bufl` octets
 * of `buf`: writes at most `len` coefficients to `out` at `outOffset`, and
 * returns how many.
 */
export function rejUniform(
  out: Poly,
  outOffset: number,
  buf: Uint8Array,
  bufl: number,
  len: number,
): number {
  let ctr = 0;
  let val0, val1; // d1, d2 in kyber documentation

  for (let pos = 0; ctr < len && pos + 3 <= bufl;) {
    // compute d1 and d2
    val0 = (uint16((buf[pos]) >> 0) | (uint16(buf[pos + 1]) << 8)) & 0xFFF;
    val1 = (uint16((buf[pos + 1]) >> 4) | (uint16(buf[pos + 2]) << 4)) & 0xFFF;

    // increment input buffer index by 3
    pos = pos + 3;

    // if d1 is less than 3329
    if (val0 < Q) {
      out[outOffset + ctr] = val0;
      ctr = ctr + 1;
    }
    if (ctr < len && val1 < Q) {
      out[outOffset + ctr] = val1;
      ctr = ctr + 1;
    }
  }
  return ctr;
}

/** SamplePolyCBD_2 (FIPS 203, Algorithm 8) of 128 octets. */
export function cbd2(out: Poly, buf: Uint8Array): void {
  let t, d;
  let a, b;
  for (let i = 0; i < N / 8; i++) {
    t = byteopsLoad32(buf, 4 * i);
    d = t & 0x55555555;
    d = d + ((t >> 1) & 0x55555555);
    for (let j = 0; j < 8; j++) {
      a = int16((d >> (4 * j + 0)) & 0x3);
      b = int16((d >> (4 * j + 2)) & 0x3);
      out[8 * i + j] = a - b;
    }
  }
}

/** SamplePolyCBD_3 (FIPS 203, Algorithm 8) of 192 octets. */
export function cbd3(out: Poly, buf: Uint8Array): void {
  let t, d;
  let a, b;
  for (let i = 0; i < N / 4; i++) {
    t = byteopsLoad24(buf, 3 * i);
    d = t & 0x00249249;
    d = d + ((t >> 1) & 0x00249249);
    d = d + ((t >> 2) & 0x00249249);
    for (let j = 0; j < 4; j++) {
      a = int16((d >> (6 * j + 0)) & 0x7);
      b = int16((d >> (6 * j + 3)) & 0x7);
      out[4 * i + j] = a - b;
    }
  }
}

/**
 * An in-place number-theoretic transform (NTT) in `Rq`. The input is in
 * standard order, the output is in bit-reversed order.
 */
export function ntt(r: Poly): Poly {
  // 128, 64, 32, 16, 8, 4, 2
  for (let j = 0, k = 1, l = 128; l >= 2; l >>= 1) {
    // 0,
    for (let start = 0; start < 256; start = j + l) {
      const zeta = NTT_ZETAS[k];
      k = k + 1;
      // for each element in the subsections (128, 64, 32, 16, 8, 4, 2) starting at an offset
      for (j = start; j < start + l; j++) {
        // compute the modular multiplication of the zeta and each element in the subsection
        const t = nttFqMul(zeta, r[j + l]); // t is mod q
        // overwrite each element in the subsection as the opposite subsection element minus t
        r[j + l] = r[j] - t;
        // add t back again to the opposite subsection
        r[j] = r[j] + t;
      }
    }
  }
  return r;
}

// Multiplication followed by Montgomery reduction: a 16-bit integer congruent
// to `a*b*R^{-1} mod Q`.
function nttFqMul(a: number, b: number): number {
  const ab = a * b;
  const u = (Math.imul(ab, Q_INV) << 16) >> 16;
  return (ab - u * Q) >> 16;
}

/** Applies Barrett reduction to all coefficients of a polynomial. */
export function reduce(r: Poly): Poly {
  for (let i = 0; i < N; i++) {
    r[i] = barrett(r[i]);
  }
  return r;
}

// Barrett reduction: given an integer `a` with |a| <= 2**16, returns an
// integer congruent to `a mod Q` in {0,...,Q}. The result is not fully
// reduced, so callers that need a canonical value must still subtract Q.
const BARRETT_V = 20159; // ceil(2**26 / Q)
function barrett(a: number): number {
  // |a * BARRETT_V| < 2**31, so imul is exact and the shift is a floor.
  return a - Math.imul(Math.imul(a, BARRETT_V) >> 26, Q);
}

/**
 * The in-place conversion of all coefficients of a polynomial from the
 * normal domain to the Montgomery domain.
 */
export function polyToMont(r: Poly): Poly {
  // let f = int16(((uint64(1) << 32)) % uint64(Q));
  const f = 1353; // if Q changes then this needs to be updated
  for (let i = 0; i < N; i++) {
    const a = r[i] * f;
    const u = (Math.imul(a, Q_INV) << 16) >> 16;
    r[i] = (a - u * Q) >> 16;
  }
  return r;
}

/**
 * The inner product of the vectors `a` and `b` in the NTT domain, multiplied
 * by `2^-16`, into `r`. `a` and `b` are left as they are, so that a key
 * serves any number of operations, and only the first `a.length` polynomials
 * of `b` are read.
 */
export function multiply(r: Poly, a: Poly[], b: Poly[]): Poly {
  r.fill(0);
  for (let i = 0; i < a.length; i++) {
    baseMulAdd(r, a[i], b[i]);
  }
  return reduce(r);
}

// Adds the product of two polynomials in the NTT domain (MultiplyNTTs,
// FIPS 203, Algorithm 11) to `r`. A product is within 2Q in absolute value,
// so the sum of four of them fits in 16 bits.
function baseMulAdd(r: Poly, a: Poly, b: Poly): void {
  for (let i = 0; i < N / 4; i++) {
    const idx = 4 * i;
    const a0 = a[idx], a1 = a[idx + 1], a2 = a[idx + 2], a3 = a[idx + 3];
    const b0 = b[idx], b1 = b[idx + 1], b2 = b[idx + 2], b3 = b[idx + 3];
    const zeta = NTT_ZETAS[64 + i];
    r[idx] += nttFqMul(nttFqMul(a1, b1), zeta) + nttFqMul(a0, b0);
    r[idx + 1] += nttFqMul(a0, b1) + nttFqMul(a1, b0);
    r[idx + 2] += nttFqMul(nttFqMul(a3, b3), -zeta) + nttFqMul(a2, b2);
    r[idx + 3] += nttFqMul(a2, b3) + nttFqMul(a3, b2);
  }
}

/** Adds `b` to `a`. */
export function add(a: Poly, b: Poly): Poly {
  for (let i = 0; i < N; i++) {
    a[i] += b[i];
  }
  return a;
}

/** Subtracts `b` from `a`. */
export function subtract(a: Poly, b: Poly): Poly {
  for (let i = 0; i < N; i++) {
    a[i] -= b[i];
  }
  return a;
}

/**
 * An in-place inverse number-theoretic transform (NTT) in `Rq` and
 * multiplication by Montgomery factor 2^16. The input is in bit-reversed
 * order, the output is in standard order.
 */
export function nttInverse(r: Poly): Poly {
  let j = 0;
  for (let k = 0, l = 2; l <= 128; l <<= 1) {
    for (let start = 0; start < 256; start = j + l) {
      const zeta = NTT_ZETAS_INV[k];
      k = k + 1;
      for (j = start; j < start + l; j++) {
        const t = r[j];
        r[j] = barrett(t + r[j + l]);
        r[j + l] = t - r[j + l];
        r[j + l] = nttFqMul(zeta, r[j + l]);
      }
    }
  }
  for (j = 0; j < 256; j++) {
    r[j] = nttFqMul(r[j], NTT_ZETAS_INV[127]);
  }
  return r;
}

/** Adds a 32-octet message to a polynomial: Decompress_1 of each bit. */
export function addMsg(r: Poly, msg: Uint8Array): void {
  let mask; // int16
  for (let i = 0; i < N / 8; i++) {
    for (let j = 0; j < 8; j++) {
      mask = -1 * int16((msg[i] >> j) & 1);
      r[8 * i + j] += mask & int16((Q + 1) / 2);
    }
  }
}

/** Converts a polynomial to a 32-octet message: Compress_1 to each bit. */
export function polyToMsg(msg: Uint8Array, a: Poly): void {
  let t, v;
  for (let i = 0; i < N / 8; i++) {
    let m = 0;
    for (let j = 0; j < 8; j++) {
      // inline subtractQ: a - q if a >= q, else a
      v = a[8 * i + j] - Q;
      v += (v >> 31) & Q;
      // Branch-free division by Q: floor(((v << 1) + 1665) * 80635 / 2**28)
      // equals round(2v / Q) for every v in [0, Q-1]. Avoids a divide on
      // secret data (KyberSlash). Max product is 2**29.3, so imul is exact.
      t = (Math.imul((v << 1) + 1665, 80635) >>> 28) & 1;
      m |= t << j;
    }
    msg[i] = m;
  }
}

// Compress_d(x) = round(x * 2**d / Q) mod 2**d, computed as
// (x * M + C) >>> (31 - d) with M = round(2**31 / Q). Everything stays in
// 32-bit integers: no divide and no floating point on secret-derived data.
// The constants are exact for every x in [0, Q], which is what barrett()
// returns; the wrap past 2**32 at the top of that range only drops a multiple
// of 2**d, which the caller's mask removes anyway.
const COMPRESS_M = 645084;
const COMPRESS_C10 = 1048261; // d = 10, shift 21
const COMPRESS_C4 = 67108864; // d = 4, shift 27
// d = 11 needs one more bit of multiplier.
const COMPRESS_M11 = 1290168; // 2 * round(2**31 / Q), shift 21
const COMPRESS_C11 = 1047588;
const COMPRESS_C5 = 33554432; // d = 5, shift 26

/** Compresses and serializes a vector of polynomials, with d = 10. */
export function compressU10(r: Uint8Array, u: Poly[]): void {
  const t = new Array<number>(4);
  for (let rr = 0, i = 0; i < u.length; i++) {
    for (let j = 0; j < N / 4; j++) {
      for (let k = 0; k < 4; k++) {
        // parse {0,...,3328} to {0,...,1023}
        // Branch-free division by Q, see COMPRESS_M.
        t[k] = ((Math.imul(u[i][4 * j + k], COMPRESS_M) + COMPRESS_C10) >>>
          21) & 0b1111111111;
      }
      // converts 4 12-bit coefficients {0,...,3328} to 5 8-bit bytes {0,...,255}
      // 48 bits down to 40 bits per block
      r[rr++] = byte(t[0] >> 0);
      r[rr++] = byte((t[0] >> 8) | (t[1] << 2));
      r[rr++] = byte((t[1] >> 6) | (t[2] << 4));
      r[rr++] = byte((t[2] >> 4) | (t[3] << 6));
      r[rr++] = byte(t[3] >> 2);
    }
  }
}

/** Compresses and serializes a polynomial, with d = 4. */
export function compressV4(r: Uint8Array, v: Poly): void {
  const t = new Array<number>(8);
  for (let rr = 0, i = 0; i < N / 8; i++) {
    for (let j = 0; j < 8; j++) {
      // Branch-free division by Q, see COMPRESS_M.
      t[j] = ((Math.imul(v[8 * i + j], COMPRESS_M) + COMPRESS_C4) >>> 27) &
        0b1111;
    }
    r[rr++] = t[0] | (t[1] << 4);
    r[rr++] = t[2] | (t[3] << 4);
    r[rr++] = t[4] | (t[5] << 4);
    r[rr++] = t[6] | (t[7] << 4);
  }
}

/** Deserializes and decompresses a vector of polynomials, with d = 10. */
export function decompressU10(u: Poly[], a: Uint8Array): void {
  const t = new Array<number>(4);
  for (let aa = 0, i = 0; i < u.length; i++) {
    for (let j = 0; j < N / 4; j++) {
      t[0] = (uint16(a[aa + 0]) >> 0) | (uint16(a[aa + 1]) << 8);
      t[1] = (uint16(a[aa + 1]) >> 2) | (uint16(a[aa + 2]) << 6);
      t[2] = (uint16(a[aa + 2]) >> 4) | (uint16(a[aa + 3]) << 4);
      t[3] = (uint16(a[aa + 3]) >> 6) | (uint16(a[aa + 4]) << 2);
      aa = aa + 5;
      for (let k = 0; k < 4; k++) {
        u[i][4 * j + k] = int16(
          (((t[k] & 0x3FF) * Q) + 512) >> 10,
        );
      }
    }
  }
}

/** Deserializes and decompresses a polynomial, with d = 4. */
export function decompressV4(v: Poly, a: Uint8Array): void {
  for (let aa = 0, i = 0; i < N / 2; i++, aa++) {
    v[2 * i + 0] = int16((((a[aa] & 15) * Q) + 8) >> 4);
    v[2 * i + 1] = int16((((a[aa] >> 4) * Q) + 8) >> 4);
  }
}

/** Compresses and serializes a vector of polynomials, with d = 11. */
export function compressU11(r: Uint8Array, u: Poly[]): void {
  const t = new Array<number>(8);
  for (let rr = 0, i = 0; i < u.length; i++) {
    for (let j = 0; j < N / 8; j++) {
      for (let k = 0; k < 8; k++) {
        // Branch-free division by Q, integer only.
        t[k] = ((Math.imul(u[i][8 * j + k], COMPRESS_M11) + COMPRESS_C11) >>>
          21) & 0x7ff;
      }
      r[rr++] = byte(t[0] >> 0);
      r[rr++] = byte((t[0] >> 8) | (t[1] << 3));
      r[rr++] = byte((t[1] >> 5) | (t[2] << 6));
      r[rr++] = byte(t[2] >> 2);
      r[rr++] = byte((t[2] >> 10) | (t[3] << 1));
      r[rr++] = byte((t[3] >> 7) | (t[4] << 4));
      r[rr++] = byte((t[4] >> 4) | (t[5] << 7));
      r[rr++] = byte(t[5] >> 1);
      r[rr++] = byte((t[5] >> 9) | (t[6] << 2));
      r[rr++] = byte((t[6] >> 6) | (t[7] << 5));
      r[rr++] = byte(t[7] >> 3);
    }
  }
}

/** Compresses and serializes a polynomial, with d = 5. */
export function compressV5(r: Uint8Array, v: Poly): void {
  const t = new Array<number>(8);
  for (let rr = 0, i = 0; i < N / 8; i++) {
    for (let j = 0; j < 8; j++) {
      // Branch-free division by Q, integer only.
      t[j] = ((Math.imul(v[8 * i + j], COMPRESS_M) + COMPRESS_C5) >>> 26) &
        31;
    }
    r[rr++] = byte((t[0] >> 0) | (t[1] << 5));
    r[rr++] = byte((t[1] >> 3) | (t[2] << 2) | (t[3] << 7));
    r[rr++] = byte((t[3] >> 1) | (t[4] << 4));
    r[rr++] = byte((t[4] >> 4) | (t[5] << 1) | (t[6] << 6));
    r[rr++] = byte((t[6] >> 2) | (t[7] << 3));
  }
}

/** Deserializes and decompresses a vector of polynomials, with d = 11. */
export function decompressU11(u: Poly[], a: Uint8Array): void {
  const t = new Array<number>(8);
  for (let aa = 0, i = 0; i < u.length; i++) {
    for (let j = 0; j < N / 8; j++) {
      t[0] = (uint16(a[aa + 0]) >> 0) | (uint16(a[aa + 1]) << 8);
      t[1] = (uint16(a[aa + 1]) >> 3) | (uint16(a[aa + 2]) << 5);
      t[2] = (uint16(a[aa + 2]) >> 6) | (uint16(a[aa + 3]) << 2) |
        (uint16(a[aa + 4]) << 10);
      t[3] = (uint16(a[aa + 4]) >> 1) | (uint16(a[aa + 5]) << 7);
      t[4] = (uint16(a[aa + 5]) >> 4) | (uint16(a[aa + 6]) << 4);
      t[5] = (uint16(a[aa + 6]) >> 7) | (uint16(a[aa + 7]) << 1) |
        (uint16(a[aa + 8]) << 9);
      t[6] = (uint16(a[aa + 8]) >> 2) | (uint16(a[aa + 9]) << 6);
      t[7] = (uint16(a[aa + 9]) >> 5) | (uint16(a[aa + 10]) << 3);
      aa = aa + 11;
      for (let k = 0; k < 8; k++) {
        u[i][8 * j + k] = ((t[k] & 0x7FF) * Q + 1024) >> 11;
      }
    }
  }
}

/** Deserializes and decompresses a polynomial, with d = 5. */
export function decompressV5(v: Poly, a: Uint8Array): void {
  const t = new Array<number>(8);
  for (let aa = 0, i = 0; i < N / 8; i++) {
    t[0] = a[aa + 0] >> 0;
    t[1] = (a[aa + 0] >> 5) | (a[aa + 1] << 3);
    t[2] = a[aa + 1] >> 2;
    t[3] = (a[aa + 1] >> 7) | (a[aa + 2] << 1);
    t[4] = (a[aa + 2] >> 4) | (a[aa + 3] << 4);
    t[5] = a[aa + 3] >> 1;
    t[6] = (a[aa + 3] >> 6) | (a[aa + 4] << 2);
    t[7] = a[aa + 4] >> 3;
    aa = aa + 5;
    for (let j = 0; j < 8; j++) {
      v[8 * i + j] = int16((((t[j] & 31) * Q) + 16) >> 5);
    }
  }
}
