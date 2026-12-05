/*
 * Signature generation: the expanded private key (the basis and the LDL
 * tree), the Gaussian sampler over the integers and the fast Fourier
 * sampling.
 *
 * This is a port of sign.c, and of fpr_expm_p63() of fpr.c, of the reference
 * implementation of Falcon (round 3), which is under the MIT license:
 *
 * Copyright (c) 2017-2019  Falcon Project
 * Author: Thomas Pornin <thomas.pornin@nccgroup.com>
 *
 * The floating-point operations are +, -, *, / and the square root of
 * IEEE 754 binary64, in the order of the reference implementation, so a
 * signature is the one which it generates from the same random octets.
 */

import { isShortHalf } from "./common.ts";
import { Q } from "./consts.ts";
import type { Keccak } from "./deps.ts";
import {
  FFT,
  iFFT,
  polyAdd,
  polyLDLmvFft,
  polyMergeFft,
  polyMuladjFft,
  polyMulconst,
  polyMulFft,
  polyMulselfadjFft,
  polyNeg,
  polySplitFft,
  polySub,
} from "./fft.ts";
import { Prng } from "./rng.ts";

// 1 / q
const INVERSE_OF_Q = 1 / 12289;
// 1 / (2 * sigma0^2), with sigma0 = 1.8205
const INV_2SQRSIGMA0 = 0.150865048875372721532312163019;
// 1 / sigma, by logn
const INV_SIGMA: readonly number[] = [
  0,
  0.0069054793295940891952143765991630516,
  0.0068102267767177975961393730687908629,
  0.0067188101910722710707826117910434131,
  0.0065883354370073665545865037227681924,
  0.0064651781207602900738053897763485516,
  0.0063486788828078995327741182928037856,
  0.0062382586529084374473367528433697537,
  0.0061334065020930261548984001431770281,
  0.0060336696681577241031668062510953022,
  0.0059386453095331159950250124336477482,
];
// sigma_min, by logn
const SIGMA_MIN: readonly number[] = [
  0,
  1.1165085072329102588881898380334015,
  1.1321247692325272405718031785357108,
  1.1475285353733668684571123112513188,
  1.1702540788534828939713084716509250,
  1.1925466358390344011122170489094133,
  1.2144300507766139921088487776957699,
  1.2359260567719808790104525941706723,
  1.2570545284063214162779743112075080,
  1.2778336969128335860256340575729042,
  1.2982803343442918539708792538826807,
];
const LOG2 = 0.69314718055994530941723212146;
const INV_LOG2 = 1.4426950408889634073599246810;
const INVSQRT2 = 0.707106781186547524400844362105;
const INVSQRT8 = 0.353553390593273762200422181052;
const TWO63 = 9223372036854775808;
const TWO32 = 4294967296;

/**
 * Rounds to the nearest integer, ties to even, for |x| < 2^51: adding
 * 1.5 * 2^52 leaves no bit for a fraction.
 */
function rint(x: number): number {
  return (x + 6755399441055744) - 6755399441055744;
}

/** The size of the LDL tree in values. */
function treeSize(logn: number): number {
  return (logn + 1) << logn;
}

/**
 * The size of an expanded private key in values: the four polynomials of
 * the basis, and the LDL tree.
 */
export function expandedKeySize(logn: number): number {
  return (4 << logn) + treeSize(logn);
}

// Inner function of ffLDL: g0 and g1 are modified.
function ffLDLInner(
  tree: Float64Array,
  g0: Float64Array,
  g1: Float64Array,
  logn: number,
  tmp: Float64Array,
): void {
  const n = 1 << logn;
  if (n === 1) {
    tree[0] = g0[0];
    return;
  }
  const hn = n >> 1;
  // The matrix is [[g0, g1], [adj(g1), g0]], as it is self-adjoint and
  // comes from a split.
  polyLDLmvFft(tmp, tree, g0, g1, g0, logn);
  polySplitFft(g1.subarray(0, hn), g1.subarray(hn), g0, logn);
  polySplitFft(g0.subarray(0, hn), g0.subarray(hn), tmp, logn);
  ffLDLInner(
    tree.subarray(n),
    g1.subarray(0, hn),
    g1.subarray(hn),
    logn - 1,
    tmp,
  );
  ffLDLInner(
    tree.subarray(n + treeSize(logn - 1)),
    g0.subarray(0, hn),
    g0.subarray(hn),
    logn - 1,
    tmp,
  );
}

/**
 * Computes the ffLDL tree of the Gram matrix [[g00, g01], [adj(g01), g11]],
 * which are in the FFT representation and are not modified.
 */
function ffLDL(
  tree: Float64Array,
  g00: Float64Array,
  g01: Float64Array,
  g11: Float64Array,
  logn: number,
  tmp: Float64Array,
): void {
  const n = 1 << logn;
  const hn = n >> 1;
  const d00 = tmp.subarray(0, n);
  const d11 = tmp.subarray(n, 2 * n);
  tmp = tmp.subarray(2 * n);
  d00.set(g00.subarray(0, n));
  polyLDLmvFft(d11, tree, g00, g01, g11, logn);
  polySplitFft(tmp.subarray(0, hn), tmp.subarray(hn, n), d00, logn);
  polySplitFft(d00.subarray(0, hn), d00.subarray(hn), d11, logn);
  d11.set(tmp.subarray(0, n));
  ffLDLInner(
    tree.subarray(n),
    d11.subarray(0, hn),
    d11.subarray(hn),
    logn - 1,
    tmp,
  );
  ffLDLInner(
    tree.subarray(n + treeSize(logn - 1)),
    d00.subarray(0, hn),
    d00.subarray(hn),
    logn - 1,
    tmp,
  );
}

/**
 * Replaces each leaf d of the tree with 1 / (sigma / sqrt(d)), the inverse
 * of the standard deviation to sample with.
 */
function ffLDLBinaryNormalize(
  tree: Float64Array,
  origLogn: number,
  logn: number,
): void {
  const n = 1 << logn;
  if (n === 1) {
    tree[0] = Math.sqrt(tree[0]) * INV_SIGMA[origLogn];
  } else {
    ffLDLBinaryNormalize(tree.subarray(n), origLogn, logn - 1);
    ffLDLBinaryNormalize(
      tree.subarray(n + treeSize(logn - 1)),
      origLogn,
      logn - 1,
    );
  }
}

/**
 * Whether f * G - g * F = q in Z[x]/(x^n + 1), which a private key has to
 * satisfy.
 *
 * The products are computed with the FFT, and rounded: the coefficients of
 * f, g, F and G are in -127..127, so the ones of the result are below 2^26
 * in absolute value, and the error of the computation is far below 1/2
 * (around 2^-20). The time does not depend on the values.
 */
export function isNtruBasis(
  f: Int8Array,
  g: Int8Array,
  F: Int8Array,
  G: Int8Array,
  logn: number,
): boolean {
  const n = 1 << logn;
  const t = new Float64Array(4 * n);
  const t0 = t.subarray(0, n);
  const t1 = t.subarray(n, 2 * n);
  const t2 = t.subarray(2 * n, 3 * n);
  const t3 = t.subarray(3 * n);
  for (let u = 0; u < n; u++) {
    t0[u] = f[u];
    t1[u] = G[u];
    t2[u] = g[u];
    t3[u] = F[u];
  }
  FFT(t0, logn);
  FFT(t1, logn);
  FFT(t2, logn);
  FFT(t3, logn);
  polyMulFft(t0, t1, logn);
  polyMulFft(t2, t3, logn);
  polySub(t0, t2, logn);
  iFFT(t0, logn);
  let bad = 0;
  for (let u = 0; u < n; u++) {
    // Math.round() is not used, as its time may depend on the value.
    const d = t0[u] - (u === 0 ? Q : 0);
    bad |= ((d + 0.5) | 0) | ((0.5 - d) | 0);
  }
  t.fill(0);
  return bad === 0;
}

/**
 * Expands a private key to the basis B = [[g, -f], [G, -F]] in the FFT
 * representation (b00, b01, b10, b11) and the LDL tree of B * adj(B).
 *
 * @param expandedKey {@link expandedKeySize} values.
 */
export function expandPrivkey(
  expandedKey: Float64Array,
  f: Int8Array,
  g: Int8Array,
  F: Int8Array,
  G: Int8Array,
  logn: number,
): void {
  const n = 1 << logn;
  const b00 = expandedKey.subarray(0, n);
  const b01 = expandedKey.subarray(n, 2 * n);
  const b10 = expandedKey.subarray(2 * n, 3 * n);
  const b11 = expandedKey.subarray(3 * n, 4 * n);
  const tree = expandedKey.subarray(4 * n);

  b01.set(f);
  b00.set(g);
  b11.set(F);
  b10.set(G);
  FFT(b01, logn);
  FFT(b00, logn);
  FFT(b11, logn);
  FFT(b10, logn);
  polyNeg(b01, logn);
  polyNeg(b11, logn);

  // The Gram matrix:
  //   g00 = b00 * adj(b00) + b01 * adj(b01)
  //   g01 = b00 * adj(b10) + b01 * adj(b11)
  //   g11 = b10 * adj(b10) + b11 * adj(b11)
  const tmp = new Float64Array(8 * n);
  const g00 = tmp.subarray(0, n);
  const g01 = tmp.subarray(n, 2 * n);
  const g11 = tmp.subarray(2 * n, 3 * n);
  const gxx = tmp.subarray(3 * n);
  const gx = gxx.subarray(0, n);

  g00.set(b00);
  polyMulselfadjFft(g00, logn);
  gx.set(b01);
  polyMulselfadjFft(gx, logn);
  polyAdd(g00, gx, logn);

  g01.set(b00);
  polyMuladjFft(g01, b10, logn);
  gx.set(b01);
  polyMuladjFft(gx, b11, logn);
  polyAdd(g01, gx, logn);

  g11.set(b10);
  polyMulselfadjFft(g11, logn);
  gx.set(b11);
  polyMulselfadjFft(gx, logn);
  polyAdd(g11, gx, logn);

  ffLDL(tree, g00, g01, g11, logn, gxx);
  ffLDLBinaryNormalize(tree, logn, logn);
  tmp.fill(0);
}

/**
 * The cumulative distribution of the half Gaussian of sigma0 = 1.8205,
 * scaled to 2^72: three 24-bit words for each value, the high one first.
 */
const DIST: Uint32Array = /* @__PURE__ */ Uint32Array.from([
  10745844,
  3068844,
  3741698,
  5559083,
  1580863,
  8248194,
  2260429,
  13669192,
  2736639,
  708981,
  4421575,
  10046180,
  169348,
  7122675,
  4136815,
  30538,
  13063405,
  7650655,
  4132,
  14505003,
  7826148,
  417,
  16768101,
  11363290,
  31,
  8444042,
  8086568,
  1,
  12844466,
  265321,
  0,
  1232676,
  13644283,
  0,
  38047,
  9111839,
  0,
  870,
  6138264,
  0,
  14,
  12545723,
  0,
  0,
  3104126,
  0,
  0,
  28824,
  0,
  0,
  198,
  0,
  0,
  1,
]);

/**
 * The coefficients of the polynomial which approximates exp(-x), scaled to
 * 2^63: the high and the low 32 bits of each.
 */
const EXPM_C: Uint32Array = /* @__PURE__ */ Uint32Array.from([
  0x00000004,
  0x741183a3,
  0x00000036,
  0x548cfc06,
  0x0000024f,
  0xdcbf140a,
  0x0000171d,
  0x939de045,
  0x0000d00c,
  0xf58f6f84,
  0x00068068,
  0x1cf796e3,
  0x002d82d8,
  0x305b0fea,
  0x01111111,
  0x0e066fd0,
  0x05555555,
  0x55070f00,
  0x15555555,
  0x5581ff00,
  0x40000000,
  0x0002b400,
  0x7fffffff,
  0xffff4800,
  0x80000000,
  0x00000000,
]);

/**
 * The sampler of the integers with a Gaussian distribution, with the
 * generator which it draws from.
 *
 * A 64-bit unsigned integer is kept as two 32-bit halves, and a product of
 * 32-bit integers is computed from 16-bit halves, so that everything is
 * exact in the binary64 values of JavaScript.
 */
class Sampler {
  private _p: Prng;
  private _sigmaMin: number;
  private _u64 = new Uint32Array(3);
  // The results of _mul32() and _mulHi64().
  private _hi = 0;
  private _lo = 0;

  constructor(rng: Keccak, logn: number) {
    this._p = new Prng(rng);
    this._sigmaMin = SIGMA_MIN[logn];
  }

  destroy(): void {
    this._p.destroy();
    this._u64.fill(0);
    this._hi = 0;
    this._lo = 0;
  }

  /** The 64-bit product of two unsigned 32-bit integers. */
  private _mul32(a: number, b: number): void {
    const a0 = a & 0xffff;
    const a1 = a >>> 16;
    const b0 = b & 0xffff;
    const b1 = b >>> 16;
    const p00 = a0 * b0;
    // Below 2^34.
    const mid = a0 * b1 + a1 * b0 + (p00 >>> 16);
    this._lo = (((mid & 0xffff) << 16) | (p00 & 0xffff)) >>> 0;
    this._hi = a1 * b1 + Math.floor(mid / 65536);
  }

  /**
   * The high 64 bits of the product of two unsigned 64-bit integers, as the
   * reference implementation computes them (without the carry of the low
   * words).
   */
  private _mulHi64(z1: number, z0: number, y1: number, y0: number): void {
    this._mul32(z0, y0);
    const h00 = this._hi;
    this._mul32(z0, y1);
    // a = z0 * y1 + ((z0 * y0) >> 32)
    const aLoSum = this._lo + h00;
    const aLo = aLoSum >>> 0;
    const aHi = this._hi + Math.floor(aLoSum / TWO32);
    // b = z1 * y0
    this._mul32(z1, y0);
    const bLo = this._lo;
    const bHi = this._hi;
    // c = (a >> 32) + (b >> 32) + ((lo(a) + lo(b)) >> 32) + z1 * y1
    this._mul32(z1, y1);
    const cLoSum = this._lo + aHi + bHi + Math.floor((aLo + bLo) / TWO32);
    this._lo = cLoSum >>> 0;
    this._hi = (this._hi + Math.floor(cLoSum / TWO32)) >>> 0;
  }

  /**
   * Computes ccs * exp(-x) scaled to 2^63, for 0 <= x < log(2) and
   * 0 <= ccs <= 1, to _hi and _lo.
   */
  private _expmP63(x: number, ccs: number): void {
    // z = trunc(x * 2^63) << 1
    let z = Math.floor(x * TWO63) * 2;
    let z1 = Math.floor(z / TWO32);
    let z0 = z - z1 * TWO32;
    z1 >>>= 0;
    let y1 = EXPM_C[0];
    let y0 = EXPM_C[1];
    for (let u = 1; u < 13; u++) {
      this._mulHi64(z1, z0, y1, y0);
      // y = C[u] - c
      const d = EXPM_C[2 * u + 1] - this._lo;
      y0 = d >>> 0;
      // The borrow: d is negative.
      y1 = (EXPM_C[2 * u] - this._hi + Math.floor(d / TWO32)) >>> 0;
    }
    z = Math.floor(ccs * TWO63) * 2;
    z1 = Math.floor(z / TWO32);
    z0 = z - z1 * TWO32;
    z1 >>>= 0;
    this._mulHi64(z1, z0, y1, y0);
  }

  /**
   * Samples from the half Gaussian of sigma0 = 1.8205, centered on 0, with
   * 72 random bits.
   */
  private _gaussian0(): number {
    const p = this._p;
    const v = this._u64;
    p.getU64(v);
    const v0 = v[0];
    const v1 = v[1];
    const v2 = v[2] | (p.getU8() << 16);
    let z = 0;
    for (let u = 0; u < DIST.length; u += 3) {
      let cc = (v0 - DIST[u + 2]) >>> 31;
      cc = (v1 - DIST[u + 1] - cc) >>> 31;
      cc = (v2 - DIST[u] - cc) >>> 31;
      z += cc;
    }
    return z;
  }

  /** Returns 1 with the probability ccs * exp(-x), for x >= 0. */
  private _berExp(x: number, ccs: number): number {
    // exp(-x) = 2^(-s) * exp(-r), with 0 <= r < log(2)
    let s = Math.floor(x * INV_LOG2);
    const r = x - s * LOG2;
    // s is saturated to 63: the probability is below 2^(-64) beyond that.
    s = (s ^ ((s ^ 63) & -((63 - s) >>> 31))) & 63;
    this._expmP63(r, ccs);
    // z = ((y << 1) - 1) >> s. The subtraction makes the result 2^64 - 1
    // when ccs * exp(-r) is 1.
    let hi = ((this._hi << 1) | (this._lo >>> 31)) >>> 0;
    let lo = (this._lo << 1) >>> 0;
    // -1 if lo is 0, for the borrow.
    const borrow = ((lo | -lo) >>> 31) - 1;
    lo = (lo - 1) >>> 0;
    hi = (hi + borrow) >>> 0;
    const sh = s & 31;
    // -1 if s >= 32.
    const big = -(s >>> 5);
    // -1 if sh is not 0: a shift by 32 would be a shift by 0.
    const nz = -((-sh) >>> 31);
    const tLo = (lo >>> sh) | ((hi << ((32 - sh) & 31)) & nz);
    const tHi = hi >>> sh;
    lo = ((tHi & big) | (tLo & ~big)) >>> 0;
    hi = (tHi & ~big) >>> 0;
    // The octets are compared lazily, from the high one, with random ones.
    const p = this._p;
    let i = 64;
    let w: number;
    do {
      i -= 8;
      const b = i >= 32 ? (hi >>> (i - 32)) : (lo >>> i);
      w = p.getU8() - (b & 0xff);
    } while (w === 0 && i > 0);
    return w >>> 31;
  }

  /**
   * Samples an integer with the Gaussian distribution of center mu and
   * standard deviation 1 / isigma.
   */
  sample(mu: number, isigma: number): number {
    // The center is moved to s + r, with s an integer and 0 <= r < 1.
    const s = Math.floor(mu);
    const r = mu - s;
    // dss = 1 / (2 * sigma^2)
    const dss = (isigma * isigma) * 0.5;
    // ccs = sigma_min / sigma
    const ccs = isigma * this._sigmaMin;
    for (;;) {
      // A bimodal Gaussian from the half Gaussian: z0 >= 0 becomes
      // z = b + (2 * b - 1) * z0.
      const z0 = this._gaussian0();
      const b = this._p.getU8() & 1;
      const z = b + ((b << 1) - 1) * z0;
      // Rejection, to the distribution of center r and of sigma.
      const d = z - r;
      let x = (d * d) * dss;
      x = x - (z0 * z0) * INV_2SQRSIGMA0;
      if (this._berExp(x, ccs) !== 0) {
        return s + z;
      }
    }
  }
}

/**
 * The fast Fourier sampling: samples (z0, z1) close to the target (t0, t1)
 * with the LDL tree. tmp has at least 2n values.
 */
function ffSampling(
  samp: Sampler,
  z0: Float64Array,
  z1: Float64Array,
  tree: Float64Array,
  t0: Float64Array,
  t1: Float64Array,
  logn: number,
  tmp: Float64Array,
): void {
  // The last two levels are unrolled, as in the reference implementation:
  // the order of the floating-point operations is the same.
  if (logn === 2) {
    const tree0 = tree.subarray(4);
    const tree1 = tree.subarray(8);

    // The first recursive call, on the split of t1 and tree1.
    let aRe = t1[0];
    let aIm = t1[2];
    let bRe = t1[1];
    let bIm = t1[3];
    let cRe = aRe + bRe;
    let cIm = aIm + bIm;
    let w0 = cRe * 0.5;
    let w1 = cIm * 0.5;
    cRe = aRe - bRe;
    cIm = aIm - bIm;
    let w2 = (cRe + cIm) * INVSQRT8;
    let w3 = (cIm - cRe) * INVSQRT8;

    let x0 = w2;
    let x1 = w3;
    let sigma = tree1[3];
    w2 = samp.sample(x0, sigma);
    w3 = samp.sample(x1, sigma);
    aRe = x0 - w2;
    aIm = x1 - w3;
    bRe = tree1[0];
    bIm = tree1[1];
    cRe = aRe * bRe - aIm * bIm;
    cIm = aRe * bIm + aIm * bRe;
    x0 = cRe + w0;
    x1 = cIm + w1;
    sigma = tree1[2];
    w0 = samp.sample(x0, sigma);
    w1 = samp.sample(x1, sigma);

    aRe = w0;
    aIm = w1;
    bRe = w2;
    bIm = w3;
    cRe = (bRe - bIm) * INVSQRT2;
    cIm = (bRe + bIm) * INVSQRT2;
    z1[0] = w0 = aRe + cRe;
    z1[2] = w2 = aIm + cIm;
    z1[1] = w1 = aRe - cRe;
    z1[3] = w3 = aIm - cIm;

    // tb0 = t0 + (t1 - z1) * L
    w0 = t1[0] - w0;
    w1 = t1[1] - w1;
    w2 = t1[2] - w2;
    w3 = t1[3] - w3;

    aRe = w0;
    aIm = w2;
    bRe = tree[0];
    bIm = tree[2];
    w0 = aRe * bRe - aIm * bIm;
    w2 = aRe * bIm + aIm * bRe;
    aRe = w1;
    aIm = w3;
    bRe = tree[1];
    bIm = tree[3];
    w1 = aRe * bRe - aIm * bIm;
    w3 = aRe * bIm + aIm * bRe;

    w0 = w0 + t0[0];
    w1 = w1 + t0[1];
    w2 = w2 + t0[2];
    w3 = w3 + t0[3];

    // The second recursive call, on the split of tb0 and tree0.
    aRe = w0;
    aIm = w2;
    bRe = w1;
    bIm = w3;
    cRe = aRe + bRe;
    cIm = aIm + bIm;
    w0 = cRe * 0.5;
    w1 = cIm * 0.5;
    cRe = aRe - bRe;
    cIm = aIm - bIm;
    w2 = (cRe + cIm) * INVSQRT8;
    w3 = (cIm - cRe) * INVSQRT8;

    x0 = w2;
    x1 = w3;
    sigma = tree0[3];
    const y0 = samp.sample(x0, sigma);
    const y1 = samp.sample(x1, sigma);
    w2 = y0;
    w3 = y1;
    aRe = x0 - y0;
    aIm = x1 - y1;
    bRe = tree0[0];
    bIm = tree0[1];
    cRe = aRe * bRe - aIm * bIm;
    cIm = aRe * bIm + aIm * bRe;
    x0 = cRe + w0;
    x1 = cIm + w1;
    sigma = tree0[2];
    w0 = samp.sample(x0, sigma);
    w1 = samp.sample(x1, sigma);

    aRe = w0;
    aIm = w1;
    bRe = w2;
    bIm = w3;
    cRe = (bRe - bIm) * INVSQRT2;
    cIm = (bRe + bIm) * INVSQRT2;
    z0[0] = aRe + cRe;
    z0[2] = aIm + cIm;
    z0[1] = aRe - cRe;
    z0[3] = aIm - cIm;
    return;
  }

  const n = 1 << logn;
  const hn = n >> 1;
  const tree0 = tree.subarray(n);
  const tree1 = tree.subarray(n + treeSize(logn - 1));
  const tmp0 = tmp.subarray(0, hn);
  const tmp1 = tmp.subarray(hn, n);
  const tmpN = tmp.subarray(0, n);
  const rest = tmp.subarray(n);

  // z1 is sampled from t1 with the right sub-tree.
  const z1a = z1.subarray(0, hn);
  const z1b = z1.subarray(hn, n);
  polySplitFft(z1a, z1b, t1, logn);
  ffSampling(samp, tmp0, tmp1, tree1, z1a, z1b, logn - 1, rest);
  polyMergeFft(z1, tmp0, tmp1, logn);

  // tb0 = t0 + (t1 - z1) * L
  tmpN.set(t1.subarray(0, n));
  polySub(tmpN, z1, logn);
  polyMulFft(tmpN, tree, logn);
  polyAdd(tmpN, t0, logn);

  // z0 is sampled from tb0 with the left sub-tree.
  const z0a = z0.subarray(0, hn);
  const z0b = z0.subarray(hn, n);
  polySplitFft(z0a, z0b, tmpN, logn);
  ffSampling(samp, tmp0, tmp1, tree0, z0a, z0b, logn - 1, rest);
  polyMergeFft(z0, tmp0, tmp1, logn);
}

/**
 * Makes one attempt to sign: returns false if the signature is not short
 * enough, which is rare.
 */
function doSignTree(
  samp: Sampler,
  s2: Int16Array,
  expandedKey: Float64Array,
  hm: Uint16Array,
  logn: number,
  tmp: Float64Array,
): boolean {
  const n = 1 << logn;
  const t0 = tmp.subarray(0, n);
  const t1 = tmp.subarray(n, 2 * n);
  const tx = tmp.subarray(2 * n, 3 * n);
  const ty = tmp.subarray(3 * n, 4 * n);
  const b00 = expandedKey.subarray(0, n);
  const b01 = expandedKey.subarray(n, 2 * n);
  const b10 = expandedKey.subarray(2 * n, 3 * n);
  const b11 = expandedKey.subarray(3 * n, 4 * n);
  const tree = expandedKey.subarray(4 * n);

  // The target vector is [hm, 0] * B^-1 = [hm * b11 / q, -hm * b01 / q].
  t0.set(hm);
  FFT(t0, logn);
  t1.set(t0);
  polyMulFft(t1, b01, logn);
  polyMulconst(t1, -INVERSE_OF_Q, logn);
  polyMulFft(t0, b11, logn);
  polyMulconst(t0, INVERSE_OF_Q, logn);

  // A lattice point close to the target.
  ffSampling(samp, tx, ty, tree, t0, t1, logn, tmp.subarray(4 * n));

  // [tx, ty] * B, which is the lattice point as (s1', s2').
  t0.set(tx);
  t1.set(ty);
  polyMulFft(tx, b00, logn);
  polyMulFft(ty, b10, logn);
  polyAdd(tx, ty, logn);
  ty.set(t0);
  polyMulFft(ty, b01, logn);

  t0.set(tx);
  polyMulFft(t1, b11, logn);
  polyAdd(t1, ty, logn);

  iFFT(t0, logn);
  iFFT(t1, logn);

  // s1 = hm - s1', of which only the squared norm is needed. It saturates
  // if it reaches 2^31.
  let sqn = 0;
  let ng = 0;
  for (let u = 0; u < n; u++) {
    const z = (hm[u] - rint(t0[u])) | 0;
    sqn = (sqn + Math.imul(z, z)) | 0;
    ng |= sqn;
  }
  sqn |= -(ng >>> 31);

  // s2 = -s2'
  const s2tmp = new Int16Array(n);
  for (let u = 0; u < n; u++) {
    s2tmp[u] = -rint(t1[u]);
  }
  const ok = isShortHalf(sqn, s2tmp, logn);
  if (ok) {
    s2.set(s2tmp);
  }
  s2tmp.fill(0);
  return ok;
}

/**
 * Computes a signature s2 of the hashed message hm with an expanded private
 * key.
 *
 * @param rng A SHAKE256 instance to squeeze, which has absorbed a seed.
 */
export function signTree(
  s2: Int16Array,
  rng: Keccak,
  expandedKey: Float64Array,
  hm: Uint16Array,
  logn: number,
): void {
  const tmp = new Float64Array(6 << logn);
  for (;;) {
    // The generator is seeded again for each attempt.
    const samp = new Sampler(rng, logn);
    const ok = doSignTree(samp, s2, expandedKey, hm, logn, tmp);
    samp.destroy();
    if (ok) break;
  }
  tmp.fill(0);
}
