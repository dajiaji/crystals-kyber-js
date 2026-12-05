/*
 * FFT over the ring of FN-DSA, on IEEE 754 binary64 values.
 *
 * This is a port of fft.c of the reference implementation of Falcon
 * (round 3), which is under the MIT license:
 *
 * Copyright (c) 2017-2019  Falcon Project
 * Author: Thomas Pornin <thomas.pornin@nccgroup.com>
 *
 * A polynomial of degree less than n = 2^logn is n values: in the FFT
 * representation, the real parts of n/2 complex values and then their
 * imaginary parts (the other n/2 values are their conjugates).
 *
 * Only +, -, * and / are used, which are correctly rounded in every runtime
 * and are not fused, so the results are those of the reference
 * implementation, bit for bit.
 */

/**
 * cos(j * pi / 1024) for j = 0..512, correctly rounded. Math.cos is not
 * used: its result may differ between runtimes, and so would the signatures.
 *
 * The values are computed with integers, which gives the same result in
 * every runtime: in fixed point with 128 fractional bits, from cos(0) = 1
 * and cos(pi/2) = 0, by the half-angle formulas
 *
 *   cos(x/2) = sqrt((1 + cos(x)) / 2)
 *   cos(pi/2 - x/2) = sin(x/2) = sqrt((1 - cos(x)) / 2)
 *
 * with the integer square root. The error is far below the 53 bits of a
 * binary64 value, which the conversion of a BigInt rounds to correctly. The
 * values are public constants, and the same as the ones of the table of the
 * reference implementation (fpr_gm_tab), which the tests check; having them
 * in the code would take most of its size, as they do not compress.
 */
function mkcos(): Float64Array {
  const one = 1n << 128n;
  const c: bigint[] = [];
  c[0] = one;
  c[512] = 0n;
  // floor(sqrt(x)) for 0 < x <= 2^256, by Newton's method from above.
  const sqrt = (x: bigint): bigint => {
    let r = one;
    for (;;) {
      const t = (r + x / r) >> 1n;
      if (t >= r) {
        return r;
      }
      r = t;
    }
  };
  for (let s = 256; s >= 1; s >>= 1) {
    for (let j = s; j <= 256; j += 2 * s) {
      const d = c[2 * j];
      c[j] = sqrt((one + d) << 127n);
      c[512 - j] = sqrt((one - d) << 127n);
    }
  }
  const cos = new Float64Array(513);
  for (let j = 0; j <= 512; j++) {
    cos[j] = Number(c[j]) / 2 ** 128;
  }
  // The table of the reference implementation has -0 for cos(pi/2).
  cos[512] = -0;
  return cos;
}

/**
 * GM[2k] + i * GM[2k + 1] = exp(i * pi * brv(k) / 1024), where brv reverses
 * 10 bits (fpr_gm_tab of the reference implementation).
 */
export const GM: Float64Array = /* @__PURE__ */ (() => {
  const cos = mkcos();
  const gm = new Float64Array(2048);
  for (let k = 1; k < 1024; k++) {
    let j = 0;
    for (let b = 0; b < 10; b++) {
      j |= ((k >> b) & 1) << (9 - b);
    }
    gm[2 * k] = j <= 512 ? cos[j] : -cos[1024 - j];
    gm[2 * k + 1] = cos[j <= 512 ? 512 - j : j - 512];
  }
  return gm;
})();

/** Converts a polynomial to the FFT representation, in place. */
export function FFT(f: Float64Array, logn: number): void {
  const n = 1 << logn;
  const hn = n >> 1;
  let t = hn;
  for (let u = 1, m = 2; u < logn; u++, m <<= 1) {
    const ht = t >> 1;
    const hm = m >> 1;
    for (let i1 = 0, j1 = 0; i1 < hm; i1++, j1 += t) {
      const j2 = j1 + ht;
      const sRe = GM[(m + i1) << 1];
      const sIm = GM[((m + i1) << 1) + 1];
      for (let j = j1; j < j2; j++) {
        const xRe = f[j];
        const xIm = f[j + hn];
        const aRe = f[j + ht];
        const aIm = f[j + ht + hn];
        const yRe = aRe * sRe - aIm * sIm;
        const yIm = aRe * sIm + aIm * sRe;
        f[j] = xRe + yRe;
        f[j + hn] = xIm + yIm;
        f[j + ht] = xRe - yRe;
        f[j + ht + hn] = xIm - yIm;
      }
    }
    t = ht;
  }
}

/** Converts a polynomial back from the FFT representation, in place. */
export function iFFT(f: Float64Array, logn: number): void {
  const n = 1 << logn;
  const hn = n >> 1;
  let t = 1;
  let m = n;
  for (let u = logn; u > 1; u--) {
    const hm = m >> 1;
    const dt = t << 1;
    for (let i1 = 0, j1 = 0; j1 < hn; i1++, j1 += dt) {
      const j2 = j1 + t;
      const sRe = GM[(hm + i1) << 1];
      const sIm = -GM[((hm + i1) << 1) + 1];
      for (let j = j1; j < j2; j++) {
        const xRe = f[j];
        const xIm = f[j + hn];
        const yRe = f[j + t];
        const yIm = f[j + t + hn];
        f[j] = xRe + yRe;
        f[j + hn] = xIm + yIm;
        const dRe = xRe - yRe;
        const dIm = xIm - yIm;
        f[j + t] = dRe * sRe - dIm * sIm;
        f[j + t + hn] = dRe * sIm + dIm * sRe;
      }
    }
    t = dt;
    m = hm;
  }
  if (logn > 0) {
    // 2 / n, a power of two.
    const ni = 2 / n;
    for (let u = 0; u < n; u++) {
      f[u] *= ni;
    }
  }
}

/** a += b */
export function polyAdd(a: Float64Array, b: Float64Array, logn: number): void {
  const n = 1 << logn;
  for (let u = 0; u < n; u++) {
    a[u] += b[u];
  }
}

/** a -= b */
export function polySub(a: Float64Array, b: Float64Array, logn: number): void {
  const n = 1 << logn;
  for (let u = 0; u < n; u++) {
    a[u] -= b[u];
  }
}

/** a = -a */
export function polyNeg(a: Float64Array, logn: number): void {
  const n = 1 << logn;
  for (let u = 0; u < n; u++) {
    a[u] = -a[u];
  }
}

/** a = adj(a), in the FFT representation. */
export function polyAdjFft(a: Float64Array, logn: number): void {
  const n = 1 << logn;
  for (let u = n >> 1; u < n; u++) {
    a[u] = -a[u];
  }
}

/** a *= b, in the FFT representation. */
export function polyMulFft(
  a: Float64Array,
  b: Float64Array,
  logn: number,
): void {
  const hn = (1 << logn) >> 1;
  for (let u = 0; u < hn; u++) {
    const aRe = a[u];
    const aIm = a[u + hn];
    const bRe = b[u];
    const bIm = b[u + hn];
    a[u] = aRe * bRe - aIm * bIm;
    a[u + hn] = aRe * bIm + aIm * bRe;
  }
}

/** a *= adj(b), in the FFT representation. */
export function polyMuladjFft(
  a: Float64Array,
  b: Float64Array,
  logn: number,
): void {
  const hn = (1 << logn) >> 1;
  for (let u = 0; u < hn; u++) {
    const aRe = a[u];
    const aIm = a[u + hn];
    const bRe = b[u];
    const bIm = -b[u + hn];
    a[u] = aRe * bRe - aIm * bIm;
    a[u + hn] = aRe * bIm + aIm * bRe;
  }
}

/** a *= adj(a), in the FFT representation. */
export function polyMulselfadjFft(a: Float64Array, logn: number): void {
  const hn = (1 << logn) >> 1;
  for (let u = 0; u < hn; u++) {
    const aRe = a[u];
    const aIm = a[u + hn];
    a[u] = aRe * aRe + aIm * aIm;
    a[u + hn] = 0;
  }
}

/** a *= x, for a real constant x. */
export function polyMulconst(a: Float64Array, x: number, logn: number): void {
  const n = 1 << logn;
  for (let u = 0; u < n; u++) {
    a[u] *= x;
  }
}

/** a /= b, in the FFT representation. */
export function polyDivFft(
  a: Float64Array,
  b: Float64Array,
  logn: number,
): void {
  const hn = (1 << logn) >> 1;
  for (let u = 0; u < hn; u++) {
    const aRe = a[u];
    const aIm = a[u + hn];
    let bRe = b[u];
    let bIm = b[u + hn];
    const m = 1 / (bRe * bRe + bIm * bIm);
    bRe = bRe * m;
    bIm = -bIm * m;
    a[u] = aRe * bRe - aIm * bIm;
    a[u + hn] = aRe * bIm + aIm * bRe;
  }
}

/**
 * d = 1 / (a * adj(a) + b * adj(b)), in the FFT representation. The result
 * is real: only the first half of d is set.
 */
export function polyInvnorm2Fft(
  d: Float64Array,
  a: Float64Array,
  b: Float64Array,
  logn: number,
): void {
  const hn = (1 << logn) >> 1;
  for (let u = 0; u < hn; u++) {
    const aRe = a[u];
    const aIm = a[u + hn];
    const bRe = b[u];
    const bIm = b[u + hn];
    d[u] = 1 / ((aRe * aRe + aIm * aIm) + (bRe * bRe + bIm * bIm));
  }
}

/** d = F * adj(f) + G * adj(g), in the FFT representation. */
export function polyAddMuladjFft(
  d: Float64Array,
  F: Float64Array,
  G: Float64Array,
  f: Float64Array,
  g: Float64Array,
  logn: number,
): void {
  const hn = (1 << logn) >> 1;
  for (let u = 0; u < hn; u++) {
    const FRe = F[u];
    const FIm = F[u + hn];
    const GRe = G[u];
    const GIm = G[u + hn];
    const fRe = f[u];
    const fIm = -f[u + hn];
    const gRe = g[u];
    const gIm = -g[u + hn];
    const aRe = FRe * fRe - FIm * fIm;
    const aIm = FRe * fIm + FIm * fRe;
    const bRe = GRe * gRe - GIm * gIm;
    const bIm = GRe * gIm + GIm * gRe;
    d[u] = aRe + bRe;
    d[u + hn] = aIm + bIm;
  }
}

/**
 * a *= b, where b is self-adjoint (real in the FFT representation): only
 * the first half of b is read.
 */
export function polyMulAutoadjFft(
  a: Float64Array,
  b: Float64Array,
  logn: number,
): void {
  const hn = (1 << logn) >> 1;
  for (let u = 0; u < hn; u++) {
    a[u] *= b[u];
    a[u + hn] *= b[u];
  }
}

/**
 * a /= b, where b is self-adjoint (real in the FFT representation): only
 * the first half of b is read.
 */
export function polyDivAutoadjFft(
  a: Float64Array,
  b: Float64Array,
  logn: number,
): void {
  const hn = (1 << logn) >> 1;
  for (let u = 0; u < hn; u++) {
    const ib = 1 / b[u];
    a[u] *= ib;
    a[u + hn] *= ib;
  }
}

/**
 * The LDL decomposition of the self-adjoint matrix [[g00, g01], [adj(g01),
 * g11]]: d11 and l10 are set so that it is L * diag(g00, d11) * adj(L) with
 * L = [[1, 0], [l10, 1]]. The inputs are not modified.
 */
export function polyLDLmvFft(
  d11: Float64Array,
  l10: Float64Array,
  g00: Float64Array,
  g01: Float64Array,
  g11: Float64Array,
  logn: number,
): void {
  const hn = (1 << logn) >> 1;
  for (let u = 0; u < hn; u++) {
    const g00Re = g00[u];
    const g00Im = g00[u + hn];
    const g01Re = g01[u];
    const g01Im = g01[u + hn];
    const g11Re = g11[u];
    const g11Im = g11[u + hn];
    // mu = g01 / g00
    const m = 1 / (g00Re * g00Re + g00Im * g00Im);
    const iRe = g00Re * m;
    const iIm = -g00Im * m;
    const muRe = g01Re * iRe - g01Im * iIm;
    const muIm = g01Re * iIm + g01Im * iRe;
    // mu * adj(g01)
    const cIm = -g01Im;
    const tRe = muRe * g01Re - muIm * cIm;
    const tIm = muRe * cIm + muIm * g01Re;
    d11[u] = g11Re - tRe;
    d11[u + hn] = g11Im - tIm;
    l10[u] = muRe;
    l10[u + hn] = -muIm;
  }
}

/**
 * Splits f, in the FFT representation, to f0 and f1 of half its degree,
 * such that f = f0(x^2) + x * f1(x^2).
 */
export function polySplitFft(
  f0: Float64Array,
  f1: Float64Array,
  f: Float64Array,
  logn: number,
): void {
  const hn = (1 << logn) >> 1;
  const qn = hn >> 1;
  // For n = 2, which the loop below does not cover.
  f0[0] = f[0];
  f1[0] = f[hn];
  for (let u = 0; u < qn; u++) {
    const aRe = f[u << 1];
    const aIm = f[(u << 1) + hn];
    const bRe = f[(u << 1) + 1];
    const bIm = f[(u << 1) + 1 + hn];
    f0[u] = (aRe + bRe) * 0.5;
    f0[u + qn] = (aIm + bIm) * 0.5;
    const tRe = aRe - bRe;
    const tIm = aIm - bIm;
    const sRe = GM[(u + hn) << 1];
    const sIm = -GM[((u + hn) << 1) + 1];
    f1[u] = (tRe * sRe - tIm * sIm) * 0.5;
    f1[u + qn] = (tRe * sIm + tIm * sRe) * 0.5;
  }
}

/** The inverse of {@link polySplitFft}. */
export function polyMergeFft(
  f: Float64Array,
  f0: Float64Array,
  f1: Float64Array,
  logn: number,
): void {
  const hn = (1 << logn) >> 1;
  const qn = hn >> 1;
  f[0] = f0[0];
  f[hn] = f1[0];
  for (let u = 0; u < qn; u++) {
    const aRe = f0[u];
    const aIm = f0[u + qn];
    const cRe = f1[u];
    const cIm = f1[u + qn];
    const sRe = GM[(u + hn) << 1];
    const sIm = GM[((u + hn) << 1) + 1];
    const bRe = cRe * sRe - cIm * sIm;
    const bIm = cRe * sIm + cIm * sRe;
    f[u << 1] = aRe + bRe;
    f[(u << 1) + hn] = aIm + bIm;
    f[(u << 1) + 1] = aRe - bRe;
    f[(u << 1) + 1 + hn] = aIm - bIm;
  }
}
