/*
 * The bounds of a private key, which key generation ensures and which the
 * sampler of signing relies on.
 *
 * This is a part of keygen.c of the reference implementation of Falcon
 * (round 3), which is under the MIT license:
 *
 * Copyright (c) 2017-2019  Falcon Project
 * Author: Thomas Pornin <thomas.pornin@nccgroup.com>
 *
 * It is a module of its own so that an application which only signs does not
 * bundle key generation.
 */

import {
  FFT,
  iFFT,
  polyAdjFft,
  polyInvnorm2Fft,
  polyMulAutoadjFft,
  polyMulconst,
} from "./fft.ts";

/**
 * The squared norm of a short vector: 2^32-1 if it is not lower than 2^31.
 */
function polySmallSqnorm(f: Int8Array, logn: number): number {
  const n = 1 << logn;
  let s = 0;
  let ng = 0;
  for (let u = 0; u < n; u++) {
    const z = f[u];
    s = (s + z * z) | 0;
    ng |= s;
  }
  return (s | -(ng >>> 31)) >>> 0;
}

/** Converts a small vector to floating point. */
function polySmallToFp(x: Float64Array, f: Int8Array, logn: number): void {
  const n = 1 << logn;
  for (let u = 0; u < n; u++) {
    x[u] = f[u];
  }
}

/**
 * Whether (g, -f) and its orthogonalized vector are short enough: the
 * bounds which the sampler of signing relies on, as the standard deviations
 * which it is given are in the range it supports only for such a basis.
 *
 * Key generation keeps only the f and g which pass this, and a private key
 * which is imported has to pass it as well. rt1 and rt2 are work areas of n
 * values, and rt3 of n/2: they are left with values which depend on f and g.
 */
export function isShortBasis(
  f: Int8Array,
  g: Int8Array,
  logn: number,
  rt1: Float64Array,
  rt2: Float64Array,
  rt3: Float64Array,
): boolean {
  const n = 1 << logn;
  // The bound is 1.17*sqrt(q): the squared bound is
  // (1.17^2) * 12289 = 16822.4121, and the squared norm of (g, -f) is an
  // integer.
  const normf = polySmallSqnorm(f, logn);
  const normg = polySmallSqnorm(g, logn);
  const norm = ((normf + normg) | -((normf | normg) >>> 31)) >>> 0;
  if (norm >= 16823) {
    return false;
  }

  // The norm of the orthogonalized vector, which is
  // (q*adj(f)/(f*adj(f)+g*adj(g)), q*adj(g)/(f*adj(f)+g*adj(g))).
  polySmallToFp(rt1, f, logn);
  polySmallToFp(rt2, g, logn);
  FFT(rt1, logn);
  FFT(rt2, logn);
  polyInvnorm2Fft(rt3, rt1, rt2, logn);
  polyAdjFft(rt1, logn);
  polyAdjFft(rt2, logn);
  polyMulconst(rt1, 12289, logn);
  polyMulconst(rt2, 12289, logn);
  polyMulAutoadjFft(rt1, rt3, logn);
  polyMulAutoadjFft(rt2, rt3, logn);
  iFFT(rt1, logn);
  iFFT(rt2, logn);
  let bnorm = 0;
  for (let u = 0; u < n; u++) {
    bnorm += rt1[u] * rt1[u];
    bnorm += rt2[u] * rt2[u];
  }
  // Not NaN either, which a division by zero gives.
  return bnorm < 16822.4121;
}
