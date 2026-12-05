/*
 * Arithmetic modulo q = 12289 with the NTT: signature verification, and
 * the computations on a key which need no floating point.
 *
 * This is a port of vrfy.c of the reference implementation of Falcon
 * (round 3), which is under the MIT license:
 *
 * Copyright (c) 2017-2019  Falcon Project
 * Author: Thomas Pornin <thomas.pornin@nccgroup.com>
 *
 * A value modulo q is in the range 0..q-1. The Montgomery representation
 * of x is x * R mod q with R = 2^16. Nothing here branches on a value, as
 * some of the functions work on a private key.
 */

import { isShort } from "./common.ts";
import { Q } from "./consts.ts";

// -1/q mod 2^16
const Q0I = 12287;
// R mod q
const R = 4091;
// R^2 mod q
const R2 = 10952;

// A primitive 2048th root of unity modulo q, and its inverse.
const G = 7;
const G_INV = 8778;

/** table[x] = R * g^brv(x) mod q, where brv reverses 10 bits. */
function mkgm(g: number): Uint16Array {
  const powers = new Uint16Array(1024);
  let x = R;
  for (let i = 0; i < 1024; i++) {
    powers[i] = x;
    x = (x * g) % Q;
  }
  const table = new Uint16Array(1024);
  for (let i = 0; i < 1024; i++) {
    let brv = 0;
    for (let b = 0; b < 10; b++) {
      brv |= ((i >> b) & 1) << (9 - b);
    }
    table[i] = powers[brv];
  }
  return table;
}

const GMB: Uint16Array = /* @__PURE__ */ mkgm(G);
const IGMB: Uint16Array = /* @__PURE__ */ mkgm(G_INV);

/** Reduces a small signed value to 0..q-1. */
function mqConvSmall(x: number): number {
  return x + (Q & -(x >>> 31));
}

function mqAdd(x: number, y: number): number {
  const d = x + y - Q;
  return d + (Q & -(d >>> 31));
}

function mqSub(x: number, y: number): number {
  const d = x - y;
  return d + (Q & -(d >>> 31));
}

function mqRshift1(x: number): number {
  x += Q & -(x & 1);
  return x >>> 1;
}

/** x * y / R mod q */
function mqMontymul(x: number, y: number): number {
  let z = x * y;
  const w = (Math.imul(z, Q0I) & 0xffff) * Q;
  z = ((z + w) >>> 16) - Q;
  return z + (Q & -(z >>> 31));
}

/** x / y mod q, by y^(q-2). It is 0 if y is 0. */
function mqDiv12289(x: number, y: number): number {
  const y0 = mqMontymul(y, R2);
  const y1 = mqMontymul(y0, y0);
  const y2 = mqMontymul(y1, y0);
  const y3 = mqMontymul(y2, y1);
  const y4 = mqMontymul(y3, y3);
  const y5 = mqMontymul(y4, y4);
  const y6 = mqMontymul(y5, y5);
  const y7 = mqMontymul(y6, y6);
  const y8 = mqMontymul(y7, y7);
  const y9 = mqMontymul(y8, y2);
  const y10 = mqMontymul(y9, y8);
  const y11 = mqMontymul(y10, y10);
  const y12 = mqMontymul(y11, y11);
  const y13 = mqMontymul(y12, y9);
  const y14 = mqMontymul(y13, y13);
  const y15 = mqMontymul(y14, y14);
  const y16 = mqMontymul(y15, y10);
  const y17 = mqMontymul(y16, y16);
  const y18 = mqMontymul(y17, y0);
  return mqMontymul(y18, x);
}

function mqNTT(a: Uint16Array, logn: number): void {
  const n = 1 << logn;
  let t = n;
  for (let m = 1; m < n; m <<= 1) {
    const ht = t >> 1;
    for (let i = 0, j1 = 0; i < m; i++, j1 += t) {
      const s = GMB[m + i];
      const j2 = j1 + ht;
      for (let j = j1; j < j2; j++) {
        const u = a[j];
        const v = mqMontymul(a[j + ht], s);
        a[j] = mqAdd(u, v);
        a[j + ht] = mqSub(u, v);
      }
    }
    t = ht;
  }
}

function mqiNTT(a: Uint16Array, logn: number): void {
  const n = 1 << logn;
  let t = 1;
  let m = n;
  while (m > 1) {
    const hm = m >> 1;
    const dt = t << 1;
    for (let i = 0, j1 = 0; i < hm; i++, j1 += dt) {
      const j2 = j1 + t;
      const s = IGMB[hm + i];
      for (let j = j1; j < j2; j++) {
        const u = a[j];
        const v = a[j + t];
        a[j] = mqAdd(u, v);
        a[j + t] = mqMontymul(mqSub(u, v), s);
      }
    }
    t = dt;
    m = hm;
  }
  // R / n: the multiplication below also takes the values out of the
  // Montgomery representation which the table put them in.
  let ni = R;
  for (m = n; m > 1; m >>= 1) {
    ni = mqRshift1(ni);
  }
  for (m = 0; m < n; m++) {
    a[m] = mqMontymul(a[m], ni);
  }
}

/**
 * Converts a public key h to the NTT and Montgomery representation, which
 * {@link verifyRaw} takes.
 */
export function toNttMonty(h: Uint16Array, logn: number): void {
  const n = 1 << logn;
  mqNTT(h, logn);
  for (let u = 0; u < n; u++) {
    h[u] = mqMontymul(h[u], R2);
  }
}

/**
 * Verifies a signature: computes s1 = c0 - s2 * h mod q, and returns true
 * if (s1, s2) is short enough.
 *
 * @param c0 The hash of the message (and the nonce), as a point.
 * @param s2 The signature.
 * @param h The public key, in the NTT and Montgomery representation.
 */
export function verifyRaw(
  c0: Uint16Array,
  s2: Int16Array,
  h: Uint16Array,
  logn: number,
): boolean {
  const n = 1 << logn;
  const tt = new Uint16Array(n);
  for (let u = 0; u < n; u++) {
    tt[u] = mqConvSmall(s2[u]);
  }
  mqNTT(tt, logn);
  for (let u = 0; u < n; u++) {
    tt[u] = mqMontymul(tt[u], h[u]);
  }
  mqiNTT(tt, logn);
  const s1 = new Int16Array(n);
  for (let u = 0; u < n; u++) {
    // -s1 = s2 * h - c0, normalized to -q/2..q/2: its norm is the one of s1.
    const w = mqSub(tt[u], c0[u]);
    s1[u] = w - (Q & -(((Q >> 1) - w) >>> 31));
  }
  return isShort(s1, s2, logn);
}

/**
 * Computes the public key h = g / f mod q. Returns false if f is not
 * invertible modulo q.
 */
export function computePublic(
  h: Uint16Array,
  f: Int8Array,
  g: Int8Array,
  logn: number,
): boolean {
  const n = 1 << logn;
  const tt = new Uint16Array(n);
  for (let u = 0; u < n; u++) {
    tt[u] = mqConvSmall(f[u]);
    h[u] = mqConvSmall(g[u]);
  }
  mqNTT(h, logn);
  mqNTT(tt, logn);
  let zero = 0;
  for (let u = 0; u < n; u++) {
    zero |= tt[u] - 1;
    h[u] = mqDiv12289(h[u], tt[u]);
  }
  tt.fill(0);
  if ((zero >>> 31) !== 0) return false;
  mqiNTT(h, logn);
  return true;
}

/**
 * Computes G of a private key from f, g and F, which the encoding of a
 * private key has: G = g * F / f mod q, as f * G - g * F = q. Returns false
 * if f is not invertible modulo q, or if a coefficient of G is out of the
 * range of a private key.
 */
export function completePrivate(
  G: Int8Array,
  f: Int8Array,
  g: Int8Array,
  F: Int8Array,
  logn: number,
): boolean {
  const n = 1 << logn;
  const t1 = new Uint16Array(n);
  const t2 = new Uint16Array(n);
  for (let u = 0; u < n; u++) {
    t1[u] = mqConvSmall(g[u]);
    t2[u] = mqConvSmall(F[u]);
  }
  mqNTT(t1, logn);
  mqNTT(t2, logn);
  for (let u = 0; u < n; u++) {
    t1[u] = mqMontymul(mqMontymul(t1[u], R2), t2[u]);
  }
  for (let u = 0; u < n; u++) {
    t2[u] = mqConvSmall(f[u]);
  }
  mqNTT(t2, logn);
  let bad = 0;
  for (let u = 0; u < n; u++) {
    bad |= t2[u] - 1;
    t1[u] = mqDiv12289(t1[u], t2[u]);
  }
  mqiNTT(t1, logn);
  for (let u = 0; u < n; u++) {
    const w = t1[u];
    // Normalized to -q/2..q/2.
    const gi = w - (Q & ~-((w - (Q >> 1)) >>> 31));
    // Negative if gi is not in -127..127.
    bad |= (gi + 127) | (127 - gi);
    G[u] = gi;
  }
  t1.fill(0);
  t2.fill(0);
  return (bad >>> 31) === 0;
}
