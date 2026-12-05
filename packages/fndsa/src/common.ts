/*!
 * @webpqc/fndsa is a port of the reference implementation of Falcon
 * (round 3), which is under the MIT license:
 *
 * Copyright (c) 2017-2019  Falcon Project
 *
 * Permission is hereby granted, free of charge, to any person obtaining
 * a copy of this software and associated documentation files (the
 * "Software"), to deal in the Software without restriction, including
 * without limitation the rights to use, copy, modify, merge, publish,
 * distribute, sublicense, and/or sell copies of the Software, and to
 * permit persons to whom the Software is furnished to do so, subject to
 * the following conditions:
 *
 * The above copyright notice and this permission notice shall be
 * included in all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
 * EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
 * MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT.
 * IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY
 * CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT,
 * TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE
 * SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
 */

/*
 * Hashing to a point, and the bound on the norm of a signature: a port of
 * common.c. Author: Thomas Pornin <thomas.pornin@nccgroup.com>
 *
 * The notice above is a legal comment (it starts with "!"), which bundlers
 * and minifiers keep: this module is in every bundle of the package, as
 * both signing and verification import it.
 */

import { Q } from "./consts.ts";
import { Keccak } from "./deps.ts";

/** A new SHAKE256 instance. */
export function newShake256(): Keccak {
  return new Keccak(136, 0x1f, 32, true);
}

/**
 * Squeezes a SHAKE256 instance, which has absorbed the nonce and the
 * message, to n values modulo q (HashToPoint), by rejection sampling of
 * 16-bit values.
 *
 * Its timing depends on the hash, that is, on the nonce and the message,
 * and not on a key: the nonce is in the signature, so this reveals nothing
 * to who has the signed message.
 */
export function hashToPoint(sc: Keccak, x: Uint16Array, logn: number): void {
  const n = 1 << logn;
  // A multiple of 2, to keep whole values.
  const buf = new Uint8Array(272);
  let u = 0;
  while (u < n) {
    sc.writeIntoUnsafe(buf);
    for (let i = 0; i < buf.length && u < n; i += 2) {
      let w = (buf[i] << 8) | buf[i + 1];
      // 61445 = 5 * q
      if (w < 61445) {
        while (w >= Q) {
          w -= Q;
        }
        x[u++] = w;
      }
    }
  }
}

/** The bound on the squared norm of a signature (s1, s2), by logn. */
const L2BOUND: readonly number[] = [
  0,
  101498,
  208714,
  428865,
  892039,
  1852696,
  3842630,
  7959734,
  16468416,
  34034726,
  70265242,
];

/**
 * Whether the squared norm of (s1, s2) is at most the bound. The sum
 * saturates if it reaches 2^31, so it does not wrap around.
 */
export function isShort(
  s1: Int16Array,
  s2: Int16Array,
  logn: number,
): boolean {
  const n = 1 << logn;
  let s = 0;
  let ng = 0;
  for (let u = 0; u < n; u++) {
    s = (s + s1[u] * s1[u]) | 0;
    ng |= s;
    s = (s + s2[u] * s2[u]) | 0;
    ng |= s;
  }
  s |= -(ng >>> 31);
  return (s >>> 0) <= L2BOUND[logn];
}

/**
 * Like {@link isShort}, with the squared norm of s1 already computed (and
 * saturated) in `sqn`.
 */
export function isShortHalf(
  sqn: number,
  s2: Int16Array,
  logn: number,
): boolean {
  const n = 1 << logn;
  let ng = -(sqn >>> 31);
  for (let u = 0; u < n; u++) {
    sqn = (sqn + s2[u] * s2[u]) | 0;
    ng |= sqn;
  }
  sqn |= -(ng >>> 31);
  return (sqn >>> 0) <= L2BOUND[logn];
}
