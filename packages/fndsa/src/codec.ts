/*
 * Encoding and decoding of keys and signatures.
 *
 * This is a port of codec.c of the reference implementation of Falcon
 * (round 3), which is under the MIT license:
 *
 * Copyright (c) 2017-2019  Falcon Project
 * Author: Thomas Pornin <thomas.pornin@nccgroup.com>
 *
 * An encoding function returns the number of the octets it wrote, and a
 * decoding function the number of the octets it read: 0 if the value cannot
 * be encoded or the input is not valid.
 */

import { Q } from "./consts.ts";

/** The number of bits of a coefficient of f and g, by logn. */
export const MAX_fg_BITS: readonly number[] = [0, 8, 8, 8, 8, 8, 7, 7, 6, 6, 5];

/** The number of bits of a coefficient of F and G, by logn. */
export const MAX_FG_BITS: readonly number[] = [0, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8];

/** Encodes n values modulo q, 14 bits each. */
export function modqEncode(
  out: Uint8Array,
  x: Uint16Array,
  logn: number,
): number {
  const n = 1 << logn;
  for (let u = 0; u < n; u++) {
    if (x[u] >= Q) return 0;
  }
  const outLen = ((n * 14) + 7) >> 3;
  if (outLen > out.length) return 0;
  let acc = 0;
  let accLen = 0;
  let v = 0;
  for (let u = 0; u < n; u++) {
    acc = (acc << 14) | x[u];
    accLen += 14;
    while (accLen >= 8) {
      accLen -= 8;
      out[v++] = acc >>> accLen;
    }
  }
  if (accLen > 0) {
    out[v] = acc << (8 - accLen);
  }
  return outLen;
}

/** Decodes n values modulo q: a value which is not below q is rejected. */
export function modqDecode(
  x: Uint16Array,
  logn: number,
  input: Uint8Array,
): number {
  const n = 1 << logn;
  const inLen = ((n * 14) + 7) >> 3;
  if (inLen > input.length) return 0;
  let acc = 0;
  let accLen = 0;
  let u = 0;
  let v = 0;
  while (u < n) {
    acc = (acc << 8) | input[v++];
    accLen += 8;
    if (accLen >= 14) {
      accLen -= 14;
      const w = (acc >>> accLen) & 0x3fff;
      if (w >= Q) return 0;
      x[u++] = w;
    }
  }
  if ((acc & ((1 << accLen) - 1)) !== 0) return 0;
  return inLen;
}

/** Encodes n small signed values, `bits` bits each. */
export function trimI8Encode(
  out: Uint8Array,
  x: Int8Array,
  logn: number,
  bits: number,
): number {
  const n = 1 << logn;
  const maxv = (1 << (bits - 1)) - 1;
  const minv = -maxv;
  for (let u = 0; u < n; u++) {
    if (x[u] < minv || x[u] > maxv) return 0;
  }
  const outLen = ((n * bits) + 7) >> 3;
  if (outLen > out.length) return 0;
  let acc = 0;
  let accLen = 0;
  let v = 0;
  const mask = (1 << bits) - 1;
  for (let u = 0; u < n; u++) {
    acc = (acc << bits) | (x[u] & mask);
    accLen += bits;
    while (accLen >= 8) {
      accLen -= 8;
      out[v++] = acc >>> accLen;
    }
  }
  if (accLen > 0) {
    out[v] = acc << (8 - accLen);
  }
  return outLen;
}

/**
 * Decodes n small signed values, `bits` bits each: -2^(bits-1), which the
 * encoding does not produce, is rejected.
 */
export function trimI8Decode(
  x: Int8Array,
  logn: number,
  bits: number,
  input: Uint8Array,
): number {
  const n = 1 << logn;
  const inLen = ((n * bits) + 7) >> 3;
  if (inLen > input.length) return 0;
  let u = 0;
  let v = 0;
  let acc = 0;
  let accLen = 0;
  const mask1 = (1 << bits) - 1;
  const mask2 = 1 << (bits - 1);
  while (u < n) {
    acc = (acc << 8) | input[v++];
    accLen += 8;
    while (accLen >= bits && u < n) {
      accLen -= bits;
      let w = (acc >>> accLen) & mask1;
      w |= -(w & mask2);
      if (w === -mask2) return 0;
      x[u++] = w;
    }
  }
  if ((acc & ((1 << accLen) - 1)) !== 0) return 0;
  return inLen;
}

/**
 * Encodes the n coefficients of a signature with the compression of Falcon:
 * the sign, the low 7 bits, and the rest in unary.
 */
export function compEncode(
  out: Uint8Array,
  x: Int16Array,
  logn: number,
): number {
  const n = 1 << logn;
  for (let u = 0; u < n; u++) {
    if (x[u] < -2047 || x[u] > 2047) return 0;
  }
  let acc = 0;
  let accLen = 0;
  let v = 0;
  for (let u = 0; u < n; u++) {
    acc <<= 1;
    let t = x[u];
    if (t < 0) {
      t = -t;
      acc |= 1;
    }
    let w = t;
    acc <<= 7;
    acc |= w & 127;
    w >>>= 7;
    accLen += 8;
    acc <<= w + 1;
    acc |= 1;
    accLen += w + 1;
    while (accLen >= 8) {
      accLen -= 8;
      if (v >= out.length) return 0;
      out[v++] = acc >>> accLen;
    }
  }
  if (accLen > 0) {
    if (v >= out.length) return 0;
    out[v++] = acc << (8 - accLen);
  }
  return v;
}

/**
 * Decodes the n coefficients of a signature. An encoding which
 * {@link compEncode} does not produce is rejected (a value out of range,
 * minus zero, or padding bits which are not zero), so that a signature has
 * only one encoding.
 */
export function compDecode(
  x: Int16Array,
  logn: number,
  input: Uint8Array,
): number {
  const n = 1 << logn;
  const maxInLen = input.length;
  let acc = 0;
  let accLen = 0;
  let v = 0;
  for (let u = 0; u < n; u++) {
    if (v >= maxInLen) return 0;
    acc = (acc << 8) | input[v++];
    const b = acc >>> accLen;
    const s = b & 128;
    let m = b & 127;
    for (;;) {
      if (accLen === 0) {
        if (v >= maxInLen) return 0;
        acc = (acc << 8) | input[v++];
        accLen = 8;
      }
      accLen--;
      if (((acc >>> accLen) & 1) !== 0) break;
      m += 128;
      if (m > 2047) return 0;
    }
    if (s !== 0 && m === 0) return 0;
    x[u] = s !== 0 ? -m : m;
  }
  if ((acc & ((1 << accLen) - 1)) !== 0) return 0;
  return v;
}
