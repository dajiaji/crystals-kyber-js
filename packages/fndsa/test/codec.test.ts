import { assertEquals } from "@std/assert";
import { describe, it } from "@std/testing/bdd";

import {
  compDecode,
  compEncode,
  modqDecode,
  modqEncode,
  trimI8Decode,
  trimI8Encode,
} from "../src/codec.ts";

describe("codec", () => {
  for (const logn of [9, 10]) {
    const n = 1 << logn;

    it(`modq should round-trip (logn = ${logn})`, () => {
      const x = new Uint16Array(n);
      for (let i = 0; i < n; i++) x[i] = (i * 7919 + 12288) % 12289;
      const buf = new Uint8Array((n * 14 + 7) >> 3);
      assertEquals(modqEncode(buf, x, logn), buf.length);
      const y = new Uint16Array(n);
      assertEquals(modqDecode(y, logn, buf), buf.length);
      assertEquals(y, x);

      // A value which is not below q, and a buffer which is too short.
      x[5] = 12289;
      assertEquals(modqEncode(buf, x, logn), 0);
      x[5] = 0;
      assertEquals(modqEncode(buf.subarray(1), x, logn), 0);
      assertEquals(modqDecode(y, logn, buf.subarray(1)), 0);
    });

    it(`trimI8 should round-trip (logn = ${logn})`, () => {
      for (const bits of [5, 6, 8]) {
        const max = (1 << (bits - 1)) - 1;
        const x = new Int8Array(n);
        for (let i = 0; i < n; i++) x[i] = (i * 37) % (2 * max + 1) - max;
        const buf = new Uint8Array((n * bits + 7) >> 3);
        assertEquals(trimI8Encode(buf, x, logn, bits), buf.length);
        const y = new Int8Array(n);
        assertEquals(trimI8Decode(y, logn, bits, buf), buf.length);
        assertEquals(y, x);

        // Out of the range.
        if (bits < 8) {
          x[3] = max + 1;
          assertEquals(trimI8Encode(buf, x, logn, bits), 0);
        }
        x[3] = -max - 1;
        assertEquals(trimI8Encode(buf, x, logn, bits), 0);
      }
    });

    it(`comp should round-trip (logn = ${logn})`, () => {
      const x = new Int16Array(n);
      for (let i = 0; i < n; i++) x[i] = ((i * 53) % 601) - 300;
      x[0] = 2047;
      x[1] = -2047;
      x[2] = 0;
      const buf = new Uint8Array(4 * n);
      const len = compEncode(buf, x, logn);
      assertEquals(len > 0, true);
      const y = new Int16Array(n);
      assertEquals(compDecode(y, logn, buf.subarray(0, len)), len);
      assertEquals(y, x);

      // Out of the range, a buffer which is too short and a truncated input.
      x[4] = 2048;
      assertEquals(compEncode(buf, x, logn), 0);
      x[4] = 0;
      assertEquals(compEncode(buf.subarray(0, len - 1), x, logn), 0);
      assertEquals(compDecode(y, logn, buf.subarray(0, len - 1)), 0);
    });

    it(`comp should reject what it does not encode (logn = ${logn})`, () => {
      const y = new Int16Array(n);
      // Minus zero: the sign, seven zero bits, and the end of the unary part.
      const minusZero = new Uint8Array(2 * n).fill(0x80);
      assertEquals(compDecode(y, logn, minusZero), 0);
      // A unary part which is too long.
      assertEquals(compDecode(y, logn, new Uint8Array(4 * n)), 0);
      // Padding bits which are not zero.
      // 9 bits for each coefficient but the first one, which takes 10, so
      // that the last octet has 7 padding bits.
      const x = new Int16Array(n).fill(1);
      x[0] = 128;
      const buf = new Uint8Array(4 * n);
      const len = compEncode(buf, x, logn);
      assertEquals(len, ((9 * n + 1) >> 3) + 1);
      assertEquals(compDecode(y, logn, buf.subarray(0, len)), len);
      buf[len - 1] |= 1;
      assertEquals(compDecode(y, logn, buf.subarray(0, len)), 0);
    });
  }
});
