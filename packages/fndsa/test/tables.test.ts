import { assertEquals } from "@std/assert";
import { describe, it } from "@std/testing/bdd";

import { GM } from "../src/fft.ts";
import { primes } from "../src/keygen.ts";
import { COS_HEX, PRIMES } from "./vectors/tables.ts";

/**
 * The tables which the package computes instead of having them in its code
 * are the ones of the reference implementation, value for value: the key
 * pairs and the signatures depend on them.
 */
describe("tables", () => {
  it("should compute the small primes of the reference implementation", () => {
    // The primes are computed as they are needed: the first ones, which
    // FN-DSA-512 uses, then the ones which FN-DSA-1024 uses, then all. Other
    // tests may have generated a key pair before, in a runtime which runs
    // them together, so more primes than asked for may be there already.
    for (const count of [157, 308, 521]) {
      const got = primes(count);
      assertEquals(got.length, PRIMES.length);
      assertEquals(
        Array.from(got.subarray(0, 3 * count)),
        PRIMES.slice(0, 3 * count),
      );
    }
    // A call for fewer primes, or another one, gives the same table.
    assertEquals(Array.from(primes(157)), PRIMES);
    assertEquals(Array.from(primes()), PRIMES);
  });

  it("should compute the roots of the FFT of the reference implementation", () => {
    const view = new DataView(new ArrayBuffer(8));
    const cos = new Float64Array(513);
    for (let j = 0; j <= 512; j++) {
      for (let b = 0; b < 8; b++) {
        view.setUint8(
          b,
          parseInt(COS_HEX.substring(16 * j + 2 * b, 16 * j + 2 * b + 2), 16),
        );
      }
      cos[j] = view.getFloat64(0);
    }
    assertEquals(COS_HEX.length, 16 * 513);
    assertEquals(GM.length, 2048);
    // GM[2k] + i * GM[2k + 1] = exp(i * pi * brv(k) / 1024). The bits are
    // compared, so that -0 is not taken for 0.
    const bits = (x: number): bigint => {
      view.setFloat64(0, x);
      return view.getBigUint64(0);
    };
    assertEquals(bits(GM[0]), 0n);
    assertEquals(bits(GM[1]), 0n);
    for (let k = 1; k < 1024; k++) {
      let j = 0;
      for (let b = 0; b < 10; b++) {
        j |= ((k >> b) & 1) << (9 - b);
      }
      const re = j <= 512 ? cos[j] : -cos[1024 - j];
      const im = cos[j <= 512 ? 512 - j : j - 512];
      assertEquals(bits(GM[2 * k]), bits(re), `the real part of ${k}`);
      assertEquals(bits(GM[2 * k + 1]), bits(im), `the imaginary part of ${k}`);
    }
  });
});
