import { assertEquals } from "@std/assert";
import { describe, it } from "@std/testing/bdd";

import { HqcBase } from "../src/hqcBase.ts";
import { codeDecode, zeroDecoder } from "../src/hqcDecapsulator.ts";
import { codeEncode } from "../src/hqcEncapsulator.ts";
import { HQC_PARAMS } from "./params.ts";

// The concatenated code C: the shortened Reed-Solomon code as the external
// code and the duplicated Reed-Muller code as the internal code (HQC
// specifications v5.1, Section 3.5.1).
HQC_PARAMS.forEach((params) =>
  describe(`${params.name}: concatenated code`, () => {
    const core = params.core;
    const words = (params.n + 31) >>> 5;
    // the size of a duplicated Reed-Muller codeword in bits and in words
    const n2 = 128 * params.multiplicity;
    const blockWords = n2 / 32;

    const randomInt = (max: number) => {
      const rnd = new Uint32Array(1);
      globalThis.crypto.getRandomValues(rnd);
      return rnd[0] % max;
    };

    it("should decode a codeword", () => {
      const b = new HqcBase(core);
      const v = new Uint32Array(words);
      const m = new Uint8Array(params.k1);
      const decoded = new Uint8Array(params.k1);
      for (let i = 0; i < 10; i++) {
        globalThis.crypto.getRandomValues(m);
        codeEncode(core, b, v, m);
        // the codeword of the external code is systematic
        assertEquals(b._bufCdw.subarray(params.n1 - params.k1), m);
        codeDecode(core, b, decoded, v);
        assertEquals(decoded, m);
      }
      zeroDecoder(core);
    });

    // The internal code corrects less than 32 errors per copy in a block, and
    // the external code corrects t1 blocks which are decoded wrongly.
    it("should correct errors in every block and t1 blocks which are lost", () => {
      const b = new HqcBase(core);
      const v = new Uint32Array(words);
      const m = new Uint8Array(params.k1);
      const decoded = new Uint8Array(params.k1);
      for (let round = 0; round < 10; round++) {
        globalThis.crypto.getRandomValues(m);
        codeEncode(core, b, v, m);

        const lost = new Set<number>();
        while (lost.size < params.t1) {
          lost.add(randomInt(params.n1));
        }
        for (let block = 0; block < params.n1; block++) {
          const head = block * blockWords;
          if (lost.has(block)) {
            globalThis.crypto.getRandomValues(
              v.subarray(head, head + blockWords),
            );
            continue;
          }
          const positions = new Set<number>();
          while (positions.size < 32 * params.multiplicity - 1) {
            positions.add(randomInt(n2));
          }
          for (const pos of positions) {
            v[head + (pos >>> 5)] ^= 1 << (pos & 31);
          }
        }
        codeDecode(core, b, decoded, v);
        assertEquals(decoded, m);
      }
      zeroDecoder(core);
    });
  })
);
