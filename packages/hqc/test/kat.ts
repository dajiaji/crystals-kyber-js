import { assertEquals } from "@std/assert";
import { describe, it } from "@std/testing/bdd";

import { NistDrbg, withRandom } from "./drng.ts";
import type { HqcTestParams } from "./params.ts";
import { concat, parseKAT, testVectorPath } from "./utils.ts";

/**
 * Defines the test of a parameter set with the official Known Answer Test
 * values of the HQC team: 100 vectors, generated with the KAT generator of
 * NIST. See ./vectors/README.md.
 *
 * The test of each parameter set is in a file of its own, so that they run
 * in parallel.
 */
export function describeKat(params: HqcTestParams): void {
  describe(`${params.name}: KAT vectors`, () => {
    it("should match expected values", async () => {
      const { seed, pk, sk, ct, ss } = parseKAT(
        await Deno.readTextFile(
          `${testVectorPath()}/kat/${params.dir}/PQCkemKAT_32.rsp`,
        ),
      );
      assertEquals(seed.length, 100);
      console.log(`${params.name} KAT test vector count: ${seed.length}`);

      for (let i = 0; i < seed.length; i++) {
        // The way the vectors were generated: the random bit generator is
        // seeded with `seed`, then a key pair is generated, a shared secret
        // is encapsulated and it is decapsulated.
        const drbg = new NistDrbg(seed[i]);
        await withRandom((buffer) => drbg.fill(buffer), async () => {
          const [pkActual, skActual] = await params.generateKeyPair();
          assertEquals(pkActual, pk[i]);
          assertEquals(skActual, sk[i]);

          const sender = await params.createEncapsulator(pkActual);
          const [ctActual, ssEncapActual] = await sender.encap();
          assertEquals(ctActual, ct[i]);
          assertEquals(ssEncapActual, ss[i]);
        });

        const recipient = await params.createDecapsulator(sk[i]);
        assertEquals(await recipient.decap(ct[i]), ss[i]);
        recipient.destroy();

        // The same vector with the values given explicitly. The
        // decapsulation key is the 32-octet seed which the key pair is
        // derived from, and the encapsulation takes m || salt, which the
        // generator draws one by one after that seed.
        const drbg2 = new NistDrbg(seed[i]);
        const seedKem = new Uint8Array(32);
        const m = new Uint8Array(params.k1);
        const salt = new Uint8Array(16);
        drbg2.fill(seedKem);
        drbg2.fill(m);
        drbg2.fill(salt);
        assertEquals(seedKem, sk[i]);

        assertEquals(await params.deriveKeyPair(seedKem), [pk[i], sk[i]]);
        const sender = await params.createEncapsulator(pk[i]);
        assertEquals(await sender.encap({ seed: concat(m, salt) }), [
          ct[i],
          ss[i],
        ]);

        // The same key pair, generated for a decapsulator which keeps it:
        // for a tenth of the vectors, as it takes the same path.
        if (i % 10 === 0) {
          const drbg3 = new NistDrbg(seed[i]);
          const [pkGenerated, generated] = await withRandom(
            (buffer) => drbg3.fill(buffer),
            () => params.generateDecapsulator(),
          );
          assertEquals(pkGenerated, pk[i]);
          assertEquals(await generated.decap(ct[i]), ss[i]);
          generated.destroy();
        }
      }
    });
  });
}
