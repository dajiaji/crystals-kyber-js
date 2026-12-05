import { assertEquals } from "@std/assert";
import { describe, it } from "@std/testing/bdd";

import { NistDrbg, withRandom } from "./drng.ts";
import { concat, type FnDsaSuite, parseKAT, testVectorPath } from "./utils.ts";

const NONCE_LEN = 40;

/**
 * Defines the test of a parameter set with the Known Answer Test values of
 * the round 3 submission of Falcon: 100 vectors, generated with the KAT
 * generator of NIST. See ./vectors/README.md.
 *
 * The test of each parameter set is in a file of its own, so that they run
 * in parallel.
 */
export function describeKat(p: FnDsaSuite): void {
  describe(`${p.name}: KAT vectors`, () => {
    it("should match expected values", async () => {
      const { seed, msg, pk, sk, sm } = parseKAT(
        await Deno.readTextFile(`${testVectorPath()}/${p.kat}`),
      );
      assertEquals(seed.length, 100);
      console.log(`${p.name} KAT test vector count: ${seed.length}`);

      let padded = 0;
      for (let i = 0; i < seed.length; i++) {
        // A signed message of the NIST API is
        //   the length of the signature (2 octets) || nonce || message ||
        //   signature,
        // where the signature is a header (0x20 + logn) and the compressed
        // s2. The same signature in the format of this package is
        //   header (0x30 + logn) || nonce || compressed s2.
        const sigLen = (sm[i][0] << 8) | sm[i][1];
        assertEquals(sm[i].length, 2 + NONCE_LEN + msg[i].length + sigLen);
        const nonce = sm[i].subarray(2, 2 + NONCE_LEN);
        assertEquals(
          sm[i].subarray(2 + NONCE_LEN, 2 + NONCE_LEN + msg[i].length),
          msg[i],
        );
        const esig = sm[i].subarray(2 + NONCE_LEN + msg[i].length);
        assertEquals(esig[0], 0x20 + p.logn);
        const compressed = concat(
          Uint8Array.of(0x30 + p.logn),
          nonce,
          esig.subarray(1),
        );

        // The way the vectors were generated: the random bit generator is
        // seeded with `seed`, then a key pair is generated from 48 octets
        // of it, and the message is signed with a nonce of 40 octets and a
        // seed of 48 octets.
        const drbg = new NistDrbg(seed[i]);
        await withRandom((buffer) => drbg.fill(buffer), async () => {
          const [pkActual, skActual] = await p.generateKeyPair();
          assertEquals(pkActual, pk[i]);
          assertEquals(skActual, sk[i]);

          const signer = await p.createSigner(skActual);
          const sig = await signer.sign(msg[i]);
          signer.destroy();
          assertEquals(sig.length, p.sig);
          // A signature of this package is padded with zeros to the fixed
          // size. One which is longer than that is not generated: another
          // one is sampled instead, which no vector has. It is at least
          // valid, and has the nonce of the vector.
          if (compressed.length <= p.sig) {
            const expected = new Uint8Array(p.sig);
            expected.set(compressed);
            assertEquals(sig, expected);
            padded++;
          } else {
            assertEquals(sig.subarray(1, 1 + NONCE_LEN), nonce);
          }
          const v = await p.createVerifier(pkActual);
          assertEquals(await v.verify(sig, msg[i]), true);
        });

        // The same key pair with the seed given explicitly.
        const drbg2 = new NistDrbg(seed[i]);
        const keySeed = new Uint8Array(48);
        drbg2.fill(keySeed);
        assertEquals(await p.deriveKeyPair(keySeed), [pk[i], sk[i]]);

        // The signature of the vector, which is not padded.
        const verifier = await p.createVerifier(pk[i]);
        assertEquals(await verifier.verify(compressed, msg[i]), true);
        compressed[compressed.length - 1] ^= 0x80;
        assertEquals(await verifier.verify(compressed, msg[i]), false);
      }
      // The signatures which fit in the fixed size: all of them but the one
      // of count = 82 of Falcon-1024, which is of 1281 octets.
      assertEquals(padded, p.katPadded);
    });
  });
}
