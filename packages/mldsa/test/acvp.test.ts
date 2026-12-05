import { assertEquals } from "@std/assert";
import { describe, it } from "@std/testing/bdd";

import {
  getSuite,
  hexToBytes,
  signInternal,
  signMu,
  testVectorPath,
  verifyInternal,
  verifyMu,
} from "./utils.ts";

// The vectors published by NIST for the Automated Cryptographic Validation
// Protocol (ACVP). See ./vectors/acvp/README.md.

interface KeyGenTest {
  tcId: number;
  seed: string;
  pk: string;
  sk: string;
}

interface SigGenTest {
  tcId: number;
  message?: string;
  mu?: string;
  context?: string;
  rnd?: string;
  pk: string;
  sk: string;
  signature: string;
}

interface SigVerTest {
  tcId: number;
  testPassed: boolean;
  message?: string;
  mu?: string;
  context?: string;
  pk: string;
  signature: string;
  reason: string;
}

interface TestGroup<T> {
  tgId: number;
  parameterSet: string;
  deterministic?: boolean;
  signatureInterface?: "external" | "internal";
  preHash?: "pure" | "preHash" | "none";
  externalMu?: boolean;
  tests: T[];
}

async function loadGroups<T>(name: string): Promise<TestGroup<T>[]> {
  const data = await Deno.readTextFile(
    `${testVectorPath()}/acvp/${name}.json`,
  );
  return JSON.parse(data).testGroups;
}

describe("ACVP", () => {
  describe("ML-DSA-keyGen-FIPS204", () => {
    it("should derive the expected key pairs", async () => {
      const groups = await loadGroups<KeyGenTest>("ML-DSA-keyGen-FIPS204");
      let count = 0;
      for (const group of groups) {
        const suite = getSuite(group.parameterSet);
        for (const t of group.tests) {
          const seed = hexToBytes(t.seed);
          const [pk, sk] = await suite.deriveKeyPair(seed);
          assertEquals(pk, hexToBytes(t.pk), `tcId ${t.tcId}: pk`);
          // the private key is the seed, and the vector has the expanded form
          assertEquals(sk, seed, `tcId ${t.tcId}: seed`);
          assertEquals(
            await suite.expandPrivateKey(sk),
            hexToBytes(t.sk),
            `tcId ${t.tcId}: sk`,
          );
          count++;
        }
      }
      console.log(`ACVP keyGen test vector count: ${count}`);
      assertEquals(count, 75);
    });
  });

  describe("ML-DSA-sigGen-FIPS204", () => {
    it("should generate the expected signatures", async () => {
      const groups = await loadGroups<SigGenTest>("ML-DSA-sigGen-FIPS204");
      let count = 0;
      let skipped = 0;
      for (const group of groups) {
        // HashML-DSA is not supported.
        if (group.preHash === "preHash") {
          skipped += group.tests.length;
          continue;
        }
        const suite = getSuite(group.parameterSet);
        for (const t of group.tests) {
          const label = `tgId ${group.tgId}, tcId ${t.tcId}`;
          const signer = await suite.createInternalSigner(hexToBytes(t.sk));
          const verifier = await suite.createVerifier(hexToBytes(t.pk));
          const rnd = group.deterministic
            ? new Uint8Array(32)
            : hexToBytes(t.rnd as string);
          const expected = hexToBytes(t.signature);
          if (group.signatureInterface === "external") {
            const msg = hexToBytes(t.message as string);
            const context = hexToBytes(t.context as string);
            const sig = await signer.sign(msg, { context, seed: rnd });
            assertEquals(sig, expected, label);
            assertEquals(
              await verifier.verify(sig, msg, { context }),
              true,
              label,
            );
          } else if (group.externalMu) {
            const mu = hexToBytes(t.mu as string);
            const sig = signMu(signer, mu, rnd);
            assertEquals(sig, expected, label);
            assertEquals(verifyMu(verifier, sig, mu), true, label);
          } else {
            const msg = hexToBytes(t.message as string);
            const sig = signInternal(signer, hexToBytes(t.pk), msg, rnd);
            assertEquals(sig, expected, label);
            assertEquals(verifyInternal(verifier, sig, msg), true, label);
          }
          count++;
        }
      }
      console.log(
        `ACVP sigGen test vector count: ${count} (${skipped} HashML-DSA vectors skipped)`,
      );
      assertEquals(count, 270);
      assertEquals(skipped, 90);
    });
  });

  describe("ML-DSA-sigVer-FIPS204", () => {
    it("should accept or reject the signatures as expected", async () => {
      const groups = await loadGroups<SigVerTest>("ML-DSA-sigVer-FIPS204");
      let count = 0;
      let skipped = 0;
      let rejected = 0;
      for (const group of groups) {
        // HashML-DSA is not supported.
        if (group.preHash === "preHash") {
          skipped += group.tests.length;
          continue;
        }
        const suite = getSuite(group.parameterSet);
        for (const t of group.tests) {
          const label = `tgId ${group.tgId}, tcId ${t.tcId}: ${t.reason}`;
          const verifier = await suite.createVerifier(hexToBytes(t.pk));
          const sig = hexToBytes(t.signature);
          let actual: boolean;
          if (group.signatureInterface === "external") {
            actual = await verifier.verify(
              sig,
              hexToBytes(t.message as string),
              { context: hexToBytes(t.context as string) },
            );
          } else if (group.externalMu) {
            actual = verifyMu(verifier, sig, hexToBytes(t.mu as string));
          } else {
            actual = verifyInternal(
              verifier,
              sig,
              hexToBytes(t.message as string),
            );
          }
          assertEquals(actual, t.testPassed, label);
          if (!t.testPassed) rejected++;
          count++;
        }
      }
      console.log(
        `ACVP sigVer test vector count: ${count} (${rejected} to be rejected, ${skipped} HashML-DSA vectors skipped)`,
      );
      assertEquals(count, 135);
      assertEquals(skipped, 45);
    });
  });
});
