import { assertEquals } from "@std/assert";
import { describe, it } from "@std/testing/bdd";

import {
  createTestableSlhDsa,
  hexToBytes,
  type ParameterSet,
  testVectorPath,
} from "./utils.ts";

// The vectors published by NIST for the Automated Cryptographic Validation
// Protocol (ACVP). See ./vectors/acvp/README.md.

interface KeyGenTest {
  tcId: number;
  skSeed: string;
  skPrf: string;
  pkSeed: string;
  pk: string;
  sk: string;
}

interface SigGenTest {
  tcId: number;
  message: string;
  context?: string;
  additionalRandomness?: string;
  pk: string;
  sk: string;
  signature: string;
}

interface SigVerTest {
  tcId: number;
  testPassed: boolean;
  message: string;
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
  tests: T[];
}

async function loadGroups<T>(
  name: string,
  parameterSet: string,
): Promise<TestGroup<T>[]> {
  const data = await Deno.readTextFile(
    `${testVectorPath()}/acvp/${name}.json`,
  );
  const groups: TestGroup<T>[] = JSON.parse(data).testGroups;
  return groups.filter((group) => group.parameterSet === parameterSet);
}

export interface AcvpOptions {
  /**
   * The number of the key pairs of keyGen to derive. All of them by default.
   */
  keyGen?: number;
  /**
   * The number of the tests of sigGen to generate the signature for, taken
   * from the test groups in turn. For the rest of them, the expected
   * signature is only verified. All of them by default.
   */
  sigGen?: number;
}

/**
 * Defines the tests with the ACVP vectors of a parameter set. Each parameter
 * set has a test file of its own, so that they run in parallel.
 *
 * Key generation and signing of SLH-DSA are slow, and about ten times slower
 * when the test coverage is measured, as `deno task test` does. So the tests
 * which run by default limit them with the options: signing once takes about
 * a minute there with a parameter set for small signatures. Verification is
 * fast, and is always done for all the vectors. See ./acvp_full.ts for the
 * tests without the limits.
 */
export function describeAcvp(
  parameterSet: ParameterSet,
  opts: AcvpOptions = {},
): void {
  const keyGenLimit = opts.keyGen ?? Infinity;
  const sigGenLimit = opts.sigGen ?? Infinity;

  describe(`ACVP ${parameterSet}`, () => {
    describe("SLH-DSA-keyGen-FIPS205", () => {
      it("should derive the expected key pairs", async () => {
        const groups = await loadGroups<KeyGenTest>(
          "SLH-DSA-keyGen-FIPS205",
          parameterSet,
        );
        const ctx = createTestableSlhDsa(parameterSet);
        let count = 0;
        for (const group of groups) {
          for (const t of group.tests) {
            if (count >= keyGenLimit) break;
            const seed = hexToBytes(t.skSeed + t.skPrf + t.pkSeed);
            const [pk, sk] = await ctx.deriveKeyPair(seed);
            assertEquals(pk, hexToBytes(t.pk), `tcId ${t.tcId}: pk`);
            assertEquals(sk, hexToBytes(t.sk), `tcId ${t.tcId}: sk`);
            count++;
          }
        }
        assertEquals(count, Math.min(keyGenLimit, 10));
      });
    });

    describe("SLH-DSA-sigGen-FIPS205", () => {
      it("should generate the expected signatures", async () => {
        const groups = await loadGroups<SigGenTest>(
          "SLH-DSA-sigGen-FIPS205",
          parameterSet,
        );
        const ctx = createTestableSlhDsa(parameterSet);
        // The tests to generate the signature for: the first one of each
        // test group, then the second one of each, and so on.
        const toGenerate = new Set<SigGenTest>();
        for (let i = 0; i < 7; i++) {
          for (const group of groups) {
            if (toGenerate.size < sigGenLimit && i < group.tests.length) {
              toGenerate.add(group.tests[i]);
            }
          }
        }
        let count = 0;
        let generated = 0;
        for (const group of groups) {
          for (const t of group.tests) {
            const label = `tgId ${group.tgId}, tcId ${t.tcId}`;
            const sk = hexToBytes(t.sk);
            const pk = hexToBytes(t.pk);
            const msg = hexToBytes(t.message);
            const addrnd = group.deterministic
              ? undefined
              : hexToBytes(t.additionalRandomness as string);
            const expected = hexToBytes(t.signature);
            const generate = toGenerate.has(t);
            if (group.signatureInterface === "external") {
              const context = hexToBytes(t.context as string);
              if (generate) {
                const sig = await ctx.sign(
                  sk,
                  msg,
                  addrnd === undefined
                    ? { context, deterministic: true }
                    : { context, seed: addrnd },
                );
                assertEquals(sig, expected, label);
              }
              assertEquals(
                await ctx.verify(pk, expected, msg, { context }),
                true,
                label,
              );
            } else {
              if (generate) {
                const sig = ctx.signInternal(sk, msg, addrnd);
                assertEquals(sig, expected, label);
              }
              assertEquals(ctx.verifyInternal(pk, expected, msg), true, label);
            }
            if (generate) generated++;
            count++;
          }
        }
        console.log(
          `ACVP sigGen ${parameterSet}: ${generated} signatures generated, ${count} verified`,
        );
        // 7 tests for each of deterministic / hedged and external / internal
        assertEquals(count, 28);
        assertEquals(generated, Math.min(sigGenLimit, 28));
      });
    });

    describe("SLH-DSA-sigVer-FIPS205", () => {
      it("should accept or reject the signatures as expected", async () => {
        const groups = await loadGroups<SigVerTest>(
          "SLH-DSA-sigVer-FIPS205",
          parameterSet,
        );
        const ctx = createTestableSlhDsa(parameterSet);
        let count = 0;
        let rejected = 0;
        for (const group of groups) {
          for (const t of group.tests) {
            const label = `tgId ${group.tgId}, tcId ${t.tcId}: ${t.reason}`;
            const pk = hexToBytes(t.pk);
            const sig = hexToBytes(t.signature);
            const msg = hexToBytes(t.message);
            const actual = group.signatureInterface === "external"
              ? await ctx.verify(pk, sig, msg, {
                context: hexToBytes(t.context as string),
              })
              : ctx.verifyInternal(pk, sig, msg);
            assertEquals(actual, t.testPassed, label);
            if (!t.testPassed) rejected++;
            count++;
          }
        }
        // 14 tests for each of external / internal
        assertEquals(count, 28);
        assertEquals(rejected, 24);
      });
    });
  });
}
