import { assertEquals, assertRejects } from "@std/assert";
import { describe, it } from "@std/testing/bdd";

import { MlDsaError } from "../mod.ts";
import {
  getSuite,
  hexToBytes,
  type MlDsaSuite,
  PARAMETER_SETS,
  signMu,
  testVectorPath,
  verifyMu,
} from "./utils.ts";

// The vectors published by Project Wycheproof (C2SP/wycheproof), which
// was started by Google. See ./vectors/wycheproof/README.md.

interface SignTest {
  tcId: number;
  comment: string;
  msg?: string;
  ctx?: string;
  rnd?: string;
  mu?: string;
  sig: string;
  result: "valid" | "invalid";
  flags: string[];
}

interface SignGroup {
  privateSeed?: string;
  privateKey?: string;
  // null if the private key is malformed
  publicKey: string | null;
  tests: SignTest[];
}

interface VerifyTest {
  tcId: number;
  comment: string;
  msg: string;
  ctx?: string;
  sig: string;
  result: "valid" | "invalid";
  flags: string[];
}

interface VerifyGroup {
  publicKey: string;
  tests: VerifyTest[];
}

interface TestFile<G> {
  algorithm: string;
  numberOfTests: number;
  testGroups: G[];
}

async function load<G>(
  parameterSet: string,
  kind: string,
): Promise<TestFile<G>> {
  const size = parameterSet.substring("ML-DSA-".length);
  const data = await Deno.readTextFile(
    `${testVectorPath()}/wycheproof/mldsa_${size}_${kind}_test.json`,
  );
  const file: TestFile<G> = JSON.parse(data);
  assertEquals(file.algorithm, parameterSet);
  return file;
}

PARAMETER_SETS.forEach((parameterSet) =>
  describe(`Wycheproof ${parameterSet}`, () => {
    // Signs with a private key and compares to the expected signatures.
    async function runSignTests(
      kind: string,
      getPrivateKey: (
        group: SignGroup,
        suite: MlDsaSuite,
      ) => Promise<Uint8Array>,
    ) {
      const suite = getSuite(parameterSet);
      const file = await load<SignGroup>(parameterSet, kind);
      let count = 0;
      let invalid = 0;
      for (const group of file.testGroups) {
        for (const t of group.tests) {
          const label = `tcId ${t.tcId}: ${t.comment}`;
          const context = t.ctx === undefined ? undefined : hexToBytes(t.ctx);
          const rnd = t.rnd === undefined
            ? new Uint8Array(32)
            : hexToBytes(t.rnd);
          const expected = hexToBytes(t.sig);
          count++;
          if (t.result === "invalid") {
            invalid++;
            // a malformed private key is rejected when the signer is created
            await assertRejects(
              async () => {
                const sk = await getPrivateKey(group, suite);
                const signer = await suite.createSigner(sk);
                await signer.sign(hexToBytes(t.msg as string), {
                  context,
                  seed: rnd,
                });
              },
              MlDsaError,
              undefined,
              label,
            );
            continue;
          }
          const sk = await getPrivateKey(group, suite);
          const signer = await suite.createInternalSigner(sk);
          const verifier = await suite.createVerifier(
            hexToBytes(group.publicKey as string),
          );
          if (t.msg !== undefined) {
            const msg = hexToBytes(t.msg);
            const sig = await signer.sign(msg, { context, seed: rnd });
            assertEquals(sig, expected, label);
            assertEquals(
              await verifier.verify(sig, msg, { context }),
              true,
              label,
            );
          }
          if (t.mu !== undefined) {
            const mu = hexToBytes(t.mu);
            const sig = signMu(signer, mu, rnd);
            assertEquals(sig, expected, label);
            assertEquals(verifyMu(verifier, sig, mu), true, label);
          }
        }
      }
      console.log(
        `Wycheproof ${parameterSet} ${kind} test vector count: ${count} (${invalid} invalid)`,
      );
      assertEquals(count, file.numberOfTests);
    }

    it("should pass the sign_seed tests", async () => {
      // the seed is the private key
      await runSignTests("sign_seed", async (group, suite) => {
        const [pk, sk] = await suite.deriveKeyPair(
          hexToBytes(group.privateSeed as string),
        );
        assertEquals(pk, hexToBytes(group.publicKey as string));
        return sk;
      });
    });

    it("should pass the sign_noseed tests", async () => {
      await runSignTests(
        "sign_noseed",
        // the private key in the expanded form
        (group) => Promise.resolve(hexToBytes(group.privateKey as string)),
      );
    });

    it("should pass the verify tests", async () => {
      const suite = getSuite(parameterSet);
      const file = await load<VerifyGroup>(parameterSet, "verify");
      let count = 0;
      let invalid = 0;
      for (const group of file.testGroups) {
        const pk = hexToBytes(group.publicKey);
        if (pk.length !== suite.pk) {
          // A public key of an incorrect length is rejected when the
          // verifier is created, so there is nothing to verify with.
          await assertRejects(
            () => suite.createVerifier(pk),
            MlDsaError,
            "invalid public key",
          );
          for (const t of group.tests) {
            const label = `tcId ${t.tcId}: ${t.comment}`;
            assertEquals(t.result, "invalid", label);
            assertEquals(t.flags, ["IncorrectPublicKeyLength"], label);
            invalid++;
            count++;
          }
          continue;
        }
        const verifier = await suite.createVerifier(pk);
        for (const t of group.tests) {
          const label = `tcId ${t.tcId}: ${t.comment}`;
          const context = t.ctx === undefined ? undefined : hexToBytes(t.ctx);
          const sig = hexToBytes(t.sig);
          const msg = hexToBytes(t.msg);
          if (t.flags.includes("InvalidContext")) {
            // Only a context that is too long is reported as an error.
            assertEquals(t.result, "invalid", label);
            await assertRejects(
              () => verifier.verify(sig, msg, { context }),
              MlDsaError,
              "context must be at most 255 bytes in length",
              label,
            );
          } else {
            // Anything else, including a signature of an incorrect length,
            // has to give false without rejecting.
            const actual = await verifier.verify(sig, msg, { context });
            assertEquals(actual, t.result === "valid", label);
          }
          if (t.result === "invalid") invalid++;
          count++;
        }
      }
      console.log(
        `Wycheproof ${parameterSet} verify test vector count: ${count} (${invalid} invalid)`,
      );
      assertEquals(count, file.numberOfTests);
    });
  })
);
