import { assertEquals, assertRejects } from "@std/assert";
import { afterEach, describe, it } from "@std/testing/bdd";

import { HqcError } from "../mod.ts";
import type { WebCryptoOption } from "../mod.ts";
import { HQC_PARAMS } from "./params.ts";

// Nothing specifies HQC in the Web Cryptography API so far, so the option
// has no effect: it is taken and validated, and this implementation runs.

type Fn = (...args: unknown[]) => Promise<unknown>;
const proto = Object.getPrototypeOf(globalThis.crypto.subtle) as Record<
  string,
  Fn | undefined
>;
// What a delegation would call.
const METHODS = [
  "importKey",
  "generateKey",
  "encapsulateBits",
  "decapsulateBits",
  "encapsulateKey",
  "decapsulateKey",
];
const originals = METHODS.map((method) => proto[method]);

/** Counts the calls of the methods which the runtime has. */
function watch(): { calls: number } {
  const counter = { calls: 0 };
  METHODS.forEach((method, i) => {
    const original = originals[i];
    if (typeof original !== "function") return;
    proto[method] = function (this: SubtleCrypto, ...args: unknown[]) {
      counter.calls++;
      return original.apply(this, args);
    };
  });
  return counter;
}

describe("useWebCrypto", () => {
  afterEach(() => {
    METHODS.forEach((method, i) => {
      if (originals[i] !== undefined) proto[method] = originals[i];
    });
  });

  HQC_PARAMS.forEach((params) =>
    describe(params.name, () => {
      it("should reject an invalid option", async () => {
        const [pk, sk] = await params.generateKeyPair();
        for (const value of ["yes", "AUTO", "", 0, 1, {}]) {
          const invalid = { useWebCrypto: value as unknown as boolean };
          for (
            const f of [
              () => params.createEncapsulator(pk, invalid),
              () => params.createDecapsulator(sk, invalid),
              () => params.generateDecapsulator(invalid),
            ]
          ) {
            await assertRejects(
              f,
              HqcError,
              'useWebCrypto must be a boolean or "auto"',
            );
          }
        }
      });

      it("should give the same results whatever the option is", async () => {
        const [pk, sk] = await params.generateKeyPair();
        const seed = new Uint8Array(params.k1 + 16).map((_, i) => 0x3c ^ i);
        const expected = await (await params.createEncapsulator(pk)).encap({
          seed,
        });
        const options = [false, true, "auto", undefined, null] as (
          | WebCryptoOption
          | undefined
        )[];
        for (const useWebCrypto of options) {
          const opts = { useWebCrypto };
          const sender = await params.createEncapsulator(pk, opts);
          assertEquals(
            await sender.encap({ seed }),
            expected,
            `${useWebCrypto}`,
          );
          const [ct, ss] = await sender.encap();
          const recipient = await params.createDecapsulator(sk, opts);
          assertEquals(await recipient.decap(ct), ss);
          assertEquals(await recipient.decap(expected[0]), expected[1]);
          recipient.destroy();

          const [gPk, generated] = await params.generateDecapsulator(opts);
          const [gCt, gSs] = await (await params.createEncapsulator(gPk, opts))
            .encap();
          assertEquals(await generated.decap(gCt), gSs);
          generated.destroy();
        }
      });

      it("should not call the Web Cryptography API of the runtime", async () => {
        const counter = watch();
        const [pk, sk] = await params.generateKeyPair();
        for (const useWebCrypto of [true, "auto"] as WebCryptoOption[]) {
          const opts = { useWebCrypto };
          const sender = await params.createEncapsulator(pk, opts);
          const [ct, ss] = await sender.encap();
          const recipient = await params.createDecapsulator(sk, opts);
          assertEquals(await recipient.decap(ct), ss);
          recipient.destroy();
          (await params.generateDecapsulator(opts))[1].destroy();
        }
        assertEquals(counter.calls, 0);
      });
    })
  );
});
