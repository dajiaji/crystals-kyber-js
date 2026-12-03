import { assertEquals, assertRejects } from "@std/assert";
import { afterEach, describe, it } from "@std/testing/bdd";

import { MlDsaError } from "../mod.ts";
import type { WebCryptoOption } from "../mod.ts";
import { nativeByDefault } from "../src/native.ts";
import { internals, PARAMETER_SETS, SUITES } from "./utils.ts";

const PARAMS = PARAMETER_SETS.map((name) => SUITES[name]);
const OPTIONS: WebCryptoOption[] = [false, true, "auto"];

const msg = new TextEncoder().encode("hello native");
const context = new TextEncoder().encode("ctx");

/** Whether the runtime implements ML-DSA in the Web Cryptography API. */
async function hasNative(name: string, pk: Uint8Array): Promise<boolean> {
  try {
    await crypto.subtle.importKey(
      "raw-public" as "raw",
      pk as Uint8Array<ArrayBuffer>,
      { name },
      false,
      ["verify"],
    );
    return true;
  } catch {
    return false;
  }
}

type Method = "importKey" | "sign" | "verify";
const proto = SubtleCrypto.prototype as unknown as Record<
  Method,
  (...args: unknown[]) => Promise<unknown>
>;
const originals = {
  importKey: proto.importKey,
  sign: proto.sign,
  verify: proto.verify,
};

/** Counts the ML-DSA calls of a SubtleCrypto method, optionally faking them. */
function stub(
  method: Method,
  fake?: (args: unknown[]) => Promise<unknown>,
): { calls: number } {
  const counter = { calls: 0 };
  const original = originals[method];
  proto[method] = function (this: SubtleCrypto, ...args: unknown[]) {
    const alg = method === "importKey" ? args[2] : args[0];
    const name = (alg as { name?: string }).name ?? "";
    if (!name.startsWith("ML-DSA-")) return original.apply(this, args);
    counter.calls++;
    return fake === undefined ? original.apply(this, args) : fake(args);
  };
  return counter;
}

describe("useWebCrypto", () => {
  afterEach(() => {
    for (const method of Object.keys(originals) as Method[]) {
      proto[method] = originals[method];
    }
  });

  describe("nativeByDefault", () => {
    it("should be true for the runtimes other than Node.js", () => {
      assertEquals(nativeByDefault({}), true);
      const node = { versions: { node: "24.3.0" } };
      // Bun and Deno have process.versions.node as well
      assertEquals(nativeByDefault({ process: node, Bun: {} }), true);
      assertEquals(nativeByDefault({ process: node, Deno: {} }), true);
      // so do LLRT ("0.0.0") and Cloudflare Workers
      const llrt = { versions: { node: "0.0.0", llrt: "0.10.0-beta" } };
      assertEquals(nativeByDefault({ process: llrt }), true);
      const navigator = { userAgent: "Cloudflare-Workers" };
      assertEquals(nativeByDefault({ process: node, navigator }), true);
      // Cloudflare Workers without navigator (no_global_navigator)
      const Cloudflare = { compatibilityFlags: {} };
      assertEquals(nativeByDefault({ process: node, Cloudflare }), true);
    });

    it("should be false for Node.js which warns of ML-DSA", () => {
      for (const v of ["22.20.0", "24.22.3", "25.9.0", "26.0.0", "26.11.1"]) {
        assertEquals(
          nativeByDefault({ process: { versions: { node: v } } }),
          false,
          v,
        );
        // Node.js has navigator.userAgent as well
        const navigator = { userAgent: `Node.js/${v.split(".")[0]}` };
        assertEquals(
          nativeByDefault({ process: { versions: { node: v } }, navigator }),
          false,
          v,
        );
      }
    });

    it("should be true for Node.js which does not warn of ML-DSA", () => {
      for (const v of ["24.23.0", "24.30.1", "26.12.0", "26.14.0", "27.0.0"]) {
        assertEquals(
          nativeByDefault({ process: { versions: { node: v } } }),
          true,
          v,
        );
      }
    });
  });

  PARAMS.forEach((p) =>
    describe(`${p.name} with useWebCrypto`, () => {
      it("should reject an invalid option", async () => {
        const [pk, sk] = await p.generateKeyPair();
        const invalid = { useWebCrypto: "yes" as unknown as boolean };
        await assertRejects(() => p.createSigner(sk, invalid), MlDsaError);
        await assertRejects(() => p.createVerifier(pk, invalid), MlDsaError);
      });

      for (const option of OPTIONS) {
        describe(`${option}`, () => {
          const opts = { useWebCrypto: option };

          it("should interoperate with this implementation", async () => {
            const [pk, sk] = await p.generateKeyPair();
            const signer = await p.createSigner(sk, opts);
            const verifier = await p.createVerifier(pk, opts);
            const js = {
              signer: await p.createSigner(sk, { useWebCrypto: false }),
              verifier: await p.createVerifier(pk, { useWebCrypto: false }),
            };
            for (const o of [{}, { context }]) {
              const sig = await signer.sign(msg, o);
              assertEquals(sig.byteLength, p.sig);
              assertEquals(await verifier.verify(sig, msg, o), true);
              assertEquals(await js.verifier.verify(sig, msg, o), true);
              const jsSig = await js.signer.sign(msg, o);
              assertEquals(await verifier.verify(jsSig, msg, o), true);
            }
            signer.destroy();
            js.signer.destroy();
          });

          it("should reject what is not signed", async () => {
            const [pk, sk] = await p.generateKeyPair();
            const signer = await p.createSigner(sk, opts);
            const verifier = await p.createVerifier(pk, opts);
            const sig = await signer.sign(msg, { context });
            const other = new TextEncoder().encode("hello native?");
            const modified = sig.slice();
            modified[0] ^= 1;
            assertEquals(await verifier.verify(sig, other, { context }), false);
            assertEquals(await verifier.verify(sig, msg), false);
            assertEquals(
              await verifier.verify(modified, msg, { context }),
              false,
            );
            assertEquals(
              await verifier.verify(sig.subarray(1), msg, { context }),
              false,
            );
            // and it still accepts the signature
            assertEquals(await verifier.verify(sig, msg, { context }), true);
            signer.destroy();
          });

          it("should use the message as it is when called", async () => {
            const [pk, sk] = await p.generateKeyPair();
            const signer = await p.createSigner(sk, opts);
            const verifier = await p.createVerifier(pk, opts);
            const js = await p.createVerifier(pk, { useWebCrypto: false });
            for (const o of [{}, { context }]) {
              // reuse the buffer right after the call
              const buf = msg.slice();
              const signing = signer.sign(buf, o);
              buf.fill(0);
              const sig = await signing;
              assertEquals(await js.verify(sig, msg, o), true);
              buf.set(msg);
              const verifying = verifier.verify(sig, buf, o);
              buf.fill(0);
              assertEquals(await verifying, true);
            }
            signer.destroy();
          });

          it("should sign with a seed as this implementation does", async () => {
            const [_pk, sk] = await p.generateKeyPair();
            const signer = await p.createSigner(sk, opts);
            const js = await p.createSigner(sk, { useWebCrypto: false });
            const seed = crypto.getRandomValues(new Uint8Array(32));
            assertEquals(
              await signer.sign(msg, { seed, context }),
              await js.sign(msg, { seed, context }),
            );
            signer.destroy();
            js.destroy();
          });

          it("should accept a private key in the expanded form", async () => {
            const [pk, seed] = await p.generateKeyPair();
            const signer = await p.createSigner(
              await p.expandPrivateKey(seed),
              opts,
            );
            const verifier = await p.createVerifier(pk, opts);
            assertEquals(
              await verifier.verify(await signer.sign(msg), msg),
              true,
            );
            signer.destroy();
          });

          it("should make sign reject after destroy", async () => {
            const [_pk, sk] = await p.generateKeyPair();
            const signer = await p.createSigner(sk, opts);
            signer.destroy();
            await assertRejects(
              () => signer.sign(msg),
              MlDsaError,
              "the signer has been destroyed",
            );
          });
        });
      }

      it("should delegate unless useWebCrypto is false", async () => {
        const [pk, sk] = await p.generateKeyPair();
        const native = await hasNative(p.name, pk);
        for (const option of OPTIONS) {
          const sign = stub("sign");
          const verify = stub("verify");
          const signer = await p.createSigner(sk, { useWebCrypto: option });
          const verifier = await p.createVerifier(pk, {
            useWebCrypto: option,
          });
          const sig = await signer.sign(msg);
          assertEquals(await verifier.verify(sig, msg), true);
          const expected = native &&
            (option === true || (option === "auto" && nativeByDefault()));
          assertEquals(sign.calls, expected ? 1 : 0, `${option}`);
          assertEquals(verify.calls, expected ? 1 : 0, `${option}`);
          signer.destroy();
        }
      });

      it("should not delegate signing with a seed", async () => {
        const [_pk, sk] = await p.generateKeyPair();
        const sign = stub("sign");
        const signer = await p.createSigner(sk, { useWebCrypto: true });
        await signer.sign(msg, { seed: new Uint8Array(32) });
        assertEquals(sign.calls, 0);
        signer.destroy();
      });

      it("should not touch the native one if useWebCrypto is false", async () => {
        const [pk, sk] = await p.generateKeyPair();
        const importKey = stub("importKey");
        const signer = await p.createSigner(sk, { useWebCrypto: false });
        await p.createVerifier(pk, { useWebCrypto: false });
        assertEquals(importKey.calls, 0);
        signer.destroy();
      });

      it("should fall back if the runtime does not implement ML-DSA", async () => {
        const [pk, sk] = await p.generateKeyPair();
        // as WebKit and Bun before 1.4 do
        stub(
          "importKey",
          () => Promise.reject(new TypeError("unknown format")),
        );
        const sign = stub("sign");
        const verify = stub("verify");
        const signer = await p.createSigner(sk, { useWebCrypto: true });
        const verifier = await p.createVerifier(pk, { useWebCrypto: true });
        assertEquals(await verifier.verify(await signer.sign(msg), msg), true);
        assertEquals(sign.calls, 0);
        assertEquals(verify.calls, 0);
        signer.destroy();
      });

      it("should fall back if the native one rejects a context", async () => {
        const [pk, sk] = await p.generateKeyPair();
        if (!(await hasNative(p.name, pk))) return;
        // as Deno 2.9 does: sign throws, and verify rejects every signature
        const withContext = (args: unknown[]) =>
          (args[0] as { context?: Uint8Array }).context !== undefined;
        const sign = stub("sign", (args) =>
          withContext(args)
            ? Promise.reject(
              new DOMException("no context", "NotSupportedError"),
            )
            : originals.sign.apply(crypto.subtle, args));
        const verify = stub("verify", (args) =>
          withContext(args)
            ? Promise.resolve(false)
            : originals.verify.apply(crypto.subtle, args));
        const signer = await p.createSigner(sk, { useWebCrypto: true });
        const verifier = await p.createVerifier(pk, { useWebCrypto: true });
        for (let i = 0; i < 2; i++) {
          const sig = await signer.sign(msg, { context });
          assertEquals(await verifier.verify(sig, msg, { context }), true);
        }
        // tried once each, then not with a context
        assertEquals(sign.calls, 1);
        assertEquals(verify.calls, 1);
        // and still without one
        assertEquals(await verifier.verify(await signer.sign(msg), msg), true);
        assertEquals(sign.calls, 2);
        assertEquals(verify.calls, 2);
        signer.destroy();
      });

      it("should verify again what the native one rejects", async () => {
        const [pk, sk] = await p.generateKeyPair();
        if (!(await hasNative(p.name, pk))) {
          return;
        }
        const verify = stub("verify", () =>
          Promise.resolve(false));
        const signer = await p.createSigner(sk, { useWebCrypto: false });
        const verifier = await p.createVerifier(pk, { useWebCrypto: true });
        const sig = await signer.sign(msg);
        const buf = msg.slice();
        const verifying = verifier.verify(sig, buf);
        buf.fill(0);
        assertEquals(await verifying, true);
        assertEquals(internals(verifier)._native, undefined);
        // not delegated any more
        assertEquals(await verifier.verify(sig, msg), true);
        assertEquals(verify.calls, 1);
        signer.destroy();
      });

      it("should fall back if the native one fails", async () => {
        const [pk, sk] = await p.generateKeyPair();
        if (!(await hasNative(p.name, pk))) {
          return;
        }
        const sign = stub("sign", () =>
          Promise.reject(new Error("failure")));
        const verify = stub(
          "verify",
          () => Promise.reject(new Error("failure")),
        );
        const signer = await p.createSigner(sk, { useWebCrypto: true });
        const verifier = await p.createVerifier(pk, { useWebCrypto: true });
        for (let i = 0; i < 2; i++) {
          const buf = msg.slice();
          const signing = signer.sign(buf);
          buf.fill(0);
          const sig = await signing;
          buf.set(msg);
          const verifying = verifier.verify(sig, buf);
          buf.fill(0);
          assertEquals(await verifying, true);
        }
        assertEquals(sign.calls, 1);
        assertEquals(verify.calls, 1);
        signer.destroy();
      });
    })
  );
});
