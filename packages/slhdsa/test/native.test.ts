import { assertEquals, assertRejects } from "@std/assert";
import { afterEach, describe, it } from "@std/testing/bdd";

import * as slhdsa from "../mod.ts";
import { SlhDsaError } from "../mod.ts";
import type { WebCryptoOption } from "../mod.ts";
import { nativeByDefault } from "../src/native.ts";
import {
  createInternalSigner,
  createRecorded,
  type SlhDsaFunctions,
} from "./utils.ts";

const mod = slhdsa as unknown as Record<string, unknown>;

const PARAMS = [
  { set: "128s", n: 16, sig: 7856 },
  { set: "128f", n: 16, sig: 17088 },
  { set: "192s", n: 24, sig: 16224 },
  { set: "192f", n: 24, sig: 35664 },
  { set: "256s", n: 32, sig: 29792 },
  { set: "256f", n: 32, sig: 49856 },
].map((p) => {
  const id = `SlhDsaShake${p.set}`;
  const fns = {
    generateKeyPair: mod[`generate${id}KeyPair`],
    deriveKeyPair: mod[`derive${id}KeyPair`],
    createSigner: mod[`create${id}Signer`],
    createVerifier: mod[`create${id}Verifier`],
  } as SlhDsaFunctions;
  return { ...p, ...fns, name: `SLH-DSA-SHAKE-${p.set}` };
});

// Signing takes seconds with a parameter set for small signatures (s), so
// only the ones for fast signing sign here, and the details are tested with
// the fastest one. See slhdsa.test.ts.
const FAST_PARAMS = PARAMS.filter((p) => p.set.endsWith("f"));
const DETAILED_PARAMS = PARAMS.filter((p) => p.set === "128f");

const OPTIONS: WebCryptoOption[] = [false, true, "auto"];

const msg = new TextEncoder().encode("hello native");
const context = new TextEncoder().encode("ctx");

// deno-lint-ignore no-explicit-any
const internals = (v: unknown): any => v;

/** Whether the runtime implements SLH-DSA in the Web Cryptography API. */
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

/** Counts the SLH-DSA calls of a SubtleCrypto method, optionally faking them. */
function stub(
  method: Method,
  fake?: (args: unknown[]) => Promise<unknown>,
): { calls: number; names: string[] } {
  const counter = { calls: 0, names: [] as string[] };
  const original = originals[method];
  proto[method] = function (this: SubtleCrypto, ...args: unknown[]) {
    const alg = method === "importKey" ? args[2] : args[0];
    const name = (alg as { name?: string }).name ?? "";
    if (!name.startsWith("SLH-DSA-")) return original.apply(this, args);
    counter.calls++;
    counter.names.push(name);
    return fake === undefined ? original.apply(this, args) : fake(args);
  };
  return counter;
}

/**
 * Makes every runtime take a key of SLH-DSA, for the tests of what is done
 * with a native implementation which fails or gives something wrong.
 */
function fakeKeys(): { calls: number } {
  return stub("importKey", () => Promise.resolve({} as CryptoKey));
}

const random = (size: number) =>
  crypto.getRandomValues(new Uint8Array(size)).buffer;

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

    it("should be false for Node.js", () => {
      for (const v of ["22.20.0", "24.23.0", "26.14.0", "27.0.0"]) {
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
  });

  PARAMS.forEach((p) =>
    it(`${p.name} should import a key with the name of the parameter set`, async () => {
      // any 2n octets are a public key
      const pk = crypto.getRandomValues(new Uint8Array(2 * p.n));
      const native = await hasNative(p.name, pk);
      const importKey = stub("importKey");
      const verifier = await p.createVerifier(pk, { useWebCrypto: true });
      assertEquals(importKey.names, [p.name]);
      assertEquals(internals(verifier)._native !== undefined, native);
    })
  );

  FAST_PARAMS.forEach((p) =>
    it(`${p.name} should delegate unless useWebCrypto is false`, async () => {
      const [pk, sk] = await p.generateKeyPair();
      const native = await hasNative(p.name, pk);
      for (const option of OPTIONS) {
        const sign = stub("sign");
        const verify = stub("verify");
        const signer = await p.createSigner(sk, { useWebCrypto: option });
        const verifier = await p.createVerifier(pk, { useWebCrypto: option });
        const sig = await signer.sign(msg);
        assertEquals(sig.byteLength, p.sig);
        assertEquals(await verifier.verify(sig, msg), true);
        const expected = native &&
          (option === true || (option === "auto" && nativeByDefault()));
        assertEquals(sign.calls, expected ? 1 : 0, `${option}`);
        assertEquals(verify.calls, expected ? 1 : 0, `${option}`);
        signer.destroy();
      }
    })
  );

  DETAILED_PARAMS.forEach((p) =>
    describe(`${p.name} with useWebCrypto`, () => {
      it("should reject an invalid option", async () => {
        const [pk, sk] = await p.generateKeyPair();
        const invalid = { useWebCrypto: "yes" as unknown as boolean };
        await assertRejects(() => p.createSigner(sk, invalid), SlhDsaError);
        await assertRejects(() => p.createVerifier(pk, invalid), SlhDsaError);
      });

      for (const option of OPTIONS) {
        describe(`${option}`, () => {
          const opts = { useWebCrypto: option };
          const JS = { useWebCrypto: false };

          it("should interoperate with this implementation", async () => {
            const [pk, sk] = await p.generateKeyPair();
            const signer = await p.createSigner(sk, opts);
            const verifier = await p.createVerifier(pk, opts);
            const js = {
              signer: await p.createSigner(sk, JS),
              verifier: await p.createVerifier(pk, JS),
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

          it("should use the arguments as they are when called", async () => {
            const [pk, sk] = await p.generateKeyPair();
            const signer = await p.createSigner(sk, opts);
            const verifier = await p.createVerifier(pk, opts);
            const js = await p.createVerifier(pk, JS);
            // reuse the buffers right after the call
            const buf = msg.slice();
            const signing = signer.sign(buf, { context });
            buf.fill(0);
            const sig = await signing;
            assertEquals(await js.verify(sig, msg, { context }), true);
            buf.set(msg);
            const sigBuf = sig.slice();
            const verifying = verifier.verify(sigBuf, buf, { context });
            buf.fill(0);
            sigBuf.fill(0);
            assertEquals(await verifying, true);
            signer.destroy();
          });

          it("should make sign reject after destroy", async () => {
            const [_pk, sk] = await p.generateKeyPair();
            const signer = await p.createSigner(sk, opts);
            signer.destroy();
            await assertRejects(
              () => signer.sign(msg),
              SlhDsaError,
              "the signer has been destroyed",
            );
          });
        });
      }

      it("should not delegate signing with a seed or without randomness", async () => {
        const [_pk, sk] = await p.generateKeyPair();
        const sign = stub("sign");
        const signer = await p.createSigner(sk, { useWebCrypto: true });
        const js = await p.createSigner(sk, { useWebCrypto: false });
        const seed = crypto.getRandomValues(new Uint8Array(p.n));
        for (const o of [{ seed, context }, { deterministic: true }]) {
          assertEquals(await signer.sign(msg, o), await js.sign(msg, o));
        }
        assertEquals(sign.calls, 0);
        signer.destroy();
        js.destroy();
      });

      it("should not touch the native one if useWebCrypto is false", async () => {
        const [pk, sk] = await p.generateKeyPair();
        const importKey = stub("importKey");
        const signer = await p.createSigner(sk, { useWebCrypto: false });
        await p.createVerifier(pk, { useWebCrypto: false });
        assertEquals(importKey.calls, 0);
        signer.destroy();
      });

      it("should fall back if the runtime does not implement SLH-DSA", async () => {
        const [pk, sk] = await p.generateKeyPair();
        // as WebKit does for ML-DSA
        const importKey = stub(
          "importKey",
          () => Promise.reject(new TypeError("unknown format")),
        );
        const sign = stub("sign");
        const verify = stub("verify");
        const signer = await p.createSigner(sk, { useWebCrypto: true });
        const verifier = await p.createVerifier(pk, { useWebCrypto: true });
        assertEquals(await verifier.verify(await signer.sign(msg), msg), true);
        assertEquals(importKey.calls, 2);
        assertEquals(sign.calls, 0);
        assertEquals(verify.calls, 0);
        signer.destroy();
      });

      it("should fall back if the native one rejects a context", async () => {
        const [pk, sk] = await p.generateKeyPair();
        if (!(await hasNative(p.name, pk))) return;
        // as Deno 2.9 does for ML-DSA
        const sign = stub("sign", (args) =>
          (args[0] as { context?: Uint8Array }).context !== undefined
            ? Promise.reject(
              new DOMException("no context", "NotSupportedError"),
            )
            : originals.sign.apply(crypto.subtle, args));
        const signer = await p.createSigner(sk, { useWebCrypto: true });
        const js = await p.createVerifier(pk, { useWebCrypto: false });
        for (let i = 0; i < 2; i++) {
          const sig = await signer.sign(msg, { context });
          assertEquals(await js.verify(sig, msg, { context }), true);
        }
        // tried once, then not with a context
        assertEquals(sign.calls, 1);
        // and still without one
        assertEquals(await js.verify(await signer.sign(msg), msg), true);
        assertEquals(sign.calls, 2);
        signer.destroy();
      });

      it("should verify again what the native one rejects", async () => {
        const [pk, sk] = await p.generateKeyPair();
        fakeKeys();
        // not true: taken for a rejection as well
        for (const answer of [false, 1]) {
          const verify = stub("verify", () =>
            Promise.resolve(answer));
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
          // what is not signed is still rejected
          assertEquals(await verifier.verify(sig, buf), false);
          signer.destroy();
        }
      });

      it("should fall back if the native one fails", async () => {
        const [pk, sk] = await p.generateKeyPair();
        fakeKeys();
        const sign = stub("sign", () =>
          Promise.reject(new Error("failure")));
        const verify = stub(
          "verify",
          () => Promise.reject(new Error("failure")),
        );
        const signer = await p.createSigner(sk, { useWebCrypto: true });
        const verifier = await p.createVerifier(pk, { useWebCrypto: true });
        const buf = msg.slice();
        const signing = signer.sign(buf);
        buf.fill(0);
        const sig = await signing;
        for (let i = 0; i < 2; i++) {
          buf.set(msg);
          const verifying = verifier.verify(sig, buf);
          buf.fill(0);
          assertEquals(await verifying, true);
        }
        // not delegated any more
        await assertRejects(() => signer.sign(msg, { seed: msg }), SlhDsaError);
        assertEquals(sign.calls, 1);
        assertEquals(verify.calls, 1);
        signer.destroy();
      });

      it("should fall back if the native one gives no signature of the key", async () => {
        const [pk, sk] = await p.generateKeyPair();
        fakeKeys();
        const js = await p.createVerifier(pk, { useWebCrypto: false });
        // of another size, of the size of a signature, and no buffer
        const results = [
          () => random(p.sig - 1),
          () => random(p.sig),
          () => "signature",
        ];
        for (const result of results) {
          const sign = stub("sign", () => Promise.resolve(result()));
          const signer = await p.createSigner(sk, { useWebCrypto: true });
          const buf = msg.slice();
          const signing = signer.sign(buf, { context });
          buf.fill(0);
          assertEquals(await js.verify(await signing, msg, { context }), true);
          assertEquals(sign.calls, 1);
          signer.destroy();
        }
      });

      it("should not delegate again after a signature of another key", async () => {
        const [pk, sk] = await p.generateKeyPair();
        fakeKeys();
        const js = await p.createVerifier(pk, { useWebCrypto: false });
        const sign = stub("sign", () => Promise.resolve(random(p.sig)));
        const signer = await p.createSigner(sk, { useWebCrypto: true });
        for (let i = 0; i < 2; i++) {
          assertEquals(await js.verify(await signer.sign(msg), msg), true);
        }
        assertEquals(sign.calls, 1);
        signer.destroy();
      });

      it("should reject a private key whose parts do not belong together", async () => {
        const [_pk, sk] = await p.generateKeyPair();
        // a runtime which does not check the private key when it imports it,
        // and signs with it
        fakeKeys();
        const sign = stub("sign", () => Promise.resolve(random(p.sig)));
        for (const pos of [0, 2 * p.n, 3 * p.n]) {
          const broken = sk.slice();
          broken[pos] ^= 0x01;
          const signer = await p.createSigner(broken, { useWebCrypto: true });
          await assertRejects(
            () => signer.sign(msg),
            SlhDsaError,
            "invalid private key",
          );
        }
        assertEquals(sign.calls, 3);
      });

      it("should verify the first signature of the native one, and each one with a context", async () => {
        const [pk, sk] = await p.generateKeyPair();
        if (!(await hasNative(p.name, pk))) return;
        const sign = stub("sign");
        const signer = await createInternalSigner(p.set, sk, {
          useWebCrypto: true,
        });
        const js = await p.createVerifier(pk, { useWebCrypto: false });
        let verified = 0;
        const verifyWith = internals(signer)._verifyWith;
        internals(signer)._verifyWith = function (...args: unknown[]) {
          verified++;
          return verifyWith.apply(this, args);
        };
        const counts = [];
        for (const o of [{}, {}, { context }, {}, { context }]) {
          assertEquals(
            await js.verify(await signer.sign(msg, o), msg, o),
            true,
          );
          counts.push(verified);
        }
        assertEquals(sign.calls, 5);
        assertEquals(counts, [1, 1, 2, 2, 3]);
        // what is not of the size of a signature is still not taken
        const short = stub("sign", () => Promise.resolve(random(p.sig - 1)));
        assertEquals(await js.verify(await signer.sign(msg), msg), true);
        assertEquals(short.calls, 1);
        assertEquals(verified, 3);
        signer.destroy();
      });

      it("should not keep a view of the private key while it awaits", async () => {
        const [_pk, sk] = await p.generateKeyPair();
        const js = await p.createSigner(sk, { useWebCrypto: false });
        fakeKeys();
        // a native one which signs as this implementation does
        stub(
          "sign",
          async (args) => (await js.sign(args[2] as Uint8Array)).buffer,
        );
        const [signer, held] = await createRecorded(
          sk,
          () => createInternalSigner(p.set, sk, { useWebCrypto: true }),
        );
        const buffers = new Set(held.map((x) => x.buffer));
        // the properties which give access to the buffer of the private key
        const exposed = () =>
          Object.entries(signer).filter(([_name, value]) =>
            ArrayBuffer.isView(value) && buffers.has(value.buffer)
          ).map(([name]) => name);
        // What runs between the verification of the native signature and
        // the end of sign().
        let seen: string[] | undefined;
        const verifyWith = internals(signer)._verifyWith;
        internals(signer)._verifyWith = function (...args: unknown[]) {
          const res = verifyWith.apply(this, args);
          queueMicrotask(() => {
            const pkSeed: Uint8Array = internals(signer)._pkSeed;
            seen = [...exposed(), `_pkSeed: ${pkSeed.length}`];
          });
          return res;
        };
        await signer.sign(msg);
        assertEquals(seen, ["_pkSeed: 0"]);
        signer.destroy();
        js.destroy();
      });

      it("should not take a signature of a native one which ignores the context", async () => {
        const [pk, sk] = await p.generateKeyPair();
        const js = {
          signer: await p.createSigner(sk, { useWebCrypto: false }),
          verifier: await p.createVerifier(pk, { useWebCrypto: false }),
        };
        const long = new Uint8Array(33).fill(0x5a);
        // every context, and only one of more than 32 octets, after a
        // signature with a shorter one was verified
        for (const ignored of [0, 32]) {
          fakeKeys();
          const sign = stub("sign", async (args) => {
            const ctx = (args[0] as { context?: Uint8Array }).context;
            const kept = ctx !== undefined && ctx.length <= ignored;
            const sig = await js.signer.sign(
              args[2] as Uint8Array,
              kept ? { context: ctx } : {},
            );
            return sig.buffer;
          });
          const signer = await p.createSigner(sk, { useWebCrypto: true });
          for (const o of [{}, { context }, { context: long }]) {
            const sig = await signer.sign(msg, o);
            assertEquals(await js.verifier.verify(sig, msg, o), true);
          }
          // not tried again with a context, and still used without one
          const sig = await signer.sign(msg, { context });
          assertEquals(await js.verifier.verify(sig, msg, { context }), true);
          assertEquals(
            await js.verifier.verify(await signer.sign(msg), msg),
            true,
          );
          assertEquals(sign.calls, ignored === 0 ? 3 : 4);
          signer.destroy();
        }
        js.signer.destroy();
      });

      it("should not delegate verification with a context", async () => {
        const [pk, sk] = await p.generateKeyPair();
        const signer = await p.createSigner(sk, { useWebCrypto: false });
        const js = await p.createVerifier(pk, { useWebCrypto: false });
        const long = new Uint8Array(33).fill(0x5a);
        const plain = await signer.sign(msg);
        const bound = await signer.sign(msg, { context });
        signer.destroy();
        fakeKeys();
        // a native one which ignores the context
        const verify = stub(
          "verify",
          (args) => js.verify(args[2] as Uint8Array, args[3] as Uint8Array),
        );
        const verifier = await p.createVerifier(pk, { useWebCrypto: true });
        // a signature without a context is not one with a context
        assertEquals(await verifier.verify(plain, msg, { context }), false);
        assertEquals(
          await verifier.verify(plain, msg, { context: long }),
          false,
        );
        assertEquals(await verifier.verify(bound, msg, { context }), true);
        assertEquals(verify.calls, 0);
        // delegated without one
        assertEquals(await verifier.verify(plain, msg), true);
        assertEquals(await verifier.verify(bound, msg), false);
        assertEquals(verify.calls, 2);
      });

      it("should make sign reject if destroyed while the native one fails", async () => {
        const [_pk, sk] = await p.generateKeyPair();
        fakeKeys();
        let fail: (e: Error) => void = () => {};
        stub("sign", () => new Promise((_resolve, reject) => fail = reject));
        const signer = await p.createSigner(sk, { useWebCrypto: true });
        const signing = signer.sign(msg);
        signer.destroy();
        fail(new Error("failure"));
        await assertRejects(
          () => signing,
          SlhDsaError,
          "the signer has been destroyed",
        );
      });
    })
  );
});
