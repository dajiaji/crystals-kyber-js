import {
  assertEquals,
  assertNotEquals,
  assertRejects,
  assertThrows,
} from "@std/assert";
import { describe, it } from "@std/testing/bdd";
import * as vm from "node:vm";

import { Keccak } from "../src/deps.ts";
import { MlDsaError } from "../mod.ts";
import {
  internals,
  PARAMETER_SETS,
  signInternal,
  signMu,
  SUITES,
  verifyInternal,
  verifyMu,
} from "./utils.ts";

const PARAMS = PARAMETER_SETS.map((name) => SUITES[name]);
const mlDsa44 = SUITES["ML-DSA-44"];
const mlDsa65 = SUITES["ML-DSA-65"];

// A Uint8Array which reports a length other than the number of its elements.
class FakeLength extends Uint8Array {
  #reported: number;
  constructor(size: number, reported: number) {
    super(size);
    this.#reported = reported;
  }
  override get byteLength(): number {
    return this.#reported;
  }
}

// A Uint8Array which reports fewer elements than it has.
class ShortLength extends Uint8Array {
  override get length(): number {
    return 1;
  }
}

const msg = new TextEncoder().encode("hello world");

PARAMS.forEach((p) =>
  describe(p.name, () => {
    describe("A sample code in README.", () => {
      it("should work normally", async () => {
        const [pk, sk] = await p.generateKeyPair();
        assertEquals(pk.length, p.pk);
        assertEquals(sk.length, 32);

        const signer = await p.createSigner(sk);
        const sig = await signer.sign(msg);
        assertEquals(sig.length, p.sig);
        signer.destroy();

        const verifier = await p.createVerifier(pk);
        assertEquals(await verifier.verify(sig, msg), true);
      });

      it("should work normally with deriveKeyPair", async () => {
        const seed = new Uint8Array(32);
        globalThis.crypto.getRandomValues(seed);
        const [pk, sk] = await p.deriveKeyPair(seed);
        const [pk2, sk2] = await p.deriveKeyPair(seed);
        assertEquals(pk, pk2);
        assertEquals(sk, sk2);

        const signer = await p.createSigner(sk);
        const verifier = await p.createVerifier(pk);
        const sig = await signer.sign(msg);
        assertEquals(await verifier.verify(sig, msg), true);
      });
    });

    describe("generateKeyPair", () => {
      it("should generate a different key pair each time", async () => {
        const [pk1, sk1] = await p.generateKeyPair();
        const [pk2, sk2] = await p.generateKeyPair();
        assertNotEquals(pk1, pk2);
        assertNotEquals(sk1, sk2);
      });

      it("should return the seed which derives the public key", async () => {
        const [pk, sk] = await p.generateKeyPair();
        const [pk2, _sk2] = await p.deriveKeyPair(sk);
        assertEquals(pk2, pk);
      });
    });

    describe("deriveKeyPair", () => {
      it("should return a copy of the seed as the private key", async () => {
        const seed = new Uint8Array(32).fill(0x2a);
        const [pk, sk] = await p.deriveKeyPair(seed);
        assertEquals(pk.length, p.pk);
        assertEquals(sk, seed);
        // the seed is not modified, and is not the returned object
        sk.fill(0);
        assertEquals(seed, new Uint8Array(32).fill(0x2a));
      });

      it("should throw MlDsaError if the seed is not 32 octets", async () => {
        for (const size of [0, 31, 33, 64]) {
          await assertRejects(
            () => p.deriveKeyPair(new Uint8Array(size)),
            MlDsaError,
            "seed must be 32 bytes in length",
          );
        }
      });

      it("should validate the number of the octets which the seed has", async () => {
        for (const size of [16, 33]) {
          const seed = new FakeLength(size, 32);
          await assertRejects(
            () => p.deriveKeyPair(seed),
            MlDsaError,
            "seed must be 32 bytes in length",
          );
          await assertRejects(
            () => p.expandPrivateKey(seed),
            MlDsaError,
            "seed must be 32 bytes in length",
          );
        }
      });
    });

    describe("expandPrivateKey", () => {
      it("should return the private key in the expanded form", async () => {
        const [_pk, sk] = await p.generateKeyPair();
        const expanded = await p.expandPrivateKey(sk);
        assertEquals(expanded.length, p.sk);
        assertEquals(await p.expandPrivateKey(sk), expanded);
      });

      it("should throw MlDsaError if the seed is not 32 octets", async () => {
        for (const size of [0, 31, 33, p.sk]) {
          await assertRejects(
            () => p.expandPrivateKey(new Uint8Array(size)),
            MlDsaError,
            "seed must be 32 bytes in length",
          );
        }
      });
    });

    describe("createSigner", () => {
      it("should create a signer which has the name of the algorithm", async () => {
        const [_pk, sk] = await p.generateKeyPair();
        for (const key of [sk, await p.expandPrivateKey(sk)]) {
          for (const useWebCrypto of [true, false]) {
            const signer = await p.createSigner(key, { useWebCrypto });
            assertEquals(signer.alg, p.name);
            // it cannot be changed
            assertThrows(
              () => (signer as { alg: string }).alg = "ML-DSA",
              TypeError,
            );
            assertEquals(signer.alg, p.name);
            // it is not a secret: it is there also after destroy()
            signer.destroy();
            assertEquals(signer.alg, p.name);
          }
        }
      });

      it("should validate the number of the octets which the private key has", async () => {
        for (const reported of [32, p.sk]) {
          await assertRejects(
            () => p.createSigner(new FakeLength(16, reported)),
            MlDsaError,
            "invalid private key",
          );
        }
      });

      it("should accept a private key in the expanded form", async () => {
        const [pk, sk] = await p.generateKeyPair();
        const expanded = await p.expandPrivateKey(sk);
        const signer = await p.createSigner(sk);
        const signer2 = await p.createSigner(expanded);
        const verifier = await p.createVerifier(pk);
        // the same key gives the same signature for the same seed
        const seed = new Uint8Array(32).fill(3);
        const sig = await signer.sign(msg, { seed });
        assertEquals(await signer2.sign(msg, { seed }), sig);
        assertEquals(await verifier.verify(sig, msg), true);
      });

      it("should hold a copy of the private key", async () => {
        const [pk, sk] = await p.generateKeyPair();
        const expanded = await p.expandPrivateKey(sk);
        const signer = await p.createSigner(sk);
        const signer2 = await p.createSigner(expanded);
        const seed = new Uint8Array(32);
        const sig = await signer.sign(msg, { seed });
        // the caller may erase its private key once the signer is created
        sk.fill(0);
        expanded.fill(0);
        assertEquals(await signer.sign(msg, { seed }), sig);
        assertEquals(await signer2.sign(msg, { seed }), sig);
        const verifier = await p.createVerifier(pk);
        assertEquals(await verifier.verify(sig, msg), true);
      });

      it("should throw MlDsaError if the private key is invalid", async () => {
        const [pk, sk] = await p.generateKeyPair();
        const expanded = await p.expandPrivateKey(sk);
        const longer = new Uint8Array(p.sk + 1);
        longer.set(expanded);
        for (
          const invalid of [
            new Uint8Array(0),
            sk.subarray(1),
            new Uint8Array(33),
            expanded.subarray(1),
            longer,
            pk,
          ]
        ) {
          await assertRejects(
            () => p.createSigner(invalid),
            MlDsaError,
            "invalid private key",
          );
        }
        // s1 with out-of-range coefficients
        const broken = expanded.slice();
        broken.fill(0xFF, 128, 160);
        await assertRejects(
          () => p.createSigner(broken),
          MlDsaError,
          "invalid private key",
        );
      });
    });

    describe("sign", () => {
      it("should be hedged by default", async () => {
        const [pk, sk] = await p.generateKeyPair();
        const signer = await p.createSigner(sk);
        const verifier = await p.createVerifier(pk);
        const sig1 = await signer.sign(msg);
        const sig2 = await signer.sign(msg);
        assertNotEquals(sig1, sig2);
        assertEquals(await verifier.verify(sig1, msg), true);
        assertEquals(await verifier.verify(sig2, msg), true);
      });

      it("should be deterministic with a seed", async () => {
        const [pk, sk] = await p.generateKeyPair();
        const signer = await p.createSigner(sk);
        const verifier = await p.createVerifier(pk);
        const seed = new Uint8Array(32);
        const sig1 = await signer.sign(msg, { seed });
        const sig2 = await signer.sign(msg, { seed });
        assertEquals(sig1, sig2);
        assertEquals(await verifier.verify(sig1, msg), true);
        // a supplied seed belongs to the caller and is left as it is
        assertEquals(seed, new Uint8Array(32));

        const sig3 = await signer.sign(msg, {
          seed: new Uint8Array(32).fill(1),
        });
        assertNotEquals(sig1, sig3);
        assertEquals(await verifier.verify(sig3, msg), true);
      });

      it("should sign an empty message", async () => {
        const [pk, sk] = await p.generateKeyPair();
        const signer = await p.createSigner(sk);
        const verifier = await p.createVerifier(pk);
        const empty = new Uint8Array(0);
        const sig = await signer.sign(empty);
        assertEquals(await verifier.verify(sig, empty), true);
        assertEquals(await verifier.verify(sig, msg), false);
      });

      it("should bind the signature to the context", async () => {
        const [pk, sk] = await p.generateKeyPair();
        const signer = await p.createSigner(sk);
        const verifier = await p.createVerifier(pk);
        const context = new Uint8Array(255).fill(0x41);
        const sig = await signer.sign(msg, { context });
        assertEquals(await verifier.verify(sig, msg, { context }), true);
        assertEquals(await verifier.verify(sig, msg), false);
        assertEquals(
          await verifier.verify(sig, msg, { context: context.subarray(1) }),
          false,
        );
        // the empty context is the default
        const sig2 = await signer.sign(msg, { context: new Uint8Array(0) });
        assertEquals(await verifier.verify(sig2, msg), true);
      });

      it("should throw MlDsaError if the context is too long", async () => {
        const [_pk, sk] = await p.generateKeyPair();
        const signer = await p.createSigner(sk);
        await assertRejects(
          () => signer.sign(msg, { context: new Uint8Array(256) }),
          MlDsaError,
          "context must be at most 255 bytes in length",
        );
      });

      it("should throw MlDsaError if the seed is not 32 octets", async () => {
        const [_pk, sk] = await p.generateKeyPair();
        const signer = await p.createSigner(sk);
        for (const size of [0, 31, 33]) {
          await assertRejects(
            () => signer.sign(msg, { seed: new Uint8Array(size) }),
            MlDsaError,
            "seed must be 32 bytes in length",
          );
        }
      });
    });

    describe("destroy", () => {
      it("should give access to nothing but alg, sign and destroy", async () => {
        const [_pk, sk] = await p.generateKeyPair();
        const signer = await p.createSigner(sk);
        assertEquals(Reflect.ownKeys(signer), []);
        assertEquals(
          Reflect.ownKeys(Object.getPrototypeOf(signer)).sort(),
          ["alg", "constructor", "destroy", "sign"],
        );
        signer.destroy();
      });

      it("should not have the private key as a property", async () => {
        const [_pk, sk] = await p.generateKeyPair();
        const signer = await p.createSigner(sk);
        await signer.sign(msg);
        // what serializes an instance copies its properties: the work
        // areas among them are erased after an operation
        for (const value of Object.values(signer)) {
          if (ArrayBuffer.isView(value)) {
            assertEquals(isZero(value as unknown as ArrayLike<number>), true);
          }
          assertEquals(Array.isArray(value), false);
        }
        const esk = await p.expandPrivateKey(sk);
        const json = JSON.stringify(signer);
        for (const part of [esk.subarray(32, 64), esk.subarray(64, 128)]) {
          assertEquals(json.includes(JSON.stringify(part.slice())), false);
          assertEquals(json.includes(JSON.stringify(Array.from(part))), false);
        }
        signer.destroy();
      });

      it("should erase the private key", async () => {
        const [_pk, sk] = await p.generateKeyPair();
        const esk = await p.expandPrivateKey(sk);
        // A signer gives no access to what it holds, so the arrays which
        // are allocated while it is created are recorded.
        const bytes: Uint8Array[] = [];
        const polys: Int32Array[] = [];
        const originalU8 = globalThis.Uint8Array;
        const originalI32 = globalThis.Int32Array;
        class RecordedU8 extends originalU8 {
          // deno-lint-ignore no-explicit-any
          constructor(...args: any[]) {
            super(...(args as [number]));
            bytes.push(this);
          }
        }
        class RecordedI32 extends originalI32 {
          // deno-lint-ignore no-explicit-any
          constructor(...args: any[]) {
            super(...(args as [number]));
            polys.push(this);
          }
        }
        let signer;
        try {
          // deno-lint-ignore no-explicit-any
          (globalThis as any).Uint8Array = RecordedU8;
          // deno-lint-ignore no-explicit-any
          (globalThis as any).Int32Array = RecordedI32;
          // from the expanded form, so that key generation allocates nothing
          signer = await p.createSigner(esk);
        } finally {
          globalThis.Uint8Array = originalU8;
          globalThis.Int32Array = originalI32;
        }
        await signer.sign(msg);
        const same = (a: Uint8Array, b: Uint8Array) =>
          a.length === b.length && a.every((x, i) => x === b[i]);
        // K and tr, which are in the expanded private key
        const key = bytes.filter((x) => same(x, esk.subarray(32, 64)));
        const tr = bytes.filter((x) => same(x, esk.subarray(64, 128)));
        assertEquals(key.length >= 1, true);
        assertEquals(tr.length >= 1, true);
        // s1, s2, t0 and the matrix A: l + 2k + k * l polynomials
        const held = polys.filter((x) => x.length === 256 && !isZero(x));
        const [k, l] = { 2560: [4, 4], 4032: [6, 5], 4896: [8, 7] }[p.sk]!;
        assertEquals(held.length, l + 2 * k + k * l);
        signer.destroy();
        for (const secret of [...key, ...tr, ...polys]) {
          assertEquals(isZero(secret), true);
        }
      });

      it("should make sign reject", async () => {
        const [_pk, sk] = await p.generateKeyPair();
        const signer = await p.createSigner(sk);
        signer.destroy();
        await assertRejects(
          () => signer.sign(msg),
          MlDsaError,
          "the signer has been destroyed",
        );
        // destroying it again is harmless
        signer.destroy();
        await assertRejects(() => signer.sign(msg), MlDsaError);
        // the key itself is not affected
        const signer2 = await p.createSigner(sk);
        assertEquals((await signer2.sign(msg)).length, p.sig);
      });
    });

    describe("createVerifier", () => {
      it("should create a verifier which has the name of the algorithm", async () => {
        const [pk, _sk] = await p.generateKeyPair();
        for (const useWebCrypto of [true, false]) {
          const verifier = await p.createVerifier(pk, { useWebCrypto });
          assertEquals(verifier.alg, p.name);
          // it cannot be changed
          assertThrows(
            () => (verifier as { alg: string }).alg = "ML-DSA",
            TypeError,
          );
          assertEquals(verifier.alg, p.name);
        }
      });

      it("should validate the number of the octets which the public key has", async () => {
        for (const size of [0, p.pk - 1, p.pk + 1]) {
          await assertRejects(
            () => p.createVerifier(new FakeLength(size, p.pk)),
            MlDsaError,
            "invalid public key",
          );
        }
      });

      it("should throw MlDsaError if the public key is invalid", async () => {
        const [pk, sk] = await p.generateKeyPair();
        const longer = new Uint8Array(p.pk + 1);
        longer.set(pk);
        for (
          const invalid of [new Uint8Array(0), pk.subarray(1), longer, sk]
        ) {
          await assertRejects(
            () => p.createVerifier(invalid),
            MlDsaError,
            "invalid public key",
          );
        }
      });

      it("should hold a copy of the public key", async () => {
        const [pk, sk] = await p.generateKeyPair();
        const signer = await p.createSigner(sk);
        const verifier = await p.createVerifier(pk);
        const sig = await signer.sign(msg);
        pk.fill(0);
        assertEquals(await verifier.verify(sig, msg), true);
      });
    });

    describe("verify", () => {
      it("should validate the number of the octets which the signature has", async () => {
        const [pk, sk] = await p.generateKeyPair();
        const signer = await p.createSigner(sk);
        const verifier = await p.createVerifier(pk);
        const sig = await signer.sign(msg);
        // a signature which reports the correct length, but is truncated or
        // has an octet appended
        const shorter = new FakeLength(p.sig - 1, p.sig);
        shorter.set(sig.subarray(0, p.sig - 1));
        const longer = new FakeLength(p.sig + 1, p.sig);
        longer.set(sig);
        assertEquals(await verifier.verify(shorter, msg), false);
        assertEquals(await verifier.verify(longer, msg), false);
        assertEquals(verifyMu(verifier, shorter, new Uint8Array(64)), false);
        // the length which it reports does not matter otherwise
        const valid = new FakeLength(p.sig, 0);
        valid.set(sig);
        assertEquals(await verifier.verify(valid, msg), true);
        // a context is measured in the same way
        await assertRejects(
          () => verifier.verify(sig, msg, { context: new FakeLength(256, 1) }),
          MlDsaError,
          "context must be at most 255 bytes in length",
        );
      });

      it("should use all the octets which the message and the seed have", async () => {
        const [pk, sk] = await p.generateKeyPair();
        const signer = await p.createSigner(sk);
        const verifier = await p.createVerifier(pk);
        const fake = new ShortLength(msg.length);
        fake.set(msg);
        const seed = new ShortLength(32).fill(7);
        const plainSeed = new Uint8Array(32).fill(7);
        const sig = await signer.sign(fake, { seed });
        assertEquals(await signer.sign(msg, { seed: plainSeed }), sig);
        assertEquals(await verifier.verify(sig, msg), true);
        assertEquals(await verifier.verify(sig, fake), true);
        assertEquals(await verifier.verify(sig, msg.subarray(0, 1)), false);
      });

      it("should use all the octets which the context has", async () => {
        const [pk, sk] = await p.generateKeyPair();
        const signer = await p.createSigner(sk);
        const verifier = await p.createVerifier(pk);
        const context = new ShortLength(16).fill(0x41);
        const plain = new Uint8Array(16).fill(0x41);
        const sig = await signer.sign(msg, { context });
        assertEquals(await verifier.verify(sig, msg, { context: plain }), true);
        assertEquals(await verifier.verify(sig, msg, { context }), true);
        assertEquals(
          await verifier.verify(sig, msg, { context: plain.subarray(0, 1) }),
          false,
        );
      });

      it("should reject a modified message, signature or key", async () => {
        const [pk, sk] = await p.generateKeyPair();
        const [pk2, _sk2] = await p.generateKeyPair();
        const signer = await p.createSigner(sk);
        const verifier = await p.createVerifier(pk);
        const verifier2 = await p.createVerifier(pk2);
        const sig = await signer.sign(msg);
        assertEquals(await verifier.verify(sig, msg), true);

        assertEquals(await verifier2.verify(sig, msg), false);
        assertEquals(await verifier.verify(sig, msg.subarray(1)), false);
        // c~, z and the hints
        for (const pos of [0, 100, sig.length - 1]) {
          const modified = sig.slice();
          modified[pos] ^= 0x01;
          assertEquals(await verifier.verify(modified, msg), false);
        }
      });

      it("should reject a signature of an incorrect length", async () => {
        const [pk, sk] = await p.generateKeyPair();
        const signer = await p.createSigner(sk);
        const verifier = await p.createVerifier(pk);
        const sig = await signer.sign(msg);
        const longer = new Uint8Array(sig.length + 1);
        longer.set(sig);
        assertEquals(await verifier.verify(new Uint8Array(0), msg), false);
        assertEquals(await verifier.verify(sig.subarray(1), msg), false);
        assertEquals(await verifier.verify(longer, msg), false);
      });

      it("should verify again after an early rejection", async () => {
        const [pk, sk] = await p.generateKeyPair();
        const signer = await p.createSigner(sk);
        const verifier = await p.createVerifier(pk);
        const sig = await signer.sign(msg);
        // malformed hints: rejected while decoding the signature
        const malformed = sig.slice();
        malformed.fill(0xFF, sig.length - 8);
        assertEquals(await verifier.verify(malformed, msg), false);
        assertEquals(await verifier.verify(sig, msg), true);
      });

      it("should throw MlDsaError if the context is too long", async () => {
        const [pk, sk] = await p.generateKeyPair();
        const signer = await p.createSigner(sk);
        const verifier = await p.createVerifier(pk);
        const sig = await signer.sign(msg);
        await assertRejects(
          () => verifier.verify(sig, msg, { context: new Uint8Array(256) }),
          MlDsaError,
          "context must be at most 255 bytes in length",
        );
      });
    });
  })
);

describe("interoperability between parameter sets", () => {
  it("should not accept keys of another parameter set", async () => {
    const [pk, sk] = await mlDsa44.generateKeyPair();
    const expanded = await mlDsa44.expandPrivateKey(sk);
    await assertRejects(
      () => mlDsa65.createSigner(expanded),
      MlDsaError,
      "invalid private key",
    );
    await assertRejects(
      () => mlDsa65.createVerifier(pk),
      MlDsaError,
      "invalid public key",
    );
  });

  it("should derive unrelated keys from the same seed", async () => {
    // A seed has no parameter set by itself, so a signer of another one
    // accepts it, as another key.
    const [pk, sk] = await mlDsa44.generateKeyPair();
    const signer44 = await mlDsa44.createSigner(sk);
    const signer65 = await mlDsa65.createSigner(sk);
    const sig44 = await signer44.sign(msg);
    const sig65 = await signer65.sign(msg);
    assertEquals(sig44.length, mlDsa44.sig);
    assertEquals(sig65.length, mlDsa65.sig);
    const verifier44 = await mlDsa44.createVerifier(pk);
    assertEquals(await verifier44.verify(sig44, msg), true);
    assertEquals(await verifier44.verify(sig65, msg), false);
    const [pk65, _sk65] = await mlDsa65.deriveKeyPair(sk);
    assertNotEquals(pk65.subarray(0, 32), pk.subarray(0, 32));
    const verifier65 = await mlDsa65.createVerifier(pk65);
    assertEquals(await verifier65.verify(sig65, msg), true);
  });
});

describe("separation of the signer and the verifier", () => {
  PARAMS.forEach((p) =>
    it(`${p.name} should expose only the operations of each role`, async () => {
      const [pk, sk] = await p.generateKeyPair();
      const signer = await p.createSigner(sk);
      const verifier = await p.createVerifier(pk);
      assertEquals(typeof signer.sign, "function");
      assertEquals(typeof signer.destroy, "function");
      assertEquals("verify" in signer, false);
      assertEquals(typeof verifier.verify, "function");
      for (const name of ["sign", "destroy"]) {
        assertEquals(name in verifier, false, name);
      }
    })
  );
});

// deno-lint-ignore no-explicit-any
const asAny = (v: unknown): any => v;

const isZero = (v: ArrayLike<number>) =>
  Array.prototype.every.call(v, (x: number) => x === 0);

describe("arguments which are not Uint8Array", () => {
  // An ArrayBuffer has `byteLength` but no elements, so it must not be
  // accepted and silently handled as an empty input.
  const invalids = [
    new ArrayBuffer(32),
    new Uint16Array(16),
    new DataView(new ArrayBuffer(32)),
    Array.from(new Uint8Array(32)),
    "00".repeat(32),
    null,
  ];

  it("should be rejected by deriveKeyPair and expandPrivateKey", async () => {
    for (const invalid of invalids) {
      await assertRejects(
        () => mlDsa44.deriveKeyPair(asAny(invalid)),
        MlDsaError,
        "seed must be a Uint8Array",
      );
      await assertRejects(
        () => mlDsa44.expandPrivateKey(asAny(invalid)),
        MlDsaError,
        "seed must be a Uint8Array",
      );
    }
  });

  it("should be rejected by createSigner and sign", async () => {
    const [_pk, sk] = await mlDsa44.generateKeyPair();
    const signer = await mlDsa44.createSigner(sk);
    for (const invalid of invalids) {
      await assertRejects(
        () => mlDsa44.createSigner(asAny(invalid)),
        MlDsaError,
        "sk must be a Uint8Array",
      );
      await assertRejects(
        () => signer.sign(asAny(invalid)),
        MlDsaError,
        "msg must be a Uint8Array",
      );
      await assertRejects(
        () => signer.sign(msg, { context: asAny(invalid) }),
        MlDsaError,
        "context must be a Uint8Array",
      );
      await assertRejects(
        () => signer.sign(msg, { seed: asAny(invalid) }),
        MlDsaError,
        "seed must be a Uint8Array",
      );
    }
    await assertRejects(
      () => mlDsa44.createSigner(asAny(sk.buffer)),
      MlDsaError,
      "sk must be a Uint8Array",
    );
    await assertRejects(
      () => signer.sign(asAny(msg.buffer)),
      MlDsaError,
      "msg must be a Uint8Array",
    );
  });

  it("should be rejected by createVerifier and verify", async () => {
    const [pk, sk] = await mlDsa44.generateKeyPair();
    const signer = await mlDsa44.createSigner(sk);
    const verifier = await mlDsa44.createVerifier(pk);
    const sig = await signer.sign(msg);
    for (const invalid of invalids) {
      await assertRejects(
        () => mlDsa44.createVerifier(asAny(invalid)),
        MlDsaError,
        "pk must be a Uint8Array",
      );
      await assertRejects(
        () => verifier.verify(asAny(invalid), msg),
        MlDsaError,
        "sig must be a Uint8Array",
      );
      await assertRejects(
        () => verifier.verify(sig, asAny(invalid)),
        MlDsaError,
        "msg must be a Uint8Array",
      );
      await assertRejects(
        () => verifier.verify(sig, msg, { context: asAny(invalid) }),
        MlDsaError,
        "context must be a Uint8Array",
      );
    }
    // The same octets as the key, the signature and the message, as
    // ArrayBuffer.
    await assertRejects(
      () => mlDsa44.createVerifier(asAny(pk.buffer)),
      MlDsaError,
      "pk must be a Uint8Array",
    );
    await assertRejects(
      () => verifier.verify(asAny(sig.buffer), msg),
      MlDsaError,
      "sig must be a Uint8Array",
    );
    await assertRejects(
      () => verifier.verify(sig, asAny(msg.buffer)),
      MlDsaError,
      "msg must be a Uint8Array",
    );
  });

  it("should accept a subclass of Uint8Array", async () => {
    class Bytes extends Uint8Array {}
    const seed = new Bytes(32).fill(7);
    const [pk, sk] = await mlDsa44.deriveKeyPair(seed);
    const [pk2, _sk2] = await mlDsa44.deriveKeyPair(new Uint8Array(32).fill(7));
    assertEquals(pk, pk2);
    // the private key is a plain Uint8Array, whatever the seed is
    assertEquals(Object.getPrototypeOf(sk), Uint8Array.prototype);
    assertEquals(sk, new Uint8Array(32).fill(7));
    const signer = await mlDsa44.createSigner(seed);
    const verifier = await mlDsa44.createVerifier(Bytes.from(pk));
    const sig = await signer.sign(Bytes.from(msg));
    assertEquals(await verifier.verify(sig, msg), true);
  });

  it("should accept a Uint8Array created in another realm", async () => {
    const [pk, sk] = await mlDsa44.deriveKeyPair(new Uint8Array(32).fill(7));
    const expanded = await mlDsa44.expandPrivateKey(sk);
    const signer = await mlDsa44.createSigner(sk);
    const sig = await signer.sign(msg, { seed: new Uint8Array(32) });
    for (
      const code of [
        "new Uint8Array(32).fill(7)",
        "class Bytes extends Uint8Array {}; new Bytes(32).fill(7)",
      ]
    ) {
      const seed: Uint8Array = vm.runInNewContext(code);
      assertEquals(seed instanceof Uint8Array, false);
      const [pk2, sk2] = await mlDsa44.deriveKeyPair(seed);
      assertEquals(pk2, pk);
      assertEquals(sk2, sk);
      assertEquals(await mlDsa44.expandPrivateKey(seed), expanded);
    }
    const foreign = (v: Uint8Array): Uint8Array =>
      vm.runInNewContext(
        `class Bytes extends Uint8Array {}; Bytes.from([${v.join(",")}])`,
      );
    for (const key of [sk, expanded]) {
      const signer2 = await mlDsa44.createSigner(foreign(key));
      assertEquals(
        await signer2.sign(foreign(msg), {
          seed: foreign(new Uint8Array(32)),
        }),
        sig,
      );
    }
    const verifier = await mlDsa44.createVerifier(foreign(pk));
    assertEquals(await verifier.verify(foreign(sig), foreign(msg)), true);
  });

  it("should reject an object which pretends to be a Uint8Array", async () => {
    const fakes = [
      { constructor: { name: "Uint8Array" }, length: 32, byteLength: 32 },
      { [Symbol.toStringTag]: "Uint8Array", length: 32, byteLength: 32 },
      new Proxy(new Uint8Array(32), {}),
      vm.runInNewContext("new ArrayBuffer(32)"),
      vm.runInNewContext("new Uint16Array(16)"),
    ];
    for (const fake of fakes) {
      await assertRejects(
        () => mlDsa44.deriveKeyPair(asAny(fake)),
        MlDsaError,
        "seed must be a Uint8Array",
      );
      await assertRejects(
        () => mlDsa44.createSigner(asAny(fake)),
        MlDsaError,
        "sk must be a Uint8Array",
      );
      await assertRejects(
        () => mlDsa44.createVerifier(asAny(fake)),
        MlDsaError,
        "pk must be a Uint8Array",
      );
    }
  });
});

describe("zeroization of the hash states", () => {
  it("Keccak.reset should clear the state", () => {
    const h = new Keccak(136, 0x1f, 32, true);
    h.updateUnsafe(msg).writeIntoUnsafe(new Uint8Array(32));
    assertEquals(isZero(internals(h).state), false);
    h.reset();
    assertEquals(isZero(internals(h).state), true);
  });

  function assertHashesCleared(...instances: unknown[]) {
    for (const ctx of instances) {
      for (const name of ["_shake128", "_shake256"]) {
        const h = internals(ctx)[name];
        assertEquals(isZero(h.state), true, `${name}.state`);
      }
      assertEquals(isZero(internals(ctx)._block128), true);
      assertEquals(isZero(internals(ctx)._block256), true);
    }
  }

  PARAMS.forEach((p) =>
    it(`${p.name} should leave nothing behind in the hashes`, async () => {
      const [pk, sk] = await p.generateKeyPair();
      // created from a seed, and from a private key in the expanded form
      const signer = await p.createInternalSigner(sk);
      assertHashesCleared(signer);
      const signer2 = await p.createInternalSigner(
        await p.expandPrivateKey(sk),
      );
      assertHashesCleared(signer2);
      const verifier = await p.createVerifier(pk);
      assertHashesCleared(verifier);

      const sig = await signer.sign(msg);
      assertHashesCleared(signer);
      assertEquals(await verifier.verify(sig, msg), true);
      assertHashesCleared(verifier);

      // rejected by the norm check of z, while decoding the signature
      const badZ = sig.slice();
      badZ.fill(0, 64, 128);
      assertEquals(await verifier.verify(badZ, msg), false);
      assertHashesCleared(verifier);
      // rejected by the decoding of the hints
      const badHints = sig.slice();
      badHints.fill(0xFF, sig.length - 8);
      assertEquals(await verifier.verify(badHints, msg), false);
      assertHashesCleared(verifier);
      // rejected by the comparison of c~
      assertEquals(await verifier.verify(sig, msg.subarray(1)), false);
      assertHashesCleared(verifier);
      // rejected by the validation of the arguments
      await assertRejects(
        () => signer.sign(msg, { context: new Uint8Array(256) }),
        MlDsaError,
      );
      assertHashesCleared(signer);
    })
  );

  it("should leave nothing behind after the internal interfaces", async () => {
    const [pk, sk] = await mlDsa44.generateKeyPair();
    const signer = await mlDsa44.createInternalSigner(sk);
    const verifier = await mlDsa44.createVerifier(pk);
    const mPrime = new Uint8Array(40).fill(0x5a);
    const rnd = new Uint8Array(32);
    const mu = new Uint8Array(64).fill(0xa5);

    const sig = signInternal(signer, pk, mPrime, rnd);
    assertHashesCleared(signer);
    assertEquals(verifyInternal(verifier, sig, mPrime), true);
    assertHashesCleared(verifier);

    const sig2 = signMu(signer, mu, rnd);
    assertHashesCleared(signer);
    assertEquals(verifyMu(verifier, sig2, mu), true);
    assertHashesCleared(verifier);
    assertEquals(verifyMu(verifier, sig, mu), false);
    assertHashesCleared(verifier);
  });
});
