import { assertEquals, assertNotEquals, assertThrows } from "@std/assert";
import { describe, it } from "@std/testing/bdd";
import * as vm from "node:vm";

import {
  createSlhDsaShake128fSigner,
  createSlhDsaShake128fVerifier,
  createSlhDsaShake128sSigner,
  createSlhDsaShake128sVerifier,
  createSlhDsaShake192fSigner,
  createSlhDsaShake192fVerifier,
  createSlhDsaShake192sSigner,
  createSlhDsaShake192sVerifier,
  createSlhDsaShake256fSigner,
  createSlhDsaShake256fVerifier,
  createSlhDsaShake256sSigner,
  createSlhDsaShake256sVerifier,
  SlhDsaError,
} from "../mod.ts";
import { createPair, createTestableSlhDsa } from "./utils.ts";

const PARAMS = [
  {
    name: "SlhDsaShake128s",
    createSigner: createSlhDsaShake128sSigner,
    createVerifier: createSlhDsaShake128sVerifier,
    n: 16,
    sig: 7856,
  },
  {
    name: "SlhDsaShake128f",
    createSigner: createSlhDsaShake128fSigner,
    createVerifier: createSlhDsaShake128fVerifier,
    n: 16,
    sig: 17088,
  },
  {
    name: "SlhDsaShake192s",
    createSigner: createSlhDsaShake192sSigner,
    createVerifier: createSlhDsaShake192sVerifier,
    n: 24,
    sig: 16224,
  },
  {
    name: "SlhDsaShake192f",
    createSigner: createSlhDsaShake192fSigner,
    createVerifier: createSlhDsaShake192fVerifier,
    n: 24,
    sig: 35664,
  },
  {
    name: "SlhDsaShake256s",
    createSigner: createSlhDsaShake256sSigner,
    createVerifier: createSlhDsaShake256sVerifier,
    n: 32,
    sig: 29792,
  },
  {
    name: "SlhDsaShake256f",
    createSigner: createSlhDsaShake256fSigner,
    createVerifier: createSlhDsaShake256fVerifier,
    n: 32,
    sig: 49856,
  },
].map((p) => ({
  ...p,
  // a signer and a verifier as one object
  create: () => createPair(p.createSigner, p.createVerifier),
}));

// Key generation and signing are slow, and about ten times slower when the
// test coverage is measured, as `deno task test` does: signing once takes
// about a minute there with a parameter set for small signatures (s). So the
// tests here do not sign with them, which the tests with the ACVP vectors do,
// and the tests of the details use only the fastest parameter set. The code
// is the same for all of them.
const FAST_PARAMS = PARAMS.filter((p) => p.name.endsWith("f"));
const DETAILED_PARAMS = PARAMS.filter((p) => p.name === "SlhDsaShake128f");

const createSlhDsaShake128s = PARAMS[0].create;
const createSlhDsaShake128f = PARAMS[1].create;
const createSlhDsaShake192f = PARAMS[3].create;

const msg = new TextEncoder().encode("hello world");

FAST_PARAMS.forEach((p) =>
  describe(p.name, () => {
    describe("A sample code in README.", () => {
      it("should work normally", async () => {
        const signer = await p.createSigner();
        const [pk, sk] = signer.generateKeyPair();
        assertEquals(pk.length, 2 * p.n);
        assertEquals(sk.length, 4 * p.n);
        // the private key ends with the public key
        assertEquals(sk.subarray(2 * p.n), pk);

        const sig = signer.sign(sk, msg);
        assertEquals(sig.length, p.sig);

        const verifier = await p.createVerifier();
        assertEquals(verifier.verify(pk, sig, msg), true);
        assertEquals(verifier.verify(pk, sig, msg.subarray(1)), false);
      });
    });
  })
);

PARAMS.forEach((p) =>
  describe(p.name, () => {
    describe("deriveKeyPair", () => {
      it("should derive a key pair of the expected form", async () => {
        const signer = await p.createSigner();
        const seed = new Uint8Array(3 * p.n);
        globalThis.crypto.getRandomValues(seed);
        const [pk, sk] = signer.deriveKeyPair(seed);
        assertEquals(pk.length, 2 * p.n);
        assertEquals(sk.length, 4 * p.n);
        // SK.seed || SK.prf || PK.seed, and then PK.root
        assertEquals(sk.subarray(0, 3 * p.n), seed);
        assertEquals(sk.subarray(2 * p.n), pk);
      });
    });

    describe("verify", () => {
      it("should reject a signature of an incorrect length", async () => {
        const verifier = await p.createVerifier();
        const pk = new Uint8Array(2 * p.n);
        for (const size of [0, p.sig - 1, p.sig + 1]) {
          assertEquals(verifier.verify(pk, new Uint8Array(size), msg), false);
        }
        // of the correct length, but not a signature
        assertEquals(verifier.verify(pk, new Uint8Array(p.sig), msg), false);
      });
    });
  })
);

DETAILED_PARAMS.forEach((p) =>
  describe(p.name, () => {
    describe("generateKeyPair", () => {
      it("should generate a different key pair each time", async () => {
        const ctx = await p.create();
        const [pk1, sk1] = ctx.generateKeyPair();
        const [pk2, sk2] = ctx.generateKeyPair();
        assertNotEquals(pk1, pk2);
        assertNotEquals(sk1, sk2);
      });
    });

    describe("deriveKeyPair", () => {
      it("should derive the same key pair from the same seed", async () => {
        const ctx = await p.create();
        const seed = new Uint8Array(3 * p.n).fill(1);
        const [pk, sk] = ctx.deriveKeyPair(seed);
        const [pk2, sk2] = ctx.deriveKeyPair(seed);
        assertEquals(pk, pk2);
        assertEquals(sk, sk2);
        const [pk3, _sk3] = ctx.deriveKeyPair(new Uint8Array(3 * p.n).fill(2));
        assertNotEquals(pk, pk3);
      });

      it("should throw SlhDsaError if the seed is not 3n octets", async () => {
        const ctx = await p.create();
        for (const size of [0, 3 * p.n - 1, 3 * p.n + 1, 4 * p.n]) {
          assertThrows(
            () => ctx.deriveKeyPair(new Uint8Array(size)),
            SlhDsaError,
            `seed must be ${3 * p.n} bytes in length`,
          );
        }
      });

      it("should not modify the seed", async () => {
        const ctx = await p.create();
        const seed = new Uint8Array(3 * p.n).fill(0x2a);
        ctx.deriveKeyPair(seed);
        assertEquals(seed, new Uint8Array(3 * p.n).fill(0x2a));
      });
    });

    describe("sign", () => {
      it("should be hedged by default", async () => {
        const ctx = await p.create();
        const [pk, sk] = ctx.generateKeyPair();
        const sig1 = ctx.sign(sk, msg);
        const sig2 = ctx.sign(sk, msg);
        assertNotEquals(sig1, sig2);
        assertEquals(ctx.verify(pk, sig1, msg), true);
        assertEquals(ctx.verify(pk, sig2, msg), true);
      });

      it("should be reproducible with a seed", async () => {
        const ctx = await p.create();
        const [pk, sk] = ctx.generateKeyPair();
        const seed = new Uint8Array(p.n);
        const sig1 = ctx.sign(sk, msg, { seed });
        const sig2 = ctx.sign(sk, msg, { seed });
        assertEquals(sig1, sig2);
        assertEquals(ctx.verify(pk, sig1, msg), true);
        // a supplied seed belongs to the caller and is left as it is
        assertEquals(seed, new Uint8Array(p.n));

        const sig3 = ctx.sign(sk, msg, { seed: new Uint8Array(p.n).fill(1) });
        assertNotEquals(sig1, sig3);
        assertEquals(ctx.verify(pk, sig3, msg), true);
      });

      it("should be deterministic if requested", async () => {
        const ctx = await p.create();
        const [pk, sk] = ctx.generateKeyPair();
        const sig1 = ctx.sign(sk, msg, { deterministic: true });
        const sig2 = ctx.sign(sk, msg, { deterministic: true });
        assertEquals(sig1, sig2);
        assertEquals(ctx.verify(pk, sig1, msg), true);
        // the deterministic variant uses PK.seed in place of the randomness
        const pkSeed = pk.subarray(0, p.n);
        assertEquals(ctx.sign(sk, msg, { seed: pkSeed }), sig1);
        // the private key is left as it is
        assertEquals(sk.subarray(2 * p.n), pk);
      });

      it("should throw SlhDsaError if a seed is given for deterministic signing", async () => {
        const ctx = await p.create();
        const [_pk, sk] = ctx.generateKeyPair();
        assertThrows(
          () =>
            ctx.sign(sk, msg, {
              deterministic: true,
              seed: new Uint8Array(p.n),
            }),
          SlhDsaError,
          "seed must not be given for deterministic signing",
        );
      });

      it("should sign an empty message", async () => {
        const ctx = await p.create();
        const [pk, sk] = ctx.generateKeyPair();
        const empty = new Uint8Array(0);
        const sig = ctx.sign(sk, empty);
        assertEquals(ctx.verify(pk, sig, empty), true);
        assertEquals(ctx.verify(pk, sig, msg), false);
      });

      it("should sign a message longer than a block of SHAKE256", async () => {
        const ctx = await p.create();
        const [pk, sk] = ctx.generateKeyPair();
        const long = new Uint8Array(1000);
        globalThis.crypto.getRandomValues(long);
        const sig = ctx.sign(sk, long);
        assertEquals(ctx.verify(pk, sig, long), true);
        long[999] ^= 0x01;
        assertEquals(ctx.verify(pk, sig, long), false);
      });

      it("should bind the signature to the context", async () => {
        const ctx = await p.create();
        const [pk, sk] = ctx.generateKeyPair();
        const context = new Uint8Array(255).fill(0x41);
        const sig = ctx.sign(sk, msg, { context });
        assertEquals(ctx.verify(pk, sig, msg, { context }), true);
        assertEquals(ctx.verify(pk, sig, msg), false);
        assertEquals(
          ctx.verify(pk, sig, msg, { context: context.subarray(1) }),
          false,
        );
        // the empty context is the default
        const sig2 = ctx.sign(sk, msg, { context: new Uint8Array(0) });
        assertEquals(ctx.verify(pk, sig2, msg), true);
      });

      it("should throw SlhDsaError if the context is too long", async () => {
        const ctx = await p.create();
        const [_pk, sk] = ctx.generateKeyPair();
        assertThrows(
          () => ctx.sign(sk, msg, { context: new Uint8Array(256) }),
          SlhDsaError,
          "context must be at most 255 bytes in length",
        );
      });

      it("should throw SlhDsaError if the seed is not n octets", async () => {
        const ctx = await p.create();
        const [_pk, sk] = ctx.generateKeyPair();
        for (const size of [0, p.n - 1, p.n + 1]) {
          assertThrows(
            () => ctx.sign(sk, msg, { seed: new Uint8Array(size) }),
            SlhDsaError,
            `seed must be ${p.n} bytes in length`,
          );
        }
      });

      it("should throw SlhDsaError if the private key is invalid", async () => {
        const ctx = await p.create();
        const [pk, sk] = ctx.generateKeyPair();
        for (const invalid of [new Uint8Array(0), sk.subarray(1), pk]) {
          assertThrows(
            () => ctx.sign(invalid, msg),
            SlhDsaError,
            "invalid private key",
          );
        }
        // Each part of the private key which does not belong to the others:
        // SK.seed, PK.seed and PK.root. (SK.prf is not related to them.)
        for (const pos of [0, 2 * p.n, 3 * p.n]) {
          const broken = sk.slice();
          broken[pos] ^= 0x01;
          assertThrows(
            () => ctx.sign(broken, msg),
            SlhDsaError,
            "invalid private key",
          );
        }
      });
    });

    describe("verify", () => {
      it("should reject a modified message, signature or key", async () => {
        const ctx = await p.create();
        const [pk, sk] = ctx.generateKeyPair();
        const [pk2, _sk2] = ctx.generateKeyPair();
        const sig = ctx.sign(sk, msg);
        assertEquals(ctx.verify(pk, sig, msg), true);

        assertEquals(ctx.verify(pk2, sig, msg), false);
        assertEquals(ctx.verify(pk, sig, msg.subarray(1)), false);
        // PK.seed and PK.root
        for (const pos of [0, p.n, 2 * p.n - 1]) {
          const modified = pk.slice();
          modified[pos] ^= 0x01;
          assertEquals(ctx.verify(modified, sig, msg), false);
        }
        // R, the FORS signature, and the first and the last XMSS signatures
        // of the hypertree signature
        const ht = sig.length - 1;
        for (const pos of [0, p.n, 1000, ht - 2000, ht - p.n, ht]) {
          const modified = sig.slice();
          modified[pos] ^= 0x01;
          assertEquals(ctx.verify(pk, modified, msg), false, `at ${pos}`);
        }
      });

      it("should reject a signature of an incorrect length", async () => {
        const ctx = await p.create();
        const [pk, sk] = ctx.generateKeyPair();
        const sig = ctx.sign(sk, msg);
        const longer = new Uint8Array(sig.length + 1);
        longer.set(sig);
        assertEquals(ctx.verify(pk, new Uint8Array(0), msg), false);
        assertEquals(ctx.verify(pk, sig.subarray(1), msg), false);
        assertEquals(ctx.verify(pk, longer, msg), false);
      });

      it("should reject a public key of an incorrect length", async () => {
        const ctx = await p.create();
        const [pk, sk] = ctx.generateKeyPair();
        const sig = ctx.sign(sk, msg);
        for (const invalid of [new Uint8Array(0), pk.subarray(1), sk]) {
          assertEquals(ctx.verify(invalid, sig, msg), false);
        }
      });

      it("should verify again after a rejection", async () => {
        const ctx = await p.create();
        const [pk, sk] = ctx.generateKeyPair();
        const sig = ctx.sign(sk, msg);
        assertEquals(ctx.verify(pk, sig.subarray(1), msg), false);
        const modified = sig.slice();
        modified.fill(0xFF, sig.length - 8);
        assertEquals(ctx.verify(pk, modified, msg), false);
        assertEquals(ctx.verify(pk, sig, msg), true);
      });

      it("should throw SlhDsaError if the context is too long", async () => {
        const ctx = await p.create();
        const [pk, sk] = ctx.generateKeyPair();
        const sig = ctx.sign(sk, msg);
        assertThrows(
          () => ctx.verify(pk, sig, msg, { context: new Uint8Array(256) }),
          SlhDsaError,
          "context must be at most 255 bytes in length",
        );
      });

      it("should accept the arguments as views at an offset", async () => {
        const ctx = await p.create();
        const [pk, sk] = ctx.generateKeyPair();
        const at = (v: Uint8Array): Uint8Array => {
          const buf = new Uint8Array(v.length + 7).fill(0xEE);
          buf.set(v, 5);
          return buf.subarray(5, 5 + v.length);
        };
        const seed = new Uint8Array(p.n).fill(3);
        const sig = ctx.sign(sk, msg, { seed });
        assertEquals(ctx.sign(at(sk), at(msg), { seed: at(seed) }), sig);
        assertEquals(ctx.verify(at(pk), at(sig), at(msg)), true);
      });
    });
  })
);

describe("interoperability between parameter sets", () => {
  it("should not accept keys of another security category", async () => {
    const ctx128 = await createSlhDsaShake128f();
    const ctx192 = await createSlhDsaShake192f();
    const [pk, sk] = ctx128.generateKeyPair();
    const sig = ctx128.sign(sk, msg);
    assertThrows(() => ctx192.sign(sk, msg), SlhDsaError);
    assertEquals(ctx192.verify(pk, sig, msg), false);
  });

  it("should not accept keys of the other parameter set of the same security category", async () => {
    // The keys of SLH-DSA-SHAKE-128s and SLH-DSA-SHAKE-128f have the same
    // sizes, but PK.root is the root of another hypertree.
    const ctxS = await createSlhDsaShake128s();
    const ctxF = await createSlhDsaShake128f();
    const [pkS, skS] = ctxS.deriveKeyPair(new Uint8Array(48).fill(1));
    assertThrows(
      () => ctxF.sign(skS, msg),
      SlhDsaError,
      "invalid private key",
    );
    const [pkF, skF] = ctxF.generateKeyPair();
    const sig = ctxF.sign(skF, msg);
    assertEquals(ctxF.verify(pkF, sig, msg), true);
    assertEquals(ctxS.verify(pkF, sig, msg), false);
    assertEquals(ctxF.verify(pkS, sig, msg), false);
  });
});

describe("separation of the signer and the verifier", () => {
  PARAMS.forEach((p) =>
    it(`${p.name} should expose only the operations of each role`, async () => {
      const signer = await p.createSigner();
      const verifier = await p.createVerifier();
      assertEquals(typeof signer.generateKeyPair, "function");
      assertEquals(typeof signer.deriveKeyPair, "function");
      assertEquals(typeof signer.sign, "function");
      assertEquals("verify" in signer, false);
      assertEquals(typeof verifier.verify, "function");
      for (const name of ["generateKeyPair", "deriveKeyPair", "sign"]) {
        assertEquals(name in verifier, false, name);
      }
    })
  );
});

// deno-lint-ignore no-explicit-any
const asAny = (v: unknown): any => v;

describe("arguments which are not Uint8Array", () => {
  // An ArrayBuffer has `byteLength` but no elements, so it must not be
  // accepted and silently handled as an empty input.
  const invalids = [
    new ArrayBuffer(48),
    new Uint16Array(24),
    new DataView(new ArrayBuffer(48)),
    Array.from(new Uint8Array(48)),
    "00".repeat(48),
    null,
  ];

  it("should be rejected by deriveKeyPair", async () => {
    const ctx = await createSlhDsaShake128f();
    for (const invalid of invalids) {
      assertThrows(
        () => ctx.deriveKeyPair(asAny(invalid)),
        SlhDsaError,
        "seed must be a Uint8Array",
      );
    }
  });

  it("should be rejected by sign", async () => {
    const ctx = await createSlhDsaShake128f();
    const [_pk, sk] = ctx.generateKeyPair();
    for (const invalid of invalids) {
      assertThrows(
        () => ctx.sign(asAny(invalid), msg),
        SlhDsaError,
        "sk must be a Uint8Array",
      );
      assertThrows(
        () => ctx.sign(sk, asAny(invalid)),
        SlhDsaError,
        "msg must be a Uint8Array",
      );
      assertThrows(
        () => ctx.sign(sk, msg, { context: asAny(invalid) }),
        SlhDsaError,
        "context must be a Uint8Array",
      );
      assertThrows(
        () => ctx.sign(sk, msg, { seed: asAny(invalid) }),
        SlhDsaError,
        "seed must be a Uint8Array",
      );
    }
    assertThrows(
      () => ctx.sign(sk, asAny(sk.buffer)),
      SlhDsaError,
      "msg must be a Uint8Array",
    );
  });

  it("should be rejected by verify", async () => {
    const ctx = await createSlhDsaShake128f();
    const [pk, sk] = ctx.generateKeyPair();
    const sig = ctx.sign(sk, msg);
    for (const invalid of invalids) {
      assertThrows(
        () => ctx.verify(asAny(invalid), sig, msg),
        SlhDsaError,
        "pk must be a Uint8Array",
      );
      assertThrows(
        () => ctx.verify(pk, asAny(invalid), msg),
        SlhDsaError,
        "sig must be a Uint8Array",
      );
      assertThrows(
        () => ctx.verify(pk, sig, asAny(invalid)),
        SlhDsaError,
        "msg must be a Uint8Array",
      );
      assertThrows(
        () => ctx.verify(pk, sig, msg, { context: asAny(invalid) }),
        SlhDsaError,
        "context must be a Uint8Array",
      );
    }
    // The same octets as the key and the message, as ArrayBuffer.
    assertThrows(
      () => ctx.verify(asAny(pk.buffer), sig, msg),
      SlhDsaError,
      "pk must be a Uint8Array",
    );
    assertThrows(
      () => ctx.verify(pk, sig, asAny(msg.buffer)),
      SlhDsaError,
      "msg must be a Uint8Array",
    );
  });

  it("should accept a subclass of Uint8Array", async () => {
    class Bytes extends Uint8Array {}
    const ctx = await createSlhDsaShake128f();
    const seed = new Bytes(48).fill(7);
    const [pk, sk] = ctx.deriveKeyPair(seed);
    const [pk2, _sk2] = ctx.deriveKeyPair(new Uint8Array(48).fill(7));
    assertEquals(pk, pk2);
    const sig = ctx.sign(sk, Bytes.from(msg));
    assertEquals(ctx.verify(pk, sig, msg), true);
  });

  it("should accept a Uint8Array created in another realm", async () => {
    const ctx = await createSlhDsaShake128f();
    const [pk, sk] = ctx.deriveKeyPair(new Uint8Array(48).fill(7));
    const sig = ctx.sign(sk, msg, { seed: new Uint8Array(16) });
    for (
      const code of [
        "new Uint8Array(48).fill(7)",
        "class Bytes extends Uint8Array {}; new Bytes(48).fill(7)",
      ]
    ) {
      const seed: Uint8Array = vm.runInNewContext(code);
      assertEquals(seed instanceof Uint8Array, false);
      const [pk2, sk2] = ctx.deriveKeyPair(seed);
      assertEquals(pk2, pk);
      assertEquals(sk2, sk);
    }
    const foreign = (v: Uint8Array): Uint8Array =>
      vm.runInNewContext(
        `class Bytes extends Uint8Array {}; Bytes.from([${v.join(",")}])`,
      );
    assertEquals(
      ctx.sign(foreign(sk), foreign(msg), {
        seed: foreign(new Uint8Array(16)),
      }),
      sig,
    );
    assertEquals(ctx.verify(foreign(pk), foreign(sig), foreign(msg)), true);
  });

  it("should reject an object which pretends to be a Uint8Array", async () => {
    const ctx = await createSlhDsaShake128f();
    const fakes = [
      { constructor: { name: "Uint8Array" }, length: 48, byteLength: 48 },
      { [Symbol.toStringTag]: "Uint8Array", length: 48, byteLength: 48 },
      new Proxy(new Uint8Array(48), {}),
      vm.runInNewContext("new ArrayBuffer(48)"),
      vm.runInNewContext("new Uint16Array(24)"),
    ];
    for (const fake of fakes) {
      assertThrows(
        () => ctx.deriveKeyPair(asAny(fake)),
        SlhDsaError,
        "seed must be a Uint8Array",
      );
    }
  });
});

describe("arguments which have lost their elements", () => {
  // The length of such a Uint8Array is 0, so it must not be accepted and
  // silently handled as an empty input.
  const detached = (size: number): Uint8Array => {
    const v = new Uint8Array(size).fill(1);
    structuredClone(v, { transfer: [v.buffer] });
    return v;
  };
  const outOfBounds = (size: number): Uint8Array => {
    const buf = new (asAny(ArrayBuffer))(size + 8, { maxByteLength: size + 8 });
    const v = new Uint8Array(buf, 8, size);
    buf.resize(4);
    return v;
  };
  const error = "must not be detached or out of bounds";

  for (
    const [kind, lost] of [["detached", detached], [
      "out of bounds",
      outOfBounds,
    ]] as const
  ) {
    it(`should be rejected by deriveKeyPair if ${kind}`, async () => {
      const ctx = await createSlhDsaShake128f();
      assertEquals(lost(48).byteLength, 0);
      assertThrows(
        () => ctx.deriveKeyPair(lost(48)),
        SlhDsaError,
        "seed " + error,
      );
    });

    it(`should be rejected by sign if ${kind}`, async () => {
      const ctx = await createSlhDsaShake128f();
      const [_pk, sk] = ctx.generateKeyPair();
      assertThrows(() => ctx.sign(lost(64), msg), SlhDsaError, "sk " + error);
      assertThrows(() => ctx.sign(sk, lost(3)), SlhDsaError, "msg " + error);
      assertThrows(
        () => ctx.sign(sk, msg, { context: lost(3) }),
        SlhDsaError,
        "context " + error,
      );
      assertThrows(
        () => ctx.sign(sk, msg, { seed: lost(16) }),
        SlhDsaError,
        "seed " + error,
      );
    });

    it(`should be rejected by verify if ${kind}`, async () => {
      const ctx = await createSlhDsaShake128f();
      const [pk, sk] = ctx.generateKeyPair();
      // The signatures which the lost arguments would be taken for.
      const empty = new Uint8Array(0);
      const sig = ctx.sign(sk, empty);
      const ctxSig = ctx.sign(sk, msg, { context: empty });
      assertEquals(ctx.verify(pk, sig, empty), true);
      assertEquals(ctx.verify(pk, ctxSig, msg, { context: empty }), true);
      assertThrows(
        () => ctx.verify(lost(32), sig, empty),
        SlhDsaError,
        "pk " + error,
      );
      assertThrows(
        () => ctx.verify(pk, lost(17088), empty),
        SlhDsaError,
        "sig " + error,
      );
      assertThrows(
        () => ctx.verify(pk, sig, lost(3)),
        SlhDsaError,
        "msg " + error,
      );
      assertThrows(
        () => ctx.verify(pk, ctxSig, msg, { context: lost(3) }),
        SlhDsaError,
        "context " + error,
      );
    });
  }

  it("should be rejected even if a subclass hides the lost length", async () => {
    // A subclass is accepted, and can override what the length looks like.
    class Fixed extends Uint8Array {
      override get byteLength(): number {
        return 3;
      }
    }
    const ctx = await createSlhDsaShake128f();
    const [_pk, sk] = ctx.generateKeyPair();
    const lost = new Fixed(3).fill(1);
    assertEquals(ctx.sign(sk, lost).byteLength, 17088);
    structuredClone(lost, { transfer: [lost.buffer] });
    assertEquals(lost.byteLength, 3);
    assertEquals(lost.length, 0);
    assertThrows(() => ctx.sign(sk, lost), SlhDsaError, "msg " + error);
    assertThrows(
      () => ctx.sign(sk, msg, { context: lost }),
      SlhDsaError,
      "context " + error,
    );
  });
});

describe("zeroization of the working buffers", () => {
  // deno-lint-ignore no-explicit-any
  const internals = (v: unknown): any => v;
  const isZero = (v: ArrayLike<number>) =>
    Array.prototype.every.call(v, (x: number) => x === 0);

  const SHARED = [
    "_state",
    "_scratch",
    "_adrs",
    "_adrs2",
    "_digest",
    "_indices",
    "_digits",
    "_wots",
    "_roots",
    "_node",
    "_pair",
  ];
  const SIGNER_ONLY = ["_skAdrs", "_tree", "_forsSk"];

  function assertCleared(pair: { signer: unknown; verifier: unknown }) {
    for (const ctx of [pair.signer, pair.verifier]) {
      const names = ctx === pair.signer ? [...SHARED, ...SIGNER_ONLY] : SHARED;
      for (const name of names) {
        assertEquals(isZero(internals(ctx)[name]), true, name);
      }
      const shake = internals(ctx)._shake;
      assertEquals(isZero(shake.state), true, "_shake.state");
      assertEquals(isZero(shake._B), true, "_shake._B");
      // no reference to the key is kept
      assertEquals(internals(ctx)._pkSeed.length, 0, "_pkSeed");
      for (const name of ["_treeHi", "_treeLo", "_leaf"]) {
        assertEquals(internals(ctx)[name], 0, name);
      }
    }
  }

  // After an operation, the buffers below have values derived from the
  // message or the key, unless they are wiped.
  it("should have something to clear", async () => {
    const ctx = await createTestableSlhDsa("SLH-DSA-SHAKE-128f");
    const [pk, sk] = ctx.generateKeyPair();
    const signer = internals(ctx.signer);
    const verifier = internals(ctx.verifier);
    signer._zero = () => {};
    verifier._zero = () => {};
    const sig = ctx.sign(sk, msg);
    for (const name of [...SHARED, ...SIGNER_ONLY]) {
      // only the computation of a root from a signature uses _pair
      if (name === "_pair") continue;
      assertEquals(isZero(signer[name]), false, name);
    }
    assertEquals(ctx.verify(pk, sig, msg), true);
    for (const name of SHARED) {
      assertEquals(isZero(verifier[name]), false, name);
    }
  });

  DETAILED_PARAMS.forEach((p) =>
    it(`${p.name} should leave nothing behind`, async () => {
      const ctx = await p.create();
      const [pk, sk] = ctx.generateKeyPair();
      assertCleared(ctx);
      ctx.deriveKeyPair(new Uint8Array(3 * p.n));
      assertCleared(ctx);
      const sig = ctx.sign(sk, msg);
      assertCleared(ctx);
      assertEquals(ctx.verify(pk, sig, msg), true);
      assertCleared(ctx);

      // rejected by the comparison with PK.root
      assertEquals(ctx.verify(pk, sig, msg.subarray(1)), false);
      assertCleared(ctx);
      // rejected by the length
      assertEquals(ctx.verify(pk, sig.subarray(1), msg), false);
      assertCleared(ctx);
      // rejected by the private key validation
      const badSk = sk.slice();
      badSk[0] ^= 0x01;
      assertThrows(() => ctx.sign(badSk, msg), SlhDsaError);
      assertCleared(ctx);
    })
  );

  it("should leave nothing behind after the internal interfaces", async () => {
    const ctx = await createTestableSlhDsa("SLH-DSA-SHAKE-128f");
    const [pk, sk] = ctx.generateKeyPair();
    const m = new Uint8Array(40).fill(0x5a);

    const sig = ctx.signInternal(sk, m, new Uint8Array(16));
    assertCleared(ctx);
    assertEquals(ctx.verifyInternal(pk, sig, m), true);
    assertCleared(ctx);
    assertEquals(ctx.verifyInternal(pk, sig, m.subarray(1)), false);
    assertCleared(ctx);
  });
});
