import { assertEquals, assertNotEquals, assertRejects } from "@std/assert";
import { describe, it } from "@std/testing/bdd";

import { FnDsaError } from "../mod.ts";
import { MAX_fg_BITS, trimI8Decode, trimI8Encode } from "../src/codec.ts";
import { expandedKeySize, isNtruBasis } from "../src/sign.ts";
import { completePrivate } from "../src/vrfy.ts";
import { FN_DSA_1024, FN_DSA_512, type FnDsaSuite, SUITES } from "./utils.ts";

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

const msg = new TextEncoder().encode("hello world");
const NONCE_LEN = 40;

// Key generation takes much longer than the other operations, so the tests
// of a parameter set share a key pair.
const keyPairs = new Map<string, Promise<[Uint8Array, Uint8Array]>>();
function keyPair(p: FnDsaSuite): Promise<[Uint8Array, Uint8Array]> {
  let kp = keyPairs.get(p.name);
  if (kp === undefined) {
    kp = p.generateKeyPair();
    keyPairs.set(p.name, kp);
  }
  return kp;
}

/** The length of a signature without the padding. */
function unpaddedLength(sig: Uint8Array): number {
  let end = sig.length;
  while (sig[end - 1] === 0) end--;
  return end;
}

SUITES.forEach((p) =>
  describe(p.name, () => {
    describe("A sample code in README.", () => {
      it("should work normally", async () => {
        const [pk, sk] = await p.generateKeyPair();
        assertEquals(pk.length, p.pk);
        assertEquals(sk.length, p.sk);

        const signer = await p.createSigner(sk);
        const sig = await signer.sign(msg);
        assertEquals(sig.length, p.sig);
        signer.destroy();

        const verifier = await p.createVerifier(pk);
        assertEquals(await verifier.verify(sig, msg), true);
      });
    });

    describe("generateKeyPair", () => {
      it("should generate a different key pair each time", async () => {
        const [pk1, sk1] = await keyPair(p);
        const [pk2, sk2] = await p.generateKeyPair();
        assertNotEquals(pk1, pk2);
        assertNotEquals(sk1, sk2);
      });
    });

    describe("deriveKeyPair", () => {
      it("should be deterministic", async () => {
        const seed = new Uint8Array(48).fill(7);
        const [pk1, sk1] = await p.deriveKeyPair(seed);
        const [pk2, sk2] = await p.deriveKeyPair(seed);
        assertEquals(pk1, pk2);
        assertEquals(sk1, sk2);
        assertEquals(pk1.length, p.pk);
        assertEquals(sk1.length, p.sk);
        // The seed is not modified.
        assertEquals(seed, new Uint8Array(48).fill(7));

        const signer = await p.createSigner(sk1);
        const verifier = await p.createVerifier(pk1);
        assertEquals(await verifier.verify(await signer.sign(msg), msg), true);
      });

      it("should throw FnDsaError if the seed is not 48 octets", async () => {
        for (const size of [0, 32, 47, 49]) {
          await assertRejects(
            () => p.deriveKeyPair(new Uint8Array(size)),
            FnDsaError,
            "seed must be 48 bytes in length",
          );
        }
      });

      it("should validate the number of the octets which the seed has", async () => {
        await assertRejects(
          () => p.deriveKeyPair(new FakeLength(32, 48)),
          FnDsaError,
          "seed must be 48 bytes in length",
        );
      });
    });

    describe("createSigner", () => {
      it("should throw FnDsaError if the private key is invalid", async () => {
        const [, sk] = await keyPair(p);
        for (const size of [0, 48, p.sk - 1, p.sk + 1]) {
          await assertRejects(
            () => p.createSigner(new Uint8Array(size)),
            FnDsaError,
            "invalid private key",
          );
        }
        await assertRejects(
          () => p.createSigner(new FakeLength(p.sk - 1, p.sk)),
          FnDsaError,
          "invalid private key",
        );
        // The header.
        const bad = sk.slice();
        bad[0] ^= 0x01;
        await assertRejects(
          () => p.createSigner(bad),
          FnDsaError,
          "invalid private key",
        );
        // -2^(bits-1), which is not encoded: the first coefficient of f.
        const bits = p.logn === 9 ? 6 : 5;
        const bad2 = sk.slice();
        bad2[1] = (bad2[1] & (0xff >> bits)) | (0x80 >> 0);
        bad2[1] &= ~(((1 << (bits - 1)) - 1) << (8 - bits)) & 0xff;
        await assertRejects(
          () => p.createSigner(bad2),
          FnDsaError,
          "invalid private key",
        );
        // F = 0: G = 0 satisfies f * G - g * F = q modulo q, and not over
        // the integers. Signing with such a key would not end.
        const fgSize = (((1 << p.logn) * bits) + 7) >> 3;
        const bad3 = sk.slice();
        bad3.fill(0, 1 + 2 * fgSize);
        await assertRejects(
          () => p.createSigner(bad3),
          FnDsaError,
          "invalid private key",
        );
        // One coefficient of F changed.
        const bad4 = sk.slice();
        bad4[p.sk - 1] ^= 0x01;
        await assertRejects(
          () => p.createSigner(bad4),
          FnDsaError,
          "invalid private key",
        );
        // f which is not invertible modulo q.
        const zero = new Uint8Array(p.sk);
        zero[0] = sk[0];
        await assertRejects(
          () => p.createSigner(zero),
          FnDsaError,
          "invalid private key",
        );
      });

      it("should throw FnDsaError if the basis is not short", async () => {
        // (f, g + x^j * f, F, G + x^j * F) satisfies f * G - g * F = q as
        // (f, g, F, G) does, with a longer g: a key which key generation
        // does not give.
        const [, sk] = await keyPair(p);
        const n = 1 << p.logn;
        const bits = MAX_fg_BITS[p.logn];
        const size = ((n * bits) + 7) >> 3;
        const f = new Int8Array(n);
        const g = new Int8Array(n);
        const F = new Int8Array(n);
        trimI8Decode(f, p.logn, bits, sk.subarray(1, 1 + size));
        trimI8Decode(g, p.logn, bits, sk.subarray(1 + size, 1 + 2 * size));
        trimI8Decode(F, p.logn, 8, sk.subarray(1 + 2 * size));
        let rejected = 0;
        for (let j = 0; j < n && rejected === 0; j++) {
          // g2 = g + x^j * f modulo x^n + 1
          const g2 = new Int8Array(n);
          let fits = true;
          for (let u = 0; u < n; u++) {
            const v = u + j < n ? f[u] : -f[u];
            const w = g[(u + j) % n] + v;
            fits &&= Math.abs(w) < (1 << (bits - 1));
            g2[(u + j) % n] = w;
          }
          const G2 = new Int8Array(n);
          if (
            !fits || !completePrivate(G2, f, g2, F, p.logn) ||
            !isNtruBasis(f, g2, F, G2, p.logn)
          ) {
            continue;
          }
          const bad = sk.slice();
          assertEquals(
            trimI8Encode(bad.subarray(1 + size), g2, p.logn, bits),
            size,
          );
          await assertRejects(
            () => p.createSigner(bad),
            FnDsaError,
            "invalid private key",
          );
          rejected++;
        }
        assertEquals(rejected, 1);
      });

      it("should hold a copy of the private key", async () => {
        const [pk, sk] = await keyPair(p);
        const copy = sk.slice();
        const signer = await p.createSigner(copy);
        copy.fill(0);
        const verifier = await p.createVerifier(pk);
        assertEquals(await verifier.verify(await signer.sign(msg), msg), true);
      });

      it("should throw FnDsaError if useWebCrypto is invalid", async () => {
        const [pk, sk] = await keyPair(p);
        const opts = { useWebCrypto: "yes" } as unknown as {
          useWebCrypto: boolean;
        };
        await assertRejects(
          () => p.createSigner(sk, opts),
          FnDsaError,
          'useWebCrypto must be a boolean or "auto"',
        );
        await assertRejects(
          () => p.createVerifier(pk, opts),
          FnDsaError,
          'useWebCrypto must be a boolean or "auto"',
        );
        for (const useWebCrypto of [true, false, "auto"] as const) {
          const signer = await p.createSigner(sk, { useWebCrypto });
          const verifier = await p.createVerifier(pk, { useWebCrypto });
          assertEquals(
            await verifier.verify(await signer.sign(msg), msg),
            true,
          );
        }
      });
    });

    describe("sign", () => {
      it("should be randomized", async () => {
        const [pk, sk] = await keyPair(p);
        const signer = await p.createSigner(sk);
        const sig1 = await signer.sign(msg);
        const sig2 = await signer.sign(msg);
        assertNotEquals(sig1, sig2);
        // Also the nonce.
        assertNotEquals(
          sig1.subarray(1, 1 + NONCE_LEN),
          sig2.subarray(1, 1 + NONCE_LEN),
        );
        const verifier = await p.createVerifier(pk);
        assertEquals(await verifier.verify(sig1, msg), true);
        assertEquals(await verifier.verify(sig2, msg), true);
      });

      it("should sign an empty message and a long one", async () => {
        const [pk, sk] = await keyPair(p);
        const signer = await p.createSigner(sk);
        const verifier = await p.createVerifier(pk);
        for (const m of [new Uint8Array(0), new Uint8Array(10000).fill(1)]) {
          const sig = await signer.sign(m);
          assertEquals(sig.length, p.sig);
          assertEquals(sig[0], 0x30 + p.logn);
          assertEquals(await verifier.verify(sig, m), true);
          assertEquals(await verifier.verify(sig, msg), false);
        }
      });
    });

    describe("destroy", () => {
      it("should not have the private key as a property", async () => {
        const [, sk] = await keyPair(p);
        const signer = await p.createSigner(sk);
        for (const value of Object.values(signer)) {
          assertEquals(ArrayBuffer.isView(value), false);
        }
      });

      it("should erase the private key", async () => {
        const [, sk] = await keyPair(p);
        const signer = await p.createSigner(sk);
        signer.destroy();
        // A signer gives no access to what it holds, so the arrays which it
        // allocates are recorded: the expanded key is the one of this size.
        const size = expandedKeySize(p.logn);
        const allocated: Float64Array[] = [];
        const original = globalThis.Float64Array;
        class Recorded extends original {
          // deno-lint-ignore no-explicit-any
          constructor(...args: any[]) {
            super(...(args as [number]));
            allocated.push(this);
          }
        }
        let recorded;
        try {
          // deno-lint-ignore no-explicit-any
          (globalThis as any).Float64Array = Recorded;
          recorded = await p.createSigner(sk);
        } finally {
          globalThis.Float64Array = original;
        }
        const keys = allocated.filter((x) => x.length === size);
        assertEquals(keys.length, 1);
        assertEquals(keys[0].some((x) => x !== 0), true);
        recorded.destroy();
        assertEquals(keys[0].every((x) => x === 0), true);
        // nothing but sign and destroy can be reached
        const handle = await p.createSigner(sk);
        assertEquals(Reflect.ownKeys(handle), []);
        assertEquals(
          Reflect.ownKeys(Object.getPrototypeOf(handle)).sort(),
          ["constructor", "destroy", "sign"],
        );
        handle.destroy();
      });

      it("should make sign reject", async () => {
        const [, sk] = await keyPair(p);
        const signer = await p.createSigner(sk);
        signer.destroy();
        await assertRejects(
          () => signer.sign(msg),
          FnDsaError,
          "the signer has been destroyed",
        );
        // It may be called again.
        signer.destroy();
      });
    });

    describe("createVerifier", () => {
      it("should throw FnDsaError if the public key is invalid", async () => {
        const [pk] = await keyPair(p);
        for (const size of [0, 32, p.pk - 1, p.pk + 1]) {
          await assertRejects(
            () => p.createVerifier(new Uint8Array(size)),
            FnDsaError,
            "invalid public key",
          );
        }
        await assertRejects(
          () => p.createVerifier(new FakeLength(p.pk - 1, p.pk)),
          FnDsaError,
          "invalid public key",
        );
        // The header.
        const bad = pk.slice();
        bad[0] ^= 0x01;
        await assertRejects(
          () => p.createVerifier(bad),
          FnDsaError,
          "invalid public key",
        );
        // A coefficient which is not below q.
        const bad2 = pk.slice();
        bad2[1] = 0xff;
        await assertRejects(
          () => p.createVerifier(bad2),
          FnDsaError,
          "invalid public key",
        );
      });

      it("should hold a copy of the public key", async () => {
        const [pk, sk] = await keyPair(p);
        const signer = await p.createSigner(sk);
        const sig = await signer.sign(msg);
        const copy = pk.slice();
        const verifier = await p.createVerifier(copy);
        copy.fill(0);
        assertEquals(await verifier.verify(sig, msg), true);
      });
    });

    describe("verify", () => {
      it("should reject a modified message, signature or key", async () => {
        const [pk, sk] = await keyPair(p);
        const signer = await p.createSigner(sk);
        const verifier = await p.createVerifier(pk);
        const sig = await signer.sign(msg);
        assertEquals(await verifier.verify(sig, msg), true);

        const msg2 = msg.slice();
        msg2[0] ^= 1;
        assertEquals(await verifier.verify(sig, msg2), false);

        // The header, the nonce and s2.
        for (const i of [0, 1, NONCE_LEN, 1 + NONCE_LEN, 100]) {
          const sig2 = sig.slice();
          sig2[i] ^= 1;
          assertEquals(await verifier.verify(sig2, msg), false);
        }

        const [pk2] = await p.deriveKeyPair(new Uint8Array(48));
        const verifier2 = await p.createVerifier(pk2);
        assertEquals(await verifier2.verify(sig, msg), false);
      });

      it("should accept a signature with or without the padding only", async () => {
        const [pk, sk] = await keyPair(p);
        const signer = await p.createSigner(sk);
        const verifier = await p.createVerifier(pk);
        // A signature with a padding of two octets at least, so that a part
        // of the padding can be left. Most signatures have one: fewer than
        // one in a hundred of FN-DSA-1024 fills the fixed size, or all but
        // one octet of it, and another one is made then.
        let sig = await signer.sign(msg);
        while (unpaddedLength(sig) > p.sig - 2) {
          sig = await signer.sign(msg);
        }
        const end = unpaddedLength(sig);
        assertEquals(end < p.sig - 1, true);

        // Without the padding, which is the compressed format of Falcon.
        assertEquals(await verifier.verify(sig.subarray(0, end), msg), true);
        // With a part of the padding, or more of it.
        assertEquals(
          await verifier.verify(sig.subarray(0, end + 1), msg),
          false,
        );
        const longer = new Uint8Array(p.sig + 1);
        longer.set(sig);
        assertEquals(await verifier.verify(longer, msg), false);
        // Longer than any signature in the compressed format, which is
        // rejected before it is copied.
        const max = p.logn === 9 ? 752 : 1462;
        for (const size of [max, max + 1, 1 << 20]) {
          const huge = new Uint8Array(size);
          huge.set(sig.subarray(0, end));
          assertEquals(await verifier.verify(huge, msg), false);
        }
        // Truncated.
        assertEquals(
          await verifier.verify(sig.subarray(0, end - 1), msg),
          false,
        );
        assertEquals(
          await verifier.verify(sig.subarray(0, 1 + NONCE_LEN), msg),
          false,
        );
        assertEquals(await verifier.verify(new Uint8Array(0), msg), false);
        // A padding which is not zero.
        const sig2 = sig.slice();
        sig2[p.sig - 1] = 1;
        assertEquals(await verifier.verify(sig2, msg), false);
      });

      it("should validate the number of the octets which the signature has", async () => {
        const [pk, sk] = await keyPair(p);
        const signer = await p.createSigner(sk);
        const verifier = await p.createVerifier(pk);
        const sig = await signer.sign(msg);
        const fake = new FakeLength(p.sig, 10);
        fake.set(sig);
        assertEquals(await verifier.verify(fake, msg), true);
      });

      it("should verify again after a rejection", async () => {
        const [pk, sk] = await keyPair(p);
        const signer = await p.createSigner(sk);
        const verifier = await p.createVerifier(pk);
        const sig = await signer.sign(msg);
        assertEquals(await verifier.verify(new Uint8Array(p.sig), msg), false);
        assertEquals(await verifier.verify(sig, msg), true);
      });
    });
  })
);

describe("interoperability between parameter sets", () => {
  it("should not accept keys of another parameter set", async () => {
    const [pk512, sk512] = await keyPair(FN_DSA_512);
    const [pk1024, sk1024] = await keyPair(FN_DSA_1024);
    await assertRejects(() => FN_DSA_512.createSigner(sk1024), FnDsaError);
    await assertRejects(() => FN_DSA_1024.createSigner(sk512), FnDsaError);
    await assertRejects(() => FN_DSA_512.createVerifier(pk1024), FnDsaError);
    await assertRejects(() => FN_DSA_1024.createVerifier(pk512), FnDsaError);
  });
});

describe("separation of the signer and the verifier", () => {
  SUITES.forEach((p) =>
    it(`${p.name} should expose only the operations of each role`, async () => {
      const [pk, sk] = await keyPair(p);
      const signer = await p.createSigner(sk) as unknown as Record<
        string,
        unknown
      >;
      const verifier = await p.createVerifier(pk) as unknown as Record<
        string,
        unknown
      >;
      assertEquals(typeof signer.sign, "function");
      assertEquals(typeof signer.destroy, "function");
      assertEquals(signer.verify, undefined);
      assertEquals(typeof verifier.verify, "function");
      assertEquals(verifier.sign, undefined);
      assertEquals(verifier.destroy, undefined);
    })
  );
});

describe("arguments which are not Uint8Array", () => {
  const p = FN_DSA_512;
  const notBytes: unknown[] = [
    undefined,
    null,
    "00",
    48,
    new ArrayBuffer(48),
    new Uint16Array(48),
    new DataView(new ArrayBuffer(48)),
    Array.from(new Uint8Array(48)),
  ];

  it("should be rejected by deriveKeyPair", async () => {
    for (const value of notBytes) {
      await assertRejects(
        () => p.deriveKeyPair(value as Uint8Array),
        FnDsaError,
        "seed must be a Uint8Array",
      );
    }
  });

  it("should be rejected by createSigner and sign", async () => {
    const [, sk] = await keyPair(p);
    const signer = await p.createSigner(sk);
    for (const value of notBytes) {
      await assertRejects(
        () => p.createSigner(value as Uint8Array),
        FnDsaError,
        "sk must be a Uint8Array",
      );
      await assertRejects(
        () => signer.sign(value as Uint8Array),
        FnDsaError,
        "msg must be a Uint8Array",
      );
    }
  });

  it("should be rejected by createVerifier and verify", async () => {
    const [pk, sk] = await keyPair(p);
    const signer = await p.createSigner(sk);
    const sig = await signer.sign(msg);
    const verifier = await p.createVerifier(pk);
    for (const value of notBytes) {
      await assertRejects(
        () => p.createVerifier(value as Uint8Array),
        FnDsaError,
        "pk must be a Uint8Array",
      );
      await assertRejects(
        () => verifier.verify(value as Uint8Array, msg),
        FnDsaError,
        "sig must be a Uint8Array",
      );
      await assertRejects(
        () => verifier.verify(sig, value as Uint8Array),
        FnDsaError,
        "msg must be a Uint8Array",
      );
    }
  });

  it("should accept a subclass of Uint8Array", async () => {
    class Bytes extends Uint8Array {}
    const [pk, sk] = await keyPair(p);
    const signer = await p.createSigner(Bytes.from(sk));
    const sig = await signer.sign(Bytes.from(msg));
    const verifier = await p.createVerifier(Bytes.from(pk));
    assertEquals(await verifier.verify(Bytes.from(sig), Bytes.from(msg)), true);
  });
});
