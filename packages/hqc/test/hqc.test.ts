import { assertEquals, assertNotEquals, assertRejects } from "@std/assert";
import { describe, it } from "@std/testing/bdd";
import { Buffer } from "node:buffer";

import { HqcError } from "../mod.ts";
import type {
  HqcDecapsulatorInterface,
  HqcEncapsulatorInterface,
} from "../mod.ts";
import { baseOf, HqcBase } from "../src/hqcBase.ts";
import { decoderOf } from "../src/hqcDecapsulator.ts";
import { sha3_256, shake256 } from "../src/sha3/sha3.ts";
import { withRandom } from "./drng.ts";
import { HQC_PARAMS, type HqcTestParams } from "./params.ts";
import { concat } from "./utils.ts";

// The shared secret which the decapsulation returns for a ciphertext it
// rejects, computed from the definitions (HQC specifications v5.1, Section
// 3.7): J(H(ek) || sigma || c), where sigma follows seed_pke in the output of
// XOF(seed_kem || k / 8).
function rejectionKey(
  params: HqcTestParams,
  pk: Uint8Array,
  sk: Uint8Array,
  ct: Uint8Array,
): Uint8Array {
  const sigma = shake256.create({ dkLen: 32 + params.k1 }).update(sk).update(
    new Uint8Array([params.k1]),
  ).digest().subarray(32);
  const hEk = sha3_256(concat(pk, new Uint8Array([0x01])));
  return sha3_256(concat(hEk, sigma, ct, new Uint8Array([0x03])));
}

// Everything which is not a Uint8Array but looks like one.
// deno-lint-ignore no-explicit-any
const NOT_BYTES: any[] = [
  null,
  "",
  [1, 2, 3],
  new ArrayBuffer(32),
  new Uint16Array(16),
  new DataView(new ArrayBuffer(32)),
  { length: 32, byteLength: 32 },
];

// Not in the type definitions which the npm build is checked with.
const ResizableArrayBuffer = ArrayBuffer as unknown as new (
  length: number,
  options: { maxByteLength: number },
) => ArrayBuffer & { resize(size: number): void };

HQC_PARAMS.forEach((params) =>
  describe(params.name, () => {
    describe("A sample code in README.", () => {
      it("should work normally", async () => {
        const [pkR, skR] = await params.generateKeyPair();

        const sender = await params.createEncapsulator(pkR);
        const [ct, ssS] = await sender.encap();

        const recipient = await params.createDecapsulator(skR);
        const ssR = await recipient.decap(ct);
        recipient.destroy();

        assertEquals(ssS, ssR);
      });

      it("should work normally with deriveKeyPair", async () => {
        const seed = new Uint8Array(32);
        globalThis.crypto.getRandomValues(seed);
        const [pkR, skR] = await params.deriveKeyPair(seed);
        const [pkR2, skR2] = await params.deriveKeyPair(seed);
        assertEquals(pkR, pkR2);
        assertEquals(skR, skR2);
        // the seed is the private key
        assertEquals(skR, seed);

        const sender = await params.createEncapsulator(pkR);
        const [ct, ssS] = await sender.encap();

        const recipient = await params.createDecapsulator(skR);
        const ssR = await recipient.decap(ct);
        recipient.destroy();

        assertEquals(ssS, ssR);
      });

      it("should work normally with generateDecapsulator", async () => {
        const [pkR, recipient] = await params.generateDecapsulator();
        assertEquals(pkR.length, params.pkSize);

        const sender = await params.createEncapsulator(pkR);
        const [ct, ssS] = await sender.encap();

        const ssR = await recipient.decap(ct);
        recipient.destroy();

        assertEquals(ssS, ssR);
      });
    });

    describe("sizes", () => {
      it("should be the ones of the specifications", async () => {
        const [pk, sk] = await params.generateKeyPair();
        const [ct, ss] = await (await params.createEncapsulator(pk)).encap();
        const recipient = await params.createDecapsulator(sk);
        assertEquals(pk.length, params.pkSize);
        assertEquals(sk.length, params.skSize);
        assertEquals(ct.length, params.ctSize);
        assertEquals(ss.length, params.ssSize);
        assertEquals((await recipient.decap(ct)).length, params.ssSize);
      });

      it("should use the decapsulation key in the compressed format", async () => {
        const seed = new Uint8Array(32).map((_, i) => i + 1);
        const [_pk, sk] = await params.deriveKeyPair(seed);
        assertEquals(sk, seed);
      });
    });

    describe("randomness", () => {
      it("should draw the seed of a key pair, then m and salt one by one", async () => {
        const lengths: number[] = [];
        const original = globalThis.crypto.getRandomValues.bind(
          globalThis.crypto,
        );
        await withRandom((buffer) => {
          lengths.push(buffer.length);
          original(buffer);
        }, async () => {
          const [pk, sk] = await params.generateKeyPair();
          assertEquals(lengths, [32]);
          const sender = await params.createEncapsulator(pk);
          assertEquals(lengths, [32]);
          const [ct, ss] = await sender.encap();
          assertEquals(lengths, [32, params.k1, 16]);
          const recipient = await params.createDecapsulator(sk);
          assertEquals(await recipient.decap(ct), ss);
          assertEquals(lengths, [32, params.k1, 16]);
          // nothing is drawn for a seed which is given
          await params.deriveKeyPair(sk);
          await sender.encap({ seed: new Uint8Array(params.k1 + 16) });
          assertEquals(lengths, [32, params.k1, 16]);
          await params.generateDecapsulator();
          assertEquals(lengths, [32, params.k1, 16, 32]);
        });
      });

      it("should generate different keys and ciphertexts each time", async () => {
        const [pk1, sk1] = await params.generateKeyPair();
        const [pk2, sk2] = await params.generateKeyPair();
        assertNotEquals(pk1, pk2);
        assertNotEquals(sk1, sk2);
        const sender = await params.createEncapsulator(pk1);
        const [ct1, ss1] = await sender.encap();
        const [ct2, ss2] = await sender.encap();
        assertNotEquals(ct1, ct2);
        assertNotEquals(ss1, ss2);
      });

      it("should wrap an error of the random number generator", async () => {
        const [pk] = await params.generateKeyPair();
        const sender = await params.createEncapsulator(pk);
        await withRandom(() => {
          throw new Error("no entropy");
        }, async () => {
          await assertRejects(
            () => params.generateKeyPair(),
            HqcError,
            "no entropy",
          );
          await assertRejects(
            () => params.generateDecapsulator(),
            HqcError,
            "no entropy",
          );
          await assertRejects(() => sender.encap(), HqcError, "no entropy");
        });
      });
    });

    describe("implicit rejection", () => {
      it("should return J(H(ek) || sigma || c) for an invalid ciphertext", async () => {
        const [pk, sk] = await params.generateKeyPair();
        const [ct, ss] = await (await params.createEncapsulator(pk)).encap();
        const recipient = await params.createDecapsulator(sk);
        const uSize = params.pkSize - 32;
        // a bit of u, of the last used octet of u, of v, and of the salt
        for (
          const i of [
            0,
            uSize - 2,
            uSize,
            ct.length - 17,
            ct.length - 16,
            ct.length - 1,
          ]
        ) {
          const bad = ct.slice();
          bad[i] ^= 0x01;
          const actual = await recipient.decap(bad);
          assertNotEquals(actual, ss);
          assertEquals(actual, rejectionKey(params, pk, sk, bad));
        }
        // the genuine ciphertext is still accepted
        assertEquals(await recipient.decap(ct), ss);
      });

      it("should reject a ciphertext of which an unused bit of u is set", async () => {
        const [pk, sk] = await params.generateKeyPair();
        const [ct, ss] = await (await params.createEncapsulator(pk)).encap();
        const recipient = await params.createDecapsulator(sk);
        const last = params.pkSize - 32 - 1;
        assertEquals(ct[last] & ~params.maskN, 0);
        for (let bit = 0; bit < 8; bit++) {
          if (((params.maskN >> bit) & 1) === 1) continue;
          const bad = ct.slice();
          bad[last] |= 1 << bit;
          const actual = await recipient.decap(bad);
          assertNotEquals(actual, ss);
          assertEquals(actual, rejectionKey(params, pk, sk, bad));
        }
      });

      it("should return a pseudorandom value for a random ciphertext", async () => {
        const [pk, sk] = await params.generateKeyPair();
        const recipient = await params.createDecapsulator(sk);
        const bad = new Uint8Array(params.ctSize);
        globalThis.crypto.getRandomValues(bad);
        assertEquals(
          await recipient.decap(bad),
          rejectionKey(params, pk, sk, bad),
        );
      });

      it("should return a different shared secret with another decapsulation key", async () => {
        const [pk, sk] = await params.generateKeyPair();
        const [_pk2, sk2] = await params.generateKeyPair();
        const [ct, ss] = await (await params.createEncapsulator(pk)).encap();
        assertEquals(
          await (await params.createDecapsulator(sk)).decap(ct),
          ss,
        );
        assertNotEquals(
          await (await params.createDecapsulator(sk2)).decap(ct),
          ss,
        );
      });
    });

    describe("input validation", () => {
      it("rejects a deriveKeyPair seed that is not 32 bytes", async () => {
        for (const len of [0, 31, 33, 64]) {
          await assertRejects(
            () => params.deriveKeyPair(new Uint8Array(len)),
            HqcError,
            "seed must be 32 bytes in length",
          );
        }
      });

      it("rejects what is not a Uint8Array", async () => {
        const [pk, sk] = await params.generateKeyPair();
        const sender = await params.createEncapsulator(pk);
        const recipient = await params.createDecapsulator(sk);
        for (const bad of NOT_BYTES) {
          for (
            const [f, name] of [
              [() => params.deriveKeyPair(bad), "seed"],
              [() => params.createEncapsulator(bad), "pk"],
              [() => params.createDecapsulator(bad), "sk"],
              [() => sender.encap({ seed: bad }), "seed"],
              [() => recipient.decap(bad), "ct"],
            ] as [() => Promise<unknown>, string][]
          ) {
            await assertRejects(f, HqcError, `${name} must be a Uint8Array`);
          }
        }
        recipient.destroy();
      });

      it("rejects an encapsulation key of the wrong length", async () => {
        const [pk] = await params.generateKeyPair();
        const longer = new Uint8Array(pk.length + 1);
        longer.set(pk);
        for (
          const bad of [
            pk.subarray(0, pk.length - 1),
            longer,
            new Uint8Array(0),
          ]
        ) {
          await assertRejects(
            () => params.createEncapsulator(bad),
            HqcError,
            "invalid encapsulation key",
          );
        }
      });

      // The vector s of an encapsulation key has n bits, so the bits of its
      // last octet above mask_n are not used.
      it("rejects an encapsulation key of which an unused bit is set", async () => {
        const [pk] = await params.generateKeyPair();
        assertEquals(pk[pk.length - 1] & ~params.maskN, 0);
        for (let bit = 0; bit < 8; bit++) {
          const bad = pk.slice();
          bad[pk.length - 1] |= 1 << bit;
          if (((params.maskN >> bit) & 1) === 1) {
            // a used bit: the key is merely another key
            await (await params.createEncapsulator(bad)).encap();
            continue;
          }
          await assertRejects(
            () => params.createEncapsulator(bad),
            HqcError,
            "invalid encapsulation key",
          );
        }
      });

      it("rejects an encap seed of the wrong length", async () => {
        const [pk] = await params.generateKeyPair();
        const sender = await params.createEncapsulator(pk);
        const size = params.k1 + 16;
        for (const len of [0, params.k1, size - 1, size + 1]) {
          await assertRejects(
            () => sender.encap({ seed: new Uint8Array(len) }),
            HqcError,
            `seed must be ${size} bytes in length`,
          );
        }
      });

      it("rejects a ciphertext of the wrong length", async () => {
        const [pk, sk] = await params.generateKeyPair();
        const [ct, ss] = await (await params.createEncapsulator(pk)).encap();
        const recipient = await params.createDecapsulator(sk);
        const longer = new Uint8Array(ct.length + 1);
        longer.set(ct);
        for (const bad of [ct.subarray(0, ct.length - 1), longer]) {
          await assertRejects(
            () => recipient.decap(bad),
            HqcError,
            "Invalid ct size",
          );
        }
        // and it still decapsulates
        assertEquals(await recipient.decap(ct), ss);
      });

      it("rejects a decapsulation key of the wrong length", async () => {
        const [_pk, sk] = await params.generateKeyPair();
        const longer = new Uint8Array(sk.length + 1);
        longer.set(sk);
        for (
          const bad of [
            sk.subarray(0, sk.length - 1),
            longer,
            new Uint8Array(0),
            new Uint8Array(64),
          ]
        ) {
          await assertRejects(
            () => params.createDecapsulator(bad),
            HqcError,
            "Invalid decapsulation key",
          );
        }
      });

      it("rejects a key which is resized while it is given", async () => {
        const [pk, sk] = await params.generateKeyPair();
        // The option is read after the size of the key is checked.
        const resizing = (key: Uint8Array, size: number) => {
          const buf = new ResizableArrayBuffer(key.length, {
            maxByteLength: key.length + 1,
          });
          const resizable = new Uint8Array(buf);
          resizable.set(key);
          const opts = {
            get useWebCrypto(): boolean {
              buf.resize(size);
              return false;
            },
          };
          return { resizable, opts };
        };
        for (const size of [0, sk.length - 1, sk.length + 1]) {
          const { resizable, opts } = resizing(sk, size);
          await assertRejects(
            () => params.createDecapsulator(resizable, opts),
            HqcError,
            "Invalid decapsulation key",
          );
          assertEquals(resizable.length, size);
        }
        for (const size of [pk.length - 1, pk.length + 1]) {
          const { resizable, opts } = resizing(pk, size);
          await assertRejects(
            () => params.createEncapsulator(resizable, opts),
            HqcError,
            "invalid encapsulation key",
          );
          assertEquals(resizable.length, size);
        }
      });

      it("accepts inputs which are views into a larger buffer", async () => {
        const [pk, sk] = await params.generateKeyPair();
        const seed = new Uint8Array(params.k1 + 16).map((_, i) => i);
        const [ct, ss] = await (await params.createEncapsulator(pk)).encap({
          seed,
        });

        const pad = (a: Uint8Array) => {
          const buf = new Uint8Array(a.length + 7).fill(0xa5);
          buf.set(a, 3);
          return buf.subarray(3, 3 + a.length);
        };
        assertEquals(await params.deriveKeyPair(pad(sk)), [pk, sk]);
        const sender = await params.createEncapsulator(pad(pk));
        assertEquals(await sender.encap({ seed: pad(seed) }), [ct, ss]);
        const recipient = await params.createDecapsulator(pad(sk));
        assertEquals(await recipient.decap(pad(ct)), ss);
      });

      it("rejects decap after destroy", async () => {
        const [pk, sk] = await params.generateKeyPair();
        const [ct] = await (await params.createEncapsulator(pk)).encap();
        const recipient = await params.createDecapsulator(sk);
        recipient.destroy();
        // again, which does nothing
        recipient.destroy();
        await assertRejects(
          () => recipient.decap(ct),
          HqcError,
          "the decapsulator has been destroyed",
        );
      });
    });

    describe("caller-supplied values", () => {
      it("does not mutate a seed passed to encap", async () => {
        const [pk] = await params.generateKeyPair();
        const sender = await params.createEncapsulator(pk);

        const seed = new Uint8Array(params.k1 + 16);
        for (let i = 0; i < seed.length; i++) seed[i] = i + 1;
        const original = seed.slice();

        const [ct1, ss1] = await sender.encap({ seed });
        assertEquals(seed, original);

        // and it still behaves deterministically on a second call
        const [ct2, ss2] = await sender.encap({ seed });
        assertEquals(ct2, ct1);
        assertEquals(ss2, ss1);
      });

      it("uses the seed of encap as it is when called", async () => {
        const [pk] = await params.generateKeyPair();
        const sender = await params.createEncapsulator(pk);
        const seed = new Uint8Array(params.k1 + 16).map((_, i) => 0x5a ^ i);
        const expected = await sender.encap({ seed });
        // reuse the buffer right after the call
        const buf = seed.slice();
        const encapsulating = sender.encap({ seed: buf });
        buf.fill(0);
        assertEquals(await encapsulating, expected);
      });

      it("puts the salt of the seed at the end of the ciphertext", async () => {
        const [pk] = await params.generateKeyPair();
        const sender = await params.createEncapsulator(pk);
        const seed = new Uint8Array(params.k1 + 16).map((_, i) => 0xf0 ^ i);
        const [ct] = await sender.encap({ seed });
        assertEquals(ct.subarray(ct.length - 16), seed.subarray(params.k1));
      });

      it("does not mutate a seed passed to deriveKeyPair", async () => {
        const seed = new Uint8Array(32);
        for (let i = 0; i < seed.length; i++) seed[i] = i;
        const original = seed.slice();

        const [pk1, sk1] = await params.deriveKeyPair(seed);
        assertEquals(seed, original);

        const [pk2, sk2] = await params.deriveKeyPair(seed);
        assertEquals(pk2, pk1);
        assertEquals(sk2, sk1);

        // the returned key is a copy of the seed, not the seed itself
        sk1.fill(0);
        assertEquals(seed, original);
      });

      // Buffer of Node.js is a Uint8Array of which slice() returns a view.
      it("returns a key which does not share the memory of a Buffer seed", async () => {
        const buffer = (a: Uint8Array) =>
          Buffer.from(a) as unknown as Uint8Array;
        const seed = buffer(new Uint8Array(32).map((_, i) => 0x30 + i));
        const expected = new Uint8Array(seed);

        const [pk, sk] = await params.deriveKeyPair(seed);
        assertEquals(sk, expected);
        assertEquals(Buffer.isBuffer(sk), false);
        seed.fill(0);
        assertEquals(sk, expected);
        assertEquals((await params.deriveKeyPair(sk))[0], pk);

        // Buffers are accepted for the other inputs too
        const encapSeed = new Uint8Array(params.k1 + 16).map((_, i) => i);
        const [ct, ss] = await (await params.createEncapsulator(pk)).encap({
          seed: encapSeed,
        });
        const sender = await params.createEncapsulator(buffer(pk));
        assertEquals(await sender.encap({ seed: buffer(encapSeed) }), [ct, ss]);
        const recipient = await params.createDecapsulator(buffer(sk));
        assertEquals(await recipient.decap(buffer(ct)), ss);
      });

      it("does not mutate the keys and the ciphertext", async () => {
        const [pk, sk] = await params.generateKeyPair();
        const pkOriginal = pk.slice();
        const skOriginal = sk.slice();
        const [ct, ss] = await (await params.createEncapsulator(pk)).encap();
        const ctOriginal = ct.slice();
        const recipient = await params.createDecapsulator(sk);
        assertEquals(await recipient.decap(ct), ss);
        recipient.destroy();
        assertEquals(pk, pkOriginal);
        assertEquals(sk, skOriginal);
        assertEquals(ct, ctOriginal);
      });

      it("holds copies of the keys", async () => {
        const [pk, sk] = await params.generateKeyPair();
        const pkCopy = pk.slice();
        const skCopy = sk.slice();
        const sender = await params.createEncapsulator(pkCopy);
        const recipient = await params.createDecapsulator(skCopy);
        // the caller reuses the buffers
        pkCopy.fill(0);
        skCopy.fill(0);
        const [ct, ss] = await sender.encap();
        assertEquals(await recipient.decap(ct), ss);
        const check = await params.createDecapsulator(sk);
        assertEquals(await check.decap(ct), ss);
      });

      it("uses the ciphertext as it is when called", async () => {
        const [pk, sk] = await params.generateKeyPair();
        const [ct, ss] = await (await params.createEncapsulator(pk)).encap();
        const recipient = await params.createDecapsulator(sk);
        // reuse the buffer right after the call
        const buf = ct.slice();
        const decapsulating = recipient.decap(buf);
        buf.fill(0);
        assertEquals(await decapsulating, ss);
      });
    });
  })
);

describe("parameter sets", () => {
  it("should derive unrelated keys from the same seed", async () => {
    const seed = new Uint8Array(32).map((_, i) => 3 * i + 1);
    const keys = [];
    for (const params of HQC_PARAMS) {
      const [pk] = await params.deriveKeyPair(seed);
      // seed_pke.ek, which the vector h is expanded from
      keys.push(pk.subarray(0, 32));
    }
    assertNotEquals(keys[0], keys[1]);
    assertNotEquals(keys[0], keys[2]);
    assertNotEquals(keys[1], keys[2]);
  });

  it("should not mix up the keys of the instances", async () => {
    // the instances of a parameter set, and of the others, share nothing
    const all = [];
    for (const params of [...HQC_PARAMS, ...HQC_PARAMS]) {
      const [pk, sk] = await params.generateKeyPair();
      all.push({
        sender: await params.createEncapsulator(pk),
        recipient: await params.createDecapsulator(sk),
      });
    }
    const results = [];
    for (const { sender } of all) {
      results.push(await sender.encap());
    }
    for (let i = all.length - 1; i >= 0; i--) {
      const [ct, ss] = results[i];
      assertEquals(await all[i].recipient.decap(ct), ss);
    }
    // a ciphertext for another key of the same parameter set is rejected
    const [ct, ss] = results[0];
    assertNotEquals(await all[HQC_PARAMS.length].recipient.decap(ct), ss);
  });
});

// How many times a method of the workspace is called while `fn` runs.
async function countCalls(
  method: "_sampleVect" | "_sampleFixedWeightVect1",
  fn: () => Promise<void>,
): Promise<number> {
  const proto = HqcBase.prototype;
  const original = proto[method];
  let calls = 0;
  // deno-lint-ignore no-explicit-any
  (proto as any)[method] = function (this: HqcBase, ...args: unknown[]) {
    calls++;
    // deno-lint-ignore no-explicit-any
    return (original as any).apply(this, args);
  };
  try {
    await fn();
  } finally {
    // deno-lint-ignore no-explicit-any
    (proto as any)[method] = original;
  }
  return calls;
}

// An instance decodes its key when it is created, not in every operation:
// the vector h is expanded from the public key by SampleVect, and the
// vectors y and x are sampled from the private key by SampleFixedWeightVect$.
describe("decoded keys", () => {
  for (const params of HQC_PARAMS) {
    describe(params.name, () => {
      it("decodes the public key of an encapsulator once", async () => {
        const [pk, sk] = await params.generateKeyPair();
        const recipient = await params.createDecapsulator(sk);
        let sender: HqcEncapsulatorInterface | undefined;
        assertEquals(
          await countCalls("_sampleVect", async () => {
            sender = await params.createEncapsulator(pk);
          }),
          1,
        );
        assertEquals(
          await countCalls("_sampleVect", async () => {
            for (let i = 0; i < 3; i++) {
              const [ct, ss] = await sender!.encap();
              assertEquals(await recipient.decap(ct), ss);
            }
          }),
          0,
        );
      });

      it("derives the key pair of a decapsulator once", async () => {
        const [pk, sk] = await params.generateKeyPair();
        const sender = await params.createEncapsulator(pk);
        let recipient: HqcDecapsulatorInterface | undefined;
        assertEquals(
          await countCalls("_sampleFixedWeightVect1", async () => {
            recipient = await params.createDecapsulator(sk);
          }),
          2,
        );
        for (
          const method of ["_sampleFixedWeightVect1", "_sampleVect"] as const
        ) {
          assertEquals(
            await countCalls(method, async () => {
              for (let i = 0; i < 3; i++) {
                const [ct, ss] = await sender.encap();
                assertEquals(await recipient!.decap(ct), ss);
                // and the implicit rejection leaves the key as it is
                ct[0] ^= 1;
                assertNotEquals(await recipient!.decap(ct), ss);
              }
            }),
            0,
          );
        }
      });

      it("gives the same results as a key which is decoded again", async () => {
        const [pk, sk] = await params.generateKeyPair();
        const sender = await params.createEncapsulator(pk);
        const recipient = await params.createDecapsulator(sk);
        for (let i = 0; i < 3; i++) {
          const seed = new Uint8Array(params.k1 + 16).fill(i + 1);
          const [ct, ss] = await sender.encap({ seed });
          const fresh = await params.createEncapsulator(pk);
          assertEquals(await fresh.encap({ seed }), [ct, ss]);
          assertEquals(await recipient.decap(ct), ss);
          const modified = ct.slice();
          modified[i] ^= 0x80;
          assertEquals(
            await recipient.decap(modified),
            await (await params.createDecapsulator(sk)).decap(modified),
          );
        }
      });
    });
  }
});

describe("generateDecapsulator", () => {
  for (const params of HQC_PARAMS) {
    describe(params.name, () => {
      it("generates the key pair which deriveKeyPair derives from the seed", async () => {
        const seed = new Uint8Array(32).map((_, i) => 0xc0 ^ i);
        const [pk, recipient] = await withRandom(
          (buffer) => buffer.set(seed),
          () => params.generateDecapsulator(),
        );
        const [expectedPk, sk] = await params.deriveKeyPair(seed);
        assertEquals(pk, expectedPk);
        const expected = await params.createDecapsulator(sk);
        const [ct, ss] = await (await params.createEncapsulator(pk)).encap();
        assertEquals(await recipient.decap(ct), ss);
        // the implicit rejection, which depends on sigma
        const modified = ct.slice();
        modified[0] ^= 1;
        assertEquals(
          await recipient.decap(modified),
          await expected.decap(modified),
        );
        assertEquals(
          await recipient.decap(modified),
          rejectionKey(params, pk, sk, modified),
        );
      });

      it("generates a key pair each time", async () => {
        const [pk1] = await params.generateDecapsulator();
        const [pk2] = await params.generateDecapsulator();
        assertNotEquals(pk1, pk2);
      });

      it("uses the key which key generation leaves, without deriving it again", async () => {
        let pk: Uint8Array = new Uint8Array(0);
        let recipient: HqcDecapsulatorInterface | undefined;
        assertEquals(
          await countCalls("_sampleFixedWeightVect1", async () => {
            [pk, recipient] = await params.generateDecapsulator();
          }),
          2,
        );
        const [ct, ss] = await (await params.createEncapsulator(pk)).encap();
        assertEquals(
          await countCalls("_sampleFixedWeightVect1", async () => {
            assertEquals(await recipient!.decap(ct), ss);
            assertEquals(await recipient!.decap(ct), ss);
          }),
          0,
        );
      });

      it("rejects decap after destroy", async () => {
        const [pk, recipient] = await params.generateDecapsulator();
        const [ct] = await (await params.createEncapsulator(pk)).encap();
        recipient.destroy();
        await assertRejects(
          () => recipient.decap(ct),
          HqcError,
          "the decapsulator has been destroyed",
        );
      });
    });
  }
});

// The buffers which the operations of a parameter set share are wiped after
// every operation, so that no secret is left in them, and the secrets which
// live outside them are wiped one by one. These tests look into every shared
// buffer, and record the ones which are allocated during an operation.
describe("secret zeroization", () => {
  type Buf = Uint8Array | Uint32Array | Int16Array;

  // The tables of the Reed-Solomon decoder, which are public constants.
  const PUBLIC_TABLES = new Set(["_alphaIjPow", "_evalAlphaPow"]);

  // The names of the buffers held by the object, directly or not, which are
  // not all zeros.
  function dirtyBuffers(
    obj: object,
    path = "",
    seen = new Set<object>(),
  ): string[] {
    const dirty: string[] = [];
    seen.add(obj);
    for (const [key, value] of Object.entries(obj)) {
      if (ArrayBuffer.isView(value)) {
        if (!PUBLIC_TABLES.has(key) && (value as Buf).some((x) => x !== 0)) {
          dirty.push(path + key);
        }
      } else if (
        value !== null && typeof value === "object" && !seen.has(value)
      ) {
        dirty.push(...dirtyBuffers(value, `${path}${key}.`, seen));
      }
    }
    return dirty;
  }

  // What the operations of a parameter set share: the workspace, and the
  // decoders of the concatenated code.
  function dirtyShared(params: HqcTestParams): string[] {
    return [
      ...dirtyBuffers(baseOf(params.core)),
      ...dirtyBuffers(decoderOf(params.core), "decoder."),
    ];
  }

  async function recordAllocations(fn: () => Promise<void>): Promise<Buf[]> {
    const allocated: Buf[] = [];
    // deno-lint-ignore no-explicit-any
    const g = globalThis as any;
    const originals = [g.Uint8Array, g.Uint32Array, g.Int16Array];
    // deno-lint-ignore no-explicit-any
    const recording = (ctor: any) =>
      new Proxy(ctor, {
        construct(target, args, newTarget) {
          const buf = Reflect.construct(target, args, newTarget);
          allocated.push(buf);
          return buf;
        },
      });
    g.Uint8Array = recording(originals[0]);
    g.Uint32Array = recording(originals[1]);
    g.Int16Array = recording(originals[2]);
    try {
      await fn();
    } finally {
      [g.Uint8Array, g.Uint32Array, g.Int16Array] = originals;
    }
    return allocated;
  }

  function sameContent(a: Buf, b: Buf): boolean {
    return a.length === b.length && a.every((x, i) => x === b[i]);
  }

  for (const params of HQC_PARAMS) {
    describe(params.name, () => {
      const seed = new Uint8Array(32).map((_, i) => i + 1);
      const encapSeed = new Uint8Array(params.k1 + 16).map((_, i) => 0xa5 ^ i);

      // Does every operation once, so that what is created at the first use
      // (the workspace, and the tables of the code) is not recorded.
      const warmUp = async () => {
        const [pk, sk] = await params.deriveKeyPair(seed);
        const [ct] = await (await params.createEncapsulator(pk)).encap({
          seed: encapSeed,
        });
        const recipient = await params.createDecapsulator(sk);
        await recipient.decap(ct);
        recipient.destroy();
        return { pk, sk, ct };
      };

      it("holds buffers which the test can see", async () => {
        // a guard for the tests below: the buffers are found and not empty
        await warmUp();
        assertEquals(dirtyShared(params), []);
        const b = baseOf(params.core);
        b._vecX[0] = 1;
        b._key.y[0] = 1;
        b._bufCdw[0] = 1;
        const decoder = decoderOf(params.core) as unknown as {
          rs: { _sigma: Uint8Array };
          rm: { _bitSums: Int16Array };
        };
        decoder.rs._sigma[0] = 1;
        decoder.rm._bitSums[0] = 1;
        assertEquals(dirtyShared(params).sort(), [
          "_bufCdw",
          "_key.y",
          "_vecX",
          "decoder.rm._bitSums",
          "decoder.rs._sigma",
        ]);
        b._zero();
        decoder.rs._sigma[0] = 0;
        decoder.rm._bitSums[0] = 0;
        assertEquals(dirtyShared(params), []);
      });

      it("leaves nothing in the buffers which the operations share", async () => {
        const [pk, sk] = await params.generateKeyPair();
        assertEquals(dirtyShared(params), []);

        await params.deriveKeyPair(seed);
        assertEquals(dirtyShared(params), []);

        const sender = await params.createEncapsulator(pk);
        assertEquals(dirtyShared(params), []);

        const [ct] = await sender.encap();
        assertEquals(dirtyShared(params), []);

        await sender.encap({ seed: encapSeed });
        assertEquals(dirtyShared(params), []);

        const recipient = await params.createDecapsulator(sk);
        assertEquals(dirtyShared(params), []);

        await recipient.decap(ct);
        assertEquals(dirtyShared(params), []);

        // a ciphertext which is rejected
        ct[0] ^= 1;
        await recipient.decap(ct);
        assertEquals(dirtyShared(params), []);
        recipient.destroy();

        const [gPk, generated] = await params.generateDecapsulator();
        assertEquals(dirtyShared(params), []);
        const [gCt] = await (await params.createEncapsulator(gPk)).encap();
        await generated.decap(gCt);
        assertEquals(dirtyShared(params), []);
        generated.destroy();
      });

      it("leaves nothing in them when an operation fails", async () => {
        const [pk, sk] = await params.generateKeyPair();
        const sender = await params.createEncapsulator(pk);
        const recipient = await params.createDecapsulator(sk);
        const [ct] = await sender.encap();

        await assertRejects(
          () => sender.encap({ seed: new Uint8Array(1) }),
          HqcError,
        );
        assertEquals(dirtyShared(params), []);
        await assertRejects(() => recipient.decap(new Uint8Array(1)), HqcError);
        assertEquals(dirtyShared(params), []);
        const bad = pk.slice();
        bad[bad.length - 1] = 0xff;
        await assertRejects(() => params.createEncapsulator(bad), HqcError);
        assertEquals(dirtyShared(params), []);
        await assertRejects(
          () => params.createDecapsulator(new Uint8Array(31)),
          HqcError,
        );
        assertEquals(dirtyShared(params), []);

        const original = globalThis.crypto.getRandomValues.bind(
          globalThis.crypto,
        );
        await withRandom((buffer) => {
          // fails at the second draw, after m has been drawn
          if (buffer.length === 16) throw new Error("no entropy");
          original(buffer);
        }, async () => {
          await assertRejects(() => sender.encap(), HqcError, "no entropy");
        });
        assertEquals(dirtyShared(params), []);

        // and they still work
        assertEquals(
          await recipient.decap(ct),
          await (await params.createDecapsulator(sk)).decap(ct),
        );
      });

      it("keeps no copy of the seed after generateKeyPair", async () => {
        await warmUp();
        let keys: Uint8Array[] = [];
        const allocated = await recordAllocations(async () => {
          keys = await params.generateKeyPair();
        });
        // the seed is drawn into the buffer which is returned as the key
        assertEquals(allocated.length > 0, true);
        assertEquals(allocated.includes(keys[1]), true);
        const left = allocated.filter((b) =>
          !keys.includes(b as Uint8Array) && b.some((x) => x !== 0)
        );
        assertEquals(left.length, 0);
      });

      it("keeps no copy of the seed after deriveKeyPair", async () => {
        await warmUp();
        let keys: Uint8Array[] = [];
        const allocated = await recordAllocations(async () => {
          keys = await params.deriveKeyPair(seed);
        });
        assertEquals(allocated.includes(keys[1]), true);
        const left = allocated.filter((b) =>
          !keys.includes(b as Uint8Array) && b.some((x) => x !== 0)
        );
        assertEquals(left.length, 0);
      });

      it("wipes the seed when the key generation fails", async () => {
        await warmUp();
        // Fails while the key pair is derived, after the secret vectors
        // have been sampled from the seed.
        const failing = HqcBase.prototype._sampleVect;
        HqcBase.prototype._sampleVect = () => {
          throw new Error("failure");
        };
        try {
          for (
            const f of [
              () => params.generateKeyPair(),
              () => params.deriveKeyPair(seed),
              () => params.generateDecapsulator(),
              () => params.createDecapsulator(seed),
            ]
          ) {
            const allocated = await recordAllocations(async () => {
              await assertRejects(f, HqcError, "failure");
            });
            assertEquals(allocated.some((b) => b.length === 32), true);
            const left = allocated.filter((b) => b.some((x) => x !== 0));
            assertEquals(left.length, 0);
            assertEquals(dirtyShared(params), []);
          }
        } finally {
          HqcBase.prototype._sampleVect = failing;
        }
      });

      it("wipes the message and the salt it generated when no seed is given", async () => {
        const { pk } = await warmUp();
        const sender = await params.createEncapsulator(pk);
        for (const opts of [undefined, {}, { seed: undefined }]) {
          let out: Uint8Array[] = [];
          const allocated = await recordAllocations(async () => {
            out = await sender.encap(opts);
          });
          // m || salt is the only buffer of that size which encap allocates
          const seeds = allocated.filter((b) =>
            b instanceof Uint8Array && b.length === params.k1 + 16
          );
          assertEquals(seeds.length, 1);
          assertEquals(seeds[0], new Uint8Array(params.k1 + 16));
          const left = allocated.filter((b) =>
            !out.includes(b as Uint8Array) && b.some((x) => x !== 0)
          );
          assertEquals(left.length, 0);
        }
      });

      it("keeps no copy of a seed passed to encap", async () => {
        const { pk } = await warmUp();
        const sender = await params.createEncapsulator(pk);
        let out: Uint8Array[] = [];
        const allocated = await recordAllocations(async () => {
          out = await sender.encap({ seed: encapSeed });
        });
        // the copy of the seed is the only buffer of that size
        const seeds = allocated.filter((b) =>
          b instanceof Uint8Array && b.length === params.k1 + 16
        );
        assertEquals(seeds.length, 1);
        assertEquals(seeds[0], new Uint8Array(params.k1 + 16));
        const left = allocated.filter((b) =>
          !out.includes(b as Uint8Array) && b.some((x) => x !== 0)
        );
        assertEquals(left.length, 0);
      });

      it("keeps no intermediate value after decap", async () => {
        const { sk, ct } = await warmUp();
        const recipient = await params.createDecapsulator(sk);
        let ss: Uint8Array = new Uint8Array(0);
        const allocated = await recordAllocations(async () => {
          ss = await recipient.decap(ct);
        });
        // but the copy of the ciphertext, which is public
        assertEquals(allocated.some((b) => sameContent(b, ct)), true);
        const left = allocated.filter((b) =>
          b !== ss && !sameContent(b, ct) && b.some((x) => x !== 0)
        );
        assertEquals(left.length, 0);
        recipient.destroy();
      });

      it("keeps no private key after destroy", async () => {
        const { pk, sk, ct } = await warmUp();
        const hEk = sha3_256(concat(pk, new Uint8Array([0x01])));
        let ss: Uint8Array = new Uint8Array(0);
        let recipient: HqcDecapsulatorInterface | undefined;
        const allocated = await recordAllocations(async () => {
          recipient = await params.createDecapsulator(sk);
          ss = await recipient.decap(ct);
        });
        // What is neither the result nor a public value which is thrown
        // away: the public key which is derived, and the copy of the
        // ciphertext.
        const secrets = () =>
          allocated.filter((b) =>
            b !== ss && !sameContent(b, pk) && !sameContent(b, ct) &&
            b.some((x) => x !== 0)
          );
        // The decoded key is what is left: the vectors y, h and s, the
        // implicit rejection value and H(ek), not the seed.
        const key = secrets();
        assertEquals(key.length, 5);
        assertEquals(key.filter((b) => b instanceof Uint32Array).length, 3);
        assertEquals(key.some((b) => sameContent(b, hEk)), true);
        assertEquals(key.some((b) => sameContent(b, sk)), false);

        recipient!.destroy();
        assertEquals(secrets().length, 0);
      });

      it("keeps no private key of generateDecapsulator after destroy", async () => {
        await warmUp();
        const generated = new Uint8Array(32).map((_, i) => 0x77 ^ i);
        let pk: Uint8Array = new Uint8Array(0);
        let recipient: HqcDecapsulatorInterface | undefined;
        const allocated = await recordAllocations(async () => {
          [pk, recipient] = await withRandom(
            (buffer) => buffer.set(generated),
            () => params.generateDecapsulator(),
          );
        });
        assertEquals(pk, (await params.deriveKeyPair(generated))[0]);
        // the seed is wiped as soon as the key pair is derived from it
        assertEquals(allocated.some((b) => sameContent(b, generated)), false);
        const secrets = () =>
          allocated.filter((b) => b !== pk && b.some((x) => x !== 0));
        assertEquals(secrets().length, 5);

        const [ct, ss] = await (await params.createEncapsulator(pk)).encap();
        assertEquals(await recipient!.decap(ct), ss);
        recipient!.destroy();
        assertEquals(secrets().length, 0);
      });
    });
  }
});
