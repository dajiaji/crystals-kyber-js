// The tests of the API of 3.0, which is deprecated: the `MlKem*` classes and
// `createMlKem*()`. To be removed with it in 4.0.
import { assertEquals, assertRejects } from "@std/assert";
import { describe, it } from "@std/testing/bdd";
import * as fs from "node:fs";
import * as readline from "node:readline";
import { shake128 } from "../src/deps.ts";

import {
  createMlKem1024,
  createMlKem512,
  createMlKem768,
  MlKem1024,
  MlKem512,
  MlKem768,
  MlKemError,
} from "../mod.ts";
import { withDeterministicRandom } from "./drng.ts";
import {
  bytesToHex,
  hexToBytes,
  JS,
  parseKAT,
  sharedBuffers,
  SUITES,
  testVectorPath,
} from "./utils.ts";

type Pair = [Uint8Array, Uint8Array];

// What the classes (asynchronous) and the instances of `createMlKem*()`
// (synchronous) have in common, when every call is awaited.
interface Legacy {
  generateKeyPair(): Pair | Promise<Pair>;
  deriveKeyPair(seed: Uint8Array): Pair | Promise<Pair>;
  encap(pk: Uint8Array, seed?: Uint8Array): Pair | Promise<Pair>;
  decap(ct: Uint8Array, sk: Uint8Array): Uint8Array | Promise<Uint8Array>;
}

interface Target {
  name: string;
  size: "512" | "768" | "1024";
  create(): Promise<Legacy>;
}

const TARGETS: Target[] = ([
  ["512", MlKem512, createMlKem512],
  ["768", MlKem768, createMlKem768],
  ["1024", MlKem1024, createMlKem1024],
] as const).flatMap(([size, MlKemClass, create]) => [
  {
    name: `MlKem${size}`,
    size,
    create: () => Promise.resolve(new MlKemClass()),
  },
  { name: `createMlKem${size}`, size, create },
]);

function concat(a: Uint8Array, b: Uint8Array): Uint8Array {
  const ret = new Uint8Array(a.length + b.length);
  ret.set(a, 0);
  ret.set(b, a.length);
  return ret;
}

TARGETS.forEach((t) =>
  describe(t.name, () => {
    describe("A sample code in README.", () => {
      it("should work normally", async () => {
        const recipient = await t.create();
        const [pkR, skR] = await recipient.generateKeyPair();

        const sender = await t.create();
        const [ct, ssS] = await sender.encap(pkR);

        const ssR = await recipient.decap(ct, skR);

        assertEquals(ssS, ssR);
      });

      it("should work normally with deriveKeyPair", async () => {
        const recipient = await t.create();
        const seed = new Uint8Array(64);
        globalThis.crypto.getRandomValues(seed);
        const [pkR, skR] = await recipient.deriveKeyPair(seed);
        const [pkR2, skR2] = await recipient.deriveKeyPair(seed);
        assertEquals(pkR, pkR2);
        assertEquals(skR, skR2);

        const sender = await t.create();
        const [ct, ssS] = await sender.encap(pkR);

        const ssR = await recipient.decap(ct, skR);

        assertEquals(ssS, ssR);
      });
    });

    describe("KAT vectors", () => {
      it("should match expected values", async () => {
        const kyber = await t.create();
        const katData = await Deno.readTextFile(
          `${testVectorPath()}/kat/kat_MLKEM_${t.size}.rsp`,
        );
        const { z, d, ct, sk, ss, msg, pk, ct_n, ss_n } = parseKAT(katData);
        console.log(`KAT test vector count: ${sk.length}`);

        for (let i = 0; i < sk.length; i++) {
          const [pkActual, skActual] = await kyber.deriveKeyPair(
            concat(d[i], z[i]),
          );
          assertEquals(pkActual, pk[i]);
          assertEquals(skActual, sk[i]);

          const ssDecapActual = await kyber.decap(ct[i], sk[i]);
          assertEquals(ssDecapActual, ss[i]);

          const [ctActual, ssEncapActual] = await kyber.encap(pk[i], msg[i]);
          assertEquals(ctActual, ct[i]);
          assertEquals(ssEncapActual, ss[i]);

          // ct_n is an invalid ciphertext; decapsulating it must return the
          // implicit rejection secret J(z || ct_n) rather than throwing.
          const ssRejectActual = await kyber.decap(ct_n[i], sk[i]);
          assertEquals(ssRejectActual, ss_n[i]);
        }
      });
    });

    describe("CCTV/ML-KEM/modulus", () => {
      it("Invalid encapsulation keys", async () => {
        const sender = await t.create();
        const rl = readline.createInterface({
          input: fs.createReadStream(
            `${testVectorPath()}/modulus/ML-KEM-${t.size}.txt`,
          ),
          crlfDelay: Infinity,
        });
        let count = 0;
        try {
          for await (const line of rl) {
            const invalidPk = hexToBytes(line);
            await assertRejects(
              async () => {
                await sender.encap(invalidPk);
              },
              MlKemError,
              "invalid encapsulation key",
            );
            count++;
          }
        } finally {
          rl.close();
        }
        console.log(`CCTV/ML-KEM/modulus test vector count: ${count}`);
        assertEquals(count > 0, true);
      });
    });

    describe("CCTV/ML-KEM/strcmp", () => {
      it("strcmp vectors that fail strcmp() is used in decap.", async () => {
        const kyber = await t.create();
        const testData = await Deno.readTextFile(
          `${testVectorPath()}/strcmp/ML-KEM-${t.size}.txt`,
        );
        const { c: [ct], dk: [sk], K: [ss] } = parseKAT(testData);
        const res = await kyber.decap(ct, sk);
        assertEquals(res, ss);
        console.log("CCTV/ML-KEM/strcmp test vector count: 1");
      });
    });

    describe("CCTV/ML-KEM/unluckysample", () => {
      it("Unlucky NTT sampling vectors that require an unusually large number of XOF reads", async () => {
        const kyber = await t.create();
        const testData = await Deno.readTextFile(
          `${testVectorPath()}/unluckysample/ML-KEM-${t.size}.txt`,
        );
        const { c: [ct], dk: [sk], K: [ss] } = parseKAT(testData);
        const res = await kyber.decap(ct, sk);
        assertEquals(res, ss);
        console.log("CCTV/ML-KEM/unluckysample test vector count: 1");
      });
    });

    describe("pq-crystals/kyber", () => {
      it("Accumulated vectors", async () => { // See https://github.com/C2SP/CCTV/blob/main/ML-KEM/README.md#accumulated-pq-crystals-vectors
        const kyber = await t.create();
        const shakeInstance = shake128.create({ dkLen: 32 });
        /**
         * For each test, the following values are drawn from the RNG in order:
         *
         * d for K-PKE.KeyGen
         * z for ML-KEM.KeyGen
         * m for ML-KEM.Encaps
         * ct as an invalid ciphertext input to ML-KEM.Decaps
         * Then, the following values are written to a running SHAKE-128 instance in order:
         *
         * ek from ML-KEM.KeyGen
         * dk from ML-KEM.KeyGen
         * ct from ML-KEM.Encaps
         * k from ML-KEM.Encaps (which should be checked to match the output of ML-KEM.Decaps when provided with the correct ct)
         * k from ML-KEM.Decaps when provided with the random ct
         */
        const count = 100;
        const expectedHashes: { [key: string]: string } = {
          "512":
            "449120c6e320ef3e9fbfa2316e5f2d2e1e6dd37d8ff5d086d5d2db7d42aff0a1",
          "768":
            "8d65b902f28edc683cebee2872962fd165a4d197c9e24ec74caa4470270df0b7",
          "1024":
            "c3ffe9ebecfa479c142656cbfbc6417efa05b77e994fe538eef4daed166363df",
        };
        console.log("pq-crystals/kyber test vector count:", count);

        await withDeterministicRandom(async (random) => {
          for (let i = 0; i < count; i++) {
            const [ek, dk] = await kyber.generateKeyPair();
            const [ct, k] = await kyber.encap(ek);
            const kActual = await kyber.decap(ct, dk);
            assertEquals(kActual, k);
            // sample random, invalid ct
            const ctRandom = random(ct.length);
            const kRandom = await kyber.decap(ctRandom, dk);
            // hash results
            shakeInstance.update(ek)
              .update(dk)
              .update(ct)
              .update(k)
              .update(kRandom);
          }
        });
        const actualHash = shakeInstance.digest();
        assertEquals(bytesToHex(actualHash), expectedHashes[t.size]);
      });
    });

    describe("the API which holds the keys", () => {
      const p = SUITES[`ML-KEM-${t.size}`];

      it("should take the keys of this API", async () => {
        const kyber = await t.create();
        const [pk, sk] = await kyber.generateKeyPair();
        const sender = await p.createEncapsulator(pk, JS);
        const recipient = await p.createDecapsulator(sk, JS);
        const [ct, ss] = await sender.encap();
        assertEquals(await kyber.decap(ct, sk), ss);
        assertEquals(await recipient.decap(ct), ss);
        const [ct2, ss2] = await kyber.encap(pk);
        assertEquals(await recipient.decap(ct2), ss2);
        recipient.destroy();
      });

      it("should give the keys which this API takes", async () => {
        const kyber = await t.create();
        const [pk, seed] = await p.generateKeyPair();
        const sk = await p.expandPrivateKey(seed);
        assertEquals(await kyber.deriveKeyPair(seed), [pk, sk]);
        const [ct, ss] = await kyber.encap(pk);
        assertEquals(await kyber.decap(ct, sk), ss);
        const recipient = await p.createDecapsulator(seed, JS);
        assertEquals(await recipient.decap(ct), ss);
        recipient.destroy();
      });

      it("should not be affected by the keys which an instance holds", async () => {
        const kyber = await t.create();
        const [pk, sk] = await kyber.generateKeyPair();
        const [other, otherSk] = await p.generateKeyPair();
        const sender = await p.createEncapsulator(other, JS);
        const recipient = await p.createDecapsulator(otherSk, JS);
        for (let i = 0; i < 2; i++) {
          const [ct, ss] = await kyber.encap(pk);
          const [otherCt, otherSs] = await sender.encap();
          assertEquals(await kyber.decap(ct, sk), ss);
          assertEquals(await recipient.decap(otherCt), otherSs);
        }
        recipient.destroy();
      });
    });
  })
);

describe("input validation", () => {
  for (const t of TARGETS) {
    describe(t.name, () => {
      it("rejects a deriveKeyPair seed that is not 64 bytes", async () => {
        const kyber = await t.create();
        for (const len of [0, 63, 65, 128]) {
          await assertRejects(
            async () => {
              await kyber.deriveKeyPair(new Uint8Array(len));
            },
            MlKemError,
            "seed must be 64 bytes in length",
          );
        }
      });

      it("rejects an encapsulation key of the wrong length", async () => {
        const kyber = await t.create();
        const [pk] = await kyber.generateKeyPair();
        // a longer key is rejected too
        const longer = new Uint8Array(pk.length + 1);
        longer.set(pk);
        const keys = [pk.subarray(0, pk.length - 1), new Uint8Array(0), longer];
        for (const bad of keys) {
          await assertRejects(
            async () => {
              await kyber.encap(bad);
            },
            MlKemError,
            "invalid encapsulation key",
          );
        }
      });

      it("rejects an encap seed that is not 32 bytes", async () => {
        const kyber = await t.create();
        const [pk] = await kyber.generateKeyPair();
        for (const len of [31, 33]) {
          await assertRejects(
            async () => {
              await kyber.encap(pk, new Uint8Array(len));
            },
            MlKemError,
            "seed must be 32 bytes in length",
          );
        }
      });

      it("rejects a ciphertext of the wrong length", async () => {
        const kyber = await t.create();
        const [pk, sk] = await kyber.generateKeyPair();
        const [ct] = await kyber.encap(pk);
        const longer = new Uint8Array(ct.length + 1);
        longer.set(ct);
        for (const bad of [ct.subarray(0, ct.length - 1), longer]) {
          await assertRejects(
            async () => {
              await kyber.decap(bad, sk);
            },
            MlKemError,
            "Invalid ct size",
          );
        }
      });

      it("rejects a decapsulation key of the wrong length", async () => {
        const kyber = await t.create();
        const [pk, sk] = await kyber.generateKeyPair();
        const [ct] = await kyber.encap(pk);
        const longer = new Uint8Array(sk.length + 1);
        longer.set(sk);
        for (const bad of [sk.subarray(0, sk.length - 1), longer]) {
          await assertRejects(
            async () => {
              await kyber.decap(ct, bad);
            },
            MlKemError,
            "Invalid decapsulation key",
          );
        }
      });

      // FIPS 203 section 7.3 hash check. The decapsulation key is
      // dk_pke (384k) || ek (384k + 32) || H(ek) (32) || z (32).
      it("rejects a decapsulation key whose stored hash is corrupted", async () => {
        const kyber = await t.create();
        const [pk, sk] = await kyber.generateKeyPair();
        const [ct] = await kyber.encap(pk);
        const hOffset = sk.length - 64;
        for (const i of [hOffset, hOffset + 31]) {
          const bad = sk.slice();
          bad[i] ^= 0x01;
          await assertRejects(
            async () => {
              await kyber.decap(ct, bad);
            },
            MlKemError,
            "Invalid decapsulation key",
          );
        }
      });

      it("rejects a decapsulation key whose embedded encapsulation key is corrupted", async () => {
        const kyber = await t.create();
        const [pk, sk] = await kyber.generateKeyPair();
        const [ct] = await kyber.encap(pk);
        const ekOffset = sk.length - 64 - pk.length;
        for (const i of [ekOffset, sk.length - 65]) {
          const bad = sk.slice();
          bad[i] ^= 0x01;
          await assertRejects(
            async () => {
              await kyber.decap(ct, bad);
            },
            MlKemError,
            "Invalid decapsulation key",
          );
        }
      });

      it("accepts a decapsulation key whose z is altered (implicit rejection value only)", async () => {
        const kyber = await t.create();
        const [pk, sk] = await kyber.generateKeyPair();
        const [ct, ss] = await kyber.encap(pk);
        const altered = sk.slice();
        altered[sk.length - 1] ^= 0x01;
        assertEquals(await kyber.decap(ct, altered), ss);
      });
    });
  }
});

describe("caller-supplied seeds", () => {
  for (const t of TARGETS) {
    it(`${t.name} does not mutate a seed passed to encap`, async () => {
      const kyber = await t.create();
      const [pk] = await kyber.generateKeyPair();

      const seed = new Uint8Array(32);
      for (let i = 0; i < seed.length; i++) seed[i] = i + 1;
      const original = seed.slice();

      const [ct1, ss1] = await kyber.encap(pk, seed);
      assertEquals(seed, original);

      // and it still behaves deterministically on a second call
      const [ct2, ss2] = await kyber.encap(pk, seed);
      assertEquals(ct2, ct1);
      assertEquals(ss2, ss1);
    });

    it(`${t.name} does not mutate a seed passed to deriveKeyPair`, async () => {
      const kyber = await t.create();
      const seed = new Uint8Array(64);
      for (let i = 0; i < seed.length; i++) seed[i] = i;
      const original = seed.slice();

      const [pk1, sk1] = await kyber.deriveKeyPair(seed);
      assertEquals(seed, original);

      const [pk2, sk2] = await kyber.deriveKeyPair(seed);
      assertEquals(pk2, pk1);
      assertEquals(sk2, sk1);
    });

    it(`${t.name} does not mutate the keys and the ciphertext`, async () => {
      const kyber = await t.create();
      const [pk, sk] = await kyber.generateKeyPair();
      const keys = [pk.slice(), sk.slice()];
      const [ct, ss] = await kyber.encap(pk);
      const original = ct.slice();
      assertEquals(await kyber.decap(ct, sk), ss);
      assertEquals([pk, sk], keys);
      assertEquals(ct, original);
    });
  }
});

// These tests record every typed array allocated during an operation and
// check that none of them still holds a secret once the operation is over.
describe("secret zeroization", () => {
  type Buf = Uint8Array | Int16Array;

  async function recordAllocations(fn: () => Promise<void>): Promise<Buf[]> {
    const allocated: Buf[] = [];
    // deno-lint-ignore no-explicit-any
    const g = globalThis as any;
    const originals = [g.Uint8Array, g.Int16Array];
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
    g.Int16Array = recording(originals[1]);
    try {
      await fn();
    } finally {
      [g.Uint8Array, g.Int16Array] = originals;
    }
    return allocated;
  }

  function sameContent(a: Buf, b: Buf): boolean {
    return a.length === b.length && a.every((x, i) => x === b[i]);
  }

  // The message spread over a polynomial: bit i becomes coefficient i, set
  // to (Q + 1) / 2 when the bit is 1.
  function messagePoly(msg: Uint8Array): Int16Array {
    const r = new Int16Array(256);
    for (let i = 0; i < 256; i++) {
      r[i] = ((msg[i >> 3] >> (i & 7)) & 1) * 1665;
    }
    return r;
  }

  for (const t of TARGETS) {
    describe(t.name, () => {
      const seed = new Uint8Array(64).map((_, i) => i + 1);
      const msg = new Uint8Array(32).map((_, i) => 0xa5 ^ i);

      it("keeps no second copy of the secret vector after deriveKeyPair", async () => {
        const kyber = await t.create();
        let pk: Uint8Array = new Uint8Array(0);
        let sk: Uint8Array = new Uint8Array(0);
        const allocated = await recordAllocations(async () => {
          [pk, sk] = await kyber.deriveKeyPair(seed);
        });
        const secretVector = sk.subarray(0, sk.length - pk.length - 64);
        const copies = allocated.filter((b) =>
          b !== sk && b instanceof Uint8Array && sameContent(b, secretVector)
        );
        assertEquals(copies.length, 0);
      });

      it("keeps no message polynomial after encap", async () => {
        const kyber = await t.create();
        const [pk] = await kyber.deriveKeyPair(seed);
        const allocated = await recordAllocations(async () => {
          await kyber.encap(pk, msg);
        });
        const expected = messagePoly(msg);
        const copies = allocated.filter((b) =>
          b instanceof Int16Array && sameContent(b, expected)
        );
        assertEquals(copies.length, 0);
      });

      it("keeps no message polynomial after decap", async () => {
        const kyber = await t.create();
        const [pk, sk] = await kyber.deriveKeyPair(seed);
        const [ct] = await kyber.encap(pk, msg);
        const allocated = await recordAllocations(async () => {
          await kyber.decap(ct, sk);
        });
        const expected = messagePoly(msg);
        const copies = allocated.filter((b) =>
          b instanceof Int16Array && sameContent(b, expected)
        );
        assertEquals(copies.length, 0);
      });

      it("leaves nothing in the buffers which the operations share", async () => {
        const kyber = await t.create();
        const [pk, sk] = await kyber.deriveKeyPair(seed);
        const buffers = sharedBuffers(`ML-KEM-${t.size}`);
        assertEquals(buffers.length > 20, true);
        const assertWiped = () => {
          for (const b of buffers) {
            assertEquals(b.every((x) => x === 0), true);
          }
        };
        assertWiped();
        const [ct] = await kyber.encap(pk, msg);
        assertWiped();
        await kyber.decap(ct, sk);
        assertWiped();
        await kyber.generateKeyPair();
        assertWiped();
        // nor after an error
        ct[0] ^= 1;
        sk[sk.length - 64] ^= 1;
        await assertRejects(async () => {
          await kyber.decap(ct, sk);
        }, MlKemError);
        assertWiped();
      });

      for (const noSeed of [undefined, null]) {
        it(`wipes the message it generated when the seed is ${noSeed}`, async () => {
          const kyber = await t.create();
          const [pk] = await kyber.deriveKeyPair(seed);
          const allocated = await recordAllocations(async () => {
            await kyber.encap(pk, noSeed as undefined);
          });
          // the generated message is the only 32-byte buffer encap allocates
          const messages = allocated.filter((b) =>
            b instanceof Uint8Array && b.length === 32
          );
          assertEquals(messages.length, 1);
          assertEquals(messages[0], new Uint8Array(32));
        });
      }
    });
  }
});
