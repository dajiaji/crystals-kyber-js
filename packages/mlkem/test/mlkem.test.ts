import { assertEquals, assertNotEquals, assertRejects } from "@std/assert";
import { describe, it } from "@std/testing/bdd";
import * as fs from "node:fs";
import * as readline from "node:readline";
import { shake128 } from "../src/deps.ts";

import { MlKemError, sha3_256 } from "../mod.ts";
import type {
  MlKemDecapsulatorInterface,
  MlKemEncapsulatorInterface,
} from "../mod.ts";
import { MlKemBase } from "../src/mlKemBase.ts";
import {
  ML_KEM_1024_KEYGEN,
  ML_KEM_512_KEYGEN,
  ML_KEM_768_KEYGEN,
} from "../src/params.ts";
import { newPolyVec } from "../src/poly.ts";
import { withDeterministicRandom } from "./drng.ts";
import {
  bytesToHex,
  hexToBytes,
  JS,
  PARAMETER_SETS,
  parseKAT,
  sharedBuffers,
  SUITES,
  testVectorPath,
} from "./utils.ts";

const PARAMS = PARAMETER_SETS.map((name) => SUITES[name]);
const CORES = [ML_KEM_512_KEYGEN, ML_KEM_768_KEYGEN, ML_KEM_1024_KEYGEN];

function concat(a: Uint8Array, b: Uint8Array): Uint8Array {
  const ret = new Uint8Array(a.length + b.length);
  ret.set(a, 0);
  ret.set(b, a.length);
  return ret;
}

// Everything which is not a Uint8Array but looks like one.
// deno-lint-ignore no-explicit-any
const NOT_BYTES: any[] = [
  null,
  "",
  [1, 2, 3],
  new ArrayBuffer(64),
  new Uint16Array(32),
  new DataView(new ArrayBuffer(64)),
  { length: 64, byteLength: 64 },
];

PARAMS.forEach((p) =>
  describe(p.name, () => {
    describe("A sample code in README.", () => {
      it("should work normally", async () => {
        const [pkR, skR] = await p.generateKeyPair();
        assertEquals(pkR.length, p.pk);
        assertEquals(skR.length, 64);

        const sender = await p.createEncapsulator(pkR);
        const [ct, ssS] = await sender.encap();
        assertEquals(ct.length, p.ct);
        assertEquals(ssS.length, 32);

        const recipient = await p.createDecapsulator(skR);
        const ssR = await recipient.decap(ct);
        recipient.destroy();

        assertEquals(ssS, ssR);
      });

      it("should work normally with deriveKeyPair", async () => {
        const seed = new Uint8Array(64);
        globalThis.crypto.getRandomValues(seed);
        const [pkR, skR] = await p.deriveKeyPair(seed);
        const [pkR2, skR2] = await p.deriveKeyPair(seed);
        assertEquals(pkR, pkR2);
        assertEquals(skR, skR2);
        // the seed is the private key
        assertEquals(skR, seed);

        const sender = await p.createEncapsulator(pkR);
        const [ct, ssS] = await sender.encap();

        const recipient = await p.createDecapsulator(skR);
        const ssR = await recipient.decap(ct);
        recipient.destroy();

        assertEquals(ssS, ssR);
      });

      it("should work normally with a private key in the expanded form", async () => {
        const [pkR, skR] = await p.generateKeyPair();
        const expanded = await p.expandPrivateKey(skR);
        assertEquals(expanded.length, p.sk);

        const sender = await p.createEncapsulator(pkR);
        const [ct, ssS] = await sender.encap();

        const recipient = await p.createDecapsulator(expanded);
        const ssR = await recipient.decap(ct);
        recipient.destroy();

        assertEquals(ssS, ssR);
      });

      it("should work normally with generateDecapsulator", async () => {
        const [pkR, recipient] = await p.generateDecapsulator();
        assertEquals(pkR.length, p.pk);

        const sender = await p.createEncapsulator(pkR);
        const [ct, ssS] = await sender.encap();

        const ssR = await recipient.decap(ct);
        recipient.destroy();

        assertEquals(ssS, ssR);
      });
    });

    describe("KAT vectors", () => {
      it("should match expected values", async () => {
        const katData = await Deno.readTextFile(
          `${testVectorPath()}/kat/kat_MLKEM_${p.size}.rsp`,
        );
        const { z, d, ct, sk, ss, msg, pk, ct_n, ss_n } = parseKAT(katData);
        console.log(`KAT test vector count: ${sk.length}`);

        for (let i = 0; i < sk.length; i++) {
          const seed = concat(d[i], z[i]);
          const [pkActual, skActual] = await p.deriveKeyPair(seed);
          assertEquals(pkActual, pk[i]);
          assertEquals(skActual, seed);
          assertEquals(await p.expandPrivateKey(seed), sk[i]);

          const sender = await p.createEncapsulator(pk[i]);
          const [ctActual, ssEncapActual] = await sender.encap({
            seed: msg[i],
          });
          assertEquals(ctActual, ct[i]);
          assertEquals(ssEncapActual, ss[i]);

          // With the seed, which is delegated to the Web Cryptography API
          // where the runtime has ML-KEM, and with the expanded form.
          for (const key of [seed, sk[i]]) {
            const recipient = await p.createDecapsulator(key);
            assertEquals(await recipient.decap(ct[i]), ss[i]);
            // ct_n is an invalid ciphertext; decapsulating it must return
            // the implicit rejection secret J(z || ct_n) rather than
            // throwing.
            assertEquals(await recipient.decap(ct_n[i]), ss_n[i]);
            recipient.destroy();
          }
        }
      });
    });

    describe("CCTV/ML-KEM/modulus", () => {
      it("Invalid encapsulation keys", async () => {
        const rl = readline.createInterface({
          input: fs.createReadStream(
            `${testVectorPath()}/modulus/ML-KEM-${p.size}.txt`,
          ),
          crlfDelay: Infinity,
        });
        try {
          let count = 0;
          for await (const line of rl) {
            const invalidPk = hexToBytes(line);
            for (const opts of [undefined, JS]) {
              await assertRejects(
                () => p.createEncapsulator(invalidPk, opts),
                MlKemError,
                "invalid encapsulation key",
              );
            }
            count++;
          }
          assertNotEquals(count, 0);
          console.log(`CCTV/ML-KEM/modulus test vector count: ${count}`);
        } finally {
          rl.close();
        }
      });
    });

    describe("CCTV/ML-KEM/strcmp", () => {
      it("strcmp vectors that fail strcmp() is used in decap.", async () => {
        const testData = await Deno.readTextFile(
          `${testVectorPath()}/strcmp/ML-KEM-${p.size}.txt`,
        );
        const { c: [ct], dk: [sk], K: [ss] } = parseKAT(testData);
        const recipient = await p.createDecapsulator(sk);
        assertEquals(await recipient.decap(ct), ss);
        console.log("CCTV/ML-KEM/strcmp test vector count: 1");
      });
    });

    describe("CCTV/ML-KEM/unluckysample", () => {
      it("Unlucky NTT sampling vectors that require an unusually large number of XOF reads", async () => {
        const testData = await Deno.readTextFile(
          `${testVectorPath()}/unluckysample/ML-KEM-${p.size}.txt`,
        );
        const { c: [ct], dk: [sk], K: [ss] } = parseKAT(testData);
        const recipient = await p.createDecapsulator(sk);
        assertEquals(await recipient.decap(ct), ss);
        console.log("CCTV/ML-KEM/unluckysample test vector count: 1");
      });
    });

    describe("pq-crystals/kyber", () => {
      it("Accumulated vectors", async () => { // See https://github.com/C2SP/CCTV/blob/main/ML-KEM/README.md#accumulated-pq-crystals-vectors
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
         * The resulting hashes for 10 000 consecutive tests are:
         */
        const count = 100;
        const expectedHashes: { [key: string]: string } = {
          "ML-KEM-512":
            "449120c6e320ef3e9fbfa2316e5f2d2e1e6dd37d8ff5d086d5d2db7d42aff0a1",
          "ML-KEM-768":
            "8d65b902f28edc683cebee2872962fd165a4d197c9e24ec74caa4470270df0b7",
          "ML-KEM-1024":
            "c3ffe9ebecfa479c142656cbfbc6417efa05b77e994fe538eef4daed166363df",
        };
        // const count = 10000;
        // const expectedHashes: { [key: string]: string } = {
        //   "ML-KEM-512":
        //     "705dcffc87f4e67e35a09dcaa31772e86f3341bd3ccf1e78a5fef99ae6a35a13",
        //   "ML-KEM-768":
        //     "f959d18d3d1180121433bf0e05f11e7908cf9d03edc150b2b07cb90bef5bc1c1",
        //   "ML-KEM-1024":
        //     "e3bf82b013307b2e9d47dde791ff6dfc82e694e6382404abdb948b908b75bad5",
        // };
        // const count = 1000000;
        // const expectedHashes: { [key: string]: string } = {
        //   "ML-KEM-512":
        //     "21dd330d4355f2ae2876b9fa2b9de62ecaf76aca1d598de8db2b467d36e36a6a",
        //   "ML-KEM-768":
        //     "3b108396a277f2952ff3243a985c9709bcb95788c39b7b36a2c4e19d1a41e51e",
        //   "ML-KEM-1024":
        //     "6377c4f0ecfdb32e63f7b58227960828784fe0b3e0e5e5e9f77be300f003512a",
        // };
        console.log("pq-crystals/kyber test vector count:", count);

        // The Web Cryptography API has its own RNG: this implementation only.
        await withDeterministicRandom(async (random) => {
          for (let i = 0; i < count; i++) {
            const [ek, seed] = await p.generateKeyPair();
            const dk = await p.expandPrivateKey(seed);
            const sender = await p.createEncapsulator(ek, JS);
            const [ct, k] = await sender.encap();
            const recipient = await p.createDecapsulator(seed, JS);
            assertEquals(await recipient.decap(ct), k);
            // sample random, invalid ct
            const kRandom = await recipient.decap(random(ct.length));
            // hash results
            shakeInstance.update(ek)
              .update(dk)
              .update(ct)
              .update(k)
              .update(kRandom);
          }
        });
        const actualHash = shakeInstance.digest();
        assertEquals(bytesToHex(actualHash), expectedHashes[p.name]);
      });
    });
  })
);

describe("input validation", () => {
  for (const p of PARAMS) {
    describe(p.name, () => {
      it("rejects a seed that is not 64 bytes", async () => {
        for (const len of [0, 63, 65, 128]) {
          for (const f of [p.deriveKeyPair, p.expandPrivateKey]) {
            await assertRejects(
              () => f(new Uint8Array(len)),
              MlKemError,
              "seed must be 64 bytes in length",
            );
          }
        }
      });

      it("rejects what is not a Uint8Array", async () => {
        const [pk, sk] = await p.generateKeyPair();
        const sender = await p.createEncapsulator(pk);
        const recipient = await p.createDecapsulator(sk);
        for (const bad of NOT_BYTES) {
          for (
            const [f, name] of [
              [() => p.deriveKeyPair(bad), "seed"],
              [() => p.expandPrivateKey(bad), "seed"],
              [() => p.createEncapsulator(bad), "pk"],
              [() => p.createDecapsulator(bad), "sk"],
              [() => sender.encap({ seed: bad }), "seed"],
              [() => recipient.decap(bad), "ct"],
            ] as [() => Promise<unknown>, string][]
          ) {
            await assertRejects(f, MlKemError, `${name} must be a Uint8Array`);
          }
        }
        recipient.destroy();
      });

      it("rejects an encapsulation key of the wrong length", async () => {
        const [pk] = await p.generateKeyPair();
        // a longer key is rejected too
        const longer = new Uint8Array(pk.length + 1);
        longer.set(pk);
        for (
          const bad of [
            pk.subarray(0, pk.length - 1),
            new Uint8Array(0),
            longer,
          ]
        ) {
          await assertRejects(
            () => p.createEncapsulator(bad),
            MlKemError,
            "invalid encapsulation key",
          );
        }
      });

      it("rejects an encap seed that is not 32 bytes", async () => {
        const [pk] = await p.generateKeyPair();
        const sender = await p.createEncapsulator(pk);
        for (const len of [0, 31, 33]) {
          await assertRejects(
            () => sender.encap({ seed: new Uint8Array(len) }),
            MlKemError,
            "seed must be 32 bytes in length",
          );
        }
      });

      it("rejects a ciphertext of the wrong length", async () => {
        const [pk, sk] = await p.generateKeyPair();
        const [ct] = await (await p.createEncapsulator(pk)).encap();
        const longer = new Uint8Array(ct.length + 1);
        longer.set(ct);
        for (const opts of [undefined, JS]) {
          const recipient = await p.createDecapsulator(sk, opts);
          for (const bad of [ct.subarray(0, ct.length - 1), longer]) {
            await assertRejects(
              () => recipient.decap(bad),
              MlKemError,
              "Invalid ct size",
            );
          }
          // and it still decapsulates
          assertEquals((await recipient.decap(ct)).length, 32);
          recipient.destroy();
        }
      });

      it("rejects a decapsulation key of the wrong length", async () => {
        const [_pk, seed] = await p.generateKeyPair();
        const sk = await p.expandPrivateKey(seed);
        const longer = new Uint8Array(sk.length + 1);
        longer.set(sk);
        for (
          const bad of [
            sk.subarray(0, sk.length - 1),
            longer,
            new Uint8Array(0),
            new Uint8Array(63),
            new Uint8Array(65),
          ]
        ) {
          await assertRejects(
            () => p.createDecapsulator(bad),
            MlKemError,
            "Invalid decapsulation key",
          );
        }
      });

      it("rejects a key which is resized while it is given", async () => {
        const [pk, seed] = await p.generateKeyPair();
        const sk = await p.expandPrivateKey(seed);
        // Not in the type definitions which the npm build is checked with.
        const ResizableArrayBuffer = ArrayBuffer as unknown as new (
          length: number,
          options: { maxByteLength: number },
        ) => ArrayBuffer & { resize(size: number): void };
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
        // without z, a seed of the length, and longer
        for (const size of [sk.length - 32, 64, sk.length + 1]) {
          const { resizable, opts } = resizing(sk, size);
          await assertRejects(
            () => p.createDecapsulator(resizable, opts),
            MlKemError,
            "Invalid decapsulation key",
          );
          assertEquals(resizable.length, size);
        }
        for (const size of [0, seed.length + 1]) {
          const { resizable, opts } = resizing(seed, size);
          await assertRejects(
            () => p.createDecapsulator(resizable, opts),
            MlKemError,
            "Invalid decapsulation key",
          );
        }
        for (const size of [pk.length - 1, pk.length + 1]) {
          const { resizable, opts } = resizing(pk, size);
          await assertRejects(
            () => p.createEncapsulator(resizable, opts),
            MlKemError,
            "invalid encapsulation key",
          );
        }
      });

      // FIPS 203 section 7.3 hash check. The decapsulation key is
      // dk_pke (384k) || ek (384k + 32) || H(ek) (32) || z (32).
      it("rejects a decapsulation key whose stored hash is corrupted", async () => {
        const [_pk, seed] = await p.generateKeyPair();
        const sk = await p.expandPrivateKey(seed);
        const hOffset = sk.length - 64;
        for (const i of [hOffset, hOffset + 31]) {
          const bad = sk.slice();
          bad[i] ^= 0x01;
          await assertRejects(
            () => p.createDecapsulator(bad),
            MlKemError,
            "Invalid decapsulation key",
          );
        }
      });

      it("rejects a decapsulation key whose embedded encapsulation key is corrupted", async () => {
        const [pk, seed] = await p.generateKeyPair();
        const sk = await p.expandPrivateKey(seed);
        const ekOffset = sk.length - 64 - pk.length;
        for (const i of [ekOffset, sk.length - 65]) {
          const bad = sk.slice();
          bad[i] ^= 0x01;
          await assertRejects(
            () => p.createDecapsulator(bad),
            MlKemError,
            "Invalid decapsulation key",
          );
        }
      });

      it("rejects a decapsulation key whose embedded encapsulation key is not reduced", async () => {
        const [pk, seed] = await p.generateKeyPair();
        const sk = await p.expandPrivateKey(seed);
        const ekOffset = sk.length - 64 - pk.length;
        const bad = sk.slice();
        // the first coefficient is 0xfff, with the hash of such a key
        bad[ekOffset] = 0xff;
        bad[ekOffset + 1] |= 0x0f;
        bad.set(
          sha3_256(bad.subarray(ekOffset, ekOffset + pk.length)),
          ekOffset + pk.length,
        );
        for (const opts of [undefined, JS]) {
          await assertRejects(
            () => p.createDecapsulator(bad, opts),
            MlKemError,
            "Invalid decapsulation key",
          );
        }
      });

      it("accepts a decapsulation key whose z is altered (implicit rejection value only)", async () => {
        const [pk, seed] = await p.generateKeyPair();
        const sk = await p.expandPrivateKey(seed);
        const [ct, ss] = await (await p.createEncapsulator(pk)).encap();
        const altered = sk.slice();
        altered[sk.length - 1] ^= 0x01;
        const recipient = await p.createDecapsulator(altered);
        assertEquals(await recipient.decap(ct), ss);
      });

      it("rejects decap after destroy", async () => {
        const [pk, seed] = await p.generateKeyPair();
        const [ct] = await (await p.createEncapsulator(pk)).encap();
        for (const sk of [seed, await p.expandPrivateKey(seed)]) {
          for (const opts of [undefined, JS]) {
            const recipient = await p.createDecapsulator(sk, opts);
            recipient.destroy();
            // again, which does nothing
            recipient.destroy();
            await assertRejects(
              () => recipient.decap(ct),
              MlKemError,
              "the decapsulator has been destroyed",
            );
          }
        }
      });
    });
  }
});

// The XOF refill path of SampleNTT (FIPS 203 Algorithm 7) is unreachable with
// real SHAKE128 output (about 2^-105 per polynomial), so these tests replace
// the instance's XOF with one whose stream starts with rejected bytes.
describe("SampleNTT XOF refill", () => {
  const Q = 3329;
  const N = 256;

  // `rejected` bytes of 0xff (every 12-bit candidate is 0xfff >= Q), followed
  // by the genuine SHAKE128 output for the seed.
  function fakeStream(seed: Uint8Array, rejected: number): Uint8Array {
    const s = new Uint8Array(rejected + 1344).fill(0xff);
    s.set(shake128(seed, { dkLen: 1344 }), rejected);
    return s;
  }

  // A direct transcription of SampleNTT over a contiguous stream.
  function sampleNtt(stream: Uint8Array): Int16Array {
    const out = new Int16Array(N);
    for (let n = 0, pos = 0; n < N; pos += 3) {
      const d1 = (stream[pos] | (stream[pos + 1] << 8)) & 0xfff;
      const d2 = ((stream[pos + 1] >> 4) | (stream[pos + 2] << 4)) & 0xfff;
      if (d1 < Q) out[n++] = d1;
      if (d2 < Q && n < N) out[n++] = d2;
    }
    return out;
  }

  type Internals = { _shake128: unknown };

  // 504: the first three blocks yield nothing, so the tail of the first
  //      squeeze and two further blocks are needed.
  // 600: the tail of the first squeeze is only partly usable.
  // Both make the pre-fix code, which re-read bytes 504..672, produce a
  // different matrix.
  [504, 600].forEach((rejected) =>
    CORES.forEach((params) =>
      it(`${params.name} continues the stream after ${rejected} rejected bytes`, () => {
        const kem = new MlKemBase(params);
        const k = params.k;
        let stream: Uint8Array = new Uint8Array(0);
        let pos = 0;
        let refills = 0;
        (kem as unknown as Internals)._shake128 = {
          reset() {},
          updateUnsafe(seed: Uint8Array) {
            stream = fakeStream(seed, rejected);
            pos = 0;
            return this;
          },
          writeIntoUnsafe(out: Uint8Array) {
            if (pos >= 672) refills++;
            out.set(stream.subarray(pos, pos + out.length));
            pos += out.length;
            return out;
          },
        };

        const rho = new Uint8Array(32).map((_, i) => i);
        [false, true].forEach((transposed) => {
          const a = Array.from({ length: k }, () => newPolyVec(k));
          kem._sampleMatrix(a, rho, transposed);
          for (let i = 0; i < k; i++) {
            for (let j = 0; j < k; j++) {
              const seed = new Uint8Array(34);
              seed.set(rho);
              seed[32] = transposed ? i : j;
              seed[33] = transposed ? j : i;
              assertEquals(a[i][j], sampleNtt(fakeStream(seed, rejected)));
            }
          }
        });
        assertEquals(refills > 0, true);
      })
    )
  );
});

describe("caller-supplied values", () => {
  for (const p of PARAMS) {
    it(`${p.name} does not mutate a seed passed to encap`, async () => {
      const [pk] = await p.generateKeyPair();
      const sender = await p.createEncapsulator(pk);

      const seed = new Uint8Array(32);
      for (let i = 0; i < seed.length; i++) seed[i] = i + 1;
      const original = seed.slice();

      const [ct1, ss1] = await sender.encap({ seed });
      assertEquals(seed, original);

      // and it still behaves deterministically on a second call
      const [ct2, ss2] = await sender.encap({ seed });
      assertEquals(ct2, ct1);
      assertEquals(ss2, ss1);
    });

    it(`${p.name} does not mutate a seed passed to deriveKeyPair`, async () => {
      const seed = new Uint8Array(64);
      for (let i = 0; i < seed.length; i++) seed[i] = i;
      const original = seed.slice();

      const [pk1, sk1] = await p.deriveKeyPair(seed);
      assertEquals(seed, original);

      const [pk2, sk2] = await p.deriveKeyPair(seed);
      assertEquals(pk2, pk1);
      assertEquals(sk2, sk1);

      // the private key is a copy of the seed
      seed.fill(0);
      assertEquals(sk1, original);
    });

    it(`${p.name} holds copies of the keys`, async () => {
      const [pk, seed] = await p.generateKeyPair();
      const expanded = await p.expandPrivateKey(seed);
      const original = pk.slice();
      for (const opts of [undefined, JS]) {
        for (const sk of [seed.slice(), expanded.slice()]) {
          const key = original.slice();
          const sender = await p.createEncapsulator(key, opts);
          const recipient = await p.createDecapsulator(sk, opts);
          // the caller reuses the buffers
          key.fill(0);
          sk.fill(0);
          const [ct, ss] = await sender.encap();
          assertEquals(await recipient.decap(ct), ss);
          const check = await p.createDecapsulator(seed, JS);
          assertEquals(await check.decap(ct), ss);
          recipient.destroy();
          check.destroy();
        }
      }
    });
  }
});

// How many times the matrix A is sampled, which takes most of the time of
// decoding a key.
async function countSampling(fn: () => Promise<void>): Promise<number> {
  const proto = MlKemBase.prototype;
  const original = proto._sampleMatrix;
  let calls = 0;
  proto._sampleMatrix = function (...args) {
    calls++;
    return original.apply(this, args);
  };
  try {
    await fn();
  } finally {
    proto._sampleMatrix = original;
  }
  return calls;
}

describe("decoded keys", () => {
  for (const p of PARAMS) {
    describe(p.name, () => {
      it("decodes the public key of an encapsulator once", async () => {
        const [pk, sk] = await p.generateKeyPair();
        const recipient = await p.createDecapsulator(sk, JS);
        let sender: MlKemEncapsulatorInterface | undefined;
        assertEquals(
          await countSampling(async () => {
            sender = await p.createEncapsulator(pk, JS);
          }),
          1,
        );
        assertEquals(
          await countSampling(async () => {
            for (let i = 0; i < 3; i++) {
              const [ct, ss] = await sender!.encap();
              assertEquals(await recipient.decap(ct), ss);
            }
          }),
          0,
        );
      });

      it("decodes the private key of a decapsulator once", async () => {
        const [pk, seed] = await p.generateKeyPair();
        const expanded = await p.expandPrivateKey(seed);
        const sender = await p.createEncapsulator(pk, JS);
        for (const sk of [seed, expanded]) {
          let recipient: MlKemDecapsulatorInterface | undefined;
          assertEquals(
            await countSampling(async () => {
              recipient = await p.createDecapsulator(sk, JS);
            }),
            1,
          );
          assertEquals(
            await countSampling(async () => {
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
        const [pk, sk] = await p.generateKeyPair();
        const sender = await p.createEncapsulator(pk, JS);
        const recipient = await p.createDecapsulator(sk, JS);
        for (let i = 0; i < 3; i++) {
          const seed = new Uint8Array(32).fill(i + 1);
          const [ct, ss] = await sender.encap({ seed });
          const fresh = await p.createEncapsulator(pk, JS);
          assertEquals(await fresh.encap({ seed }), [ct, ss]);
          assertEquals(await recipient.decap(ct), ss);
          const modified = ct.slice();
          modified[i] ^= 0x80;
          assertEquals(
            await recipient.decap(modified),
            await (await p.createDecapsulator(sk, JS)).decap(modified),
          );
        }
      });
    });
  }
});

describe("generateDecapsulator", () => {
  for (const p of PARAMS) {
    describe(p.name, () => {
      it("generates the key pair which deriveKeyPair derives from the seed", async () => {
        let pk: Uint8Array = new Uint8Array(0);
        let recipient: MlKemDecapsulatorInterface | undefined;
        let seed: Uint8Array = new Uint8Array(0);
        // The Web Cryptography API has its own RNG: this implementation only.
        await withDeterministicRandom(async () => {
          [pk, recipient] = await p.generateDecapsulator(JS);
        });
        await withDeterministicRandom((random) => {
          seed = random(64);
          return Promise.resolve();
        });
        const [expectedPk, sk] = await p.deriveKeyPair(seed);
        assertEquals(pk, expectedPk);
        const expected = await p.createDecapsulator(sk, JS);
        const [ct, ss] = await (await p.createEncapsulator(pk, JS)).encap();
        assertEquals(await recipient!.decap(ct), ss);
        // the implicit rejection, which depends on z
        const modified = ct.slice();
        modified[0] ^= 1;
        assertEquals(
          await recipient!.decap(modified),
          await expected.decap(modified),
        );
      });

      it("generates a key pair each time", async () => {
        const [pk1] = await p.generateDecapsulator();
        const [pk2] = await p.generateDecapsulator();
        assertNotEquals(pk1, pk2);
      });

      it("uses the key which key generation leaves, without decoding", async () => {
        let pk: Uint8Array = new Uint8Array(0);
        let recipient: MlKemDecapsulatorInterface | undefined;
        assertEquals(
          await countSampling(async () => {
            [pk, recipient] = await p.generateDecapsulator(JS);
          }),
          1,
        );
        const [ct, ss] = await (await p.createEncapsulator(pk, JS)).encap();
        assertEquals(
          await countSampling(async () => {
            assertEquals(await recipient!.decap(ct), ss);
            assertEquals(await recipient!.decap(ct), ss);
          }),
          0,
        );
      });

      it("rejects decap after destroy", async () => {
        for (const opts of [undefined, JS]) {
          const [pk, recipient] = await p.generateDecapsulator(opts);
          const [ct] = await (await p.createEncapsulator(pk)).encap();
          recipient.destroy();
          await assertRejects(
            () => recipient.decap(ct),
            MlKemError,
            "the decapsulator has been destroyed",
          );
        }
      });
    });
  }
});

// Secrets that live outside the buffer pool have to be wiped one by one.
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

  // The message as `polyFromMsg` spreads it: bit i becomes coefficient i,
  // set to (Q + 1) / 2 when the bit is 1.
  function messagePoly(msg: Uint8Array): Int16Array {
    const r = new Int16Array(256);
    for (let i = 0; i < 256; i++) {
      r[i] = ((msg[i >> 3] >> (i & 7)) & 1) * 1665;
    }
    return r;
  }

  for (const p of PARAMS) {
    describe(p.name, () => {
      const seed = new Uint8Array(64).map((_, i) => i + 1);
      const msg = new Uint8Array(32).map((_, i) => 0xa5 ^ i);

      it("keeps no copy of the secret vector after deriveKeyPair", async () => {
        const expanded = await p.expandPrivateKey(seed);
        let pk: Uint8Array = new Uint8Array(0);
        const allocated = await recordAllocations(async () => {
          [pk] = await p.deriveKeyPair(seed);
        });
        const secretVector = expanded.subarray(
          0,
          expanded.length - pk.length - 64,
        );
        const copies = allocated.filter((b) =>
          b instanceof Uint8Array && b.length >= secretVector.length &&
          sameContent(b.subarray(0, secretVector.length), secretVector)
        );
        assertEquals(copies.length, 0);
      });

      it("keeps one copy of the secret vector after expandPrivateKey", async () => {
        let expanded: Uint8Array = new Uint8Array(0);
        const allocated = await recordAllocations(async () => {
          expanded = await p.expandPrivateKey(seed);
        });
        const secretVector = expanded.subarray(0, expanded.length - p.pk - 64);
        const copies = allocated.filter((b) =>
          b instanceof Uint8Array && b.length >= secretVector.length &&
          sameContent(b.subarray(0, secretVector.length), secretVector)
        );
        assertEquals(copies.length, 1);
        assertEquals(copies[0] === expanded, true);
      });

      it("keeps no message polynomial after encap", async () => {
        const [pk] = await p.deriveKeyPair(seed);
        const sender = await p.createEncapsulator(pk);
        const allocated = await recordAllocations(async () => {
          await sender.encap({ seed: msg });
        });
        const expected = messagePoly(msg);
        const copies = allocated.filter((b) =>
          b instanceof Int16Array && sameContent(b, expected)
        );
        assertEquals(copies.length, 0);
        // nor the message itself
        const messages = allocated.filter((b) =>
          b instanceof Uint8Array && sameContent(b, msg)
        );
        assertEquals(messages.length, 0);
      });

      it("keeps no message polynomial after decap", async () => {
        const [pk, sk] = await p.deriveKeyPair(seed);
        const [ct] = await (await p.createEncapsulator(pk)).encap({
          seed: msg,
        });
        const recipient = await p.createDecapsulator(sk, JS);
        const allocated = await recordAllocations(async () => {
          await recipient.decap(ct);
        });
        const expected = messagePoly(msg);
        const copies = allocated.filter((b) =>
          b instanceof Int16Array && sameContent(b, expected)
        );
        assertEquals(copies.length, 0);
        recipient.destroy();
      });

      it("wipes the message it generated when no seed is given", async () => {
        const [pk] = await p.deriveKeyPair(seed);
        const sender = await p.createEncapsulator(pk, JS);
        for (const opts of [undefined, {}, { seed: undefined }]) {
          const allocated = await recordAllocations(async () => {
            await sender.encap(opts);
          });
          // the generated message is the only 32-byte buffer encap allocates
          const messages = allocated.filter((b) =>
            b instanceof Uint8Array && b.length === 32
          );
          assertEquals(messages.length, 1);
          assertEquals(messages[0], new Uint8Array(32));
        }
      });

      it("leaves nothing in the buffers which the operations share", async () => {
        const buffers = sharedBuffers(p.name);
        assertEquals(buffers.length > 20, true);
        const assertWiped = () => {
          for (const b of buffers) {
            assertEquals(b.every((x) => x === 0), true);
          }
        };
        const [pk, sk] = await p.deriveKeyPair(seed);
        assertWiped();
        const expanded = await p.expandPrivateKey(seed);
        assertWiped();
        const sender = await p.createEncapsulator(pk, JS);
        assertWiped();
        const [ct] = await sender.encap({ seed: msg });
        assertWiped();
        for (const key of [sk, expanded]) {
          const recipient = await p.createDecapsulator(key, JS);
          assertWiped();
          await recipient.decap(ct);
          assertWiped();
          recipient.destroy();
        }
        const [, generated] = await p.generateDecapsulator(JS);
        assertWiped();
        await generated.decap(ct);
        assertWiped();
        // nor after an error
        expanded[expanded.length - 64] ^= 1;
        await assertRejects(() => p.createDecapsulator(expanded, JS));
        assertWiped();
      });

      it("keeps no private key after destroy", async () => {
        const [pk] = await p.deriveKeyPair(seed);
        const expanded = await p.expandPrivateKey(seed);
        const [ct] = await (await p.createEncapsulator(pk)).encap();
        for (const sk of [seed, expanded]) {
          const allocated = await recordAllocations(async () => {
            const recipient = await p.createDecapsulator(sk, JS);
            await recipient.decap(ct);
            recipient.destroy();
          });
          const copies = allocated.filter((b) =>
            b instanceof Uint8Array &&
            (sameContent(b, seed) || sameContent(b, expanded) ||
              sameContent(b, seed.subarray(32)))
          );
          assertEquals(copies.length, 0);
          // nor the key which is decoded from it
          const polys = allocated.filter((b) => b instanceof Int16Array);
          assertEquals(polys.length > 0, true);
          for (const b of polys) {
            assertEquals(b.every((x) => x === 0), true);
          }
        }
      });

      it("keeps no private key of generateDecapsulator after destroy", async () => {
        for (const opts of [undefined, JS]) {
          let pk: Uint8Array = new Uint8Array(0);
          let recipient: MlKemDecapsulatorInterface | undefined;
          const allocated = await recordAllocations(async () => {
            [pk, recipient] = await p.generateDecapsulator(opts);
          });
          const [ct, ss] = await (await p.createEncapsulator(pk, JS)).encap();
          assertEquals(await recipient!.decap(ct), ss);
          recipient!.destroy();
          // the seed and z by their lengths, and the decoded key
          const secrets = allocated.filter((b) =>
            b instanceof Int16Array || b.length === 64 || b.length === 32
          );
          assertEquals(secrets.some((b) => b instanceof Int16Array), true);
          assertEquals(secrets.some((b) => b.length === 64), true);
          assertEquals(secrets.some((b) => b.length === 32), true);
          for (const b of secrets) {
            assertEquals(b.every((x) => x === 0), true);
          }
        }
      });
    });
  }
});
