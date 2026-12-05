import {
  assertEquals,
  assertNotStrictEquals,
  assertRejects,
  assertThrows,
} from "@std/assert";
import { describe, it } from "@std/testing/bdd";
import { Buffer } from "node:buffer";
import * as vm from "node:vm";

import {
  type AkpAlgorithm,
  type AkpPrivateJwk,
  type AkpPublicJwk,
  calculateJwkThumbprint,
  exportPrivateJwk,
  exportPublicJwk,
  importPrivateJwk,
  importPublicJwk,
  JoseError,
  ML_DSA_44,
  ML_DSA_65,
  SLH_DSA_SHAKE_128F,
  SLH_DSA_SHAKE_128S,
} from "../mod.ts";
import * as jwkModule from "../jwk.ts";
import * as rootModule from "../mod.ts";
import {
  ALGORITHMS,
  randomBytes,
  referenceEncode,
  referenceThumbprint,
} from "./utils.ts";

// A Uint8Array which reports a length other than the number of its elements.
class FakeLength extends Uint8Array {
  #reported: number;
  constructor(size: number, reported: number) {
    super(size);
    this.#reported = reported;
  }
  override get length(): number {
    return this.#reported;
  }
  override get byteLength(): number {
    return this.#reported;
  }
}

/** What is not a Uint8Array of `size` octets. */
function invalidKeys(size: number): unknown[] {
  return [
    undefined,
    null,
    size,
    "A".repeat(size),
    new Array(size).fill(0),
    new ArrayBuffer(size),
    new DataView(new ArrayBuffer(size)),
    new Uint8ClampedArray(size),
    new Int8Array(size),
    new Uint16Array(size),
    new Uint16Array(size / 2),
    { length: size, byteLength: size },
    new Uint8Array(size - 1),
    new Uint8Array(size + 1),
    new Uint8Array(0),
    // Reports the size, but has one octet less, or none.
    new FakeLength(size - 1, size),
    new FakeLength(0, size),
  ];
}

describe("JWK", () => {
  describe("the modules", () => {
    it("should export from @webpqc/jose what @webpqc/jose/jwk has", () => {
      assertEquals(
        Object.keys(jwkModule).sort(),
        [
          "JoseError",
          "ML_DSA_44",
          "ML_DSA_65",
          "ML_DSA_87",
          "ML_KEM_1024",
          "ML_KEM_512",
          "ML_KEM_768",
          "SLH_DSA_SHAKE_128F",
          "SLH_DSA_SHAKE_128S",
          "SLH_DSA_SHAKE_192F",
          "SLH_DSA_SHAKE_192S",
          "SLH_DSA_SHAKE_256F",
          "SLH_DSA_SHAKE_256S",
          "calculateJwkThumbprint",
          "exportPrivateJwk",
          "exportPublicJwk",
          "importPrivateJwk",
          "importPublicJwk",
        ],
      );
      for (const name of Object.keys(jwkModule)) {
        assertEquals(
          (rootModule as Record<string, unknown>)[name],
          (jwkModule as Record<string, unknown>)[name],
        );
      }
    });

    it("should export the algorithms under test", () => {
      const exported: unknown[] = Object.values(jwkModule).filter((v) =>
        typeof v === "object"
      );
      assertEquals(exported.length, ALGORITHMS.length);
      for (const { alg } of ALGORITHMS) {
        assertEquals(exported.includes(alg), true);
      }
    });
  });

  ALGORITHMS.forEach(({ alg, name, pubSize, privSize }) =>
    describe(name, () => {
      it("should have the name and the sizes of the specification", () => {
        assertEquals(alg, { alg: name, pubSize, privSize });
      });

      describe("exportPublicJwk", () => {
        it("should give a JWK of kty, alg and pub", () => {
          const pk = randomBytes(pubSize);
          const jwk = exportPublicJwk(alg, pk);
          assertEquals(Object.keys(jwk), ["kty", "alg", "pub"]);
          assertEquals(jwk.kty, "AKP");
          assertEquals(jwk.alg, name);
          assertEquals(jwk.pub, referenceEncode(pk));
        });

        it("should throw for what is not a public key", () => {
          for (const pk of invalidKeys(pubSize)) {
            assertThrows(
              () => exportPublicJwk(alg, pk as Uint8Array),
              JoseError,
              `publicKey must be a Uint8Array of ${pubSize} octets`,
            );
          }
        });
      });

      describe("exportPrivateJwk", () => {
        it("should give a JWK of kty, alg, pub and priv", () => {
          const pk = randomBytes(pubSize);
          const sk = randomBytes(privSize);
          const jwk = exportPrivateJwk(alg, pk, sk);
          assertEquals(Object.keys(jwk), ["kty", "alg", "pub", "priv"]);
          assertEquals(jwk.kty, "AKP");
          assertEquals(jwk.alg, name);
          assertEquals(jwk.pub, referenceEncode(pk));
          assertEquals(jwk.priv, referenceEncode(sk));
        });

        it("should throw for what is not a public key", () => {
          const sk = randomBytes(privSize);
          for (const pk of invalidKeys(pubSize)) {
            assertThrows(
              () => exportPrivateJwk(alg, pk as Uint8Array, sk),
              JoseError,
              `publicKey must be a Uint8Array of ${pubSize} octets`,
            );
          }
        });

        it("should throw for what is not a private key", () => {
          const pk = randomBytes(pubSize);
          for (const sk of invalidKeys(privSize)) {
            assertThrows(
              () => exportPrivateJwk(alg, pk, sk as Uint8Array),
              JoseError,
              `privateKey must be a Uint8Array of ${privSize} octets`,
            );
          }
        });

        it("should throw for the keys in the other order", () => {
          const pk = randomBytes(pubSize);
          const sk = randomBytes(privSize);
          assertThrows(() => exportPrivateJwk(alg, sk, pk), JoseError);
        });
      });

      describe("importPublicJwk", () => {
        it("should give the public key of the JWK", () => {
          const pk = randomBytes(pubSize);
          const jwk = exportPublicJwk(alg, pk);
          assertEquals(importPublicJwk(alg, jwk), pk);
          // As it is transferred.
          assertEquals(
            importPublicJwk(alg, JSON.parse(JSON.stringify(jwk))),
            pk,
          );
        });

        it("should give a Uint8Array of its own", () => {
          const pk = randomBytes(pubSize);
          const jwk = exportPublicJwk(alg, pk);
          const pk1 = importPublicJwk(alg, jwk);
          const pk2 = importPublicJwk(alg, jwk);
          assertEquals(pk1 instanceof Uint8Array, true);
          assertEquals(pk1.byteOffset, 0);
          assertEquals(pk1.buffer.byteLength, pubSize);
          assertNotStrictEquals(pk1, pk2);
          assertNotStrictEquals(pk1.buffer, pk2.buffer);
        });

        it("should ignore the other parameters", () => {
          const pk = randomBytes(pubSize);
          const jwk = {
            ...exportPublicJwk(alg, pk),
            kid: "key-1",
            use: "enc",
            key_ops: ["wrapKey"],
            ext: false,
            x5c: [],
            unknown: { a: 1 },
            priv: undefined,
          };
          assertEquals(importPublicJwk(alg, jwk), pk);
        });

        it("should throw for a JWK with a private key", () => {
          const pk = randomBytes(pubSize);
          const jwk = exportPrivateJwk(alg, pk, randomBytes(privSize));
          assertThrows(
            () => importPublicJwk(alg, jwk),
            JoseError,
            '"priv" must not be present in a public key',
          );
          // Whatever it is.
          for (const priv of [null, "", 0, false, {}, jwk.priv + "A"]) {
            assertThrows(
              () =>
                importPublicJwk(alg, {
                  ...exportPublicJwk(alg, pk),
                  priv,
                }),
              JoseError,
              '"priv" must not be present in a public key',
            );
          }
        });
      });

      describe("importPrivateJwk", () => {
        it("should give the private key of the JWK", () => {
          const pk = randomBytes(pubSize);
          const sk = randomBytes(privSize);
          const jwk = exportPrivateJwk(alg, pk, sk);
          assertEquals(importPrivateJwk(alg, jwk), sk);
          // As it is stored.
          assertEquals(
            importPrivateJwk(alg, JSON.parse(JSON.stringify(jwk))),
            sk,
          );
        });

        it("should give a Uint8Array of its own", () => {
          const jwk = exportPrivateJwk(
            alg,
            randomBytes(pubSize),
            randomBytes(privSize),
          );
          const sk1 = importPrivateJwk(alg, jwk);
          const sk2 = importPrivateJwk(alg, jwk);
          assertEquals(sk1 instanceof Uint8Array, true);
          assertEquals(sk1.byteOffset, 0);
          assertEquals(sk1.buffer.byteLength, privSize);
          assertNotStrictEquals(sk1.buffer, sk2.buffer);
        });

        it("should not give the public key, which it cannot tell to be the one of the private key", () => {
          // The public key of another key pair: nothing but the algorithm can
          // tell, so nothing of "pub" is returned to be taken for the public
          // key of the private key.
          const sk = randomBytes(privSize);
          const jwk = exportPrivateJwk(alg, randomBytes(pubSize), sk);
          const key: unknown = importPrivateJwk(alg, jwk);
          assertEquals(Array.isArray(key), false);
          assertEquals(key instanceof Uint8Array, true);
          assertEquals(key, sk);
        });

        it("should ignore the other parameters", () => {
          const pk = randomBytes(pubSize);
          const sk = randomBytes(privSize);
          const jwk = {
            ...exportPrivateJwk(alg, pk, sk),
            kid: "key-1",
            use: "sig",
            key_ops: ["sign"],
            ext: true,
          };
          assertEquals(importPrivateJwk(alg, jwk), sk);
        });

        it("should throw for a JWK without a private key", () => {
          const jwk = exportPublicJwk(alg, randomBytes(pubSize));
          assertThrows(
            () => importPrivateJwk(alg, jwk),
            JoseError,
            `"priv" must be ${privSize} octets in base64url`,
          );
        });

        it("should throw for a private key which is not the one of the algorithm", () => {
          const jwk = exportPrivateJwk(
            alg,
            randomBytes(pubSize),
            randomBytes(privSize),
          );
          for (
            const priv of [
              null,
              0,
              true,
              {},
              [jwk.priv],
              "",
              // One octet less, one more, and many more.
              referenceEncode(randomBytes(privSize - 1)),
              referenceEncode(randomBytes(privSize + 1)),
              referenceEncode(randomBytes(privSize * 1000)),
              // Of the right length, but not base64url.
              jwk.priv.slice(0, -1) + "=",
              jwk.priv.slice(0, -1) + "+",
              jwk.priv.slice(0, -1) + "/",
              jwk.priv.slice(0, -1) + " ",
              "Ł" + jwk.priv.slice(1),
              // With padding, or a character more.
              jwk.priv + "=",
              jwk.priv + "==",
              jwk.priv + "A",
              jwk.priv + "\n",
              " " + jwk.priv,
            ]
          ) {
            assertThrows(
              () => importPrivateJwk(alg, { ...jwk, priv }),
              JoseError,
              `"priv" must be ${privSize} octets in base64url`,
            );
          }
        });
      });

      // What both of the functions check in the same way.
      for (
        const [fn, fromJwk, valid] of [
          [
            "importPublicJwk",
            importPublicJwk,
            () => exportPublicJwk(alg, randomBytes(pubSize)),
          ],
          [
            "importPrivateJwk",
            importPrivateJwk,
            () =>
              exportPrivateJwk(
                alg,
                randomBytes(pubSize),
                randomBytes(privSize),
              ),
          ],
        ] as const
      ) {
        describe(fn, () => {
          it("should throw for what is not an object", () => {
            for (
              const jwk of [
                undefined,
                null,
                0,
                1n,
                true,
                Symbol("jwk"),
                "",
                JSON.stringify(valid()),
                () => valid(),
              ]
            ) {
              assertThrows(
                () => fromJwk(alg, jwk),
                JoseError,
                "jwk must be an object",
              );
            }
          });

          it("should throw for another key type", () => {
            for (
              const jwk of [
                {},
                [],
                [valid()],
                new Map(Object.entries(valid())),
                { ...valid(), kty: undefined },
                { ...valid(), kty: null },
                { ...valid(), kty: "OKP" },
                { ...valid(), kty: "akp" },
                { ...valid(), kty: "AKP " },
                { ...valid(), kty: ["AKP"] },
                { ...valid(), kty: new String("AKP") },
              ]
            ) {
              assertThrows(
                () => fromJwk(alg, jwk),
                JoseError,
                '"kty" must be "AKP"',
              );
            }
          });

          it("should throw for another algorithm", () => {
            for (
              const other of [
                "",
                name.toLowerCase(),
                name + " ",
                name.replaceAll("-", "_"),
                // The others of the package, of which one has keys of the
                // same sizes if the algorithm is one of SLH-DSA.
                ...ALGORITHMS.map((a) => a.name).filter((n) => n !== name),
              ]
            ) {
              assertThrows(
                () => fromJwk(alg, { ...valid(), alg: other }),
                JoseError,
                `"alg" must be "${name}"`,
              );
            }
          });

          it("should throw for an algorithm which is not a string", () => {
            for (
              const other of [
                undefined,
                null,
                0,
                true,
                {},
                [name],
                new String(name),
              ]
            ) {
              assertThrows(
                () => fromJwk(alg, { ...valid(), alg: other }),
                JoseError,
                '"alg" must be a string',
              );
            }
          });

          it("should throw for a JWK without an algorithm, whatever the algorithm is given as", () => {
            // RFC 9964, Section 3: "alg" is required. An algorithm which has
            // no name, from a caller without the types, is equal to it.
            const { alg: _alg, ...jwk } = valid();
            for (const broken of [undefined, null, 0, Symbol(name)]) {
              for (const without of [jwk, { ...jwk, alg: broken }]) {
                assertThrows(
                  // deno-lint-ignore no-explicit-any
                  () => fromJwk({ ...alg, alg: broken as any }, without),
                  JoseError,
                  '"alg" must be a string',
                );
              }
            }
          });

          it("should throw for a public key which is not the one of the algorithm", () => {
            const jwk = valid();
            for (
              const pub of [
                undefined,
                null,
                0,
                true,
                {},
                [jwk.pub],
                new String(jwk.pub),
                "",
                // One octet less, one more, and many more.
                referenceEncode(randomBytes(pubSize - 1)),
                referenceEncode(randomBytes(pubSize + 1)),
                referenceEncode(randomBytes(pubSize * 1000)),
                // Of the right length, but not base64url.
                jwk.pub.slice(0, -1) + "=",
                jwk.pub.slice(0, -1) + "+",
                jwk.pub.slice(0, -1) + "/",
                jwk.pub.slice(0, -1) + " ",
                "Ł" + jwk.pub.slice(1),
                jwk.pub.slice(0, 10) + "\n" + jwk.pub.slice(11),
                // With padding, or a character more.
                jwk.pub + "=",
                jwk.pub + "==",
                jwk.pub + "A",
                jwk.pub + "\n",
                " " + jwk.pub,
              ]
            ) {
              assertThrows(
                () => fromJwk(alg, { ...jwk, pub }),
                JoseError,
                `"pub" must be ${pubSize} octets in base64url`,
              );
            }
          });

          it("should read each parameter once", () => {
            const jwk = valid();
            const reads: Record<string, number> = {};
            const proxy = new Proxy(jwk, {
              get(target, key) {
                reads[String(key)] = (reads[String(key)] ?? 0) + 1;
                return Reflect.get(target, key);
              },
            });
            fromJwk(alg, proxy);
            for (const key of Object.keys(reads)) {
              assertEquals(reads[key], 1, key);
            }
            assertEquals(Object.keys(reads).sort(), [
              "alg",
              "kty",
              "priv",
              "pub",
            ]);
          });
        });
      }

      describe("calculateJwkThumbprint", () => {
        it("should give the hash of alg, kty and pub with SHA-256", async () => {
          const pk = randomBytes(pubSize);
          const thumbprint = await calculateJwkThumbprint(alg, pk);
          assertEquals(thumbprint, await referenceThumbprint(name, pk));
          assertEquals(thumbprint.length, 43);
        });

        it("should reject for what is not a public key", async () => {
          for (const pk of invalidKeys(pubSize)) {
            let error: unknown;
            try {
              await calculateJwkThumbprint(alg, pk as Uint8Array);
            } catch (e: unknown) {
              error = e;
            }
            assertEquals(error instanceof JoseError, true);
            assertEquals(
              (error as JoseError).message,
              `publicKey must be a Uint8Array of ${pubSize} octets`,
            );
          }
        });
      });
    })
  );

  describe("a key which is not a plain Uint8Array", () => {
    const { alg, pubSize, privSize } = ALGORITHMS[0];
    const pk = randomBytes(pubSize);
    const sk = randomBytes(privSize);
    const expected = { ...exportPrivateJwk(alg, pk, sk) };

    it("should be encoded if it is a view of a part of a buffer", () => {
      const buffer = new Uint8Array(pubSize + privSize + 20);
      buffer.set(pk, 7);
      buffer.set(sk, 7 + pubSize + 5);
      assertEquals(
        exportPrivateJwk(
          alg,
          buffer.subarray(7, 7 + pubSize),
          buffer.subarray(7 + pubSize + 5, 7 + pubSize + 5 + privSize),
        ),
        expected,
      );
    });

    it("should be encoded if it is a Buffer of Node.js", () => {
      assertEquals(
        exportPrivateJwk(
          alg,
          Buffer.from(pk) as unknown as Uint8Array,
          Buffer.from(sk) as unknown as Uint8Array,
        ),
        expected,
      );
    });

    it("should be encoded if it is from another realm", () => {
      const context = vm.createContext({});
      const foreign = (bytes: Uint8Array): Uint8Array => {
        const copy = vm.runInContext(
          `new Uint8Array(${bytes.length})`,
          context,
        ) as Uint8Array;
        copy.set(bytes);
        assertEquals(copy instanceof Uint8Array, false);
        return copy;
      };
      assertEquals(
        exportPrivateJwk(alg, foreign(pk), foreign(sk)),
        expected,
      );
    });

    it("should be encoded if it reports another length than it has", () => {
      const lying = (bytes: Uint8Array): Uint8Array => {
        const copy = new FakeLength(bytes.length, 1);
        copy.set(bytes);
        return copy;
      };
      assertEquals(exportPrivateJwk(alg, lying(pk), lying(sk)), expected);
    });

    it("should not be changed", () => {
      const pkCopy = pk.slice();
      const skCopy = sk.slice();
      exportPrivateJwk(alg, pk, sk);
      exportPublicJwk(alg, pk);
      assertEquals(pk, pkCopy);
      assertEquals(sk, skCopy);
    });
  });

  describe("a JWK from another realm", () => {
    it("should be decoded", () => {
      const { alg, pubSize, privSize } = ALGORITHMS[0];
      const pk = randomBytes(pubSize);
      const sk = randomBytes(privSize);
      const context = vm.createContext({});
      const foreign = vm.runInContext(
        `JSON.parse(${
          JSON.stringify(JSON.stringify(exportPrivateJwk(alg, pk, sk)))
        })`,
        context,
      );
      assertEquals(foreign instanceof Object, false);
      assertEquals(importPrivateJwk(alg, foreign), sk);
    });
  });

  describe("SLH-DSA-SHAKE-128s and SLH-DSA-SHAKE-128f", () => {
    it("should not take the keys of each other, which have the same sizes", () => {
      const pk = randomBytes(32);
      const sk = randomBytes(64);
      const jwk = exportPrivateJwk(SLH_DSA_SHAKE_128S, pk, sk);
      assertEquals(importPrivateJwk(SLH_DSA_SHAKE_128S, jwk), sk);
      assertThrows(
        () => importPrivateJwk(SLH_DSA_SHAKE_128F, jwk),
        JoseError,
        '"alg" must be "SLH-DSA-SHAKE-128f"',
      );
    });
  });

  describe("an algorithm which the package does not have", () => {
    const SLH_DSA_SHA2_128S: AkpAlgorithm<"SLH-DSA-SHA2-128s"> = {
      alg: "SLH-DSA-SHA2-128s",
      pubSize: 32,
      privSize: 64,
    };

    it("should work as the ones of the package", async () => {
      const pk = randomBytes(32);
      const sk = randomBytes(64);
      const jwk = exportPrivateJwk(SLH_DSA_SHA2_128S, pk, sk);
      assertEquals(jwk, {
        kty: "AKP",
        alg: "SLH-DSA-SHA2-128s",
        pub: referenceEncode(pk),
        priv: referenceEncode(sk),
      });
      assertEquals(importPrivateJwk(SLH_DSA_SHA2_128S, jwk), sk);
      assertEquals(
        importPublicJwk(
          SLH_DSA_SHA2_128S,
          exportPublicJwk(SLH_DSA_SHA2_128S, pk),
        ),
        pk,
      );
      assertEquals(
        await calculateJwkThumbprint(SLH_DSA_SHA2_128S, pk),
        await referenceThumbprint("SLH-DSA-SHA2-128s", pk),
      );
    });

    it("should work with keys of no octets", () => {
      const EMPTY: AkpAlgorithm = { alg: "EMPTY", pubSize: 0, privSize: 0 };
      const empty = new Uint8Array(0);
      const jwk = exportPrivateJwk(EMPTY, empty, empty);
      assertEquals(jwk, { kty: "AKP", alg: "EMPTY", pub: "", priv: "" });
      assertEquals(importPrivateJwk(EMPTY, jwk), empty);
    });

    it("should work with another name of the algorithm of the same keys", () => {
      const pk = randomBytes(ML_DSA_65.pubSize);
      const renamed = { ...ML_DSA_65, alg: "X-ML-DSA-65" };
      const jwk = exportPublicJwk(renamed, pk);
      assertEquals(jwk.alg, "X-ML-DSA-65");
      assertEquals(importPublicJwk(renamed, jwk), pk);
      assertThrows(() => importPublicJwk(ML_DSA_65, jwk), JoseError);
    });
  });

  describe("calculateJwkThumbprint", () => {
    const pk = randomBytes(ML_DSA_65.pubSize);

    it("should give the same for the same public key", async () => {
      assertEquals(
        await calculateJwkThumbprint(ML_DSA_65, pk),
        await calculateJwkThumbprint(ML_DSA_65, pk.slice()),
      );
    });

    it("should give another for another public key", async () => {
      const other = pk.slice();
      other[other.length - 1] ^= 1;
      assertEquals(
        await calculateJwkThumbprint(ML_DSA_65, pk) ===
          await calculateJwkThumbprint(ML_DSA_65, other),
        false,
      );
    });

    it("should give another for another algorithm", async () => {
      const key = randomBytes(32);
      assertEquals(
        await calculateJwkThumbprint(SLH_DSA_SHAKE_128S, key) ===
          await calculateJwkThumbprint(SLH_DSA_SHAKE_128F, key),
        false,
      );
    });

    it("should use the hash function of the option", async () => {
      for (
        const [hash, length] of [
          [undefined, 43],
          ["SHA-256", 43],
          ["SHA-384", 64],
          ["SHA-512", 86],
        ] as const
      ) {
        const thumbprint = await calculateJwkThumbprint(ML_DSA_65, pk, {
          hash,
        });
        assertEquals(thumbprint.length, length);
        assertEquals(
          thumbprint,
          await referenceThumbprint("ML-DSA-65", pk, hash),
        );
      }
      assertEquals(
        await calculateJwkThumbprint(ML_DSA_65, pk, {}),
        await calculateJwkThumbprint(ML_DSA_65, pk),
      );
    });

    it("should reject for another hash function", async () => {
      // What a caller without the types can give: the Web Cryptography API
      // would take most of them.
      for (
        const hash of [
          "SHA-1",
          "SHA-224",
          "SHA3-256",
          "sha-256",
          "SHA256",
          "SHA-256 ",
          "",
          256,
          { name: "SHA-256" },
          ["SHA-256"],
          new String("SHA-256"),
        ]
      ) {
        await assertRejects(
          // deno-lint-ignore no-explicit-any
          () => calculateJwkThumbprint(ML_DSA_65, pk, { hash: hash as any }),
          JoseError,
          'hash must be "SHA-256", "SHA-384" or "SHA-512"',
        );
      }
    });

    it("should reject for the name of an algorithm which JSON escapes", async () => {
      // RFC 7638, Section 3.3: the values are hashed without being escaped,
      // so the thumbprint of such a JWK is not defined.
      const key = new Uint8Array([0xff]);
      for (
        const name of [
          'a"b',
          "a\\b",
          "a\nb",
          "a\tb",
          "\u0000",
          "a\u001fb",
          // A surrogate which is not one of a pair, which has no UTF-8.
          "a\ud800",
          "\udc00b",
          // Not a string.
          undefined,
          null,
          1,
          {},
          ["ML-DSA-65"],
          // A String object, which JSON takes for a string.
          new String("BOXED"),
          // What cannot be in JSON, or in a string.
          1n,
          Symbol("ALG"),
        ]
      ) {
        await assertRejects(
          () =>
            calculateJwkThumbprint(
              // deno-lint-ignore no-explicit-any
              { alg: name as any, pubSize: 1, privSize: 1 },
              key,
            ),
          JoseError,
          '"alg" must be a string which JSON does not escape',
        );
      }
    });

    it("should hash the name of an algorithm which JSON does not escape as it is", async () => {
      const key = new Uint8Array([0xff]);
      for (
        const name of [
          "",
          "a b",
          "a/b",
          "a'b",
          "\u007f",
          "\u2028",
          "アルゴリズム",
          // A pair of surrogates.
          "\ud83d\udd11",
        ]
      ) {
        const digest = await crypto.subtle.digest(
          "SHA-256",
          new TextEncoder().encode(`{"alg":"${name}","kty":"AKP","pub":"_w"}`),
        );
        assertEquals(
          await calculateJwkThumbprint(
            { alg: name, pubSize: 1, privSize: 1 },
            key,
          ),
          referenceEncode(new Uint8Array(digest)),
          JSON.stringify(name),
        );
      }
    });
  });

  describe("JoseError", () => {
    it("should be an Error with its name", () => {
      const e = new JoseError("failed");
      assertEquals(e instanceof Error, true);
      assertEquals(e.name, "JoseError");
      assertEquals(e.message, "failed");
      assertEquals(String(e), "JoseError: failed");
    });

    it("should not have the value which was rejected in its message", () => {
      const sk = randomBytes(32);
      const jwk = exportPrivateJwk(ML_DSA_44, randomBytes(1312), sk);
      let message = "";
      try {
        importPublicJwk(ML_DSA_44, jwk);
      } catch (e: unknown) {
        message = (e as Error).message;
      }
      assertEquals(message.includes(jwk.priv), false);
      try {
        importPrivateJwk(ML_DSA_44, { ...jwk, priv: jwk.priv + "A" });
      } catch (e: unknown) {
        message = (e as Error).message;
      }
      assertEquals(message.includes(jwk.priv), false);
    });
  });

  describe("the types", () => {
    it("should keep the name of the algorithm", () => {
      const pk = randomBytes(ML_DSA_65.pubSize);
      const publicJwk: AkpPublicJwk<"ML-DSA-65"> = exportPublicJwk(
        ML_DSA_65,
        pk,
      );
      const privateJwk: AkpPrivateJwk<"ML-DSA-65"> = exportPrivateJwk(
        ML_DSA_65,
        pk,
        randomBytes(32),
      );
      // @ts-expect-error It is not a JWK of ML-DSA-44.
      const other: AkpPublicJwk<"ML-DSA-44"> = publicJwk;
      assertEquals(other.alg as string, "ML-DSA-65");
      assertEquals(privateJwk.alg, "ML-DSA-65");
    });

    it("should not take a key pair for a public key", () => {
      const pk = randomBytes(ML_DSA_65.pubSize);
      const privateJwk = exportPrivateJwk(ML_DSA_65, pk, randomBytes(32));
      // @ts-expect-error A JWK with "priv" is not a public key.
      const publicJwk: AkpPublicJwk = privateJwk;
      assertThrows(
        () => importPublicJwk(ML_DSA_65, publicJwk),
        JoseError,
      );
    });

    it("should take the parameters which do not depend on the key type", () => {
      const pk = randomBytes(ML_DSA_65.pubSize);
      const jwk: AkpPublicJwk = {
        ...exportPublicJwk(ML_DSA_65, pk),
        kid: "key-1",
        use: "sig",
        key_ops: ["verify"],
        ext: true,
      };
      assertEquals(importPublicJwk(ML_DSA_65, jwk), pk);
    });
  });
});
