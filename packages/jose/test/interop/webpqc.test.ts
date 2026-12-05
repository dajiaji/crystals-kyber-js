// The keys of the other packages of the repository as JWKs, and their
// signatures as JWSs. It is not one of the tests which dnt runs on Node.js
// (test/*.test.ts), as they must not import anything out of the package.

import { assertEquals, assertRejects } from "@std/assert";
import { describe, it } from "@std/testing/bdd";

import {
  createMlDsa44Signer,
  createMlDsa44Verifier,
  createMlDsa65Signer,
  createMlDsa65Verifier,
  createMlDsa87Signer,
  createMlDsa87Verifier,
  deriveMlDsa44KeyPair,
  deriveMlDsa65KeyPair,
  deriveMlDsa87KeyPair,
  generateMlDsa44KeyPair,
  generateMlDsa65KeyPair,
  generateMlDsa87KeyPair,
  MlDsaError,
} from "@webpqc/mldsa";
import {
  createMlKem1024Decapsulator,
  createMlKem1024Encapsulator,
  createMlKem512Decapsulator,
  createMlKem512Encapsulator,
  createMlKem768Decapsulator,
  createMlKem768Encapsulator,
  deriveMlKem768KeyPair,
  generateMlKem1024KeyPair,
  generateMlKem512KeyPair,
  generateMlKem768KeyPair,
} from "@webpqc/mlkem";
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
  generateSlhDsaShake128fKeyPair,
  generateSlhDsaShake128sKeyPair,
  generateSlhDsaShake192fKeyPair,
  generateSlhDsaShake192sKeyPair,
  generateSlhDsaShake256fKeyPair,
  generateSlhDsaShake256sKeyPair,
} from "@webpqc/slhdsa";

import {
  type AkpAlgorithm,
  calculateJwkThumbprint,
  decodeJwsHeader,
  exportPrivateJwk,
  exportPublicJwk,
  importPrivateJwk,
  importPublicJwk,
  JoseError,
  ML_DSA_44,
  ML_DSA_65,
  ML_DSA_87,
  ML_KEM_1024,
  ML_KEM_512,
  ML_KEM_768,
  signJws,
  SLH_DSA_SHAKE_128F,
  SLH_DSA_SHAKE_128S,
  SLH_DSA_SHAKE_192F,
  SLH_DSA_SHAKE_192S,
  SLH_DSA_SHAKE_256F,
  SLH_DSA_SHAKE_256S,
  verifyJws,
} from "../../mod.ts";
import {
  ALGORITHMS,
  hexToBytes,
  referenceEncode,
  SIGNATURE_ALGORITHMS,
} from "../utils.ts";
import { RFC9964_EXAMPLES, RFC9964_PAYLOAD } from "../vectors/rfc9964.ts";

type KeyPair = [Uint8Array, Uint8Array];

const msg = new TextEncoder().encode("hello world");

/** A JWK as another party gets it. */
const transfer = (jwk: unknown): unknown => JSON.parse(JSON.stringify(jwk));

/** The function of each algorithm which generates a key pair. */
const GENERATORS: [AkpAlgorithm, () => Promise<KeyPair>][] = [
  [ML_DSA_44, generateMlDsa44KeyPair],
  [ML_DSA_65, generateMlDsa65KeyPair],
  [ML_DSA_87, generateMlDsa87KeyPair],
  [ML_KEM_512, generateMlKem512KeyPair],
  [ML_KEM_768, generateMlKem768KeyPair],
  [ML_KEM_1024, generateMlKem1024KeyPair],
  [SLH_DSA_SHAKE_128S, generateSlhDsaShake128sKeyPair],
  [SLH_DSA_SHAKE_128F, generateSlhDsaShake128fKeyPair],
  [SLH_DSA_SHAKE_192S, generateSlhDsaShake192sKeyPair],
  [SLH_DSA_SHAKE_192F, generateSlhDsaShake192fKeyPair],
  [SLH_DSA_SHAKE_256S, generateSlhDsaShake256sKeyPair],
  [SLH_DSA_SHAKE_256F, generateSlhDsaShake256fKeyPair],
];

describe("The keys of the packages of webpqc", () => {
  it("should have a generator for each of the algorithms", () => {
    assertEquals(
      GENERATORS.map(([alg]) => alg),
      ALGORITHMS.map(({ alg }) => alg),
    );
  });

  GENERATORS.forEach(([alg, generateKeyPair]) =>
    describe(alg.alg, () => {
      it("should have the sizes of the algorithm, and be kept by a JWK", async () => {
        const [pk, sk] = await generateKeyPair();
        assertEquals(pk.length, alg.pubSize);
        assertEquals(sk.length, alg.privSize);

        const publicJwk = transfer(exportPublicJwk(alg, pk));
        assertEquals(importPublicJwk(alg, publicJwk), pk);

        const privateJwk = transfer(exportPrivateJwk(alg, pk, sk));
        assertEquals(importPrivateJwk(alg, privateJwk), sk);
      });
    })
  );

  describe("ML-DSA", () => {
    for (
      const [alg, generateKeyPair, createSigner, createVerifier] of [
        [
          ML_DSA_44,
          generateMlDsa44KeyPair,
          createMlDsa44Signer,
          createMlDsa44Verifier,
        ],
        [
          ML_DSA_65,
          generateMlDsa65KeyPair,
          createMlDsa65Signer,
          createMlDsa65Verifier,
        ],
        [
          ML_DSA_87,
          generateMlDsa87KeyPair,
          createMlDsa87Signer,
          createMlDsa87Verifier,
        ],
      ] as const
    ) {
      it(`should sign and verify with the keys of JWKs (${alg.alg})`, async () => {
        const [pk, sk] = await generateKeyPair();
        const privateJwk = transfer(exportPrivateJwk(alg, pk, sk));
        const publicJwk = transfer({
          ...exportPublicJwk(alg, pk),
          kid: await calculateJwkThumbprint(alg, pk),
        });

        const seed = importPrivateJwk(alg, privateJwk);
        const signer = await createSigner(seed);
        const sig = await signer.sign(msg);
        signer.destroy();

        const verifier = await createVerifier(
          importPublicJwk(alg, publicJwk),
        );
        assertEquals(await verifier.verify(sig, msg), true);
      });
    }

    it("should give the private key which the public key is derived from", async () => {
      // The public key of a private key is the one which the algorithm
      // derives from it, whatever "pub" of the JWK is.
      const [pk, sk] = await generateMlDsa65KeyPair();
      const [other] = await generateMlDsa65KeyPair();
      for (const pub of [pk, other]) {
        const jwk = transfer(exportPrivateJwk(ML_DSA_65, pub, sk));
        const seed = importPrivateJwk(ML_DSA_65, jwk);
        assertEquals((await deriveMlDsa65KeyPair(seed))[0], pk);
      }
    });

    it("should derive the public keys of RFC 9964 from the seed", async () => {
      const derive = [
        deriveMlDsa44KeyPair,
        deriveMlDsa65KeyPair,
        deriveMlDsa87KeyPair,
      ];
      const algs = [ML_DSA_44, ML_DSA_65, ML_DSA_87];
      for (let i = 0; i < RFC9964_EXAMPLES.length; i++) {
        const example = RFC9964_EXAMPLES[i];
        const [pk, sk] = await derive[i](hexToBytes(example.priv));
        assertEquals({ ...exportPrivateJwk(algs[i], pk, sk) }, {
          kty: example.jwk.kty,
          alg: example.jwk.alg,
          pub: example.jwk.pub,
          priv: example.jwk.priv,
        });
        assertEquals(
          await calculateJwkThumbprint(algs[i], pk),
          example.jwk.kid,
        );
      }
    });
  });

  describe("ML-KEM", () => {
    for (
      const [alg, generateKeyPair, createEncapsulator, createDecapsulator] of [
        [
          ML_KEM_512,
          generateMlKem512KeyPair,
          createMlKem512Encapsulator,
          createMlKem512Decapsulator,
        ],
        [
          ML_KEM_768,
          generateMlKem768KeyPair,
          createMlKem768Encapsulator,
          createMlKem768Decapsulator,
        ],
        [
          ML_KEM_1024,
          generateMlKem1024KeyPair,
          createMlKem1024Encapsulator,
          createMlKem1024Decapsulator,
        ],
      ] as const
    ) {
      it(`should encapsulate and decapsulate with the keys of JWKs (${alg.alg})`, async () => {
        const [pk, sk] = await generateKeyPair();
        const privateJwk = transfer(exportPrivateJwk(alg, pk, sk));
        const publicJwk = transfer(exportPublicJwk(alg, pk));

        const encapsulator = await createEncapsulator(
          importPublicJwk(alg, publicJwk),
        );
        const [ct, ss] = await encapsulator.encap();

        const seed = importPrivateJwk(alg, privateJwk);
        const decapsulator = await createDecapsulator(seed);
        assertEquals(await decapsulator.decap(ct), ss);
        decapsulator.destroy();
      });
    }
  });

  describe("ML-KEM-768", () => {
    it("should give the private key which the public key is derived from", async () => {
      const [pk, sk] = await generateMlKem768KeyPair();
      const [other] = await generateMlKem768KeyPair();
      for (const pub of [pk, other]) {
        const jwk = transfer(exportPrivateJwk(ML_KEM_768, pub, sk));
        const seed = importPrivateJwk(ML_KEM_768, jwk);
        assertEquals((await deriveMlKem768KeyPair(seed))[0], pk);
      }
    });
  });

  describe("SLH-DSA", () => {
    it("should sign and verify with the keys of JWKs (SLH-DSA-SHAKE-128f)", async () => {
      const alg = SLH_DSA_SHAKE_128F;
      const [pk, sk] = await generateSlhDsaShake128fKeyPair();
      const privateJwk = transfer(exportPrivateJwk(alg, pk, sk));
      const publicJwk = transfer(exportPublicJwk(alg, pk));

      const privateKey = importPrivateJwk(alg, privateJwk);
      const signer = await createSlhDsaShake128fSigner(privateKey);
      const sig = await signer.sign(msg);
      signer.destroy();

      const verifier = await createSlhDsaShake128fVerifier(
        importPublicJwk(alg, publicJwk),
      );
      assertEquals(await verifier.verify(sig, msg), true);
    });
  });

  describe("JWS", () => {
    const ML_DSA = [
      [
        ML_DSA_44,
        generateMlDsa44KeyPair,
        createMlDsa44Signer,
        createMlDsa44Verifier,
      ],
      [
        ML_DSA_65,
        generateMlDsa65KeyPair,
        createMlDsa65Signer,
        createMlDsa65Verifier,
      ],
      [
        ML_DSA_87,
        generateMlDsa87KeyPair,
        createMlDsa87Signer,
        createMlDsa87Verifier,
      ],
    ] as const;

    const SLH_DSA = [
      [
        SLH_DSA_SHAKE_128S,
        generateSlhDsaShake128sKeyPair,
        createSlhDsaShake128sSigner,
        createSlhDsaShake128sVerifier,
      ],
      [
        SLH_DSA_SHAKE_128F,
        generateSlhDsaShake128fKeyPair,
        createSlhDsaShake128fSigner,
        createSlhDsaShake128fVerifier,
      ],
      [
        SLH_DSA_SHAKE_192S,
        generateSlhDsaShake192sKeyPair,
        createSlhDsaShake192sSigner,
        createSlhDsaShake192sVerifier,
      ],
      [
        SLH_DSA_SHAKE_192F,
        generateSlhDsaShake192fKeyPair,
        createSlhDsaShake192fSigner,
        createSlhDsaShake192fVerifier,
      ],
      [
        SLH_DSA_SHAKE_256S,
        generateSlhDsaShake256sKeyPair,
        createSlhDsaShake256sSigner,
        createSlhDsaShake256sVerifier,
      ],
      [
        SLH_DSA_SHAKE_256F,
        generateSlhDsaShake256fKeyPair,
        createSlhDsaShake256fSigner,
        createSlhDsaShake256fVerifier,
      ],
    ] as const;

    /** The size of a signature of an algorithm, in octets. */
    const sigSizeOf = (name: string): number =>
      SIGNATURE_ALGORITHMS.find((a) => a.name === name)!.sigSize;

    it("should have signers and verifiers of the algorithms of the JWKs", async () => {
      // "alg" of a JWS is the one of the signer, and "alg" of a JWK the one
      // of the algorithm of this package: they are the same, so the key of a
      // JWK signs and verifies the JWSs of its algorithm. The keys are not
      // generated here, which takes time: any octets of the sizes will do.
      assertEquals(
        [...ML_DSA, ...SLH_DSA].map(([alg]) => alg.alg),
        SIGNATURE_ALGORITHMS.map(({ name }) => name),
      );
      for (const [alg, , createSigner, createVerifier] of ML_DSA) {
        const signer = await createSigner(new Uint8Array(alg.privSize));
        assertEquals(signer.alg, alg.alg);
        signer.destroy();
        const verifier = await createVerifier(new Uint8Array(alg.pubSize));
        assertEquals(verifier.alg, alg.alg);
      }
      for (const [alg, , createSigner, createVerifier] of SLH_DSA) {
        const signer = await createSigner(new Uint8Array(alg.privSize));
        assertEquals(signer.alg, alg.alg);
        signer.destroy();
        const verifier = await createVerifier(new Uint8Array(alg.pubSize));
        assertEquals(verifier.alg, alg.alg);
      }
    });

    for (const [alg, generateKeyPair, createSigner, createVerifier] of ML_DSA) {
      it(`should sign and verify with the keys of JWKs (${alg.alg})`, async () => {
        const [pk, sk] = await generateKeyPair();
        const kid = await calculateJwkThumbprint(alg, pk);
        const privateJwk = transfer(exportPrivateJwk(alg, pk, sk));
        const publicJwk = transfer({ ...exportPublicJwk(alg, pk), kid });

        // The signer is given as it is: it has the name of its algorithm.
        const signer = await createSigner(
          importPrivateJwk(alg, privateJwk),
        );
        const jws = await signJws(signer, msg, { header: { kid } });
        signer.destroy();

        // The header names the key, before the JWS is verified.
        assertEquals(decodeJwsHeader(jws), { alg: alg.alg, kid });

        // And so is the verifier.
        const verifier = await createVerifier(
          importPublicJwk(alg, publicJwk),
        );
        const verified = await verifyJws(verifier, jws);
        assertEquals(verified.header, { alg: alg.alg, kid });
        assertEquals(verified.payload, msg);

        // The signature has the size of the algorithm.
        assertEquals(
          jws.split(".")[2].length,
          Math.ceil(sigSizeOf(alg.alg) * 4 / 3),
        );
      });

      it(`should reject a JWS which is changed, or of another key (${alg.alg})`, async () => {
        const [pk, sk] = await generateKeyPair();
        const signer = await createSigner(sk);
        const jws = await signJws(signer, msg);
        signer.destroy();
        const verifier = await createVerifier(pk);
        const [header, payload, sig] = jws.split(".");

        for (
          const changed of [
            // "hello" for "hello world"
            `${header}.aGVsbG8.${sig}`,
            // another header, which is signed as well
            `${
              referenceEncode(
                new TextEncoder().encode(
                  JSON.stringify({ alg: alg.alg, kid: "k" }),
                ),
              )
            }.${payload}.${sig}`,
            // another signature
            `${header}.${payload}.${sig.slice(0, 100)}${
              sig[100] === "A" ? "B" : "A"
            }${sig.slice(101)}`,
            // a signature of another size, three octets less or more, or
            // none, which is the verifier's to reject
            `${header}.${payload}.${sig.slice(4)}`,
            `${header}.${payload}.AAAA${sig}`,
            `${header}.${payload}.`,
          ]
        ) {
          await assertRejects(
            () => verifyJws(verifier, changed),
            JoseError,
            "the signature is not valid",
          );
        }

        const [other] = await generateKeyPair();
        await assertRejects(
          async () => verifyJws(await createVerifier(other), jws),
          JoseError,
          "the signature is not valid",
        );
      });
    }

    it("should verify the JWSs of RFC 9964", async () => {
      for (let i = 0; i < RFC9964_EXAMPLES.length; i++) {
        const [alg, , , createVerifier] = ML_DSA[i];
        const example = RFC9964_EXAMPLES[i];
        const { priv: _priv, ...publicJwk } = example.jwk;
        const verifier = await createVerifier(
          importPublicJwk(alg, publicJwk),
        );
        const verified = await verifyJws(verifier, example.jws);
        assertEquals(alg.alg, example.jwk.alg);
        assertEquals(verified.header, { alg: alg.alg, kid: example.jwk.kid });
        assertEquals(
          new TextDecoder().decode(verified.payload),
          RFC9964_PAYLOAD,
        );
      }
    });

    it("should sign the JWSs of RFC 9964", async () => {
      // They are signed with the deterministic variant of ML-DSA, whose
      // randomness is 32 zero octets, so they are what this package gives
      // for the key, the header and the payload, octet for octet.
      for (let i = 0; i < RFC9964_EXAMPLES.length; i++) {
        const [alg, , createSigner] = ML_DSA[i];
        const example = RFC9964_EXAMPLES[i];
        const signer = await createSigner(
          importPrivateJwk(alg, example.jwk),
        );
        const jws = await signJws(
          {
            alg: signer.alg,
            sign: (m) => signer.sign(m, { seed: new Uint8Array(32) }),
          },
          new TextEncoder().encode(RFC9964_PAYLOAD),
          { header: { kid: example.jwk.kid } },
        );
        signer.destroy();
        assertEquals(jws, example.jws);
      }
    });

    it("should not verify a JWS with a verifier of another parameter set", async () => {
      const [, sk] = await generateMlDsa44KeyPair();
      const signer = await createMlDsa44Signer(sk);
      const [pk65] = await generateMlDsa65KeyPair();
      const verifier65 = await createMlDsa65Verifier(pk65);

      // A JWS of ML-DSA-44 is not one of ML-DSA-65: the verifier is not
      // asked.
      const jws = await signJws(signer, msg);
      assertEquals(decodeJwsHeader(jws), { alg: "ML-DSA-44" });
      await assertRejects(
        () => verifyJws(verifier65, jws),
        JoseError,
        '"alg" must be "ML-DSA-65"',
      );

      // And a signature of ML-DSA-44 under the name of ML-DSA-65 is not one
      // which the verifier takes.
      const mislabeled = await signJws(
        { alg: "ML-DSA-65", sign: (m) => signer.sign(m) },
        msg,
      );
      signer.destroy();
      assertEquals(decodeJwsHeader(mislabeled), { alg: "ML-DSA-65" });
      await assertRejects(
        () => verifyJws(verifier65, mislabeled),
        JoseError,
        "the signature is not valid",
      );
    });

    it("should throw what the signer throws", async () => {
      const [, sk] = await generateMlDsa65KeyPair();
      const signer = await createMlDsa65Signer(sk);
      signer.destroy();
      await assertRejects(() => signJws(signer, msg), MlDsaError);
    });

    // The parameter sets of SLH-DSA for small signatures (s) take seconds to
    // sign, so one of them is enough: the code is the same for all of them.
    const SIGNED_SLH_DSA = SLH_DSA.filter(([alg]) =>
      !/-(192|256)s$/.test(alg.alg)
    );

    for (
      const [alg, generateKeyPair, createSigner, createVerifier]
        of SIGNED_SLH_DSA
    ) {
      it(`should sign and verify with the keys of JWKs (${alg.alg})`, async () => {
        const [pk, sk] = await generateKeyPair();
        const privateJwk = transfer(exportPrivateJwk(alg, pk, sk));
        const publicJwk = transfer(exportPublicJwk(alg, pk));

        const signer = await createSigner(
          importPrivateJwk(alg, privateJwk),
        );
        const jws = await signJws(signer, msg, { header: { typ: "t" } });
        signer.destroy();
        assertEquals(
          jws.split(".")[2].length,
          Math.ceil(sigSizeOf(alg.alg) * 4 / 3),
        );

        const verifier = await createVerifier(
          importPublicJwk(alg, publicJwk),
        );
        const verified = await verifyJws(verifier, jws);
        assertEquals(verified.header, { alg: alg.alg, typ: "t" });
        assertEquals(verified.payload, msg);

        const [header, , sig] = jws.split(".");
        await assertRejects(
          () => verifyJws(verifier, `${header}.aGVsbG8.${sig}`),
          JoseError,
          "the signature is not valid",
        );
      });
    }

    it("should not verify a JWS of SLH-DSA with a verifier of another parameter set", async () => {
      const [, sk] = await generateSlhDsaShake128fKeyPair();
      const signer = await createSlhDsaShake128fSigner(sk);
      const jws = await signJws(signer, msg);
      signer.destroy();
      // The keys of the two are of the same sizes.
      const [pk] = await generateSlhDsaShake128sKeyPair();
      await assertRejects(
        async () => verifyJws(await createSlhDsaShake128sVerifier(pk), jws),
        JoseError,
        '"alg" must be "SLH-DSA-SHAKE-128s"',
      );
    });
  });
});
