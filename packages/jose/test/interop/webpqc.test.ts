// The keys of the other packages of the repository as JWKs. It is not one of
// the tests which dnt runs on Node.js (test/*.test.ts), as they must not
// import anything out of the package.

import { assertEquals } from "@std/assert";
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
  generateSlhDsaShake128fKeyPair,
  generateSlhDsaShake128sKeyPair,
  generateSlhDsaShake192fKeyPair,
  generateSlhDsaShake192sKeyPair,
  generateSlhDsaShake256fKeyPair,
  generateSlhDsaShake256sKeyPair,
} from "@webpqc/slhdsa";

import {
  type AkpAlgorithm,
  jwkThumbprint,
  keyPairToJwk,
  ML_DSA_44,
  ML_DSA_65,
  ML_DSA_87,
  ML_KEM_1024,
  ML_KEM_512,
  ML_KEM_768,
  privateKeyFromJwk,
  publicKeyFromJwk,
  publicKeyToJwk,
  SLH_DSA_SHAKE_128F,
  SLH_DSA_SHAKE_128S,
  SLH_DSA_SHAKE_192F,
  SLH_DSA_SHAKE_192S,
  SLH_DSA_SHAKE_256F,
  SLH_DSA_SHAKE_256S,
} from "../../mod.ts";
import { ALGORITHMS, hexToBytes } from "../utils.ts";
import { RFC9964_EXAMPLES } from "../vectors/rfc9964.ts";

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

        const publicJwk = transfer(publicKeyToJwk(alg, pk));
        assertEquals(publicKeyFromJwk(alg, publicJwk), pk);

        const privateJwk = transfer(keyPairToJwk(alg, pk, sk));
        assertEquals(privateKeyFromJwk(alg, privateJwk), sk);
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
        const privateJwk = transfer(keyPairToJwk(alg, pk, sk));
        const publicJwk = transfer({
          ...publicKeyToJwk(alg, pk),
          kid: await jwkThumbprint(alg, pk),
        });

        const seed = privateKeyFromJwk(alg, privateJwk);
        const signer = await createSigner(seed);
        const sig = await signer.sign(msg);
        signer.destroy();

        const verifier = await createVerifier(publicKeyFromJwk(alg, publicJwk));
        assertEquals(await verifier.verify(sig, msg), true);
      });
    }

    it("should give the private key which the public key is derived from", async () => {
      // The public key of a private key is the one which the algorithm
      // derives from it, whatever "pub" of the JWK is.
      const [pk, sk] = await generateMlDsa65KeyPair();
      const [other] = await generateMlDsa65KeyPair();
      for (const pub of [pk, other]) {
        const jwk = transfer(keyPairToJwk(ML_DSA_65, pub, sk));
        const seed = privateKeyFromJwk(ML_DSA_65, jwk);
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
        assertEquals({ ...keyPairToJwk(algs[i], pk, sk) }, {
          kty: example.jwk.kty,
          alg: example.jwk.alg,
          pub: example.jwk.pub,
          priv: example.jwk.priv,
        });
        assertEquals(await jwkThumbprint(algs[i], pk), example.jwk.kid);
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
        const privateJwk = transfer(keyPairToJwk(alg, pk, sk));
        const publicJwk = transfer(publicKeyToJwk(alg, pk));

        const encapsulator = await createEncapsulator(
          publicKeyFromJwk(alg, publicJwk),
        );
        const [ct, ss] = await encapsulator.encap();

        const seed = privateKeyFromJwk(alg, privateJwk);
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
        const jwk = transfer(keyPairToJwk(ML_KEM_768, pub, sk));
        const seed = privateKeyFromJwk(ML_KEM_768, jwk);
        assertEquals((await deriveMlKem768KeyPair(seed))[0], pk);
      }
    });
  });

  describe("SLH-DSA", () => {
    it("should sign and verify with the keys of JWKs (SLH-DSA-SHAKE-128f)", async () => {
      const alg = SLH_DSA_SHAKE_128F;
      const [pk, sk] = await generateSlhDsaShake128fKeyPair();
      const privateJwk = transfer(keyPairToJwk(alg, pk, sk));
      const publicJwk = transfer(publicKeyToJwk(alg, pk));

      const privateKey = privateKeyFromJwk(alg, privateJwk);
      const signer = await createSlhDsaShake128fSigner(privateKey);
      const sig = await signer.sign(msg);
      signer.destroy();

      const verifier = await createSlhDsaShake128fVerifier(
        publicKeyFromJwk(alg, publicJwk),
      );
      assertEquals(await verifier.verify(sig, msg), true);
    });
  });
});
