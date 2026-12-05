import { assertEquals, assertRejects } from "@std/assert";
import { describe, it } from "@std/testing/bdd";

import {
  exportPrivateJwk,
  exportPublicJwk,
  importPrivateJwk,
  importPublicJwk,
  JoseError,
  type JwsSigner,
  type JwsVerifier,
  signJws,
  verifyJws,
} from "../mod.ts";
import { ALGORITHMS } from "./utils.ts";
import { RFC9964_EXAMPLES, RFC9964_PAYLOAD } from "./vectors/rfc9964.ts";

// The JWKs of this package are the ones which the Web Cryptography API
// imports and exports (Modern Algorithms in the Web Cryptography API). The
// tests of an algorithm run against the one of the runtime if it has it, and
// are reported as ignored otherwise: which runtime has which is on the status
// page of the repository.

type Format = "jwk" | "raw-public" | "raw-seed" | "raw-private";

// The types of the runtimes do not have the formats and the usages yet.
const subtle = crypto.subtle as unknown as {
  generateKey(
    alg: { name: string },
    extractable: boolean,
    usages: string[],
  ): Promise<CryptoKeyPair>;
  exportKey(format: "jwk", key: CryptoKey): Promise<Record<string, unknown>>;
  exportKey(format: Format, key: CryptoKey): Promise<ArrayBuffer>;
  importKey(
    format: Format,
    data: unknown,
    alg: { name: string },
    extractable: boolean,
    usages: string[],
  ): Promise<CryptoKey>;
};

interface Native {
  pair: CryptoKeyPair;
  publicUsages: string[];
  privateUsages: string[];
  publicKey: Uint8Array;
  privateKey: Uint8Array;
  publicJwk: Record<string, unknown>;
  privateJwk: Record<string, unknown>;
}

/** A key pair of the runtime, or undefined if it lacks what the test needs. */
async function generate(name: string): Promise<Native | undefined> {
  const kem = name.startsWith("ML-KEM-");
  const publicUsages = kem ? ["encapsulateBits"] : ["verify"];
  const privateUsages = kem ? ["decapsulateBits"] : ["sign"];
  // The private key of ML-DSA and ML-KEM is the seed.
  const privateFormat = name.startsWith("SLH-DSA-")
    ? "raw-private"
    : "raw-seed";
  try {
    const pair = await subtle.generateKey({ name }, true, [
      ...publicUsages,
      ...privateUsages,
    ]);
    return {
      pair,
      publicUsages,
      privateUsages,
      publicKey: new Uint8Array(
        await subtle.exportKey("raw-public", pair.publicKey),
      ),
      privateKey: new Uint8Array(
        await subtle.exportKey(privateFormat, pair.privateKey),
      ),
      publicJwk: await subtle.exportKey("jwk", pair.publicKey),
      privateJwk: await subtle.exportKey("jwk", pair.privateKey),
    };
  } catch {
    return undefined;
  }
}

// Generated before the tests are defined, to tell which of them to ignore.
const NATIVE = new Map<string, Native | undefined>();
for (const { name } of ALGORITHMS) {
  NATIVE.set(name, await generate(name));
}

// The keys of the runtime sign and verify JWSs: a signer and a verifier are
// what has `sign` and `verify`, and the name of the algorithm as `alg`, which
// is the one of the Web Cryptography API. It gives the signature as an
// ArrayBuffer, and signs with the empty context string when it is given none.

const signerOf = (name: string, key: CryptoKey): JwsSigner => ({
  alg: name,
  sign: async (msg) =>
    new Uint8Array(
      await crypto.subtle.sign(
        { name },
        key,
        msg as Uint8Array<ArrayBuffer>,
      ),
    ),
});

const verifierOf = (name: string, key: CryptoKey): JwsVerifier => ({
  alg: name,
  verify: (sig, msg) =>
    crypto.subtle.verify(
      { name },
      key,
      sig as Uint8Array<ArrayBuffer>,
      msg as Uint8Array<ArrayBuffer>,
    ),
});

describe("Web Cryptography API", () => {
  ALGORITHMS.forEach(({ alg, name }) =>
    describe(name, () => {
      const native = NATIVE.get(name)!;
      const test = native === undefined ? it.ignore : it;

      test("should give the JWKs which the runtime exports", () => {
        const { key_ops: _o1, ext: _e1, ...publicJwk } = native.publicJwk;
        const { key_ops: _o2, ext: _e2, ...privateJwk } = native.privateJwk;
        assertEquals(
          { ...exportPublicJwk(alg, native.publicKey) },
          publicJwk,
        );
        assertEquals(
          { ...exportPrivateJwk(alg, native.publicKey, native.privateKey) },
          privateJwk,
        );
      });

      test("should take the keys out of the JWKs which the runtime exports", () => {
        assertEquals(
          importPublicJwk(alg, native.publicJwk),
          native.publicKey,
        );
        assertEquals(
          importPrivateJwk(alg, native.privateJwk),
          native.privateKey,
        );
      });

      test("should give the JWKs which the runtime imports", async () => {
        const publicKey = await subtle.importKey(
          "jwk",
          exportPublicJwk(alg, native.publicKey),
          { name },
          true,
          native.publicUsages,
        );
        assertEquals(
          new Uint8Array(await subtle.exportKey("raw-public", publicKey)),
          native.publicKey,
        );
        const privateKey = await subtle.importKey(
          "jwk",
          exportPrivateJwk(alg, native.publicKey, native.privateKey),
          { name },
          true,
          native.privateUsages,
        );
        assertEquals(
          (await subtle.exportKey("jwk", privateKey)).priv,
          native.privateJwk.priv,
        );
      });
    })
  );

  // The algorithms which sign: all but ML-KEM. Of the parameter sets of
  // SLH-DSA for small signatures, which take seconds to sign, one is enough.
  const signing = ALGORITHMS.filter(({ name }) =>
    !name.startsWith("ML-KEM-") && !/-(192|256)s$/.test(name)
  );

  signing.forEach(({ alg, name }) =>
    describe(`JWS of ${name}`, () => {
      const native = NATIVE.get(name)!;
      const test = native === undefined ? it.ignore : it;
      const payload = new TextEncoder().encode("hello world");

      // Signed once for the tests: SLH-DSA takes seconds to sign.
      let signed: Promise<string> | undefined;
      const sign = (): Promise<string> =>
        signed ??= signJws(
          signerOf(name, native.pair.privateKey),
          payload,
          { header: { kid: "k" } },
        );

      test("should sign and verify with the keys of the runtime", async () => {
        const verified = await verifyJws(
          verifierOf(name, native.pair.publicKey),
          await sign(),
        );
        assertEquals(verified.header, { alg: name, kid: "k" });
        assertEquals(verified.payload, payload);
      });

      test("should verify with the public key of a JWK", async () => {
        // The JWK of this package, as the runtime imports it.
        const publicKey = await subtle.importKey(
          "jwk",
          exportPublicJwk(alg, native.publicKey),
          { name },
          false,
          ["verify"],
        );
        const verified = await verifyJws(
          verifierOf(name, publicKey),
          await sign(),
        );
        assertEquals(verified.payload, payload);
      });

      test("should reject a JWS which is changed, or of another key", async () => {
        const jws = await sign();
        const [header, , sig] = jws.split(".");
        const verifier = verifierOf(name, native.pair.publicKey);
        await assertRejects(
          () => verifyJws(verifier, `${header}.aGVsbG8.${sig}`),
          JoseError,
          "the signature is not valid",
        );
        const other = await generate(name);
        await assertRejects(
          () => verifyJws(verifierOf(name, other!.pair.publicKey), jws),
          JoseError,
          "the signature is not valid",
        );
      });
    })
  );

  RFC9964_EXAMPLES.forEach((example) =>
    describe(`RFC 9964, Appendix A.1 (${example.jwk.alg})`, () => {
      const name = example.jwk.alg;
      const test = NATIVE.get(name) === undefined ? it.ignore : it;

      test("should verify the JWS with the JWK", async () => {
        const { priv: _priv, kid, ...jwk } = example.jwk;
        const publicKey = await subtle.importKey(
          "jwk",
          jwk,
          { name },
          false,
          ["verify"],
        );
        const verified = await verifyJws(
          verifierOf(name, publicKey),
          example.jws,
        );
        assertEquals(verified.header, { alg: name, kid });
        assertEquals(
          new TextDecoder().decode(verified.payload),
          RFC9964_PAYLOAD,
        );
      });
    })
  );
});
