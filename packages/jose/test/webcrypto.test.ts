import { assertEquals } from "@std/assert";
import { describe, it } from "@std/testing/bdd";

import {
  keyPairToJwk,
  privateKeyFromJwk,
  publicKeyFromJwk,
  publicKeyToJwk,
} from "../mod.ts";
import { ALGORITHMS } from "./utils.ts";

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

describe("Web Cryptography API", () => {
  ALGORITHMS.forEach(({ alg, name }) =>
    describe(name, () => {
      const native = NATIVE.get(name)!;
      const test = native === undefined ? it.ignore : it;

      test("should give the JWKs which the runtime exports", () => {
        const { key_ops: _o1, ext: _e1, ...publicJwk } = native.publicJwk;
        const { key_ops: _o2, ext: _e2, ...privateJwk } = native.privateJwk;
        assertEquals(
          { ...publicKeyToJwk(alg, native.publicKey) },
          publicJwk,
        );
        assertEquals(
          { ...keyPairToJwk(alg, native.publicKey, native.privateKey) },
          privateJwk,
        );
      });

      test("should take the keys out of the JWKs which the runtime exports", () => {
        assertEquals(
          publicKeyFromJwk(alg, native.publicJwk),
          native.publicKey,
        );
        assertEquals(
          privateKeyFromJwk(alg, native.privateJwk),
          native.privateKey,
        );
      });

      test("should give the JWKs which the runtime imports", async () => {
        const publicKey = await subtle.importKey(
          "jwk",
          publicKeyToJwk(alg, native.publicKey),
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
          keyPairToJwk(alg, native.publicKey, native.privateKey),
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
});
