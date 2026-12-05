import { assertEquals } from "@std/assert";
import { describe, it } from "@std/testing/bdd";

import {
  type AkpAlgorithm,
  calculateJwkThumbprint,
  decodeJwsHeader,
  exportPrivateJwk,
  exportPublicJwk,
  importPrivateJwk,
  importPublicJwk,
  ML_DSA_44,
  ML_DSA_65,
  ML_DSA_87,
} from "../mod.ts";
import { hexToBytes, referenceEncode } from "./utils.ts";
import { RFC9964_EXAMPLES, RFC9964_PAYLOAD } from "./vectors/rfc9964.ts";

const ALGORITHMS: Record<string, AkpAlgorithm> = {
  "ML-DSA-44": ML_DSA_44,
  "ML-DSA-65": ML_DSA_65,
  "ML-DSA-87": ML_DSA_87,
};

describe("RFC 9964, Appendix A.1", () => {
  it("should have an example for each of the algorithms", () => {
    assertEquals(
      RFC9964_EXAMPLES.map((e) => e.jwk.alg),
      Object.keys(ALGORITHMS),
    );
  });

  RFC9964_EXAMPLES.forEach((example) =>
    describe(example.jwk.alg, () => {
      const alg = ALGORITHMS[example.jwk.alg];
      const publicKey = hexToBytes(example.rawPublicKey);
      const privateKey = hexToBytes(example.priv);
      const { kid, ...jwk } = example.jwk;

      it("should take the private key out of the JWK", () => {
        assertEquals(importPrivateJwk(alg, example.jwk), privateKey);
      });

      it("should take the public key out of the JWK without priv", () => {
        const { priv: _priv, ...publicJwk } = example.jwk;
        assertEquals(importPublicJwk(alg, publicJwk), publicKey);
      });

      it("should give the JWK for the key pair", () => {
        assertEquals(
          { ...exportPrivateJwk(alg, publicKey, privateKey) },
          jwk,
        );
      });

      it("should give the JWK for the public key", () => {
        const { priv: _priv, ...publicJwk } = jwk;
        assertEquals({ ...exportPublicJwk(alg, publicKey) }, publicJwk);
      });

      it("should give kid as the JWK Thumbprint", async () => {
        assertEquals(await calculateJwkThumbprint(alg, publicKey), kid);
      });

      // The signature of the JWS is verified by the tests which have the
      // algorithm: the ones of the Web Cryptography API, and of the
      // packages of the repository.
      it("should give the header of the JWS, which names the key", () => {
        assertEquals(decodeJwsHeader(example.jws), {
          alg: example.jwk.alg,
          kid,
        });
      });

      it("should have the JWS of the payload", () => {
        const parts = example.jws.split(".");
        assertEquals(parts.length, 3);
        assertEquals(
          parts[1],
          referenceEncode(new TextEncoder().encode(RFC9964_PAYLOAD)),
        );
      });
    })
  );

  it("should have the all-zeros ML-DSA-44 JWK of Figure 1", async () => {
    // "pub" is truncated in the figure: its ends, "kid" and "priv" are not.
    const jwk = exportPrivateJwk(
      ML_DSA_44,
      hexToBytes(RFC9964_EXAMPLES[0].rawPublicKey),
      new Uint8Array(32),
    );
    assertEquals(jwk.pub.startsWith("unH59k4Ru"), true);
    assertEquals(jwk.pub.endsWith("DZgbTP07e7gEWzw4MFRrndjbDQ"), true);
    assertEquals(jwk.priv, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
    assertEquals(
      await calculateJwkThumbprint(
        ML_DSA_44,
        importPublicJwk(ML_DSA_44, {
          kty: jwk.kty,
          alg: jwk.alg,
          pub: jwk.pub,
        }),
      ),
      "T4xl70S7MT6Zeq6r9V9fPJGVn76wfnXJ21-gyo0Gu6o",
    );
  });
});
