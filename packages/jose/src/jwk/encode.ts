import { encodeKey } from "./key.ts";
import type { AkpAlgorithm, AkpPrivateJwk, AkpPublicJwk } from "./types.ts";

/**
 * Represents a public key as a JWK of the key type "AKP" (RFC 9964).
 *
 * The JWK has the parameters "kty", "alg" and "pub". Add the others, such as
 * "kid", to the object which is returned.
 *
 * @param alg The algorithm of the key, such as {@link ML_DSA_65}.
 * @param publicKey The public key.
 * @returns The JWK.
 * @throws {JoseError} if the public key is not a Uint8Array of the size which
 *   the algorithm gives it.
 *
 * @example
 *
 * ```ts
 * import { ML_DSA_65, exportPublicJwk } from "@webpqc/jose";
 * import { generateMlDsa65KeyPair } from "@webpqc/mldsa";
 *
 * const [pk, _sk] = await generateMlDsa65KeyPair();
 * const jwk = exportPublicJwk(ML_DSA_65, pk);
 * // { kty: "AKP", alg: "ML-DSA-65", pub: "..." }
 * ```
 */
export function exportPublicJwk<A extends string>(
  alg: AkpAlgorithm<A>,
  publicKey: Uint8Array,
): AkpPublicJwk<A> {
  return {
    kty: "AKP",
    alg: alg.alg,
    pub: encodeKey(publicKey, alg.pubSize, "publicKey"),
  };
}

/**
 * Represents a key pair as a JWK of the key type "AKP" (RFC 9964), which has
 * the private key.
 *
 * The JWK has the parameters "kty", "alg", "pub" and "priv". The arguments
 * are in the order of the key pairs of `@webpqc/mldsa`, `@webpqc/mlkem` and
 * `@webpqc/slhdsa`, whose private keys are what "priv" is: the seed of ML-DSA
 * and ML-KEM, and the private key of SLH-DSA.
 *
 * It does not check that the public key is the one of the private key, which
 * only the algorithm itself can tell: give it the keys of one key pair.
 *
 * @param alg The algorithm of the keys, such as {@link ML_DSA_65}.
 * @param publicKey The public key.
 * @param privateKey The private key.
 * @returns The JWK.
 * @throws {JoseError} if a key is not a Uint8Array of the size which the
 *   algorithm gives it.
 *
 * @example
 *
 * ```ts
 * import { exportPrivateJwk, ML_DSA_65 } from "@webpqc/jose";
 * import { generateMlDsa65KeyPair } from "@webpqc/mldsa";
 *
 * const [pk, sk] = await generateMlDsa65KeyPair();
 * const jwk = exportPrivateJwk(ML_DSA_65, pk, sk);
 * // { kty: "AKP", alg: "ML-DSA-65", pub: "...", priv: "..." }
 * ```
 */
export function exportPrivateJwk<A extends string>(
  alg: AkpAlgorithm<A>,
  publicKey: Uint8Array,
  privateKey: Uint8Array,
): AkpPrivateJwk<A> {
  return {
    kty: "AKP",
    alg: alg.alg,
    pub: encodeKey(publicKey, alg.pubSize, "publicKey"),
    priv: encodeKey(privateKey, alg.privSize, "privateKey"),
  };
}
