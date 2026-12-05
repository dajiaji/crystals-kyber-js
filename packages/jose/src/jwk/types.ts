/**
 * An algorithm whose keys are represented as JWKs of the key type "AKP"
 * (Algorithm Key Pair), which RFC 9964 defines.
 *
 * It is all that the functions of this package know about an algorithm:
 * they take it as their first argument, and the package has no table of the
 * algorithms, so an application bundles only the ones which it names.
 *
 * The algorithms of this package, such as {@link ML_DSA_65}, are constants of
 * this type. One for another algorithm, or for another value of `alg` of the
 * same keys, is a plain object as well:
 *
 * ```ts
 * import { type AkpAlgorithm, exportPublicJwk } from "@webpqc/jose";
 *
 * const SLH_DSA_SHA2_128S: AkpAlgorithm<"SLH-DSA-SHA2-128s"> = {
 *   alg: "SLH-DSA-SHA2-128s",
 *   pubSize: 32,
 *   privSize: 64,
 * };
 *
 * const jwk = exportPublicJwk(SLH_DSA_SHA2_128S, new Uint8Array(32));
 * // jwk.alg === "SLH-DSA-SHA2-128s"
 * ```
 */
export interface AkpAlgorithm<A extends string = string> {
  /** The value of the JWK parameter "alg". */
  readonly alg: A;
  /** The size of the public key (the JWK parameter "pub") in octets. */
  readonly pubSize: number;
  /** The size of the private key (the JWK parameter "priv") in octets. */
  readonly privSize: number;
}

/**
 * The parameters of a JWK which do not depend on the key type, as far as a
 * JWK of this package may have them. The functions of this package neither
 * set nor check them.
 */
export interface JwkCommonParameters {
  /** The key ID. */
  kid?: string;
  /** The intended use of the public key: "sig" or "enc". */
  use?: string;
  /** The operations which the key is intended to be used for. */
  key_ops?: string[];
  /** Whether the key is extractable, as the Web Cryptography API sets it. */
  ext?: boolean;
}

/**
 * A public key as a JWK of the key type "AKP" (RFC 9964, Section 3).
 */
export interface AkpPublicJwk<A extends string = string>
  extends JwkCommonParameters {
  /** The key type. */
  kty: "AKP";
  /** The algorithm which the key is for. */
  alg: A;
  /** The public key, base64url encoded. */
  pub: string;
  /** A public key has no private key. */
  priv?: never;
}

/**
 * A key pair as a JWK of the key type "AKP" (RFC 9964, Section 3), which has
 * the private key together with the public key.
 */
export interface AkpPrivateJwk<A extends string = string>
  extends JwkCommonParameters {
  /** The key type. */
  kty: "AKP";
  /** The algorithm which the key is for. */
  alg: A;
  /** The public key, base64url encoded. */
  pub: string;
  /** The private key, base64url encoded. */
  priv: string;
}
