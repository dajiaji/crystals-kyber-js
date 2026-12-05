/**
 * What signs a JWS: the private key, and the algorithm which signs with it.
 *
 * The signers of `@webpqc/mldsa` and `@webpqc/slhdsa`, e.g. the one which
 * `createMlDsa65Signer` creates, are of this type: `alg` is the name of
 * their algorithm, which is the value of "alg" in JOSE. `sign` is called
 * with the message alone, so they sign with the empty context string, as the
 * algorithms for JWS require (RFC 9964, Section 5).
 *
 * Anything else which signs is a plain object, e.g. with a key of the Web
 * Cryptography API:
 *
 * ```ts
 * import { type JwsSigner, signJws } from "@webpqc/jose";
 *
 * async function sign(privateKey: CryptoKey, payload: Uint8Array) {
 *   const signer: JwsSigner = {
 *     alg: "ML-DSA-65",
 *     sign: async (msg) =>
 *       new Uint8Array(
 *         await crypto.subtle.sign(
 *           "ML-DSA-65",
 *           privateKey,
 *           msg as BufferSource,
 *         ),
 *       ),
 *   };
 *   return await signJws(signer, payload);
 * }
 * ```
 */
export interface JwsSigner {
  /**
   * The value of the header parameter "alg": the algorithm which `sign`
   * signs with.
   */
  readonly alg: string;
  /** Signs a message: returns the signature, or a promise of it. */
  sign(msg: Uint8Array): Uint8Array | Promise<Uint8Array>;
}

/**
 * What verifies a JWS: the public key, and the algorithm which verifies with
 * it.
 *
 * The verifiers of `@webpqc/mldsa` and `@webpqc/slhdsa`, e.g. the one which
 * `createMlDsa65Verifier` creates, are of this type: `alg` is the name of
 * their algorithm, which is the value of "alg" in JOSE. `verify` is called
 * with the signature and the message alone, so they verify with the empty
 * context string, as the algorithms for JWS require (RFC 9964, Section 5).
 *
 * Anything else which verifies is a plain object, e.g. with a key of the Web
 * Cryptography API:
 *
 * ```ts
 * import { type JwsVerifier, verifyJws } from "@webpqc/jose";
 *
 * async function verify(publicKey: CryptoKey, jws: string) {
 *   const verifier: JwsVerifier = {
 *     alg: "ML-DSA-65",
 *     verify: (sig, msg) =>
 *       crypto.subtle.verify(
 *         "ML-DSA-65",
 *         publicKey,
 *         sig as BufferSource,
 *         msg as BufferSource,
 *       ),
 *   };
 *   return await verifyJws(verifier, jws);
 * }
 * ```
 */
export interface JwsVerifier {
  /**
   * The value of the header parameter "alg" which a JWS has to have: the
   * algorithm which `verify` verifies with.
   */
  readonly alg: string;
  /**
   * Verifies a signature of a message: returns true, or a promise of it, if
   * and only if the signature is valid.
   */
  verify(sig: Uint8Array, msg: Uint8Array): boolean | Promise<boolean>;
}

/**
 * The header parameters which an application gives a JWS, other than "alg".
 * It may have any other parameter as well: the functions of this package
 * neither know nor check them.
 */
export interface JwsHeaderParameters {
  /** The key ID. */
  kid?: string;
  /** The media type of the JWS, e.g. "JWT". */
  typ?: string;
  /** The media type of the payload. */
  cty?: string;
  /** "alg" is the one of the signer, which the function sets. */
  alg?: never;
  /**
   * Not a header parameter: `JSON.stringify` would write what it gives in
   * place of the header, so an object which has it is rejected.
   */
  toJSON?: never;
  /** Any other header parameter. */
  [name: string]: unknown;
}

/**
 * The JWS Protected Header of a JWS which is verified: "alg" is the one of
 * the verifier. The other parameters are what the JSON of the header has, of
 * whatever type it has them, so check the type of one before using it.
 */
export interface JwsHeader {
  /** The algorithm which the JWS is signed with. */
  alg: string;
  /** Any other header parameter. */
  [name: string]: unknown;
}

/**
 * Options for {@link signJws}.
 */
export interface JwsSignOptions {
  /**
   * The header parameters to protect together with "alg", such as "kid" and
   * "typ".
   */
  header?: JwsHeaderParameters;
}

/**
 * What {@link verifyJws} resolves to for a JWS whose signature is valid.
 */
export interface JwsVerifyResult {
  /** The JWS Protected Header. */
  header: JwsHeader;
  /** The payload. */
  payload: Uint8Array;
}
