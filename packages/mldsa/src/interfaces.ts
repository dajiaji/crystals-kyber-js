import type { WebCryptoOption } from "./native.ts";

/**
 * Options for the factory functions of a signer and a verifier, such as
 * {@link createMlDsa65Signer} and {@link createMlDsa65Verifier}.
 */
export interface MlDsaCreateOptions {
  /**
   * Whether to delegate signing and verification to the runtime's Web
   * Cryptography API, falling back to this implementation where it cannot:
   *
   * - `"auto"` (default): if available, except on Node.js before 24.23 and
   *   26.12, which print an `ExperimentalWarning`.
   * - `true`: if available.
   * - `false`: never.
   */
  useWebCrypto?: WebCryptoOption;
}

/**
 * Options for {@link MlDsaSignerInterface.sign}.
 */
export interface MlDsaSignOptions {
  /** A context string of at most 255 octets. Defaults to the empty string. */
  context?: Uint8Array;
  /**
   * An optional 32-octet seed (`rnd` in FIPS 204) for the signature
   * generation. If omitted, a fresh random value is used (the hedged variant).
   * Passing 32 zero octets gives the deterministic variant. Not delegated to
   * the Web Cryptography API.
   */
  seed?: Uint8Array;
}

/**
 * Options for {@link MlDsaVerifierInterface.verify}.
 */
export interface MlDsaVerifyOptions {
  /** The context string the signature was generated with. */
  context?: Uint8Array;
}

/**
 * Interface for signing of ML-DSA with the private key which the instance
 * holds.
 *
 * Use the async factory functions {@link createMlDsa44Signer},
 * {@link createMlDsa65Signer}, or {@link createMlDsa87Signer} to create
 * instances that implement this interface.
 */
export interface MlDsaSignerInterface {
  /**
   * The name of the algorithm, which is the one of the parameter set: e.g.
   * "ML-DSA-65". It is the name of the algorithm in the Web Cryptography API,
   * and the value of "alg" in JOSE (RFC 9964).
   */
  readonly alg: string;
  /** Signs a message: returns signature. */
  sign(msg: Uint8Array, opts?: MlDsaSignOptions): Promise<Uint8Array>;
  /**
   * Erases the private key which the instance holds. `sign` rejects after
   * this.
   */
  destroy(): void;
}

/**
 * Interface for verification of ML-DSA with the public key which the
 * instance holds.
 *
 * Use the async factory functions {@link createMlDsa44Verifier},
 * {@link createMlDsa65Verifier}, or {@link createMlDsa87Verifier} to create
 * instances that implement this interface. An application which only
 * verifies signatures does not bundle the code for signing.
 */
export interface MlDsaVerifierInterface {
  /**
   * The name of the algorithm, which is the one of the parameter set: e.g.
   * "ML-DSA-65". It is the name of the algorithm in the Web Cryptography API,
   * and the value of "alg" in JOSE (RFC 9964).
   */
  readonly alg: string;
  /** Verifies a signature: resolves to true if the signature is valid. */
  verify(
    sig: Uint8Array,
    msg: Uint8Array,
    opts?: MlDsaVerifyOptions,
  ): Promise<boolean>;
}
