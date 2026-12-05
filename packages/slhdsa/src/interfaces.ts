import type { WebCryptoOption } from "./native.ts";

/**
 * Options for the factory functions of a signer and a verifier, such as
 * {@link createSlhDsaShake128sSigner} and
 * {@link createSlhDsaShake128sVerifier}.
 */
export interface SlhDsaCreateOptions {
  /**
   * Whether to delegate signing and verification to the runtime's Web
   * Cryptography API, falling back to this implementation where it cannot:
   *
   * - `"auto"` (default): if available, except on Node.js, which has no
   *   SLH-DSA so far.
   * - `true`: if available.
   * - `false`: never.
   */
  useWebCrypto?: WebCryptoOption;
}

/**
 * Options for {@link SlhDsaSignerInterface.sign}.
 */
export interface SlhDsaSignOptions {
  /** A context string of at most 255 octets. Defaults to the empty string. */
  context?: Uint8Array;
  /**
   * An optional n-octet value (`addrnd` in FIPS 205) for the signature
   * generation, where n is 16, 24 or 32 for the parameter sets of the
   * security category 1, 3 or 5. If omitted, a fresh random value is used
   * (the hedged variant). Not delegated to the Web Cryptography API.
   */
  seed?: Uint8Array;
  /**
   * If true, no randomness is used: the deterministic variant of FIPS 205.
   * It cannot be combined with `seed`. Not delegated to the Web Cryptography
   * API.
   */
  deterministic?: boolean;
}

/**
 * Options for {@link SlhDsaVerifierInterface.verify}.
 */
export interface SlhDsaVerifyOptions {
  /**
   * The context string the signature was generated with. Verification with
   * a non-empty one is not delegated to the Web Cryptography API.
   */
  context?: Uint8Array;
}

/**
 * Interface for signing of SLH-DSA with the private key which the instance
 * holds.
 *
 * Use one of the async factory functions, e.g.
 * {@link createSlhDsaShake128sSigner}, to create instances that implement
 * this interface.
 */
export interface SlhDsaSignerInterface {
  /**
   * The name of the algorithm, which is the one of the parameter set: e.g.
   * "SLH-DSA-SHAKE-128s". It is the name of the algorithm in the Web
   * Cryptography API.
   */
  readonly alg: string;
  /** Signs a message: returns signature. */
  sign(msg: Uint8Array, opts?: SlhDsaSignOptions): Promise<Uint8Array>;
  /**
   * Erases the private key which the instance holds. `sign` rejects after
   * this.
   */
  destroy(): void;
}

/**
 * Interface for verification of SLH-DSA with the public key which the
 * instance holds.
 *
 * Use one of the async factory functions, e.g.
 * {@link createSlhDsaShake128sVerifier}, to create instances that implement
 * this interface. An application which only verifies signatures does not
 * bundle the code for signing.
 */
export interface SlhDsaVerifierInterface {
  /**
   * The name of the algorithm, which is the one of the parameter set: e.g.
   * "SLH-DSA-SHAKE-128s". It is the name of the algorithm in the Web
   * Cryptography API.
   */
  readonly alg: string;
  /** Verifies a signature: resolves to true if the signature is valid. */
  verify(
    sig: Uint8Array,
    msg: Uint8Array,
    opts?: SlhDsaVerifyOptions,
  ): Promise<boolean>;
}
