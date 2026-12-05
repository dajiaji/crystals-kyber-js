import type { WebCryptoOption } from "./native.ts";

/**
 * Options for the factory functions of a signer and a verifier, such as
 * {@link createFnDsa512Signer} and {@link createFnDsa512Verifier}.
 */
export interface FnDsaCreateOptions {
  /**
   * Whether to delegate signing and verification to the runtime's Web
   * Cryptography API. It has no effect so far, as FN-DSA is not specified
   * for the Web Cryptography API: this implementation always runs.
   *
   * - `"auto"` (default), `true` or `false`.
   */
  useWebCrypto?: WebCryptoOption;
}

/**
 * Interface for signing of FN-DSA with the private key which the instance
 * holds.
 *
 * Use the async factory functions {@link createFnDsa512Signer} or
 * {@link createFnDsa1024Signer} to create instances that implement this
 * interface.
 */
export interface FnDsaSignerInterface {
  /**
   * Signs a message: returns signature. The signature is randomized: signing
   * the same message again gives another signature.
   */
  sign(msg: Uint8Array): Promise<Uint8Array>;
  /**
   * Erases the private key which the instance holds. `sign` rejects after
   * this.
   */
  destroy(): void;
}

/**
 * Interface for verification of FN-DSA with the public key which the
 * instance holds.
 *
 * Use the async factory functions {@link createFnDsa512Verifier} or
 * {@link createFnDsa1024Verifier} to create instances that implement this
 * interface. An application which only verifies signatures does not bundle
 * the code for key generation and signing.
 */
export interface FnDsaVerifierInterface {
  /** Verifies a signature: resolves to true if the signature is valid. */
  verify(sig: Uint8Array, msg: Uint8Array): Promise<boolean>;
}
