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
   * (the hedged variant).
   */
  seed?: Uint8Array;
  /**
   * If true, no randomness is used: the deterministic variant of FIPS 205.
   * It cannot be combined with `seed`.
   */
  deterministic?: boolean;
}

/**
 * Options for {@link SlhDsaVerifierInterface.verify}.
 */
export interface SlhDsaVerifyOptions {
  /** The context string the signature was generated with. */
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
  /** Verifies a signature: resolves to true if the signature is valid. */
  verify(
    sig: Uint8Array,
    msg: Uint8Array,
    opts?: SlhDsaVerifyOptions,
  ): Promise<boolean>;
}
