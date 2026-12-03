import type { WebCryptoOption } from "./native.ts";

/**
 * Options for the factory functions of an encapsulator and a decapsulator,
 * such as {@link createMlKem768Encapsulator},
 * {@link createMlKem768Decapsulator} and
 * {@link generateMlKem768Decapsulator}.
 */
export interface MlKemCreateOptions {
  /**
   * Whether to delegate encapsulation and decapsulation to the runtime's Web
   * Cryptography API, falling back to this implementation where it cannot:
   *
   * - `"auto"` (default): if available, except where Node.js prints an
   *   `ExperimentalWarning`: before 24.23 and 26.12, and for ML-KEM-512.
   * - `true`: if available.
   * - `false`: never.
   */
  useWebCrypto?: WebCryptoOption;
}

/**
 * Options for {@link MlKemEncapsulatorInterface.encap}.
 */
export interface MlKemEncapOptions {
  /**
   * An optional 32-octet seed (`m` in FIPS 203) for the deterministic
   * encapsulation. If omitted, a fresh random value is used. Not delegated to
   * the Web Cryptography API.
   */
  seed?: Uint8Array;
}

/**
 * Interface for encapsulation of ML-KEM with the public key which the
 * instance holds.
 *
 * Use the async factory functions {@link createMlKem512Encapsulator},
 * {@link createMlKem768Encapsulator}, or {@link createMlKem1024Encapsulator}
 * to create instances that implement this interface.
 */
export interface MlKemEncapsulatorInterface {
  /** Encapsulates: returns [ciphertext, sharedSecret]. */
  encap(opts?: MlKemEncapOptions): Promise<[Uint8Array, Uint8Array]>;
}

/**
 * Interface for decapsulation of ML-KEM with the private key which the
 * instance holds.
 *
 * Use the async factory functions {@link createMlKem512Decapsulator},
 * {@link createMlKem768Decapsulator}, or {@link createMlKem1024Decapsulator}
 * to create instances that implement this interface, or
 * {@link generateMlKem768Decapsulator} and the like for a key pair which is
 * used once.
 */
export interface MlKemDecapsulatorInterface {
  /** Decapsulates: returns sharedSecret. */
  decap(ct: Uint8Array): Promise<Uint8Array>;
  /**
   * Erases the private key which the instance holds. `decap` rejects after
   * this.
   */
  destroy(): void;
}

/**
 * Interface for synchronous ML-KEM operations which take the keys.
 *
 * @deprecated Use {@link MlKemEncapsulatorInterface} and
 * {@link MlKemDecapsulatorInterface} instead. This interface will be removed
 * in 4.0.0, with {@link createMlKem512}, {@link createMlKem768} and
 * {@link createMlKem1024}, which create instances that implement it.
 */
export interface MlKemInterface {
  /** Generates a keypair [publicKey, privateKey]. */
  generateKeyPair(): [Uint8Array, Uint8Array];
  /** Derives a keypair [publicKey, privateKey] deterministically from a 64-octet seed. */
  deriveKeyPair(seed: Uint8Array): [Uint8Array, Uint8Array];
  /** Encapsulates: returns [ciphertext, sharedSecret]. */
  encap(pk: Uint8Array, seed?: Uint8Array): [Uint8Array, Uint8Array];
  /** Decapsulates: returns sharedSecret. */
  decap(ct: Uint8Array, sk: Uint8Array): Uint8Array;
}
