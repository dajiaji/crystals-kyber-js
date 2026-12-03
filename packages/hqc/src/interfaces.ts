import type { WebCryptoOption } from "./native.ts";

/**
 * Options for the factory functions of an encapsulator and a decapsulator,
 * such as {@link createHqc3Encapsulator}, {@link createHqc3Decapsulator} and
 * {@link generateHqc3Decapsulator}.
 */
export interface HqcCreateOptions {
  /**
   * Whether to delegate encapsulation and decapsulation to the runtime's Web
   * Cryptography API, falling back to this implementation where it cannot:
   *
   * - `"auto"` (default) and `true`: if available.
   * - `false`: never.
   *
   * It has no effect so far: nothing specifies HQC in the Web Cryptography
   * API, and no runtime has it, so this implementation always runs. The
   * option is the one of `@webpqc/mlkem`, and is there so that an
   * application need not change when a runtime has HQC.
   */
  useWebCrypto?: WebCryptoOption;
}

/**
 * Options for {@link HqcEncapsulatorInterface.encap}.
 */
export interface HqcEncapOptions {
  /**
   * An optional seed `m || salt` for the deterministic encapsulation, where
   * `m` is a message of 16 (HQC-1), 24 (HQC-3) or 32 (HQC-5) octets and
   * `salt` is 16 octets: 32, 40 or 48 octets in all. If omitted, fresh
   * random values are used.
   */
  seed?: Uint8Array;
}

/**
 * Interface for encapsulation of HQC with the public key which the instance
 * holds.
 *
 * Use the async factory functions {@link createHqc1Encapsulator},
 * {@link createHqc3Encapsulator}, or {@link createHqc5Encapsulator} to
 * create instances that implement this interface.
 */
export interface HqcEncapsulatorInterface {
  /** Encapsulates: returns [ciphertext, sharedSecret]. */
  encap(opts?: HqcEncapOptions): Promise<[Uint8Array, Uint8Array]>;
}

/**
 * Interface for decapsulation of HQC with the private key which the
 * instance holds.
 *
 * Use the async factory functions {@link createHqc1Decapsulator},
 * {@link createHqc3Decapsulator}, or {@link createHqc5Decapsulator} to
 * create instances that implement this interface, or
 * {@link generateHqc3Decapsulator} and the like for a key pair which is used
 * once.
 */
export interface HqcDecapsulatorInterface {
  /**
   * Decapsulates: returns sharedSecret. For an invalid ciphertext of the
   * correct length, it is a pseudorandom value (implicit rejection).
   */
  decap(ct: Uint8Array): Promise<Uint8Array>;
  /**
   * Erases the private key which the instance holds. `decap` rejects after
   * this.
   */
  destroy(): void;
}
