// The parameter sets are plain literals, with no expression to evaluate, so
// that a bundler drops the ones which an application does not use.

/**
 * A parameter set of FN-DSA.
 */
export interface FnDsaParams {
  /** The name of the algorithm. */
  readonly name: string;
  /** The degree n of the ring is 2^logn. */
  readonly logn: number;
  /** The size of a public key in octets. */
  readonly pkSize: number;
  /** The size of a private key in octets. */
  readonly skSize: number;
  /** The size of a signature in octets. */
  readonly sigSize: number;
}

/** FN-DSA-512 (NIST security category 1). */
export const FN_DSA_512: FnDsaParams = {
  name: "FN-DSA-512",
  logn: 9,
  pkSize: 897,
  skSize: 1281,
  sigSize: 666,
};

/** FN-DSA-1024 (NIST security category 5). */
export const FN_DSA_1024: FnDsaParams = {
  name: "FN-DSA-1024",
  logn: 10,
  pkSize: 1793,
  skSize: 2305,
  sigSize: 1280,
};
