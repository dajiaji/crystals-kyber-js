import { RM_N3, SALT_BYTES, SEED_BYTES } from "./consts.ts";

// A parameter set is a plain literal, with no expression to evaluate, so
// that a bundler drops the ones which an application does not use.

/**
 * A parameter set of HQC (HQC specifications v5.1, Table 4).
 */
export interface HqcParams {
  /** The name of the parameter set. */
  readonly name: string;
  /** The length of the vectors of the ambient space in bits (n). */
  readonly n: number;
  /** The length of the shortened Reed-Solomon code in octets (n1). */
  readonly n1: number;
  /** The length of the duplicated Reed-Muller code in bits (n2). */
  readonly n2: number;
  /**
   * The dimension of the shortened Reed-Solomon code (k1), which is the
   * length of a message in octets (k / 8).
   */
  readonly k1: number;
  /** The error correction capacity of the Reed-Solomon code (t1). */
  readonly t1: number;
  /** The weight of the secret vectors x and y (omega). */
  readonly omega: number;
  /** The weight of the vectors r1 and r2 (omega_r). */
  readonly omegaR: number;
  /** The weight of the vector e (omega_e). */
  readonly omegaE: number;
}

/** The size of a vector of the ambient space in octets. */
export function nBytesOf(p: HqcParams): number {
  return (p.n + 7) >>> 3;
}

/** The size of a codeword of the concatenated code in octets. */
export function n1n2BytesOf(p: HqcParams): number {
  return (p.n1 * p.n2) >>> 3;
}

/** The multiplicity of the duplicated Reed-Muller code. */
export function multiplicityOf(p: HqcParams): number {
  return p.n2 / RM_N3;
}

/** The size of an encapsulation key. */
export function pkSizeOf(p: HqcParams): number {
  return SEED_BYTES + nBytesOf(p);
}

/** The size of a ciphertext. */
export function ctSizeOf(p: HqcParams): number {
  return nBytesOf(p) + n1n2BytesOf(p) + SALT_BYTES;
}

/** The size of the seed of an encapsulation, m || salt. */
export function encapSeedSizeOf(p: HqcParams): number {
  return p.k1 + SALT_BYTES;
}

export const HQC_1: HqcParams = {
  name: "HQC-1",
  n: 17669,
  n1: 46,
  n2: 384,
  k1: 16,
  t1: 15,
  omega: 67,
  omegaR: 76,
  omegaE: 76,
};

export const HQC_3: HqcParams = {
  name: "HQC-3",
  n: 35851,
  n1: 56,
  n2: 640,
  k1: 24,
  t1: 16,
  omega: 101,
  omegaR: 114,
  omegaE: 114,
};

export const HQC_5: HqcParams = {
  name: "HQC-5",
  n: 57637,
  n1: 90,
  n2: 640,
  k1: 32,
  t1: 29,
  omega: 132,
  omegaR: 150,
  omegaE: 150,
};
