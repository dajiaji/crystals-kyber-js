import {
  cbd2,
  cbd3,
  compressU10,
  compressU11,
  compressV4,
  compressV5,
  decompressU10,
  decompressU11,
  decompressV4,
  decompressV5,
  type Poly,
} from "./poly.ts";

// A parameter set has an object for each of key generation, encapsulation
// and decapsulation, which names the functions that the operation needs.
// They are plain literals, with no expression to evaluate, so that a bundler
// drops the ones which an application does not use, with their functions.

/** The 64-octet seed d || z, which is the private key. */
export const SEED_SIZE = 64;
/** The 32-octet message m of an encapsulation. */
export const MSG_SIZE = 32;

/**
 * A parameter set of ML-KEM (FIPS 203, Table 2), with what key generation
 * needs. eta2 is 2 in every parameter set.
 */
export interface MlKemParams {
  /** The name of the algorithm in the Web Cryptography API. */
  readonly name: string;
  readonly k: number;
  readonly eta1: number;
  readonly du: number;
  readonly dv: number;
  /** SamplePolyCBD for eta1, of 64 * eta1 octets. */
  readonly cbd1: (out: Poly, buf: Uint8Array) => void;
}

/** A parameter set with what encapsulation needs as well. */
export interface MlKemEncapParams extends MlKemParams {
  readonly compressU: (r: Uint8Array, u: Poly[]) => void;
  readonly compressV: (r: Uint8Array, v: Poly) => void;
}

/**
 * A parameter set with what decapsulation needs as well. Decapsulation
 * encrypts again, and expands a seed by key generation.
 */
export interface MlKemDecapParams extends MlKemEncapParams {
  readonly decompressU: (u: Poly[], a: Uint8Array) => void;
  readonly decompressV: (v: Poly, a: Uint8Array) => void;
}

/** The size of an encapsulation key. */
export function pkSizeOf(p: MlKemParams): number {
  return 384 * p.k + 32;
}

/** The size of a decapsulation key in the expanded form. */
export function skSizeOf(p: MlKemParams): number {
  return 768 * p.k + 96;
}

/** The size of a ciphertext. */
export function ctSizeOf(p: MlKemParams): number {
  return 32 * (p.du * p.k + p.dv);
}

export const ML_KEM_512_KEYGEN: MlKemParams = {
  name: "ML-KEM-512",
  k: 2,
  eta1: 3,
  du: 10,
  dv: 4,
  cbd1: cbd3,
};

export const ML_KEM_512_ENCAP: MlKemEncapParams = {
  name: "ML-KEM-512",
  k: 2,
  eta1: 3,
  du: 10,
  dv: 4,
  cbd1: cbd3,
  compressU: compressU10,
  compressV: compressV4,
};

export const ML_KEM_512_DECAP: MlKemDecapParams = {
  name: "ML-KEM-512",
  k: 2,
  eta1: 3,
  du: 10,
  dv: 4,
  cbd1: cbd3,
  compressU: compressU10,
  compressV: compressV4,
  decompressU: decompressU10,
  decompressV: decompressV4,
};

export const ML_KEM_768_KEYGEN: MlKemParams = {
  name: "ML-KEM-768",
  k: 3,
  eta1: 2,
  du: 10,
  dv: 4,
  cbd1: cbd2,
};

export const ML_KEM_768_ENCAP: MlKemEncapParams = {
  name: "ML-KEM-768",
  k: 3,
  eta1: 2,
  du: 10,
  dv: 4,
  cbd1: cbd2,
  compressU: compressU10,
  compressV: compressV4,
};

export const ML_KEM_768_DECAP: MlKemDecapParams = {
  name: "ML-KEM-768",
  k: 3,
  eta1: 2,
  du: 10,
  dv: 4,
  cbd1: cbd2,
  compressU: compressU10,
  compressV: compressV4,
  decompressU: decompressU10,
  decompressV: decompressV4,
};

export const ML_KEM_1024_KEYGEN: MlKemParams = {
  name: "ML-KEM-1024",
  k: 4,
  eta1: 2,
  du: 11,
  dv: 5,
  cbd1: cbd2,
};

export const ML_KEM_1024_ENCAP: MlKemEncapParams = {
  name: "ML-KEM-1024",
  k: 4,
  eta1: 2,
  du: 11,
  dv: 5,
  cbd1: cbd2,
  compressU: compressU11,
  compressV: compressV5,
};

export const ML_KEM_1024_DECAP: MlKemDecapParams = {
  name: "ML-KEM-1024",
  k: 4,
  eta1: 2,
  du: 11,
  dv: 5,
  cbd1: cbd2,
  compressU: compressU11,
  compressV: compressV5,
  decompressU: decompressU11,
  decompressV: decompressV5,
};
