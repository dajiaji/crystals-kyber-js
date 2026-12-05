// The algorithms are plain literals, with no expression to evaluate, so that
// a bundler drops the ones which an application does not use.

import type { AkpAlgorithm } from "./types.ts";

/**
 * ML-DSA-44 (FIPS 204), as RFC 9964 represents its keys: "pub" is the public
 * key (1312 octets), and "priv" is the 32-octet seed, which is the private
 * key of `@webpqc/mldsa`.
 */
export const ML_DSA_44: AkpAlgorithm<"ML-DSA-44"> = {
  alg: "ML-DSA-44",
  pubSize: 1312,
  privSize: 32,
};

/**
 * ML-DSA-65 (FIPS 204), as RFC 9964 represents its keys: "pub" is the public
 * key (1952 octets), and "priv" is the 32-octet seed, which is the private
 * key of `@webpqc/mldsa`.
 */
export const ML_DSA_65: AkpAlgorithm<"ML-DSA-65"> = {
  alg: "ML-DSA-65",
  pubSize: 1952,
  privSize: 32,
};

/**
 * ML-DSA-87 (FIPS 204), as RFC 9964 represents its keys: "pub" is the public
 * key (2592 octets), and "priv" is the 32-octet seed, which is the private
 * key of `@webpqc/mldsa`.
 */
export const ML_DSA_87: AkpAlgorithm<"ML-DSA-87"> = {
  alg: "ML-DSA-87",
  pubSize: 2592,
  privSize: 32,
};
