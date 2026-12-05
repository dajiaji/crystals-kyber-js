// The algorithms are plain literals, with no expression to evaluate, so that
// a bundler drops the ones which an application does not use.

import type { AkpAlgorithm } from "./types.ts";

/**
 * ML-KEM-512 (FIPS 203), as the Web Cryptography API represents its keys
 * (Modern Algorithms in the Web Cryptography API): "pub" is the encapsulation
 * key (800 octets), and "priv" is the 64-octet seed `d || z`, which is the
 * private key of `@webpqc/mlkem`.
 *
 * The value of "alg" is not registered for JOSE yet.
 */
export const ML_KEM_512: AkpAlgorithm<"ML-KEM-512"> = {
  alg: "ML-KEM-512",
  pubSize: 800,
  privSize: 64,
};

/**
 * ML-KEM-768 (FIPS 203), as the Web Cryptography API represents its keys
 * (Modern Algorithms in the Web Cryptography API): "pub" is the encapsulation
 * key (1184 octets), and "priv" is the 64-octet seed `d || z`, which is the
 * private key of `@webpqc/mlkem`.
 *
 * The value of "alg" is not registered for JOSE yet.
 */
export const ML_KEM_768: AkpAlgorithm<"ML-KEM-768"> = {
  alg: "ML-KEM-768",
  pubSize: 1184,
  privSize: 64,
};

/**
 * ML-KEM-1024 (FIPS 203), as the Web Cryptography API represents its keys
 * (Modern Algorithms in the Web Cryptography API): "pub" is the encapsulation
 * key (1568 octets), and "priv" is the 64-octet seed `d || z`, which is the
 * private key of `@webpqc/mlkem`.
 *
 * The value of "alg" is not registered for JOSE yet.
 */
export const ML_KEM_1024: AkpAlgorithm<"ML-KEM-1024"> = {
  alg: "ML-KEM-1024",
  pubSize: 1568,
  privSize: 64,
};
