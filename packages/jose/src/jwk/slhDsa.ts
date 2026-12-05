// The algorithms are plain literals, with no expression to evaluate, so that
// a bundler drops the ones which an application does not use.

import type { AkpAlgorithm } from "./types.ts";

// "pub" is the public key `PK.seed || PK.root` (2n octets), and "priv" is the
// private key `SK.seed || SK.prf || PK.seed || PK.root` (4n octets), where n
// is 16, 24 or 32 for the NIST security category 1, 3 or 5 (FIPS 205,
// Table 2). They are the keys of `@webpqc/slhdsa`.

/**
 * SLH-DSA-SHAKE-128s (FIPS 205), as the Web Cryptography API (Modern
 * Algorithms in the Web Cryptography API) and draft-ietf-cose-sphincs-plus
 * represent its keys: "pub" is the public key (32 octets), and "priv" is the
 * private key (64 octets).
 *
 * The value of "alg" is not registered for JOSE yet.
 */
export const SLH_DSA_SHAKE_128S: AkpAlgorithm<"SLH-DSA-SHAKE-128s"> = {
  alg: "SLH-DSA-SHAKE-128s",
  pubSize: 32,
  privSize: 64,
};

/**
 * SLH-DSA-SHAKE-128f (FIPS 205), as the Web Cryptography API represents its
 * keys (Modern Algorithms in the Web Cryptography API): "pub" is the public
 * key (32 octets), and "priv" is the private key (64 octets).
 *
 * The value of "alg" is not registered for JOSE yet.
 */
export const SLH_DSA_SHAKE_128F: AkpAlgorithm<"SLH-DSA-SHAKE-128f"> = {
  alg: "SLH-DSA-SHAKE-128f",
  pubSize: 32,
  privSize: 64,
};

/**
 * SLH-DSA-SHAKE-192s (FIPS 205), as the Web Cryptography API represents its
 * keys (Modern Algorithms in the Web Cryptography API): "pub" is the public
 * key (48 octets), and "priv" is the private key (96 octets).
 *
 * The value of "alg" is not registered for JOSE yet.
 */
export const SLH_DSA_SHAKE_192S: AkpAlgorithm<"SLH-DSA-SHAKE-192s"> = {
  alg: "SLH-DSA-SHAKE-192s",
  pubSize: 48,
  privSize: 96,
};

/**
 * SLH-DSA-SHAKE-192f (FIPS 205), as the Web Cryptography API represents its
 * keys (Modern Algorithms in the Web Cryptography API): "pub" is the public
 * key (48 octets), and "priv" is the private key (96 octets).
 *
 * The value of "alg" is not registered for JOSE yet.
 */
export const SLH_DSA_SHAKE_192F: AkpAlgorithm<"SLH-DSA-SHAKE-192f"> = {
  alg: "SLH-DSA-SHAKE-192f",
  pubSize: 48,
  privSize: 96,
};

/**
 * SLH-DSA-SHAKE-256s (FIPS 205), as the Web Cryptography API represents its
 * keys (Modern Algorithms in the Web Cryptography API): "pub" is the public
 * key (64 octets), and "priv" is the private key (128 octets).
 *
 * The value of "alg" is not registered for JOSE yet.
 */
export const SLH_DSA_SHAKE_256S: AkpAlgorithm<"SLH-DSA-SHAKE-256s"> = {
  alg: "SLH-DSA-SHAKE-256s",
  pubSize: 64,
  privSize: 128,
};

/**
 * SLH-DSA-SHAKE-256f (FIPS 205), as the Web Cryptography API represents its
 * keys (Modern Algorithms in the Web Cryptography API): "pub" is the public
 * key (64 octets), and "priv" is the private key (128 octets).
 *
 * The value of "alg" is not registered for JOSE yet.
 */
export const SLH_DSA_SHAKE_256F: AkpAlgorithm<"SLH-DSA-SHAKE-256f"> = {
  alg: "SLH-DSA-SHAKE-256f",
  pubSize: 64,
  privSize: 128,
};
