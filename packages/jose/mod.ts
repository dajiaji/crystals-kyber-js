/**
 * JOSE (JSON Object Signing and Encryption) for post-quantum cryptography.
 *
 * It has what the modules `@webpqc/jose/jwk` and `@webpqc/jose/jws` have:
 *
 * - JWKs of the key type "AKP" (Algorithm Key Pair, RFC 9964) for the keys of
 *   ML-DSA, ML-KEM and SLH-DSA.
 * - JWSs in the JWS Compact Serialization (RFC 7515) which are signed with
 *   ML-DSA (RFC 9964) or SLH-DSA.
 *
 * @module
 */

export * from "./jwk.ts";
export * from "./jws.ts";
