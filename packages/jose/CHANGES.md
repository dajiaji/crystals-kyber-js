# Changes

## Version 0.0.1

Released 2026-12-05

- Add JWK: the functions `exportPublicJwk`, `exportPrivateJwk`,
  `importPublicJwk`, `importPrivateJwk` and `calculateJwkThumbprint` for the
  keys of ML-DSA (RFC 9964), ML-KEM and SLH-DSA (Modern Algorithms in the Web
  Cryptography API) as JWKs of the key type "AKP".
- Add JWS: the functions `signJws`, `verifyJws` and `decodeJwsHeader` for JWSs
  in the JWS Compact Serialization (RFC 7515) which are signed with ML-DSA
  (RFC 9964) or SLH-DSA, by a signer and a verifier which the application gives,
  such as the ones of `@webpqc/mldsa` and `@webpqc/slhdsa`. "alg" of a JWS is
  `alg` of the signer and of the verifier.
