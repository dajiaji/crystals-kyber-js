/**
 * JWKs of the key type "AKP" (Algorithm Key Pair, RFC 9964) for the keys of
 * ML-DSA, ML-KEM and SLH-DSA.
 *
 * @example
 *
 * ```ts
 * import {
 *   keyPairToJwk,
 *   ML_DSA_65,
 *   privateKeyFromJwk,
 *   publicKeyFromJwk,
 *   publicKeyToJwk,
 * } from "@webpqc/jose/jwk";
 * import { generateMlDsa65KeyPair } from "@webpqc/mldsa";
 *
 * const [pk, sk] = await generateMlDsa65KeyPair();
 *
 * const publicJwk = publicKeyToJwk(ML_DSA_65, pk);
 * const privateJwk = keyPairToJwk(ML_DSA_65, pk, sk);
 *
 * const pk2 = publicKeyFromJwk(ML_DSA_65, publicJwk);
 * const sk2 = privateKeyFromJwk(ML_DSA_65, privateJwk);
 * ```
 *
 * @module
 */

export { JoseError } from "./src/errors.ts";
export type {
  AkpAlgorithm,
  AkpPrivateJwk,
  AkpPublicJwk,
  JwkCommonParameters,
} from "./src/jwk/types.ts";
export { keyPairToJwk, publicKeyToJwk } from "./src/jwk/encode.ts";
export { privateKeyFromJwk, publicKeyFromJwk } from "./src/jwk/decode.ts";
export { jwkThumbprint } from "./src/jwk/thumbprint.ts";
export type { JwkThumbprintOptions } from "./src/jwk/thumbprint.ts";
export { ML_DSA_44, ML_DSA_65, ML_DSA_87 } from "./src/jwk/mlDsa.ts";
export { ML_KEM_1024, ML_KEM_512, ML_KEM_768 } from "./src/jwk/mlKem.ts";
export {
  SLH_DSA_SHAKE_128F,
  SLH_DSA_SHAKE_128S,
  SLH_DSA_SHAKE_192F,
  SLH_DSA_SHAKE_192S,
  SLH_DSA_SHAKE_256F,
  SLH_DSA_SHAKE_256S,
} from "./src/jwk/slhDsa.ts";
