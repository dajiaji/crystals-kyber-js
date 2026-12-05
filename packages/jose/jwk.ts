/**
 * JWKs of the key type "AKP" (Algorithm Key Pair, RFC 9964) for the keys of
 * ML-DSA, ML-KEM and SLH-DSA.
 *
 * @example
 *
 * ```ts
 * import {
 *   exportPrivateJwk,
 *   ML_DSA_65,
 *   importPrivateJwk,
 *   importPublicJwk,
 *   exportPublicJwk,
 * } from "@webpqc/jose/jwk";
 * import { generateMlDsa65KeyPair } from "@webpqc/mldsa";
 *
 * const [pk, sk] = await generateMlDsa65KeyPair();
 *
 * const publicJwk = exportPublicJwk(ML_DSA_65, pk);
 * const privateJwk = exportPrivateJwk(ML_DSA_65, pk, sk);
 *
 * const pk2 = importPublicJwk(ML_DSA_65, publicJwk);
 * const sk2 = importPrivateJwk(ML_DSA_65, privateJwk);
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
export { exportPrivateJwk, exportPublicJwk } from "./src/jwk/encode.ts";
export { importPrivateJwk, importPublicJwk } from "./src/jwk/decode.ts";
export { calculateJwkThumbprint } from "./src/jwk/thumbprint.ts";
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
