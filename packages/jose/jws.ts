/**
 * JWSs in the JWS Compact Serialization (RFC 7515) which are signed with
 * ML-DSA (RFC 9964) or SLH-DSA, by a signer and a verifier which have the
 * key and the name of the algorithm.
 *
 * @example
 *
 * ```ts
 * import { signJws, verifyJws } from "@webpqc/jose/jws";
 * import {
 *   createMlDsa65Signer,
 *   createMlDsa65Verifier,
 *   generateMlDsa65KeyPair,
 * } from "@webpqc/mldsa";
 *
 * const [pk, sk] = await generateMlDsa65KeyPair();
 *
 * const signer = await createMlDsa65Signer(sk);
 * const jws = await signJws(signer, new TextEncoder().encode("hello world"));
 * signer.destroy();
 *
 * const verifier = await createMlDsa65Verifier(pk);
 * const { payload } = await verifyJws(verifier, jws);
 * ```
 *
 * @module
 */

export { JoseError } from "./src/errors.ts";
export type {
  JwsHeader,
  JwsHeaderParameters,
  JwsSigner,
  JwsSignOptions,
  JwsVerifier,
  JwsVerifyResult,
} from "./src/jws/types.ts";
export { signJws } from "./src/jws/sign.ts";
export { verifyJws } from "./src/jws/verify.ts";
export { decodeJwsHeader } from "./src/jws/decode.ts";
