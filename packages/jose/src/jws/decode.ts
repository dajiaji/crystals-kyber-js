import { headerOf, partsOf } from "./parse.ts";

/**
 * Decodes the JWS Protected Header of a JWS in the JWS Compact Serialization
 * (RFC 7515), without verifying the signature.
 *
 * It is for what has to be known before the JWS is verified: which key it
 * is signed with ("kid"), and with which algorithm ("alg"). The header is
 * not to be trusted otherwise: it is whatever the one who made the JWS put
 * in it, and {@link verifyJws} gives it again once the signature is
 * verified.
 *
 * It checks only that the JWS has three parts, and that the first one is the
 * base64url encoding of a JSON object in UTF-8. No parameter is checked, so
 * check the type of one before using it.
 *
 * @param jws The JWS.
 * @returns The JWS Protected Header.
 * @throws {JoseError} if the JWS has no such header.
 *
 * @example
 *
 * ```ts
 * import { decodeJwsHeader, verifyJws } from "@webpqc/jose";
 * import { createMlDsa65Verifier } from "@webpqc/mldsa";
 *
 * async function verify(keys: Map<string, Uint8Array>, jws: string) {
 *   const { kid } = decodeJwsHeader(jws);
 *   const pk = typeof kid === "string" ? keys.get(kid) : undefined;
 *   if (pk === undefined) {
 *     throw new Error("unknown key");
 *   }
 *   const verifier = await createMlDsa65Verifier(pk);
 *   return await verifyJws(verifier, jws);
 * }
 * ```
 */
export function decodeJwsHeader(jws: string): Record<string, unknown> {
  return headerOf(partsOf(jws)[0]);
}
