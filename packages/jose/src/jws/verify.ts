import { checkAlg } from "../alg.ts";
import { decodeBase64Url } from "../base64url/decode.ts";
import { JoseError } from "../errors.ts";
import { checkB64 } from "./b64.ts";
import { headerOf, partsOf } from "./parse.ts";
import type { JwsHeader, JwsVerifier, JwsVerifyResult } from "./types.ts";

/**
 * Verifies a JWS in the JWS Compact Serialization (RFC 7515), and gives its
 * header and its payload.
 *
 * The JWS has to be signed with the algorithm of the verifier: "alg" of the
 * header is checked against the one of the verifier, and never chooses how
 * the JWS is verified. The signature is verified by the verifier, which has
 * the public key and the name of its algorithm, e.g. the one which
 * `createMlDsa65Verifier` of `@webpqc/mldsa` creates.
 *
 * It checks that the JWS has three parts, that the header is the base64url
 * encoding of a JSON object in UTF-8 whose "alg" is the one of the verifier,
 * and that the payload and the signature are in base64url, each with no
 * padding and no other character. A JWS whose header has "crit" is
 * rejected, as the function understands no extension, and so is one whose
 * "b64" is not true (RFC 7797). The other header parameters, such as "kid"
 * and "typ", are not checked, and the size of the signature is the
 * verifier's to check.
 *
 * @param verifier What verifies the signature with the public key: see
 *   {@link JwsVerifier}.
 * @param jws The JWS.
 * @returns A promise that resolves to the header and the payload of the JWS.
 * @throws {JoseError} if the JWS is not one of the algorithm of the
 *   verifier, which one of a verifier without "alg" is not either, or if its
 *   signature is not valid. What the verifier throws is thrown as it is.
 *
 * @example
 *
 * ```ts
 * import { ML_DSA_65, publicKeyFromJwk, verifyJws } from "@webpqc/jose";
 * import { createMlDsa65Verifier } from "@webpqc/mldsa";
 *
 * async function verify(jwk: unknown, jws: string) {
 *   const verifier = await createMlDsa65Verifier(
 *     publicKeyFromJwk(ML_DSA_65, jwk),
 *   );
 *   const { header, payload } = await verifyJws(verifier, jws);
 *   return { kid: header.kid, text: new TextDecoder().decode(payload) };
 * }
 * ```
 */
export async function verifyJws(
  verifier: JwsVerifier,
  jws: string,
): Promise<JwsVerifyResult> {
  const parts = partsOf(jws);
  const header = headerOf(parts[0]);
  // The algorithm is the one of the verifier, whatever the JWS says. One
  // which is not a string, from a caller without the types, needs no check
  // of its own: "alg" of a header is a string, which it is not equal to, so
  // such a verifier is asked to verify no JWS.
  checkAlg(header, verifier.alg);
  // The parameters which it lists have to be understood (RFC 7515, Section
  // 4.1.11), and none is.
  if (header.crit !== undefined) {
    throw new JoseError('"crit" is not supported');
  }
  checkB64(header);
  const payload = decodeBase64Url(parts[1]);
  // Of any size: the verifier knows the one of a signature of its algorithm.
  const sig = decodeBase64Url(parts[2]);
  if (payload === undefined || sig === undefined) {
    throw new JoseError("the payload and the signature must be in base64url");
  }
  // The JWS Signing Input (RFC 7515, Section 5.2), which is ASCII by now.
  const input = new TextEncoder().encode(`${parts[0]}.${parts[1]}`);
  // Nothing but true is a valid signature: not what is only truthy.
  if (await verifier.verify(sig, input) !== true) {
    throw new JoseError("the signature is not valid");
  }
  return { header: header as JwsHeader, payload };
}
