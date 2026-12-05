// A whole verifier: the key which the header of a JWS names, the public key
// of its JWK, and the payload of the JWS which is verified with what the
// application makes of it.
import {
  decodeJwsHeader,
  type JwsVerifier,
  ML_DSA_65,
  publicKeyFromJwk,
  verifyJws,
} from "../../../mod.ts";

export async function accept(
  jwks: Map<unknown, unknown>,
  create: (pk: Uint8Array) => Promise<JwsVerifier>,
  jws: string,
): Promise<Uint8Array> {
  const jwk = jwks.get(decodeJwsHeader(jws).kid);
  const verifier = await create(publicKeyFromJwk(ML_DSA_65, jwk));
  return (await verifyJws(verifier, jws)).payload;
}
