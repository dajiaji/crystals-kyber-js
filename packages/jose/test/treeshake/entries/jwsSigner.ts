// A whole signer: the private key of a JWK, and a JWS which is signed with
// what the application makes of it.
import {
  type JwsSigner,
  ML_DSA_65,
  privateKeyFromJwk,
  signJws,
} from "../../../mod.ts";

export async function issue(
  jwk: unknown,
  create: (sk: Uint8Array) => Promise<JwsSigner>,
  payload: Uint8Array,
): Promise<string> {
  const signer = await create(privateKeyFromJwk(ML_DSA_65, jwk));
  return await signJws(signer, payload);
}
