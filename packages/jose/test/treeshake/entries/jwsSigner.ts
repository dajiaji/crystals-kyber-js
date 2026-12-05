// A whole signer: the private key of a JWK, and a JWS which is signed with
// what the application makes of it.
import {
  importPrivateJwk,
  type JwsSigner,
  ML_DSA_65,
  signJws,
} from "../../../mod.ts";

export async function issue(
  jwk: unknown,
  create: (sk: Uint8Array) => Promise<JwsSigner>,
  payload: Uint8Array,
): Promise<string> {
  const signer = await create(importPrivateJwk(ML_DSA_65, jwk));
  return await signJws(signer, payload);
}
