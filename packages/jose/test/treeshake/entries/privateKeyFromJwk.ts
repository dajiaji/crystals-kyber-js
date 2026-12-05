// What a signer needs: the private key of a JWK.
import { ML_DSA_65, privateKeyFromJwk } from "../../../mod.ts";

export function read(jwk: unknown): Uint8Array {
  return privateKeyFromJwk(ML_DSA_65, jwk);
}
