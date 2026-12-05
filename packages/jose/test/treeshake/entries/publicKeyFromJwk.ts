// What a verifier needs: the public key of a JWK.
import { ML_DSA_65, publicKeyFromJwk } from "../../../mod.ts";

export function read(jwk: unknown): Uint8Array {
  return publicKeyFromJwk(ML_DSA_65, jwk);
}
