// What a verifier needs: the public key of a JWK.
import { importPublicJwk, ML_DSA_65 } from "../../../mod.ts";

export function read(jwk: unknown): Uint8Array {
  return importPublicJwk(ML_DSA_65, jwk);
}
