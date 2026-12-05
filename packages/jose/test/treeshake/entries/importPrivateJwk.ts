// What a signer needs: the private key of a JWK.
import { importPrivateJwk, ML_DSA_65 } from "../../../mod.ts";

export function read(jwk: unknown): Uint8Array {
  return importPrivateJwk(ML_DSA_65, jwk);
}
