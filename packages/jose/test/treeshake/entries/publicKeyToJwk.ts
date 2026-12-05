// What publishes a public key: its JWK.
import { ML_DSA_65, publicKeyToJwk } from "../../../mod.ts";

export function write(pk: Uint8Array): unknown {
  return publicKeyToJwk(ML_DSA_65, pk);
}
