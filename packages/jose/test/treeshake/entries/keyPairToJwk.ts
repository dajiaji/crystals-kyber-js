// What stores a key pair: its JWK.
import { keyPairToJwk, ML_DSA_65 } from "../../../mod.ts";

export function write(pk: Uint8Array, sk: Uint8Array): unknown {
  return keyPairToJwk(ML_DSA_65, pk, sk);
}
