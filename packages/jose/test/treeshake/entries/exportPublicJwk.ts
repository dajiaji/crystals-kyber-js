// What publishes a public key: its JWK.
import { exportPublicJwk, ML_DSA_65 } from "../../../mod.ts";

export function write(pk: Uint8Array): unknown {
  return exportPublicJwk(ML_DSA_65, pk);
}
