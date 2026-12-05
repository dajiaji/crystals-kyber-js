// What names a public key: its JWK Thumbprint.
import { calculateJwkThumbprint, ML_DSA_65 } from "../../../mod.ts";

export function name(pk: Uint8Array): Promise<string> {
  return calculateJwkThumbprint(ML_DSA_65, pk);
}
