// What names a public key: its JWK Thumbprint.
import { jwkThumbprint, ML_DSA_65 } from "../../../mod.ts";

export function name(pk: Uint8Array): Promise<string> {
  return jwkThumbprint(ML_DSA_65, pk);
}
