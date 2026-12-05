// What issues a token: a JWS of a payload.
import { type JwsSigner, signJws } from "../../../mod.ts";

export function issue(signer: JwsSigner, payload: Uint8Array): Promise<string> {
  return signJws(signer, payload);
}
