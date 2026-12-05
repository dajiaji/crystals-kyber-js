// What accepts a token: the payload of a JWS which is verified.
import { type JwsVerifier, verifyJws } from "../../../mod.ts";

export async function accept(
  verifier: JwsVerifier,
  jws: string,
): Promise<Uint8Array> {
  return (await verifyJws(verifier, jws)).payload;
}
