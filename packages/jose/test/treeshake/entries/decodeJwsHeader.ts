// What chooses the key of a token: the header of a JWS.
import { decodeJwsHeader } from "../../../mod.ts";

export function keyOf(jws: string): unknown {
  return decodeJwsHeader(jws).kid;
}
