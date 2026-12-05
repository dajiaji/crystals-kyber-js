import { JoseError } from "../errors.ts";

/**
 * Rejects a header which tells that the payload is not base64url encoded
 * (the header parameter "b64" of RFC 7797), which this package does not
 * support.
 *
 * The signature of such a JWS is over the payload as it is, so a JWS which
 * has it must not be taken for one of an encoded payload, nor be made with
 * one: the payload would be another (RFC 7797, Section 8).
 *
 * @param header The JWS Protected Header.
 * @throws {JoseError} if "b64" is present and is not true.
 */
export function checkB64(header: Record<string, unknown>): void {
  if (header.b64 !== undefined && header.b64 !== true) {
    throw new JoseError('"b64" must be true if present');
  }
}
