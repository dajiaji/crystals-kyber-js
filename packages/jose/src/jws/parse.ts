// What reads a JWS and what writes one are separate modules, as the ones for
// JWK are: an application which only verifies does not bundle what signs.

import { decodeBase64Url } from "../base64url/decode.ts";
import { JoseError } from "../errors.ts";

/**
 * Splits a JWS in the JWS Compact Serialization (RFC 7515, Section 7.1) into
 * its three parts, which are the header, the payload and the signature, each
 * still encoded.
 *
 * @param jws The JWS, which may be anything.
 * @throws {JoseError} if it is not a string of three parts.
 */
export function partsOf(jws: unknown): string[] {
  // No more than four parts are made out of it, however many it has.
  const parts = typeof jws === "string" ? jws.split(".", 4) : [];
  if (parts.length !== 3) {
    throw new JoseError("jws must be a string of three parts");
  }
  return parts;
}

/**
 * Decodes the JWS Protected Header: the first part of a JWS.
 *
 * @param encoded The header as it is in the JWS.
 * @returns The header, of which no parameter is checked.
 * @throws {JoseError} if it is not the base64url encoding of a JSON object
 *   in UTF-8.
 */
export function headerOf(encoded: string): Record<string, unknown> {
  let header: unknown;
  try {
    // What is not base64url is decoded to nothing, which is not JSON either.
    // With `fatal`, octets which are not UTF-8 are thrown for, and not
    // replaced: two values which differ in them, e.g. of "kid", would be
    // taken for the same. With `ignoreBOM`, a byte order mark is left where
    // it is, which is not JSON.
    header = JSON.parse(
      new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(
        decodeBase64Url(encoded),
      ),
    );
  } catch {
    // Not base64url, not UTF-8 or not JSON: rejected below.
  }
  if (typeof header !== "object" || header === null || Array.isArray(header)) {
    throw new JoseError("the header must be a JSON object in base64url");
  }
  return header as Record<string, unknown>;
}
