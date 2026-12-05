// The encoder and the decoder are separate modules, and have nothing but
// function declarations: an application which only reads JWKs does not bundle
// the encoder, and the one which only writes them the decoder.

import { encodedLength } from "./length.ts";

/**
 * Maps a 6-bit value to the code of its character in the URL and filename
 * safe alphabet (RFC 4648, Section 5).
 *
 * It is computed without a table and without a branch, so that neither a
 * memory access nor a jump depends on the value, which may be a part of a
 * private key.
 */
function charCodeOf(v: number): number {
  // "A"-"Z" are 65 + v. The others are shifted when v is beyond the range
  // before them: (x - v) >> 8 is -1 if v > x, and 0 otherwise.
  return v + 65 +
    (((25 - v) >> 8) & 6) - // "a"-"z": 71 + v
    (((51 - v) >> 8) & 75) - // "0"-"9": v - 4
    (((61 - v) >> 8) & 13) + // "-":     v - 17
    (((62 - v) >> 8) & 49); // "_":     v + 32
}

/**
 * Encodes the first `n` octets of `bytes` to base64url without padding
 * (RFC 7515, Section 2).
 *
 * @param bytes The octets to encode.
 * @param n The number of the octets, which is the caller's to validate.
 */
export function encodeBase64Url(bytes: Uint8Array, n: number): string {
  const out = new Uint8Array(encodedLength(n));
  let acc = 0;
  let bits = 0;
  let o = 0;
  for (let i = 0; i < n; i++) {
    acc = (acc << 8) | bytes[i];
    bits += 8;
    // Whether it runs once or twice depends on the position alone.
    while (bits >= 6) {
      bits -= 6;
      out[o++] = charCodeOf((acc >> bits) & 63);
    }
    acc &= (1 << bits) - 1;
  }
  if (bits > 0) {
    out[o] = charCodeOf((acc << (6 - bits)) & 63);
  }
  const encoded = new TextDecoder().decode(out);
  // The string cannot be erased, but this copy of it can.
  out.fill(0);
  return encoded;
}
