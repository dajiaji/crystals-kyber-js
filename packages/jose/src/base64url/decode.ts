// See the comment at the top of ./encode.ts.

/**
 * Maps the code of a character in the URL and filename safe alphabet
 * (RFC 4648, Section 5) to its 6-bit value, or to -1 for any other character.
 *
 * As the encoder, it is computed without a table and without a branch.
 */
function valueOf(c: number): number {
  // (lo - c) & (c - hi) is negative if and only if lo < c < hi, and >> 31
  // makes -1 out of it, and 0 out of anything else. c is a UTF-16 code unit,
  // or NaN beyond the end of the string, which the operators take for 0.
  return -1 +
    ((((64 - c) & (c - 91)) >> 31) & (c - 64)) + // "A"-"Z": c - 65
    ((((96 - c) & (c - 123)) >> 31) & (c - 70)) + // "a"-"z": c - 71
    ((((47 - c) & (c - 58)) >> 31) & (c + 5)) + // "0"-"9": c + 4
    ((((44 - c) & (c - 46)) >> 31) & 63) + // "-": 62
    ((((94 - c) & (c - 96)) >> 31) & 64); // "_": 63
}

/**
 * Decodes a base64url string without padding (RFC 7515, Section 2).
 *
 * It accepts nothing but the one encoding which the encoder gives for the
 * octets: no padding, no character out of the alphabet (so no white space),
 * and no bit set in the last character which is not a part of the octets.
 * Two strings therefore never decode to the same octets.
 *
 * @param encoded The string to decode.
 * @returns The octets, or `undefined` if the string is not valid.
 */
export function decodeBase64Url(encoded: string): Uint8Array | undefined {
  const m = encoded.length;
  // 3 octets are 4 characters, 2 are 3, and 1 is 2: nothing is 1 character.
  if (m % 4 === 1) {
    return undefined;
  }
  const out = new Uint8Array(Math.floor(m * 3 / 4));
  let acc = 0;
  let bits = 0;
  let o = 0;
  let invalid = 0;
  for (let i = 0; i < m; i++) {
    const v = valueOf(encoded.charCodeAt(i));
    // Negative from the first invalid character on.
    invalid |= v;
    acc = (acc << 6) | (v & 63);
    bits += 6;
    // Whether it runs depends on the position alone.
    if (bits >= 8) {
      bits -= 8;
      out[o++] = acc >> bits;
      acc &= (1 << bits) - 1;
    }
  }
  // What is left in acc are the bits of the last character which are not a
  // part of the octets.
  if (invalid < 0 || acc !== 0) {
    out.fill(0);
    return undefined;
  }
  return out;
}
