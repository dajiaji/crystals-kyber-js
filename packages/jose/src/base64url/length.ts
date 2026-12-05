/**
 * The length of the base64url encoding, without padding, of `n` octets.
 */
export function encodedLength(n: number): number {
  return Math.ceil(n * 4 / 3);
}
