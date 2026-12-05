import { JoseError } from "./errors.ts";

/**
 * Checks that "alg" of a JWK or of a JWS header is the one of the algorithm.
 *
 * @param params The JWK or the header, of which nothing is checked yet.
 * @param alg The value of "alg" of the algorithm.
 * @throws {JoseError} if "alg" is not the one of the algorithm.
 */
export function checkAlg(params: Record<string, unknown>, alg: string): void {
  // One without "alg" is rejected whatever the algorithm is given as: an
  // algorithm which has no name, from a caller without the types, would be
  // equal to it.
  const name = params.alg;
  if (typeof name !== "string") {
    throw new JoseError('"alg" must be a string');
  }
  if (name !== alg) {
    throw new JoseError(`"alg" must be "${alg}"`);
  }
}
