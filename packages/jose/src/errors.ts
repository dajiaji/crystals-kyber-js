/**
 * The error which the functions of this package throw for an invalid
 * argument, such as a JWK which is not the one of the algorithm.
 */
export class JoseError extends Error {
  public constructor(message: string) {
    super(message);
    // A literal, not `this.constructor.name`, which a minifier renames.
    this.name = "JoseError";
  }
}
