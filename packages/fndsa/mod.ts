export { FnDsaError } from "./src/errors.ts";
export type {
  FnDsaCreateOptions,
  FnDsaSignerInterface,
  FnDsaVerifierInterface,
} from "./src/interfaces.ts";
export type { WebCryptoOption } from "./src/native.ts";
export {
  createFnDsa512Signer,
  createFnDsa512Verifier,
  deriveFnDsa512KeyPair,
  generateFnDsa512KeyPair,
} from "./src/fnDsa512.ts";
export {
  createFnDsa1024Signer,
  createFnDsa1024Verifier,
  deriveFnDsa1024KeyPair,
  generateFnDsa1024KeyPair,
} from "./src/fnDsa1024.ts";
