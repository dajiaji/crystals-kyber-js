import { createSignerHandle } from "./fnDsaSigner.ts";
import { FnDsaVerifier } from "./fnDsaVerifier.ts";
import type {
  FnDsaCreateOptions,
  FnDsaSignerInterface,
  FnDsaVerifierInterface,
} from "./interfaces.ts";
import { deriveKeyPair, generateKeyPair } from "./fnDsaKeyGen.ts";
import { FN_DSA_1024 } from "./params.ts";

/**
 * Generates a key pair of FN-DSA-1024 (NIST security category 5).
 *
 * The public key is 1793 octets in length, and the private key 2305 octets.
 *
 * @returns A promise that resolves to a key pair [publicKey, privateKey].
 *
 * @example
 *
 * ```ts
 * import {
 *   createFnDsa1024Signer,
 *   createFnDsa1024Verifier,
 *   generateFnDsa1024KeyPair,
 * } from "@webpqc/fndsa";
 *
 * const [pk, sk] = await generateFnDsa1024KeyPair();
 *
 * const signer = await createFnDsa1024Signer(sk);
 * const msg = new TextEncoder().encode("hello world");
 * const sig = await signer.sign(msg);
 * signer.destroy();
 *
 * const verifier = await createFnDsa1024Verifier(pk);
 * const ok = await verifier.verify(sig, msg);
 * // ok === true
 * ```
 */
export function generateFnDsa1024KeyPair(): Promise<[Uint8Array, Uint8Array]> {
  return generateKeyPair(FN_DSA_1024);
}

/**
 * Derives a key pair of FN-DSA-1024 deterministically from a 48-octet seed.
 *
 * Unlike the other packages of webpqc, the private key is not the seed: it
 * is the encoded private key (2305 octets), as key generation takes much
 * longer than decoding a key.
 *
 * @param seed A 48-octet seed.
 * @returns A promise that resolves to a key pair [publicKey, privateKey].
 */
export function deriveFnDsa1024KeyPair(
  seed: Uint8Array,
): Promise<[Uint8Array, Uint8Array]> {
  return deriveKeyPair(FN_DSA_1024, seed);
}

/**
 * Creates an FN-DSA-1024 (NIST security category 5) signer which holds a
 * private key.
 *
 * The signature is 1280 octets in length. Call `destroy()` of the signer to
 * erase the private key which it holds, when it is no longer needed.
 *
 * @param sk A private key (2305 octets).
 * @param opts Options: see {@link FnDsaCreateOptions}.
 * @returns A promise that resolves to an {@link FnDsaSignerInterface} instance.
 *
 * @example
 *
 * ```ts
 * import { createFnDsa1024Signer, generateFnDsa1024KeyPair } from "@webpqc/fndsa";
 *
 * const [_pk, sk] = await generateFnDsa1024KeyPair();
 * const signer = await createFnDsa1024Signer(sk);
 * const sig = await signer.sign(new TextEncoder().encode("hello world"));
 * signer.destroy();
 * ```
 */
export function createFnDsa1024Signer(
  sk: Uint8Array,
  opts?: FnDsaCreateOptions,
): Promise<FnDsaSignerInterface> {
  return createSignerHandle(FN_DSA_1024, sk, opts);
}

/**
 * Creates an FN-DSA-1024 (NIST security category 5) verifier which holds a
 * public key.
 *
 * An application which uses only this does not bundle the code for key
 * generation and signing.
 *
 * @param pk A public key (1793 octets).
 * @param opts Options: see {@link FnDsaCreateOptions}.
 * @returns A promise that resolves to an {@link FnDsaVerifierInterface} instance.
 *
 * @example
 *
 * ```ts
 * import { createFnDsa1024Verifier } from "@webpqc/fndsa";
 *
 * async function verify(pk: Uint8Array, sig: Uint8Array, msg: Uint8Array) {
 *   const verifier = await createFnDsa1024Verifier(pk);
 *   return await verifier.verify(sig, msg);
 * }
 * ```
 */
export function createFnDsa1024Verifier(
  pk: Uint8Array,
  opts?: FnDsaCreateOptions,
): Promise<FnDsaVerifierInterface> {
  return FnDsaVerifier._create(FN_DSA_1024, pk, opts);
}
