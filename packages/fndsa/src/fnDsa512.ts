import { createSignerHandle } from "./fnDsaSigner.ts";
import { FnDsaVerifier } from "./fnDsaVerifier.ts";
import type {
  FnDsaCreateOptions,
  FnDsaSignerInterface,
  FnDsaVerifierInterface,
} from "./interfaces.ts";
import { deriveKeyPair, generateKeyPair } from "./fnDsaKeyGen.ts";
import { FN_DSA_512 } from "./params.ts";

/**
 * Generates a key pair of FN-DSA-512 (NIST security category 1).
 *
 * The public key is 897 octets in length, and the private key 1281 octets.
 *
 * @returns A promise that resolves to a key pair [publicKey, privateKey].
 *
 * @example
 *
 * ```ts
 * import {
 *   createFnDsa512Signer,
 *   createFnDsa512Verifier,
 *   generateFnDsa512KeyPair,
 * } from "@webpqc/fndsa";
 *
 * const [pk, sk] = await generateFnDsa512KeyPair();
 *
 * const signer = await createFnDsa512Signer(sk);
 * const msg = new TextEncoder().encode("hello world");
 * const sig = await signer.sign(msg);
 * signer.destroy();
 *
 * const verifier = await createFnDsa512Verifier(pk);
 * const ok = await verifier.verify(sig, msg);
 * // ok === true
 * ```
 */
export function generateFnDsa512KeyPair(): Promise<[Uint8Array, Uint8Array]> {
  return generateKeyPair(FN_DSA_512);
}

/**
 * Derives a key pair of FN-DSA-512 deterministically from a 48-octet seed.
 *
 * Unlike the other packages of webpqc, the private key is not the seed: it
 * is the encoded private key (1281 octets), as key generation takes much
 * longer than decoding a key.
 *
 * @param seed A 48-octet seed.
 * @returns A promise that resolves to a key pair [publicKey, privateKey].
 */
export function deriveFnDsa512KeyPair(
  seed: Uint8Array,
): Promise<[Uint8Array, Uint8Array]> {
  return deriveKeyPair(FN_DSA_512, seed);
}

/**
 * Creates an FN-DSA-512 (NIST security category 1) signer which holds a
 * private key.
 *
 * The signature is 666 octets in length. Call `destroy()` of the signer to
 * erase the private key which it holds, when it is no longer needed.
 *
 * @param sk A private key (1281 octets).
 * @param opts Options: see {@link FnDsaCreateOptions}.
 * @returns A promise that resolves to an {@link FnDsaSignerInterface} instance.
 *
 * @example
 *
 * ```ts
 * import { createFnDsa512Signer, generateFnDsa512KeyPair } from "@webpqc/fndsa";
 *
 * const [_pk, sk] = await generateFnDsa512KeyPair();
 * const signer = await createFnDsa512Signer(sk);
 * const sig = await signer.sign(new TextEncoder().encode("hello world"));
 * signer.destroy();
 * ```
 */
export function createFnDsa512Signer(
  sk: Uint8Array,
  opts?: FnDsaCreateOptions,
): Promise<FnDsaSignerInterface> {
  return createSignerHandle(FN_DSA_512, sk, opts);
}

/**
 * Creates an FN-DSA-512 (NIST security category 1) verifier which holds a
 * public key.
 *
 * An application which uses only this does not bundle the code for key
 * generation and signing.
 *
 * @param pk A public key (897 octets).
 * @param opts Options: see {@link FnDsaCreateOptions}.
 * @returns A promise that resolves to an {@link FnDsaVerifierInterface} instance.
 *
 * @example
 *
 * ```ts
 * import { createFnDsa512Verifier } from "@webpqc/fndsa";
 *
 * async function verify(pk: Uint8Array, sig: Uint8Array, msg: Uint8Array) {
 *   const verifier = await createFnDsa512Verifier(pk);
 *   return await verifier.verify(sig, msg);
 * }
 * ```
 */
export function createFnDsa512Verifier(
  pk: Uint8Array,
  opts?: FnDsaCreateOptions,
): Promise<FnDsaVerifierInterface> {
  return FnDsaVerifier._create(FN_DSA_512, pk, opts);
}
