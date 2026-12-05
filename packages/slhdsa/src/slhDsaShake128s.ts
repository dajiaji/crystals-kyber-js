import type {
  SlhDsaCreateOptions,
  SlhDsaSignerInterface,
  SlhDsaVerifierInterface,
} from "./interfaces.ts";
import { SLH_DSA_SHAKE_128S } from "./params.ts";
import { deriveKeyPair, generateKeyPair } from "./slhDsaKeyGen.ts";
import { createSignerHandle } from "./slhDsaSigner.ts";
import { SlhDsaVerifier } from "./slhDsaVerifier.ts";

/**
 * Generates a key pair of SLH-DSA-SHAKE-128s (NIST security category 1,
 * small signatures).
 *
 * The public key and the private key are 32 and 64 octets in length
 * respectively.
 *
 * @returns A promise that resolves to a key pair [publicKey, privateKey].
 *
 * @example
 *
 * ```ts
 * import {
 *   createSlhDsaShake128sSigner,
 *   createSlhDsaShake128sVerifier,
 *   generateSlhDsaShake128sKeyPair,
 * } from "@webpqc/slhdsa";
 *
 * const [pk, sk] = await generateSlhDsaShake128sKeyPair();
 *
 * const signer = await createSlhDsaShake128sSigner(sk);
 * const msg = new TextEncoder().encode("hello world");
 * const sig = await signer.sign(msg);
 * signer.destroy();
 *
 * const verifier = await createSlhDsaShake128sVerifier(pk);
 * const ok = await verifier.verify(sig, msg);
 * // ok === true
 * ```
 */
export function generateSlhDsaShake128sKeyPair(): Promise<
  [Uint8Array, Uint8Array]
> {
  return generateKeyPair(SLH_DSA_SHAKE_128S);
}

/**
 * Derives a key pair of SLH-DSA-SHAKE-128s deterministically from a
 * 48-octet seed.
 *
 * @param seed A 48-octet seed (`SK.seed || SK.prf || PK.seed` in FIPS 205).
 * @returns A promise that resolves to a key pair [publicKey, privateKey].
 */
export function deriveSlhDsaShake128sKeyPair(
  seed: Uint8Array,
): Promise<[Uint8Array, Uint8Array]> {
  return deriveKeyPair(SLH_DSA_SHAKE_128S, seed);
}

/**
 * Creates an SLH-DSA-SHAKE-128s (NIST security category 1, small signatures)
 * signer which holds a private key.
 *
 * The signature is 7856 octets in length. Call `destroy()` of the signer
 * to erase the private key which it holds, when it is no longer needed.
 *
 * @param sk A private key (64 octets).
 * @param opts Options: see {@link SlhDsaCreateOptions}.
 * @returns A promise that resolves to an {@link SlhDsaSignerInterface} instance.
 */
export function createSlhDsaShake128sSigner(
  sk: Uint8Array,
  opts?: SlhDsaCreateOptions,
): Promise<SlhDsaSignerInterface> {
  return createSignerHandle(SLH_DSA_SHAKE_128S, sk, opts);
}

/**
 * Creates an SLH-DSA-SHAKE-128s (NIST security category 1, small signatures)
 * verifier which holds a public key.
 *
 * An application which uses only this does not bundle the code for key
 * generation and signing.
 *
 * @param pk A public key (32 octets).
 * @param opts Options: see {@link SlhDsaCreateOptions}.
 * @returns A promise that resolves to an {@link SlhDsaVerifierInterface} instance.
 *
 * @example
 *
 * ```ts
 * import { createSlhDsaShake128sVerifier } from "@webpqc/slhdsa";
 *
 * async function verify(pk: Uint8Array, sig: Uint8Array, msg: Uint8Array) {
 *   const verifier = await createSlhDsaShake128sVerifier(pk);
 *   return await verifier.verify(sig, msg);
 * }
 * ```
 */
export function createSlhDsaShake128sVerifier(
  pk: Uint8Array,
  opts?: SlhDsaCreateOptions,
): Promise<SlhDsaVerifierInterface> {
  return SlhDsaVerifier._create(SLH_DSA_SHAKE_128S, pk, opts);
}
