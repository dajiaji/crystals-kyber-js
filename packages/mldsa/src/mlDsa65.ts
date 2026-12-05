import type {
  MlDsaCreateOptions,
  MlDsaSignerInterface,
  MlDsaVerifierInterface,
} from "./interfaces.ts";
import {
  deriveKeyPair,
  expandPrivateKey,
  generateKeyPair,
} from "./mlDsaKeyGen.ts";
import { createSignerHandle } from "./mlDsaSigner.ts";
import { MlDsaVerifier } from "./mlDsaVerifier.ts";
import { ML_DSA_65 } from "./params.ts";

/**
 * Generates a key pair of ML-DSA-65 (NIST security category 3).
 *
 * The private key is the 32-octet seed of FIPS 204, and the public key is
 * 1952 octets in length.
 *
 * @returns A promise that resolves to a key pair [publicKey, privateKey].
 *
 * @example
 *
 * ```ts
 * import {
 *   createMlDsa65Signer,
 *   createMlDsa65Verifier,
 *   generateMlDsa65KeyPair,
 * } from "@webpqc/mldsa";
 *
 * const [pk, sk] = await generateMlDsa65KeyPair();
 *
 * const signer = await createMlDsa65Signer(sk);
 * const msg = new TextEncoder().encode("hello world");
 * const sig = await signer.sign(msg);
 * signer.destroy();
 *
 * const verifier = await createMlDsa65Verifier(pk);
 * const ok = await verifier.verify(sig, msg);
 * // ok === true
 * ```
 */
export function generateMlDsa65KeyPair(): Promise<[Uint8Array, Uint8Array]> {
  return generateKeyPair(ML_DSA_65);
}

/**
 * Derives a key pair of ML-DSA-65 deterministically from a 32-octet seed.
 *
 * The private key is a copy of the seed, as the seed is the private key.
 *
 * @param seed A 32-octet seed (`xi` in FIPS 204).
 * @returns A promise that resolves to a key pair [publicKey, privateKey].
 */
export function deriveMlDsa65KeyPair(
  seed: Uint8Array,
): Promise<[Uint8Array, Uint8Array]> {
  return deriveKeyPair(ML_DSA_65, seed);
}

/**
 * Expands a private key of ML-DSA-65, which is a 32-octet seed, to the
 * expanded form of FIPS 204 (`skEncode`), which is 4032 octets in length.
 *
 * It is for interoperability with an implementation which needs the
 * expanded form. {@link createMlDsa65Signer} accepts both of them.
 *
 * @param seed A 32-octet seed (`xi` in FIPS 204).
 * @returns A promise that resolves to the private key in the expanded form.
 */
export function expandMlDsa65PrivateKey(seed: Uint8Array): Promise<Uint8Array> {
  return expandPrivateKey(ML_DSA_65, seed);
}

/**
 * Creates an ML-DSA-65 (NIST security category 3) signer which holds a
 * private key.
 *
 * The signature is 3309 octets in length. Call `destroy()` of the signer
 * to erase the private key which it holds, when it is no longer needed.
 *
 * @param sk A private key: a 32-octet seed, or a private key in the
 *   expanded form of FIPS 204 (4032 octets).
 * @param opts Options: see {@link MlDsaCreateOptions}.
 * @returns A promise that resolves to an {@link MlDsaSignerInterface} instance.
 *
 * @example
 *
 * ```ts
 * import { createMlDsa65Signer, generateMlDsa65KeyPair } from "@webpqc/mldsa";
 *
 * const [_pk, sk] = await generateMlDsa65KeyPair();
 * const signer = await createMlDsa65Signer(sk);
 * const sig = await signer.sign(new TextEncoder().encode("hello world"));
 * signer.destroy();
 * ```
 */
export function createMlDsa65Signer(
  sk: Uint8Array,
  opts?: MlDsaCreateOptions,
): Promise<MlDsaSignerInterface> {
  return createSignerHandle(ML_DSA_65, sk, opts);
}

/**
 * Creates an ML-DSA-65 (NIST security category 3) verifier which holds a
 * public key.
 *
 * An application which uses only this does not bundle the code for key
 * generation and signing.
 *
 * @param pk A public key (1952 octets).
 * @param opts Options: see {@link MlDsaCreateOptions}.
 * @returns A promise that resolves to an {@link MlDsaVerifierInterface} instance.
 *
 * @example
 *
 * ```ts
 * import { createMlDsa65Verifier } from "@webpqc/mldsa";
 *
 * async function verify(pk: Uint8Array, sig: Uint8Array, msg: Uint8Array) {
 *   const verifier = await createMlDsa65Verifier(pk);
 *   return await verifier.verify(sig, msg);
 * }
 * ```
 */
export function createMlDsa65Verifier(
  pk: Uint8Array,
  opts?: MlDsaCreateOptions,
): Promise<MlDsaVerifierInterface> {
  return MlDsaVerifier._create(ML_DSA_65, pk, opts);
}
