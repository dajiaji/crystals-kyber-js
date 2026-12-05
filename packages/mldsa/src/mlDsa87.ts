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
import { ML_DSA_87 } from "./params.ts";

/**
 * Generates a key pair of ML-DSA-87 (NIST security category 5).
 *
 * The private key is the 32-octet seed of FIPS 204, and the public key is
 * 2592 octets in length.
 *
 * @returns A promise that resolves to a key pair [publicKey, privateKey].
 *
 * @example
 *
 * ```ts
 * import {
 *   createMlDsa87Signer,
 *   createMlDsa87Verifier,
 *   generateMlDsa87KeyPair,
 * } from "@webpqc/mldsa";
 *
 * const [pk, sk] = await generateMlDsa87KeyPair();
 *
 * const signer = await createMlDsa87Signer(sk);
 * const msg = new TextEncoder().encode("hello world");
 * const sig = await signer.sign(msg);
 * signer.destroy();
 *
 * const verifier = await createMlDsa87Verifier(pk);
 * const ok = await verifier.verify(sig, msg);
 * // ok === true
 * ```
 */
export function generateMlDsa87KeyPair(): Promise<[Uint8Array, Uint8Array]> {
  return generateKeyPair(ML_DSA_87);
}

/**
 * Derives a key pair of ML-DSA-87 deterministically from a 32-octet seed.
 *
 * The private key is a copy of the seed, as the seed is the private key.
 *
 * @param seed A 32-octet seed (`xi` in FIPS 204).
 * @returns A promise that resolves to a key pair [publicKey, privateKey].
 */
export function deriveMlDsa87KeyPair(
  seed: Uint8Array,
): Promise<[Uint8Array, Uint8Array]> {
  return deriveKeyPair(ML_DSA_87, seed);
}

/**
 * Expands a private key of ML-DSA-87, which is a 32-octet seed, to the
 * expanded form of FIPS 204 (`skEncode`), which is 4896 octets in length.
 *
 * It is for interoperability with an implementation which needs the
 * expanded form. {@link createMlDsa87Signer} accepts both of them.
 *
 * @param seed A 32-octet seed (`xi` in FIPS 204).
 * @returns A promise that resolves to the private key in the expanded form.
 */
export function expandMlDsa87PrivateKey(seed: Uint8Array): Promise<Uint8Array> {
  return expandPrivateKey(ML_DSA_87, seed);
}

/**
 * Creates an ML-DSA-87 (NIST security category 5) signer which holds a
 * private key.
 *
 * The signature is 4627 octets in length. Call `destroy()` of the signer
 * to erase the private key which it holds, when it is no longer needed.
 *
 * @param sk A private key: a 32-octet seed, or a private key in the
 *   expanded form of FIPS 204 (4896 octets).
 * @param opts Options: see {@link MlDsaCreateOptions}.
 * @returns A promise that resolves to an {@link MlDsaSignerInterface} instance.
 *
 * @example
 *
 * ```ts
 * import { createMlDsa87Signer, generateMlDsa87KeyPair } from "@webpqc/mldsa";
 *
 * const [_pk, sk] = await generateMlDsa87KeyPair();
 * const signer = await createMlDsa87Signer(sk);
 * const sig = await signer.sign(new TextEncoder().encode("hello world"));
 * signer.destroy();
 * ```
 */
export function createMlDsa87Signer(
  sk: Uint8Array,
  opts?: MlDsaCreateOptions,
): Promise<MlDsaSignerInterface> {
  return createSignerHandle(ML_DSA_87, sk, opts);
}

/**
 * Creates an ML-DSA-87 (NIST security category 5) verifier which holds a
 * public key.
 *
 * An application which uses only this does not bundle the code for key
 * generation and signing.
 *
 * @param pk A public key (2592 octets).
 * @param opts Options: see {@link MlDsaCreateOptions}.
 * @returns A promise that resolves to an {@link MlDsaVerifierInterface} instance.
 *
 * @example
 *
 * ```ts
 * import { createMlDsa87Verifier } from "@webpqc/mldsa";
 *
 * async function verify(pk: Uint8Array, sig: Uint8Array, msg: Uint8Array) {
 *   const verifier = await createMlDsa87Verifier(pk);
 *   return await verifier.verify(sig, msg);
 * }
 * ```
 */
export function createMlDsa87Verifier(
  pk: Uint8Array,
  opts?: MlDsaCreateOptions,
): Promise<MlDsaVerifierInterface> {
  return MlDsaVerifier._create(ML_DSA_87, pk, opts);
}
