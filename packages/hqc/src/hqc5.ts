import { HqcDecapsulator } from "./hqcDecapsulator.ts";
import { HqcEncapsulator } from "./hqcEncapsulator.ts";
import { deriveKeyPair, generateKeyPair } from "./hqcKeyGen.ts";
import type {
  HqcCreateOptions,
  HqcDecapsulatorInterface,
  HqcEncapsulatorInterface,
} from "./interfaces.ts";
import { HQC_5 } from "./params.ts";

/**
 * Generates a key pair of HQC-5 (NIST security category 5).
 *
 * The private key is the 32-octet seed which the key pair is derived from
 * (`seed_kem`: the compressed format of the HQC specifications), and the
 * public key is 7237 octets in length.
 *
 * @returns A promise that resolves to a key pair [publicKey, privateKey].
 *
 * @example
 *
 * ```ts
 * import {
 *   createHqc5Decapsulator,
 *   createHqc5Encapsulator,
 *   generateHqc5KeyPair,
 * } from "@webpqc/hqc";
 *
 * const [pk, sk] = await generateHqc5KeyPair();
 *
 * const encapsulator = await createHqc5Encapsulator(pk);
 * const [ct, ssS] = await encapsulator.encap();
 *
 * const decapsulator = await createHqc5Decapsulator(sk);
 * const ssR = await decapsulator.decap(ct);
 * decapsulator.destroy();
 * // ssS and ssR contain the same bytes
 * ```
 */
export function generateHqc5KeyPair(): Promise<[Uint8Array, Uint8Array]> {
  return generateKeyPair(HQC_5);
}

/**
 * Derives a key pair of HQC-5 deterministically from a 32-octet seed.
 *
 * The private key is a copy of the seed, as the seed is the private key.
 *
 * @param seed A 32-octet seed (`seed_kem` in the HQC specifications).
 * @returns A promise that resolves to a key pair [publicKey, privateKey].
 */
export function deriveHqc5KeyPair(
  seed: Uint8Array,
): Promise<[Uint8Array, Uint8Array]> {
  return deriveKeyPair(HQC_5, seed);
}

/**
 * Creates an HQC-5 (NIST security category 5) encapsulator which holds a
 * public key.
 *
 * The ciphertext is 14421 octets in length, and the shared secret 32 octets.
 *
 * @param pk A public key (7237 octets).
 * @param opts Options: see {@link HqcCreateOptions}.
 * @returns A promise that resolves to an {@link HqcEncapsulatorInterface} instance.
 *
 * @example
 *
 * ```ts
 * import { createHqc5Encapsulator } from "@webpqc/hqc";
 *
 * async function encap(pk: Uint8Array) {
 *   const encapsulator = await createHqc5Encapsulator(pk);
 *   const [ct, ss] = await encapsulator.encap();
 *   return { ct, ss };
 * }
 * ```
 */
export function createHqc5Encapsulator(
  pk: Uint8Array,
  opts?: HqcCreateOptions,
): Promise<HqcEncapsulatorInterface> {
  return HqcEncapsulator._create(HQC_5, pk, opts);
}

/**
 * Creates an HQC-5 (NIST security category 5) decapsulator which holds a
 * private key.
 *
 * Call `destroy()` of the decapsulator to erase the private key which it
 * holds, when it is no longer needed.
 *
 * @param sk A private key: a 32-octet seed.
 * @param opts Options: see {@link HqcCreateOptions}.
 * @returns A promise that resolves to an {@link HqcDecapsulatorInterface} instance.
 *
 * @example
 *
 * ```ts
 * import {
 *   createHqc5Decapsulator,
 *   createHqc5Encapsulator,
 *   generateHqc5KeyPair,
 * } from "@webpqc/hqc";
 *
 * const [pk, sk] = await generateHqc5KeyPair();
 * const [ct, _ss] = await (await createHqc5Encapsulator(pk)).encap();
 * const decapsulator = await createHqc5Decapsulator(sk);
 * const ss = await decapsulator.decap(ct);
 * decapsulator.destroy();
 * ```
 */
export function createHqc5Decapsulator(
  sk: Uint8Array,
  opts?: HqcCreateOptions,
): Promise<HqcDecapsulatorInterface> {
  return HqcDecapsulator._create(HQC_5, sk, opts);
}

/**
 * Generates a key pair of HQC-5 (NIST security category 5), and creates a
 * decapsulator which holds its private key: for a key pair which is used and
 * thrown away.
 *
 * It keeps the private key as key generation leaves it, where
 * {@link createHqc5Decapsulator} derives it from the seed again after
 * {@link generateHqc5KeyPair}, and the private key never leaves the
 * decapsulator. Use those to store or to transfer a private key.
 *
 * @param opts Options: see {@link HqcCreateOptions}.
 * @returns A promise that resolves to [publicKey, decapsulator]. The public
 *   key is 7237 octets in length.
 *
 * @example
 *
 * ```ts
 * import {
 *   createHqc5Encapsulator,
 *   generateHqc5Decapsulator,
 * } from "@webpqc/hqc";
 *
 * const [pk, decapsulator] = await generateHqc5Decapsulator();
 *
 * // The peer, which is given pk, sends ct back.
 * const [ct, ssS] = await (await createHqc5Encapsulator(pk)).encap();
 *
 * const ssR = await decapsulator.decap(ct);
 * decapsulator.destroy();
 * // ssS and ssR contain the same bytes
 * ```
 */
export function generateHqc5Decapsulator(
  opts?: HqcCreateOptions,
): Promise<[Uint8Array, HqcDecapsulatorInterface]> {
  return HqcDecapsulator._generate(HQC_5, opts);
}
