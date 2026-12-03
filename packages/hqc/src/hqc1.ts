import { HqcDecapsulator } from "./hqcDecapsulator.ts";
import { HqcEncapsulator } from "./hqcEncapsulator.ts";
import { deriveKeyPair, generateKeyPair } from "./hqcKeyGen.ts";
import type {
  HqcCreateOptions,
  HqcDecapsulatorInterface,
  HqcEncapsulatorInterface,
} from "./interfaces.ts";
import { HQC_1 } from "./params.ts";

/**
 * Generates a key pair of HQC-1 (NIST security category 1).
 *
 * The private key is the 32-octet seed which the key pair is derived from
 * (`seed_kem`: the compressed format of the HQC specifications), and the
 * public key is 2241 octets in length.
 *
 * @returns A promise that resolves to a key pair [publicKey, privateKey].
 *
 * @example
 *
 * ```ts
 * import {
 *   createHqc1Decapsulator,
 *   createHqc1Encapsulator,
 *   generateHqc1KeyPair,
 * } from "@webpqc/hqc";
 *
 * const [pk, sk] = await generateHqc1KeyPair();
 *
 * const encapsulator = await createHqc1Encapsulator(pk);
 * const [ct, ssS] = await encapsulator.encap();
 *
 * const decapsulator = await createHqc1Decapsulator(sk);
 * const ssR = await decapsulator.decap(ct);
 * decapsulator.destroy();
 * // ssS and ssR contain the same bytes
 * ```
 */
export function generateHqc1KeyPair(): Promise<[Uint8Array, Uint8Array]> {
  return generateKeyPair(HQC_1);
}

/**
 * Derives a key pair of HQC-1 deterministically from a 32-octet seed.
 *
 * The private key is a copy of the seed, as the seed is the private key.
 *
 * @param seed A 32-octet seed (`seed_kem` in the HQC specifications).
 * @returns A promise that resolves to a key pair [publicKey, privateKey].
 */
export function deriveHqc1KeyPair(
  seed: Uint8Array,
): Promise<[Uint8Array, Uint8Array]> {
  return deriveKeyPair(HQC_1, seed);
}

/**
 * Creates an HQC-1 (NIST security category 1) encapsulator which holds a
 * public key.
 *
 * The ciphertext is 4433 octets in length, and the shared secret 32 octets.
 *
 * @param pk A public key (2241 octets).
 * @param opts Options: see {@link HqcCreateOptions}.
 * @returns A promise that resolves to an {@link HqcEncapsulatorInterface} instance.
 *
 * @example
 *
 * ```ts
 * import { createHqc1Encapsulator } from "@webpqc/hqc";
 *
 * async function encap(pk: Uint8Array) {
 *   const encapsulator = await createHqc1Encapsulator(pk);
 *   const [ct, ss] = await encapsulator.encap();
 *   return { ct, ss };
 * }
 * ```
 */
export function createHqc1Encapsulator(
  pk: Uint8Array,
  opts?: HqcCreateOptions,
): Promise<HqcEncapsulatorInterface> {
  return HqcEncapsulator._create(HQC_1, pk, opts);
}

/**
 * Creates an HQC-1 (NIST security category 1) decapsulator which holds a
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
 *   createHqc1Decapsulator,
 *   createHqc1Encapsulator,
 *   generateHqc1KeyPair,
 * } from "@webpqc/hqc";
 *
 * const [pk, sk] = await generateHqc1KeyPair();
 * const [ct, _ss] = await (await createHqc1Encapsulator(pk)).encap();
 * const decapsulator = await createHqc1Decapsulator(sk);
 * const ss = await decapsulator.decap(ct);
 * decapsulator.destroy();
 * ```
 */
export function createHqc1Decapsulator(
  sk: Uint8Array,
  opts?: HqcCreateOptions,
): Promise<HqcDecapsulatorInterface> {
  return HqcDecapsulator._create(HQC_1, sk, opts);
}

/**
 * Generates a key pair of HQC-1 (NIST security category 1), and creates a
 * decapsulator which holds its private key: for a key pair which is used and
 * thrown away.
 *
 * It keeps the private key as key generation leaves it, where
 * {@link createHqc1Decapsulator} derives it from the seed again after
 * {@link generateHqc1KeyPair}, and the private key never leaves the
 * decapsulator. Use those to store or to transfer a private key.
 *
 * @param opts Options: see {@link HqcCreateOptions}.
 * @returns A promise that resolves to [publicKey, decapsulator]. The public
 *   key is 2241 octets in length.
 *
 * @example
 *
 * ```ts
 * import {
 *   createHqc1Encapsulator,
 *   generateHqc1Decapsulator,
 * } from "@webpqc/hqc";
 *
 * const [pk, decapsulator] = await generateHqc1Decapsulator();
 *
 * // The peer, which is given pk, sends ct back.
 * const [ct, ssS] = await (await createHqc1Encapsulator(pk)).encap();
 *
 * const ssR = await decapsulator.decap(ct);
 * decapsulator.destroy();
 * // ssS and ssR contain the same bytes
 * ```
 */
export function generateHqc1Decapsulator(
  opts?: HqcCreateOptions,
): Promise<[Uint8Array, HqcDecapsulatorInterface]> {
  return HqcDecapsulator._generate(HQC_1, opts);
}
