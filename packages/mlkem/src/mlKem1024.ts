import type {
  MlKemCreateOptions,
  MlKemDecapsulatorInterface,
  MlKemEncapsulatorInterface,
} from "./interfaces.ts";
import { MlKemDecapsulator } from "./mlKemDecapsulator.ts";
import { MlKemEncapsulator } from "./mlKemEncapsulator.ts";
import {
  deriveKeyPair,
  expandPrivateKey,
  generateKeyPair,
} from "./mlKemKeyGen.ts";
import {
  ML_KEM_1024_DECAP,
  ML_KEM_1024_ENCAP,
  ML_KEM_1024_KEYGEN,
} from "./params.ts";

/**
 * Generates a key pair of ML-KEM-1024 (NIST security category 5).
 *
 * The private key is the 64-octet seed of FIPS 203 (`d || z`), and the public
 * key is 1568 octets in length.
 *
 * @returns A promise that resolves to a key pair [publicKey, privateKey].
 *
 * @example
 *
 * ```ts
 * import {
 *   createMlKem1024Decapsulator,
 *   createMlKem1024Encapsulator,
 *   generateMlKem1024KeyPair,
 * } from "@webpqc/mlkem";
 *
 * const [pk, sk] = await generateMlKem1024KeyPair();
 *
 * const encapsulator = await createMlKem1024Encapsulator(pk);
 * const [ct, ssS] = await encapsulator.encap();
 *
 * const decapsulator = await createMlKem1024Decapsulator(sk);
 * const ssR = await decapsulator.decap(ct);
 * decapsulator.destroy();
 * // ssS and ssR contain the same bytes
 * ```
 */
export function generateMlKem1024KeyPair(): Promise<[Uint8Array, Uint8Array]> {
  return generateKeyPair(ML_KEM_1024_KEYGEN);
}

/**
 * Derives a key pair of ML-KEM-1024 deterministically from a 64-octet seed.
 *
 * The private key is a copy of the seed, as the seed is the private key.
 *
 * @param seed A 64-octet seed (`d || z` in FIPS 203).
 * @returns A promise that resolves to a key pair [publicKey, privateKey].
 */
export function deriveMlKem1024KeyPair(
  seed: Uint8Array,
): Promise<[Uint8Array, Uint8Array]> {
  return deriveKeyPair(ML_KEM_1024_KEYGEN, seed);
}

/**
 * Expands a private key of ML-KEM-1024, which is a 64-octet seed, to the
 * decapsulation key of FIPS 203, which is 3168 octets in length.
 *
 * It is for interoperability with an implementation which needs the
 * expanded form. {@link createMlKem1024Decapsulator} accepts both of them.
 *
 * @param seed A 64-octet seed (`d || z` in FIPS 203).
 * @returns A promise that resolves to the private key in the expanded form.
 */
export function expandMlKem1024PrivateKey(
  seed: Uint8Array,
): Promise<Uint8Array> {
  return expandPrivateKey(ML_KEM_1024_KEYGEN, seed);
}

/**
 * Creates an ML-KEM-1024 (NIST security category 5) encapsulator which
 * holds a public key.
 *
 * The ciphertext is 1568 octets in length, and the shared secret 32 octets.
 *
 * @param pk A public key (1568 octets).
 * @param opts Options: see {@link MlKemCreateOptions}.
 * @returns A promise that resolves to an {@link MlKemEncapsulatorInterface} instance.
 *
 * @example
 *
 * ```ts
 * import { createMlKem1024Encapsulator } from "@webpqc/mlkem";
 *
 * async function encap(pk: Uint8Array) {
 *   const encapsulator = await createMlKem1024Encapsulator(pk);
 *   const [ct, ss] = await encapsulator.encap();
 *   return { ct, ss };
 * }
 * ```
 */
export function createMlKem1024Encapsulator(
  pk: Uint8Array,
  opts?: MlKemCreateOptions,
): Promise<MlKemEncapsulatorInterface> {
  return MlKemEncapsulator._create(ML_KEM_1024_ENCAP, pk, opts);
}

/**
 * Creates an ML-KEM-1024 (NIST security category 5) decapsulator which
 * holds a private key.
 *
 * Call `destroy()` of the decapsulator to erase the private key which it
 * holds, when it is no longer needed.
 *
 * @param sk A private key: a 64-octet seed, or a decapsulation key of
 *   FIPS 203 (3168 octets).
 * @param opts Options: see {@link MlKemCreateOptions}.
 * @returns A promise that resolves to an {@link MlKemDecapsulatorInterface} instance.
 *
 * @example
 *
 * ```ts
 * import {
 *   createMlKem1024Decapsulator,
 *   createMlKem1024Encapsulator,
 *   generateMlKem1024KeyPair,
 * } from "@webpqc/mlkem";
 *
 * const [pk, sk] = await generateMlKem1024KeyPair();
 * const [ct, _ss] = await (await createMlKem1024Encapsulator(pk)).encap();
 * const decapsulator = await createMlKem1024Decapsulator(sk);
 * const ss = await decapsulator.decap(ct);
 * decapsulator.destroy();
 * ```
 */
export function createMlKem1024Decapsulator(
  sk: Uint8Array,
  opts?: MlKemCreateOptions,
): Promise<MlKemDecapsulatorInterface> {
  return MlKemDecapsulator._create(ML_KEM_1024_DECAP, sk, opts);
}

/**
 * Generates a key pair of ML-KEM-1024 (NIST security category 5), and
 * creates a decapsulator which holds its private key: for a key pair which
 * is used and thrown away.
 *
 * It keeps the private key as key generation leaves it, where
 * {@link createMlKem1024Decapsulator} derives it from the seed again after
 * {@link generateMlKem1024KeyPair}, and the private key never leaves the
 * decapsulator. Use those to store or to transfer a private key.
 *
 * @param opts Options: see {@link MlKemCreateOptions}.
 * @returns A promise that resolves to [publicKey, decapsulator]. The public
 *   key is 1568 octets in length.
 *
 * @example
 *
 * ```ts
 * import {
 *   createMlKem1024Encapsulator,
 *   generateMlKem1024Decapsulator,
 * } from "@webpqc/mlkem";
 *
 * const [pk, decapsulator] = await generateMlKem1024Decapsulator();
 *
 * // The peer, which is given pk, sends ct back.
 * const [ct, ssS] = await (await createMlKem1024Encapsulator(pk)).encap();
 *
 * const ssR = await decapsulator.decap(ct);
 * decapsulator.destroy();
 * // ssS and ssR contain the same bytes
 * ```
 */
export function generateMlKem1024Decapsulator(
  opts?: MlKemCreateOptions,
): Promise<[Uint8Array, MlKemDecapsulatorInterface]> {
  return MlKemDecapsulator._generate(ML_KEM_1024_DECAP, opts);
}
