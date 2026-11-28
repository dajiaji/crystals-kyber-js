import type {
  SlhDsaSignerInterface,
  SlhDsaVerifierInterface,
} from "./interfaces.ts";
import { SLH_DSA_SHAKE_256S } from "./params.ts";
import { SlhDsaSigner } from "./slhDsaSigner.ts";
import { SlhDsaVerifier } from "./slhDsaVerifier.ts";

/**
 * Creates a pre-initialized SLH-DSA-SHAKE-256s (NIST security category 5,
 * small signatures) signer with synchronous key generation and signing.
 *
 * The public key, the private key and the signature are 64, 128 and
 * 29792 octets in length respectively.
 *
 * @returns A promise that resolves to an {@link SlhDsaSignerInterface} instance.
 *
 * @example
 *
 * ```ts
 * import {
 *   createSlhDsaShake256sSigner,
 *   createSlhDsaShake256sVerifier,
 * } from "@webpqc/slhdsa";
 *
 * const signer = await createSlhDsaShake256sSigner();
 * const [pk, sk] = signer.generateKeyPair();                 // sync
 *
 * const msg = new TextEncoder().encode("hello world");
 * const sig = signer.sign(sk, msg);                          // sync
 *
 * const verifier = await createSlhDsaShake256sVerifier();
 * const ok = verifier.verify(pk, sig, msg);                  // sync
 * // ok === true
 * ```
 */
export function createSlhDsaShake256sSigner(): Promise<
  SlhDsaSignerInterface
> {
  return SlhDsaSigner._create(SLH_DSA_SHAKE_256S);
}

/**
 * Creates a pre-initialized SLH-DSA-SHAKE-256s (NIST security category 5,
 * small signatures) verifier with synchronous verification.
 *
 * An application which uses only this does not bundle the code for key
 * generation and signing.
 *
 * @returns A promise that resolves to an {@link SlhDsaVerifierInterface} instance.
 *
 * @example
 *
 * ```ts
 * import { createSlhDsaShake256sVerifier } from "@webpqc/slhdsa";
 *
 * async function verify(pk: Uint8Array, sig: Uint8Array, msg: Uint8Array) {
 *   const verifier = await createSlhDsaShake256sVerifier();
 *   return verifier.verify(pk, sig, msg);                    // sync
 * }
 * ```
 */
export function createSlhDsaShake256sVerifier(): Promise<
  SlhDsaVerifierInterface
> {
  return SlhDsaVerifier._create(SLH_DSA_SHAKE_256S);
}
