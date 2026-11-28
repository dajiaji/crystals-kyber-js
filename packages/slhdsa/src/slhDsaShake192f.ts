import type {
  SlhDsaSignerInterface,
  SlhDsaVerifierInterface,
} from "./interfaces.ts";
import { SLH_DSA_SHAKE_192F } from "./params.ts";
import { SlhDsaSigner } from "./slhDsaSigner.ts";
import { SlhDsaVerifier } from "./slhDsaVerifier.ts";

/**
 * Creates a pre-initialized SLH-DSA-SHAKE-192f (NIST security category 3,
 * fast signing) signer with synchronous key generation and signing.
 *
 * The public key, the private key and the signature are 48, 96 and
 * 35664 octets in length respectively.
 *
 * @returns A promise that resolves to an {@link SlhDsaSignerInterface} instance.
 *
 * @example
 *
 * ```ts
 * import {
 *   createSlhDsaShake192fSigner,
 *   createSlhDsaShake192fVerifier,
 * } from "@webpqc/slhdsa";
 *
 * const signer = await createSlhDsaShake192fSigner();
 * const [pk, sk] = signer.generateKeyPair();                 // sync
 *
 * const msg = new TextEncoder().encode("hello world");
 * const sig = signer.sign(sk, msg);                          // sync
 *
 * const verifier = await createSlhDsaShake192fVerifier();
 * const ok = verifier.verify(pk, sig, msg);                  // sync
 * // ok === true
 * ```
 */
export function createSlhDsaShake192fSigner(): Promise<
  SlhDsaSignerInterface
> {
  return SlhDsaSigner._create(SLH_DSA_SHAKE_192F);
}

/**
 * Creates a pre-initialized SLH-DSA-SHAKE-192f (NIST security category 3,
 * fast signing) verifier with synchronous verification.
 *
 * An application which uses only this does not bundle the code for key
 * generation and signing.
 *
 * @returns A promise that resolves to an {@link SlhDsaVerifierInterface} instance.
 *
 * @example
 *
 * ```ts
 * import { createSlhDsaShake192fVerifier } from "@webpqc/slhdsa";
 *
 * async function verify(pk: Uint8Array, sig: Uint8Array, msg: Uint8Array) {
 *   const verifier = await createSlhDsaShake192fVerifier();
 *   return verifier.verify(pk, sig, msg);                    // sync
 * }
 * ```
 */
export function createSlhDsaShake192fVerifier(): Promise<
  SlhDsaVerifierInterface
> {
  return SlhDsaVerifier._create(SLH_DSA_SHAKE_192F);
}
