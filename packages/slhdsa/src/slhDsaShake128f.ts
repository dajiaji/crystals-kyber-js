import type {
  SlhDsaSignerInterface,
  SlhDsaVerifierInterface,
} from "./interfaces.ts";
import { SLH_DSA_SHAKE_128F } from "./params.ts";
import { SlhDsaSigner } from "./slhDsaSigner.ts";
import { SlhDsaVerifier } from "./slhDsaVerifier.ts";

/**
 * Creates a pre-initialized SLH-DSA-SHAKE-128f (NIST security category 1,
 * fast signing) signer with synchronous key generation and signing.
 *
 * The public key, the private key and the signature are 32, 64 and
 * 17088 octets in length respectively.
 *
 * @returns A promise that resolves to an {@link SlhDsaSignerInterface} instance.
 *
 * @example
 *
 * ```ts
 * import {
 *   createSlhDsaShake128fSigner,
 *   createSlhDsaShake128fVerifier,
 * } from "@webpqc/slhdsa";
 *
 * const signer = await createSlhDsaShake128fSigner();
 * const [pk, sk] = signer.generateKeyPair();                 // sync
 *
 * const msg = new TextEncoder().encode("hello world");
 * const sig = signer.sign(sk, msg);                          // sync
 *
 * const verifier = await createSlhDsaShake128fVerifier();
 * const ok = verifier.verify(pk, sig, msg);                  // sync
 * // ok === true
 * ```
 */
export function createSlhDsaShake128fSigner(): Promise<
  SlhDsaSignerInterface
> {
  return SlhDsaSigner._create(SLH_DSA_SHAKE_128F);
}

/**
 * Creates a pre-initialized SLH-DSA-SHAKE-128f (NIST security category 1,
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
 * import { createSlhDsaShake128fVerifier } from "@webpqc/slhdsa";
 *
 * async function verify(pk: Uint8Array, sig: Uint8Array, msg: Uint8Array) {
 *   const verifier = await createSlhDsaShake128fVerifier();
 *   return verifier.verify(pk, sig, msg);                    // sync
 * }
 * ```
 */
export function createSlhDsaShake128fVerifier(): Promise<
  SlhDsaVerifierInterface
> {
  return SlhDsaVerifier._create(SLH_DSA_SHAKE_128F);
}
