/**
 * The option `useWebCrypto`, which is the one of `@webpqc/mlkem`.
 *
 * Nothing specifies HQC in the Web Cryptography API so far: it is not among
 * the algorithms of WICG webcrypto-modern-algos, which has no name for it
 * and no format for its keys, and no runtime has it. There is therefore
 * nothing to delegate to yet, and this implementation always runs. The
 * option is taken and validated all the same, so that an application need
 * not change when delegation is added.
 */

/** See `HqcCreateOptions.useWebCrypto`. */
export type WebCryptoOption = boolean | "auto";

/** @internal */
export function assertWebCryptoOption(
  option: WebCryptoOption | undefined,
): void {
  if (option !== true && option !== false && (option ?? "auto") !== "auto") {
    throw new Error('useWebCrypto must be a boolean or "auto"');
  }
}
