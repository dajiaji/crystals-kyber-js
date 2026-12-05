/**
 * The option `useWebCrypto`, which is the one of `@webpqc/mldsa`.
 *
 * Nothing specifies FN-DSA in the Web Cryptography API so far: it is not
 * among the algorithms of WICG webcrypto-modern-algos, as FIPS 206 is not
 * published, and no runtime has it. There is therefore nothing to delegate
 * to yet, and this implementation always runs. The option is taken and
 * validated all the same, so that an application need not change when
 * delegation is added.
 */

/** See `FnDsaCreateOptions.useWebCrypto`. */
export type WebCryptoOption = boolean | "auto";

/** @internal */
export function assertWebCryptoOption(
  option: WebCryptoOption | undefined,
): void {
  if (option !== true && option !== false && (option ?? "auto") !== "auto") {
    throw new Error('useWebCrypto must be a boolean or "auto"');
  }
}
