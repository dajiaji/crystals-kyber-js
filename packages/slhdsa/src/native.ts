/**
 * Delegation to the runtime's Web Cryptography API (WICG
 * webcrypto-modern-algos). Support is detected by importing the key, as
 * unsupported runtimes throw various errors.
 */

/** See `SlhDsaCreateOptions.useWebCrypto`. */
export type WebCryptoOption = boolean | "auto";

/** A key in the Web Cryptography API. */
export interface NativeKey {
  subtle: SubtleCrypto;
  key: CryptoKey;
}

interface Globals {
  process?: { versions?: { node?: string; llrt?: string } };
  navigator?: { userAgent?: string };
  Cloudflare?: unknown;
  Bun?: unknown;
  Deno?: unknown;
}

/**
 * Whether `"auto"` delegates: not on Node.js, which has no SLH-DSA so far,
 * and printed a warning for ML-DSA at first.
 * @internal
 */
export function nativeByDefault(g: Globals = globalThis as Globals): boolean {
  // Bun, Deno, LLRT and Cloudflare Workers have `process.versions.node` as
  // well. Cloudflare Workers have no `navigator` with the compatibility flag
  // `no_global_navigator`.
  return g.process?.versions?.node === undefined || g.Bun !== undefined ||
    g.Deno !== undefined || g.process?.versions?.llrt !== undefined ||
    g.navigator?.userAgent === "Cloudflare-Workers" ||
    g.Cloudflare !== undefined;
}

/** @internal */
export function nativeSubtle(
  option: WebCryptoOption | undefined,
): SubtleCrypto | undefined {
  if (option === false) return undefined;
  if (option !== true && (option ?? "auto") !== "auto") {
    throw new Error('useWebCrypto must be a boolean or "auto"');
  }
  if (option !== true && !nativeByDefault()) return undefined;
  return (globalThis as { crypto?: Crypto }).crypto?.subtle;
}

/**
 * Returns undefined if the key cannot be imported.
 * @internal
 */
export async function importNativeKey(
  subtle: SubtleCrypto | undefined,
  format: "raw-private" | "raw-public",
  key: Uint8Array,
  name: string,
  usage: "sign" | "verify",
): Promise<NativeKey | undefined> {
  if (subtle === undefined) return undefined;
  try {
    return {
      subtle,
      key: await subtle.importKey(
        // not in the type definitions of TypeScript yet
        format as "raw",
        key as Uint8Array<ArrayBuffer>,
        { name },
        false,
        [usage],
      ),
    };
  } catch {
    return undefined;
  }
}

/**
 * An empty context is omitted, so that it works without context support.
 * @internal
 */
export function nativeParams(
  name: string,
  context: Uint8Array,
): Algorithm {
  return context.byteLength === 0 ? { name } : { name, context } as Algorithm;
}
