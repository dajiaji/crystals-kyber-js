/**
 * Delegation to the runtime's Web Cryptography API (WICG
 * webcrypto-modern-algos). Support is detected by importing the key, as
 * unsupported runtimes throw various errors.
 */

/** See `MlKemCreateOptions.useWebCrypto`. */
export type WebCryptoOption = boolean | "auto";

/** The ML-KEM operations, which TypeScript does not define yet. */
export interface KemSubtle extends SubtleCrypto {
  encapsulateBits(
    algorithm: Algorithm,
    key: CryptoKey,
  ): Promise<{ sharedKey: ArrayBuffer; ciphertext: ArrayBuffer }>;
  decapsulateBits(
    algorithm: Algorithm,
    key: CryptoKey,
    ciphertext: Uint8Array<ArrayBuffer>,
  ): Promise<ArrayBuffer>;
}

/** A key in the Web Cryptography API. */
export interface NativeKey {
  subtle: KemSubtle;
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
 * Whether `"auto"` delegates: not on Node.js versions which warn.
 * @internal
 */
export function nativeByDefault(
  name: string,
  g: Globals = globalThis as Globals,
): boolean {
  const node = g.process?.versions?.node;
  // Bun, Deno, LLRT and Cloudflare Workers have `process.versions.node` as
  // well. Cloudflare Workers have no `navigator` with the compatibility flag
  // `no_global_navigator`.
  if (
    node === undefined || g.Bun !== undefined || g.Deno !== undefined ||
    g.process?.versions?.llrt !== undefined ||
    g.navigator?.userAgent === "Cloudflare-Workers" ||
    g.Cloudflare !== undefined
  ) {
    return true;
  }
  // Node.js warns for ML-KEM-512 in every version so far.
  if (name === "ML-KEM-512") return false;
  const [major, minor] = node.split(".").map(Number);
  return major >= 27 ||
    (major === 26 && minor >= 12) ||
    (major === 24 && minor >= 23);
}

/** @internal */
export function nativeSubtle(
  option: WebCryptoOption | undefined,
  name: string,
): KemSubtle | undefined {
  if (option === false) return undefined;
  if (option !== true && (option ?? "auto") !== "auto") {
    throw new Error('useWebCrypto must be a boolean or "auto"');
  }
  if (option !== true && !nativeByDefault(name)) return undefined;
  const subtle = (globalThis as { crypto?: Crypto }).crypto?.subtle as
    | Partial<KemSubtle>
    | undefined;
  return typeof subtle?.encapsulateBits === "function" &&
      typeof subtle.decapsulateBits === "function"
    ? subtle as KemSubtle
    : undefined;
}

/**
 * Returns undefined if the key cannot be imported.
 * @internal
 */
export async function importNativeKey(
  subtle: KemSubtle | undefined,
  format: "raw-seed" | "raw-public",
  key: Uint8Array,
  name: string,
  usage: "encapsulateBits" | "decapsulateBits",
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
        [usage as KeyUsage],
      ),
    };
  } catch {
    return undefined;
  }
}
