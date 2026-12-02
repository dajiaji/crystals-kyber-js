/**
 * Libraries under comparison, and the adapter entry point source generated
 * for each of them.
 *
 * Every adapter of a kind exposes the same interface, {@link KemAdapter} or
 * {@link DsaAdapter}, so that the benchmark loop is identical for all the
 * libraries. What an algorithm needs only once (the instance of a KEM, the
 * WebAssembly module) is created at module load; only the operations
 * themselves are timed.
 */

import type { Suite } from "./suites.ts";

export type LibId = "@webpqc" | "@noble/post-quantum" | "@oqs/liboqs-js";

/**
 * A key pair in the form which all the libraries read: the public key and
 * the private key as FIPS 203, 204 and 205 encode them.
 */
export interface Keys {
  pk: Uint8Array;
  sk: Uint8Array;
  /**
   * ML-DSA, if the library which generated the key pair has it: the 32-octet
   * seed, which is the private key of `@webpqc/mldsa`.
   */
  seed?: Uint8Array;
}

export interface KemAdapter {
  /** Generates a key pair, in whatever form the library returns it. */
  keygen(): Promise<unknown>;
  generateKeyPair(): Promise<Keys>;
  encap(pk: Uint8Array): Promise<{ ct: Uint8Array; ss: Uint8Array }>;
  decap(ct: Uint8Array, sk: Uint8Array): Promise<Uint8Array>;
}

export interface Signer {
  sign(msg: Uint8Array): Promise<Uint8Array>;
}

export interface Verifier {
  verify(sig: Uint8Array, msg: Uint8Array): Promise<boolean>;
}

export interface DsaAdapter {
  /** Generates a key pair, in whatever form the library returns it. */
  keygen(): Promise<unknown>;
  generateKeyPair(): Promise<Keys>;
  /**
   * Whatever the library does with a private key before it signs. A library
   * which takes the key with each message only keeps a reference to it.
   */
  importPrivateKey(keys: Keys): Promise<Signer>;
  /** The same for a public key, before it verifies. */
  importPublicKey(pk: Uint8Array): Promise<Verifier>;
}

export type Adapter = KemAdapter | DsaAdapter;

export interface Lib {
  readonly id: LibId;
  /** The name in the reports. */
  readonly name: string;
  /** Whether the library implements the algorithm of the suite. */
  supports(suite: Suite): boolean;
  /** Generates the ESM source of the adapter entry point. */
  entry(suite: Suite): string;
  /** Packages the adapter depends on for the suite. */
  packages(suite: Suite): string[];
}

const webpqc: Lib = {
  id: "@webpqc",
  name: "webpqc",
  supports: () => true,
  packages: (suite) => [suite.webpqc.pkg],
  entry(suite) {
    const w = suite.webpqc;
    if (suite.kind === "kem") {
      // An instance holds no key, and its operations are synchronous.
      return `import { ${w.create} } from "${w.pkg}";
const ctx = await ${w.create}();
export async function keygen() {
  return ctx.generateKeyPair();
}
export async function generateKeyPair() {
  const [pk, sk] = ctx.generateKeyPair();
  return { pk, sk };
}
export async function encap(pk) {
  const [ct, ss] = ctx.encap(pk);
  return { ct, ss };
}
export async function decap(ct, sk) {
  return ctx.decap(ct, sk);
}
`;
    }
    // A signer holds a private key and a verifier a public key, and their
    // operations are async. The private key of ML-DSA is the seed, which is
    // expanded for the other libraries.
    const expand = w.expandPrivateKey;
    const names = [w.generateKeyPair, w.createSigner, w.createVerifier];
    if (expand !== undefined) names.push(expand);
    return `import { ${names.join(", ")} } from "${w.pkg}";
export const keygen = () => ${w.generateKeyPair}();
export async function generateKeyPair() {
${
      expand === undefined
        ? `  const [pk, sk] = await ${w.generateKeyPair}();
  return { pk, sk };`
        : `  const [pk, seed] = await ${w.generateKeyPair}();
  return { pk, sk: await ${expand}(seed), seed };`
    }
}
export const importPrivateKey = (keys) =>
  ${w.createSigner}(keys.seed ?? keys.sk);
export const importPublicKey = (pk) => ${w.createVerifier}(pk);
`;
  },
};

const noble: Lib = {
  id: "@noble/post-quantum",
  name: "noble",
  supports: (suite) => suite.noble !== undefined,
  // The dependencies (@noble/hashes, @noble/curves) come along with it.
  packages: () => ["@noble/post-quantum"],
  entry(suite) {
    if (suite.noble === undefined) {
      throw new Error(`${suite.id}: not implemented by @noble/post-quantum`);
    }
    const [mod, alg] = suite.noble;
    // Synchronous, and a key is given with each message.
    const common = `import { ${alg} } from "${mod}";
export async function keygen() {
  return ${alg}.keygen();
}
export async function generateKeyPair() {
  const { publicKey, secretKey } = ${alg}.keygen();
  return { pk: publicKey, sk: secretKey };
}
`;
    if (suite.kind === "kem") {
      return `${common}export async function encap(pk) {
  const { cipherText, sharedSecret } = ${alg}.encapsulate(pk);
  return { ct: cipherText, ss: sharedSecret };
}
export async function decap(ct, sk) {
  return ${alg}.decapsulate(ct, sk);
}
`;
    }
    return `${common}export async function importPrivateKey({ sk }) {
  return { sign: async (msg) => ${alg}.sign(msg, sk) };
}
export async function importPublicKey(pk) {
  return { verify: async (sig, msg) => ${alg}.verify(sig, msg, pk) };
}
`;
  },
};

const liboqs: Lib = {
  id: "@oqs/liboqs-js",
  name: "liboqs (wasm)",
  supports: (suite) => suite.wasm !== undefined,
  packages: () => ["@oqs/liboqs-js"],
  entry(suite) {
    if (suite.wasm === undefined) {
      throw new Error(`${suite.id}: not implemented by @oqs/liboqs-js`);
    }
    const [mod, create] = suite.wasm;
    // The instance has the WebAssembly module. Synchronous, and a key is
    // given with each message.
    const common = `import { ${create} } from "${mod}";
const alg = await ${create}();
export async function keygen() {
  return alg.generateKeyPair();
}
export async function generateKeyPair() {
  const { publicKey, secretKey } = alg.generateKeyPair();
  return { pk: publicKey, sk: secretKey };
}
`;
    if (suite.kind === "kem") {
      return `${common}export async function encap(pk) {
  const { ciphertext, sharedSecret } = alg.encapsulate(pk);
  return { ct: ciphertext, ss: sharedSecret };
}
export async function decap(ct, sk) {
  return alg.decapsulate(ct, sk);
}
`;
    }
    return `${common}export async function importPrivateKey({ sk }) {
  return { sign: async (msg) => alg.sign(msg, sk) };
}
export async function importPublicKey(pk) {
  return { verify: async (sig, msg) => alg.verify(msg, sig, pk) };
}
`;
  },
};

export const LIBS: readonly Lib[] = [webpqc, noble, liboqs];

/** The libraries which implement the algorithm of the suite. */
export function libsOf(suite: Suite): readonly Lib[] {
  return LIBS.filter((lib) => lib.supports(suite));
}
