/**
 * Libraries under comparison, and the adapter entry point source generated
 * for each of them.
 *
 * Every adapter of a kind exposes the same interface, {@link KemAdapter} or
 * {@link DsaAdapter}, so that the benchmark loop is identical for all the
 * libraries. What an algorithm needs only once (the instance of HQC, the
 * WebAssembly module) is created at module load; only the operations
 * themselves are timed.
 */

import type { Op, Suite, WebpqcSpec } from "./suites.ts";

export type LibId =
  | "@webpqc"
  | "@webpqc/webcrypto"
  | "@noble/post-quantum"
  | "@oqs/liboqs-js";

/**
 * A key pair in the form which all the libraries read: the public key and
 * the private key as FIPS 203, 204 and 205 encode them.
 */
export interface Keys {
  pk: Uint8Array;
  sk: Uint8Array;
  /**
   * ML-KEM and ML-DSA, if the library which generated the key pair has it:
   * the seed (64 and 32 octets), which is the private key of `@webpqc/mlkem`
   * and `@webpqc/mldsa`.
   */
  seed?: Uint8Array;
}

export interface Encapsulator {
  encap(): Promise<{ ct: Uint8Array; ss: Uint8Array }>;
}

export interface Decapsulator {
  decap(ct: Uint8Array): Promise<Uint8Array>;
}

export interface KemAdapter {
  /** Generates a key pair, in whatever form the library returns it. */
  keygen(): Promise<unknown>;
  generateKeyPair(): Promise<Keys>;
  /**
   * Whatever the library does with a public key before it encapsulates. A
   * library which takes the key with each call only keeps a reference to it.
   */
  importPublicKey(pk: Uint8Array): Promise<Encapsulator>;
  /** The same for a private key, before it decapsulates. */
  importPrivateKey(keys: Keys): Promise<Decapsulator>;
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

export type Adapter = (KemAdapter | DsaAdapter) & {
  /** Why the runtime cannot do the operation of the adapter, if it cannot. */
  unavailable?: (op: Op) => string | undefined;
  /** The number of operations done by the runtime so far, if delegated. */
  nativeCalls?: () => number;
  /** Undoes what loading the adapter changed in the runtime, if anything. */
  dispose?: () => void;
};

export interface Lib {
  readonly id: LibId;
  /** The name in the reports. */
  readonly name: string;
  /** Whether the library implements the algorithm of the suite. */
  supports(suite: Suite): boolean;
  /** Whether the operation is measured for the library; default: all. */
  measures?(op: Op): boolean;
  /** Generates the ESM source of the adapter entry point. */
  entry(suite: Suite): string;
  /** Packages the adapter depends on for the suite. */
  packages(suite: Suite): string[];
}

/** HQC: an instance holds no key, and its operations are synchronous. */
function webpqcContextEntry(pkg: string, create: string): string {
  return `import { ${create} } from "${pkg}";
const ctx = await ${create}();
export async function keygen() {
  return ctx.generateKeyPair();
}
export async function generateKeyPair() {
  const [pk, sk] = ctx.generateKeyPair();
  return { pk, sk };
}
export async function importPublicKey(pk) {
  return {
    encap: async () => {
      const [ct, ss] = ctx.encap(pk);
      return { ct, ss };
    },
  };
}
export async function importPrivateKey({ sk }) {
  return { decap: async (ct) => ctx.decap(ct, sk) };
}
`;
}

/**
 * The library falls back silently, so delegation is checked: up front
 * (unavailable: each of the two operations by itself, with what the
 * TypeScript implementation gives for the other one), and per iteration
 * (nativeCalls).
 */
function nativeKemCheck(w: WebpqcSpec): string {
  // nativeCalls counts the results which the package takes: it falls back
  // for one of another size. A call returns the promise of the runtime as it
  // is, so that counting does not delay it.
  return `const NAME = "${w.native}";
let calls = 0;
let ctSize = -1;
const subtle = crypto.subtle;
const methods = {
  encapsulateBits: (r) =>
    r?.sharedKey?.byteLength === 32 && r.ciphertext?.byteLength === ctSize,
  decapsulateBits: (r) => r?.byteLength === 32,
};
const originals = {};
for (const [method, accepted] of Object.entries(methods)) {
  const original = subtle[method];
  if (typeof original !== "function") continue;
  originals[method] = original;
  subtle[method] = function (alg, ...args) {
    const res = original.call(this, alg, ...args);
    if (alg?.name === NAME) {
      res.then((r) => {
        if (accepted(r)) calls++;
      }, () => {});
    }
    return res;
  };
}
export const nativeCalls = () => calls;
export function dispose() {
  Object.assign(subtle, originals);
}
const failures = await (async () => {
  const JS = { useWebCrypto: false };
  const [pk, seed] = await ${w.generateKeyPair}();
  const [ct, ss] = await (await ${w.createEncapsulator}(pk, JS)).encap();
  ctSize = ct.byteLength;
  const same = (a, b) =>
    a.length === 32 && b.length === 32 && a.every((v, i) => v === b[i]);
  const check = async (fn) => {
    try {
      return await fn();
    } catch (e) {
      return String(e);
    }
  };
  return {
    encap: await check(async () => {
      const ek = await subtle.importKey(
        "raw-public", pk, { name: NAME }, false, ["encapsulateBits"]);
      const { ciphertext, sharedKey } = await subtle.encapsulateBits(
        { name: NAME }, ek);
      if (ciphertext.byteLength !== ctSize) {
        return "encapsulateBits() returns a ciphertext of another size";
      }
      const recipient = await ${w.createDecapsulator}(seed, JS);
      const expected = await recipient.decap(new Uint8Array(ciphertext));
      return same(new Uint8Array(sharedKey), expected)
        ? undefined
        : "encapsulateBits() returns another shared secret";
    }),
    decap: await check(async () => {
      const dk = await subtle.importKey(
        "raw-seed", seed, { name: NAME }, false, ["decapsulateBits"]);
      const got = await subtle.decapsulateBits({ name: NAME }, dk, ct);
      return same(new Uint8Array(got), ss)
        ? undefined
        : "decapsulateBits() returns another shared secret";
    }),
  };
})();
const NATIVE = {
  encap: "encap",
  "import+encap": "encap",
  decap: "decap",
  "import+decap": "decap",
};
export const unavailable = (op) => failures[NATIVE[op]];
`;
}

/**
 * The library falls back silently, so delegation is checked: up front
 * (unavailable), and per iteration (nativeCalls counts a resolved sign()
 * and a verify() which returns true; false is re-verified in JS).
 */
function nativeDsaCheck(w: WebpqcSpec): string {
  return `const NAME = "${w.native}";
let calls = 0;
const subtle = crypto.subtle;
const sign = subtle.sign;
const verify = subtle.verify;
subtle.sign = async function (alg, ...args) {
  const sig = await sign.call(this, alg, ...args);
  if (alg?.name === NAME) calls++;
  return sig;
};
subtle.verify = async function (alg, ...args) {
  const ok = await verify.call(this, alg, ...args);
  if (alg?.name === NAME && ok === true) calls++;
  return ok;
};
export const nativeCalls = () => calls;
export function dispose() {
  subtle.sign = sign;
  subtle.verify = verify;
}
const failure = await (async () => {
  const [pk, seed] = await ${w.generateKeyPair}();
  const msg = new Uint8Array(32);
  try {
    const sk = await crypto.subtle.importKey(
      "raw-seed", seed, { name: NAME }, false, ["sign"]);
    const sig = await crypto.subtle.sign({ name: NAME }, sk, msg);
    const vk = await crypto.subtle.importKey(
      "raw-public", pk, { name: NAME }, false, ["verify"]);
    if (!(await crypto.subtle.verify({ name: NAME }, vk, sig, msg))) {
      return "the Web Cryptography API rejects its own signature";
    }
    return undefined;
  } catch (e) {
    return String(e);
  }
})();
export const unavailable = () => failure;
`;
}

/** `native` sets `useWebCrypto`, for the packages which have it. */
function webpqcEntry(suite: Suite, native: boolean): string {
  const w = suite.webpqc;
  if (w.create !== undefined) return webpqcContextEntry(w.pkg, w.create);
  // What holds a key is created by an async function, and its operations
  // are async: an encapsulator and a verifier hold a public key, and a
  // decapsulator and a signer a private key. The private key of ML-KEM and
  // ML-DSA is the seed, which is expanded for the other libraries.
  const kem = suite.kind === "kem";
  const expand = w.expandPrivateKey;
  const forPublicKey = kem ? w.createEncapsulator : w.createVerifier;
  const forPrivateKey = kem ? w.createDecapsulator : w.createSigner;
  const names = [w.generateKeyPair, forPublicKey, forPrivateKey];
  if (expand !== undefined) names.push(expand);
  const opts = w.native === undefined ? "" : `, { useWebCrypto: ${native} }`;
  const lines = [
    `import { ${names.join(", ")} } from "${w.pkg}";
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
  ${forPrivateKey}(keys.seed ?? keys.sk${opts});
`,
    kem
      ? `export async function importPublicKey(pk) {
  const encapsulator = await ${forPublicKey}(pk${opts});
  return {
    encap: async () => {
      const [ct, ss] = await encapsulator.encap();
      return { ct, ss };
    },
  };
}
`
      : `export const importPublicKey = (pk) => ${forPublicKey}(pk${opts});
`,
  ];
  if (native) lines.push(kem ? nativeKemCheck(w) : nativeDsaCheck(w));
  return lines.join("");
}

const webpqc: Lib = {
  id: "@webpqc",
  name: "webpqc (JS)",
  supports: () => true,
  packages: (suite) => [suite.webpqc.pkg],
  entry: (suite) => webpqcEntry(suite, false),
};

/**
 * `@webpqc/mlkem` and `@webpqc/mldsa` delegating to the Web Cryptography
 * API; no keygen.
 */
const webpqcWebCrypto: Lib = {
  id: "@webpqc/webcrypto",
  name: "webpqc (WebCrypto)",
  supports: (suite) => suite.webpqc.native !== undefined,
  measures: (op) => op !== "keygen",
  packages: (suite) => [suite.webpqc.pkg],
  entry: (suite) => webpqcEntry(suite, true),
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
    // Synchronous, and a key is given with each call.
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
      return `${common}export async function importPublicKey(pk) {
  return {
    encap: async () => {
      const { cipherText, sharedSecret } = ${alg}.encapsulate(pk);
      return { ct: cipherText, ss: sharedSecret };
    },
  };
}
export async function importPrivateKey({ sk }) {
  return { decap: async (ct) => ${alg}.decapsulate(ct, sk) };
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
    // given with each call.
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
      return `${common}export async function importPublicKey(pk) {
  return {
    encap: async () => {
      const { ciphertext, sharedSecret } = alg.encapsulate(pk);
      return { ct: ciphertext, ss: sharedSecret };
    },
  };
}
export async function importPrivateKey({ sk }) {
  return { decap: async (ct) => alg.decapsulate(ct, sk) };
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

export const LIBS: readonly Lib[] = [webpqc, webpqcWebCrypto, noble, liboqs];

/** The libraries which implement the algorithm of the suite. */
export function libsOf(suite: Suite): readonly Lib[] {
  return LIBS.filter((lib) => lib.supports(suite));
}
