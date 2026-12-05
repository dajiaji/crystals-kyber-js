/**
 * Probes the support of the runtime for the post-quantum part of "Modern
 * Algorithms in the Web Cryptography API"
 * (https://wicg.github.io/webcrypto-modern-algos/), by calling it: the
 * presence of a method says little.
 *
 * This module has no dependencies and uses only what all the runtimes have,
 * so that its bundle runs on browsers, Node.js, Deno, Bun, Cloudflare Workers
 * and LLRT.
 */

export const PROBE_VERSION = 10;

const ML_KEM = ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"];
const ML_DSA = ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"];
const SLH_DSA_SETS = ["128s", "128f", "192s", "192f", "256s", "256f"];
const SLH_DSA = ["SHA2", "SHAKE"].flatMap((hash) =>
  SLH_DSA_SETS.map((set) => `SLH-DSA-${hash}-${set}`)
);
const HYBRID_KEM = ["MLKEM768-X25519", "MLKEM768-P256", "MLKEM1024-P384"];

/** The groups of the features, in the order in which a page shows them. */
export const GROUPS: readonly { name: string; features: string[] }[] = [
  { name: "ML-KEM", features: ML_KEM },
  { name: "ML-DSA", features: ML_DSA },
  { name: "SLH-DSA", features: SLH_DSA },
  { name: "Hybrid KEMs", features: HYBRID_KEM },
  {
    name: "Methods",
    features: [
      "encapsulateBits / decapsulateBits",
      "encapsulateKey / decapsulateKey",
      "getPublicKey",
      "SubtleCrypto.supports",
    ],
  },
];

/**
 * The algorithms of webpqc which are not in the Web Cryptography API yet:
 * no specification names them, so the probe does not ask a runtime for
 * them. webpqc is run with them all the same.
 */
export const UNSPECIFIED: readonly { name: string; features: string[] }[] = [
  { name: "FN-DSA", features: ["FN-DSA-512", "FN-DSA-1024"] },
  { name: "HQC", features: ["HQC-1", "HQC-3", "HQC-5"] },
];

/** The outcome of a check: passed, failed, or failed with an error message. */
export type Check = boolean | string;

/**
 * "yes" if all the checks passed, "no" if the first one (the availability)
 * did not, and "partial" otherwise.
 */
export type Status = "yes" | "partial" | "no";

/** A feature of the Web Cryptography API on a runtime. */
export interface Feature {
  native: Status;
  checks: Record<string, Check>;
  /** What `SubtleCrypto.supports()` says, if it can be asked. */
  supports?: boolean;
}

/** How a package of webpqc behaves for an algorithm on a runtime. */
export interface WebpqcResult {
  /** `null` if the package was not run. */
  works: boolean | null;
  /**
   * Set if the package was not run: SLH-DSA with a parameter set for small
   * signatures, whose signing in TypeScript takes long, where the probe was
   * told not to (see ProbeOptions.slow). Neither whether it works nor what it
   * delegates to is then known.
   */
  notRun?: boolean;
  /**
   * Whether it delegated to the Web Cryptography API with its default
   * options: `true` if all the operations were done by it, `"partial"` if
   * only some of them were, `false` if none was, and `null` if it is unknown.
   */
  native: boolean | "partial" | null;
  /**
   * Whether each method of the Web Cryptography API gave a result which the
   * package took.
   */
  delegated?: Record<string, boolean>;
  error?: string;
}

export interface Runtime {
  name: string;
  version: string;
  userAgent?: string;
  /** The flags which the runtime ran with, if they are not its defaults. */
  flags?: string[];
}

export interface ProbeResult {
  probeVersion: number;
  probedAt: string;
  runtime: Runtime;
  features: Record<string, Feature>;
  webpqc: Record<string, WebpqcResult>;
}

/**
 * A package of webpqc. Its functions are called by name, per parameter set.
 */
// deno-lint-ignore no-explicit-any
export type Lib = Record<string, (...args: any[]) => Promise<any>>;

export interface Libs {
  mlkem?: Lib;
  mldsa?: Lib;
  slhdsa?: Lib;
  fndsa?: Lib;
  hqc?: Lib;
}

/**
 * `crypto.subtle` with the modern algorithms, which the type definitions of
 * TypeScript do not have yet: its methods are called with their names, key
 * formats and usages.
 */
// deno-lint-ignore no-explicit-any
type Subtle = any;

type Step = [name: string, fn: () => unknown, required?: boolean];

const KEM_USAGES = ["encapsulateBits", "decapsulateBits"];
const MSG = new TextEncoder().encode("hello world");
const TIMEOUT_MS = 60000;
/**
 * For webpqc with a parameter set of SLH-DSA for small signatures: signing
 * with one takes seconds in TypeScript, and minutes on a runtime without a
 * JIT compiler.
 */
const SLOW_TIMEOUT_MS = 1_800_000;

function equal(a: ArrayBuffer | Uint8Array, b: ArrayBuffer | Uint8Array) {
  const x = new Uint8Array(a);
  const y = new Uint8Array(b);
  if (x.length !== y.length) return false;
  let d = 0;
  for (let i = 0; i < x.length; i++) d |= x[i] ^ y[i];
  return d === 0;
}

function message(e: unknown): string {
  const error = e as { name?: string; message?: string } | undefined;
  const name = error?.name ? `${error.name}: ` : "";
  return (name + (error?.message !== undefined ? error.message : String(e)))
    .slice(0, 200);
}

/**
 * Runs the steps in order. A step which returns `false` or throws fails, and
 * the steps after it are not run, if `required` is set for it.
 */
async function run(steps: Step[]): Promise<Record<string, Check>> {
  const checks: Record<string, Check> = {};
  for (const [name, fn, required] of steps) {
    try {
      // A step may throw before it returns a promise.
      const outcome = await withTimeout(
        Promise.resolve().then(fn),
        TIMEOUT_MS,
      );
      checks[name] = outcome !== false;
    } catch (e: unknown) {
      checks[name] = message(e);
    }
    if (required && checks[name] !== true) break;
  }
  return checks;
}

function summarize(checks: Record<string, Check>): Status {
  const values = Object.values(checks);
  if (values.length === 0 || values[0] !== true) return "no";
  return values.every((v) => v === true) ? "yes" : "partial";
}

/** What `SubtleCrypto.supports()` says, or undefined if it cannot be asked. */
function supportsSays(
  subtle: Subtle,
  operation: string,
  name: string,
): boolean | undefined {
  try {
    const supports = subtle.constructor.supports;
    if (typeof supports !== "function") return undefined;
    return supports.call(subtle.constructor, operation, name) === true;
  } catch {
    return undefined;
  }
}

function probeMlKem(
  subtle: Subtle,
  name: string,
  lib: Lib | undefined,
): Promise<Record<string, Check>> {
  const n = name.slice("ML-KEM-".length);
  let keys: CryptoKeyPair;
  const steps: Step[] = [
    ["generateKey", async () => {
      keys = await subtle.generateKey({ name }, true, KEM_USAGES);
    }, true],
    ["encapsulateBits / decapsulateBits", async () => {
      const { sharedKey, ciphertext } = await subtle.encapsulateBits(
        { name },
        keys.publicKey,
      );
      return equal(
        sharedKey,
        await subtle.decapsulateBits({ name }, keys.privateKey, ciphertext),
      );
    }],
    ["raw-seed", async () => {
      const seed = await subtle.exportKey("raw-seed", keys.privateKey);
      const seedKey = await subtle.importKey(
        "raw-seed",
        seed,
        { name },
        false,
        ["decapsulateBits"],
      );
      // The imported key decapsulates what the generated one does.
      const { sharedKey, ciphertext } = await subtle.encapsulateBits(
        { name },
        keys.publicKey,
      );
      return new Uint8Array(seed).length === 64 && equal(
        sharedKey,
        await subtle.decapsulateBits({ name }, seedKey, ciphertext),
      );
    }],
    ["raw-public", async () => {
      const pk = await subtle.exportKey("raw-public", keys.publicKey);
      const publicKey = await subtle.importKey(
        "raw-public",
        pk,
        { name },
        false,
        ["encapsulateBits"],
      );
      const { sharedKey, ciphertext } = await subtle.encapsulateBits(
        { name },
        publicKey,
      );
      return equal(
        sharedKey,
        await subtle.decapsulateBits({ name }, keys.privateKey, ciphertext),
      );
    }],
  ];
  if (lib !== undefined) {
    // The TypeScript implementation of webpqc and the native one, with the
    // same key pair, give the same shared secrets in both directions.
    steps.push(["interoperates with webpqc", async () => {
      const seed = crypto.getRandomValues(new Uint8Array(64));
      const [pk, sk] = await lib[`deriveMlKem${n}KeyPair`](seed);
      const opts = { useWebCrypto: false };
      const sender = await lib[`createMlKem${n}Encapsulator`](pk, opts);
      const recipient = await lib[`createMlKem${n}Decapsulator`](sk, opts);
      const nativePk = await subtle.importKey(
        "raw-public",
        pk,
        { name },
        false,
        ["encapsulateBits"],
      );
      const nativeSk = await subtle.importKey(
        "raw-seed",
        sk,
        { name },
        false,
        ["decapsulateBits"],
      );
      const native = await subtle.encapsulateBits({ name }, nativePk);
      const [ct, ss] = await sender.encap();
      return equal(
        native.sharedKey,
        await recipient.decap(new Uint8Array(native.ciphertext)),
      ) && equal(ss, await subtle.decapsulateBits({ name }, nativeSk, ct));
    }]);
  }
  return run(steps);
}

function probeSignature(
  subtle: Subtle,
  name: string,
  formats: [format: string, key: "privateKey" | "publicKey", usage: string][],
  interop: ((keys: CryptoKeyPair) => Promise<boolean>) | undefined,
): Promise<Record<string, Check>> {
  let keys: CryptoKeyPair;
  const context = new TextEncoder().encode("context");
  const steps: Step[] = [
    ["generateKey", async () => {
      keys = await subtle.generateKey({ name }, true, ["sign", "verify"]);
    }, true],
    ["sign / verify", async () => {
      const sig = await subtle.sign({ name }, keys.privateKey, MSG);
      return await subtle.verify({ name }, keys.publicKey, sig, MSG) &&
        !(await subtle.verify(
          { name },
          keys.publicKey,
          sig,
          new Uint8Array(MSG.length),
        ));
    }],
    ["context", async () => {
      const sig = await subtle.sign({ name, context }, keys.privateKey, MSG);
      return await subtle.verify({ name, context }, keys.publicKey, sig, MSG) &&
        !(await subtle.verify({ name }, keys.publicKey, sig, MSG));
    }],
  ];
  for (const [format, key, usage] of formats) {
    steps.push([format, async () => {
      const raw = await subtle.exportKey(format, keys[key]);
      await subtle.importKey(format, raw, { name }, false, [usage]);
    }]);
  }
  if (interop !== undefined) {
    steps.push(["interoperates with webpqc", () => interop(keys)]);
  }
  return run(steps);
}

function probeMlDsa(
  subtle: Subtle,
  name: string,
  lib: Lib | undefined,
): Promise<Record<string, Check>> {
  const n = name.slice("ML-DSA-".length);
  // The TypeScript implementation of webpqc and the native one, with the same
  // key pair, accept the signatures of each other.
  const interop = lib === undefined ? undefined : async () => {
    const seed = crypto.getRandomValues(new Uint8Array(32));
    const [pk, sk] = await lib[`deriveMlDsa${n}KeyPair`](seed);
    const opts = { useWebCrypto: false };
    const signer = await lib[`createMlDsa${n}Signer`](sk, opts);
    const verifier = await lib[`createMlDsa${n}Verifier`](pk, opts);
    const nativePk = await subtle.importKey("raw-public", pk, { name }, false, [
      "verify",
    ]);
    const nativeSk = await subtle.importKey("raw-seed", sk, { name }, false, [
      "sign",
    ]);
    const sig = new Uint8Array(await subtle.sign({ name }, nativeSk, MSG));
    return await verifier.verify(sig, MSG) as boolean &&
      await subtle.verify(
        { name },
        nativePk,
        await signer.sign(MSG),
        MSG,
      ) as boolean;
  };
  return probeSignature(subtle, name, [
    ["raw-seed", "privateKey", "sign"],
    ["raw-public", "publicKey", "verify"],
  ], interop);
}

function probeSlhDsa(
  subtle: Subtle,
  name: string,
  lib: Lib | undefined,
): Promise<Record<string, Check>> {
  // webpqc has the SHAKE parameter sets. Only the verification is done by its
  // TypeScript implementation, as its signing takes seconds.
  const [, hash, set] = /^SLH-DSA-(SHA2|SHAKE)-(.+)$/.exec(name)!;
  const interop = lib === undefined || hash !== "SHAKE"
    ? undefined
    : async (keys: CryptoKeyPair) => {
      const pk = await subtle.exportKey("raw-public", keys.publicKey);
      const sig = await subtle.sign({ name }, keys.privateKey, MSG);
      // By the TypeScript implementation, not by the native one again.
      const verifier = await lib[`createSlhDsaShake${set}Verifier`](
        new Uint8Array(pk),
        { useWebCrypto: false },
      );
      return await verifier.verify(new Uint8Array(sig), MSG) as boolean;
    };
  return probeSignature(subtle, name, [
    ["raw-public", "publicKey", "verify"],
  ], interop);
}

function probeHybridKem(
  subtle: Subtle,
  name: string,
): Promise<Record<string, Check>> {
  let keys: CryptoKeyPair;
  return run([
    ["generateKey", async () => {
      keys = await subtle.generateKey({ name }, true, KEM_USAGES);
    }, true],
    ["encapsulateBits / decapsulateBits", async () => {
      const { sharedKey, ciphertext } = await subtle.encapsulateBits(
        { name },
        keys.publicKey,
      );
      return equal(
        sharedKey,
        await subtle.decapsulateBits({ name }, keys.privateKey, ciphertext),
      );
    }],
  ]);
}

/**
 * The key pair of a KEM which the runtime has, to probe a pair of methods
 * with. It has only the usages for them, so that a runtime which lacks the
 * other pair does not fail here.
 */
async function anyKemKeys(
  subtle: Subtle,
  usages: string[],
): Promise<[string, CryptoKeyPair]> {
  for (const name of [...ML_KEM.slice(1), ...HYBRID_KEM, ML_KEM[0]]) {
    try {
      return [
        name,
        await subtle.generateKey({ name }, true, usages),
      ];
    } catch {
      // The next one.
    }
  }
  throw new Error("The runtime has no KEM.");
}

async function probeMethods(
  subtle: Subtle,
): Promise<Record<string, Record<string, Check>>> {
  const methods: Record<string, Record<string, Check>> = {};

  methods["encapsulateBits / decapsulateBits"] = await run([
    ["available", () =>
      typeof subtle.encapsulateBits === "function" &&
      typeof subtle.decapsulateBits === "function", true],
    ["works", async () => {
      const [name, keys] = await anyKemKeys(subtle, KEM_USAGES);
      const { sharedKey, ciphertext } = await subtle.encapsulateBits(
        { name },
        keys.publicKey,
      );
      return equal(
        sharedKey,
        await subtle.decapsulateBits({ name }, keys.privateKey, ciphertext),
      );
    }],
  ]);

  methods["encapsulateKey / decapsulateKey"] = await run([
    ["available", () =>
      typeof subtle.encapsulateKey === "function" &&
      typeof subtle.decapsulateKey === "function", true],
    ["works", async () => {
      const [name, keys] = await anyKemKeys(subtle, [
        "encapsulateKey",
        "decapsulateKey",
      ]);
      const aes = { name: "AES-GCM", length: 256 };
      const { sharedKey, ciphertext } = await subtle.encapsulateKey(
        { name },
        keys.publicKey,
        aes,
        true,
        ["encrypt", "decrypt"],
      );
      const key = await subtle.decapsulateKey(
        { name },
        keys.privateKey,
        ciphertext,
        aes,
        true,
        ["encrypt", "decrypt"],
      );
      return equal(
        await subtle.exportKey("raw", sharedKey),
        await subtle.exportKey("raw", key),
      );
    }],
  ]);

  // With a classical key, so that it does not depend on the other features.
  methods["getPublicKey"] = await run([
    ["available", () => typeof subtle.getPublicKey === "function", true],
    ["works", async () => {
      const keys = await subtle.generateKey(
        { name: "ECDSA", namedCurve: "P-256" },
        true,
        ["sign", "verify"],
      );
      const publicKey = await subtle.getPublicKey(keys.privateKey, ["verify"]);
      return equal(
        await subtle.exportKey("raw", publicKey),
        await subtle.exportKey("raw", keys.publicKey),
      );
    }],
  ]);

  methods["SubtleCrypto.supports"] = await run([
    [
      "available",
      () => typeof subtle.constructor.supports === "function",
      true,
    ],
    ["works", () =>
      supportsSays(subtle, "digest", "SHA-256") === true &&
      supportsSays(subtle, "digest", "webpqc-no-such-algorithm") === false],
  ]);

  return methods;
}

/** The name of an algorithm which a method of `subtle` is called with. */
function algorithmNameOf(algorithm: unknown): string | undefined {
  return typeof algorithm === "string"
    ? algorithm
    : (algorithm as { name?: string } | null | undefined)?.name;
}

/**
 * What webpqc takes of a result of a method of `subtle`, or undefined if it
 * does not take the result and falls back to its TypeScript implementation.
 */
// deno-lint-ignore no-explicit-any
type Taken = (value: any) => Uint8Array | undefined;

/** The sizes of the ciphertexts of ML-KEM. */
const CT_SIZES: Record<string, number> = {
  "ML-KEM-512": 768,
  "ML-KEM-768": 1088,
  "ML-KEM-1024": 1568,
};

/**
 * Under the conditions on which `@webpqc/mlkem` takes a result: the sizes of
 * the parameter set.
 */
function takenOfMlKem(name: string): Record<string, Taken> {
  return {
    encapsulateBits: (value) => {
      const ct = new Uint8Array(value.ciphertext);
      return new Uint8Array(value.sharedKey).length === 32 &&
          ct.length === CT_SIZES[name]
        ? ct.slice()
        : undefined;
    },
    decapsulateBits: (value) => {
      const ss = new Uint8Array(value);
      return ss.length === 32 ? ss.slice() : undefined;
    },
  };
}

/**
 * Under the conditions on which `@webpqc/mldsa` and `@webpqc/slhdsa` take a
 * result: a verification which says `true`, as they do one which says `false`
 * again, and a signature. `@webpqc/slhdsa` does not take every signature,
 * which is seen by comparing the one which it gave (see watchCalls).
 */
const TAKEN_OF_SIGNATURE: Record<string, Taken> = {
  sign: (value) => new Uint8Array(value).slice(),
  verify: (value) => value === true ? new Uint8Array(0) : undefined,
};

/**
 * Watches the methods of `subtle` while `fn` runs, to see whether webpqc
 * delegates to them. Returns which of them gave a result which webpqc took.
 * That a method was called, or even that it gave a result, does not tell
 * that: webpqc falls back to its TypeScript implementation if the call
 * fails, and if it does not take the result. So a result counts only:
 *
 * - if it is one which webpqc takes (`taken`), and
 * - for what `fn` returns for a method, which is what webpqc gave for the
 *   operation and is not deterministic (a ciphertext and a signature), if it
 *   is the result of the method. The TypeScript implementation does not give
 *   the same one.
 *
 * Only the calls for the algorithm `name` count.
 *
 * Returns undefined if the methods cannot be watched.
 */
async function watchCalls(
  subtle: Subtle,
  name: string,
  taken: Record<string, Taken>,
  fn: () => Promise<Record<string, Uint8Array>>,
  timeout = TIMEOUT_MS,
): Promise<Record<string, boolean> | undefined> {
  const results: Record<string, Uint8Array[]> = {};
  const originals: [method: string, original: unknown, own: boolean][] = [];
  const restore = () => {
    for (const [m, original, own] of originals) {
      if (own) subtle[m] = original;
      else delete subtle[m];
    }
  };
  let watched = true;
  try {
    for (const m of Object.keys(taken)) {
      results[m] = [];
      const original = subtle[m];
      if (typeof original !== "function") continue;
      const own = Object.prototype.hasOwnProperty.call(subtle, m);
      subtle[m] = function (this: unknown, ...args: unknown[]) {
        const result = original.apply(this, args);
        // Only the calls for the algorithm: one which was not waited for
        // any more, as it took too long, may still call for another one.
        if (algorithmNameOf(args[0]) !== name) return result;
        // Before the handlers of webpqc, so that it is known when `fn` ends.
        Promise.resolve(result).then((value) => {
          try {
            const bytes = taken[m](value);
            if (bytes !== undefined) results[m].push(bytes);
          } catch {
            // Not a result which webpqc takes.
          }
        }, () => {});
        return result;
      };
      if (subtle[m] === original) {
        watched = false;
        break;
      }
      originals.push([m, original, own]);
    }
  } catch {
    watched = false;
  }
  if (!watched) restore();
  let outputs: Record<string, Uint8Array>;
  try {
    // So that a call of the runtime which does not settle fails this one,
    // and not the probe.
    outputs = await withTimeout(fn(), timeout);
  } finally {
    restore();
  }
  if (!watched) return undefined;
  return Object.fromEntries(
    Object.entries(results).map(([m, list]) => [
      m,
      outputs[m] === undefined
        ? list.length > 0
        : list.some((bytes) => equal(bytes, outputs[m])),
    ]),
  );
}

/**
 * PK.root of the test key pairs of the parameter sets of SLH-DSA for small
 * signatures, whose SK.seed || SK.prf || PK.seed is 00 01 02 ... (3n octets):
 * what `deriveSlhDsaShake*KeyPair()` of `@webpqc/slhdsa` gives for it. The
 * key pairs are fixed, as generating one takes long in TypeScript. They are
 * not secret, and are used for nothing else.
 */
const SLH_DSA_TEST_ROOTS: Record<string, string> = {
  "128s": "89fd81fdbb5b94129b14761bdc6bf682",
  "192s": "eb247f955d8eca24a5860536c56b2c4d1e8d8e835eb27d2d",
  "256s": "27ea444dbc8ca9c169fd484b9e977eb77a4f233550757e025cf180ede7e8839f",
};

/** The test key pair of a parameter set: [publicKey, privateKey]. */
function slhDsaTestKeyPair(set: string): [Uint8Array, Uint8Array] {
  const root = SLH_DSA_TEST_ROOTS[set];
  const n = root.length / 2;
  const sk = new Uint8Array(4 * n);
  for (let i = 0; i < 3 * n; i++) sk[i] = i;
  for (let i = 0; i < n; i++) {
    sk[3 * n + i] = parseInt(root.slice(2 * i, 2 * i + 2), 16);
  }
  // PK.seed || PK.root
  return [sk.slice(2 * n), sk];
}

/** Rejects if the promise is not settled in time. */
async function withTimeout<T>(promise: Promise<T>, ms: number): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    return await Promise.race([
      promise,
      new Promise<never>((_, reject) => {
        timer = setTimeout(() => reject(new Error("timed out")), ms);
      }),
    ]);
  } finally {
    clearTimeout(timer);
  }
}

/** Options of the probe. */
export interface ProbeOptions {
  /**
   * Whether to run webpqc with the parameter sets of SLH-DSA for small
   * signatures (default: true). Signing with them in TypeScript takes
   * seconds, which would stop a page which is probed in its main thread.
   */
  slow?: boolean;
}

/** How webpqc behaves with its default options. */
async function probeWebpqc(
  subtle: Subtle | undefined,
  libs: Libs,
  slow: boolean,
): Promise<Record<string, WebpqcResult>> {
  const result: Record<string, WebpqcResult> = {};
  const record = async (
    name: string,
    taken: Record<string, Taken>,
    fn: () => Promise<Record<string, Uint8Array>>,
    timeout = TIMEOUT_MS,
  ) => {
    try {
      const used = subtle === undefined
        ? (await withTimeout(fn(), timeout),
          Object.fromEntries(Object.keys(taken).map((m) => [m, false])))
        : await watchCalls(subtle, name, taken, fn, timeout);
      if (used === undefined) {
        result[name] = { works: true, native: null };
        return;
      }
      const values = Object.values(used);
      result[name] = {
        works: true,
        native: values.every((v) => v)
          ? true
          : values.some((v) => v)
          ? "partial"
          : false,
        delegated: used,
      };
    } catch (e: unknown) {
      result[name] = { works: false, native: null, error: message(e) };
    }
  };
  const { mlkem, mldsa, slhdsa, fndsa, hqc } = libs;
  if (mlkem !== undefined) {
    for (const name of ML_KEM) {
      const n = name.slice("ML-KEM-".length);
      await record(name, takenOfMlKem(name), async () => {
        const [pk, sk] = await mlkem[`generateMlKem${n}KeyPair`]();
        const sender = await mlkem[`createMlKem${n}Encapsulator`](pk);
        const recipient = await mlkem[`createMlKem${n}Decapsulator`](sk);
        const [ct, ss] = await sender.encap();
        if (!equal(ss, await recipient.decap(ct))) {
          throw new Error("The shared secrets mismatch.");
        }
        return { encapsulateBits: ct };
      });
    }
  }
  if (mldsa !== undefined) {
    for (const name of ML_DSA) {
      const n = name.slice("ML-DSA-".length);
      await record(name, TAKEN_OF_SIGNATURE, async () => {
        const [pk, sk] = await mldsa[`generateMlDsa${n}KeyPair`]();
        const signer = await mldsa[`createMlDsa${n}Signer`](sk);
        const verifier = await mldsa[`createMlDsa${n}Verifier`](pk);
        const sig = await signer.sign(MSG);
        if (!(await verifier.verify(sig, MSG))) {
          throw new Error("The signature was rejected.");
        }
        return { sign: sig };
      });
    }
  }
  if (slhdsa !== undefined) {
    for (const set of SLH_DSA_SETS) {
      const name = `SLH-DSA-SHAKE-${set}`;
      if (set.endsWith("s") && !slow) {
        result[name] = { works: null, native: null, notRun: true };
        continue;
      }
      await record(name, TAKEN_OF_SIGNATURE, async () => {
        // With the test key pair, where generating one takes long.
        const [pk, sk] = set.endsWith("s")
          ? slhDsaTestKeyPair(set)
          : await slhdsa[`generateSlhDsaShake${set}KeyPair`]();
        const signer = await slhdsa[`createSlhDsaShake${set}Signer`](sk);
        const verifier = await slhdsa[`createSlhDsaShake${set}Verifier`](pk);
        const sig = await signer.sign(MSG);
        if (!(await verifier.verify(sig, MSG))) {
          throw new Error("The signature was rejected.");
        }
        return { sign: sig };
      }, set.endsWith("s") ? SLOW_TIMEOUT_MS : TIMEOUT_MS);
    }
  }
  // Not in the Web Cryptography API: webpqc has nothing to delegate to.
  const own = async (name: string, fn: () => Promise<void>) => {
    try {
      await withTimeout(fn(), TIMEOUT_MS);
      result[name] = { works: true, native: false };
    } catch (e: unknown) {
      result[name] = { works: false, native: null, error: message(e) };
    }
  };
  if (fndsa !== undefined) {
    for (const n of ["512", "1024"]) {
      await own(`FN-DSA-${n}`, async () => {
        const [pk, sk] = await fndsa[`generateFnDsa${n}KeyPair`]();
        const signer = await fndsa[`createFnDsa${n}Signer`](sk);
        const verifier = await fndsa[`createFnDsa${n}Verifier`](pk);
        if (!(await verifier.verify(await signer.sign(MSG), MSG))) {
          throw new Error("The signature was rejected.");
        }
      });
    }
  }
  if (hqc !== undefined) {
    for (const n of ["1", "3", "5"]) {
      await own(`HQC-${n}`, async () => {
        const [pk, sk] = await hqc[`generateHqc${n}KeyPair`]();
        const sender = await hqc[`createHqc${n}Encapsulator`](pk);
        const recipient = await hqc[`createHqc${n}Decapsulator`](sk);
        const [ct, ss] = await sender.encap();
        if (!equal(ss, await recipient.decap(ct))) {
          throw new Error("The shared secrets mismatch.");
        }
      });
    }
  }
  return result;
}

function detectRuntime(): Runtime {
  const g = globalThis as {
    Deno?: { version?: { deno: string } };
    Bun?: { version?: string };
    process?: {
      versions?: { node?: string; llrt?: string; electron?: string };
    };
    navigator?: { userAgent?: unknown };
    document?: unknown;
  };
  const ua = typeof g.navigator?.userAgent === "string"
    ? g.navigator.userAgent
    : undefined;
  const versions = g.process?.versions;
  if (g.Deno?.version) return { name: "Deno", version: g.Deno.version.deno };
  if (g.Bun?.version) return { name: "Bun", version: g.Bun.version };
  if (versions?.llrt) return { name: "LLRT", version: versions.llrt };
  if (ua === "Cloudflare-Workers") {
    return { name: "Cloudflare Workers", version: "" };
  }
  // Electron which is run as Node.js names both.
  if (versions?.electron && !g.document) {
    return { name: "Electron", version: versions.electron };
  }
  if (versions?.node && !g.document) {
    return { name: "Node.js", version: versions.node };
  }
  return { name: "Browser", version: "", userAgent: ua };
}

/**
 * Probes the runtime.
 *
 * `libs` has the packages of webpqc, each of which is optional: with them,
 * the native implementations are also checked against the TypeScript ones,
 * and the behavior of webpqc is reported.
 */
export async function probe(
  libs: Libs = {},
  options: ProbeOptions = {},
): Promise<ProbeResult> {
  const subtle: Subtle | undefined = globalThis.crypto?.subtle;
  const features: Record<string, Feature> = {};
  const add = (
    name: string,
    operation: string,
    checks: Record<string, Check>,
  ) => {
    features[name] = { native: summarize(checks), checks };
    const says = supportsSays(subtle, operation, name);
    if (says !== undefined) features[name].supports = says;
  };
  if (subtle !== undefined) {
    for (const name of ML_KEM) {
      add(name, "encapsulateBits", await probeMlKem(subtle, name, libs.mlkem));
    }
    for (const name of ML_DSA) {
      add(name, "sign", await probeMlDsa(subtle, name, libs.mldsa));
    }
    for (const name of SLH_DSA) {
      add(name, "sign", await probeSlhDsa(subtle, name, libs.slhdsa));
    }
    for (const name of HYBRID_KEM) {
      add(name, "encapsulateBits", await probeHybridKem(subtle, name));
    }
    for (const [name, checks] of Object.entries(await probeMethods(subtle))) {
      features[name] = { native: summarize(checks), checks };
    }
  }
  return {
    probeVersion: PROBE_VERSION,
    probedAt: new Date().toISOString(),
    runtime: detectRuntime(),
    features,
    webpqc: await probeWebpqc(subtle, libs, options.slow ?? true),
  };
}
