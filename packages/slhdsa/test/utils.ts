import type {
  SlhDsaCreateOptions,
  SlhDsaSignerInterface,
  SlhDsaSignOptions,
  SlhDsaVerifierInterface,
  SlhDsaVerifyOptions,
} from "../mod.ts";
import { SlhDsaError } from "../src/errors.ts";
import {
  SLH_DSA_SHAKE_128F,
  SLH_DSA_SHAKE_128S,
  SLH_DSA_SHAKE_192F,
  SLH_DSA_SHAKE_192S,
  SLH_DSA_SHAKE_256F,
  SLH_DSA_SHAKE_256S,
  type SlhDsaParams,
} from "../src/params.ts";
import { deriveKeyPair, generateKeyPair } from "../src/slhDsaKeyGen.ts";
import { SlhDsaSigner } from "../src/slhDsaSigner.ts";
import { SlhDsaVerifier } from "../src/slhDsaVerifier.ts";

declare const Deno: undefined;
const isDeno = () => typeof Deno !== "undefined";

export function testVectorPath(): string {
  if (isDeno()) {
    return "./test/vectors";
  }
  return "../../../packages/slhdsa/test/vectors";
}

export function hexToBytes(v: string): Uint8Array {
  if (v.length % 2 !== 0 || /[^\da-f]/i.test(v)) {
    throw new Error("Not hex string.");
  }
  const res = new Uint8Array(v.length / 2);
  for (let i = 0; i < res.length; i++) {
    res[i] = parseInt(v.substring(2 * i, 2 * i + 2), 16);
  }
  return res;
}

type KeyPair = [Uint8Array, Uint8Array];

/** The functions of a parameter set which the package exports. */
export interface SlhDsaFunctions<
  S extends SlhDsaSignerInterface = SlhDsaSignerInterface,
  V extends SlhDsaVerifierInterface = SlhDsaVerifierInterface,
> {
  generateKeyPair(): Promise<KeyPair>;
  deriveKeyPair(seed: Uint8Array): Promise<KeyPair>;
  createSigner(sk: Uint8Array, opts?: SlhDsaCreateOptions): Promise<S>;
  createVerifier(pk: Uint8Array, opts?: SlhDsaCreateOptions): Promise<V>;
}

/**
 * The functions of a parameter set, with `sign` and `verify` for the tests
 * which use a key only once: they create a signer or a verifier for the key
 * given, and the signer is destroyed afterwards.
 */
export interface SlhDsaSuite<
  S extends SlhDsaSignerInterface = SlhDsaSignerInterface,
  V extends SlhDsaVerifierInterface = SlhDsaVerifierInterface,
> extends SlhDsaFunctions<S, V> {
  sign(
    sk: Uint8Array,
    msg: Uint8Array,
    opts?: SlhDsaSignOptions,
  ): Promise<Uint8Array>;
  verify(
    pk: Uint8Array,
    sig: Uint8Array,
    msg: Uint8Array,
    opts?: SlhDsaVerifyOptions,
  ): Promise<boolean>;
}

export function createSuite<
  S extends SlhDsaSignerInterface,
  V extends SlhDsaVerifierInterface,
>(fns: SlhDsaFunctions<S, V>): SlhDsaSuite<S, V> {
  return {
    generateKeyPair: () => fns.generateKeyPair(),
    deriveKeyPair: (seed) => fns.deriveKeyPair(seed),
    createSigner: (sk, opts) => fns.createSigner(sk, opts),
    createVerifier: (pk, opts) => fns.createVerifier(pk, opts),
    sign: async (sk, msg, opts) => {
      const signer = await fns.createSigner(sk);
      try {
        return await signer.sign(msg, opts);
      } finally {
        signer.destroy();
      }
    },
    verify: async (pk, sig, msg, opts) => {
      const verifier = await fns.createVerifier(pk);
      return await verifier.verify(sig, msg, opts);
    },
  };
}

/**
 * A signer with the internal interface of FIPS 205 exposed, which the test
 * vectors for slh_sign_internal need.
 */
export class TestableSigner extends SlhDsaSigner {
  // PK.seed, which is public: a signer gives no access to the private key
  // which it holds, of which it is a part.
  #pkSeed: Uint8Array = new Uint8Array(0);

  static create(params: SlhDsaParams, sk: Uint8Array): TestableSigner {
    try {
      const signer = new TestableSigner(params, globalThis.crypto);
      signer._importKey(sk);
      signer.#pkSeed = sk.slice(2 * params.n, 3 * params.n);
      return signer;
    } catch (e: unknown) {
      throw new SlhDsaError(e);
    }
  }

  /**
   * slh_sign_internal for a message M. `addrnd` is absent for the
   * deterministic variant.
   */
  signInternal(msg: Uint8Array, addrnd?: Uint8Array): Uint8Array {
    try {
      // PK.seed is used in place of addrnd for the deterministic variant
      const optRand = addrnd ?? this.#pkSeed;
      return this._signInternal([msg], optRand);
    } catch (e: unknown) {
      throw new SlhDsaError(e);
    } finally {
      // _signInternal leaves the cleanup to its caller, as sign() does it
      this._zero();
    }
  }
}

/**
 * A verifier with the internal interface of FIPS 205 exposed, which the test
 * vectors for slh_verify_internal need.
 */
export class TestableVerifier extends SlhDsaVerifier {
  static create(params: SlhDsaParams, pk: Uint8Array): TestableVerifier {
    try {
      const verifier = new TestableVerifier(params);
      verifier._importKey(pk);
      return verifier;
    } catch (e: unknown) {
      throw new SlhDsaError(e);
    }
  }

  /** slh_verify_internal for a message M. */
  verifyInternal(sig: Uint8Array, msg: Uint8Array): boolean {
    try {
      return this._verifyInternal(sig, [msg]);
    } finally {
      // _verifyInternal leaves the cleanup to its caller, as verify() does it
      this._zero();
    }
  }
}

/**
 * SLH-DSA with the internal interfaces of FIPS 205 exposed, for the tests
 * which use a key only once.
 */
export interface TestableSlhDsa
  extends SlhDsaSuite<TestableSigner, TestableVerifier> {
  /**
   * slh_sign_internal for a message M. `addrnd` is absent for the
   * deterministic variant.
   */
  signInternal(
    sk: Uint8Array,
    msg: Uint8Array,
    addrnd?: Uint8Array,
  ): Uint8Array;
  /** slh_verify_internal for a message M. */
  verifyInternal(pk: Uint8Array, sig: Uint8Array, msg: Uint8Array): boolean;
}

/** The parameter sets, by the name the test vectors use. */
export const PARAMETER_SETS = [
  "SLH-DSA-SHAKE-128s",
  "SLH-DSA-SHAKE-128f",
  "SLH-DSA-SHAKE-192s",
  "SLH-DSA-SHAKE-192f",
  "SLH-DSA-SHAKE-256s",
  "SLH-DSA-SHAKE-256f",
] as const;

export type ParameterSet = typeof PARAMETER_SETS[number];

const PARAMS: Record<string, SlhDsaParams> = {
  "SLH-DSA-SHAKE-128s": SLH_DSA_SHAKE_128S,
  "SLH-DSA-SHAKE-128f": SLH_DSA_SHAKE_128F,
  "SLH-DSA-SHAKE-192s": SLH_DSA_SHAKE_192S,
  "SLH-DSA-SHAKE-192f": SLH_DSA_SHAKE_192F,
  "SLH-DSA-SHAKE-256s": SLH_DSA_SHAKE_256S,
  "SLH-DSA-SHAKE-256f": SLH_DSA_SHAKE_256F,
};

export function createTestableSlhDsa(name: string): TestableSlhDsa {
  const params = PARAMS[name];
  if (params === undefined) {
    throw new Error(`unknown parameter set: ${name}`);
  }
  return {
    ...createSuite({
      generateKeyPair: () => generateKeyPair(params),
      deriveKeyPair: (seed) => deriveKeyPair(params, seed),
      // deno-lint-ignore require-await
      createSigner: async (sk) => TestableSigner.create(params, sk),
      // deno-lint-ignore require-await
      createVerifier: async (pk) => TestableVerifier.create(params, pk),
    }),
    signInternal: (sk, msg, addrnd) => {
      const signer = TestableSigner.create(params, sk);
      try {
        return signer.signInternal(msg, addrnd);
      } finally {
        signer.destroy();
      }
    },
    verifyInternal: (pk, sig, msg) =>
      TestableVerifier.create(params, pk).verifyInternal(sig, msg),
  };
}

/**
 * Creates a signer, and returns it with the arrays in which it holds the
 * private key `sk`.
 *
 * A signer gives no access to the private key which it holds, so the arrays
 * which are allocated while it is created are recorded: the ones which have
 * the key afterwards are what the signer holds.
 */
export async function createRecorded<T>(
  sk: Uint8Array,
  create: () => Promise<T>,
): Promise<[T, Uint8Array[]]> {
  const allocated: Uint8Array[] = [];
  const original = globalThis.Uint8Array;
  class Recorded extends original {
    // deno-lint-ignore no-explicit-any
    constructor(...args: any[]) {
      super(...(args as [number]));
      allocated.push(this);
    }
  }
  let created: T;
  try {
    // deno-lint-ignore no-explicit-any
    (globalThis as any).Uint8Array = Recorded;
    created = await create();
  } finally {
    globalThis.Uint8Array = original;
  }
  const held = allocated.filter((x) =>
    x.length === sk.length && x.every((v, i) => v === sk[i])
  );
  if (held.length === 0) {
    throw new Error("no array has the private key");
  }
  return [created, held];
}

/**
 * Creates the implementation of a signer, which the functions of the
 * package hide: the tests of what an operation leaves behind, and of what
 * runs inside sign(), need it.
 *
 * @param set The parameter set: "128s", "128f", ...
 */
export function createInternalSigner(
  set: string,
  sk: Uint8Array,
  opts?: SlhDsaCreateOptions,
): Promise<SlhDsaSigner> {
  const params = PARAMS[`SLH-DSA-SHAKE-${set}`];
  if (params === undefined) {
    throw new Error(`unknown parameter set: ${set}`);
  }
  return SlhDsaSigner._create(params, sk, opts);
}
