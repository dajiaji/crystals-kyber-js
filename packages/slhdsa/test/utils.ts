import type { SlhDsaSignerInterface, SlhDsaVerifierInterface } from "../mod.ts";
import {
  SLH_DSA_SHAKE_128F,
  SLH_DSA_SHAKE_128S,
  SLH_DSA_SHAKE_192F,
  SLH_DSA_SHAKE_192S,
  SLH_DSA_SHAKE_256F,
  SLH_DSA_SHAKE_256S,
  type SlhDsaParams,
} from "../src/params.ts";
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

/**
 * A signer and a verifier of the same parameter set as one object, for the
 * tests which need both.
 */
export interface SlhDsaPair
  extends SlhDsaSignerInterface, SlhDsaVerifierInterface {
  readonly signer: SlhDsaSignerInterface;
  readonly verifier: SlhDsaVerifierInterface;
}

function pairOf<
  S extends SlhDsaSignerInterface,
  V extends SlhDsaVerifierInterface,
>(signer: S, verifier: V): SlhDsaPair & { signer: S; verifier: V } {
  return {
    signer,
    verifier,
    generateKeyPair: () => signer.generateKeyPair(),
    deriveKeyPair: (seed) => signer.deriveKeyPair(seed),
    sign: (sk, msg, opts) => signer.sign(sk, msg, opts),
    verify: (pk, sig, msg, opts) => verifier.verify(pk, sig, msg, opts),
  };
}

export async function createPair(
  createSigner: () => Promise<SlhDsaSignerInterface>,
  createVerifier: () => Promise<SlhDsaVerifierInterface>,
): Promise<SlhDsaPair> {
  return pairOf(await createSigner(), await createVerifier());
}

/**
 * SLH-DSA with the internal interfaces of FIPS 205 exposed, which the test
 * vectors for slh_sign_internal / slh_verify_internal need.
 */
export interface TestableSlhDsa extends SlhDsaPair {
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

class TestableSigner extends SlhDsaSigner {
  signInternal(
    sk: Uint8Array,
    msg: Uint8Array,
    addrnd?: Uint8Array,
  ): Uint8Array {
    try {
      // PK.seed is used in place of addrnd for the deterministic variant
      const n = sk.length / 4;
      const optRand = addrnd ?? sk.subarray(2 * n, 3 * n);
      return this._signInternal(sk, [msg], optRand);
    } finally {
      // _signInternal leaves the cleanup to its caller, as sign() does it
      this._zero();
    }
  }
}

class TestableVerifier extends SlhDsaVerifier {
  verifyInternal(pk: Uint8Array, sig: Uint8Array, msg: Uint8Array): boolean {
    try {
      return this._verifyInternal(pk, sig, [msg]);
    } finally {
      // _verifyInternal leaves the cleanup to its caller, as verify() does it
      this._zero();
    }
  }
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

// deno-lint-ignore require-await
export async function createTestableSlhDsa(
  name: string,
): Promise<TestableSlhDsa> {
  const params = PARAMS[name];
  if (params === undefined) {
    throw new Error(`unknown parameter set: ${name}`);
  }
  const signer = new TestableSigner(params, globalThis.crypto);
  const verifier = new TestableVerifier(params);
  return {
    ...pairOf(signer, verifier),
    signInternal: (sk, msg, addrnd) => signer.signInternal(sk, msg, addrnd),
    verifyInternal: (pk, sig, msg) => verifier.verifyInternal(pk, sig, msg),
  };
}
