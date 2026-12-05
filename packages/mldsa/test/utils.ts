import {
  createMlDsa44Signer,
  createMlDsa44Verifier,
  createMlDsa65Signer,
  createMlDsa65Verifier,
  createMlDsa87Signer,
  createMlDsa87Verifier,
  deriveMlDsa44KeyPair,
  deriveMlDsa65KeyPair,
  deriveMlDsa87KeyPair,
  expandMlDsa44PrivateKey,
  expandMlDsa65PrivateKey,
  expandMlDsa87PrivateKey,
  generateMlDsa44KeyPair,
  generateMlDsa65KeyPair,
  generateMlDsa87KeyPair,
  type MlDsaCreateOptions,
  type MlDsaSignerInterface,
  type MlDsaVerifierInterface,
} from "../mod.ts";
import { Keccak } from "../src/deps.ts";
import { MlDsaSigner } from "../src/mlDsaSigner.ts";
import { ML_DSA_44, ML_DSA_65, ML_DSA_87 } from "../src/params.ts";

declare const Deno: undefined;
const isDeno = () => typeof Deno !== "undefined";

export function testVectorPath(): string {
  if (isDeno()) {
    return "./test/vectors";
  }
  return "../../../packages/mldsa/test/vectors";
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

export function bytesToHex(v: Uint8Array): string {
  return [...v].map((x) => x.toString(16).padStart(2, "0")).join("");
}

/** The parameter sets, by the name the test vectors use. */
export const PARAMETER_SETS = ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"] as const;

export type ParameterSet = typeof PARAMETER_SETS[number];

/** The functions and the sizes in octets of a parameter set. */
export interface MlDsaSuite {
  readonly name: ParameterSet;
  readonly pk: number;
  /** The size of the private key in the expanded form. */
  readonly sk: number;
  readonly sig: number;
  generateKeyPair(): Promise<[Uint8Array, Uint8Array]>;
  deriveKeyPair(seed: Uint8Array): Promise<[Uint8Array, Uint8Array]>;
  expandPrivateKey(seed: Uint8Array): Promise<Uint8Array>;
  createSigner(
    sk: Uint8Array,
    opts?: MlDsaCreateOptions,
  ): Promise<MlDsaSignerInterface>;
  /**
   * Creates the implementation of a signer, which createSigner() hides:
   * the tests of the internal interfaces of FIPS 204, and of what an
   * operation leaves behind, need it.
   */
  createInternalSigner(
    sk: Uint8Array,
    opts?: MlDsaCreateOptions,
  ): Promise<MlDsaSignerInterface>;
  createVerifier(
    pk: Uint8Array,
    opts?: MlDsaCreateOptions,
  ): Promise<MlDsaVerifierInterface>;
}

export const SUITES: Record<ParameterSet, MlDsaSuite> = {
  "ML-DSA-44": {
    name: "ML-DSA-44",
    pk: 1312,
    sk: 2560,
    sig: 2420,
    generateKeyPair: generateMlDsa44KeyPair,
    deriveKeyPair: deriveMlDsa44KeyPair,
    expandPrivateKey: expandMlDsa44PrivateKey,
    createSigner: createMlDsa44Signer,
    createInternalSigner: (sk, opts) =>
      MlDsaSigner._create(ML_DSA_44, sk, opts),
    createVerifier: createMlDsa44Verifier,
  },
  "ML-DSA-65": {
    name: "ML-DSA-65",
    pk: 1952,
    sk: 4032,
    sig: 3309,
    generateKeyPair: generateMlDsa65KeyPair,
    deriveKeyPair: deriveMlDsa65KeyPair,
    expandPrivateKey: expandMlDsa65PrivateKey,
    createSigner: createMlDsa65Signer,
    createInternalSigner: (sk, opts) =>
      MlDsaSigner._create(ML_DSA_65, sk, opts),
    createVerifier: createMlDsa65Verifier,
  },
  "ML-DSA-87": {
    name: "ML-DSA-87",
    pk: 2592,
    sk: 4896,
    sig: 4627,
    generateKeyPair: generateMlDsa87KeyPair,
    deriveKeyPair: deriveMlDsa87KeyPair,
    expandPrivateKey: expandMlDsa87PrivateKey,
    createSigner: createMlDsa87Signer,
    createInternalSigner: (sk, opts) =>
      MlDsaSigner._create(ML_DSA_87, sk, opts),
    createVerifier: createMlDsa87Verifier,
  },
};

export function getSuite(name: string): MlDsaSuite {
  const suite = SUITES[name as ParameterSet];
  if (suite === undefined) {
    throw new Error(`unknown parameter set: ${name}`);
  }
  return suite;
}

// The internal interfaces of FIPS 204, which the test vectors for
// ML-DSA.Sign_internal / ML-DSA.Verify_internal need. They are not exposed
// by the package, so the tests reach into the instances.

/** The non-public members of an instance. */
// deno-lint-ignore no-explicit-any
export const internals = (v: unknown): any => v;

// H: SHAKE256 over the concatenation of `inputs`, with a 64-octet output.
function h64(...inputs: Uint8Array[]): Uint8Array {
  const h = new Keccak(136, 0x1f, 64, true);
  for (const input of inputs) h.updateUnsafe(input);
  return h.writeIntoUnsafe(new Uint8Array(64));
}

/** ML-DSA.Sign_internal with an externally computed mu. */
export function signMu(
  signer: MlDsaSignerInterface,
  mu: Uint8Array,
  rnd: Uint8Array,
): Uint8Array {
  return internals(signer)._signMu(mu, rnd);
}

/**
 * ML-DSA.Sign_internal for a formatted message M'. A signer gives no access
 * to the private key which it holds, so tr is computed from the public key.
 */
export function signInternal(
  signer: MlDsaSignerInterface,
  pk: Uint8Array,
  mPrime: Uint8Array,
  rnd: Uint8Array,
): Uint8Array {
  // tr = H(pk, 64), mu = H(tr || M', 64)
  return signMu(signer, h64(h64(pk), mPrime), rnd);
}

/** ML-DSA.Verify_internal with an externally computed mu. */
export function verifyMu(
  verifier: MlDsaVerifierInterface,
  sig: Uint8Array,
  mu: Uint8Array,
): boolean {
  try {
    return internals(verifier)._verifyMu(mu, sig);
  } finally {
    // _verifyMu leaves the cleanup to its caller, as verify() does it
    internals(verifier)._zeroHashes();
  }
}

/** ML-DSA.Verify_internal for a formatted message M'. */
export function verifyInternal(
  verifier: MlDsaVerifierInterface,
  sig: Uint8Array,
  mPrime: Uint8Array,
): boolean {
  return verifyMu(verifier, sig, h64(internals(verifier)._tr, mPrime));
}
