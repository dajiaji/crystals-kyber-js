/**
 * Algorithms to benchmark: the same set as bench/bundle.
 *
 * Each library side names what its adapter imports.
 *
 * - `webpqc`: the packages of this repository, bundled from their sources.
 *   ML-KEM and ML-DSA are measured with `useWebCrypto: false` and `true`.
 * - `noble`: `@noble/post-quantum`, the pure JavaScript implementation which
 *   is most widely used.
 * - `wasm`: `@oqs/liboqs-js`, liboqs compiled to WebAssembly.
 *
 * Neither of the other two implements the version of HQC which `@webpqc/hqc`
 * does (HQC specifications v5.1): `@noble/post-quantum` has no HQC, and
 * liboqs has an earlier version, whose keys and ciphertexts differ. The HQC
 * suites are therefore measured for `@webpqc/hqc` only.
 *
 * `@webpqc/fndsa` implements Falcon of the round 3 submission, as FIPS 206 is
 * not published yet. It is measured against the padded variants of the other
 * two, which have its signature format.
 */

/** A key encapsulation mechanism or a digital signature algorithm. */
export type Kind = "kem" | "dsa";

export const OPS = [
  "keygen",
  "encap",
  "decap",
  "import+encap",
  "import+decap",
  "sign",
  "verify",
  "import+sign",
  "import+verify",
] as const;
export type Op = (typeof OPS)[number];

const DSA_OPS: readonly Op[] = ["keygen", "sign", "verify"];
/**
 * With the operations which also import the key each time. They matter for
 * ML-KEM, HQC, ML-DSA and FN-DSA, where decoding a key takes a good part of an
 * operation: a decapsulator of HQC derives the key pair from the private
 * key, which is a seed, and a signer of FN-DSA expands the private key to the
 * LDL tree. Importing an SLH-DSA key only copies it.
 */
const KEM_OPS: readonly Op[] = [
  "keygen",
  "encap",
  "decap",
  "import+encap",
  "import+decap",
];
const IMPORT_DSA_OPS: readonly Op[] = [
  ...DSA_OPS,
  "import+sign",
  "import+verify",
];

/** What the adapter of `@webpqc/*` imports from the package. */
export interface WebpqcSpec {
  readonly pkg: string;
  /** The functions of the parameter set. */
  readonly generateKeyPair: string;
  readonly createEncapsulator?: string;
  readonly createDecapsulator?: string;
  readonly createSigner?: string;
  readonly createVerifier?: string;
  /**
   * ML-KEM and ML-DSA: expands the private key, which is a seed, to the form
   * of FIPS 203 and 204, which the other libraries have.
   */
  readonly expandPrivateKey?: string;
  /** The Web Cryptography API name, if the package can delegate to it. */
  readonly native?: string;
}

/** `[module, exportName]` */
export type Import = readonly [module: string, name: string];

export interface Suite {
  readonly id: string;
  readonly label: string;
  readonly kind: Kind;
  readonly ops: readonly Op[];
  readonly webpqc: WebpqcSpec;
  /** Absent if `@noble/post-quantum` does not implement the algorithm. */
  readonly noble?: Import;
  /** Absent if `@oqs/liboqs-js` does not implement the algorithm. */
  readonly wasm?: Import;
}

const NOBLE_ML_KEM = "@noble/post-quantum/ml-kem.js";
const NOBLE_ML_DSA = "@noble/post-quantum/ml-dsa.js";
const NOBLE_SLH_DSA = "@noble/post-quantum/slh-dsa.js";
const NOBLE_FALCON = "@noble/post-quantum/falcon.js";
const LIBOQS_KEM = "@oqs/liboqs-js/kem";
const LIBOQS_SIG = "@oqs/liboqs-js/sig";

const mlKem = (size: number): Suite => ({
  id: `mlkem${size}`,
  label: `ML-KEM-${size}`,
  kind: "kem",
  ops: KEM_OPS,
  webpqc: {
    pkg: "@webpqc/mlkem",
    generateKeyPair: `generateMlKem${size}KeyPair`,
    createEncapsulator: `createMlKem${size}Encapsulator`,
    createDecapsulator: `createMlKem${size}Decapsulator`,
    expandPrivateKey: `expandMlKem${size}PrivateKey`,
    native: `ML-KEM-${size}`,
  },
  noble: [NOBLE_ML_KEM, `ml_kem${size}`],
  wasm: [LIBOQS_KEM, `createMLKEM${size}`],
});

const mlDsa = (size: number): Suite => ({
  id: `mldsa${size}`,
  label: `ML-DSA-${size}`,
  kind: "dsa",
  ops: IMPORT_DSA_OPS,
  webpqc: {
    pkg: "@webpqc/mldsa",
    generateKeyPair: `generateMlDsa${size}KeyPair`,
    createSigner: `createMlDsa${size}Signer`,
    createVerifier: `createMlDsa${size}Verifier`,
    expandPrivateKey: `expandMlDsa${size}PrivateKey`,
    native: `ML-DSA-${size}`,
  },
  noble: [NOBLE_ML_DSA, `ml_dsa${size}`],
  wasm: [LIBOQS_SIG, `createMLDSA${size}`],
});

const hqc = (level: number): Suite => ({
  id: `hqc${level}`,
  label: `HQC-${level}`,
  kind: "kem",
  ops: KEM_OPS,
  webpqc: {
    pkg: "@webpqc/hqc",
    generateKeyPair: `generateHqc${level}KeyPair`,
    createEncapsulator: `createHqc${level}Encapsulator`,
    createDecapsulator: `createHqc${level}Decapsulator`,
  },
});

const slhDsa = (name: string): Suite => ({
  id: `slhdsashake${name}`,
  label: `SLH-DSA-SHAKE-${name}`,
  kind: "dsa",
  ops: DSA_OPS,
  webpqc: {
    pkg: "@webpqc/slhdsa",
    generateKeyPair: `generateSlhDsaShake${name}KeyPair`,
    createSigner: `createSlhDsaShake${name}Signer`,
    createVerifier: `createSlhDsaShake${name}Verifier`,
  },
  noble: [NOBLE_SLH_DSA, `slh_dsa_shake_${name}`],
  wasm: [LIBOQS_SIG, `createSlhDsaShake${name}`],
});

const fnDsa = (size: number): Suite => ({
  id: `fndsa${size}`,
  label: `FN-DSA-${size}`,
  kind: "dsa",
  ops: IMPORT_DSA_OPS,
  webpqc: {
    pkg: "@webpqc/fndsa",
    generateKeyPair: `generateFnDsa${size}KeyPair`,
    createSigner: `createFnDsa${size}Signer`,
    createVerifier: `createFnDsa${size}Verifier`,
  },
  noble: [NOBLE_FALCON, `falcon${size}padded`],
  wasm: [LIBOQS_SIG, `createFalconPadded${size}`],
});

export const SUITES: readonly Suite[] = [
  mlKem(512),
  mlKem(768),
  mlKem(1024),
  mlDsa(44),
  mlDsa(65),
  mlDsa(87),
  hqc(1),
  hqc(3),
  hqc(5),
  slhDsa("128s"),
  slhDsa("128f"),
  slhDsa("192s"),
  slhDsa("192f"),
  slhDsa("256s"),
  slhDsa("256f"),
  fnDsa(512),
  fnDsa(1024),
];
