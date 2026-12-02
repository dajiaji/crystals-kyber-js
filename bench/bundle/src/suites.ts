/**
 * Algorithms to benchmark.
 *
 * Each library side is described as `[package, exportName]`.
 *
 * - `webpqc`: the packages of this repository, bundled from their sources.
 *   `@webpqc/mldsa` and `@webpqc/slhdsa` have functions per role: the ones
 *   which derive a key pair, and the factory functions of a signer, which
 *   holds a private key, and of a verifier, which holds a public key.
 * - `noble`: `@noble/post-quantum`, the pure JavaScript implementation which
 *   is most widely used.
 * - `liboqs`: `@oqs/liboqs-js`, liboqs compiled to WebAssembly, as in
 *   bench/perf. Each algorithm is a module of its own, which has the
 *   WebAssembly binary.
 *
 * Neither of the other two implements the version of HQC which `@webpqc/hqc`
 * does (HQC specifications v5.1): `@noble/post-quantum` has no HQC, and
 * liboqs has an earlier version, whose keys and ciphertexts differ. The HQC
 * suites are therefore measured for `@webpqc/hqc` only.
 */

/** `[package, exportName]` */
export type Import = readonly [pkg: string, name: string];

/** `[package, exportName, ...]`: the functions which an application uses. */
export type Imports = readonly [pkg: string, ...names: string[]];

/** A key encapsulation mechanism or a digital signature algorithm. */
export type Kind = "kem" | "dsa";

export const ROLES = {
  kem: ["keygen", "encap", "decap"],
  dsa: ["keygen", "sign", "verify"],
} as const satisfies Record<Kind, readonly string[]>;
export type Role = (typeof ROLES)[Kind][number];

export interface Suite {
  readonly id: string;
  readonly label: string;
  readonly kind: Kind;
  /** The size in bytes of the seed which a key pair is derived from. */
  readonly seedSize: number;
  /** The functions which the application of the role uses. */
  readonly webpqc: (role: Role) => Imports;
  /** Absent if `@noble/post-quantum` does not implement the algorithm. */
  readonly noble?: Import;
  /** Absent if `@oqs/liboqs-js` does not implement the algorithm. */
  readonly liboqs?: Import;
}

const WEBPQC_ML_KEM = "@webpqc/mlkem";
const WEBPQC_ML_DSA = "@webpqc/mldsa";
const WEBPQC_HQC = "@webpqc/hqc";
const WEBPQC_SLH_DSA = "@webpqc/slhdsa";

/** ML-KEM.KeyGen_internal takes d || z. */
const ML_KEM_SEED_SIZE = 64;
/** ML-DSA.KeyGen_internal takes xi. */
const ML_DSA_SEED_SIZE = 32;
/** HQC-KEM.Keygen derives a key pair from seed_kem. */
const HQC_SEED_SIZE = 32;

/** One factory function for all the roles. */
const mlKem = (size: number) => (): Imports => [
  WEBPQC_ML_KEM,
  `createMlKem${size}`,
];

/**
 * The signer for `sign`, and the verifier for `verify`. The private key is
 * the seed, so `keygen` also expands it to the form of FIPS 204, which
 * `@noble/post-quantum` has.
 */
const mlDsa = (size: number) => (role: Role): Imports =>
  role === "keygen"
    ? [
      WEBPQC_ML_DSA,
      `deriveMlDsa${size}KeyPair`,
      `expandMlDsa${size}PrivateKey`,
    ]
    : [
      WEBPQC_ML_DSA,
      `createMlDsa${size}${role === "verify" ? "Verifier" : "Signer"}`,
    ];

/** One factory function for all the roles. */
const hqc = (level: number) => (): Imports => [
  WEBPQC_HQC,
  `createHqc${level}`,
];

/** The signer for `sign`, and the verifier for `verify`, as ML-DSA. */
const slhDsa = (name: string) => (role: Role): Imports => [
  WEBPQC_SLH_DSA,
  role === "keygen"
    ? `deriveSlhDsaShake${name}KeyPair`
    : `createSlhDsaShake${name}${role === "verify" ? "Verifier" : "Signer"}`,
];

const NOBLE_ML_KEM = "@noble/post-quantum/ml-kem.js";
const NOBLE_ML_DSA = "@noble/post-quantum/ml-dsa.js";
const NOBLE_SLH_DSA = "@noble/post-quantum/slh-dsa.js";
const LIBOQS_KEM = "@oqs/liboqs-js/kem";
const LIBOQS_SIG = "@oqs/liboqs-js/sig";

/**
 * slh_keygen_internal takes SK.seed || SK.prf || PK.seed, each of which has
 * n octets: n is 16, 24 or 32 for the security category 1, 3 or 5.
 */
const slhDsaSuite = (name: string, n: number): Suite => ({
  id: `slhdsashake${name}`,
  label: `SLH-DSA-SHAKE-${name}`,
  kind: "dsa",
  seedSize: 3 * n,
  webpqc: slhDsa(name),
  noble: [NOBLE_SLH_DSA, `slh_dsa_shake_${name}`],
  liboqs: [LIBOQS_SIG, `createSlhDsaShake${name}`],
});

export const SUITES: readonly Suite[] = [
  {
    id: "mlkem512",
    label: "ML-KEM-512",
    kind: "kem",
    seedSize: ML_KEM_SEED_SIZE,
    webpqc: mlKem(512),
    noble: [NOBLE_ML_KEM, "ml_kem512"],
    liboqs: [LIBOQS_KEM, "createMLKEM512"],
  },
  {
    id: "mlkem768",
    label: "ML-KEM-768",
    kind: "kem",
    seedSize: ML_KEM_SEED_SIZE,
    webpqc: mlKem(768),
    noble: [NOBLE_ML_KEM, "ml_kem768"],
    liboqs: [LIBOQS_KEM, "createMLKEM768"],
  },
  {
    id: "mlkem1024",
    label: "ML-KEM-1024",
    kind: "kem",
    seedSize: ML_KEM_SEED_SIZE,
    webpqc: mlKem(1024),
    noble: [NOBLE_ML_KEM, "ml_kem1024"],
    liboqs: [LIBOQS_KEM, "createMLKEM1024"],
  },
  {
    id: "mldsa44",
    label: "ML-DSA-44",
    kind: "dsa",
    seedSize: ML_DSA_SEED_SIZE,
    webpqc: mlDsa(44),
    noble: [NOBLE_ML_DSA, "ml_dsa44"],
    liboqs: [LIBOQS_SIG, "createMLDSA44"],
  },
  {
    id: "mldsa65",
    label: "ML-DSA-65",
    kind: "dsa",
    seedSize: ML_DSA_SEED_SIZE,
    webpqc: mlDsa(65),
    noble: [NOBLE_ML_DSA, "ml_dsa65"],
    liboqs: [LIBOQS_SIG, "createMLDSA65"],
  },
  {
    id: "mldsa87",
    label: "ML-DSA-87",
    kind: "dsa",
    seedSize: ML_DSA_SEED_SIZE,
    webpqc: mlDsa(87),
    noble: [NOBLE_ML_DSA, "ml_dsa87"],
    liboqs: [LIBOQS_SIG, "createMLDSA87"],
  },
  {
    id: "hqc1",
    label: "HQC-1",
    kind: "kem",
    seedSize: HQC_SEED_SIZE,
    webpqc: hqc(1),
  },
  {
    id: "hqc3",
    label: "HQC-3",
    kind: "kem",
    seedSize: HQC_SEED_SIZE,
    webpqc: hqc(3),
  },
  {
    id: "hqc5",
    label: "HQC-5",
    kind: "kem",
    seedSize: HQC_SEED_SIZE,
    webpqc: hqc(5),
  },
  slhDsaSuite("128s", 16),
  slhDsaSuite("128f", 16),
  slhDsaSuite("192s", 24),
  slhDsaSuite("192f", 24),
  slhDsaSuite("256s", 32),
  slhDsaSuite("256f", 32),
];
