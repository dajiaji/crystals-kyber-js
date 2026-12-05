import {
  type AkpAlgorithm,
  ML_DSA_44,
  ML_DSA_65,
  ML_DSA_87,
  ML_KEM_1024,
  ML_KEM_512,
  ML_KEM_768,
  SLH_DSA_SHAKE_128F,
  SLH_DSA_SHAKE_128S,
  SLH_DSA_SHAKE_192F,
  SLH_DSA_SHAKE_192S,
  SLH_DSA_SHAKE_256F,
  SLH_DSA_SHAKE_256S,
} from "../mod.ts";

/** An algorithm of the package, and what the specifications say about it. */
export interface AlgorithmCase {
  /** The algorithm under test. */
  alg: AkpAlgorithm;
  /** The value of "alg", and the name in the Web Cryptography API. */
  name: string;
  /** The size of the public key in octets. */
  pubSize: number;
  /** The size of the private key in octets. */
  privSize: number;
}

/**
 * The algorithms of the package. The sizes are written here again, from
 * FIPS 203 (Table 3), FIPS 204 (Table 2) and FIPS 205 (Table 2), and not
 * taken from the algorithms, which they test.
 */
export const ALGORITHMS: AlgorithmCase[] = [
  { alg: ML_DSA_44, name: "ML-DSA-44", pubSize: 1312, privSize: 32 },
  { alg: ML_DSA_65, name: "ML-DSA-65", pubSize: 1952, privSize: 32 },
  { alg: ML_DSA_87, name: "ML-DSA-87", pubSize: 2592, privSize: 32 },
  { alg: ML_KEM_512, name: "ML-KEM-512", pubSize: 800, privSize: 64 },
  { alg: ML_KEM_768, name: "ML-KEM-768", pubSize: 1184, privSize: 64 },
  { alg: ML_KEM_1024, name: "ML-KEM-1024", pubSize: 1568, privSize: 64 },
  {
    alg: SLH_DSA_SHAKE_128S,
    name: "SLH-DSA-SHAKE-128s",
    pubSize: 32,
    privSize: 64,
  },
  {
    alg: SLH_DSA_SHAKE_128F,
    name: "SLH-DSA-SHAKE-128f",
    pubSize: 32,
    privSize: 64,
  },
  {
    alg: SLH_DSA_SHAKE_192S,
    name: "SLH-DSA-SHAKE-192s",
    pubSize: 48,
    privSize: 96,
  },
  {
    alg: SLH_DSA_SHAKE_192F,
    name: "SLH-DSA-SHAKE-192f",
    pubSize: 48,
    privSize: 96,
  },
  {
    alg: SLH_DSA_SHAKE_256S,
    name: "SLH-DSA-SHAKE-256s",
    pubSize: 64,
    privSize: 128,
  },
  {
    alg: SLH_DSA_SHAKE_256F,
    name: "SLH-DSA-SHAKE-256f",
    pubSize: 64,
    privSize: 128,
  },
];

/** An algorithm which signs, for the tests of JWS. */
export interface SignatureAlgorithmCase {
  /** The name of the algorithm, which is the value of "alg". */
  name: string;
  /** The size of the signature in octets. */
  sigSize: number;
}

/**
 * The algorithms of the package which sign: the ones whose signers and
 * verifiers `@webpqc/mldsa` and `@webpqc/slhdsa` create. The package does
 * not know the sizes of their signatures, which are the ones of FIPS 204 and
 * FIPS 205: the tests give them to what signs in place of the algorithms.
 */
export const SIGNATURE_ALGORITHMS: SignatureAlgorithmCase[] = [
  { name: "ML-DSA-44", sigSize: 2420 },
  { name: "ML-DSA-65", sigSize: 3309 },
  { name: "ML-DSA-87", sigSize: 4627 },
  { name: "SLH-DSA-SHAKE-128s", sigSize: 7856 },
  { name: "SLH-DSA-SHAKE-128f", sigSize: 17088 },
  { name: "SLH-DSA-SHAKE-192s", sigSize: 16224 },
  { name: "SLH-DSA-SHAKE-192f", sigSize: 35664 },
  { name: "SLH-DSA-SHAKE-256s", sigSize: 29792 },
  { name: "SLH-DSA-SHAKE-256f", sigSize: 49856 },
];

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

/** Random octets: `getRandomValues` fills at most 65536 at a time. */
export function randomBytes(n: number): Uint8Array {
  const bytes = new Uint8Array(n);
  for (let i = 0; i < n; i += 65536) {
    crypto.getRandomValues(bytes.subarray(i, i + 65536));
  }
  return bytes;
}

/**
 * base64url without padding, by `btoa`: an implementation which shares
 * nothing with the one under test.
 */
export function referenceEncode(bytes: Uint8Array): string {
  let binary = "";
  for (const b of bytes) {
    binary += String.fromCharCode(b);
  }
  return btoa(binary)
    .replaceAll("+", "-")
    .replaceAll("/", "_")
    .replaceAll("=", "");
}

/** The JWK Thumbprint of RFC 9964, Section 6, written out step by step. */
export async function referenceThumbprint(
  alg: string,
  publicKey: Uint8Array,
  hash = "SHA-256",
): Promise<string> {
  const json = '{"alg":"' + alg + '","kty":"AKP","pub":"' +
    referenceEncode(publicKey) + '"}';
  const digest = await crypto.subtle.digest(
    hash,
    new TextEncoder().encode(json),
  );
  return referenceEncode(new Uint8Array(digest));
}
