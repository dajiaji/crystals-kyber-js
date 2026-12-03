import { SEED_BYTES } from "./consts.ts";
import { HqcError } from "./errors.ts";
import { baseOf, type DecapKey, type HqcBase } from "./hqcBase.ts";
import { type HqcParams, pkSizeOf } from "./params.ts";
import {
  assertBytes,
  byteLengthOf,
  copyBytes,
  getCrypto,
  wordsToBytes,
} from "./utils.ts";

/**
 * HQC-PKE.Keygen from seed_pke: returns the encryption key ek, and leaves
 * the vector y of the decryption key and the vectors h and s of the
 * encryption key in `key`. The caller must call `b._zero()` afterwards.
 */
export function pkeKeygen(
  p: HqcParams,
  b: HqcBase,
  key: DecapKey,
  seedPke: Uint8Array,
): Uint8Array {
  // (seed_pke.dk, seed_pke.ek) = I(seed_pke)
  const seeds = b._i(seedPke);
  const seedEk = seeds.subarray(SEED_BYTES);

  b._xofInit(seeds.subarray(0, SEED_BYTES));
  b._sampleFixedWeightVect1(key.y, p.omega);
  b._sampleFixedWeightVect1(b._vecX, p.omega);

  b._xofInit(seedEk);
  b._sampleVect(key.h);

  // s = x + h * y
  const s = key.s;
  const x = b._vecX;
  b._gf2x.mul(s, key.y, key.h);
  for (let i = 0; i < b._nWords; i++) {
    s[i] ^= x[i];
  }

  // ek = (seed_pke.ek, s)
  const ek = new Uint8Array(pkSizeOf(p));
  ek.set(seedEk, 0);
  wordsToBytes(ek, SEED_BYTES, s, b._nBytes);
  return ek;
}

/**
 * HQC-KEM.Keygen from seed_kem: returns the encapsulation key, and leaves
 * the decapsulation key in `key`, decoded. The caller must call `b._zero()`
 * afterwards.
 */
export function deriveKey(
  p: HqcParams,
  b: HqcBase,
  key: DecapKey,
  seed: Uint8Array,
): Uint8Array {
  // (seed_pke, sigma) = XOF(seed_kem || k / 8)
  b._xofInit(seed, p.k1);
  b._xofGetBytes(b._bufSeedPke);
  b._xofGetBytes(key.sigma);
  const pk = pkeKeygen(p, b, key, b._bufSeedPke);
  key.hEk.set(b._h(pk));
  return pk;
}

// The encapsulation key of seed_kem.
function publicKeyOf(p: HqcParams, seed: Uint8Array): Uint8Array {
  const b = baseOf(p);
  try {
    // seed_pke = XOF(seed_kem || k / 8)
    b._xofInit(seed, p.k1);
    b._xofGetBytes(b._bufSeedPke);
    return pkeKeygen(p, b, b._key, b._bufSeedPke);
  } finally {
    b._zero();
  }
}

// A copy of a seed given by the caller, after validating its type and
// length.
function copySeed(seed: Uint8Array): Uint8Array {
  assertBytes(seed, "seed");
  if (byteLengthOf(seed) !== SEED_BYTES) {
    throw new Error(`seed must be ${SEED_BYTES} bytes in length`);
  }
  const copy = copyBytes(seed);
  if (copy.byteLength !== SEED_BYTES) {
    copy.fill(0);
    throw new Error(`seed must be ${SEED_BYTES} bytes in length`);
  }
  return copy;
}

/**
 * Generates a keypair [publicKey, privateKey], whose private key is the
 * 32-octet seed_kem.
 * @internal
 */
// deno-lint-ignore require-await
export async function generateKeyPair(
  params: HqcParams,
): Promise<[Uint8Array, Uint8Array]> {
  const seed = new Uint8Array(SEED_BYTES);
  try {
    getCrypto().getRandomValues(seed);
    return [publicKeyOf(params, seed), seed];
  } catch (e: unknown) {
    seed.fill(0);
    throw new HqcError(e);
  }
}

/**
 * Derives a keypair [publicKey, privateKey] from a 32-octet seed, which is
 * the private key itself.
 * @internal
 */
// deno-lint-ignore require-await
export async function deriveKeyPair(
  params: HqcParams,
  seed: Uint8Array,
): Promise<[Uint8Array, Uint8Array]> {
  let copy: Uint8Array | undefined;
  try {
    // The public key is derived from the copy which is returned as the
    // private key, so that they belong together.
    copy = copySeed(seed);
    return [publicKeyOf(params, copy), copy];
  } catch (e: unknown) {
    copy?.fill(0);
    throw new HqcError(e);
  }
}
