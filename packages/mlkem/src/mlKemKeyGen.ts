import { MlKemError } from "./errors.ts";
import { baseOf, type DecapKey, type MlKemBase } from "./mlKemBase.ts";
import { type MlKemParams, pkSizeOf, SEED_SIZE, skSizeOf } from "./params.ts";
import { add, multiply, ntt, polyToBytes, polyToMont, reduce } from "./poly.ts";
import { assertBytes, byteLengthOf, copyBytes, getCrypto } from "./utils.ts";

/**
 * K-PKE.KeyGen (FIPS 203, Algorithm 13) from d: returns ek, and leaves sHat,
 * tHat and the matrix A, transposed, in `key`. The caller must call
 * `b._zero()` afterwards.
 */
function kPkeKeyGen(
  p: MlKemParams,
  b: MlKemBase,
  key: DecapKey,
  d: Uint8Array,
): Uint8Array {
  const k = p.k;
  const [rho, sigma] = b._g(d, b._kByte);
  // The rows of A are the columns of the matrix which the key has.
  const a = key.aT.map((_, i) => key.aT.map((row) => row[i]));
  b._sampleMatrix(a, rho, false);
  const sHat = key.sHat;
  const tHat = key.tHat;
  const e = b._noise;
  for (let i = 0; i < k; i++) {
    p.cbd1(sHat[i], b._prf(b._bufPrf1, sigma, i));
    p.cbd1(e[i], b._prf(b._bufPrf1, sigma, k + i));
    reduce(ntt(sHat[i]));
    ntt(e[i]);
  }
  // tHat = A * sHat + eHat
  const pk = new Uint8Array(pkSizeOf(p));
  for (let i = 0; i < k; i++) {
    polyToMont(multiply(tHat[i], a[i], sHat));
    reduce(add(tHat[i], e[i]));
    polyToBytes(pk, i * 384, tHat[i]);
  }
  pk.set(rho, 384 * k);
  return pk;
}

/**
 * ML-KEM.KeyGen_internal (FIPS 203, Algorithm 16) from the seed d || z:
 * returns ek, and leaves the decapsulation key in `key`, decoded. The caller
 * must call `b._zero()` afterwards.
 */
export function deriveKey(
  p: MlKemParams,
  b: MlKemBase,
  key: DecapKey,
  seed: Uint8Array,
): Uint8Array {
  const pk = kPkeKeyGen(p, b, key, seed.subarray(0, 32));
  b._h(key.h, pk);
  key.z.set(seed.subarray(32, 64));
  return pk;
}

/**
 * ML-KEM.KeyGen_internal (FIPS 203, Algorithm 16) from the seed d || z:
 * [ek, dk].
 */
export function deriveKeyPairInternal(
  p: MlKemParams,
  seed: Uint8Array,
): [Uint8Array, Uint8Array] {
  const b = baseOf(p);
  try {
    const k = p.k;
    const key = b._key;
    const pk = deriveKey(p, b, key, seed);
    const dk = new Uint8Array(skSizeOf(p));
    for (let i = 0; i < k; i++) {
      polyToBytes(dk, i * 384, key.sHat[i]);
    }
    dk.set(pk, 384 * k);
    dk.set(key.h, 768 * k + 32);
    dk.set(key.z, 768 * k + 64);
    return [pk, dk];
  } finally {
    b._zero();
  }
}

// The encapsulation key of a seed.
function publicKeyOf(p: MlKemParams, seed: Uint8Array): Uint8Array {
  const b = baseOf(p);
  try {
    return kPkeKeyGen(p, b, b._key, seed.subarray(0, 32));
  } finally {
    b._zero();
  }
}

// A copy of a seed given by the caller, after validating its type and
// length.
function copySeed(seed: Uint8Array): Uint8Array {
  assertBytes(seed, "seed");
  if (byteLengthOf(seed) !== SEED_SIZE) {
    throw new Error("seed must be 64 bytes in length");
  }
  const copy = copyBytes(seed);
  if (copy.byteLength !== SEED_SIZE) {
    copy.fill(0);
    throw new Error("seed must be 64 bytes in length");
  }
  return copy;
}

/**
 * Generates a keypair [publicKey, privateKey], whose private key is a
 * 64-octet seed.
 * @internal
 */
// deno-lint-ignore require-await
export async function generateKeyPair(
  params: MlKemParams,
): Promise<[Uint8Array, Uint8Array]> {
  const seed = new Uint8Array(SEED_SIZE);
  try {
    getCrypto().getRandomValues(seed);
    return [publicKeyOf(params, seed), seed];
  } catch (e: unknown) {
    seed.fill(0);
    throw new MlKemError(e);
  }
}

/**
 * Derives a keypair [publicKey, privateKey] from a 64-octet seed, which is
 * the private key itself.
 * @internal
 */
// deno-lint-ignore require-await
export async function deriveKeyPair(
  params: MlKemParams,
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
    throw new MlKemError(e);
  }
}

/**
 * Expands a 64-octet seed to the decapsulation key of FIPS 203.
 * @internal
 */
// deno-lint-ignore require-await
export async function expandPrivateKey(
  params: MlKemParams,
  seed: Uint8Array,
): Promise<Uint8Array> {
  let copy: Uint8Array | undefined;
  try {
    copy = copySeed(seed);
    return deriveKeyPairInternal(params, copy)[1];
  } catch (e: unknown) {
    throw new MlKemError(e);
  } finally {
    copy?.fill(0);
  }
}
