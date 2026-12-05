/**
 * This implementation follows NIST FIPS 204 and the structure of the reference
 * implementation at https://github.com/pq-crystals/dilithium (public domain /
 * Apache-2.0).
 */
import { D, N, Q } from "./consts.ts";
import { MlDsaError } from "./errors.ts";
import {
  MlDsaBase,
  RHO_PRIME_SIZE,
  SEED_SIZE,
  SHAKE256_RATE,
  T0_POLY_SIZE,
  T1_BITS,
  T1_POLY_SIZE,
  TR_SIZE,
} from "./mlDsaBase.ts";
import type { MlDsaParams } from "./params.ts";
import {
  bitPack,
  invNtt,
  matrixRowMul,
  newPolyVec,
  ntt,
  type Poly,
  reduce,
  simpleBitPack,
  zeroPolyVec,
} from "./poly.ts";
import { assertBytes, byteLengthOf, copyBytes, getCrypto } from "./utils.ts";

/**
 * Key generation of ML-DSA.
 *
 * It is a module of its own, and not a part of the signer, so that an
 * application which only generates key pairs does not bundle signing. A
 * signer of a private key which is a seed expands it with keyGenInternal().
 */
class MlDsaKeyGen extends MlDsaBase {
  /**
   * ML-DSA.KeyGen_internal (FIPS 204, Algorithm 6).
   *
   * @param xi A 32-octet seed.
   * @returns A keypair [publicKey, privateKey].
   * @internal
   */
  _keyGenInternal(xi: Uint8Array): [Uint8Array, Uint8Array] {
    const k = this._k;
    const l = this._l;
    const seeds = new Uint8Array(2 * SEED_SIZE + RHO_PRIME_SIZE);
    const s1 = newPolyVec(l);
    const s1Hat = newPolyVec(l);
    const s2 = newPolyVec(k);
    const t0 = newPolyVec(k);
    const t = new Int32Array(N);
    try {
      this._h(seeds, xi, Uint8Array.of(k, l));
      const rho = seeds.subarray(0, SEED_SIZE);
      const rhoPrime = seeds.subarray(SEED_SIZE, SEED_SIZE + RHO_PRIME_SIZE);
      const key = seeds.subarray(SEED_SIZE + RHO_PRIME_SIZE);

      const a = this._expandA(rho);
      for (let i = 0; i < l; i++) {
        this._rejBoundedPoly(s1[i], rhoPrime, i);
        s1Hat[i].set(s1[i]);
        ntt(s1Hat[i]);
      }
      for (let i = 0; i < k; i++) {
        this._rejBoundedPoly(s2[i], rhoPrime, l + i);
      }

      const pk = new Uint8Array(this._pkSize);
      const sk = new Uint8Array(this._skSize);
      pk.set(rho, 0);
      const t1 = new Int32Array(N);
      for (let i = 0; i < k; i++) {
        // t = NTT^-1(A * NTT(s1)) + s2
        matrixRowMul(t, a[i], s1Hat);
        reduce(t);
        invNtt(t);
        for (let j = 0; j < N; j++) {
          let v = t[j] + s2[i][j];
          v += (v >> 31) & Q;
          // Power2Round
          const hi = (v + (1 << (D - 1)) - 1) >> D;
          t1[j] = hi;
          t0[i][j] = v - (hi << D);
        }
        simpleBitPack(pk, SEED_SIZE + i * T1_POLY_SIZE, t1, T1_BITS);
      }

      let off = 0;
      sk.set(rho, off);
      off += SEED_SIZE;
      sk.set(key, off);
      off += SEED_SIZE;
      this._h(sk.subarray(off, off + TR_SIZE), pk);
      off += TR_SIZE;
      for (let i = 0; i < l; i++) {
        bitPack(sk, off, s1[i], this._etaBits, this._eta);
        off += this._etaPolySize;
      }
      for (let i = 0; i < k; i++) {
        bitPack(sk, off, s2[i], this._etaBits, this._eta);
        off += this._etaPolySize;
      }
      for (let i = 0; i < k; i++) {
        bitPack(sk, off, t0[i], D, 1 << (D - 1));
        off += T0_POLY_SIZE;
      }
      return [pk, sk];
    } finally {
      seeds.fill(0);
      t.fill(0);
      zeroPolyVec(s1);
      zeroPolyVec(s1Hat);
      zeroPolyVec(s2);
      zeroPolyVec(t0);
      this._zeroHashes();
    }
  }

  // RejBoundedPoly (FIPS 204, Algorithm 31)
  private _rejBoundedPoly(
    out: Poly,
    rhoPrime: Uint8Array,
    nonce: number,
  ): void {
    const buf = this._block256;
    const eta = this._eta;
    this._nonceBuf[0] = nonce & 0xFF;
    this._nonceBuf[1] = nonce >> 8;
    this._shake256.reset();
    this._shake256.updateUnsafe(rhoPrime).updateUnsafe(this._nonceBuf);
    let ctr = 0;
    while (ctr < N) {
      this._shake256.writeIntoUnsafe(buf);
      for (let pos = 0; pos < SHAKE256_RATE && ctr < N; pos++) {
        let t0 = buf[pos] & 0x0F;
        let t1 = buf[pos] >> 4;
        if (eta === 2) {
          if (t0 < 15) {
            t0 -= ((205 * t0) >>> 10) * 5; // t0 mod 5
            out[ctr++] = 2 - t0;
          }
          if (t1 < 15 && ctr < N) {
            t1 -= ((205 * t1) >>> 10) * 5;
            out[ctr++] = 2 - t1;
          }
        } else {
          if (t0 < 9) {
            out[ctr++] = 4 - t0;
          }
          if (t1 < 9 && ctr < N) {
            out[ctr++] = 4 - t1;
          }
        }
      }
    }
  }
}

/**
 * ML-DSA.KeyGen_internal (FIPS 204, Algorithm 6).
 *
 * @param xi A 32-octet seed.
 * @returns A keypair [publicKey, privateKey], whose private key is in the
 * expanded form of FIPS 204.
 */
export function keyGenInternal(
  params: MlDsaParams,
  xi: Uint8Array,
): [Uint8Array, Uint8Array] {
  return new MlDsaKeyGen(params)._keyGenInternal(xi);
}

/**
 * Generates a keypair [publicKey, privateKey], whose private key is a
 * 32-octet seed.
 * @internal
 */
// deno-lint-ignore require-await
export async function generateKeyPair(
  params: MlDsaParams,
): Promise<[Uint8Array, Uint8Array]> {
  const xi = new Uint8Array(SEED_SIZE);
  try {
    getCrypto().getRandomValues(xi);
    const [pk, expanded] = keyGenInternal(params, xi);
    expanded.fill(0);
    return [pk, xi];
  } catch (e: unknown) {
    xi.fill(0);
    throw new MlDsaError(e);
  }
}

/**
 * Derives a keypair [publicKey, privateKey] from a 32-octet seed, which is
 * the private key itself.
 * @internal
 */
// deno-lint-ignore require-await
export async function deriveKeyPair(
  params: MlDsaParams,
  seed: Uint8Array,
): Promise<[Uint8Array, Uint8Array]> {
  let xi: Uint8Array | undefined;
  try {
    // The public key is derived from the copy which is returned as the
    // private key, so that they belong together whatever happens to the
    // seed meanwhile.
    xi = copySeed(seed);
    const [pk, expanded] = keyGenInternal(params, xi);
    expanded.fill(0);
    return [pk, xi];
  } catch (e: unknown) {
    xi?.fill(0);
    throw new MlDsaError(e);
  }
}

/**
 * Expands a 32-octet seed to the private key in the expanded form of
 * FIPS 204.
 * @internal
 */
// deno-lint-ignore require-await
export async function expandPrivateKey(
  params: MlDsaParams,
  seed: Uint8Array,
): Promise<Uint8Array> {
  let xi: Uint8Array | undefined;
  try {
    xi = copySeed(seed);
    return keyGenInternal(params, xi)[1];
  } catch (e: unknown) {
    throw new MlDsaError(e);
  } finally {
    xi?.fill(0);
  }
}

// A copy of a seed given by the caller, after validating its type and
// length.
function copySeed(seed: Uint8Array): Uint8Array {
  assertBytes(seed, "seed");
  // before copying, so that nothing is allocated for an input of another
  // size
  if (byteLengthOf(seed) !== SEED_SIZE) {
    throw new Error("seed must be 32 bytes in length");
  }
  const xi = copyBytes(seed);
  if (xi.byteLength !== SEED_SIZE) {
    xi.fill(0);
    throw new Error("seed must be 32 bytes in length");
  }
  return xi;
}
