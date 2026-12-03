/**
 * This implementation is based on https://github.com/antontutoveanu/crystals-kyber-javascript,
 * which was developed under the MIT licence below:
 * https://github.com/antontutoveanu/crystals-kyber-javascript/blob/main/LICENSE
 */
import { Keccak } from "./deps.ts";

import { N } from "./consts.ts";
import { ctSizeOf, type MlKemParams } from "./params.ts";
import { newPolyVec, type Poly, rejUniform, zeroPolyVec } from "./poly.ts";

/**
 * An encapsulation key, decoded: what K-PKE.Encrypt derives from it (FIPS
 * 203, Algorithm 14, lines 2 to 8), and its hash H(ek).
 */
export interface EncapKey {
  readonly tHat: Poly[];
  /** The matrix A, transposed. */
  readonly aT: Poly[][];
  readonly h: Uint8Array;
}

/** A decapsulation key, decoded, with the encapsulation key in it. */
export interface DecapKey extends EncapKey {
  readonly sHat: Poly[];
  /** The implicit rejection value. */
  readonly z: Uint8Array;
}

export function newEncapKey(k: number): EncapKey {
  const aT = new Array<Poly[]>(k);
  for (let i = 0; i < k; i++) {
    aT[i] = newPolyVec(k);
  }
  return { tHat: newPolyVec(k), aT, h: new Uint8Array(32) };
}

export function newDecapKey(k: number): DecapKey {
  return { ...newEncapKey(k), sHat: newPolyVec(k), z: new Uint8Array(32) };
}

export function zeroKey(key: EncapKey & Partial<DecapKey>): void {
  zeroPolyVec(key.tHat);
  for (let i = 0; i < key.aT.length; i++) {
    zeroPolyVec(key.aT[i]);
  }
  key.h.fill(0);
  if (key.sHat !== undefined) zeroPolyVec(key.sHat);
  key.z?.fill(0);
}

/**
 * The part of ML-KEM which key generation, encapsulation and decapsulation
 * have in common: hashing, sampling, and the buffers which they work in.
 *
 * It has none of the three by itself, so that an application which only
 * encapsulates does not bundle the code for decapsulation. See
 * `mlKemKeyGen.ts`, `mlKemEncapsulator.ts` and `mlKemDecapsulator.ts`.
 *
 * An instance holds no key. The operations are synchronous and call `_zero()`
 * when they return, so one instance serves a parameter set: see `baseOf()`.
 */
export class MlKemBase {
  // Keccak instances (reset before each use).
  _sha3_512: Keccak = new Keccak(72, 0x06, 64);
  _sha3_256: Keccak = new Keccak(136, 0x06, 32);
  _shake128: Keccak = new Keccak(168, 0x1f, 672, true);
  _shake256: Keccak = new Keccak(136, 0x1f, 32, true);
  _bufG: Uint8Array = new Uint8Array(64);
  _bufJ: Uint8Array = new Uint8Array(32);
  _bufXof: Uint8Array = new Uint8Array(672);
  _bufXofBlock: Uint8Array = new Uint8Array(168);
  /** For the output of PRF with eta1. */
  _bufPrf1: Uint8Array;
  /** For the output of PRF with eta2. */
  _bufPrf2: Uint8Array = new Uint8Array(128);
  _nonce: Uint8Array = new Uint8Array(1);
  _xofSeed: Uint8Array = new Uint8Array(34);
  /** The octet k, which key generation hashes after d. */
  _kByte: Uint8Array;
  /** Noise: y (k), e1 (k) and e2 of encryption, or e (k) of key generation. */
  _noise: Poly[];
  /** u of a ciphertext. */
  _u: Poly[];
  /** v of a ciphertext. */
  _v: Poly = new Int16Array(N);
  /** The inner product which decryption subtracts from v. */
  _w: Poly = new Int16Array(N);
  /** The message which decapsulation decrypts. */
  _msg: Uint8Array = new Uint8Array(32);
  /** The ciphertext which decapsulation encrypts again. */
  _ct: Uint8Array;
  /** A key for the operations whose caller holds no decoded key. */
  _key: DecapKey;

  constructor(params: MlKemParams) {
    const k = params.k;
    this._bufPrf1 = new Uint8Array(64 * params.eta1);
    this._kByte = Uint8Array.of(k);
    this._noise = newPolyVec(2 * k + 1);
    this._u = newPolyVec(k);
    this._ct = new Uint8Array(ctSizeOf(params));
    this._key = newDecapKey(k);
  }

  /** Wipes what an operation has left in the instance. */
  _zero(): void {
    this._bufG.fill(0);
    this._bufJ.fill(0);
    this._bufXof.fill(0);
    this._bufXofBlock.fill(0);
    this._bufPrf1.fill(0);
    this._bufPrf2.fill(0);
    this._nonce[0] = 0;
    this._xofSeed.fill(0);
    zeroPolyVec(this._noise);
    zeroPolyVec(this._u);
    this._v.fill(0);
    this._w.fill(0);
    this._msg.fill(0);
    this._ct.fill(0);
    zeroKey(this._key);
    // reset() zeros state and resets flags
    this._sha3_512.reset();
    this._sha3_256.reset();
    this._shake128.reset();
    this._shake256.reset();
  }

  /** G: SHA3-512 of `a || b`, in two halves. */
  _g(a: Uint8Array, b: Uint8Array): [Uint8Array, Uint8Array] {
    this._sha3_512.reset();
    this._sha3_512.updateUnsafe(a).updateUnsafe(b).writeIntoUnsafe(this._bufG);
    return [this._bufG.subarray(0, 32), this._bufG.subarray(32, 64)];
  }

  /** H: SHA3-256 of `msg`, into `out`. */
  _h(out: Uint8Array, msg: Uint8Array): void {
    this._sha3_256.reset();
    this._sha3_256.updateUnsafe(msg).writeIntoUnsafe(out);
  }

  /** J: SHAKE256 of `z || c`, of 32 octets. */
  _j(z: Uint8Array, c: Uint8Array): Uint8Array {
    this._shake256.reset();
    this._shake256.updateUnsafe(z).updateUnsafe(c).writeIntoUnsafe(this._bufJ);
    return this._bufJ;
  }

  /** PRF: SHAKE256 of `sigma || nonce`, filling `out`. */
  _prf(out: Uint8Array, sigma: Uint8Array, nonce: number): Uint8Array {
    this._nonce[0] = nonce;
    this._shake256.reset();
    this._shake256.updateUnsafe(sigma).updateUnsafe(this._nonce)
      .writeIntoUnsafe(out);
    return out;
  }

  /**
   * Samples the matrix A, or A transposed, from rho into `a`: SampleNTT
   * (FIPS 203, Algorithm 7) for each of its polynomials.
   */
  _sampleMatrix(a: Poly[][], rho: Uint8Array, transposed: boolean): void {
    const k = a.length;
    this._xofSeed.set(rho);

    for (let ctr = 0, i = 0; i < k; i++) {
      for (let j = 0; j < k; j++) {
        // set if transposed matrix or not
        if (transposed) {
          this._xofSeed[rho.length] = i;
          this._xofSeed[rho.length + 1] = j;
        } else {
          this._xofSeed[rho.length] = j;
          this._xofSeed[rho.length + 1] = i;
        }
        this._shake128.reset();
        const output = this._shake128.updateUnsafe(this._xofSeed)
          .writeIntoUnsafe(this._bufXof);

        // run rejection sampling directly into the matrix slot
        ctr = rejUniform(a[i][j], 0, output.subarray(0, 504), 504, N);

        if (ctr < N) {
          // the tail of the first squeeze, bytes 504..672
          ctr += rejUniform(
            a[i][j],
            ctr,
            output.subarray(504, 672),
            168,
            N - ctr,
          );
          // Still short: squeeze further blocks. writeIntoUnsafe keeps posOut
          // across calls, so each one continues the stream rather than
          // repeating bytes already consumed, as FIPS 203 Alg 7 requires.
          while (ctr < N) {
            this._shake128.writeIntoUnsafe(this._bufXofBlock);
            ctr += rejUniform(
              a[i][j],
              ctr,
              this._bufXofBlock,
              168,
              N - ctr,
            );
          }
        }
      }
    }
  }
}

const BASES: Array<MlKemBase | undefined> = [];

/** The instance which the operations of a parameter set share. */
export function baseOf(params: MlKemParams): MlKemBase {
  return BASES[params.k] ??= new MlKemBase(params);
}
