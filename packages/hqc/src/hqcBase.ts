/**
 * This implementation follows the HQC specifications v5.1 (2026-11-09) and
 * the reference implementation v5.1.0, both of which are published by the HQC
 * team at https://pqc-hqc.org. The reference implementation is released into
 * the public domain.
 */
import { Keccak } from "./deps.ts";

import {
  G_DOMAIN,
  H_DOMAIN,
  I_DOMAIN,
  J_DOMAIN,
  SEED_BYTES,
} from "./consts.ts";
import { Gf2x } from "./gf2x.ts";
import { ctSizeOf, type HqcParams, n1n2BytesOf, nBytesOf } from "./params.ts";
import { bytesToWords, reduce24 } from "./utils.ts";

/**
 * An encapsulation key, decoded: the vectors h and s which HQC-PKE.Encrypt
 * multiplies by, and its hash H(ek).
 */
export interface EncapKey {
  /** The vector h, which is expanded from seed_pke.ek. */
  readonly h: Uint32Array;
  readonly s: Uint32Array;
  /** H(ek). */
  readonly hEk: Uint8Array;
}

/** A decapsulation key, decoded, with the encapsulation key in it. */
export interface DecapKey extends EncapKey {
  /** The vector y of the decryption key. */
  readonly y: Uint32Array;
  /** The implicit rejection value. */
  readonly sigma: Uint8Array;
}

export function newEncapKey(p: HqcParams): EncapKey {
  const words = (p.n + 31) >>> 5;
  return {
    h: new Uint32Array(words),
    s: new Uint32Array(words),
    hEk: new Uint8Array(32),
  };
}

export function newDecapKey(p: HqcParams): DecapKey {
  return {
    ...newEncapKey(p),
    y: new Uint32Array((p.n + 31) >>> 5),
    sigma: new Uint8Array(p.k1),
  };
}

export function zeroKey(key: EncapKey & Partial<DecapKey>): void {
  key.h.fill(0);
  key.s.fill(0);
  key.hEk.fill(0);
  key.y?.fill(0);
  key.sigma?.fill(0);
}

/**
 * The part of HQC which key generation, encapsulation and decapsulation
 * have in common: hashing, sampling, the multiplication of vectors, and the
 * buffers which they work in.
 *
 * It has none of the three by itself, nor the concatenated code, so that an
 * application which only encapsulates does not bundle the code for
 * decapsulation. See `hqcKeyGen.ts`, `hqcEncapsulator.ts` and
 * `hqcDecapsulator.ts`.
 *
 * An instance holds no key. The operations are synchronous and call `_zero()`
 * when they return, so one instance serves a parameter set: see `baseOf()`.
 */
export class HqcBase {
  /** The length of the vectors of the ambient space in bits (n). */
  _n: number;
  /** The size of a vector of the ambient space in octets. */
  _nBytes: number;
  /** The size of a vector of the ambient space in 32-bit words. */
  _nWords: number;
  /** The size of a codeword of the concatenated code in octets. */
  _n1n2Bytes: number;
  /** The size of a codeword of the concatenated code in 32-bit words. */
  _n1n2Words: number;
  /** mask_n: the mask of the used bits of the last octet of a vector. */
  _maskN: number;
  /** rejection_threshold_n: the largest multiple of n below 2^24. */
  _rejectionThreshold: number;
  /** floor(2^32 / n), to reduce a 24-bit value modulo n with no division. */
  _barrettMu: number;

  _gf2x: Gf2x;

  // Keccak instances (reset before each use).
  // shake256: blockLen=136, suffix=0x1f, enableXOF
  _poolXof: Keccak = new Keccak(136, 0x1f, 32, true);
  // sha3_256: blockLen=136, suffix=0x06, outputLen=32
  _pool256: Keccak = new Keccak(136, 0x06, 32);
  // sha3_512: blockLen=72, suffix=0x06, outputLen=64
  _pool512: Keccak = new Keccak(72, 0x06, 64);
  _bufG: Uint8Array = new Uint8Array(64);
  _bufH: Uint8Array = new Uint8Array(32);
  _bufI: Uint8Array = new Uint8Array(64);
  _bufJ: Uint8Array = new Uint8Array(32);
  _bufSeedPke: Uint8Array = new Uint8Array(SEED_BYTES);
  _bufDomain: Uint8Array = new Uint8Array(1);
  _bufCandidate: Uint8Array = new Uint8Array(3);
  /** The message which decapsulation decrypts. */
  _bufM: Uint8Array;
  /** A codeword of the Reed-Solomon code. */
  _bufCdw: Uint8Array;
  _bufRand: Uint8Array;
  _bufVec: Uint8Array;
  /** The ciphertext which decapsulation encrypts again. */
  _bufCt: Uint8Array;
  // The supports of the fixed weight vectors.
  _support: Uint32Array;
  _supportWord: Uint32Array;
  _supportBit: Uint32Array;
  // The vectors.
  _vecX: Uint32Array;
  _vecR1: Uint32Array;
  _vecR2: Uint32Array;
  _vecE: Uint32Array;
  _vecU: Uint32Array;
  _vecV: Uint32Array;
  _vecT: Uint32Array;
  /** A key for the operations whose caller holds no decoded key. */
  _key: DecapKey;

  constructor(params: HqcParams) {
    const n = params.n;
    this._n = n;
    this._nBytes = nBytesOf(params);
    this._nWords = (n + 31) >>> 5;
    this._n1n2Bytes = n1n2BytesOf(params);
    this._n1n2Words = this._n1n2Bytes >>> 2;
    this._maskN = (1 << (n & 7)) - 1;
    this._rejectionThreshold = Math.floor(0x1000000 / n) * n;
    this._barrettMu = Math.floor(0x100000000 / n);

    this._gf2x = new Gf2x(n);

    this._bufM = new Uint8Array(params.k1);
    this._bufCdw = new Uint8Array(params.n1);
    const maxWeight = Math.max(params.omega, params.omegaR, params.omegaE);
    this._bufRand = new Uint8Array(4 * maxWeight);
    this._bufVec = new Uint8Array(this._nBytes);
    this._bufCt = new Uint8Array(ctSizeOf(params));
    this._support = new Uint32Array(maxWeight);
    this._supportWord = new Uint32Array(maxWeight);
    this._supportBit = new Uint32Array(maxWeight);
    this._vecX = new Uint32Array(this._nWords);
    this._vecR1 = new Uint32Array(this._nWords);
    this._vecR2 = new Uint32Array(this._nWords);
    this._vecE = new Uint32Array(this._nWords);
    this._vecU = new Uint32Array(this._nWords);
    this._vecV = new Uint32Array(this._nWords);
    this._vecT = new Uint32Array(this._nWords);
    this._key = newDecapKey(params);
  }

  /** Wipes what an operation has left in the instance. */
  _zero(): void {
    this._bufG.fill(0);
    this._bufH.fill(0);
    this._bufI.fill(0);
    this._bufJ.fill(0);
    this._bufSeedPke.fill(0);
    this._bufDomain[0] = 0;
    this._bufCandidate.fill(0);
    this._bufM.fill(0);
    this._bufCdw.fill(0);
    this._bufRand.fill(0);
    this._bufVec.fill(0);
    this._bufCt.fill(0);
    this._support.fill(0);
    this._supportWord.fill(0);
    this._supportBit.fill(0);
    this._vecX.fill(0);
    this._vecR1.fill(0);
    this._vecR2.fill(0);
    this._vecE.fill(0);
    this._vecU.fill(0);
    this._vecV.fill(0);
    this._vecT.fill(0);
    zeroKey(this._key);
    this._gf2x.clear();
    // reset() zeros state and resets flags; no need for destroy()
    this._poolXof.reset();
    this._pool256.reset();
    this._pool512.reset();
  }

  /**
   * XOF.Init and XOF.Absorb: SHAKE256, optionally with a domain separator
   * appended to the seed.
   */
  _xofInit(seed: Uint8Array, domain?: number): void {
    this._poolXof.reset();
    this._poolXof.updateUnsafe(seed);
    if (domain !== undefined) {
      this._bufDomain[0] = domain;
      this._poolXof.updateUnsafe(this._bufDomain);
    }
  }

  /** XOF.GetBytes */
  _xofGetBytes(out: Uint8Array): void {
    this._poolXof.writeIntoUnsafe(out);
  }

  /** Hash G: SHA3-512(H(ek) || m || salt || G_domain_separator) */
  _g(hEk: Uint8Array, m: Uint8Array, salt: Uint8Array): Uint8Array {
    this._bufDomain[0] = G_DOMAIN;
    this._pool512.reset();
    this._pool512.updateUnsafe(hEk).updateUnsafe(m).updateUnsafe(salt)
      .updateUnsafe(this._bufDomain).writeIntoUnsafe(this._bufG);
    return this._bufG;
  }

  /** Hash H: SHA3-256(ek || H_domain_separator) */
  _h(ek: Uint8Array): Uint8Array {
    this._bufDomain[0] = H_DOMAIN;
    this._pool256.reset();
    this._pool256.updateUnsafe(ek).updateUnsafe(this._bufDomain)
      .writeIntoUnsafe(this._bufH);
    return this._bufH;
  }

  /** Hash I: SHA3-512(seed || I_domain_separator) */
  _i(seed: Uint8Array): Uint8Array {
    this._bufDomain[0] = I_DOMAIN;
    this._pool512.reset();
    this._pool512.updateUnsafe(seed).updateUnsafe(this._bufDomain)
      .writeIntoUnsafe(this._bufI);
    return this._bufI;
  }

  /** Hash J: SHA3-256(H(ek) || sigma || c || J_domain_separator) */
  _j(hEk: Uint8Array, sigma: Uint8Array, ct: Uint8Array): Uint8Array {
    this._bufDomain[0] = J_DOMAIN;
    this._pool256.reset();
    this._pool256.updateUnsafe(hEk).updateUnsafe(sigma).updateUnsafe(ct)
      .updateUnsafe(this._bufDomain).writeIntoUnsafe(this._bufJ);
    return this._bufJ;
  }

  /** SampleVect: a uniformly random vector. */
  _sampleVect(v: Uint32Array): void {
    const buf = this._bufVec;
    this._xofGetBytes(buf);
    buf[this._nBytes - 1] &= this._maskN;
    bytesToWords(v, buf, 0, this._nBytes);
  }

  /**
   * SampleFixedWeightVect$: a uniformly random vector of a given weight,
   * with rejection sampling. It is used for the key generation.
   */
  _sampleFixedWeightVect1(v: Uint32Array, weight: number): void {
    const support = this._support;
    const candidate = this._bufCandidate;
    const n = this._n;
    const threshold = this._rejectionThreshold;
    const mu = this._barrettMu;
    for (let i = 0; i < weight;) {
      this._xofGetBytes(candidate);
      const c = candidate[0] | (candidate[1] << 8) | (candidate[2] << 16);
      // 1 if the candidate is below the rejection threshold
      let accept = (c - threshold) >>> 31;
      const pos = reduce24(c, n, mu);
      // 1 if the position is already in the support
      let found = 0;
      for (let j = 0; j < i; j++) {
        found |= ((support[j] ^ pos) - 1) >>> 31;
      }
      accept &= found ^ 1;
      support[i] = pos;
      i += accept;
    }
    this._supportToVector(v, weight);
  }

  /**
   * SampleFixedWeightVect: a random vector of a given weight without
   * rejection sampling, of which the distribution is slightly biased. It is
   * used for the encryption.
   */
  _sampleFixedWeightVect2(v: Uint32Array, weight: number): void {
    const support = this._support;
    const n = this._n;
    const rnd = this._bufRand.subarray(0, 4 * weight);
    this._xofGetBytes(rnd);
    for (let i = 0; i < weight; i++) {
      // i + floor(r * (n - i) / 2^32) for the 32-bit r, with the high and
      // the low halves of r multiplied one by one to stay below 2^32.
      const rl = rnd[4 * i] | (rnd[4 * i + 1] << 8);
      const rh = rnd[4 * i + 2] | (rnd[4 * i + 3] << 8);
      const range = n - i;
      support[i] = i +
        ((Math.imul(rh, range) + (Math.imul(rl, range) >>> 16)) >>> 16);
    }
    for (let i = weight - 2; i >= 0; i--) {
      // 1 if the position appears again later in the support
      let found = 0;
      for (let j = i + 1; j < weight; j++) {
        found |= ((support[j] ^ support[i]) - 1) >>> 31;
      }
      const mask = -found;
      support[i] = (mask & i) ^ (~mask & support[i]);
    }
    this._supportToVector(v, weight);
  }

  /** ComputeVectorFromSupport */
  _supportToVector(v: Uint32Array, weight: number): void {
    const support = this._support;
    const word = this._supportWord;
    const bit = this._supportBit;
    for (let j = 0; j < weight; j++) {
      word[j] = support[j] >>> 5;
      bit[j] = 1 << (support[j] & 31);
    }
    scatter(v, word, bit, weight);
  }
}

// Sets the bits of a vector from the words and the masks of the positions of
// a support. Every word of the vector is computed from every position, so
// that the memory access pattern does not depend on the positions.
//
// This loop is the hot spot of the sampling. It is kept out of the class so
// that its optimized code does not depend on the parameter set.
function scatter(
  v: Uint32Array,
  word: Uint32Array,
  bit: Uint32Array,
  weight: number,
): void {
  for (let i = 0; i < v.length; i++) {
    let w = 0;
    for (let j = 0; j < weight; j++) {
      w |= bit[j] & (((i ^ word[j]) - 1) >> 31);
    }
    v[i] = w;
  }
}

const BASES: { [name: string]: HqcBase | undefined } = {};

/** The instance which the operations of a parameter set share. */
export function baseOf(params: HqcParams): HqcBase {
  return BASES[params.name] ??= new HqcBase(params);
}
