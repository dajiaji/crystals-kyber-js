import { SEED_BYTES, SHARED_SECRET_BYTES } from "./consts.ts";
import { HqcError } from "./errors.ts";
import { baseOf, type EncapKey, type HqcBase, newEncapKey } from "./hqcBase.ts";
import type {
  HqcCreateOptions,
  HqcEncapOptions,
  HqcEncapsulatorInterface,
} from "./interfaces.ts";
import { assertWebCryptoOption } from "./native.ts";
import {
  ctSizeOf,
  encapSeedSizeOf,
  type HqcParams,
  multiplicityOf,
  pkSizeOf,
} from "./params.ts";
import { rmEncode } from "./reedMuller.ts";
import { RsEncoder } from "./reedSolomon.ts";
import {
  assertBytes,
  byteLengthOf,
  bytesToWords,
  copyBytes,
  getCrypto,
  wordsToBytes,
} from "./utils.ts";

// The encoders of the Reed-Solomon codes, which hold only the generator
// polynomials: public constants.
const ENCODERS: { [name: string]: RsEncoder | undefined } = {};

/**
 * C.Encode: the Reed-Solomon code, then the duplicated Reed-Muller code. The
 * codeword of the Reed-Solomon code is left in `b._bufCdw`.
 */
export function codeEncode(
  p: HqcParams,
  b: HqcBase,
  v: Uint32Array,
  m: Uint8Array,
): void {
  const rs = ENCODERS[p.name] ??= new RsEncoder(p.n1, p.k1, p.t1);
  rs.encode(b._bufCdw, m);
  rmEncode(v, b._bufCdw, p.n1, multiplicityOf(p));
}

/**
 * Whether an octet string of the length of an encapsulation key is one: the
 * unused bits of s are zero, i.e. s is the encoding of an element of F_2^n.
 */
export function checkEncapKey(b: HqcBase, pk: Uint8Array): boolean {
  return (pk[pk.length - 1] & ~b._maskN) === 0;
}

/**
 * Decodes an encapsulation key into `key`. The caller must have checked it,
 * and must call `b._zero()` afterwards.
 */
export function decodeEncapKey(
  b: HqcBase,
  key: EncapKey,
  pk: Uint8Array,
): void {
  // (seed_pke.ek, s) = ek
  b._xofInit(pk.subarray(0, SEED_BYTES));
  b._sampleVect(key.h);
  bytesToWords(key.s, pk, SEED_BYTES, b._nBytes);
  key.hEk.set(b._h(pk));
}

/**
 * HQC-PKE.Encrypt of the message m with the randomness theta: the ciphertext
 * (u, v) is written to the head of `out`. The caller must call `b._zero()`
 * afterwards.
 */
export function pkeEncrypt(
  p: HqcParams,
  b: HqcBase,
  key: EncapKey,
  m: Uint8Array,
  theta: Uint8Array,
  out: Uint8Array,
): void {
  const nBytes = b._nBytes;
  const n1n2Words = b._n1n2Words;

  b._xofInit(theta);
  b._sampleFixedWeightVect2(b._vecR2, p.omegaR);
  b._sampleFixedWeightVect2(b._vecE, p.omegaE);
  b._sampleFixedWeightVect2(b._vecR1, p.omegaR);

  // u = r1 + h * r2
  const u = b._vecU;
  const r1 = b._vecR1;
  b._gf2x.mul(u, b._vecR2, key.h);
  for (let i = 0; i < b._nWords; i++) {
    u[i] ^= r1[i];
  }

  // v = C.Encode(m) + Truncate(s * r2 + e)
  const v = b._vecV;
  const e = b._vecE;
  const t = b._vecT;
  codeEncode(p, b, v, m);
  b._gf2x.mul(t, b._vecR2, key.s);
  for (let i = 0; i < n1n2Words; i++) {
    v[i] ^= t[i] ^ e[i];
  }

  wordsToBytes(out, 0, u, nBytes);
  wordsToBytes(out, nBytes, v, b._n1n2Bytes);
}

/**
 * HQC-KEM.Encaps with the message m and the salt, which belong to the
 * caller: [ciphertext, sharedSecret]. The caller must call `b._zero()`
 * afterwards.
 */
export function encapsInternal(
  p: HqcParams,
  b: HqcBase,
  key: EncapKey,
  m: Uint8Array,
  salt: Uint8Array,
): [Uint8Array, Uint8Array] {
  // (K, theta) = G(H(ek) || m || salt)
  const kTheta = b._g(key.hEk, m, salt);
  const ct = new Uint8Array(ctSizeOf(p));
  pkeEncrypt(p, b, key, m, kTheta.subarray(SHARED_SECRET_BYTES), ct);
  ct.set(salt, b._nBytes + b._n1n2Bytes);
  return [ct, kTheta.slice(0, SHARED_SECRET_BYTES)];
}

/**
 * Encapsulation of HQC with the public key which the instance holds.
 */
export class HqcEncapsulator implements HqcEncapsulatorInterface {
  #params: HqcParams;
  #api: Crypto;
  // The public key, decoded.
  #key: EncapKey;

  private constructor(params: HqcParams, api: Crypto, key: EncapKey) {
    this.#params = params;
    this.#api = api;
    this.#key = key;
  }

  /** Encapsulates: returns [ciphertext, sharedSecret]. */
  // deno-lint-ignore require-await
  async encap(opts?: HqcEncapOptions): Promise<[Uint8Array, Uint8Array]> {
    const p = this.#params;
    const k1 = p.k1;
    // m || salt
    let rnd: Uint8Array | undefined;
    try {
      const seed = opts?.seed;
      if (seed === undefined) {
        rnd = new Uint8Array(encapSeedSizeOf(p));
        // m and salt are drawn one by one in this order, as the reference
        // implementation does, so that a deterministic random bit generator
        // gives the same result with both.
        this.#api.getRandomValues(rnd.subarray(0, k1));
        this.#api.getRandomValues(rnd.subarray(k1));
      } else {
        assertBytes(seed, "seed");
        const size = encapSeedSizeOf(p);
        if (byteLengthOf(seed) !== size) {
          throw new Error(`seed must be ${size} bytes in length`);
        }
        rnd = copyBytes(seed);
      }
      const b = baseOf(p);
      try {
        return encapsInternal(
          p,
          b,
          this.#key,
          rnd.subarray(0, k1),
          rnd.subarray(k1),
        );
      } finally {
        b._zero();
      }
    } catch (e: unknown) {
      throw new HqcError(e);
    } finally {
      // m determines the shared secret
      rnd?.fill(0);
    }
  }

  /**
   * Creates an encapsulator which holds a public key.
   * @internal
   */
  // deno-lint-ignore require-await
  static async _create(
    params: HqcParams,
    pk: Uint8Array,
    opts?: HqcCreateOptions,
  ): Promise<HqcEncapsulator> {
    try {
      assertBytes(pk, "pk");
      if (byteLengthOf(pk) !== pkSizeOf(params)) {
        throw new Error("invalid encapsulation key");
      }
      assertWebCryptoOption(opts?.useWebCrypto);
      const api = getCrypto();
      // The key is read only once, here: see copyBytes().
      const copy = copyBytes(pk);
      const b = baseOf(params);
      // Reading the option may have resized the key.
      if (copy.byteLength !== pkSizeOf(params) || !checkEncapKey(b, copy)) {
        throw new Error("invalid encapsulation key");
      }
      const key = newEncapKey(params);
      try {
        decodeEncapKey(b, key, copy);
      } finally {
        b._zero();
      }
      return new HqcEncapsulator(params, api, key);
    } catch (e: unknown) {
      throw new HqcError(e);
    }
  }
}
