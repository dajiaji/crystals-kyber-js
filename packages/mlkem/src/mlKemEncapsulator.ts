import { Q } from "./consts.ts";
import { MlKemError } from "./errors.ts";
import type {
  MlKemCreateOptions,
  MlKemEncapOptions,
  MlKemEncapsulatorInterface,
} from "./interfaces.ts";
import {
  baseOf,
  type EncapKey,
  type MlKemBase,
  newEncapKey,
} from "./mlKemBase.ts";
import { importNativeKey, type NativeKey, nativeSubtle } from "./native.ts";
import {
  ctSizeOf,
  type MlKemEncapParams,
  MSG_SIZE,
  pkSizeOf,
} from "./params.ts";
import {
  add,
  addMsg,
  cbd2,
  multiply,
  ntt,
  nttInverse,
  polyFromBytes,
  reduce,
} from "./poly.ts";
import { assertBytes, byteLengthOf, copyBytes, getCrypto } from "./utils.ts";

/**
 * The modulus check of an encapsulation key (FIPS 203, Section 7.2): whether
 * the coefficients of tHat are reduced.
 */
export function checkModulus(pk: Uint8Array, k: number): boolean {
  for (let i = 0; i < 384 * k; i += 3) {
    const d1 = pk[i] | ((pk[i + 1] & 0xF) << 8);
    const d2 = (pk[i + 1] >> 4) | (pk[i + 2] << 4);
    if (d1 >= Q || d2 >= Q) {
      return false;
    }
  }
  return true;
}

/**
 * Decodes an encapsulation key into `key`. The caller must have checked its
 * length and its modulus, and must call `b._zero()` afterwards.
 */
export function decodeEncapKey(
  b: MlKemBase,
  key: EncapKey,
  pk: Uint8Array,
): void {
  const k = key.tHat.length;
  for (let i = 0; i < k; i++) {
    polyFromBytes(key.tHat[i], pk, i * 384);
  }
  b._sampleMatrix(key.aT, pk.subarray(384 * k), true);
  b._h(key.h, pk);
}

/**
 * K-PKE.Encrypt (FIPS 203, Algorithm 14) of the message m with the
 * randomness r, into `ct`. The caller must call `b._zero()` afterwards.
 */
export function kPkeEncrypt(
  p: MlKemEncapParams,
  b: MlKemBase,
  key: EncapKey,
  m: Uint8Array,
  r: Uint8Array,
  ct: Uint8Array,
): void {
  const k = p.k;
  // y, e1 and e2
  const y = b._noise;
  for (let i = 0; i < k; i++) {
    p.cbd1(y[i], b._prf(b._bufPrf1, r, i));
    reduce(ntt(y[i]));
  }
  for (let i = k; i <= 2 * k; i++) {
    cbd2(y[i], b._prf(b._bufPrf2, r, i));
  }
  // u = NTT^-1(A^T * yHat) + e1
  const u = b._u;
  for (let i = 0; i < k; i++) {
    nttInverse(multiply(u[i], key.aT[i], y));
    reduce(add(u[i], y[k + i]));
  }
  // v = NTT^-1(tHat^T * yHat) + e2 + mu
  const v = b._v;
  nttInverse(multiply(v, key.tHat, y));
  add(v, y[2 * k]);
  addMsg(v, m);
  reduce(v);
  const uSize = 32 * p.du * k;
  p.compressU(ct.subarray(0, uSize), u);
  p.compressV(ct.subarray(uSize), v);
}

/**
 * ML-KEM.Encaps_internal (FIPS 203, Algorithm 17) with the message m, which
 * belongs to the caller: [ciphertext, sharedSecret]. The caller must call
 * `b._zero()` afterwards.
 */
export function encapsInternal(
  p: MlKemEncapParams,
  b: MlKemBase,
  key: EncapKey,
  m: Uint8Array,
): [Uint8Array, Uint8Array] {
  const [ss, r] = b._g(m, key.h);
  const ct = new Uint8Array(ctSizeOf(p));
  kPkeEncrypt(p, b, key, m, r, ct);
  return [ct, ss.slice()];
}

/**
 * Encapsulation of ML-KEM with the public key which the instance holds.
 */
export class MlKemEncapsulator implements MlKemEncapsulatorInterface {
  #params: MlKemEncapParams;
  #api: Crypto;
  #pk: Uint8Array;
  // The public key, decoded when this implementation first needs it: never,
  // as long as the Web Cryptography API encapsulates.
  #key: EncapKey | undefined;
  // The key in the Web Cryptography API, if delegated to.
  #native: NativeKey | undefined;

  private constructor(params: MlKemEncapParams, api: Crypto, pk: Uint8Array) {
    this.#params = params;
    this.#api = api;
    this.#pk = pk;
  }

  /** Encapsulates: returns [ciphertext, sharedSecret]. */
  async encap(opts?: MlKemEncapOptions): Promise<[Uint8Array, Uint8Array]> {
    let m: Uint8Array | undefined;
    try {
      const seed = opts?.seed;
      if (seed === undefined) {
        const native = this.#native;
        if (native !== undefined) {
          const res = await this.#nativeEncap(native);
          if (res !== undefined) return res;
        }
        m = new Uint8Array(MSG_SIZE);
        this.#api.getRandomValues(m);
      } else {
        // The Web Cryptography API cannot be given m.
        assertBytes(seed, "seed");
        if (byteLengthOf(seed) !== MSG_SIZE) {
          throw new Error("seed must be 32 bytes in length");
        }
        m = copyBytes(seed);
      }
      const b = baseOf(this.#params);
      try {
        return encapsInternal(this.#params, b, this.#decoded(b), m);
      } finally {
        b._zero();
      }
    } catch (e: unknown) {
      throw new MlKemError(e);
    } finally {
      // m determines the shared secret
      m?.fill(0);
    }
  }

  #decoded(b: MlKemBase): EncapKey {
    let key = this.#key;
    if (key === undefined) {
      key = newEncapKey(this.#params.k);
      decodeEncapKey(b, key, this.#pk);
      this.#key = key;
    }
    return key;
  }

  /** Returns undefined on failure. */
  async #nativeEncap(
    native: NativeKey,
  ): Promise<[Uint8Array, Uint8Array] | undefined> {
    let ss: Uint8Array | undefined;
    try {
      const res = await native.subtle.encapsulateBits(
        { name: this.#params.name },
        native.key,
      );
      ss = new Uint8Array(res.sharedKey);
      const ct = new Uint8Array(res.ciphertext);
      if (ct.byteLength === ctSizeOf(this.#params) && ss.byteLength === 32) {
        return [ct, ss];
      }
    } catch {
      // falls back
    }
    // A shared secret which is not returned is erased.
    ss?.fill(0);
    this.#native = undefined;
    return undefined;
  }

  /**
   * Creates an encapsulator which holds a public key.
   * @internal
   */
  static async _create(
    params: MlKemEncapParams,
    pk: Uint8Array,
    opts?: MlKemCreateOptions,
  ): Promise<MlKemEncapsulator> {
    try {
      assertBytes(pk, "pk");
      if (byteLengthOf(pk) !== pkSizeOf(params)) {
        throw new Error("invalid encapsulation key");
      }
      const subtle = nativeSubtle(opts?.useWebCrypto, params.name);
      // The key is read only once, here: see copyBytes().
      const key = copyBytes(pk);
      // Also for the runtimes which import any key of the length (Deno 2.9).
      if (key.byteLength !== pkSizeOf(params) || !checkModulus(key, params.k)) {
        throw new Error("invalid encapsulation key");
      }
      const encapsulator = new MlKemEncapsulator(params, getCrypto(), key);
      encapsulator.#native = await importNativeKey(
        subtle,
        "raw-public",
        key,
        params.name,
        "encapsulateBits",
      );
      if (encapsulator.#native === undefined) {
        const b = baseOf(params);
        try {
          encapsulator.#decoded(b);
        } finally {
          b._zero();
        }
      }
      return encapsulator;
    } catch (e: unknown) {
      throw new MlKemError(e);
    }
  }
}
