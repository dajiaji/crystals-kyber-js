import { MlKemError } from "./errors.ts";
import type {
  MlKemCreateOptions,
  MlKemDecapsulatorInterface,
} from "./interfaces.ts";
import {
  baseOf,
  type DecapKey,
  type MlKemBase,
  newDecapKey,
  zeroKey,
} from "./mlKemBase.ts";
import {
  checkModulus,
  decodeEncapKey,
  kPkeEncrypt,
} from "./mlKemEncapsulator.ts";
import { deriveKey } from "./mlKemKeyGen.ts";
import { importNativeKey, type NativeKey, nativeSubtle } from "./native.ts";
import {
  ctSizeOf,
  type MlKemDecapParams,
  type MlKemParams,
  pkSizeOf,
  SEED_SIZE,
  skSizeOf,
} from "./params.ts";
import {
  multiply,
  ntt,
  nttInverse,
  type Poly,
  polyFromBytes,
  polyToMsg,
  reduce,
  subtract,
} from "./poly.ts";
import {
  assertBytes,
  byteLengthOf,
  constantTimeCompare,
  copyBytes,
  getCrypto,
} from "./utils.ts";

/**
 * Decodes a decapsulation key in the expanded form into `key`: false unless
 * it passes the hash check (FIPS 203, Section 7.3) and the modulus check of
 * the encapsulation key in it, which decapsulation encrypts with. The caller
 * must have checked its length, and must call `b._zero()` afterwards.
 */
export function decodeDecapKey(
  p: MlKemParams,
  b: MlKemBase,
  key: DecapKey,
  dk: Uint8Array,
): boolean {
  const k = p.k;
  const pk = dk.subarray(384 * k, 384 * k + pkSizeOf(p));
  if (!checkModulus(pk, k)) {
    return false;
  }
  decodeEncapKey(b, key, pk);
  // Both are public values; the comparison is constant-time anyway.
  const h = dk.subarray(768 * k + 32, 768 * k + 64);
  if (constantTimeCompare(key.h, h) !== 1) {
    return false;
  }
  for (let i = 0; i < k; i++) {
    polyFromBytes(key.sHat[i], dk, i * 384);
  }
  key.z.set(dk.subarray(768 * k + 64, 768 * k + 96));
  return true;
}

// K-PKE.Decrypt (FIPS 203, Algorithm 15) of `ct`, into the message `m`.
function kPkeDecrypt(
  p: MlKemDecapParams,
  b: MlKemBase,
  sHat: Poly[],
  ct: Uint8Array,
  m: Uint8Array,
): void {
  const k = p.k;
  const u = b._u;
  const v = b._v;
  const w = b._w;
  const uSize = 32 * p.du * k;
  p.decompressU(u, ct.subarray(0, uSize));
  p.decompressV(v, ct.subarray(uSize));
  for (let i = 0; i < k; i++) {
    ntt(u[i]);
  }
  // w = v - NTT^-1(sHat^T * NTT(u))
  nttInverse(multiply(w, sHat, u));
  polyToMsg(m, reduce(subtract(v, w)));
}

/**
 * ML-KEM.Decaps_internal (FIPS 203, Algorithm 18): the shared secret. The
 * caller must have checked the length of `ct`, and must call `b._zero()`
 * afterwards.
 */
export function decapsInternal(
  p: MlKemDecapParams,
  b: MlKemBase,
  key: DecapKey,
  ct: Uint8Array,
): Uint8Array {
  const m = b._msg;
  kPkeDecrypt(p, b, key.sHat, ct, m);
  const [k2, r] = b._g(m, key.h);
  const kBar = b._j(key.z, ct);
  kPkeEncrypt(p, b, key, m, r, b._ct);
  // Branch-free select. mask is all ones when the re-encryption matches
  // and zero otherwise, so neither the branch predictor nor the memory
  // access pattern depends on the comparison result, which is the bit
  // the FO transform exists to hide.
  const mask = -constantTimeCompare(ct, b._ct);
  const ss = new Uint8Array(32);
  for (let i = 0; i < 32; i++) {
    ss[i] = kBar[i] ^ ((kBar[i] ^ k2[i]) & mask);
  }
  return ss;
}

/**
 * Decapsulation of ML-KEM with the private key which the instance holds,
 * until `destroy()` erases it.
 */
export class MlKemDecapsulator implements MlKemDecapsulatorInterface {
  #params: MlKemDecapParams;
  // The private key which the instance holds. They are private fields of
  // JavaScript, not properties: what serializes or inspects an instance must
  // not copy the private key to where destroy() cannot erase it.
  #destroyed = false;
  // The 64-octet seed, until the private key is decoded from it.
  #seed: Uint8Array | undefined;
  // The private key, decoded when this implementation first needs it:
  // never, as long as the Web Cryptography API decapsulates.
  #key: DecapKey | undefined;
  // The key in the Web Cryptography API, if delegated to.
  #native: NativeKey | undefined;

  private constructor(params: MlKemDecapParams) {
    this.#params = params;
  }

  /** Decapsulates: returns sharedSecret. */
  async decap(ct: Uint8Array): Promise<Uint8Array> {
    try {
      this.#assertAlive();
      assertBytes(ct, "ct");
      if (byteLengthOf(ct) !== ctSizeOf(this.#params)) {
        throw new Error("Invalid ct size");
      }
      // The ciphertext is read only once, here: see copyBytes(). The copy is
      // made before await, also for the fallback.
      const copy = copyBytes(ct);
      const native = this.#native;
      if (native !== undefined) {
        const ss = await this.#nativeDecap(native, copy);
        if (ss !== undefined) return ss;
        this.#assertAlive();
      }
      const b = baseOf(this.#params);
      try {
        return decapsInternal(this.#params, b, this.#decoded(b), copy);
      } finally {
        b._zero();
      }
    } catch (e: unknown) {
      throw new MlKemError(e);
    }
  }

  /** Erases the private key which the instance holds. */
  destroy(): void {
    this.#destroyed = true;
    this.#native = undefined;
    this.#seed?.fill(0);
    if (this.#key !== undefined) zeroKey(this.#key);
  }

  #assertAlive(): void {
    if (this.#destroyed) {
      throw new Error("the decapsulator has been destroyed");
    }
  }

  #decoded(b: MlKemBase): DecapKey {
    let key = this.#key;
    if (key === undefined) {
      const seed = this.#seed as Uint8Array;
      key = this.#key = newDecapKey(this.#params.k);
      deriveKey(this.#params, b, key, seed);
      // The decoded key replaces the seed.
      seed.fill(0);
      this.#seed = undefined;
    }
    return key;
  }

  /** Returns undefined on failure. */
  async #nativeDecap(
    native: NativeKey,
    ct: Uint8Array,
  ): Promise<Uint8Array | undefined> {
    let ss: Uint8Array | undefined;
    try {
      ss = new Uint8Array(
        await native.subtle.decapsulateBits(
          { name: this.#params.name },
          native.key,
          ct as Uint8Array<ArrayBuffer>,
        ),
      );
      if (ss.byteLength === 32) return ss;
    } catch {
      // falls back
    }
    // A shared secret which is not returned is erased.
    ss?.fill(0);
    this.#native = undefined;
    return undefined;
  }

  /**
   * Creates a decapsulator which holds a private key: a 64-octet seed, or a
   * decapsulation key of FIPS 203.
   * @internal
   */
  static async _create(
    params: MlKemDecapParams,
    sk: Uint8Array,
    opts?: MlKemCreateOptions,
  ): Promise<MlKemDecapsulator> {
    const decapsulator = new MlKemDecapsulator(params);
    try {
      assertBytes(sk, "sk");
      const size = byteLengthOf(sk);
      if (size !== SEED_SIZE && size !== skSizeOf(params)) {
        throw new Error("Invalid decapsulation key");
      }
      const subtle = nativeSubtle(opts?.useWebCrypto, params.name);
      // The key is read only once, here: see copyBytes().
      const key = copyBytes(sk);
      // Reading the option may have resized it.
      if (key.byteLength !== size) {
        key.fill(0);
        throw new Error("Invalid decapsulation key");
      }
      const b = baseOf(params);
      if (key.byteLength === SEED_SIZE) {
        decapsulator.#seed = key;
        // The Web Cryptography API takes only a seed.
        decapsulator.#native = await importNativeKey(
          subtle,
          "raw-seed",
          key,
          params.name,
          "decapsulateBits",
        );
        if (decapsulator.#native === undefined) {
          try {
            decapsulator.#decoded(b);
          } finally {
            b._zero();
          }
        }
      } else {
        try {
          const decoded = decapsulator.#key = newDecapKey(params.k);
          if (!decodeDecapKey(params, b, decoded, key)) {
            throw new Error("Invalid decapsulation key");
          }
        } finally {
          b._zero();
          // The decoded key replaces it.
          key.fill(0);
        }
      }
      return decapsulator;
    } catch (e: unknown) {
      decapsulator.destroy();
      throw new MlKemError(e);
    }
  }

  /**
   * Generates a key pair, and creates a decapsulator which holds its private
   * key: [publicKey, decapsulator].
   * @internal
   */
  static async _generate(
    params: MlKemDecapParams,
    opts?: MlKemCreateOptions,
  ): Promise<[Uint8Array, MlKemDecapsulator]> {
    const decapsulator = new MlKemDecapsulator(params);
    const seed = new Uint8Array(SEED_SIZE);
    try {
      const subtle = nativeSubtle(opts?.useWebCrypto, params.name);
      getCrypto().getRandomValues(seed);
      const b = baseOf(params);
      let pk: Uint8Array;
      try {
        // Key generation gives the decoded private key, which is kept
        // instead of the seed.
        const key = decapsulator.#key = newDecapKey(params.k);
        pk = deriveKey(params, b, key, seed);
      } finally {
        b._zero();
      }
      decapsulator.#native = await importNativeKey(
        subtle,
        "raw-seed",
        seed,
        params.name,
        "decapsulateBits",
      );
      return [pk, decapsulator];
    } catch (e: unknown) {
      decapsulator.destroy();
      throw new MlKemError(e);
    } finally {
      seed.fill(0);
    }
  }
}
