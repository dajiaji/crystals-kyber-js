import { SEED_BYTES, SHARED_SECRET_BYTES } from "./consts.ts";
import { HqcError } from "./errors.ts";
import {
  baseOf,
  type DecapKey,
  type HqcBase,
  newDecapKey,
  zeroKey,
} from "./hqcBase.ts";
import { pkeEncrypt } from "./hqcEncapsulator.ts";
import { deriveKey } from "./hqcKeyGen.ts";
import type {
  HqcCreateOptions,
  HqcDecapsulatorInterface,
} from "./interfaces.ts";
import { assertWebCryptoOption } from "./native.ts";
import { ctSizeOf, type HqcParams, multiplicityOf } from "./params.ts";
import { RmDecoder } from "./reedMuller.ts";
import { RsDecoder } from "./reedSolomon.ts";
import {
  assertBytes,
  byteLengthOf,
  bytesToWords,
  constantTimeCompare,
  copyBytes,
  getCrypto,
} from "./utils.ts";

/**
 * The decoders of the concatenated code of a parameter set, with their
 * working memory.
 */
export interface CodeDecoder {
  readonly rs: RsDecoder;
  readonly rm: RmDecoder;
}

const DECODERS: { [name: string]: CodeDecoder | undefined } = {};

/** The decoders which the decapsulations of a parameter set share. */
export function decoderOf(p: HqcParams): CodeDecoder {
  return DECODERS[p.name] ??= {
    rs: new RsDecoder(p.n1, p.k1, p.t1),
    rm: new RmDecoder(multiplicityOf(p)),
  };
}

/** Wipes what a decapsulation has left in the decoders. */
export function zeroDecoder(p: HqcParams): void {
  const d = DECODERS[p.name];
  if (d !== undefined) {
    d.rs.clear();
    d.rm.clear();
  }
}

/**
 * C.Decode: the duplicated Reed-Muller code, then the Reed-Solomon code. The
 * word of the Reed-Solomon code is left in `b._bufCdw`. The caller must call
 * `zeroDecoder()` afterwards.
 */
export function codeDecode(
  p: HqcParams,
  b: HqcBase,
  m: Uint8Array,
  v: Uint32Array,
): void {
  const d = decoderOf(p);
  d.rm.decode(b._bufCdw, v, p.n1);
  d.rs.decode(m, b._bufCdw);
}

/**
 * HQC-PKE.Decrypt of the ciphertext `ct`, of which u and v are read, into
 * the message `m`, with the vector y of the decryption key. The caller must
 * call `b._zero()` and `zeroDecoder()` afterwards.
 */
export function pkeDecrypt(
  p: HqcParams,
  b: HqcBase,
  y: Uint32Array,
  ct: Uint8Array,
  m: Uint8Array,
): void {
  const nBytes = b._nBytes;
  const u = b._vecU;
  const v = b._vecV;
  const t = b._vecT;
  bytesToWords(u, ct, 0, nBytes);
  bytesToWords(v, ct, nBytes, b._n1n2Bytes);

  // m = C.Decode(v - Truncate(u * y))
  b._gf2x.mul(t, y, u);
  for (let i = 0; i < b._n1n2Words; i++) {
    v[i] ^= t[i];
  }
  codeDecode(p, b, m, v);
}

/**
 * HQC-KEM.Decaps: the shared secret. The caller must have checked the length
 * of `ct`, and must call `b._zero()` and `zeroDecoder()` afterwards.
 */
export function decapsInternal(
  p: HqcParams,
  b: HqcBase,
  key: DecapKey,
  ct: Uint8Array,
): Uint8Array {
  const m2 = b._bufM;
  pkeDecrypt(p, b, key.y, ct, m2);

  // (K', theta') = G(H(ek) || m' || salt)
  const saltOffset = b._nBytes + b._n1n2Bytes;
  const salt = ct.subarray(saltOffset);
  const kTheta = b._g(key.hEk, m2, salt);
  const ct2 = b._bufCt;
  pkeEncrypt(p, b, key, m2, kTheta.subarray(SHARED_SECRET_BYTES), ct2);
  ct2.set(salt, saltOffset);

  const kBar = b._j(key.hEk, key.sigma, ct);
  // Branch-free select. mask is all ones when the re-encryption matches
  // and zero otherwise, so neither the branch predictor nor the memory
  // access pattern depends on the comparison result, which is the bit
  // the FO transform exists to hide.
  const mask = -constantTimeCompare(ct, ct2);
  const ss = new Uint8Array(SHARED_SECRET_BYTES);
  for (let i = 0; i < SHARED_SECRET_BYTES; i++) {
    ss[i] = kBar[i] ^ ((kBar[i] ^ kTheta[i]) & mask);
  }
  return ss;
}

/**
 * Decapsulation of HQC with the private key which the instance holds, until
 * `destroy()` erases it.
 */
export class HqcDecapsulator implements HqcDecapsulatorInterface {
  #params: HqcParams;
  #destroyed = false;
  // The private key, decoded: the key pair is derived from the seed once,
  // not in every decapsulation. It is a private field of JavaScript, not a
  // property: what serializes or inspects an instance must not copy the
  // private key to where destroy() cannot erase it.
  #key: DecapKey | undefined;

  private constructor(params: HqcParams) {
    this.#params = params;
  }

  /** Decapsulates: returns sharedSecret. */
  // deno-lint-ignore require-await
  async decap(ct: Uint8Array): Promise<Uint8Array> {
    const p = this.#params;
    try {
      const key = this.#key;
      if (this.#destroyed || key === undefined) {
        throw new Error("the decapsulator has been destroyed");
      }
      assertBytes(ct, "ct");
      if (byteLengthOf(ct) !== ctSizeOf(p)) {
        throw new Error("Invalid ct size");
      }
      // The ciphertext is read only once, here: see copyBytes().
      const copy = copyBytes(ct);
      const b = baseOf(p);
      try {
        return decapsInternal(p, b, key, copy);
      } finally {
        b._zero();
        zeroDecoder(p);
      }
    } catch (e: unknown) {
      throw new HqcError(e);
    }
  }

  /** Erases the private key which the instance holds. */
  destroy(): void {
    this.#destroyed = true;
    if (this.#key !== undefined) zeroKey(this.#key);
  }

  // Derives the key pair from seed_kem, keeps its private key, and returns
  // its public key.
  #derive(seed: Uint8Array): Uint8Array {
    const p = this.#params;
    const b = baseOf(p);
    try {
      return deriveKey(p, b, this.#key = newDecapKey(p), seed);
    } finally {
      b._zero();
    }
  }

  /**
   * Creates a decapsulator which holds a private key: the 32-octet seed.
   * @internal
   */
  // deno-lint-ignore require-await
  static async _create(
    params: HqcParams,
    sk: Uint8Array,
    opts?: HqcCreateOptions,
  ): Promise<HqcDecapsulator> {
    const decapsulator = new HqcDecapsulator(params);
    let seed: Uint8Array | undefined;
    try {
      assertBytes(sk, "sk");
      if (byteLengthOf(sk) !== SEED_BYTES) {
        throw new Error("Invalid decapsulation key");
      }
      assertWebCryptoOption(opts?.useWebCrypto);
      // The key is read only once, here: see copyBytes().
      seed = copyBytes(sk);
      // Reading the option may have resized it.
      if (seed.byteLength !== SEED_BYTES) {
        throw new Error("Invalid decapsulation key");
      }
      decapsulator.#derive(seed);
      return decapsulator;
    } catch (e: unknown) {
      decapsulator.destroy();
      throw new HqcError(e);
    } finally {
      // The decoded key replaces it.
      seed?.fill(0);
    }
  }

  /**
   * Generates a key pair, and creates a decapsulator which holds its private
   * key: [publicKey, decapsulator].
   * @internal
   */
  // deno-lint-ignore require-await
  static async _generate(
    params: HqcParams,
    opts?: HqcCreateOptions,
  ): Promise<[Uint8Array, HqcDecapsulator]> {
    const decapsulator = new HqcDecapsulator(params);
    const seed = new Uint8Array(SEED_BYTES);
    try {
      assertWebCryptoOption(opts?.useWebCrypto);
      getCrypto().getRandomValues(seed);
      // Key generation gives the decoded private key, which is kept instead
      // of the seed.
      return [decapsulator.#derive(seed), decapsulator];
    } catch (e: unknown) {
      decapsulator.destroy();
      throw new HqcError(e);
    } finally {
      seed.fill(0);
    }
  }
}
