import { isShortBasis } from "./basis.ts";
import { compEncode, MAX_FG_BITS, MAX_fg_BITS, trimI8Decode } from "./codec.ts";
import { hashToPoint, newShake256 } from "./common.ts";
import { NONCE_LEN, SEED_SIZE, SK_HEADER } from "./consts.ts";
import { FnDsaError } from "./errors.ts";
import type { FnDsaCreateOptions, FnDsaSignerInterface } from "./interfaces.ts";
import { assertWebCryptoOption } from "./native.ts";
import type { FnDsaParams } from "./params.ts";
import {
  expandedKeySize,
  expandPrivkey,
  isNtruBasis,
  signTree,
} from "./sign.ts";
import { assertBytes, byteLengthOf, copyBytes, getCrypto } from "./utils.ts";
import { completePrivate } from "./vrfy.ts";

/** The header of a signature with the compressed encoding: 0x30 + logn. */
const SIG_HEADER = 0x30;

/**
 * Signing of FN-DSA.
 *
 * An instance holds a private key, which signs any number of messages until
 * destroy() erases it. Use one of the factory functions to create an
 * instance: `createFnDsa512Signer` or `createFnDsa1024Signer`.
 */
export class FnDsaSigner implements FnDsaSignerInterface {
  protected _api: Crypto;
  protected _logn: number;
  protected _sigSize: number;
  // The private key which the instance holds, expanded: the basis in the
  // FFT representation and the LDL tree, which signing uses.
  //
  // They are private fields of JavaScript, not properties: what serializes
  // or inspects an instance, such as JSON.stringify(), structuredClone() or
  // console.log(), must not copy the private key to where destroy() cannot
  // erase it.
  #hasKey = false;
  #expandedKey: Float64Array;

  constructor(params: FnDsaParams, api: Crypto) {
    this._api = api;
    this._logn = params.logn;
    this._sigSize = params.sigSize;
    this.#expandedKey = new Float64Array(expandedKeySize(params.logn));
  }

  /** Signs a message: returns signature. */
  // deno-lint-ignore require-await
  async sign(msg: Uint8Array): Promise<Uint8Array> {
    const logn = this._logn;
    const n = 1 << logn;
    const seed = new Uint8Array(SEED_SIZE);
    const hm = new Uint16Array(n);
    const s2 = new Int16Array(n);
    const sc = newShake256();
    try {
      if (!this.#hasKey) {
        throw new Error("the signer has been destroyed");
      }
      assertBytes(msg, "msg");
      const sig = new Uint8Array(this._sigSize);
      sig[0] = SIG_HEADER + logn;

      // c = HashToPoint(nonce || msg), with a fresh nonce: two signatures
      // of the same c would reveal the private key.
      const nonce = sig.subarray(1, 1 + NONCE_LEN);
      this._api.getRandomValues(nonce);
      sc.updateUnsafe(nonce).updateUnsafe(msg);
      hashToPoint(sc, hm, logn);

      // The seed of the sampler.
      this._api.getRandomValues(seed);
      sc.reset();
      sc.updateUnsafe(seed);

      // A signature whose encoding is longer than the fixed size, which is
      // rare, is dropped, and another one is sampled.
      const body = sig.subarray(1 + NONCE_LEN);
      for (;;) {
        signTree(s2, sc, this.#expandedKey, hm, logn);
        body.fill(0);
        if (compEncode(body, s2, logn) !== 0) break;
      }
      return sig;
    } catch (e: unknown) {
      throw new FnDsaError(e);
    } finally {
      seed.fill(0);
      hm.fill(0);
      s2.fill(0);
      sc.reset();
    }
  }

  /** Erases the private key which the instance holds. */
  destroy(): void {
    this.#hasKey = false;
    this.#expandedKey.fill(0);
  }

  /**
   * Creates a signer which holds a private key.
   * @internal
   */
  // deno-lint-ignore require-await
  static async _create(
    params: FnDsaParams,
    sk: Uint8Array,
    opts?: FnDsaCreateOptions,
  ): Promise<FnDsaSigner> {
    const logn = params.logn;
    const n = 1 << logn;
    let key: Uint8Array | undefined;
    const f = new Int8Array(n);
    const g = new Int8Array(n);
    const F = new Int8Array(n);
    const G = new Int8Array(n);
    const rt = new Float64Array(n + n + (n >> 1));
    let signer: FnDsaSigner | undefined;
    try {
      assertWebCryptoOption(opts?.useWebCrypto);
      assertBytes(sk, "sk");
      if (byteLengthOf(sk) !== params.skSize) {
        throw new Error("invalid private key");
      }
      // The key is decoded from a copy, which has the length validated
      // above and does not change meanwhile: see copyBytes().
      key = copyBytes(sk);
      if (key[0] !== SK_HEADER + logn) {
        throw new Error("invalid private key");
      }
      const fgSize = ((n * MAX_fg_BITS[logn]) + 7) >> 3;
      const FSize = ((n * MAX_FG_BITS[logn]) + 7) >> 3;
      // The lengths of the three parts add up to the size of the key.
      if (
        trimI8Decode(
            f,
            logn,
            MAX_fg_BITS[logn],
            key.subarray(1, 1 + fgSize),
          ) === 0 ||
        trimI8Decode(
            g,
            logn,
            MAX_fg_BITS[logn],
            key.subarray(1 + fgSize, 1 + 2 * fgSize),
          ) === 0 ||
        trimI8Decode(
            F,
            logn,
            MAX_FG_BITS[logn],
            key.subarray(1 + 2 * fgSize, 1 + 2 * fgSize + FSize),
          ) === 0 ||
        1 + 2 * fgSize + FSize !== params.skSize ||
        // G is not in the encoding: it is computed from f * G - g * F = q
        // modulo q, which any F satisfies. A key which does not satisfy the
        // equation over the integers is not a basis of the lattice, and
        // signing with it may never end.
        !completePrivate(G, f, g, F, logn) ||
        !isNtruBasis(f, g, F, G, logn) ||
        // The bounds which key generation ensures, and which the sampler
        // of signing relies on.
        !isShortBasis(
          f,
          g,
          logn,
          rt.subarray(0, n),
          rt.subarray(n, 2 * n),
          rt.subarray(2 * n),
        )
      ) {
        throw new Error("invalid private key");
      }
      signer = new FnDsaSigner(params, getCrypto());
      expandPrivkey(signer.#expandedKey, f, g, F, G, logn);
      signer.#hasKey = true;
      return signer;
    } catch (e: unknown) {
      signer?.destroy();
      throw new FnDsaError(e);
    } finally {
      key?.fill(0);
      f.fill(0);
      g.fill(0);
      F.fill(0);
      G.fill(0);
      rt.fill(0);
    }
  }
}

/**
 * What the factory functions return: a signer of which nothing but sign()
 * and destroy() can be reached.
 *
 * The implementation is in a private field of JavaScript. Its methods and
 * its work areas, which handle the private key, are properties which who
 * holds the instance could read, call or replace: a signer may be given to
 * a party which is to sign, and not to have the private key.
 */
class FnDsaSignerHandle implements FnDsaSignerInterface {
  #signer: FnDsaSigner;

  constructor(signer: FnDsaSigner) {
    this.#signer = signer;
  }

  /** Signs a message: returns signature. */
  sign(msg: Uint8Array): Promise<Uint8Array> {
    return this.#signer.sign(msg);
  }

  /** Erases the private key which the instance holds. */
  destroy(): void {
    this.#signer.destroy();
  }
}

/**
 * Creates a signer which holds a private key, for a factory function.
 */
export async function createSignerHandle(
  params: FnDsaParams,
  sk: Uint8Array,
  opts?: FnDsaCreateOptions,
): Promise<FnDsaSignerInterface> {
  return new FnDsaSignerHandle(await FnDsaSigner._create(params, sk, opts));
}
