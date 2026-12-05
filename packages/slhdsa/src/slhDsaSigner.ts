/**
 * This implementation follows NIST FIPS 205.
 */
import {
  deriveAddress,
  FORS_PRF,
  FORS_ROOTS,
  FORS_TREE,
  setChain,
  setKeyPair,
  setTreeHeight,
  setTreeIndex,
  setTypeAndClear,
  WOTS_HASH,
  WOTS_PRF,
} from "./address.ts";
import { SlhDsaError } from "./errors.ts";
import type {
  SlhDsaCreateOptions,
  SlhDsaSignerInterface,
  SlhDsaSignOptions,
} from "./interfaces.ts";
import {
  importNativeKey,
  type NativeKey,
  nativeParams,
  nativeSubtle,
} from "./native.ts";
import type { SlhDsaParams } from "./params.ts";
import { SlhDsaTree } from "./slhDsaTree.ts";
import { assertBytes, byteLengthOf, copyBytes, getCrypto } from "./utils.ts";

/**
 * Signing of SLH-DSA.
 *
 * An instance holds a private key, which signs any number of messages until
 * destroy() erases it. Use one of the factory functions to create an
 * instance, e.g. `createSlhDsaShake128sSigner`.
 */
export class SlhDsaSigner extends SlhDsaTree implements SlhDsaSignerInterface {
  protected _api: Crypto;
  // The private key which the instance holds: a copy of the one given.
  //
  // They are private fields of JavaScript, not properties: what serializes
  // or inspects an instance, such as JSON.stringify(), structuredClone() or
  // console.log(), must not copy the private key to where destroy() cannot
  // erase it.
  #hasKey = false;
  #sk: Uint8Array;
  // The key in the Web Cryptography API, if delegated to.
  #native: NativeKey | undefined;
  // Set once a non-empty context has failed natively.
  #nativeNoContext = false;
  // Set once a native signature has been verified here.
  #nativeChecked = false;
  // A secret value of FORS.
  protected _forsSk: Uint8Array;

  constructor(params: SlhDsaParams, api: Crypto) {
    // The trees of XMSS have 2^h' leaves, and the ones of FORS 2^a.
    super(params, Math.max(params.hPrime, params.a));
    this._api = api;
    this.#sk = new Uint8Array(this._skSize);
    this._forsSk = new Uint8Array(params.n);
  }

  /** Signs a message: returns signature. */
  async sign(msg: Uint8Array, opts?: SlhDsaSignOptions): Promise<Uint8Array> {
    let generated: Uint8Array | undefined;
    try {
      const n = this._n;
      if (!this.#hasKey) {
        throw new Error("the signer has been destroyed");
      }
      assertBytes(msg, "msg");
      const ctx = this._checkContext(opts?.context);
      // opt_rand (FIPS 205, Algorithm 19, line 2)
      let optRand = opts?.seed;
      const deterministic = opts?.deterministic;
      // The Web Cryptography API can be given neither addrnd nor the
      // deterministic variant.
      const native = optRand === undefined && !deterministic
        ? this.#nativeFor(ctx)
        : undefined;
      if (native !== undefined) {
        // Copied before await, for the check and the fallback.
        msg = copyBytes(msg);
        const sig = await this.#nativeSign(native, msg, ctx);
        if (sig !== undefined) return sig;
        if (!this.#hasKey) {
          throw new Error("the signer has been destroyed");
        }
      }
      if (deterministic) {
        if (optRand !== undefined) {
          throw new Error("seed must not be given for deterministic signing");
        }
        // PK.seed
        optRand = this.#sk.subarray(2 * n, 3 * n);
      } else if (optRand === undefined) {
        optRand = generated = new Uint8Array(n);
        this._api.getRandomValues(optRand);
      } else {
        assertBytes(optRand, "seed");
        if (byteLengthOf(optRand) !== n) {
          throw new Error(`seed must be ${n} bytes in length`);
        }
      }
      return this._signInternal(this._formatMessage(msg, ctx), optRand);
    } catch (e: unknown) {
      throw new SlhDsaError(e);
    } finally {
      // only wipe a value we generated; a supplied seed belongs to the caller
      generated?.fill(0);
      this._zero();
    }
  }

  #nativeFor(ctx: Uint8Array): NativeKey | undefined {
    if (ctx.byteLength > 0 && this.#nativeNoContext) return undefined;
    return this.#native;
  }

  /**
   * Returns undefined if the native one gives no signature of the private
   * key which the instance holds.
   */
  async #nativeSign(
    native: NativeKey,
    msg: Uint8Array,
    ctx: Uint8Array,
  ): Promise<Uint8Array | undefined> {
    let sig: Uint8Array | undefined;
    try {
      sig = new Uint8Array(
        await native.subtle.sign(
          nativeParams(this._name, ctx),
          native.key,
          msg as Uint8Array<ArrayBuffer>,
        ),
      );
    } catch {
      // as what is not a signature of the key
    }
    if (sig !== undefined && this.#takes(sig, msg, ctx)) return sig;
    if (ctx.byteLength > 0) {
      this.#nativeNoContext = true;
    } else {
      this.#native = undefined;
    }
    return undefined;
  }

  /**
   * Whether a signature of the native one is taken. The first one is
   * verified here, as the runtime may not have checked that the parts of
   * the private key belong together, which _signInternal() does. So is each
   * one with a non-empty context, as the runtime may ignore a context:
   * that it took one says nothing about another.
   */
  #takes(sig: Uint8Array, msg: Uint8Array, ctx: Uint8Array): boolean {
    if (sig.byteLength !== this._sigSize) return false;
    if (ctx.byteLength === 0 && this.#nativeChecked) return true;
    if (!this.#hasKey) return false;
    // A copy of the public key, not a view of the private key: the caller
    // awaits, and _verifyWith() keeps a view of its key until _zero().
    const pk = this.#sk.slice(2 * this._n);
    try {
      if (!this._verifyWith(pk, sig, this._formatMessage(msg, ctx))) {
        return false;
      }
    } finally {
      this._zero();
    }
    this.#nativeChecked = true;
    return true;
  }

  /** Erases the private key which the instance holds. */
  destroy(): void {
    this.#hasKey = false;
    this.#native = undefined;
    this.#sk.fill(0);
  }

  /**
   * Creates a signer which holds a copy of a private key.
   * @internal
   */
  static async _create(
    params: SlhDsaParams,
    sk: Uint8Array,
    opts?: SlhDsaCreateOptions,
  ): Promise<SlhDsaSigner> {
    let signer: SlhDsaSigner | undefined;
    try {
      signer = new SlhDsaSigner(params, getCrypto());
      // The option is read first, so that nothing runs between the
      // validation of the key and its copy.
      const subtle = nativeSubtle(opts?.useWebCrypto);
      signer._importKey(sk);
      signer.#native = await importNativeKey(
        subtle,
        "raw-private",
        signer.#sk,
        params.name,
        "sign",
      );
      return signer;
    } catch (e: unknown) {
      signer?.destroy();
      throw new SlhDsaError(e);
    }
  }

  /**
   * Holds a copy of a private key, after validating its type and length.
   * @internal
   */
  protected _importKey(sk: Uint8Array): void {
    assertBytes(sk, "sk");
    if (byteLengthOf(sk) !== this._skSize) {
      throw new Error("invalid private key");
    }
    this.#sk.set(sk);
    this.#hasKey = true;
  }

  protected override _zero(): void {
    super._zero();
    this._forsSk.fill(0);
  }

  /**
   * slh_sign_internal (FIPS 205, Algorithm 19), for a message given as the
   * parts to be hashed one after another.
   *
   * It signs with the private key which the instance holds. The caller must
   * have validated the type of the arguments, and must call _zero()
   * afterwards.
   *
   * @param optRand addrnd, or PK.seed for the deterministic variant.
   * @internal
   */
  protected _signInternal(
    msgParts: Uint8Array[],
    optRand: Uint8Array,
  ): Uint8Array {
    const n = this._n;
    const sk = this.#sk;
    const skSeed = sk.subarray(0, n);
    const skPrf = sk.subarray(n, 2 * n);
    const pkSeed = sk.subarray(2 * n, 3 * n);
    const pkRoot = sk.subarray(3 * n);
    this._pkSeed = pkSeed;

    const sig = new Uint8Array(this._sigSize);
    // R = PRF_msg(SK.prf, opt_rand, M)
    const r = sig.subarray(0, n);
    this._shake256(r, [skPrf, optRand], msgParts);
    this._computeDigest(r, pkSeed, pkRoot, msgParts);

    const adrs = this._adrs;
    this._firstLayer(adrs);
    this._forsSign(sig, n, skSeed, adrs);

    // ht_sign (FIPS 205, Algorithm 12). Each layer signs the root of the
    // layer below, which is in `_node`; the bottom one signs the FORS public
    // key.
    let off = n + this._forsSigSize;
    this._firstLayer(adrs);
    for (let layer = 0; layer < this._d; layer++) {
      if (layer > 0) {
        this._nextLayer(adrs, layer);
      }
      this._xmssSign(sig, off, skSeed, this._leaf, adrs);
      off += this._xmssSigSize;
    }
    // The root of the top layer has to be PK.root. If it is not, SK.seed,
    // PK.seed and PK.root of the private key do not belong together, e.g. it
    // is a key of the other parameter set of the same security category, and
    // nobody could verify the signature. SK.prf is not covered by this.
    const root = this._node;
    let diff = 0;
    for (let i = 0; i < n; i++) {
      diff |= root[i] ^ pkRoot[i];
    }
    if (diff !== 0) {
      sig.fill(0);
      throw new Error("invalid private key");
    }
    return sig;
  }

  /**
   * xmss_sign (FIPS 205, Algorithm 10): writes the XMSS signature on the
   * n-octet message in `_node` at `sigOff` of `sig`. Then the root of the
   * tree, which the layer above signs, replaces `_node`.
   *
   * The layer and the tree addresses of `adrs` must be set.
   */
  private _xmssSign(
    sig: Uint8Array,
    sigOff: number,
    skSeed: Uint8Array,
    leaf: number,
    adrs: Uint8Array,
  ): void {
    const n = this._n;
    const len = this._len;
    const digits = this._digits;
    const skAdrs = this._skAdrs;
    // wots_sign (FIPS 205, Algorithm 7)
    setTypeAndClear(adrs, WOTS_HASH);
    setKeyPair(adrs, leaf);
    deriveAddress(skAdrs, adrs, WOTS_PRF);
    this._wotsDigits(this._node);
    for (let i = 0; i < len; i++) {
      const off = sigOff + i * n;
      setChain(skAdrs, i);
      this._hash(sig, off, skAdrs, skSeed, 0, n);
      setChain(adrs, i);
      this._chain(sig, off, 0, digits[i], adrs);
    }
    this._xmssTree(skSeed, leaf, sig, sigOff + len * n, adrs);
  }

  /**
   * fors_sign (FIPS 205, Algorithm 16): writes the FORS signature on the
   * message digest which _computeDigest() has split at `sigOff` of `sig`.
   * Then the FORS public key, which the hypertree signs, is written to
   * `_node`: the roots of the trees are known here, so fors_pkFromSig is not
   * needed for it.
   *
   * The tree address of `adrs` must be set.
   */
  private _forsSign(
    sig: Uint8Array,
    sigOff: number,
    skSeed: Uint8Array,
    adrs: Uint8Array,
  ): void {
    const n = this._n;
    const a = this._a;
    const k = this._k;
    const tree = this._tree;
    const roots = this._roots;
    const forsSk = this._forsSk;
    const skAdrs = this._skAdrs;
    setTypeAndClear(adrs, FORS_TREE);
    setKeyPair(adrs, this._leaf);
    deriveAddress(skAdrs, adrs, FORS_PRF);
    const leaves = 1 << a;
    for (let i = 0; i < k; i++) {
      // the leaves of all the k trees are numbered consecutively
      const first = i * leaves;
      const index = this._indices[i];
      setTreeHeight(adrs, 0);
      for (let j = 0; j < leaves; j++) {
        // fors_skGen (FIPS 205, Algorithm 14)
        setTreeIndex(skAdrs, first + j);
        this._hash(forsSk, 0, skAdrs, skSeed, 0, n);
        if (j === index) {
          sig.set(forsSk, sigOff);
        }
        setTreeIndex(adrs, first + j);
        this._hash(tree, j * n, adrs, forsSk, 0, n);
      }
      sigOff += n;
      this._merkle(a, first, index, sig, sigOff, adrs);
      sigOff += a * n;
      roots.set(tree.subarray(0, n), i * n);
    }
    const pkAdrs = this._adrs2;
    deriveAddress(pkAdrs, adrs, FORS_ROOTS);
    this._hashLong(this._node, 0, pkAdrs, roots);
  }
}

/**
 * What the factory functions return: a signer of which nothing but the name
 * of the algorithm, sign() and destroy() can be reached.
 *
 * The implementation is in a private field of JavaScript. Its methods and
 * its work areas, which handle the private key, are properties which who
 * holds the instance could read, call or replace: a signer may be given to
 * a party which is to sign, and not to have the private key.
 */
class SlhDsaSignerHandle implements SlhDsaSignerInterface {
  #signer: SlhDsaSigner;

  constructor(signer: SlhDsaSigner) {
    this.#signer = signer;
  }

  /** The name of the algorithm: the one of the parameter set. */
  get alg(): string {
    return this.#signer.alg;
  }

  /** Signs a message: returns signature. */
  sign(msg: Uint8Array, opts?: SlhDsaSignOptions): Promise<Uint8Array> {
    return this.#signer.sign(msg, opts);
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
  params: SlhDsaParams,
  sk: Uint8Array,
  opts?: SlhDsaCreateOptions,
): Promise<SlhDsaSignerInterface> {
  return new SlhDsaSignerHandle(await SlhDsaSigner._create(params, sk, opts));
}
