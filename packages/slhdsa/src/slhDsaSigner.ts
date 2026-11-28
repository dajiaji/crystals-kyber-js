/**
 * This implementation follows NIST FIPS 205.
 */
import {
  ADRS_SIZE,
  deriveAddress,
  FORS_PRF,
  FORS_ROOTS,
  FORS_TREE,
  setChain,
  setKeyPair,
  setLayer,
  setTreeHeight,
  setTreeIndex,
  setTypeAndClear,
  TREE,
  WOTS_HASH,
  WOTS_PRF,
} from "./address.ts";
import { SlhDsaError } from "./errors.ts";
import type { SlhDsaSignerInterface, SlhDsaSignOptions } from "./interfaces.ts";
import type { SlhDsaParams } from "./params.ts";
import { SlhDsaBase, W_MAX } from "./slhDsaBase.ts";
import { assertBytes } from "./utils.ts";

/**
 * Key generation and signing of SLH-DSA.
 *
 * Use one of the factory functions to create an initialized instance, e.g.
 * `createSlhDsaShake128sSigner`.
 */
export class SlhDsaSigner extends SlhDsaBase implements SlhDsaSignerInterface {
  protected _api: Crypto;
  // The address for PRF, which generates the secret values.
  protected _skAdrs: Uint8Array = new Uint8Array(ADRS_SIZE);
  // The nodes of a Merkle tree at one height: 2^h' or 2^a leaves at first.
  protected _tree: Uint8Array;
  // A secret value of FORS.
  protected _forsSk: Uint8Array;

  constructor(params: SlhDsaParams, api: Crypto) {
    super(params);
    this._api = api;
    this._tree = new Uint8Array(
      (1 << Math.max(params.hPrime, params.a)) * params.n,
    );
    this._forsSk = new Uint8Array(params.n);
  }

  /** Generates a keypair [publicKey, privateKey]. */
  generateKeyPair(): [Uint8Array, Uint8Array] {
    const seed = new Uint8Array(3 * this._n);
    try {
      this._api.getRandomValues(seed);
      return this._keyGenInternal(seed);
    } catch (e: unknown) {
      throw new SlhDsaError(e);
    } finally {
      // the seed has SK.seed and SK.prf, so do not leave it behind
      seed.fill(0);
      this._zero();
    }
  }

  /**
   * Derives a keypair [publicKey, privateKey] deterministically from a
   * 3n-octet seed (`SK.seed || SK.prf || PK.seed` in FIPS 205).
   */
  deriveKeyPair(seed: Uint8Array): [Uint8Array, Uint8Array] {
    try {
      assertBytes(seed, "seed");
      if (seed.byteLength !== 3 * this._n) {
        throw new Error(`seed must be ${3 * this._n} bytes in length`);
      }
      return this._keyGenInternal(seed);
    } catch (e: unknown) {
      throw new SlhDsaError(e);
    } finally {
      this._zero();
    }
  }

  /** Signs a message: returns signature. */
  sign(sk: Uint8Array, msg: Uint8Array, opts?: SlhDsaSignOptions): Uint8Array {
    let generated: Uint8Array | undefined;
    try {
      const n = this._n;
      assertBytes(sk, "sk");
      if (sk.byteLength !== this._skSize) {
        throw new Error("invalid private key");
      }
      assertBytes(msg, "msg");
      const ctx = this._checkContext(opts?.context);
      // opt_rand (FIPS 205, Algorithm 19, line 2)
      let optRand = opts?.seed;
      if (opts?.deterministic) {
        if (optRand !== undefined) {
          throw new Error("seed must not be given for deterministic signing");
        }
        // PK.seed
        optRand = sk.subarray(2 * n, 3 * n);
      } else if (optRand === undefined) {
        optRand = generated = new Uint8Array(n);
        this._api.getRandomValues(optRand);
      } else {
        assertBytes(optRand, "seed");
        if (optRand.byteLength !== n) {
          throw new Error(`seed must be ${n} bytes in length`);
        }
      }
      return this._signInternal(sk, this._formatMessage(msg, ctx), optRand);
    } catch (e: unknown) {
      throw new SlhDsaError(e);
    } finally {
      // only wipe a value we generated; a supplied seed belongs to the caller
      generated?.fill(0);
      this._zero();
    }
  }

  /** @internal */
  // deno-lint-ignore require-await
  static async _create(params: SlhDsaParams): Promise<SlhDsaSigner> {
    if (globalThis.crypto === undefined) {
      throw new Error("Web Crypto API is not available");
    }
    return new SlhDsaSigner(params, globalThis.crypto);
  }

  protected override _zero(): void {
    super._zero();
    this._skAdrs.fill(0);
    this._tree.fill(0);
    this._forsSk.fill(0);
  }

  /**
   * slh_keygen_internal (FIPS 205, Algorithm 18).
   *
   * The caller must call _zero() afterwards.
   *
   * @param seed SK.seed || SK.prf || PK.seed, 3n octets.
   * @returns A keypair [publicKey, privateKey].
   */
  private _keyGenInternal(seed: Uint8Array): [Uint8Array, Uint8Array] {
    const n = this._n;
    const sk = new Uint8Array(this._skSize);
    sk.set(seed);
    this._pkSeed = sk.subarray(2 * n, 3 * n);
    // PK.root is the root of the XMSS tree at the top layer.
    const adrs = this._adrs;
    adrs.fill(0);
    setLayer(adrs, this._d - 1);
    this._xmssTree(sk.subarray(0, n), 0, undefined, 0, adrs);
    sk.set(this._node, 3 * n);
    return [sk.slice(2 * n), sk];
  }

  /**
   * slh_sign_internal (FIPS 205, Algorithm 19), for a message given as the
   * parts to be hashed one after another.
   *
   * The caller must have validated the type of the arguments, and must call
   * _zero() afterwards.
   *
   * @param optRand addrnd, or PK.seed for the deterministic variant.
   * @internal
   */
  protected _signInternal(
    sk: Uint8Array,
    msgParts: Uint8Array[],
    optRand: Uint8Array,
  ): Uint8Array {
    const n = this._n;
    if (sk.byteLength !== this._skSize) {
      throw new Error("invalid private key");
    }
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
   * Hashes the nodes of a Merkle tree in `_tree`, which has 2^height leaves,
   * up to the root, which is left at the start of `_tree`. On the way, the
   * authentication path of the leaf `leaf` is written at `authOff` of
   * `auth`, if given.
   *
   * The type of `adrs` must be TREE or FORS_TREE. `first` is the index of
   * the first leaf of the tree: 0 for XMSS, and FORS numbers the leaves of
   * all its trees consecutively.
   */
  private _merkle(
    height: number,
    first: number,
    leaf: number,
    auth: Uint8Array | undefined,
    authOff: number,
    adrs: Uint8Array,
  ): void {
    const n = this._n;
    const tree = this._tree;
    for (let z = 0; z < height; z++) {
      if (auth !== undefined) {
        // the sibling of the ancestor of the leaf at this height
        const sibling = ((leaf >>> z) ^ 1) * n;
        for (let i = 0; i < n; i++) {
          auth[authOff + i] = tree[sibling + i];
        }
        authOff += n;
      }
      setTreeHeight(adrs, z + 1);
      first >>>= 1;
      const count = 1 << (height - z - 1);
      for (let i = 0; i < count; i++) {
        setTreeIndex(adrs, first + i);
        // The parent i replaces the node i, which is one of the children of
        // the parent i / 2, hashed already.
        this._hash(tree, i * n, adrs, tree, 2 * i * n, 2 * n);
      }
    }
  }

  /**
   * Computes the root of an XMSS tree into `_node` (xmss_node of FIPS 205,
   * Algorithm 9, for the root) and, if `auth` is given, the authentication
   * path of the leaf `leaf` (FIPS 205, Algorithm 10, line 1 to 4). All the
   * leaves are computed once for both.
   *
   * The layer and the tree addresses of `adrs` must be set.
   */
  private _xmssTree(
    skSeed: Uint8Array,
    leaf: number,
    auth: Uint8Array | undefined,
    authOff: number,
    adrs: Uint8Array,
  ): void {
    const n = this._n;
    const len = this._len;
    const hp = this._hp;
    const tree = this._tree;
    const wots = this._wots;
    const skAdrs = this._skAdrs;
    // The leaves are the WOTS+ public keys: wots_pkGen (FIPS 205, Algorithm
    // 6).
    for (let i = 0; i < (1 << hp); i++) {
      setTypeAndClear(adrs, WOTS_HASH);
      setKeyPair(adrs, i);
      deriveAddress(skAdrs, adrs, WOTS_PRF);
      for (let j = 0; j < len; j++) {
        setChain(skAdrs, j);
        this._hash(wots, j * n, skAdrs, skSeed, 0, n);
        setChain(adrs, j);
        this._chain(wots, j * n, 0, W_MAX, adrs);
      }
      this._wotsCompress(tree, i * n, adrs);
    }
    setTypeAndClear(adrs, TREE);
    this._merkle(hp, 0, leaf, auth, authOff, adrs);
    this._node.set(tree.subarray(0, n));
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
