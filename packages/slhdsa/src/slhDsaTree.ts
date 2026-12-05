/**
 * This implementation follows NIST FIPS 205.
 */
import {
  ADRS_SIZE,
  deriveAddress,
  setChain,
  setKeyPair,
  setTreeHeight,
  setTreeIndex,
  setTypeAndClear,
  TREE,
  WOTS_HASH,
  WOTS_PRF,
} from "./address.ts";
import type { SlhDsaParams } from "./params.ts";
import { SlhDsaBase, W_MAX } from "./slhDsaBase.ts";

/**
 * The part of SLH-DSA which key generation and signing have in common, and
 * verification does not need: the computation of a Merkle tree from the
 * secret values, which gives the root of an XMSS tree.
 *
 * It has no key generation or signing by itself, so that an application
 * which only generates key pairs does not bundle the code for signing. See
 * `slhDsaKeyGen.ts` and `SlhDsaSigner`.
 */
export class SlhDsaTree extends SlhDsaBase {
  // The address for PRF, which generates the secret values.
  protected _skAdrs: Uint8Array = new Uint8Array(ADRS_SIZE);
  // The nodes of a Merkle tree at one height: 2^height leaves at first.
  protected _tree: Uint8Array;

  /**
   * @param height The height of the tallest tree which is computed.
   */
  constructor(params: SlhDsaParams, height: number) {
    super(params);
    this._tree = new Uint8Array((1 << height) * params.n);
  }

  protected override _zero(): void {
    super._zero();
    this._skAdrs.fill(0);
    this._tree.fill(0);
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
  protected _merkle(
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
  protected _xmssTree(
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
}
