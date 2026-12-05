/**
 * This implementation follows NIST FIPS 205.
 */
import { Keccak, keccakP } from "./deps.ts";

import {
  ADRS_SIZE,
  deriveAddress,
  FORS_ROOTS,
  FORS_TREE,
  setChain,
  setHash,
  setKeyPair,
  setLayer,
  setTree,
  setTreeHeight,
  setTreeIndex,
  setTypeAndClear,
  TREE,
  WOTS_HASH,
  WOTS_PK,
} from "./address.ts";
import type { SlhDsaParams } from "./params.ts";
import { assertBytes, byteLengthOf } from "./utils.ts";

const SHAKE256_RATE = 136;
const KECCAK_STATE_SIZE = 200;
const MAX_CONTEXT_SIZE = 255;

/** w - 1, where w = 2^lg_w = 16 is the Winternitz parameter. */
export const W_MAX = 15;
/** len_2 (FIPS 205, Equation 5.3), which is 3 for all the parameter sets. */
const WOTS_LEN2 = 3;

const EMPTY = /* @__PURE__ */ new Uint8Array(0);

// Is the current platform little-endian? Most are.
const isLE: boolean =
  /* @__PURE__ */ (() =>
    new Uint8Array(new Uint32Array([0x11223344]).buffer)[0] === 0x44)();

// In place byte swap of the Keccak state, on a big-endian platform only.
function swap32IfBE(arr: Uint32Array): void {
  if (isLE) return;
  for (let i = 0; i < arr.length; i++) {
    const word = arr[i];
    arr[i] = ((word << 24) & 0xff000000) |
      ((word << 8) & 0xff0000) |
      ((word >>> 8) & 0xff00) |
      ((word >>> 24) & 0xff);
  }
}

/**
 * The part of SLH-DSA which signing and verification have in common: the
 * parameter set, hashing, and the verification of a signature with a public
 * key which is given. The signer needs the last one for a signature which
 * the Web Cryptography API gave.
 *
 * It has no key generation or signing, and holds no key, so that an
 * application which only verifies does not bundle the code for signing. See
 * `SlhDsaTree`, `slhDsaKeyGen.ts`, `SlhDsaSigner` and `SlhDsaVerifier`.
 */
export class SlhDsaBase {
  // The name of the parameter set, as in the Web Cryptography API.
  protected _name: string;
  // The parameter set (FIPS 205, Table 2).
  protected _n: number;
  protected _d: number;
  protected _hp: number;
  protected _a: number;
  protected _k: number;
  // Derived values.
  /** len (FIPS 205, Equation 5.4): the number of the WOTS+ chains. */
  protected _len: number;
  /** The size of the part of the digest for FORS in octets. */
  protected _mdSize: number;
  /** The size of the part of the digest for the tree index in octets. */
  protected _treeIdxSize: number;
  /** The size of the part of the digest for the leaf index in octets. */
  protected _leafIdxSize: number;
  /** The mask for the upper half of the tree index, which has h - h' bits. */
  protected _treeHiMask: number;
  protected _pkSize: number;
  protected _skSize: number;
  protected _forsSigSize: number;
  protected _xmssSigSize: number;
  protected _sigSize: number;
  // SHAKE256 for the inputs of any length (reset before each use).
  protected _shake: Keccak = new Keccak(SHAKE256_RATE, 0x1f, 32, true);
  // The Keccak state for the inputs of a single block. See _hash().
  protected _state: Uint8Array = new Uint8Array(KECCAK_STATE_SIZE);
  protected _state32: Uint32Array = new Uint32Array(this._state.buffer);
  // PK.seed of the key in use, which every hash starts with.
  protected _pkSeed: Uint8Array = EMPTY;
  // Working buffers.
  protected _adrs: Uint8Array = new Uint8Array(ADRS_SIZE);
  protected _adrs2: Uint8Array = new Uint8Array(ADRS_SIZE);
  protected _digest: Uint8Array;
  protected _indices: Uint16Array;
  protected _digits: Uint8Array;
  protected _wots: Uint8Array;
  protected _roots: Uint8Array;
  protected _node: Uint8Array;
  protected _pair: Uint8Array;
  // The indices which the message digest selects.
  protected _treeHi = 0;
  protected _treeLo = 0;
  protected _leaf = 0;

  constructor(params: SlhDsaParams) {
    const n = params.n;
    this._name = params.name;
    this._n = n;
    this._d = params.d;
    this._hp = params.hPrime;
    this._a = params.a;
    this._k = params.k;
    // len_1 = 8n / lg_w = 2n
    this._len = 2 * n + WOTS_LEN2;
    this._mdSize = (params.k * params.a + 7) >> 3;
    // h - h' is between 54 and 64 for all the parameter sets.
    const treeBits = params.h - params.hPrime;
    this._treeIdxSize = (treeBits + 7) >> 3;
    this._leafIdxSize = (params.hPrime + 7) >> 3;
    this._treeHiMask = 0xFFFFFFFF >>> (64 - treeBits);
    this._pkSize = 2 * n;
    this._skSize = 4 * n;
    this._forsSigSize = params.k * (1 + params.a) * n;
    this._xmssSigSize = (this._len + params.hPrime) * n;
    this._sigSize = n + this._forsSigSize + params.d * this._xmssSigSize;
    this._digest = new Uint8Array(params.m);
    this._indices = new Uint16Array(params.k);
    this._digits = new Uint8Array(this._len);
    this._wots = new Uint8Array(this._len * n);
    this._roots = new Uint8Array(params.k * n);
    this._node = new Uint8Array(n);
    this._pair = new Uint8Array(2 * n);
  }

  /** The name of the algorithm: the one of the parameter set. */
  get alg(): string {
    return this._name;
  }

  protected _checkContext(ctx?: Uint8Array): Uint8Array {
    if (ctx === undefined) {
      return EMPTY;
    }
    assertBytes(ctx, "context");
    if (byteLengthOf(ctx) > MAX_CONTEXT_SIZE) {
      throw new Error("context must be at most 255 bytes in length");
    }
    // A copy as a plain Uint8Array, so that the length which is encoded
    // before the context is the number of the octets which are hashed,
    // whatever `length` or `byteLength` a subclass of Uint8Array reports.
    const copy = new Uint8Array(ctx);
    if (copy.byteLength > MAX_CONTEXT_SIZE) {
      throw new Error("context must be at most 255 bytes in length");
    }
    return copy;
  }

  /**
   * The message M' = 0 || |ctx| || ctx || M of the pure SLH-DSA (FIPS 205,
   * Algorithm 22 and 24), as the parts to be hashed one after another.
   */
  protected _formatMessage(msg: Uint8Array, ctx: Uint8Array): Uint8Array[] {
    return [Uint8Array.of(0, byteLengthOf(ctx)), ctx, msg];
  }

  /** Wipes what an operation left behind in the working buffers. */
  protected _zero(): void {
    // reset() zeros state and resets flags
    this._shake.reset();
    this._state.fill(0);
    this._pkSeed = EMPTY;
    this._adrs.fill(0);
    this._adrs2.fill(0);
    this._digest.fill(0);
    this._indices.fill(0);
    this._digits.fill(0);
    this._wots.fill(0);
    this._roots.fill(0);
    this._node.fill(0);
    this._pair.fill(0);
    this._treeHi = 0;
    this._treeLo = 0;
    this._leaf = 0;
  }

  // SHAKE256 over the concatenation of `head` and `tail`, filling `out`.
  protected _shake256(
    out: Uint8Array,
    head: Uint8Array[],
    tail: Uint8Array[],
  ): void {
    const shake = this._shake;
    shake.reset();
    for (let i = 0; i < head.length; i++) {
      shake.updateUnsafe(head[i]);
    }
    for (let i = 0; i < tail.length; i++) {
      shake.updateUnsafe(tail[i]);
    }
    shake.writeIntoUnsafe(out);
  }

  /**
   * F, H and PRF (FIPS 205, Section 11.1): the first n octets of
   * SHAKE256(PK.seed || ADRS || input), for an input of n or 2n octets.
   *
   * PK.seed, ADRS and the input are at most 128 octets together, less than
   * the rate of SHAKE256, so this is one permutation, done directly on the
   * state. This is where almost all the time of SLH-DSA goes.
   *
   * `out` may overlap `inp`.
   */
  protected _hash(
    out: Uint8Array,
    outOff: number,
    adrs: Uint8Array,
    inp: Uint8Array,
    inOff: number,
    inLen: number,
  ): void {
    const n = this._n;
    const state = this._state;
    state.set(this._pkSeed, 0);
    state.set(adrs, n);
    let pos = n + ADRS_SIZE;
    for (let i = 0; i < inLen; i++) {
      state[pos++] = inp[inOff + i];
    }
    state.fill(0, pos);
    // the domain separation of SHAKE, and the padding
    state[pos] = 0x1f;
    state[SHAKE256_RATE - 1] ^= 0x80;
    swap32IfBE(this._state32);
    keccakP(this._state32, 24);
    swap32IfBE(this._state32);
    for (let i = 0; i < n; i++) {
      out[outOff + i] = state[i];
    }
  }

  /**
   * T_l (FIPS 205, Section 11.1): the first n octets of
   * SHAKE256(PK.seed || ADRS || input), for an input of any length.
   */
  protected _hashLong(
    out: Uint8Array,
    outOff: number,
    adrs: Uint8Array,
    inp: Uint8Array,
  ): void {
    const shake = this._shake;
    shake.reset();
    shake.updateUnsafe(this._pkSeed).updateUnsafe(adrs).updateUnsafe(inp);
    shake.writeIntoUnsafe(out.subarray(outOff, outOff + this._n));
  }

  /**
   * Computes the message digest H_msg(R, PK.seed, PK.root, M) (FIPS 205,
   * Section 11.1), and splits it into the part for FORS, the tree index and
   * the leaf index (FIPS 205, Algorithm 19, line 6 to 10).
   */
  protected _computeDigest(
    r: Uint8Array,
    pkSeed: Uint8Array,
    pkRoot: Uint8Array,
    msgParts: Uint8Array[],
  ): void {
    const digest = this._digest;
    this._shake256(digest, [r, pkSeed, pkRoot], msgParts);
    // The tree index has up to 64 bits, kept as two unsigned 32-bit halves.
    let pos = this._mdSize;
    let hi = 0;
    let lo = 0;
    for (let i = 0; i < this._treeIdxSize; i++) {
      hi = ((hi << 8) | (lo >>> 24)) >>> 0;
      lo = ((lo << 8) | digest[pos++]) >>> 0;
    }
    this._treeHi = (hi & this._treeHiMask) >>> 0;
    this._treeLo = lo;
    let leaf = 0;
    for (let i = 0; i < this._leafIdxSize; i++) {
      leaf = (leaf << 8) | digest[pos++];
    }
    this._leaf = leaf & ((1 << this._hp) - 1);
    // base_2b(md, a, k) (FIPS 205, Algorithm 4)
    const a = this._a;
    const indices = this._indices;
    let bits = 0;
    let total = 0;
    pos = 0;
    for (let i = 0; i < this._k; i++) {
      while (bits < a) {
        total = (total << 8) | digest[pos++];
        bits += 8;
      }
      bits -= a;
      indices[i] = total >>> bits;
      total &= (1 << bits) - 1;
    }
  }

  /**
   * Converts an n-octet message into the len base-16 digits which WOTS+
   * signs: the message, followed by its checksum (FIPS 205, Algorithm 7,
   * line 1 to 7).
   */
  protected _wotsDigits(msg: Uint8Array): void {
    const n = this._n;
    const digits = this._digits;
    let csum = 0;
    for (let i = 0; i < n; i++) {
      const hi = msg[i] >> 4;
      const lo = msg[i] & 15;
      digits[2 * i] = hi;
      digits[2 * i + 1] = lo;
      csum += 2 * W_MAX - hi - lo;
    }
    // csum is at most 15 * 64, which fits in the len_2 = 3 digits
    digits[2 * n] = csum >> 8;
    digits[2 * n + 1] = (csum >> 4) & 15;
    digits[2 * n + 2] = csum & 15;
  }

  /**
   * The chaining function (FIPS 205, Algorithm 5): applies F `steps` times
   * to the n octets at `off` of `buf`, in place, starting from the hash
   * address `start`.
   */
  protected _chain(
    buf: Uint8Array,
    off: number,
    start: number,
    steps: number,
    adrs: Uint8Array,
  ): void {
    const n = this._n;
    for (let j = start; j < start + steps; j++) {
      setHash(adrs, j);
      this._hash(buf, off, adrs, buf, off, n);
    }
  }

  /**
   * Compresses the ends of the WOTS+ chains in `_wots` into the public key
   * (FIPS 205, Algorithm 6, line 10 to 13). `adrs` is the address of the
   * chains.
   */
  protected _wotsCompress(
    out: Uint8Array,
    outOff: number,
    adrs: Uint8Array,
  ): void {
    const pkAdrs = this._adrs2;
    deriveAddress(pkAdrs, adrs, WOTS_PK);
    this._hashLong(out, outOff, pkAdrs, this._wots);
  }

  /**
   * Computes the root of a Merkle tree from the node in `_node`, which is at
   * the height 0 with the index `treeIndex`, and its authentication path of
   * `height` nodes at `authOff` of `auth`. The root replaces `_node`.
   *
   * This is the second half of xmss_pkFromSig (FIPS 205, Algorithm 11, line
   * 5 to 18), and the same for each tree of fors_pkFromSig (FIPS 205,
   * Algorithm 17, line 8 to 20). The type of `adrs` must be TREE or
   * FORS_TREE.
   */
  protected _rootFromAuth(
    treeIndex: number,
    auth: Uint8Array,
    authOff: number,
    height: number,
    adrs: Uint8Array,
  ): void {
    const n = this._n;
    const node = this._node;
    const pair = this._pair;
    for (let j = 0; j < height; j++) {
      // the node is the right child if its index is odd
      const right = treeIndex & 1;
      treeIndex >>>= 1;
      setTreeHeight(adrs, j + 1);
      setTreeIndex(adrs, treeIndex);
      pair.set(node, right * n);
      for (let i = 0; i < n; i++) {
        pair[(1 - right) * n + i] = auth[authOff + i];
      }
      authOff += n;
      this._hash(node, 0, adrs, pair, 0, 2 * n);
    }
  }

  /**
   * xmss_pkFromSig (FIPS 205, Algorithm 11): computes the root of an XMSS
   * tree from the XMSS signature at `sigOff` of `sig` on the n-octet message
   * in `_node`. The root replaces `_node`.
   *
   * The layer and the tree addresses of `adrs` must be set.
   */
  protected _xmssPkFromSig(
    leaf: number,
    sig: Uint8Array,
    sigOff: number,
    adrs: Uint8Array,
  ): void {
    const n = this._n;
    const len = this._len;
    const node = this._node;
    const digits = this._digits;
    const wots = this._wots;
    // wots_pkFromSig (FIPS 205, Algorithm 8)
    setTypeAndClear(adrs, WOTS_HASH);
    setKeyPair(adrs, leaf);
    this._wotsDigits(node);
    for (let i = 0; i < len * n; i++) {
      wots[i] = sig[sigOff + i];
    }
    for (let i = 0; i < len; i++) {
      setChain(adrs, i);
      this._chain(wots, i * n, digits[i], W_MAX - digits[i], adrs);
    }
    this._wotsCompress(node, 0, adrs);

    setTypeAndClear(adrs, TREE);
    this._rootFromAuth(leaf, sig, sigOff + len * n, this._hp, adrs);
  }

  /**
   * fors_pkFromSig (FIPS 205, Algorithm 17): computes the FORS public key
   * from the FORS signature at `sigOff` of `sig` on the message digest which
   * _computeDigest() has split. The public key is written to `_node`.
   *
   * The tree address of `adrs` must be set.
   */
  protected _forsPkFromSig(
    sig: Uint8Array,
    sigOff: number,
    adrs: Uint8Array,
  ): void {
    const n = this._n;
    const a = this._a;
    const k = this._k;
    const node = this._node;
    const roots = this._roots;
    setTypeAndClear(adrs, FORS_TREE);
    setKeyPair(adrs, this._leaf);
    for (let i = 0; i < k; i++) {
      // the leaves of all the k trees are numbered consecutively
      const treeIndex = i * (1 << a) + this._indices[i];
      setTreeHeight(adrs, 0);
      setTreeIndex(adrs, treeIndex);
      this._hash(node, 0, adrs, sig, sigOff, n);
      sigOff += n;
      this._rootFromAuth(treeIndex, sig, sigOff, a, adrs);
      sigOff += a * n;
      roots.set(node, i * n);
    }
    const pkAdrs = this._adrs2;
    deriveAddress(pkAdrs, adrs, FORS_ROOTS);
    this._hashLong(node, 0, pkAdrs, roots);
  }

  /**
   * slh_verify_internal (FIPS 205, Algorithm 20) with a public key, for a
   * message given as the parts to be hashed one after another.
   *
   * The caller must have validated the type of the arguments, and must call
   * _zero() afterwards.
   */
  protected _verifyWith(
    pk: Uint8Array,
    sig: Uint8Array,
    msgParts: Uint8Array[],
  ): boolean {
    // A signature of an incorrect length is rejected, before hashing the
    // message.
    if (byteLengthOf(sig) !== this._sigSize) {
      return false;
    }
    const n = this._n;
    const pkSeed = pk.subarray(0, n);
    const pkRoot = pk.subarray(n);
    this._pkSeed = pkSeed;
    this._computeDigest(sig.subarray(0, n), pkSeed, pkRoot, msgParts);

    const adrs = this._adrs;
    this._firstLayer(adrs);
    this._forsPkFromSig(sig, n, adrs);

    // ht_verify (FIPS 205, Algorithm 13)
    let off = n + this._forsSigSize;
    this._firstLayer(adrs);
    for (let layer = 0; layer < this._d; layer++) {
      if (layer > 0) {
        this._nextLayer(adrs, layer);
      }
      this._xmssPkFromSig(this._leaf, sig, off, adrs);
      off += this._xmssSigSize;
    }
    const root = this._node;
    let diff = 0;
    for (let i = 0; i < n; i++) {
      diff |= root[i] ^ pkRoot[i];
    }
    return diff === 0;
  }

  /**
   * Starts walking the hypertree from the bottom: clears `adrs`, and sets
   * the address of the XMSS tree at the layer 0 which the message digest
   * selects.
   */
  protected _firstLayer(adrs: Uint8Array): void {
    adrs.fill(0);
    setTree(adrs, this._treeHi, this._treeLo);
  }

  /**
   * Moves to the next layer of the hypertree (FIPS 205, Algorithm 12, line 6
   * to 9): the leaf index is the h' least significant bits of the tree
   * index, which are then removed from it.
   */
  protected _nextLayer(adrs: Uint8Array, layer: number): void {
    const hp = this._hp;
    this._leaf = this._treeLo & ((1 << hp) - 1);
    this._treeLo = ((this._treeLo >>> hp) | (this._treeHi << (32 - hp))) >>> 0;
    this._treeHi >>>= hp;
    setLayer(adrs, layer);
    setTree(adrs, this._treeHi, this._treeLo);
  }
}
