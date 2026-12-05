/**
 * This implementation follows NIST FIPS 204 and the structure of the reference
 * implementation at https://github.com/pq-crystals/dilithium (public domain /
 * Apache-2.0).
 */
import { D, N, Q } from "./consts.ts";
import { MlDsaError } from "./errors.ts";
import type {
  MlDsaCreateOptions,
  MlDsaSignerInterface,
  MlDsaSignOptions,
} from "./interfaces.ts";
import {
  MlDsaBase,
  MU_SIZE,
  SEED_SIZE,
  SHAKE256_RATE,
  T0_POLY_SIZE,
  T1_BITS,
  T1_POLY_SIZE,
  TR_SIZE,
} from "./mlDsaBase.ts";
import { importNativeKey, nativeParams, nativeSubtle } from "./native.ts";
import type { MlDsaParams } from "./params.ts";
import {
  bitPack,
  bitUnpack,
  exceeds,
  highBits,
  invNtt,
  lowBits,
  makeHint,
  matrixRowMul,
  newPolyVec,
  ntt,
  pointwiseMul,
  type Poly,
  reduce,
  simpleBitPack,
  zeroPolyVec,
} from "./poly.ts";
import { assertBytes, byteLengthOf, copyBytes } from "./utils.ts";

const RHO_PRIME_SIZE = 64; // rho' and rho''

function getCrypto(): Crypto {
  if (globalThis.crypto === undefined) {
    throw new Error("Web Crypto API is not available");
  }
  return globalThis.crypto;
}

/**
 * Key generation and signing of ML-DSA.
 *
 * An instance holds a private key, which signs any number of messages until
 * destroy() erases it. Use one of the factory functions to create an
 * instance: `createMlDsa44Signer`, `createMlDsa65Signer` or
 * `createMlDsa87Signer`.
 */
export class MlDsaSigner extends MlDsaBase implements MlDsaSignerInterface {
  protected _api: Crypto;
  // The private key which the instance holds, decoded (FIPS 204, Algorithm
  // 25). s1, s2 and t0 are in the NTT domain, as signing uses them.
  //
  // They are private fields of JavaScript, not properties: what serializes
  // or inspects an instance, such as JSON.stringify(), structuredClone() or
  // console.log(), must not copy the private key to where destroy() cannot
  // erase it.
  #hasKey = false;
  #a: Poly[][] = [];
  #key: Uint8Array = new Uint8Array(SEED_SIZE); // K
  #tr: Uint8Array = new Uint8Array(TR_SIZE);
  #s1: Poly[] = [];
  #s2: Poly[] = [];
  #t0: Poly[] = [];
  // The key in the Web Cryptography API, if delegated to.
  #native: { subtle: SubtleCrypto; key: CryptoKey } | undefined;
  // Set once a non-empty context has failed natively (e.g. Deno 2.9).
  #nativeNoContext = false;

  constructor(params: MlDsaParams, api: Crypto) {
    super(params);
    this._api = api;
  }

  /** Signs a message: returns signature. */
  async sign(msg: Uint8Array, opts?: MlDsaSignOptions): Promise<Uint8Array> {
    let generated: Uint8Array | undefined;
    const mu = new Uint8Array(MU_SIZE);
    try {
      if (!this.#hasKey) {
        throw new Error("the signer has been destroyed");
      }
      assertBytes(msg, "msg");
      const ctx = this._checkContext(opts?.context);
      let rnd = opts?.seed;
      // The Web Cryptography API cannot be given rnd.
      const native = rnd === undefined ? this.#nativeFor(ctx) : undefined;
      if (native !== undefined) {
        // Copied before await, for the fallback.
        msg = copyBytes(msg);
        const sig = await this.#nativeSign(native, msg, ctx);
        if (sig !== undefined) return sig;
        if (!this.#hasKey) {
          throw new Error("the signer has been destroyed");
        }
      }
      if (rnd === undefined) {
        rnd = generated = new Uint8Array(SEED_SIZE);
        this._api.getRandomValues(rnd);
      } else {
        assertBytes(rnd, "seed");
        if (byteLengthOf(rnd) !== SEED_SIZE) {
          throw new Error("seed must be 32 bytes in length");
        }
      }
      this._computeMu(mu, this.#tr, msg, ctx);
      return this._signMu(mu, rnd);
    } catch (e: unknown) {
      throw new MlDsaError(e);
    } finally {
      // only wipe a value we generated; a supplied seed belongs to the caller
      generated?.fill(0);
      mu.fill(0);
      this._zeroHashes();
    }
  }

  #nativeFor(
    ctx: Uint8Array,
  ): { subtle: SubtleCrypto; key: CryptoKey } | undefined {
    if (ctx.byteLength > 0 && this.#nativeNoContext) return undefined;
    return this.#native;
  }

  /** Returns undefined on failure. */
  async #nativeSign(
    native: { subtle: SubtleCrypto; key: CryptoKey },
    msg: Uint8Array,
    ctx: Uint8Array,
  ): Promise<Uint8Array | undefined> {
    try {
      return new Uint8Array(
        await native.subtle.sign(
          nativeParams(this._name, ctx),
          native.key,
          msg as Uint8Array<ArrayBuffer>,
        ),
      );
    } catch {
      if (ctx.byteLength > 0) {
        this.#nativeNoContext = true;
      } else {
        this.#native = undefined;
      }
      return undefined;
    }
  }

  /** Erases the private key which the instance holds. */
  destroy(): void {
    this.#hasKey = false;
    this.#native = undefined;
    this.#key.fill(0);
    this.#tr.fill(0);
    zeroPolyVec(this.#s1);
    zeroPolyVec(this.#s2);
    zeroPolyVec(this.#t0);
    for (const row of this.#a) zeroPolyVec(row);
  }

  /**
   * Creates a signer which holds a private key: a 32-octet seed, or a
   * private key in the expanded form of FIPS 204.
   * @internal
   */
  static async _create(
    params: MlDsaParams,
    sk: Uint8Array,
    opts?: MlDsaCreateOptions,
  ): Promise<MlDsaSigner> {
    let signer: MlDsaSigner | undefined;
    let key: Uint8Array | undefined;
    let expanded: Uint8Array | undefined;
    try {
      signer = new MlDsaSigner(params, getCrypto());
      assertBytes(sk, "sk");
      // The length is validated before copying, so that nothing is
      // allocated for an input of another size, and the key is read only
      // once, here: see copyBytes().
      const size = byteLengthOf(sk);
      if (size !== SEED_SIZE && size !== signer._skSize) {
        throw new Error("invalid private key");
      }
      const subtle = nativeSubtle(opts?.useWebCrypto);
      key = copyBytes(sk);
      if (key.byteLength === SEED_SIZE) {
        expanded = signer._keyGenInternal(key)[1];
        signer.#importKey(expanded);
        const native = await importNativeKey(
          subtle,
          "raw-seed",
          key,
          params.name,
          "sign",
        );
        if (subtle !== undefined && native !== undefined) {
          signer.#native = { subtle, key: native };
        }
      } else if (key.byteLength === signer._skSize) {
        signer.#importKey(key);
      } else {
        throw new Error("invalid private key");
      }
      return signer;
    } catch (e: unknown) {
      signer?.destroy();
      throw new MlDsaError(e);
    } finally {
      key?.fill(0);
      expanded?.fill(0);
      signer?._zeroHashes();
    }
  }

  /**
   * Generates a keypair [publicKey, privateKey], whose private key is a
   * 32-octet seed.
   * @internal
   */
  // deno-lint-ignore require-await
  static async _generateKeyPair(
    params: MlDsaParams,
  ): Promise<[Uint8Array, Uint8Array]> {
    const xi = new Uint8Array(SEED_SIZE);
    try {
      const api = getCrypto();
      api.getRandomValues(xi);
      const [pk, expanded] = new MlDsaSigner(params, api)._keyGenInternal(xi);
      expanded.fill(0);
      return [pk, xi];
    } catch (e: unknown) {
      xi.fill(0);
      throw new MlDsaError(e);
    }
  }

  /**
   * Derives a keypair [publicKey, privateKey] from a 32-octet seed, which is
   * the private key itself.
   * @internal
   */
  // deno-lint-ignore require-await
  static async _deriveKeyPair(
    params: MlDsaParams,
    seed: Uint8Array,
  ): Promise<[Uint8Array, Uint8Array]> {
    let xi: Uint8Array | undefined;
    try {
      // The public key is derived from the copy which is returned as the
      // private key, so that they belong together whatever happens to the
      // seed meanwhile.
      xi = MlDsaSigner._copySeed(seed);
      const [pk, expanded] = new MlDsaSigner(params, getCrypto())
        ._keyGenInternal(xi);
      expanded.fill(0);
      return [pk, xi];
    } catch (e: unknown) {
      xi?.fill(0);
      throw new MlDsaError(e);
    }
  }

  /**
   * Expands a 32-octet seed to the private key in the expanded form of
   * FIPS 204.
   * @internal
   */
  // deno-lint-ignore require-await
  static async _expandPrivateKey(
    params: MlDsaParams,
    seed: Uint8Array,
  ): Promise<Uint8Array> {
    let xi: Uint8Array | undefined;
    try {
      xi = MlDsaSigner._copySeed(seed);
      return new MlDsaSigner(params, getCrypto())._keyGenInternal(xi)[1];
    } catch (e: unknown) {
      throw new MlDsaError(e);
    } finally {
      xi?.fill(0);
    }
  }

  // A copy of a seed given by the caller, after validating its type and
  // length.
  private static _copySeed(seed: Uint8Array): Uint8Array {
    assertBytes(seed, "seed");
    // before copying, so that nothing is allocated for an input of another
    // size
    if (byteLengthOf(seed) !== SEED_SIZE) {
      throw new Error("seed must be 32 bytes in length");
    }
    const xi = copyBytes(seed);
    if (xi.byteLength !== SEED_SIZE) {
      xi.fill(0);
      throw new Error("seed must be 32 bytes in length");
    }
    return xi;
  }

  /**
   * skDecode (FIPS 204, Algorithm 25): holds a private key in the expanded
   * form, with what signing derives from it each time.
   *
   * The caller must have validated the length of the private key, and must
   * call _zeroHashes() afterwards.
   */
  #importKey(sk: Uint8Array): void {
    const k = this._k;
    const l = this._l;
    const s1 = newPolyVec(l);
    const s2 = newPolyVec(k);
    const t0 = newPolyVec(k);
    let off = 2 * SEED_SIZE + TR_SIZE;
    let bad = 0;
    for (let i = 0; i < l; i++) {
      bad |= bitUnpack(s1[i], sk, off, this._etaBits, this._eta);
      off += this._etaPolySize;
    }
    for (let i = 0; i < k; i++) {
      bad |= bitUnpack(s2[i], sk, off, this._etaBits, this._eta);
      off += this._etaPolySize;
    }
    if (bad !== 0) {
      zeroPolyVec(s1);
      zeroPolyVec(s2);
      throw new Error("invalid private key");
    }
    for (let i = 0; i < k; i++) {
      bitUnpack(t0[i], sk, off, D, 1 << (D - 1));
      off += T0_POLY_SIZE;
    }
    for (let i = 0; i < l; i++) ntt(s1[i]);
    for (let i = 0; i < k; i++) {
      ntt(s2[i]);
      ntt(t0[i]);
    }
    this.#a = this._expandA(sk.subarray(0, SEED_SIZE));
    this.#key.set(sk.subarray(SEED_SIZE, 2 * SEED_SIZE));
    this.#tr.set(sk.subarray(2 * SEED_SIZE, 2 * SEED_SIZE + TR_SIZE));
    this.#s1 = s1;
    this.#s2 = s2;
    this.#t0 = t0;
    this.#hasKey = true;
  }

  /**
   * ML-DSA.KeyGen_internal (FIPS 204, Algorithm 6).
   *
   * @param xi A 32-octet seed.
   * @returns A keypair [publicKey, privateKey].
   */
  private _keyGenInternal(xi: Uint8Array): [Uint8Array, Uint8Array] {
    const k = this._k;
    const l = this._l;
    const seeds = new Uint8Array(2 * SEED_SIZE + RHO_PRIME_SIZE);
    const s1 = newPolyVec(l);
    const s1Hat = newPolyVec(l);
    const s2 = newPolyVec(k);
    const t0 = newPolyVec(k);
    const t = new Int32Array(N);
    try {
      this._h(seeds, xi, Uint8Array.of(k, l));
      const rho = seeds.subarray(0, SEED_SIZE);
      const rhoPrime = seeds.subarray(SEED_SIZE, SEED_SIZE + RHO_PRIME_SIZE);
      const key = seeds.subarray(SEED_SIZE + RHO_PRIME_SIZE);

      const a = this._expandA(rho);
      for (let i = 0; i < l; i++) {
        this._rejBoundedPoly(s1[i], rhoPrime, i);
        s1Hat[i].set(s1[i]);
        ntt(s1Hat[i]);
      }
      for (let i = 0; i < k; i++) {
        this._rejBoundedPoly(s2[i], rhoPrime, l + i);
      }

      const pk = new Uint8Array(this._pkSize);
      const sk = new Uint8Array(this._skSize);
      pk.set(rho, 0);
      const t1 = new Int32Array(N);
      for (let i = 0; i < k; i++) {
        // t = NTT^-1(A * NTT(s1)) + s2
        matrixRowMul(t, a[i], s1Hat);
        reduce(t);
        invNtt(t);
        for (let j = 0; j < N; j++) {
          let v = t[j] + s2[i][j];
          v += (v >> 31) & Q;
          // Power2Round
          const hi = (v + (1 << (D - 1)) - 1) >> D;
          t1[j] = hi;
          t0[i][j] = v - (hi << D);
        }
        simpleBitPack(pk, SEED_SIZE + i * T1_POLY_SIZE, t1, T1_BITS);
      }

      let off = 0;
      sk.set(rho, off);
      off += SEED_SIZE;
      sk.set(key, off);
      off += SEED_SIZE;
      this._h(sk.subarray(off, off + TR_SIZE), pk);
      off += TR_SIZE;
      for (let i = 0; i < l; i++) {
        bitPack(sk, off, s1[i], this._etaBits, this._eta);
        off += this._etaPolySize;
      }
      for (let i = 0; i < k; i++) {
        bitPack(sk, off, s2[i], this._etaBits, this._eta);
        off += this._etaPolySize;
      }
      for (let i = 0; i < k; i++) {
        bitPack(sk, off, t0[i], D, 1 << (D - 1));
        off += T0_POLY_SIZE;
      }
      return [pk, sk];
    } finally {
      seeds.fill(0);
      t.fill(0);
      zeroPolyVec(s1);
      zeroPolyVec(s1Hat);
      zeroPolyVec(s2);
      zeroPolyVec(t0);
      this._zeroHashes();
    }
  }

  /**
   * The main part of ML-DSA.Sign_internal (FIPS 204, Algorithm 7), starting
   * from the message representative mu.
   *
   * It signs with the private key which the instance holds. The caller must
   * have validated the length of the arguments.
   * @internal
   */
  protected _signMu(
    mu: Uint8Array,
    rnd: Uint8Array,
  ): Uint8Array {
    const k = this._k;
    const l = this._l;
    const gamma1 = this._gamma1;
    const gamma2 = this._gamma2;
    const beta = this._beta;

    const a = this.#a;
    const key = this.#key;
    const s1 = this.#s1;
    const s2 = this.#s2;
    const t0 = this.#t0;
    const y = newPolyVec(l);
    const yHat = newPolyVec(l);
    const z = newPolyVec(l);
    const w0 = newPolyVec(k);
    const w1 = newPolyVec(k);
    const hints = newPolyVec(k);
    const c = new Int32Array(N);
    const tmp = new Int32Array(N);
    const rhoPP = new Uint8Array(RHO_PRIME_SIZE);
    const maskBuf = new Uint8Array(this._zPolySize);
    const w1Packed = new Uint8Array(k * this._w1PolySize);
    const cTilde = new Uint8Array(this._cTildeSize);
    try {
      // rho'' = H(K || rnd || mu, 64)
      this._h(rhoPP, key, rnd, mu);

      for (let kappa = 0;; kappa += l) {
        // y = ExpandMask(rho'', kappa)
        for (let i = 0; i < l; i++) {
          this._nonceBuf[0] = (kappa + i) & 0xFF;
          this._nonceBuf[1] = ((kappa + i) >> 8) & 0xFF;
          this._h(maskBuf, rhoPP, this._nonceBuf);
          bitUnpack(y[i], maskBuf, 0, this._zBits, gamma1);
          yHat[i].set(y[i]);
          ntt(yHat[i]);
        }

        // w = NTT^-1(A * NTT(y)), (w1, w0) = Decompose(w)
        for (let i = 0; i < k; i++) {
          matrixRowMul(tmp, a[i], yHat);
          reduce(tmp);
          invNtt(tmp);
          for (let j = 0; j < N; j++) {
            const w = tmp[j] + ((tmp[j] >> 31) & Q);
            const hi = highBits(w, gamma2);
            w1[i][j] = hi;
            w0[i][j] = lowBits(w, hi, gamma2);
          }
          simpleBitPack(w1Packed, i * this._w1PolySize, w1[i], this._w1Bits);
        }

        // c~ = H(mu || w1Encode(w1), lambda / 4)
        this._h(cTilde, mu, w1Packed);
        this._sampleInBall(c, cTilde);
        ntt(c);

        // z = y + c * s1
        let rejected = false;
        for (let i = 0; i < l && !rejected; i++) {
          pointwiseMul(tmp, c, s1[i]);
          invNtt(tmp);
          for (let j = 0; j < N; j++) z[i][j] = tmp[j] + y[i][j];
          reduce(z[i]);
          rejected = exceeds(z[i], gamma1 - beta);
        }
        if (rejected) continue;

        // r0 = LowBits(w - c * s2)
        for (let i = 0; i < k && !rejected; i++) {
          pointwiseMul(tmp, c, s2[i]);
          invNtt(tmp);
          for (let j = 0; j < N; j++) w0[i][j] -= tmp[j];
          reduce(w0[i]);
          rejected = exceeds(w0[i], gamma2 - beta);
        }
        if (rejected) continue;

        // h = MakeHint(-c * t0, w - c * s2 + c * t0)
        let hintCount = 0;
        for (let i = 0; i < k && !rejected; i++) {
          pointwiseMul(tmp, c, t0[i]);
          invNtt(tmp);
          reduce(tmp);
          rejected = exceeds(tmp, gamma2);
          if (rejected) break;
          for (let j = 0; j < N; j++) {
            const hint = makeHint(w0[i][j] + tmp[j], w1[i][j], gamma2);
            hints[i][j] = hint;
            hintCount += hint;
          }
        }
        if (rejected || hintCount > this._omega) continue;

        // sigEncode
        const sig = new Uint8Array(this._sigSize);
        sig.set(cTilde, 0);
        let off = this._cTildeSize;
        for (let i = 0; i < l; i++) {
          bitPack(sig, off, z[i], this._zBits, gamma1);
          off += this._zPolySize;
        }
        let index = 0;
        for (let i = 0; i < k; i++) {
          for (let j = 0; j < N; j++) {
            if (hints[i][j] !== 0) sig[off + index++] = j;
          }
          sig[off + this._omega + i] = index;
        }
        return sig;
      }
    } finally {
      zeroPolyVec(y);
      zeroPolyVec(yHat);
      zeroPolyVec(z);
      zeroPolyVec(w0);
      zeroPolyVec(w1);
      c.fill(0);
      tmp.fill(0);
      rhoPP.fill(0);
      maskBuf.fill(0);
      w1Packed.fill(0);
      this._zeroHashes();
    }
  }

  // RejBoundedPoly (FIPS 204, Algorithm 31)
  private _rejBoundedPoly(
    out: Poly,
    rhoPrime: Uint8Array,
    nonce: number,
  ): void {
    const buf = this._block256;
    const eta = this._eta;
    this._nonceBuf[0] = nonce & 0xFF;
    this._nonceBuf[1] = nonce >> 8;
    this._shake256.reset();
    this._shake256.updateUnsafe(rhoPrime).updateUnsafe(this._nonceBuf);
    let ctr = 0;
    while (ctr < N) {
      this._shake256.writeIntoUnsafe(buf);
      for (let pos = 0; pos < SHAKE256_RATE && ctr < N; pos++) {
        let t0 = buf[pos] & 0x0F;
        let t1 = buf[pos] >> 4;
        if (eta === 2) {
          if (t0 < 15) {
            t0 -= ((205 * t0) >>> 10) * 5; // t0 mod 5
            out[ctr++] = 2 - t0;
          }
          if (t1 < 15 && ctr < N) {
            t1 -= ((205 * t1) >>> 10) * 5;
            out[ctr++] = 2 - t1;
          }
        } else {
          if (t0 < 9) {
            out[ctr++] = 4 - t0;
          }
          if (t1 < 9 && ctr < N) {
            out[ctr++] = 4 - t1;
          }
        }
      }
    }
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
class MlDsaSignerHandle implements MlDsaSignerInterface {
  #signer: MlDsaSigner;

  constructor(signer: MlDsaSigner) {
    this.#signer = signer;
  }

  /** The name of the algorithm: the one of the parameter set. */
  get alg(): string {
    return this.#signer.alg;
  }

  /** Signs a message: returns signature. */
  sign(msg: Uint8Array, opts?: MlDsaSignOptions): Promise<Uint8Array> {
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
  params: MlDsaParams,
  sk: Uint8Array,
  opts?: MlDsaCreateOptions,
): Promise<MlDsaSignerInterface> {
  return new MlDsaSignerHandle(await MlDsaSigner._create(params, sk, opts));
}
