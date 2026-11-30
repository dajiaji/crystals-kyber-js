/**
 * This implementation follows NIST FIPS 205.
 */
import { SlhDsaError } from "./errors.ts";
import type {
  SlhDsaVerifierInterface,
  SlhDsaVerifyOptions,
} from "./interfaces.ts";
import type { SlhDsaParams } from "./params.ts";
import { SlhDsaBase } from "./slhDsaBase.ts";
import { assertBytes, byteLengthOf } from "./utils.ts";

/**
 * Verification of SLH-DSA.
 *
 * An instance holds a public key, which verifies any number of signatures.
 * Use one of the factory functions to create an instance, e.g.
 * `createSlhDsaShake128sVerifier`.
 */
export class SlhDsaVerifier extends SlhDsaBase
  implements SlhDsaVerifierInterface {
  // The public key which the instance holds: a copy of the one given.
  protected _pk: Uint8Array;

  constructor(params: SlhDsaParams) {
    super(params);
    this._pk = new Uint8Array(this._pkSize);
  }

  /** Verifies a signature: resolves to true if the signature is valid. */
  // The operation is synchronous for now. It is async so that it can be
  // delegated to the Web Cryptography API.
  // deno-lint-ignore require-await
  async verify(
    sig: Uint8Array,
    msg: Uint8Array,
    opts?: SlhDsaVerifyOptions,
  ): Promise<boolean> {
    try {
      assertBytes(sig, "sig");
      assertBytes(msg, "msg");
      const ctx = this._checkContext(opts?.context);
      return this._verifyInternal(sig, this._formatMessage(msg, ctx));
    } catch (e: unknown) {
      throw new SlhDsaError(e);
    } finally {
      // do not leave message-derived data behind
      this._zero();
    }
  }

  /**
   * Creates a verifier which holds a copy of a public key.
   * @internal
   */
  // deno-lint-ignore require-await
  static async _create(
    params: SlhDsaParams,
    pk: Uint8Array,
  ): Promise<SlhDsaVerifier> {
    try {
      const verifier = new SlhDsaVerifier(params);
      verifier._importKey(pk);
      return verifier;
    } catch (e: unknown) {
      throw new SlhDsaError(e);
    }
  }

  /**
   * Holds a copy of a public key, after validating its type and length.
   * @internal
   */
  protected _importKey(pk: Uint8Array): void {
    assertBytes(pk, "pk");
    if (byteLengthOf(pk) !== this._pkSize) {
      throw new Error("invalid public key");
    }
    this._pk.set(pk);
  }

  /**
   * slh_verify_internal (FIPS 205, Algorithm 20), for a message given as the
   * parts to be hashed one after another.
   *
   * It verifies with the public key which the instance holds. The caller
   * must have validated the type of the arguments, and must call _zero()
   * afterwards.
   * @internal
   */
  protected _verifyInternal(sig: Uint8Array, msgParts: Uint8Array[]): boolean {
    // A signature of an incorrect length is rejected, before hashing the
    // message.
    if (byteLengthOf(sig) !== this._sigSize) {
      return false;
    }
    const n = this._n;
    const pk = this._pk;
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
}
