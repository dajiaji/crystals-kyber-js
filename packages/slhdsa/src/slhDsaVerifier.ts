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
import { assertBytes } from "./utils.ts";

/**
 * Verification of SLH-DSA.
 *
 * Use one of the factory functions to create an initialized instance, e.g.
 * `createSlhDsaShake128sVerifier`.
 */
export class SlhDsaVerifier extends SlhDsaBase
  implements SlhDsaVerifierInterface {
  /** Verifies a signature: returns true if the signature is valid. */
  verify(
    pk: Uint8Array,
    sig: Uint8Array,
    msg: Uint8Array,
    opts?: SlhDsaVerifyOptions,
  ): boolean {
    try {
      assertBytes(pk, "pk");
      assertBytes(sig, "sig");
      assertBytes(msg, "msg");
      const ctx = this._checkContext(opts?.context);
      return this._verifyInternal(pk, sig, this._formatMessage(msg, ctx));
    } catch (e: unknown) {
      throw new SlhDsaError(e);
    } finally {
      // do not leave message-derived data behind
      this._zero();
    }
  }

  /** @internal */
  // deno-lint-ignore require-await
  static async _create(params: SlhDsaParams): Promise<SlhDsaVerifier> {
    return new SlhDsaVerifier(params);
  }

  /**
   * slh_verify_internal (FIPS 205, Algorithm 20), for a message given as the
   * parts to be hashed one after another.
   *
   * The caller must have validated the type of the arguments, and must call
   * _zero() afterwards.
   * @internal
   */
  protected _verifyInternal(
    pk: Uint8Array,
    sig: Uint8Array,
    msgParts: Uint8Array[],
  ): boolean {
    // A public key or a signature of an incorrect length is rejected, before
    // hashing the message.
    if (pk.byteLength !== this._pkSize || sig.byteLength !== this._sigSize) {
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
}
