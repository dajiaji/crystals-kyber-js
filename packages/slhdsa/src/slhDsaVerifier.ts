/**
 * This implementation follows NIST FIPS 205.
 */
import { SlhDsaError } from "./errors.ts";
import type {
  SlhDsaCreateOptions,
  SlhDsaVerifierInterface,
  SlhDsaVerifyOptions,
} from "./interfaces.ts";
import { importNativeKey, type NativeKey, nativeSubtle } from "./native.ts";
import type { SlhDsaParams } from "./params.ts";
import { SlhDsaBase } from "./slhDsaBase.ts";
import { assertBytes, byteLengthOf, copyBytes } from "./utils.ts";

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
  // The key in the Web Cryptography API, if delegated to.
  protected _native: NativeKey | undefined;

  constructor(params: SlhDsaParams) {
    super(params);
    this._pk = new Uint8Array(this._pkSize);
  }

  /** Verifies a signature: resolves to true if the signature is valid. */
  async verify(
    sig: Uint8Array,
    msg: Uint8Array,
    opts?: SlhDsaVerifyOptions,
  ): Promise<boolean> {
    try {
      assertBytes(sig, "sig");
      assertBytes(msg, "msg");
      const ctx = this._checkContext(opts?.context);
      // A signature of an incorrect length is rejected, before hashing the
      // message.
      if (byteLengthOf(sig) !== this._sigSize) {
        return false;
      }
      // Not delegated with a non-empty context: a runtime which ignores
      // the context would accept a signature which is not bound to it, and
      // that it took one context says nothing about another.
      const delegate = ctx.byteLength === 0 ? this._native : undefined;
      // A native false is checked again, so that a native one which is
      // wrong does not reject a valid signature.
      let native: boolean | undefined;
      if (delegate !== undefined) {
        // Copied before await, for the fallback.
        sig = copyBytes(sig);
        msg = copyBytes(msg);
        native = await this._nativeVerify(delegate, sig, msg);
        if (native === true) return true;
      }
      const result = this._verifyInternal(sig, this._formatMessage(msg, ctx));
      if (native === false && result) {
        this._native = undefined;
      }
      return result;
    } catch (e: unknown) {
      throw new SlhDsaError(e);
    } finally {
      // do not leave message-derived data behind
      this._zero();
    }
  }

  /** Without a context. Returns undefined on failure. */
  private async _nativeVerify(
    native: NativeKey,
    sig: Uint8Array,
    msg: Uint8Array,
  ): Promise<boolean | undefined> {
    try {
      return await native.subtle.verify(
        { name: this._name },
        native.key,
        sig as Uint8Array<ArrayBuffer>,
        msg as Uint8Array<ArrayBuffer>,
      ) === true;
    } catch {
      this._native = undefined;
      return undefined;
    }
  }

  /**
   * Creates a verifier which holds a copy of a public key.
   * @internal
   */
  static async _create(
    params: SlhDsaParams,
    pk: Uint8Array,
    opts?: SlhDsaCreateOptions,
  ): Promise<SlhDsaVerifier> {
    try {
      const verifier = new SlhDsaVerifier(params);
      // The option is read first, so that nothing runs between the
      // validation of the key and its copy.
      const subtle = nativeSubtle(opts?.useWebCrypto);
      verifier._importKey(pk);
      verifier._native = await importNativeKey(
        subtle,
        "raw-public",
        verifier._pk,
        params.name,
        "verify",
      );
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
    return this._verifyWith(this._pk, sig, msgParts);
  }
}
