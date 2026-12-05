import { compDecode, modqDecode } from "./codec.ts";
import { hashToPoint, newShake256 } from "./common.ts";
import { NONCE_LEN } from "./consts.ts";
import { FnDsaError } from "./errors.ts";
import type {
  FnDsaCreateOptions,
  FnDsaVerifierInterface,
} from "./interfaces.ts";
import { assertWebCryptoOption } from "./native.ts";
import type { FnDsaParams } from "./params.ts";
import { assertBytes, byteLengthOf, copyBytes } from "./utils.ts";
import { toNttMonty, verifyRaw } from "./vrfy.ts";

/** The header of a public key: 0x00 + logn. */
const PK_HEADER = 0x00;
/** The header of a signature with the compressed encoding: 0x30 + logn. */
const SIG_HEADER = 0x30;

/**
 * Verification of FN-DSA.
 *
 * An instance holds a public key, which verifies any number of signatures.
 * Use one of the factory functions to create an instance:
 * `createFnDsa512Verifier` or `createFnDsa1024Verifier`.
 */
export class FnDsaVerifier implements FnDsaVerifierInterface {
  protected _logn: number;
  protected _sigSize: number;
  // The maximum size of a signature in the compressed format, which is
  // longer than the fixed size: FALCON_SIG_COMPRESSED_MAXSIZE of the
  // reference implementation (752 and 1462 octets).
  protected _sigMaxSize: number;
  // The public key h which the instance holds, in the NTT and Montgomery
  // representation.
  protected _h: Uint16Array;

  constructor(params: FnDsaParams) {
    this._logn = params.logn;
    this._sigSize = params.sigSize;
    this._sigMaxSize =
      ((((11 << params.logn) + (101 >> (10 - params.logn))) + 7) >> 3) + 41;
    this._h = new Uint16Array(1 << params.logn);
  }

  /** Verifies a signature: resolves to true if the signature is valid. */
  // deno-lint-ignore require-await
  async verify(sig: Uint8Array, msg: Uint8Array): Promise<boolean> {
    try {
      assertBytes(sig, "sig");
      assertBytes(msg, "msg");
      const size = byteLengthOf(sig);
      // A signature is the header, the nonce and the encoded s2, which is
      // of a variable length, and may be padded with zeros to the fixed
      // size. What is longer than any signature is rejected before it is
      // copied.
      if (size <= 1 + NONCE_LEN || size > this._sigMaxSize) {
        return false;
      }
      // The signature is decoded from a copy, which has the length
      // validated above and does not change meanwhile: see copyBytes().
      const copy = copyBytes(sig);
      if (copy[0] !== SIG_HEADER + this._logn) {
        return false;
      }
      const n = 1 << this._logn;
      const s2 = new Int16Array(n);
      const used = compDecode(
        s2,
        this._logn,
        copy.subarray(1 + NONCE_LEN),
      );
      if (used === 0) {
        return false;
      }
      const end = 1 + NONCE_LEN + used;
      if (end !== size) {
        // Only a signature of the fixed size is padded, with zeros.
        if (size !== this._sigSize) {
          return false;
        }
        let rest = 0;
        for (let i = end; i < size; i++) {
          rest |= copy[i];
        }
        if (rest !== 0) {
          return false;
        }
      }
      // c = HashToPoint(nonce || msg)
      const hm = new Uint16Array(n);
      const sc = newShake256();
      sc.updateUnsafe(copy.subarray(1, 1 + NONCE_LEN)).updateUnsafe(msg);
      hashToPoint(sc, hm, this._logn);
      sc.reset();
      return verifyRaw(hm, s2, this._h, this._logn);
    } catch (e: unknown) {
      throw new FnDsaError(e);
    }
  }

  /**
   * Creates a verifier which holds a public key.
   * @internal
   */
  // deno-lint-ignore require-await
  static async _create(
    params: FnDsaParams,
    pk: Uint8Array,
    opts?: FnDsaCreateOptions,
  ): Promise<FnDsaVerifier> {
    try {
      assertWebCryptoOption(opts?.useWebCrypto);
      assertBytes(pk, "pk");
      if (byteLengthOf(pk) !== params.pkSize) {
        throw new Error("invalid public key");
      }
      // The key is decoded from a copy, which has the length validated
      // above and does not change meanwhile: see copyBytes().
      const key = copyBytes(pk);
      const verifier = new FnDsaVerifier(params);
      if (
        key[0] !== PK_HEADER + params.logn ||
        modqDecode(verifier._h, params.logn, key.subarray(1)) !==
          params.pkSize - 1
      ) {
        throw new Error("invalid public key");
      }
      toNttMonty(verifier._h, params.logn);
      return verifier;
    } catch (e: unknown) {
      throw new FnDsaError(e);
    }
  }
}
