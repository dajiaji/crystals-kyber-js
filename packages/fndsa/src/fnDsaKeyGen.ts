/*
 * Key pair generation, for the factory functions.
 *
 * It is a module of its own, and not a part of the signer, so that an
 * application which only signs does not bundle key generation, and one which
 * only generates key pairs does not bundle signing.
 */

import { MAX_FG_BITS, MAX_fg_BITS, modqEncode, trimI8Encode } from "./codec.ts";
import { newShake256 } from "./common.ts";
import { PK_HEADER, SEED_SIZE, SK_HEADER } from "./consts.ts";
import { FnDsaError } from "./errors.ts";
import { keygen } from "./keygen.ts";
import type { FnDsaParams } from "./params.ts";
import { assertBytes, byteLengthOf, copyBytes, getCrypto } from "./utils.ts";

/** Generates a keypair [publicKey, privateKey]. */
// deno-lint-ignore require-await
export async function generateKeyPair(
  params: FnDsaParams,
): Promise<[Uint8Array, Uint8Array]> {
  const seed = new Uint8Array(SEED_SIZE);
  try {
    getCrypto().getRandomValues(seed);
    return keyGen(params, seed);
  } catch (e: unknown) {
    throw new FnDsaError(e);
  } finally {
    seed.fill(0);
  }
}

/** Derives a keypair [publicKey, privateKey] from a 48-octet seed. */
// deno-lint-ignore require-await
export async function deriveKeyPair(
  params: FnDsaParams,
  seed: Uint8Array,
): Promise<[Uint8Array, Uint8Array]> {
  let copy: Uint8Array | undefined;
  try {
    assertBytes(seed, "seed");
    if (byteLengthOf(seed) !== SEED_SIZE) {
      throw new Error("seed must be 48 bytes in length");
    }
    // See copyBytes().
    copy = copyBytes(seed);
    return keyGen(params, copy);
  } catch (e: unknown) {
    throw new FnDsaError(e);
  } finally {
    copy?.fill(0);
  }
}

/** Key generation from a seed, which SHAKE256 expands. */
function keyGen(
  params: FnDsaParams,
  seed: Uint8Array,
): [Uint8Array, Uint8Array] {
  const logn = params.logn;
  const n = 1 << logn;
  const f = new Int8Array(n);
  const g = new Int8Array(n);
  const F = new Int8Array(n);
  const h = new Uint16Array(n);
  const rng = newShake256();
  const sk = new Uint8Array(params.skSize);
  let ok = false;
  try {
    rng.updateUnsafe(seed);
    keygen(rng, f, g, F, null, h, logn);

    sk[0] = SK_HEADER + logn;
    let u = 1;
    for (const [x, bits] of [[f, MAX_fg_BITS], [g, MAX_fg_BITS]] as const) {
      const v = trimI8Encode(sk.subarray(u), x, logn, bits[logn]);
      if (v === 0) {
        throw new Error("key generation failed");
      }
      u += v;
    }
    const v = trimI8Encode(sk.subarray(u), F, logn, MAX_FG_BITS[logn]);
    if (v === 0 || u + v !== params.skSize) {
      throw new Error("key generation failed");
    }

    const pk = new Uint8Array(params.pkSize);
    pk[0] = PK_HEADER + logn;
    if (modqEncode(pk.subarray(1), h, logn) !== params.pkSize - 1) {
      throw new Error("key generation failed");
    }
    ok = true;
    return [pk, sk];
  } finally {
    if (!ok) sk.fill(0);
    f.fill(0);
    g.fill(0);
    F.fill(0);
    rng.reset();
  }
}
