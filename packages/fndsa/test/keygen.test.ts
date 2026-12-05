import { assertEquals } from "@std/assert";
import { describe, it } from "@std/testing/bdd";

import {
  MAX_FG_BITS,
  MAX_fg_BITS,
  modqEncode,
  trimI8Encode,
} from "../src/codec.ts";
import { Keccak } from "../src/deps.ts";
import { keygen } from "../src/keygen.ts";
import { NistDrbg } from "./drng.ts";
import { testVectorPath } from "./utils.ts";

function hexToBytes(v: string): Uint8Array {
  if (v.length % 2 !== 0 || /[^\da-f]/i.test(v)) {
    throw new Error("Not hex string.");
  }
  const res = new Uint8Array(v.length / 2);
  for (let i = 0; i < res.length; i++) {
    res[i] = parseInt(v.substring(2 * i, 2 * i + 2), 16);
  }
  return res;
}

/**
 * Parses a KAT response file of the NIST KAT generator: the values of the
 * given `label = hex` lines, in the order of appearance.
 */
function parseKAT(
  data: string,
  labels: string[],
): { [label: string]: Uint8Array[] } {
  const parsed: { [label: string]: Uint8Array[] } = {};
  for (const label of labels) parsed[label] = [];
  for (const line of data.split("\n")) {
    const pos = line.indexOf(" = ");
    if (line.startsWith("#") || pos < 0) continue;
    const label = line.substring(0, pos);
    if (!labels.includes(label)) continue;
    parsed[label].push(hexToBytes(line.substring(pos + 3).trim()));
  }
  return parsed;
}

/**
 * crypto_sign_keypair() of nist.c of the reference implementation: the
 * encoded public key and the encoded private key, from the 48 octets which
 * it gets from randombytes().
 */
function generateKeyPair(
  seed: Uint8Array,
  logn: number,
): [Uint8Array, Uint8Array] {
  const n = 1 << logn;
  const f = new Int8Array(n);
  const g = new Int8Array(n);
  const F = new Int8Array(n);
  const h = new Uint16Array(n);

  const rng = new Keccak(136, 0x1f, 32, true);
  rng.updateUnsafe(seed);
  keygen(rng, f, g, F, null, h, logn);

  // 0x50 + logn, then f, g and F.
  const fgBits = MAX_fg_BITS[logn];
  const FGBits = MAX_FG_BITS[logn];
  const sk = new Uint8Array(1 + ((n * (2 * fgBits + FGBits)) >> 3));
  sk[0] = 0x50 + logn;
  let u = 1;
  for (const [x, bits] of [[f, fgBits], [g, fgBits], [F, FGBits]] as const) {
    const v = trimI8Encode(sk.subarray(u), x, logn, bits);
    assertEquals(v, (n * bits) >> 3);
    u += v;
  }
  assertEquals(u, sk.length);

  // 0x00 + logn, then h.
  const pk = new Uint8Array(1 + ((n * 14) >> 3));
  pk[0] = logn;
  assertEquals(modqEncode(pk.subarray(1), h, logn), pk.length - 1);
  return [pk, sk];
}

/**
 * The key pairs of the official Known Answer Test values of Falcon
 * (round 3): 100 vectors per parameter set.
 */
describe("keygen", () => {
  for (
    const [name, logn] of [["falcon512", 9], ["falcon1024", 10]] as const
  ) {
    it(`should match the KAT key pairs of ${name}`, async () => {
      const { seed, pk, sk } = parseKAT(
        await Deno.readTextFile(`${testVectorPath()}/${name}-KAT.rsp`),
        ["seed", "pk", "sk"],
      );
      assertEquals(seed.length, 100);
      assertEquals(pk.length, 100);
      assertEquals(sk.length, 100);

      for (let i = 0; i < seed.length; i++) {
        // The first randombytes() call of the generator, for a vector, is
        // the one of crypto_sign_keypair().
        const drbg = new NistDrbg(seed[i]);
        const seed48 = new Uint8Array(48);
        drbg.fill(seed48);

        const [pkActual, skActual] = generateKeyPair(seed48, logn);
        assertEquals(pkActual, pk[i]);
        assertEquals(skActual, sk[i]);
      }
    });
  }

  it("should generate G such that f*G - g*F = q", () => {
    const q = 12289;
    for (const logn of [9, 10]) {
      const n = 1 << logn;
      const f = new Int8Array(n);
      const g = new Int8Array(n);
      const F = new Int8Array(n);
      const G = new Int8Array(n);
      const rng = new Keccak(136, 0x1f, 32, true);
      rng.updateUnsafe(new Uint8Array([logn]));
      keygen(rng, f, g, F, G, null, logn);

      // f*G - g*F modulo X^n + 1, over the integers.
      const r = new Int32Array(n);
      for (let i = 0; i < n; i++) {
        for (let j = 0; j < n; j++) {
          const v = f[i] * G[j] - g[i] * F[j];
          if (i + j < n) {
            r[i + j] += v;
          } else {
            r[i + j - n] -= v;
          }
        }
      }
      const expected = new Int32Array(n);
      expected[0] = q;
      assertEquals(r, expected);
    }
  });
});
