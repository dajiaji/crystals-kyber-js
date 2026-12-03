import { assertEquals, assertNotEquals } from "@std/assert";
import { describe, it } from "@std/testing/bdd";

import { HqcBase, newDecapKey, newEncapKey } from "../src/hqcBase.ts";
import { pkeDecrypt, zeroDecoder } from "../src/hqcDecapsulator.ts";
import {
  codeEncode,
  decodeEncapKey,
  pkeEncrypt,
} from "../src/hqcEncapsulator.ts";
import { deriveKey, pkeKeygen } from "../src/hqcKeyGen.ts";
import { sha3_256, shake256 } from "../src/sha3/sha3.ts";
import { wordsToBytes } from "../src/utils.ts";
import { NistDrbg, withRandom } from "./drng.ts";
import { HQC_PARAMS } from "./params.ts";
import {
  concat,
  hexToBytes,
  parseIntermediates,
  testVectorPath,
} from "./utils.ts";

// The official examples with intermediate values of the HQC team: one key
// generation, encapsulation and decapsulation for each parameter set, with
// the values of every step. See ./vectors/README.md.
HQC_PARAMS.forEach((params) =>
  describe(`${params.name}: intermediate values`, () => {
    const nBytes = params.pkSize - 32;
    const n1n2Bytes = params.ctSize - nBytes - 16;

    const load = async () => {
      const sections = parseIntermediates(
        await Deno.readTextFile(
          `${testVectorPath()}/intermediate/${params.dir}/intermediates_values`,
        ),
      );
      const hex = (section: string, label: string, index = 0) =>
        hexToBytes(sections[section][label][index]);
      return { sections, hex };
    };
    const core = params.core;
    // A workspace of its own, apart from the one which the operations share.
    const base = () => new HqcBase(core);
    // The first `len` octets of a vector.
    const bytes = (v: Uint32Array, len: number) => {
      const out = new Uint8Array(len);
      wordsToBytes(out, 0, v, len);
      return out;
    };

    it("should have the values of every step", async () => {
      const { sections } = await load();
      assertEquals(Object.keys(sections), ["KEYGEN", "ENCAPS", "DECAPS"]);
      // the vectors are printed in full
      assertEquals(sections["KEYGEN"]["y"][0].length, 2 * nBytes);
      assertEquals(sections["ENCAPS"]["v"][0].length, 2 * n1n2Bytes);
    });

    it("should match the whole example with the random bit generator of the KAT generator", async () => {
      const { hex } = await load();
      // The example is generated with the entropy input 00 01 ... 2f.
      const drbg = new NistDrbg(new Uint8Array(48).map((_, i) => i));
      await withRandom((buffer) => drbg.fill(buffer), async () => {
        const [pk, sk] = await params.generateKeyPair();
        assertEquals(sk, hex("KEYGEN", "seed_kem"));
        assertEquals(pk, hex("KEYGEN", "ek_pke"));
        assertEquals(pk, hex("ENCAPS", "ek_kem"));

        const [ct, ss] = await (await params.createEncapsulator(pk)).encap();
        assertEquals(ct, hex("ENCAPS", "c_kem"));
        assertEquals(ss, hex("ENCAPS", "K"));

        const recipient = await params.createDecapsulator(sk);
        assertEquals(await recipient.decap(ct), hex("DECAPS", "K_prime"));
      });
    });

    it("HQC-KEM.Keygen", async () => {
      const { hex } = await load();
      const seedKem = hex("KEYGEN", "seed_kem");
      // seed_pke = XOF(seed_kem || k / 8)
      assertEquals(
        shake256.create({ dkLen: 32 }).update(seedKem).update(
          new Uint8Array([params.k1]),
        ).digest(),
        hex("KEYGEN", "seed_pke"),
      );
      assertEquals(await params.deriveKeyPair(seedKem), [
        hex("KEYGEN", "ek_pke"),
        seedKem,
      ]);

      // The key which a decapsulator holds: decoded, with sigma and H(ek).
      const b = base();
      const key = newDecapKey(core);
      assertEquals(deriveKey(core, b, key, seedKem), hex("KEYGEN", "ek_pke"));
      assertEquals(bytes(key.y, nBytes), hex("KEYGEN", "y"));
      assertEquals(bytes(key.h, nBytes), hex("KEYGEN", "h"));
      assertEquals(bytes(key.s, nBytes), hex("KEYGEN", "s"));
      assertEquals(key.sigma, hex("DECAPS", "sigma"));
      assertEquals(key.hEk, hex("DECAPS", "H(ek_pke)"));
    });

    it("HQC-PKE.Keygen", async () => {
      const { hex } = await load();
      const b = base();
      const seedPke = hex("KEYGEN", "seed_pke");

      // (seed_pke.dk, seed_pke.ek) = I(seed_pke)
      assertEquals(
        b._i(seedPke),
        concat(hex("KEYGEN", "seed_dk"), hex("KEYGEN", "seed_ek")),
      );
      assertEquals(hex("KEYGEN", "seed_dk"), hex("KEYGEN", "dk_pke"));

      const key = newDecapKey(core);
      const ek = pkeKeygen(core, b, key, seedPke);
      assertEquals(bytes(key.y, nBytes), hex("KEYGEN", "y"));
      assertEquals(bytes(b._vecX, nBytes), hex("KEYGEN", "x"));
      assertEquals(bytes(key.h, nBytes), hex("KEYGEN", "h"));
      assertEquals(bytes(key.s, nBytes), hex("KEYGEN", "s"));
      assertEquals(ek, hex("KEYGEN", "ek_pke"));
    });

    it("C.Encode", async () => {
      const { hex } = await load();
      const b = base();
      codeEncode(core, b, b._vecV, hex("ENCAPS", "m"));
      assertEquals(b._bufCdw, hex("ENCAPS", "Reed-Solomon code word"));
      assertEquals(
        bytes(b._vecV, n1n2Bytes),
        hex("ENCAPS", "Concatenated code word"),
      );
    });

    it("HQC-PKE.Encrypt", async () => {
      const { hex } = await load();
      const b = base();
      const ek = hex("ENCAPS", "ek_kem");
      const m = hex("ENCAPS", "m");
      const salt = hex("ENCAPS", "salt");

      // the encryption key, decoded
      const key = newEncapKey(core);
      decodeEncapKey(b, key, ek);
      assertEquals(bytes(key.h, nBytes), hex("ENCAPS", "h"));
      assertEquals(bytes(key.s, nBytes), hex("ENCAPS", "s"));
      assertEquals(key.hEk, hex("ENCAPS", "H(ek_kem)"));

      // (K, theta) = G(H(ek) || m || salt)
      const hEk = b._h(ek).slice();
      assertEquals(hEk, hex("ENCAPS", "H(ek_kem)"));
      const kTheta = b._g(hEk, m, salt).slice();
      assertEquals(
        kTheta,
        concat(hex("ENCAPS", "K"), hex("ENCAPS", "theta")),
      );

      const out = new Uint8Array(params.ctSize);
      pkeEncrypt(core, b, key, m, kTheta.subarray(32), out);
      assertEquals(bytes(b._vecR1, nBytes), hex("ENCAPS", "r1"));
      assertEquals(bytes(b._vecR2, nBytes), hex("ENCAPS", "r2"));
      assertEquals(bytes(b._vecE, nBytes), hex("ENCAPS", "e"));
      assertEquals(bytes(b._vecU, nBytes), hex("ENCAPS", "u"));
      assertEquals(bytes(b._vecV, n1n2Bytes), hex("ENCAPS", "v"));

      // v = C.Encode(m) + Truncate(s.r2 + e)
      const v = hex("ENCAPS", "v");
      const codeword = hex("ENCAPS", "Concatenated code word");
      assertEquals(
        v.map((x, i) => x ^ codeword[i]),
        hex("ENCAPS", "Truncate(s.r2 + e)"),
      );

      // c_kem = (u, v, salt)
      out.set(salt, nBytes + n1n2Bytes);
      assertEquals(out, hex("ENCAPS", "c_kem"));
    });

    it("HQC-PKE.Decrypt", async () => {
      const { hex } = await load();
      const b = base();
      const ct = hex("DECAPS", "c_kem");
      assertEquals(
        ct,
        concat(
          hex("DECAPS", "u"),
          hex("DECAPS", "v"),
          ct.subarray(ct.length - 16),
        ),
      );

      // the decryption key
      const key = newDecapKey(core);
      pkeKeygen(core, b, key, hex("DECAPS", "seed_pke"));
      assertEquals(bytes(key.y, nBytes), hex("DECAPS", "y"));
      assertEquals(bytes(key.y, nBytes), hex("DECAPS", "y", 1));

      const m = new Uint8Array(params.k1);
      try {
        pkeDecrypt(core, b, key.y, ct, m);
      } finally {
        zeroDecoder(core);
      }
      assertEquals(bytes(b._vecT, n1n2Bytes), hex("DECAPS", "Truncate(u.y)"));
      assertEquals(
        bytes(b._vecV, n1n2Bytes),
        hex("DECAPS", "v - Truncate(u.y)"),
      );
      assertEquals(
        b._bufCdw,
        hex(
          "DECAPS",
          "Reed-Muller decoding result (the input for the Reed-Solomon decoding algorithm)",
        ),
      );
      assertEquals(m, hex("DECAPS", "m_prime"));
    });

    it("HQC-KEM.Decaps", async () => {
      const { hex } = await load();
      const seedKem = hex("DECAPS", "seed_kem");
      const ek = hex("DECAPS", "ek_pke");
      const ct = hex("DECAPS", "c_kem");

      // (seed_pke, sigma) = XOF(seed_kem || k / 8)
      const sigma = hex("DECAPS", "sigma");
      assertEquals(
        shake256.create({ dkLen: 32 + params.k1 }).update(seedKem).update(
          new Uint8Array([params.k1]),
        ).digest(),
        concat(hex("DECAPS", "seed_pke"), sigma),
      );

      const internal = base();
      const hEk = internal._h(ek).slice();
      assertEquals(hEk, hex("DECAPS", "H(ek_pke)"));
      assertEquals(
        internal._g(hEk, hex("DECAPS", "m_prime"), ct.subarray(ct.length - 16)),
        concat(
          hex("DECAPS", "K_prime_candidate"),
          hex("DECAPS", "theta_prime"),
        ),
      );
      // the re-encryption gives the ciphertext
      assertEquals(
        concat(
          hex("DECAPS", "c_prime.u"),
          hex("DECAPS", "c_prime.v"),
          hex("DECAPS", "salt_prime"),
        ),
        ct,
      );

      // K_bar = J(H(ek) || sigma || c_kem)
      const kBar = hex("DECAPS", "K_bar");
      assertEquals(internal._j(hEk, sigma, ct), kBar);
      assertEquals(
        sha3_256(concat(hEk, sigma, ct, new Uint8Array([0x03]))),
        kBar,
      );

      const recipient = await params.createDecapsulator(seedKem);
      const kPrime = hex("DECAPS", "K_prime");
      assertEquals(await recipient.decap(ct), kPrime);
      assertEquals(kPrime, hex("DECAPS", "K_prime_candidate"));
      assertNotEquals(kPrime, kBar);

      // K_bar is what the decapsulation returns for an invalid ciphertext:
      // here the one with another salt, for which K_bar is recomputed.
      const bad = ct.slice();
      bad[bad.length - 1] ^= 0x80;
      assertEquals(
        await recipient.decap(bad),
        sha3_256(concat(hEk, sigma, bad, new Uint8Array([0x03]))),
      );
      // and the key which it holds is as it was
      assertEquals(await recipient.decap(ct), kPrime);
    });
  })
);
