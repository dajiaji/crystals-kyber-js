import { assertEquals } from "@std/assert";
import { describe, it } from "@std/testing/bdd";

import { decodeBase64Url } from "../src/base64url/decode.ts";
import { encodeBase64Url } from "../src/base64url/encode.ts";
import { encodedLength } from "../src/base64url/length.ts";
import { randomBytes, referenceEncode } from "./utils.ts";

const ALPHABET =
  "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

const encode = (bytes: Uint8Array) => encodeBase64Url(bytes, bytes.length);
const ascii = (s: string) => new TextEncoder().encode(s);

describe("base64url", () => {
  describe("encodeBase64Url", () => {
    it("should encode the test vectors of RFC 4648, Section 10", () => {
      // The ones of base64, without the padding.
      assertEquals(encode(ascii("")), "");
      assertEquals(encode(ascii("f")), "Zg");
      assertEquals(encode(ascii("fo")), "Zm8");
      assertEquals(encode(ascii("foo")), "Zm9v");
      assertEquals(encode(ascii("foob")), "Zm9vYg");
      assertEquals(encode(ascii("fooba")), "Zm9vYmE");
      assertEquals(encode(ascii("foobar")), "Zm9vYmFy");
    });

    it("should encode the example of RFC 7515, Appendix C", () => {
      assertEquals(encode(new Uint8Array([3, 236, 255, 224, 193])), "A-z_4ME");
    });

    it("should map each 6-bit value to its character", () => {
      // The value v in the first, the second, the third and the fourth
      // character of a group.
      for (let v = 0; v < 64; v++) {
        const c = ALPHABET[v];
        assertEquals(encode(new Uint8Array([v << 2, 0, 0])), c + "AAA");
        assertEquals(
          encode(new Uint8Array([v >> 4, (v << 4) & 0xff, 0])),
          "A" + c + "AA",
        );
        assertEquals(
          encode(new Uint8Array([0, v >> 2, (v << 6) & 0xff])),
          "AA" + c + "A",
        );
        assertEquals(encode(new Uint8Array([0, 0, v])), "AAA" + c);
      }
    });

    it("should encode as btoa does, for every length up to 100", () => {
      for (let n = 0; n <= 100; n++) {
        const bytes = randomBytes(n);
        const encoded = encode(bytes);
        assertEquals(encoded, referenceEncode(bytes));
        assertEquals(encoded.length, encodedLength(n));
      }
    });

    it("should encode every value of an octet at every position", () => {
      for (let pos = 0; pos < 3; pos++) {
        for (let b = 0; b < 256; b++) {
          const bytes = new Uint8Array(3);
          bytes[pos] = b;
          assertEquals(encode(bytes), referenceEncode(bytes));
        }
      }
    });

    it("should encode only the first n octets", () => {
      const bytes = ascii("foobar");
      assertEquals(encodeBase64Url(bytes, 0), "");
      assertEquals(encodeBase64Url(bytes, 2), "Zm8");
      assertEquals(encodeBase64Url(bytes, 3), "Zm9v");
    });

    it("should encode long octets", () => {
      const bytes = randomBytes(100000);
      assertEquals(encode(bytes), referenceEncode(bytes));
    });
  });

  describe("decodeBase64Url", () => {
    it("should decode the test vectors of RFC 4648, Section 10", () => {
      assertEquals(decodeBase64Url(""), ascii(""));
      assertEquals(decodeBase64Url("Zg"), ascii("f"));
      assertEquals(decodeBase64Url("Zm8"), ascii("fo"));
      assertEquals(decodeBase64Url("Zm9v"), ascii("foo"));
      assertEquals(decodeBase64Url("Zm9vYg"), ascii("foob"));
      assertEquals(decodeBase64Url("Zm9vYmE"), ascii("fooba"));
      assertEquals(decodeBase64Url("Zm9vYmFy"), ascii("foobar"));
    });

    it("should decode the example of RFC 7515, Appendix C", () => {
      assertEquals(
        decodeBase64Url("A-z_4ME"),
        new Uint8Array([3, 236, 255, 224, 193]),
      );
    });

    it("should decode what the encoder gives, for every length up to 100", () => {
      for (let n = 0; n <= 100; n++) {
        const bytes = randomBytes(n);
        assertEquals(decodeBase64Url(encode(bytes)), bytes);
      }
    });

    it("should decode every value of an octet at every position", () => {
      for (let pos = 0; pos < 3; pos++) {
        for (let b = 0; b < 256; b++) {
          const bytes = new Uint8Array(3);
          bytes[pos] = b;
          assertEquals(decodeBase64Url(referenceEncode(bytes)), bytes);
        }
      }
    });

    it("should decode long octets", () => {
      const bytes = randomBytes(100000);
      assertEquals(decodeBase64Url(referenceEncode(bytes)), bytes);
    });

    it("should accept the characters of the alphabet alone", () => {
      // Every UTF-16 code unit, at each position of a group. The ones above
      // 0xff include those whose low octet is a character of the alphabet.
      for (let c = 0; c <= 0xffff; c++) {
        const ch = String.fromCharCode(c);
        const valid = ALPHABET.includes(ch);
        for (const s of [ch + "AAA", "A" + ch + "AA", "AA" + ch + "A"]) {
          assertEquals(decodeBase64Url(s) !== undefined, valid, s);
        }
        // The last character of a group of 4 has no bit to spare.
        assertEquals(decodeBase64Url("AAA" + ch) !== undefined, valid);
      }
    });

    it("should reject a length which no octets encode to", () => {
      for (const s of ["A", "AAAAA", "Zm9vYmFyA", "Z".repeat(4001)]) {
        assertEquals(decodeBase64Url(s), undefined);
      }
    });

    it("should reject padding", () => {
      for (const s of ["Zg==", "Zm8=", "Zg=", "Zm9v=", "Zm9v====", "===="]) {
        assertEquals(decodeBase64Url(s), undefined);
      }
    });

    it("should reject the characters of base64 which base64url replaces", () => {
      assertEquals(decodeBase64Url("A+z_4ME"), undefined);
      assertEquals(decodeBase64Url("A-z/4ME"), undefined);
    });

    it("should reject white space", () => {
      for (
        const s of [
          "Zm9v ",
          " Zm9v",
          "Zm 9v",
          "Zm9v\n",
          "Zm9v\r\n",
          "Zm\t9v",
          "Zm9vYmFy\n",
        ]
      ) {
        assertEquals(decodeBase64Url(s), undefined);
      }
    });

    it("should reject a character which is not ASCII", () => {
      for (const s of ["Zm9é", "Zm9 ", "Zm9\ud83d", "ＡAAA"]) {
        assertEquals(decodeBase64Url(s), undefined);
      }
    });

    it("should reject a last character with a bit which is not of the octets", () => {
      // One octet takes 2 characters, of which the last has 4 bits to spare.
      for (let v = 0; v < 64; v++) {
        const valid = (v & 15) === 0;
        assertEquals(decodeBase64Url("A" + ALPHABET[v]) !== undefined, valid);
        assertEquals(
          decodeBase64Url("AAAAA" + ALPHABET[v]) !== undefined,
          valid,
        );
      }
      // Two octets take 3 characters, of which the last has 2 bits to spare.
      for (let v = 0; v < 64; v++) {
        const valid = (v & 3) === 0;
        assertEquals(decodeBase64Url("AA" + ALPHABET[v]) !== undefined, valid);
        assertEquals(
          decodeBase64Url("AAAAAA" + ALPHABET[v]) !== undefined,
          valid,
        );
      }
      // "Zh" and "Zg" would both be "f" otherwise.
      assertEquals(decodeBase64Url("Zh"), undefined);
      assertEquals(decodeBase64Url("Zm9"), undefined);
    });

    it("should give each octets one encoding alone", () => {
      // Every string of 2 characters: 256 of the 4096 are valid, one for
      // each octet.
      const seen = new Set<number>();
      let valid = 0;
      for (const a of ALPHABET) {
        for (const b of ALPHABET) {
          const bytes = decodeBase64Url(a + b);
          if (bytes !== undefined) {
            valid++;
            seen.add(bytes[0]);
            assertEquals(encode(bytes), a + b);
          }
        }
      }
      assertEquals(valid, 256);
      assertEquals(seen.size, 256);
    });
  });

  describe("encodedLength", () => {
    it("should be the length of the encoding", () => {
      assertEquals(
        [0, 1, 2, 3, 4, 5, 6, 32, 64, 1312, 1952, 2592].map(encodedLength),
        [0, 2, 3, 4, 6, 7, 8, 43, 86, 1750, 2603, 3456],
      );
    });
  });
});
