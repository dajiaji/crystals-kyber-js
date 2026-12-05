import { assertEquals, assertRejects, assertThrows } from "@std/assert";
import { describe, it } from "@std/testing/bdd";
import { Buffer } from "node:buffer";
import * as vm from "node:vm";

import {
  decodeJwsHeader,
  JoseError,
  type JwsHeaderParameters,
  type JwsSigner,
  type JwsVerifier,
  signJws,
  verifyJws,
} from "../mod.ts";
import * as jwkModule from "../jwk.ts";
import * as jwsModule from "../jws.ts";
import * as rootModule from "../mod.ts";
import { randomBytes, referenceEncode, SIGNATURE_ALGORITHMS } from "./utils.ts";

const utf8 = (text: string): Uint8Array => new TextEncoder().encode(text);

/** A text as it is in a JWS: base64url of its UTF-8. */
const encodeText = (text: string): string => referenceEncode(utf8(text));

/** base64url without padding, by `atob`. */
function referenceDecode(encoded: string): Uint8Array {
  const binary = atob(encoded.replaceAll("-", "+").replaceAll("_", "/"));
  return Uint8Array.from(binary, (c) => c.charCodeAt(0));
}

/**
 * What signs in the tests of the functions, which need no algorithm: the
 * name of one, and the size of its signature. The package knows neither.
 */
interface ToyAlgorithm {
  alg: string;
  sigSize: number;
}

const TOY_44: ToyAlgorithm = { alg: "ML-DSA-44", sigSize: 2420 };
const TOY_65: ToyAlgorithm = { alg: "ML-DSA-65", sigSize: 3309 };

/**
 * A signature of no algorithm: octets which depend on every octet of the
 * message, as many as the algorithm has in a signature.
 */
function toySignature(msg: Uint8Array, size: number): Uint8Array {
  // FNV-1a for the message, and xorshift for the octets.
  let x = 0x811c9dc5;
  for (const b of msg) {
    x = Math.imul(x ^ b, 0x01000193) >>> 0;
  }
  const sig = new Uint8Array(size);
  for (let i = 0; i < size; i++) {
    x = (x ^ (x << 13)) >>> 0;
    x = (x ^ (x >>> 17)) >>> 0;
    x = (x ^ (x << 5)) >>> 0;
    sig[i] = x & 0xff;
  }
  return sig;
}

function isEqual(x: Uint8Array, y: Uint8Array): boolean {
  return x.length === y.length && x.every((v, i) => v === y[i]);
}

const toySigner = (toy: ToyAlgorithm): JwsSigner => ({
  alg: toy.alg,
  sign: (msg) => toySignature(msg, toy.sigSize),
});

const toyVerifier = (toy: ToyAlgorithm): JwsVerifier => ({
  alg: toy.alg,
  verify: (sig, msg) => isEqual(sig, toySignature(msg, toy.sigSize)),
});

/** A verifier which counts how many times it is asked. */
function countingVerifier(alg: ToyAlgorithm): JwsVerifier & { calls: number } {
  return {
    alg: alg.alg,
    calls: 0,
    verify(sig, msg) {
      this.calls++;
      return isEqual(sig, toySignature(msg, alg.sigSize));
    },
  };
}

/**
 * A JWS with the toy signature whose header and payload are given as they
 * are in it, so that nothing but them is wrong with it.
 */
function toyJws(alg: ToyAlgorithm, header: string, payload: string): string {
  const input = `${header}.${payload}`;
  const sig = toySignature(utf8(input), alg.sigSize);
  return `${input}.${referenceEncode(sig)}`;
}

/** A JWS with the toy signature whose header is a JSON text. */
const toyJwsOf = (alg: ToyAlgorithm, json: string, payload = ""): string =>
  toyJws(alg, encodeText(json), payload);

// A Uint8Array which reports a length other than the number of its elements.
class FakeLength extends Uint8Array {
  #reported: number;
  constructor(size: number, reported: number) {
    super(size);
    this.#reported = reported;
  }
  override get length(): number {
    return this.#reported;
  }
  override get byteLength(): number {
    return this.#reported;
  }
}

/** What is not a JWS. */
const NOT_STRINGS: unknown[] = [
  undefined,
  null,
  0,
  true,
  {},
  [],
  ["a", "b", "c"],
  new String("a.b.c"),
  new Uint8Array(3),
];

/** What is not base64url without padding. */
const NOT_BASE64URL: string[] = [
  "A", // nothing is one character
  "AAAAA",
  "AA==", // padding
  "AA=",
  "A+AA", // base64
  "A/AA",
  "AA A", // white space
  "AAAA\n",
  " AAAA",
  "AB", // a bit which is not a part of the octets
  "AAB",
  "ＡＡＡＡ", // not ASCII
];

/** The payload of the examples of RFC 7515, Appendix A. */
const RFC7515_PAYLOAD = '{"iss":"joe",\r\n "exp":1300819380,\r\n' +
  ' "http://example.com/is_root":true}';
const RFC7515_ENCODED_PAYLOAD =
  "eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ";

/** The key of RFC 7515, Appendix A.1, for HMAC. */
function importRfc7515HmacKey(): Promise<CryptoKey> {
  return crypto.subtle.importKey(
    "jwk",
    {
      kty: "oct",
      k: "AyM1SysPpbyDfgZld3umj1qzKObwVMkoqQ-EstJQLr_T-1qS0gZH75aKtMN3Yj0iPS4hcgUuTwjAzZr1Z9CAow",
    },
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign", "verify"],
  );
}

// The algorithms of RFC 7515, to verify its examples with the Web
// Cryptography API: the functions take whatever signs and verifies.

const hmacSigner = (key: CryptoKey): JwsSigner => ({
  alg: "HS256",
  sign: async (msg) =>
    new Uint8Array(
      await crypto.subtle.sign("HMAC", key, msg as Uint8Array<ArrayBuffer>),
    ),
});

const hmacVerifier = (key: CryptoKey): JwsVerifier => ({
  alg: "HS256",
  verify: (sig, msg) =>
    crypto.subtle.verify(
      "HMAC",
      key,
      sig as Uint8Array<ArrayBuffer>,
      msg as Uint8Array<ArrayBuffer>,
    ),
});

describe("JWS", () => {
  describe("the modules", () => {
    it("should export what is for JWS from @webpqc/jose/jws", () => {
      // No algorithm: a signer and a verifier have the name of theirs.
      assertEquals(Object.keys(jwsModule).sort(), [
        "JoseError",
        "decodeJwsHeader",
        "signJws",
        "verifyJws",
      ]);
    });

    it("should export from @webpqc/jose what the two modules have", () => {
      assertEquals(
        Object.keys(rootModule).sort(),
        [
          ...new Set([...Object.keys(jwkModule), ...Object.keys(jwsModule)]),
        ].sort(),
      );
      for (const name of Object.keys(jwsModule)) {
        assertEquals(
          (rootModule as Record<string, unknown>)[name],
          (jwsModule as Record<string, unknown>)[name],
        );
      }
    });
  });

  SIGNATURE_ALGORITHMS.forEach(({ name, sigSize }) =>
    describe(name, () => {
      const alg: ToyAlgorithm = { alg: name, sigSize };

      it("should sign a JWS which it verifies", async () => {
        const payload = randomBytes(100);
        const jws = await signJws(toySigner(alg), payload, {
          header: { kid: "key-1", typ: "example" },
        });

        const parts = jws.split(".");
        assertEquals(parts.length, 3);
        assertEquals(
          parts[0],
          encodeText(`{"alg":"${name}","kid":"key-1","typ":"example"}`),
        );
        assertEquals(parts[1], referenceEncode(payload));
        assertEquals(
          parts[2],
          referenceEncode(
            toySignature(utf8(`${parts[0]}.${parts[1]}`), sigSize),
          ),
        );

        const verified = await verifyJws(toyVerifier(alg), jws);
        assertEquals(verified.header, {
          alg: name,
          kid: "key-1",
          typ: "example",
        });
        assertEquals(verified.payload, payload);
        assertEquals(Object.keys(verified).sort(), ["header", "payload"]);
      });

      it("should reject a JWS which is changed", async () => {
        const jws = await signJws(toySigner(alg), utf8("hello world"));
        const [header, payload, sig] = jws.split(".");
        const other = await signJws(toySigner(alg), utf8("hello"));
        const [, otherPayload, otherSig] = other.split(".");
        for (
          const changed of [
            `${header}.${otherPayload}.${sig}`,
            `${header}.${payload}.${otherSig}`,
            `${encodeText(`{"alg":"${name}","kid":"1"}`)}.${payload}.${sig}`,
          ]
        ) {
          await assertRejects(
            () => verifyJws(toyVerifier(alg), changed),
            JoseError,
            "the signature is not valid",
          );
        }
      });
    })
  );

  describe("signJws", () => {
    const alg = TOY_44;
    const payload = utf8("hello world");

    it("should give the header, the payload and the signature", async () => {
      const jws = await signJws(toySigner(alg), payload);
      const input = `${encodeText('{"alg":"ML-DSA-44"}')}.aGVsbG8gd29ybGQ`;
      assertEquals(
        jws,
        `${input}.${referenceEncode(toySignature(utf8(input), 2420))}`,
      );
    });

    it("should have alg as the first header parameter", async () => {
      const jws = await signJws(toySigner(alg), payload, {
        header: { typ: "JWT", kid: "k", "x-custom": [1, { a: null }] },
      });
      assertEquals(
        new TextDecoder().decode(referenceDecode(jws.split(".")[0])),
        '{"alg":"ML-DSA-44","typ":"JWT","kid":"k","x-custom":[1,{"a":null}]}',
      );
      // But for the ones whose names are integers, which JSON.stringify
      // writes before the others.
      const numbered = await signJws(toySigner(alg), payload, {
        header: { kid: "k", 1: "x" },
      });
      assertEquals(
        new TextDecoder().decode(referenceDecode(numbered.split(".")[0])),
        '{"1":"x","alg":"ML-DSA-44","kid":"k"}',
      );
    });

    it("should have alg of the signer whatever the header has", async () => {
      for (
        const header of [
          { alg: "none" },
          { alg: "ML-DSA-65" },
          { alg: undefined },
          { alg: null },
          { kid: "k", alg: "HS256" },
        ]
      ) {
        const jws = await signJws(toySigner(alg), payload, {
          // A caller without the types.
          header: header as unknown as { kid?: string },
        });
        const verified = await verifyJws(toyVerifier(alg), jws);
        assertEquals(verified.header.alg, "ML-DSA-44");
        assertEquals(Object.keys(verified.header)[0], "alg");
      }
    });

    it("should have no other header parameter without the option", async () => {
      for (
        const opts of [undefined, {}, { header: undefined }, { header: {} }]
      ) {
        const jws = await signJws(toySigner(alg), payload, opts);
        assertEquals(jws.split(".")[0], encodeText('{"alg":"ML-DSA-44"}'));
      }
    });

    it("should encode the header in UTF-8", async () => {
      const jws = await signJws(toySigner(alg), payload, {
        header: { kid: "鍵 🔑  " },
      });
      assertEquals(
        referenceDecode(jws.split(".")[0]),
        utf8('{"alg":"ML-DSA-44","kid":"鍵 🔑  "}'),
      );
      const { header } = await verifyJws(toyVerifier(alg), jws);
      assertEquals(header.kid, "鍵 🔑  ");
    });

    it("should sign a payload of any size", async () => {
      for (const size of [0, 1, 2, 3, 4, 1000, 100000]) {
        const payload = randomBytes(size);
        const jws = await signJws(toySigner(alg), payload);
        assertEquals(jws.split(".")[1], referenceEncode(payload));
        const verified = await verifyJws(toyVerifier(alg), jws);
        assertEquals(verified.payload, payload);
      }
    });

    it("should give the signer the JWS Signing Input alone", async () => {
      const calls: unknown[][] = [];
      const signer = {
        alg: "ML-DSA-44",
        sign(...args: unknown[]): Uint8Array {
          calls.push(args);
          return toySignature(args[0] as Uint8Array, alg.sigSize);
        },
      };
      const jws = await signJws(signer, payload, { header: { kid: "k" } });
      // No second argument: the signers of the algorithms take options, such
      // as a context string, which has to be empty.
      assertEquals(calls.length, 1);
      assertEquals(calls[0].length, 1);
      assertEquals(
        calls[0][0],
        utf8(jws.slice(0, jws.lastIndexOf("."))),
      );
    });

    it("should take a signer which gives a promise, or the signature", async () => {
      const sync = await signJws(toySigner(alg), payload);
      const async = await signJws({
        alg: "ML-DSA-44",
        sign: (msg) => Promise.resolve(toySignature(msg, alg.sigSize)),
      }, payload);
      assertEquals(async, sync);
    });

    it("should read the payload before the signer signs", async () => {
      const payload = new Uint8Array([1, 2, 3]);
      const promise = signJws(toySigner(alg), payload);
      payload.fill(0);
      assertEquals((await promise).split(".")[1], "AQID");
    });

    it("should take a payload which is a Uint8Array anywhere", async () => {
      const expected = await signJws(toySigner(alg), payload);
      const buffer = new Uint8Array(payload.length + 8);
      buffer.set(payload, 4);
      for (
        const p of [
          Buffer.from(payload),
          buffer.subarray(4, 4 + payload.length),
          // Of another realm, which `instanceof` does not tell.
          vm.runInNewContext(`new Uint8Array([${payload.join(",")}])`),
        ]
      ) {
        assertEquals(await signJws(toySigner(alg), p), expected);
      }
    });

    it("should throw for what is not a payload", async () => {
      for (
        const p of [
          undefined,
          null,
          3,
          "hello world",
          [1, 2, 3],
          new ArrayBuffer(3),
          new DataView(new ArrayBuffer(3)),
          new Uint8ClampedArray(3),
          new Int8Array(3),
          new Uint16Array(3),
          { length: 3, byteLength: 3 },
        ]
      ) {
        await assertRejects(
          () => signJws(toySigner(alg), p as Uint8Array),
          JoseError,
          "payload must be a Uint8Array",
        );
      }
    });

    it("should sign the octets which a payload really has", async () => {
      // One which reports another length has the ones which are there.
      const jws = await signJws(toySigner(alg), new FakeLength(3, 100));
      assertEquals(jws.split(".")[1], "AAAA");
    });

    it("should throw for a header which is not an object", async () => {
      for (
        const header of [null, [], [{ kid: "k" }], "kid", 1, true, () => ({})]
      ) {
        await assertRejects(
          () =>
            signJws(toySigner(alg), payload, {
              header: header as unknown as { kid?: string },
            }),
          JoseError,
          "header must be an object",
        );
      }
    });

    it("should throw for a header which JSON cannot represent", async () => {
      const cyclic: Record<string, unknown> = {};
      cyclic.self = cyclic;
      for (
        const header of [
          { n: 1n },
          cyclic,
          {
            x: {
              toJSON() {
                throw new Error("no");
              },
            },
          },
        ]
      ) {
        await assertRejects(
          () => signJws(toySigner(alg), payload, { header }),
          JoseError,
          "header must be what JSON can represent",
        );
      }
    });

    it("should throw for a header which has toJSON", async () => {
      // JSON.stringify would write what it gives in place of the header
      // which is checked: any "alg", and "b64" which is not true.
      let calls = 0;
      const signer: JwsSigner = {
        alg: "ML-DSA-44",
        sign: () => {
          calls++;
          return new Uint8Array(alg.sigSize);
        },
      };
      const sign = (header: unknown): Promise<string> =>
        signJws(signer, payload, {
          // A caller without the types.
          header: header as JwsHeaderParameters,
        });
      for (
        const toJSON of [
          () => ({ alg: "none", b64: false }),
          () => ({ alg: "none" }),
          () => ({ alg: "ML-DSA-44", b64: false }),
          () => ({ alg: "ML-DSA-44" }),
          () => "header",
          () => undefined,
          function (this: unknown) {
            return this;
          },
          // Not what JSON.stringify calls, and not a header parameter either.
          "toJSON",
          null,
          0,
          {},
        ]
      ) {
        for (
          const header of [
            { toJSON },
            { kid: "k", toJSON, typ: "JWT" },
            { alg: "ML-DSA-44", b64: true, toJSON },
            {
              get toJSON() {
                return toJSON;
              },
            },
          ]
        ) {
          await assertRejects(
            () => sign(header),
            JoseError,
            "header must be what JSON can represent",
          );
        }
      }
      assertEquals(calls, 0);
    });

    it("should read nothing of Object.prototype for the header", async () => {
      // The header which is checked and written has no prototype. What
      // Object.prototype has is there only while the header is made, which
      // is before anything is awaited.
      const signer = toySigner(alg);
      const headerWith = async (
        name: string,
        descriptor: PropertyDescriptor,
        header?: unknown,
      ): Promise<string> => {
        let jws: Promise<string>;
        Object.defineProperty(Object.prototype, name, {
          ...descriptor,
          configurable: true,
        });
        try {
          jws = signJws(
            signer,
            payload,
            header === undefined
              ? undefined
              : { header: header as JwsHeaderParameters },
          );
        } finally {
          delete (Object.prototype as unknown as Record<string, unknown>)[name];
        }
        return new TextDecoder().decode(
          referenceDecode((await jws).split(".")[0]),
        );
      };
      const expected = '{"alg":"ML-DSA-44","kid":"k"}';
      // toJSON which is undefined when it is checked, and a function when
      // JSON.stringify reads it: it is not read at all.
      let reads = 0;
      assertEquals(
        await headerWith("toJSON", {
          get: () =>
            reads++ === 0 ? undefined : () => ({ alg: "none", b64: false }),
        }, { kid: "k" }),
        expected,
      );
      assertEquals(reads, 0);
      // b64 whose getter is given the header, to write to it.
      let calls = 0;
      assertEquals(
        await headerWith("b64", {
          get(this: Record<string, unknown>) {
            calls++;
            if (Object.hasOwn(this, "alg")) {
              this.alg = "none";
              Object.defineProperty(this, "b64", {
                value: false,
                enumerable: true,
              });
            }
            return undefined;
          },
        }, { kid: "k" }),
        expected,
      );
      assertEquals(calls, 0);
      // And what is not an accessor: the header has none of them.
      for (
        const [name, value] of [
          ["toJSON", () => ({ alg: "none" })],
          ["toJSON", "toJSON"],
          ["b64", false],
          ["b64", true],
          ["crit", ["b64"]],
        ] as [string, unknown][]
      ) {
        assertEquals(await headerWith(name, { value }, { kid: "k" }), expected);
        assertEquals(await headerWith(name, { value }), '{"alg":"ML-DSA-44"}');
      }
    });

    it("should take __proto__ of the header as a parameter", async () => {
      // As JSON.parse gives it: it is not the prototype of the header, whose
      // "b64" and "toJSON" would be the ones of the header.
      const header = JSON.parse(
        '{"__proto__":{"b64":false,"toJSON":"toJSON"},"kid":"k"}',
      );
      const jws = await signJws(toySigner(alg), payload, { header });
      assertEquals(
        new TextDecoder().decode(referenceDecode(jws.split(".")[0])),
        '{"alg":"ML-DSA-44","__proto__":{"b64":false,"toJSON":"toJSON"},"kid":"k"}',
      );
      const verified = await verifyJws(toyVerifier(alg), jws);
      assertEquals(Object.keys(verified.header), ["alg", "__proto__", "kid"]);
      assertEquals(verified.header.b64, undefined);
    });

    it("should call no toJSON for the header", async () => {
      const headerOf = async (header: unknown): Promise<string> => {
        const jws = await signJws(toySigner(alg), payload, {
          header: header as JwsHeaderParameters,
        });
        return new TextDecoder().decode(referenceDecode(jws.split(".")[0]));
      };
      // One which is undefined is no parameter, as any other one.
      assertEquals(
        await headerOf({ kid: "k", toJSON: undefined }),
        '{"alg":"ML-DSA-44","kid":"k"}',
      );
      // The parameters are read once, when they are copied: one which would
      // be a function the next time is not there for JSON.stringify.
      let reads = 0;
      assertEquals(
        await headerOf({
          kid: "k",
          get toJSON() {
            return reads++ === 0 ? undefined : () => ({ alg: "none" });
          },
        }),
        '{"alg":"ML-DSA-44","kid":"k"}',
      );
      assertEquals(reads, 1);
      // The parameters are the own ones of the option: the one of its
      // prototype is not called.
      class Parameters {
        kid = "k";
        toJSON(): unknown {
          return { alg: "none", b64: false };
        }
      }
      assertEquals(
        await headerOf(new Parameters()),
        '{"alg":"ML-DSA-44","kid":"k"}',
      );
      // And the one of a value is called, as it gives the value alone.
      assertEquals(
        await headerOf({ iat: new Date(0), alg: { toJSON: () => "none" } }),
        '{"alg":"ML-DSA-44","iat":"1970-01-01T00:00:00.000Z"}',
      );
    });

    it("should throw for b64 which is not true", async () => {
      // The payload is always encoded, so the header must not tell otherwise
      // (RFC 7797).
      for (const b64 of [false, "false", "true", 0, 1, null, {}]) {
        await assertRejects(
          () =>
            signJws(toySigner(alg), payload, {
              header: { b64, crit: ["b64"] },
            }),
          JoseError,
          '"b64" must be true if present',
        );
      }
      const jws = await signJws(toySigner(alg), payload, {
        header: { b64: true },
      });
      assertEquals(
        jws.split(".")[0],
        encodeText('{"alg":"ML-DSA-44","b64":true}'),
      );
    });

    it("should throw for a signature which is not a Uint8Array", async () => {
      const size = alg.sigSize;
      for (
        const sig of [
          undefined,
          null,
          "A".repeat(size),
          new Array(size).fill(0),
          // What the Web Cryptography API gives.
          new ArrayBuffer(size),
          new DataView(new ArrayBuffer(size)),
          new Uint8ClampedArray(size),
          new Uint16Array(size),
          { length: size, byteLength: size },
        ]
      ) {
        for (const result of [sig, Promise.resolve(sig)]) {
          await assertRejects(
            () =>
              signJws(
                { alg: "ML-DSA-44", sign: () => result as Uint8Array },
                payload,
              ),
            JoseError,
            "the signature must be a Uint8Array",
          );
        }
      }
    });

    it("should take a signature of any size", async () => {
      // The size is the one which the signer gives: the function knows none.
      const header = encodeText('{"alg":"ES256"}');
      for (const size of [0, 1, 2, 3, 64, 70, 72, 2420, 100000]) {
        const sig = randomBytes(size);
        // A Buffer of Node.js is a Uint8Array.
        const buffer = Buffer.from(sig) as unknown as Uint8Array;
        for (const result of [sig, buffer]) {
          assertEquals(
            await signJws({ alg: "ES256", sign: () => result }, payload),
            `${header}.aGVsbG8gd29ybGQ.${referenceEncode(sig)}`,
          );
        }
      }
      // One which reports another length has the octets which are there.
      assertEquals(
        await signJws(
          { alg: "ES256", sign: () => new FakeLength(3, 100) },
          payload,
        ),
        `${header}.aGVsbG8gd29ybGQ.AAAA`,
      );
    });

    it("should throw what the signer throws", async () => {
      class SignerError extends Error {}
      for (
        const sign of [
          () => {
            throw new SignerError("destroyed");
          },
          () => Promise.reject(new SignerError("destroyed")),
        ]
      ) {
        await assertRejects(
          () => signJws({ alg: "ML-DSA-44", sign }, payload),
          SignerError,
          "destroyed",
        );
      }
    });

    it("should have alg of the signer, whatever it is", async () => {
      for (
        const name of [
          "ML-DSA-87",
          "SLH-DSA-SHAKE-256f",
          "ES256",
          "",
          'a"b\\\n鍵',
        ]
      ) {
        const toy = { alg: name, sigSize: 5 };
        const jws = await signJws(toySigner(toy), payload);
        assertEquals(
          jws.split(".")[0],
          encodeText(JSON.stringify({ alg: name })),
        );
        const { header } = await verifyJws(toyVerifier(toy), jws);
        assertEquals(header, { alg: name });
      }
    });

    it("should read alg of the signer once, also from its prototype", async () => {
      // As a signer of the algorithms has it: not as a property of its own.
      let reads = 0;
      class Signer {
        get alg(): string {
          return ++reads === 1 ? "ML-DSA-44" : "none";
        }
        sign(msg: Uint8Array): Uint8Array {
          return toySignature(msg, alg.sigSize);
        }
      }
      const jws = await signJws(new Signer(), payload, {
        header: { alg: "none" } as unknown as { kid?: string },
      });
      assertEquals(reads, 1);
      assertEquals(jws, await signJws(toySigner(alg), payload));
    });

    it("should throw for a signer which has no alg of a string", async () => {
      let calls = 0;
      const sign = (msg: Uint8Array): Uint8Array => {
        calls++;
        return toySignature(msg, alg.sigSize);
      };
      for (
        const signer of [
          // One which does not tell its algorithm, e.g. of a package which
          // gives it no name.
          { sign },
          { alg: undefined, sign },
          { alg: null, sign },
          { alg: 0, sign },
          { alg: -48, sign },
          { alg: true, sign },
          { alg: ["ML-DSA-44"], sign },
          { alg: { alg: "ML-DSA-44" }, sign },
          { alg: new String("ML-DSA-44"), sign },
          { name: "ML-DSA-44", sign },
          undefined,
          null,
          "ML-DSA-44",
          sign,
        ]
      ) {
        await assertRejects(
          () => signJws(signer as unknown as JwsSigner, payload),
          JoseError,
          '"alg" of signer must be a string',
        );
      }
      assertEquals(calls, 0);
    });
  });

  describe("verifyJws", () => {
    const alg = TOY_44;
    const payload = encodeText("hello world");

    it("should give the header which is verified, and the payload", async () => {
      const json = '{"alg":"ML-DSA-44","kid":"k","n":1,"o":{"a":[true,null]}}';
      const verified = await verifyJws(
        toyVerifier(alg),
        toyJwsOf(alg, json, payload),
      );
      assertEquals(verified.header, JSON.parse(json));
      assertEquals(verified.payload, utf8("hello world"));
      assertEquals(verified.payload instanceof Uint8Array, true);
    });

    it("should take a header of any JSON object in UTF-8", async () => {
      for (
        const json of [
          ' {\r\n\t"alg" : "ML-DSA-44" }\n',
          '{"kid":"鍵 🔑","alg":"ML-DSA-44"}',
          '{"alg":"\\u004dL-DSA-44"}',
          '{"typ":"JWT","alg":"ML-DSA-44","x":1.5e3}',
        ]
      ) {
        const { header } = await verifyJws(
          toyVerifier(alg),
          toyJwsOf(alg, json, payload),
        );
        assertEquals(header, JSON.parse(json));
      }
    });

    it("should take the last of the parameters of one name", async () => {
      // As RFC 7515, Section 4, lets a parser do.
      const { header } = await verifyJws(
        toyVerifier(alg),
        toyJwsOf(alg, '{"alg":"none","alg":"ML-DSA-44"}'),
      );
      assertEquals(header, { alg: "ML-DSA-44" });
      await assertRejects(
        () =>
          verifyJws(
            toyVerifier(alg),
            toyJwsOf(alg, '{"alg":"ML-DSA-44","alg":"none"}'),
          ),
        JoseError,
        '"alg" must be "ML-DSA-44"',
      );
    });

    it("should give __proto__ of a header as a parameter", async () => {
      const { header } = await verifyJws(
        toyVerifier(alg),
        toyJwsOf(alg, '{"alg":"ML-DSA-44","__proto__":{"polluted":true}}'),
      );
      assertEquals(Object.getPrototypeOf(header), Object.prototype);
      assertEquals(Object.hasOwn(header, "__proto__"), true);
      assertEquals(
        ({} as Record<string, unknown>).polluted,
        undefined,
      );
      assertEquals((header as Record<string, unknown>).polluted, undefined);
    });

    it("should take an empty payload", async () => {
      const verified = await verifyJws(
        toyVerifier(alg),
        toyJwsOf(alg, '{"alg":"ML-DSA-44"}', ""),
      );
      assertEquals(verified.payload, new Uint8Array(0));
    });

    it("should give the verifier the signature and the JWS Signing Input alone", async () => {
      const calls: unknown[][] = [];
      const verifier = {
        alg: "ML-DSA-44",
        verify(...args: unknown[]): boolean {
          calls.push(args);
          return true;
        },
      };
      const sig = randomBytes(alg.sigSize);
      const input = `${encodeText('{"alg":"ML-DSA-44"}')}.${payload}`;
      await verifyJws(verifier, `${input}.${referenceEncode(sig)}`);
      // No third argument: see the test of the signer.
      assertEquals(calls.length, 1);
      assertEquals(calls[0].length, 2);
      assertEquals(calls[0][0], sig);
      assertEquals(calls[0][1], utf8(input));
    });

    it("should take a verifier which gives a promise, or the result", async () => {
      const jws = toyJwsOf(alg, '{"alg":"ML-DSA-44"}', payload);
      for (
        const verify of [() => true, () => Promise.resolve(true)]
      ) {
        const verified = await verifyJws({ alg: "ML-DSA-44", verify }, jws);
        assertEquals(verified.payload, utf8("hello world"));
      }
    });

    it("should throw for anything but true of the verifier", async () => {
      const jws = toyJwsOf(alg, '{"alg":"ML-DSA-44"}', payload);
      for (
        const result of [
          false,
          undefined,
          null,
          1,
          "true",
          {},
          [],
          new Boolean(true),
        ]
      ) {
        for (const r of [result, Promise.resolve(result)]) {
          await assertRejects(
            () =>
              verifyJws(
                { alg: "ML-DSA-44", verify: () => r as boolean },
                jws,
              ),
            JoseError,
            "the signature is not valid",
          );
        }
      }
    });

    it("should throw what the verifier throws", async () => {
      class VerifierError extends Error {}
      const jws = toyJwsOf(alg, '{"alg":"ML-DSA-44"}', payload);
      for (
        const verify of [
          () => {
            throw new VerifierError("no key");
          },
          () => Promise.reject(new VerifierError("no key")),
        ]
      ) {
        await assertRejects(
          () => verifyJws({ alg: "ML-DSA-44", verify }, jws),
          VerifierError,
          "no key",
        );
      }
    });

    /** Rejected before the verifier is asked. */
    async function assertNotVerified(
      jws: unknown,
      message: string,
      algorithm: ToyAlgorithm = alg,
    ): Promise<void> {
      const verifier = countingVerifier(algorithm);
      await assertRejects(
        () => verifyJws(verifier, jws as string),
        JoseError,
        message,
      );
      assertEquals(verifier.calls, 0);
    }

    it("should throw for what is not a string", async () => {
      for (const jws of NOT_STRINGS) {
        await assertNotVerified(jws, "jws must be a string of three parts");
      }
    });

    it("should throw for a string which has not three parts", async () => {
      const [header, body, sig] = toyJwsOf(alg, '{"alg":"ML-DSA-44"}', payload)
        .split(".");
      for (
        const jws of [
          "",
          header,
          `${header}.${body}`,
          `${header}.${body}${sig}`,
          `${header}.${body}.${sig}.`,
          `.${header}.${body}.${sig}`,
          `${header}.${body}..${sig}`,
          // A JWE has five.
          `${header}.${body}.${sig}.${body}.${sig}`,
          ".".repeat(1000),
        ]
      ) {
        await assertNotVerified(jws, "jws must be a string of three parts");
      }
    });

    it("should throw for a header which is not in base64url", async () => {
      const valid = encodeText('{"alg":"ML-DSA-44"}');
      for (
        const header of [
          "",
          `${valid}=`,
          `${valid.slice(0, -1)}+`,
          ` ${valid}`,
          `${valid}\n`,
          // "}" with a bit which is not a part of it.
          `${valid.slice(0, -1)}${
            String.fromCharCode(valid.charCodeAt(valid.length - 1) + 1)
          }`,
          // JSON which is not encoded.
          '{"alg":"ML-DSA-44"}',
          ...NOT_BASE64URL,
        ]
      ) {
        await assertNotVerified(
          toyJws(alg, header, payload),
          "the header must be a JSON object in base64url",
        );
      }
    });

    it("should throw for a header which is not UTF-8", async () => {
      const text = utf8('{"alg":"ML-DSA-44","kid":"k"}');
      const at = text.indexOf("k".charCodeAt(0), 20);
      for (
        const octets of [
          [0xff],
          [0xc0, 0xaf], // overlong
          [0xed, 0xa0, 0x80], // a surrogate
          [0xe9], // truncated
        ]
      ) {
        const header = new Uint8Array([
          ...text.subarray(0, at),
          ...octets,
          ...text.subarray(at + 1),
        ]);
        await assertNotVerified(
          toyJws(alg, referenceEncode(header), payload),
          "the header must be a JSON object in base64url",
        );
      }
      // A byte order mark is not JSON.
      await assertNotVerified(
        toyJws(
          alg,
          referenceEncode(new Uint8Array([0xef, 0xbb, 0xbf, ...text])),
          payload,
        ),
        "the header must be a JSON object in base64url",
      );
      // In UTF-16.
      const utf16 = new Uint8Array(
        new Uint16Array([..."{}"].map((c) => c.charCodeAt(0))).buffer,
      );
      await assertNotVerified(
        toyJws(alg, referenceEncode(utf16), payload),
        "the header must be a JSON object in base64url",
      );
    });

    it("should throw for a header which is not a JSON object", async () => {
      for (
        const json of [
          "",
          " ",
          "null",
          "true",
          "1",
          '"ML-DSA-44"',
          "[]",
          '[{"alg":"ML-DSA-44"}]',
          '{"alg":"ML-DSA-44"',
          '{"alg":"ML-DSA-44"}}',
          '{"alg":"ML-DSA-44",}',
          "{'alg':'ML-DSA-44'}",
          '{"alg":"ML-DSA-44"} {}',
          "{alg:1}",
        ]
      ) {
        await assertNotVerified(
          toyJwsOf(alg, json, payload),
          "the header must be a JSON object in base64url",
        );
      }
    });

    it("should throw for a header without alg, or with one which is not a string", async () => {
      for (
        const json of [
          "{}",
          '{"kid":"k"}',
          '{"alg":null}',
          '{"alg":1}',
          '{"alg":true}',
          '{"alg":["ML-DSA-44"]}',
          '{"alg":{"alg":"ML-DSA-44"}}',
          '{"ALG":"ML-DSA-44"}',
        ]
      ) {
        await assertNotVerified(
          toyJwsOf(alg, json, payload),
          '"alg" must be a string',
        );
      }
    });

    it("should throw for a header of another algorithm", async () => {
      for (
        const name of [
          "none",
          "",
          "ML-DSA-65",
          "ml-dsa-44",
          "ML-DSA-44 ",
          "ML-DSA-4",
          "HS256",
        ]
      ) {
        await assertNotVerified(
          toyJwsOf(alg, JSON.stringify({ alg: name }), payload),
          '"alg" must be "ML-DSA-44"',
        );
      }
      // One which is not signed, as it tells.
      await assertNotVerified(
        `${encodeText('{"alg":"none"}')}.${payload}.`,
        '"alg" must be "ML-DSA-44"',
      );
    });

    it("should verify with the algorithm of the verifier, not the one of the JWS", async () => {
      const jws = await signJws(toySigner(TOY_65), utf8("a"));
      await assertNotVerified(jws, '"alg" must be "ML-DSA-44"');
      // A signature of ML-DSA-65 under the name of ML-DSA-44 is the
      // verifier's to reject.
      const [, body, sig] = jws.split(".");
      const verifier = countingVerifier(alg);
      await assertRejects(
        () =>
          verifyJws(
            verifier,
            `${encodeText('{"alg":"ML-DSA-44"}')}.${body}.${sig}`,
          ),
        JoseError,
        "the signature is not valid",
      );
      assertEquals(verifier.calls, 1);
    });

    it("should read alg of the verifier once, also from its prototype", async () => {
      // As a verifier of the algorithms has it: not as a property of its own.
      let reads = 0;
      class Verifier {
        get alg(): string {
          return ++reads === 1 ? "ML-DSA-44" : "none";
        }
        verify(sig: Uint8Array, msg: Uint8Array): boolean {
          return isEqual(sig, toySignature(msg, alg.sigSize));
        }
      }
      const jws = toyJwsOf(alg, '{"alg":"ML-DSA-44"}', payload);
      const { header } = await verifyJws(new Verifier(), jws);
      assertEquals(reads, 1);
      assertEquals(header, { alg: "ML-DSA-44" });
      await assertRejects(
        () => verifyJws(new Verifier(), jws),
        JoseError,
        '"alg" must be "none"',
      );
    });

    it("should verify no JWS with a verifier which has no alg of a string", async () => {
      let calls = 0;
      const verify = (): boolean => {
        calls++;
        return true;
      };
      for (
        const verifier of [
          // One which does not tell its algorithm: it must not verify a JWS
          // of any, nor one of an algorithm of the name which it gives. It
          // is not checked by itself: "alg" of a header is a string, which
          // it is not equal to.
          { verify },
          { alg: undefined, verify },
          { alg: null, verify },
          { alg: 0, verify },
          { alg: true, verify },
          { alg: ["ML-DSA-44"], verify },
          { alg: { alg: "ML-DSA-44" }, verify },
          { alg: { toString: () => "ML-DSA-44" }, verify },
          { alg: new String("ML-DSA-44"), verify },
          { name: "ML-DSA-44", verify },
          "ML-DSA-44",
          verify,
        ]
      ) {
        for (
          const name of [
            "ML-DSA-44",
            "none",
            "undefined",
            "null",
            "0",
            "true",
            "[object Object]",
          ]
        ) {
          await assertRejects(
            () =>
              verifyJws(
                verifier as unknown as JwsVerifier,
                toyJwsOf(alg, JSON.stringify({ alg: name }), payload),
              ),
            JoseError,
            '"alg" must be "',
          );
        }
        // A header without "alg" is not one of a verifier without it.
        for (const json of ["{}", '{"alg":null}', '{"kid":"undefined"}']) {
          await assertRejects(
            () =>
              verifyJws(
                verifier as unknown as JwsVerifier,
                toyJwsOf(alg, json, payload),
              ),
            JoseError,
            '"alg" must be a string',
          );
        }
      }
      // Nor is one whose alg cannot be in a message.
      for (const name of [Symbol("ML-DSA-44"), Object.create(null)]) {
        await assertRejects(
          () =>
            verifyJws(
              { alg: name, verify } as unknown as JwsVerifier,
              toyJwsOf(alg, '{"alg":"ML-DSA-44"}', payload),
            ),
          TypeError,
        );
      }
      // And nothing is verified with no verifier.
      for (const verifier of [undefined, null]) {
        await assertRejects(
          () =>
            verifyJws(
              verifier as unknown as JwsVerifier,
              toyJwsOf(alg, '{"alg":"ML-DSA-44"}', payload),
            ),
          TypeError,
        );
      }
      assertEquals(calls, 0);
    });

    it("should throw for a header with crit", async () => {
      for (
        const crit of [
          '["exp"]',
          '["b64"]',
          "[]",
          "null",
          "false",
          '"exp"',
          "{}",
        ]
      ) {
        await assertNotVerified(
          toyJwsOf(alg, `{"alg":"ML-DSA-44","crit":${crit},"exp":1}`, payload),
          '"crit" is not supported',
        );
      }
    });

    it("should throw for a header with b64 which is not true", async () => {
      // The payload of such a JWS is not encoded (RFC 7797): "hello" would
      // be taken for the three octets which it decodes to.
      for (
        const b64 of ["false", '"false"', '"true"', "0", "1", "null", "{}"]
      ) {
        await assertNotVerified(
          toyJwsOf(alg, `{"alg":"ML-DSA-44","b64":${b64}}`, "hello"),
          '"b64" must be true if present',
        );
      }
      const { header } = await verifyJws(
        toyVerifier(alg),
        toyJwsOf(alg, '{"alg":"ML-DSA-44","b64":true}', payload),
      );
      assertEquals(header.b64, true);
    });

    it("should throw for a signature which is not in base64url", async () => {
      const input = `${encodeText('{"alg":"ML-DSA-44"}')}.${payload}`;
      const sig = referenceEncode(toySignature(utf8(input), alg.sigSize));
      // 2420 octets are 3227 characters, of which the last has two bits
      // which are not a part of them.
      assertEquals(sig.length, 3227);
      for (
        const s of [
          `${sig}=`,
          `${sig.slice(0, -1)}=`,
          `+${sig.slice(1)}`,
          `/${sig.slice(1)}`,
          ` ${sig.slice(1)}`,
          `${sig}\n`,
          `${sig.slice(0, -1)}B`,
          `${sig.slice(0, -1)}_`,
          // one character more than the octets have
          `${sig}AA`,
          ...NOT_BASE64URL,
        ]
      ) {
        await assertNotVerified(
          `${input}.${s}`,
          "the payload and the signature must be in base64url",
        );
      }
    });

    it("should leave the size of the signature to the verifier", async () => {
      // The function knows the size of no signature: the verifier is given
      // the octets which the JWS has, and rejects what is not a signature.
      const input = `${encodeText('{"alg":"ML-DSA-44"}')}.${payload}`;
      for (
        const size of [0, 1, alg.sigSize - 1, alg.sigSize + 1, TOY_65.sigSize]
      ) {
        const sig = randomBytes(size);
        const sigs: Uint8Array[] = [];
        const verifier: JwsVerifier = {
          alg: "ML-DSA-44",
          verify(sig, msg) {
            sigs.push(sig);
            return isEqual(sig, toySignature(msg, alg.sigSize));
          },
        };
        await assertRejects(
          () => verifyJws(verifier, `${input}.${referenceEncode(sig)}`),
          JoseError,
          "the signature is not valid",
        );
        assertEquals(sigs, [sig]);
      }
      // And a signature of any size is one, if the verifier says so.
      for (const size of [1, 64, 70, 100000]) {
        const sig = randomBytes(size);
        const { payload: verified } = await verifyJws(
          { alg: "ML-DSA-44", verify: (s) => isEqual(s, sig) },
          `${input}.${referenceEncode(sig)}`,
        );
        assertEquals(verified, utf8("hello world"));
      }
    });

    it("should throw for a payload which is not in base64url", async () => {
      for (const body of NOT_BASE64URL) {
        await assertNotVerified(
          toyJws(alg, encodeText('{"alg":"ML-DSA-44"}'), body),
          "the payload and the signature must be in base64url",
        );
      }
    });
  });

  describe("decodeJwsHeader", () => {
    it("should give the header of a JWS", async () => {
      const jws = await signJws(toySigner(TOY_44), utf8("a"), {
        header: { kid: "k", typ: "JWT" },
      });
      assertEquals(decodeJwsHeader(jws), {
        alg: "ML-DSA-44",
        kid: "k",
        typ: "JWT",
      });
    });

    it("should check neither the header parameters nor the rest of the JWS", () => {
      for (
        const json of [
          "{}",
          '{"alg":"none"}',
          '{"alg":1,"kid":["k"]}',
          '{"alg":"ML-DSA-44","crit":["b64"],"b64":false}',
        ]
      ) {
        for (const rest of ["..", ".a b.=", ".A.A"]) {
          assertEquals(
            decodeJwsHeader(`${encodeText(json)}${rest}`),
            JSON.parse(json),
          );
        }
      }
    });

    it("should throw for what is not a JWS", () => {
      const header = encodeText('{"alg":"ML-DSA-44"}');
      for (
        const jws of [
          ...NOT_STRINGS,
          "",
          header,
          `${header}.`,
          `${header}...`,
          `${header}.a.b.c.d`,
        ]
      ) {
        assertThrows(
          () => decodeJwsHeader(jws as string),
          JoseError,
          "jws must be a string of three parts",
        );
      }
    });

    it("should throw for a header which is not a JSON object in base64url", () => {
      for (
        const header of [
          "",
          '{"alg":"ML-DSA-44"}',
          `${encodeText('{"alg":"ML-DSA-44"}')}=`,
          encodeText("[]"),
          encodeText("null"),
          encodeText('{"alg":'),
          referenceEncode(new Uint8Array([0x7b, 0x22, 0xff, 0x22, 0x3a, 0x7d])),
          ...NOT_BASE64URL,
        ]
      ) {
        assertThrows(
          () => decodeJwsHeader(`${header}..`),
          JoseError,
          "the header must be a JSON object in base64url",
        );
      }
    });
  });

  describe("RFC 7515, Appendix A", () => {
    it("should verify the JWS of A.1 (HMAC SHA-256)", async () => {
      const jws = "eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9." +
        `${RFC7515_ENCODED_PAYLOAD}.` +
        "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
      const key = await importRfc7515HmacKey();

      assertEquals(decodeJwsHeader(jws), { typ: "JWT", alg: "HS256" });
      const { header, payload } = await verifyJws(
        hmacVerifier(key),
        jws,
      );
      assertEquals(header, { typ: "JWT", alg: "HS256" });
      assertEquals(new TextDecoder().decode(payload), RFC7515_PAYLOAD);

      // With one character of the signature changed.
      await assertRejects(
        () => verifyJws(hmacVerifier(key), jws.replace(".dBjf", ".eBjf")),
        JoseError,
        "the signature is not valid",
      );
    });

    it("should sign what the key of A.1 verifies", async () => {
      const key = await importRfc7515HmacKey();
      const jws = await signJws(hmacSigner(key), utf8(RFC7515_PAYLOAD), {
        header: { typ: "JWT" },
      });
      assertEquals(jws.split(".")[1], RFC7515_ENCODED_PAYLOAD);
      const { header, payload } = await verifyJws(
        hmacVerifier(key),
        jws,
      );
      assertEquals(header, { alg: "HS256", typ: "JWT" });
      assertEquals(new TextDecoder().decode(payload), RFC7515_PAYLOAD);
    });

    it("should verify the JWS of A.3 (ECDSA P-256 SHA-256)", async () => {
      const jws = `eyJhbGciOiJFUzI1NiJ9.${RFC7515_ENCODED_PAYLOAD}.` +
        "DtEhU3ljbEg8L38VWAfUAqOyKAM6-Xx-F4GawxaepmXFCgfTjDxw5djxLa8ISlSApmWQxfKTUJqPP3-Kg6NU1Q";
      const key = await crypto.subtle.importKey(
        "jwk",
        {
          kty: "EC",
          crv: "P-256",
          x: "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU",
          y: "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0",
        },
        { name: "ECDSA", namedCurve: "P-256" },
        false,
        ["verify"],
      );
      const verifier: JwsVerifier = {
        alg: "ES256",
        verify: (sig, msg) =>
          crypto.subtle.verify(
            { name: "ECDSA", hash: "SHA-256" },
            key,
            sig as Uint8Array<ArrayBuffer>,
            msg as Uint8Array<ArrayBuffer>,
          ),
      };
      const { header, payload } = await verifyJws(verifier, jws);
      assertEquals(header, { alg: "ES256" });
      assertEquals(new TextDecoder().decode(payload), RFC7515_PAYLOAD);

      // It is not a JWS of the other algorithm of the examples.
      await assertRejects(
        () => verifyJws({ alg: "HS256", verify: verifier.verify }, jws),
        JoseError,
        '"alg" must be "HS256"',
      );
    });
  });
});
