// Checks that an application bundles only what it uses of the package.
//
// Each file in ./entries is an application which uses one thing. It is
// bundled and minified with `deno bundle`, and the bundle is searched for
// what tells the parts of the package apart. It is not one of the tests which
// dnt runs on Node.js (test/*.test.ts), as it runs Deno.

import { assertEquals, assertMatch } from "@std/assert";
import { describe, it } from "@std/testing/bdd";

import { ALGORITHMS } from "../utils.ts";

/**
 * The parts of the package, by a string which only the part has in a bundle
 * which is minified: a message, or a name which a minifier does not change.
 */
const PARTS = {
  /** src/errors.ts */
  error: "JoseError",
  /** src/base64url/encode.ts, which makes a string of the characters. */
  encoder: "TextDecoder()",
  /** src/base64url/decode.ts */
  decoder: "charCodeAt",
  /** src/bytes.ts */
  bytes: "getOwnPropertyDescriptor",
  /** src/alg.ts */
  alg: '"alg" must be "$',
  /** The check of "kty" in src/jwk/decode.ts */
  akp: '"kty" must be',
  /** src/jwk/thumbprint.ts */
  thumbprint: "digest",
  /** src/jws/b64.ts */
  b64: "b64",
  /** src/jws/parse.ts */
  jwsParser: "three parts",
  /** src/jws/sign.ts */
  jwsSigner: "payload must be a Uint8Array",
  /** src/jws/verify.ts */
  jwsVerifier: "is not valid",
} as const;

type Part = keyof typeof PARTS;

interface Entry {
  /** The name of the file in ./entries, without the extension. */
  name: string;
  /** The parts which the application uses, and no others. */
  parts: Part[];
  /** The algorithms which the application names, and no others. */
  algorithms: string[];
  /**
   * The size which the bundle must not exceed, in bytes: about 15% over what
   * it is. Raise it only for a change which is meant to add to the bundle.
   */
  maxSize: number;
}

/** What reads a JWK. */
const JWK_READER: Part[] = ["error", "decoder", "alg", "akp"];
/** What writes a JWK. */
const JWK_WRITER: Part[] = ["error", "encoder", "bytes"];
/** What signs a JWS. */
const JWS_SIGNER: Part[] = ["error", "encoder", "bytes", "b64", "jwsSigner"];
/** What verifies a JWS. */
const JWS_VERIFIER: Part[] = [
  "error",
  "decoder",
  "alg",
  "b64",
  "jwsParser",
  "jwsVerifier",
];

const ENTRIES: Entry[] = [
  {
    name: "algorithm",
    parts: [],
    algorithms: ["ML-KEM-768"],
    maxSize: 90,
  },
  {
    name: "importPublicJwk",
    parts: JWK_READER,
    algorithms: ["ML-DSA-65"],
    maxSize: 1250,
  },
  {
    name: "importPrivateJwk",
    parts: JWK_READER,
    algorithms: ["ML-DSA-65"],
    maxSize: 1200,
  },
  {
    name: "exportPublicJwk",
    parts: JWK_WRITER,
    algorithms: ["ML-DSA-65"],
    maxSize: 980,
  },
  {
    name: "exportPrivateJwk",
    parts: JWK_WRITER,
    algorithms: ["ML-DSA-65"],
    maxSize: 1030,
  },
  {
    name: "calculateJwkThumbprint",
    parts: [...JWK_WRITER, "thumbprint"],
    algorithms: ["ML-DSA-65"],
    maxSize: 1400,
  },
  {
    // No algorithm: the signer has the name of its own.
    name: "signJws",
    parts: JWS_SIGNER,
    algorithms: [],
    maxSize: 1530,
  },
  {
    // No algorithm: the verifier has the name of its own.
    name: "verifyJws",
    parts: JWS_VERIFIER,
    algorithms: [],
    maxSize: 1720,
  },
  {
    // No algorithm: the header is read before a key is chosen.
    name: "decodeJwsHeader",
    parts: ["error", "decoder", "jwsParser"],
    algorithms: [],
    maxSize: 1040,
  },
  {
    // importPrivateJwk and signJws: the algorithm is the one of the JWK.
    name: "jwsSigner",
    parts: [...new Set([...JWK_READER, ...JWS_SIGNER])],
    algorithms: ["ML-DSA-65"],
    maxSize: 2680,
  },
  {
    // decodeJwsHeader, importPublicJwk and verifyJws, which share what
    // decodes.
    name: "jwsVerifier",
    parts: [...new Set([...JWK_READER, ...JWS_VERIFIER])],
    algorithms: ["ML-DSA-65"],
    maxSize: 2420,
  },
];

/** Bundles and minifies an application in ./entries. */
async function bundle(name: string): Promise<string> {
  const { success, stdout, stderr } = await new Deno.Command("deno", {
    args: [
      "bundle",
      "--minify",
      "--platform",
      "browser",
      `${import.meta.dirname}/entries/${name}.ts`,
    ],
    stdout: "piped",
    stderr: "piped",
  }).output();
  if (!success) {
    throw new Error(new TextDecoder().decode(stderr));
  }
  return new TextDecoder().decode(stdout).trim();
}

describe("Tree shaking", () => {
  it("should leave nothing of the package which is imported for nothing", async () => {
    // No module of the package does anything when it is loaded.
    assertEquals(await bundle("none"), "");
  });

  ENTRIES.forEach((entry) =>
    describe(entry.name, () => {
      it("should bundle only what it uses", async () => {
        const code = await bundle(entry.name);

        for (const [part, marker] of Object.entries(PARTS)) {
          assertEquals(
            code.includes(marker),
            entry.parts.includes(part as Part),
            `${part} (${marker})`,
          );
        }
        for (const { name } of ALGORITHMS) {
          assertEquals(
            code.includes(`"${name}"`),
            entry.algorithms.includes(name),
            name,
          );
        }
        assertEquals(
          code.length <= entry.maxSize,
          true,
          `${code.length} bytes > ${entry.maxSize} bytes`,
        );
      });
    })
  );

  it("should bundle only an algorithm for an algorithm", async () => {
    // A literal, and neither a function nor a class.
    assertMatch(
      await bundle("algorithm"),
      /^(var|let|const) (\w+)=\{alg:"ML-KEM-768",pubSize:1184,privSize:64\};export\{\2 as ML_KEM_768\};?$/,
    );
  });

  it("should tell all the parts and the algorithms in the whole package", async () => {
    // What the checks above look for is there to be found.
    const code = await bundle("all");
    for (const [part, marker] of Object.entries(PARTS)) {
      assertEquals(code.includes(marker), true, part);
    }
    for (const { name } of ALGORITHMS) {
      assertEquals(code.includes(`"${name}"`), true, name);
    }
  });
});
