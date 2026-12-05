// Checks that an application bundles only what it uses of the package.
//
// Each file in ./entries is an application which uses one thing. It is
// bundled and minified with `deno bundle`, and the bundle is searched for
// what tells the parts of the package apart. It is not one of the tests which
// dnt runs on Node.js (test/*.test.ts), as it runs Deno.

import { assertEquals, assertMatch } from "@std/assert";
import { describe, it } from "@std/testing/bdd";

import { ALGORITHMS } from "../utils.ts";

/** The parts of the package, by a string which only the part has. */
const PARTS = {
  /** src/errors.ts */
  error: "JoseError",
  /** src/base64url/encode.ts */
  encoder: "TextDecoder",
  /** src/base64url/decode.ts */
  decoder: "charCodeAt",
  /** src/bytes.ts */
  bytes: "getOwnPropertyDescriptor",
  /** The check of "kty" and "alg" in src/jwk/decode.ts */
  akp: '"kty" must be',
  /** src/jwk/thumbprint.ts */
  thumbprint: "digest",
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

const ENTRIES: Entry[] = [
  {
    name: "algorithm",
    parts: [],
    algorithms: ["ML-KEM-768"],
    maxSize: 90,
  },
  {
    name: "publicKeyFromJwk",
    parts: ["error", "decoder", "akp"],
    algorithms: ["ML-DSA-65"],
    maxSize: 1250,
  },
  {
    name: "privateKeyFromJwk",
    parts: ["error", "decoder", "akp"],
    algorithms: ["ML-DSA-65"],
    maxSize: 1200,
  },
  {
    name: "publicKeyToJwk",
    parts: ["error", "encoder", "bytes"],
    algorithms: ["ML-DSA-65"],
    maxSize: 980,
  },
  {
    name: "keyPairToJwk",
    parts: ["error", "encoder", "bytes"],
    algorithms: ["ML-DSA-65"],
    maxSize: 1030,
  },
  {
    name: "jwkThumbprint",
    parts: ["error", "encoder", "bytes", "thumbprint"],
    algorithms: ["ML-DSA-65"],
    maxSize: 1400,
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
