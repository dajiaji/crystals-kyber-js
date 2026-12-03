/**
 * Libraries under comparison, and the "typical application" entry point
 * source generated for each of them.
 *
 * Each application does one operation with one parameter set, and exports it
 * as an async function named after the role:
 *
 * - keygen: derive a key pair from a seed (or, if the library cannot,
 *           generate one)
 * - encap:  encapsulate to a public key          (ML-KEM, HQC)
 * - decap:  decapsulate with a private key       (ML-KEM, HQC)
 * - sign:   sign a message with a private key    (ML-DSA, SLH-DSA)
 * - verify: verify a signature with a public key (ML-DSA, SLH-DSA)
 */

import { ROLES } from "./suites.ts";
import type { Role, Suite } from "./suites.ts";

export { ROLES };
export type { Role };

export type LibId = "@webpqc" | "@noble/post-quantum" | "@oqs/liboqs-js";

export interface Lib {
  readonly id: LibId;
  /**
   * Whether the keygen application derives the key pair from the seed it is
   * given. Otherwise it generates a random one.
   */
  readonly derivesKeys: boolean;
  /** Whether the library implements the algorithm of the suite. */
  supports(suite: Suite): boolean;
  /** Generates the ESM source of the application entry point. */
  entry(suite: Suite, role: Role): string;
  /** Packages the application depends on for the suite. */
  packages(suite: Suite): string[];
}

const webpqc: Lib = {
  id: "@webpqc",
  derivesKeys: true,
  supports: () => true,
  packages: (suite) => [suite.webpqc("keygen")[0]],
  entry(suite, role) {
    const [pkg, ...names] = suite.webpqc(role);
    const [create, expand] = names;
    // What holds a key is created by an async function, and its operations
    // are async: an encapsulator and a verifier hold a public key, and a
    // decapsulator and a signer a private key. An HQC instance holds no key.
    const keygen = expand === undefined
      ? `export async function keygen(seed) {
  const [pk, sk] = await ${create}(seed);
  return { pk, sk };
}`
      : `export async function keygen(seed) {
  const [pk] = await ${create}(seed);
  const sk = await ${expand}(seed);
  return { pk, sk };
}`;
    const keyless = suite.keyless === true;
    const body: Record<Role, string> = {
      keygen: keyless
        ? `export async function keygen(seed) {
  const ctx = await ${create}();
  const [pk, sk] = ctx.deriveKeyPair(seed);
  return { pk, sk };
}`
        : keygen,
      encap: keyless
        ? `export async function encap(pk) {
  const ctx = await ${create}();
  const [ct, ss] = ctx.encap(pk);
  return { ct, ss };
}`
        : `export async function encap(pk) {
  const encapsulator = await ${create}(pk);
  const [ct, ss] = await encapsulator.encap();
  return { ct, ss };
}`,
      decap: keyless
        ? `export async function decap(ct, sk) {
  const ctx = await ${create}();
  return ctx.decap(ct, sk);
}`
        : `export async function decap(ct, sk) {
  const decapsulator = await ${create}(sk);
  return await decapsulator.decap(ct);
}`,
      sign: `export async function sign(sk, msg) {
  const signer = await ${create}(sk);
  return await signer.sign(msg);
}`,
      verify: `export async function verify(pk, sig, msg) {
  const verifier = await ${create}(pk);
  return await verifier.verify(sig, msg);
}`,
    };
    return `import { ${names.join(", ")} } from "${pkg}";
${body[role]}
`;
  },
};

const noble: Lib = {
  id: "@noble/post-quantum",
  derivesKeys: true,
  supports: (suite) => suite.noble !== undefined,
  // The dependencies (@noble/hashes, @noble/curves) come along with it.
  packages: () => ["@noble/post-quantum"],
  entry(suite, role) {
    if (suite.noble === undefined) {
      throw new Error(`${suite.id}: not implemented by @noble/post-quantum`);
    }
    const [pkg, alg] = suite.noble;
    // Async, as the applications of the other side are.
    const body: Record<Role, string> = {
      keygen: `export async function keygen(seed) {
  const { publicKey, secretKey } = ${alg}.keygen(seed);
  return { pk: publicKey, sk: secretKey };
}`,
      encap: `export async function encap(pk) {
  const { cipherText, sharedSecret } = ${alg}.encapsulate(pk);
  return { ct: cipherText, ss: sharedSecret };
}`,
      decap: `export async function decap(ct, sk) {
  return ${alg}.decapsulate(ct, sk);
}`,
      sign: `export async function sign(sk, msg) {
  return ${alg}.sign(msg, sk);
}`,
      verify: `export async function verify(pk, sig, msg) {
  return ${alg}.verify(sig, msg, pk);
}`,
    };
    return `import { ${alg} } from "${pkg}";
${body[role]}
`;
  },
};

const liboqs: Lib = {
  id: "@oqs/liboqs-js",
  // liboqs-js has no function which derives a key pair from a seed.
  derivesKeys: false,
  supports: (suite) => suite.liboqs !== undefined,
  packages: () => ["@oqs/liboqs-js"],
  entry(suite, role) {
    if (suite.liboqs === undefined) {
      throw new Error(`${suite.id}: not implemented by @oqs/liboqs-js`);
    }
    const [pkg, create] = suite.liboqs;
    // The instance has the WebAssembly module, and a key is given with each
    // message.
    const body: Record<Role, string> = {
      keygen: `export async function keygen() {
  const alg = await ${create}();
  const { publicKey, secretKey } = alg.generateKeyPair();
  return { pk: publicKey, sk: secretKey };
}`,
      encap: `export async function encap(pk) {
  const alg = await ${create}();
  const { ciphertext, sharedSecret } = alg.encapsulate(pk);
  return { ct: ciphertext, ss: sharedSecret };
}`,
      decap: `export async function decap(ct, sk) {
  const alg = await ${create}();
  return alg.decapsulate(ct, sk);
}`,
      sign: `export async function sign(sk, msg) {
  const alg = await ${create}();
  return alg.sign(msg, sk);
}`,
      verify: `export async function verify(pk, sig, msg) {
  const alg = await ${create}();
  return alg.verify(msg, sig, pk);
}`,
    };
    return `import { ${create} } from "${pkg}";
${body[role]}
`;
  },
};

export const LIBS: readonly Lib[] = [webpqc, noble, liboqs];

/** The libraries which implement the algorithm of the suite. */
export function libsOf(suite: Suite): readonly Lib[] {
  return LIBS.filter((lib) => lib.supports(suite));
}
