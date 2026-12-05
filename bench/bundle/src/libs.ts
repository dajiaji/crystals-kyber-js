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
 * - sign:   sign a message with a private key    (ML-DSA, SLH-DSA, FN-DSA)
 * - verify: verify a signature with a public key (ML-DSA, SLH-DSA, FN-DSA)
 */

import { ROLES } from "./suites.ts";
import type { Role, Suite } from "./suites.ts";

export { ROLES };
export type { Role };

export type LibId =
  | "@webpqc"
  | "@noble/post-quantum"
  | "@oqs/liboqs-js"
  | "webcrypto";

export interface Lib {
  readonly id: LibId;
  /**
   * Whether the keygen application derives the key pair from the seed it is
   * given. Otherwise it generates a random one.
   */
  readonly derivesKeys: boolean;
  /**
   * Whether the private key of the key pair which the keygen application
   * derives is the seed, which its decap and sign applications then take,
   * and not the private key which the others derive from it.
   */
  readonly privateKeyIsSeed?: boolean;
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
    // decapsulator and a signer a private key.
    const body: Record<Role, string> = {
      keygen: expand === undefined
        ? `export async function keygen(seed) {
  const [pk, sk] = await ${create}(seed);
  return { pk, sk };
}`
        : `export async function keygen(seed) {
  const [pk] = await ${create}(seed);
  const sk = await ${expand}(seed);
  return { pk, sk };
}`,
      encap: `export async function encap(pk) {
  const encapsulator = await ${create}(pk);
  const [ct, ss] = await encapsulator.encap();
  return { ct, ss };
}`,
      decap: `export async function decap(ct, sk) {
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

/**
 * The Web Cryptography API of the runtime, without a library: see
 * `Suite.webcrypto`. A private key is imported from the seed (`raw-seed`),
 * which is the form that the API has for ML-KEM and ML-DSA, and the public
 * key is the one of the private key (`getPublicKey()`).
 */
const webcrypto: Lib = {
  id: "webcrypto",
  derivesKeys: true,
  privateKeyIsSeed: true,
  supports: (suite) => suite.webcrypto !== undefined,
  packages: () => [],
  entry(suite, role) {
    if (suite.webcrypto === undefined) {
      throw new Error(
        `${suite.id}: not measured with the Web Cryptography API`,
      );
    }
    const alg = JSON.stringify({ name: suite.webcrypto });
    const kem = suite.kind === "kem";
    const priv = JSON.stringify(kem ? ["decapsulateBits"] : ["sign"]);
    const pub = JSON.stringify(kem ? ["encapsulateBits"] : ["verify"]);
    const body: Record<Role, string> = {
      keygen: `export async function keygen(seed) {
  const sk = await crypto.subtle.importKey("raw-seed", seed, ${alg}, false, ${priv});
  const pk = await crypto.subtle.getPublicKey(sk, ${pub});
  return { pk: new Uint8Array(await crypto.subtle.exportKey("raw-public", pk)), sk: seed };
}`,
      encap: `export async function encap(pk) {
  const key = await crypto.subtle.importKey("raw-public", pk, ${alg}, false, ${pub});
  const { ciphertext, sharedKey } = await crypto.subtle.encapsulateBits(${alg}, key);
  return { ct: new Uint8Array(ciphertext), ss: new Uint8Array(sharedKey) };
}`,
      decap: `export async function decap(ct, sk) {
  const key = await crypto.subtle.importKey("raw-seed", sk, ${alg}, false, ${priv});
  return new Uint8Array(await crypto.subtle.decapsulateBits(${alg}, key, ct));
}`,
      sign: `export async function sign(sk, msg) {
  const key = await crypto.subtle.importKey("raw-seed", sk, ${alg}, false, ${priv});
  return new Uint8Array(await crypto.subtle.sign(${alg}, key, msg));
}`,
      verify: `export async function verify(pk, sig, msg) {
  const key = await crypto.subtle.importKey("raw-public", pk, ${alg}, false, ${pub});
  return await crypto.subtle.verify(${alg}, key, sig, msg);
}`,
    };
    return `${body[role]}
`;
  },
};

export const LIBS: readonly Lib[] = [webpqc, noble, liboqs, webcrypto];

/** The libraries which implement the algorithm of the suite. */
export function libsOf(suite: Suite): readonly Lib[] {
  return LIBS.filter((lib) => lib.supports(suite));
}
