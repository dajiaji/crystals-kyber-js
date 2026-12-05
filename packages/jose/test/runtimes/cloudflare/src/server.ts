// The package built by dnt, which dnt.ts copies next to this file.
import {
  type AkpAlgorithm,
  JoseError,
  jwkThumbprint,
  keyPairToJwk,
  ML_DSA_44,
  ML_DSA_65,
  ML_DSA_87,
  ML_KEM_1024,
  ML_KEM_512,
  ML_KEM_768,
  privateKeyFromJwk,
  publicKeyFromJwk,
  publicKeyToJwk,
  SLH_DSA_SHAKE_128F,
  SLH_DSA_SHAKE_128S,
  SLH_DSA_SHAKE_192F,
  SLH_DSA_SHAKE_192S,
  SLH_DSA_SHAKE_256F,
  SLH_DSA_SHAKE_256S,
} from "./jose/mod.js";
// The other entry point of the package, which has the same.
import { publicKeyToJwk as publicKeyToJwkOfJwkModule } from "./jose/jwk.js";

const SUITES: Record<string, AkpAlgorithm[]> = {
  "/mldsa": [ML_DSA_44, ML_DSA_65, ML_DSA_87],
  "/mlkem": [ML_KEM_512, ML_KEM_768, ML_KEM_1024],
  "/slhdsa": [
    SLH_DSA_SHAKE_128S,
    SLH_DSA_SHAKE_128F,
    SLH_DSA_SHAKE_192S,
    SLH_DSA_SHAKE_192F,
    SLH_DSA_SHAKE_256S,
    SLH_DSA_SHAKE_256F,
  ],
};

// The JWK Thumbprint (SHA-256) of the public key 00 01 02 ... of each
// algorithm, computed with another implementation.
const THUMBPRINTS: Record<string, string> = {
  "ML-DSA-44": "wBkjblZPVwQAu78zjzmmzlmeARxGIq0ocMFINJe41ZE",
  "ML-DSA-65": "u0JcdAyiIOVlMstYWc-w2n2RJ437Y3-WbE4QfBHG35U",
  "ML-DSA-87": "YWtiPiH65vOi1ke4eiadV96Ht1JvrhpoHp09MoPlDl8",
  "ML-KEM-512": "TCBiQyMqgTfjJfsrZKcRph6FqoEwlnOR9BW0Dw7FNJE",
  "ML-KEM-768": "ArAxB2T_ZGkhnOIaXSq7IILy6NzKQ_eh3Kf7qMmfD68",
  "ML-KEM-1024": "yU6ry63iFIn1m4gKjWLB-UkX3aA6k9-jQpSZmNVKJ5o",
  "SLH-DSA-SHAKE-128s": "NL2H6NvKXBMuVH8z_ZYY8HwxMo1ztBAMoHQxtIUwPoA",
  "SLH-DSA-SHAKE-128f": "L6I0LwF2shOWzZDJrzWW-WhkNP3XnyoJNDs55i8KJ_4",
  "SLH-DSA-SHAKE-192s": "kh3HEb0t4lKowcSTbuUg_dnTA2sf02j8J60axjKkD6Q",
  "SLH-DSA-SHAKE-192f": "NM7_a4wKFaNhzhas1HJytKnzkdXV685U__eV9KLvwO8",
  "SLH-DSA-SHAKE-256s": "j5rY2rm3h1u4TSCFTYvmFL2g7hgYWPD5JWC765w7Khk",
  "SLH-DSA-SHAKE-256f": "lbi8GxRgVHzGvzRWEYTvXlDeC8_e73DtqFJK1cNsAYU",
};

function isEqual(x: Uint8Array, y: Uint8Array): boolean {
  if (x.length !== y.length) {
    return false;
  }
  for (let i = 0; i < x.length; i++) {
    if (x[i] !== y[i]) {
      return false;
    }
  }
  return true;
}

// base64url without padding, by the encoder of the runtime.
function base64url(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=/g, "");
}

function mustThrow(fn: () => unknown, what: string): void {
  try {
    fn();
  } catch (e: unknown) {
    if (e instanceof JoseError && e.name === "JoseError") {
      return;
    }
    throw new Error(`${what} was rejected with another error.`);
  }
  throw new Error(`${what} was accepted.`);
}

async function testAlgorithm(alg: AkpAlgorithm): Promise<void> {
  const pk = new Uint8Array(alg.pubSize);
  for (let i = 0; i < pk.length; i++) {
    pk[i] = i & 0xff;
  }
  const sk = new Uint8Array(alg.privSize);
  crypto.getRandomValues(sk);

  // publicKeyToJwk/publicKeyFromJwk
  const publicJwk = publicKeyToJwk(alg, pk);
  if (
    publicJwk.kty !== "AKP" || publicJwk.alg !== alg.alg ||
    publicJwk.pub !== base64url(pk) || "priv" in publicJwk
  ) {
    throw new Error("The JWK of the public key is wrong.");
  }
  const pk2 = publicKeyFromJwk(alg, JSON.parse(JSON.stringify(publicJwk)));
  if (!isEqual(pk2, pk)) {
    throw new Error("The public key of the JWK mismatches.");
  }

  // keyPairToJwk/privateKeyFromJwk
  const privateJwk = keyPairToJwk(alg, pk, sk);
  if (
    privateJwk.kty !== "AKP" || privateJwk.alg !== alg.alg ||
    privateJwk.pub !== base64url(pk) || privateJwk.priv !== base64url(sk)
  ) {
    throw new Error("The JWK of the key pair is wrong.");
  }
  const sk2 = privateKeyFromJwk(alg, JSON.parse(JSON.stringify(privateJwk)));
  if (!(sk2 instanceof Uint8Array) || !isEqual(sk2, sk)) {
    throw new Error("The private key of the JWK mismatches.");
  }

  // jwkThumbprint
  if (await jwkThumbprint(alg, pk) !== THUMBPRINTS[alg.alg]) {
    throw new Error("The JWK Thumbprint mismatches.");
  }
  let rejected = false;
  try {
    await jwkThumbprint(alg, pk, { hash: "SHA-1" as "SHA-256" });
  } catch (e: unknown) {
    rejected = e instanceof JoseError;
  }
  if (!rejected) {
    throw new Error("SHA-1 was accepted for the JWK Thumbprint.");
  }

  // the other entry point
  if (publicKeyToJwkOfJwkModule !== publicKeyToJwk) {
    throw new Error("The entry points do not have the same function.");
  }

  // what is not a key or a JWK of the algorithm
  mustThrow(
    () => publicKeyToJwk(alg, pk.subarray(1)),
    "A public key of another size",
  );
  mustThrow(
    () => publicKeyToJwk(alg, pk.buffer as unknown as Uint8Array),
    "An ArrayBuffer",
  );
  mustThrow(
    () => publicKeyFromJwk(alg, privateJwk),
    "A key pair as a public key",
  );
  mustThrow(
    () => privateKeyFromJwk(alg, publicJwk),
    "A public key as a private key",
  );
  mustThrow(
    () => publicKeyFromJwk(alg, { ...publicJwk, alg: "ML-DSA-0" }),
    "A JWK of another algorithm",
  );
  mustThrow(
    () => publicKeyFromJwk(alg, { kty: publicJwk.kty, pub: publicJwk.pub }),
    "A JWK without an algorithm",
  );
  mustThrow(
    () => publicKeyFromJwk(alg, { ...publicJwk, kty: "OKP" }),
    "A JWK of another key type",
  );
  mustThrow(
    () => publicKeyFromJwk(alg, { ...publicJwk, pub: publicJwk.pub + "=" }),
    "A public key with padding",
  );
  mustThrow(
    () =>
      publicKeyFromJwk(alg, {
        ...publicJwk,
        pub: "+" + publicJwk.pub.slice(1),
      }),
    "A public key in base64",
  );
}

export async function testServer(request: Request): Promise<Response> {
  const url = new URL(request.url);

  const suite = SUITES[url.pathname];
  if (suite === undefined) {
    return new Response("ng: invalid path", { status: 404 });
  }
  try {
    for (const alg of suite) {
      await testAlgorithm(alg);
    }
  } catch (e: unknown) {
    return new Response("ng: " + (e as Error).message);
  }
  return new Response("ok");
}
