// The package built by dnt, which dnt.ts copies next to this file.
import {
  type AkpAlgorithm,
  calculateJwkThumbprint,
  decodeJwsHeader,
  exportPrivateJwk,
  exportPublicJwk,
  importPrivateJwk,
  importPublicJwk,
  JoseError,
  ML_DSA_44,
  ML_DSA_65,
  ML_DSA_87,
  ML_KEM_1024,
  ML_KEM_512,
  ML_KEM_768,
  signJws,
  SLH_DSA_SHAKE_128F,
  SLH_DSA_SHAKE_128S,
  SLH_DSA_SHAKE_192F,
  SLH_DSA_SHAKE_192S,
  SLH_DSA_SHAKE_256F,
  SLH_DSA_SHAKE_256S,
  verifyJws,
} from "./jose/mod.js";
// The other entry points of the package, which have the same.
import { exportPublicJwk as exportPublicJwkOfJwkModule } from "./jose/jwk.js";
import { signJws as signJwsOfJwsModule } from "./jose/jws.js";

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

  // exportPublicJwk/importPublicJwk
  const publicJwk = exportPublicJwk(alg, pk);
  if (
    publicJwk.kty !== "AKP" || publicJwk.alg !== alg.alg ||
    publicJwk.pub !== base64url(pk) || "priv" in publicJwk
  ) {
    throw new Error("The JWK of the public key is wrong.");
  }
  const pk2 = importPublicJwk(alg, JSON.parse(JSON.stringify(publicJwk)));
  if (!isEqual(pk2, pk)) {
    throw new Error("The public key of the JWK mismatches.");
  }

  // exportPrivateJwk/importPrivateJwk
  const privateJwk = exportPrivateJwk(alg, pk, sk);
  if (
    privateJwk.kty !== "AKP" || privateJwk.alg !== alg.alg ||
    privateJwk.pub !== base64url(pk) || privateJwk.priv !== base64url(sk)
  ) {
    throw new Error("The JWK of the key pair is wrong.");
  }
  const sk2 = importPrivateJwk(
    alg,
    JSON.parse(JSON.stringify(privateJwk)),
  );
  if (!(sk2 instanceof Uint8Array) || !isEqual(sk2, sk)) {
    throw new Error("The private key of the JWK mismatches.");
  }

  // calculateJwkThumbprint
  if (await calculateJwkThumbprint(alg, pk) !== THUMBPRINTS[alg.alg]) {
    throw new Error("The JWK Thumbprint mismatches.");
  }
  let rejected = false;
  try {
    await calculateJwkThumbprint(alg, pk, { hash: "SHA-1" as "SHA-256" });
  } catch (e: unknown) {
    rejected = e instanceof JoseError;
  }
  if (!rejected) {
    throw new Error("SHA-1 was accepted for the JWK Thumbprint.");
  }

  // the other entry point
  if (exportPublicJwkOfJwkModule !== exportPublicJwk) {
    throw new Error("The entry points do not have the same function.");
  }

  // what is not a key or a JWK of the algorithm
  mustThrow(
    () => exportPublicJwk(alg, pk.subarray(1)),
    "A public key of another size",
  );
  mustThrow(
    () => exportPublicJwk(alg, pk.buffer as unknown as Uint8Array),
    "An ArrayBuffer",
  );
  mustThrow(
    () => importPublicJwk(alg, privateJwk),
    "A key pair as a public key",
  );
  mustThrow(
    () => importPrivateJwk(alg, publicJwk),
    "A public key as a private key",
  );
  mustThrow(
    () => importPublicJwk(alg, { ...publicJwk, alg: "ML-DSA-0" }),
    "A JWK of another algorithm",
  );
  mustThrow(
    () => importPublicJwk(alg, { kty: publicJwk.kty, pub: publicJwk.pub }),
    "A JWK without an algorithm",
  );
  mustThrow(
    () => importPublicJwk(alg, { ...publicJwk, kty: "OKP" }),
    "A JWK of another key type",
  );
  mustThrow(
    () => importPublicJwk(alg, { ...publicJwk, pub: publicJwk.pub + "=" }),
    "A public key with padding",
  );
  mustThrow(
    () =>
      importPublicJwk(alg, {
        ...publicJwk,
        pub: "+" + publicJwk.pub.slice(1),
      }),
    "A public key in base64",
  );
}

// What signs the JWSs of the tests: the name of an algorithm, and the size
// of its signature, which the package does not know.
interface ToyAlgorithm {
  alg: string;
  sigSize: number;
}

// Four of the algorithms which sign.
const JWS_ALGORITHMS: ToyAlgorithm[] = [
  { alg: "ML-DSA-44", sigSize: 2420 },
  { alg: "ML-DSA-65", sigSize: 3309 },
  { alg: "ML-DSA-87", sigSize: 4627 },
  { alg: "SLH-DSA-SHAKE-128s", sigSize: 7856 },
];

// SHA-256 of the JWS of the payload 00 01 02 ... ff with "kid" of "鍵" and the
// signature of toySignature() below, computed with another implementation.
const JWS_DIGESTS: Record<string, string> = {
  "ML-DSA-44": "A3WH9e4uhom0FAZ7RCTHF_CvT66iJPEH-JlcwIXG4EM",
  "ML-DSA-65": "BtmguZyEgxkaqPAvRjeFrTKQG99mVxZESQFUS8DXszk",
  "ML-DSA-87": "lZxTsXPHbqODToQ4F6NJY1anewrGtr10IKhH-mzirzs",
  "SLH-DSA-SHAKE-128s": "LqoeoeoGS1w2KJdoJjOLXFdpmO9NSQ3Nj96NQbDIstA",
};

const utf8 = (text: string): Uint8Array => new TextEncoder().encode(text);

async function sha256(octets: Uint8Array): Promise<Uint8Array> {
  return new Uint8Array(
    await crypto.subtle.digest(
      "SHA-256",
      octets as Uint8Array<ArrayBuffer>,
    ),
  );
}

// A signature of no algorithm, which the functions for JWS do not need: the
// hash of the message, repeated to the size of a signature of the algorithm.
async function toySignature(
  msg: Uint8Array,
  size: number,
): Promise<Uint8Array> {
  const digest = await sha256(msg);
  const sig = new Uint8Array(size);
  for (let i = 0; i < size; i++) {
    sig[i] = digest[i % 32] ^ (i & 0xff);
  }
  return sig;
}

async function mustReject(
  fn: () => Promise<unknown>,
  what: string,
): Promise<void> {
  try {
    await fn();
  } catch (e: unknown) {
    if (e instanceof JoseError && e.name === "JoseError") {
      return;
    }
    throw new Error(`${what} was rejected with another error.`);
  }
  throw new Error(`${what} was accepted.`);
}

async function testJws(
  alg: ToyAlgorithm,
): Promise<void> {
  const signer = {
    alg: alg.alg,
    sign: (msg: Uint8Array) => toySignature(msg, alg.sigSize),
  };
  const verifier = {
    alg: alg.alg,
    verify: async (sig: Uint8Array, msg: Uint8Array) =>
      isEqual(sig, await toySignature(msg, alg.sigSize)),
  };
  const payload = new Uint8Array(256);
  for (let i = 0; i < payload.length; i++) {
    payload[i] = i;
  }

  // signJws
  const jws = await signJws(signer, payload, { header: { kid: "鍵" } });
  if (base64url(await sha256(utf8(jws))) !== JWS_DIGESTS[alg.alg]) {
    throw new Error("The JWS is wrong.");
  }

  // decodeJwsHeader
  const unverified = decodeJwsHeader(jws);
  if (unverified.alg !== alg.alg || unverified.kid !== "鍵") {
    throw new Error("The header of the JWS is wrong.");
  }

  // verifyJws
  const verified = await verifyJws(verifier, jws);
  if (
    verified.header.alg !== alg.alg || verified.header.kid !== "鍵" ||
    !(verified.payload instanceof Uint8Array) ||
    !isEqual(verified.payload, payload)
  ) {
    throw new Error("The JWS which is verified is wrong.");
  }

  // A JWS of the payload and the signature above for another header, so that
  // nothing but the header is wrong with it.
  const [header, body, sig] = jws.split(".");
  const jwsOf = async (octets: Uint8Array): Promise<string> => {
    const input = `${base64url(octets)}.${body}`;
    const s = await toySignature(utf8(input), alg.sigSize);
    return `${input}.${base64url(s)}`;
  };
  const json = `{"alg":"${alg.alg}"}`;
  for (const text of [json, ` {\r\n "alg" : "${alg.alg}" }\n`]) {
    const other = await verifyJws(verifier, await jwsOf(utf8(text)));
    if (other.header.alg !== alg.alg || !isEqual(other.payload, payload)) {
      throw new Error("The JWS of another header is wrong.");
    }
  }

  // what is not a JWS of the algorithm
  const withKid = utf8(`{"alg":"${alg.alg}","kid":"k"}`);
  const notUtf8 = withKid.slice();
  notUtf8[notUtf8.length - 3] = 0xff;
  const withBom = new Uint8Array(3 + withKid.length);
  withBom.set([0xef, 0xbb, 0xbf]);
  withBom.set(withKid, 3);
  const rejected: [string, string][] = [
    ["A JWS of another payload", `${header}.B${body.slice(1)}.${sig}`],
    ["A JWS of two parts", `${header}.${body}`],
    ["A JWS of four parts", `${jws}.`],
    ["A JWS of another algorithm", await jwsOf(utf8('{"alg":"none"}'))],
    ["A JWS without an algorithm", await jwsOf(utf8('{"kid":"k"}'))],
    [
      "A JWS with crit",
      await jwsOf(utf8(`{"alg":"${alg.alg}","crit":["exp"],"exp":1}`)),
    ],
    [
      "A JWS of a payload which is not encoded",
      await jwsOf(utf8(`{"alg":"${alg.alg}","b64":false}`)),
    ],
    ["A header which is not UTF-8", await jwsOf(notUtf8)],
    ["A header with a byte order mark", await jwsOf(withBom)],
    ["A header which is not an object", await jwsOf(utf8(`[${json}]`))],
    ["A header which is not JSON", await jwsOf(utf8(json.slice(1)))],
    ["A header which is not encoded", `${json}.${body}.${sig}`],
    ["A signature with padding", `${jws}=`],
    ["A signature of another size", jws.slice(0, -4)],
    ["A payload in base64", `${header}.+${body.slice(1)}.${sig}`],
  ];
  for (const [what, value] of rejected) {
    await mustReject(() => verifyJws(verifier, value), what);
  }
  await mustReject(
    () => verifyJws({ alg: alg.alg, verify: () => false }, jws),
    "A signature which is not valid",
  );
  // The algorithm is the one of the verifier, and of the signer.
  await mustReject(
    () => verifyJws({ alg: "none", verify: () => true }, jws),
    "A JWS for a verifier of another algorithm",
  );
  await mustReject(
    () => verifyJws({ verify: () => true } as never, jws),
    "A JWS for a verifier without an algorithm",
  );
  await mustReject(
    () => signJws({ sign: signer.sign } as never, payload),
    "A payload for a signer without an algorithm",
  );
  await mustReject(
    () =>
      signJws(
        {
          alg: alg.alg,
          sign: async (msg: Uint8Array) =>
            (await toySignature(msg, alg.sigSize))
              .buffer as unknown as Uint8Array,
        },
        payload,
      ),
    "A signature which is an ArrayBuffer",
  );
  await mustReject(
    () => signJws(signer, payload.buffer as unknown as Uint8Array),
    "A payload which is an ArrayBuffer",
  );
  await mustReject(
    () => signJws(signer, payload, { header: { b64: false } }),
    "A header of a payload which is not encoded",
  );
  try {
    decodeJwsHeader(`${header}.${body}`);
  } catch (e: unknown) {
    if (e instanceof JoseError) {
      return;
    }
  }
  throw new Error("The header of what is not a JWS was decoded.");
}

export async function testServer(request: Request): Promise<Response> {
  const url = new URL(request.url);

  const suite = SUITES[url.pathname];
  if (suite === undefined && url.pathname !== "/jws") {
    return new Response("ng: invalid path", { status: 404 });
  }
  try {
    if (suite === undefined) {
      // the other entry point
      if (signJwsOfJwsModule !== signJws) {
        throw new Error("The entry points do not have the same function.");
      }
      for (const alg of JWS_ALGORITHMS) {
        await testJws(alg);
      }
    }
    for (const alg of suite ?? []) {
      await testAlgorithm(alg);
    }
  } catch (e: unknown) {
    return new Response("ng: " + (e as Error).message);
  }
  return new Response("ok");
}
