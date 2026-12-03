// The package built by dnt, which dnt.ts copies next to this file.
import {
  createSlhDsaShake128fSigner,
  createSlhDsaShake128fVerifier,
  createSlhDsaShake128sSigner,
  createSlhDsaShake128sVerifier,
  createSlhDsaShake192fSigner,
  createSlhDsaShake192fVerifier,
  createSlhDsaShake192sSigner,
  createSlhDsaShake192sVerifier,
  createSlhDsaShake256fSigner,
  createSlhDsaShake256fVerifier,
  createSlhDsaShake256sSigner,
  createSlhDsaShake256sVerifier,
  deriveSlhDsaShake128fKeyPair,
  deriveSlhDsaShake128sKeyPair,
  deriveSlhDsaShake192fKeyPair,
  deriveSlhDsaShake192sKeyPair,
  deriveSlhDsaShake256fKeyPair,
  deriveSlhDsaShake256sKeyPair,
  generateSlhDsaShake128fKeyPair,
  generateSlhDsaShake128sKeyPair,
  generateSlhDsaShake192fKeyPair,
  generateSlhDsaShake192sKeyPair,
  generateSlhDsaShake256fKeyPair,
  generateSlhDsaShake256sKeyPair,
  type SlhDsaCreateOptions,
  type SlhDsaSignerInterface,
  type SlhDsaVerifierInterface,
} from "./slhdsa/mod.js";

function compare(x: Uint8Array, y: Uint8Array): boolean {
  if (x.length != y.length) {
    return false;
  }
  const v = new Uint8Array([0]);
  for (let i = 0; i < x.length; i++) {
    v[0] |= x[i] ^ y[i];
  }
  const z = new Uint8Array([0]);
  z[0] = ~(v[0] ^ z[0]);
  z[0] &= z[0] >> 4;
  z[0] &= z[0] >> 2;
  z[0] &= z[0] >> 1;
  return z[0] === 1 ? true : false;
}

const SUITES = {
  "/shake128s": [
    generateSlhDsaShake128sKeyPair,
    deriveSlhDsaShake128sKeyPair,
    createSlhDsaShake128sSigner,
    createSlhDsaShake128sVerifier,
  ],
  "/shake128f": [
    generateSlhDsaShake128fKeyPair,
    deriveSlhDsaShake128fKeyPair,
    createSlhDsaShake128fSigner,
    createSlhDsaShake128fVerifier,
  ],
  "/shake192s": [
    generateSlhDsaShake192sKeyPair,
    deriveSlhDsaShake192sKeyPair,
    createSlhDsaShake192sSigner,
    createSlhDsaShake192sVerifier,
  ],
  "/shake192f": [
    generateSlhDsaShake192fKeyPair,
    deriveSlhDsaShake192fKeyPair,
    createSlhDsaShake192fSigner,
    createSlhDsaShake192fVerifier,
  ],
  "/shake256s": [
    generateSlhDsaShake256sKeyPair,
    deriveSlhDsaShake256sKeyPair,
    createSlhDsaShake256sSigner,
    createSlhDsaShake256sVerifier,
  ],
  "/shake256f": [
    generateSlhDsaShake256fKeyPair,
    deriveSlhDsaShake256fKeyPair,
    createSlhDsaShake256fSigner,
    createSlhDsaShake256fVerifier,
  ],
} as Record<
  string,
  [
    () => Promise<[Uint8Array, Uint8Array]>,
    (seed: Uint8Array) => Promise<[Uint8Array, Uint8Array]>,
    (
      sk: Uint8Array,
      opts?: SlhDsaCreateOptions,
    ) => Promise<SlhDsaSignerInterface>,
    (
      pk: Uint8Array,
      opts?: SlhDsaCreateOptions,
    ) => Promise<SlhDsaVerifierInterface>,
  ] | undefined
>;

export async function testServer(request: Request): Promise<Response> {
  const url = new URL(request.url);

  const suite = SUITES[url.pathname];
  if (suite === undefined) {
    return new Response("ng: invalid path", { status: 404 });
  }
  const [generateKeyPair, deriveKeyPair, createSigner, createVerifier] = suite;
  try {
    // generateKeyPair/sign/verify with a context string. There is only one
    // signature, as signing takes seconds with the "s" parameter sets.
    const [pk, sk] = await generateKeyPair();
    const signer = await createSigner(sk);
    const msg = new TextEncoder().encode("hello world");
    const context = new TextEncoder().encode("context");
    const sig = await signer.sign(msg, { context });
    signer.destroy();
    const verifier = await createVerifier(pk);
    if (!(await verifier.verify(sig, msg, { context }))) {
      throw new Error("The signature was rejected.");
    }
    if (
      await verifier.verify(sig, new TextEncoder().encode("hello world!"), {
        context,
      })
    ) {
      throw new Error("The signature was accepted for another message.");
    }
    if (await verifier.verify(sig, msg)) {
      throw new Error("The signature was accepted without its context.");
    }

    // The option useWebCrypto: the signature is also verified without the
    // Web Cryptography API, and with it where the runtime has SLH-DSA.
    for (const useWebCrypto of [false, true]) {
      const other = await createVerifier(pk, { useWebCrypto });
      if (
        !(await other.verify(sig, msg, { context })) ||
        await other.verify(sig, msg)
      ) {
        throw new Error(
          `The verification failed with useWebCrypto: ${useWebCrypto}.`,
        );
      }
    }

    // deriveKeyPair: the first three quarters of a private key are the seed
    // which it is derived from (SK.seed || SK.prf || PK.seed).
    const [dPk, dSk] = await deriveKeyPair(sk.slice(0, sk.length / 4 * 3));
    if (!compare(dPk, pk) || !compare(dSk, sk)) {
      throw new Error("The derived keypair mismatches the generated one.");
    }
  } catch (e: unknown) {
    return new Response("ng: " + (e as Error).message);
  }
  return new Response("ok");
}
