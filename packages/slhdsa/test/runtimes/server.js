import {
  createSlhDsaShake128sSigner,
  createSlhDsaShake128sVerifier,
  createSlhDsaShake128fSigner,
  createSlhDsaShake128fVerifier,
  createSlhDsaShake192sSigner,
  createSlhDsaShake192sVerifier,
  createSlhDsaShake192fSigner,
  createSlhDsaShake192fVerifier,
  createSlhDsaShake256sSigner,
  createSlhDsaShake256sVerifier,
  createSlhDsaShake256fSigner,
  createSlhDsaShake256fVerifier,
} from "./slhdsa.js";

function compare(x, y) {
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
  "/shake128s": [createSlhDsaShake128sSigner, createSlhDsaShake128sVerifier],
  "/shake128f": [createSlhDsaShake128fSigner, createSlhDsaShake128fVerifier],
  "/shake192s": [createSlhDsaShake192sSigner, createSlhDsaShake192sVerifier],
  "/shake192f": [createSlhDsaShake192fSigner, createSlhDsaShake192fVerifier],
  "/shake256s": [createSlhDsaShake256sSigner, createSlhDsaShake256sVerifier],
  "/shake256f": [createSlhDsaShake256fSigner, createSlhDsaShake256fVerifier],
};

export async function testServer(request) {
  const url = new URL(request.url);

  const suite = SUITES[url.pathname];
  if (suite === undefined) {
    return new Response("ng: invalid path", { status: 404 });
  }
  const [createSigner, createVerifier] = suite;
  try {
    // generateKeyPair/sign/verify with a context string. There is only one
    // signature, as signing takes seconds with the "s" parameter sets.
    const signer = await createSigner();
    const [pk, sk] = signer.generateKeyPair();
    const msg = new TextEncoder().encode("hello world");
    const context = new TextEncoder().encode("context");
    const sig = signer.sign(sk, msg, { context });
    const verifier = await createVerifier();
    if (!verifier.verify(pk, sig, msg, { context })) {
      throw new Error("The signature was rejected.");
    }
    if (
      verifier.verify(pk, sig, new TextEncoder().encode("hello world!"), {
        context,
      })
    ) {
      throw new Error("The signature was accepted for another message.");
    }
    if (verifier.verify(pk, sig, msg)) {
      throw new Error("The signature was accepted without its context.");
    }

    // deriveKeyPair: the first three quarters of a private key are the seed
    // which it is derived from (SK.seed || SK.prf || PK.seed).
    const [dPk, dSk] = signer.deriveKeyPair(sk.slice(0, sk.length / 4 * 3));
    if (!compare(dPk, pk) || !compare(dSk, sk)) {
      throw new Error("The derived keypair mismatches the generated one.");
    }
  } catch (e) {
    return new Response("ng: " + e.message);
  }
  return new Response("ok");
}
