import {
  createMlDsa44Signer,
  createMlDsa44Verifier,
  createMlDsa65Signer,
  createMlDsa65Verifier,
  createMlDsa87Signer,
  createMlDsa87Verifier,
  deriveMlDsa44KeyPair,
  deriveMlDsa65KeyPair,
  deriveMlDsa87KeyPair,
  expandMlDsa44PrivateKey,
  expandMlDsa65PrivateKey,
  expandMlDsa87PrivateKey,
  generateMlDsa44KeyPair,
  generateMlDsa65KeyPair,
  generateMlDsa87KeyPair,
} from "./mldsa.js";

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

const [mlDsa44, mlDsa65, mlDsa87] = [
  {
    generateKeyPair: generateMlDsa44KeyPair,
    deriveKeyPair: deriveMlDsa44KeyPair,
    expandPrivateKey: expandMlDsa44PrivateKey,
    createSigner: createMlDsa44Signer,
    createVerifier: createMlDsa44Verifier,
  },
  {
    generateKeyPair: generateMlDsa65KeyPair,
    deriveKeyPair: deriveMlDsa65KeyPair,
    expandPrivateKey: expandMlDsa65PrivateKey,
    createSigner: createMlDsa65Signer,
    createVerifier: createMlDsa65Verifier,
  },
  {
    generateKeyPair: generateMlDsa87KeyPair,
    deriveKeyPair: deriveMlDsa87KeyPair,
    expandPrivateKey: expandMlDsa87PrivateKey,
    createSigner: createMlDsa87Signer,
    createVerifier: createMlDsa87Verifier,
  },
];

const SUITES = {
  "/mldsa44": mlDsa44,
  "/mldsa65": mlDsa65,
  "/mldsa87": mlDsa87,
};

export async function testServer(request) {
  const url = new URL(request.url);

  const suite = SUITES[url.pathname];
  if (suite === undefined) {
    return new Response("ng: invalid path", { status: 404 });
  }
  try {
    // generateKeyPair/sign/verify
    const [pk, sk] = await suite.generateKeyPair();
    const signer = await suite.createSigner(sk);
    const msg = new TextEncoder().encode("hello world");
    const sig = await signer.sign(msg);
    const verifier = await suite.createVerifier(pk);
    if (!(await verifier.verify(sig, msg))) {
      throw new Error("The signature was rejected.");
    }
    if (await verifier.verify(sig, new TextEncoder().encode("hello world!"))) {
      throw new Error("The signature was accepted for another message.");
    }

    // sign/verify with a context string
    const context = new TextEncoder().encode("context");
    const ctxSig = await signer.sign(msg, { context });
    if (!(await verifier.verify(ctxSig, msg, { context }))) {
      throw new Error("The signature with a context was rejected.");
    }
    if (await verifier.verify(ctxSig, msg)) {
      throw new Error("The signature was accepted without its context.");
    }

    // deriveKeyPair
    const seed = new Uint8Array(32);
    globalThis.crypto.getRandomValues(seed);
    const [dPk, dSk] = await suite.deriveKeyPair(seed);
    const [dPk2, dSk2] = await suite.deriveKeyPair(seed);
    if (!compare(dPk, dPk2) || !compare(dSk, dSk2) || !compare(dSk, seed)) {
      throw new Error("The two derived keypairs mismatch.");
    }

    // a signer created from a private key in the expanded form
    const expanded = await suite.expandPrivateKey(dSk);
    const dSigner = await suite.createSigner(expanded);
    const dVerifier = await suite.createVerifier(dPk);
    if (!(await dVerifier.verify(await dSigner.sign(msg), msg))) {
      throw new Error("The signature by the expanded private key was rejected.");
    }

    // native (default) and useWebCrypto: false interoperate
    const jsSigner = await suite.createSigner(sk, { useWebCrypto: false });
    const jsVerifier = await suite.createVerifier(pk, {
      useWebCrypto: false,
    });
    for (const opts of [{}, { context: new TextEncoder().encode("ctx") }]) {
      if (!(await jsVerifier.verify(await signer.sign(msg, opts), msg, opts))) {
        throw new Error("The default signature was rejected without native.");
      }
      if (!(await verifier.verify(await jsSigner.sign(msg, opts), msg, opts))) {
        throw new Error("The signature without native was rejected.");
      }
    }
    jsSigner.destroy();

    // destroy
    signer.destroy();
    let destroyed = false;
    try {
      await signer.sign(msg);
    } catch (_e) {
      destroyed = true;
    }
    if (!destroyed) {
      throw new Error("The destroyed signer signed a message.");
    }
  } catch (e) {
    return new Response("ng: " + e.message);
  }
  return new Response("ok");
}
