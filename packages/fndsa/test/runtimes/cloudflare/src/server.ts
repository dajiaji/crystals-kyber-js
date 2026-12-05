// The package built by dnt, which dnt.ts copies next to this file.
import {
  createFnDsa1024Signer,
  createFnDsa1024Verifier,
  createFnDsa512Signer,
  createFnDsa512Verifier,
  deriveFnDsa1024KeyPair,
  deriveFnDsa512KeyPair,
  type FnDsaCreateOptions,
  type FnDsaSignerInterface,
  type FnDsaVerifierInterface,
  generateFnDsa1024KeyPair,
  generateFnDsa512KeyPair,
} from "./fndsa/mod.js";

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

interface Suite {
  generateKeyPair(): Promise<[Uint8Array, Uint8Array]>;
  deriveKeyPair(seed: Uint8Array): Promise<[Uint8Array, Uint8Array]>;
  createSigner(
    sk: Uint8Array,
    opts?: FnDsaCreateOptions,
  ): Promise<FnDsaSignerInterface>;
  createVerifier(
    pk: Uint8Array,
    opts?: FnDsaCreateOptions,
  ): Promise<FnDsaVerifierInterface>;
}

const [fnDsa512, fnDsa1024]: Suite[] = [
  {
    generateKeyPair: generateFnDsa512KeyPair,
    deriveKeyPair: deriveFnDsa512KeyPair,
    createSigner: createFnDsa512Signer,
    createVerifier: createFnDsa512Verifier,
  },
  {
    generateKeyPair: generateFnDsa1024KeyPair,
    deriveKeyPair: deriveFnDsa1024KeyPair,
    createSigner: createFnDsa1024Signer,
    createVerifier: createFnDsa1024Verifier,
  },
];

const SUITES: Record<string, Suite> = {
  "/fndsa512": fnDsa512,
  "/fndsa1024": fnDsa1024,
};

export async function testServer(request: Request): Promise<Response> {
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

    // deriveKeyPair
    const seed = new Uint8Array(48);
    crypto.getRandomValues(seed);
    const [dPk, dSk] = await suite.deriveKeyPair(seed);
    const [dPk2, dSk2] = await suite.deriveKeyPair(seed);
    if (!compare(dPk, dPk2) || !compare(dSk, dSk2)) {
      throw new Error("The two derived keypairs mismatch.");
    }
    const dSigner = await suite.createSigner(dSk);
    const dVerifier = await suite.createVerifier(dPk);
    if (!(await dVerifier.verify(await dSigner.sign(msg), msg))) {
      throw new Error("The signature by the derived private key was rejected.");
    }
    if (await dVerifier.verify(sig, msg)) {
      throw new Error("The signature was accepted for another key.");
    }
    dSigner.destroy();

    // the default and useWebCrypto: false interoperate
    const jsSigner = await suite.createSigner(sk, { useWebCrypto: false });
    const jsVerifier = await suite.createVerifier(pk, {
      useWebCrypto: false,
    });
    if (!(await jsVerifier.verify(await signer.sign(msg), msg))) {
      throw new Error("The default signature was rejected without native.");
    }
    if (!(await verifier.verify(await jsSigner.sign(msg), msg))) {
      throw new Error("The signature without native was rejected.");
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
    return new Response("ng: " + (e as Error).message);
  }
  return new Response("ok");
}
