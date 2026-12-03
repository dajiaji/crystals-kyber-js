// The package built by dnt, which dnt.ts copies next to this file.
import {
  createMlKem1024,
  createMlKem1024Decapsulator,
  createMlKem1024Encapsulator,
  createMlKem512,
  createMlKem512Decapsulator,
  createMlKem512Encapsulator,
  createMlKem768,
  createMlKem768Decapsulator,
  createMlKem768Encapsulator,
  deriveMlKem1024KeyPair,
  deriveMlKem512KeyPair,
  deriveMlKem768KeyPair,
  expandMlKem1024PrivateKey,
  expandMlKem512PrivateKey,
  expandMlKem768PrivateKey,
  generateMlKem1024Decapsulator,
  generateMlKem1024KeyPair,
  generateMlKem512Decapsulator,
  generateMlKem512KeyPair,
  generateMlKem768Decapsulator,
  generateMlKem768KeyPair,
  type MlKemCreateOptions,
  type MlKemDecapsulatorInterface,
  type MlKemEncapsulatorInterface,
  type MlKemInterface,
} from "./mlkem/mod.js";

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
  expandPrivateKey(seed: Uint8Array): Promise<Uint8Array>;
  createEncapsulator(
    pk: Uint8Array,
    opts?: MlKemCreateOptions,
  ): Promise<MlKemEncapsulatorInterface>;
  createDecapsulator(
    sk: Uint8Array,
    opts?: MlKemCreateOptions,
  ): Promise<MlKemDecapsulatorInterface>;
  generateDecapsulator(
    opts?: MlKemCreateOptions,
  ): Promise<[Uint8Array, MlKemDecapsulatorInterface]>;
  createLegacy(): Promise<MlKemInterface>;
}

const SUITES: Record<string, Suite> = {
  "/mlkem512": {
    generateKeyPair: generateMlKem512KeyPair,
    deriveKeyPair: deriveMlKem512KeyPair,
    expandPrivateKey: expandMlKem512PrivateKey,
    createEncapsulator: createMlKem512Encapsulator,
    createDecapsulator: createMlKem512Decapsulator,
    generateDecapsulator: generateMlKem512Decapsulator,
    createLegacy: createMlKem512,
  },
  "/mlkem768": {
    generateKeyPair: generateMlKem768KeyPair,
    deriveKeyPair: deriveMlKem768KeyPair,
    expandPrivateKey: expandMlKem768PrivateKey,
    createEncapsulator: createMlKem768Encapsulator,
    createDecapsulator: createMlKem768Decapsulator,
    generateDecapsulator: generateMlKem768Decapsulator,
    createLegacy: createMlKem768,
  },
  "/mlkem1024": {
    generateKeyPair: generateMlKem1024KeyPair,
    deriveKeyPair: deriveMlKem1024KeyPair,
    expandPrivateKey: expandMlKem1024PrivateKey,
    createEncapsulator: createMlKem1024Encapsulator,
    createDecapsulator: createMlKem1024Decapsulator,
    generateDecapsulator: generateMlKem1024Decapsulator,
    createLegacy: createMlKem1024,
  },
};

export async function testServer(request: Request): Promise<Response> {
  const url = new URL(request.url);

  const suite = SUITES[url.pathname];
  if (suite === undefined) {
    return new Response("ng: invalid path", { status: 404 });
  }
  try {
    // generateKeyPair/encap/decap
    const [pkR, skR] = await suite.generateKeyPair();
    const sender = await suite.createEncapsulator(pkR);
    const [ct, ssS] = await sender.encap();
    const recipient = await suite.createDecapsulator(skR);
    const ssR = await recipient.decap(ct);
    if (!compare(ssS, ssR)) {
      throw new Error("The two shared secrets mismatch.");
    }

    // deriveKeyPair
    const seed = new Uint8Array(64);
    crypto.getRandomValues(seed);
    const [dPkR, dSkR] = await suite.deriveKeyPair(seed);
    const [dPkR2, dSkR2] = await suite.deriveKeyPair(seed);
    if (
      !compare(dPkR, dPkR2) || !compare(dSkR, dSkR2) || !compare(dSkR, seed)
    ) {
      throw new Error("The two derived keypairs mismatch.");
    }

    // a decapsulator created from a private key in the expanded form
    const expanded = await suite.expandPrivateKey(skR);
    const eRecipient = await suite.createDecapsulator(expanded);
    if (!compare(await eRecipient.decap(ct), ssS)) {
      throw new Error(
        "The shared secret by the expanded private key mismatches.",
      );
    }
    eRecipient.destroy();

    // native (default) and useWebCrypto: false interoperate
    const jsSender = await suite.createEncapsulator(pkR, {
      useWebCrypto: false,
    });
    const jsRecipient = await suite.createDecapsulator(skR, {
      useWebCrypto: false,
    });
    if (!compare(await jsRecipient.decap(ct), ssS)) {
      throw new Error("The default ciphertext mismatches without native.");
    }
    const [jsCt, jsSs] = await jsSender.encap();
    if (!compare(await recipient.decap(jsCt), jsSs)) {
      throw new Error("The ciphertext without native mismatches.");
    }
    jsRecipient.destroy();

    // a decapsulator with a key pair which it generated
    const [gPkR, gRecipient] = await suite.generateDecapsulator();
    const [gCt, gSs] = await (await suite.createEncapsulator(gPkR)).encap();
    if (!compare(await gRecipient.decap(gCt), gSs)) {
      throw new Error(
        "The shared secret by the generated decapsulator mismatches.",
      );
    }
    gRecipient.destroy();

    // the deprecated API, which takes the keys in every call

    const legacy = await suite.createLegacy();

    const [lPk, lSk] = legacy.generateKeyPair();

    const [lCt, lSs] = legacy.encap(lPk);

    const lRecipient = await suite.createDecapsulator(lSk);

    if (
      !compare(legacy.decap(lCt, lSk), lSs) ||
      !compare(legacy.decap(ct, expanded), ssS) ||
      !compare(await lRecipient.decap(lCt), lSs)
    ) {
      throw new Error("The deprecated API mismatches.");
    }

    lRecipient.destroy();

    // destroy
    recipient.destroy();
    let destroyed = false;
    try {
      await recipient.decap(ct);
    } catch (_e) {
      destroyed = true;
    }
    if (!destroyed) {
      throw new Error("The destroyed decapsulator decapsulated a ciphertext.");
    }
  } catch (e: unknown) {
    return new Response("ng: " + (e as Error).message);
  }
  return new Response("ok");
}
