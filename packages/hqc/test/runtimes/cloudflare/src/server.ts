// The package built by dnt, which dnt.ts copies next to this file.
import {
  createHqc1Decapsulator,
  createHqc1Encapsulator,
  createHqc3Decapsulator,
  createHqc3Encapsulator,
  createHqc5Decapsulator,
  createHqc5Encapsulator,
  deriveHqc1KeyPair,
  deriveHqc3KeyPair,
  deriveHqc5KeyPair,
  generateHqc1Decapsulator,
  generateHqc1KeyPair,
  generateHqc3Decapsulator,
  generateHqc3KeyPair,
  generateHqc5Decapsulator,
  generateHqc5KeyPair,
  type HqcCreateOptions,
  type HqcDecapsulatorInterface,
  type HqcEncapsulatorInterface,
} from "./hqc/mod.js";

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
  createEncapsulator(
    pk: Uint8Array,
    opts?: HqcCreateOptions,
  ): Promise<HqcEncapsulatorInterface>;
  createDecapsulator(
    sk: Uint8Array,
    opts?: HqcCreateOptions,
  ): Promise<HqcDecapsulatorInterface>;
  generateDecapsulator(
    opts?: HqcCreateOptions,
  ): Promise<[Uint8Array, HqcDecapsulatorInterface]>;
}

const SUITES: Record<string, Suite> = {
  "/hqc1": {
    generateKeyPair: generateHqc1KeyPair,
    deriveKeyPair: deriveHqc1KeyPair,
    createEncapsulator: createHqc1Encapsulator,
    createDecapsulator: createHqc1Decapsulator,
    generateDecapsulator: generateHqc1Decapsulator,
  },
  "/hqc3": {
    generateKeyPair: generateHqc3KeyPair,
    deriveKeyPair: deriveHqc3KeyPair,
    createEncapsulator: createHqc3Encapsulator,
    createDecapsulator: createHqc3Decapsulator,
    generateDecapsulator: generateHqc3Decapsulator,
  },
  "/hqc5": {
    generateKeyPair: generateHqc5KeyPair,
    deriveKeyPair: deriveHqc5KeyPair,
    createEncapsulator: createHqc5Encapsulator,
    createDecapsulator: createHqc5Decapsulator,
    generateDecapsulator: generateHqc5Decapsulator,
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
    const seed = new Uint8Array(32);
    crypto.getRandomValues(seed);
    const [dPkR, dSkR] = await suite.deriveKeyPair(seed);
    const [dPkR2, dSkR2] = await suite.deriveKeyPair(seed);
    if (
      !compare(dPkR, dPkR2) || !compare(dSkR, dSkR2) || !compare(dSkR, seed)
    ) {
      throw new Error("The two derived keypairs mismatch.");
    }
    const [dCt, dSsS] = await (await suite.createEncapsulator(dPkR)).encap();
    const dRecipient = await suite.createDecapsulator(dSkR);
    if (!compare(await dRecipient.decap(dCt), dSsS)) {
      throw new Error(
        "The two shared secrets mismatch for the derived keypair.",
      );
    }
    dRecipient.destroy();

    // the option useWebCrypto, which has no effect so far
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
