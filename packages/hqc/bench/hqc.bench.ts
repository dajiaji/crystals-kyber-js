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
} from "../mod.ts";

for (
  const s of [
    {
      name: "HQC-1",
      generateKeyPair: generateHqc1KeyPair,
      deriveKeyPair: deriveHqc1KeyPair,
      createEncapsulator: createHqc1Encapsulator,
      createDecapsulator: createHqc1Decapsulator,
      generateDecapsulator: generateHqc1Decapsulator,
    },
    {
      name: "HQC-3",
      generateKeyPair: generateHqc3KeyPair,
      deriveKeyPair: deriveHqc3KeyPair,
      createEncapsulator: createHqc3Encapsulator,
      createDecapsulator: createHqc3Decapsulator,
      generateDecapsulator: generateHqc3Decapsulator,
    },
    {
      name: "HQC-5",
      generateKeyPair: generateHqc5KeyPair,
      deriveKeyPair: deriveHqc5KeyPair,
      createEncapsulator: createHqc5Encapsulator,
      createDecapsulator: createHqc5Decapsulator,
      generateDecapsulator: generateHqc5Decapsulator,
    },
  ]
) {
  const group = s.name;

  Deno.bench(`deriveKeyPair:${s.name}`, { group }, async (b) => {
    const seed = new Uint8Array(32);
    globalThis.crypto.getRandomValues(seed);
    b.start();
    const [_pk, _sk] = await s.deriveKeyPair(seed);
    b.end();
  });

  Deno.bench(`keygen:${s.name}`, { group }, async () => {
    const [_pk, _sk] = await s.generateKeyPair();
  });

  // Decodes the public key.
  Deno.bench(`createEncapsulator:${s.name}`, { group }, async (b) => {
    const [pk, _sk] = await s.generateKeyPair();
    b.start();
    const _sender = await s.createEncapsulator(pk);
    b.end();
  });

  Deno.bench(`encap:${s.name}`, { group }, async (b) => {
    const [pk, _sk] = await s.generateKeyPair();
    const sender = await s.createEncapsulator(pk);
    b.start();
    const [_ct, _ss] = await sender.encap();
    b.end();
  });

  // Derives the key pair from the private key, which is a seed.
  Deno.bench(`createDecapsulator:${s.name}`, { group }, async (b) => {
    const [_pk, sk] = await s.generateKeyPair();
    b.start();
    const recipient = await s.createDecapsulator(sk);
    b.end();
    recipient.destroy();
  });

  Deno.bench(`decap:${s.name}`, { group }, async (b) => {
    const [pk, recipient] = await s.generateDecapsulator();
    const [ct, _ss1] = await (await s.createEncapsulator(pk)).encap();
    b.start();
    const _ss2 = await recipient.decap(ct);
    b.end();
    recipient.destroy();
  });

  // A key pair which is used once, including the import of the public key.
  Deno.bench(`all (keygen/encap/decap):${s.name}`, { group }, async () => {
    const [pk, recipient] = await s.generateDecapsulator();
    const sender = await s.createEncapsulator(pk);
    const [ct, _ss1] = await sender.encap();
    const _ss2 = await recipient.decap(ct);
    recipient.destroy();
  });
}
