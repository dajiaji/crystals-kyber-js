import {
  slh_dsa_shake_128f,
  slh_dsa_shake_128s,
  slh_dsa_shake_192f,
  slh_dsa_shake_192s,
  slh_dsa_shake_256f,
  slh_dsa_shake_256s,
} from "@noble/post-quantum/slh-dsa.js";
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
} from "../mod.ts";

// Signing with a parameter set for small signatures (s) takes seconds, and
// several times longer with noble. To run only some of the benchmarks:
//
//   deno task bench --filter 128f
//   deno task bench --filter verify

const msg = new TextEncoder().encode("hello world");

const targets = [
  {
    name: "SLH-DSA-SHAKE-128s",
    n: 16,
    createSigner: createSlhDsaShake128sSigner,
    createVerifier: createSlhDsaShake128sVerifier,
    noble: slh_dsa_shake_128s,
  },
  {
    name: "SLH-DSA-SHAKE-128f",
    n: 16,
    createSigner: createSlhDsaShake128fSigner,
    createVerifier: createSlhDsaShake128fVerifier,
    noble: slh_dsa_shake_128f,
  },
  {
    name: "SLH-DSA-SHAKE-192s",
    n: 24,
    createSigner: createSlhDsaShake192sSigner,
    createVerifier: createSlhDsaShake192sVerifier,
    noble: slh_dsa_shake_192s,
  },
  {
    name: "SLH-DSA-SHAKE-192f",
    n: 24,
    createSigner: createSlhDsaShake192fSigner,
    createVerifier: createSlhDsaShake192fVerifier,
    noble: slh_dsa_shake_192f,
  },
  {
    name: "SLH-DSA-SHAKE-256s",
    n: 32,
    createSigner: createSlhDsaShake256sSigner,
    createVerifier: createSlhDsaShake256sVerifier,
    noble: slh_dsa_shake_256s,
  },
  {
    name: "SLH-DSA-SHAKE-256f",
    n: 32,
    createSigner: createSlhDsaShake256fSigner,
    createVerifier: createSlhDsaShake256fVerifier,
    noble: slh_dsa_shake_256f,
  },
];

for (const { name, n, createSigner, createVerifier, noble } of targets) {
  const signer = await createSigner();
  const verifier = await createVerifier();
  const seed = new Uint8Array(3 * n);
  globalThis.crypto.getRandomValues(seed);
  // The key pair and the signature are made only for the benchmarks which
  // run, as making them takes seconds with some of the parameter sets.
  let keys: [Uint8Array, Uint8Array] | undefined;
  let sig: Uint8Array | undefined;
  const getKeys = () => keys ??= signer.deriveKeyPair(seed);
  const getSig = () => sig ??= signer.sign(getKeys()[1], msg);

  Deno.bench(
    `${name} deriveKeyPair:slhdsa`,
    { group: `${name} keygen` },
    () => {
      signer.deriveKeyPair(seed);
    },
  );

  Deno.bench(`${name} keygen:noble`, { group: `${name} keygen` }, () => {
    noble.keygen(seed);
  });

  Deno.bench(`${name} sign:slhdsa`, { group: `${name} sign` }, (b) => {
    const [_pk, sk] = getKeys();
    b.start();
    signer.sign(sk, msg);
    b.end();
  });

  Deno.bench(`${name} sign:noble`, { group: `${name} sign` }, (b) => {
    const [_pk, sk] = getKeys();
    b.start();
    noble.sign(msg, sk);
    b.end();
  });

  Deno.bench(`${name} verify:slhdsa`, { group: `${name} verify` }, (b) => {
    const [pk, _sk] = getKeys();
    const sig = getSig();
    b.start();
    verifier.verify(pk, sig, msg);
    b.end();
  });

  Deno.bench(`${name} verify:noble`, { group: `${name} verify` }, (b) => {
    const [pk, _sk] = getKeys();
    const sig = getSig();
    b.start();
    noble.verify(sig, msg, pk);
    b.end();
  });
}
