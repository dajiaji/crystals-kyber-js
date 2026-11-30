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
  deriveSlhDsaShake128fKeyPair,
  deriveSlhDsaShake128sKeyPair,
  deriveSlhDsaShake192fKeyPair,
  deriveSlhDsaShake192sKeyPair,
  deriveSlhDsaShake256fKeyPair,
  deriveSlhDsaShake256sKeyPair,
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
    deriveKeyPair: deriveSlhDsaShake128sKeyPair,
    createSigner: createSlhDsaShake128sSigner,
    createVerifier: createSlhDsaShake128sVerifier,
    noble: slh_dsa_shake_128s,
  },
  {
    name: "SLH-DSA-SHAKE-128f",
    n: 16,
    deriveKeyPair: deriveSlhDsaShake128fKeyPair,
    createSigner: createSlhDsaShake128fSigner,
    createVerifier: createSlhDsaShake128fVerifier,
    noble: slh_dsa_shake_128f,
  },
  {
    name: "SLH-DSA-SHAKE-192s",
    n: 24,
    deriveKeyPair: deriveSlhDsaShake192sKeyPair,
    createSigner: createSlhDsaShake192sSigner,
    createVerifier: createSlhDsaShake192sVerifier,
    noble: slh_dsa_shake_192s,
  },
  {
    name: "SLH-DSA-SHAKE-192f",
    n: 24,
    deriveKeyPair: deriveSlhDsaShake192fKeyPair,
    createSigner: createSlhDsaShake192fSigner,
    createVerifier: createSlhDsaShake192fVerifier,
    noble: slh_dsa_shake_192f,
  },
  {
    name: "SLH-DSA-SHAKE-256s",
    n: 32,
    deriveKeyPair: deriveSlhDsaShake256sKeyPair,
    createSigner: createSlhDsaShake256sSigner,
    createVerifier: createSlhDsaShake256sVerifier,
    noble: slh_dsa_shake_256s,
  },
  {
    name: "SLH-DSA-SHAKE-256f",
    n: 32,
    deriveKeyPair: deriveSlhDsaShake256fKeyPair,
    createSigner: createSlhDsaShake256fSigner,
    createVerifier: createSlhDsaShake256fVerifier,
    noble: slh_dsa_shake_256f,
  },
];

for (
  const { name, n, deriveKeyPair, createSigner, createVerifier, noble }
    of targets
) {
  const seed = new Uint8Array(3 * n);
  globalThis.crypto.getRandomValues(seed);
  // The key pair, the signer, the verifier and the signature are made only
  // for the benchmarks which run, as making them takes seconds with some of
  // the parameter sets.
  let keys: Promise<[Uint8Array, Uint8Array]> | undefined;
  let sig: Promise<Uint8Array> | undefined;
  const getKeys = () => keys ??= deriveKeyPair(seed);
  const getSigner = async () => await createSigner((await getKeys())[1]);
  const getVerifier = async () => await createVerifier((await getKeys())[0]);
  const getSig = () => sig ??= getSigner().then((signer) => signer.sign(msg));

  Deno.bench(
    `${name} deriveKeyPair:slhdsa`,
    { group: `${name} keygen` },
    async () => {
      await deriveKeyPair(seed);
    },
  );

  Deno.bench(`${name} keygen:noble`, { group: `${name} keygen` }, () => {
    noble.keygen(seed);
  });

  Deno.bench(`${name} sign:slhdsa`, { group: `${name} sign` }, async (b) => {
    const signer = await getSigner();
    b.start();
    await signer.sign(msg);
    b.end();
  });

  Deno.bench(`${name} sign:noble`, { group: `${name} sign` }, async (b) => {
    const [_pk, sk] = await getKeys();
    b.start();
    noble.sign(msg, sk);
    b.end();
  });

  Deno.bench(
    `${name} verify:slhdsa`,
    { group: `${name} verify` },
    async (b) => {
      const verifier = await getVerifier();
      const sig = await getSig();
      b.start();
      await verifier.verify(sig, msg);
      b.end();
    },
  );

  Deno.bench(`${name} verify:noble`, { group: `${name} verify` }, async (b) => {
    const [pk, _sk] = await getKeys();
    const sig = await getSig();
    b.start();
    noble.verify(sig, msg, pk);
    b.end();
  });
}
