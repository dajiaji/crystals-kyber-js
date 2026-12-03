import * as kyber from "crystals-kyber";
import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";
import mlkem from "mlkem-wasm";
import {
  createMlKem768Encapsulator,
  deriveMlKem768KeyPair,
  generateMlKem768Decapsulator,
  generateMlKem768KeyPair,
} from "../mod.ts";
import { variantsOf } from "./webcrypto.ts";

// "mlkem" is the TypeScript implementation. "mlkem-webcrypto" is only for
// the operations which the Web Cryptography API does in this runtime.
const JS = { useWebCrypto: false };
const VARIANTS = await variantsOf({
  generateDecapsulator: generateMlKem768Decapsulator,
  createEncapsulator: createMlKem768Encapsulator,
});

Deno.bench("deriveKeyPair:mlkem", async (b) => {
  const seed = new Uint8Array(64);
  globalThis.crypto.getRandomValues(seed);
  b.start();
  const [_pk, _sk] = await deriveMlKem768KeyPair(seed);
  b.end();
});

Deno.bench("keygen:mlkem", async () => {
  const [_pk, _sk] = await generateMlKem768KeyPair();
});

Deno.bench("keygen:crystals-kyber", () => {
  const [_pk, _sk] = kyber.KeyGen768();
});

Deno.bench("keygen:noble", () => {
  const _keys = ml_kem768.keygen();
});

Deno.bench("keygen:mlkem-wasm", async () => {
  const _keys = await mlkem.generateKey("ML-KEM-768", true, [
    "encapsulateBits",
    "decapsulateBits",
  ]);
});

for (const v of VARIANTS.encap) {
  Deno.bench(`encap:${v.name}`, async (b) => {
    const [pk, _sk] = await generateMlKem768KeyPair();
    const sender = await createMlKem768Encapsulator(pk, v.opts);
    const check = v.watch("encapsulateBits");
    b.start();
    const [_ct, _ss] = await sender.encap();
    b.end();
    check();
  });
}

Deno.bench("encap:crystals-kyber", (b) => {
  const [pk, _sk] = kyber.KeyGen768();
  b.start();
  const [_ct, _ss] = kyber.Encrypt768(pk);
  b.end();
});

Deno.bench("encap:noble", (b) => {
  const keys = ml_kem768.keygen();
  b.start();
  const _enc = ml_kem768.encapsulate(keys.publicKey);
  b.end();
});

Deno.bench("encap:mlkem-wasm", async (b) => {
  const keys = await mlkem.generateKey("ML-KEM-768", true, [
    "encapsulateBits",
    "decapsulateBits",
  ]);
  b.start();
  const _enc = await mlkem.encapsulateBits("ML-KEM-768", keys.publicKey);
  b.end();
});

for (const v of VARIANTS.decap) {
  Deno.bench(`decap:${v.name}`, async (b) => {
    const [pk, recipient] = await generateMlKem768Decapsulator(v.opts);
    const [ct, _ss1] = await (await createMlKem768Encapsulator(pk, JS))
      .encap();
    const check = v.watch("decapsulateBits");
    b.start();
    const _ss2 = await recipient.decap(ct);
    b.end();
    check();
  });
}

Deno.bench("decap:crystals-kyber", (b) => {
  const [pk, sk] = kyber.KeyGen768();
  const [ct, _ss1] = kyber.Encrypt768(pk);
  b.start();
  const _ss2 = kyber.Decrypt768(ct, sk);
  b.end();
});

Deno.bench("decap:noble", (b) => {
  const keys = ml_kem768.keygen();
  const enc = ml_kem768.encapsulate(keys.publicKey);
  b.start();
  const _ss = ml_kem768.decapsulate(enc.cipherText, keys.secretKey);
  b.end();
});

Deno.bench("decap:mlkem-wasm", async (b) => {
  const keys = await mlkem.generateKey("ML-KEM-768", true, [
    "encapsulateBits",
    "decapsulateBits",
  ]);
  const enc = await mlkem.encapsulateBits("ML-KEM-768", keys.publicKey);
  b.start();
  const _ss = await mlkem.decapsulateBits(
    "ML-KEM-768",
    keys.privateKey,
    enc.ciphertext,
  );
  b.end();
});

// A key pair which is used once, including the import of the keys.
for (const v of VARIANTS.all) {
  Deno.bench(`all (keygen/encap/decap):${v.name}`, async () => {
    const check = v.watch("encapsulateBits", "decapsulateBits");
    const [pk, recipient] = await generateMlKem768Decapsulator(v.opts);
    const sender = await createMlKem768Encapsulator(pk, v.opts);
    const [ct, _ss1] = await sender.encap();
    const _ss2 = await recipient.decap(ct);
    check();
  });
}

Deno.bench("all:crystals-kyber", () => {
  const [pk, sk] = kyber.KeyGen768();
  const [ct, _ss1] = kyber.Encrypt768(pk);
  const _ss2 = kyber.Decrypt768(ct, sk);
});

Deno.bench("all:mlkem-wasm", async () => {
  const keys = await mlkem.generateKey("ML-KEM-768", true, [
    "encapsulateBits",
    "decapsulateBits",
  ]);
  const enc = await mlkem.encapsulateBits("ML-KEM-768", keys.publicKey);
  const _ss = await mlkem.decapsulateBits(
    "ML-KEM-768",
    keys.privateKey,
    enc.ciphertext,
  );
});

Deno.bench("all:noble", () => {
  const keys = ml_kem768.keygen();
  const enc = ml_kem768.encapsulate(keys.publicKey);
  const _ss = ml_kem768.decapsulate(enc.cipherText, keys.secretKey);
});
