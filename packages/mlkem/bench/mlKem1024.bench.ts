import * as kyber from "crystals-kyber";
import { ml_kem1024 } from "@noble/post-quantum/ml-kem.js";
import {
  createMlKem1024Encapsulator,
  deriveMlKem1024KeyPair,
  generateMlKem1024Decapsulator,
  generateMlKem1024KeyPair,
} from "../mod.ts";
import { variantsOf } from "./webcrypto.ts";

// "mlkem" is the TypeScript implementation. "mlkem-webcrypto" is only for
// the operations which the Web Cryptography API does in this runtime.
const JS = { useWebCrypto: false };
const VARIANTS = await variantsOf({
  generateDecapsulator: generateMlKem1024Decapsulator,
  createEncapsulator: createMlKem1024Encapsulator,
});

Deno.bench("deriveKeyPair:mlkem", async (b) => {
  const seed = new Uint8Array(64);
  globalThis.crypto.getRandomValues(seed);
  b.start();
  const [_pk, _sk] = await deriveMlKem1024KeyPair(seed);
  b.end();
});

Deno.bench("keygen:mlkem", async () => {
  const [_pk, _sk] = await generateMlKem1024KeyPair();
});

Deno.bench("keygen:crystals-kyber", () => {
  const [_pk, _sk] = kyber.KeyGen1024();
});

Deno.bench("keygen:noble", () => {
  const _keys = ml_kem1024.keygen();
});

for (const v of VARIANTS.encap) {
  Deno.bench(`encap:${v.name}`, async (b) => {
    const [pk, _sk] = await generateMlKem1024KeyPair();
    const sender = await createMlKem1024Encapsulator(pk, v.opts);
    const check = v.watch("encapsulateBits");
    b.start();
    const [_ct, _ss] = await sender.encap();
    b.end();
    check();
  });
}

Deno.bench("encap:crystals-kyber", (b) => {
  const [pk, _sk] = kyber.KeyGen1024();
  b.start();
  const [_ct, _ss] = kyber.Encrypt1024(pk);
  b.end();
});

Deno.bench("encap:noble", (b) => {
  const keys = ml_kem1024.keygen();
  b.start();
  const _enc = ml_kem1024.encapsulate(keys.publicKey);
  b.end();
});

for (const v of VARIANTS.decap) {
  Deno.bench(`decap:${v.name}`, async (b) => {
    const [pk, recipient] = await generateMlKem1024Decapsulator(v.opts);
    const [ct, _ss1] = await (await createMlKem1024Encapsulator(pk, JS))
      .encap();
    const check = v.watch("decapsulateBits");
    b.start();
    const _ss2 = await recipient.decap(ct);
    b.end();
    check();
  });
}

Deno.bench("decap:crystals-kyber", (b) => {
  const [pk, sk] = kyber.KeyGen1024();
  const [ct, _ss1] = kyber.Encrypt1024(pk);
  b.start();
  const _ss2 = kyber.Decrypt1024(ct, sk);
  b.end();
});

Deno.bench("decap:noble", (b) => {
  const keys = ml_kem1024.keygen();
  const enc = ml_kem1024.encapsulate(keys.publicKey);
  b.start();
  const _ss = ml_kem1024.decapsulate(enc.cipherText, keys.secretKey);
  b.end();
});

// A key pair which is used once, including the import of the keys.
for (const v of VARIANTS.all) {
  Deno.bench(`all (keygen/encap/decap):${v.name}`, async () => {
    const check = v.watch("encapsulateBits", "decapsulateBits");
    const [pk, recipient] = await generateMlKem1024Decapsulator(v.opts);
    const sender = await createMlKem1024Encapsulator(pk, v.opts);
    const [ct, _ss1] = await sender.encap();
    const _ss2 = await recipient.decap(ct);
    check();
  });
}

Deno.bench("all:crystals-kyber", () => {
  const [pk, sk] = kyber.KeyGen1024();
  const [ct, _ss1] = kyber.Encrypt1024(pk);
  const _ss2 = kyber.Decrypt1024(ct, sk);
});

Deno.bench("all:noble", () => {
  const keys = ml_kem1024.keygen();
  const enc = ml_kem1024.encapsulate(keys.publicKey);
  const _ss = ml_kem1024.decapsulate(enc.cipherText, keys.secretKey);
});
