import {
  createFnDsa1024Signer,
  createFnDsa1024Verifier,
  createFnDsa512Signer,
  createFnDsa512Verifier,
  generateFnDsa1024KeyPair,
  generateFnDsa512KeyPair,
} from "../mod.ts";

const msg = new TextEncoder().encode("hello world");

for (
  const s of [
    {
      name: "FN-DSA-512",
      generateKeyPair: generateFnDsa512KeyPair,
      createSigner: createFnDsa512Signer,
      createVerifier: createFnDsa512Verifier,
    },
    {
      name: "FN-DSA-1024",
      generateKeyPair: generateFnDsa1024KeyPair,
      createSigner: createFnDsa1024Signer,
      createVerifier: createFnDsa1024Verifier,
    },
  ]
) {
  const group = s.name;
  const [pk, sk] = await s.generateKeyPair();
  const signer = await s.createSigner(sk);
  const verifier = await s.createVerifier(pk);
  const sig = await signer.sign(msg);

  Deno.bench(`keygen:${s.name}`, { group }, async () => {
    const [_pk, _sk] = await s.generateKeyPair();
  });

  Deno.bench(`createSigner:${s.name}`, { group }, async () => {
    const _signer = await s.createSigner(sk);
  });

  Deno.bench(`sign:${s.name}`, { group }, async () => {
    const _sig = await signer.sign(msg);
  });

  Deno.bench(`createVerifier:${s.name}`, { group }, async () => {
    const _verifier = await s.createVerifier(pk);
  });

  Deno.bench(`verify:${s.name}`, { group }, async () => {
    const _ok = await verifier.verify(sig, msg);
  });
}
