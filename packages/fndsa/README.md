<p align="center">
  <img src="https://raw.githubusercontent.com/dajiaji/webpqc/main/assets/webpqc-logo.png" alt="webpqc logo" width="200" />
</p>

<h1 align="center">@webpqc/fndsa</h1>

<div align="center">
<a href="https://jsr.io/@webpqc/fndsa"><img src="https://jsr.io/badges/@webpqc/fndsa" alt="JSR"/></a>
<a href="https://www.npmjs.com/package/@webpqc/fndsa"><img src="https://img.shields.io/npm/v/@webpqc/fndsa?color=%23EE3214" alt="NPM"/></a>
<img src="https://github.com/dajiaji/webpqc/actions/workflows/ci_browsers.yml/badge.svg" alt="Browser CI" />
<img src="https://github.com/dajiaji/webpqc/actions/workflows/ci_node.yml/badge.svg" alt="Node.js CI" />
<img src="https://github.com/dajiaji/webpqc/actions/workflows/ci_deno.yml/badge.svg" alt="Deno CI" />
<img src="https://github.com/dajiaji/webpqc/actions/workflows/ci_cloudflare.yml/badge.svg" alt="Cloudflare Workers CI" />
<img src="https://github.com/dajiaji/webpqc/actions/workflows/ci_bun.yml/badge.svg" alt="bun CI" />
<img src="https://github.com/dajiaji/webpqc/actions/workflows/ci_llrt.yml/badge.svg" alt="LLRT CI" />
</div>

<div align="center">
An experimental FN-DSA (Falcon) implementation written in TypeScript.<br>
</div>
<p></p>

<div align="center">

[Documentation for main](https://dajiaji.github.io/webpqc/docs/fndsa/main/)

</div>

> [!WARNING]
> FN-DSA is not standardized yet: FIPS 206 has not been published, even as a
> draft. This package implements **Falcon of the round 3 submission**
> ([Falcon specification v1.2](https://falcon-sign.info/falcon.pdf)), from which
> FN-DSA is derived, under the names which FIPS 206 is expected to use. It is
> **not compatible with FN-DSA**: NIST has announced that FIPS 206 changes the
> hashing of the message, and specifies key generation and signing with
> fixed-point arithmetic. The keys and the signatures of this package will
> change when the draft is published.

> [!WARNING]
> This package is at an early stage. The API may change, and the implementation
> has not been audited. See also [Limitations](#limitations): signing uses the
> floating-point arithmetic of JavaScript on secret values.

- ✅ Falcon-512 and Falcon-1024 of the round 3 submission, as FN-DSA-512 and
  FN-DSA-1024.
- ✅ Written in TypeScript.
- ✅ Deterministic key generation support.
- ✅ The same outputs as the reference implementation, bit for bit: only the
  floating-point operations which IEEE 754 defines exactly are used, in the same
  order.
- ✅ No dependencies on other libraries.
- ✅ Tree-shaking friendly: key generation, the signer and the verifier are
  separated, so an application bundles only the code of the roles which it uses.
  Verification uses only integers.
- ✅ The same API as [`@webpqc/mldsa`](../mldsa/) and
  [`@webpqc/slhdsa`](../slhdsa/): a signer holds a private key and a verifier a
  public key, and all the operations are asynchronous.
- ✅ Passed the Known Answer Test values of the round 3 submission (100 vectors
  for each parameter set): the key pairs are the same for 200 of 200, and the
  signatures, once converted to the format of this package, for 199 of 200. The
  other one (`count = 82` of Falcon-1024) is of 1281 octets, which does not fit
  in the fixed size of 1280: another signature is sampled instead, as the padded
  format of the reference implementation does.

## Installation

`@webpqc/fndsa` is published on [JSR](https://jsr.io/@webpqc/fndsa) and
[npm](https://www.npmjs.com/package/@webpqc/fndsa). It is an ESM-only package,
and requires Node.js 20 or later.

```sh
# Node.js, Cloudflare Workers and Bun, using npm:
npm install @webpqc/fndsa
# Node.js, Cloudflare Workers and Bun, using jsr:
npx jsr add @webpqc/fndsa
# Deno:
deno add jsr:@webpqc/fndsa
```

## Usage

```ts
import {
  createFnDsa512Signer,
  createFnDsa512Verifier,
  generateFnDsa512KeyPair,
} from "@webpqc/fndsa";

// A signer generates a key pair.
// The functions of FN-DSA-1024 are also available.
const [pk, sk] = await generateFnDsa512KeyPair();
//// Deterministic key generation is also supported
// import { deriveFnDsa512KeyPair } from "@webpqc/fndsa";
// const seed = new Uint8Array(48);
// globalThis.crypto.getRandomValues(seed);
// const [pk, sk] = await deriveFnDsa512KeyPair(seed);

// The signer creates a signer which holds sk, and signs a message with it.
const signer = await createFnDsa512Signer(sk);
const msg = new TextEncoder().encode("hello world");
const sig = await signer.sign(msg);

// Erase the private key which the signer holds, when it is no longer needed.
signer.destroy();

// A verifier creates a verifier which holds pk, and verifies the signature.
const verifier = await createFnDsa512Verifier(pk);
const ok = await verifier.verify(sig, msg);
// ok === true
```

## API

The functions of a parameter set are named after it: `FnDsa512` or `FnDsa1024`
for `*` below. All of them return a promise.

| Function                          | Description                                                        |
| --------------------------------- | ------------------------------------------------------------------ |
| `generateFnDsa*KeyPair()`         | Generates a key pair `[publicKey, privateKey]`.                    |
| `deriveFnDsa*KeyPair(seed)`       | Derives a key pair `[publicKey, privateKey]` from a 48-octet seed. |
| `createFnDsa*Signer(sk, opts?)`   | Creates a signer which holds a private key.                        |
| `createFnDsa*Verifier(pk, opts?)` | Creates a verifier which holds a public key.                       |

| Method                      | Description                                    |
| --------------------------- | ---------------------------------------------- |
| `signer.sign(msg)`          | Signs a message: resolves to the signature.    |
| `signer.destroy()`          | Erases the private key which the signer holds. |
| `verifier.verify(sig, msg)` | Resolves to true if the signature is valid.    |

The sizes are as follows, in octets:

| Parameter set | NIST security category | Public key | Private key | Signature |
| ------------- | ---------------------- | ---------- | ----------- | --------- |
| FN-DSA-512    | 1                      | 897        | 1281        | 666       |
| FN-DSA-1024   | 5                      | 1793       | 2305        | 1280      |

- The keys are in the encodings of the Falcon specification (a header octet,
  then h for a public key, and f, g and F for a private key).
- Unlike the other packages of webpqc, the private key is not the seed which the
  key pair is derived from, as key generation takes much longer than decoding a
  key. `deriveFnDsa*KeyPair(seed)` therefore returns an encoded private key, and
  there is no function which expands a seed. The seed is expanded with SHAKE256,
  as the reference implementation does.
- A signature is randomized: it has a nonce of 40 random octets, and signing the
  same message again gives another signature. There is neither a deterministic
  variant nor a context string.
- A signature is in the padded format of the reference implementation: the
  compressed signature (the header `0x30 + logn`, the nonce and the compressed
  s2), padded with zeros to the fixed size above. `verify` also accepts a
  signature in the compressed format, which is the same without the padding and
  may be longer than the fixed size (752 and 1462 octets at most), and nothing
  else: in particular, a signed message of the NIST API has to be converted.
- `sign` rejects after `destroy()`.

The promises are rejected with `FnDsaError` for an invalid argument: what is not
a `Uint8Array`, a seed or a key of an incorrect length, a key which cannot be
decoded, or a private key which does not satisfy f * G - g * F = q or of which f
and g are not as short as key generation requires. `verify` resolves to false
for a signature which cannot be decoded.

See [bench/bundle](../../bench/bundle/) for the bundle sizes of the other
packages.

### Web Cryptography API

`createFnDsa*Signer` and `createFnDsa*Verifier` take the option `useWebCrypto`
of [`@webpqc/mldsa`](../mldsa/#web-cryptography-api): `"auto"` (default), `true`
or `false`.

```ts
const signer = await createFnDsa512Signer(sk, { useWebCrypto: false });
```

It has no effect so far. FN-DSA is not among the algorithms of
[Modern Algorithms in the Web Cryptography API](https://wicg.github.io/webcrypto-modern-algos/),
and no runtime has it, so there is nothing to delegate to and the TypeScript
implementation always runs. The option is there so that an application need not
change when a runtime has FN-DSA, which is also why the operations are
asynchronous.

## Performance

Run `deno task bench` in this directory to see the benchmark results. They are
around the following on a laptop (AMD Ryzen 9 6900HX, Deno 2.9):

| Parameter set | `generateFnDsa*KeyPair` | `createFnDsa*Signer` | `sign` | `verify` |
| ------------- | ----------------------- | -------------------- | ------ | -------- |
| FN-DSA-512    | 22 ms                   | 0.32 ms              | 1.2 ms | 0.04 ms  |
| FN-DSA-1024   | 68 ms                   | 0.62 ms              | 2.3 ms | 0.07 ms  |

The time of key generation varies a lot from a key pair to another, as
candidates are generated until one is suitable. A signer expands its private key
once, when it is created, to the form which signing uses.

## Limitations

- It is Falcon of the round 3 submission, not FN-DSA of FIPS 206: see the
  warning above.
- Signing computes with the floating-point numbers of JavaScript (IEEE 754
  binary64) on values which depend on the private key, as the reference
  implementation does with the ones of the processor. The operations are
  additions, subtractions, multiplications, divisions and square roots, of which
  the time may depend on the operands on some processors. NIST plans to specify
  FN-DSA with fixed-point arithmetic for this reason.
- JavaScript gives no guarantee about the execution time. Key generation and
  signing follow the reference implementation, which avoids the branches and the
  table lookups which depend on secret values where its design requires it, but
  the resistance to side-channel attacks cannot be ensured in this language.
- The signature formats other than the padded and the compressed ones (the
  constant-time format, and the key-recovery mode) are not supported.

## Acknowledgements

The implementation is a port of the
[reference implementation of Falcon](https://falcon-sign.info/) by Thomas
Pornin, which is under the MIT license. Its copyright notice and license are in
[LICENSE](./LICENSE), and in a legal comment which bundlers keep.

## Contributing

We welcome all kind of contributions, filing issues, suggesting new features or
sending PRs.
