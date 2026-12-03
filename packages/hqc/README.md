<p align="center">
  <img src="https://raw.githubusercontent.com/dajiaji/webpqc/main/assets/webpqc-logo.png" alt="webpqc logo" width="200" />
</p>

<h1 align="center">@webpqc/hqc</h1>

<div align="center">
<a href="https://jsr.io/@webpqc/hqc"><img src="https://jsr.io/badges/@webpqc/hqc" alt="JSR"/></a>
<a href="https://www.npmjs.com/package/@webpqc/hqc"><img src="https://img.shields.io/npm/v/@webpqc/hqc?color=%23EE3214" alt="NPM"/></a>
<img src="https://github.com/dajiaji/webpqc/actions/workflows/ci_browsers.yml/badge.svg" alt="Browser CI" />
<img src="https://github.com/dajiaji/webpqc/actions/workflows/ci_node.yml/badge.svg" alt="Node.js CI" />
<img src="https://github.com/dajiaji/webpqc/actions/workflows/ci_deno.yml/badge.svg" alt="Deno CI" />
<img src="https://github.com/dajiaji/webpqc/actions/workflows/ci_cloudflare.yml/badge.svg" alt="Cloudflare Workers CI" />
<img src="https://github.com/dajiaji/webpqc/actions/workflows/ci_bun.yml/badge.svg" alt="bun CI" />
<img src="https://github.com/dajiaji/webpqc/actions/workflows/ci_llrt.yml/badge.svg" alt="LLRT CI" />
</div>

<div align="center">
An HQC (Hamming Quasi-Cyclic) implementation written in TypeScript.<br>
</div>
<p></p>

<div align="center">

[Documentation for main](https://dajiaji.github.io/webpqc/docs/hqc/main/)

</div>

- ✅ HQC ([HQC specifications v5.1](https://pqc-hqc.org/resources.html))
  support: HQC-1, HQC-3 and HQC-5.
- ✅ Written in TypeScript.
- ✅ Deterministic key generation support.
- ✅ Constant-time validation for ciphertext.
- ✅ Follows the countermeasures of the reference implementation against timing
  attacks: the polynomial multiplication does not take advantage of the sparsity
  of the secret vectors, the supports of the fixed weight vectors are not used
  as memory indices, and the decoders run the same sequence of operations for
  any word.
- ✅ No dependencies on other libraries.
- ✅ Tree-shaking friendly: key generation, encapsulation and decapsulation are
  separated.
- ✅ The same API as [`@webpqc/mlkem`](../mlkem/): an encapsulator holds a
  public key and a decapsulator a private key, and all the operations are
  asynchronous.
- ✅ Passed all the tests published by the HQC team with the
  [reference implementation v5.1.0](https://gitlab.com/pqc-hqc/hqc):
  - the Known Answer Test values (100 vectors for each parameter set),
  - the examples with intermediate values,
  - the Reed-Solomon test vectors (800 vectors for each parameter set).

> [!WARNING]
> HQC was selected by NIST for standardization in March 2025, but the standard
> (FIPS 207) has not been finalized yet. This package implements the HQC
> specifications v5.1 (2026-11-09) of the HQC team, and its outputs will change
> if the standard differs from them. It is not compatible with the
> implementations of the earlier versions of HQC, such as the one of the fourth
> round of the NIST PQC standardization process.

> [!WARNING]
> This package is at an early stage. The API may change, and the implementation
> has not been audited.

## Installation

`@webpqc/hqc` is published on [JSR](https://jsr.io/@webpqc/hqc) and
[npm](https://www.npmjs.com/package/@webpqc/hqc). It is an ESM-only package, and
requires Node.js 20 or later.

```sh
# Node.js, Cloudflare Workers and Bun, using npm:
npm install @webpqc/hqc
# Node.js, Cloudflare Workers and Bun, using jsr:
npx jsr add @webpqc/hqc
# Deno:
deno add jsr:@webpqc/hqc
```

## Usage

```ts
import {
  createHqc3Decapsulator,
  createHqc3Encapsulator,
  generateHqc3KeyPair,
} from "@webpqc/hqc";

// A recipient generates a key pair. The private key is a 32-octet seed.
// The functions of HQC-1 and HQC-5 are also available.
const [pkR, skR] = await generateHqc3KeyPair();
//// Deterministic key generation is also supported
// import { deriveHqc3KeyPair } from "@webpqc/hqc";
// const seed = new Uint8Array(32);
// globalThis.crypto.getRandomValues(seed);
// const [pkR, skR] = await deriveHqc3KeyPair(seed);

// A sender creates an encapsulator which holds pkR, and generates a
// ciphertext and a shared secret with it.
const sender = await createHqc3Encapsulator(pkR);
const [ct, ssS] = await sender.encap();

// The recipient creates a decapsulator which holds skR, and generates the
// same shared secret from the ciphertext.
const recipient = await createHqc3Decapsulator(skR);
const ssR = await recipient.decap(ct);

// Erase the private key which the decapsulator holds, when it is no longer
// needed.
recipient.destroy();

// ssS and ssR contain the same bytes
```

### Ephemeral key pairs

For a key pair which is used for one exchange, `generateHqc*Decapsulator`
generates it and resolves to the public key and a decapsulator which already
holds the private key, so that the private key is neither derived again nor
handed to the application.

```ts
import { createHqc3Encapsulator, generateHqc3Decapsulator } from "@webpqc/hqc";

const [pk, recipient] = await generateHqc3Decapsulator();

// The peer, which is given pk, sends ct back.
const [ct, ssS] = await (await createHqc3Encapsulator(pk)).encap();

const ssR = await recipient.decap(ct);
recipient.destroy();
// ssS and ssR contain the same bytes
```

## API

The functions of a parameter set are named after it: `Hqc1`, `Hqc3` or `Hqc5`
for `*` below. All of them return a promise.

| Function                            | Description                                                                       |
| ----------------------------------- | --------------------------------------------------------------------------------- |
| `generateHqc*KeyPair()`             | Generates a key pair `[publicKey, privateKey]`.                                   |
| `deriveHqc*KeyPair(seed)`           | Derives a key pair `[publicKey, privateKey]` from a 32-octet seed.                |
| `createHqc*Encapsulator(pk, opts?)` | Creates an encapsulator which holds a public key.                                 |
| `createHqc*Decapsulator(sk, opts?)` | Creates a decapsulator which holds a private key.                                 |
| `generateHqc*Decapsulator(opts?)`   | Generates a key pair, and gives `[publicKey, decapsulator]` with its private key. |

| Method                      | Description                                                |
| --------------------------- | ---------------------------------------------------------- |
| `encapsulator.encap(opts?)` | Generates `[ciphertext, sharedSecret]` for the public key. |
| `decapsulator.decap(ct)`    | Generates the shared secret from a ciphertext.             |
| `decapsulator.destroy()`    | Erases the private key which the decapsulator holds.       |

The sizes are as follows, in octets:

| Parameter set | NIST security category | Public key | Private key | Ciphertext | Shared secret |
| ------------- | ---------------------- | ---------- | ----------- | ---------- | ------------- |
| HQC-1         | 1                      | 2241       | 32          | 4433       | 32            |
| HQC-3         | 3                      | 4514       | 32          | 8978       | 32            |
| HQC-5         | 5                      | 7237       | 32          | 14421      | 32            |

- The private key is in the compressed format, which is the default one of the
  specifications: it is the 32-octet seed which the key pair is derived from
  (`seed_kem`). `deriveHqc*KeyPair(seed)` therefore returns a copy of the seed
  as the private key. A decapsulator derives the key pair from it once, when it
  is created, and an encapsulator likewise decodes the public key once.
- The option `seed` of `encap`, as `encap({ seed })`, is `m || salt`, where `m`
  is a message of 16 (HQC-1), 24 (HQC-3) or 32 (HQC-5) octets and `salt` is 16
  octets. It makes the encapsulation deterministic, and is intended for the
  tests.
- `decap` resolves to a pseudorandom shared secret for an invalid ciphertext of
  the correct length (implicit rejection), instead of rejecting.
- `decap` rejects after `destroy()`.

The promises are rejected with `HqcError` for an invalid argument: what is not a
`Uint8Array`, a seed, a key or a ciphertext of an incorrect length, or a public
key of which an unused bit is set.

See the [documentation](https://dajiaji.github.io/webpqc/docs/hqc/main/) for the
details of the API, and [bench/bundle](../../bench/bundle/) for the bundle
sizes.

### Web Cryptography API

`createHqc*Encapsulator`, `createHqc*Decapsulator` and
`generateHqc*Decapsulator` take the option `useWebCrypto` of
[`@webpqc/mlkem`](../mlkem/#web-cryptography-api): `"auto"` (default), `true` or
`false`.

```ts
const sender = await createHqc3Encapsulator(pk, { useWebCrypto: false });
```

It has no effect so far. HQC is not among the algorithms of
[Modern Algorithms in the Web Cryptography API](https://wicg.github.io/webcrypto-modern-algos/),
and no runtime has it, so there is nothing to delegate to and the TypeScript
implementation always runs. The option is there so that an application need not
change when a runtime has HQC, which is also why the operations are
asynchronous.

## Performance

HQC is slower than ML-KEM, and so is this implementation: its cost is dominated
by the multiplications of polynomials of 17669 to 57637 coefficients, which are
done without using the sparsity of the secret operand in order not to leak it.
Run `deno task bench` in this directory to see the benchmark results. They are
around the following on a laptop (AMD Ryzen 9 6900HX, Deno 2.9):

| Parameter set | `generateHqc*KeyPair` | `encap` | `decap` |
| ------------- | --------------------- | ------- | ------- |
| HQC-1         | 0.9 ms                | 1.7 ms  | 2.5 ms  |
| HQC-3         | 2.6 ms                | 5.1 ms  | 7.7 ms  |
| HQC-5         | 4.7 ms                | 9.2 ms  | 14 ms   |

`createHqc*Decapsulator` takes about the time of the key generation, as it
derives the key pair from the private key, and `createHqc*Encapsulator` about
0.1 ms.

## Limitations

- The expanded format of the private key is not supported.
- JavaScript gives no guarantee about the execution time. The code avoids the
  branches, the table lookups, the divisions and the floating-point operations
  which depend on secret values, but the resistance to side-channel attacks
  cannot be ensured in this language.

## Contributing

We welcome all kind of contributions, filing issues, suggesting new features or
sending PRs.
