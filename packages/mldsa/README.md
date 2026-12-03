<p align="center">
  <img src="https://raw.githubusercontent.com/dajiaji/webpqc/main/assets/webpqc-logo.png" alt="webpqc logo" width="200" />
</p>

<h1 align="center">@webpqc/mldsa</h1>

<div align="center">
<a href="https://jsr.io/@webpqc/mldsa"><img src="https://jsr.io/badges/@webpqc/mldsa" alt="JSR"/></a>
<a href="https://www.npmjs.com/package/@webpqc/mldsa"><img src="https://img.shields.io/npm/v/@webpqc/mldsa?color=%23EE3214" alt="NPM"/></a>
<img src="https://github.com/dajiaji/webpqc/actions/workflows/ci_browsers.yml/badge.svg" alt="Browser CI" />
<img src="https://github.com/dajiaji/webpqc/actions/workflows/ci_node.yml/badge.svg" alt="Node.js CI" />
<img src="https://github.com/dajiaji/webpqc/actions/workflows/ci_deno.yml/badge.svg" alt="Deno CI" />
<img src="https://github.com/dajiaji/webpqc/actions/workflows/ci_cloudflare.yml/badge.svg" alt="Cloudflare Workers CI" />
<img src="https://github.com/dajiaji/webpqc/actions/workflows/ci_bun.yml/badge.svg" alt="bun CI" />
</div>

<div align="center">
An ML-DSA (NIST FIPS 204) implementation written in TypeScript.<br>
</div>
<p></p>

<div align="center">

[Documentation for main](https://dajiaji.github.io/webpqc/docs/mldsa/main/)

</div>

- ✅ ML-DSA ([NIST FIPS 204](https://csrc.nist.gov/pubs/fips/204/final))
  support: ML-DSA-44, ML-DSA-65 and ML-DSA-87.
- ✅ Written in TypeScript.
- ✅ Hedged and deterministic signing, with a context string.
- ✅ Deterministic key generation support.
- ✅ No dependencies on other libraries.
- ✅ Tree-shaking friendly: the verifier is separated from the signer, so an
  application which only verifies signatures does not bundle the code for key
  generation and signing.
- ✅ Uses the native ML-DSA of the Web Cryptography API when the runtime has it,
  and falls back to the TypeScript implementation otherwise. The private key is
  a 32-octet seed, as it is there.
- ✅ Passed all the tests for the pure ML-DSA published by:
  - [usnistgov/ACVP-Server](https://github.com/usnistgov/ACVP-Server/tree/master/gen-val/json-files)
    (the ACVP test vectors by NIST)
  - [C2SP/wycheproof](https://github.com/C2SP/wycheproof/tree/main/testvectors_v1)
    (Project Wycheproof, started by Google)

> [!WARNING]
> This package is at an early stage. The API may change, and the implementation
> has not been audited.

## Installation

`@webpqc/mldsa` is published on [JSR](https://jsr.io/@webpqc/mldsa) and
[npm](https://www.npmjs.com/package/@webpqc/mldsa). It is an ESM-only package,
and requires Node.js 20 or later.

```sh
# Node.js, Cloudflare Workers and Bun, using npm:
npm install @webpqc/mldsa
# Node.js, Cloudflare Workers and Bun, using jsr:
npx jsr add @webpqc/mldsa
# Deno:
deno add jsr:@webpqc/mldsa
```

## Usage

```ts
import {
  createMlDsa65Signer,
  createMlDsa65Verifier,
  generateMlDsa65KeyPair,
} from "@webpqc/mldsa";

// Generate a key pair. The private key is a 32-octet seed.
// generateMlDsa44KeyPair and generateMlDsa87KeyPair are also available.
const [pk, sk] = await generateMlDsa65KeyPair();
//// Deterministic key generation is also supported
// const seed = new Uint8Array(32);
// globalThis.crypto.getRandomValues(seed);
// const [pk, sk] = await deriveMlDsa65KeyPair(seed);

// Create a signer which holds the private key.
// createMlDsa44Signer and createMlDsa87Signer are also available.
const signer = await createMlDsa65Signer(sk);

// The signer signs any number of messages.
const msg = new TextEncoder().encode("hello world");
const sig = await signer.sign(msg);

// Erase the private key which the signer holds, when it is no longer needed.
signer.destroy();

// Create a verifier which holds the public key.
// createMlDsa44Verifier and createMlDsa87Verifier are also available.
const verifier = await createMlDsa65Verifier(pk);

// The verifier verifies any number of signatures.
const ok = await verifier.verify(sig, msg);
// ok === true
```

### Context string

A signature can be bound to a context string of at most 255 octets. The verifier
has to pass the same one.

```ts
import {
  createMlDsa65Signer,
  createMlDsa65Verifier,
  generateMlDsa65KeyPair,
} from "@webpqc/mldsa";

const [pk, sk] = await generateMlDsa65KeyPair();
const signer = await createMlDsa65Signer(sk);
const verifier = await createMlDsa65Verifier(pk);
const msg = new TextEncoder().encode("hello world");
const context = new TextEncoder().encode("my protocol v1");

const sig = await signer.sign(msg, { context });
const ok = await verifier.verify(sig, msg, { context });
// ok === true
```

### Deterministic signing

`sign` is hedged by default: it mixes fresh randomness into each signature, as
FIPS 204 recommends. Passing a 32-octet `seed` (`rnd` in FIPS 204) makes it
reproducible, and 32 zero octets give the deterministic variant of FIPS 204.

```ts
import { createMlDsa65Signer, generateMlDsa65KeyPair } from "@webpqc/mldsa";

const [_pk, sk] = await generateMlDsa65KeyPair();
const signer = await createMlDsa65Signer(sk);
const msg = new TextEncoder().encode("hello world");

const sig = await signer.sign(msg, { seed: new Uint8Array(32) });
```

### Private key formats

The private key is the 32-octet seed of FIPS 204 (`xi`), which is also what the
Web Cryptography API imports and exports (`raw-seed`). `createMlDsa*Signer` also
accepts a private key in the expanded form of FIPS 204 (`skEncode`), and
`expandMlDsa*PrivateKey` converts a seed to it, for interoperability with an
implementation which needs that form. The expanded form cannot be converted back
to a seed.

```ts
import {
  createMlDsa65Signer,
  expandMlDsa65PrivateKey,
  generateMlDsa65KeyPair,
} from "@webpqc/mldsa";

const [_pk, sk] = await generateMlDsa65KeyPair();
const expanded = await expandMlDsa65PrivateKey(sk); // 4032 octets

// The same signer as createMlDsa65Signer(sk).
const signer = await createMlDsa65Signer(expanded);
```

### Web Cryptography API

A signer and a verifier delegate signing and verification to the native ML-DSA
of the runtime, defined by
[Modern Algorithms in the Web Cryptography API](https://wicg.github.io/webcrypto-modern-algos/),
if it has one, and use the TypeScript implementation otherwise. The option
`useWebCrypto` of `createMlDsa*Signer` and `createMlDsa*Verifier` controls it:

| `useWebCrypto`     | Delegates                                                                                        |
| ------------------ | ------------------------------------------------------------------------------------------------ |
| `"auto"` (default) | If the runtime has the native ML-DSA, except Node.js before 24.23 and 26.12 (see below).         |
| `true`             | If the runtime has the native ML-DSA, also on those versions of Node.js.                         |
| `false`            | Never: the TypeScript implementation does everything, and the native one is not even looked for. |

```ts
import { createMlDsa65Signer, generateMlDsa65KeyPair } from "@webpqc/mldsa";

const [_pk, sk] = await generateMlDsa65KeyPair();
const signer = await createMlDsa65Signer(sk, { useWebCrypto: false });
```

Both implementations give the same results, and accept the signatures of each
other. Whether the runtime has the native ML-DSA is found out when a signer or a
verifier is created, by importing the key to it. The TypeScript implementation
is used, also with a native one, for:

- a private key in the expanded form, which the Web Cryptography API does not
  import,
- signing with a `seed`, which the Web Cryptography API cannot be given,
- a context string, if the runtime does not support one (Deno 2.9: see below).

Node.js before 24.23 and 26.12 prints an `ExperimentalWarning` once its native
ML-DSA is used, even only to find out whether it is available, so `"auto"` does
not use it there. Deno 2.9 rejects a non-empty context string: it fails to sign
with one, and rejects every signature with one. A signature which the native
implementation rejects is therefore verified again by the TypeScript
implementation, and a signer or a verifier which finds out that the native one
does not support a context string does not delegate an operation with one any
more.

| Runtime                              | Native ML-DSA (checked 2026-12)                      |
| ------------------------------------ | ---------------------------------------------------- |
| Chromium 159                         | Yes                                                  |
| Firefox 159, WebKit (Safari)         | No                                                   |
| Node.js 24.23+, 26.12+               | Yes                                                  |
| Node.js before 24.23, 25, 26.0–26.11 | With `ExperimentalWarning`: `"auto"` does not use it |
| Deno 2.9                             | Yes, without a context string                        |
| Bun 1.4                              | Yes                                                  |

## API

All the functions and the methods are asynchronous, so that they can be
delegated to the Web Cryptography API. A signer holds a private key and a
verifier a public key, so a key is decoded only once for any number of messages.
They are separate, so that a bundler includes only the code of the role which an
application uses.

There is a set of the functions for each parameter set (`44`, `65` and `87`):

| Function                           | Returns                             | Description                                                               |
| ---------------------------------- | ----------------------------------- | ------------------------------------------------------------------------- |
| `generateMlDsa65KeyPair()`         | `Promise<[Uint8Array, Uint8Array]>` | Generates a key pair `[publicKey, privateKey]`.                           |
| `deriveMlDsa65KeyPair(seed)`       | `Promise<[Uint8Array, Uint8Array]>` | Derives a key pair `[publicKey, privateKey]` from a 32-octet seed.        |
| `expandMlDsa65PrivateKey(seed)`    | `Promise<Uint8Array>`               | Expands a private key (a seed) to the expanded form of FIPS 204.          |
| `createMlDsa65Signer(sk, opts?)`   | `Promise<MlDsaSignerInterface>`     | Creates a signer which holds a private key: a seed, or the expanded form. |
| `createMlDsa65Verifier(pk, opts?)` | `Promise<MlDsaVerifierInterface>`   | Creates a verifier which holds a public key.                              |

| Interface                | Method                    | Description                                                         |
| ------------------------ | ------------------------- | ------------------------------------------------------------------- |
| `MlDsaSignerInterface`   | `sign(msg, opts?)`        | Signs a message and resolves to the signature.                      |
| `MlDsaSignerInterface`   | `destroy()`               | Erases the private key which the signer holds. `sign` rejects then. |
| `MlDsaVerifierInterface` | `verify(sig, msg, opts?)` | Verifies a signature and resolves to `true` if it is valid.         |

The private key which `generateMlDsa*KeyPair` and `deriveMlDsa*KeyPair` return
is the seed itself. A signer and a verifier hold a copy of the key, so the
caller can erase its own one after creating them.

`verify` resolves to `false` for an invalid signature, and also for a signature
of an incorrect length (FIPS 204, Section 3.6.2). The functions and the methods
reject with `MlDsaError` for any other invalid argument: one which is not a
`Uint8Array`, a private key or a public key of an incorrect length, a private
key in the expanded form with out-of-range values, a context string longer than
255 octets, or a seed of an incorrect length. An invalid key is reported when
the signer or the verifier is created.

| Parameter set | Public key | Private key (seed) | Private key (expanded) | Signature |
| ------------- | ---------- | ------------------ | ---------------------- | --------- |
| ML-DSA-44     | 1312       | 32                 | 2560                   | 2420      |
| ML-DSA-65     | 1952       | 32                 | 4032                   | 3309      |
| ML-DSA-87     | 2592       | 32                 | 4896                   | 4627      |

See [bench/bundle](../../bench/bundle/) for the bundle sizes of each role.

## Limitations

- HashML-DSA (the pre-hash variant of FIPS 204) is not supported.
- The external mu interface is not exposed.

## Contributing

We welcome all kind of contributions, filing issues, suggesting new features or
sending PRs.
