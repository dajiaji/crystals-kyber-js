<p align="center">
  <img src="https://raw.githubusercontent.com/dajiaji/webpqc/main/assets/webpqc-logo.png" alt="webpqc logo" width="200" />
</p>

<h1 align="center">@webpqc/slhdsa</h1>

<div align="center">
An SLH-DSA (NIST FIPS 205) implementation written in TypeScript.<br>
</div>

<div align="center">
<a href="https://jsr.io/@webpqc/slhdsa"><img src="https://jsr.io/badges/@webpqc/slhdsa" alt="JSR"/></a>
<a href="https://www.npmjs.com/package/@webpqc/slhdsa"><img src="https://img.shields.io/npm/v/@webpqc/slhdsa?color=%23EE3214" alt="NPM"/></a>
<img src="https://github.com/dajiaji/webpqc/actions/workflows/ci_browsers.yml/badge.svg" alt="Browser CI" />
<img src="https://github.com/dajiaji/webpqc/actions/workflows/ci_node.yml/badge.svg" alt="Node.js CI" />
<img src="https://github.com/dajiaji/webpqc/actions/workflows/ci_deno.yml/badge.svg" alt="Deno CI" />
<img src="https://github.com/dajiaji/webpqc/actions/workflows/ci_cloudflare.yml/badge.svg" alt="Cloudflare Workers CI" />
<img src="https://github.com/dajiaji/webpqc/actions/workflows/ci_bun.yml/badge.svg" alt="bun CI" />
</div>

<p></p>

<div align="center">

[Documentation for main](https://dajiaji.github.io/webpqc/docs/slhdsa/main/)

</div>

- ✅ SLH-DSA ([NIST FIPS 205](https://csrc.nist.gov/pubs/fips/205/final))
  support: the six parameter sets with SHAKE, SLH-DSA-SHAKE-128s, -128f, -192s,
  -192f, -256s and -256f.
- ✅ Written in TypeScript.
- ✅ Hedged and deterministic signing, with a context string.
- ✅ Deterministic key generation support.
- ✅ No dependencies on other libraries.
- ✅ Tree-shaking friendly: the verifier is separated from the signer, so an
  application which only verifies signatures does not bundle the code for key
  generation and signing.
- ✅ The same API style as [`@webpqc/mlkem`](../mlkem/) and
  [`@webpqc/mldsa`](../mldsa/).
- ✅ Passed all the tests for the pure SLH-DSA with SHAKE published by
  [usnistgov/ACVP-Server](https://github.com/usnistgov/ACVP-Server/tree/master/gen-val/json-files)
  (the ACVP test vectors by NIST).

> [!WARNING]
> This package is at an early stage. The API may change, and the implementation
> has not been audited.

> [!NOTE]
> In the future, this package aims to use the native SLH-DSA defined by
> [Modern Algorithms in the Web Cryptography API](https://wicg.github.io/webcrypto-modern-algos/)
> when available, and fall back to the TypeScript implementation otherwise.

## Installation

`@webpqc/slhdsa` is published on [JSR](https://jsr.io/@webpqc/slhdsa) and
[npm](https://www.npmjs.com/package/@webpqc/slhdsa). It is an ESM-only package,
and requires Node.js 20 or later.

```sh
# Node.js, Cloudflare Workers and Bun, using npm:
npm install @webpqc/slhdsa
# Node.js, Cloudflare Workers and Bun, using jsr:
npx jsr add @webpqc/slhdsa
# Deno:
deno add jsr:@webpqc/slhdsa
```

## Usage

```ts
import {
  createSlhDsaShake128sSigner,
  createSlhDsaShake128sVerifier,
} from "@webpqc/slhdsa";

// Create a pre-initialized signer, which generates keys and signs.
// There is one for each parameter set, e.g. createSlhDsaShake256fSigner.
const signer = await createSlhDsaShake128sSigner();

// The signer generates a key pair.
const [pk, sk] = signer.generateKeyPair();
//// Deterministic key generation is also supported
// const seed = new Uint8Array(48); // 3n octets: SK.seed || SK.prf || PK.seed
// globalThis.crypto.getRandomValues(seed);
// const [pk, sk] = signer.deriveKeyPair(seed);

// The signer signs a message with sk.
const msg = new TextEncoder().encode("hello world");
const sig = signer.sign(sk, msg);

// Create a pre-initialized verifier, which only verifies.
const verifier = await createSlhDsaShake128sVerifier();

// The verifier verifies the signature with pk.
const ok = verifier.verify(pk, sig, msg);
// ok === true
```

### Context string

A signature can be bound to a context string of at most 255 octets. The verifier
has to pass the same one.

```ts
import {
  createSlhDsaShake128fSigner,
  createSlhDsaShake128fVerifier,
} from "@webpqc/slhdsa";

const signer = await createSlhDsaShake128fSigner();
const verifier = await createSlhDsaShake128fVerifier();
const [pk, sk] = signer.generateKeyPair();
const msg = new TextEncoder().encode("hello world");
const context = new TextEncoder().encode("my protocol v1");

const sig = signer.sign(sk, msg, { context });
const ok = verifier.verify(pk, sig, msg, { context });
// ok === true
```

### Deterministic signing

`sign` is hedged by default: it mixes fresh randomness into each signature, as
FIPS 205 recommends. `deterministic: true` gives the deterministic variant of
FIPS 205, which uses no randomness. Passing an n-octet `seed` (`addrnd` in FIPS
205) in place of it makes the hedged variant reproducible.

```ts
import { createSlhDsaShake128fSigner } from "@webpqc/slhdsa";

const signer = await createSlhDsaShake128fSigner();
const [_pk, sk] = signer.generateKeyPair();
const msg = new TextEncoder().encode("hello world");

const sig = signer.sign(sk, msg, { deterministic: true });
```

## Parameter sets

The parameter sets differ in the security category, and in what they are
optimized for: the ones with `s` have small signatures, and the ones with `f`
are fast at key generation and signing. All the sizes are in octets, and n is
the size of a hash value.

| Parameter set      | Security category | n  | Public key | Private key | Signature |
| ------------------ | ----------------- | -- | ---------- | ----------- | --------- |
| SLH-DSA-SHAKE-128s | 1                 | 16 | 32         | 64          | 7856      |
| SLH-DSA-SHAKE-128f | 1                 | 16 | 32         | 64          | 17088     |
| SLH-DSA-SHAKE-192s | 3                 | 24 | 48         | 96          | 16224     |
| SLH-DSA-SHAKE-192f | 3                 | 24 | 48         | 96          | 35664     |
| SLH-DSA-SHAKE-256s | 5                 | 32 | 64         | 128         | 29792     |
| SLH-DSA-SHAKE-256f | 5                 | 32 | 64         | 128         | 49856     |

SLH-DSA is slow by design, as a signature is made of millions of hash
computations with the `s` parameter sets. As the operations are synchronous,
signing with them blocks the thread for seconds: run it in a worker where that
matters. Verification is fast with all the parameter sets. The times below are
rough ones on a laptop, to show the orders of magnitude; `deno task bench`
measures them, next to the ones of
[@noble/post-quantum](https://github.com/paulmillr/noble-post-quantum).

| Parameter set      | Key generation | Signing | Verification |
| ------------------ | -------------- | ------- | ------------ |
| SLH-DSA-SHAKE-128s | 0.5 s          | 3.5 s   | 7 ms         |
| SLH-DSA-SHAKE-128f | 7 ms           | 0.2 s   | 13 ms        |
| SLH-DSA-SHAKE-192s | 0.7 s          | 6 s     | 8 ms         |
| SLH-DSA-SHAKE-192f | 10 ms          | 0.3 s   | 21 ms        |
| SLH-DSA-SHAKE-256s | 0.4 s          | 5 s     | 13 ms        |
| SLH-DSA-SHAKE-256f | 28 ms          | 0.6 s   | 24 ms        |

## API

The factory functions return a promise of an instance whose operations are
synchronous. There are two kinds of them for each parameter set, so that a
bundler includes only the code of the role which an application uses:

| Factory function                                                          | Returns                   |
| ------------------------------------------------------------------------- | ------------------------- |
| `createSlhDsaShake128sSigner()`, ..., `createSlhDsaShake256fSigner()`     | `SlhDsaSignerInterface`   |
| `createSlhDsaShake128sVerifier()`, ..., `createSlhDsaShake256fVerifier()` | `SlhDsaVerifierInterface` |

| Interface                 | Method                        | Description                                                        |
| ------------------------- | ----------------------------- | ------------------------------------------------------------------ |
| `SlhDsaSignerInterface`   | `generateKeyPair()`           | Generates a key pair `[publicKey, privateKey]`.                    |
| `SlhDsaSignerInterface`   | `deriveKeyPair(seed)`         | Derives a key pair `[publicKey, privateKey]` from a 3n-octet seed. |
| `SlhDsaSignerInterface`   | `sign(sk, msg, opts?)`        | Signs a message and returns the signature.                         |
| `SlhDsaVerifierInterface` | `verify(pk, sig, msg, opts?)` | Verifies a signature and returns `true` if it is valid.            |

The seed of `deriveKeyPair` is `SK.seed || SK.prf || PK.seed` of FIPS 205, each
of which has n octets. The private key is
`SK.seed || SK.prf || PK.seed ||
PK.root`, and the public key is
`PK.seed || PK.root`.

`verify` returns `false` for an invalid signature, and also for a signature or a
public key of an incorrect length. The methods throw `SlhDsaError` for any other
invalid argument: one which is not a `Uint8Array`, a private key of an incorrect
length, a context string longer than 255 octets, or a seed of an incorrect
length. A `Uint8Array` which has lost its elements is also such an argument: one
whose buffer was detached, e.g. transferred to a worker, or resized so that the
view is out of bounds. It would otherwise be taken for an empty message or
context string.

`sign` also throws `SlhDsaError` if the root which it computes does not match
the `PK.root` of the private key. The root is the one of the hypertree, which
the last step of signing computes anyway from `SK.seed` and `PK.seed`, so the
check costs nothing. It detects a private key in which these three parts do not
belong together, e.g. one of another parameter set of the same security
category, which has the same length. It is not an integrity check of the whole
private key: `SK.prf` is not a part of the computation, so a change in it is not
detected, and gives signatures which are still valid.

See [bench/bundle](../../bench/bundle/) for the bundle sizes of each role.

## Limitations

- The parameter sets with SHA2 (SLH-DSA-SHA2-\*) are not supported.
- HashSLH-DSA (the pre-hash variant of FIPS 205) is not supported.

## Contributing

We welcome all kind of contributions, filing issues, suggesting new features or
sending PRs.
