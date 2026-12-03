<p align="center">
  <img src="https://raw.githubusercontent.com/dajiaji/webpqc/main/assets/webpqc-logo.png" alt="webpqc logo" width="200" />
</p>

<h1 align="center"> @webpqc/mlkem</h1>

<div align="center">
<a href="https://jsr.io/@webpqc/mlkem"><img src="https://jsr.io/badges/@webpqc/mlkem" alt="JSR"/></a>
<a href="https://www.npmjs.com/package/mlkem"><img src="https://img.shields.io/npm/v/mlkem?color=%23EE3214" alt="NPM"/></a>
<img src="https://github.com/dajiaji/webpqc/actions/workflows/ci_browsers.yml/badge.svg" alt="Browser CI" />
<img src="https://github.com/dajiaji/webpqc/actions/workflows/ci_node.yml/badge.svg" alt="Node.js CI" />
<img src="https://github.com/dajiaji/webpqc/actions/workflows/ci_deno.yml/badge.svg" alt="Deno CI" />
<img src="https://github.com/dajiaji/webpqc/actions/workflows/ci_cloudflare.yml/badge.svg" alt="Cloudflare Workers CI" />
<img src="https://github.com/dajiaji/webpqc/actions/workflows/ci_bun.yml/badge.svg" alt="bun CI" />
<img src="https://github.com/dajiaji/webpqc/actions/workflows/ci_llrt.yml/badge.svg" alt="LLRT CI" />
<a href="https://codecov.io/gh/dajiaji/webpqc">
  <img src="https://codecov.io/gh/dajiaji/webpqc/branch/main/graph/badge.svg?token=7I7JGKDDJ2" alt="codecov" />
</a>
</div>

<div align="center">
An ML-KEM (NIST FIPS 203) and CRYSTALS-KYBER implementation written in TypeScript.<br>
</div>
<p></p>

<div align="center">

[Documentation for main](https://dajiaji.github.io/webpqc/docs/main/)

</div>

This module is based on
[ntontutoveanu/crystals-kyber-javascript](https://github.com/antontutoveanu/crystals-kyber-javascript),
but includes the following improvements:

- ✅ ML-KEM ([NIST FIPS 203](https://csrc.nist.gov/pubs/fips/203/final))
  support.
- ✅ Written in TypeScript.
- ✅ Available on various JavaScript runtimes: Browsers, Node.js, Deno,
  Cloudflare Workers, etc.
- ✅ Deterministic key generation support.
- ✅ Constant-time validation for ciphertext.
- ✅ Better performance: The fastest pure TypeScript/JavaScript ML-KEM
  implementation available — approximately 5x faster than the original
  implementation. Run `deno task bench` in [packages/mlkem](./) to see the
  benchmark results.
- ✅ No dependencies on other libraries.
- ✅ Tree-shaking friendly: key generation, encapsulation and decapsulation are
  separated.
- ✅ Uses the native ML-KEM of the Web Cryptography API when the runtime has it,
  and falls back to the TypeScript implementation otherwise.
- ✅ Fix [KyberSlash](https://kyberslash.cr.yp.to/index.html) vulnerability.
- ✅ Passed all the tests published by:
  - [post-quantum-cryptography/KAT/MLKEM](https://github.com/post-quantum-cryptography/KAT/tree/main/MLKEM)
  - [C2SP/CCTV/ML-KEM](https://github.com/C2SP/CCTV/tree/main/ML-KEM)
  - [pq-crystals/kyber](https://github.com/pq-crystals/kyber) (10000 consecutive
    tests)

This repository has the following packages:

| package           | registry                                                                                                                                                                                      | description                                                                                                                                                                                                                                                                   |
| ----------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| crystals-kyber-js | [![npm](https://img.shields.io/npm/v/crystals-kyber-js?color=%23EE3214)](https://www.npmjs.com/package/crystals-kyber-js)                                                                     | `v1.x` implements CRYSTALS-KYBER, and `v2.x-` implements ML-KEM (NIST FIPS 203). `crystals-kyber-js` may become deprecated in the near future. Instead, we recommend switching to the following `mlkem` or `@webpqc/mlkem`.                                                   |
| mlkem             | [![npm](https://img.shields.io/npm/v/mlkem?color=%23EE3214)](https://www.npmjs.com/package/mlkem)                                                                                             | Implements only ML-KEM (NIST FIPS 203). It is an alias for the above `crystals-kyber-js` starting from `v2` onwards. We recommend using this package going forward.                                                                                                           |
| @webpqc/mlkem     | [![JSR](https://jsr.io/badges/@webpqc/mlkem)](https://jsr.io/@webpqc/mlkem) [![npm](https://img.shields.io/npm/v/@webpqc/mlkem?color=%23EE3214)](https://www.npmjs.com/package/@webpqc/mlkem) | Implements only ML-KEM (NIST FIPS 203). Available on both [jsr.io](https://jsr.io/) and npm. The npm packages (`@webpqc/mlkem`, `mlkem` and `crystals-kyber-js`) are built from the same source using [@deno/dnt](https://github.com/denoland/dnt) and have the same content. |

For Node.js, you can install `mlkem` via npm, yarn or pnpm:

```sh
npm install mlkem
```

Then, you can use it as follows:

```ts
import {
  createMlKem768Decapsulator,
  createMlKem768Encapsulator,
  // deriveMlKem768KeyPair,
  generateMlKem768KeyPair,
} from "mlkem";

async function doMlKem() {
  // A recipient generates a key pair. The private key is a 64-octet seed.
  // generateMlKem512KeyPair and generateMlKem1024KeyPair are also available.
  const [pkR, skR] = await generateMlKem768KeyPair();
  //// Deterministic key generation is also supported
  // const seed = new Uint8Array(64);
  // globalThis.crypto.getRandomValues(seed);
  // const [pkR, skR] = await deriveMlKem768KeyPair(seed);

  // A sender creates an encapsulator which holds pkR, and generates a
  // ciphertext and a shared secret with it.
  const sender = await createMlKem768Encapsulator(pkR);
  const [ct, ssS] = await sender.encap();

  // The recipient creates a decapsulator which holds skR, and generates the
  // same shared secret from the ciphertext.
  const recipient = await createMlKem768Decapsulator(skR);
  const ssR = await recipient.decap(ct);

  // Erase the private key which the decapsulator holds, when it is no longer
  // needed.
  recipient.destroy();

  // ssS and ssR contain the same bytes
  return;
}

doMlKem().catch((err: unknown) => {
  console.log("failed:", (err as Error).message);
});
```

> [!IMPORTANT]
> The functions above are available since v3.1.0. `createMlKem768()` and the
> classes of the earlier versions are deprecated, and will be removed in v4: see
> [Deprecated API](#deprecated-api).

## Index

- [Installation](#installation)
  - [Node.js](#nodejs)
  - [Deno](#deno)
  - [Cloudflare Workers](#cloudflare-workers)
  - [Bun](#bun)
  - [Web Browsers](#web-browsers)
- [Usage](#usage)
  - [Ephemeral key pairs](#ephemeral-key-pairs)
  - [Private key formats](#private-key-formats)
  - [Web Cryptography API](#web-cryptography-api)
  - [Deprecated API](#deprecated-api)
- [Contributing](#contributing)

## Installation

### Node.js

Node.js v20 or later is required. The npm packages are ESM-only.

```sh
# Using npm:
npm install mlkem
yarn add mlkem
pnpm install mlkem
# Using jsr:
npx jsr add @webpqc/mlkem
yarn dlx jsr add @webpqc/mlkem
pnpm dlx jsr add @webpqc/mlkem
```

### Deno

`@webpqc/mlkem` is available from the [jsr.io](https://jsr.io). Please use JSR
import instead of HTTPS import in Deno.

> [!NOTE]
> The JSR package was formerly published as `@dajiaji/mlkem` (`2.0.0` -
> `3.0.0`). `@dajiaji/mlkem` is no longer updated. Please switch to
> `@webpqc/mlkem`.

**JSR import:**

Add `@webpqc/mlkem` package using the commands below:

```sh
deno add @webpqc/mlkem
```

Then, you can use the module from code like this:

```ts
import {
  createMlKem768Decapsulator,
  createMlKem768Encapsulator,
  generateMlKem768KeyPair,
} from "@webpqc/mlkem";
```

**HTTPS import (deprecated):**

```ts
import {
  Kyber1024,
  Kyber512,
  Kyber768,
} from "https://deno.land/x/crystals_kyber@<SEMVER>/mod.ts";
```

### Cloudflare Workers

```sh
# Using npm:
npm install mlkem
yarn add mlkem
pnpm install mlkem
# Using jsr:
npx jsr add @webpqc/mlkem
yarn dlx jsr add @webpqc/mlkem
pnpm dlx jsr add @webpqc/mlkem
```

```ts
import {
  createMlKem768Decapsulator,
  createMlKem768Encapsulator,
  generateMlKem768KeyPair,
} from "@webpqc/mlkem";
```

### Bun

```sh
# Using npm:
npm install mlkem
yarn add mlkem
pnpm install mlkem
# Using jsr:
bunx jsr add @webpqc/mlkem
```

```ts
import {
  createMlKem768Decapsulator,
  createMlKem768Encapsulator,
  generateMlKem768KeyPair,
} from "@webpqc/mlkem";
```

### Web Browsers

Followings are how to use this module with typical CDNs. Other CDNs can be used
as well.

```html
<!-- use a specific version -->
<script type="module">
// Using esm.sh:
import {
  createMlKem768Decapsulator,
  createMlKem768Encapsulator,
  generateMlKem768KeyPair,
} from "https://esm.sh/mlkem@<SEMVER>";
// Using unpkg.com:
// import { generateMlKem768KeyPair } from "https://unpkg.com/mlkem@SEMVER";
// ...
</script>
```

## Usage

This section shows some typical usage examples.

### Node.js

```js
import {
  createMlKem768Decapsulator,
  createMlKem768Encapsulator,
  generateMlKem768KeyPair,
} from "mlkem";

async function doMlKem() {
  const [pkR, skR] = await generateMlKem768KeyPair();

  const sender = await createMlKem768Encapsulator(pkR);
  const [ct, ssS] = await sender.encap();

  const recipient = await createMlKem768Decapsulator(skR);
  const ssR = await recipient.decap(ct);
  recipient.destroy();

  // ssS and ssR contain the same bytes
  return;
}

doMlKem().catch((err) => {
  console.log("failed:", err.message);
});
```

### Deno, Cloudflare Workers and Bun

```ts
import {
  createMlKem512Decapsulator,
  createMlKem512Encapsulator,
  generateMlKem512KeyPair,
} from "@webpqc/mlkem";

async function doMlKem() {
  const [pkR, skR] = await generateMlKem512KeyPair();

  const sender = await createMlKem512Encapsulator(pkR);
  const [ct, ssS] = await sender.encap();

  const recipient = await createMlKem512Decapsulator(skR);
  const ssR = await recipient.decap(ct);
  recipient.destroy();

  // ssS and ssR contain the same bytes
  return;
}

doMlKem().catch((err: unknown) => {
  console.log("failed:", (err as Error).message);
});
```

### Browsers

```html
<html>
  <head></head>
  <body>
    <script type="module">
    import {
      createMlKem1024Decapsulator,
      createMlKem1024Encapsulator,
      generateMlKem1024KeyPair,
    } from "https://esm.sh/mlkem";

    globalThis.doMlKem = async () => {
      try {
        const [pkR, skR] = await generateMlKem1024KeyPair();

        const sender = await createMlKem1024Encapsulator(pkR);
        const [ct, ssS] = await sender.encap();

        const recipient = await createMlKem1024Decapsulator(skR);
        const ssR = await recipient.decap(ct);
        recipient.destroy();

        // ssS and ssR contain the same bytes
        return;
      } catch (err) {
        alert("failed: " + err.message);
      }
    };
    </script>
    <button type="button" onclick="doMlKem()">do ML-KEM</button>
  </body>
</html>
```

### Ephemeral key pairs

For a key pair which is used for one exchange, `generateMlKem*Decapsulator`
generates it and resolves to the public key and a decapsulator which already
holds the private key, so that the private key is neither derived again nor
handed to the application.

```ts
import {
  createMlKem768Encapsulator,
  generateMlKem768Decapsulator,
} from "mlkem";

const [pk, recipient] = await generateMlKem768Decapsulator();

// The peer, which is given pk, sends ct back.
const [ct, ssS] = await (await createMlKem768Encapsulator(pk)).encap();

const ssR = await recipient.decap(ct);
recipient.destroy();
// ssS and ssR contain the same bytes
```

### Private key formats

The private key is the 64-octet seed of FIPS 203 (`d || z`), which is also what
the Web Cryptography API imports and exports (`raw-seed`). For interoperability,
`createMlKem*Decapsulator` also accepts a decapsulation key of FIPS 203, which
is the private key of the [deprecated API](#deprecated-api), and
`expandMlKem*PrivateKey` converts a seed to it.

```ts
const expanded = await expandMlKem768PrivateKey(sk); // 2400 octets
const recipient = await createMlKem768Decapsulator(expanded);
```

### Web Cryptography API

An encapsulator and a decapsulator delegate to the native ML-KEM of the runtime
([Modern Algorithms in the Web Cryptography API](https://wicg.github.io/webcrypto-modern-algos/))
if it has one, and use the TypeScript implementation otherwise. Both give the
same results. The option `useWebCrypto` of `createMlKem*Encapsulator`,
`createMlKem*Decapsulator` and `generateMlKem*Decapsulator` controls it:

| `useWebCrypto`     | Delegates                                                                    |
| ------------------ | ---------------------------------------------------------------------------- |
| `"auto"` (default) | If the runtime has the native ML-KEM, except where Node.js prints a warning. |
| `true`             | If the runtime has the native ML-KEM, also there.                            |
| `false`            | Never.                                                                       |

```ts
const sender = await createMlKem768Encapsulator(pk, { useWebCrypto: false });
```

Node.js prints an `ExperimentalWarning` when its native ML-KEM is used before
24.23 and 26.12, and for ML-KEM-512 in every version so far, so `"auto"` does
not use it there. The TypeScript implementation is also used for what the native
one cannot do: key generation, a decapsulation key of FIPS 203, encapsulation
with a `seed`, and a parameter set which the runtime does not have (ML-KEM-512
on Chromium 159 and Bun 1.4).

The native ML-KEM is not the faster one in every runtime. With ML-KEM-768, the
TypeScript implementation (`{ useWebCrypto: false }`) took about half the time
of the native one for `encap` and about 70% for `decap` on Node.js 26.14 and
Deno 2.9.8, and the native one was about 7 times as fast on Bun 1.4.5.

See the [documentation](https://dajiaji.github.io/webpqc/docs/main/) for the
details of the API.

### Deprecated API

`createMlKem512()`, `createMlKem768()` and `createMlKem1024()`, and the classes
`MlKem512`, `MlKem768` and `MlKem1024`, which take the keys in every call, are
deprecated and will be removed in v4. Please migrate to the functions shown
above. Public keys, ciphertexts and shared secrets are the same, and
`createMlKem*Decapsulator` accepts the private keys of the deprecated API.

```ts
// DEPRECATED - avoid using this pattern
import { createMlKem768 } from "mlkem";
const ctx = await createMlKem768();
const [pkR, skR] = ctx.generateKeyPair();
const [ct, ssS] = ctx.encap(pkR);
const ssR = ctx.decap(ct, skR);

// RECOMMENDED - use these instead (available since v3.1.0)
import {
  createMlKem768Decapsulator,
  createMlKem768Encapsulator,
  generateMlKem768KeyPair,
} from "mlkem";
const [pkR, skR] = await generateMlKem768KeyPair(); // skR is a 64-octet seed
const sender = await createMlKem768Encapsulator(pkR);
const [ct, ssS] = await sender.encap();
const recipient = await createMlKem768Decapsulator(skR);
const ssR = await recipient.decap(ct);
recipient.destroy();
```

## Contributing

We welcome all kind of contributions, filing issues, suggesting new features or
sending PRs.
