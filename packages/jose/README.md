<p align="center">
  <img src="https://raw.githubusercontent.com/dajiaji/webpqc/main/assets/webpqc-logo.png" alt="webpqc logo" width="200" />
</p>

<h1 align="center">@webpqc/jose</h1>

<div align="center">
<img src="https://github.com/dajiaji/webpqc/actions/workflows/ci_browsers.yml/badge.svg" alt="Browser CI" />
<img src="https://github.com/dajiaji/webpqc/actions/workflows/ci_node.yml/badge.svg" alt="Node.js CI" />
<img src="https://github.com/dajiaji/webpqc/actions/workflows/ci_deno.yml/badge.svg" alt="Deno CI" />
<img src="https://github.com/dajiaji/webpqc/actions/workflows/ci_cloudflare.yml/badge.svg" alt="Cloudflare Workers CI" />
<img src="https://github.com/dajiaji/webpqc/actions/workflows/ci_bun.yml/badge.svg" alt="bun CI" />
<img src="https://github.com/dajiaji/webpqc/actions/workflows/ci_llrt.yml/badge.svg" alt="LLRT CI" />
</div>

<div align="center">
JOSE (JSON Object Signing and Encryption) for post-quantum cryptography, written in TypeScript.<br>
</div>
<p></p>

- ✅ JWK: the keys of ML-DSA, ML-KEM and SLH-DSA as JWKs of the key type "AKP"
  ([RFC 9964](https://www.rfc-editor.org/rfc/rfc9964.html)), and their JWK
  Thumbprints ([RFC 7638](https://www.rfc-editor.org/rfc/rfc7638.html)).
- ✅ The JWKs which the Web Cryptography API imports and exports
  ([Modern Algorithms in the Web Cryptography API](https://wicg.github.io/webcrypto-modern-algos/)):
  tested against the runtimes which have the algorithms.
- ✅ Written in TypeScript, with no dependencies. It takes and gives the keys as
  octets, so it does not depend on the packages which implement the algorithms
  either.
- ✅ Tree-shaking friendly: an application bundles only what it uses, which is
  about 1 KB (0.6 to 0.7 KB gzipped) to read a JWK or to write one. See
  [Bundle size](#bundle-size).
- ✅ Strict: a JWK is accepted only for the algorithm it is for, with keys of
  the sizes of the algorithm in the one base64url encoding they have.
- ✅ Passed the examples of RFC 9964.

> [!WARNING]
> This package is at an early stage, and is not published yet. The API may
> change, and the implementation has not been audited. Only JWK is implemented
> so far: see [Limitations](#limitations).

## Usage

The functions take an algorithm, such as `ML_DSA_65`, and the keys as
`Uint8Array`s, which are the keys of [`@webpqc/mldsa`](../mldsa/),
[`@webpqc/mlkem`](../mlkem/) and [`@webpqc/slhdsa`](../slhdsa/).

```ts
import {
  jwkThumbprint,
  keyPairToJwk,
  ML_DSA_65,
  privateKeyFromJwk,
  publicKeyFromJwk,
  publicKeyToJwk,
} from "@webpqc/jose";
import {
  createMlDsa65Signer,
  createMlDsa65Verifier,
  generateMlDsa65KeyPair,
} from "@webpqc/mldsa";

// Generate a key pair with @webpqc/mldsa. The private key is a 32-octet seed.
const [pk, sk] = await generateMlDsa65KeyPair();

// The key pair as a JWK, to store it:
// { kty: "AKP", alg: "ML-DSA-65", pub: "...", priv: "..." }
const privateJwk = keyPairToJwk(ML_DSA_65, pk, sk);

// The public key as a JWK, to publish it, with its JWK Thumbprint as "kid":
// { kty: "AKP", alg: "ML-DSA-65", pub: "...", kid: "..." }
const publicJwk = {
  ...publicKeyToJwk(ML_DSA_65, pk),
  kid: await jwkThumbprint(ML_DSA_65, pk),
};

// A signer takes the private key out of the JWK of the key pair.
const seed = privateKeyFromJwk(ML_DSA_65, privateJwk);
const signer = await createMlDsa65Signer(seed);
const msg = new TextEncoder().encode("hello world");
const sig = await signer.sign(msg);
signer.destroy();

// A verifier takes the public key out of the JWK of the public key.
const verifier = await createMlDsa65Verifier(
  publicKeyFromJwk(ML_DSA_65, publicJwk),
);
const ok = await verifier.verify(sig, msg);
// ok === true
```

The same is exported by `@webpqc/jose/jwk`, which loads nothing but the modules
for JWK on a runtime which runs the package without bundling it.

## API

| Function                                   | Description                                                |
| ------------------------------------------ | ---------------------------------------------------------- |
| `publicKeyToJwk(alg, publicKey)`           | Represents a public key as a JWK: `{ kty, alg, pub }`.     |
| `keyPairToJwk(alg, publicKey, privateKey)` | Represents a key pair as a JWK: `{ kty, alg, pub, priv }`. |
| `publicKeyFromJwk(alg, jwk)`               | Takes the public key out of a JWK which is a public key.   |
| `privateKeyFromJwk(alg, jwk)`              | Takes the private key out of a JWK which has it.           |
| `jwkThumbprint(alg, publicKey, opts?)`     | Resolves to the JWK Thumbprint of a public key.            |

They throw `JoseError` for an invalid argument. `jwkThumbprint` is the only one
which returns a promise, as it uses the Web Cryptography API for the hash
function: SHA-256, or the one of the option `hash` ("SHA-384" or "SHA-512"). In
a browser, the Web Cryptography API is available only in a secure context (HTTPS
or localhost), so `jwkThumbprint` does not work on a page which is served over
HTTP, unlike the other functions.

### Algorithms

An algorithm is a constant which has the value of "alg" and the sizes of the
keys:

| Constant             | "alg"                | "pub"                           | "priv"                   |
| -------------------- | -------------------- | ------------------------------- | ------------------------ |
| `ML_DSA_44`          | `ML-DSA-44`          | Public key (1312 octets)        | Seed (32 octets)         |
| `ML_DSA_65`          | `ML-DSA-65`          | Public key (1952 octets)        | Seed (32 octets)         |
| `ML_DSA_87`          | `ML-DSA-87`          | Public key (2592 octets)        | Seed (32 octets)         |
| `ML_KEM_512`         | `ML-KEM-512`         | Encapsulation key (800 octets)  | Seed `d‖z` (64 octets)   |
| `ML_KEM_768`         | `ML-KEM-768`         | Encapsulation key (1184 octets) | Seed `d‖z` (64 octets)   |
| `ML_KEM_1024`        | `ML-KEM-1024`        | Encapsulation key (1568 octets) | Seed `d‖z` (64 octets)   |
| `SLH_DSA_SHAKE_128S` | `SLH-DSA-SHAKE-128s` | Public key (32 octets)          | Private key (64 octets)  |
| `SLH_DSA_SHAKE_128F` | `SLH-DSA-SHAKE-128f` | Public key (32 octets)          | Private key (64 octets)  |
| `SLH_DSA_SHAKE_192S` | `SLH-DSA-SHAKE-192s` | Public key (48 octets)          | Private key (96 octets)  |
| `SLH_DSA_SHAKE_192F` | `SLH-DSA-SHAKE-192f` | Public key (48 octets)          | Private key (96 octets)  |
| `SLH_DSA_SHAKE_256S` | `SLH-DSA-SHAKE-256s` | Public key (64 octets)          | Private key (128 octets) |
| `SLH_DSA_SHAKE_256F` | `SLH-DSA-SHAKE-256f` | Public key (64 octets)          | Private key (128 octets) |

They are the keys of `@webpqc/mldsa`, `@webpqc/mlkem` and `@webpqc/slhdsa`.

- ML-DSA is as [RFC 9964](https://www.rfc-editor.org/rfc/rfc9964.html) defines
  it.
- ML-KEM and SLH-DSA are as
  [Modern Algorithms in the Web Cryptography API](https://wicg.github.io/webcrypto-modern-algos/)
  defines them, and SLH-DSA-SHAKE-128s also as
  [draft-ietf-cose-sphincs-plus](https://datatracker.ietf.org/doc/draft-ietf-cose-sphincs-plus/)
  does. Their values of "alg" are not registered for JOSE yet, so they may
  change.

The package has no table of the algorithms: the functions know an algorithm only
by the constant which they are given. An algorithm which the package does not
have, or another value of "alg" for the same keys, is therefore a plain object
of the type `AkpAlgorithm`:

```ts
import { type AkpAlgorithm, publicKeyToJwk } from "@webpqc/jose";

const SLH_DSA_SHA2_128S: AkpAlgorithm<"SLH-DSA-SHA2-128s"> = {
  alg: "SLH-DSA-SHA2-128s",
  pubSize: 32,
  privSize: 64,
};

const jwk = publicKeyToJwk(SLH_DSA_SHA2_128S, new Uint8Array(32));
// { kty: "AKP", alg: "SLH-DSA-SHA2-128s", pub: "AAAA...AAA" }
```

### What is checked

`publicKeyFromJwk` and `privateKeyFromJwk` take a JWK from anywhere, e.g. the
result of `JSON.parse`, and check that:

- "kty" is "AKP", and "alg", which is required for the key type, is the one of
  the algorithm. A key of another algorithm is rejected even if its keys have
  the same sizes, as the ones of SLH-DSA-SHAKE-128s and SLH-DSA-SHAKE-128f.
- "pub" and "priv" are strings of the lengths which keys of the sizes of the
  algorithm encode to, in base64url with no padding and no character out of the
  alphabet, and with no bit set which is not a part of the key: each key has one
  encoding alone. A string of another length is rejected without being decoded.
- A public key has no "priv": `publicKeyFromJwk` rejects a JWK which has it.

They do not check:

- The other parameters, such as "use" and "key_ops".
- The keys themselves, which is left to what uses them: `createMlDsa65Verifier`
  rejects a public key which is not valid, for example.
- That "pub" is the public key of "priv", which only the algorithm itself can
  tell. This is why `privateKeyFromJwk` checks "pub" as above, as the key type
  requires it, but returns the private key alone: a public key which is not the
  one of the private key is of no use, or worse (RFC 9964, Section 7.4). The
  public key of a private key is the one which the algorithm derives from it,
  e.g. with `deriveMlDsa65KeyPair`. Compare it with "pub" to reject such a JWK,
  as the Web Cryptography API does.

`publicKeyToJwk`, `keyPairToJwk` and `jwkThumbprint` check that a key is a
`Uint8Array` of the size of the algorithm. `keyPairToJwk` does not check that
the keys are of one key pair either. `jwkThumbprint` also rejects another hash
function than the three above, and an algorithm whose "alg" has a character
which JSON escapes (a quotation mark, a backslash or a control character), as
RFC 7638 does not define the thumbprint of such a JWK.

A key is encoded and decoded without a table and without a branch on its value,
so that neither a memory access nor a jump depends on a private key.

## Bundle size

An application bundles only the functions and the algorithms which it names. The
sizes of an application which uses one function with `ML_DSA_65`, bundled and
minified with esbuild (`--bundle --format=esm --minify`), and then compressed
with `gzip -9`:

| Application uses    | Minified (bytes) | Gzipped (bytes) |
| ------------------- | ---------------- | --------------- |
| `publicKeyFromJwk`  | 1,160            | 668             |
| `privateKeyFromJwk` | 1,111            | 645             |
| `publicKeyToJwk`    | 856              | 561             |
| `keyPairToJwk`      | 896              | 578             |
| `jwkThumbprint`     | 1,237            | 738             |
| an algorithm alone  | 75               | 89              |
| the whole package   | 3,327            | 1,411           |
| nothing of it       | 0                | -               |

It is so because:

- The algorithms are constants which the functions are given, and the package
  has neither a table of them nor a function which chooses one by its name.
- The modules have nothing but function declarations, literals and a class:
  nothing runs when a module is loaded, so a bundler does not have to prove that
  it can drop it. A package which is imported for nothing leaves nothing.
- What reads a JWK and what writes one are separate modules, down to the
  base64url decoder and encoder.

The [test](./test/treeshake/) bundles the applications above, and fails if a
bundle has a part of the package or an algorithm which the application does not
use.

## Limitations

- Only JWK is implemented so far. JWS is planned, and JWE is not.
- Only the key type "AKP" is supported.
- Of SLH-DSA, the package has the constants of the parameter sets with SHAKE,
  which are the ones `@webpqc/slhdsa` implements.

## Contributing

We welcome all kind of contributions, filing issues, suggesting new features or
sending PRs.
