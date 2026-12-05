<p align="center">
  <img src="https://raw.githubusercontent.com/dajiaji/webpqc/main/assets/webpqc-logo.png" alt="webpqc logo" width="200" />
</p>

<h1 align="center">@webpqc/jose</h1>

<div align="center">
<a href="https://jsr.io/@webpqc/jose"><img src="https://jsr.io/badges/@webpqc/jose" alt="JSR"/></a>
<a href="https://www.npmjs.com/package/@webpqc/jose"><img src="https://img.shields.io/npm/v/@webpqc/jose?color=%23EE3214" alt="NPM"/></a>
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

<div align="center">

[Documentation for main](https://dajiaji.github.io/webpqc/docs/jose/main/)

</div>

- ✅ JWK: the keys of ML-DSA, ML-KEM and SLH-DSA as JWKs of the key type "AKP"
  ([RFC 9964](https://www.rfc-editor.org/rfc/rfc9964.html)), and their JWK
  Thumbprints ([RFC 7638](https://www.rfc-editor.org/rfc/rfc7638.html)).
- ✅ JWS: JWSs in the JWS Compact Serialization
  ([RFC 7515](https://www.rfc-editor.org/rfc/rfc7515.html)) which are signed
  with ML-DSA (RFC 9964) or SLH-DSA. The signers and the verifiers of
  [`@webpqc/mldsa`](../mldsa/) and [`@webpqc/slhdsa`](../slhdsa/) sign and
  verify them as they are.
- ✅ The JWKs which the Web Cryptography API imports and exports
  ([Modern Algorithms in the Web Cryptography API](https://wicg.github.io/webcrypto-modern-algos/)):
  tested against the runtimes which have the algorithms.
- ✅ Written in TypeScript, with no dependencies. It takes and gives the keys as
  octets, and it is given what signs and what verifies, so it does not depend on
  the packages which implement the algorithms either.
- ✅ Tree-shaking friendly: an application bundles only what it uses, which is
  about 1 KB (0.6 to 0.7 KB gzipped) to read a JWK or to write one, and 1.4 to
  1.5 KB (0.8 KB gzipped) to sign a JWS or to verify one. See
  [Bundle size](#bundle-size).
- ✅ Strict: a JWK is accepted only for the algorithm which is given, with keys
  of its sizes, and a JWS only for the algorithm of the verifier, each in the
  one base64url encoding which its octets have.
- ✅ Passed the examples of RFC 9964: it gives their JWKs, their JWK Thumbprints
  and their JWSs, octet for octet.

> [!WARNING]
> This package is at an early stage. The API may change, and the implementation
> has not been audited. Only JWK and JWS are implemented so far: see
> [Limitations](#limitations).

## Installation

`@webpqc/jose` is published on [JSR](https://jsr.io/@webpqc/jose) and
[npm](https://www.npmjs.com/package/@webpqc/jose). It is an ESM-only package,
and requires Node.js 20 or later.

```sh
# Node.js, Cloudflare Workers and Bun, using npm:
npm install @webpqc/jose
# Node.js, Cloudflare Workers and Bun, using jsr:
npx jsr add @webpqc/jose
# Deno:
deno add jsr:@webpqc/jose
```

## Usage

### JWK

The functions take an algorithm, such as `ML_DSA_65`, and the keys as
`Uint8Array`s, which are the keys of [`@webpqc/mldsa`](../mldsa/),
[`@webpqc/mlkem`](../mlkem/) and [`@webpqc/slhdsa`](../slhdsa/).

```ts
import {
  calculateJwkThumbprint,
  exportPrivateJwk,
  exportPublicJwk,
  importPrivateJwk,
  importPublicJwk,
  ML_DSA_65,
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
const privateJwk = exportPrivateJwk(ML_DSA_65, pk, sk);

// The public key as a JWK, to publish it, with its JWK Thumbprint as "kid":
// { kty: "AKP", alg: "ML-DSA-65", pub: "...", kid: "..." }
const publicJwk = {
  ...exportPublicJwk(ML_DSA_65, pk),
  kid: await calculateJwkThumbprint(ML_DSA_65, pk),
};

// A signer takes the private key out of the JWK of the key pair.
const seed = importPrivateJwk(ML_DSA_65, privateJwk);
const signer = await createMlDsa65Signer(seed);
const msg = new TextEncoder().encode("hello world");
const sig = await signer.sign(msg);
signer.destroy();

// A verifier takes the public key out of the JWK of the public key.
const verifier = await createMlDsa65Verifier(
  importPublicJwk(ML_DSA_65, publicJwk),
);
const ok = await verifier.verify(sig, msg);
// ok === true
```

The same is exported by `@webpqc/jose/jwk`, which loads nothing but the modules
for JWK on a runtime which runs the package without bundling it.

### JWS

The functions take what signs or verifies with the key: a signer or a verifier
of `@webpqc/mldsa` or `@webpqc/slhdsa`, as it is. It has the name of its
algorithm as `alg`, which is "alg" of the JWS.

```ts
import {
  calculateJwkThumbprint,
  decodeJwsHeader,
  exportPrivateJwk,
  exportPublicJwk,
  importPrivateJwk,
  importPublicJwk,
  ML_DSA_65,
  signJws,
  verifyJws,
} from "@webpqc/jose";
import {
  createMlDsa65Signer,
  createMlDsa65Verifier,
  generateMlDsa65KeyPair,
} from "@webpqc/mldsa";

const [pk, sk] = await generateMlDsa65KeyPair();
const kid = await calculateJwkThumbprint(ML_DSA_65, pk);
const privateJwk = exportPrivateJwk(ML_DSA_65, pk, sk);
const publicJwk = { ...exportPublicJwk(ML_DSA_65, pk), kid };

// Sign a payload with the private key of the JWK. The header of the JWS has
// "alg" of the signer, and what the option `header` has: here, "kid".
const signer = await createMlDsa65Signer(
  importPrivateJwk(ML_DSA_65, privateJwk),
);
// signer.alg === "ML-DSA-65"
const jws = await signJws(signer, new TextEncoder().encode("hello world"), {
  header: { kid },
});
signer.destroy();
// "eyJhbGciOiJNTC1EU0EtNjUiLCJraWQiOi...In0.aGVsbG8gd29ybGQ.<signature>"

// The header names the key, before the JWS is verified.
const unverified = decodeJwsHeader(jws);
// unverified.kid === kid

// Verify the JWS with the public key of the JWK. It has to be a JWS of the
// algorithm of the verifier.
const verifier = await createMlDsa65Verifier(
  importPublicJwk(ML_DSA_65, publicJwk),
);
const { header, payload } = await verifyJws(verifier, jws);
// header: { alg: "ML-DSA-65", kid: "..." }
// new TextDecoder().decode(payload) === "hello world"
```

`verifyJws` throws `JoseError` for a JWS which is not one of the algorithm of
the verifier, or whose signature is not valid. The same is exported by
`@webpqc/jose/jws`.

What signs is anything which has `alg` and `sign(msg)`, and what verifies is
anything which has `alg` and `verify(sig, msg)`: for example, the keys of the
Web Cryptography API of a runtime which has the algorithm.

```ts
import type { JwsSigner, JwsVerifier } from "@webpqc/jose";

const signerOf = (privateKey: CryptoKey): JwsSigner => ({
  alg: "ML-DSA-65",
  sign: async (msg) =>
    new Uint8Array(
      await crypto.subtle.sign("ML-DSA-65", privateKey, msg as BufferSource),
    ),
});

const verifierOf = (publicKey: CryptoKey): JwsVerifier => ({
  alg: "ML-DSA-65",
  verify: (sig, msg) =>
    crypto.subtle.verify(
      "ML-DSA-65",
      publicKey,
      sig as BufferSource,
      msg as BufferSource,
    ),
});
```

`alg` is required: a JWS without "alg" is neither made nor accepted. The signers
and the verifiers of `@webpqc/mldsa` and `@webpqc/slhdsa` have it since the
versions after 0.1.0.

## API

| Function                                        | Description                                                |
| ----------------------------------------------- | ---------------------------------------------------------- |
| `exportPublicJwk(alg, publicKey)`               | Represents a public key as a JWK: `{ kty, alg, pub }`.     |
| `exportPrivateJwk(alg, publicKey, privateKey)`  | Represents a key pair as a JWK: `{ kty, alg, pub, priv }`. |
| `importPublicJwk(alg, jwk)`                     | Takes the public key out of a JWK which is a public key.   |
| `importPrivateJwk(alg, jwk)`                    | Takes the private key out of a JWK which has it.           |
| `calculateJwkThumbprint(alg, publicKey, opts?)` | Resolves to the JWK Thumbprint of a public key.            |
| `signJws(signer, payload, opts?)`               | Resolves to the JWS of a payload, which the signer signs.  |
| `verifyJws(verifier, jws)`                      | Resolves to the header and the payload of a JWS, verified. |
| `decodeJwsHeader(jws)`                          | Decodes the header of a JWS, without verifying the JWS.    |

They throw `JoseError` for an invalid argument. `calculateJwkThumbprint` returns
a promise, as it uses the Web Cryptography API for the hash function: SHA-256,
or the one of the option `hash` ("SHA-384" or "SHA-512"). In a browser, the Web
Cryptography API is available only in a secure context (HTTPS or localhost), so
`calculateJwkThumbprint` does not work on a page which is served over HTTP,
unlike the other functions. `signJws` and `verifyJws` return a promise as well,
as a signer and a verifier may.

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
import { type AkpAlgorithm, exportPublicJwk } from "@webpqc/jose";

const SLH_DSA_SHA2_128S: AkpAlgorithm<"SLH-DSA-SHA2-128s"> = {
  alg: "SLH-DSA-SHA2-128s",
  pubSize: 32,
  privSize: 64,
};

const jwk = exportPublicJwk(SLH_DSA_SHA2_128S, new Uint8Array(32));
// { kty: "AKP", alg: "SLH-DSA-SHA2-128s", pub: "AAAA...AAA" }
```

The functions for JWS take no algorithm: "alg" of a JWS is `alg` of the signer,
and `verifyJws` takes a JWS only if its "alg" is `alg` of the verifier. For the
signers and the verifiers of `@webpqc/mldsa` and `@webpqc/slhdsa`, it is the
"alg" of the table above, so the key of a JWK signs and verifies the JWSs of its
algorithm.

- The JWSs of ML-DSA are the ones of RFC 9964.
- Of SLH-DSA, draft-ietf-cose-sphincs-plus defines the JWSs of
  SLH-DSA-SHAKE-128s. No specification defines "alg" of a JWS for the other
  parameter sets yet: a JWS of one of them has the name of the parameter set as
  "alg", which another implementation may not take, and which may not be the one
  which is registered in the end.

### What is checked

`importPublicJwk` and `importPrivateJwk` take a JWK from anywhere, e.g. the
result of `JSON.parse`, and check that:

- "kty" is "AKP", and "alg", which is required for the key type, is the one of
  the algorithm. A key of another algorithm is rejected even if its keys have
  the same sizes, as the ones of SLH-DSA-SHAKE-128s and SLH-DSA-SHAKE-128f.
- "pub" and "priv" are strings of the lengths which keys of the sizes of the
  algorithm encode to, in base64url with no padding and no character out of the
  alphabet, and with no bit set which is not a part of the key: each key has one
  encoding alone. A string of another length is rejected without being decoded.
- A public key has no "priv": `importPublicJwk` rejects a JWK which has it.

They do not check:

- The other parameters, such as "use" and "key_ops".
- The keys themselves, which is left to what uses them: `createMlDsa65Verifier`
  rejects a public key which is not valid, for example.
- That "pub" is the public key of "priv", which only the algorithm itself can
  tell. This is why `importPrivateJwk` checks "pub" as above, as the key type
  requires it, but returns the private key alone: a public key which is not the
  one of the private key is of no use, or worse (RFC 9964, Section 7.4). The
  public key of a private key is the one which the algorithm derives from it,
  e.g. with `deriveMlDsa65KeyPair`. Compare it with "pub" to reject such a JWK,
  as the Web Cryptography API does.

`exportPublicJwk`, `exportPrivateJwk` and `calculateJwkThumbprint` check that a
key is a `Uint8Array` of the size of the algorithm. `exportPrivateJwk` does not
check that the keys are of one key pair either. `calculateJwkThumbprint` also
rejects another hash function than the three above, and an algorithm whose "alg"
has a character which JSON escapes (a quotation mark, a backslash or a control
character), as RFC 7638 does not define the thumbprint of such a JWK.

A key is encoded and decoded without a table and without a branch on its value,
so that neither a memory access nor a jump depends on a private key.

`verifyJws` takes a JWS from anywhere, and checks that:

- It is a string of three parts.
- The header is the base64url encoding of a JSON object in UTF-8, and its "alg"
  is `alg` of the verifier. The JWS never chooses how it is verified: one of
  another algorithm, "none" included, is rejected before the verifier is asked.
- The header has no "crit": the function understands no extension, so it rejects
  a JWS which requires one (RFC 7515, Section 4.1.11).
- "b64" of the header, if it is present, is true: a payload which is not encoded
  ([RFC 7797](https://www.rfc-editor.org/rfc/rfc7797.html)) is not supported,
  and is not taken for one which is.
- The payload and the signature are in base64url, as strictly as the keys of a
  JWK.
- The verifier gives `true` for the signature and the JWS Signing Input.

It does not check the size of the signature, which is the verifier's to check:
the ones of `@webpqc/mldsa` and `@webpqc/slhdsa` reject a signature of another
size than the one of their algorithm. Nor does it check the other header
parameters, such as "kid" and "typ", or the payload: the claims of a JWT, such
as "exp", are the application's to check. `decodeJwsHeader` checks only that the
JWS has three parts and that its header is such a JSON object: what it gives is
not verified, and is to choose the key with.

`signJws` checks that `alg` of the signer is a string, that the payload is a
`Uint8Array`, that the option `header` is an object which JSON can represent,
which has no "toJSON" and whose "b64" is not other than true, and that the
signer gives a `Uint8Array`. "alg" of the header is always the one of the
signer, and is its first parameter, but for the ones whose names are integers,
which `JSON.stringify` writes before the others. An option with "toJSON" is
rejected because `JSON.stringify` would write what it gives in place of the
header which is checked, with any "alg" and "b64". The header is an object
without a prototype which has the own parameters of the option, so nothing of
`Object.prototype` is read as one of them.

A verifier whose `alg` is not a string verifies no JWS: "alg" of a header is a
string, which it is not equal to, so `verifyJws` rejects any JWS for it, without
asking it.

A signer is called with the message alone, and a verifier with the signature and
the message alone. The ones of `@webpqc/mldsa` and `@webpqc/slhdsa` then sign
and verify with the empty context string, as RFC 9964 requires.

## Bundle size

An application bundles only the functions and the algorithms which it names. The
sizes of an application which uses one function, with `ML_DSA_65` where it takes
an algorithm, bundled and minified with esbuild
(`--bundle --format=esm --minify`), and then compressed with `gzip -9`:

| Application uses                                     | Minified (bytes) | Gzipped (bytes) |
| ---------------------------------------------------- | ---------------- | --------------- |
| `importPublicJwk`                                    | 1,179            | 676             |
| `importPrivateJwk`                                   | 1,130            | 655             |
| `exportPublicJwk`                                    | 856              | 563             |
| `exportPrivateJwk`                                   | 896              | 580             |
| `calculateJwkThumbprint`                             | 1,237            | 741             |
| `signJws`                                            | 1,381            | 769             |
| `verifyJws`                                          | 1,493            | 819             |
| `decodeJwsHeader`                                    | 901              | 574             |
| `importPrivateJwk` and `signJws`                     | 2,386            | 1,160           |
| `decodeJwsHeader`, `importPublicJwk` and `verifyJws` | 2,107            | 1,058           |
| an algorithm alone (`ML_KEM_768`)                    | 75               | 89              |
| the whole package                                    | 4,926            | 1,972           |
| nothing of it                                        | 0                | -               |

It is so because:

- The algorithms are constants which the functions are given, and the package
  has neither a table of them nor a function which chooses one by its name.
- What signs and what verifies are given as well, with the names of their
  algorithms: the package has no algorithm in it, and the functions for JWS
  bundle not even a constant of one.
- The modules have nothing but function declarations, literals and a class:
  nothing runs when a module is loaded, so a bundler does not have to prove that
  it can drop it. A package which is imported for nothing leaves nothing.
- What reads a JWK or a JWS and what writes one are separate modules, down to
  the base64url decoder and encoder. What reads both shares what decodes, as the
  application which verifies a JWS with the key of a JWK above.

The [test](./test/treeshake/) bundles the applications above, and fails if a
bundle has a part of the package or an algorithm which the application does not
use.

## Limitations

- Only JWK and JWS are implemented so far. JWE is not planned.
- Of JWS, only the JWS Compact Serialization is supported: not the JWS JSON
  Serialization, a detached payload, a payload which is not encoded (RFC 7797),
  nor a header with "crit". The claims of a JWT are not validated.
- Only the key type "AKP" is supported.
- Of SLH-DSA, the package has the constants of the parameter sets with SHAKE,
  which are the ones `@webpqc/slhdsa` implements. Only SLH-DSA-SHAKE-128s of
  them has a specification of its JWSs: see [Algorithms](#algorithms).

## Contributing

We welcome all kind of contributions, filing issues, suggesting new features or
sending PRs.
