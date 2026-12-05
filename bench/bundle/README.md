# Bundle size benchmark

Measures minified, gzip (level 9), and brotli (quality 11) bundle sizes for
ML-KEM, ML-DSA, HQC, SLH-DSA and FN-DSA applications, each of which does one
operation with one parameter set. `@webpqc/mlkem`, `@webpqc/mldsa`,
`@webpqc/hqc`, `@webpqc/slhdsa` and `@webpqc/fndsa` are bundled from the current
repository sources, and `@noble/post-quantum` and
[`@oqs/liboqs-js`](https://github.com/open-quantum-safe/liboqs-js)
([liboqs](https://github.com/open-quantum-safe/liboqs) compiled to WebAssembly,
which [bench/perf](../perf/) also measures) are measured the same way for
comparison, for the algorithms which they implement.

Generated bundles are verified by running them against each other: all key
generation bundles must derive the same key pair from a seed, and every encap
(sign) bundle must interoperate with every decap (verify) bundle, across the
libraries. `@oqs/liboqs-js` has no function which derives a key pair from a
seed, so its key generation bundle generates a random one instead, and every
library must be able to use that key pair as well. The `decap` and `sign`
bundles of `@webpqc/mlkem` and `@webpqc/mldsa` are also run with the seed, which
is their private key: see [Suites](#suites).

`@noble/post-quantum` does not implement HQC, liboqs implements an earlier
version of it, whose keys and ciphertexts differ, and no other JavaScript
library implements the version which `@webpqc/hqc` does (HQC specifications
v5.1). The HQC suites are therefore measured for `@webpqc/hqc` only, and their
bundles are verified against each other: the report has `-` for the other
libraries.

`@webpqc/fndsa` implements Falcon of the round 3 submission (Falcon
specification v1.2), as FIPS 206 is not published yet. The other two implement
it as well, and their padded variants (`falcon512padded` of
`@noble/post-quantum`, and `createFalconPadded512()` of `@oqs/liboqs-js`) have
the signature format of `@webpqc/fndsa`, which has a fixed size (666 and 1280
octets). The FN-DSA suites are measured against those, and their key pairs and
signatures interoperate as the others do.

### The Web Cryptography API alone (`webcrypto`)

For ML-KEM and ML-DSA, an application which only calls the Web Cryptography API
of the runtime, without a library, is measured as well: what an application
which needs no fallback bundles, so that the difference to `@webpqc` is what its
TypeScript implementation costs. Its private key is the seed, which the API
imports (`raw-seed`), and the public key is the one of the private key
(`getPublicKey()`). Its key pairs must have the public keys which the others
derive, and it decapsulates and signs with the seed; it cannot use the private
key of a key pair which `@oqs/liboqs-js` generated, so it only encapsulates to
it and verifies its signatures. The bundles are therefore verified only on a
runtime which has ML-KEM and ML-DSA in its Web Cryptography API, such as
Node.js 24. SLH-DSA is in the API as well, but not in Node.js, and is not
measured.

### WebAssembly (`@oqs/liboqs-js`)

`@oqs/liboqs-js` has a module for each algorithm (`dist/<algorithm>.min.js`),
built by Emscripten, which embeds the WebAssembly binary in a string literal (no
separate `.wasm` file). The wrapper of the algorithm loads the module with a
dynamic import of a path which it chooses at run time (Deno or the others), and
which a bundler therefore cannot follow. The tool rewrites that import to the
module for the runtimes other than Deno (`liboqsTransform()` in
[`src/sources.ts`](./src/sources.ts)), as an application for the browser has to,
so that the bundle has the WebAssembly binary: its sizes are what an application
downloads. The module imports built-in modules of Node.js (`node:*`) when it
runs on Node.js, and those are left out of the bundle.

esbuild runs with `charset=utf8` for all the libraries, so that the non-ASCII
characters of the binary are not escaped, which would make the bundle larger
than the module which `@oqs/liboqs-js` ships.

## Usage

Requires Node.js >= 24, npm and Deno. The sources are TypeScript, which Node.js
runs directly.

```sh
cd bench/bundle
npm ci
npm run bench
```

Each run first updates the copies of [packages/sha3](../../packages/sha3/) in
the packages, which Git does not track, with Deno (`scripts/sync_sha3.ts`), so
that the bundles are built from the current working tree. Deno therefore has to
be installed as well.

Results are written to `results.md` and `results.json`, which are ignored by
Git.

To select suites or a bundler, or inspect module sizes:

```sh
npm start -- --filter mldsa --bundler rollup
npm start -- --filter mlkem768 --bundler esbuild --analyze
npm start -- --filter hqc
npm start -- --filter slhdsashake128f
npm start -- --filter fndsa
```

Each run writes its bundles to a directory of its own, `dist/run-*`, and removes
it afterwards, so runs can be executed in parallel. With `--keep`, the directory
is kept and its path is printed. The parent `dist/` is left in place, and is
ignored by Git.

`npm run bench` always writes to `results.md` and `results.json`, so parallel
runs of it overwrite the reports of each other. Give each parallel run its own
paths instead, and wait for each of them, as a `wait` without a process ID
succeeds even if a run failed:

```sh
npm start -- --filter mlkem --md results.mlkem.md --json results.mlkem.json &
mlkem=$!
npm start -- --filter mldsa --md results.mldsa.md --json results.mldsa.json &
mldsa=$!

status=0
wait "$mlkem" || status=1
wait "$mldsa" || status=1
# Fails if either of the runs failed.
[ "$status" -eq 0 ]
```

Use `npm start -- --help` for all options and `npm run typecheck` to type-check
the tool.

## Suites

Each suite is measured for the roles of its kind. Definitions are in
[`src/suites.ts`](./src/suites.ts), and the application sources are generated by
[`src/libs.ts`](./src/libs.ts).

| Suite ID          | Algorithm          | `@webpqc` package | Roles                        |
| ----------------- | ------------------ | ----------------- | ---------------------------- |
| `mlkem512`        | ML-KEM-512         | `@webpqc/mlkem`   | `keygen` / `encap` / `decap` |
| `mlkem768`        | ML-KEM-768         | `@webpqc/mlkem`   | `keygen` / `encap` / `decap` |
| `mlkem1024`       | ML-KEM-1024        | `@webpqc/mlkem`   | `keygen` / `encap` / `decap` |
| `mldsa44`         | ML-DSA-44          | `@webpqc/mldsa`   | `keygen` / `sign` / `verify` |
| `mldsa65`         | ML-DSA-65          | `@webpqc/mldsa`   | `keygen` / `sign` / `verify` |
| `mldsa87`         | ML-DSA-87          | `@webpqc/mldsa`   | `keygen` / `sign` / `verify` |
| `hqc1`            | HQC-1              | `@webpqc/hqc`     | `keygen` / `encap` / `decap` |
| `hqc3`            | HQC-3              | `@webpqc/hqc`     | `keygen` / `encap` / `decap` |
| `hqc5`            | HQC-5              | `@webpqc/hqc`     | `keygen` / `encap` / `decap` |
| `slhdsashake128s` | SLH-DSA-SHAKE-128s | `@webpqc/slhdsa`  | `keygen` / `sign` / `verify` |
| `slhdsashake128f` | SLH-DSA-SHAKE-128f | `@webpqc/slhdsa`  | `keygen` / `sign` / `verify` |
| `slhdsashake192s` | SLH-DSA-SHAKE-192s | `@webpqc/slhdsa`  | `keygen` / `sign` / `verify` |
| `slhdsashake192f` | SLH-DSA-SHAKE-192f | `@webpqc/slhdsa`  | `keygen` / `sign` / `verify` |
| `slhdsashake256s` | SLH-DSA-SHAKE-256s | `@webpqc/slhdsa`  | `keygen` / `sign` / `verify` |
| `slhdsashake256f` | SLH-DSA-SHAKE-256f | `@webpqc/slhdsa`  | `keygen` / `sign` / `verify` |
| `fndsa512`        | FN-DSA-512         | `@webpqc/fndsa`   | `keygen` / `sign` / `verify` |
| `fndsa1024`       | FN-DSA-1024        | `@webpqc/fndsa`   | `keygen` / `sign` / `verify` |

Signing with an SLH-DSA parameter set for small signatures (`s`) takes seconds
with `@webpqc/slhdsa`, and several times longer with `@noble/post-quantum`, so
the verification of the bundles of those suites takes a while.

- **keygen**: derives a key pair from a seed (`@oqs/liboqs-js`: generates one).
- **encap** / **decap**: encapsulates to a public key, and decapsulates with a
  private key.
- **sign** / **verify**: signs a message with a private key, and verifies the
  signature with a public key.

The `@webpqc` applications use the functions of the parameter set, the
`@noble/post-quantum` ones import the object of the parameter set (e.g.
`ml_kem768`), and the `@oqs/liboqs-js` ones its factory function (e.g.
`createMLKEM768()` from `@oqs/liboqs-js/kem`, `createMLDSA65()`,
`createSlhDsaShake128s()` and `createFalconPadded512()` from
`@oqs/liboqs-js/sig`).

| Package          | Role     | Function (e.g.)                                                  |
| ---------------- | -------- | ---------------------------------------------------------------- |
| `@webpqc/mlkem`  | `keygen` | `deriveMlKem768KeyPair(seed)` / `expandMlKem768PrivateKey(seed)` |
| `@webpqc/mlkem`  | `encap`  | `createMlKem768Encapsulator(pk)`                                 |
| `@webpqc/mlkem`  | `decap`  | `createMlKem768Decapsulator(sk)`                                 |
| `@webpqc/mldsa`  | `keygen` | `deriveMlDsa65KeyPair(seed)` / `expandMlDsa65PrivateKey(seed)`   |
| `@webpqc/mldsa`  | `sign`   | `createMlDsa65Signer(sk)`                                        |
| `@webpqc/mldsa`  | `verify` | `createMlDsa65Verifier(pk)`                                      |
| `@webpqc/hqc`    | `keygen` | `deriveHqc3KeyPair(seed)`                                        |
| `@webpqc/hqc`    | `encap`  | `createHqc3Encapsulator(pk)`                                     |
| `@webpqc/hqc`    | `decap`  | `createHqc3Decapsulator(sk)`                                     |
| `@webpqc/slhdsa` | `keygen` | `deriveSlhDsaShake128sKeyPair(seed)`                             |
| `@webpqc/slhdsa` | `sign`   | `createSlhDsaShake128sSigner(sk)`                                |
| `@webpqc/slhdsa` | `verify` | `createSlhDsaShake128sVerifier(pk)`                              |
| `@webpqc/fndsa`  | `keygen` | `deriveFnDsa512KeyPair(seed)`                                    |
| `@webpqc/fndsa`  | `sign`   | `createFnDsa512Signer(sk)`                                       |
| `@webpqc/fndsa`  | `verify` | `createFnDsa512Verifier(pk)`                                     |

A private key of `@webpqc/mlkem` and `@webpqc/mldsa` is the seed (64 and 32
octets). The `keygen` application also expands it to the form of FIPS 203 and
204, which `@noble/post-quantum` has, so that the key pairs of both libraries
can be compared. A private key of `@webpqc/hqc` is the seed as well (32 octets),
which is the only form it has. A key pair of `@webpqc/fndsa` is derived from a
seed of 48 octets, as `@noble/post-quantum` derives it, and its private key has
the form of the round 3 submission.

`@webpqc/mlkem` and `@webpqc/hqc` separate key generation, encapsulation and
decapsulation, so that an application which only encapsulates does not bundle
the code for decapsulation. `@webpqc/mldsa`, `@webpqc/slhdsa` and
`@webpqc/fndsa` separate key generation, the signer and the verifier, so that an
application which only verifies signatures does not bundle the code for key
generation and signing, and one which only generates key pairs does not bundle
the code for signing. A signer of `@webpqc/mldsa` expands a private key which is
a seed, so it has the code for key generation. The verifier of `@webpqc/fndsa`
uses only integers: it does not bundle the floating-point arithmetic of signing.

The applications of `@webpqc/mlkem` and `@webpqc/mldsa` use the default options,
with which an encapsulator, a decapsulator, a signer and a verifier delegate to
the Web Cryptography API where the runtime has the algorithm and Node.js does
not print a warning for it (it does for ML-KEM-512). The code which does that is
in the bundles, so the sizes do not depend on the runtime. A decapsulator and a
signer delegate only with a private key which is the seed: the Web Cryptography
API does not import the form of FIPS 203 and 204. The `decap` and `sign`
applications take both forms, and the bundles are verified with both.

## Bundlers

| Bundler | Configuration                                                                         |
| ------- | ------------------------------------------------------------------------------------- |
| esbuild | Bundle, minify, ESM, target ES2022, charset UTF-8                                     |
| Rollup  | `@rollup/plugin-node-resolve` + `@rollup/plugin-terser`, ESM, dynamic imports inlined |

`@webpqc/*` is resolved to `packages/<name>/mod.ts`, with the `sideEffects`
value which the package declares for npm in its `dnt.ts`. `@noble/post-quantum`
and its dependencies, and `@oqs/liboqs-js`, are resolved from `node_modules`.
