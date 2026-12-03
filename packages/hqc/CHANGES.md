# Changes

## Version 0.1.0

Released 2026-12-04

- **Breaking change**: Make all the operations asynchronous, and let an
  encapsulator hold a public key and a decapsulator a private key, as
  `@webpqc/mlkem` does, so that the operations can be delegated to the Web
  Cryptography API when it supports HQC. `createHqc1()`, `createHqc3()`,
  `createHqc5()` and `HqcInterface` are removed.
  - Key generation is done by the functions `generateHqc*KeyPair()` and
    `deriveHqc*KeyPair(seed)`. The keys are the same: the private key is the
    32-octet seed.
  - `createHqc*Encapsulator(pk)` takes a public key, and
    `createHqc*Decapsulator(sk)` takes a private key. An invalid key is rejected
    there.
  - `generateHqc*Decapsulator()` generates a key pair and gives the public key
    and a decapsulator which holds the private key, for a key pair which is used
    once.
  - `encap(opts?)` and `decap(ct)` return a promise, and take no key. The seed
    of `encap` is given as `encap({ seed })`.
  - `destroy()` of a decapsulator erases the private key it holds.
  - What is not a `Uint8Array` is rejected.
- Add the option `useWebCrypto` (`"auto"` by default, `true` or `false`) to
  `createHqc*Encapsulator(pk, opts?)`, `createHqc*Decapsulator(sk, opts?)` and
  `generateHqc*Decapsulator(opts?)`, as `@webpqc/mlkem` has. It has no effect so
  far, as HQC is not specified for the Web Cryptography API: the TypeScript
  implementation always runs.
- Decode a key once for any number of operations: a decapsulator derives the key
  pair from the private key when it is created, not in every decapsulation,
  which takes about a quarter less time.
- Split the implementation into key generation, encapsulation and decapsulation,
  so that an application bundles only what it uses.

## Version 0.0.1

Released 2026-11-28

- Add HQC-1, HQC-3 and HQC-5 (HQC specifications v5.1).
