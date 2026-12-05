# Changes

## Version 0.2.0

Released 2026-12-05

- Fix the option `useWebCrypto: "auto"` (default) not delegating to the native
  ML-DSA on LLRT and Cloudflare Workers, which were taken for a version of
  Node.js which prints an `ExperimentalWarning`.
- Add `alg` to a signer and a verifier: the name of their algorithm, e.g.
  "ML-DSA-65", which is the name of the algorithm in the Web Cryptography API
  and the value of "alg" in JOSE (RFC 9964). It is read-only.
- A signer gives access to nothing but `alg`, `sign()` and `destroy()`. The
  object which the functions `create*Signer` return held the implementation as
  properties: who was given a signer could read the private key which it holds,
  e.g. with the internal method `_keyMaterial()`, which is removed, or by
  replacing a method which handles the key, and keep a copy after `destroy()`.
- Separate key generation from the signer, so that an application which only
  generates key pairs does not bundle the code for signing. Nothing changes in
  the API, the keys or the signatures.

## Version 0.1.0

Released 2026-12-03

- **Breaking change**: Make all the operations asynchronous, and let a signer
  hold a private key and a verifier a public key, so that the operations can be
  delegated to the Web Cryptography API when it supports ML-DSA.
  - Key generation is done by the functions `generateMlDsa*KeyPair()` and
    `deriveMlDsa*KeyPair(seed)`, not by a signer.
  - The private key is the 32-octet seed of FIPS 204, not the expanded form.
    `expandMlDsa*PrivateKey(seed)` gives the expanded form.
  - `createMlDsa*Signer(sk)` takes a private key, a seed or the expanded form,
    and `createMlDsa*Verifier(pk)` takes a public key. An invalid key is
    rejected there.
  - `sign(msg, opts?)` and `verify(sig, msg, opts?)` return a promise, and take
    no key.
  - Add `destroy()` to a signer, which erases the private key it holds.
- Delegate signing and verification to the native ML-DSA of the Web Cryptography
  API when the runtime has it, and fall back to the TypeScript implementation
  otherwise. `createMlDsa*Signer(sk, opts?)` and
  `createMlDsa*Verifier(pk, opts?)` take the option `useWebCrypto` (`"auto"` by
  default, `true` or `false`).

## Version 0.0.1

Released 2026-11-28

- Add ML-DSA-44, ML-DSA-65 and ML-DSA-87 (NIST FIPS 204).
