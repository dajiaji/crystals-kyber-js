# Changes

## Version 0.2.0

Released 2026-12-05

- Add `alg` to a signer and a verifier: the name of their algorithm, which is
  the one of the parameter set, e.g. "SLH-DSA-SHAKE-128s", and the name of the
  algorithm in the Web Cryptography API. It is read-only.
- A signer gives access to nothing but `alg`, `sign()` and `destroy()`. The
  object which the functions `create*Signer` return held the implementation as
  properties: who was given a signer could read the private key which it holds,
  e.g. with the internal method `_privateKey()`, which is removed, or by
  replacing a method which handles the key, and keep a copy after `destroy()`.
- Separate key generation from the signer, so that an application which only
  generates key pairs does not bundle the code for signing. Nothing changes in
  the API, the keys or the signatures.

## Version 0.1.0

Released 2026-12-04

- **Breaking:** A signer and a verifier hold a key, and all the operations are
  asynchronous, so that they can be delegated to the Web Cryptography API.
  - Key generation is done by the functions `generateSlhDsaShake*KeyPair()` and
    `deriveSlhDsaShake*KeyPair(seed)`, which replace `generateKeyPair()` and
    `deriveKeyPair(seed)` of the signer.
  - `createSlhDsaShake*Signer(sk)` takes the private key, and
    `createSlhDsaShake*Verifier(pk)` takes the public key. They reject for a key
    of an incorrect length.
  - `sign(msg, opts?)` and `verify(sig, msg, opts?)` take no key, and return a
    promise.
  - Add `destroy()` to the signer, which erases the private key which it holds.
- Delegate signing and verification to the native SLH-DSA of the Web
  Cryptography API when the runtime has it, and fall back to the TypeScript
  implementation otherwise. `createSlhDsaShake*Signer(sk, opts?)` and
  `createSlhDsaShake*Verifier(pk, opts?)` take the option `useWebCrypto`
  (`"auto"` by default, `true` or `false`).

## Version 0.0.1

Released 2026-11-29

- Add SLH-DSA-SHAKE-128s, SLH-DSA-SHAKE-128f, SLH-DSA-SHAKE-192s,
  SLH-DSA-SHAKE-192f, SLH-DSA-SHAKE-256s and SLH-DSA-SHAKE-256f (NIST FIPS 205).
