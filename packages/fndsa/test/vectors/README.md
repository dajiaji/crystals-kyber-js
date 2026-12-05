# Test vectors

The test vectors in this directory are the Known Answer Test values of the round
3 submission of Falcon to the NIST Post-Quantum Cryptography standardization
process, and are used as they are.

- Source: https://falcon-sign.info/falcon-round3.zip (`KAT/falcon512-KAT.rsp`
  and `KAT/falcon1024-KAT.rsp`)
- Specifications: Falcon: Fast-Fourier Lattice-based Compact Signatures over
  NTRU, Specification v1.2 (2020-10-01), https://falcon-sign.info/falcon.pdf
- License: the reference implementation is under the MIT license.

100 vectors for each of Falcon-512 and Falcon-1024, generated with the KAT
generator of NIST (`PQCgenKAT_sign.c`), are used by `test/kat.ts`.

| Field   | Meaning                                                        |
| ------- | -------------------------------------------------------------- |
| `count` | Test number                                                    |
| `seed`  | AES-CTR-DRBG seed                                              |
| `mlen`  | Length of the message in octets                                |
| `msg`   | Message                                                        |
| `pk`    | Public key                                                     |
| `sk`    | Private key                                                    |
| `smlen` | Length of the signed message in octets                         |
| `sm`    | Signed message: signature length, nonce, message and signature |

FIPS 206 (FN-DSA) is not published yet, and has no test vectors.
