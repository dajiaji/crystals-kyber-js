# Changes

## Version 0.1.0

Released 2026-12-05

- Reduce the size of the code which an application bundles. The keys and the
  signatures do not change.
  - An application which only signs no longer bundles key generation, and one
    which only generates key pairs no longer bundles signing: key generation is
    separated from the signer.
  - The table of the small primes of key generation, and the table of the roots
    of the FFT, are computed instead of being in the code, with integers only,
    so that they are the same in every runtime: the former when a key pair is
    first generated, which takes a few milliseconds (only the primes which the
    parameter set uses are computed), and the latter when the package is loaded.
    The tests compare them with the tables of the reference implementation,
    value for value.

## Version 0.0.1

Released 2026-12-05

- Add FN-DSA-512 and FN-DSA-1024, as an experimental implementation of
  Falcon-512 and Falcon-1024 of the round 3 submission (Falcon specification
  v1.2), since FIPS 206 is not published yet.
