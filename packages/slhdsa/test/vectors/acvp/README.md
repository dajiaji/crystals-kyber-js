Vectors from:
https://github.com/usnistgov/ACVP-Server/tree/master/gen-val/json-files

These are the test vectors published by NIST for the Automated Cryptographic
Validation Protocol (ACVP). The files are made from `internalProjection.json`,
which has both the prompts and the expected results, at the commit
`975de31eb83d87039ec88934fdc47d8c312b892d`:

| File                          | Source directory         |
| ----------------------------- | ------------------------ |
| `SLH-DSA-keyGen-FIPS205.json` | `SLH-DSA-keyGen-FIPS205` |
| `SLH-DSA-sigGen-FIPS205.json` | `SLH-DSA-sigGen-FIPS205` |
| `SLH-DSA-sigVer-FIPS205.json` | `SLH-DSA-sigVer-FIPS205` |

The original files are about 70 MB in total, and two thirds of them are for what
this package does not implement. So, unlike the vectors of the other packages,
they are not unmodified copies: only the test groups which this package
implements are kept, without any change in them. The test groups below are
removed:

- the ones for the parameter sets with SHA2
  (`"parameterSet": "SLH-DSA-SHA2-*"`),
- the ones for HashSLH-DSA (`"preHash": "preHash"`).

[fetch.ts](./fetch.ts) downloads the original files and makes these files from
them:

```sh
# in packages/slhdsa
deno run --allow-net=raw.githubusercontent.com --allow-write=test/vectors/acvp test/vectors/acvp/fetch.ts
```

| File     | Test groups kept | Tests kept                                        |
| -------- | ---------------- | ------------------------------------------------- |
| `keyGen` | 6 of 12          | 60: 10 for each parameter set                     |
| `sigGen` | 24 of 72         | 168: 28 for each parameter set                    |
| `sigVer` | 12 of 36         | 168: 28 for each parameter set, 24 to be rejected |

Verification is done for all the signatures of `sigGen` and `sigVer`. Key
generation and signing of SLH-DSA are slow, and about ten times slower when the
test coverage is measured, so the tests which run by default (`deno task test`)
do only some of them:

| Parameter sets | Key pairs derived | Signatures generated             |
| -------------- | ----------------- | -------------------------------- |
| `f`            | 10 of 10          | 4 of 28: one for each test group |
| `s`            | 2 of 10           | 1 of 28                          |

`deno task test:full` derives all the key pairs and generates all the
signatures. It takes about ten minutes.
