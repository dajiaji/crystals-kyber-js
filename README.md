<p align="center">
  <img src="./assets/webpqc-logo.png" alt="webpqc logo" width="200" />
</p>

<h1 align="center">webpqc</h1>

<div align="center">
<img src="https://github.com/dajiaji/webpqc/actions/workflows/ci_browsers.yml/badge.svg" alt="Browser CI" />
<img src="https://github.com/dajiaji/webpqc/actions/workflows/ci_node.yml/badge.svg" alt="Node.js CI" />
<img src="https://github.com/dajiaji/webpqc/actions/workflows/ci_deno.yml/badge.svg" alt="Deno CI" />
<img src="https://github.com/dajiaji/webpqc/actions/workflows/ci_cloudflare.yml/badge.svg" alt="Cloudflare Workers CI" />
<img src="https://github.com/dajiaji/webpqc/actions/workflows/ci_bun.yml/badge.svg" alt="bun CI" />
<img src="https://github.com/dajiaji/webpqc/actions/workflows/ci_llrt.yml/badge.svg" alt="LLRT CI" />
</div>

<div align="center">
Post-Quantum Cryptography implementations written in TypeScript for various JavaScript runtimes.<br>
</div>
<p></p>

This repository is a monorepo that has the following packages:

| package                              | registry                                                                                                                                                                                          | description                                                                                                                                                                                                                          |
| ------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| [@webpqc/mlkem](./packages/mlkem/)   | [![npm](https://img.shields.io/npm/v/@webpqc/mlkem?color=%23EE3214)](https://www.npmjs.com/package/@webpqc/mlkem) [![JSR](https://jsr.io/badges/@webpqc/mlkem)](https://jsr.io/@webpqc/mlkem)     | An ML-KEM (NIST FIPS 203) implementation. Published as `@webpqc/mlkem` on JSR, and as `@webpqc/mlkem`, [mlkem](https://www.npmjs.com/package/mlkem) and [crystals-kyber-js](https://www.npmjs.com/package/crystals-kyber-js) on npm. |
| [@webpqc/mldsa](./packages/mldsa/)   | [![npm](https://img.shields.io/npm/v/@webpqc/mldsa?color=%23EE3214)](https://www.npmjs.com/package/@webpqc/mldsa) [![JSR](https://jsr.io/badges/@webpqc/mldsa)](https://jsr.io/@webpqc/mldsa)     | An ML-DSA (NIST FIPS 204) implementation. Published as `@webpqc/mldsa` on JSR and npm. At an early stage: the API may change.                                                                                                        |
| [@webpqc/slhdsa](./packages/slhdsa/) | [![npm](https://img.shields.io/npm/v/@webpqc/slhdsa?color=%23EE3214)](https://www.npmjs.com/package/@webpqc/slhdsa) [![JSR](https://jsr.io/badges/@webpqc/slhdsa)](https://jsr.io/@webpqc/slhdsa) | An SLH-DSA (NIST FIPS 205) implementation. Published as `@webpqc/slhdsa` on JSR and npm. At an early stage: the API may change.                                                                                                      |
| [@webpqc/fndsa](./packages/fndsa/)   | Not published yet.                                                                                                                                                                                | An experimental FN-DSA implementation: Falcon of the round 3 submission, as FIPS 206 is not published yet. Its outputs will change.                                                                                                  |
| [@webpqc/hqc](./packages/hqc/)       | [![npm](https://img.shields.io/npm/v/@webpqc/hqc?color=%23EE3214)](https://www.npmjs.com/package/@webpqc/hqc) [![JSR](https://jsr.io/badges/@webpqc/hqc)](https://jsr.io/@webpqc/hqc)             | An HQC (HQC specifications v5.1) implementation. Published as `@webpqc/hqc` on JSR and npm. At an early stage: the API may change.                                                                                                   |
| [@webpqc/jose](./packages/jose/)     | Not published yet.                                                                                                                                                                                | JOSE for post-quantum cryptography: JWK (the key type "AKP" of RFC 9964) for ML-DSA, ML-KEM and SLH-DSA, and JWS with ML-DSA and SLH-DSA. At an early stage: the API may change.                                                     |

See the README of each package for installation and usage.

## Design Direction

The algorithms are implemented in TypeScript. This project uses the native
implementations defined by
[Modern Algorithms in the Web Cryptography API](https://wicg.github.io/webcrypto-modern-algos/)
when available, and falls back to the TypeScript ones otherwise. This is done
for ML-KEM (`@webpqc/mlkem`), ML-DSA (`@webpqc/mldsa`) and SLH-DSA
(`@webpqc/slhdsa`) so far, and is planned for the other algorithms.

## State of PQC in Web Runtimes

As a side project, webpqc monitors how far post-quantum cryptography has come in
the Web platform. The
[State of PQC in Web Runtimes](https://dajiaji.github.io/webpqc/status/) page
shows which JavaScript runtimes (browsers, server-side and edge runtimes) have
the native implementations, and what this project does on each of them. The
statuses are measured on the runtimes by CI every week. See [status](./status/)
for details.

## Contributing

We welcome all kind of contributions, filing issues, suggesting new features or
sending PRs.
