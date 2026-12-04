# Changes

## Version 3.1.0

Released 2026-12-04

- Add an API whose operations are all asynchronous, and in which an encapsulator
  holds a public key and a decapsulator a private key, so that the operations
  can be delegated to the Web Cryptography API when it supports ML-KEM.
  - `generateMlKem*KeyPair()` and `deriveMlKem*KeyPair(seed)` generate a key
    pair. The private key is the 64-octet seed of FIPS 203 (`d || z`), not the
    decapsulation key. `expandMlKem*PrivateKey(seed)` gives the decapsulation
    key.
  - `createMlKem*Encapsulator(pk)` takes a public key, and
    `createMlKem*Decapsulator(sk)` takes a private key, a seed or a
    decapsulation key. An invalid key is rejected there, including a
    decapsulation key whose public key fails the modulus check.
  - `generateMlKem*Decapsulator()` generates a key pair and gives the public key
    and a decapsulator which holds the private key, for a key pair which is used
    once.
  - `encap(opts?)` and `decap(ct)` return a promise, and take no key. The seed
    of `encap` is given as `encap({ seed })`.
  - `destroy()` of a decapsulator erases the private key it holds.
- Delegate encapsulation and decapsulation to the native ML-KEM of the Web
  Cryptography API when the runtime has it, and fall back to the TypeScript
  implementation otherwise. `createMlKem*Encapsulator(pk, opts?)`,
  `createMlKem*Decapsulator(sk, opts?)` and `generateMlKem*Decapsulator(opts?)`
  take the option `useWebCrypto` (`"auto"` by default, `true` or `false`).
- Decode a key once for any number of operations: an encapsulator and a
  decapsulator hold their key decoded, with the matrix A.
- Split the implementation into key generation, encapsulation and decapsulation,
  so that an application bundles only what it uses.
- Deprecate `createMlKem512()`, `createMlKem768()`, `createMlKem1024()` and
  `MlKemInterface`, which are to be removed in 4.0.0 with the classes
  `MlKem512`, `MlKem768` and `MlKem1024`, which are already deprecated.

## Version 3.0.0

Released 2026-11-22

- [(#654) Validate the decapsulation key hash in `decap` (FIPS 203 section 7.3).](https://github.com/dajiaji/webpqc/pull/654)
  Reported by [@RatioLabsEU](https://github.com/RatioLabsEU).
- [(#653) Test browser pages before deployment.](https://github.com/dajiaji/webpqc/pull/653)
- [(#645) Mark generated npm package as ESM.](https://github.com/dajiaji/webpqc/pull/645)
- [(#644) Require Node.js 20 and ESM-only packages.](https://github.com/dajiaji/webpqc/pull/644)

## Version 2.7.2

Released 2026-11-22

- [(#654) Validate the decapsulation key hash in `decap` (FIPS 203 section 7.3).](https://github.com/dajiaji/webpqc/pull/654)
  Reported by [@RatioLabsEU](https://github.com/RatioLabsEU).

## Version 2.7.1

Released 2026-11-17

- [(#642) Clarify Barrett reduction bounds.](https://github.com/dajiaji/webpqc/pull/642)
- [(#641) Zeroize transient secrets.](https://github.com/dajiaji/webpqc/pull/641)
- [(#640) Use repository-managed build tools in CI.](https://github.com/dajiaji/webpqc/pull/640)
- [(#639) Add test covering SampleNTT XOF refill.](https://github.com/dajiaji/webpqc/pull/639)
- [(#636) Avoid secret-derived divisions.](https://github.com/dajiaji/webpqc/pull/636)
- [(#635) Format README test line.](https://github.com/dajiaji/webpqc/pull/635)
- [(#633) Update publishing and runtime workflows.](https://github.com/dajiaji/webpqc/pull/633)
- [(#632) Keep `barrett` from returning a negative representative.](https://github.com/dajiaji/webpqc/pull/632)
- [(#631) Zeroize the secrets that were allocated outside the buffer pool.](https://github.com/dajiaji/webpqc/pull/631)
- [(#630) Squeeze fresh XOF blocks in SampleNTT instead of re-reading one.](https://github.com/dajiaji/webpqc/pull/630)
- [(#629) Select the implicit rejection secret without branching.](https://github.com/dajiaji/webpqc/pull/629)
- [(#628) Restore the branch-free division by Q in compression and `polyToMsg`.](https://github.com/dajiaji/webpqc/pull/628)
- [(#627) Add tests covering the input validation branches.](https://github.com/dajiaji/webpqc/pull/627)
- [(#626) Assert the implicit rejection vectors already in the KAT files.](https://github.com/dajiaji/webpqc/pull/626)
- [(#625) Correct the Bun install target, swapped `encap`/`decap` JSDoc, and typos.](https://github.com/dajiaji/webpqc/pull/625)
- [(#624) Apply newer deno formatter and linter.](https://github.com/dajiaji/webpqc/pull/624)
- [(#623) Use `node:crypto` instead of `crypto`.](https://github.com/dajiaji/webpqc/pull/623)

## Version 2.7.0

Released 2026-03-08

- [(#570) Recommend `createMlKem*` API and deprecate class-based `MlKem512`/`MlKem768`/`MlKem1024`.](https://github.com/dajiaji/webpqc/pull/570)
- [(#569) Rename `_updateUnsafe`/`_writeIntoUnsafe` to `updateUnsafe`/`writeIntoUnsafe` in Keccak.](https://github.com/dajiaji/webpqc/pull/569)
- [(#568) Pre-allocate buffers for matrix A, noise polyvecs, pkCheck, ciphertext, polyToBytes, and polyFromBytes.](https://github.com/dajiaji/webpqc/pull/568)
- [(#567) Use per-instance Keccak pool with `reset()` and zero sensitive buffers after use.](https://github.com/dajiaji/webpqc/pull/567)
- [(#566) Add synchronous ML-KEM API (`createMlKem512`/`createMlKem768`/`createMlKem1024`).](https://github.com/dajiaji/webpqc/pull/566)
- [(#565) Update README performance claim.](https://github.com/dajiaji/webpqc/pull/565)
- [(#564) Inline `subtractQ`, simplify decompress, and unroll keccakP permutation.](https://github.com/dajiaji/webpqc/pull/564)
- [(#563) Unify ML-KEM benchmark names to `operation:implementation` format.](https://github.com/dajiaji/webpqc/pull/563)
- [(#562) Use Node 24 and set `NODE_AUTH_TOKEN` env for npm publish in CD.](https://github.com/dajiaji/webpqc/pull/562)

## Version 2.6.0

Released 2026-03-07

- [(#560) Remove NODE_AUTH_TOKEN env from npm publish step.](https://github.com/dajiaji/webpqc/pull/560)
- [(#559) Refactor mlkem to avoid subarray in byteops load, single xof seed, and hoist barrett constant.](https://github.com/dajiaji/webpqc/pull/559)
- [(#558) Improve mlkem and sha3 performance by inlining Montgomery reduce, in-place add, and reusing keccak buffer.](https://github.com/dajiaji/webpqc/pull/558)
- [(#557) Refactor mlkem to use Int16Array for polynomials and simplify utils.](https://github.com/dajiaji/webpqc/pull/557)
- [(#556) Add @noble/post-quantum ML-KEM benchmarks for comparison.](https://github.com/dajiaji/webpqc/pull/556)
- [(#555) Harden workflows with persist-credentials false and minimal permissions.](https://github.com/dajiaji/webpqc/pull/555)
- [(#554) Pin workflow actions to commit SHAs and upgrade versions.](https://github.com/dajiaji/webpqc/pull/554)
- [(#553) Speed up hash partial tests by stepping loop by 4.](https://github.com/dajiaji/webpqc/pull/553)
- [(#552) Update CodeQL workflow and add workflow security check.](https://github.com/dajiaji/webpqc/pull/552)
- [(#461) Create FUNDING.yml.](https://github.com/dajiaji/webpqc/pull/461)
- Update Dependencies:
  - [(#452) Bump crystals-kyber-js from 2.3.1 to 2.5.0 in /test/runtimes/cloudflare.](https://github.com/dajiaji/webpqc/pull/452)
- Update Dev Dependencies:
  - [(#490) Bump vite from 7.0.4 to 7.1.5 in /test/runtimes/cloudflare.](https://github.com/dajiaji/webpqc/pull/490)
  - [(#488) Bump @cloudflare/vitest-pool-workers in /test/runtimes/cloudflare.](https://github.com/dajiaji/webpqc/pull/488)
  - [(#478) Bump @cloudflare/vitest-pool-workers in /test/runtimes/cloudflare.](https://github.com/dajiaji/webpqc/pull/478)
  - [(#476) Bump @cloudflare/vitest-pool-workers in /test/runtimes/cloudflare.](https://github.com/dajiaji/webpqc/pull/476)
  - [(#475) Bump wrangler from 4.32.0 to 4.33.1 in /test/runtimes/cloudflare.](https://github.com/dajiaji/webpqc/pull/475)
  - [(#474) Bump @cloudflare/workers-types in /test/runtimes/cloudflare.](https://github.com/dajiaji/webpqc/pull/474)
  - [(#470) Bump @cloudflare/workers-types in /test/runtimes/cloudflare.](https://github.com/dajiaji/webpqc/pull/470)
  - [(#469) Bump @cloudflare/vitest-pool-workers in /test/runtimes/cloudflare.](https://github.com/dajiaji/webpqc/pull/469)
  - [(#468) Bump wrangler from 4.31.0 to 4.32.0 in /test/runtimes/cloudflare.](https://github.com/dajiaji/webpqc/pull/468)
  - [(#467) Bump @playwright/test from 1.54.2 to 1.55.0 in /test/runtimes/browsers.](https://github.com/dajiaji/webpqc/pull/467)
  - [(#464) Bump @cloudflare/vitest-pool-workers in /test/runtimes/cloudflare.](https://github.com/dajiaji/webpqc/pull/464)
  - [(#463) Bump wrangler from 4.30.0 to 4.31.0 in /test/runtimes/cloudflare.](https://github.com/dajiaji/webpqc/pull/463)
  - [(#462) Bump @cloudflare/workers-types in /test/runtimes/cloudflare.](https://github.com/dajiaji/webpqc/pull/462)
  - [(#460) Bump @cloudflare/vitest-pool-workers in /test/runtimes/cloudflare.](https://github.com/dajiaji/webpqc/pull/460)
  - [(#459) Bump wrangler from 4.29.1 to 4.30.0 in /test/runtimes/cloudflare.](https://github.com/dajiaji/webpqc/pull/459)
  - [(#456) Bump @cloudflare/vitest-pool-workers in /test/runtimes/cloudflare.](https://github.com/dajiaji/webpqc/pull/456)
  - [(#455) Bump @cloudflare/vitest-pool-workers in /test/runtimes/cloudflare.](https://github.com/dajiaji/webpqc/pull/455)
  - [(#454) Bump wrangler from 4.28.1 to 4.29.0 in /test/runtimes/cloudflare.](https://github.com/dajiaji/webpqc/pull/454)
  - [(#453) Bump @cloudflare/workers-types in /test/runtimes/cloudflare.](https://github.com/dajiaji/webpqc/pull/453)
  - [(#451) Bump @cloudflare/workers-types in /test/runtimes/cloudflare.](https://github.com/dajiaji/webpqc/pull/451)
  - [(#450) Bump dnt to 0.42.3.](https://github.com/dajiaji/webpqc/pull/450)

## Version 2.5.0

Released 2025-08-11

- [(#448) Disclose sha3 functions as utilities.](https://github.com/dajiaji/webpqc/pull/448)
- [(#447) Remove unused utils.](https://github.com/dajiaji/webpqc/pull/447)

## Version 2.4.0

Released 2025-08-10

- [(#445) Add support for Node.js 24.](https://github.com/dajiaji/webpqc/pull/445)
- [(#444) Import sha3 from noble/hashes.](https://github.com/dajiaji/webpqc/pull/444)
- [(#247) Fix version expression inconsistency.](https://github.com/dajiaji/webpqc/pull/247)
- [(#246) Bump Node version on CI to 22.x.](https://github.com/dajiaji/webpqc/pull/246)
- [(#245) Add support for Node.js 24.](https://github.com/dajiaji/webpqc/pull/245)
- Update Dev Dependencies:
  - [(#442) Bump cloudflare/workers-types to 4.20250807.0 in test/runtimes/cloudflare.](https://github.com/dajiaji/webpqc/pull/442)
  - [(#441) Bump @cloudflare/vitest-pool-workers to 0.8.61.](https://github.com/dajiaji/webpqc/pull/441)
  - [(#437) Bump wrangler to 4.28.0 on test/runtimes/cloudflare.](https://github.com/dajiaji/webpqc/pull/437)
  - [(#435) Bump @playwright/test to 1.54.2 on test/runtimes/browsers.](https://github.com/dajiaji/webpqc/pull/435)
  - [(#433) Bump typescript to 5.9.2 on test/runtimes/cloudflare.](https://github.com/dajiaji/webpqc/pull/433)
  - [(#293) Bump vitest to 3.1.2 on test/runtimes/cloudflare.](https://github.com/dajiaji/webpqc/pull/293)
  - [(#281) Bump vite to 6.2.6 on test/runtimes/cloudflare.](https://github.com/dajiaji/webpqc/pull/281)

## Version 2.3.1

Released 2025-03-09

- [(#225) Fix the lack of type declaration on test server.](https://github.com/dajiaji/webpqc/pull/225)
- [(#224) Fix declaration to be inline.](https://github.com/dajiaji/webpqc/pull/224)
- [(#223) Refine deno task for cloudflare test.](https://github.com/dajiaji/webpqc/pull/223)
- [(#223) Update deno version to 2.x on CIs.](https://github.com/dajiaji/webpqc/pull/223)
- Update Dependencies:
  - [(#223) Bump @noble/hashes to 1.7.1.](https://github.com/dajiaji/webpqc/pull/223)
- Update Dev Dependencies:
  - [(#223) Quit to use playwright-github-action.](https://github.com/dajiaji/webpqc/pull/223)
  - [(#223) Bump wrangler to 3.114.0 on test/runtimes/cloudflare.](https://github.com/dajiaji/webpqc/pull/223)
  - [(#223) Bump typescript to 5.8.2 on test/runtimes/cloudflare.](https://github.com/dajiaji/webpqc/pull/223)
  - [(#223) Bump vitest to 3.0.8 on test/runtimes/cloudflare.](https://github.com/dajiaji/webpqc/pull/223)
  - [(#223) Bump @cloudflare/workers-types to 4.20250303.0.](https://github.com/dajiaji/webpqc/pull/223)
  - [(#223) Bump @cloudflare/vitest-pool-workers to 0.7.7.](https://github.com/dajiaji/webpqc/pull/223)

## Version 2.3.0

Released 2024-11-05

- [(#116) Fix omission in compliance with the final version of FIPS 203.](https://github.com/dajiaji/webpqc/pull/116)

## Version 2.2.0

Released 2024-11-02

- [(#102) Add support for Deno v2.](https://github.com/dajiaji/webpqc/pull/102)
- Update Dev Dependencies:
  - [(#112) Bump wrangler to 3.84.1.](https://github.com/dajiaji/webpqc/pull/112)
  - [(#105) Bump @cloudflare/workers-types to 4.20241022.0.](https://github.com/dajiaji/webpqc/pull/105)
  - [(#88) Bump cookie to 0.7.2.](https://github.com/dajiaji/webpqc/pull/88)
  - [(#88) Bump youch to 3.3.4.](https://github.com/dajiaji/webpqc/pull/88)
  - [(#84) Bump actions/gh-pages to v4.](https://github.com/dajiaji/webpqc/pull/84)
  - [(#71) Bump rollup to 4.22.4.](https://github.com/dajiaji/webpqc/pull/71)
  - [(#61) Bump vite to 5.4.6.](https://github.com/dajiaji/webpqc/pull/61)

## Version 2.1.0

Released 2024-09-17

- [(#56) Sync with the latest KAT test vectors.](https://github.com/dajiaji/webpqc/pull/56)
- [(#50) Sync with the latest CCTV test vectors.](https://github.com/dajiaji/webpqc/pull/50)
- Update devDependencies:
  - [(#55) Bump typescript to 5.6.2 in test/runtimes/cloudflare.](https://github.com/dajiaji/webpqc/pull/55)
  - [(#52) Bump wrangler to 3.78.2 in test/runtimes/cloudflare.](https://github.com/dajiaji/webpqc/pull/51)
  - [(#51) Bump cloudflare/workers-types to 4.20240909.0 in test/runtimes/cloudflare.](https://github.com/dajiaji/webpqc/pull/51)

## Version 2.0.1

Released 2024-09-16

- [(#47) Update bench from Kyber to MlKem.](https://github.com/dajiaji/webpqc/pull/47)
- [(#46) Rename source files from kyber to mlKem.](https://github.com/dajiaji/webpqc/pull/46)
- [(#46) Rename KyberBase to MlKemBase.](https://github.com/dajiaji/webpqc/pull/46)
- [(#45) Use oven-sh/setup-bun@v2 for bun CI.](https://github.com/dajiaji/webpqc/pull/45)
- [(#44) Add support for Node.js 22.](https://github.com/dajiaji/webpqc/pull/38)
- [(#43) Fix typo on README.](https://github.com/dajiaji/webpqc/pull/43)

## Version 2.0.0

Released 2024-09-15

- [(#41) Add support for jsr.io.](https://github.com/dajiaji/webpqc/pull/41)
- [(#40) Add mlkem package supporting only ML-KEM.](https://github.com/dajiaji/webpqc/pull/40)
- [(#39) Add import_map.json for @deno/dnt.](https://github.com/dajiaji/webpqc/pull/39)
- [(#38) Add support for ML-KEM (FIPS 203 ipd).](https://github.com/dajiaji/webpqc/pull/38)
- [(#38) Sync with the public archive version of @openpgpjs/crystals-kyber-js.](https://github.com/dajiaji/webpqc/pull/38)
- Update Dependencies:
  - [(#38) Bump @noble/hashes to 1.5.0.](https://github.com/dajiaji/webpqc/pull/38)

## Version 1.1.2

Released 2024-09-14

- [(#36) Fix lint error on playwright config.](https://github.com/dajiaji/webpqc/pull/36)
- [(#36) Fix dnt execution error caused by node_modules.](https://github.com/dajiaji/webpqc/pull/36)
- [(#36) Fix test for cloudflare workers.](https://github.com/dajiaji/webpqc/pull/36)
- [(#36) Add deno tasks: npm, npm-link, npm-pack and test:cloudflare.](https://github.com/dajiaji/webpqc/pull/36)
- [(#35) Fix KyberSlash vulnerability.](https://github.com/dajiaji/webpqc/pull/35)
- Update devDependencies:
  - [(#36) Bump dnt to 0.41.3.](https://github.com/dajiaji/webpqc/pull/36)

## Version 1.1.1

Released 2024-01-28

- [(#30) Add noEmit to tsconfig.json.](https://github.com/dajiaji/webpqc/pull/30)
- [(#29) Add docstring.](https://github.com/dajiaji/webpqc/pull/29)
- [(#28) Add Node 21 to CI.](https://github.com/dajiaji/webpqc/pull/28)
- Update Dependencies:
  - [(#31) Bump @noble/hashes to 1.3.3.](https://github.com/dajiaji/webpqc/pull/31)
- Update devDependencies:
  - [(#31) Bump wrangler to 3.19.0.](https://github.com/dajiaji/webpqc/pull/31)
  - [(#31) Bump deno.land/std to 0.213.0.](https://github.com/dajiaji/webpqc/pull/31)

## Version 1.1.0

Released 2023-11-26

- [(#26) Add ECDH key generation benchmark.](https://github.com/dajiaji/webpqc/pull/26)
- [(#25) Fix dnt.ts to emit type declaration inline.](https://github.com/dajiaji/webpqc/pull/25)
- [(#24) Loosen Deno version on CI for bun and Cloudflare Workers.](https://github.com/dajiaji/webpqc/pull/24)
- [(#23) Bump deno.land/std to 0.208.0.](https://github.com/dajiaji/webpqc/pull/23)
- [(#23) Bump deno.land/x/dnt to 0.39.0.](https://github.com/dajiaji/webpqc/pull/23)
- [(#22) Bump actions/{checkout, setup-node} to v4.](https://github.com/dajiaji/webpqc/pull/22)
- [(#21) Add link to doc.](https://github.com/dajiaji/webpqc/pull/21)

## Version 1.0.0

Released 2023-09-11

- [(#19) Add CI for various JavaScript runtimes.](https://github.com/dajiaji/webpqc/pull/19)
- [(#18) Remove KyberInterface.](https://github.com/dajiaji/webpqc/pull/18)

## Version 0.3.1

Released 2023-09-07

- [(#15) Add benchmark.](https://github.com/dajiaji/webpqc/pull/15)
- [(#13) Refine README.](https://github.com/dajiaji/webpqc/pull/13)

## Version 0.3.0

Released 2023-09-07

- [(#11) Add KyberInterface.](https://github.com/dajiaji/webpqc/pull/11)
- [(#10) Refine KyberBase implementation.](https://github.com/dajiaji/webpqc/pull/10)
- [(#9) Refine Kyber utilities.](https://github.com/dajiaji/webpqc/pull/9)

## Version 0.2.0

Released 2023-09-06

- First public release.

## Version 0.1.0

Released 2023-09-03

- First public preview release.
