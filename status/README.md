# State of PQC in Web Runtimes

The source of <https://dajiaji.github.io/webpqc/status/>: a page which shows
which JavaScript runtimes have ML-KEM, ML-DSA and SLH-DSA in the Web
Cryptography API
([Modern Algorithms in the Web Cryptography API](https://wicg.github.io/webcrypto-modern-algos/)),
and what `@webpqc/mlkem`, `@webpqc/mldsa` and `@webpqc/slhdsa` do on each of
them.

The statuses are not taken from documentation. A probe
([`src/probe.ts`](./src/probe.ts)) calls the API on each runtime: it generates
keys, runs the operations, imports and exports the keys, and checks the results
against the TypeScript implementations of `@webpqc/*`. It also watches the calls
of `crypto.subtle` which `@webpqc/*` make, to see whether they delegated to the
native implementation. A call counts only if it gives a result which the package
takes, as they fall back to their TypeScript implementations otherwise: the
probe checks a result on the conditions of the package, and compares a
ciphertext and a signature which the package gave with the ones which the native
implementation gave.

`@webpqc/slhdsa` is run with every parameter set. Signing with the ones for
small signatures (`s`) takes seconds in TypeScript, and minutes on a runtime
without a JIT compiler: they are signed with fixed test key pairs, as generating
one takes as long, and may take up to 30 minutes each.

The page probes the browser which opens it in a worker. If it cannot, it probes
it in its main thread, but without the parameter sets for small signatures,
which would stop the page for seconds: it shows them as not run, as it does for
the results of an earlier probe which did not run them.

The page also lists FN-DSA (`@webpqc/fndsa`) and HQC (`@webpqc/hqc`), in gray:
they are not in the Web Cryptography API yet, so no runtime is asked for them,
and `@webpqc/*` always runs them in TypeScript, which the probe checks.

The probe is run on:

- Node.js, Deno, Bun and [LLRT](https://github.com/awslabs/llrt), which are
  taken from `PATH`. Node.js is the one which runs the tool, and the ones whose
  paths are given with `--node`.
- [Electron](https://www.electronjs.org/), from `node_modules`: its package
  downloads it when it is run for the first time. It is run as Node.js
  (`ELECTRON_RUN_AS_NODE`), without a window: it is the Node.js of its main
  process which is probed, which is built with BoringSSL in place of OpenSSL.
  Its windows are Chromium. On Linux, it needs the libraries which it is linked
  with, such as GTK and NSS.
- Cloudflare Workers, with [workerd](https://github.com/cloudflare/workerd) from
  `node_modules`: with its default settings, and with the compatibility flag
  `webcrypto_modern_algorithms`.
- Chromium, Firefox and WebKit, with [Playwright](https://playwright.dev/): the
  builds which it installs.
- Chrome and Edge, as they are installed on the system, also with Playwright
  (its channels `chrome` and `msedge`).
- [Servo](https://servo.org/) and [Ladybird](https://ladybird.org/), which are
  taken from `PATH` as `servoshell` and `ladybird`. Playwright does not drive
  them: each is started without a window on a page which runs the probe and
  posts the result to the tool ([`public/post.html`](./public/post.html)).
- Safari, on macOS. Its driver (`safaridriver`, which macOS has) is told to open
  the same page with [WebDriver](https://www.w3.org/TR/webdriver2/), as only the
  driver starts Safari without the settings and the data of the user. Safari
  takes its commands once `safaridriver --enable` has been run.
- The browser which opens the page.

A runtime which is not installed is skipped.

The page also shows the sizes of the bundles of `@webpqc/*`, next to those of
[`@oqs/liboqs-js`](https://github.com/open-quantum-safe/liboqs-js) (liboqs
compiled to WebAssembly). They are not measured by this tool, but taken from the
results of the [bundle size benchmark](../bench/bundle/), which is run with
esbuild only (`--bundler esbuild`): the tool reads its `results.json`, and
writes the sizes of esbuild to `bundle.json` of the page. Without the results,
the page shows no sizes. The page does not show the sizes of
`@noble/post-quantum`, which the benchmark also measures.

Likewise, the page shows the performance which the
[performance benchmark](../bench/perf/) measured on Node.js: `@webpqc/*` with
its TypeScript implementation, `@webpqc/*` delegating to the Web Cryptography
API of Node.js, and `@oqs/liboqs-js`. The tool reads its `results.json`, and
writes it to `perf.json` of the page, without the numbers of
`@noble/post-quantum`. Without the results, the page shows no performance. The
date which the page shows is the one which each benchmark recorded: the results
of an earlier benchmark, which did not record it, are shown without a date.

## Usage

Requires Node.js >= 24, npm and Deno. The sources are TypeScript, which Node.js
runs directly.

```sh
cd status
npm ci
npx playwright install
npm run collect
npm run preview
```

`npm run collect` probes the runtimes, writes the results to `results.json`, and
builds the page in `dist/site`. For the sizes of the bundles, run the benchmark
first (`npm ci` and `npm start -- --bundler esbuild --json results.json` in
`bench/bundle`), or give the path of its results with `--bundle <path>`. For the
performance, run `npm ci` and `npm start -- --json results.json` in
`bench/perf`, or give the path of its results with `--perf <path>`.
`npm run preview` serves it at <http://127.0.0.1:8080/>. Both `results.json` and
`dist` are ignored by Git.

The same can be done with `deno task` from the root of the repository:

| Task                       | Does                                                      |
| -------------------------- | --------------------------------------------------------- |
| `deno task status:install` | `npm ci` and `npx playwright install`                     |
| `deno task status:collect` | `npm run collect`; options follow, e.g. `--only deno`     |
| `deno task status:build`   | `npm run build`                                           |
| `deno task status:serve`   | Serves `dist/site` at <http://127.0.0.1:8080/>, with Deno |
| `deno task status`         | `status:build` and `status:serve`, to check the page      |

`deno task status` builds the page with the results which exist, without
probing, so the page is ready in a few seconds. Without `results.json`, it shows
no saved results: only those of the browser which opens it.

Each run first updates the copies of [packages/sha3](../packages/sha3/) in the
packages, which Git does not track, with Deno (`scripts/sync_sha3.ts`), so that
the bundles are built from the current working tree. Deno therefore has to be
installed as well.

To probe only some of the runtimes, keeping the results of the others, or to
build the page with the results which exist:

```sh
npm run collect -- --only deno --only chromium
npm run build
```

There is a column for each major version of Node.js. `--only node` probes the
Node.js which runs the tool, so running it with Node.js of several major
versions adds a column for each of them. A Node.js which does not run the tool,
such as Node.js 22, is probed by giving its path:

```sh
npm run collect -- --only node --node /path/to/node
```

It has to be of another major version than the one which runs the tool, and than
the others which are given: the tool stops otherwise, as it does if it cannot
run the Node.js at the path. The paths are looked at only if Node.js is probed.

`npm run collect` exits with 2 if it built the page but could not probe a
runtime, whose last result the page then has, and with 1 on any other failure,
after which there is no page.

Use `npm run collect -- --help` for all options and `npm run typecheck` to
type-check the tool.

## Build

The probe is TypeScript, and most of the runtimes which it probes do not run
TypeScript, so esbuild bundles it for them (`bundle`, ESM, `target=es2022`,
minified). `@webpqc/*` packages are bundled with it, directly from
`packages/<name>/mod.ts`.

| Source                         | Output                      | Runs on                                        |
| ------------------------------ | --------------------------- | ---------------------------------------------- |
| `src/cli.ts`                   | `dist/cli.js`               | Node.js, Electron, Deno, Bun and LLRT          |
| `src/worker.ts`                | `dist/worker.js`            | Cloudflare Workers (workerd)                   |
| `src/runner.ts`                | `dist/site/probe.js`        | The browsers, and the page                     |
| `src/page.ts`                  | `dist/site/page.js`         | The page: it imports `probe.js`                |
| `src/probe-worker.ts`          | `dist/site/probe-worker.js` | A worker of the page, which probes the browser |
| `public/`                      | `dist/site/` (copied)       | The page, and those which the tool probes on   |
| `../bench/bundle/results.json` | `dist/site/bundle.json`     | The page: the sizes of the bundles             |
| `../bench/perf/results.json`   | `dist/site/perf.json`       | The page: the performance                      |

`public/webpqc-logo.png` is [the logo](../assets/webpqc-logo.png) scaled down to
192 px high, for the header and the top of the page.

## Publication

The `pages` job of [ci_browsers.yml](../.github/workflows/ci_browsers.yml) runs
the tool with Node.js 24 and 26, giving it the path of Node.js 22 to probe as
well, and publishes `dist/site` to GitHub Pages, on every push to `main` and
every week. LLRT, Servo and Ladybird are the latest releases there, and Deno,
Bun and the browsers of Playwright are the latest ones which their installers
give. So are Chrome and Edge, which Playwright installs in place of the ones of
the runner: if one of them cannot be installed, the one of the runner is probed,
or the browser is left out if there is none any more. Electron and workerd are
the versions which `package-lock.json` has, which Dependabot updates.

Safari is probed by the `status-safari` job, on macOS: it is the Safari which
the runner has. The job hands its `results.json` to the `pages` job, where the
tool adds the results of the other runtimes to it. The `pages` job waits for it
for 15 minutes at most, and leaves Safari out of the page if there is no result.
The job also runs when the workflow is started by hand, on any branch, so that
it can be tried without publishing the page.
