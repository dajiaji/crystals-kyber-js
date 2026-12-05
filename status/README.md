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

`@webpqc/slhdsa` is not run with the parameter sets for small signatures (`s`)
on a runtime to which it does not delegate the signing: signing with them takes
seconds in TypeScript, and minutes on a runtime without a JIT compiler. The page
shows them as not run. Before a parameter set is run, the probe checks, with a
fixed test key pair, that the runtime imports the private key and signs with it,
that the TypeScript implementation accepts the signature, and that the package
imports the private key to the runtime with its default options.

The probe is run on:

- Node.js, Deno, Bun and [LLRT](https://github.com/awslabs/llrt), which are
  taken from `PATH`. Node.js is the one which runs the tool.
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
builds the page in `dist/site`. `npm run preview` serves it at
<http://127.0.0.1:8080/>. Both `results.json` and `dist` are ignored by Git.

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

`--only node` probes the Node.js which runs the tool, so running it with several
versions of Node.js adds a column for each of them.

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

| Source                | Output                      | Runs on                                        |
| --------------------- | --------------------------- | ---------------------------------------------- |
| `src/cli.ts`          | `dist/cli.js`               | Node.js, Deno, Bun and LLRT                    |
| `src/worker.ts`       | `dist/worker.js`            | Cloudflare Workers (workerd)                   |
| `src/runner.ts`       | `dist/site/probe.js`        | The browsers, and the page                     |
| `src/page.ts`         | `dist/site/page.js`         | The page: it imports `probe.js`                |
| `src/probe-worker.ts` | `dist/site/probe-worker.js` | A worker of the page, which probes the browser |
| `public/`             | `dist/site/` (copied)       | The page, and those which the tool probes on   |

`public/webpqc-logo.png` is [the logo](../assets/webpqc-logo.png) scaled down to
192 px high, for the header and the top of the page.

## Publication

The `pages` job of [ci_browsers.yml](../.github/workflows/ci_browsers.yml) runs
the tool with Node.js 24 and 26, and publishes `dist/site` to GitHub Pages, on
every push to `main` and every week. LLRT, Servo and Ladybird are the latest
releases there, and Deno, Bun and the browsers of Playwright are the latest ones
which their installers give. So are Chrome and Edge, which Playwright installs
in place of the ones of the runner: if one of them cannot be installed, the one
of the runner is probed, or the browser is left out if there is none any more.

Safari is probed by the `status-safari` job, on macOS: it is the Safari which
the runner has. The job hands its `results.json` to the `pages` job, where the
tool adds the results of the other runtimes to it. The `pages` job waits for it
for 15 minutes at most, and leaves Safari out of the page if there is no result.
The job also runs when the workflow is started by hand, on any branch, so that
it can be tried without publishing the page.
