/**
 * Builds what the runtimes run, with esbuild.
 *
 * The probe is written in TypeScript, and most of the runtimes which it
 * probes do not run TypeScript, so it is bundled into JavaScript modules.
 * `@webpqc/*` packages are bundled directly from `packages/<name>/mod.ts`, so
 * that the page always reflects the current working tree.
 */

import * as esbuild from "esbuild";
import { cp, mkdir, rm } from "node:fs/promises";
import { dirname, join, relative, resolve, sep } from "node:path";

import { DIST, PUBLIC, REPO_ROOT, SITE, TOOL_ROOT } from "./paths.ts";

const PACKAGES_DIR = join(REPO_ROOT, "packages");
const SRC = join(TOOL_ROOT, "src");

function webpqcPackageOf(path: string): string | undefined {
  const rel = relative(PACKAGES_DIR, path);
  if (rel.startsWith("..") || rel === "") return undefined;
  return rel.split(sep)[0];
}

/** Resolves `@webpqc/<name>` to `packages/<name>/mod.ts`. */
const webpqcSources: esbuild.Plugin = {
  name: "webpqc-sources",
  setup(build) {
    build.onResolve({ filter: /^@webpqc\/([a-z0-9-]+)$/ }, (args) => ({
      path: join(PACKAGES_DIR, args.path.slice("@webpqc/".length), "mod.ts"),
    }));
    // Relative imports inside packages/<name>/
    build.onResolve({ filter: /^\.\.?\// }, (args) => {
      if (webpqcPackageOf(args.importer) === undefined) return undefined;
      return { path: resolve(dirname(args.importer), args.path) };
    });
  },
};

/**
 * The page and its worker import the probe which the browsers are probed
 * with.
 */
const sharedProbe: esbuild.Plugin = {
  name: "shared-probe",
  setup(build) {
    build.onResolve({ filter: /^\.\/runner\.ts$/ }, () => ({
      path: "./probe.js",
      external: true,
    }));
  },
};

async function bundle(
  entry: string,
  outfile: string,
  plugins: esbuild.Plugin[] = [],
): Promise<void> {
  await esbuild.build({
    entryPoints: [join(SRC, entry)],
    outfile,
    bundle: true,
    format: "esm",
    platform: "neutral",
    target: "es2022",
    minify: true,
    legalComments: "none",
    logLevel: "silent",
    plugins: [...plugins, webpqcSources],
  });
}

/** The bundles which the command-line runtimes and workerd run. */
export const CLI: string = join(DIST, "cli.js");
export const WORKER = "worker.js";

/**
 * Builds the bundles in {@link DIST}, and the page in {@link SITE}. If it
 * fails, what it has built is left in {@link DIST}, for the caller to remove.
 */
export async function build(): Promise<void> {
  await rm(DIST, { recursive: true, force: true });
  await mkdir(SITE, { recursive: true });
  // All of them are waited for, also after one of them fails, so that none
  // of them writes to DIST after the caller has removed it.
  const outcomes = await Promise.allSettled([
    bundle("cli.ts", CLI),
    bundle("worker.ts", join(DIST, WORKER)),
    // What the browsers run: the probe, and the page which imports it.
    bundle("runner.ts", join(SITE, "probe.js")),
    bundle("page.ts", join(SITE, "page.js"), [sharedProbe]),
    bundle("probe-worker.ts", join(SITE, "probe-worker.js"), [sharedProbe]),
    cp(PUBLIC, SITE, { recursive: true }),
  ]);
  for (const outcome of outcomes) {
    if (outcome.status === "rejected") throw outcome.reason;
  }
}
