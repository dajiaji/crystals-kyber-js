/**
 * Builds the status page of the post-quantum algorithms in the Web
 * Cryptography API, and probes the runtimes which are installed for it.
 *
 * The probe (probe.ts) is bundled with `@webpqc/*` (repository sources), and
 * run on Node.js, Electron, Deno, Bun, LLRT, Cloudflare Workers (workerd), the
 * browsers of Playwright, Chrome, Edge, Safari, Servo and Ladybird. The
 * results are written to results.json, and the page which shows them to
 * dist/site. The page also shows the sizes of the bundles which the bundle
 * size benchmark (bench/bundle) measured, and the performance which the
 * performance benchmark (bench/perf) measured, if they have been run.
 */

import { execFileSync } from "node:child_process";
import { copyFile, readFile, rename, rm, writeFile } from "node:fs/promises";
import { join, relative, resolve } from "node:path";
import { parseArgs } from "node:util";

import { build } from "./build.ts";
import { writeBundleData } from "./bundle.ts";
import {
  BUNDLE_RESULTS,
  DIST,
  PERF_RESULTS,
  REPO_ROOT,
  RESULTS,
  SITE,
} from "./paths.ts";
import { writePerfData } from "./perf.ts";
import type { ProbeResult } from "./probe.ts";
import { targets } from "./runtimes.ts";
import type { Target } from "./runtimes.ts";

const USAGE = `Usage: node src/main.ts [options]

Options:
  --only <id>     Only probe the given runtime; repeatable
                  (node | electron | deno | bun | llrt | workerd | chrome |
                  edge | chromium | firefox | webkit | safari | servo |
                  ladybird). The results of the others are kept.
  --node <path>   Also probe the Node.js at <path>, of another major version
                  than the one which runs this tool; repeatable
  --build-only    Build the page with the results which exist, without probing
  --bundle <path> The results of the bundle size benchmark, which the page
                  shows (default: bench/bundle/results.json); the page shows
                  no sizes if there are none
  --perf <path>   The results of the performance benchmark, which the page
                  shows (default: bench/perf/results.json); the page shows
                  no performance if there are none
  -h, --help      Show this help

Exit status: 0 on success, 2 if the page was built but a runtime could not be
probed, and 1 on any other failure, after which there is no page.
`;

/**
 * The exit status if the page was built, but a runtime could not be probed:
 * the page then has the last result of the runtime, or leaves it out. A
 * caller can tell it from the other failures, after which there is no page.
 */
const EXIT_NOT_PROBED = 2;

/** results.json. Each result has the time at which it was probed. */
interface Results {
  runtimes: Record<string, ProbeResult>;
}

/**
 * Updates the copies of packages/sha3 in the packages, which Git does not
 * track, so that the bundles are built from the current working tree.
 */
function syncSha3(): void {
  try {
    execFileSync(
      "deno",
      [
        "run",
        "--allow-read",
        "--allow-write",
        join(REPO_ROOT, "scripts", "sync_sha3.ts"),
      ],
      { stdio: ["ignore", "inherit", "inherit"] },
    );
  } catch (e: unknown) {
    throw new Error(
      "Failed to update the copies of packages/sha3 with Deno, which this " +
        "repository requires (scripts/sync_sha3.ts)",
      { cause: e },
    );
  }
}

function isNotFound(e: unknown): boolean {
  return (e as NodeJS.ErrnoException).code === "ENOENT";
}

/**
 * Reads the results of the earlier runs. Only a file which does not exist is
 * taken for no results: a file which cannot be read or parsed is an error,
 * so that it is not overwritten with the results of this run alone.
 */
async function readResults(): Promise<Results> {
  let text: string;
  try {
    text = await readFile(RESULTS, "utf8");
  } catch (e: unknown) {
    if (isNotFound(e)) return { runtimes: {} };
    throw e;
  }
  let results: unknown;
  try {
    results = JSON.parse(text);
  } catch (e: unknown) {
    throw new Error(`${RESULTS} is not JSON. Fix or remove it.`, { cause: e });
  }
  const runtimes = (results as Partial<Results> | null)?.runtimes;
  if (
    typeof runtimes !== "object" || runtimes === null || Array.isArray(runtimes)
  ) {
    throw new Error(`${RESULTS} has no results. Fix or remove it.`);
  }
  return { runtimes };
}

/** Writes the results, replacing the file only once they are all written. */
async function writeResults(results: Results): Promise<void> {
  const tmp = `${RESULTS}.tmp`;
  try {
    await writeFile(tmp, JSON.stringify(results, null, 2) + "\n");
    await rename(tmp, RESULTS);
  } catch (e: unknown) {
    // The error of the write is the one to report.
    await rm(tmp, { force: true }).catch(() => {});
    throw e;
  }
}

async function main(): Promise<number> {
  const { values } = parseArgs({
    options: {
      only: { type: "string", multiple: true },
      node: { type: "string", multiple: true },
      "build-only": { type: "boolean", default: false },
      bundle: { type: "string", default: BUNDLE_RESULTS },
      perf: { type: "string", default: PERF_RESULTS },
      help: { type: "boolean", short: "h", default: false },
    },
  });
  if (values.help) {
    console.log(USAGE);
    return 0;
  }
  const only = values.only?.flatMap((v) => v.split(","));
  try {
    return await collect(
      only,
      values.node ?? [],
      values["build-only"],
      resolve(values.bundle),
      resolve(values.perf),
    );
  } catch (e: unknown) {
    // No page is left which lacks a part, and could be published.
    await rm(DIST, { recursive: true, force: true });
    throw e;
  }
}

/**
 * Builds the page, after probing the runtimes unless `buildOnly`. `nodes` are
 * the paths of the Node.js to probe besides the one which runs this tool,
 * `bundle` the results of the bundle size benchmark, and `perf` those of the
 * performance benchmark.
 */
async function collect(
  only: string[] | undefined,
  nodes: string[],
  buildOnly: boolean,
  bundle: string,
  perf: string,
): Promise<number> {
  // Before the build, which takes longer.
  const results = await readResults();
  // The paths are looked at only if Node.js is to be probed.
  const node = only === undefined ||
    only.some((id) => id.split("-")[0] === "node");
  const probed = buildOnly ? undefined : targets(node ? nodes : []);

  syncSha3();
  await build();

  let failed = false;
  if (probed) {
    try {
      failed = await probeAll(probed.targets, only, results);
    } finally {
      probed.close();
    }
    await writeResults({ runtimes: results.runtimes });
  }

  try {
    await copyFile(RESULTS, join(SITE, "results.json"));
  } catch (e: unknown) {
    // No runtime has been probed yet: the page shows only the browser which
    // opens it.
    if (!isNotFound(e)) throw e;
  }
  if (!await writePerfData(perf, join(SITE, "perf.json"))) {
    console.log(
      `No performance: ${relative(process.cwd(), perf)} does not exist`,
    );
  }
  if (!await writeBundleData(bundle, join(SITE, "bundle.json"))) {
    console.log(
      `No sizes of bundles: ${relative(process.cwd(), bundle)} does not exist`,
    );
  }
  console.log(`\nThe page is in ${relative(process.cwd(), SITE) || "."}`);
  return failed ? EXIT_NOT_PROBED : 0;
}

/**
 * Probes the runtimes, and puts the results into `results`. Returns whether
 * a runtime could not be probed.
 */
async function probeAll(
  all: Target[],
  only: string[] | undefined,
  results: Results,
): Promise<boolean> {
  let failed = false;
  for (const { id, run } of all) {
    // `node` selects every Node.js, and `workerd` both of its
    // configurations.
    if (
      only !== undefined && !only.includes(id) &&
      !only.includes(id.split("-")[0])
    ) {
      continue;
    }
    try {
      const result = await run();
      results.runtimes[id] = result;
      const { name, version } = result.runtime;
      console.log(`${id}: probed ${name} ${version}`);
    } catch (e: unknown) {
      // A runtime which is not installed is skipped; its last result is
      // kept.
      if (isNotFound(e)) {
        console.log(`${id}: skipped (not installed)`);
      } else {
        failed = true;
        const message = e instanceof Error ? e.message : String(e);
        console.error(`${id}: failed: ${message.split("\n")[0]}`);
      }
    }
  }
  return failed;
}

// Any other failure, such as one of the build, throws: the exit status is 1.
process.exitCode = await main();
