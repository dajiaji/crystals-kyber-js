/**
 * Performance benchmark for `@webpqc/mlkem`, `@webpqc/mldsa`, `@webpqc/hqc`,
 * `@webpqc/slhdsa` and `@webpqc/fndsa`.
 *
 * For each parameter set (the same set as bench/bundle), an adapter for
 * `@webpqc/*` (repository sources), for `@noble/post-quantum` and for
 * `@oqs/liboqs-js` (liboqs compiled to WebAssembly) is bundled with esbuild
 * and loaded into Node.js, for the algorithms which the library implements.
 * The adapters are checked for interoperability, then key generation,
 * encap / decap and sign / verify are timed.
 */

import { execFileSync } from "node:child_process";
import { randomFillSync } from "node:crypto";
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { availableParallelism, cpus, totalmem } from "node:os";
import { join, relative, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { parseArgs } from "node:util";

import { prepare, sample, stats, warmup } from "./bench.ts";
import type { Fixture } from "./bench.ts";
import { BUILD_DESCRIPTION, bundle } from "./build.ts";
import { libsOf } from "./libs.ts";
import type { Adapter, DsaAdapter, KemAdapter, Lib } from "./libs.ts";
import { DIST, REPO_ROOT, TOOL_ROOT } from "./paths.ts";
import { printTable, ratio, toMarkdown } from "./report.ts";
import type { ByLib, Meta, Result, Runner } from "./report.ts";
import { OPS, SUITES } from "./suites.ts";
import type { Op, Suite } from "./suites.ts";

const USAGE = `Usage: node src/main.ts [options]

Options:
  --filter <substr>   Only run suites whose id contains <substr>
  --op <op>           Only run the given operation; repeatable
                      (${OPS.join(" | ")})
  --time <ms>         Measurement time per library and operation (default: 1000)
  --warmup <ms>       Warm-up time per library and operation (default: 300)
  --rounds <n>        Split the measurement into <n> rounds, alternating the
                      library order between rounds (default: 4)
  --message <bytes>   Length of the message which is signed (default: 64)
  --json <path>       Write the results as JSON
  --md <path>         Write the results as Markdown tables
  --keep              Keep the generated bundles under ./dist/run-*
  --no-verify         Skip the interoperability check of the libraries
  -h, --help          Show this help
`;

/**
 * The runner of GitHub Actions which runs the benchmark, from the variables
 * which it sets: undefined elsewhere. The numbers depend on it.
 */
function githubRunner(): Runner | undefined {
  const env = process.env;
  if (env.GITHUB_ACTIONS !== "true") return undefined;
  const image = [env.ImageOS, env.ImageVersion].filter(Boolean).join(" ");
  return {
    environment: env.RUNNER_ENVIRONMENT ?? "unknown",
    ...(image === "" ? {} : { image }),
    url:
      `${env.GITHUB_SERVER_URL}/${env.GITHUB_REPOSITORY}/actions/runs/${env.GITHUB_RUN_ID}`,
  };
}

function gitRevision(): string {
  try {
    const git = (...args: string[]) =>
      execFileSync("git", args, { cwd: REPO_ROOT }).toString().trim();
    const rev = git("rev-parse", "--short", "HEAD");
    // Both the measured sources and this tool (incl. its lockfile) affect
    // the results.
    const dirty = git(
      "status",
      "--porcelain",
      "--",
      "packages",
      relative(REPO_ROOT, TOOL_ROOT),
    ).length > 0;
    return dirty ? `${rev}-dirty` : rev;
  } catch {
    return "unknown";
  }
}

/**
 * Updates the copies of packages/sha3 in the packages, which are not tracked
 * by Git, so that the bundles are built from the current working tree.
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

async function packageVersion(name: string): Promise<string> {
  const path = join(TOOL_ROOT, "node_modules", name, "package.json");
  const pkg = JSON.parse(await readFile(path, "utf8")) as { version: string };
  return pkg.version;
}

function integer(name: string, value: string, min: number): number {
  const n = Number(value);
  if (!Number.isInteger(n) || n < min) {
    throw new Error(`--${name} must be an integer >= ${min}: ${value}`);
  }
  return n;
}

/**
 * Bundles and loads the adapters, except the ones whose operations the
 * runtime cannot do, any of them.
 */
async function loadAdapters(
  suite: Suite,
  libs: readonly Lib[],
  outDir: string,
): Promise<{ libs: Lib[]; adapters: Adapter[] }> {
  const loaded: { libs: Lib[]; adapters: Adapter[] } = {
    libs: [],
    adapters: [],
  };
  for (const lib of libs) {
    const file = join(
      outDir,
      `${suite.id}.${lib.id.replace(/[@/]/g, "")}.mjs`,
    );
    await writeFile(file, await bundle(lib.entry(suite)));
    const adapter = (await import(pathToFileURL(file).href)) as Adapter;
    const reasons = suite.ops.filter((op) => lib.measures?.(op) ?? true)
      .map((op) => adapter.unavailable?.(op));
    if (
      reasons.length > 0 && reasons.every((reason) => reason !== undefined)
    ) {
      process.stderr.write(
        `  - ${suite.id}: ${lib.name} skipped: ${
          [...new Set(reasons)].join("; ")
        }\n`,
      );
      adapter.dispose?.();
      continue;
    }
    loaded.libs.push(lib);
    loaded.adapters.push(adapter);
  }
  return loaded;
}

const equal = (a: Uint8Array, b: Uint8Array): boolean =>
  Buffer.compare(a, b) === 0;

/**
 * Checks that the libraries interoperate, with a key pair generated by each
 * of them in turn.
 *
 * KEM: every library decapsulates what every library encapsulated.
 * DSA: every library verifies a signature of the next library, so that each
 * of them signs once with a key pair of another one; signing with an SLH-DSA
 * parameter set for small signatures takes seconds.
 *
 * An operation which the runtime cannot do for a library is left out, as it
 * is from the measurement.
 */
async function verify(
  suite: Suite,
  libs: readonly Lib[],
  adapters: readonly Adapter[],
  msg: Uint8Array,
): Promise<void> {
  const can = (i: number, op: Op): boolean =>
    adapters[i].unavailable?.(op) === undefined;
  // one octet longer; not by spreading, which fails for a long message
  const other = new Uint8Array(msg.length + 1);
  other.set(msg);
  for (let k = 0; k < libs.length; k++) {
    const keys = await adapters[k].generateKeyPair();
    const origin = `${suite.id}: keys by ${libs[k].id}`;
    if (suite.kind === "kem") {
      const kems = adapters as readonly KemAdapter[];
      for (let s = 0; s < libs.length; s++) {
        if (!can(s, "encap")) continue;
        const { ct, ss } = await (await kems[s].importPublicKey(keys.pk))
          .encap();
        for (let r = 0; r < libs.length; r++) {
          if (!can(r, "decap")) continue;
          const decapsulator = await kems[r].importPrivateKey(keys);
          if (!equal(await decapsulator.decap(ct), ss)) {
            throw new Error(
              `${origin}, ${libs[s].id} -> ${
                libs[r].id
              }: shared secret mismatch`,
            );
          }
        }
      }
      continue;
    }
    const dsas = adapters as readonly DsaAdapter[];
    const s = (k + 1) % libs.length;
    if (!can(s, "sign")) continue;
    const sig = await (await dsas[s].importPrivateKey(keys)).sign(msg);
    for (let v = 0; v < libs.length; v++) {
      if (!can(v, "verify")) continue;
      const label = `${origin}, ${libs[s].id} -> ${libs[v].id}`;
      const verifier = await dsas[v].importPublicKey(keys.pk);
      if (await verifier.verify(sig, msg) !== true) {
        throw new Error(`${label}: signature rejected`);
      }
      if (await verifier.verify(sig, other) !== false) {
        throw new Error(`${label}: signature accepted for another message`);
      }
    }
  }
}

async function main(): Promise<void> {
  const { values: opts } = parseArgs({
    options: {
      filter: { type: "string", default: "" },
      op: { type: "string", multiple: true },
      time: { type: "string", default: "1000" },
      warmup: { type: "string", default: "300" },
      rounds: { type: "string", default: "4" },
      message: { type: "string", default: "64" },
      json: { type: "string" },
      md: { type: "string" },
      keep: { type: "boolean", default: false },
      verify: { type: "boolean", default: true },
      help: { type: "boolean", short: "h", default: false },
    },
    allowNegative: true,
    strict: true,
  });
  if (opts.help) {
    process.stdout.write(USAGE);
    return;
  }

  const suites = SUITES.filter((s) => s.id.includes(opts.filter));
  if (suites.length === 0) {
    throw new Error(`No suite matches --filter ${opts.filter}`);
  }
  const opList: readonly Op[] = opts.op === undefined
    ? OPS
    : opts.op.map((op) => {
      if (!(OPS as readonly string[]).includes(op)) {
        throw new Error(`Unknown operation: ${op}`);
      }
      return op as Op;
    });
  const time = integer("time", opts.time, 1);
  const warmupMs = integer("warmup", opts.warmup, 0);
  const rounds = integer("rounds", opts.rounds, 1);
  const message = integer("message", opts.message, 0);
  syncSha3();

  // The bundles are written to a directory of this run only: another run
  // may be using ./dist at the same time. It is removed afterwards unless
  // --keep is given.
  await mkdir(DIST, { recursive: true });
  const outDir = await mkdtemp(join(DIST, "run-"));

  const results: Result[] = [];
  try {
    for (const suite of suites) {
      const suiteOps = opList.filter((op) => suite.ops.includes(op));
      if (suiteOps.length === 0) continue;
      const { libs: suiteLibs, adapters: suiteAdapters } = await loadAdapters(
        suite,
        libsOf(suite),
        outDir,
      );
      try {
        // not crypto.getRandomValues(), which takes 65536 octets at most
        const msg = randomFillSync(new Uint8Array(message));
        if (opts.verify) {
          await verify(suite, suiteLibs, suiteAdapters, msg);
        }
        process.stderr.write(
          `  ✔ ${suite.id}${opts.verify ? " (verified)" : ""}\n`,
        );
        // The key pair of the library of this repository, which also has the
        // seed of an ML-KEM or ML-DSA private key, and a ciphertext which
        // it encapsulated to it: every library decapsulates the same one.
        const base = suiteAdapters[0];
        const fixture: Fixture = { keys: await base.generateKeyPair(), msg };
        if (suite.kind === "kem") {
          const encapsulator = await (base as KemAdapter).importPublicKey(
            fixture.keys.pk,
          );
          fixture.ct = (await encapsulator.encap()).ct;
        }
        const packages: ByLib<string[]> = Object.fromEntries(
          suiteLibs.map((lib) => [lib.id, lib.packages(suite)]),
        );

        for (const op of suiteOps) {
          const measured = suiteLibs.flatMap((lib, i) => {
            if (!(lib.measures?.(op) ?? true)) return [];
            const reason = suiteAdapters[i].unavailable?.(op);
            if (reason === undefined) return [i];
            process.stderr.write(
              `    ${op}: ${lib.name} skipped: ${reason}\n`,
            );
            return [];
          });
          const libs = measured.map((i) => suiteLibs[i]);
          const adapters = measured.map((i) => suiteAdapters[i]);
          const tasks = await Promise.all(
            adapters.map((adapter) => prepare(adapter, op, fixture)),
          );
          for (const task of tasks) await warmup(task, warmupMs);
          const samples: number[][] = libs.map(() => []);
          // Whether each iteration was delegated, where expected.
          const delegated = libs.map(() => true);
          for (let round = 0; round < rounds; round++) {
            const order = libs.map((_, i) => i);
            if (round % 2 === 1) order.reverse();
            for (const i of order) {
              const before = adapters[i].nativeCalls?.();
              const got = await sample(tasks[i], time / rounds);
              if (
                before !== undefined &&
                adapters[i].nativeCalls!() - before < got.length
              ) {
                delegated[i] = false;
              }
              // Append one by one: spreading a round's samples into push()
              // overflows the call stack for fast operations and long rounds.
              for (const ms of got) samples[i].push(ms);
            }
          }
          const reported = libs.flatMap((lib, i) => {
            if (delegated[i]) return [i];
            process.stderr.write(
              `    ${op}: ${lib.name} left out: it did not delegate every iteration\n`,
            );
            return [];
          });
          const result: Result = {
            id: suite.id,
            label: suite.label,
            op,
            packages,
            stats: Object.fromEntries(
              reported.map((i) => [libs[i].id, stats(samples[i])]),
            ),
          };
          results.push(result);
          const cells = reported.map((i) => {
            const lib = libs[i];
            const hz = result.stats[lib.id]!.hz;
            const vs = i === 0 ? "" : ` (${ratio(result, lib.id)}x)`;
            return `${lib.name} ${hz.toFixed(hz >= 100 ? 0 : 2)} ops/s${vs}`;
          });
          process.stderr.write(`    ${op.padEnd(13)} ${cells.join("  ")}\n`);
        }
      } finally {
        for (const adapter of suiteAdapters) adapter.dispose?.();
      }
    }
  } finally {
    if (!opts.keep) {
      await rm(outDir, { recursive: true, force: true });
    } else {
      process.stderr.write(`Bundles are kept in ${outDir}\n`);
    }
  }
  if (results.length === 0) {
    throw new Error("No operation to run for the selected suites");
  }

  const meta: Meta = {
    measuredAt: new Date().toISOString(),
    revision: gitRevision(),
    build: BUILD_DESCRIPTION,
    nobleVersion: await packageVersion("@noble/post-quantum"),
    liboqsVersion: await packageVersion("@oqs/liboqs-js"),
    node: process.version,
    platform: `${process.platform}-${process.arch}`,
    cpu: cpus()[0]?.model.trim() ?? "unknown",
    cores: availableParallelism(),
    memory: totalmem(),
    runner: githubRunner(),
    time,
    warmup: warmupMs,
    rounds,
    message,
  };

  const ranOps = opList.filter((op) => results.some((r) => r.op === op));
  printTable(results, ranOps);

  if (opts.json !== undefined) {
    await writeFile(
      resolve(opts.json),
      JSON.stringify({ meta, results }, null, 2) + "\n",
    );
  }
  if (opts.md !== undefined) {
    await writeFile(resolve(opts.md), toMarkdown(results, meta, ranOps));
  }
}

await main();
