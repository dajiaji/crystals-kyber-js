/**
 * The performance which the page shows, taken from the results of the
 * performance benchmark (bench/perf) on Node.js: that of `@webpqc/*` in
 * TypeScript, of `@webpqc/*` delegating to the Web Cryptography API of
 * Node.js, and of `@oqs/liboqs-js` (liboqs compiled to WebAssembly).
 */

import { readFile, writeFile } from "node:fs/promises";

/** The speed of an operation. */
export interface Speed {
  /** Operations per second. */
  hz: number;
  /** Mean time per operation, in milliseconds. */
  mean: number;
  /** Relative margin of error of the mean (95%), in percent, if known. */
  rme: number | null;
}

/** An operation with one parameter set. */
export interface PerfRow {
  /** The suite of the benchmark, e.g. `mlkem768`. */
  id: string;
  /** The parameter set, e.g. `ML-KEM-768`. */
  label: string;
  /** keygen, encap, decap, import+encap, sign, verify, import+sign, ... */
  op: string;
  /** `@webpqc/*` in TypeScript (`useWebCrypto: false`). */
  ts: Speed;
  /**
   * `@webpqc/*` delegating to the Web Cryptography API. Absent where it does
   * not delegate the operation.
   */
  native?: Speed;
  /** Absent for an algorithm which liboqs does not implement as webpqc does. */
  wasm?: Speed;
}

/** The runner of GitHub Actions which ran the benchmark. */
export interface Runner {
  /** `github-hosted` or `self-hosted`. */
  environment: string;
  /** The image of a hosted runner, e.g. `ubuntu24 20261130.1`. */
  image?: string;
  /** The page of the workflow run. */
  url: string;
}

/** perf.json of the page. */
export interface PerfData {
  /**
   * The date of the results, YYYY-MM-DD (UTC), which the benchmark recorded.
   * Absent for the results of an earlier benchmark, which did not.
   */
  measuredAt?: string;
  /** The revision of the repository which was measured. */
  revision: string;
  node: string;
  platform: string;
  cpu: string;
  /** Logical cores, if the benchmark recorded them. */
  cores?: number;
  /** Total memory in bytes, if the benchmark recorded it. */
  memory?: number;
  /** Absent if the benchmark did not run on GitHub Actions. */
  runner?: Runner;
  liboqsVersion: string;
  rows: PerfRow[];
}

const TS = "@webpqc";
const NATIVE = "@webpqc/webcrypto";
const WASM = "@oqs/liboqs-js";

/** The part of results.json of the benchmark which is read. */
interface BenchResults {
  meta: {
    measuredAt?: string;
    revision: string;
    node: string;
    platform: string;
    cpu: string;
    cores?: number;
    memory?: number;
    runner?: Runner;
    liboqsVersion: string;
  };
  results: {
    id: string;
    label: string;
    op: string;
    stats: Record<string, Speed | undefined>;
  }[];
}

function speed(s: Speed): Speed {
  return { hz: s.hz, mean: s.mean, rme: s.rme ?? null };
}

/**
 * Writes the performance of the benchmark to `out`. Returns false, without
 * writing, if `path` does not exist: the page then shows no performance.
 * Results which cannot be read are an error.
 */
export async function writePerfData(
  path: string,
  out: string,
): Promise<boolean> {
  let text: string;
  try {
    text = await readFile(path, "utf8");
  } catch (e: unknown) {
    if ((e as NodeJS.ErrnoException).code === "ENOENT") return false;
    throw e;
  }
  const bench = JSON.parse(text) as BenchResults;
  if (bench.meta === undefined || !Array.isArray(bench.results)) {
    throw new Error(`${path} has no results.`);
  }
  const rows: PerfRow[] = [];
  for (const result of bench.results) {
    const ts = result.stats[TS];
    if (ts === undefined) continue;
    const native = result.stats[NATIVE];
    const wasm = result.stats[WASM];
    rows.push({
      id: result.id,
      label: result.label,
      op: result.op,
      ts: speed(ts),
      ...(native ? { native: speed(native) } : {}),
      ...(wasm ? { wasm: speed(wasm) } : {}),
    });
  }
  const { meta } = bench;
  const data: PerfData = {
    // Not the time of the file, which a copy changes.
    ...(meta.measuredAt === undefined
      ? {}
      : { measuredAt: meta.measuredAt.slice(0, 10) }),
    revision: meta.revision,
    node: meta.node,
    platform: meta.platform,
    cpu: meta.cpu,
    ...(meta.cores === undefined ? {} : { cores: meta.cores }),
    ...(meta.memory === undefined ? {} : { memory: meta.memory }),
    ...(meta.runner === undefined ? {} : { runner: meta.runner }),
    liboqsVersion: meta.liboqsVersion,
    rows,
  };
  await writeFile(out, JSON.stringify(data) + "\n");
  return true;
}
