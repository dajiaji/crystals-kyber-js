/**
 * The sizes of the bundles which the page shows, taken from the results of
 * the bundle size benchmark (bench/bundle): those of `@webpqc/*`, of an
 * application which only calls the Web Cryptography API, and of
 * `@oqs/liboqs-js` (liboqs compiled to WebAssembly), bundled with esbuild.
 */

import { readFile, writeFile } from "node:fs/promises";

/** The sizes of a bundle, in bytes. */
export interface Sizes {
  min: number;
  gzip: number;
  brotli: number;
}

/** A minimal application which does one operation with one parameter set. */
export interface BundleRow {
  /** The suite of the benchmark, e.g. `mlkem768`. */
  id: string;
  /** The parameter set, e.g. `ML-KEM-768`. */
  label: string;
  /** keygen, encap, decap, sign or verify. */
  role: string;
  webpqc: Sizes;
  /**
   * The application with the Web Cryptography API alone, which needs no
   * fallback. Absent for an algorithm which the benchmark does not measure
   * with it.
   */
  native?: Sizes;
  /** Absent for an algorithm which liboqs does not implement as webpqc does. */
  wasm?: Sizes;
}

/** bundle.json of the page. */
export interface BundleData {
  /**
   * The date of the results, YYYY-MM-DD (UTC), which the benchmark recorded.
   * Absent for the results of an earlier benchmark, which did not.
   */
  measuredAt?: string;
  /** The revision of the repository which was measured. */
  revision: string;
  /** esbuild and its options. */
  bundler: string;
  liboqsVersion: string;
  /** Whether the bundles were checked by running them against each other. */
  verified: boolean;
  rows: BundleRow[];
}

/** The bundler whose results the page shows. */
const BUNDLER = "esbuild";
const WASM = "@oqs/liboqs-js";
const NATIVE = "webcrypto";

/** The part of results.json of the benchmark which is read. */
interface BenchResults {
  meta: {
    measuredAt?: string;
    revision: string;
    verified: boolean;
    bundlers: Record<string, string | undefined>;
    liboqsVersion: string;
  };
  results: {
    id: string;
    label: string;
    role: string;
    sizes: Record<string, Record<string, Sizes | undefined> | undefined>;
  }[];
}

function sizes(s: Sizes): Sizes {
  return { min: s.min, gzip: s.gzip, brotli: s.brotli };
}

/**
 * Writes the sizes of the bundles of the benchmark to `out`. Returns false,
 * without writing, if `path` does not exist: the page then shows no sizes.
 * Results which cannot be read, or which have no results of esbuild, are an
 * error.
 */
export async function writeBundleData(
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
  const bundler = bench.meta?.bundlers?.[BUNDLER];
  if (bundler === undefined || !Array.isArray(bench.results)) {
    throw new Error(`${path} has no results of ${BUNDLER}.`);
  }
  const rows: BundleRow[] = [];
  for (const result of bench.results) {
    const bySize = result.sizes[BUNDLER];
    const webpqc = bySize?.["@webpqc"];
    if (webpqc === undefined) continue;
    const wasm = bySize?.[WASM];
    const native = bySize?.[NATIVE];
    rows.push({
      id: result.id,
      label: result.label,
      role: result.role,
      webpqc: sizes(webpqc),
      ...(native ? { native: sizes(native) } : {}),
      ...(wasm ? { wasm: sizes(wasm) } : {}),
    });
  }
  const data: BundleData = {
    // Not the time of the file, which a copy changes.
    ...(bench.meta.measuredAt === undefined
      ? {}
      : { measuredAt: bench.meta.measuredAt.slice(0, 10) }),
    revision: bench.meta.revision,
    bundler,
    liboqsVersion: bench.meta.liboqsVersion,
    verified: bench.meta.verified,
    rows,
  };
  await writeFile(out, JSON.stringify(data) + "\n");
  return true;
}
