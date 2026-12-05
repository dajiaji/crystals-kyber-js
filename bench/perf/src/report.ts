/**
 * Result types and output formatting (console table / Markdown).
 */

import { OP_DESCRIPTIONS } from "./bench.ts";
import type { Stats } from "./bench.ts";
import { LIBS } from "./libs.ts";
import type { Lib, LibId } from "./libs.ts";
import type { Op } from "./suites.ts";

/** A value for each library which implements the algorithm of a suite. */
export type ByLib<T> = Partial<Record<LibId, T>>;

export interface Result {
  id: string;
  label: string;
  op: Op;
  packages: ByLib<string[]>;
  stats: ByLib<Stats>;
}

/** A runner of GitHub Actions, from the variables which it sets. */
export interface Runner {
  /** `github-hosted` or `self-hosted` (`RUNNER_ENVIRONMENT`). */
  environment: string;
  /** The image of a hosted runner, e.g. `ubuntu24 20261130.1`. */
  image?: string;
  /** The page of the workflow run. */
  url: string;
}

export interface Meta {
  /** When the benchmark finished, as an ISO 8601 time (UTC). */
  measuredAt: string;
  revision: string;
  build: string;
  nobleVersion: string;
  liboqsVersion: string;
  node: string;
  platform: string;
  cpu: string;
  /** The number of logical cores which Node.js can use. */
  cores: number;
  /** Total memory of the machine, in bytes. */
  memory: number;
  /** The CI runner which ran the benchmark, if it ran on GitHub Actions. */
  runner?: Runner;
  /** Measurement time per library, suite and operation (ms). */
  time: number;
  /** Warm-up time per library, suite and operation (ms). */
  warmup: number;
  /** Number of alternating measurement rounds. */
  rounds: number;
  /** Length in bytes of the message which is signed. */
  message: number;
}

/** The library which the others are compared with. */
const [BASE, ...OTHERS]: readonly Lib[] = LIBS;

/** For a library which does not implement the algorithm. */
const NONE = "-";

const ops = (hz: number): string =>
  hz >= 100
    ? Math.round(hz).toLocaleString("en-US")
    : hz.toLocaleString("en-US", { maximumFractionDigits: 2 });
const time = (ms: number): string =>
  ms >= 1000
    ? `${(ms / 1000).toFixed(2)} s`
    : ms >= 1
    ? `${ms.toFixed(2)} ms`
    : `${(ms * 1000).toFixed(1)} µs`;
const pct = (v: number | null): string =>
  v === null ? "±n/a" : `±${v.toFixed(1)}%`;
const pkgs = (list: string[] | undefined): string =>
  list === undefined ? NONE : list.map((p) => `\`${p}\``).join(" + ");

/** `webpqc (JS) ops/s / <lib> ops/s`. */
export function ratio(r: Result, lib: LibId): string {
  const base = r.stats[BASE.id];
  const other = r.stats[lib];
  if (base === undefined || other === undefined) return NONE;
  return (base.hz / other.hz).toFixed(2);
}

export function printTable(results: Result[], opList: readonly Op[]): void {
  for (const op of opList) {
    const rows = results.filter((r) => r.op === op);
    if (rows.length === 0) continue;
    console.log(`\n${op}: ${OP_DESCRIPTIONS[op]} (ops/s)`);
    console.table(rows.map((r) => {
      const row: Record<string, string> = { suite: r.id };
      for (const lib of LIBS) {
        const s = r.stats[lib.id];
        row[lib.name] = s === undefined ? NONE : `${ops(s.hz)} ${pct(s.rme)}`;
      }
      for (const lib of OTHERS) {
        row[`vs ${lib.name}`] = ratio(r, lib.id);
      }
      return row;
    }));
  }
}

export function toMarkdown(
  results: Result[],
  meta: Meta,
  opList: readonly Op[],
): string {
  const lines = [
    "# Performance benchmark",
    "",
    `- webpqc (JS): \`@webpqc/mlkem\`, \`@webpqc/mldsa\`, \`@webpqc/hqc\`, \`@webpqc/slhdsa\` and \`@webpqc/fndsa\`, repository sources @ \`${meta.revision}\`; ML-KEM and ML-DSA with \`useWebCrypto: false\``,
    "- webpqc (WebCrypto): `@webpqc/mlkem` and `@webpqc/mldsa` with `useWebCrypto: true`, which delegate encapsulation and decapsulation, and signing and verification, to the Web Cryptography API of Node.js; ML-KEM and ML-DSA only, and not `keygen`",
    `- noble: \`@noble/post-quantum@${meta.nobleVersion}\``,
    `- liboqs (wasm): \`@oqs/liboqs-js@${meta.liboqsVersion}\`, liboqs compiled to WebAssembly`,
    `- Runtime: Node.js ${meta.node} (${meta.platform}), ${meta.cpu}, ${meta.cores} logical cores, ${
      (meta.memory / 2 ** 30).toFixed(1)
    } GiB memory`,
    ...(meta.runner === undefined ? [] : [
      `- Runner: GitHub Actions (${meta.runner.environment}${
        meta.runner.image === undefined ? "" : `, image ${meta.runner.image}`
      }), ${meta.runner.url}`,
    ]),
    `- Build: ${meta.build}; \`@oqs/liboqs-js\` is loaded from \`node_modules\``,
    `- ${meta.time} ms per library, in ${meta.rounds} alternating round(s) of ${
      +(meta.time / meta.rounds).toFixed(1)
    } ms, after ${meta.warmup} ms warm-up; a warm-up and a round have at least one iteration each; message ${meta.message} bytes`,
    "- ops/s = 1000 / mean, with the relative margin of error of the mean (95% confidence, Student's t); `±n/a` for a single sample",
    "- vs = webpqc (JS) ops/s / the ops/s of the library (> 1: webpqc (JS) is faster)",
    `- \`${NONE}\`: the library does not implement the algorithm or the operation, or the runtime does not implement what it delegates to`,
    "",
    "## Suites",
    "",
    `| Suite | ${LIBS.map((lib) => `${lib.name} package`).join(" | ")} |`,
    `| --- | ${LIBS.map(() => "---").join(" | ")} |`,
  ];
  const seen = new Set<string>();
  for (const r of results) {
    if (seen.has(r.id)) continue;
    seen.add(r.id);
    lines.push(
      `| ${r.label} | ${
        LIBS.map((lib) => pkgs(r.packages[lib.id])).join(" | ")
      } |`,
    );
  }
  for (const op of opList) {
    const rows = results.filter((r) => r.op === op);
    if (rows.length === 0) continue;
    lines.push(
      "",
      `## ${op}`,
      "",
      `${OP_DESCRIPTIONS[op]}.`,
      "",
      `| Suite | ${
        LIBS.map((lib) => `${lib.name} ops/s | ${lib.name} mean`).join(" | ")
      } | ${OTHERS.map((lib) => `vs ${lib.name}`).join(" | ")} |`,
      `| --- | ${LIBS.map(() => "---: | ---:").join(" | ")} | ${
        OTHERS.map(() => "---:").join(" | ")
      } |`,
    );
    for (const r of rows) {
      const cells = LIBS.map((lib) => {
        const s = r.stats[lib.id];
        return s === undefined
          ? `${NONE} | ${NONE}`
          : `${ops(s.hz)} ${pct(s.rme)} | ${time(s.mean)}`;
      });
      lines.push(
        `| ${r.label} | ${cells.join(" | ")} | ${
          OTHERS.map((lib) => ratio(r, lib.id)).join(" | ")
        } |`,
      );
    }
  }
  lines.push("");
  return lines.join("\n");
}
