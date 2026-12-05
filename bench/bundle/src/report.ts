/**
 * Result types and output formatting (console table / Markdown).
 */

import type { BundlerId } from "./bundlers/index.ts";
import type { LibId, Role } from "./libs.ts";
import type { Sizes } from "./measure.ts";

export interface LibResult extends Sizes {
  /** Bytes in the minified output per source module (esbuild only). */
  modules?: Record<string, number>;
}

/**
 * A value for each library which implements the algorithm of a suite:
 * `@webpqc` always does.
 */
export type ByLib<T> = Record<"@webpqc", T> & Partial<Record<LibId, T>>;

export interface Result {
  id: string;
  label: string;
  role: Role;
  packages: ByLib<string[]>;
  sizes: Partial<Record<BundlerId, ByLib<LibResult>>>;
}

export interface Meta {
  /** When the benchmark finished, as an ISO 8601 time (UTC). */
  measuredAt: string;
  revision: string;
  /** Whether the bundles were checked by running them against each other. */
  verified: boolean;
  bundlers: Partial<Record<BundlerId, string>>;
  nobleVersion: string;
  liboqsVersion: string;
  node: string;
}

/** The libraries which `@webpqc` is compared with, and their report names. */
const OTHERS = [
  { id: "@noble/post-quantum", name: "noble" },
  { id: "@oqs/liboqs-js", name: "liboqs" },
  { id: "webcrypto", name: "Web Crypto" },
] as const satisfies readonly { id: LibId; name: string }[];

/** Shown where a library does not implement the algorithm. */
const NONE = "-";

const fmt = (n: number): string => n.toLocaleString("en-US");
const pkgs = (list: string[]): string =>
  list.map((p) => `\`${p}\``).join(" + ");
/** `a`, `a and b`, or `a, b and c`. */
const enumerate = (list: string[]): string =>
  list.length < 2
    ? list.join("")
    : `${list.slice(0, -1).join(", ")} and ${list.at(-1)}`;
/** @webpqc / the other library. */
const ratio = (
  s: ByLib<LibResult>,
  other: LibId,
  format: "gzip" | "brotli",
): string => {
  const o = s[other];
  return o === undefined ? NONE : (s["@webpqc"][format] / o[format]).toFixed(2);
};

export function printTable(results: Result[], bundlers: BundlerId[]): void {
  for (const format of ["gzip", "brotli"] as const) {
    console.log(`\n${format}`);
    console.table(
      results.map((r) => {
        const row: Record<string, string | number> = {
          suite: r.id,
          role: r.role,
        };
        for (const b of bundlers) {
          const s = r.sizes[b]!;
          row[`${b} @webpqc`] = s["@webpqc"][format];
          for (const o of OTHERS) {
            row[`${b} ${o.name}`] = s[o.id]?.[format] ?? NONE;
            row[`${b} vs ${o.name}`] = ratio(s, o.id, format);
          }
        }
        return row;
      }),
    );
  }
}

export function printModules(
  title: string,
  modules: Record<string, number>,
): void {
  console.log(`\n${title}`);
  for (const [path, bytes] of Object.entries(modules)) {
    console.log(`  ${String(bytes).padStart(7)}  ${path}`);
  }
}

export function toMarkdown(
  results: Result[],
  meta: Meta,
  bundlers: BundlerId[],
): string {
  const webpqcPackages = [
    ...new Set(results.flatMap((r) => r.packages["@webpqc"])),
  ].map((p) => `\`${p}\``);
  const missing = OTHERS.filter((o) =>
    results.some((r) => r.packages[o.id] === undefined)
  ).map((o) => o.name);
  const webpqcOnly = results.some((r) =>
    OTHERS.every((o) => r.packages[o.id] === undefined)
  );
  const lines = [
    "# Bundle size benchmark",
    "",
    `- @webpqc: ${
      enumerate(webpqcPackages)
    }, repository sources @ \`${meta.revision}\``,
    `- noble: \`@noble/post-quantum@${meta.nobleVersion}\``,
    `- liboqs: \`@oqs/liboqs-js@${meta.liboqsVersion}\` (liboqs compiled to ` +
    "WebAssembly); its sizes include the WebAssembly binary, which the " +
    "module of each algorithm embeds",
    "- Web Crypto: no library, the Web Cryptography API of the runtime " +
    "alone (ML-KEM and ML-DSA): what an application which needs no " +
    "fallback bundles",
    "- `sideEffects: false` is honored for all packages",
    meta.verified
      ? "- bundles verified by cross-library key derivation, encap/decap and " +
        "sign/verify (liboqs cannot derive a key pair from a seed: its " +
        "keygen bundle generates one, which all the libraries must be able to use)"
      : "- **bundles NOT verified** (`--no-verify`)",
    "- sizes in bytes (min / gzip -9 / brotli -11); ratios (vs noble, " +
    "vs liboqs, vs Web Crypto) = @webpqc / the other",
    ...(missing.length > 0
      ? [
        `- \`${NONE}\`: not implemented by, or not measured with, ${
          enumerate(missing)
        }${
          meta.verified && webpqcOnly
            ? "; the bundles of an algorithm which only @webpqc implements " +
              "are verified within @webpqc only"
            : ""
        }`,
      ]
      : []),
    `- Node.js ${meta.node}`,
    "",
    "Bundlers:",
    "",
    ...bundlers.map((b) => `- **${b}**: ${meta.bundlers[b]}`),
  ];
  const size = (s: LibResult | undefined, key: "min" | "gzip" | "brotli") =>
    s === undefined ? NONE : fmt(s[key]);
  for (const b of bundlers) {
    lines.push("", `## ${b}`);
    for (const format of ["gzip", "brotli"] as const) {
      const head = [
        "Algorithm",
        "Role",
        "@webpqc package",
        "@webpqc min",
        `@webpqc ${format}`,
        ...OTHERS.flatMap((o) => [
          `${o.name} min`,
          `${o.name} ${format}`,
          `vs ${o.name}`,
        ]),
      ];
      lines.push(
        "",
        `### ${format}`,
        "",
        `| ${head.join(" | ")} |`,
        `| --- | --- | --- | ${head.slice(3).map(() => "---:").join(" | ")} |`,
      );
      for (const r of results) {
        const s = r.sizes[b]!;
        const a = s["@webpqc"];
        const cells = [
          r.label,
          r.role,
          pkgs(r.packages["@webpqc"]),
          fmt(a.min),
          fmt(a[format]),
          ...OTHERS.flatMap((o) => [
            size(s[o.id], "min"),
            size(s[o.id], format),
            ratio(s, o.id, format),
          ]),
        ];
        lines.push(`| ${cells.join(" | ")} |`);
      }
    }
  }
  lines.push("");
  return lines.join("\n");
}
