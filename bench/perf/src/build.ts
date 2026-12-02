/**
 * Bundles the generated adapter entry points with esbuild.
 *
 * `@webpqc/*` packages are bundled directly from `packages/<name>/mod.ts` so
 * that the numbers always reflect the current working tree.
 * `@noble/post-quantum` and its dependencies are resolved from
 * `node_modules`, and go through the same pipeline. The output is not
 * minified and not down-leveled (`target=esnext`), so that the bundler does
 * not change the runtime characteristics of either library.
 *
 * `@oqs/liboqs-js` is left out of the bundle, and Node.js loads it from
 * `node_modules`: it loads the module of an algorithm, which has the
 * WebAssembly binary, with a dynamic import which a bundler cannot follow,
 * and what it ships is built and minified already.
 */

import * as esbuild from "esbuild";
import { dirname, join, relative, resolve, sep } from "node:path";

import { REPO_ROOT, TOOL_ROOT } from "./paths.ts";

const PACKAGES_DIR = join(REPO_ROOT, "packages");

/** Loaded from `node_modules` at run time; never bundled. */
const EXTERNALS: readonly string[] = ["@oqs/liboqs-js", "@oqs/liboqs-js/*"];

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

export const BUILD_DESCRIPTION =
  `esbuild@${esbuild.version} (bundle, format=esm, target=esnext, no minify)`;

/** Bundles an ESM entry point source into a single ESM module. */
export async function bundle(source: string): Promise<Uint8Array> {
  const result = await esbuild.build({
    stdin: { contents: source, resolveDir: TOOL_ROOT, loader: "js" },
    bundle: true,
    format: "esm",
    platform: "neutral",
    mainFields: ["module", "main"],
    target: "esnext",
    minify: false,
    write: false,
    legalComments: "none",
    logLevel: "silent",
    external: [...EXTERNALS],
    plugins: [webpqcSources],
  });
  return result.outputFiles[0].contents;
}
