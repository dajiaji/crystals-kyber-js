/**
 * Resolution of `@webpqc/*` packages to the repository sources.
 *
 * `@webpqc/*` packages are bundled directly from `packages/<name>/mod.ts` so
 * that the numbers always reflect the current working tree. To behave exactly
 * like the published npm packages, the `sideEffects` value that each package
 * declares in its npm `package.json` (configured in `packages/<name>/dnt.ts`)
 * is applied to every module of that package through each bundler's official
 * per-module side effects hook.
 *
 * Third-party dependencies (`@noble/post-quantum` and its dependencies, and
 * `@oqs/liboqs-js`) are resolved from `node_modules` as usual, where each
 * bundler reads their `package.json` `sideEffects` field by itself.
 * `@oqs/liboqs-js` needs its dynamic imports rewritten: see
 * {@link liboqsTransform}.
 */

import { readFileSync } from "node:fs";
import { join, relative, sep } from "node:path";

import { REPO_ROOT } from "./paths.ts";

const PACKAGES_DIR = join(REPO_ROOT, "packages");

/** Package entry points. */
export const WEBPQC_SPECIFIER: RegExp = /^@webpqc\/([a-z0-9-]+)$/;

/** Resolve a package to its repository source entry. */
export function webpqcEntryPath(name: string): string {
  return join(PACKAGES_DIR, name, "mod.ts");
}

/** Returns the package name if `path` is inside `packages/<name>/`. */
export function webpqcPackageOf(path: string): string | undefined {
  const rel = relative(PACKAGES_DIR, path);
  if (rel.startsWith("..") || rel === "") return undefined;
  return rel.split(sep)[0];
}

/** `@oqs/liboqs-js/src/algorithms/<kind>/<family>/<name>.js` */
export const LIBOQS_ALGORITHM: RegExp =
  /[\\/]node_modules[\\/]@oqs[\\/]liboqs-js[\\/]src[\\/]algorithms[\\/].+\.js$/;

/**
 * `loadModule()` of an algorithm of `@oqs/liboqs-js` chooses the module which
 * has the WebAssembly binary (a single file: the binary is embedded in it) at
 * run time, for Deno or the others, and imports it with an expression which a
 * bundler cannot follow:
 *
 * ```js
 * const modulePath = isDeno
 *   ? `../../../../dist/ml-kem-768.deno.js`
 *   : `../../../../dist/ml-kem-768.min.js`;
 * const module = await import(modulePath);
 * ```
 */
const LIBOQS_LOAD_MODULE =
  /const modulePath = isDeno\s*\?\s*([`'])[^`']+\.deno\.js\1\s*:\s*([`'])([^`']+\.min\.js)\2;\s*const module = await import\(modulePath\);/;

/**
 * Rewrites `loadModule()` of an algorithm of `@oqs/liboqs-js` to import the
 * module for the runtimes other than Deno with a string literal, so that the
 * bundler includes it, and with it the WebAssembly binary, in the bundle. An
 * application for the browser has to do the same. The other modules are
 * returned as they are.
 */
export function liboqsTransform(path: string, code: string): string {
  if (!LIBOQS_ALGORITHM.test(path) || !code.includes("loadModule")) {
    return code;
  }
  const out = code.replace(
    LIBOQS_LOAD_MODULE,
    (_match, _q1, _q2, modulePath: string) =>
      `const module = await import(${JSON.stringify(modulePath)});`,
  );
  if (out === code) {
    throw new Error(`${path}: unexpected loadModule() of @oqs/liboqs-js`);
  }
  return out;
}

/**
 * Built-in modules of Node.js, which the module of an algorithm of
 * `@oqs/liboqs-js` imports only when it runs on Node.js. They are left out of
 * the bundle.
 */
export const NODE_BUILTIN: RegExp = /^node:/;

const sideEffectsCache = new Map<string, boolean>();

/**
 * The `sideEffects` value of the npm package built from `packages/<name>`,
 * read from its `dnt.ts`. Defaults to `true` (the npm default) if absent.
 */
export function webpqcSideEffects(name: string): boolean {
  let value = sideEffectsCache.get(name);
  if (value === undefined) {
    let src = "";
    try {
      src = readFileSync(join(PACKAGES_DIR, name, "dnt.ts"), "utf8");
    } catch {
      // no dnt.ts
    }
    value = /sideEffects:\s*false\b/.test(src) ? false : true;
    sideEffectsCache.set(name, value);
  }
  return value;
}
