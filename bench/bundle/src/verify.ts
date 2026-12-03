/**
 * Runtime verification of the generated bundles.
 *
 * For each suite, every keygen bundle derives a key pair from the same seed,
 * and all of them must agree. Then every encap (sign) bundle encapsulates
 * (signs) and every decap (verify) bundle must recover the shared secret
 * (accept the signature), cross-library.
 *
 * `@oqs/liboqs-js` cannot derive a key pair from a seed, so its keygen bundle
 * generates a random one, which every library must be able to use as well:
 * all the encap and decap bundles are run with it, and the signature which
 * the sign bundle of `@oqs/liboqs-js` makes with it must be accepted by every
 * verify bundle. This guarantees that the measured
 * bundles are functional and interoperable, not trivially tree-shaken away.
 *
 * A suite which only one library implements is verified within that library:
 * its bundles must work with each other.
 *
 * A private key of `@webpqc/mlkem` and `@webpqc/mldsa` is the seed, which
 * the key pairs above are expanded from for the other libraries. Its decap
 * (sign) bundle is therefore run with the seed as well: it delegates to the
 * Web Cryptography API only then, where the runtime has the algorithm.
 */

import { pathToFileURL } from "node:url";

import { libsOf } from "./libs.ts";
import type { Lib, LibId, Role } from "./libs.ts";
import type { Suite } from "./suites.ts";

export type BundleFiles = Partial<
  Record<LibId, Partial<Record<Role, string>>>
>;

type KeygenFn = (
  seed: Uint8Array,
) => Promise<{ pk: Uint8Array; sk: Uint8Array }>;
type EncapFn = (pk: Uint8Array) => Promise<{ ct: Uint8Array; ss: Uint8Array }>;
type DecapFn = (ct: Uint8Array, sk: Uint8Array) => Promise<Uint8Array>;
type SignFn = (sk: Uint8Array, msg: Uint8Array) => Promise<Uint8Array>;
type VerifyFn = (
  pk: Uint8Array,
  sig: Uint8Array,
  msg: Uint8Array,
) => Promise<boolean>;

async function importBundle<T>(
  files: BundleFiles,
  lib: LibId,
  role: Role,
): Promise<T> {
  const file = files[lib]?.[role];
  if (file === undefined) {
    throw new Error(`no ${role} bundle for ${lib}`);
  }
  const mod = (await import(pathToFileURL(file).href)) as Record<
    string,
    unknown
  >;
  if (typeof mod[role] !== "function") {
    throw new Error(`${file} does not export ${role}()`);
  }
  return mod[role] as T;
}

const equal = (a: Uint8Array, b: Uint8Array): boolean =>
  Buffer.compare(a, b) === 0;

type KeyPair = { pk: Uint8Array; sk: Uint8Array };

/** See `Suite.seedIsPrivateKey`. */
const seedIsPrivateKey = (suite: Suite, lib: Lib): boolean =>
  suite.seedIsPrivateKey === true && lib.id === "@webpqc";

export async function verify(suite: Suite, files: BundleFiles): Promise<void> {
  const libs = libsOf(suite);
  const seed = crypto.getRandomValues(new Uint8Array(suite.seedSize));

  // The key pairs derived from the seed must agree. A library which cannot
  // derive one generates a key pair of its own, which has to work with all
  // the libraries as well.
  let derived: KeyPair | undefined;
  const generated: [Lib, KeyPair][] = [];
  for (const lib of libs) {
    const keygen = await importBundle<KeygenFn>(files, lib.id, "keygen");
    const keys = await keygen(seed);
    if (!lib.derivesKeys) {
      generated.push([lib, keys]);
    } else if (derived === undefined) {
      derived = keys;
    } else if (!equal(derived.pk, keys.pk) || !equal(derived.sk, keys.sk)) {
      throw new Error(`${suite.id}: ${lib.id}: key pair mismatch`);
    }
  }
  if (derived === undefined) {
    throw new Error(`${suite.id}: no library derives a key pair`);
  }

  if (suite.kind === "kem") {
    for (const [owner, keys] of [[undefined, derived], ...generated] as const) {
      for (const sender of libs) {
        const encap = await importBundle<EncapFn>(files, sender.id, "encap");
        const { ct, ss } = await encap(keys.pk);
        for (const recipient of libs) {
          const decap = await importBundle<DecapFn>(
            files,
            recipient.id,
            "decap",
          );
          const label = `${suite.id}: ${sender.id} -> ${recipient.id}${
            owner === undefined ? "" : ` (key pair of ${owner.id})`
          }`;
          if (!equal(await decap(ct, keys.sk), ss)) {
            throw new Error(`${label}: shared secret mismatch`);
          }
          // The derived key pair, with the seed as the private key.
          if (
            owner === undefined && seedIsPrivateKey(suite, recipient) &&
            !equal(await decap(ct, seed), ss)
          ) {
            throw new Error(`${label} (seed): shared secret mismatch`);
          }
        }
      }
    }
    return;
  }

  // Signing takes long for some parameter sets, so a generated key pair is
  // only used by its own library to sign: the derived one is used by all.
  const msg = new TextEncoder().encode("hello bundle size bench");
  const other = new TextEncoder().encode("hello bundle size bench?");
  const cases: [Lib, KeyPair, string][] = [
    ...libs.map((lib): [Lib, KeyPair, string] => [lib, derived, ""]),
    // The derived key pair, with the seed as the private key.
    ...libs.filter((lib) => seedIsPrivateKey(suite, lib)).map((
      lib,
    ): [Lib, KeyPair, string] => [
      lib,
      { pk: derived.pk, sk: seed },
      " (seed)",
    ]),
    ...generated.map(([lib, keys]): [Lib, KeyPair, string] => [
      lib,
      keys,
      ` (key pair of ${lib.id})`,
    ]),
  ];
  for (const [signer, { pk, sk }, note] of cases) {
    const sign = await importBundle<SignFn>(files, signer.id, "sign");
    const sig = await sign(sk, msg);
    for (const verifier of libs) {
      const verifySig = await importBundle<VerifyFn>(
        files,
        verifier.id,
        "verify",
      );
      const label = `${suite.id}: ${signer.id} -> ${verifier.id}${note}`;
      if (await verifySig(pk, sig, msg) !== true) {
        throw new Error(`${label}: signature rejected`);
      }
      if (await verifySig(pk, sig, other) !== false) {
        throw new Error(`${label}: signature accepted for another message`);
      }
    }
  }
}
