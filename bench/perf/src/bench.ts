/**
 * Benchmark operations and the measurement loop.
 */

import type { Adapter, DsaAdapter, KemAdapter, Keys } from "./libs.ts";
import type { Op } from "./suites.ts";

export const OP_DESCRIPTIONS: Record<Op, string> = {
  keygen: "Generate a key pair",
  encap: "Encapsulate to a public key imported beforehand",
  decap: "Decapsulate with a private key imported beforehand",
  "import+encap": "Import a public key and encapsulate to it",
  "import+decap": "Import a private key and decapsulate with it",
  sign: "Sign a message with a private key imported beforehand",
  verify: "Verify a signature with a public key imported beforehand",
  "import+sign": "Import a private key and sign a message with it",
  "import+verify": "Import a public key and verify a signature with it",
};

/** Input data shared by every library for a suite. */
export interface Fixture {
  keys: Keys;
  /** The message to sign. */
  msg: Uint8Array;
  /**
   * KEM: the ciphertext to decapsulate, which the library of this repository
   * encapsulated to the public key by itself.
   */
  ct?: Uint8Array;
}

export type Task = () => Promise<unknown>;

function ciphertextOf(f: Fixture): Uint8Array {
  if (f.ct === undefined) throw new Error("The fixture has no ciphertext");
  return f.ct;
}

/**
 * Prepares the timed function for `op`. The signature for the verification,
 * and what holds the key for `encap`, `decap`, `sign` and `verify` are set
 * up here, outside the measurement. The ciphertext for the decapsulation
 * comes with the fixture, so that it does not depend on the encapsulation
 * of the library which is measured.
 */
export async function prepare(
  adapter: Adapter,
  op: Op,
  f: Fixture,
): Promise<Task> {
  const kem = adapter as KemAdapter;
  const dsa = adapter as DsaAdapter;
  const { keys, msg } = f;
  switch (op) {
    case "keygen":
      return () => adapter.keygen();
    case "encap": {
      const encapsulator = await kem.importPublicKey(keys.pk);
      return () => encapsulator.encap();
    }
    case "decap": {
      const ct = ciphertextOf(f);
      const decapsulator = await kem.importPrivateKey(keys);
      return () => decapsulator.decap(ct);
    }
    case "import+encap":
      return async () => (await kem.importPublicKey(keys.pk)).encap();
    case "import+decap": {
      const ct = ciphertextOf(f);
      return async () => (await kem.importPrivateKey(keys)).decap(ct);
    }
    case "sign": {
      const signer = await dsa.importPrivateKey(keys);
      return () => signer.sign(msg);
    }
    case "verify": {
      const sig = await (await dsa.importPrivateKey(keys)).sign(msg);
      const verifier = await dsa.importPublicKey(keys.pk);
      return () => verifier.verify(sig, msg);
    }
    case "import+sign":
      return async () => (await dsa.importPrivateKey(keys)).sign(msg);
    case "import+verify": {
      const sig = await (await dsa.importPrivateKey(keys)).sign(msg);
      return async () => (await dsa.importPublicKey(keys.pk)).verify(sig, msg);
    }
  }
}

export interface Stats {
  /** Number of timed iterations. */
  samples: number;
  /** Operations per second (1000 / mean). */
  hz: number;
  /** Mean time per operation in milliseconds. */
  mean: number;
  /** Median time per operation in milliseconds. */
  p50: number;
  /** 99th percentile time per operation in milliseconds. */
  p99: number;
  /**
   * Relative margin of error of the mean (95% confidence), in percent. It is
   * null for a single sample, which has no variance to estimate it from.
   */
  rme: number | null;
}

/**
 * The two-sided 95% critical values of Student's t-distribution for 1 to 30
 * degrees of freedom. A slow operation has only a few samples, for which the
 * value of the normal distribution, 1.96, makes the margin too small.
 */
const T_95: readonly number[] = [
  12.706, 4.303, 3.182, 2.776, 2.571, 2.447, 2.365, 2.306, 2.262, 2.228,
  2.201, 2.179, 2.160, 2.145, 2.131, 2.120, 2.110, 2.101, 2.093, 2.086,
  2.080, 2.074, 2.069, 2.064, 2.060, 2.056, 2.052, 2.048, 2.045, 2.042,
];

/** For `df` degrees of freedom; rounded towards the wider margin above 30. */
function t95(df: number): number {
  if (df <= T_95.length) return T_95[df - 1];
  if (df <= 40) return 2.042;
  if (df <= 60) return 2.021;
  if (df <= 120) return 2.000;
  return 1.980;
}

// At least one iteration, however long it takes.
async function runFor(task: Task, ms: number, out: number[]): Promise<void> {
  const end = performance.now() + ms;
  let t = performance.now();
  do {
    await task();
    const now = performance.now();
    out.push(now - t);
    t = now;
  } while (t < end);
}

export async function warmup(task: Task, ms: number): Promise<void> {
  await runFor(task, ms, []);
}

/** Collects samples by running `task` for `ms` milliseconds. */
export async function sample(task: Task, ms: number): Promise<number[]> {
  const out: number[] = [];
  await runFor(task, ms, out);
  return out;
}

export function stats(samples: number[]): Stats {
  const sorted = [...samples].sort((a, b) => a - b);
  const n = sorted.length;
  const mean = sorted.reduce((a, b) => a + b, 0) / n;
  const variance = n > 1
    ? sorted.reduce((a, b) => a + (b - mean) ** 2, 0) / (n - 1)
    : 0;
  const at = (q: number) =>
    sorted[Math.min(n - 1, Math.max(0, Math.ceil(q * n) - 1))];
  return {
    samples: n,
    hz: 1000 / mean,
    mean,
    p50: at(0.5),
    p99: at(0.99),
    rme: n > 1
      ? (t95(n - 1) * Math.sqrt(variance / n) / mean) * 100
      : null,
  };
}
