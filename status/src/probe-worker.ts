/**
 * Probes the browser which opens the page, in a worker of it, and posts the
 * result to the page.
 */

// Resolved to ./probe.js (see build.ts).
import { runProbe } from "./runner.ts";
import type { ProbeResult } from "./probe.ts";

/** What the worker posts: the result, or the message of an error. */
export interface WorkerMessage {
  result?: ProbeResult;
  error?: string;
}

const post = (message: WorkerMessage) =>
  (globalThis as unknown as { postMessage(message: WorkerMessage): void })
    .postMessage(message);

try {
  post({ result: await runProbe() });
} catch (e: unknown) {
  post({ error: e instanceof Error ? e.message : String(e) });
}
