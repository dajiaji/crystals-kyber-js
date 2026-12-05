/**
 * Probes a command-line runtime (Node.js, Electron, Deno, Bun and LLRT), and
 * prints the result as JSON.
 */

import { runProbe } from "./runner.ts";

console.log(JSON.stringify(await runProbe()));
