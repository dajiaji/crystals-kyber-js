import { testServer } from "../server.js";

// A plain script, not the test runner of LLRT (`llrt test`), which exits with
// 0 even if a test fails (v0.10.0-beta).
//
// Only the "f" parameter sets: LLRT has no JIT compiler, and the "s" ones take
// more than 20 minutes there (they pass, v0.10.0-beta).
const PATHS = [
  "/shake128f",
  "/shake192f",
  "/shake256f",
];

let failed = false;
for (const path of PATHS) {
  const res = await testServer(new Request(`http://localhost${path}`));
  const text = await res.text();
  console.log(`GET ${path}: ${text}`);
  if (text !== "ok") {
    failed = true;
  }
}
if (failed) {
  process.exit(1);
}
