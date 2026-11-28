/**
 * Downloads the ACVP test vectors of SLH-DSA, and keeps the test groups which
 * this package implements. See ./README.md.
 *
 * Usage (in packages/slhdsa):
 *   deno run --allow-net=raw.githubusercontent.com --allow-write=test/vectors/acvp test/vectors/acvp/fetch.ts
 */

const COMMIT = "975de31eb83d87039ec88934fdc47d8c312b892d";
const BASE =
  `https://raw.githubusercontent.com/usnistgov/ACVP-Server/${COMMIT}/gen-val/json-files`;
const NAMES = [
  "SLH-DSA-keyGen-FIPS205",
  "SLH-DSA-sigGen-FIPS205",
  "SLH-DSA-sigVer-FIPS205",
];

interface TestGroup {
  parameterSet: string;
  preHash?: string;
}

const outDir = new URL(".", import.meta.url);

for (const name of NAMES) {
  const res = await fetch(`${BASE}/${name}/internalProjection.json`);
  if (!res.ok) {
    throw new Error(`${name}: HTTP ${res.status}`);
  }
  const data = await res.json();
  const total = data.testGroups.length;
  data.testGroups = data.testGroups.filter((group: TestGroup) =>
    // The parameter sets with SHA2 and HashSLH-DSA are not implemented.
    group.parameterSet.startsWith("SLH-DSA-SHAKE-") &&
    group.preHash !== "preHash"
  );
  // One test group per line, which keeps the files small and diffable.
  const { testGroups, ...header } = data;
  const lines = testGroups.map((group: TestGroup) => JSON.stringify(group));
  const text = JSON.stringify(header).slice(0, -1) + `,"testGroups":[\n` +
    lines.join(",\n") + "\n]}\n";
  Deno.writeTextFileSync(new URL(`${name}.json`, outDir), text);
  console.log(`${name}: kept ${testGroups.length} of ${total} test groups`);
}
