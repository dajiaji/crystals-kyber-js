// End-to-end tests of the command line interface, ../cli.ts, which is run
// with `deno run` exactly as its help text documents.

const CLI = new URL("../cli.ts", import.meta.url).href;

interface CliResult {
  readonly code: number;
  readonly stdout: string;
  readonly stderr: string;
}

async function runCli(...args: string[]): Promise<CliResult> {
  const output = await new Deno.Command(Deno.execPath(), {
    args: ["run", "-A", CLI, ...args],
    stdout: "piped",
    stderr: "piped",
  }).output();
  return {
    code: output.code,
    stdout: new TextDecoder().decode(output.stdout),
    stderr: new TextDecoder().decode(output.stderr),
  };
}

function assert(condition: boolean, message: string): void {
  if (!condition) {
    throw new Error(message);
  }
}

function valueOf(name: string, stdout: string): string {
  const match = stdout.match(new RegExp(`^${name}: ([0-9a-f]+)`, "m"));
  assert(match !== null, `the CLI must print ${name} as hex on stdout`);
  return match![1];
}

function fromHex(hex: string): Uint8Array {
  const digits = hex.trim().replace(/\s+/g, "");
  assert(
    digits.length % 2 === 0,
    "a hex string must have an even number of digits",
  );
  const bytes = new Uint8Array(digits.length / 2);
  for (let i = 0; i < bytes.length; i++) {
    const hi = Number.parseInt(digits[2 * i], 16);
    const lo = Number.parseInt(digits[2 * i + 1], 16);
    assert(
      !Number.isNaN(hi) && !Number.isNaN(lo),
      `invalid hex: ${digits.slice(0, 16)}`,
    );
    bytes[i] = hi * 16 + lo;
  }
  return bytes;
}

async function readHexFile(path: string): Promise<Uint8Array> {
  return fromHex(await Deno.readTextFile(path));
}

Deno.test("cli prints usage with --help", async () => {
  const result = await runCli("--help");
  assert(
    result.code === 0,
    `--help must exit with status 0, got ${result.code}`,
  );
  for (const word of ["keypair", "encaps", "decaps", "512", "768", "1024"]) {
    assert(
      result.stdout.includes(word),
      `the usage must list ${word}`,
    );
  }
});

Deno.test("cli keypair, encaps and decaps of every parameter set", async () => {
  const sizes: [number, number, number][] = [
    [512, 800, 768],
    [768, 1184, 1088],
    [1024, 1568, 1568],
  ];
  for (const [id, ekSize, ctSize] of sizes) {
    const dir = await Deno.makeTempDir({ prefix: `mlkem-cli-${id}-` });
    try {
      const ekPath = `${dir}/ek.hex`;
      const dkPath = `${dir}/dk.hex`;
      const ctPath = `${dir}/ct.hex`;
      const ssPath = `${dir}/ss.hex`;

      const kp = await runCli(
        "keypair",
        "--id",
        String(id),
        "--ek",
        ekPath,
        "--dk",
        dkPath,
      );
      assert(kp.code === 0, `keypair failed: ${kp.stderr}`);
      const ek = await readHexFile(ekPath);
      const dk = await readHexFile(dkPath);
      assert(
        ek.length === ekSize,
        `the ek of ML-KEM-${id} must be ${ekSize} bytes, got ${ek.length}`,
      );
      assert(
        dk.length === 64,
        `the dk of ML-KEM-${id} must be the 64-byte seed, got ${dk.length}`,
      );
      assert(
        valueOf("ek", kp.stdout) === (await Deno.readTextFile(ekPath)).trim(),
        "the ek printed on stdout must match the ek file",
      );

      const enc = await runCli(
        "encaps",
        "--id",
        String(id),
        "--ek",
        ekPath,
        "--ct",
        ctPath,
        "--ss",
        ssPath,
      );
      assert(enc.code === 0, `encaps failed: ${enc.stderr}`);
      const ct = await readHexFile(ctPath);
      const ss = await readHexFile(ssPath);
      assert(
        ct.length === ctSize,
        `the ct of ML-KEM-${id} must be ${ctSize} bytes, got ${ct.length}`,
      );
      assert(
        ss.length === 32,
        `the ss of ML-KEM-${id} must be 32 bytes, got ${ss.length}`,
      );

      const dec = await runCli(
        "decaps",
        "--id",
        String(id),
        "--dk",
        dkPath,
        "--ct",
        ctPath,
      );
      assert(dec.code === 0, `decaps failed: ${dec.stderr}`);
      assert(
        valueOf("ss", dec.stdout) === valueOf("ss", enc.stdout),
        `decaps must return the shared secret of encaps for ML-KEM-${id}`,
      );
    } finally {
      await Deno.remove(dir, { recursive: true });
    }
  }
});

Deno.test("cli keypair --expanded emits the decapsulation key of FIPS 203", async () => {
  const dir = await Deno.makeTempDir({ prefix: "mlkem-cli-expanded-" });
  try {
    const dkPath = `${dir}/dk.hex`;
    const kp = await runCli(
      "keypair",
      "--id",
      "768",
      "--expanded",
      "--dk",
      dkPath,
    );
    assert(kp.code === 0, `keypair failed: ${kp.stderr}`);
    const dk = await readHexFile(dkPath);
    assert(
      dk.length === 2400,
      `the expanded dk of ML-KEM-768 must be 2400 bytes, got ${dk.length}`,
    );
  } finally {
    await Deno.remove(dir, { recursive: true });
  }
});

Deno.test("cli keypair --seed derives the key pair deterministically", async () => {
  const seed = `${"00".repeat(31)}01${"ff".repeat(32)}`;
  const first = await runCli("keypair", "--id", "512", "--seed", seed);
  const second = await runCli("keypair", "--id", "512", "--seed", seed);
  assert(first.code === 0, `keypair failed: ${first.stderr}`);
  assert(second.code === 0, `keypair failed: ${second.stderr}`);
  assert(
    valueOf("ek", first.stdout) === valueOf("ek", second.stdout),
    "the same seed must derive the same encapsulation key",
  );
  assert(
    valueOf("dk", first.stdout) === seed,
    "the seed-form dk must be the seed itself",
  );
});

Deno.test("cli reads and writes raw files with --raw", async () => {
  const dir = await Deno.makeTempDir({ prefix: "mlkem-cli-raw-" });
  try {
    const ekPath = `${dir}/ek.bin`;
    const dkPath = `${dir}/dk.bin`;
    const ctPath = `${dir}/ct.bin`;

    const kp = await runCli(
      "keypair",
      "--id",
      "768",
      "--raw",
      "--ek",
      ekPath,
      "--dk",
      dkPath,
    );
    assert(kp.code === 0, `keypair failed: ${kp.stderr}`);
    assert(
      (await Deno.readFile(ekPath)).length === 1184,
      "the raw ek file must be 1184 bytes",
    );
    assert(
      (await Deno.readFile(dkPath)).length === 64,
      "the raw dk file must be 64 bytes",
    );

    const enc = await runCli(
      "encaps",
      "--id",
      "768",
      "--raw",
      "--ek",
      ekPath,
      "--ct",
      ctPath,
    );
    assert(enc.code === 0, `encaps failed: ${enc.stderr}`);
    assert(
      (await Deno.readFile(ctPath)).length === 1088,
      "the raw ct file must be 1088 bytes",
    );

    const dec = await runCli(
      "decaps",
      "--id",
      "768",
      "--raw",
      "--dk",
      dkPath,
      "--ct",
      ctPath,
    );
    assert(dec.code === 0, `decaps failed: ${dec.stderr}`);
    assert(
      valueOf("ss", dec.stdout) === valueOf("ss", enc.stdout),
      "decaps must return the shared secret of encaps",
    );
  } finally {
    await Deno.remove(dir, { recursive: true });
  }
});

Deno.test("cli rejects invalid arguments", async () => {
  const badId = await runCli("keypair", "--id", "1025");
  assert(badId.code === 1, "an invalid parameter set must fail");
  assert(badId.stderr.length > 0, "the failure must be explained on stderr");

  const shortSeed = await runCli("keypair", "--seed", "00");
  assert(shortSeed.code === 1, "a seed which is not 64 octets must fail");

  const missingEk = await runCli("encaps");
  assert(missingEk.code === 1, "encaps without --ek must fail");

  const unknown = await runCli("sign");
  assert(unknown.code === 1, "an unknown command must fail");
});
