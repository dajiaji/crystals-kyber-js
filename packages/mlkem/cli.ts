// Command line interface for ML-KEM key generation, encapsulation and
// decapsulation, mainly for interoperability testing with other ML-KEM
// implementations. It contains no cryptographic code of its own: it only
// reads and writes files, and calls the library.
//
// Run it with Deno:
//
//   deno run -A packages/mlkem/cli.ts --help

import { MlKemDecapsulator } from "./src/mlKemDecapsulator.ts";
import { MlKemEncapsulator } from "./src/mlKemEncapsulator.ts";
import {
  deriveKeyPair,
  expandPrivateKey,
  generateKeyPair,
} from "./src/mlKemKeyGen.ts";
import {
  mlKem1024Params,
  mlKem512Params,
  mlKem768Params,
  type MlKemParams,
} from "./src/params.ts";

const PARAM_SETS: { [id: number]: MlKemParams } = {
  512: mlKem512Params,
  768: mlKem768Params,
  1024: mlKem1024Params,
};

const USAGE = `ML-KEM command line interface.

Usage:
  deno run -A packages/mlkem/cli.ts <command> [options]

Commands:
  keypair   Generate an ML-KEM key pair.
  encaps    Encapsulate a shared secret against an encapsulation key.
  decaps    Decapsulate a shared secret with a decapsulation key.

Options:
  --id <n>      Parameter set: 512, 768 (the default) or 1024.
  --seed <hex>  The 64-octet d || z seed of deterministic key generation,
                as hex (keypair only). The key pair is random without it.
  --expanded    Emit the decapsulation key in the expanded form of FIPS 203
                instead of the 64-octet seed (keypair only). decaps takes
                the seed form.
  --ek <file>   Encapsulation key file.
  --dk <file>   Decapsulation key file.
  --ct <file>   Ciphertext file.
  --ss <file>   Shared secret file.
  --raw         Read and write the files as raw bytes instead of hex.
  -h, --help    Print this help and exit.

Every value is also printed to stdout as a line of hex prefixed with its
name ("ek:", "dk:", "ct:" and "ss:"), whatever the files.

Examples:
  deno run -A packages/mlkem/cli.ts keypair --id 768 --ek ek.hex --dk dk.hex
  deno run -A packages/mlkem/cli.ts encaps --id 768 --ek ek.hex --ct ct.hex
  deno run -A packages/mlkem/cli.ts decaps --id 768 --dk dk.hex --ct ct.hex`;

type Command = "keypair" | "encaps" | "decaps";

interface Options {
  command: Command;
  params: MlKemParams;
  seed?: Uint8Array;
  expanded: boolean;
  raw: boolean;
  ek?: string;
  dk?: string;
  ct?: string;
  ss?: string;
}

function parseArgs(args: string[]): Options {
  let command: Command | undefined;
  let params = PARAM_SETS[768];
  let seed: Uint8Array | undefined;
  let expanded = false;
  let raw = false;
  let ek: string | undefined;
  let dk: string | undefined;
  let ct: string | undefined;
  let ss: string | undefined;

  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    const value = (): string => {
      if (++i >= args.length) {
        throw new Error(`${arg} requires a value`);
      }
      return args[i];
    };
    switch (arg) {
      case "--id": {
        const p = PARAM_SETS[Number(value())];
        if (p === undefined) {
          throw new Error("the parameter set must be 512, 768 or 1024");
        }
        params = p;
        break;
      }
      case "--seed": {
        const s = fromHex(value());
        if (s.length !== 64) {
          throw new Error("the seed must be 64 octets of hex");
        }
        seed = s;
        break;
      }
      case "--expanded":
        expanded = true;
        break;
      case "--raw":
        raw = true;
        break;
      case "--ek":
        ek = value();
        break;
      case "--dk":
        dk = value();
        break;
      case "--ct":
        ct = value();
        break;
      case "--ss":
        ss = value();
        break;
      default:
        if (arg.startsWith("--")) {
          throw new Error(`unknown option ${arg}`);
        }
        if (command !== undefined) {
          throw new Error(`unexpected argument ${arg}`);
        }
        if (arg !== "keypair" && arg !== "encaps" && arg !== "decaps") {
          throw new Error(`unknown command ${arg}`);
        }
        command = arg;
    }
  }

  if (command === undefined) {
    throw new Error("a command is required: keypair, encaps or decaps");
  }
  if (seed !== undefined && command !== "keypair") {
    throw new Error("--seed is an option of keypair");
  }
  if (expanded && command !== "keypair") {
    throw new Error("--expanded is an option of keypair");
  }
  return { command, params, seed, expanded, raw, ek, dk, ct, ss };
}

const HEX_DIGITS = "0123456789abcdef";

function toHex(bytes: Uint8Array): string {
  let hex = "";
  for (let i = 0; i < bytes.length; i++) {
    hex += HEX_DIGITS[bytes[i] >>> 4] + HEX_DIGITS[bytes[i] & 15];
  }
  return hex;
}

function hexDigit(c: string): number {
  const v = Number.parseInt(c, 16);
  if (Number.isNaN(v)) {
    throw new Error(`invalid hex digit "${c}"`);
  }
  return v;
}

function fromHex(hex: string): Uint8Array {
  const digits = hex.replace(/\s+/g, "");
  if (digits.length % 2 !== 0) {
    throw new Error("a hex string must have an even number of digits");
  }
  const bytes = new Uint8Array(digits.length / 2);
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = hexDigit(digits[2 * i]) * 16 + hexDigit(digits[2 * i + 1]);
  }
  return bytes;
}

async function readValue(path: string, raw: boolean): Promise<Uint8Array> {
  const data = await Deno.readFile(path);
  return raw ? data : fromHex(new TextDecoder().decode(data));
}

async function writeValue(
  name: string,
  bytes: Uint8Array,
  path: string | undefined,
  raw: boolean,
): Promise<void> {
  console.log(`${name}: ${toHex(bytes)}`);
  if (path !== undefined) {
    await Deno.writeFile(
      path,
      raw ? bytes : new TextEncoder().encode(toHex(bytes) + "\n"),
    );
  }
}

async function keypair(o: Options): Promise<void> {
  const [ek, dk] = o.seed === undefined
    ? await generateKeyPair(o.params)
    : await deriveKeyPair(o.params, o.seed);
  // The private key of the library is the 64-octet seed; --expanded emits
  // the decapsulation key of FIPS 203 for implementations which expect it.
  const dkOut = o.expanded ? await expandPrivateKey(o.params, dk) : dk;
  await writeValue("ek", ek, o.ek, o.raw);
  await writeValue("dk", dkOut, o.dk, o.raw);
}

async function encaps(o: Options): Promise<void> {
  if (o.ek === undefined) {
    throw new Error("encaps requires --ek");
  }
  const encapsulator = await MlKemEncapsulator._create(
    o.params,
    await readValue(o.ek, o.raw),
  );
  const [ct, ss] = await encapsulator.encap();
  await writeValue("ct", ct, o.ct, o.raw);
  await writeValue("ss", ss, o.ss, o.raw);
}

async function decaps(o: Options): Promise<void> {
  if (o.dk === undefined) {
    throw new Error("decaps requires --dk");
  }
  if (o.ct === undefined) {
    throw new Error("decaps requires --ct");
  }
  const dk = await readValue(o.dk, o.raw);
  const ct = await readValue(o.ct, o.raw);
  const decapsulator = await MlKemDecapsulator._create(o.params, dk);
  let ss: Uint8Array;
  try {
    ss = await decapsulator.decap(ct);
  } finally {
    decapsulator.destroy();
  }
  await writeValue("ss", ss, o.ss, o.raw);
}

/** Runs the CLI with the given arguments, and returns the exit status. */
export async function run(args: string[]): Promise<number> {
  if (args.includes("-h") || args.includes("--help")) {
    console.log(USAGE);
    return 0;
  }
  try {
    const options = parseArgs(args);
    switch (options.command) {
      case "keypair":
        await keypair(options);
        break;
      case "encaps":
        await encaps(options);
        break;
      case "decaps":
        await decaps(options);
        break;
    }
    return 0;
  } catch (e: unknown) {
    console.error(`mlkem: ${e instanceof Error ? e.message : String(e)}`);
    return 1;
  }
}

if (import.meta.main) {
  Deno.exit(await run(Deno.args));
}
