import {
  createMlKem1024Decapsulator,
  createMlKem1024Encapsulator,
  createMlKem512Decapsulator,
  createMlKem512Encapsulator,
  createMlKem768Decapsulator,
  createMlKem768Encapsulator,
  deriveMlKem1024KeyPair,
  deriveMlKem512KeyPair,
  deriveMlKem768KeyPair,
  expandMlKem1024PrivateKey,
  expandMlKem512PrivateKey,
  expandMlKem768PrivateKey,
  generateMlKem1024Decapsulator,
  generateMlKem1024KeyPair,
  generateMlKem512Decapsulator,
  generateMlKem512KeyPair,
  generateMlKem768Decapsulator,
  generateMlKem768KeyPair,
  type MlKemCreateOptions,
  type MlKemDecapsulatorInterface,
  type MlKemEncapsulatorInterface,
} from "../mod.ts";
import { baseOf } from "../src/mlKemBase.ts";
import {
  ML_KEM_1024_KEYGEN,
  ML_KEM_512_KEYGEN,
  ML_KEM_768_KEYGEN,
} from "../src/params.ts";

declare const Deno: undefined;
const isDeno = () => typeof Deno !== "undefined";

export function testVectorPath(): string {
  if (isDeno()) {
    return "./test/vectors";
  }
  return "../../../packages/mlkem/test/vectors";
}

export function hexToBytes(v: string): Uint8Array {
  if (v.length === 0) {
    return new Uint8Array([]);
  }
  const res = v.match(/[\da-f]{2}/gi);
  if (res == null) {
    throw new Error("Not hex string.");
  }
  return new Uint8Array(res.map(function (h) {
    return parseInt(h, 16);
  }));
}

export function bytesToHex(v: Uint8Array): string {
  return [...v].map((x) => x.toString(16).padStart(2, "0")).join("");
}

export function hexToDec(hexString: string): number {
  return parseInt(hexString, 16);
}

/** The parameter sets, by the name of the Web Cryptography API. */
export const PARAMETER_SETS = [
  "ML-KEM-512",
  "ML-KEM-768",
  "ML-KEM-1024",
] as const;

export type ParameterSet = typeof PARAMETER_SETS[number];

const PARAMS = {
  "ML-KEM-512": ML_KEM_512_KEYGEN,
  "ML-KEM-768": ML_KEM_768_KEYGEN,
  "ML-KEM-1024": ML_KEM_1024_KEYGEN,
};

type Buf = Uint8Array | Int16Array;

function collectBuffers(value: unknown, out: Buf[]): void {
  if (value instanceof Uint8Array || value instanceof Int16Array) {
    out.push(value);
  } else if (
    typeof value === "object" && value !== null && !ArrayBuffer.isView(value)
  ) {
    Object.values(value).forEach((v) => collectBuffers(v, out));
  }
}

/**
 * The buffers which the operations of a parameter set share, except the
 * constant octet k. They are to hold nothing between operations.
 */
export function sharedBuffers(name: ParameterSet): Buf[] {
  const out: Buf[] = [];
  for (const [key, value] of Object.entries(baseOf(PARAMS[name]))) {
    if (key !== "_kByte") collectBuffers(value, out);
  }
  return out;
}

/** The functions and the sizes in octets of a parameter set. */
export interface MlKemSuite {
  readonly name: ParameterSet;
  /** The name in the test vector files. */
  readonly size: string;
  readonly pk: number;
  /** The size of the private key in the expanded form. */
  readonly sk: number;
  readonly ct: number;
  generateKeyPair(): Promise<[Uint8Array, Uint8Array]>;
  deriveKeyPair(seed: Uint8Array): Promise<[Uint8Array, Uint8Array]>;
  expandPrivateKey(seed: Uint8Array): Promise<Uint8Array>;
  createEncapsulator(
    pk: Uint8Array,
    opts?: MlKemCreateOptions,
  ): Promise<MlKemEncapsulatorInterface>;
  createDecapsulator(
    sk: Uint8Array,
    opts?: MlKemCreateOptions,
  ): Promise<MlKemDecapsulatorInterface>;
  generateDecapsulator(
    opts?: MlKemCreateOptions,
  ): Promise<[Uint8Array, MlKemDecapsulatorInterface]>;
}

export const SUITES: Record<ParameterSet, MlKemSuite> = {
  "ML-KEM-512": {
    name: "ML-KEM-512",
    size: "512",
    pk: 800,
    sk: 1632,
    ct: 768,
    generateKeyPair: generateMlKem512KeyPair,
    deriveKeyPair: deriveMlKem512KeyPair,
    expandPrivateKey: expandMlKem512PrivateKey,
    createEncapsulator: createMlKem512Encapsulator,
    createDecapsulator: createMlKem512Decapsulator,
    generateDecapsulator: generateMlKem512Decapsulator,
  },
  "ML-KEM-768": {
    name: "ML-KEM-768",
    size: "768",
    pk: 1184,
    sk: 2400,
    ct: 1088,
    generateKeyPair: generateMlKem768KeyPair,
    deriveKeyPair: deriveMlKem768KeyPair,
    expandPrivateKey: expandMlKem768PrivateKey,
    createEncapsulator: createMlKem768Encapsulator,
    createDecapsulator: createMlKem768Decapsulator,
    generateDecapsulator: generateMlKem768Decapsulator,
  },
  "ML-KEM-1024": {
    name: "ML-KEM-1024",
    size: "1024",
    pk: 1568,
    sk: 3168,
    ct: 1568,
    generateKeyPair: generateMlKem1024KeyPair,
    deriveKeyPair: deriveMlKem1024KeyPair,
    expandPrivateKey: expandMlKem1024PrivateKey,
    createEncapsulator: createMlKem1024Encapsulator,
    createDecapsulator: createMlKem1024Decapsulator,
    generateDecapsulator: generateMlKem1024Decapsulator,
  },
};

/** Without the Web Cryptography API: this implementation only. */
export const JS: MlKemCreateOptions = { useWebCrypto: false };

export function parseKAT(data: string) {
  const textByLine = data.trim().split("\n");
  const parsed: { [label: string]: Uint8Array[] } = {};

  for (let i = 0; i < textByLine.length; i++) {
    const [label, hexValue] = textByLine[i].split(" = ");
    if (label === "count") continue;
    const value = hexToBytes(hexValue);
    if (parsed[label]) {
      parsed[label].push(value);
    } else {
      parsed[label] = [value];
    }
  }

  return parsed;
}

/**
 * Following functions are imported from noble-hashes (https://github.com/paulmillr/noble-hashes).
 *
 * noble-hashes - MIT License (c) 2022 Paul Miller (paulmillr.com)
 *
 * The original file is located at:
 * https://github.com/paulmillr/noble-hashes/blob/4e358a46d682adfb005ae6314ec999f2513086b9/test/utils.ts
 */

// Everything except undefined, string, Uint8Array
// deno-lint-ignore no-explicit-any
const TYPE_TEST_BASE: any[] = [
  null,
  [1, 2, 3],
  { a: 1, b: 2, c: 3 },
  NaN,
  0.1234,
  1.0000000000001,
  10e9999,
  new Uint32Array([1, 2, 3]),
  100n,
  new Set([1, 2, 3]),
  new Map([["aa", "bb"]]),
  new Uint8ClampedArray([1, 2, 3]),
  new Int16Array([1, 2, 3]),
  new Float32Array([1]),
  new BigInt64Array([1n, 2n, 3n]),
  new ArrayBuffer(100),
  new DataView(new ArrayBuffer(100)),
  { constructor: { name: "Uint8Array" }, length: "1e30" },
  () => {},
  async () => {},
  class Test {},
  Symbol.for("a"),
  new Proxy(new Uint8Array(), {
    get(t, p, r) {
      if (p === "isProxy") return true;
      return Reflect.get(t, p, r);
    },
  }),
];

// deno-lint-ignore no-explicit-any
const TYPE_TEST_OPT: any[] = [
  "",
  new Uint8Array(),
  new (class Test {})(),
  class Test {},
  () => {},
  0,
  0.1234,
  NaN,
  null,
];

// deno-lint-ignore no-explicit-any
const TYPE_TEST_NOT_BOOL: any[] = [false, true];
// deno-lint-ignore no-explicit-any
const TYPE_TEST_NOT_BYTES: any[] = [
  "",
  "test",
  "1",
  new Uint8Array([]),
  new Uint8Array([1, 2, 3]),
];
// deno-lint-ignore no-explicit-any
const TYPE_TEST_NOT_HEX: any[] = [
  "0xbe",
  " 1 2 3 4 5",
  "010203040x",
  "abcdefgh",
  "1 2 3 4 5 ",
  "bee",
  new String("1234"),
];
const TYPE_TEST_NOT_INT = [-0.0, 0, 1];

export const TYPE_TEST = {
  int: TYPE_TEST_BASE.concat(TYPE_TEST_NOT_BOOL, TYPE_TEST_NOT_BYTES),
  bytes: TYPE_TEST_BASE.concat(TYPE_TEST_NOT_INT, TYPE_TEST_NOT_BOOL),
  boolean: TYPE_TEST_BASE.concat(TYPE_TEST_NOT_INT, TYPE_TEST_NOT_BYTES),
  hex: TYPE_TEST_BASE.concat(
    TYPE_TEST_NOT_INT,
    TYPE_TEST_NOT_BOOL,
    TYPE_TEST_NOT_HEX,
  ),
  opts: TYPE_TEST_OPT,
  hash: TYPE_TEST_BASE.concat(
    TYPE_TEST_NOT_BOOL,
    TYPE_TEST_NOT_INT,
    TYPE_TEST_NOT_BYTES,
    TYPE_TEST_OPT,
  ),
};

export const repeat = (buf: Uint8Array, len: number) => {
  // too slow: Uint8Array.from({ length: len * buf.length }, (_, i) => buf[i % buf.length]);
  const out = new Uint8Array(len * buf.length);
  for (let i = 0; i < len; i++) out.set(buf, i * buf.length);
  return out;
};
