import type {
  MlKemCreateOptions,
  MlKemDecapsulatorInterface,
  MlKemEncapsulatorInterface,
} from "../mod.ts";

type Op = "encapsulateBits" | "decapsulateBits";
type Fn = (...args: unknown[]) => Promise<unknown>;

const CT_SIZE: Record<string, number> = {
  "ML-KEM-512": 768,
  "ML-KEM-768": 1088,
  "ML-KEM-1024": 1568,
};

// Whether the package takes the result, as it falls back for another size.
function accepted(op: Op, alg: unknown, res: unknown): boolean {
  if (op === "decapsulateBits") {
    return (res as ArrayBuffer | undefined)?.byteLength === 32;
  }
  const r = res as
    | { ciphertext?: ArrayBuffer; sharedKey?: ArrayBuffer }
    | undefined;
  return r?.sharedKey?.byteLength === 32 &&
    r.ciphertext?.byteLength === CT_SIZE[(alg as Algorithm)?.name];
}

// The calls which the Web Cryptography API completed. A call returns the
// promise of the runtime as it is, so that counting does not delay it.
const completed: Record<Op, number> = {
  encapsulateBits: 0,
  decapsulateBits: 0,
};
const proto = globalThis.SubtleCrypto?.prototype as unknown as
  | Partial<Record<Op, Fn>>
  | undefined;
for (const op of Object.keys(completed) as Op[]) {
  const original = proto?.[op];
  if (proto === undefined || typeof original !== "function") continue;
  proto[op] = function (this: SubtleCrypto, ...args: unknown[]) {
    const res = original.apply(this, args);
    res.then((r) => {
      if (accepted(op, args[0], r)) completed[op]++;
    }, () => {});
    return res;
  };
}

/** What the benches of this package are run with. */
export interface Variant {
  readonly name: string;
  readonly opts: MlKemCreateOptions;
  /**
   * To be called before what is measured. The function which it returns
   * throws unless the Web Cryptography API has done each of `ops` once
   * since, so that a fallback is never reported as "mlkem-webcrypto".
   */
  watch(...ops: Op[]): () => void;
}

const JS: Variant = {
  name: "mlkem",
  opts: { useWebCrypto: false },
  watch: () => () => {},
};

const WEBCRYPTO: Variant = {
  name: "mlkem-webcrypto",
  opts: { useWebCrypto: true },
  watch(...ops: Op[]) {
    const before = ops.map((op) => completed[op]);
    return () => {
      ops.forEach((op, i) => {
        if (completed[op] !== before[i] + 1) {
          throw new Error(`${op} fell back to the TypeScript implementation`);
        }
      });
    };
  },
};

/** The functions of a parameter set. */
export interface Kem {
  generateDecapsulator(
    opts?: MlKemCreateOptions,
  ): Promise<[Uint8Array, MlKemDecapsulatorInterface]>;
  createEncapsulator(
    pk: Uint8Array,
    opts?: MlKemCreateOptions,
  ): Promise<MlKemEncapsulatorInterface>;
}

async function isNative(fn: () => Promise<unknown>, op: Op): Promise<boolean> {
  const before = completed[op];
  await fn();
  return completed[op] === before + 1;
}

/**
 * The variants to measure each operation with: "mlkem-webcrypto" only where
 * the Web Cryptography API does the operation here.
 */
export async function variantsOf(
  kem: Kem,
): Promise<{ encap: Variant[]; decap: Variant[]; all: Variant[] }> {
  const [pk, recipient] = await kem.generateDecapsulator(WEBCRYPTO.opts);
  const sender = await kem.createEncapsulator(pk, WEBCRYPTO.opts);
  let ct: Uint8Array = new Uint8Array(0);
  const encap = await isNative(async () => {
    [ct] = await sender.encap();
  }, "encapsulateBits");
  const decap = await isNative(() => recipient.decap(ct), "decapsulateBits");
  recipient.destroy();
  const select = (native: boolean) => native ? [JS, WEBCRYPTO] : [JS];
  return {
    encap: select(encap),
    decap: select(decap),
    all: select(encap && decap),
  };
}
