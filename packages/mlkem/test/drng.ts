import { shake128 } from "../src/deps.ts";

/**
 * Runs `fn` with `crypto.getRandomValues` replaced by a SHAKE128 stream, as
 * the accumulated vectors of pq-crystals/kyber need. `random` draws from the
 * same stream.
 */
export async function withDeterministicRandom(
  fn: (random: (n: number) => Uint8Array) => Promise<void>,
): Promise<void> {
  const stream = shake128.create({});
  const random = (n: number) => {
    const out = new Uint8Array(n);
    stream.xofInto(out);
    return out;
  };
  const proto = Object.getPrototypeOf(globalThis.crypto);
  const original = proto.getRandomValues;
  proto.getRandomValues = function (buffer: Uint8Array) {
    if (!(buffer instanceof Uint8Array)) throw new Error("Unsupported");
    stream.xofInto(buffer);
    return buffer;
  };
  try {
    await fn(random);
  } finally {
    proto.getRandomValues = original;
  }
}
