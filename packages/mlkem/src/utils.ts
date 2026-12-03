import { shake256 } from "./deps.ts";

export function byte(n: number): number {
  return n & 0xFF;
}

export function int16(n: number): number {
  return (n << 16) >> 16;
}

export function uint16(n: number): number {
  return n & 0xFFFF;
}

export function int32(n: number): number {
  return n | 0;
}

// any bit operations to be done in uint32 must have >>> 0
// javascript calculates bitwise in SIGNED 32 bit so you need to convert
export function uint32(n: number): number {
  return n >>> 0;
}

/**
 * compares two arrays
 * @returns 1 if they are the same or 0 if not
 */
export function constantTimeCompare(x: Uint8Array, y: Uint8Array): number {
  // check array lengths
  if (x.length != y.length) {
    return 0;
  }
  let v = 0;
  for (let i = 0; i < x.length; i++) {
    v |= x[i] ^ y[i];
  }
  // constantTimeByteEq
  let z = (~v) & 0xFF;
  z &= z >> 4;
  z &= z >> 2;
  z &= z >> 1;
  return z & 1;
}

export function equalUint8Array(x: Uint8Array, y: Uint8Array) {
  if (x.length != y.length) {
    return false;
  }
  for (let i = 0; i < x.length; i++) {
    if (x[i] !== y[i]) {
      return false;
    }
  }
  return true;
}

// prf provides a pseudo-random function (PRF) which returns
// a byte array of length `l`, using the provided key and nonce
// to instantiate the PRF's underlying hash function.
export function prf(len: number, seed: Uint8Array, nonce: number): Uint8Array {
  return shake256.create({ dkLen: len }).update(seed).update(
    new Uint8Array([nonce]),
  ).digest();
}

// byteopsLoad24 returns a 32-bit unsigned integer loaded from byte x at offset o.
export function byteopsLoad24(x: Uint8Array, o: number = 0): number {
  return x[o] | (x[o + 1] << 8) | (x[o + 2] << 16);
}

// byteopsLoad32 returns a 32-bit unsigned integer loaded from byte x at offset o.
export function byteopsLoad32(x: Uint8Array, o: number = 0): number {
  return (x[o] | (x[o + 1] << 8) | (x[o + 2] << 16) | (x[o + 3] << 24)) >>>
    0;
}

// The getters of %TypedArray%.prototype, which a value or a subclass of
// Uint8Array cannot override, and which also work across realms.
const typedArrayName = /* @__PURE__ */ (() =>
  Object.getOwnPropertyDescriptor(
    Object.getPrototypeOf(Uint8Array.prototype),
    Symbol.toStringTag,
  )!.get as (this: unknown) => string | undefined)();
const typedArrayByteLength =
  /* @__PURE__ */ (() =>
    Object.getOwnPropertyDescriptor(
      Object.getPrototypeOf(Uint8Array.prototype),
      "byteLength",
    )!.get as (this: unknown) => number)();

/** The number of the elements which a Uint8Array really has. */
export function byteLengthOf(value: Uint8Array): number {
  return typedArrayByteLength.call(value);
}

/** Asserts that an argument is a Uint8Array. */
export function assertBytes(value: unknown, name: string): void {
  if (typedArrayName.call(value) !== "Uint8Array") {
    throw new Error(`${name} must be a Uint8Array`);
  }
}

/**
 * Copies a Uint8Array to a plain Uint8Array of its own buffer, which does not
 * change while it is in use.
 */
export function copyBytes(value: Uint8Array): Uint8Array {
  return new Uint8Array(value);
}

export function getCrypto(): Crypto {
  if (globalThis.crypto === undefined) {
    throw new Error("Web Crypto API is not available");
  }
  return globalThis.crypto;
}
