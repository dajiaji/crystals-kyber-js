/**
 * The getter of %TypedArray%.prototype[Symbol.toStringTag], which returns the
 * built-in type name of a typed array and undefined for anything else. Unlike
 * `instanceof` or `constructor.name`, it also identifies a Uint8Array, or an
 * instance of its subclass, which was created in another realm (an iframe or
 * node:vm), and it cannot be overridden by the value.
 */
const typedArrayName = /* @__PURE__ */ (() =>
  Object.getOwnPropertyDescriptor(
    Object.getPrototypeOf(Uint8Array.prototype),
    Symbol.toStringTag,
  )!.get as (this: unknown) => string | undefined)();

/**
 * %TypedArray%.prototype.keys, used only for the validation which it does
 * before anything else: it throws a TypeError for a typed array which has lost
 * its elements. It neither reads nor writes the elements.
 */
const typedArrayKeys =
  /* @__PURE__ */ (() =>
    Object.getPrototypeOf(Uint8Array.prototype).keys as (
      this: unknown,
    ) => unknown)();

/**
 * The getter of %TypedArray%.prototype.byteLength. Unlike the property of the
 * value, it cannot be overridden by a subclass of Uint8Array, so it gives the
 * number of the elements which are really there.
 */
const typedArrayByteLength =
  /* @__PURE__ */ (() =>
    Object.getOwnPropertyDescriptor(
      Object.getPrototypeOf(Uint8Array.prototype),
      "byteLength",
    )!.get as (this: unknown) => number)();

/**
 * The number of the elements which a Uint8Array really has, whatever
 * `byteLength` a subclass of it reports. The length of a key, a seed or a
 * signature is validated with it, as the elements are what is copied and
 * read afterwards.
 */
export function byteLengthOf(value: Uint8Array): number {
  return typedArrayByteLength.call(value);
}

/**
 * Copies a Uint8Array to a plain Uint8Array of its own buffer, which has the
 * elements which were there when it was called, whatever is done with the
 * original afterwards.
 */
export function copyBytes(value: Uint8Array): Uint8Array {
  return new Uint8Array(value);
}

/**
 * Asserts that an argument is a Uint8Array which still has its elements.
 *
 * Another type such as ArrayBuffer has `byteLength` but no elements to read,
 * so it would be hashed as empty. The same holds for a Uint8Array whose buffer
 * was detached, e.g. transferred to a worker, or resized so that the view is
 * out of bounds: its length is 0, so a message or a context string would be
 * signed or verified as an empty one. A genuine empty Uint8Array is valid.
 */
export function assertBytes(value: unknown, name: string): void {
  if (typedArrayName.call(value) !== "Uint8Array") {
    throw new Error(`${name} must be a Uint8Array`);
  }
  if (typedArrayByteLength.call(value) === 0) {
    try {
      typedArrayKeys.call(value);
    } catch {
      throw new Error(`${name} must not be detached or out of bounds`);
    }
  }
}

/** The Web Cryptography API of the runtime, which gives the random values. */
export function getCrypto(): Crypto {
  if (globalThis.crypto === undefined) {
    throw new Error("Web Crypto API is not available");
  }
  return globalThis.crypto;
}
