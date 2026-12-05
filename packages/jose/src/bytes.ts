// This module has nothing but function declarations, so that a bundler drops
// what an application does not use without having to prove that an
// expression at the top level has no side effect.

/**
 * Returns the number of the elements of a Uint8Array, or -1 for anything
 * else.
 *
 * Both are read with the getters of %TypedArray%.prototype rather than from
 * the value. Unlike `instanceof`, they identify a Uint8Array which was
 * created in another realm (an iframe or node:vm), and a subclass cannot
 * override them, so the number is the one of the elements which are really
 * there. Another type such as ArrayBuffer has `byteLength` but no elements to
 * read, so it would be encoded as zeros.
 */
export function sizeOfBytes(value: unknown): number {
  const proto = Object.getPrototypeOf(Uint8Array.prototype);
  const get = (name: string | symbol): unknown =>
    Object.getOwnPropertyDescriptor(proto, name)!.get!.call(value);
  return get(Symbol.toStringTag) === "Uint8Array"
    ? get("length") as number
    : -1;
}
