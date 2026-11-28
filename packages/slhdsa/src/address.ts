/**
 * The address ADRS (FIPS 205, Section 4.2), 32 octets:
 *
 *   layer address (4) || tree address (12) || type (4) ||
 *   key pair address (4) || chain address or tree height (4) ||
 *   hash address or tree index (4)
 *
 * All the words are big-endian. The words which a type does not use are zero.
 */
export const ADRS_SIZE = 32;

export const WOTS_HASH = 0;
export const WOTS_PK = 1;
export const TREE = 2;
export const FORS_TREE = 3;
export const FORS_ROOTS = 4;
export const WOTS_PRF = 5;
export const FORS_PRF = 6;

function set32(adrs: Uint8Array, offset: number, value: number): void {
  adrs[offset] = value >>> 24;
  adrs[offset + 1] = value >>> 16;
  adrs[offset + 2] = value >>> 8;
  adrs[offset + 3] = value;
}

export function setLayer(adrs: Uint8Array, layer: number): void {
  set32(adrs, 0, layer);
}

/**
 * Sets the tree address, which has at most 64 bits, given as two unsigned
 * 32-bit halves. The four most significant octets of the field stay zero.
 */
export function setTree(adrs: Uint8Array, hi: number, lo: number): void {
  set32(adrs, 8, hi);
  set32(adrs, 12, lo);
}

/** Sets the type, and clears the three words after it. */
export function setTypeAndClear(adrs: Uint8Array, type: number): void {
  set32(adrs, 16, type);
  adrs.fill(0, 20);
}

export function setKeyPair(adrs: Uint8Array, index: number): void {
  set32(adrs, 20, index);
}

export function setChain(adrs: Uint8Array, index: number): void {
  set32(adrs, 24, index);
}

export function setHash(adrs: Uint8Array, index: number): void {
  set32(adrs, 28, index);
}

export function setTreeHeight(adrs: Uint8Array, height: number): void {
  set32(adrs, 24, height);
}

export function setTreeIndex(adrs: Uint8Array, index: number): void {
  set32(adrs, 28, index);
}

/**
 * Makes `dst` the address of another type for the same key pair as `src`:
 * the layer, the tree and the key pair addresses are copied, and the other
 * words are cleared.
 */
export function deriveAddress(
  dst: Uint8Array,
  src: Uint8Array,
  type: number,
): void {
  dst.set(src);
  set32(dst, 16, type);
  dst.fill(0, 24);
}
