/*
 * The pseudorandom generator of the sampler: ChaCha20, seeded from SHAKE256.
 *
 * This is a port of rng.c of the reference implementation of Falcon
 * (round 3), which is under the MIT license:
 *
 * Copyright (c) 2017-2019  Falcon Project
 * Author: Thomas Pornin <thomas.pornin@nccgroup.com>
 *
 * It is the generator which the Known Answer Test values are defined with.
 */

import type { Keccak } from "./deps.ts";

const BUF_LEN = 512;

/** @internal */
export class Prng {
  private _buf = new Uint8Array(BUF_LEN);
  private _ptr = 0;
  /** The key (8 words), the nonce (4 words) and the block counter. */
  private _state = new Uint32Array(14);
  private _w = new Uint32Array(16);

  /** @param src A SHAKE256 instance which is squeezed for the seed. */
  constructor(src: Keccak) {
    const tmp = new Uint8Array(56);
    src.writeIntoUnsafe(tmp);
    const view = new DataView(tmp.buffer);
    for (let i = 0; i < 14; i++) {
      this._state[i] = view.getUint32(i << 2, true);
    }
    tmp.fill(0);
    this._refill();
  }

  /** Erases the state. */
  destroy(): void {
    this._buf.fill(0);
    this._state.fill(0);
    this._w.fill(0);
  }

  private _refill(): void {
    const st = this._state;
    const w = this._w;
    const buf = this._buf;
    // The 64-bit block counter.
    let ccLo = st[12];
    let ccHi = st[13];
    for (let u = 0; u < 8; u++) {
      w[0] = 0x61707865;
      w[1] = 0x3320646e;
      w[2] = 0x79622d32;
      w[3] = 0x6b206574;
      for (let v = 0; v < 12; v++) {
        w[v + 4] = st[v];
      }
      w[14] ^= ccLo;
      w[15] ^= ccHi;
      for (let i = 0; i < 10; i++) {
        qround(w, 0, 4, 8, 12);
        qround(w, 1, 5, 9, 13);
        qround(w, 2, 6, 10, 14);
        qround(w, 3, 7, 11, 15);
        qround(w, 0, 5, 10, 15);
        qround(w, 1, 6, 11, 12);
        qround(w, 2, 7, 8, 13);
        qround(w, 3, 4, 9, 14);
      }
      w[0] += 0x61707865;
      w[1] += 0x3320646e;
      w[2] += 0x79622d32;
      w[3] += 0x6b206574;
      for (let v = 4; v < 14; v++) {
        w[v] += st[v - 4];
      }
      w[14] += st[10] ^ ccLo;
      w[15] += st[11] ^ ccHi;
      ccLo = (ccLo + 1) >>> 0;
      if (ccLo === 0) {
        ccHi = (ccHi + 1) >>> 0;
      }
      // The eight blocks are interleaved, word by word.
      for (let v = 0; v < 16; v++) {
        const x = w[v];
        const o = (u << 2) + (v << 5);
        buf[o] = x;
        buf[o + 1] = x >>> 8;
        buf[o + 2] = x >>> 16;
        buf[o + 3] = x >>> 24;
      }
    }
    st[12] = ccLo;
    st[13] = ccHi;
    this._ptr = 0;
  }

  /**
   * Draws 8 octets, and returns the low 24 bits, the next 24 bits and the
   * high 16 bits of the little-endian 64-bit value in `out`.
   */
  getU64(out: Uint32Array): void {
    let u = this._ptr;
    // The rest of the buffer is dropped if less than 9 octets remain.
    if (u >= BUF_LEN - 9) {
      this._refill();
      u = 0;
    }
    this._ptr = u + 8;
    const buf = this._buf;
    out[0] = buf[u] | (buf[u + 1] << 8) | (buf[u + 2] << 16);
    out[1] = buf[u + 3] | (buf[u + 4] << 8) | (buf[u + 5] << 16);
    out[2] = buf[u + 6] | (buf[u + 7] << 8);
  }

  /** Draws an octet. */
  getU8(): number {
    const v = this._buf[this._ptr++];
    if (this._ptr === BUF_LEN) {
      this._refill();
    }
    return v;
  }
}

function qround(
  s: Uint32Array,
  a: number,
  b: number,
  c: number,
  d: number,
): void {
  let x: number;
  s[a] += s[b];
  x = s[d] ^ s[a];
  s[d] = (x << 16) | (x >>> 16);
  s[c] += s[d];
  x = s[b] ^ s[c];
  s[b] = (x << 12) | (x >>> 20);
  s[a] += s[b];
  x = s[d] ^ s[a];
  s[d] = (x << 8) | (x >>> 24);
  s[c] += s[d];
  x = s[b] ^ s[c];
  s[b] = (x << 7) | (x >>> 25);
}
