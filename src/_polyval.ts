/**
 * GHash from AES-GCM and its little-endian "mirror image" Polyval from AES-SIV.
 *
 * Implemented in terms of GHash with conversion function for keys.
 * GCM GHASH from
 * {@link https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-38d.pdf | NIST SP800-38d},
 * SIV from
 * {@link https://www.rfc-editor.org/rfc/rfc8452 | RFC 8452}.
 *
 * GHASH   modulo: x^128 + x^7   + x^2   + x     + 1
 * POLYVAL modulo: x^128 + x^127 + x^126 + x^121 + 1
 *
 * Uses a 2-tier flat word-striped table layout (4 x Int32Array):
 * - Small inputs (<= 512B): 2-table 4-bit Shoup (512B total, fast init, 8-bit shift/reduce).
 * - Larger inputs (> 512B): Quarter-M8 (4 x 256 entries = 16KB, fits in L1D, 32-bit word-shift
 *   reduction modulo x^128 + x^7 + x^2 + x + 1 with zero reduction table lookups).
 *
 * @module
 */
import {
  abytes,
  aexists,
  anumber,
  aoutput,
  clean,
  copyBytes,
  type CMac,
  type IHash2,
} from './utils.ts';

const BLOCK_SIZE = 16;
// Threshold in bytes for promoting from 512B 4-bit Shoup to 16KB Quarter-M8.
const BIG_THRESHOLD = 512;

// Precomputed 8-bit GHASH reduction table (pre-shifted into the top 16 bits of word 0)
// for the 4-bit 2-table Shoup tier. Each byte c represents c(x)*x^120; multiplying by x^8
// reduces modulo x^128 + x^7 + x^2 + x + 1 (0xe1 in bit-reflected byte order).
const R8 = /* @__PURE__ */ (() => {
  const t = new Int32Array(256);
  for (let i = 0; i < 256; i++) {
    let r = 0;
    for (let b = 0; b < 8; b++) if (i & (1 << b)) r ^= 0xe1000000 >>> (7 - b);
    t[i] = r;
  }
  return t;
})();

// Shared module-level 16KB scratch tables for synchronous one-shot MACs (ghash/polyval)
// and fused AEAD paths (gcm/gcmsiv). Module-level const TypedArrays let V8 TurboFan and
// JSC FTL specialize backing-store pointers and static lengths; callers always wipe in `finally`.
const W0 = /* @__PURE__ */ new Int32Array(1024);
const W1 = /* @__PURE__ */ new Int32Array(1024);
const W2 = /* @__PURE__ */ new Int32Array(1024);
const W3 = /* @__PURE__ */ new Int32Array(1024);
const ST = /* @__PURE__ */ new Int32Array(4);
const PAD = /* @__PURE__ */ new Uint8Array(BLOCK_SIZE);

const be32 = (b: Uint8Array, i: number): number =>
  (b[i] << 24) | (b[i + 1] << 16) | (b[i + 2] << 8) | b[i + 3];
const rbe32 = (b: Uint8Array, i: number): number =>
  (b[i + 3] << 24) | (b[i + 2] << 16) | (b[i + 1] << 8) | b[i];
const putBE32 = (o: Uint8Array, off: number, v: number): void => {
  o[off] = v >>> 24;
  o[off + 1] = v >>> 16;
  o[off + 2] = v >>> 8;
  o[off + 3] = v;
};

// Branchless binary-tree table construction for `tables` consecutive `bits`-wide subtables.
// Subtable t stores multiples of H * x^(t * bits) .. H * x^((t + 1) * bits - 1) in BE word order.
function fillTables(
  w0: Int32Array,
  w1: Int32Array,
  w2: Int32Array,
  w3: Int32Array,
  tables: number,
  bits: number,
  h0: number,
  h1: number,
  h2: number,
  h3: number
): void {
  const n = 1 << bits;
  for (let t = 0; t < tables; t++) {
    const off = t * n;
    w0[off] = 0;
    w1[off] = 0;
    w2[off] = 0;
    w3[off] = 0;
    // Populate single-bit entries: bit (n/2) is x^0 in GHASH bit-reflected order.
    for (let bit = n >>> 1; bit >= 1; bit >>>= 1) {
      const idx = off + bit;
      w0[idx] = h0;
      w1[idx] = h1;
      w2[idx] = h2;
      w3[idx] = h3;
      // NIST SP 800-38D §6.3 doubling: right-shift 128-bit BE state by 1 and XOR R = 0xe1 || 0^120.
      const m = -(h3 & 1);
      h3 = (h3 >>> 1) | (h2 << 31);
      h2 = (h2 >>> 1) | (h1 << 31);
      h1 = (h1 >>> 1) | (h0 << 31);
      h0 = (h0 >>> 1) ^ (0xe1000000 & m);
    }
    // Fill all remaining linear combinations branchlessly: T[i + j] = T[i] ^ T[j].
    for (let i = 2; i < n; i <<= 1) {
      const bi = off + i;
      const b0 = w0[bi];
      const b1 = w1[bi];
      const b2 = w2[bi];
      const b3 = w3[bi];
      for (let j = 1; j < i; j++) {
        const ji = off + j;
        const di = bi + j;
        w0[di] = b0 ^ w0[ji];
        w1[di] = b1 ^ w1[ji];
        w2[di] = b2 ^ w2[ji];
        w3[di] = b3 ^ w3[ji];
      }
    }
  }
}

// Single-block multiplication in BE word order for either 4-bit 2-table Shoup (`big=false`,
// 32 entries) or Quarter-M8 (`big=true`, 1024 entries). Writes result into `ST[0..3]`.
function mulBlock(
  w0: Int32Array,
  w1: Int32Array,
  w2: Int32Array,
  w3: Int32Array,
  big: boolean,
  s0: number,
  s1: number,
  s2: number,
  s3: number
): void {
  let z0 = 0;
  let z1 = 0;
  let z2 = 0;
  let z3 = 0;
  for (let wi = 3; wi >= 0; wi--) {
    let w = wi === 3 ? s3 : wi === 2 ? s2 : wi === 1 ? s1 : s0;
    if (big) {
      if (wi < 3) {
        // Multiply (z0..z3) by x^32 mod (x^128 + x^7 + x^2 + x + 1):
        // words shift right by 1 whole word and z3 folds into z0 and z1.
        const a = z3;
        z3 = z2;
        z2 = z1;
        z1 = z0 ^ (a << 31) ^ (a << 30) ^ (a << 25);
        z0 = a ^ (a >>> 1) ^ (a >>> 2) ^ (a >>> 7);
      }
      const i0 = w >>> 24;
      const i1 = ((w >>> 16) & 0xff) + 256;
      const i2 = ((w >>> 8) & 0xff) + 512;
      const i3 = (w & 0xff) + 768;
      z0 ^= w0[i0] ^ w0[i1] ^ w0[i2] ^ w0[i3];
      z1 ^= w1[i0] ^ w1[i1] ^ w1[i2] ^ w1[i3];
      z2 ^= w2[i0] ^ w2[i1] ^ w2[i2] ^ w2[i3];
      z3 ^= w3[i0] ^ w3[i1] ^ w3[i2] ^ w3[i3];
    } else {
      for (let k = 0; k < 4; k++) {
        const r = R8[z3 & 0xff];
        z3 = (z3 >>> 8) | (z2 << 24);
        z2 = (z2 >>> 8) | (z1 << 24);
        z1 = (z1 >>> 8) | (z0 << 24);
        z0 = (z0 >>> 8) ^ r;
        const hi = (w >>> 4) & 0xf;
        const lo = (w & 0xf) + 16;
        z0 ^= w0[hi] ^ w0[lo];
        z1 ^= w1[hi] ^ w1[lo];
        z2 ^= w2[hi] ^ w2[lo];
        z3 ^= w3[hi] ^ w3[lo];
        w >>>= 8;
      }
    }
  }
  ST[0] = z0;
  ST[1] = z1;
  ST[2] = z2;
  ST[3] = z3;
}

// Fast unrolled Quarter-M8 bulk loop directly against module-level `W0..W3`.
// Separating forward (GHASH) and byte-reversed (POLYVAL) loops avoids per-block branching
// inside the hot loop while keeping code compact.
// prettier-ignore
function qm8ScratchBlocks(data: Uint8Array, fullBytes: number, rev: boolean): void {
  let s0 = ST[0], s1 = ST[1], s2 = ST[2], s3 = ST[3];
  if (!rev) {
    for (let p = 0; p < fullBytes; p += 16) {
      let i0 = (s3 >>> 24) ^ data[p + 12], i1 = (((s3 >>> 16) ^ data[p + 13]) & 0xff) + 256;
      let i2 = (((s3 >>> 8) ^ data[p + 14]) & 0xff) + 512, i3 = ((s3 ^ data[p + 15]) & 0xff) + 768;
      let z0 = W0[i0] ^ W0[i1] ^ W0[i2] ^ W0[i3], z1 = W1[i0] ^ W1[i1] ^ W1[i2] ^ W1[i3];
      let z2 = W2[i0] ^ W2[i1] ^ W2[i2] ^ W2[i3], z3 = W3[i0] ^ W3[i1] ^ W3[i2] ^ W3[i3];
      let a = z3; z3 = z2; z2 = z1; z1 = z0 ^ (a << 31) ^ (a << 30) ^ (a << 25); z0 = a ^ (a >>> 1) ^ (a >>> 2) ^ (a >>> 7);
      i0 = (s2 >>> 24) ^ data[p + 8]; i1 = (((s2 >>> 16) ^ data[p + 9]) & 0xff) + 256;
      i2 = (((s2 >>> 8) ^ data[p + 10]) & 0xff) + 512; i3 = ((s2 ^ data[p + 11]) & 0xff) + 768;
      z0 ^= W0[i0] ^ W0[i1] ^ W0[i2] ^ W0[i3]; z1 ^= W1[i0] ^ W1[i1] ^ W1[i2] ^ W1[i3];
      z2 ^= W2[i0] ^ W2[i1] ^ W2[i2] ^ W2[i3]; z3 ^= W3[i0] ^ W3[i1] ^ W3[i2] ^ W3[i3];
      a = z3; z3 = z2; z2 = z1; z1 = z0 ^ (a << 31) ^ (a << 30) ^ (a << 25); z0 = a ^ (a >>> 1) ^ (a >>> 2) ^ (a >>> 7);
      i0 = (s1 >>> 24) ^ data[p + 4]; i1 = (((s1 >>> 16) ^ data[p + 5]) & 0xff) + 256;
      i2 = (((s1 >>> 8) ^ data[p + 6]) & 0xff) + 512; i3 = ((s1 ^ data[p + 7]) & 0xff) + 768;
      z0 ^= W0[i0] ^ W0[i1] ^ W0[i2] ^ W0[i3]; z1 ^= W1[i0] ^ W1[i1] ^ W1[i2] ^ W1[i3];
      z2 ^= W2[i0] ^ W2[i1] ^ W2[i2] ^ W2[i3]; z3 ^= W3[i0] ^ W3[i1] ^ W3[i2] ^ W3[i3];
      a = z3; z3 = z2; z2 = z1; z1 = z0 ^ (a << 31) ^ (a << 30) ^ (a << 25); z0 = a ^ (a >>> 1) ^ (a >>> 2) ^ (a >>> 7);
      i0 = (s0 >>> 24) ^ data[p]; i1 = (((s0 >>> 16) ^ data[p + 1]) & 0xff) + 256;
      i2 = (((s0 >>> 8) ^ data[p + 2]) & 0xff) + 512; i3 = ((s0 ^ data[p + 3]) & 0xff) + 768;
      s0 = z0 ^ W0[i0] ^ W0[i1] ^ W0[i2] ^ W0[i3]; s1 = z1 ^ W1[i0] ^ W1[i1] ^ W1[i2] ^ W1[i3];
      s2 = z2 ^ W2[i0] ^ W2[i1] ^ W2[i2] ^ W2[i3]; s3 = z3 ^ W3[i0] ^ W3[i1] ^ W3[i2] ^ W3[i3];
    }
  } else {
    for (let p = 0; p < fullBytes; p += 16) {
      let i0 = (s3 >>> 24) ^ data[p + 3], i1 = (((s3 >>> 16) ^ data[p + 2]) & 0xff) + 256;
      let i2 = (((s3 >>> 8) ^ data[p + 1]) & 0xff) + 512, i3 = ((s3 ^ data[p]) & 0xff) + 768;
      let z0 = W0[i0] ^ W0[i1] ^ W0[i2] ^ W0[i3], z1 = W1[i0] ^ W1[i1] ^ W1[i2] ^ W1[i3];
      let z2 = W2[i0] ^ W2[i1] ^ W2[i2] ^ W2[i3], z3 = W3[i0] ^ W3[i1] ^ W3[i2] ^ W3[i3];
      let a = z3; z3 = z2; z2 = z1; z1 = z0 ^ (a << 31) ^ (a << 30) ^ (a << 25); z0 = a ^ (a >>> 1) ^ (a >>> 2) ^ (a >>> 7);
      i0 = (s2 >>> 24) ^ data[p + 7]; i1 = (((s2 >>> 16) ^ data[p + 6]) & 0xff) + 256;
      i2 = (((s2 >>> 8) ^ data[p + 5]) & 0xff) + 512; i3 = ((s2 ^ data[p + 4]) & 0xff) + 768;
      z0 ^= W0[i0] ^ W0[i1] ^ W0[i2] ^ W0[i3]; z1 ^= W1[i0] ^ W1[i1] ^ W1[i2] ^ W1[i3];
      z2 ^= W2[i0] ^ W2[i1] ^ W2[i2] ^ W2[i3]; z3 ^= W3[i0] ^ W3[i1] ^ W3[i2] ^ W3[i3];
      a = z3; z3 = z2; z2 = z1; z1 = z0 ^ (a << 31) ^ (a << 30) ^ (a << 25); z0 = a ^ (a >>> 1) ^ (a >>> 2) ^ (a >>> 7);
      i0 = (s1 >>> 24) ^ data[p + 11]; i1 = (((s1 >>> 16) ^ data[p + 10]) & 0xff) + 256;
      i2 = (((s1 >>> 8) ^ data[p + 9]) & 0xff) + 512; i3 = ((s1 ^ data[p + 8]) & 0xff) + 768;
      z0 ^= W0[i0] ^ W0[i1] ^ W0[i2] ^ W0[i3]; z1 ^= W1[i0] ^ W1[i1] ^ W1[i2] ^ W1[i3];
      z2 ^= W2[i0] ^ W2[i1] ^ W2[i2] ^ W2[i3]; z3 ^= W3[i0] ^ W3[i1] ^ W3[i2] ^ W3[i3];
      a = z3; z3 = z2; z2 = z1; z1 = z0 ^ (a << 31) ^ (a << 30) ^ (a << 25); z0 = a ^ (a >>> 1) ^ (a >>> 2) ^ (a >>> 7);
      i0 = (s0 >>> 24) ^ data[p + 15]; i1 = (((s0 >>> 16) ^ data[p + 14]) & 0xff) + 256;
      i2 = (((s0 >>> 8) ^ data[p + 13]) & 0xff) + 512; i3 = ((s0 ^ data[p + 12]) & 0xff) + 768;
      s0 = z0 ^ W0[i0] ^ W0[i1] ^ W0[i2] ^ W0[i3]; s1 = z1 ^ W1[i0] ^ W1[i1] ^ W1[i2] ^ W1[i3];
      s2 = z2 ^ W2[i0] ^ W2[i1] ^ W2[i2] ^ W2[i3]; s3 = z3 ^ W3[i0] ^ W3[i1] ^ W3[i2] ^ W3[i3];
    }
  }
  ST[0] = s0; ST[1] = s1; ST[2] = s2; ST[3] = s3;
}

/**
 * Initializes the shared GHASH/POLYVAL scratch tables from four BE key words.
 * Callers MUST pair with `_ghashScratchWipe(wipeLen)` in a `finally` block.
 * @param h0 - BE key word 0.
 * @param h1 - BE key word 1.
 * @param h2 - BE key word 2.
 * @param h3 - BE key word 3.
 * @param totalLen - Expected total bytes to absorb (selects 512B vs 16KB tier).
 * @returns Number of entries per word-striped table to wipe in `_ghashScratchWipe`.
 */
export function _ghashScratchInit(
  h0: number,
  h1: number,
  h2: number,
  h3: number,
  totalLen: number
): number {
  ST[0] = 0;
  ST[1] = 0;
  ST[2] = 0;
  ST[3] = 0;
  const big = totalLen > BIG_THRESHOLD;
  fillTables(W0, W1, W2, W3, big ? 4 : 2, big ? 8 : 4, h0, h1, h2, h3);
  return big ? 1024 : 32;
}

/**
 * Resets the scratch accumulator `ST` to zero while keeping the initialized key tables.
 * Used by non-96-bit AES-GCM to reuse the same `H` table across `J0` and tag computation.
 */
export function _ghashScratchReset(): void {
  ST[0] = 0;
  ST[1] = 0;
  ST[2] = 0;
  ST[3] = 0;
}

/**
 * Absorbs a segment-padded byte array into the shared scratch state.
 * @param wipeLen - Tier marker returned by `_ghashScratchInit` (`32` or `1024`).
 * @param data - Input bytes to absorb.
 * @param rev - `false` for GHASH, `true` for POLYVAL (reverses each 16-byte block).
 */
export function _ghashScratchUpdate(wipeLen: number, data: Uint8Array, rev: boolean): void {
  const len = data.length;
  // No int32 bit ops on byte lengths: `len & ~15` truncates inputs >= 2 GiB.
  const full = len - (len % BLOCK_SIZE);
  if (full > 0) {
    if (wipeLen === 1024) {
      qm8ScratchBlocks(data, full, rev);
    } else {
      for (let p = 0; p < full; p += BLOCK_SIZE) {
        if (!rev) {
          mulBlock(
            W0,
            W1,
            W2,
            W3,
            false,
            ST[0] ^ be32(data, p),
            ST[1] ^ be32(data, p + 4),
            ST[2] ^ be32(data, p + 8),
            ST[3] ^ be32(data, p + 12)
          );
        } else {
          mulBlock(
            W0,
            W1,
            W2,
            W3,
            false,
            ST[0] ^ rbe32(data, p + 12),
            ST[1] ^ rbe32(data, p + 8),
            ST[2] ^ rbe32(data, p + 4),
            ST[3] ^ rbe32(data, p)
          );
        }
      }
    }
  }
  if (full < len) {
    PAD.fill(0);
    PAD.set(data.subarray(full));
    try {
      if (wipeLen === 1024) qm8ScratchBlocks(PAD, BLOCK_SIZE, rev);
      else if (!rev)
        mulBlock(
          W0,
          W1,
          W2,
          W3,
          false,
          ST[0] ^ be32(PAD, 0),
          ST[1] ^ be32(PAD, 4),
          ST[2] ^ be32(PAD, 8),
          ST[3] ^ be32(PAD, 12)
        );
      else
        mulBlock(
          W0,
          W1,
          W2,
          W3,
          false,
          ST[0] ^ rbe32(PAD, 12),
          ST[1] ^ rbe32(PAD, 8),
          ST[2] ^ rbe32(PAD, 4),
          ST[3] ^ rbe32(PAD, 0)
        );
    } finally {
      PAD.fill(0);
    }
  }
}

/**
 * Absorbs a single 16-byte block passed directly as four big-endian 32-bit words
 * (e.g., GCM / GCM-SIV length blocks) without intermediate buffer allocation.
 */
export function _ghashScratchWord(
  wipeLen: number,
  w0: number,
  w1: number,
  w2: number,
  w3: number
): void {
  mulBlock(W0, W1, W2, W3, wipeLen === 1024, ST[0] ^ w0, ST[1] ^ w1, ST[2] ^ w2, ST[3] ^ w3);
}

/**
 * Reads the current scratch accumulator words (in BE order) into a 4-element Int32Array
 * or XORs with an optional BE mask and serializes 16 bytes into `out[off..]`.
 */
export function _ghashScratchState(): Int32Array<ArrayBuffer> {
  return ST;
}

/**
 * Serializes `(ST ^ mask)` into `out[off..off+15]`.
 * @param out - Destination buffer.
 * @param off - Byte offset in `out`.
 * @param m0 - BE tag-mask word 0 (`0` for raw GHASH/POLYVAL).
 * @param m1 - BE tag-mask word 1.
 * @param m2 - BE tag-mask word 2.
 * @param m3 - BE tag-mask word 3.
 * @param rev - `true` to byte-reverse the 16-byte output (POLYVAL).
 */
export function _ghashScratchDigest(
  out: Uint8Array,
  off: number,
  m0: number,
  m1: number,
  m2: number,
  m3: number,
  rev: boolean
): void {
  putBE32(out, off, ST[0] ^ m0);
  putBE32(out, off + 4, ST[1] ^ m1);
  putBE32(out, off + 8, ST[2] ^ m2);
  putBE32(out, off + 12, ST[3] ^ m3);
  if (rev) out.subarray(off, off + BLOCK_SIZE).reverse();
}

/**
 * Wipes the shared scratch accumulator, padding buffer, and initialized table prefix.
 * @param wipeLen - Number of entries returned by `_ghashScratchInit`.
 */
export function _ghashScratchWipe(wipeLen: number): void {
  ST.fill(0);
  PAD.fill(0);
  W0.fill(0, 0, wipeLen);
  W1.fill(0, 0, wipeLen);
  W2.fill(0, 0, wipeLen);
  W3.fill(0, 0, wipeLen);
}

/**
 * `mulX_GHASH(ByteReverse(H))` from RFC 8452 Appendix A.
 * @param k mutated in place
 */
export function _toGHASHKey(k: Uint8Array): Uint8Array<ArrayBuffer> {
  // The input is the original POLYVAL key H; reverse() materializes
  // RFC 8452's `ByteReverse(H)` before the GHASH mulX step.
  k.reverse();
  const hiBit = k[15] & 1;
  // k >>= 1
  let carry = 0;
  for (let i = 0; i < k.length; i++) {
    const t = k[i];
    k[i] = (t >>> 1) | carry;
    carry = (t & 1) << 7;
  }
  k[0] ^= -hiBit & 0xe1; // if (hiBit) n ^= 0xe1000000000000000000000000000000;
  return k as Uint8Array<ArrayBuffer>;
}

/**
 * Incremental GHASH state for AES-GCM.
 * @param key - 16-byte GHASH key.
 * @param expectedLength - Expected message length for table sizing.
 * Chunking is segment-based, not hash-streaming: every `update()` call is zero-padded
 * to the next 16-byte boundary before it is absorbed. This matches the internal AES/GCM
 * use where AAD, payload, and length block are separate padded segments.
 * @example
 * Feeds one ciphertext block into an incremental GHASH state with a fresh hash key.
 *
 * ```ts
 * import { GHASH } from '@noble/ciphers/_polyval.js';
 * import { randomBytes } from '@noble/ciphers/utils.js';
 * const key = randomBytes(16);
 * const mac = new GHASH(key);
 * mac.update(new Uint8Array(16));
 * mac.digest();
 * ```
 */
export class GHASH implements IHash2 {
  readonly blockLen: number = BLOCK_SIZE;
  readonly outputLen: number = BLOCK_SIZE;
  protected s0 = 0;
  protected s1 = 0;
  protected s2 = 0;
  protected s3 = 0;
  protected finished = false;
  protected destroyed = false;
  protected rev = false;
  private h0: number;
  private h1: number;
  private h2: number;
  private h3: number;
  private w0: Int32Array;
  private w1: Int32Array;
  private w2: Int32Array;
  private w3: Int32Array;
  private big: boolean;
  private seen = 0;

  constructor(key: Uint8Array, expectedLength?: number) {
    abytes(key, 16, 'key');
    // Hint only sizes the table, so bytes or a coerced value here would be dropped without a trace.
    if (expectedLength !== undefined) anumber(expectedLength, 'expectedLength');
    const h0 = be32(key, 0);
    const h1 = be32(key, 4);
    const h2 = be32(key, 8);
    const h3 = be32(key, 12);
    this.h0 = h0;
    this.h1 = h1;
    this.h2 = h2;
    this.h3 = h3;
    const big = (expectedLength || 0) > BIG_THRESHOLD;
    this.big = big;
    const n = big ? 1024 : 32;
    this.w0 = new Int32Array(n);
    this.w1 = new Int32Array(n);
    this.w2 = new Int32Array(n);
    this.w3 = new Int32Array(n);
    fillTables(this.w0, this.w1, this.w2, this.w3, big ? 4 : 2, big ? 8 : 4, h0, h1, h2, h3);
  }

  private _promote(): void {
    this.w0.fill(0);
    this.w1.fill(0);
    this.w2.fill(0);
    this.w3.fill(0);
    this.w0 = new Int32Array(1024);
    this.w1 = new Int32Array(1024);
    this.w2 = new Int32Array(1024);
    this.w3 = new Int32Array(1024);
    this.big = true;
    fillTables(this.w0, this.w1, this.w2, this.w3, 4, 8, this.h0, this.h1, this.h2, this.h3);
  }

  protected _updateBlock(s0: number, s1: number, s2: number, s3: number): void {
    mulBlock(
      this.w0,
      this.w1,
      this.w2,
      this.w3,
      this.big,
      this.s0 ^ s0,
      this.s1 ^ s1,
      this.s2 ^ s2,
      this.s3 ^ s3
    );
    this.s0 = ST[0];
    this.s1 = ST[1];
    this.s2 = ST[2];
    this.s3 = ST[3];
    ST[0] = 0;
    ST[1] = 0;
    ST[2] = 0;
    ST[3] = 0;
  }

  update(data: Uint8Array): this {
    aexists(this);
    abytes(data);
    const len = data.length;
    this.seen += len;
    if (!this.big && this.seen > BIG_THRESHOLD) this._promote();
    const { w0, w1, w2, w3, big, rev } = this;
    // No int32 bit ops on byte lengths: `len & ~15` truncates inputs >= 2 GiB.
    const full = len - (len % BLOCK_SIZE);
    let s0 = this.s0;
    let s1 = this.s1;
    let s2 = this.s2;
    let s3 = this.s3;
    try {
      for (let p = 0; p < full; p += BLOCK_SIZE) {
        if (!rev) {
          mulBlock(
            w0,
            w1,
            w2,
            w3,
            big,
            s0 ^ be32(data, p),
            s1 ^ be32(data, p + 4),
            s2 ^ be32(data, p + 8),
            s3 ^ be32(data, p + 12)
          );
        } else {
          mulBlock(
            w0,
            w1,
            w2,
            w3,
            big,
            s0 ^ rbe32(data, p + 12),
            s1 ^ rbe32(data, p + 8),
            s2 ^ rbe32(data, p + 4),
            s3 ^ rbe32(data, p)
          );
        }
        s0 = ST[0];
        s1 = ST[1];
        s2 = ST[2];
        s3 = ST[3];
      }
      if (full < len) {
        PAD.fill(0);
        PAD.set(data.subarray(full));
        if (!rev) {
          mulBlock(
            w0,
            w1,
            w2,
            w3,
            big,
            s0 ^ be32(PAD, 0),
            s1 ^ be32(PAD, 4),
            s2 ^ be32(PAD, 8),
            s3 ^ be32(PAD, 12)
          );
        } else {
          mulBlock(
            w0,
            w1,
            w2,
            w3,
            big,
            s0 ^ rbe32(PAD, 12),
            s1 ^ rbe32(PAD, 8),
            s2 ^ rbe32(PAD, 4),
            s3 ^ rbe32(PAD, 0)
          );
        }
        s0 = ST[0];
        s1 = ST[1];
        s2 = ST[2];
        s3 = ST[3];
      }
      this.s0 = s0;
      this.s1 = s1;
      this.s2 = s2;
      this.s3 = s3;
    } finally {
      ST.fill(0);
      PAD.fill(0);
    }
    return this;
  }

  destroy(): void {
    // `aexists(this)` guards update/digest paths, so destroy must mark the instance unusable too.
    this.destroyed = true;
    this.s0 = 0;
    this.s1 = 0;
    this.s2 = 0;
    this.s3 = 0;
    this.h0 = 0;
    this.h1 = 0;
    this.h2 = 0;
    this.h3 = 0;
    this.w0.fill(0);
    this.w1.fill(0);
    this.w2.fill(0);
    this.w3.fill(0);
  }

  digestInto(out: Uint8Array): void {
    aexists(this);
    aoutput(out, this);
    this.finished = true;
    // NIST SP 800-38D §6.4 returns the final 128-bit block Y_m.
    // `digestInto()` follows the relaxed `aoutput()` contract, so only
    // out[0..15] may be touched.
    putBE32(out, 0, this.s0);
    putBE32(out, 4, this.s1);
    putBE32(out, 8, this.s2);
    putBE32(out, 12, this.s3);
  }

  digest(): Uint8Array<ArrayBuffer> {
    const res = new Uint8Array(BLOCK_SIZE);
    this.digestInto(res);
    // `res` is independent of internal state, so it stays valid after destroy() wipes the table.
    this.destroy();
    return res;
  }
}

/**
 * Incremental POLYVAL state for AES-SIV.
 * @param key - 16-byte POLYVAL key.
 * @param expectedLength - Expected message length for table sizing.
 * Inherits GHASH's segment-padded `update()` behavior: each call is padded
 * independently to a 16-byte boundary before absorption.
 * @example
 * Feeds one block into an incremental POLYVAL state with a fresh hash key.
 *
 * ```ts
 * import { Polyval } from '@noble/ciphers/_polyval.js';
 * import { randomBytes } from '@noble/ciphers/utils.js';
 * const key = randomBytes(16);
 * const mac = new Polyval(key);
 * mac.update(new Uint8Array(16));
 * mac.digest();
 * ```
 */
export class Polyval extends GHASH {
  constructor(key: Uint8Array, expectedLength?: number) {
    abytes(key, 16, 'key');
    // RFC 8452 Appendix A converts the POLYVAL key with
    // `mulX_GHASH(ByteReverse(H))`; copy first because `_toGHASHKey(...)`
    // mutates in place.
    const ghKey = _toGHASHKey(copyBytes(key));
    try {
      super(ghKey, expectedLength);
    } finally {
      clean(ghKey);
    }
    this.rev = true;
  }
  digestInto(out: Uint8Array): void {
    super.digestInto(out);
    // RFC 8452 Appendix A maps POLYVAL output back through `ByteReverse(...)`.
    // `digestInto()` follows the relaxed `aoutput()` contract, so only out[0..15] may be touched.
    out.subarray(0, this.outputLen).reverse();
  }
}

function createFastMac<H extends GHASH>(
  rev: boolean,
  createFn: (key: Uint8Array, expectedLength?: number) => H
): CMac<H, [expectedLength?: number]> {
  const fn = (msg: Uint8Array, key: Uint8Array): Uint8Array<ArrayBuffer> => {
    abytes(key, 16, 'key');
    abytes(msg);
    let h0: number;
    let h1: number;
    let h2: number;
    let h3: number;
    if (!rev) {
      h0 = be32(key, 0);
      h1 = be32(key, 4);
      h2 = be32(key, 8);
      h3 = be32(key, 12);
    } else {
      // RFC 8452 Appendix A: mulX_GHASH(ByteReverse(H)) in 4 scalar registers.
      h0 = rbe32(key, 12);
      h1 = rbe32(key, 8);
      h2 = rbe32(key, 4);
      h3 = rbe32(key, 0);
      const m = -(h3 & 1);
      h3 = (h3 >>> 1) | (h2 << 31);
      h2 = (h2 >>> 1) | (h1 << 31);
      h1 = (h1 >>> 1) | (h0 << 31);
      h0 = (h0 >>> 1) ^ (0xe1000000 & m);
    }
    const wipeLen = _ghashScratchInit(h0, h1, h2, h3, msg.length);
    const out = new Uint8Array(BLOCK_SIZE);
    try {
      _ghashScratchUpdate(wipeLen, msg, rev);
      _ghashScratchDigest(out, 0, 0, 0, 0, 0, rev);
    } finally {
      _ghashScratchWipe(wipeLen);
    }
    return out;
  };
  fn.outputLen = BLOCK_SIZE;
  fn.blockLen = BLOCK_SIZE;
  fn.create = createFn;
  return fn as CMac<H, [expectedLength?: number]>;
}

/**
 * GHash MAC for AES-GCM.
 * @param msg - Message bytes to authenticate.
 * @param key - 16-byte GHASH key.
 * @returns 16-byte authentication tag.
 * @example
 * Authenticates a short message with GHASH and a fresh hash key.
 *
 * ```ts
 * import { ghash } from '@noble/ciphers/_polyval.js';
 * import { randomBytes } from '@noble/ciphers/utils.js';
 * const key = randomBytes(16);
 * ghash(new Uint8Array(), key);
 * ```
 */
export const ghash: CMac<GHASH, [expectedLength?: number]> = /* @__PURE__ */ createFastMac(
  false,
  (key: Uint8Array, expectedLength?: number) => new GHASH(key, expectedLength)
);

/**
 * POLYVAL MAC for AES-SIV.
 * @param msg - Message bytes to authenticate.
 * @param key - 16-byte POLYVAL key.
 * @returns 16-byte authentication tag.
 * @example
 * Authenticates a short message with POLYVAL and a fresh hash key.
 *
 * ```ts
 * import { polyval } from '@noble/ciphers/_polyval.js';
 * import { randomBytes } from '@noble/ciphers/utils.js';
 * const key = randomBytes(16);
 * polyval(new Uint8Array(), key);
 * ```
 */
export const polyval: CMac<Polyval, [expectedLength?: number]> = /* @__PURE__ */ createFastMac(
  true,
  (key: Uint8Array, expectedLength?: number) => new Polyval(key, expectedLength)
);
