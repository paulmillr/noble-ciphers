/**
 * {@link https://en.wikipedia.org/wiki/Advanced_Encryption_Standard | AES}
 * a.k.a. Advanced Encryption Standard
 * is a variant of Rijndael block cipher, standardized by NIST in 2001.
 * We provide the fastest available pure JS implementation.
 *
 * `cipher = encrypt(block, key)`
 *
 * Data is split into 128-bit blocks.
 * Encrypted in 10/12/14 rounds (128/192/256 bits). In every round:
 * 1. **S-box**, table substitution
 * 2. **Shift rows**, cyclic shift left of all rows of data array
 * 3. **Mix columns**, multiplying every column by fixed polynomial
 * 4. **Add round key**, round_key xor i-th column of array
 *
 * Check out
 * {@link https://csrc.nist.gov/files/pubs/fips/197/final/docs/fips-197.pdf | FIPS-197},
 * {@link https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-38G.pdf | NIST 800-38G},
 * and {@link https://csrc.nist.gov/csrc/media/projects/cryptographic-standards-and-guidelines/documents/aes-development/rijndael-ammended.pdf | original proposal}.
 * @module
 */
import {
  _ghashScratchDigest,
  _ghashScratchInit,
  _ghashScratchReset,
  _ghashScratchState,
  _ghashScratchUpdate,
  _ghashScratchWipe,
  _ghashScratchWord,
} from './_polyval.ts';
// prettier-ignore
import { abool, abytes, aexists, anumber, aoutput32, byteSwap, _checkExtraAAD, checkOpts, clean, complexOverlapBytes, concatBytes, copyBytes, equalBytes, getOutput, isAligned32, isLE, overlapBytes, swap32IfBE, swap8IfBE, u32, u8, wrapCipher, wrapMacConstructor, type Cipher, type CipherWithOutput, type CMac, type IHash2, type PRG, type Uint8ArrayBuffer } from './utils.ts';

const BLOCK_SIZE = 16;
// AES operates on 16-byte blocks, i.e. 4 32-bit words.
const BLOCK_SIZE32 = 4;
// Shared zero block (`0^128`) used by GCM's `H = CIPH_K(0^128)` / J0 scratch
// and by CMAC / SIV helpers; callers take `.slice()` before mutating it.
const EMPTY_BLOCK = /* @__PURE__ */ new Uint8Array(BLOCK_SIZE);
// RFC 5297 §2.1 / §2.4: S2V uses `<one> = 0^127 || 1` for the `n = 0` special case.
const ONE_BLOCK = /* @__PURE__ */ Uint8Array.from([
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
]);
const POLY = 0x11b; // 1 + x + x**3 + x**4 + x**8
// Validates plain AES key sizes only; AES-SIV's doubled-key contract is checked elsewhere.
function validateKeyLength(key: Uint8Array) {
  if (![16, 24, 32].includes(key.length))
    throw new Error('"aes key" expected Uint8Array of length 16/24/32, got length=' + key.length);
}

// TODO: remove multiplication, binary ops only
// Doubles one GF(2^8) field element; callers are expected to stay in byte range.
// FIPS 197 upd1 §4.3 equation (4.5): XTIMES(b) left-shifts by one and, when
// b7=1, reduces by m(x); using POLY=0x11b here yields the same byte result
// as XORing with {1b} after the shift.
function mul2(n: number) {
  return (n << 1) ^ (POLY & -(n >> 7));
}

// Shift-and-add multiplication in GF(2^8); callers are expected to pass byte values.
// FIPS 197 upd1 §4.3 equation (4.7): general products are XORs of repeated
// XTIMES() multiples, e.g. {57}•{13} = {57}⊕{ae}⊕{07}.
function mul(a: number, b: number) {
  let res = 0;
  for (; b > 0; b >>= 1) {
    // Usual shift-and-add step in GF(2^8), not a scalar-multiplication ladder.
    res ^= a & -(b & 1); // if (b&1) res ^=a (but const-time).
    a = mul2(a); // a = 2*a
  }
  return res;
}

/**
 * Increments a counter block with wrap around.
 * AES call sites here currently use the big-endian branch, but the helper supports both layouts.
 * NIST SP 800-38A Appendix B.1 and SP 800-38D §6.2 increment the
 * least-significant/rightmost bits.
 * `isLE=false` matches that standard counter-block layout, while `isLE=true`
 * is a generic extension for non-AES callers.
 * The implementation keeps a 32-bit bitwise carry path, so `carry` is capped at `0xffffff00`;
 * larger values throw instead of silently overflowing before the next-byte propagation step.
 */
// Keep the helper explicitly typed so `--isolatedDeclarations` can expose it
// through the test-only `__TESTS` export without inference errors.
const incBytes: (data: Uint8Array, isLE: boolean, carry?: number) => void = (
  data: Uint8Array,
  isLE: boolean,
  carry: number = 1
): void => {
  // Carry is an increment count, not a signed delta; negatives would wrap through `| 0`.
  // Keep `carry + byte <= 0xffffffff` so the `| 0` / `>>> 8` path below
  // never truncates a real carry bit.
  if (!Number.isSafeInteger(carry) || carry < 0 || carry > 0xffffff00)
    throw new Error('incBytes: wrong carry ' + carry);
  abytes(data);
  for (let i = 0; i < data.length; i++) {
    const pos = !isLE ? data.length - 1 - i : i;
    carry = (carry + (data[pos] & 0xff)) | 0;
    data[pos] = carry & 0xff;
    carry >>>= 8;
  }
};

// AES S-box is generated using finite field inversion,
// an affine transform, and xor of a constant 0x63.
const sbox = /* @__PURE__ */ (() => {
  const t = new Uint8Array(256);
  // Repeated multiplication by {03} walks all 255 nonzero field elements
  // once, so t[255 - i] is the multiplicative inverse of t[i] for the
  // affine step.
  for (let i = 0, x = 1; i < 256; i++, x ^= mul2(x)) t[i] = x;
  const box = new Uint8Array(256);
  // FIPS 197 upd1 §5.1.1: SBOX({00}) = {63} because the inverse step leaves
  // {00} at {00}, then the affine transform xors in c = {63}.
  box[0] = 0x63;
  for (let i = 0; i < 255; i++) {
    let x = t[255 - i];
    x |= x << 8;
    box[t[i]] = (x ^ (x >> 4) ^ (x >> 5) ^ (x >> 6) ^ (x >> 7) ^ 0x63) & 0xff;
  }
  clean(t);
  return box;
})();

// FIPS 197 upd1 §5.3.2: INVSBOX() is derived from SBOX() by swapping input
// and output roles (Table 6).
// `indexOf` is only used once at module init, so the quadratic setup cost stays off hot paths.
const invSbox = /* @__PURE__ */ sbox.map((_, j) => sbox.indexOf(j));

// FIPS 197 upd1 §5.2: ROTWORD([a0,a1,a2,a3]) = [a1,a2,a3,a0]; with this LE
// word packing that is a right rotate by 8 bits.
const rotr32_8 = (n: number) => (n << 24) | (n >>> 8);
// LE T-table helper: rotates one precomputed word by one byte so T1/T2/T3
// reuse T0's substitution/mix result in the other byte lanes.
const rotl32_8 = (n: number) => (n << 8) | (n >>> 24);
// T-table is optimization suggested in 5.2 of original proposal (missed from FIPS-197). Changes:
// - LE instead of BE
// - bigger tables: T0 and T1 are merged into T01 table and T2 & T3 into T23;
//   so index is u16, instead of u8. This speeds up things, unexpectedly
function genTtable(sbox: Uint8Array, fn: (n: number) => number) {
  if (sbox.length !== 256) throw new Error('wrong sbox length');
  const T0 = new Uint32Array(256).map((_, j) => fn(sbox[j]));
  const T1 = T0.map(rotl32_8);
  const T2 = T1.map(rotl32_8);
  const T3 = T2.map(rotl32_8);
  // Pre-xor adjacent lanes so apply0123/applySbox can fetch two substituted
  // byte lanes per lookup in the LE round layout.
  const T01 = new Uint32Array(256 * 256);
  const T23 = new Uint32Array(256 * 256);
  const sbox2 = new Uint16Array(256 * 256);
  for (let i = 0; i < 256; i++) {
    for (let j = 0; j < 256; j++) {
      const idx = i * 256 + j;
      T01[idx] = T0[i] ^ T1[j];
      T23[idx] = T2[i] ^ T3[j];
      sbox2[idx] = (sbox[i] << 8) | sbox[j];
    }
  }
  return { sbox, sbox2, T0, T1, T2, T3, T01, T23 };
}

// Forward round precompute: the packed word stores the MIXCOLUMNS row
// [{02},{01},{01},{03}] in LE byte-lane order, and the returned `sbox2`
// is also reused by key expansion and the final round.
const tableEncoding = /* @__PURE__ */ genTtable(
  sbox,
  (s: number) => (mul(s, 3) << 24) | (s << 16) | (s << 8) | mul(s, 2)
);
// Inverse round precompute: the packed word stores the INVMIXCOLUMNS row
// [{0e},{09},{0d},{0b}] in LE byte-lane order, and the tables are reused
// by decrypt() and expandKeyDecLE().
const tableDecoding = /* @__PURE__ */ genTtable(
  invSbox,
  (s) => (mul(s, 11) << 24) | (mul(s, 13) << 16) | (mul(s, 9) << 8) | mul(s, 14)
);

// FIPS 197 upd1 §5.2 Table 5: left-most bytes of Rcon[j] = x^(j-1), generated by repeated XTIMES().
const xPowers = /* @__PURE__ */ (() => {
  const p = new Uint8Array(16);
  for (let i = 0, x = 1; i < 16; i++, x = mul2(x)) p[i] = x;
  return p;
})();

/** Forward AES key expansion used across ECB/CBC/CTR/GCM/CMAC/KW-style paths. */
function expandKeyLE(key: Uint8Array): Uint32Array<ArrayBuffer> {
  abytes(key, undefined, 'aes key');
  const len = key.length;
  validateKeyLength(key);
  const { sbox2 } = tableEncoding;
  const toClean = [];
  // Copy on BE or misaligned inputs so the LE word normalization below never
  // mutates caller key bytes in place.
  if (!isLE || !isAligned32(key)) toClean.push((key = copyBytes(key)));
  const k32 = swap32IfBE(u32(key));
  const Nk = k32.length;
  // `applySbox` normally reads one byte lane from each argument; repeating
  // `n` across all four lanes turns it into SUBWORD(n).
  const subByte = (n: number) => applySbox(sbox2, n, n, n, n);
  // AES key sizes are 16/24/32 bytes, so len + 28 yields the 44/52/60
  // schedule words from FIPS 197 §5.2 / Table 3.
  const xk = new Uint32Array(len + 28); // expanded key
  xk.set(k32);
  // 4.3.1 Key expansion
  for (let i = Nk; i < xk.length; i++) {
    let t = xk[i - 1];
    if (i % Nk === 0) t = subByte(rotr32_8(t)) ^ xPowers[i / Nk - 1];
    else if (Nk > 6 && i % Nk === 4) t = subByte(t);
    xk[i] = xk[i - Nk] ^ t;
  }
  clean(...toClean);
  return xk;
}

function expandKeyDecLE(key: Uint8Array): Uint32Array<ArrayBuffer> {
  const encKey = expandKeyLE(key);
  const xk = encKey.slice();
  const Nk = encKey.length;
  const { sbox2 } = tableEncoding;
  const { T0, T1, T2, T3 } = tableDecoding;
  // Local decrypt() walks round keys forward from xk[0], so reverse the
  // encryption round-key blocks first before applying the equivalent-inverse
  // middle-round transform.
  for (let i = 0; i < Nk; i += 4) {
    for (let j = 0; j < 4; j++) xk[i + j] = encKey[Nk - i - 4 + j];
  }
  clean(encKey);
  // Apply InvMixColumn to the reversed round keys using the same LE sbox2
  // packing as the forward path.
  // apply InvMixColumn except first & last round
  for (let i = 4; i < Nk - 4; i++) {
    const x = xk[i];
    const w = applySbox(sbox2, x, x, x, x);
    xk[i] = T0[w & 0xff] ^ T1[(w >>> 8) & 0xff] ^ T2[(w >>> 16) & 0xff] ^ T3[w >>> 24];
  }
  return xk;
}

// Apply tables
function apply0123(
  T01: Uint32Array,
  T23: Uint32Array,
  s0: number,
  s1: number,
  s2: number,
  s3: number
) {
  // `T01` takes the low byte lane from `s0` plus the next lane from `s1`;
  // `T23` does the same for `s2`/`s3`.
  // Equivalent to `T0[s0&0xff] ^ T1[(s1>>>8)&0xff] ^ T2[(s2>>>16)&0xff] ^
  // T3[s3>>>24]`, but with two merged-table fetches.
  return (
    T01[((s0 << 8) & 0xff00) | ((s1 >>> 8) & 0xff)] ^
    T23[((s2 >>> 8) & 0xff00) | ((s3 >>> 24) & 0xff)]
  );
}

function applySbox(sbox2: Uint16Array, s0: number, s1: number, s2: number, s3: number) {
  // `sbox2` packs two substituted byte lanes at a time in the same LE
  // layout used by the round code.
  // Equivalent to `SBOX(byte0(s0)) | SBOX(byte1(s1))<<8 |
  // SBOX(byte2(s2))<<16 | SBOX(byte3(s3))<<24`.
  return (
    sbox2[(s0 & 0xff) | (s1 & 0xff00)] |
    (sbox2[((s2 >>> 16) & 0xff) | ((s3 >>> 16) & 0xff00)] << 16)
  );
}

function encrypt(
  xk: Uint32Array,
  s0: number,
  s1: number,
  s2: number,
  s3: number
): { s0: number; s1: number; s2: number; s3: number } {
  const { sbox2, T01, T23 } = tableEncoding;
  let k = 0;
  ((s0 ^= xk[k++]), (s1 ^= xk[k++]), (s2 ^= xk[k++]), (s3 ^= xk[k++]));
  // `xk` has Nr+1 round-key blocks, so after the initial AddRoundKey and the
  // final S-box-only round there are Nr-1 full table/MixColumns rounds left.
  const rounds = xk.length / 4 - 2;
  for (let i = 0; i < rounds; i++) {
    const t0 = xk[k++] ^ apply0123(T01, T23, s0, s1, s2, s3);
    const t1 = xk[k++] ^ apply0123(T01, T23, s1, s2, s3, s0);
    const t2 = xk[k++] ^ apply0123(T01, T23, s2, s3, s0, s1);
    const t3 = xk[k++] ^ apply0123(T01, T23, s3, s0, s1, s2);
    ((s0 = t0), (s1 = t1), (s2 = t2), (s3 = t3));
  }
  // last round (without mixcolumns, so using SBOX2 table)
  const t0 = xk[k++] ^ applySbox(sbox2, s0, s1, s2, s3);
  const t1 = xk[k++] ^ applySbox(sbox2, s1, s2, s3, s0);
  const t2 = xk[k++] ^ applySbox(sbox2, s2, s3, s0, s1);
  const t3 = xk[k++] ^ applySbox(sbox2, s3, s0, s1, s2);
  return { s0: t0, s1: t1, s2: t2, s3: t3 };
}

// Can't be merged with encrypt: arg positions for apply0123 / applySbox are different
function decrypt(
  xk: Uint32Array,
  s0: number,
  s1: number,
  s2: number,
  s3: number
): {
  s0: number;
  s1: number;
  s2: number;
  s3: number;
} {
  const { sbox2, T01, T23 } = tableDecoding;
  let k = 0;
  ((s0 ^= xk[k++]), (s1 ^= xk[k++]), (s2 ^= xk[k++]), (s3 ^= xk[k++]));
  // With `expandKeyDecLE()` the round keys are already reversed and middle
  // rounds are InvMixColumns-adjusted, so this loop follows the equivalent
  // inverse cipher order directly.
  const rounds = xk.length / 4 - 2;
  for (let i = 0; i < rounds; i++) {
    const t0 = xk[k++] ^ apply0123(T01, T23, s0, s3, s2, s1);
    const t1 = xk[k++] ^ apply0123(T01, T23, s1, s0, s3, s2);
    const t2 = xk[k++] ^ apply0123(T01, T23, s2, s1, s0, s3);
    const t3 = xk[k++] ^ apply0123(T01, T23, s3, s2, s1, s0);
    ((s0 = t0), (s1 = t1), (s2 = t2), (s3 = t3));
  }
  // Final equivalent-inverse round omits InvMixColumns, so use inverse
  // S-box lanes in InvShiftRows order.
  const t0: number = xk[k++] ^ applySbox(sbox2, s0, s3, s2, s1);
  const t1: number = xk[k++] ^ applySbox(sbox2, s1, s0, s3, s2);
  const t2: number = xk[k++] ^ applySbox(sbox2, s2, s1, s0, s3);
  const t3: number = xk[k++] ^ applySbox(sbox2, s3, s2, s1, s0);
  return { s0: t0, s1: t1, s2: t2, s3: t3 };
}

function ctrCounter(
  xk: Uint32Array,
  nonce: Uint8Array,
  src: Uint8Array,
  dst?: Uint8Array
): Uint8Array<ArrayBuffer> {
  abytes(nonce, BLOCK_SIZE, 'nonce');
  abytes(src);
  const srcLen = src.length;
  dst = getOutput(srcLen, dst);
  complexOverlapBytes(src, dst);
  // Internal helper: mutate `nonce` in place as the live counter block so
  // each encrypted block uses the next CTR value.
  const ctr = nonce;
  const c32 = u32(ctr);
  const src32 = u32(src);
  const dst32 = u32(dst);
  // process blocks
  for (let i = 0; i + 4 <= src32.length; i += 4) {
    const { s0, s1, s2, s3 } = encrypt(
      xk,
      swap8IfBE(c32[0]),
      swap8IfBE(c32[1]),
      swap8IfBE(c32[2]),
      swap8IfBE(c32[3])
    );
    dst32[i + 0] = src32[i + 0] ^ swap8IfBE(s0);
    dst32[i + 1] = src32[i + 1] ^ swap8IfBE(s1);
    dst32[i + 2] = src32[i + 2] ^ swap8IfBE(s2);
    dst32[i + 3] = src32[i + 3] ^ swap8IfBE(s3);
    // Full 128 bit big-endian counter with wrap around. Same fixed-shape
    // 16-byte carry walk as incBytes(ctr, false, 1), inlined to skip its
    // per-call argument validation on the per-block hot path.
    for (let j = BLOCK_SIZE - 1, carry = 1; j >= 0; j--) {
      carry = (carry + ctr[j]) | 0;
      ctr[j] = carry & 0xff;
      carry >>>= 8;
    }
  }
  // NIST SP 800-38A CTR mode uses the leading `u` bits of the next output
  // block for the final short block.
  // It's possible to handle > u32 fast, but is it worth it?
  const start = BLOCK_SIZE * Math.floor(src32.length / BLOCK_SIZE32);
  if (start < srcLen) {
    const { s0, s1, s2, s3 } = encrypt(
      xk,
      swap8IfBE(c32[0]),
      swap8IfBE(c32[1]),
      swap8IfBE(c32[2]),
      swap8IfBE(c32[3])
    );
    const b32 = new Uint32Array([s0, s1, s2, s3]);
    swap32IfBE(b32);
    const buf = u8(b32);
    for (let i = start, pos = 0; i < srcLen; i++, pos++) dst[i] = src[i] ^ buf[pos];
    clean(b32);
  }
  // Unsafe mutable-counter API only advances whole blocks. Callers that want to
  // resume after consuming part of this block must re-run from the same counter
  // with left-padding and strip the already-consumed prefix themselves.
  return dst as Uint8Array<ArrayBuffer>;
}

// Module-level scratch for partial-block CTR tails and AEAD tag checks; always wiped in `finally`.
const CTR_TAIL = /* @__PURE__ */ new Uint8Array(BLOCK_SIZE);
const AEAD_TAG = /* @__PURE__ */ new Uint8Array(BLOCK_SIZE);

const le32 = (b: Uint8Array, i: number): number =>
  b[i] | (b[i + 1] << 8) | (b[i + 2] << 16) | (b[i + 3] << 24);
const putLE32 = (o: Uint8Array, i: number, v: number): void => {
  o[i] = v;
  o[i + 1] = v >>> 8;
  o[i + 2] = v >>> 16;
  o[i + 3] = v >>> 24;
};

// Scalar-counter 32-bit AES-CTR core: keeps the 96-bit nonce prefix in registers, supports
// aligned, unaligned, and big-endian inputs/outputs without copying, and returns the updated
// 32-bit counter value after full blocks.
function ctr32Scalar(
  xk: Uint32Array,
  isCtrLE: boolean,
  c0: number,
  c1: number,
  c2: number,
  c3: number,
  src: Uint8Array,
  dst: Uint8Array
): number {
  const len = src.length;
  // No int32 bit ops on byte lengths: `len & ~15` and `>>> 2` truncate inputs >= 2 GiB.
  const full = len - (len % BLOCK_SIZE);
  let ctrNum = (isCtrLE ? c0 : byteSwap(c3)) >>> 0;
  if (full > 0) {
    if (isLE && ((src.byteOffset | dst.byteOffset) & 3) === 0) {
      const s32 = new Uint32Array(src.buffer, src.byteOffset, full / 4);
      const d32 = new Uint32Array(dst.buffer, dst.byteOffset, full / 4);
      const n = full / 4;
      for (let i = 0; i < n; i += 4) {
        if (isCtrLE) c0 = ctrNum;
        else c3 = byteSwap(ctrNum);
        const { s0, s1, s2, s3 } = encrypt(xk, c0, c1, c2, c3);
        d32[i + 0] = s32[i + 0] ^ s0;
        d32[i + 1] = s32[i + 1] ^ s1;
        d32[i + 2] = s32[i + 2] ^ s2;
        d32[i + 3] = s32[i + 3] ^ s3;
        ctrNum = (ctrNum + 1) >>> 0;
      }
    } else {
      for (let p = 0; p < full; p += BLOCK_SIZE) {
        if (isCtrLE) c0 = ctrNum;
        else c3 = byteSwap(ctrNum);
        const { s0, s1, s2, s3 } = encrypt(xk, c0, c1, c2, c3);
        dst[p + 0] = src[p + 0] ^ s0;
        dst[p + 1] = src[p + 1] ^ (s0 >>> 8);
        dst[p + 2] = src[p + 2] ^ (s0 >>> 16);
        dst[p + 3] = src[p + 3] ^ (s0 >>> 24);
        dst[p + 4] = src[p + 4] ^ s1;
        dst[p + 5] = src[p + 5] ^ (s1 >>> 8);
        dst[p + 6] = src[p + 6] ^ (s1 >>> 16);
        dst[p + 7] = src[p + 7] ^ (s1 >>> 24);
        dst[p + 8] = src[p + 8] ^ s2;
        dst[p + 9] = src[p + 9] ^ (s2 >>> 8);
        dst[p + 10] = src[p + 10] ^ (s2 >>> 16);
        dst[p + 11] = src[p + 11] ^ (s2 >>> 24);
        dst[p + 12] = src[p + 12] ^ s3;
        dst[p + 13] = src[p + 13] ^ (s3 >>> 8);
        dst[p + 14] = src[p + 14] ^ (s3 >>> 16);
        dst[p + 15] = src[p + 15] ^ (s3 >>> 24);
        ctrNum = (ctrNum + 1) >>> 0;
      }
    }
  }
  if (full < len) {
    if (isCtrLE) c0 = ctrNum;
    else c3 = byteSwap(ctrNum);
    const { s0, s1, s2, s3 } = encrypt(xk, c0, c1, c2, c3);
    try {
      putLE32(CTR_TAIL, 0, s0);
      putLE32(CTR_TAIL, 4, s1);
      putLE32(CTR_TAIL, 8, s2);
      putLE32(CTR_TAIL, 12, s3);
      for (let i = full, pos = 0; i < len; i++, pos++) dst[i] = src[i] ^ CTR_TAIL[pos];
    } finally {
      CTR_TAIL.fill(0);
    }
  }
  return ctrNum;
}

// AES CTR with overflowing 32 bit counter.
// Unsafe 32-bit CTR helper: mutates `nonce` in place, expects aligned `src`/`dst`,
// and uses `isCtrLE` to choose which 32-bit counter word is incremented.
function ctr32(
  xk: Uint32Array,
  isCtrLE: boolean,
  nonce: Uint8Array,
  src: Uint8Array,
  dst?: Uint8Array
): Uint8Array<ArrayBuffer> {
  abytes(nonce, BLOCK_SIZE, 'nonce');
  abytes(src);
  dst = getOutput(src.length, dst);
  complexOverlapBytes(src, dst);
  const nextCtr = ctr32Scalar(
    xk,
    isCtrLE,
    le32(nonce, 0),
    le32(nonce, 4),
    le32(nonce, 8),
    le32(nonce, 12),
    src,
    dst
  );
  // Same unsafe contract as ctrCounter(): only full blocks advance the stored
  // mutable counter state; partial-block continuation is caller-managed.
  if (isCtrLE) putLE32(nonce, 0, nextCtr);
  else putLE32(nonce, 12, byteSwap(nextCtr));
  return dst as Uint8Array<ArrayBuffer>;
}

function processCtr(
  key: Uint8Array,
  nonce: Uint8Array,
  buf: Uint8Array,
  dst?: Uint8Array
): Uint8Array<ArrayBuffer> {
  abytes(buf);
  if (dst !== undefined) {
    abytes(dst);
    // Optional output buffers must stay 4-byte aligned because
    // ctrCounter() reinterprets them as Uint32Array words.
    if (!isAligned32(dst)) throw new Error('unaligned destination');
  }
  const xk = expandKeyLE(key);
  // Public CTR keeps caller nonce bytes immutable even though ctrCounter()
  // advances the live 16-byte counter block in place.
  const n = copyBytes(nonce); // align + avoid changing
  const toClean = [xk, n];
  if (!isAligned32(buf)) toClean.push((buf = copyBytes(buf)));
  const out = ctrCounter(xk, n, buf, dst);
  clean(...toClean);
  return out;
}

/**
 * **CTR** (Counter Mode): turns a block cipher into a stream cipher using a
 * full 16-byte counter block.
 * Efficient and parallelizable. Requires a unique nonce per encryption. Unauthenticated: needs MAC.
 * @param key - AES key bytes.
 * @param nonce - 16-byte counter block, incremented as a full AES block.
 * @returns Cipher instance with `encrypt()` and `decrypt()`.
 * @example
 * Encrypts a short payload with a fresh AES key and counter block.
 *
 * ```ts
 * import { ctr } from '@noble/ciphers/aes.js';
 * import { randomBytes } from '@noble/ciphers/utils.js';
 * const key = randomBytes(16);
 * const nonce = randomBytes(16);
 * const cipher = ctr(key, nonce);
 * cipher.encrypt(new Uint8Array([1, 2, 3]));
 * ```
 */
export const ctr: ((key: Uint8Array, nonce: Uint8Array) => CipherWithOutput) & {
  blockSize: number;
  nonceLength: number;
} = /* @__PURE__ */ wrapCipher(
  { blockSize: 16, nonceLength: 16 },
  function aesctr(key: Uint8Array, nonce: Uint8Array): CipherWithOutput {
    return {
      encrypt: (plaintext: Uint8Array, dst?: Uint8Array) => processCtr(key, nonce, plaintext, dst),
      decrypt: (ciphertext: Uint8Array, dst?: Uint8Array) =>
        processCtr(key, nonce, ciphertext, dst),
    };
  }
);

function validateBlockDecrypt(data: Uint8Array, dst?: Uint8Array) {
  abytes(data);
  // ECB/CBC decryption always consumes whole ciphertext blocks; PKCS#7/CMS
  // padding, when enabled, is removed only after decrypting the final block.
  if (data.length % BLOCK_SIZE !== 0) {
    throw new Error('ciphertext must be multiple of ' + BLOCK_SIZE);
  }
  // Validate caller-provided output before key expansion; allocation happens after it.
  if (dst !== undefined) {
    getOutput(data.length, dst);
    complexOverlapBytes(data, dst);
  }
}

// ECB/CBC core modes operate on whole blocks; `pkcs5` enables the library's
// PKCS#7/CMS-compatible final-block padding convenience before encryption.
function validateBlockEncrypt(plaintext: Uint8Array, pkcs5: boolean, dst?: Uint8Array) {
  abytes(plaintext);
  let outLen = plaintext.length;
  const remaining = outLen % BLOCK_SIZE;
  if (!pkcs5 && remaining !== 0) throw new Error('plaintext must be multiple of ' + BLOCK_SIZE);
  if (pkcs5) {
    let left = BLOCK_SIZE - remaining;
    // RFC 5652 pads even already-aligned inputs, so a full extra block is
    // appended when the plaintext length is already a multiple of 16 bytes.
    if (!left) left = BLOCK_SIZE; // if no bytes left, create empty padding block
    outLen = outLen + left;
  }
  // Validate caller-provided output before key expansion; allocation happens after it.
  if (dst !== undefined) {
    getOutput(outLen, dst);
    complexOverlapBytes(plaintext, dst);
  }
  return outLen;
}

function prepareBlockEncrypt(plaintext: Uint8Array, outLen: number, dst?: Uint8Array) {
  if (dst === undefined) dst = new Uint8Array(outLen);
  // Copy on BE or misaligned inputs so u32()/swap32IfBE() normalization never
  // mutates caller plaintext bytes in place before ECB/CBC processing.
  if (!isLE || !isAligned32(plaintext)) plaintext = copyBytes(plaintext);
  const o = u32(dst);
  // Keep the full byte owner so callers can wipe a conditional copy without rebuilding a view.
  return { b: plaintext, o, out: dst };
}

// `pkcs5` is the historical option name; for AES's 16-byte block this is the
// generic PKCS#7/CMS-style block-padding rule on decrypt.
function validatePKCS(data: Uint8Array, pkcs5: boolean): Uint8Array<ArrayBuffer> {
  if (!pkcs5) return data as Uint8Array<ArrayBuffer>;

  const len = data.length;
  // RFC 5652 pads even empty / already-aligned inputs, so a valid padded
  // ECB/CBC ciphertext is never empty when PKCS#7/CMS unpadding is enabled.
  // AES-CBC/ECB ciphertext should be full blocks before unpadding
  if (len === 0) throw new Error('pkcs7: empty ciphertext not allowed');
  const lastByte = data[len - 1];
  let valid = 1;
  valid &= ((lastByte - 1) >>> 31) ^ 1; // pad >= 1
  valid &= ((16 - lastByte) >>> 31) ^ 1; // pad <= 16
  // Check exactly 16 tail bytes in constant-shape loop
  // For i < pad: byte must equal pad
  // For i >= pad: ignore byte
  for (let i = 0; i < 16; i++) {
    // const b = data[len - 1 - i];
    const shouldCheck = (i - lastByte) >>> 31; // 1 if i < pad else 0
    const eq = (data[len - 1 - i] ^ lastByte) === 0 ? 1 : 0; // 1 if equal
    valid &= eq | (shouldCheck ^ 1); // pass if equal OR not checked
  }

  // if (invalidLen) throw new Error('aes/pkcs7: ciphertext length must be multiple of 16');
  // Padding rejection is observable as a decrypt failure; authenticate CBC/ECB
  // ciphertexts before decrypting or use `disablePadding` in a higher-level protocol.
  if (!valid) {
    // `data` can be the caller-provided output: don't leave rejected plaintext in it.
    clean(data);
    throw new Error('aes: bad decrypt');
  }
  return data.subarray(0, len - lastByte) as Uint8Array<ArrayBuffer>;
}

// ECB/CBC callers only pass the final short block here, so `left.length` is
// 0..15 and the helper always emits exactly one padded 16-byte block.
function padPCKS(left: Uint8Array): Uint32Array<ArrayBuffer> {
  const tmp = new Uint8Array(16);
  const tmp32 = u32(tmp);
  tmp.set(left);
  const paddingByte = BLOCK_SIZE - left.length;
  // RFC 5652 §6.3 fills the whole suffix with the padding length byte:
  // e.g. `aa 0f..0f` for a 1-byte tail, or `10..10` for a full extra block.
  for (let i = BLOCK_SIZE - paddingByte; i < BLOCK_SIZE; i++) tmp[i] = paddingByte;
  return tmp32;
}

/** Options for ECB and CBC. */
export type BlockOpts = {
  /**
   * Disable the library's PKCS#7 padding/unpadding layer and require exact-block inputs.
   * Use this when a higher-level authenticated protocol handles padding itself.
   */
  disablePadding?: boolean;
};

function paddingEnabled(opts: BlockOpts): boolean {
  const { disablePadding = false } = checkOpts({ disablePadding: false }, opts);
  return !abool(disablePadding, 'disablePadding');
}

/**
 * **ECB** (Electronic Codebook): Deterministic encryption; identical plaintext blocks yield
 * identical ciphertexts. Not secure due to pattern leakage.
 * See {@link https://words.filippo.io/the-ecb-penguin/ | the AES Penguin}.
 * @param key - AES key bytes.
 * @param opts - Padding options. See {@link BlockOpts}.
 * @returns Cipher instance with `encrypt()` and `decrypt()`.
 * @example
 * Shows the basic ECB encrypt call shape with a fresh key; avoid ECB in new designs.
 *
 * ```ts
 * import { ecb } from '@noble/ciphers/aes.js';
 * import { randomBytes } from '@noble/ciphers/utils.js';
 * const key = randomBytes(16);
 * const cipher = ecb(key);
 * cipher.encrypt(new Uint8Array([1, 2, 3]));
 * ```
 */
export const ecb: ((key: Uint8Array, opts?: BlockOpts) => CipherWithOutput) & {
  blockSize: number;
} = /* @__PURE__ */ wrapCipher(
  { blockSize: 16 },
  function aesecb(key: Uint8Array, opts: BlockOpts = {}): CipherWithOutput {
    const pkcs5 = paddingEnabled(opts);
    return {
      encrypt(plaintext: Uint8Array, dst?: Uint8Array): Uint8Array<ArrayBuffer> {
        const outLen = validateBlockEncrypt(plaintext, pkcs5, dst);
        const xk = expandKeyLE(key);
        const { b: input, o, out: _out } = prepareBlockEncrypt(plaintext, outLen, dst);
        const b = u32(input);
        swap32IfBE(b);
        let i = 0;
        for (; i + 4 <= b.length;) {
          const { s0, s1, s2, s3 } = encrypt(xk, b[i + 0], b[i + 1], b[i + 2], b[i + 3]);
          ((o[i++] = s0), (o[i++] = s1), (o[i++] = s2), (o[i++] = s3));
        }
        if (pkcs5) {
          const tmp32 = padPCKS(plaintext.subarray(i * 4));
          swap32IfBE(tmp32);
          const { s0, s1, s2, s3 } = encrypt(xk, tmp32[0], tmp32[1], tmp32[2], tmp32[3]);
          ((o[i++] = s0), (o[i++] = s1), (o[i++] = s2), (o[i++] = s3));
          // The padding scratch contains the final plaintext tail; wipe it as soon as consumed.
          clean(tmp32);
        }
        swap32IfBE(o);
        clean(xk);
        if (input !== plaintext) clean(input);
        return _out as Uint8Array<ArrayBuffer>;
      },
      decrypt(ciphertext: Uint8Array, dst?: Uint8Array): Uint8Array<ArrayBuffer> {
        // Validate inputs before expanding the key, so a validation throw
        // never leaves an unwiped expanded key behind.
        validateBlockDecrypt(ciphertext, dst);
        const xk = expandKeyDecLE(key);
        if (dst === undefined) dst = new Uint8Array(ciphertext.length);
        const toClean: (Uint8Array | Uint32Array)[] = [xk];
        // Copy on BE or misaligned ciphertext so u32()/swap32IfBE()
        // normalization never mutates caller bytes in place before decrypt().
        if (!isLE || !isAligned32(ciphertext)) toClean.push((ciphertext = copyBytes(ciphertext)));
        const b = u32(ciphertext);
        const o = u32(dst);
        swap32IfBE(b);
        for (let i = 0; i + 4 <= b.length;) {
          const { s0, s1, s2, s3 } = decrypt(xk, b[i + 0], b[i + 1], b[i + 2], b[i + 3]);
          ((o[i++] = s0), (o[i++] = s1), (o[i++] = s2), (o[i++] = s3));
        }
        swap32IfBE(o);
        clean(...toClean);
        return validatePKCS(dst, pkcs5);
      },
    };
  }
);

/**
 * **CBC** (Cipher Block Chaining): Each plaintext block is XORed with the
 * previous block of ciphertext before encryption.
 * Hard to use: requires proper padding and an unpredictable IV. Unauthenticated: needs MAC.
 * Bad padding is reported as decrypt failure, which can be a padding oracle if exposed.
 * @param key - AES key bytes.
 * @param iv - 16-byte unpredictable initialization vector.
 * @param opts - Padding options. See {@link BlockOpts}.
 * @returns Cipher instance with `encrypt()` and `decrypt()`.
 * @example
 * Encrypts a padded message with a fresh key and 16-byte IV.
 *
 * ```ts
 * import { cbc } from '@noble/ciphers/aes.js';
 * import { randomBytes } from '@noble/ciphers/utils.js';
 * const key = randomBytes(16);
 * const iv = randomBytes(16);
 * const cipher = cbc(key, iv);
 * cipher.encrypt(new Uint8Array([1, 2, 3]));
 * ```
 */
export const cbc: ((key: Uint8Array, iv: Uint8Array, opts?: BlockOpts) => CipherWithOutput) & {
  blockSize: number;
  nonceLength: number;
} = /* @__PURE__ */ wrapCipher(
  { blockSize: 16, nonceLength: 16 },
  function aescbc(key: Uint8Array, iv: Uint8Array, opts: BlockOpts = {}): CipherWithOutput {
    const pkcs5 = paddingEnabled(opts);
    return {
      encrypt(plaintext: Uint8Array, dst?: Uint8Array): Uint8Array<ArrayBuffer> {
        // Validate inputs before expanding the key, so a validation throw
        // never leaves an unwiped expanded key behind.
        const outLen = validateBlockEncrypt(plaintext, pkcs5, dst);
        const xk = expandKeyLE(key);
        const { b: input, o, out: _out } = prepareBlockEncrypt(plaintext, outLen, dst);
        const b = u32(input);
        swap32IfBE(b);
        let _iv = iv;
        const toClean: (Uint8Array | Uint32Array)[] = [xk];
        // Copy on BE or misaligned inputs so IV normalization and the mutable
        // local chaining state never write back into caller IV bytes.
        if (!isLE || !isAligned32(_iv)) toClean.push((_iv = copyBytes(_iv)));
        const n32 = u32(_iv);
        swap32IfBE(n32);
        // prettier-ignore
        let s0 = n32[0], s1 = n32[1], s2 = n32[2], s3 = n32[3];
        let i = 0;
        for (; i + 4 <= b.length;) {
          ((s0 ^= b[i + 0]), (s1 ^= b[i + 1]), (s2 ^= b[i + 2]), (s3 ^= b[i + 3]));
          ({ s0, s1, s2, s3 } = encrypt(xk, s0, s1, s2, s3));
          ((o[i++] = s0), (o[i++] = s1), (o[i++] = s2), (o[i++] = s3));
        }
        if (pkcs5) {
          const tmp32 = padPCKS(plaintext.subarray(i * 4));
          swap32IfBE(tmp32);
          ((s0 ^= tmp32[0]), (s1 ^= tmp32[1]), (s2 ^= tmp32[2]), (s3 ^= tmp32[3]));
          ({ s0, s1, s2, s3 } = encrypt(xk, s0, s1, s2, s3));
          ((o[i++] = s0), (o[i++] = s1), (o[i++] = s2), (o[i++] = s3));
          // The padding scratch contains the final plaintext tail; wipe it as soon as consumed.
          clean(tmp32);
        }
        swap32IfBE(o);
        clean(...toClean);
        if (input !== plaintext) clean(input);
        return _out as Uint8Array<ArrayBuffer>;
      },
      decrypt(ciphertext: Uint8Array, dst?: Uint8Array): Uint8Array<ArrayBuffer> {
        // Validate inputs before expanding the key, so a validation throw
        // never leaves an unwiped expanded key behind.
        validateBlockDecrypt(ciphertext, dst);
        const xk = expandKeyDecLE(key);
        if (dst === undefined) dst = new Uint8Array(ciphertext.length);
        let _iv = iv;
        const toClean: (Uint8Array | Uint32Array)[] = [xk];
        // Copy on BE or misaligned inputs so IV normalization and the mutable
        // local chaining state never write back into caller IV bytes.
        if (!isLE || !isAligned32(_iv)) toClean.push((_iv = copyBytes(_iv)));
        const n32 = u32(_iv);
        swap32IfBE(n32);
        // Copy on BE or misaligned ciphertext so u32()/swap32IfBE()
        // normalization never mutates caller bytes in place before decrypt().
        if (!isLE || !isAligned32(ciphertext)) toClean.push((ciphertext = copyBytes(ciphertext)));
        const b = u32(ciphertext);
        const o = u32(dst);
        swap32IfBE(b);
        // prettier-ignore
        let s0 = n32[0], s1 = n32[1], s2 = n32[2], s3 = n32[3];
        for (let i = 0; i + 4 <= b.length;) {
          // prettier-ignore
          const ps0 = s0, ps1 = s1, ps2 = s2, ps3 = s3;
          ((s0 = b[i + 0]), (s1 = b[i + 1]), (s2 = b[i + 2]), (s3 = b[i + 3]));
          const { s0: o0, s1: o1, s2: o2, s3: o3 } = decrypt(xk, s0, s1, s2, s3);
          ((o[i++] = o0 ^ ps0), (o[i++] = o1 ^ ps1), (o[i++] = o2 ^ ps2), (o[i++] = o3 ^ ps3));
        }
        swap32IfBE(o);
        clean(...toClean);
        return validatePKCS(dst, pkcs5);
      },
    };
  }
);

/**
 * CFB (CFB-128): Cipher Feedback Mode with 128-bit segments. The input for the
 * block cipher is the previous cipher output.
 * Unauthenticated: needs MAC.
 * @param key - AES key bytes.
 * @param iv - 16-byte unpredictable initialization vector.
 * @returns Cipher instance with `encrypt()` and `decrypt()`.
 * @example
 * Encrypts a short message with feedback mode and a fresh key/IV pair.
 *
 * ```ts
 * import { cfb } from '@noble/ciphers/aes.js';
 * import { randomBytes } from '@noble/ciphers/utils.js';
 * const key = randomBytes(16);
 * const iv = randomBytes(16);
 * const cipher = cfb(key, iv);
 * cipher.encrypt(new Uint8Array([1, 2, 3]));
 * ```
 */
export const cfb: ((key: Uint8Array, iv: Uint8Array) => CipherWithOutput) & {
  blockSize: number;
  nonceLength: number;
} = /* @__PURE__ */ wrapCipher(
  { blockSize: 16, nonceLength: 16 },
  function aescfb(key: Uint8Array, iv: Uint8Array): CipherWithOutput {
    function processCfb(
      src: Uint8Array,
      isEncrypt: boolean,
      dst?: Uint8Array
    ): Uint8Array<ArrayBuffer> {
      abytes(src);
      const srcLen = src.length;
      dst = getOutput(srcLen, dst);
      // CFB feeds back previous ciphertext, so overlapping src/dst could
      // overwrite bytes that are still needed as the next feedback block.
      if (overlapBytes(src, dst)) throw new RangeError('overlapping src and dst not supported');
      const xk = expandKeyLE(key);
      let _iv = iv;
      const toClean: (Uint8Array | Uint32Array)[] = [xk];
      // Copy on BE or misaligned inputs so u32()/swap32IfBE() normalization
      // never mutates caller IV/src bytes in place before CFB processing.
      if (!isLE || !isAligned32(_iv)) toClean.push((_iv = copyBytes(_iv)));
      if (!isLE || !isAligned32(src)) toClean.push((src = copyBytes(src)));
      const src32 = u32(src);
      const dst32 = u32(dst);
      // NIST SP 800-38A §6.3 feeds back the previous ciphertext segment in
      // both directions: encrypt reuses freshly written dst words, decrypt
      // reuses the source ciphertext words.
      const next32 = isEncrypt ? dst32 : src32;
      const n32 = u32(_iv);
      swap32IfBE(src32);
      swap32IfBE(n32);
      // prettier-ignore
      let s0 = n32[0], s1 = n32[1], s2 = n32[2], s3 = n32[3];
      for (let i = 0; i + 4 <= src32.length;) {
        const { s0: e0, s1: e1, s2: e2, s3: e3 } = encrypt(xk, s0, s1, s2, s3);
        dst32[i + 0] = src32[i + 0] ^ e0;
        dst32[i + 1] = src32[i + 1] ^ e1;
        dst32[i + 2] = src32[i + 2] ^ e2;
        dst32[i + 3] = src32[i + 3] ^ e3;
        ((s0 = next32[i++]), (s1 = next32[i++]), (s2 = next32[i++]), (s3 = next32[i++]));
      }
      // leftovers (less than block)
      const start = BLOCK_SIZE * Math.floor(src32.length / BLOCK_SIZE32);
      if (start < srcLen) {
        // The byte tail loop reads `src` directly; restore any BE-swapped tail words first.
        if (!isLE) swap32IfBE(src32.subarray(start / 4));
        // Byte-oriented API: for a final short tail, reuse the next CFB-128
        // output block and XOR only the needed prefix. RFC 3826 §3.1.3 /
        // §3.1.4 describes the same no-padding rule at bit granularity for a
        // final r<=128 segment.
        ({ s0, s1, s2, s3 } = encrypt(xk, s0, s1, s2, s3));
        const tmp = new Uint32Array([s0, s1, s2, s3]);
        swap32IfBE(tmp);
        const buf = u8(tmp);
        for (let i = start, pos = 0; i < srcLen; i++, pos++) dst[i] = src[i] ^ buf[pos];
        clean(buf);
      }
      if (!isLE) swap32IfBE(dst32.subarray(0, start / 4));
      clean(...toClean);
      return dst as Uint8Array<ArrayBuffer>;
    }
    return {
      encrypt: (plaintext: Uint8Array, dst?: Uint8Array) => processCfb(plaintext, true, dst),
      decrypt: (ciphertext: Uint8Array, dst?: Uint8Array) => processCfb(ciphertext, false, dst),
    };
  }
);

// Feeds the GCM / GCM-SIV 128-bit bit-length block into the active GHASH scratch state
// without allocating a temporary buffer or BigInt.
function feedAeadLengths(wipeLen: number, aadLen: number, dataLen: number, rev: boolean): void {
  const aBits = aadLen * 8;
  const dBits = dataLen * 8;
  const ahi = Math.floor(aBits / 0x100000000) | 0;
  const alo = aBits | 0;
  const dhi = Math.floor(dBits / 0x100000000) | 0;
  const dlo = dBits | 0;
  // GCM serializes [len(AAD)]_64be || [len(C)]_64be;
  // POLYVAL reverses [len(AAD)]_64le || [len(P)]_64le -> [len(P)]_64be || [len(AAD)]_64be.
  if (rev) _ghashScratchWord(wipeLen, dhi, dlo, ahi, alo);
  else _ghashScratchWord(wipeLen, ahi, alo, dhi, dlo);
}

/**
 * **GCM** (Galois/Counter Mode): Combines CTR mode with polynomial MAC. Efficient and widely used.
 * Not perfect:
 * a) conservative key wear-out is `2**32` (4B) msgs.
 * b) key wear-out under random nonces is even smaller: `2**23` (8M) messages for `2**-50` chance.
 * c) MAC can be forged: see Poly1305 documentation.
 * @param key - AES key bytes.
 * @param nonce - Nonce bytes (12 recommended, minimum 8; other lengths use GHASH J0 derivation).
 * @param AAD - Additional authenticated data.
 * @returns AEAD cipher instance with a fixed 16-byte tag.
 * @example
 * Encrypts and authenticates plaintext with a fresh key and 12-byte nonce.
 *
 * ```ts
 * import { gcm } from '@noble/ciphers/aes.js';
 * import { randomBytes } from '@noble/ciphers/utils.js';
 * const key = randomBytes(16);
 * const nonce = randomBytes(12);
 * const aad = new TextEncoder().encode('session metadata');
 * const cipher = gcm(key, nonce, aad);
 * cipher.encrypt(new Uint8Array([1, 2, 3]));
 * ```
 */
export const gcm: ((key: Uint8Array, nonce: Uint8Array, AAD?: Uint8Array) => Cipher) & {
  blockSize: number;
  nonceLength: number;
  tagLength: number;
  withAAD: true;
  varSizeNonce: true;
} = /* @__PURE__ */ wrapCipher(
  { blockSize: 16, nonceLength: 12, tagLength: 16, withAAD: true, varSizeNonce: true },
  function aesgcm(key: Uint8Array, nonce: Uint8Array, AAD?: Uint8Array, ...extra: []): Cipher {
    _checkExtraAAD(extra, true);
    // SP 800-38D lets implementations narrow supported IV lengths.
    // This wrapper intentionally requires at least 8 bytes; OpenSSL accepts shorter IVs too.
    // 12-byte nonces take the fast path; other allowed lengths use GHASH to derive J0.
    if (nonce.length < 8) throw new Error('aes/gcm: invalid nonce length');
    const tagLength = 16;
    const is96 = nonce.length === 12;

    function initGcm(xk: Uint32Array, dataLen: number) {
      const aadLen = AAD ? AAD.length : 0;
      const h = encrypt(xk, 0, 0, 0, 0);
      const macLen = is96 ? dataLen + aadLen : dataLen + aadLen + nonce.length;
      const wipeLen = _ghashScratchInit(
        byteSwap(h.s0),
        byteSwap(h.s1),
        byteSwap(h.s2),
        byteSwap(h.s3),
        macLen
      );
      let j0: number;
      let j1: number;
      let j2: number;
      let j3: number;
      // NIST SP 800-38D §7.1: 96-bit nonces append 0x00000001; others derive J0 via GHASH.
      if (is96) {
        j0 = le32(nonce, 0);
        j1 = le32(nonce, 4);
        j2 = le32(nonce, 8);
        j3 = 0x01000000; // BE 0x00000001 in LE word layout
      } else {
        _ghashScratchUpdate(wipeLen, nonce, false);
        const nb = nonce.length * 8;
        _ghashScratchWord(wipeLen, 0, 0, Math.floor(nb / 0x100000000) | 0, nb | 0);
        const st = _ghashScratchState();
        j0 = byteSwap(st[0]);
        j1 = byteSwap(st[1]);
        j2 = byteSwap(st[2]);
        j3 = byteSwap(st[3]);
        _ghashScratchReset();
      }
      const tm = encrypt(xk, j0, j1, j2, j3);
      const c3 = byteSwap((byteSwap(j3) + 1) >>> 0);
      return { wipeLen, aadLen, j0, j1, j2, c3, tm };
    }

    return {
      encrypt(plaintext: Uint8Array): Uint8Array<ArrayBuffer> {
        const xk = expandKeyLE(key);
        const len = plaintext.length;
        const out = new Uint8Array(len + tagLength);
        let wipeLen = 0;
        try {
          const g = initGcm(xk, len);
          wipeLen = g.wipeLen;
          const ct = out.subarray(0, len);
          ctr32Scalar(xk, false, g.j0, g.j1, g.j2, g.c3, plaintext, ct);
          if (AAD && g.aadLen) _ghashScratchUpdate(wipeLen, AAD, false);
          if (len) _ghashScratchUpdate(wipeLen, ct, false);
          feedAeadLengths(wipeLen, g.aadLen, len, false);
          _ghashScratchDigest(
            out,
            len,
            byteSwap(g.tm.s0),
            byteSwap(g.tm.s1),
            byteSwap(g.tm.s2),
            byteSwap(g.tm.s3),
            false
          );
          return out;
        } finally {
          clean(xk);
          if (wipeLen) _ghashScratchWipe(wipeLen);
        }
      },
      decrypt(ciphertext: Uint8Array): Uint8Array<ArrayBuffer> {
        const xk = expandKeyLE(key);
        const data = ciphertext.subarray(0, -tagLength);
        const passedTag = ciphertext.subarray(-tagLength);
        const len = data.length;
        let wipeLen = 0;
        try {
          const g = initGcm(xk, len);
          wipeLen = g.wipeLen;
          if (AAD && g.aadLen) _ghashScratchUpdate(wipeLen, AAD, false);
          if (len) _ghashScratchUpdate(wipeLen, data, false);
          feedAeadLengths(wipeLen, g.aadLen, len, false);
          _ghashScratchDigest(
            AEAD_TAG,
            0,
            byteSwap(g.tm.s0),
            byteSwap(g.tm.s1),
            byteSwap(g.tm.s2),
            byteSwap(g.tm.s3),
            false
          );
          // NIST SP 800-38D §7.2 permits equivalent step orderings; verify the
          // tag before CTR so unauthenticated plaintext is never materialized.
          if (!equalBytes(AEAD_TAG, passedTag)) throw new Error('aes-gcm: invalid tag');
          const out = new Uint8Array(len);
          ctr32Scalar(xk, false, g.j0, g.j1, g.j2, g.c3, data, out);
          return out;
        } finally {
          clean(xk, AEAD_TAG);
          if (wipeLen) _ghashScratchWipe(wipeLen);
        }
      },
    };
  }
);

const limit = (name: string, min: number, max: number) => (value: number) => {
  // Current AES-SIV/GCM-SIV callers pass protocol limits from RFC 8452 / RFC 5297,
  // not arbitrary library-preference bounds.
  // Callers feed Uint8Array.length values here, so safe-integer rejection
  // does not exclude any representable input even when an RFC bound is larger.
  if (!Number.isSafeInteger(value) || min > value || value > max) {
    const minmax = '[' + min + '..' + max + ']';
    throw new Error('' + name + ': expected value in range ' + minmax + ', got ' + value);
  }
};

/**
 * **SIV** (Synthetic IV): GCM with nonce-misuse resistance.
 * Repeating nonces reveal only the fact plaintexts are identical.
 * Also suffers from GCM issues: key wear-out limits & MAC forging.
 * See {@link https://www.rfc-editor.org/rfc/rfc8452 | RFC 8452}.
 * RFC 8452 defines 16-byte and 32-byte AES keys for this mode.
 * This implementation also accepts 24-byte AES-192 keys as a local
 * extension; see the inline comment next to `validateKeyLength(key)` below
 * for the exact scope note.
 * @param key - AES key bytes.
 * @param nonce - 12-byte nonce.
 * @param AAD - Additional authenticated data.
 * @returns AEAD cipher instance.
 * @example
 * Encrypts and authenticates plaintext with a fresh key and nonce, while tolerating reuse.
 *
 * ```ts
 * import { gcmsiv } from '@noble/ciphers/aes.js';
 * import { randomBytes } from '@noble/ciphers/utils.js';
 * const key = randomBytes(16);
 * const nonce = randomBytes(12);
 * const aad = new TextEncoder().encode('session metadata');
 * const cipher = gcmsiv(key, nonce, aad);
 * cipher.encrypt(new Uint8Array([1, 2, 3]));
 * ```
 */
export const gcmsiv: ((key: Uint8Array, nonce: Uint8Array, AAD?: Uint8Array) => Cipher) & {
  blockSize: number;
  nonceLength: number;
  tagLength: number;
  withAAD: true;
  varSizeNonce: true;
} = /* @__PURE__ */ wrapCipher(
  { blockSize: 16, nonceLength: 12, tagLength: 16, withAAD: true, varSizeNonce: true },
  function aessiv(key: Uint8Array, nonce: Uint8Array, AAD?: Uint8Array, ...extra: []): Cipher {
    _checkExtraAAD(extra, true);
    const tagLength = 16;
    // From RFC 8452: Section 6
    const AAD_LIMIT = limit('AAD', 0, 2 ** 36);
    const PLAIN_LIMIT = limit('plaintext', 0, 2 ** 36);
    const NONCE_LIMIT = limit('nonce', 12, 12);
    const CIPHER_LIMIT = limit('ciphertext', 16, 2 ** 36 + 16);
    abytes(key, undefined, 'aes key');
    // RFC 8452 only standardizes 16-byte and 32-byte key-generating keys.
    // The accepted 24-byte path is a local AES-192 extension outside the RFC-defined AEADs.
    validateKeyLength(key);
    NONCE_LIMIT(nonce.length);
    if (AAD !== undefined) AAD_LIMIT(AAD.length);
    const n0 = le32(nonce, 0);
    const n1 = le32(nonce, 4);
    const n2 = le32(nonce, 8);
    function deriveKeys() {
      const xk = expandKeyLE(key);
      const encKeyBytes = new Uint8Array(key.length);
      try {
        // RFC 8452 §4: aes(u32le(0) || nonce)[:8] || aes(u32le(1) || nonce)[:8] ...
        const b0 = encrypt(xk, 0, n0, n1, n2);
        const b1 = encrypt(xk, 1, n0, n1, n2);
        const a0 = b0.s0;
        const a1 = b0.s1;
        const a2 = b1.s0;
        const a3 = b1.s1;
        // Convert LE authKey words (a0..a3) to GHASH key: mulX_GHASH(ByteReverse(H)).
        // ByteReverse([a0,a1,a2,a3]_le) in BE words is simply [a3,a2,a1,a0].
        const m = -(a0 & 1);
        const h3 = (a0 >>> 1) | (a1 << 31);
        const h2 = (a1 >>> 1) | (a2 << 31);
        const h1 = (a2 >>> 1) | (a3 << 31);
        const h0 = (a3 >>> 1) ^ (0xe1000000 & m);
        for (let i = 0, ctr = 2; i < encKeyBytes.length; i += 8, ctr++) {
          const b = encrypt(xk, ctr, n0, n1, n2);
          putLE32(encKeyBytes, i, b.s0);
          putLE32(encKeyBytes, i + 4, b.s1);
        }
        return { h0, h1, h2, h3, encKey: expandKeyLE(encKeyBytes) };
      } finally {
        clean(xk, encKeyBytes);
      }
    }
    function computeSivTag(
      encKey: Uint32Array,
      h0: number,
      h1: number,
      h2: number,
      h3: number,
      data: Uint8Array
    ) {
      const aadLen = AAD ? AAD.length : 0;
      const wipeLen = _ghashScratchInit(h0, h1, h2, h3, data.length + aadLen);
      try {
        if (AAD && aadLen) _ghashScratchUpdate(wipeLen, AAD, true);
        if (data.length) _ghashScratchUpdate(wipeLen, data, true);
        feedAeadLengths(wipeLen, aadLen, data.length, true);
        // ByteReverse(ST_be) in LE words is [ST[3], ST[2], ST[1], ST[0]].
        // XOR with 12-byte nonce, clear MSB of byte 15, and encrypt with encKey.
        const st = _ghashScratchState();
        return encrypt(encKey, st[3] ^ n0, st[2] ^ n1, st[1] ^ n2, st[0] & 0x7fffffff);
      } finally {
        _ghashScratchWipe(wipeLen);
      }
    }
    return {
      encrypt(plaintext: Uint8Array): Uint8Array<ArrayBuffer> {
        PLAIN_LIMIT(plaintext.length);
        const { h0, h1, h2, h3, encKey } = deriveKeys();
        const len = plaintext.length;
        const out = new Uint8Array(len + tagLength);
        try {
          const tag = computeSivTag(encKey, h0, h1, h2, h3, plaintext);
          putLE32(out, len, tag.s0);
          putLE32(out, len + 4, tag.s1);
          putLE32(out, len + 8, tag.s2);
          putLE32(out, len + 12, tag.s3);
          // RFC 8452 §4: initial counter block is tag with bit 7 of byte 15 forced to 1.
          ctr32Scalar(
            encKey,
            true,
            tag.s0,
            tag.s1,
            tag.s2,
            tag.s3 | 0x80000000,
            plaintext,
            out.subarray(0, len)
          );
          return out;
        } finally {
          clean(encKey);
        }
      },
      decrypt(ciphertext: Uint8Array): Uint8Array<ArrayBuffer> {
        CIPHER_LIMIT(ciphertext.length);
        const data = ciphertext.subarray(0, -tagLength);
        const tag = ciphertext.subarray(-tagLength);
        const { h0, h1, h2, h3, encKey } = deriveKeys();
        const plaintext = new Uint8Array(data.length);
        try {
          ctr32Scalar(
            encKey,
            true,
            le32(tag, 0),
            le32(tag, 4),
            le32(tag, 8),
            le32(tag, 12) | 0x80000000,
            data,
            plaintext
          );
          const expected = computeSivTag(encKey, h0, h1, h2, h3, plaintext);
          putLE32(AEAD_TAG, 0, expected.s0);
          putLE32(AEAD_TAG, 4, expected.s1);
          putLE32(AEAD_TAG, 8, expected.s2);
          putLE32(AEAD_TAG, 12, expected.s3);
          // RFC 8452 §5: plaintext is unauthenticated here and MUST NOT be
          // returned until the expected-tag check completes successfully.
          if (!equalBytes(tag, AEAD_TAG)) {
            clean(plaintext);
            throw new Error('invalid polyval tag');
          }
          return plaintext;
        } finally {
          clean(encKey, AEAD_TAG);
        }
      },
    };
  }
);

function isBytes32(a: unknown): a is Uint32Array {
  // Plain `instanceof Uint32Array` is too strict for cross-realm expanded-key views.
  // This is only a best-effort unsafe-export guard, not a provenance proof for `expandKeyLE`.
  return (
    a instanceof Uint32Array || (ArrayBuffer.isView(a) && a.constructor.name === 'Uint32Array')
  );
}

// Unsafe single-block helpers: mutate `block` in place and require its 16-byte
// Uint8Array view to be 4-byte aligned because `u32(block)` reinterprets it.
function encryptBlock(xk: Uint32Array, block: Uint8Array): Uint8Array<ArrayBuffer> {
  abytes(block, 16, 'block');
  if (!isBytes32(xk)) throw new Error('_encryptBlock accepts result of expandKeyLE');
  const b32 = u32(block);
  swap32IfBE(b32);
  let { s0, s1, s2, s3 } = encrypt(xk, b32[0], b32[1], b32[2], b32[3]);
  ((b32[0] = s0), (b32[1] = s1), (b32[2] = s2), (b32[3] = s3));
  swap32IfBE(b32);
  return block as Uint8Array<ArrayBuffer>;
}

function decryptBlock(xk: Uint32Array, block: Uint8Array): Uint8Array<ArrayBuffer> {
  abytes(block, 16, 'block');
  if (!isBytes32(xk)) throw new Error('_decryptBlock accepts result of expandKeyLE');
  const b32 = u32(block);
  swap32IfBE(b32);
  let { s0, s1, s2, s3 } = decrypt(xk, b32[0], b32[1], b32[2], b32[3]);
  ((b32[0] = s0), (b32[1] = s1), (b32[2] = s2), (b32[3] = s3));
  swap32IfBE(b32);
  return block as Uint8Array<ArrayBuffer>;
}

/**
 * AES-W (base for AESKW/AESKWP).
 * Specs:
 * {@link https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-38F.pdf | SP800-38F},
 * {@link https://www.rfc-editor.org/rfc/rfc3394 | RFC 3394},
 * {@link https://www.rfc-editor.org/rfc/rfc5649 | RFC 5649}.
 * Shared core mutates `out` in place; callers are responsible for prepending
 * the right IV/AIV and checking the recovered value after decrypt.
 */
const AESW = {
  /*
  High-level pseudocode:
  ```
  A: u64 = IV
  out = []
  for (let i=0, ctr = 0; i<6; i++) {
    for (const chunk of chunks(plaintext, 8)) {
      A ^= swapEndianess(ctr++)
      [A, res] = chunks(encrypt(A || chunk), 8);
      out ||= res
    }
  }
  out = A || out
  ```
  Decrypt is the same, but reversed.
  */
  encrypt(kek: Uint8Array, out: Uint8Array) {
    // Current implementation keeps RFC 3394/5649 `t` in a u32-shaped counter,
    // so the shared core caps plaintext below 4 GiB even though the specs allow more.
    if (out.length >= 2 ** 32) throw new Error('plaintext should be less than 4gb');
    const xk = expandKeyLE(kek);
    // 16-byte `S = A || P[1]` is the RFC 5649 KWP special case for n=1;
    // KW callers never reach it because KW requires at least two plaintext semiblocks.
    if (out.length === 16) encryptBlock(xk, out);
    else {
      const o32 = u32(out);
      swap32IfBE(o32);
      // prettier-ignore
      let a0 = o32[0], a1 = o32[1]; // A
      for (let j = 0, ctr = 1; j < 6; j++) {
        for (let pos = 2; pos < o32.length; pos += 2, ctr++) {
          const { s0, s1, s2, s3 } = encrypt(xk, a0, a1, o32[pos], o32[pos + 1]);
          // A = MSB(64, B) ^ t where t = (n*j)+i. Under the 32-bit length cap
          // above, `t` fits in the low half of `[t]_64`, so xor only the low
          // 32 bits of A after converting `ctr` to network order.
          ((a0 = s0), (a1 = s1 ^ byteSwap(ctr)), (o32[pos] = s2), (o32[pos + 1] = s3));
        }
      }
      ((o32[0] = a0), (o32[1] = a1)); // out = A || out
      swap32IfBE(o32);
    }
    xk.fill(0);
  },
  decrypt(kek: Uint8Array, out: Uint8Array) {
    // Same implementation cap on the recovered plaintext length after
    // removing the 8-byte A/IV prefix.
    if (out.length - 8 >= 2 ** 32) throw new Error('ciphertext should be less than 4gb');
    const xk = expandKeyDecLE(kek);
    const chunks = out.length / 8 - 1; // first chunk is IV
    // `n = 2` semiblocks is the RFC 5649 KWP special case; KW ciphertexts
    // always have at least three semiblocks and therefore use the W^-1 loop.
    if (chunks === 1) decryptBlock(xk, out);
    else {
      const o32 = u32(out);
      swap32IfBE(o32);
      // prettier-ignore
      let a0 = o32[0], a1 = o32[1]; // A
      for (let j = 0, ctr = chunks * 6; j < 6; j++) {
        for (let pos = chunks * 2; pos >= 1; pos -= 2, ctr--) {
          a1 ^= byteSwap(ctr);
          const { s0, s1, s2, s3 } = decrypt(xk, a0, a1, o32[pos], o32[pos + 1]);
          ((a0 = s0), (a1 = s1), (o32[pos] = s2), (o32[pos + 1] = s3));
        }
      }
      ((o32[0] = a0), (o32[1] = a1));
      swap32IfBE(o32);
    }
    xk.fill(0);
  },
};

// RFC 3394 §2.2.3.1 / NIST SP 800-38F Algorithm 3 / Algorithm 4: KW prepends
// the default 64-bit ICV1 and unwrap must verify the same value.
const AESKW_IV = /* @__PURE__ */ new Uint8Array(8).fill(0xa6); // A6A6A6A6A6A6A6A6

/**
 * AES-KW (key-wrap). Injects static IV into plaintext, adds counter, encrypts 6 times.
 * Reduces block size from 16 to 8 bytes.
 * Plaintext must be a non-empty multiple of 8 bytes with minimum 16 bytes.
 * 8-byte inputs use aeskwp.
 * Wrapped ciphertext must be a multiple of 8 bytes with minimum 24 bytes.
 * For padded version, use aeskwp.
 * See {@link https://www.rfc-editor.org/rfc/rfc3394/ | RFC 3394} and
 * {@link https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-38F.pdf | NIST SP 800-38F}.
 * @param kek - AES key-encryption key.
 * @returns Key-wrap cipher instance.
 * As with other `wrapCipher(...)` wrappers, `encrypt()` is single-use per
 * instance.
 * @example
 * Wraps a 128-bit content-encryption key with a fresh key-encryption key.
 *
 * ```ts
 * import { aeskw } from '@noble/ciphers/aes.js';
 * import { randomBytes } from '@noble/ciphers/utils.js';
 * const kek = randomBytes(16);
 * const cek = randomBytes(16);
 * const wrap = aeskw(kek);
 * wrap.encrypt(cek);
 * ```
 */
export const aeskw: ((kek: Uint8Array) => Cipher) & {
  blockSize: number;
} = /* @__PURE__ */ wrapCipher({ blockSize: 8 }, (kek: Uint8Array): Cipher => ({
  encrypt(plaintext: Uint8Array): Uint8Array<ArrayBuffer> {
    if (!plaintext.length || plaintext.length % 8 !== 0)
      throw new Error('invalid plaintext length');
    // RFC 3394 / NIST SP 800-38F define KW only for >=2 plaintext
    // semiblocks; the 1-semiblock case belongs to RFC 5649 KWP.
    if (plaintext.length === 8) throw new Error('8-byte keys not allowed, use AESKWP');
    const out = concatBytes(AESKW_IV, plaintext);
    AESW.encrypt(kek, out);
    return out;
  },
  decrypt(ciphertext: Uint8Array): Uint8Array<ArrayBuffer> {
    // ciphertext must be at least 24 bytes and a multiple of 8 bytes
    // 24 because should have at least two block (1 iv + 2).
    // Replace with 16 to enable '8-byte keys'
    if (ciphertext.length % 8 !== 0 || ciphertext.length < 3 * 8)
      throw new Error('invalid ciphertext length');
    // AESW.decrypt() mutates its buffer in place, so keep caller ciphertext
    // immutable across the unwrap, ICV1 check, and IV scrubbing below.
    const out = copyBytes(ciphertext);
    AESW.decrypt(kek, out);
    if (!equalBytes(out.subarray(0, 8), AESKW_IV)) throw new Error('integrity check failed');
    out.subarray(0, 8).fill(0); // ciphertext.subarray(0, 8) === IV, but we clean it anyway
    return out.subarray(8);
  },
}));

/*
We don't support 8-byte keys. The rabbit hole:

- Wycheproof says: "NIST SP 800-38F does not define the wrapping of 8 byte keys.
  RFC 3394 Section 2  on the other hand specifies that 8 byte keys are wrapped
  by directly encrypting one block with AES."
    - {@link https://github.com/C2SP/wycheproof/blob/master/doc/key_wrap.md | Wycheproof key-wrap note}
    - "RFC 3394 specifies in Section 2, that the input for the key wrap
      algorithm must be at least two blocks and otherwise the constant
      field and key are simply encrypted with ECB as a single block"
- What RFC 3394 actually says (in Section 2):
    - "Before being wrapped, the key data is parsed into n blocks of 64 bits.
      The only restriction the key wrap algorithm places on n is that n be
      at least two"
    - "For key data with length less than or equal to 64 bits, the constant
      field used in this specification and the key data form a single
      128-bit codebook input making this key wrap unnecessary."
- Which means "assert(n >= 2)" and "use something else for 8 byte keys"
- NIST SP800-38F actually prohibits 8-byte in "5.3.1 Mandatory Limits".
  It states that plaintext for KW should be "2 to 2^54 -1 semiblocks".
- So, where does "directly encrypt single block with AES" come from?
    - Not RFC 3394. Pseudocode of key wrap in 2.2 explicitly uses
      loop of 6 for any code path
    - There is a weird W3C spec:
      {@link https://www.w3.org/TR/2002/REC-xmlenc-core-20021210/Overview.html#kw-aes128 | XML Encryption AES key-wrap section}
    - This spec is outdated, as admitted by Wycheproof authors
    - There is RFC 5649 for padded key wrap, which is padding construction on
      top of AESKW. In '4.1.2' it says: "If the padded plaintext contains exactly
      eight octets, then prepend the AIV as defined in Section 3 above to P[1] and
      encrypt the resulting 128-bit block using AES in ECB mode [Modes] with key
      K (the KEK).  In this case, the output is two 64-bit blocks C[0] and C[1]:"
    - Browser subtle crypto is actually crashes on wrapping keys less than 16 bytes:
      `Error: error:1C8000E6:Provider routines::invalid input length]
       { opensslErrorStack: [ 'error:030000BD:digital envelope routines::update error' ]`

In the end, seems like a bug in Wycheproof.
The 8-byte check can be easily disabled inside of AES_W.
*/

// RFC 5649 §3 / NIST SP 800-38F Algorithm 5 / Algorithm 6: KWP uses ICV2 as
// the high 32 bits of the AIV; the low 32 bits carry the MLI in network order.
const AESKWP_IV = 0xa65959a6; // single u32le value

/**
 * AES-KW, but with padding and allows random keys.
 * Uses the RFC 5649 alternative initial value; the second u32 stores the
 * 32-bit MLI in network order.
 * Wrapped ciphertext must be at least 16 bytes; malformed lengths are
 * rejected during AIV/padding checks.
 * See {@link https://www.rfc-editor.org/rfc/rfc5649 | RFC 5649}.
 * @param kek - AES key-encryption key.
 * @returns Padded key-wrap cipher instance.
 * @example
 * Wraps a short key blob using the padded variant and a fresh key-encryption key.
 *
 * ```ts
 * import { aeskwp } from '@noble/ciphers/aes.js';
 * import { randomBytes } from '@noble/ciphers/utils.js';
 * const kek = randomBytes(16);
 * const wrap = aeskwp(kek);
 * wrap.encrypt(new Uint8Array([1, 2, 3]));
 * ```
 */
export const aeskwp: ((kek: Uint8Array) => Cipher) & {
  blockSize: number;
} = /* @__PURE__ */ wrapCipher({ blockSize: 8 }, (kek: Uint8Array): Cipher => ({
  encrypt(plaintext: Uint8Array): Uint8Array<ArrayBuffer> {
    if (!plaintext.length) throw new Error('invalid plaintext length');
    const padded = Math.ceil(plaintext.length / 8) * 8;
    const out = new Uint8Array(8 + padded);
    out.set(plaintext, 8);
    const out32 = u32(out);
    out32[0] = swap8IfBE(AESKWP_IV);
    // RFC 5649 §3: the low 32 bits of the AIV carry the octet-length MLI in
    // network order, even though this buffer is addressed through LE u32s.
    out32[1] = swap8IfBE(byteSwap(plaintext.length));
    AESW.encrypt(kek, out);
    return out;
  },
  decrypt(ciphertext: Uint8Array): Uint8Array<ArrayBuffer> {
    // 16 because should have at least one block
    if (ciphertext.length < 16) throw new Error('invalid ciphertext length');
    // AESW.decrypt() mutates its buffer in place, so keep caller ciphertext
    // immutable across the unwrap, AIV checks, and IV scrubbing below.
    const out = copyBytes(ciphertext);
    const o32 = u32(out);
    AESW.decrypt(kek, out);
    const len = byteSwap(swap8IfBE(o32[1])) >>> 0;
    const padded = Math.ceil(len / 8) * 8;
    if (swap8IfBE(o32[0]) !== AESKWP_IV || out.length - 8 !== padded)
      throw new Error('integrity check failed');
    // RFC 5649 §3 / NIST SP 800-38F Algorithm 6: recovered padding length
    // must be in [0,7], and every recovered pad octet must be zero.
    for (let i = len; i < padded; i++)
      if (out[8 + i] !== 0) throw new Error('integrity check failed');
    out.subarray(0, 8).fill(0); // ciphertext.subarray(0, 8) === IV, but we clean it anyway
    return out.subarray(8, 8 + len);
  },
}));

class _AesCtrDRBG implements PRG {
  readonly blockLen: number;
  private key: Uint8Array<ArrayBuffer>;
  private nonce: Uint8Array<ArrayBuffer>;
  private state: Uint8Array<ArrayBuffer>;
  private reseedCnt: number;
  private destroyed = false;
  constructor(keyLen: number, seed: Uint8Array, personalization?: Uint8Array) {
    this.blockLen = BLOCK_SIZE;
    const keyLenBytes = keyLen / 8;
    const nonceLen = 16;
    // Store the full seedlen state as key || V so CTR_DRBG_Update-style steps
    // can rewrite the entire internal state in place.
    this.state = new Uint8Array(keyLenBytes + nonceLen);
    this.key = this.state.subarray(0, keyLenBytes);
    this.nonce = this.state.subarray(keyLenBytes, keyLenBytes + nonceLen);
    this.reseedCnt = 1;
    // Keep the stored counter one step ahead of SP 800-90A's formal V so
    // ctr(key, nonce) uses the next counter block directly.
    incBytes(this.nonce, false, 1);
    this.addEntropy(seed, personalization);
  }
  private update(data?: Uint8Array) {
    // cannot re-use state here, because we will wipe current key
    processCtr(this.key, this.nonce, new Uint8Array(this.state.length), this.state);
    if (data) {
      abytes(data);
      // CTR_DRBG without a derivation function pads shorter additional_input
      // with zeros to seedlen, so XOR only the provided prefix here.
      for (let i = 0; i < data.length; i++) this.state[i] ^= data[i];
    }
    // Keep storing V+1 so the next ctr(key, nonce) call starts from the
    // spec's post-update counter state.
    incBytes(this.nonce, false, 1);
  }
  // Optional `info` is additional input XORed into the reseed block and is
  // limited to the internal state width.
  addEntropy(seed: Uint8Array, info?: Uint8Array): void {
    if (this.destroyed) throw new Error('cannot use destroyed DRBG');
    abytes(seed, this.state.length, 'seed');
    // Copy caller entropy before XORing in personalization/additional input,
    // then wipe the mixed seed material after CTR_DRBG_Update consumes it.
    const _seed = copyBytes(seed);
    try {
      // Only `undefined` means "no additional input"; an empty Uint8Array is valid empty input.
      if (info !== undefined) {
        abytes(info, undefined, 'info');
        if (info.length > _seed.length) throw new RangeError('info length is too big');
        for (let i = 0; i < info.length; i++) _seed[i] ^= info[i];
      }
      this.update(_seed);
      this.reseedCnt = 1;
    } finally {
      _seed.fill(0);
    }
  }
  // Optional `info` is additional input for the pre/post-update steps; bytes
  // SP 800-90A Rev. 1 CTR_DRBG without a derivation function limits
  // additional_input to seedlen, which is exactly this internal state width.
  randomBytes(len: number, info?: Uint8Array): Uint8Array<ArrayBuffer> {
    if (this.destroyed) throw new Error('cannot use destroyed DRBG');
    anumber(len);
    // SP 800-90A Table 3 caps AES CTR_DRBG requests at 2^16 bits = 65536 bytes.
    if (len > 2 ** 16) throw new RangeError('requested output is too big');
    // The spec allows generate while reseed_counter == reseed_interval and increments afterwards.
    if (this.reseedCnt > 2 ** 48) throw new Error('entropy exhausted');
    // Only `undefined` means "no additional input"; null / 0 / '' are type errors.
    if (info !== undefined) {
      abytes(info, undefined, 'info');
      if (info.length > this.state.length) throw new RangeError('info length is too big');
      // SP 800-90A skips the pre-generate update for empty additional input.
      if (info.length) this.update(info);
    }
    const res = new Uint8Array(len);
    processCtr(this.key, this.nonce, res, res);
    incBytes(this.nonce, false, Math.ceil(len / this.blockLen));
    this.update(info);
    this.reseedCnt++;
    return res;
  }
  // Zeroes the current state and marks the instance destroyed. Fails closed:
  // any later randomBytes()/addEntropy() throws instead of continuing from the
  // zeroed state (which would make subsequent output the predictable zero-key stream).
  clean(): void {
    // `key` and `nonce` alias this backing buffer, so one fill wipes the full
    // secret state in place.
    this.state.fill(0);
    this.reseedCnt = 0;
    this.destroyed = true;
  }
}

/**
 * Factory for AES-CTR DRBG instances.
 * @param seed - Initial entropy input.
 * @param personalization - Optional personalization string mixed into the state.
 * @returns Seeded AES-CTR DRBG instance.
 */
export type AesCtrDrbg = (seed: Uint8Array, personalization?: Uint8Array) => _AesCtrDRBG;

// Internal helper for the exported 128-bit and 256-bit aliases; other key
// lengths are not validated here.
const createAesDrbg: (keyLen: number) => AesCtrDrbg = (keyLen) => {
  return (seed, personalization = undefined) => new _AesCtrDRBG(keyLen, seed, personalization);
};

/**
 * AES-CTR DRBG 128-bit - CSPRNG (cryptographically secure pseudorandom number generator).
 * It's best to limit usage to non-production, non-critical cases: for example, test-only.
 * @param seed - Initial 32-byte entropy input.
 * @param personalization - Optional personalization string.
 * @returns Seeded DRBG instance. The concrete methods also accept optional additional-input bytes.
 * @example
 * Seeds the test-only AES-CTR DRBG from fresh entropy and reads bytes from it.
 *
 * ```ts
 * import { rngAesCtrDrbg128 } from '@noble/ciphers/aes.js';
 * import { randomBytes } from '@noble/ciphers/utils.js';
 * const seed = randomBytes(32);
 * const prg = rngAesCtrDrbg128(seed);
 * prg.randomBytes(8);
 * ```
 */
export const rngAesCtrDrbg128: AesCtrDrbg = /* @__PURE__ */ createAesDrbg(128);
/**
 * AES-CTR DRBG 256-bit - CSPRNG (cryptographically secure pseudorandom number generator).
 * It's best to limit usage to non-production, non-critical cases: for example, test-only.
 * @param seed - Initial 48-byte entropy input.
 * @param personalization - Optional personalization string.
 * @returns Seeded DRBG instance. The concrete methods also accept optional additional-input bytes.
 * @example
 * Seeds the test-only AES-CTR DRBG from fresh entropy and reads bytes from it.
 *
 * ```ts
 * import { rngAesCtrDrbg256 } from '@noble/ciphers/aes.js';
 * import { randomBytes } from '@noble/ciphers/utils.js';
 * const seed = randomBytes(48);
 * const prg = rngAesCtrDrbg256(seed);
 * prg.randomBytes(8);
 * ```
 */
export const rngAesCtrDrbg256: AesCtrDrbg = /* @__PURE__ */ createAesDrbg(256);

//#region CMAC

/**
 * Left-shift by one bit and conditionally XOR with 0x87:
 * ```
 * if MSB(L) is equal to 0
 * then    K1 := L << 1;
 * else    K1 := (L << 1) XOR const_Rb;
 * ```
 *
 * Specs:
 * {@link https://www.rfc-editor.org/rfc/rfc4493.html#section-2.3 | RFC 4493 Section 2.3},
 * {@link https://datatracker.ietf.org/doc/html/rfc5297.html#section-2.3 | RFC 5297 Section 2.3}
 *
 * @returns modified `block` (for chaining)
 */
function dbl<T extends Uint8Array>(block: T): T {
  let carry = 0;

  // Left shift by 1 bit
  for (let i = BLOCK_SIZE - 1; i >= 0; i--) {
    const newCarry = (block[i] & 0x80) >>> 7;
    block[i] = (block[i] << 1) | carry;
    carry = newCarry;
  }

  // XOR with 0x87 if there was a carry from the most significant bit.
  // RFC 4493 §2.3 / RFC 5297 §2.1: 0x87 is const_Rb for doubling in the
  // CMAC/S2V finite field with primitive polynomial x^128 + x^7 + x^2 + x + 1.
  // Branchless: `carry` derives from secret CMAC subkey material.
  block[BLOCK_SIZE - 1] ^= 0x87 & -carry;

  return block;
}

/**
 * `a XOR b`, running in-place on `a`.
 * @param a left operand and output
 * @param b right operand
 * @returns `a` (for chaining)
 */
function xorBlock<T extends Uint8Array>(a: T, b: Uint8Array): T {
  if (a.length !== b.length) throw new Error('xorBlock: blocks must have same length');
  for (let i = 0; i < a.length; i++) {
    a[i] = a[i] ^ b[i];
  }
  return a;
}

/**
 * xorend as defined in
 * {@link https://datatracker.ietf.org/doc/html/rfc5297.html#section-2.1 | RFC 5297 Section 2.1}.
 *
 * ```
 * leftmost(A, len(A)-len(B)) || (rightmost(A, len(B)) xor B)
 * ```
 *
 * Mutates `a` in place so the left prefix stays untouched and only the
 * rightmost `len(B)` bytes are xored with `b`.
 */
function xorend<T extends Uint8Array>(a: T, b: Uint8Array): T {
  if (b.length > a.length) {
    throw new Error('xorend: expected len(B) <= len(A)');
  }
  // keep leftmost part of `a` unchanged
  // and xor only the rightmost part:
  const offset = a.length - b.length;
  for (let i = 0; i < b.length; i++) {
    a[offset + i] = a[offset + i] ^ b[i];
  }
  return a;
}

/**
 * Internal CMAC class.
 */
class _CMAC implements IHash2 {
  readonly blockLen: number = BLOCK_SIZE;
  readonly outputLen: number = BLOCK_SIZE;
  // CMAC can only decide between `K1` and `K2` once the true final block is known,
  // so updates process older blocks eagerly but keep one pending block buffered.
  private buffer: Uint8Array;
  private pos: number;
  protected finished: boolean;
  protected destroyed: boolean;
  private k1: Uint8Array;
  private k2: Uint8Array;
  private x: Uint8Array;
  private x32: Uint32Array;
  private xk: Uint32Array;

  constructor(key: Uint8Array) {
    abytes(key, undefined, 'aes key');
    validateKeyLength(key);
    this.xk = expandKeyLE(key);
    this.buffer = new Uint8Array(BLOCK_SIZE);
    this.pos = 0;
    this.finished = false;
    this.destroyed = false;
    this.x = new Uint8Array(BLOCK_SIZE);
    // Cached word view over `x`: process() runs once per 16 input bytes, so
    // it must not re-create views or re-validate per block like encryptBlock().
    this.x32 = u32(this.x);
    // L = AES_encrypt(K, const_Zero)
    const L = new Uint8Array(BLOCK_SIZE);
    encryptBlock(this.xk, L);
    // Generate subkeys K1 and K2 from the main key according to
    // {@link https://www.rfc-editor.org/rfc/rfc4493.html#section-2.3 | RFC 4493 Section 2.3}
    // K1
    this.k1 = dbl(L);
    this.k2 = dbl(new Uint8Array(this.k1));
  }

  // Consumes 16 bytes of `data` starting at `pos`; `pos` avoids a per-block
  // subarray view allocation in update().
  private process(data: Uint8Array, pos: number): void {
    // RFC 4493 §2.4 step 6 loop body: Y := X XOR M_i; X := AES-128(K, Y).
    const { x, x32, xk } = this;
    for (let i = 0; i < BLOCK_SIZE; i++) x[i] ^= data[pos + i];
    swap32IfBE(x32);
    const { s0, s1, s2, s3 } = encrypt(xk, x32[0], x32[1], x32[2], x32[3]);
    ((x32[0] = s0), (x32[1] = s1), (x32[2] = s2), (x32[3] = s3));
    swap32IfBE(x32);
  }

  update(data: Uint8Array): this {
    aexists(this);
    abytes(data);
    let pos = 0;
    if (this.pos) {
      const take = Math.min(BLOCK_SIZE - this.pos, data.length);
      this.buffer.set(data.subarray(0, take), this.pos);
      this.pos += take;
      pos = take;
      if (this.pos === BLOCK_SIZE && pos < data.length) {
        this.process(this.buffer, 0);
        this.pos = 0;
      }
    }
    // Keep one complete block buffered: an exact 16-byte tail may still be
    // M_n, and digestInto() must decide there whether RFC 4493 uses K1 or K2.
    while (pos + BLOCK_SIZE < data.length) {
      this.process(data, pos);
      pos += BLOCK_SIZE;
    }
    if (pos < data.length) {
      this.buffer.set(data.subarray(pos), 0);
      this.pos = data.length - pos;
    }
    return this;
  }

  // See {@link https://www.rfc-editor.org/rfc/rfc4493.html#section-2.4 | RFC 4493 Section 2.4}.
  digestInto(out: Uint8Array): void {
    aexists(this);
    // `digestInto(out)` is the no-allocation fast path, so AES block re-use below
    // requires a 32-bit-aligned caller buffer instead of hidden temp copies.
    aoutput32(out, this);
    this.finished = true;
    // `digestInto()` accepts out.length >= outputLen, so only the first block stores the tag.
    const view = out.subarray(0, this.outputLen);
    let last = new Uint8Array(BLOCK_SIZE);
    if (this.pos === BLOCK_SIZE) {
      // M_last := M_n XOR K1;
      last.set(this.buffer);
      xorBlock(last, this.k1);
    } else {
      // M_last := padding(M_n) XOR K2;
      //
      // [...] padding(x) is the concatenation of x and a single '1',
      // followed by the minimum number of '0's, so that the total length is
      // equal to 128 bits.
      last.set(this.buffer.subarray(0, this.pos));
      last[this.pos] = 0x80; // single '1' bit
      xorBlock(last, this.k2);
    }
    view.set(this.x); // X := AES_CBC(K, M_1..M_{n-1})
    xorBlock(view, last); // Y := X XOR M_last
    encryptBlock(this.xk, view); // T := AES-128(K, Y)
    clean(last);
  }

  digest(): Uint8ArrayBuffer {
    const { buffer, outputLen } = this;
    this.digestInto(buffer);
    // Copy out before destroy() wipes the internal digest buffer in place.
    const res = buffer.slice(0, outputLen);
    this.destroy();
    return res;
  }

  destroy(): void {
    const { buffer, destroyed, x, xk, k1, k2 } = this;
    if (destroyed) return;
    this.destroyed = true;
    // Wipe the buffered tail, chaining value, expanded AES key, and both CMAC subkeys.
    clean(buffer, x, xk, k1, k2);
  }
}

/**
 * AES-CMAC (Cipher-based Message Authentication Code).
 * Specs: {@link https://www.rfc-editor.org/rfc/rfc4493.html | RFC 4493}.
 * @param msg - Message bytes to authenticate.
 * @param key - AES key bytes.
 * @returns 16-byte authentication tag. `cmac.create(...)` follows the same incremental MAC shape as
 * the other keyed helpers in this repo, including `blockLen`,
 * `outputLen`, `digestInto()` and `destroy()`.
 * @example
 * Authenticates a message with AES-CMAC and a fresh key.
 *
 * ```ts
 * import { cmac } from '@noble/ciphers/aes.js';
 * import { randomBytes } from '@noble/ciphers/utils.js';
 * const key = randomBytes(16);
 * cmac(new Uint8Array(), key);
 * ```
 */
// The 16-byte probe key is only used to read static metadata; runtime CMAC
// still accepts AES-128/192/256 keys.
export const cmac: CMac<_CMAC> = /* @__PURE__ */ wrapMacConstructor(
  16,
  (key: Uint8Array) => new _CMAC(key)
);

/**
 * S2V (Synthetic Initialization Vector) function as described in
 * {@link https://datatracker.ietf.org/doc/html/rfc5297.html#section-2.4 | RFC 5297 Section 2.4}.
 *
 * ```
 * S2V(K, S1, ..., Sn) {
 *   if n = 0 then
 *     return V = AES-CMAC(K, <one>)
 *   fi
 *   D = AES-CMAC(K, <zero>)
 *   for i = 1 to n-1 do
 *     D = dbl(D) xor AES-CMAC(K, Si)
 *   done
 *   if len(Sn) >= 128 then
 *     T = Sn xorend D
 *   else
 *     T = dbl(D) xor pad(Sn)
 *   fi
 *   return V = AES-CMAC(K, T)
 * }
 * ```
 *
 * S2V takes a key and a vector of strings S1, S2, ..., Sn and returns a 128-bit string.
 * The S2V function is used to generate a synthetic IV for AES-SIV.
 *
 * @param key - AES key (128, 192, or 256 bits)
 * @param strings - Array of byte arrays to process
 * @returns 128-bit synthetic IV
 */
function cmacOne(msg: Uint8Array, key: Uint8Array): Uint8Array<ArrayBuffer> {
  return new _CMAC(key).update(msg).digest();
}

function s2v(key: Uint8Array, strings: Uint8Array[]): Uint8Array<ArrayBuffer> {
  validateKeyLength(key);
  const len = strings.length;
  if (len > 127) {
    // RFC 5297 §7 only proves S2V secure for at most 127 components; SIV
    // spends one of those on the plaintext, leaving at most 126 AAD inputs.
    throw new Error('s2v: expected <= 127 inputs');
  }

  if (len === 0) return cmacOne(ONE_BLOCK, key);

  // D = AES-CMAC(K, <zero>)
  let d = cmacOne(EMPTY_BLOCK, key);

  // for i = 1 to n-1 do
  //   D = dbl(D) xor AES-CMAC(K, Si)
  for (let i = 0; i < len - 1; i++) {
    dbl(d);
    const cmacResult = cmacOne(strings[i], key);
    xorBlock(d, cmacResult);
    clean(cmacResult);
  }

  const s_n = strings[len - 1];
  // Earlier components are validated through cmacOne(...); validate the final one explicitly so
  // the Uint8Array.from()/set() paths below cannot coerce array-like inputs silently.
  abytes(s_n);
  let t: Uint8Array;

  // if len(Sn) >= 128 then
  if (s_n.byteLength >= BLOCK_SIZE) {
    // T = Sn xorend D
    t = xorend(Uint8Array.from(s_n), d);
  } else {
    // pad(Sn):
    const paddedSn = new Uint8Array(BLOCK_SIZE);
    paddedSn.set(s_n);
    paddedSn[s_n.length] = 0x80; // padding: 0x80 followed by zeros

    // T = dbl(D) xor pad(Sn)
    t = xorBlock(dbl(d), paddedSn);
    clean(paddedSn);
  }

  // V = AES-CMAC(K, T)
  const result = cmacOne(t, key);
  clean(d, t);
  return result;
}

/**
 * Use `gcmsiv` or `aessiv`.
 * @returns Never; always throws with the migration hint.
 * @throws If called; `siv()` is a removed v1 alias. {@link Error}
 * @example
 * `siv()` was removed in v2; use `gcmsiv()` for nonce-based SIV instead.
 *
 * ```ts
 * import { gcmsiv } from '@noble/ciphers/aes.js';
 * import { randomBytes } from '@noble/ciphers/utils.js';
 * const key = randomBytes(16);
 * const nonce = randomBytes(12);
 * const cipher = gcmsiv(key, nonce);
 * cipher.encrypt(new Uint8Array([1, 2, 3]));
 * ```
 */
export const siv: () => never = () => {
  throw new Error('"siv" from v1 is now "gcmsiv"');
};

/**
 * **SIV**: Synthetic Initialization Vector (SIV) Authenticated Encryption
 * Nonce is derived from the plaintext and AAD using the S2V function.
 * Supports at most 126 AAD components. RFC 5297 nonce-based use is expressed by
 * passing the nonce as the final AAD component before the plaintext.
 * See {@link https://datatracker.ietf.org/doc/html/rfc5297.html | RFC 5297}.
 * @param key - 32-byte, 48-byte, or 64-byte key.
 * @param AAD - Additional authenticated data chunks (up to 126).
 * @returns AEAD cipher instance.
 * @example
 * Authenticates and encrypts plaintext with a fresh key without requiring unique nonces.
 *
 * ```ts
 * import { aessiv } from '@noble/ciphers/aes.js';
 * import { randomBytes } from '@noble/ciphers/utils.js';
 * const key = randomBytes(32);
 * const cipher = aessiv(key);
 * cipher.encrypt(new Uint8Array([1, 2, 3]));
 * ```
 */
export const aessiv: ((key: Uint8Array, ...AAD: Uint8Array[]) => Cipher) & {
  blockSize: number;
  tagLength: number;
  withAAD: true;
} = /* @__PURE__ */ wrapCipher(
  { blockSize: 16, tagLength: 16, withAAD: true },
  function aessiv(key: Uint8Array, ...AAD: Uint8Array[]): Cipher {
    // From RFC 5297: Section 6.1, 6.2, 6.3:
    const PLAIN_LIMIT = limit('plaintext', 0, 2 ** 132);
    const CIPHER_LIMIT = limit('ciphertext', 16, 2 ** 132 + 16);
    if (AAD.length > 126) {
      // RFC 5297 §2.6 / §2.7 / §7: SIV passes the plaintext as the last S2V
      // component, so callers only get 126 associated-data components.
      throw new Error('"AAD" expected <= 126 items');
    }
    AAD.forEach((aad) => abytes(aad));
    abytes(key, undefined, 'aes key');
    if (![32, 48, 64].includes(key.length))
      throw new Error('"aes key" expected Uint8Array of length 32/48/64, got length=' + key.length);

    // The key is split into equal halves, K1 = leftmost(K, len(K)/2) and
    // K2 = rightmost(K, len(K)/2).  K1 is used for S2V and K2 is used for CTR.
    // This borrows caller key/AAD buffers by reference; mutating them after
    // construction changes future encrypt/decrypt results.
    const k1 = key.subarray(0, key.length / 2);
    const k2 = key.subarray(key.length / 2);

    return {
      // {@link https://datatracker.ietf.org/doc/html/rfc5297.html#section-2.6 | RFC 5297 Section 2.6}
      encrypt(plaintext: Uint8Array): Uint8Array<ArrayBuffer> {
        PLAIN_LIMIT(plaintext.length);

        const v = s2v(k1, [...AAD, plaintext]);

        // clear out the 31st and 63rd (rightmost) bit:
        const q = Uint8Array.from(v);
        q[8] &= 0x7f;
        q[12] &= 0x7f;

        // encrypt:
        const c = processCtr(k2, q, plaintext);

        return concatBytes(v, c);
      },
      // {@link https://datatracker.ietf.org/doc/html/rfc5297.html#section-2.7 | RFC 5297 Section 2.7}
      decrypt(ciphertext: Uint8Array): Uint8Array<ArrayBuffer> {
        CIPHER_LIMIT(ciphertext.length);
        const v = ciphertext.subarray(0, BLOCK_SIZE);
        const c = ciphertext.subarray(BLOCK_SIZE);

        // clear out the 31st and 63rd (rightmost) bit:
        const q = Uint8Array.from(v);
        q[8] &= 0x7f;
        q[12] &= 0x7f;

        // decrypt:
        const p = processCtr(k2, q, c);

        // verify tag:
        const t = s2v(k1, [...AAD, p]);

        if (equalBytes(t, v)) {
          return p;
        } else {
          clean(p);
          throw new Error('invalid siv tag');
        }
      },
    };
  }
);
//#endregion

/**
 * Unsafe low-level internal methods. May change at any time.
 * Callers are expected to use reviewed expanded-key outputs, pass mutable and
 * aligned 16-byte blocks where required, and treat several helpers as in-place
 * mutations of their input buffers or counters.
 */
export const unsafe: {
  expandKeyLE: typeof expandKeyLE;
  expandKeyDecLE: typeof expandKeyDecLE;
  encrypt: typeof encrypt;
  decrypt: typeof decrypt;
  encryptBlock: typeof encryptBlock;
  decryptBlock: typeof decryptBlock;
  ctrCounter: typeof ctrCounter;
  ctr32: typeof ctr32;
  dbl: typeof dbl;
  xorBlock: typeof xorBlock;
  xorend: typeof xorend;
  s2v: typeof s2v;
} = /* @__PURE__ */ Object.freeze({
  expandKeyLE,
  expandKeyDecLE,
  encrypt,
  decrypt,
  encryptBlock,
  decryptBlock,
  ctrCounter,
  ctr32,
  dbl,
  xorBlock,
  xorend,
  s2v,
});

export { expandKeyLE as _expandKeyLE, encryptBlock as _encryptBlock };

export const __TESTS: { incBytes: typeof incBytes } = /* @__PURE__ */ Object.freeze({
  incBytes: incBytes,
});
