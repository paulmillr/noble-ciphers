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
const invSbox = /* @__PURE__ */ (() => {
  const inv = new Uint8Array(256);
  for (let i = 0; i < 256; i++) inv[sbox[i]] = i;
  return inv;
})();

// FIPS 197 upd1 §5.2: ROTWORD([a0,a1,a2,a3]) = [a1,a2,a3,a0]; with this LE
// word packing that is a right rotate by 8 bits.
const rotr32_8 = (n: number) => (n << 24) | (n >>> 8);
// LE T-table helper: rotates one precomputed word by one byte so T1/T2/T3
// reuse T0's substitution/mix result in the other byte lanes.
const rotl32_8 = (n: number) => (n << 8) | (n >>> 24);

// L1D-resident 4 KB T-tables (Rijndael §5.2, LE word layout):
// Four 256-entry Int32Array tables (4 KB/direction vs 640 KB for 16-bit T01/T23/sbox2)
// stay 100% resident in L1D cache and allow JITs to constant-fold backing pointers.
const genEncT = (shift: number) => {
  const t = new Int32Array(256);
  for (let i = 0; i < 256; i++) {
    const s = sbox[i];
    let v = (mul(s, 3) << 24) | (s << 16) | (s << 8) | mul(s, 2);
    for (let k = 0; k < shift; k++) v = rotl32_8(v);
    t[i] = v;
  }
  return t;
};
const TE0 = /* @__PURE__ */ genEncT(0);
const TE1 = /* @__PURE__ */ genEncT(1);
const TE2 = /* @__PURE__ */ genEncT(2);
const TE3 = /* @__PURE__ */ genEncT(3);

// Inverse T-tables are kept independently `@__PURE__` so encryption-only bundles
// (CTR, GCM, GCM-SIV, CFB, CMAC, SIV) tree-shake them out completely.
const genDecT = (shift: number) => {
  const t = new Int32Array(256);
  for (let i = 0; i < 256; i++) {
    const s = invSbox[i];
    let v = (mul(s, 11) << 24) | (mul(s, 13) << 16) | (mul(s, 9) << 8) | mul(s, 14);
    for (let k = 0; k < shift; k++) v = rotl32_8(v);
    t[i] = v;
  }
  return t;
};
const TD0 = /* @__PURE__ */ genDecT(0);
const TD1 = /* @__PURE__ */ genDecT(1);
const TD2 = /* @__PURE__ */ genDecT(2);
const TD3 = /* @__PURE__ */ genDecT(3);

// FIPS 197 upd1 §5.2 Table 5: left-most bytes of Rcon[j] = x^(j-1), generated by repeated XTIMES().
const xPowers = /* @__PURE__ */ (() => {
  const p = new Uint8Array(16);
  for (let i = 0, x = 1; i < 16; i++, x = mul2(x)) p[i] = x;
  return p;
})();

// Module-level scratch buffers for zero-alloc key expansion, single-block results,
// unaligned/big-endian streaming, partial tails, and AEAD tags; always wiped in `finally`.
const XK = /* @__PURE__ */ new Int32Array(60);
const BLK = /* @__PURE__ */ new Int32Array(4);
const IO_CHUNK = /* @__PURE__ */ new Int32Array(1024); // 4 KB aligned chunk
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

const subWord = (w: number): number =>
  sbox[w & 0xff] |
  (sbox[(w >>> 8) & 0xff] << 8) |
  (sbox[(w >>> 16) & 0xff] << 16) |
  (sbox[w >>> 24] << 24);

// Expands AES-128/192/256 key directly into `out` (returns 44/52/60 words).
// Reads key bytes via `le32` so alignment and host endianness never require copying.
function expandKeyInto(key: Uint8Array, out: Int32Array | Uint32Array): number {
  abytes(key, undefined, 'aes key');
  validateKeyLength(key);
  const len = key.length;
  const nk = len >>> 2; // 4, 6, 8
  const totalWords = len + 28; // 44, 52, 60 (FIPS 197 §5.2 Table 3)
  for (let i = 0, p = 0; i < nk; i++, p += 4) out[i] = le32(key, p);
  for (let i = nk; i < totalWords; i++) {
    let t = out[i - 1];
    if (i % nk === 0) t = subWord(rotr32_8(t)) ^ xPowers[i / nk - 1];
    else if (nk > 6 && (i & 7) === 4) t = subWord(t);
    out[i] = out[i - nk] ^ t;
  }
  return totalWords;
}

// Expands equivalent-inverse AES decryption key directly into `out` in place.
function expandKeyDecInto(key: Uint8Array, out: Int32Array | Uint32Array): number {
  const totalWords = expandKeyInto(key, out);
  // Reverse round-key 4-word blocks in place so decryption walks forward from out[0].
  const half = totalWords >>> 1;
  for (let i = 0; i < half; i += 4) {
    const j = totalWords - 4 - i;
    for (let k = 0; k < 4; k++) {
      const a = out[i + k];
      out[i + k] = out[j + k];
      out[j + k] = a;
    }
  }
  // Equivalent-inverse middle rounds: InvMixColumns(w) = TD0[sbox[b0]] ^ ... ^ TD3[sbox[b3]]
  // because TD_k[invSbox[x]] = InvMixColumns(x), so TD_k[sbox[x]] cancels invSbox.
  for (let i = 4; i < totalWords - 4; i++) {
    const w = out[i];
    out[i] =
      TD0[sbox[w & 0xff]] ^
      TD1[sbox[(w >>> 8) & 0xff]] ^
      TD2[sbox[(w >>> 16) & 0xff]] ^
      TD3[sbox[w >>> 24]];
  }
  return totalWords;
}

/** Forward AES key expansion used across ECB/CBC/CTR/GCM/CMAC/KW-style paths. */
function expandKeyLE(key: Uint8Array): Uint32Array<ArrayBuffer> {
  abytes(key, undefined, 'aes key');
  validateKeyLength(key);
  const xk = new Uint32Array(key.length + 28);
  expandKeyInto(key, xk);
  return xk;
}

function expandKeyDecLE(key: Uint8Array): Uint32Array<ArrayBuffer> {
  abytes(key, undefined, 'aes key');
  validateKeyLength(key);
  const xk = new Uint32Array(key.length + 28);
  expandKeyDecInto(key, xk);
  return xk;
}

// Single-block encryption using active module scratch `XK`, writing result into `BLK[0..3]`.
function aesEncBlockXK(s0: number, s1: number, s2: number, s3: number, totalWords: number): void {
  const rkEnd = totalWords - 4;
  s0 ^= XK[0];
  s1 ^= XK[1];
  s2 ^= XK[2];
  s3 ^= XK[3];
  let t0 = 0,
    t1 = 0,
    t2 = 0,
    t3 = 0;
  for (let k = 4; k < rkEnd - 4; k += 8) {
    t0 = TE0[s0 & 0xff] ^ TE1[(s1 >>> 8) & 0xff] ^ TE2[(s2 >>> 16) & 0xff] ^ TE3[s3 >>> 24] ^ XK[k];
    t1 =
      TE0[s1 & 0xff] ^
      TE1[(s2 >>> 8) & 0xff] ^
      TE2[(s3 >>> 16) & 0xff] ^
      TE3[s0 >>> 24] ^
      XK[k + 1];
    t2 =
      TE0[s2 & 0xff] ^
      TE1[(s3 >>> 8) & 0xff] ^
      TE2[(s0 >>> 16) & 0xff] ^
      TE3[s1 >>> 24] ^
      XK[k + 2];
    t3 =
      TE0[s3 & 0xff] ^
      TE1[(s0 >>> 8) & 0xff] ^
      TE2[(s1 >>> 16) & 0xff] ^
      TE3[s2 >>> 24] ^
      XK[k + 3];
    s0 =
      TE0[t0 & 0xff] ^
      TE1[(t1 >>> 8) & 0xff] ^
      TE2[(t2 >>> 16) & 0xff] ^
      TE3[t3 >>> 24] ^
      XK[k + 4];
    s1 =
      TE0[t1 & 0xff] ^
      TE1[(t2 >>> 8) & 0xff] ^
      TE2[(t3 >>> 16) & 0xff] ^
      TE3[t0 >>> 24] ^
      XK[k + 5];
    s2 =
      TE0[t2 & 0xff] ^
      TE1[(t3 >>> 8) & 0xff] ^
      TE2[(t0 >>> 16) & 0xff] ^
      TE3[t1 >>> 24] ^
      XK[k + 6];
    s3 =
      TE0[t3 & 0xff] ^
      TE1[(t0 >>> 8) & 0xff] ^
      TE2[(t1 >>> 16) & 0xff] ^
      TE3[t2 >>> 24] ^
      XK[k + 7];
  }
  t0 =
    TE0[s0 & 0xff] ^
    TE1[(s1 >>> 8) & 0xff] ^
    TE2[(s2 >>> 16) & 0xff] ^
    TE3[s3 >>> 24] ^
    XK[rkEnd - 4];
  t1 =
    TE0[s1 & 0xff] ^
    TE1[(s2 >>> 8) & 0xff] ^
    TE2[(s3 >>> 16) & 0xff] ^
    TE3[s0 >>> 24] ^
    XK[rkEnd - 3];
  t2 =
    TE0[s2 & 0xff] ^
    TE1[(s3 >>> 8) & 0xff] ^
    TE2[(s0 >>> 16) & 0xff] ^
    TE3[s1 >>> 24] ^
    XK[rkEnd - 2];
  t3 =
    TE0[s3 & 0xff] ^
    TE1[(s0 >>> 8) & 0xff] ^
    TE2[(s1 >>> 16) & 0xff] ^
    TE3[s2 >>> 24] ^
    XK[rkEnd - 1];
  BLK[0] =
    (sbox[t0 & 0xff] |
      (sbox[(t1 >>> 8) & 0xff] << 8) |
      (sbox[(t2 >>> 16) & 0xff] << 16) |
      (sbox[t3 >>> 24] << 24)) ^
    XK[rkEnd];
  BLK[1] =
    (sbox[t1 & 0xff] |
      (sbox[(t2 >>> 8) & 0xff] << 8) |
      (sbox[(t3 >>> 16) & 0xff] << 16) |
      (sbox[t0 >>> 24] << 24)) ^
    XK[rkEnd + 1];
  BLK[2] =
    (sbox[t2 & 0xff] |
      (sbox[(t3 >>> 8) & 0xff] << 8) |
      (sbox[(t0 >>> 16) & 0xff] << 16) |
      (sbox[t1 >>> 24] << 24)) ^
    XK[rkEnd + 2];
  BLK[3] =
    (sbox[t3 & 0xff] |
      (sbox[(t0 >>> 8) & 0xff] << 8) |
      (sbox[(t1 >>> 16) & 0xff] << 16) |
      (sbox[t2 >>> 24] << 24)) ^
    XK[rkEnd + 3];
}

function encrypt(
  xk: Uint32Array,
  s0: number,
  s1: number,
  s2: number,
  s3: number
): { s0: number; s1: number; s2: number; s3: number } {
  const rkEnd = xk.length - 4;
  s0 ^= xk[0];
  s1 ^= xk[1];
  s2 ^= xk[2];
  s3 ^= xk[3];
  let t0 = 0,
    t1 = 0,
    t2 = 0,
    t3 = 0;
  for (let k = 4; k < rkEnd - 4; k += 8) {
    t0 = TE0[s0 & 0xff] ^ TE1[(s1 >>> 8) & 0xff] ^ TE2[(s2 >>> 16) & 0xff] ^ TE3[s3 >>> 24] ^ xk[k];
    t1 =
      TE0[s1 & 0xff] ^
      TE1[(s2 >>> 8) & 0xff] ^
      TE2[(s3 >>> 16) & 0xff] ^
      TE3[s0 >>> 24] ^
      xk[k + 1];
    t2 =
      TE0[s2 & 0xff] ^
      TE1[(s3 >>> 8) & 0xff] ^
      TE2[(s0 >>> 16) & 0xff] ^
      TE3[s1 >>> 24] ^
      xk[k + 2];
    t3 =
      TE0[s3 & 0xff] ^
      TE1[(s0 >>> 8) & 0xff] ^
      TE2[(s1 >>> 16) & 0xff] ^
      TE3[s2 >>> 24] ^
      xk[k + 3];
    s0 =
      TE0[t0 & 0xff] ^
      TE1[(t1 >>> 8) & 0xff] ^
      TE2[(t2 >>> 16) & 0xff] ^
      TE3[t3 >>> 24] ^
      xk[k + 4];
    s1 =
      TE0[t1 & 0xff] ^
      TE1[(t2 >>> 8) & 0xff] ^
      TE2[(t3 >>> 16) & 0xff] ^
      TE3[t0 >>> 24] ^
      xk[k + 5];
    s2 =
      TE0[t2 & 0xff] ^
      TE1[(t3 >>> 8) & 0xff] ^
      TE2[(t0 >>> 16) & 0xff] ^
      TE3[t1 >>> 24] ^
      xk[k + 6];
    s3 =
      TE0[t3 & 0xff] ^
      TE1[(t0 >>> 8) & 0xff] ^
      TE2[(t1 >>> 16) & 0xff] ^
      TE3[t2 >>> 24] ^
      xk[k + 7];
  }
  t0 =
    TE0[s0 & 0xff] ^
    TE1[(s1 >>> 8) & 0xff] ^
    TE2[(s2 >>> 16) & 0xff] ^
    TE3[s3 >>> 24] ^
    xk[rkEnd - 4];
  t1 =
    TE0[s1 & 0xff] ^
    TE1[(s2 >>> 8) & 0xff] ^
    TE2[(s3 >>> 16) & 0xff] ^
    TE3[s0 >>> 24] ^
    xk[rkEnd - 3];
  t2 =
    TE0[s2 & 0xff] ^
    TE1[(s3 >>> 8) & 0xff] ^
    TE2[(s0 >>> 16) & 0xff] ^
    TE3[s1 >>> 24] ^
    xk[rkEnd - 2];
  t3 =
    TE0[s3 & 0xff] ^
    TE1[(s0 >>> 8) & 0xff] ^
    TE2[(s1 >>> 16) & 0xff] ^
    TE3[s2 >>> 24] ^
    xk[rkEnd - 1];
  return {
    s0:
      (sbox[t0 & 0xff] |
        (sbox[(t1 >>> 8) & 0xff] << 8) |
        (sbox[(t2 >>> 16) & 0xff] << 16) |
        (sbox[t3 >>> 24] << 24)) ^
      xk[rkEnd],
    s1:
      (sbox[t1 & 0xff] |
        (sbox[(t2 >>> 8) & 0xff] << 8) |
        (sbox[(t3 >>> 16) & 0xff] << 16) |
        (sbox[t0 >>> 24] << 24)) ^
      xk[rkEnd + 1],
    s2:
      (sbox[t2 & 0xff] |
        (sbox[(t3 >>> 8) & 0xff] << 8) |
        (sbox[(t0 >>> 16) & 0xff] << 16) |
        (sbox[t1 >>> 24] << 24)) ^
      xk[rkEnd + 2],
    s3:
      (sbox[t3 & 0xff] |
        (sbox[(t0 >>> 8) & 0xff] << 8) |
        (sbox[(t1 >>> 16) & 0xff] << 16) |
        (sbox[t2 >>> 24] << 24)) ^
      xk[rkEnd + 3],
  };
}

// Can't be merged with encrypt: InvShiftRows lane order differs from ShiftRows.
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
  const rkEnd = xk.length - 4;
  s0 ^= xk[0];
  s1 ^= xk[1];
  s2 ^= xk[2];
  s3 ^= xk[3];
  let t0 = 0,
    t1 = 0,
    t2 = 0,
    t3 = 0;
  for (let k = 4; k < rkEnd - 4; k += 8) {
    t0 = TD0[s0 & 0xff] ^ TD1[(s3 >>> 8) & 0xff] ^ TD2[(s2 >>> 16) & 0xff] ^ TD3[s1 >>> 24] ^ xk[k];
    t1 =
      TD0[s1 & 0xff] ^
      TD1[(s0 >>> 8) & 0xff] ^
      TD2[(s3 >>> 16) & 0xff] ^
      TD3[s2 >>> 24] ^
      xk[k + 1];
    t2 =
      TD0[s2 & 0xff] ^
      TD1[(s1 >>> 8) & 0xff] ^
      TD2[(s0 >>> 16) & 0xff] ^
      TD3[s3 >>> 24] ^
      xk[k + 2];
    t3 =
      TD0[s3 & 0xff] ^
      TD1[(s2 >>> 8) & 0xff] ^
      TD2[(s1 >>> 16) & 0xff] ^
      TD3[s0 >>> 24] ^
      xk[k + 3];
    s0 =
      TD0[t0 & 0xff] ^
      TD1[(t3 >>> 8) & 0xff] ^
      TD2[(t2 >>> 16) & 0xff] ^
      TD3[t1 >>> 24] ^
      xk[k + 4];
    s1 =
      TD0[t1 & 0xff] ^
      TD1[(t0 >>> 8) & 0xff] ^
      TD2[(t3 >>> 16) & 0xff] ^
      TD3[t2 >>> 24] ^
      xk[k + 5];
    s2 =
      TD0[t2 & 0xff] ^
      TD1[(t1 >>> 8) & 0xff] ^
      TD2[(t0 >>> 16) & 0xff] ^
      TD3[t3 >>> 24] ^
      xk[k + 6];
    s3 =
      TD0[t3 & 0xff] ^
      TD1[(t2 >>> 8) & 0xff] ^
      TD2[(t1 >>> 16) & 0xff] ^
      TD3[t0 >>> 24] ^
      xk[k + 7];
  }
  t0 =
    TD0[s0 & 0xff] ^
    TD1[(s3 >>> 8) & 0xff] ^
    TD2[(s2 >>> 16) & 0xff] ^
    TD3[s1 >>> 24] ^
    xk[rkEnd - 4];
  t1 =
    TD0[s1 & 0xff] ^
    TD1[(s0 >>> 8) & 0xff] ^
    TD2[(s3 >>> 16) & 0xff] ^
    TD3[s2 >>> 24] ^
    xk[rkEnd - 3];
  t2 =
    TD0[s2 & 0xff] ^
    TD1[(s1 >>> 8) & 0xff] ^
    TD2[(s0 >>> 16) & 0xff] ^
    TD3[s3 >>> 24] ^
    xk[rkEnd - 2];
  t3 =
    TD0[s3 & 0xff] ^
    TD1[(s2 >>> 8) & 0xff] ^
    TD2[(s1 >>> 16) & 0xff] ^
    TD3[s0 >>> 24] ^
    xk[rkEnd - 1];
  return {
    s0:
      (invSbox[t0 & 0xff] |
        (invSbox[(t3 >>> 8) & 0xff] << 8) |
        (invSbox[(t2 >>> 16) & 0xff] << 16) |
        (invSbox[t1 >>> 24] << 24)) ^
      xk[rkEnd],
    s1:
      (invSbox[t1 & 0xff] |
        (invSbox[(t0 >>> 8) & 0xff] << 8) |
        (invSbox[(t3 >>> 16) & 0xff] << 16) |
        (invSbox[t2 >>> 24] << 24)) ^
      xk[rkEnd + 1],
    s2:
      (invSbox[t2 & 0xff] |
        (invSbox[(t1 >>> 8) & 0xff] << 8) |
        (invSbox[(t0 >>> 16) & 0xff] << 16) |
        (invSbox[t3 >>> 24] << 24)) ^
      xk[rkEnd + 2],
    s3:
      (invSbox[t3 & 0xff] |
        (invSbox[(t2 >>> 8) & 0xff] << 8) |
        (invSbox[(t1 >>> 16) & 0xff] << 16) |
        (invSbox[t0 >>> 24] << 24)) ^
      xk[rkEnd + 3],
  };
}

// BEGIN generated AES-CTR universal flat-loop kernel
// Generated by test/misc/unrolled-aes.js from FIPS 197. Do not edit by hand.
// Flat single-loop universal CTR chunk kernel (up to 256 blocks where the upper 15 counter
// bytes are constant). Skips 27/32 table lookups across Rounds 1 & 2 and handles AES-128/192/256
// plus both BE (ctr/gcm/aessiv) and LE (gcmsiv) counters in one JIT-friendly flat loop.
// Kept separate from the outer chunk loop so V8 TurboFan avoids nested-loop cliffs.
// prettier-ignore
function ctrChunkR12Univ(
  r1_t0_base: number, u0_base: number, u1_base: number, u2_base: number, u3_base: number,
  lo: number, kb: number, isCtrLE: boolean,
  src32: Int32Array, dst32: Int32Array, p: number, end: number, o: number
): void {
  const m0 = XK[o], m1 = XK[o + 1], m2 = XK[o + 2], m3 = XK[o + 3];
  const m4 = XK[o + 4], m5 = XK[o + 5], m6 = XK[o + 6], m7 = XK[o + 7];
  const m8 = XK[o + 8], m9 = XK[o + 9], m10 = XK[o + 10], m11 = XK[o + 11];
  const m12 = XK[o + 12], m13 = XK[o + 13], m14 = XK[o + 14], m15 = XK[o + 15];
  const m16 = XK[o + 16], m17 = XK[o + 17], m18 = XK[o + 18], m19 = XK[o + 19];
  const m20 = XK[o + 20], m21 = XK[o + 21], m22 = XK[o + 22], m23 = XK[o + 23];
  const m24 = XK[o + 24], m25 = XK[o + 25], m26 = XK[o + 26], m27 = XK[o + 27];
  const m28 = XK[o + 28], m29 = XK[o + 29], m30 = XK[o + 30], m31 = XK[o + 31];
  const k12 = XK[12], k13 = XK[13], k14 = XK[14], k15 = XK[15];
  const k16 = XK[16], k17 = XK[17], k18 = XK[18], k19 = XK[19];
  const k20 = XK[20], k21 = XK[21], k22 = XK[22], k23 = XK[23];
  const k24 = XK[24], k25 = XK[25], k26 = XK[26], k27 = XK[27];
  for (; p < end; p += 4, lo++) {
    const rt0 = r1_t0_base ^ (isCtrLE ? TE0[lo ^ kb] : TE3[lo ^ kb]);
    let s0 = u0_base ^ TE0[rt0 & 0xff];
    let s1 = u1_base ^ TE3[rt0 >>> 24];
    let s2 = u2_base ^ TE2[(rt0 >>> 16) & 0xff];
    let s3 = u3_base ^ TE1[(rt0 >>> 8) & 0xff];
    let t0 = 0, t1 = 0, t2 = 0, t3 = 0;
    if (o > 12) {
      t0 = TE0[s0 & 0xff] ^ TE1[(s1 >>> 8) & 0xff] ^ TE2[(s2 >>> 16) & 0xff] ^ TE3[s3 >>> 24] ^ k12;
      t1 = TE0[s1 & 0xff] ^ TE1[(s2 >>> 8) & 0xff] ^ TE2[(s3 >>> 16) & 0xff] ^ TE3[s0 >>> 24] ^ k13;
      t2 = TE0[s2 & 0xff] ^ TE1[(s3 >>> 8) & 0xff] ^ TE2[(s0 >>> 16) & 0xff] ^ TE3[s1 >>> 24] ^ k14;
      t3 = TE0[s3 & 0xff] ^ TE1[(s0 >>> 8) & 0xff] ^ TE2[(s1 >>> 16) & 0xff] ^ TE3[s2 >>> 24] ^ k15;
      s0 = TE0[t0 & 0xff] ^ TE1[(t1 >>> 8) & 0xff] ^ TE2[(t2 >>> 16) & 0xff] ^ TE3[t3 >>> 24] ^ k16;
      s1 = TE0[t1 & 0xff] ^ TE1[(t2 >>> 8) & 0xff] ^ TE2[(t3 >>> 16) & 0xff] ^ TE3[t0 >>> 24] ^ k17;
      s2 = TE0[t2 & 0xff] ^ TE1[(t3 >>> 8) & 0xff] ^ TE2[(t0 >>> 16) & 0xff] ^ TE3[t1 >>> 24] ^ k18;
      s3 = TE0[t3 & 0xff] ^ TE1[(t0 >>> 8) & 0xff] ^ TE2[(t1 >>> 16) & 0xff] ^ TE3[t2 >>> 24] ^ k19;
      if (o > 20) {
        t0 = TE0[s0 & 0xff] ^ TE1[(s1 >>> 8) & 0xff] ^ TE2[(s2 >>> 16) & 0xff] ^ TE3[s3 >>> 24] ^ k20;
        t1 = TE0[s1 & 0xff] ^ TE1[(s2 >>> 8) & 0xff] ^ TE2[(s3 >>> 16) & 0xff] ^ TE3[s0 >>> 24] ^ k21;
        t2 = TE0[s2 & 0xff] ^ TE1[(s3 >>> 8) & 0xff] ^ TE2[(s0 >>> 16) & 0xff] ^ TE3[s1 >>> 24] ^ k22;
        t3 = TE0[s3 & 0xff] ^ TE1[(s0 >>> 8) & 0xff] ^ TE2[(s1 >>> 16) & 0xff] ^ TE3[s2 >>> 24] ^ k23;
        s0 = TE0[t0 & 0xff] ^ TE1[(t1 >>> 8) & 0xff] ^ TE2[(t2 >>> 16) & 0xff] ^ TE3[t3 >>> 24] ^ k24;
        s1 = TE0[t1 & 0xff] ^ TE1[(t2 >>> 8) & 0xff] ^ TE2[(t3 >>> 16) & 0xff] ^ TE3[t0 >>> 24] ^ k25;
        s2 = TE0[t2 & 0xff] ^ TE1[(t3 >>> 8) & 0xff] ^ TE2[(t0 >>> 16) & 0xff] ^ TE3[t1 >>> 24] ^ k26;
        s3 = TE0[t3 & 0xff] ^ TE1[(t0 >>> 8) & 0xff] ^ TE2[(t1 >>> 16) & 0xff] ^ TE3[t2 >>> 24] ^ k27;
      }
    }
    t0 = TE0[s0 & 0xff] ^ TE1[(s1 >>> 8) & 0xff] ^ TE2[(s2 >>> 16) & 0xff] ^ TE3[s3 >>> 24] ^ m0;
    t1 = TE0[s1 & 0xff] ^ TE1[(s2 >>> 8) & 0xff] ^ TE2[(s3 >>> 16) & 0xff] ^ TE3[s0 >>> 24] ^ m1;
    t2 = TE0[s2 & 0xff] ^ TE1[(s3 >>> 8) & 0xff] ^ TE2[(s0 >>> 16) & 0xff] ^ TE3[s1 >>> 24] ^ m2;
    t3 = TE0[s3 & 0xff] ^ TE1[(s0 >>> 8) & 0xff] ^ TE2[(s1 >>> 16) & 0xff] ^ TE3[s2 >>> 24] ^ m3;
    s0 = TE0[t0 & 0xff] ^ TE1[(t1 >>> 8) & 0xff] ^ TE2[(t2 >>> 16) & 0xff] ^ TE3[t3 >>> 24] ^ m4;
    s1 = TE0[t1 & 0xff] ^ TE1[(t2 >>> 8) & 0xff] ^ TE2[(t3 >>> 16) & 0xff] ^ TE3[t0 >>> 24] ^ m5;
    s2 = TE0[t2 & 0xff] ^ TE1[(t3 >>> 8) & 0xff] ^ TE2[(t0 >>> 16) & 0xff] ^ TE3[t1 >>> 24] ^ m6;
    s3 = TE0[t3 & 0xff] ^ TE1[(t0 >>> 8) & 0xff] ^ TE2[(t1 >>> 16) & 0xff] ^ TE3[t2 >>> 24] ^ m7;
    t0 = TE0[s0 & 0xff] ^ TE1[(s1 >>> 8) & 0xff] ^ TE2[(s2 >>> 16) & 0xff] ^ TE3[s3 >>> 24] ^ m8;
    t1 = TE0[s1 & 0xff] ^ TE1[(s2 >>> 8) & 0xff] ^ TE2[(s3 >>> 16) & 0xff] ^ TE3[s0 >>> 24] ^ m9;
    t2 = TE0[s2 & 0xff] ^ TE1[(s3 >>> 8) & 0xff] ^ TE2[(s0 >>> 16) & 0xff] ^ TE3[s1 >>> 24] ^ m10;
    t3 = TE0[s3 & 0xff] ^ TE1[(s0 >>> 8) & 0xff] ^ TE2[(s1 >>> 16) & 0xff] ^ TE3[s2 >>> 24] ^ m11;
    s0 = TE0[t0 & 0xff] ^ TE1[(t1 >>> 8) & 0xff] ^ TE2[(t2 >>> 16) & 0xff] ^ TE3[t3 >>> 24] ^ m12;
    s1 = TE0[t1 & 0xff] ^ TE1[(t2 >>> 8) & 0xff] ^ TE2[(t3 >>> 16) & 0xff] ^ TE3[t0 >>> 24] ^ m13;
    s2 = TE0[t2 & 0xff] ^ TE1[(t3 >>> 8) & 0xff] ^ TE2[(t0 >>> 16) & 0xff] ^ TE3[t1 >>> 24] ^ m14;
    s3 = TE0[t3 & 0xff] ^ TE1[(t0 >>> 8) & 0xff] ^ TE2[(t1 >>> 16) & 0xff] ^ TE3[t2 >>> 24] ^ m15;
    t0 = TE0[s0 & 0xff] ^ TE1[(s1 >>> 8) & 0xff] ^ TE2[(s2 >>> 16) & 0xff] ^ TE3[s3 >>> 24] ^ m16;
    t1 = TE0[s1 & 0xff] ^ TE1[(s2 >>> 8) & 0xff] ^ TE2[(s3 >>> 16) & 0xff] ^ TE3[s0 >>> 24] ^ m17;
    t2 = TE0[s2 & 0xff] ^ TE1[(s3 >>> 8) & 0xff] ^ TE2[(s0 >>> 16) & 0xff] ^ TE3[s1 >>> 24] ^ m18;
    t3 = TE0[s3 & 0xff] ^ TE1[(s0 >>> 8) & 0xff] ^ TE2[(s1 >>> 16) & 0xff] ^ TE3[s2 >>> 24] ^ m19;
    s0 = TE0[t0 & 0xff] ^ TE1[(t1 >>> 8) & 0xff] ^ TE2[(t2 >>> 16) & 0xff] ^ TE3[t3 >>> 24] ^ m20;
    s1 = TE0[t1 & 0xff] ^ TE1[(t2 >>> 8) & 0xff] ^ TE2[(t3 >>> 16) & 0xff] ^ TE3[t0 >>> 24] ^ m21;
    s2 = TE0[t2 & 0xff] ^ TE1[(t3 >>> 8) & 0xff] ^ TE2[(t0 >>> 16) & 0xff] ^ TE3[t1 >>> 24] ^ m22;
    s3 = TE0[t3 & 0xff] ^ TE1[(t0 >>> 8) & 0xff] ^ TE2[(t1 >>> 16) & 0xff] ^ TE3[t2 >>> 24] ^ m23;
    t0 = TE0[s0 & 0xff] ^ TE1[(s1 >>> 8) & 0xff] ^ TE2[(s2 >>> 16) & 0xff] ^ TE3[s3 >>> 24] ^ m24;
    t1 = TE0[s1 & 0xff] ^ TE1[(s2 >>> 8) & 0xff] ^ TE2[(s3 >>> 16) & 0xff] ^ TE3[s0 >>> 24] ^ m25;
    t2 = TE0[s2 & 0xff] ^ TE1[(s3 >>> 8) & 0xff] ^ TE2[(s0 >>> 16) & 0xff] ^ TE3[s1 >>> 24] ^ m26;
    t3 = TE0[s3 & 0xff] ^ TE1[(s0 >>> 8) & 0xff] ^ TE2[(s1 >>> 16) & 0xff] ^ TE3[s2 >>> 24] ^ m27;
    dst32[p] = src32[p] ^ (sbox[t0 & 0xff] | (sbox[(t1 >>> 8) & 0xff] << 8) | (sbox[(t2 >>> 16) & 0xff] << 16) | (sbox[t3 >>> 24] << 24)) ^ m28;
    dst32[p + 1] = src32[p + 1] ^ (sbox[t1 & 0xff] | (sbox[(t2 >>> 8) & 0xff] << 8) | (sbox[(t3 >>> 16) & 0xff] << 16) | (sbox[t0 >>> 24] << 24)) ^ m29;
    dst32[p + 2] = src32[p + 2] ^ (sbox[t2 & 0xff] | (sbox[(t3 >>> 8) & 0xff] << 8) | (sbox[(t0 >>> 16) & 0xff] << 16) | (sbox[t1 >>> 24] << 24)) ^ m30;
    dst32[p + 3] = src32[p + 3] ^ (sbox[t3 & 0xff] | (sbox[(t0 >>> 8) & 0xff] << 8) | (sbox[(t1 >>> 16) & 0xff] << 16) | (sbox[t2 >>> 24] << 24)) ^ m31;
  }
}
// END generated AES-CTR universal flat-loop kernel

// Processes a full-block Int32Array slice using `XK`, returning the updated counter
// state in `BLK[0..3]`.
function ctrWordsXK(
  totalWords: number,
  isCtrLE: boolean,
  isCtr32: boolean,
  c0: number,
  c1: number,
  c2: number,
  c3: number,
  src32: Int32Array,
  dst32: Int32Array,
  n32: number
): void {
  let ctrNum = (isCtrLE ? c0 : byteSwap(c3)) >>> 0;
  // For <= 2 blocks (<= 32 bytes), direct block encryption avoids the 27-lookup R1+2 setup.
  if (n32 <= 8) {
    for (let p = 0; p < n32; p += 4) {
      if (isCtrLE) c0 = ctrNum;
      else c3 = byteSwap(ctrNum);
      aesEncBlockXK(c0, c1, c2, c3, totalWords);
      dst32[p] = src32[p] ^ BLK[0];
      dst32[p + 1] = src32[p + 1] ^ BLK[1];
      dst32[p + 2] = src32[p + 2] ^ BLK[2];
      dst32[p + 3] = src32[p + 3] ^ BLK[3];
      ctrNum = (ctrNum + 1) >>> 0;
      if (!isCtr32 && !isCtrLE && ctrNum === 0) {
        const w2 = (byteSwap(c2) + 1) >>> 0;
        c2 = byteSwap(w2);
        if (w2 === 0) {
          const w1 = (byteSwap(c1) + 1) >>> 0;
          c1 = byteSwap(w1);
          if (w1 === 0) c0 = byteSwap((byteSwap(c0) + 1) >>> 0);
        }
      }
    }
    if (isCtrLE) c0 = ctrNum;
    else c3 = byteSwap(ctrNum);
    BLK[0] = c0;
    BLK[1] = c1;
    BLK[2] = c2;
    BLK[3] = c3;
    return;
  }
  const k0 = XK[0],
    k1 = XK[1],
    k2 = XK[2],
    k3 = XK[3];
  const k4 = XK[4],
    k5 = XK[5],
    k6 = XK[6],
    k7 = XK[7];
  const k8 = XK[8],
    k9 = XK[9],
    k10 = XK[10],
    k11 = XK[11];
  const o = totalWords - 32;
  const kb = isCtrLE ? k0 & 0xff : k3 >>> 24;
  let r1_t0_base: number, r1_t1_part: number, r1_t2_part: number, r1_t3_part: number;
  if (isCtrLE) {
    const s1c = c1 ^ k1,
      s2c = c2 ^ k2,
      s3c = c3 ^ k3;
    r1_t0_base = TE1[(s1c >>> 8) & 0xff] ^ TE2[(s2c >>> 16) & 0xff] ^ TE3[s3c >>> 24] ^ k4;
    r1_t1_part = TE0[s1c & 0xff] ^ TE1[(s2c >>> 8) & 0xff] ^ TE2[(s3c >>> 16) & 0xff] ^ k5;
    r1_t2_part = TE0[s2c & 0xff] ^ TE1[(s3c >>> 8) & 0xff] ^ TE3[s1c >>> 24] ^ k6;
    r1_t3_part = TE0[s3c & 0xff] ^ TE2[(s1c >>> 16) & 0xff] ^ TE3[s2c >>> 24] ^ k7;
  } else {
    const s0c = c0 ^ k0,
      s1c = c1 ^ k1,
      s2c = c2 ^ k2;
    r1_t0_base = TE0[s0c & 0xff] ^ TE1[(s1c >>> 8) & 0xff] ^ TE2[(s2c >>> 16) & 0xff] ^ k4;
    r1_t1_part = TE0[s1c & 0xff] ^ TE1[(s2c >>> 8) & 0xff] ^ TE3[s0c >>> 24] ^ k5;
    r1_t2_part = TE0[s2c & 0xff] ^ TE2[(s0c >>> 16) & 0xff] ^ TE3[s1c >>> 24] ^ k6;
    r1_t3_part = TE1[(s0c >>> 8) & 0xff] ^ TE2[(s1c >>> 16) & 0xff] ^ TE3[s2c >>> 24] ^ k7;
  }
  let p = 0;
  while (p < n32) {
    const lo = ctrNum & 0xff;
    const remWords = (256 - lo) << 2;
    const end = p + remWords < n32 ? p + remWords : n32;
    let t1i: number, t2i: number, t3i: number;
    if (isCtrLE) {
      const s0i = ctrNum ^ k0;
      t1i = r1_t1_part ^ TE3[s0i >>> 24];
      t2i = r1_t2_part ^ TE2[(s0i >>> 16) & 0xff];
      t3i = r1_t3_part ^ TE1[(s0i >>> 8) & 0xff];
    } else {
      const s3i = byteSwap(ctrNum) ^ k3;
      t1i = r1_t1_part ^ TE2[(s3i >>> 16) & 0xff];
      t2i = r1_t2_part ^ TE1[(s3i >>> 8) & 0xff];
      t3i = r1_t3_part ^ TE0[s3i & 0xff];
    }
    const u0_base = TE1[(t1i >>> 8) & 0xff] ^ TE2[(t2i >>> 16) & 0xff] ^ TE3[t3i >>> 24] ^ k8;
    const u1_base = TE0[t1i & 0xff] ^ TE1[(t2i >>> 8) & 0xff] ^ TE2[(t3i >>> 16) & 0xff] ^ k9;
    const u2_base = TE0[t2i & 0xff] ^ TE1[(t3i >>> 8) & 0xff] ^ TE3[t1i >>> 24] ^ k10;
    const u3_base = TE0[t3i & 0xff] ^ TE2[(t1i >>> 16) & 0xff] ^ TE3[t2i >>> 24] ^ k11;
    ctrChunkR12Univ(
      r1_t0_base,
      u0_base,
      u1_base,
      u2_base,
      u3_base,
      lo,
      kb,
      isCtrLE,
      src32,
      dst32,
      p,
      end,
      o
    );
    const blocksDone = (end - p) >>> 2;
    const nextCtr = (ctrNum + blocksDone) >>> 0;
    if (!isCtr32 && !isCtrLE && nextCtr < ctrNum) {
      const w2 = (byteSwap(c2) + 1) >>> 0;
      c2 = byteSwap(w2);
      if (w2 === 0) {
        const w1 = (byteSwap(c1) + 1) >>> 0;
        c1 = byteSwap(w1);
        if (w1 === 0) c0 = byteSwap((byteSwap(c0) + 1) >>> 0);
      }
      const s0c = c0 ^ k0,
        s1c = c1 ^ k1,
        s2c = c2 ^ k2;
      r1_t0_base = TE0[s0c & 0xff] ^ TE1[(s1c >>> 8) & 0xff] ^ TE2[(s2c >>> 16) & 0xff] ^ k4;
      r1_t1_part = TE0[s1c & 0xff] ^ TE1[(s2c >>> 8) & 0xff] ^ TE3[s0c >>> 24] ^ k5;
      r1_t2_part = TE0[s2c & 0xff] ^ TE2[(s0c >>> 16) & 0xff] ^ TE3[s1c >>> 24] ^ k6;
      r1_t3_part = TE1[(s0c >>> 8) & 0xff] ^ TE2[(s1c >>> 16) & 0xff] ^ TE3[s2c >>> 24] ^ k7;
    }
    ctrNum = nextCtr;
    p = end;
  }
  if (isCtrLE) c0 = ctrNum;
  else c3 = byteSwap(ctrNum);
  BLK[0] = c0;
  BLK[1] = c1;
  BLK[2] = c2;
  BLK[3] = c3;
}

// Unified AES-CTR core operating on module scratch `XK`: handles aligned LE fast path,
// unaligned/big-endian streaming via 4 KB `IO_CHUNK`, inputs >= 2 GiB (1 GiB max Int32Array slice),
// partial final blocks, and leaves post-full-block counter words in `BLK[0..3]`.
const MAX_ALIGNED_CHUNK = 0x40000000; // 1 GiB (safe int32 word count: 2^28)
function ctrCoreXK(
  totalWords: number,
  isCtrLE: boolean,
  isCtr32: boolean,
  c0: number,
  c1: number,
  c2: number,
  c3: number,
  src: Uint8Array,
  dst: Uint8Array
): void {
  const len = src.length;
  // Avoid int32 bit ops on total byte length (`len & ~15` truncates >= 2 GiB).
  const full = len - (len % BLOCK_SIZE);
  if (full > 0) {
    if (isLE && ((src.byteOffset | dst.byteOffset) & 3) === 0) {
      let off = 0;
      while (off < full) {
        const chunk = full - off > MAX_ALIGNED_CHUNK ? MAX_ALIGNED_CHUNK : full - off;
        const n32 = chunk >>> 2;
        const s32 = new Int32Array(src.buffer, src.byteOffset + off, n32);
        const d32 = new Int32Array(dst.buffer, dst.byteOffset + off, n32);
        ctrWordsXK(totalWords, isCtrLE, isCtr32, c0, c1, c2, c3, s32, d32, n32);
        c0 = BLK[0];
        c1 = BLK[1];
        c2 = BLK[2];
        c3 = BLK[3];
        off += chunk;
      }
    } else {
      // Unaligned views or big-endian host: stream through 4 KB aligned `IO_CHUNK`
      // without allocating a full-size temporary copy; overlap-safe under `complexOverlapBytes`.
      try {
        let off = 0;
        while (off < full) {
          const chunk = full - off > 4096 ? 4096 : full - off;
          const n32 = chunk >>> 2;
          for (let i = 0, p = off; i < n32; i++, p += 4) IO_CHUNK[i] = le32(src, p);
          ctrWordsXK(totalWords, isCtrLE, isCtr32, c0, c1, c2, c3, IO_CHUNK, IO_CHUNK, n32);
          c0 = BLK[0];
          c1 = BLK[1];
          c2 = BLK[2];
          c3 = BLK[3];
          for (let i = 0, p = off; i < n32; i++, p += 4) putLE32(dst, p, IO_CHUNK[i]);
          off += chunk;
        }
      } finally {
        IO_CHUNK.fill(0);
      }
    }
  }
  if (full < len) {
    aesEncBlockXK(c0, c1, c2, c3, totalWords);
    try {
      putLE32(CTR_TAIL, 0, BLK[0]);
      putLE32(CTR_TAIL, 4, BLK[1]);
      putLE32(CTR_TAIL, 8, BLK[2]);
      putLE32(CTR_TAIL, 12, BLK[3]);
      for (let i = full, pos = 0; i < len; i++, pos++) dst[i] = src[i] ^ CTR_TAIL[pos];
    } finally {
      CTR_TAIL.fill(0);
    }
  }
  // Preserve counter after full blocks (unsafe contract leaves partial-block continuation
  // to caller).
  BLK[0] = c0;
  BLK[1] = c1;
  BLK[2] = c2;
  BLK[3] = c3;
}

function loadXkToScratch(xk: Uint32Array): number {
  const tw = xk.length;
  if (tw !== 44 && tw !== 52 && tw !== 60) throw new Error('invalid expanded key length');
  for (let i = 0; i < tw; i++) XK[i] = xk[i];
  return tw;
}

function ctrCounter(
  xk: Uint32Array,
  nonce: Uint8Array,
  src: Uint8Array,
  dst?: Uint8Array
): Uint8Array<ArrayBuffer> {
  abytes(nonce, BLOCK_SIZE, 'nonce');
  abytes(src);
  dst = getOutput(src.length, dst);
  complexOverlapBytes(src, dst);
  if (overlapBytes(nonce, dst)) throw new RangeError('output overlapping nonce is not supported');
  const tw = loadXkToScratch(xk);
  try {
    ctrCoreXK(
      tw,
      false,
      false,
      le32(nonce, 0),
      le32(nonce, 4),
      le32(nonce, 8),
      le32(nonce, 12),
      src,
      dst
    );
    // Unsafe mutable-counter API advances whole blocks in place.
    putLE32(nonce, 0, BLK[0]);
    putLE32(nonce, 4, BLK[1]);
    putLE32(nonce, 8, BLK[2]);
    putLE32(nonce, 12, BLK[3]);
    return dst as Uint8Array<ArrayBuffer>;
  } finally {
    XK.fill(0);
    BLK.fill(0);
  }
}

// AES CTR with overflowing 32 bit counter.
// Unsafe 32-bit CTR helper: mutates `nonce` in place and uses `isCtrLE` to choose
// which 32-bit counter word is incremented.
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
  if (overlapBytes(nonce, dst)) throw new RangeError('output overlapping nonce is not supported');
  const tw = loadXkToScratch(xk);
  try {
    ctrCoreXK(
      tw,
      isCtrLE,
      true,
      le32(nonce, 0),
      le32(nonce, 4),
      le32(nonce, 8),
      le32(nonce, 12),
      src,
      dst
    );
    // Same unsafe contract as ctrCounter(): only full blocks advance stored counter state.
    if (isCtrLE) putLE32(nonce, 0, BLK[0]);
    else putLE32(nonce, 12, BLK[3]);
    return dst as Uint8Array<ArrayBuffer>;
  } finally {
    XK.fill(0);
    BLK.fill(0);
  }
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
    if (!isAligned32(dst)) throw new Error('unaligned destination');
    getOutput(buf.length, dst);
    complexOverlapBytes(buf, dst);
  }
  try {
    const tw = expandKeyInto(key, XK);
    const out = dst ?? new Uint8Array(buf.length);
    ctrCoreXK(
      tw,
      false,
      false,
      le32(nonce, 0),
      le32(nonce, 4),
      le32(nonce, 8),
      le32(nonce, 12),
      buf,
      out
    );
    return out as Uint8Array<ArrayBuffer>;
  } finally {
    XK.fill(0);
    BLK.fill(0);
  }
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

// BEGIN generated AES-CBC universal flat-loop kernels
// Generated by test/misc/unrolled-aes.js from FIPS 197. Do not edit by hand.
// Flat single-loop universal CBC encryption kernel operating on `XK`.
// Stores the final ciphertext block (chaining state) in `BLK[0..3]`.
// prettier-ignore
function cbcEncLoop(
  c0: number, c1: number, c2: number, c3: number,
  src32: Int32Array, dst32: Int32Array, n32: number, o: number
): void {
  const k0 = XK[0], k1 = XK[1], k2 = XK[2], k3 = XK[3];
  const k4 = XK[4], k5 = XK[5], k6 = XK[6], k7 = XK[7];
  const k8 = XK[8], k9 = XK[9], k10 = XK[10], k11 = XK[11];
  const k12 = XK[12], k13 = XK[13], k14 = XK[14], k15 = XK[15];
  const k16 = XK[16], k17 = XK[17], k18 = XK[18], k19 = XK[19];
  const m0 = XK[o], m1 = XK[o + 1], m2 = XK[o + 2], m3 = XK[o + 3];
  const m4 = XK[o + 4], m5 = XK[o + 5], m6 = XK[o + 6], m7 = XK[o + 7];
  const m8 = XK[o + 8], m9 = XK[o + 9], m10 = XK[o + 10], m11 = XK[o + 11];
  const m12 = XK[o + 12], m13 = XK[o + 13], m14 = XK[o + 14], m15 = XK[o + 15];
  const m16 = XK[o + 16], m17 = XK[o + 17], m18 = XK[o + 18], m19 = XK[o + 19];
  const m20 = XK[o + 20], m21 = XK[o + 21], m22 = XK[o + 22], m23 = XK[o + 23];
  const m24 = XK[o + 24], m25 = XK[o + 25], m26 = XK[o + 26], m27 = XK[o + 27];
  const m28 = XK[o + 28], m29 = XK[o + 29], m30 = XK[o + 30], m31 = XK[o + 31];
  const m32 = XK[o + 32], m33 = XK[o + 33], m34 = XK[o + 34], m35 = XK[o + 35];
  const m36 = XK[o + 36], m37 = XK[o + 37], m38 = XK[o + 38], m39 = XK[o + 39];
  for (let p = 0; p < n32; p += 4) {
    let s0 = c0 ^ src32[p] ^ k0, s1 = c1 ^ src32[p + 1] ^ k1, s2 = c2 ^ src32[p + 2] ^ k2, s3 = c3 ^ src32[p + 3] ^ k3;
    let t0 = 0, t1 = 0, t2 = 0, t3 = 0;
    if (o > 4) {
      t0 = TE0[s0 & 0xff] ^ TE1[(s1 >>> 8) & 0xff] ^ TE2[(s2 >>> 16) & 0xff] ^ TE3[s3 >>> 24] ^ k4;
      t1 = TE0[s1 & 0xff] ^ TE1[(s2 >>> 8) & 0xff] ^ TE2[(s3 >>> 16) & 0xff] ^ TE3[s0 >>> 24] ^ k5;
      t2 = TE0[s2 & 0xff] ^ TE1[(s3 >>> 8) & 0xff] ^ TE2[(s0 >>> 16) & 0xff] ^ TE3[s1 >>> 24] ^ k6;
      t3 = TE0[s3 & 0xff] ^ TE1[(s0 >>> 8) & 0xff] ^ TE2[(s1 >>> 16) & 0xff] ^ TE3[s2 >>> 24] ^ k7;
      s0 = TE0[t0 & 0xff] ^ TE1[(t1 >>> 8) & 0xff] ^ TE2[(t2 >>> 16) & 0xff] ^ TE3[t3 >>> 24] ^ k8;
      s1 = TE0[t1 & 0xff] ^ TE1[(t2 >>> 8) & 0xff] ^ TE2[(t3 >>> 16) & 0xff] ^ TE3[t0 >>> 24] ^ k9;
      s2 = TE0[t2 & 0xff] ^ TE1[(t3 >>> 8) & 0xff] ^ TE2[(t0 >>> 16) & 0xff] ^ TE3[t1 >>> 24] ^ k10;
      s3 = TE0[t3 & 0xff] ^ TE1[(t0 >>> 8) & 0xff] ^ TE2[(t1 >>> 16) & 0xff] ^ TE3[t2 >>> 24] ^ k11;
      if (o > 12) {
        t0 = TE0[s0 & 0xff] ^ TE1[(s1 >>> 8) & 0xff] ^ TE2[(s2 >>> 16) & 0xff] ^ TE3[s3 >>> 24] ^ k12;
        t1 = TE0[s1 & 0xff] ^ TE1[(s2 >>> 8) & 0xff] ^ TE2[(s3 >>> 16) & 0xff] ^ TE3[s0 >>> 24] ^ k13;
        t2 = TE0[s2 & 0xff] ^ TE1[(s3 >>> 8) & 0xff] ^ TE2[(s0 >>> 16) & 0xff] ^ TE3[s1 >>> 24] ^ k14;
        t3 = TE0[s3 & 0xff] ^ TE1[(s0 >>> 8) & 0xff] ^ TE2[(s1 >>> 16) & 0xff] ^ TE3[s2 >>> 24] ^ k15;
        s0 = TE0[t0 & 0xff] ^ TE1[(t1 >>> 8) & 0xff] ^ TE2[(t2 >>> 16) & 0xff] ^ TE3[t3 >>> 24] ^ k16;
        s1 = TE0[t1 & 0xff] ^ TE1[(t2 >>> 8) & 0xff] ^ TE2[(t3 >>> 16) & 0xff] ^ TE3[t0 >>> 24] ^ k17;
        s2 = TE0[t2 & 0xff] ^ TE1[(t3 >>> 8) & 0xff] ^ TE2[(t0 >>> 16) & 0xff] ^ TE3[t1 >>> 24] ^ k18;
        s3 = TE0[t3 & 0xff] ^ TE1[(t0 >>> 8) & 0xff] ^ TE2[(t1 >>> 16) & 0xff] ^ TE3[t2 >>> 24] ^ k19;
      }
    }
    t0 = TE0[s0 & 0xff] ^ TE1[(s1 >>> 8) & 0xff] ^ TE2[(s2 >>> 16) & 0xff] ^ TE3[s3 >>> 24] ^ m0;
    t1 = TE0[s1 & 0xff] ^ TE1[(s2 >>> 8) & 0xff] ^ TE2[(s3 >>> 16) & 0xff] ^ TE3[s0 >>> 24] ^ m1;
    t2 = TE0[s2 & 0xff] ^ TE1[(s3 >>> 8) & 0xff] ^ TE2[(s0 >>> 16) & 0xff] ^ TE3[s1 >>> 24] ^ m2;
    t3 = TE0[s3 & 0xff] ^ TE1[(s0 >>> 8) & 0xff] ^ TE2[(s1 >>> 16) & 0xff] ^ TE3[s2 >>> 24] ^ m3;
    s0 = TE0[t0 & 0xff] ^ TE1[(t1 >>> 8) & 0xff] ^ TE2[(t2 >>> 16) & 0xff] ^ TE3[t3 >>> 24] ^ m4;
    s1 = TE0[t1 & 0xff] ^ TE1[(t2 >>> 8) & 0xff] ^ TE2[(t3 >>> 16) & 0xff] ^ TE3[t0 >>> 24] ^ m5;
    s2 = TE0[t2 & 0xff] ^ TE1[(t3 >>> 8) & 0xff] ^ TE2[(t0 >>> 16) & 0xff] ^ TE3[t1 >>> 24] ^ m6;
    s3 = TE0[t3 & 0xff] ^ TE1[(t0 >>> 8) & 0xff] ^ TE2[(t1 >>> 16) & 0xff] ^ TE3[t2 >>> 24] ^ m7;
    t0 = TE0[s0 & 0xff] ^ TE1[(s1 >>> 8) & 0xff] ^ TE2[(s2 >>> 16) & 0xff] ^ TE3[s3 >>> 24] ^ m8;
    t1 = TE0[s1 & 0xff] ^ TE1[(s2 >>> 8) & 0xff] ^ TE2[(s3 >>> 16) & 0xff] ^ TE3[s0 >>> 24] ^ m9;
    t2 = TE0[s2 & 0xff] ^ TE1[(s3 >>> 8) & 0xff] ^ TE2[(s0 >>> 16) & 0xff] ^ TE3[s1 >>> 24] ^ m10;
    t3 = TE0[s3 & 0xff] ^ TE1[(s0 >>> 8) & 0xff] ^ TE2[(s1 >>> 16) & 0xff] ^ TE3[s2 >>> 24] ^ m11;
    s0 = TE0[t0 & 0xff] ^ TE1[(t1 >>> 8) & 0xff] ^ TE2[(t2 >>> 16) & 0xff] ^ TE3[t3 >>> 24] ^ m12;
    s1 = TE0[t1 & 0xff] ^ TE1[(t2 >>> 8) & 0xff] ^ TE2[(t3 >>> 16) & 0xff] ^ TE3[t0 >>> 24] ^ m13;
    s2 = TE0[t2 & 0xff] ^ TE1[(t3 >>> 8) & 0xff] ^ TE2[(t0 >>> 16) & 0xff] ^ TE3[t1 >>> 24] ^ m14;
    s3 = TE0[t3 & 0xff] ^ TE1[(t0 >>> 8) & 0xff] ^ TE2[(t1 >>> 16) & 0xff] ^ TE3[t2 >>> 24] ^ m15;
    t0 = TE0[s0 & 0xff] ^ TE1[(s1 >>> 8) & 0xff] ^ TE2[(s2 >>> 16) & 0xff] ^ TE3[s3 >>> 24] ^ m16;
    t1 = TE0[s1 & 0xff] ^ TE1[(s2 >>> 8) & 0xff] ^ TE2[(s3 >>> 16) & 0xff] ^ TE3[s0 >>> 24] ^ m17;
    t2 = TE0[s2 & 0xff] ^ TE1[(s3 >>> 8) & 0xff] ^ TE2[(s0 >>> 16) & 0xff] ^ TE3[s1 >>> 24] ^ m18;
    t3 = TE0[s3 & 0xff] ^ TE1[(s0 >>> 8) & 0xff] ^ TE2[(s1 >>> 16) & 0xff] ^ TE3[s2 >>> 24] ^ m19;
    s0 = TE0[t0 & 0xff] ^ TE1[(t1 >>> 8) & 0xff] ^ TE2[(t2 >>> 16) & 0xff] ^ TE3[t3 >>> 24] ^ m20;
    s1 = TE0[t1 & 0xff] ^ TE1[(t2 >>> 8) & 0xff] ^ TE2[(t3 >>> 16) & 0xff] ^ TE3[t0 >>> 24] ^ m21;
    s2 = TE0[t2 & 0xff] ^ TE1[(t3 >>> 8) & 0xff] ^ TE2[(t0 >>> 16) & 0xff] ^ TE3[t1 >>> 24] ^ m22;
    s3 = TE0[t3 & 0xff] ^ TE1[(t0 >>> 8) & 0xff] ^ TE2[(t1 >>> 16) & 0xff] ^ TE3[t2 >>> 24] ^ m23;
    t0 = TE0[s0 & 0xff] ^ TE1[(s1 >>> 8) & 0xff] ^ TE2[(s2 >>> 16) & 0xff] ^ TE3[s3 >>> 24] ^ m24;
    t1 = TE0[s1 & 0xff] ^ TE1[(s2 >>> 8) & 0xff] ^ TE2[(s3 >>> 16) & 0xff] ^ TE3[s0 >>> 24] ^ m25;
    t2 = TE0[s2 & 0xff] ^ TE1[(s3 >>> 8) & 0xff] ^ TE2[(s0 >>> 16) & 0xff] ^ TE3[s1 >>> 24] ^ m26;
    t3 = TE0[s3 & 0xff] ^ TE1[(s0 >>> 8) & 0xff] ^ TE2[(s1 >>> 16) & 0xff] ^ TE3[s2 >>> 24] ^ m27;
    s0 = TE0[t0 & 0xff] ^ TE1[(t1 >>> 8) & 0xff] ^ TE2[(t2 >>> 16) & 0xff] ^ TE3[t3 >>> 24] ^ m28;
    s1 = TE0[t1 & 0xff] ^ TE1[(t2 >>> 8) & 0xff] ^ TE2[(t3 >>> 16) & 0xff] ^ TE3[t0 >>> 24] ^ m29;
    s2 = TE0[t2 & 0xff] ^ TE1[(t3 >>> 8) & 0xff] ^ TE2[(t0 >>> 16) & 0xff] ^ TE3[t1 >>> 24] ^ m30;
    s3 = TE0[t3 & 0xff] ^ TE1[(t0 >>> 8) & 0xff] ^ TE2[(t1 >>> 16) & 0xff] ^ TE3[t2 >>> 24] ^ m31;
    t0 = TE0[s0 & 0xff] ^ TE1[(s1 >>> 8) & 0xff] ^ TE2[(s2 >>> 16) & 0xff] ^ TE3[s3 >>> 24] ^ m32;
    t1 = TE0[s1 & 0xff] ^ TE1[(s2 >>> 8) & 0xff] ^ TE2[(s3 >>> 16) & 0xff] ^ TE3[s0 >>> 24] ^ m33;
    t2 = TE0[s2 & 0xff] ^ TE1[(s3 >>> 8) & 0xff] ^ TE2[(s0 >>> 16) & 0xff] ^ TE3[s1 >>> 24] ^ m34;
    t3 = TE0[s3 & 0xff] ^ TE1[(s0 >>> 8) & 0xff] ^ TE2[(s1 >>> 16) & 0xff] ^ TE3[s2 >>> 24] ^ m35;
    dst32[p] = c0 = (sbox[t0 & 0xff] | (sbox[(t1 >>> 8) & 0xff] << 8) | (sbox[(t2 >>> 16) & 0xff] << 16) | (sbox[t3 >>> 24] << 24)) ^ m36;
    dst32[p + 1] = c1 = (sbox[t1 & 0xff] | (sbox[(t2 >>> 8) & 0xff] << 8) | (sbox[(t3 >>> 16) & 0xff] << 16) | (sbox[t0 >>> 24] << 24)) ^ m37;
    dst32[p + 2] = c2 = (sbox[t2 & 0xff] | (sbox[(t3 >>> 8) & 0xff] << 8) | (sbox[(t0 >>> 16) & 0xff] << 16) | (sbox[t1 >>> 24] << 24)) ^ m38;
    dst32[p + 3] = c3 = (sbox[t3 & 0xff] | (sbox[(t0 >>> 8) & 0xff] << 8) | (sbox[(t1 >>> 16) & 0xff] << 16) | (sbox[t2 >>> 24] << 24)) ^ m39;
  }
  BLK[0] = c0; BLK[1] = c1; BLK[2] = c2; BLK[3] = c3;
}

// Flat single-loop universal CBC decryption kernel operating on `XK`.
// Safe for in-place (`src32 === dst32`) and stores final ciphertext block in `BLK[0..3]`.
// prettier-ignore
function cbcDecLoop(
  c0: number, c1: number, c2: number, c3: number,
  src32: Int32Array, dst32: Int32Array, n32: number, o: number
): void {
  const k0 = XK[0], k1 = XK[1], k2 = XK[2], k3 = XK[3];
  const k4 = XK[4], k5 = XK[5], k6 = XK[6], k7 = XK[7];
  const k8 = XK[8], k9 = XK[9], k10 = XK[10], k11 = XK[11];
  const k12 = XK[12], k13 = XK[13], k14 = XK[14], k15 = XK[15];
  const k16 = XK[16], k17 = XK[17], k18 = XK[18], k19 = XK[19];
  const m0 = XK[o], m1 = XK[o + 1], m2 = XK[o + 2], m3 = XK[o + 3];
  const m4 = XK[o + 4], m5 = XK[o + 5], m6 = XK[o + 6], m7 = XK[o + 7];
  const m8 = XK[o + 8], m9 = XK[o + 9], m10 = XK[o + 10], m11 = XK[o + 11];
  const m12 = XK[o + 12], m13 = XK[o + 13], m14 = XK[o + 14], m15 = XK[o + 15];
  const m16 = XK[o + 16], m17 = XK[o + 17], m18 = XK[o + 18], m19 = XK[o + 19];
  const m20 = XK[o + 20], m21 = XK[o + 21], m22 = XK[o + 22], m23 = XK[o + 23];
  const m24 = XK[o + 24], m25 = XK[o + 25], m26 = XK[o + 26], m27 = XK[o + 27];
  const m28 = XK[o + 28], m29 = XK[o + 29], m30 = XK[o + 30], m31 = XK[o + 31];
  const m32 = XK[o + 32], m33 = XK[o + 33], m34 = XK[o + 34], m35 = XK[o + 35];
  const m36 = XK[o + 36], m37 = XK[o + 37], m38 = XK[o + 38], m39 = XK[o + 39];
  for (let p = 0; p < n32; p += 4) {
    const n0 = src32[p], n1 = src32[p + 1], n2 = src32[p + 2], n3 = src32[p + 3];
    let s0 = n0 ^ k0, s1 = n1 ^ k1, s2 = n2 ^ k2, s3 = n3 ^ k3;
    let t0 = 0, t1 = 0, t2 = 0, t3 = 0;
    if (o > 4) {
      t0 = TD0[s0 & 0xff] ^ TD1[(s3 >>> 8) & 0xff] ^ TD2[(s2 >>> 16) & 0xff] ^ TD3[s1 >>> 24] ^ k4;
      t1 = TD0[s1 & 0xff] ^ TD1[(s0 >>> 8) & 0xff] ^ TD2[(s3 >>> 16) & 0xff] ^ TD3[s2 >>> 24] ^ k5;
      t2 = TD0[s2 & 0xff] ^ TD1[(s1 >>> 8) & 0xff] ^ TD2[(s0 >>> 16) & 0xff] ^ TD3[s3 >>> 24] ^ k6;
      t3 = TD0[s3 & 0xff] ^ TD1[(s2 >>> 8) & 0xff] ^ TD2[(s1 >>> 16) & 0xff] ^ TD3[s0 >>> 24] ^ k7;
      s0 = TD0[t0 & 0xff] ^ TD1[(t3 >>> 8) & 0xff] ^ TD2[(t2 >>> 16) & 0xff] ^ TD3[t1 >>> 24] ^ k8;
      s1 = TD0[t1 & 0xff] ^ TD1[(t0 >>> 8) & 0xff] ^ TD2[(t3 >>> 16) & 0xff] ^ TD3[t2 >>> 24] ^ k9;
      s2 = TD0[t2 & 0xff] ^ TD1[(t1 >>> 8) & 0xff] ^ TD2[(t0 >>> 16) & 0xff] ^ TD3[t3 >>> 24] ^ k10;
      s3 = TD0[t3 & 0xff] ^ TD1[(t2 >>> 8) & 0xff] ^ TD2[(t1 >>> 16) & 0xff] ^ TD3[t0 >>> 24] ^ k11;
      if (o > 12) {
        t0 = TD0[s0 & 0xff] ^ TD1[(s3 >>> 8) & 0xff] ^ TD2[(s2 >>> 16) & 0xff] ^ TD3[s1 >>> 24] ^ k12;
        t1 = TD0[s1 & 0xff] ^ TD1[(s0 >>> 8) & 0xff] ^ TD2[(s3 >>> 16) & 0xff] ^ TD3[s2 >>> 24] ^ k13;
        t2 = TD0[s2 & 0xff] ^ TD1[(s1 >>> 8) & 0xff] ^ TD2[(s0 >>> 16) & 0xff] ^ TD3[s3 >>> 24] ^ k14;
        t3 = TD0[s3 & 0xff] ^ TD1[(s2 >>> 8) & 0xff] ^ TD2[(s1 >>> 16) & 0xff] ^ TD3[s0 >>> 24] ^ k15;
        s0 = TD0[t0 & 0xff] ^ TD1[(t3 >>> 8) & 0xff] ^ TD2[(t2 >>> 16) & 0xff] ^ TD3[t1 >>> 24] ^ k16;
        s1 = TD0[t1 & 0xff] ^ TD1[(t0 >>> 8) & 0xff] ^ TD2[(t3 >>> 16) & 0xff] ^ TD3[t2 >>> 24] ^ k17;
        s2 = TD0[t2 & 0xff] ^ TD1[(t1 >>> 8) & 0xff] ^ TD2[(t0 >>> 16) & 0xff] ^ TD3[t3 >>> 24] ^ k18;
        s3 = TD0[t3 & 0xff] ^ TD1[(t2 >>> 8) & 0xff] ^ TD2[(t1 >>> 16) & 0xff] ^ TD3[t0 >>> 24] ^ k19;
      }
    }
    t0 = TD0[s0 & 0xff] ^ TD1[(s3 >>> 8) & 0xff] ^ TD2[(s2 >>> 16) & 0xff] ^ TD3[s1 >>> 24] ^ m0;
    t1 = TD0[s1 & 0xff] ^ TD1[(s0 >>> 8) & 0xff] ^ TD2[(s3 >>> 16) & 0xff] ^ TD3[s2 >>> 24] ^ m1;
    t2 = TD0[s2 & 0xff] ^ TD1[(s1 >>> 8) & 0xff] ^ TD2[(s0 >>> 16) & 0xff] ^ TD3[s3 >>> 24] ^ m2;
    t3 = TD0[s3 & 0xff] ^ TD1[(s2 >>> 8) & 0xff] ^ TD2[(s1 >>> 16) & 0xff] ^ TD3[s0 >>> 24] ^ m3;
    s0 = TD0[t0 & 0xff] ^ TD1[(t3 >>> 8) & 0xff] ^ TD2[(t2 >>> 16) & 0xff] ^ TD3[t1 >>> 24] ^ m4;
    s1 = TD0[t1 & 0xff] ^ TD1[(t0 >>> 8) & 0xff] ^ TD2[(t3 >>> 16) & 0xff] ^ TD3[t2 >>> 24] ^ m5;
    s2 = TD0[t2 & 0xff] ^ TD1[(t1 >>> 8) & 0xff] ^ TD2[(t0 >>> 16) & 0xff] ^ TD3[t3 >>> 24] ^ m6;
    s3 = TD0[t3 & 0xff] ^ TD1[(t2 >>> 8) & 0xff] ^ TD2[(t1 >>> 16) & 0xff] ^ TD3[t0 >>> 24] ^ m7;
    t0 = TD0[s0 & 0xff] ^ TD1[(s3 >>> 8) & 0xff] ^ TD2[(s2 >>> 16) & 0xff] ^ TD3[s1 >>> 24] ^ m8;
    t1 = TD0[s1 & 0xff] ^ TD1[(s0 >>> 8) & 0xff] ^ TD2[(s3 >>> 16) & 0xff] ^ TD3[s2 >>> 24] ^ m9;
    t2 = TD0[s2 & 0xff] ^ TD1[(s1 >>> 8) & 0xff] ^ TD2[(s0 >>> 16) & 0xff] ^ TD3[s3 >>> 24] ^ m10;
    t3 = TD0[s3 & 0xff] ^ TD1[(s2 >>> 8) & 0xff] ^ TD2[(s1 >>> 16) & 0xff] ^ TD3[s0 >>> 24] ^ m11;
    s0 = TD0[t0 & 0xff] ^ TD1[(t3 >>> 8) & 0xff] ^ TD2[(t2 >>> 16) & 0xff] ^ TD3[t1 >>> 24] ^ m12;
    s1 = TD0[t1 & 0xff] ^ TD1[(t0 >>> 8) & 0xff] ^ TD2[(t3 >>> 16) & 0xff] ^ TD3[t2 >>> 24] ^ m13;
    s2 = TD0[t2 & 0xff] ^ TD1[(t1 >>> 8) & 0xff] ^ TD2[(t0 >>> 16) & 0xff] ^ TD3[t3 >>> 24] ^ m14;
    s3 = TD0[t3 & 0xff] ^ TD1[(t2 >>> 8) & 0xff] ^ TD2[(t1 >>> 16) & 0xff] ^ TD3[t0 >>> 24] ^ m15;
    t0 = TD0[s0 & 0xff] ^ TD1[(s3 >>> 8) & 0xff] ^ TD2[(s2 >>> 16) & 0xff] ^ TD3[s1 >>> 24] ^ m16;
    t1 = TD0[s1 & 0xff] ^ TD1[(s0 >>> 8) & 0xff] ^ TD2[(s3 >>> 16) & 0xff] ^ TD3[s2 >>> 24] ^ m17;
    t2 = TD0[s2 & 0xff] ^ TD1[(s1 >>> 8) & 0xff] ^ TD2[(s0 >>> 16) & 0xff] ^ TD3[s3 >>> 24] ^ m18;
    t3 = TD0[s3 & 0xff] ^ TD1[(s2 >>> 8) & 0xff] ^ TD2[(s1 >>> 16) & 0xff] ^ TD3[s0 >>> 24] ^ m19;
    s0 = TD0[t0 & 0xff] ^ TD1[(t3 >>> 8) & 0xff] ^ TD2[(t2 >>> 16) & 0xff] ^ TD3[t1 >>> 24] ^ m20;
    s1 = TD0[t1 & 0xff] ^ TD1[(t0 >>> 8) & 0xff] ^ TD2[(t3 >>> 16) & 0xff] ^ TD3[t2 >>> 24] ^ m21;
    s2 = TD0[t2 & 0xff] ^ TD1[(t1 >>> 8) & 0xff] ^ TD2[(t0 >>> 16) & 0xff] ^ TD3[t3 >>> 24] ^ m22;
    s3 = TD0[t3 & 0xff] ^ TD1[(t2 >>> 8) & 0xff] ^ TD2[(t1 >>> 16) & 0xff] ^ TD3[t0 >>> 24] ^ m23;
    t0 = TD0[s0 & 0xff] ^ TD1[(s3 >>> 8) & 0xff] ^ TD2[(s2 >>> 16) & 0xff] ^ TD3[s1 >>> 24] ^ m24;
    t1 = TD0[s1 & 0xff] ^ TD1[(s0 >>> 8) & 0xff] ^ TD2[(s3 >>> 16) & 0xff] ^ TD3[s2 >>> 24] ^ m25;
    t2 = TD0[s2 & 0xff] ^ TD1[(s1 >>> 8) & 0xff] ^ TD2[(s0 >>> 16) & 0xff] ^ TD3[s3 >>> 24] ^ m26;
    t3 = TD0[s3 & 0xff] ^ TD1[(s2 >>> 8) & 0xff] ^ TD2[(s1 >>> 16) & 0xff] ^ TD3[s0 >>> 24] ^ m27;
    s0 = TD0[t0 & 0xff] ^ TD1[(t3 >>> 8) & 0xff] ^ TD2[(t2 >>> 16) & 0xff] ^ TD3[t1 >>> 24] ^ m28;
    s1 = TD0[t1 & 0xff] ^ TD1[(t0 >>> 8) & 0xff] ^ TD2[(t3 >>> 16) & 0xff] ^ TD3[t2 >>> 24] ^ m29;
    s2 = TD0[t2 & 0xff] ^ TD1[(t1 >>> 8) & 0xff] ^ TD2[(t0 >>> 16) & 0xff] ^ TD3[t3 >>> 24] ^ m30;
    s3 = TD0[t3 & 0xff] ^ TD1[(t2 >>> 8) & 0xff] ^ TD2[(t1 >>> 16) & 0xff] ^ TD3[t0 >>> 24] ^ m31;
    t0 = TD0[s0 & 0xff] ^ TD1[(s3 >>> 8) & 0xff] ^ TD2[(s2 >>> 16) & 0xff] ^ TD3[s1 >>> 24] ^ m32;
    t1 = TD0[s1 & 0xff] ^ TD1[(s0 >>> 8) & 0xff] ^ TD2[(s3 >>> 16) & 0xff] ^ TD3[s2 >>> 24] ^ m33;
    t2 = TD0[s2 & 0xff] ^ TD1[(s1 >>> 8) & 0xff] ^ TD2[(s0 >>> 16) & 0xff] ^ TD3[s3 >>> 24] ^ m34;
    t3 = TD0[s3 & 0xff] ^ TD1[(s2 >>> 8) & 0xff] ^ TD2[(s1 >>> 16) & 0xff] ^ TD3[s0 >>> 24] ^ m35;
    dst32[p] = (invSbox[t0 & 0xff] | (invSbox[(t3 >>> 8) & 0xff] << 8) | (invSbox[(t2 >>> 16) & 0xff] << 16) | (invSbox[t1 >>> 24] << 24)) ^ m36 ^ c0;
    dst32[p + 1] = (invSbox[t1 & 0xff] | (invSbox[(t0 >>> 8) & 0xff] << 8) | (invSbox[(t3 >>> 16) & 0xff] << 16) | (invSbox[t2 >>> 24] << 24)) ^ m37 ^ c1;
    dst32[p + 2] = (invSbox[t2 & 0xff] | (invSbox[(t1 >>> 8) & 0xff] << 8) | (invSbox[(t0 >>> 16) & 0xff] << 16) | (invSbox[t3 >>> 24] << 24)) ^ m38 ^ c2;
    dst32[p + 3] = (invSbox[t3 & 0xff] | (invSbox[(t2 >>> 8) & 0xff] << 8) | (invSbox[(t1 >>> 16) & 0xff] << 16) | (invSbox[t0 >>> 24] << 24)) ^ m39 ^ c3;
    c0 = n0; c1 = n1; c2 = n2; c3 = n3;
  }
  BLK[0] = c0; BLK[1] = c1; BLK[2] = c2; BLK[3] = c3;
}
// END generated AES-CBC universal flat-loop kernels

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
        // Validate inputs and expand key before allocating output, so invalid/detached
        // keys reject without allocating message-sized buffers.
        const outLen = validateBlockEncrypt(plaintext, pkcs5, dst);
        try {
          const tw = expandKeyInto(key, XK);
          const out = dst ?? new Uint8Array(outLen);
          let c0 = le32(iv, 0),
            c1 = le32(iv, 4),
            c2 = le32(iv, 8),
            c3 = le32(iv, 12);
          const len = plaintext.length;
          const full = len - (len % BLOCK_SIZE);
          const o = tw - 40;
          if (full > 0) {
            if (isLE && ((plaintext.byteOffset | out.byteOffset) & 3) === 0) {
              let off = 0;
              while (off < full) {
                const chunk = full - off > MAX_ALIGNED_CHUNK ? MAX_ALIGNED_CHUNK : full - off;
                const n32 = chunk >>> 2;
                const s32 = new Int32Array(plaintext.buffer, plaintext.byteOffset + off, n32);
                const d32 = new Int32Array(out.buffer, out.byteOffset + off, n32);
                cbcEncLoop(c0, c1, c2, c3, s32, d32, n32, o);
                c0 = BLK[0];
                c1 = BLK[1];
                c2 = BLK[2];
                c3 = BLK[3];
                off += chunk;
              }
            } else {
              try {
                let off = 0;
                while (off < full) {
                  const chunk = full - off > 4096 ? 4096 : full - off;
                  const n32 = chunk >>> 2;
                  for (let i = 0, p = off; i < n32; i++, p += 4) IO_CHUNK[i] = le32(plaintext, p);
                  cbcEncLoop(c0, c1, c2, c3, IO_CHUNK, IO_CHUNK, n32, o);
                  c0 = BLK[0];
                  c1 = BLK[1];
                  c2 = BLK[2];
                  c3 = BLK[3];
                  for (let i = 0, p = off; i < n32; i++, p += 4) putLE32(out, p, IO_CHUNK[i]);
                  off += chunk;
                }
              } finally {
                IO_CHUNK.fill(0);
              }
            }
          }
          if (pkcs5) {
            const rem = len - full;
            const padByte = BLOCK_SIZE - rem;
            try {
              for (let i = 0; i < rem; i++) CTR_TAIL[i] = plaintext[full + i];
              for (let i = rem; i < BLOCK_SIZE; i++) CTR_TAIL[i] = padByte;
              aesEncBlockXK(
                c0 ^ le32(CTR_TAIL, 0),
                c1 ^ le32(CTR_TAIL, 4),
                c2 ^ le32(CTR_TAIL, 8),
                c3 ^ le32(CTR_TAIL, 12),
                tw
              );
              putLE32(out, full, BLK[0]);
              putLE32(out, full + 4, BLK[1]);
              putLE32(out, full + 8, BLK[2]);
              putLE32(out, full + 12, BLK[3]);
            } finally {
              CTR_TAIL.fill(0);
            }
          }
          return out as Uint8Array<ArrayBuffer>;
        } finally {
          XK.fill(0);
          BLK.fill(0);
        }
      },
      decrypt(ciphertext: Uint8Array, dst?: Uint8Array): Uint8Array<ArrayBuffer> {
        // Validate inputs and expand key before allocating output, so invalid/detached
        // keys reject without allocating message-sized buffers.
        validateBlockDecrypt(ciphertext, dst);
        const len = ciphertext.length;
        let out: Uint8Array;
        try {
          const tw = expandKeyDecInto(key, XK);
          out = dst ?? new Uint8Array(len);
          let c0 = le32(iv, 0),
            c1 = le32(iv, 4),
            c2 = le32(iv, 8),
            c3 = le32(iv, 12);
          const o = tw - 40;
          if (len > 0) {
            if (isLE && ((ciphertext.byteOffset | out.byteOffset) & 3) === 0) {
              let off = 0;
              while (off < len) {
                const chunk = len - off > MAX_ALIGNED_CHUNK ? MAX_ALIGNED_CHUNK : len - off;
                const n32 = chunk >>> 2;
                const s32 = new Int32Array(ciphertext.buffer, ciphertext.byteOffset + off, n32);
                const d32 = new Int32Array(out.buffer, out.byteOffset + off, n32);
                cbcDecLoop(c0, c1, c2, c3, s32, d32, n32, o);
                c0 = BLK[0];
                c1 = BLK[1];
                c2 = BLK[2];
                c3 = BLK[3];
                off += chunk;
              }
            } else {
              try {
                let off = 0;
                while (off < len) {
                  const chunk = len - off > 4096 ? 4096 : len - off;
                  const n32 = chunk >>> 2;
                  for (let i = 0, p = off; i < n32; i++, p += 4) IO_CHUNK[i] = le32(ciphertext, p);
                  cbcDecLoop(c0, c1, c2, c3, IO_CHUNK, IO_CHUNK, n32, o);
                  c0 = BLK[0];
                  c1 = BLK[1];
                  c2 = BLK[2];
                  c3 = BLK[3];
                  for (let i = 0, p = off; i < n32; i++, p += 4) putLE32(out, p, IO_CHUNK[i]);
                  off += chunk;
                }
              } finally {
                IO_CHUNK.fill(0);
              }
            }
          }
        } finally {
          XK.fill(0);
          BLK.fill(0);
        }
        return validatePKCS(out, pkcs5);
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

    function initGcm(tw: number, dataLen: number) {
      const aadLen = AAD ? AAD.length : 0;
      aesEncBlockXK(0, 0, 0, 0, tw);
      const macLen = is96 ? dataLen + aadLen : dataLen + aadLen + nonce.length;
      const wipeLen = _ghashScratchInit(
        byteSwap(BLK[0]),
        byteSwap(BLK[1]),
        byteSwap(BLK[2]),
        byteSwap(BLK[3]),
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
      aesEncBlockXK(j0, j1, j2, j3, tw);
      const tm0 = byteSwap(BLK[0]);
      const tm1 = byteSwap(BLK[1]);
      const tm2 = byteSwap(BLK[2]);
      const tm3 = byteSwap(BLK[3]);
      const c3 = byteSwap((byteSwap(j3) + 1) >>> 0);
      return { wipeLen, aadLen, j0, j1, j2, c3, tm0, tm1, tm2, tm3 };
    }

    return {
      encrypt(plaintext: Uint8Array): Uint8Array<ArrayBuffer> {
        const len = plaintext.length;
        let wipeLen = 0;
        try {
          const tw = expandKeyInto(key, XK);
          const out = new Uint8Array(len + tagLength);
          const g = initGcm(tw, len);
          wipeLen = g.wipeLen;
          const ct = out.subarray(0, len);
          ctrCoreXK(tw, false, true, g.j0, g.j1, g.j2, g.c3, plaintext, ct);
          if (AAD && g.aadLen) _ghashScratchUpdate(wipeLen, AAD, false);
          if (len) _ghashScratchUpdate(wipeLen, ct, false);
          feedAeadLengths(wipeLen, g.aadLen, len, false);
          _ghashScratchDigest(out, len, g.tm0, g.tm1, g.tm2, g.tm3, false);
          return out;
        } finally {
          XK.fill(0);
          BLK.fill(0);
          if (wipeLen) _ghashScratchWipe(wipeLen);
        }
      },
      decrypt(ciphertext: Uint8Array): Uint8Array<ArrayBuffer> {
        const data = ciphertext.subarray(0, -tagLength);
        const passedTag = ciphertext.subarray(-tagLength);
        const len = data.length;
        let wipeLen = 0;
        try {
          const tw = expandKeyInto(key, XK);
          const g = initGcm(tw, len);
          wipeLen = g.wipeLen;
          if (AAD && g.aadLen) _ghashScratchUpdate(wipeLen, AAD, false);
          if (len) _ghashScratchUpdate(wipeLen, data, false);
          feedAeadLengths(wipeLen, g.aadLen, len, false);
          _ghashScratchDigest(AEAD_TAG, 0, g.tm0, g.tm1, g.tm2, g.tm3, false);
          // NIST SP 800-38D §7.2 permits equivalent step orderings; verify the
          // tag before CTR so unauthenticated plaintext is never materialized.
          if (!equalBytes(AEAD_TAG, passedTag)) throw new Error('aes-gcm: invalid tag');
          const out = new Uint8Array(len);
          ctrCoreXK(tw, false, true, g.j0, g.j1, g.j2, g.c3, data, out);
          return out;
        } finally {
          XK.fill(0);
          BLK.fill(0);
          AEAD_TAG.fill(0);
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
    // Derives authKey (h0..h3) and expands the derived encryption key directly into `XK`.
    function deriveKeysIntoXK() {
      const tw = expandKeyInto(key, XK);
      const encKeyBytes = new Uint8Array(key.length);
      try {
        // RFC 8452 §4: aes(u32le(0) || nonce)[:8] || aes(u32le(1) || nonce)[:8] ...
        aesEncBlockXK(0, n0, n1, n2, tw);
        const a0 = BLK[0];
        const a1 = BLK[1];
        aesEncBlockXK(1, n0, n1, n2, tw);
        const a2 = BLK[0];
        const a3 = BLK[1];
        // Convert LE authKey words (a0..a3) to GHASH key: mulX_GHASH(ByteReverse(H)).
        // ByteReverse([a0,a1,a2,a3]_le) in BE words is simply [a3,a2,a1,a0].
        const m = -(a0 & 1);
        const h3 = (a0 >>> 1) | (a1 << 31);
        const h2 = (a1 >>> 1) | (a2 << 31);
        const h1 = (a2 >>> 1) | (a3 << 31);
        const h0 = (a3 >>> 1) ^ (0xe1000000 & m);
        for (let i = 0, ctr = 2; i < encKeyBytes.length; i += 8, ctr++) {
          aesEncBlockXK(ctr, n0, n1, n2, tw);
          putLE32(encKeyBytes, i, BLK[0]);
          putLE32(encKeyBytes, i + 4, BLK[1]);
        }
        expandKeyInto(encKeyBytes, XK);
        return { tw, h0, h1, h2, h3 };
      } finally {
        encKeyBytes.fill(0);
      }
    }
    function computeSivTagXK(
      tw: number,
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
        // XOR with 12-byte nonce, clear MSB of byte 15, and encrypt with derived encKey in XK.
        const st = _ghashScratchState();
        aesEncBlockXK(st[3] ^ n0, st[2] ^ n1, st[1] ^ n2, st[0] & 0x7fffffff, tw);
      } finally {
        _ghashScratchWipe(wipeLen);
      }
    }
    return {
      encrypt(plaintext: Uint8Array): Uint8Array<ArrayBuffer> {
        PLAIN_LIMIT(plaintext.length);
        const len = plaintext.length;
        try {
          const { tw, h0, h1, h2, h3 } = deriveKeysIntoXK();
          const out = new Uint8Array(len + tagLength);
          computeSivTagXK(tw, h0, h1, h2, h3, plaintext);
          const t0 = BLK[0],
            t1 = BLK[1],
            t2 = BLK[2],
            t3 = BLK[3];
          putLE32(out, len, t0);
          putLE32(out, len + 4, t1);
          putLE32(out, len + 8, t2);
          putLE32(out, len + 12, t3);
          // RFC 8452 §4: initial counter block is tag with bit 7 of byte 15 forced to 1.
          ctrCoreXK(tw, true, true, t0, t1, t2, t3 | 0x80000000, plaintext, out.subarray(0, len));
          return out;
        } finally {
          XK.fill(0);
          BLK.fill(0);
        }
      },
      decrypt(ciphertext: Uint8Array): Uint8Array<ArrayBuffer> {
        CIPHER_LIMIT(ciphertext.length);
        const data = ciphertext.subarray(0, -tagLength);
        const tag = ciphertext.subarray(-tagLength);
        try {
          const { tw, h0, h1, h2, h3 } = deriveKeysIntoXK();
          const plaintext = new Uint8Array(data.length);
          ctrCoreXK(
            tw,
            true,
            true,
            le32(tag, 0),
            le32(tag, 4),
            le32(tag, 8),
            le32(tag, 12) | 0x80000000,
            data,
            plaintext
          );
          computeSivTagXK(tw, h0, h1, h2, h3, plaintext);
          putLE32(AEAD_TAG, 0, BLK[0]);
          putLE32(AEAD_TAG, 4, BLK[1]);
          putLE32(AEAD_TAG, 8, BLK[2]);
          putLE32(AEAD_TAG, 12, BLK[3]);
          // RFC 8452 §5: plaintext is unauthenticated here and MUST NOT be
          // returned until the expected-tag check completes successfully.
          if (!equalBytes(tag, AEAD_TAG)) {
            clean(plaintext);
            throw new Error('invalid polyval tag');
          }
          return plaintext;
        } finally {
          XK.fill(0);
          BLK.fill(0);
          AEAD_TAG.fill(0);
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
