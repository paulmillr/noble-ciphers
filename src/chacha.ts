/**
 * ChaCha stream cipher, released
 * in 2008. Developed after Salsa20, ChaCha aims to increase diffusion per round.
 * It was standardized in
 * {@link https://www.rfc-editor.org/rfc/rfc8439 | RFC 8439} and
 * is now used in TLS 1.3.
 *
 * {@link https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-xchacha | XChaCha20}
 * extended-nonce variant is also provided. Similar to XSalsa, it's safe to use with
 * randomly-generated nonces.
 *
 * Check out
 * {@link http://cr.yp.to/chacha/chacha-20080128.pdf | PDF},
 * {@link https://en.wikipedia.org/wiki/Salsa20 | wiki}, and
 * {@link https://cr.yp.to/chacha.html | website}.
 *
 * @module
 */
import { type XorPRG, _createCipher, createPRG, _getPoly1305Output, rotl } from './_arx.ts';
import { _polyBlocks2Way, _polyFinalize, _polyInitKey, _polyStep1 } from './_poly1305.ts';
import {
  type ARXCipher,
  type CipherWithOutput,
  type XorStream,
  abytes,
  _checkExtraAAD,
  clean,
  equalBytes,
  isLE,
  overlapBytes,
  swap32IfBE,
  u32,
  wrapCipher,
} from './utils.ts';

/**
 * ChaCha core function. Uses an unrolled loop (chachaCore, hchacha) - 4x
 * faster than a simple loop, but larger & harder to read. A simple-loop
 * reference version lives in `test/misc/micro-ciphers.ts`;
 * `test/arx.test.ts` keeps the two aligned.
 * The specific implementation is selected in `createCipher` below.
 */

/** RFC 8439 §2.3 block core for `state = constants | key | counter | nonce`. */
// prettier-ignore
function chachaCore(
  s: Uint32Array, k: Uint32Array, n: Uint32Array, out: Uint32Array, cnt: number, rounds = 20
): void {
  let y00 = s[0], y01 = s[1], y02 = s[2], y03 = s[3], // "expa"   "nd 3"  "2-by"  "te k"
      y04 = k[0], y05 = k[1], y06 = k[2], y07 = k[3], // Key      Key     Key     Key
      y08 = k[4], y09 = k[5], y10 = k[6], y11 = k[7], // Key      Key     Key     Key
      y12 = cnt,  y13 = n[0], y14 = n[1], y15 = n[2];  // Counter  Nonce   Nonce   Nonce
  // Save state to temporary variables
  let x00 = y00, x01 = y01, x02 = y02, x03 = y03,
      x04 = y04, x05 = y05, x06 = y06, x07 = y07,
      x08 = y08, x09 = y09, x10 = y10, x11 = y11,
      x12 = y12, x13 = y13, x14 = y14, x15 = y15;
  for (let r = 0; r < rounds; r += 2) {
    x00 = (x00 + x04) | 0; x12 = rotl(x12 ^ x00, 16);
    x08 = (x08 + x12) | 0; x04 = rotl(x04 ^ x08, 12);
    x00 = (x00 + x04) | 0; x12 = rotl(x12 ^ x00, 8);
    x08 = (x08 + x12) | 0; x04 = rotl(x04 ^ x08, 7);

    x01 = (x01 + x05) | 0; x13 = rotl(x13 ^ x01, 16);
    x09 = (x09 + x13) | 0; x05 = rotl(x05 ^ x09, 12);
    x01 = (x01 + x05) | 0; x13 = rotl(x13 ^ x01, 8);
    x09 = (x09 + x13) | 0; x05 = rotl(x05 ^ x09, 7);

    x02 = (x02 + x06) | 0; x14 = rotl(x14 ^ x02, 16);
    x10 = (x10 + x14) | 0; x06 = rotl(x06 ^ x10, 12);
    x02 = (x02 + x06) | 0; x14 = rotl(x14 ^ x02, 8);
    x10 = (x10 + x14) | 0; x06 = rotl(x06 ^ x10, 7);

    x03 = (x03 + x07) | 0; x15 = rotl(x15 ^ x03, 16);
    x11 = (x11 + x15) | 0; x07 = rotl(x07 ^ x11, 12);
    x03 = (x03 + x07) | 0; x15 = rotl(x15 ^ x03, 8)
    x11 = (x11 + x15) | 0; x07 = rotl(x07 ^ x11, 7);

    x00 = (x00 + x05) | 0; x15 = rotl(x15 ^ x00, 16);
    x10 = (x10 + x15) | 0; x05 = rotl(x05 ^ x10, 12);
    x00 = (x00 + x05) | 0; x15 = rotl(x15 ^ x00, 8);
    x10 = (x10 + x15) | 0; x05 = rotl(x05 ^ x10, 7);

    x01 = (x01 + x06) | 0; x12 = rotl(x12 ^ x01, 16);
    x11 = (x11 + x12) | 0; x06 = rotl(x06 ^ x11, 12);
    x01 = (x01 + x06) | 0; x12 = rotl(x12 ^ x01, 8);
    x11 = (x11 + x12) | 0; x06 = rotl(x06 ^ x11, 7);

    x02 = (x02 + x07) | 0; x13 = rotl(x13 ^ x02, 16);
    x08 = (x08 + x13) | 0; x07 = rotl(x07 ^ x08, 12);
    x02 = (x02 + x07) | 0; x13 = rotl(x13 ^ x02, 8);
    x08 = (x08 + x13) | 0; x07 = rotl(x07 ^ x08, 7);

    x03 = (x03 + x04) | 0; x14 = rotl(x14 ^ x03, 16)
    x09 = (x09 + x14) | 0; x04 = rotl(x04 ^ x09, 12);
    x03 = (x03 + x04) | 0; x14 = rotl(x14 ^ x03, 8);
    x09 = (x09 + x14) | 0; x04 = rotl(x04 ^ x09, 7);
  }
  // RFC 8439 §2.3 / §2.3.1: add the original state words back in state order.
  let oi = 0;
  out[oi++] = (y00 + x00) | 0; out[oi++] = (y01 + x01) | 0;
  out[oi++] = (y02 + x02) | 0; out[oi++] = (y03 + x03) | 0;
  out[oi++] = (y04 + x04) | 0; out[oi++] = (y05 + x05) | 0;
  out[oi++] = (y06 + x06) | 0; out[oi++] = (y07 + x07) | 0;
  out[oi++] = (y08 + x08) | 0; out[oi++] = (y09 + x09) | 0;
  out[oi++] = (y10 + x10) | 0; out[oi++] = (y11 + x11) | 0;
  out[oi++] = (y12 + x12) | 0; out[oi++] = (y13 + x13) | 0;
  out[oi++] = (y14 + x14) | 0; out[oi++] = (y15 + x15) | 0;
}
/**
 * hchacha hashes key and nonce into key' and nonce' for xchacha20.
 * Algorithmically identical to `hchacha_small` from `test/misc/micro-ciphers.ts`,
 * but this exported path normalizes word order on big-endian hosts.
 * Reuses `chachaCore` and subtracts its feed-forward, keeping the hot per-block
 * path untouched.
 * @param s - Sigma constants as 32-bit words.
 * @param k - Key words.
 * @param i - Nonce-prefix words.
 * @param out - Output buffer for the derived subkey.
 * @example
 * Derives the XChaCha subkey from sigma, key, and nonce-prefix words.
 *
 * ```ts
 * const sigma = new Uint32Array(4);
 * const key = new Uint32Array(8);
 * const nonce = new Uint32Array(4);
 * const out = new Uint32Array(8);
 * hchacha(sigma, key, nonce, out);
 * ```
 */
// prettier-ignore
export function hchacha(
  s: Uint32Array, k: Uint32Array, i: Uint32Array, out: Uint32Array
): void {
  // Runs the shared chachaCore permutation, then subtracts the RFC 8439 feed-forward
  // it applies, recovering the raw permutation words hchacha needs.
  // LE hosts read the caller arrays in place (no copies); BE hosts get
  // byte-swapped scratch copies, wiped before returning.
  const s2 = isLE ? s : swap32IfBE(s.slice(0, 4));
  const k2 = isLE ? k : swap32IfBE(k.slice(0, 8));
  const i2 = isLE ? i : swap32IfBE(i.slice(0, 4));
  const t = new Uint32Array(16);
  chachaCore(s2, k2, i2.subarray(1), t, i2[0]);
  // Subtract inside the scratch block: `out` may alias `s` / `i`, so finish reading them first.
  t[0] -= s2[0]; t[1] -= s2[1]; t[2] -= s2[2]; t[3] -= s2[3];
  t[12] -= i2[0]; t[13] -= i2[1]; t[14] -= i2[2]; t[15] -= i2[3];
  let oi = 0;
  out[oi++] = t[0]; out[oi++] = t[1]; out[oi++] = t[2]; out[oi++] = t[3];
  out[oi++] = t[12]; out[oi++] = t[13]; out[oi++] = t[14]; out[oi++] = t[15];
  swap32IfBE(out);
  if (!isLE) clean(s2, k2, i2);
  clean(t);
}

/**
 * Original, non-RFC chacha20 from DJB. 8-byte nonce, 8-byte counter.
 * The nonce/counter layout still reserves 8 counter bytes internally, but the shared public
 * `counter` argument follows noble's strict non-wrapping 32-bit policy. See `src/_arx.ts`
 * near `MAX_COUNTER` for the full counter-policy rationale.
 * @param key - 16-byte or 32-byte key.
 * @param nonce - 8-byte nonce.
 * @param data - Input bytes to xor with the keystream.
 * @param output - Optional destination buffer.
 * @param counter - Initial block counter.
 * @returns Encrypted or decrypted bytes.
 * @example
 * Encrypts bytes with the original 8-byte-nonce ChaCha variant and a fresh key/nonce.
 *
 * ```ts
 * import { chacha20orig } from '@noble/ciphers/chacha.js';
 * import { randomBytes } from '@noble/ciphers/utils.js';
 * const key = randomBytes(32);
 * const nonce = randomBytes(8);
 * chacha20orig(key, nonce, new Uint8Array(4));
 * ```
 */
export const chacha20orig: XorStream = /* @__PURE__ */ _createCipher(
  chachaCore,
  true,
  undefined,
  8
);
/**
 * ChaCha stream cipher. Conforms to RFC 8439 (IETF, TLS). 12-byte nonce, 4-byte counter.
 * With smaller nonce, it's not safe to make it random (CSPRNG), due to collision chance.
 * @param key - 32-byte key.
 * @param nonce - 12-byte nonce.
 * @param data - Input bytes to xor with the keystream.
 * @param output - Optional destination buffer.
 * @param counter - Initial block counter.
 * @returns Encrypted or decrypted bytes.
 * @example
 * Encrypts bytes with the RFC 8439 ChaCha20 stream cipher and a fresh key/nonce.
 *
 * ```ts
 * import { chacha20 } from '@noble/ciphers/chacha.js';
 * import { randomBytes } from '@noble/ciphers/utils.js';
 * const key = randomBytes(32);
 * const nonce = randomBytes(12);
 * chacha20(key, nonce, new Uint8Array(4));
 * ```
 */
export const chacha20: XorStream = /* @__PURE__ */ _createCipher(chachaCore, false, undefined, 4);

/**
 * XChaCha eXtended-nonce ChaCha. With 24-byte nonce, it's safe to make it random (CSPRNG).
 * See {@link https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-xchacha | the IRTF draft}.
 * The nonce/counter layout still reserves 8 counter bytes internally, but the shared public
 * `counter` argument follows noble's strict non-wrapping 32-bit policy. See `src/_arx.ts`
 * near `MAX_COUNTER` for the full counter-policy rationale.
 * @param key - 32-byte key.
 * @param nonce - 24-byte extended nonce.
 * @param data - Input bytes to xor with the keystream.
 * @param output - Optional destination buffer.
 * @param counter - Initial block counter.
 * @returns Encrypted or decrypted bytes.
 * @example
 * Encrypts bytes with XChaCha20 using a fresh key and random 24-byte nonce.
 *
 * ```ts
 * import { xchacha20 } from '@noble/ciphers/chacha.js';
 * import { randomBytes } from '@noble/ciphers/utils.js';
 * const key = randomBytes(32);
 * const nonce = randomBytes(24);
 * xchacha20(key, nonce, new Uint8Array(4));
 * ```
 */
export const xchacha20: XorStream = /* @__PURE__ */ _createCipher(chachaCore, false, hchacha, 8);

/**
 * Reduced 8-round chacha, described in original paper.
 * @param key - 32-byte key.
 * @param nonce - 12-byte nonce.
 * @param data - Input bytes to xor with the keystream.
 * @param output - Optional destination buffer.
 * @param counter - Initial block counter.
 * @returns Encrypted or decrypted bytes.
 * @example
 * Uses the reduced 8-round variant for non-critical workloads with a fresh key/nonce.
 *
 * ```ts
 * import { chacha8 } from '@noble/ciphers/chacha.js';
 * import { randomBytes } from '@noble/ciphers/utils.js';
 * const key = randomBytes(32);
 * const nonce = randomBytes(12);
 * chacha8(key, nonce, new Uint8Array(4));
 * ```
 */
export const chacha8: XorStream = /* @__PURE__ */ _createCipher(
  chachaCore,
  false,
  undefined,
  4,
  false,
  8
);

/**
 * Reduced 12-round chacha, described in original paper.
 * @param key - 32-byte key.
 * @param nonce - 12-byte nonce.
 * @param data - Input bytes to xor with the keystream.
 * @param output - Optional destination buffer.
 * @param counter - Initial block counter.
 * @returns Encrypted or decrypted bytes.
 * @example
 * Uses the reduced 12-round variant for non-critical workloads with a fresh key/nonce.
 *
 * ```ts
 * import { chacha12 } from '@noble/ciphers/chacha.js';
 * import { randomBytes } from '@noble/ciphers/utils.js';
 * const key = randomBytes(32);
 * const nonce = randomBytes(12);
 * chacha12(key, nonce, new Uint8Array(4));
 * ```
 */
export const chacha12: XorStream = /* @__PURE__ */ _createCipher(
  chachaCore,
  false,
  undefined,
  4,
  false,
  12
);

// Test-only hook: exposes the unrolled production core so tests can compare it
// with the simple/reference core from `test/misc/micro-ciphers.ts`.
export const __TESTS: {
  chachaCore: typeof chachaCore;
} = /* @__PURE__ */ Object.freeze({ chachaCore });

// Fused RFC 8439 ChaCha20-Poly1305 / XChaCha20-Poly1305 scratch state.
// Reuses `chachaCore` directly (deriving HChaCha20 once, generating the block-0 Poly1305 OTK
// into scratch, and streaming full blocks through `_polyBlocks2Way`). Wiped in `finally`.
const SIGMA32 = /* @__PURE__ */ Uint32Array.of(0x61707865, 0x3320646e, 0x79622d32, 0x6b206574);
const AEAD_K = /* @__PURE__ */ new Uint32Array(8);
const AEAD_N = /* @__PURE__ */ new Uint32Array(3);
const AEAD_I = /* @__PURE__ */ new Uint32Array(4);
const AEAD_I1 = /* @__PURE__ */ (() => AEAD_I.subarray(1))();
const BLK_U8 = /* @__PURE__ */ new Uint8Array(64);
const BLK_U32 = /* @__PURE__ */ (() => new Uint32Array(BLK_U8.buffer))();
const CHUNK_U8 = /* @__PURE__ */ new Uint8Array(4096);
const CHUNK_I32 = /* @__PURE__ */ (() => new Int32Array(CHUNK_U8.buffer))();
const POLY_ST = /* @__PURE__ */ new Float64Array(18);
const POLY_PAD = /* @__PURE__ */ new Uint32Array(4);
const TAG_BUF = /* @__PURE__ */ new Uint8Array(16);
// RFC 8439 §2.6.1 poly1305_key_gen returns `block[0..31]`, so generic AEAD key
// generation only needs 32 zero bytes.
const ZEROS32 = /* @__PURE__ */ new Uint8Array(32);

function i32le(b: Uint8Array, i: number): number {
  return b[i] | (b[i + 1] << 8) | (b[i + 2] << 16) | (b[i + 3] << 24);
}

// Payload blocks use counters 1..0xfffffffe; block 0 is the Poly1305 key. Same strict non-wrap
// policy as MAX_COUNTER in `_arx.ts`: one more block would need counter 0xffffffff, and past
// that the 32-bit counter wraps and reuses block 0 as keystream.
const MAX_AEAD_LENGTH = 0xfffffffe * 64;
function checkAeadLength(len: number): void {
  if (len > MAX_AEAD_LENGTH) throw new Error('arx: counter overflow');
}

function loadAeadKeyNonce(key: Uint8Array, nonce: Uint8Array, isX: boolean): void {
  if (key.length !== 32) abytes(key, 32, 'arx key');
  for (let i = 0; i < 8; i++) AEAD_K[i] = i32le(key, i * 4);
  if (isX) {
    if (nonce.length !== 24) throw new Error('arx: extended nonce must be 24 bytes');
    for (let i = 0; i < 4; i++) AEAD_I[i] = i32le(nonce, i * 4);
    // HChaCha20 in LE word domain using chachaCore (one derivation per call).
    chachaCore(SIGMA32, AEAD_K, AEAD_I1, BLK_U32, AEAD_I[0]);
    AEAD_K[0] = (BLK_U32[0] - SIGMA32[0]) | 0;
    AEAD_K[1] = (BLK_U32[1] - SIGMA32[1]) | 0;
    AEAD_K[2] = (BLK_U32[2] - SIGMA32[2]) | 0;
    AEAD_K[3] = (BLK_U32[3] - SIGMA32[3]) | 0;
    AEAD_K[4] = (BLK_U32[12] - AEAD_I[0]) | 0;
    AEAD_K[5] = (BLK_U32[13] - AEAD_I[1]) | 0;
    AEAD_K[6] = (BLK_U32[14] - AEAD_I[2]) | 0;
    AEAD_K[7] = (BLK_U32[15] - AEAD_I[3]) | 0;
    AEAD_N[0] = 0;
    AEAD_N[1] = i32le(nonce, 16);
    AEAD_N[2] = i32le(nonce, 20);
  } else {
    if (nonce.length !== 12) throw new Error('arx: nonce must be 12 or 16 bytes');
    AEAD_N[0] = i32le(nonce, 0);
    AEAD_N[1] = i32le(nonce, 4);
    AEAD_N[2] = i32le(nonce, 8);
  }
}

function xorAeadPayload(src: Uint8Array, dst: Uint8Array): void {
  const len = src.length;
  // No int32 bit ops on byte lengths: `len & ~63` and `>>> 2` truncate inputs >= 2 GiB.
  const fullBytes = len - (len % 64);
  // `loadAeadKeyNonce` bounds the payload length, so `cnt` stays within 1..0xfffffffe.
  let cnt = 1;
  if (fullBytes > 0) {
    if (isLE && ((src.byteOffset | dst.byteOffset) & 3) === 0) {
      const d32 = u32(src);
      const o32 = u32(dst);
      const fullWords = fullBytes / 4;
      for (let p = 0; p < fullWords; p += 16, cnt++) {
        chachaCore(SIGMA32, AEAD_K, AEAD_N, BLK_U32, cnt);
        for (let j = 0; j < 16; j++) o32[p + j] = d32[p + j] ^ BLK_U32[j];
      }
    } else {
      for (let pos = 0; pos < fullBytes; pos += 64, cnt++) {
        chachaCore(SIGMA32, AEAD_K, AEAD_N, BLK_U32, cnt);
        if (!isLE) swap32IfBE(BLK_U32);
        for (let j = 0; j < 64; j++) dst[pos + j] = src[pos + j] ^ BLK_U8[j];
      }
    }
  }
  const rem = len - fullBytes;
  if (rem > 0) {
    chachaCore(SIGMA32, AEAD_K, AEAD_N, BLK_U32, cnt);
    if (!isLE) swap32IfBE(BLK_U32);
    for (let j = 0; j < rem; j++) dst[fullBytes + j] = src[fullBytes + j] ^ BLK_U8[j];
  }
}

function absorbPadded(buf: Uint8Array): void {
  const len = buf.length;
  let pos = 0;
  if (len >= 128 && isLE) {
    const full32 = len - (len % 32);
    if ((buf.byteOffset & 3) === 0) {
      _polyBlocks2Way(POLY_ST, new Int32Array(buf.buffer, buf.byteOffset, full32 / 4), full32 / 4);
      pos = full32;
    } else {
      for (; pos < full32;) {
        const take = Math.min(4096, full32 - pos);
        CHUNK_U8.set(buf.subarray(pos, pos + take));
        _polyBlocks2Way(POLY_ST, CHUNK_I32, take >>> 2);
        pos += take;
      }
      CHUNK_I32.fill(0);
    }
  }
  const full16 = len - (len % 16);
  for (; pos < full16; pos += 16) {
    _polyStep1(
      POLY_ST,
      i32le(buf, pos),
      i32le(buf, pos + 4),
      i32le(buf, pos + 8),
      i32le(buf, pos + 12)
    );
  }
  const rem = len - full16;
  if (rem > 0) {
    BLK_U32.fill(0, 0, 4);
    for (let j = 0; j < rem; j++) BLK_U8[j] = buf[full16 + j];
    _polyStep1(POLY_ST, i32le(BLK_U8, 0), i32le(BLK_U8, 4), i32le(BLK_U8, 8), i32le(BLK_U8, 12));
  }
}

function computeTag(
  ct: Uint8Array,
  aad: Uint8Array | undefined,
  tagOut: Uint8Array,
  off: number,
  authKey?: Uint8Array
): void {
  const aadLen = aad ? aad.length : 0;
  const wantR2 = isLE && (ct.length >= 128 || aadLen >= 128);
  if (authKey) {
    for (let i = 0; i < 4; i++) POLY_PAD[i] = i32le(authKey, 16 + i * 4) >>> 0;
    _polyInitKey(
      POLY_ST,
      i32le(authKey, 0),
      i32le(authKey, 4),
      i32le(authKey, 8),
      i32le(authKey, 12),
      wantR2
    );
  } else {
    // RFC 8439 §2.6: derive the 32-byte Poly1305 one-time key from counter 0.
    chachaCore(SIGMA32, AEAD_K, AEAD_N, BLK_U32, 0);
    POLY_PAD[0] = BLK_U32[4];
    POLY_PAD[1] = BLK_U32[5];
    POLY_PAD[2] = BLK_U32[6];
    POLY_PAD[3] = BLK_U32[7];
    _polyInitKey(POLY_ST, BLK_U32[0] | 0, BLK_U32[1] | 0, BLK_U32[2] | 0, BLK_U32[3] | 0, wantR2);
  }
  if (aadLen > 0) absorbPadded(aad!);
  if (ct.length > 0) absorbPadded(ct);
  // RFC 8439 §2.8: absorb 64-bit LE (len(AAD) || len(ciphertext)) without BigInt/DataView.
  _polyStep1(
    POLY_ST,
    aadLen | 0,
    Math.floor(aadLen / 0x100000000) | 0,
    ct.length | 0,
    Math.floor(ct.length / 0x100000000) | 0
  );
  _polyFinalize(POLY_ST, POLY_PAD, tagOut, off);
}

function wipeAead(clearTag: boolean): void {
  AEAD_K.fill(0);
  AEAD_N.fill(0);
  AEAD_I.fill(0);
  BLK_U32.fill(0);
  POLY_ST.fill(0);
  POLY_PAD.fill(0);
  if (clearTag) TAG_BUF.fill(0);
}

// Pin AAD to its current length for one call: a length-tracking view over a growable buffer
// could otherwise MAC one length of AAD bytes and encode a different len(AAD) block.
function pinAAD(AAD?: Uint8Array): Uint8Array | undefined {
  return AAD === undefined ? undefined : abytes(AAD, undefined, 'AAD').subarray(0, AAD.length);
}

function makeAead(isX: boolean) {
  return (key: Uint8Array, nonce: Uint8Array, AAD?: Uint8Array, ...extra: []): CipherWithOutput => {
    _checkExtraAAD(extra, true);
    // This borrows key/nonce/AAD buffers by reference; mutating them after construction changes
    // future encrypt/decrypt results. Public wrapCipher exports pass an owned nonce copy.
    return {
      encrypt(plaintext: Uint8Array, output?: Uint8Array): Uint8Array<ArrayBuffer> {
        const aad = pinAAD(AAD);
        const plength = plaintext.length;
        checkAeadLength(plength);
        const out = _getPoly1305Output(plength + 16, output, key, nonce, aad);
        const oPlain = out.subarray(0, plength);
        try {
          // Validate key and nonce and derive state (including HChaCha20) before any write.
          loadAeadKeyNonce(key, nonce, isX);
          let src = plaintext;
          if (
            output &&
            overlapBytes(plaintext, oPlain) &&
            plaintext.byteOffset < oPlain.byteOffset
          ) {
            oPlain.set(plaintext);
            src = oPlain;
          }
          xorAeadPayload(src, oPlain);
          computeTag(oPlain, aad, out, plength);
          return out;
        } finally {
          wipeAead(false);
        }
      },
      decrypt(ciphertext: Uint8Array, output?: Uint8Array): Uint8Array<ArrayBuffer> {
        // The tag check consumes AAD before the first plaintext write.
        const aad = pinAAD(AAD);
        const plength = ciphertext.length - 16;
        checkAeadLength(plength);
        const out = _getPoly1305Output(plength, output, key, nonce);
        const data = ciphertext.subarray(0, plength);
        const passedTag = ciphertext.subarray(plength);
        try {
          loadAeadKeyNonce(key, nonce, isX);
          computeTag(data, aad, TAG_BUF, 0);
          // RFC 8439 §2.8 / §4: authenticate ciphertext before decrypting it, and compare tags
          // with constant-time equalBytes() rather than decrypting speculative plaintext first.
          if (!equalBytes(passedTag, TAG_BUF)) throw new Error('invalid tag');
          let src = data;
          if (output && overlapBytes(data, out) && data.byteOffset < out.byteOffset) {
            out.set(data);
            src = out;
          }
          xorAeadPayload(src, out);
          return out;
        } finally {
          wipeAead(true);
        }
      },
    };
  };
}

/**
 * AEAD algorithm from RFC 8439.
 * Salsa20 and chacha (RFC 8439) use poly1305 differently.
 * We could have composed them, but it's hard because of authKey:
 * In salsa20, authKey changes position in salsa stream.
 * In chacha, authKey can't be computed inside computeTag, it modifies the counter.
 */
export const _poly1305_aead =
  (xorStream: XorStream) =>
  (key: Uint8Array, nonce: Uint8Array, AAD?: Uint8Array, ...extra: []): CipherWithOutput => {
    _checkExtraAAD(extra, true);
    return {
      encrypt(plaintext: Uint8Array, output?: Uint8Array): Uint8Array<ArrayBuffer> {
        const aad = pinAAD(AAD);
        const plength = plaintext.length;
        const out = _getPoly1305Output(plength + 16, output, key, nonce, aad);
        const oPlain = out.subarray(0, plength);
        // Deriving the counter-0 MAC key validates the stream's key and nonce before any write.
        const authKey = xorStream(key, nonce, ZEROS32);
        try {
          oPlain.set(plaintext);
          xorStream(key, nonce, oPlain, oPlain, 1);
          computeTag(oPlain, aad, out, plength, authKey);
          return out;
        } finally {
          clean(authKey);
          wipeAead(false);
        }
      },
      decrypt(ciphertext: Uint8Array, output?: Uint8Array): Uint8Array<ArrayBuffer> {
        const aad = pinAAD(AAD);
        const plength = ciphertext.length - 16;
        const out = _getPoly1305Output(plength, output, key, nonce);
        const data = ciphertext.subarray(0, plength);
        const passedTag = ciphertext.subarray(plength);
        const authKey = xorStream(key, nonce, ZEROS32);
        try {
          computeTag(data, aad, TAG_BUF, 0, authKey);
          if (!equalBytes(passedTag, TAG_BUF)) throw new Error('invalid tag');
          out.set(data);
          xorStream(key, nonce, out, out, 1);
          return out;
        } finally {
          clean(authKey);
          wipeAead(true);
        }
      },
    };
  };

/**
 * ChaCha20-Poly1305 from RFC 8439.
 *
 * Unsafe to use random nonces under the same key, due to collision chance.
 * Prefer XChaCha instead.
 * @param key - 32-byte key.
 * @param nonce - 12-byte nonce.
 * @param AAD - Additional authenticated data.
 * @returns AEAD cipher instance.
 * @example
 * Encrypts and authenticates plaintext with a fresh key and nonce.
 *
 * ```ts
 * import { chacha20poly1305 } from '@noble/ciphers/chacha.js';
 * import { randomBytes } from '@noble/ciphers/utils.js';
 * const key = randomBytes(32);
 * const nonce = randomBytes(12);
 * const aad = new TextEncoder().encode('session metadata');
 * const cipher = chacha20poly1305(key, nonce, aad);
 * cipher.encrypt(new Uint8Array([1, 2, 3]));
 * ```
 */
export const chacha20poly1305: ARXCipher & { withAAD: true } = /* @__PURE__ */ wrapCipher(
  { blockSize: 64, nonceLength: 12, tagLength: 16, withAAD: true },
  /* @__PURE__ */ makeAead(false)
);
/**
 * XChaCha20-Poly1305 extended-nonce chacha.
 *
 * Can be safely used with random nonces (CSPRNG).
 * See {@link https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-xchacha | the IRTF draft}.
 * @param key - 32-byte key.
 * @param nonce - 24-byte nonce.
 * @param AAD - Additional authenticated data.
 * @returns AEAD cipher instance.
 * @example
 * Encrypts and authenticates plaintext with a fresh key and random 24-byte nonce.
 *
 * ```ts
 * import { xchacha20poly1305 } from '@noble/ciphers/chacha.js';
 * import { randomBytes } from '@noble/ciphers/utils.js';
 * const key = randomBytes(32);
 * const nonce = randomBytes(24);
 * const aad = new TextEncoder().encode('session metadata');
 * const cipher = xchacha20poly1305(key, nonce, aad);
 * cipher.encrypt(new Uint8Array([1, 2, 3]));
 * ```
 */
export const xchacha20poly1305: ARXCipher & { withAAD: true } = /* @__PURE__ */ wrapCipher(
  { blockSize: 64, nonceLength: 24, tagLength: 16, withAAD: true },
  /* @__PURE__ */ makeAead(true)
);

/**
 * Chacha20 CSPRNG (cryptographically secure pseudorandom number generator).
 * It's best to limit usage to non-production, non-critical cases: for example, test-only.
 * Compatible with libtomcrypt. It does not have a specification, so unclear how secure it is.
 * @param seed - Optional seed bytes mixed into the internal `key || nonce` state. When omitted,
 * only 32 random bytes are mixed into the 40-byte state.
 * @returns Seeded concrete `_XorStreamPRG` instance, including `clone()`.
 * @example
 * Seeds the test-only ChaCha20 DRBG from fresh entropy.
 *
 * ```ts
 * import { rngChacha20 } from '@noble/ciphers/chacha.js';
 * import { randomBytes } from '@noble/ciphers/utils.js';
 * const seed = randomBytes(32);
 * const prg = rngChacha20(seed);
 * prg.randomBytes(8);
 * ```
 */
export const rngChacha20: XorPRG = /* @__PURE__ */ createPRG(chacha20orig, 64, 32, 8);
/**
 * Chacha20/8 CSPRNG (cryptographically secure pseudorandom number generator).
 * It's best to limit usage to non-production, non-critical cases: for example, test-only.
 * Faster than `rngChacha20`.
 * @param seed - Optional seed bytes mixed into the internal `key || nonce` state. When omitted,
 * only 32 random bytes are mixed into the 44-byte state.
 * @returns Seeded concrete `_XorStreamPRG` instance, including `clone()`.
 * @example
 * Seeds the faster test-only ChaCha8 DRBG from fresh entropy.
 *
 * ```ts
 * import { rngChacha8 } from '@noble/ciphers/chacha.js';
 * import { randomBytes } from '@noble/ciphers/utils.js';
 * const seed = randomBytes(32);
 * const prg = rngChacha8(seed);
 * prg.randomBytes(8);
 * ```
 */
export const rngChacha8: XorPRG = /* @__PURE__ */ createPRG(chacha8, 64, 32, 12);
