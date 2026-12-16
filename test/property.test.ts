import * as fc from '@paulmillr/jsbt/random.js';
import { describe, it, should } from '@paulmillr/jsbt/test.js';
import { deepStrictEqual as eql, ok, throws } from 'node:assert';
import { Buffer } from 'node:buffer';
import { createCipheriv, createDecipheriv, getCiphers } from 'node:crypto';
import { poly1305 } from '../src/_poly1305.ts';
import { ghash, polyval } from '../src/_polyval.ts';
import {
  aeskw,
  aeskwp,
  aessiv,
  cbc,
  cfb,
  cmac,
  ctr,
  ecb,
  gcm,
  gcmsiv,
  rngAesCtrDrbg128,
  rngAesCtrDrbg256,
} from '../src/aes.ts';
import {
  chacha12,
  chacha20,
  chacha20orig,
  chacha20poly1305,
  chacha8,
  rngChacha20,
  rngChacha8,
  xchacha20,
  xchacha20poly1305,
} from '../src/chacha.ts';
import { BinaryFF1, FF1 } from '../src/ff1.ts';
import { salsa20, secretbox, xsalsa20, xsalsa20poly1305 } from '../src/salsa.ts';
import { concatBytes, managedNonce } from '../src/utils.ts';

const isDeno = 'deno' in process.versions;
const NODE_CIPHERS = isDeno ? new Set<string>() : new Set(getCiphers());
// getCiphers() can list modes the runtime can't instantiate (Bun 1.4: aes-192-cfb), so probe.
function nodeCipherWorks(name: string, keyLen: number, ivLen: number): boolean {
  if (!NODE_CIPHERS.has(name)) return false;
  try {
    createCipheriv(name, new Uint8Array(keyLen), new Uint8Array(ivLen)).final();
    return true;
  } catch {
    return false;
  }
}
const NODE_CFB = new Set([16, 24, 32].filter((l) => nodeCipherWorks(`aes-${l * 8}-cfb`, l, 16)));
const CANARY_BEFORE = 0xa5;
const CANARY_AFTER = 0x5a;
const BOUNDARY_LENS = [
  0, 1, 7, 15, 16, 17, 31, 32, 33, 63, 64, 65, 127, 128, 129, 255, 256, 512, 529,
];
const EDGE_WORDS = [
  0x00000000, 0xffffffff, 0x7fffffff, 0x80000000, 0x55aaff00, 0x00ffaa55, 0xfffffffe, 0x00000001,
];

function fillPattern(len: number, kind: number, seedByte: number): Uint8Array {
  const out = new Uint8Array(len);
  if (kind === 0) return out;
  if (kind === 1) return out.fill(0xff);
  if (kind === 2) return out.fill(seedByte);
  if (kind === 3) {
    for (let i = 0; i < len; i++) out[i] = (seedByte + i) & 0xff;
    return out;
  }
  const view = new DataView(out.buffer);
  const le = kind === 4;
  for (let i = 0; i + 4 <= len; i += 4) {
    view.setUint32(i, EDGE_WORDS[(seedByte + (i >> 2)) % EDGE_WORDS.length], le);
  }
  for (let i = len & ~3; i < len; i++) out[i] = (seedByte + i) & 0xff;
  return out;
}

function arbBytes(maxLength = 540, minLength = 0): fc.Arbitrary<Uint8Array> {
  const validLens = BOUNDARY_LENS.filter((n) => n >= minLength && n <= maxLength);
  const boundaryLen = fc.constantFrom(...(validLens.length ? validLens : [minLength]));
  const patterned = fc
    .tuple(boundaryLen, fc.int({ min: 0, max: 5 }), fc.int({ min: 0, max: 255 }))
    .map(([len, kind, seed]) => fillPattern(len, kind, seed));
  return fc.oneof(fc.bytes({ minLength, maxLength }), patterned);
}

type WrappedBytes = {
  view: Uint8Array;
  backing: Uint8Array;
  start: number;
  snapshot: Uint8Array;
};

function wrapBytes(bytes: Uint8Array, offset: number, asBuffer: boolean): WrappedBytes {
  const padBefore = 8 + (offset & 7);
  const backing = new Uint8Array(padBefore + bytes.length + 8);
  backing.fill(CANARY_BEFORE, 0, padBefore);
  backing.set(bytes, padBefore);
  backing.fill(CANARY_AFTER, padBefore + bytes.length);
  const view = asBuffer
    ? Buffer.from(backing.buffer, padBefore, bytes.length)
    : backing.subarray(padBefore, padBefore + bytes.length);
  return { view, backing, start: padBefore, snapshot: bytes.slice() };
}

function assertUnmodified(w: WrappedBytes, label: string) {
  for (let i = 0; i < w.start; i++) eql(w.backing[i], CANARY_BEFORE, `${label}: leading canary`);
  for (let i = 0; i < w.snapshot.length; i++)
    eql(w.backing[w.start + i], w.snapshot[i], `${label}: input mutated`);
  for (let i = w.start + w.snapshot.length; i < w.backing.length; i++)
    eql(w.backing[i], CANARY_AFTER, `${label}: trailing canary`);
}

function assertOwnedOutput(out: Uint8Array, inputs: WrappedBytes[], label: string) {
  ok(out instanceof Uint8Array, `${label}: expected Uint8Array`);
  eql(out.byteOffset, 0, `${label}: non-zero byteOffset`);
  eql(out.buffer.byteLength, out.byteLength, `${label}: oversized backing buffer`);
  for (const inp of inputs) ok(out.buffer !== inp.backing.buffer, `${label}: aliases input`);
}

function counterWrapIv(len: number, variant: number, le: boolean, base: Uint8Array): Uint8Array {
  const out = new Uint8Array(len);
  out.set(base.subarray(0, len));
  if (len < 4) return out;
  const view = new DataView(out.buffer);
  if (!le) {
    const off = len - 4;
    if (variant === 0) view.setUint32(off, 0xffffffff, false);
    else if (variant === 1) view.setUint32(off, 0xfffffffe, false);
    else if (variant === 2) view.setUint32(off, 0x00ffffff, false);
    else if (variant === 3) view.setUint32(off, 0x00fffffe, false);
    else if (variant === 4) {
      out.fill(0xff);
      out[len - 1] = 0xfe;
    } else if (variant === 5) out.fill(0xff);
    else if (variant === 6) out.fill(0x00);
  } else {
    if (variant === 0) view.setUint32(0, 0xffffffff, true);
    else if (variant === 1) view.setUint32(0, 0xfffffffe, true);
    else if (variant === 2) view.setUint32(0, 0xff000000, true);
    else if (variant === 3) view.setUint32(0, 0xfe000000, true);
    else if (variant === 4) {
      out.fill(0xff);
      out[0] = 0xfe;
    } else if (variant === 5) out.fill(0xff);
    else if (variant === 6) out.fill(0x00);
  }
  return out;
}

// --- Pure-JS BigInt GF(2^128) & composite node:crypto reference oracles ---
const GF128_R = 0xe1n << 120n;
const R4_TABLE = Array.from({ length: 16 }, (_, nib) => {
  let r = 0n;
  for (let b = 0; b < 4; b++) if (nib & (1 << b)) r ^= GF128_R >> BigInt(3 - b);
  return r;
});

function bytesToBigIntBE(bytes: Uint8Array, offset = 0, len = 16): bigint {
  let x = 0n;
  for (let i = 0; i < len; i++)
    x = (x << 8n) | BigInt(offset + i < bytes.length ? bytes[offset + i] : 0);
  return x;
}

function bigIntToBytesBE(value: bigint): Uint8Array {
  const out = new Uint8Array(16);
  let x = value;
  for (let i = 15; i >= 0; i--) {
    out[i] = Number(x & 0xffn);
    x >>= 8n;
  }
  return out;
}

function makeGhashTable4(h: bigint): bigint[] {
  const tbl = new Array<bigint>(16);
  tbl[0] = 0n;
  tbl[8] = h;
  for (let bit = 4; bit >= 1; bit >>= 1) {
    const prev = tbl[bit << 1];
    tbl[bit] = (prev >> 1n) ^ (prev & 1n ? GF128_R : 0n);
  }
  for (let i = 2; i < 16; i <<= 1) {
    for (let j = 1; j < i; j++) tbl[i + j] = tbl[i] ^ tbl[j];
  }
  return tbl;
}

function ghashMul4(x: bigint, tbl: bigint[]): bigint {
  let z = 0n;
  for (let shift = 0; shift < 128; shift += 4) {
    const nib = Number((x >> BigInt(shift)) & 0xfn);
    const low = Number(z & 0xfn);
    z = (z >> 4n) ^ R4_TABLE[low] ^ tbl[nib];
  }
  return z;
}

function ghashBlocksRef(key: Uint8Array, segments: Uint8Array[]): Uint8Array {
  const tbl = makeGhashTable4(bytesToBigIntBE(key));
  let y = 0n;
  for (const seg of segments) {
    for (let i = 0; i < seg.length; i += 16) y = ghashMul4(y ^ bytesToBigIntBE(seg, i, 16), tbl);
  }
  return bigIntToBytesBE(y);
}

function polyvalRef(key: Uint8Array, msg: Uint8Array): Uint8Array {
  const revH = Uint8Array.from(key).reverse();
  const hInt = bytesToBigIntBE(revH);
  const hGhash = (hInt >> 1n) ^ (hInt & 1n ? GF128_R : 0n);
  const tbl = makeGhashTable4(hGhash);
  let y = 0n;
  const pad = new Uint8Array(16);
  for (let i = 0; i < msg.length; i += 16) {
    pad.fill(0);
    pad.set(msg.subarray(i, Math.min(i + 16, msg.length)));
    pad.reverse();
    y = ghashMul4(y ^ bytesToBigIntBE(pad), tbl);
  }
  return bigIntToBytesBE(y).reverse();
}

function nodeAesEcbBlock(key: Uint8Array, block: Uint8Array): Uint8Array {
  const c = createCipheriv(`aes-${key.length * 8}-ecb`, key, null);
  c.setAutoPadding(false);
  return Uint8Array.from(Buffer.concat([c.update(block), c.final()]));
}

function u64BEPair(hiBytes: number, loBytes: number): Uint8Array {
  const out = new Uint8Array(16);
  const view = new DataView(out.buffer);
  view.setBigUint64(0, BigInt(hiBytes) * 8n, false);
  view.setBigUint64(8, BigInt(loBytes) * 8n, false);
  return out;
}

function nodeLongIvGcmEncrypt(
  key: Uint8Array,
  iv: Uint8Array,
  aad: Uint8Array,
  plaintext: Uint8Array
): Uint8Array {
  const H = nodeAesEcbBlock(key, new Uint8Array(16));
  const j0 = ghashBlocksRef(H, [iv, u64BEPair(0, iv.length)]);
  const incCounter = j0.slice();
  const ctrView = new DataView(incCounter.buffer);
  ctrView.setUint32(12, (ctrView.getUint32(12, false) + 1) >>> 0, false);
  const c = createCipheriv(`aes-${key.length * 8}-ctr`, key, incCounter);
  const ciphertext = Uint8Array.from(Buffer.concat([c.update(plaintext), c.final()]));
  const s = ghashBlocksRef(H, [aad, ciphertext, u64BEPair(aad.length, ciphertext.length)]);
  const mask = nodeAesEcbBlock(key, j0);
  const out = new Uint8Array(ciphertext.length + 16);
  out.set(ciphertext, 0);
  for (let i = 0; i < 16; i++) out[ciphertext.length + i] = s[i] ^ mask[i];
  return out;
}

function nodeGcmSivEncrypt(
  key: Uint8Array,
  nonce: Uint8Array,
  aad: Uint8Array,
  plaintext: Uint8Array
): Uint8Array {
  const totalBlocks = 2 + key.length / 8;
  const derived = new Uint8Array(totalBlocks * 8);
  const block = new Uint8Array(16);
  block.set(nonce, 4);
  const bView = new DataView(block.buffer);
  for (let i = 0; i < totalBlocks; i++) {
    bView.setUint32(0, i, true);
    derived.set(nodeAesEcbBlock(key, block).subarray(0, 8), i * 8);
  }
  const authKey = derived.subarray(0, 16);
  const encKey = derived.subarray(16);

  const aadPad = (16 - (aad.length % 16)) % 16;
  const ptPad = (16 - (plaintext.length % 16)) % 16;
  const buf = new Uint8Array(aad.length + aadPad + plaintext.length + ptPad + 16);
  buf.set(aad, 0);
  buf.set(plaintext, aad.length + aadPad);
  const view = new DataView(buf.buffer);
  view.setBigUint64(buf.length - 16, BigInt(aad.length) * 8n, true);
  view.setBigUint64(buf.length - 8, BigInt(plaintext.length) * 8n, true);
  const s = polyvalRef(authKey, buf);
  for (let i = 0; i < 12; i++) s[i] ^= nonce[i];
  s[15] &= 0x7f;
  const tag = nodeAesEcbBlock(encKey, s);

  const out = new Uint8Array(plaintext.length + 16);
  const ctrBuf = tag.slice();
  ctrBuf[15] |= 0x80;
  const cView = new DataView(ctrBuf.buffer);
  for (let pos = 0; pos < plaintext.length; pos += 16) {
    const ks = nodeAesEcbBlock(encKey, ctrBuf);
    const take = Math.min(16, plaintext.length - pos);
    for (let i = 0; i < take; i++) out[pos + i] = plaintext[pos + i] ^ ks[i];
    cView.setUint32(0, (cView.getUint32(0, true) + 1) >>> 0, true);
  }
  out.set(tag, plaintext.length);
  return out;
}

function cmacDouble(block: Uint8Array): Uint8Array {
  const out = new Uint8Array(16);
  let carry = 0;
  for (let i = 15; i >= 0; i--) {
    const b = block[i];
    out[i] = ((b << 1) | carry) & 0xff;
    carry = (b >>> 7) & 1;
  }
  if (carry) out[15] ^= 0x87;
  return out;
}

function nodeCmacRef(key: Uint8Array, msg: Uint8Array): Uint8Array {
  const L = nodeAesEcbBlock(key, new Uint8Array(16));
  const K1 = cmacDouble(L);
  const K2 = cmacDouble(K1);
  const n = Math.max(1, Math.ceil(msg.length / 16));
  const complete = msg.length > 0 && msg.length % 16 === 0;
  const last = new Uint8Array(16);
  if (complete) {
    last.set(msg.subarray((n - 1) * 16));
    for (let i = 0; i < 16; i++) last[i] ^= K1[i];
  } else {
    const rem = msg.subarray((n - 1) * 16);
    last.set(rem);
    last[rem.length] = 0x80;
    for (let i = 0; i < 16; i++) last[i] ^= K2[i];
  }
  let x = new Uint8Array(16);
  for (let i = 0; i < n - 1; i++) {
    for (let j = 0; j < 16; j++) x[j] ^= msg[i * 16 + j];
    x = nodeAesEcbBlock(key, x);
  }
  for (let j = 0; j < 16; j++) x[j] ^= last[j];
  return nodeAesEcbBlock(key, x);
}

const P1305 = (1n << 130n) - 5n;
const POLY1305_CLAMP = 0x0ffffffc0ffffffc0ffffffc0fffffffn;
function leToBigInt(bytes: Uint8Array): bigint {
  let r = 0n;
  for (let i = bytes.length - 1; i >= 0; i--) r = (r << 8n) | BigInt(bytes[i]);
  return r;
}
function poly1305BigRef(msg: Uint8Array, key: Uint8Array): Uint8Array {
  const r = leToBigInt(key.subarray(0, 16)) & POLY1305_CLAMP;
  const s = leToBigInt(key.subarray(16, 32));
  let acc = 0n;
  for (let i = 0; i < msg.length; i += 16) {
    const chunk = msg.subarray(i, Math.min(i + 16, msg.length));
    const n = leToBigInt(chunk) + (1n << BigInt(chunk.length * 8));
    acc = ((acc + n) * r) % P1305;
  }
  acc = (acc + s) & ((1n << 128n) - 1n);
  const out = new Uint8Array(16);
  for (let i = 0; i < 16; i++) out[i] = Number((acc >> BigInt(i * 8)) & 0xffn);
  return out;
}

describe('property', () => {
  if (!isDeno && NODE_CIPHERS.has('aes-128-ecb')) {
    it('AES block/stream/AEAD/wrap/CMAC & ChaCha: randomized node:crypto differential', () => {
      fc.assert(
        fc.property(
          fc.constantFrom(16, 24, 32),
          fc.bytes({ minLength: 32, maxLength: 32 }),
          fc.bytes({ minLength: 16, maxLength: 16 }),
          fc.int({ min: 0, max: 7 }),
          arbBytes(300),
          arbBytes(128),
          fc.int({ min: 0, max: 7 }),
          fc.constantFrom(false, true),
          (keyLen, keySrc, ivSrc, ivKind, msg, aad, offset, asBuffer) => {
            const key = keySrc.subarray(0, keyLen);
            const iv16 = counterWrapIv(16, ivKind, false, ivSrc);
            const iv12 = counterWrapIv(12, ivKind, false, ivSrc);
            const kW = wrapBytes(key, offset, asBuffer);
            const iv16W = wrapBytes(iv16, (offset + 1) & 7, !asBuffer);
            const iv12W = wrapBytes(iv12, (offset + 2) & 7, asBuffer);
            const mW = wrapBytes(msg, (offset + 3) & 7, !asBuffer);
            const aW = wrapBytes(aad, (offset + 4) & 7, asBuffer);
            const bits = keyLen * 8;

            // CTR (including counter-wrap IVs)
            {
              const c = ctr(kW.view, iv16W.view);
              const ct = c.encrypt(mW.view);
              throws(() => c.encrypt(mW.view)); // single-use instance
              const nc = createCipheriv(`aes-${bits}-ctr`, key, iv16);
              const exp = Uint8Array.from(Buffer.concat([nc.update(msg), nc.final()]));
              eql(ct, exp, `aes-${bits}-ctr`);
              eql(ctr(kW.view, iv16W.view).decrypt(ct), msg, `aes-${bits}-ctr decrypt`);
              assertOwnedOutput(ct, [kW, iv16W, mW], `aes-${bits}-ctr`);
            }

            // CBC PKCS#7 + CFB
            {
              const ct = cbc(kW.view, iv16W.view).encrypt(mW.view);
              const nc = createCipheriv(`aes-${bits}-cbc`, key, iv16);
              const exp = Uint8Array.from(Buffer.concat([nc.update(msg), nc.final()]));
              eql(ct, exp, `aes-${bits}-cbc`);
              eql(cbc(kW.view, iv16W.view).decrypt(ct), msg);

              const cfbCt = cfb(kW.view, iv16W.view).encrypt(mW.view);
              if (NODE_CFB.has(keyLen)) {
                const ncfb = createCipheriv(`aes-${bits}-cfb`, key, iv16);
                const cfbExp = Uint8Array.from(Buffer.concat([ncfb.update(msg), ncfb.final()]));
                eql(cfbCt, cfbExp, `aes-${bits}-cfb`);
              }
              eql(cfb(kW.view, iv16W.view).decrypt(cfbCt), msg);
            }

            // ECB (padded) & AES-KWP (requires >= 1 byte)
            {
              const ecbCt = ecb(kW.view).encrypt(mW.view);
              const necb = createCipheriv(`aes-${bits}-ecb`, key, null);
              eql(ecbCt, Uint8Array.from(Buffer.concat([necb.update(msg), necb.final()])));
              eql(ecb(kW.view).decrypt(ecbCt), msg);

              if (msg.length >= 1 && NODE_CIPHERS.has(`id-aes${bits}-wrap-pad`)) {
                const kwpCt = aeskwp(kW.view).encrypt(mW.view);
                const nkwp = createCipheriv(
                  `id-aes${bits}-wrap-pad`,
                  key,
                  Uint8Array.of(0xa6, 0x59, 0x59, 0xa6)
                );
                eql(kwpCt, Uint8Array.from(Buffer.concat([nkwp.update(msg), nkwp.final()])));
                eql(aeskwp(kW.view).decrypt(kwpCt), msg);
              }
              if (msg.length >= 16 && msg.length % 8 === 0 && NODE_CIPHERS.has(`aes${bits}-wrap`)) {
                const kwCt = aeskw(kW.view).encrypt(mW.view);
                const nkw = createCipheriv(`aes${bits}-wrap`, key, new Uint8Array(8).fill(0xa6));
                eql(kwCt, Uint8Array.from(Buffer.concat([nkw.update(msg), nkw.final()])));
                eql(aeskw(kW.view).decrypt(kwCt), msg);
              }
            }

            // AES-GCM (12B IV via OpenSSL)
            {
              const gcmInst = gcm(kW.view, iv12W.view, aW.view);
              const ct = gcmInst.encrypt(mW.view);
              throws(() => gcmInst.encrypt(mW.view));
              const ng = createCipheriv(`aes-${bits}-gcm`, key, iv12);
              ng.setAAD(aad);
              const exp = Uint8Array.from(
                Buffer.concat([ng.update(msg), ng.final(), ng.getAuthTag()])
              );
              eql(ct, exp, `aes-${bits}-gcm`);
              eql(gcm(kW.view, iv12W.view, aW.view).decrypt(ct), msg);
              assertOwnedOutput(ct, [kW, iv12W, mW, aW], `aes-${bits}-gcm`);
            }

            // AES-GCM-SIV (128/192/256 via ECB+POLYVAL oracle)
            {
              const ct = gcmsiv(kW.view, iv12W.view, aW.view).encrypt(mW.view);
              eql(ct, nodeGcmSivEncrypt(key, iv12, aad, msg), `aes-${bits}-gcm-siv`);
              eql(gcmsiv(kW.view, iv12W.view, aW.view).decrypt(ct), msg);
              assertOwnedOutput(ct, [kW, iv12W, mW, aW], `aes-${bits}-gcm-siv`);
            }

            // AES-CMAC (one-shot + chunked vs ECB+doubling oracle)
            {
              const exp = nodeCmacRef(key, msg);
              const oneShot = cmac(mW.view, kW.view);
              eql(oneShot, exp, `aes-${bits}-cmac`);
              const split = msg.length >> 1;
              const inc = cmac
                .create(kW.view)
                .update(mW.view.subarray(0, split))
                .update(new Uint8Array(0))
                .update(mW.view.subarray(split))
                .digest();
              eql(inc, exp, `aes-${bits}-cmac incremental`);
            }

            // ChaCha20 & ChaCha20-Poly1305 (32B key)
            if (keyLen === 32 && NODE_CIPHERS.has('chacha20-poly1305')) {
              const ccCt = chacha20(kW.view, iv12W.view, mW.view);
              const ncc = createCipheriv('chacha20', key, concatBytes(new Uint8Array(4), iv12));
              eql(ccCt, Uint8Array.from(Buffer.concat([ncc.update(msg), ncc.final()])));

              const aeadCt = chacha20poly1305(kW.view, iv12W.view, aW.view).encrypt(mW.view);
              const na = createCipheriv('chacha20-poly1305', key, iv12, { authTagLength: 16 });
              na.setAAD(aad);
              const naExp = Uint8Array.from(
                Buffer.concat([na.update(msg), na.final(), na.getAuthTag()])
              );
              eql(aeadCt, naExp, 'chacha20-poly1305');
              eql(chacha20poly1305(kW.view, iv12W.view, aW.view).decrypt(aeadCt), msg);
            }

            for (const w of [kW, iv16W, iv12W, mW, aW]) assertUnmodified(w, 'node:crypto diff');
          }
        ),
        { numRuns: 30 }
      );
    });

    it('AES-GCM long IV (>128B, incl. 528B) vs ECB+CTR+GHASH oracle', () => {
      fc.assert(
        fc.property(
          fc.constantFrom(16, 24, 32),
          fc.bytes({ minLength: 32, maxLength: 32 }),
          fc.constantFrom(16, 64, 128, 513, 528),
          arbBytes(200),
          arbBytes(600),
          (keyLen, keySrc, ivLen, msg, aad) => {
            const key = keySrc.subarray(0, keyLen);
            const iv = fillPattern(ivLen, 3, key[0]);
            const ct = gcm(key, iv, aad).encrypt(msg);
            eql(ct, nodeLongIvGcmEncrypt(key, iv, aad, msg));
            eql(gcm(key, iv, aad).decrypt(ct), msg);
          }
        ),
        { numRuns: 15 }
      );
    });
  }

  it('GHASH & POLYVAL: pure-JS BigInt GF(2^128) oracle across 512B promotion boundary', () => {
    fc.assert(
      fc.property(
        fc.bytes({ minLength: 16, maxLength: 16 }),
        fc.oneof(arbBytes(600), fc.bytes({ minLength: 513, maxLength: 640 })),
        fc.int({ min: 0, max: 7 }),
        fc.constantFrom(0, 16, 600),
        (key, msg, offset, expectedLength) => {
          const kW = wrapBytes(key, offset, false);
          const mW = wrapBytes(msg, (offset + 1) & 7, true);
          const split1 = (msg.length >> 2) & ~15;
          const split2 = ((msg.length * 3) >> 2) & ~15;

          // GHASH
          const expG = ghashBlocksRef(key, [msg]);
          eql(ghash(mW.view, kW.view), expG, 'ghash one-shot');
          const gi = ghash.create(kW.view, expectedLength);
          gi.update(mW.view.subarray(0, split1))
            .update(new Uint8Array(0))
            .update(mW.view.subarray(split1, split2))
            .update(mW.view.subarray(split2));
          eql(gi.digest(), expG, 'ghash chunked');
          throws(() => gi.update(Uint8Array.of(1)));
          throws(() => gi.digest());

          // POLYVAL
          const expP = polyvalRef(key, msg);
          eql(polyval(mW.view, kW.view), expP, 'polyval one-shot');
          const pi = polyval.create(kW.view, expectedLength);
          pi.update(mW.view.subarray(0, split1))
            .update(new Uint8Array(0))
            .update(mW.view.subarray(split1, split2))
            .update(mW.view.subarray(split2));
          eql(pi.digest(), expP, 'polyval chunked');
          throws(() => pi.digest());

          assertUnmodified(kW, 'ghash/polyval key');
          assertUnmodified(mW, 'ghash/polyval msg');
        }
      ),
      { numRuns: 30 }
    );
  });

  it('Encrypt-then-tamper (AEADs, managedNonce, CBC pad-corrupt) & post-error scratch clean', () => {
    // Precompute clean scratch baseline probes before any failing decryptions.
    const probeKey = new Uint8Array(32).fill(0x42);
    const probeIv = new Uint8Array(12).fill(0x24);
    const probeAad = Uint8Array.of(1, 2, 3, 4);
    const probeMsg = Uint8Array.of(9, 8, 7, 6, 5, 4, 3, 2, 1);
    const baseGcm = gcm(probeKey, probeIv, probeAad).encrypt(probeMsg);
    const baseGcmSiv = gcmsiv(probeKey, probeIv, probeAad).encrypt(probeMsg);
    const baseChaCha = chacha20poly1305(probeKey, probeIv, probeAad).encrypt(probeMsg);
    const verifyScratchClean = () => {
      eql(gcm(probeKey, probeIv, probeAad).encrypt(probeMsg), baseGcm, 'gcm scratch poisoned');
      eql(
        gcmsiv(probeKey, probeIv, probeAad).encrypt(probeMsg),
        baseGcmSiv,
        'gcmsiv scratch poisoned'
      );
      eql(
        chacha20poly1305(probeKey, probeIv, probeAad).encrypt(probeMsg),
        baseChaCha,
        'chacha20poly1305 scratch poisoned'
      );
    };

    fc.assert(
      fc.property(
        fc.bytes({ minLength: 32, maxLength: 32 }),
        fc.bytes({ minLength: 24, maxLength: 24 }),
        arbBytes(200),
        arbBytes(64),
        arbBytes(32),
        fc.constantFrom(0x00, 0x01, 0x02, 0x10, 0x11),
        (key32, iv24, msg, aad, extraAad, forgedPad) => {
          const iv12 = iv24.subarray(0, 12);
          const iv16 = iv24.subarray(0, 16);

          // AEAD multi-site tamper checks (tag, body, AAD, IV)
          const aeads = [
            {
              name: 'gcm',
              tagAtStart: false,
              withAad: true,
              make: (iv: Uint8Array, a: Uint8Array) => gcm(key32, iv, a),
              iv: iv12,
            },
            {
              name: 'gcmsiv',
              tagAtStart: false,
              withAad: true,
              make: (iv: Uint8Array, a: Uint8Array) => gcmsiv(key32, iv, a),
              iv: iv12,
            },
            {
              name: 'chacha20poly1305',
              tagAtStart: false,
              withAad: true,
              make: (iv: Uint8Array, a: Uint8Array) => chacha20poly1305(key32, iv, a),
              iv: iv12,
            },
            {
              name: 'xchacha20poly1305',
              tagAtStart: false,
              withAad: true,
              make: (iv: Uint8Array, a: Uint8Array) => xchacha20poly1305(key32, iv, a),
              iv: iv24,
            },
            {
              name: 'xsalsa20poly1305',
              tagAtStart: true,
              withAad: false,
              make: (iv: Uint8Array) => xsalsa20poly1305(key32, iv),
              iv: iv24,
            },
          ];

          for (const a of aeads) {
            const ct = a.make(a.iv, aad).encrypt(msg);
            eql(a.make(a.iv, aad).decrypt(ct), msg, `${a.name}: roundtrip`);
            if (a.name === 'xsalsa20poly1305') {
              eql(secretbox(key32, a.iv).seal(msg), ct, 'secretbox parity');
              eql(secretbox(key32, a.iv).open(ct), msg, 'secretbox open');
            }
            // Flip tag byte
            const badTag = ct.slice();
            badTag[a.tagAtStart ? 0 : badTag.length - 1] ^= 1;
            throws(() => a.make(a.iv, aad).decrypt(badTag), `${a.name}: tag flip`);
            // Flip ciphertext body midpoint if non-empty
            if (msg.length > 0) {
              const badBody = ct.slice();
              const bodyStart = a.tagAtStart ? 16 : 0;
              badBody[bodyStart + (msg.length >> 1)] ^= 0x80;
              throws(() => a.make(a.iv, aad).decrypt(badBody), `${a.name}: body flip`);
            }
            // Flip AAD
            if (a.withAad) {
              const badAad = aad.length > 0 ? aad.slice() : Uint8Array.of(1);
              if (aad.length > 0) badAad[0] ^= 1;
              throws(() => a.make(a.iv, badAad).decrypt(ct), `${a.name}: aad flip`);
            }
            // Flip IV
            const badIv = a.iv.slice();
            badIv[badIv.length - 1] ^= 1;
            throws(() => a.make(badIv, aad).decrypt(ct), `${a.name}: iv flip`);
          }

          // AES-SIV multi-AAD tamper
          {
            const sivKey = concatBytes(key32.subarray(0, 16), key32.subarray(16));
            const ct = aessiv(sivKey, aad, extraAad).encrypt(msg);
            eql(aessiv(sivKey, aad, extraAad).decrypt(ct), msg);
            const badTag = ct.slice();
            badTag[0] ^= 1;
            throws(() => aessiv(sivKey, aad, extraAad).decrypt(badTag));
            const badExtra = extraAad.length > 0 ? extraAad.slice() : Uint8Array.of(1);
            if (extraAad.length > 0) badExtra[0] ^= 1;
            throws(() => aessiv(sivKey, aad, badExtra).decrypt(ct));
          }

          // managedNonce prepended-nonce flip rejection
          {
            const mn = managedNonce(chacha20poly1305, () => iv12.slice())(key32, aad);
            const sealed = mn.encrypt(msg);
            eql(mn.decrypt(sealed), msg);
            const badNonce = sealed.slice();
            badNonce[0] ^= 1;
            throws(() => mn.decrypt(badNonce));
          }

          // CBC pad-corrupt: forge exact invalid PKCS#7 padding value by XORing penultimate CT block / IV[15]
          {
            const key16 = key32.subarray(0, 16);
            const origPad = 16 - (msg.length % 16);
            if (forgedPad !== origPad) {
              const ct = cbc(key16, iv16).encrypt(msg);
              const badCt = ct.slice();
              const badIv = iv16.slice();
              const xorMask = origPad ^ forgedPad;
              if (ct.length === 16) badIv[15] ^= xorMask;
              else badCt[ct.length - 17] ^= xorMask;
              // Forging 0x00 or 0x11 is always invalid; for 0x01 it can validly unpad to a 1-byte pad!
              if (forgedPad === 0x00 || forgedPad === 0x11) {
                throws(() => cbc(key16, badIv).decrypt(badCt), 'cbc pad-corrupt');
              } else if (!isDeno && NODE_CIPHERS.has('aes-128-cbc')) {
                let nodeOk = false;
                try {
                  const nd = createDecipheriv('aes-128-cbc', key16, badIv);
                  Buffer.concat([nd.update(badCt), nd.final()]);
                  nodeOk = true;
                } catch {}
                let nobleOk = false;
                try {
                  cbc(key16, badIv).decrypt(badCt);
                  nobleOk = true;
                } catch {}
                eql(nobleOk, nodeOk, 'cbc pad-corrupt vs node:crypto');
              }
            }
          }

          verifyScratchClean();
        }
      ),
      { numRuns: 25 }
    );
  });

  it('ARX counter-wrap IVs & Poly1305 carry-wrap adversarial inputs', () => {
    fc.assert(
      fc.property(
        fc.bytes({ minLength: 32, maxLength: 32 }),
        fc.bytes({ minLength: 24, maxLength: 24 }),
        fc.int({ min: 0, max: 6 }),
        arbBytes(260),
        (key32, ivBase, ivKind, msg) => {
          const iv8 = counterWrapIv(8, ivKind, true, ivBase);
          const iv12 = counterWrapIv(12, ivKind, true, ivBase);
          const iv24 = counterWrapIv(24, ivKind, true, ivBase);
          const key16 = key32.subarray(0, 16);

          for (const [fn, k, iv] of [
            [chacha20, key32, iv12],
            [chacha20orig, key32, iv8],
            [xchacha20, key32, iv24],
            [chacha8, key32, iv12],
            [chacha12, key32, iv12],
            [salsa20, key32, iv8],
            [salsa20, key16, iv8],
            [xsalsa20, key32, iv24],
          ] as const) {
            const ct = fn(k, iv, msg);
            eql(fn(k, iv, ct), msg);
            const inplace = msg.slice();
            fn(k, iv, inplace, inplace);
            eql(inplace, ct);
          }
        }
      ),
      { numRuns: 25 }
    );

    // Poly1305 carry-wrap adversarial keys/data (crossing >=128B 2-way kernel)
    fc.assert(
      fc.property(
        fc.constantFrom(0, 1, 2),
        fc.constantFrom(128, 144, 160, 256, 273),
        fc.int({ min: 0, max: 7 }),
        (keyMode, len, offset) => {
          const key = new Uint8Array(32).fill(0xff);
          if (keyMode === 1) {
            key.fill(0, 0, 16);
            key[0] = 1; // r = 1, s = 0xff..ff
          } else if (keyMode === 2) {
            key.set(
              [
                0xff, 0xff, 0xff, 0x0f, 0xfc, 0xff, 0xff, 0x0f, 0xfc, 0xff, 0xff, 0x0f, 0xfc, 0xff,
                0xff, 0x0f,
              ],
              0
            );
          }
          const msg = new Uint8Array(len);
          for (let i = 0; i < len; i += 16) {
            msg[i] = keyMode === 2 ? 0xfb : 0xfc;
            msg.fill(0xff, i + 1, Math.min(len, i + 16));
          }
          const kW = wrapBytes(key, offset, false);
          const mW = wrapBytes(msg, (offset + 1) & 7, true);
          const expected = poly1305BigRef(msg, key);
          const oneShot = poly1305(mW.view, kW.view);
          const inc = poly1305
            .create(kW.view)
            .update(mW.view.subarray(0, 17))
            .update(mW.view.subarray(17, 130))
            .update(mW.view.subarray(130))
            .digest();
          eql(oneShot, expected, 'poly1305 carry-wrap one-shot vs BigInt ref');
          eql(inc, expected, 'poly1305 carry-wrap chunked vs BigInt ref');
          assertUnmodified(kW, 'poly1305 key');
          assertUnmodified(mW, 'poly1305 msg');
        }
      ),
      { numRuns: 15 }
    );
  });

  it('dirty caller outputs & >4KB backward overlaps across output-capable ciphers', () => {
    const key32 = Uint8Array.from({ length: 32 }, (_, i) => (i * 19 + 3) & 0xff);
    const key16 = key32.subarray(0, 16);
    const iv16 = Uint8Array.from({ length: 16 }, (_, i) => (i * 13 + 7) & 0xff);
    const iv12 = iv16.subarray(0, 12);
    const iv24 = Uint8Array.from({ length: 24 }, (_, i) => (i * 11 + 5) & 0xff);
    const aad = Uint8Array.from({ length: 145 }, (_, i) => (i * 23 + 1) & 0xff);

    for (const len of [0, 17, 129, 4113]) {
      const msg = Uint8Array.from({ length: len }, (_, i) => (i * 37 + 9) & 0xff);
      for (const shift of [0, 1, 4, 17]) {
        const base = 32;
        const dstOff = base - shift;
        // AES CTR / CBC / ECB require 4-byte aligned dst; test both aligned & unaligned src.
        const srcOff = base + (shift === 1 ? 1 : 0);
        const alignedDst = dstOff & ~3;

        // CTR
        {
          const exp = ctr(key16, iv16).encrypt(msg);
          const buf = new Uint8Array(srcOff + len + 64).fill(0xa5);
          buf.set(msg, srcOff);
          const got = ctr(key16, iv16).encrypt(
            buf.subarray(srcOff, srcOff + len),
            buf.subarray(alignedDst, alignedDst + len)
          );
          eql(got, exp, `ctr dirty overlap len=${len} shift=${shift}`);
        }
        // CBC & ECB (encrypt + decrypt with PKCS#7 padding)
        for (const [name, make] of [
          ['cbc', () => cbc(key16, iv16)],
          ['ecb', () => ecb(key16)],
        ] as const) {
          const exp = make().encrypt(msg);
          const buf = new Uint8Array(srcOff + exp.length + 64).fill(0xa5);
          buf.set(msg, srcOff);
          const got = make().encrypt(
            buf.subarray(srcOff, srcOff + len),
            buf.subarray(alignedDst, alignedDst + exp.length)
          );
          eql(got, exp, `${name} enc dirty overlap len=${len} shift=${shift}`);
          const decBuf = new Uint8Array(srcOff + exp.length + 64).fill(0xa5);
          decBuf.set(exp, srcOff);
          const dec = make().decrypt(
            decBuf.subarray(srcOff, srcOff + exp.length),
            decBuf.subarray(alignedDst, alignedDst + exp.length)
          );
          eql(dec, msg, `${name} dec dirty overlap len=${len} shift=${shift}`);
        }
        // ChaCha20 raw stream (unaligned dst allowed)
        {
          const exp = chacha20(key32, iv12, msg);
          const buf = new Uint8Array(base + len + 64).fill(0xa5);
          buf.set(msg, base);
          eql(
            chacha20(
              key32,
              iv12,
              buf.subarray(base, base + len),
              buf.subarray(dstOff, dstOff + len)
            ),
            exp,
            `chacha20 dirty overlap len=${len} shift=${shift}`
          );
        }
        // ChaCha20-Poly1305 & XChaCha20-Poly1305 (encrypt & decrypt, any overlap direction)
        for (const [name, fn, iv] of [
          ['chacha20poly1305', chacha20poly1305, iv12],
          ['xchacha20poly1305', xchacha20poly1305, iv24],
        ] as const) {
          const exp = fn(key32, iv, aad).encrypt(msg);
          const encBuf = new Uint8Array(base + exp.length + 64).fill(0xa5);
          encBuf.set(msg, base);
          eql(
            fn(key32, iv, aad).encrypt(
              encBuf.subarray(base, base + len),
              encBuf.subarray(dstOff, dstOff + exp.length)
            ),
            exp,
            `${name} enc dirty overlap len=${len} shift=${shift}`
          );
          const decBuf = new Uint8Array(base + exp.length + 64).fill(0xa5);
          decBuf.set(exp, base);
          eql(
            fn(key32, iv, aad).decrypt(
              decBuf.subarray(base, base + exp.length),
              decBuf.subarray(dstOff, dstOff + len)
            ),
            msg,
            `${name} dec dirty overlap len=${len} shift=${shift}`
          );
        }
        // XSalsa20-Poly1305 (dirty caller workspace)
        {
          const exp = xsalsa20poly1305(key32, iv24).encrypt(msg);
          const encBuf = new Uint8Array(base + len + 64).fill(0xa5);
          encBuf.set(msg, base);
          eql(
            xsalsa20poly1305(key32, iv24).encrypt(
              encBuf.subarray(base, base + len),
              encBuf.subarray(dstOff, dstOff + len + 32)
            ),
            exp,
            `xsalsa20poly1305 enc dirty overlap len=${len} shift=${shift}`
          );
          const decBuf = new Uint8Array(base + exp.length + 64).fill(0xa5);
          decBuf.set(exp, base);
          eql(
            xsalsa20poly1305(key32, iv24).decrypt(
              decBuf.subarray(base, base + exp.length),
              decBuf.subarray(dstOff, dstOff + exp.length + 32)
            ),
            msg,
            `xsalsa20poly1305 dec dirty overlap len=${len} shift=${shift}`
          );
        }
      }
    }
  });

  it('FF1 & BinaryFF1 bijection across radices', () => {
    const radices = [2, 3, 8, 10, 16, 26, 36, 62, 256, 1000, 65535] as const;
    fc.assert(
      fc.property(
        fc.constantFrom(16, 24, 32),
        fc.bytes({ minLength: 32, maxLength: 32 }),
        fc.bytes({ minLength: 0, maxLength: 32 }),
        fc.constantFrom(...radices),
        fc.int({ min: 0, max: 16 }),
        fc.bytes({ minLength: 24, maxLength: 24 }),
        (keyLen, keySrc, tweak, radix, extraLen, seed) => {
          const key = keySrc.subarray(0, keyLen);
          const minLen = Math.max(2, Math.ceil(Math.log(1_000_000) / Math.log(radix)));
          const len = minLen + (extraLen % 8);
          const digits = Array.from(
            { length: len },
            (_, i) => ((seed[i % seed.length] << 8) | seed[(i + 7) % seed.length]) % radix
          );
          const ff1 = FF1(radix, key, tweak);
          const ct = ff1.encrypt(digits);
          eql(ff1.decrypt(ct), digits, `FF1(radix=${radix}) dec(enc)`);
          eql(ff1.encrypt(ff1.decrypt(digits)), digits, `FF1(radix=${radix}) enc(dec)`);
        }
      ),
      { numRuns: 25 }
    );

    fc.assert(
      fc.property(
        fc.constantFrom(16, 24, 32),
        fc.bytes({ minLength: 32, maxLength: 32 }),
        fc.bytes({ minLength: 0, maxLength: 32 }),
        fc.bytes({ minLength: 3, maxLength: 32 }),
        (keyLen, keySrc, tweak, msg) => {
          const key = keySrc.subarray(0, keyLen);
          const bf = BinaryFF1(key, tweak);
          const ct = bf.encrypt(msg);
          eql(bf.decrypt(ct), msg, 'BinaryFF1 dec(enc)');
          eql(bf.encrypt(bf.decrypt(msg)), msg, 'BinaryFF1 enc(dec)');
        }
      ),
      { numRuns: 20 }
    );
  });

  it('CSPRNG lifecycle: determinism, Buffer-seed immutability, addEntropy, clone, clean', () => {
    const specs = [
      { name: 'aes128', seedLen: 32, hasPers: true, hasClone: false, make: rngAesCtrDrbg128 },
      { name: 'aes256', seedLen: 48, hasPers: true, hasClone: false, make: rngAesCtrDrbg256 },
      { name: 'chacha20', seedLen: 32, hasPers: false, hasClone: true, make: rngChacha20 },
      { name: 'chacha8', seedLen: 32, hasPers: false, hasClone: true, make: rngChacha8 },
    ] as const;

    fc.assert(
      fc.property(
        fc.constantFrom(...specs),
        fc.bytes({ minLength: 48, maxLength: 48 }),
        fc.bytes({ minLength: 0, maxLength: 32 }),
        fc.bytes({ minLength: 16, maxLength: 48 }),
        fc.int({ min: 1, max: 96 }),
        fc.int({ min: 0, max: 7 }),
        (spec, seedSrc, pers, extraEnt, outLen, offset) => {
          const seed = seedSrc.subarray(0, spec.seedLen);
          const sA = wrapBytes(seed, offset, false);
          const sB = wrapBytes(seed, (offset + 3) & 7, true);
          const pA = wrapBytes(pers, (offset + 1) & 7, false);
          const pB = wrapBytes(pers, (offset + 2) & 7, true);
          const eA = wrapBytes(extraEnt, (offset + 4) & 7, false);
          const eB = wrapBytes(extraEnt, (offset + 5) & 7, true);

          const a = spec.hasPers
            ? (spec.make as any)(sA.view, pA.view)
            : (spec.make as any)(sA.view);
          const b = spec.hasPers
            ? (spec.make as any)(sB.view, pB.view)
            : (spec.make as any)(sB.view);
          const outA1 = a.randomBytes(outLen);
          const outB1 = b.randomBytes(outLen);
          eql(outA1, outB1, `${spec.name}: initial determinism`);
          assertOwnedOutput(outA1, [sA, pA], `${spec.name}:out1`);

          const reseedA = spec.hasPers ? eA.view.subarray(0, spec.seedLen) : eA.view;
          const reseedB = spec.hasPers ? eB.view.subarray(0, spec.seedLen) : eB.view;
          if (!spec.hasPers || reseedA.length === spec.seedLen) {
            a.addEntropy(reseedA);
            b.addEntropy(reseedB);
            eql(a.randomBytes(outLen), b.randomBytes(outLen), `${spec.name}: post-reseed`);
          }

          if (spec.hasClone) {
            const cA = a.clone();
            const cB = b.clone();
            eql(
              cA.randomBytes(outLen),
              cB.randomBytes(outLen),
              `${spec.name}: clone fork determinism`
            );
            eql(
              a.randomBytes(outLen),
              b.randomBytes(outLen),
              `${spec.name}: parent determinism after clone`
            );
            cA.clean();
            cB.clean();
            throws(() => cA.randomBytes(16), `${spec.name}: post-clean clone`);
          }

          a.clean();
          b.clean();
          throws(() => a.randomBytes(16), `${spec.name}: post-clean randomBytes`);
          if (!spec.hasPers || reseedA.length === spec.seedLen) {
            throws(() => a.addEntropy(reseedA), `${spec.name}: post-clean addEntropy`);
          }
          // Buffer seeds must remain completely intact even after clean().
          for (const w of [sA, sB, pA, pB, eA, eB])
            assertUnmodified(w, `${spec.name}: immutability`);
        }
      ),
      { numRuns: 25 }
    );
  });
});

should.runWhen(import.meta.url);
