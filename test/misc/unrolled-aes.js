/**
 * Generates the unrolled universal flat-loop AES kernels in src/aes.ts:
 * - `ctrChunkR12Univ` (256-block Round-1/2 counter-cached CTR for BE & LE counters)
 * - `cbcEncLoop` (CBC encryption)
 * - `cbcDecLoop` (equivalent-inverse CBC decryption)
 *
 * Every round expression is derived directly from FIPS 197 ShiftRows / InvShiftRows lane
 * permutations and independently cross-checked against a textbook byte-level FIPS 197 AES
 * reference across AES-128, AES-192, and AES-256.
 */
import assert from 'node:assert/strict';
import { readFileSync, writeFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';

const CTR_START = '// BEGIN generated AES-CTR universal flat-loop kernel';
const CTR_END = '// END generated AES-CTR universal flat-loop kernel';
const CBC_START = '// BEGIN generated AES-CBC universal flat-loop kernels';
const CBC_END = '// END generated AES-CBC universal flat-loop kernels';

// FIPS 197 §5.1.2 ShiftRows: output column `c` reads row `r` from input column `(c + r) mod 4`.
// FIPS 197 §5.3.1 InvShiftRows: output column `c` reads row `r` from input column `(c - r) mod 4`.
const shiftCol = (dir, c, r) => (dir === 'enc' ? (c + r) & 3 : (c - r + 4) & 3);

// Extract byte `r` (0..3) from an LE-packed 32-bit state word.
const byteLane = (v, r) => {
  if (r === 0) return `${v} & 0xff`;
  if (r === 1) return `(${v} >>> 8) & 0xff`;
  if (r === 2) return `(${v} >>> 16) & 0xff`;
  return `${v} >>> 24`;
};

// Emit one full T-table round (4 columns) directly from ShiftRows / InvShiftRows.
function emitTableRound(dir, inPrefix, outPrefix, keyExpr, ind) {
  const T = dir === 'enc' ? 'TE' : 'TD';
  const lines = [];
  for (let c = 0; c < 4; c++) {
    const terms = [];
    for (let r = 0; r < 4; r++) {
      const col = shiftCol(dir, c, r);
      terms.push(`${T}${r}[${byteLane(`${inPrefix}${col}`, r)}]`);
    }
    lines.push(`${ind}${outPrefix}${c} = ${terms.join(' ^ ')} ^ ${keyExpr(c)};`);
  }
  return lines;
}

// Emit the final SubBytes + ShiftRows + AddRoundKey round (no MixColumns).
function emitFinalExpr(dir, inPrefix, c) {
  const S = dir === 'enc' ? 'sbox' : 'invSbox';
  const parts = [];
  for (let r = 0; r < 4; r++) {
    const col = shiftCol(dir, c, r);
    const lookup = `${S}[${byteLane(`${inPrefix}${col}`, r)}]`;
    parts.push(r === 0 ? lookup : `(${lookup} << ${r * 8})`);
  }
  return `(${parts.join(' | ')})`;
}

// Emit hoisted local round-key loads in compact 4-per-line rows.
function emitKeyHoists(prefix, count, baseExpr, ind) {
  const lines = [];
  for (let i = 0; i < count; i += 4) {
    const decls = [];
    for (let c = 0; c < 4; c++) decls.push(`${prefix}${i + c} = XK[${baseExpr(i + c)}]`);
    lines.push(`${ind}const ${decls.join(', ')};`);
  }
  return lines;
}

// Emit the key-size prefix guard: AES-128 runs 0 extra rounds, AES-192 runs +2, AES-256 runs +4.
function emitExtraRounds(dir, baseOff, kStart, ind) {
  const lines = [];
  lines.push(`${ind}if (o > ${baseOff}) {`);
  lines.push(...emitTableRound(dir, 's', 't', (c) => `k${kStart + c}`, ind + '  '));
  lines.push(...emitTableRound(dir, 't', 's', (c) => `k${kStart + 4 + c}`, ind + '  '));
  lines.push(`${ind}  if (o > ${baseOff + 8}) {`);
  lines.push(...emitTableRound(dir, 's', 't', (c) => `k${kStart + 8 + c}`, ind + '    '));
  lines.push(...emitTableRound(dir, 't', 's', (c) => `k${kStart + 12 + c}`, ind + '    '));
  lines.push(`${ind}  }`);
  lines.push(`${ind}}`);
  return lines;
}

// Emit `nFull` alternating s->t->s...->t rounds (odd `nFull` ends in `t0..t3`).
function emitTailRounds(dir, nFull, ind) {
  const lines = [];
  for (let r = 0; r < nFull; r++) {
    const from = (r & 1) === 0 ? 's' : 't';
    const to = (r & 1) === 0 ? 't' : 's';
    const base = r * 4;
    lines.push(...emitTableRound(dir, from, to, (c) => `m${base + c}`, ind));
  }
  return lines;
}

// ---------------------------------------------------------------------------
// Kernel 1: ctrChunkR12Univ (Rounds 1+2 counter-cached + universal 8..12 tail)
// ---------------------------------------------------------------------------
function genCtrChunkR12Univ() {
  // In Round 2, only `rt0` (column 0 of Round 1) varies across the 256-block chunk.
  // Output column `c` reads column 0 from row `r` where `(c + r) mod 4 === 0` => `r = (4 - c) & 3`.
  const r2Lines = [];
  for (let c = 0; c < 4; c++) {
    const r = (4 - c) & 3;
    r2Lines.push(`    let s${c} = u${c}_base ^ TE${r}[${byteLane('rt0', r)}];`);
  }
  const finalLines = [];
  for (let c = 0; c < 4; c++) {
    const idx = c === 0 ? 'p' : `p + ${c}`;
    finalLines.push(
      `    dst32[${idx}] = src32[${idx}] ^ ${emitFinalExpr('enc', 't', c)} ^ m${28 + c};`
    );
  }
  return [
    '// Flat single-loop universal CTR chunk kernel (up to 256 blocks where the upper 15 counter',
    '// bytes are constant). Skips 27/32 table lookups across Rounds 1 & 2 and handles AES-128/192/256',
    '// plus both BE (ctr/gcm/aessiv) and LE (gcmsiv) counters in one JIT-friendly flat loop.',
    '// Kept separate from the outer chunk loop so V8 TurboFan avoids nested-loop cliffs.',
    '// prettier-ignore',
    'function ctrChunkR12Univ(',
    '  r1_t0_base: number, u0_base: number, u1_base: number, u2_base: number, u3_base: number,',
    '  lo: number, kb: number, isCtrLE: boolean,',
    '  src32: Int32Array, dst32: Int32Array, p: number, end: number, o: number',
    '): void {',
    ...emitKeyHoists('m', 32, (i) => (i === 0 ? 'o' : `o + ${i}`), '  '),
    ...emitKeyHoists('k', 16, (i) => `${12 + i}`, '  ').map((l) =>
      l.replace(/k(\d+)/g, (_, n) => `k${12 + Number(n)}`)
    ),
    '  for (; p < end; p += 4, lo++) {',
    '    const rt0 = r1_t0_base ^ (isCtrLE ? TE0[lo ^ kb] : TE3[lo ^ kb]);',
    ...r2Lines,
    '    let t0 = 0, t1 = 0, t2 = 0, t3 = 0;',
    ...emitExtraRounds('enc', 12, 12, '    '),
    ...emitTailRounds('enc', 7, '    '),
    ...finalLines,
    '  }',
    '}',
  ].join('\n');
}

// ---------------------------------------------------------------------------
// Kernel 2: cbcEncLoop (universal AES-128/192/256 CBC encryption)
// ---------------------------------------------------------------------------
function genCbcEncLoop() {
  const finalLines = [];
  for (let c = 0; c < 4; c++) {
    const idx = c === 0 ? 'p' : `p + ${c}`;
    finalLines.push(`    dst32[${idx}] = c${c} = ${emitFinalExpr('enc', 't', c)} ^ m${36 + c};`);
  }
  return [
    '// Flat single-loop universal CBC encryption kernel operating on `XK`.',
    '// Stores the final ciphertext block (chaining state) in `BLK[0..3]`.',
    '// prettier-ignore',
    'function cbcEncLoop(',
    '  c0: number, c1: number, c2: number, c3: number,',
    '  src32: Int32Array, dst32: Int32Array, n32: number, o: number',
    '): void {',
    ...emitKeyHoists('k', 20, (i) => `${i}`, '  '),
    ...emitKeyHoists('m', 40, (i) => (i === 0 ? 'o' : `o + ${i}`), '  '),
    '  for (let p = 0; p < n32; p += 4) {',
    '    let s0 = c0 ^ src32[p] ^ k0, s1 = c1 ^ src32[p + 1] ^ k1, s2 = c2 ^ src32[p + 2] ^ k2, s3 = c3 ^ src32[p + 3] ^ k3;',
    '    let t0 = 0, t1 = 0, t2 = 0, t3 = 0;',
    ...emitExtraRounds('enc', 4, 4, '    '),
    ...emitTailRounds('enc', 9, '    '),
    ...finalLines,
    '  }',
    '  BLK[0] = c0; BLK[1] = c1; BLK[2] = c2; BLK[3] = c3;',
    '}',
  ].join('\n');
}

// ---------------------------------------------------------------------------
// Kernel 3: cbcDecLoop (universal AES-128/192/256 equivalent-inverse CBC decrypt)
// ---------------------------------------------------------------------------
function genCbcDecLoop() {
  const finalLines = [];
  for (let c = 0; c < 4; c++) {
    const idx = c === 0 ? 'p' : `p + ${c}`;
    finalLines.push(`    dst32[${idx}] = ${emitFinalExpr('dec', 't', c)} ^ m${36 + c} ^ c${c};`);
  }
  return [
    '// Flat single-loop universal CBC decryption kernel operating on `XK`.',
    '// Safe for in-place (`src32 === dst32`) and stores final ciphertext block in `BLK[0..3]`.',
    '// prettier-ignore',
    'function cbcDecLoop(',
    '  c0: number, c1: number, c2: number, c3: number,',
    '  src32: Int32Array, dst32: Int32Array, n32: number, o: number',
    '): void {',
    ...emitKeyHoists('k', 20, (i) => `${i}`, '  '),
    ...emitKeyHoists('m', 40, (i) => (i === 0 ? 'o' : `o + ${i}`), '  '),
    '  for (let p = 0; p < n32; p += 4) {',
    '    const n0 = src32[p], n1 = src32[p + 1], n2 = src32[p + 2], n3 = src32[p + 3];',
    '    let s0 = n0 ^ k0, s1 = n1 ^ k1, s2 = n2 ^ k2, s3 = n3 ^ k3;',
    '    let t0 = 0, t1 = 0, t2 = 0, t3 = 0;',
    ...emitExtraRounds('dec', 4, 4, '    '),
    ...emitTailRounds('dec', 9, '    '),
    ...finalLines,
    '    c0 = n0; c1 = n1; c2 = n2; c3 = n3;',
    '  }',
    '  BLK[0] = c0; BLK[1] = c1; BLK[2] = c2; BLK[3] = c3;',
    '}',
  ].join('\n');
}

export function generateCtr() {
  return [
    CTR_START,
    '// Generated by test/misc/unrolled-aes.js from FIPS 197. Do not edit by hand.',
    genCtrChunkR12Univ(),
    CTR_END,
  ].join('\n');
}

export function generateCbc() {
  return [
    CBC_START,
    '// Generated by test/misc/unrolled-aes.js from FIPS 197. Do not edit by hand.',
    genCbcEncLoop(),
    '',
    genCbcDecLoop(),
    CBC_END,
  ].join('\n');
}

// ---------------------------------------------------------------------------
// Independent textbook FIPS 197 verification (zero shared code with src/aes.ts)
// ---------------------------------------------------------------------------
function verifyMath() {
  const xtime = (x) => ((x << 1) ^ (x & 0x80 ? 0x1b : 0)) & 0xff;
  const gmul = (a, b) => {
    let r = 0;
    for (let i = 0; i < 8; i++) {
      if (b & 1) r ^= a;
      a = xtime(a);
      b >>>= 1;
    }
    return r;
  };
  // Build S-box directly via multiplicative inverse in GF(2^8) + FIPS 197 affine transform.
  const sbox = new Uint8Array(256);
  const invSbox = new Uint8Array(256);
  for (let x = 0; x < 256; x++) {
    let inv = 0;
    if (x !== 0) {
      for (let y = 1; y < 256; y++) {
        if (gmul(x, y) === 1) {
          inv = y;
          break;
        }
      }
    }
    const rot = (v, k) => ((v << k) | (v >>> (8 - k))) & 0xff;
    const s = inv ^ rot(inv, 1) ^ rot(inv, 2) ^ rot(inv, 3) ^ rot(inv, 4) ^ 0x63;
    sbox[x] = s;
    invSbox[s] = x;
  }
  const rotl8 = (v) => (v << 8) | (v >>> 24);
  const TE0 = new Int32Array(256),
    TE1 = new Int32Array(256),
    TE2 = new Int32Array(256),
    TE3 = new Int32Array(256);
  const TD0 = new Int32Array(256),
    TD1 = new Int32Array(256),
    TD2 = new Int32Array(256),
    TD3 = new Int32Array(256);
  for (let i = 0; i < 256; i++) {
    const s = sbox[i];
    const ve = (gmul(s, 3) << 24) | (s << 16) | (s << 8) | gmul(s, 2);
    TE0[i] = ve;
    TE1[i] = rotl8(ve);
    TE2[i] = rotl8(TE1[i]);
    TE3[i] = rotl8(TE2[i]);
    const d = invSbox[i];
    const vd = (gmul(d, 11) << 24) | (gmul(d, 13) << 16) | (gmul(d, 9) << 8) | gmul(d, 14);
    TD0[i] = vd;
    TD1[i] = rotl8(vd);
    TD2[i] = rotl8(TD1[i]);
    TD3[i] = rotl8(TD2[i]);
  }

  // Verify equivalent-inverse key-schedule identity: TD_r[sbox[b]] == InvMixColumns(b in row r).
  for (let b = 0; b < 256; b++) {
    const expected = (gmul(b, 11) << 24) | (gmul(b, 13) << 16) | (gmul(b, 9) << 8) | gmul(b, 14);
    assert.equal(TD0[sbox[b]], expected | 0);
    assert.equal(TD1[sbox[b]], rotl8(expected) | 0);
    assert.equal(TD2[sbox[b]], rotl8(rotl8(expected)) | 0);
    assert.equal(TD3[sbox[b]], rotl8(rotl8(rotl8(expected))) | 0);
  }

  // Textbook FIPS 197 key schedule and single-block cipher (byte-level, no T-tables).
  function expandSpec(key) {
    const nk = key.length / 4;
    const nr = nk + 6;
    const w = new Uint8Array((nr + 1) * 16);
    w.set(key);
    let rcon = 1;
    for (let i = nk; i < (nr + 1) * 4; i++) {
      let b0 = w[(i - 1) * 4],
        b1 = w[(i - 1) * 4 + 1],
        b2 = w[(i - 1) * 4 + 2],
        b3 = w[(i - 1) * 4 + 3];
      if (i % nk === 0) {
        [b0, b1, b2, b3] = [sbox[b1] ^ rcon, sbox[b2], sbox[b3], sbox[b0]];
        rcon = xtime(rcon);
      } else if (nk > 6 && i % nk === 4) {
        [b0, b1, b2, b3] = [sbox[b0], sbox[b1], sbox[b2], sbox[b3]];
      }
      w[i * 4] = w[(i - nk) * 4] ^ b0;
      w[i * 4 + 1] = w[(i - nk) * 4 + 1] ^ b1;
      w[i * 4 + 2] = w[(i - nk) * 4 + 2] ^ b2;
      w[i * 4 + 3] = w[(i - nk) * 4 + 3] ^ b3;
    }
    return { w, nr };
  }
  function aesEncryptSpec(key, block) {
    const { w, nr } = expandSpec(key);
    const s = Uint8Array.from(block);
    const addRK = (r) => {
      for (let i = 0; i < 16; i++) s[i] ^= w[r * 16 + i];
    };
    addRK(0);
    for (let r = 1; r <= nr; r++) {
      for (let i = 0; i < 16; i++) s[i] = sbox[s[i]];
      const t = Uint8Array.from(s);
      for (let c = 0; c < 4; c++)
        for (let row = 0; row < 4; row++) s[c * 4 + row] = t[((c + row) & 3) * 4 + row];
      if (r < nr) {
        for (let c = 0; c < 4; c++) {
          const i = c * 4;
          const a0 = s[i],
            a1 = s[i + 1],
            a2 = s[i + 2],
            a3 = s[i + 3];
          s[i] = gmul(a0, 2) ^ gmul(a1, 3) ^ a2 ^ a3;
          s[i + 1] = a0 ^ gmul(a1, 2) ^ gmul(a2, 3) ^ a3;
          s[i + 2] = a0 ^ a1 ^ gmul(a2, 2) ^ gmul(a3, 3);
          s[i + 3] = gmul(a0, 3) ^ a1 ^ a2 ^ gmul(a3, 2);
        }
      }
      addRK(r);
    }
    return s;
  }

  // Compile generated kernels in an isolated scope and cross-check against textbook FIPS 197.
  const stripTypes = (code) =>
    code.replace(/:\s*(?:number|boolean|Int32Array|void)\b/g, '').replace(/^\/\/.*$/gm, '');
  const XK = new Int32Array(60);
  const BLK = new Int32Array(4);
  const compiled = new Function(
    'XK',
    'BLK',
    'TE0',
    'TE1',
    'TE2',
    'TE3',
    'TD0',
    'TD1',
    'TD2',
    'TD3',
    'sbox',
    'invSbox',
    `${stripTypes(genCtrChunkR12Univ())}\n${stripTypes(genCbcEncLoop())}\n${stripTypes(genCbcDecLoop())}\nreturn { ctrChunkR12Univ, cbcEncLoop, cbcDecLoop };`
  )(XK, BLK, TE0, TE1, TE2, TE3, TD0, TD1, TD2, TD3, sbox, invSbox);

  const le32 = (b, i) => b[i] | (b[i + 1] << 8) | (b[i + 2] << 16) | (b[i + 3] << 24);
  const words = (bytes) =>
    Int32Array.from({ length: bytes.length / 4 }, (_, i) => le32(bytes, i * 4));
  const bswap = (n) =>
    ((n << 24) & 0xff000000) | ((n << 8) & 0xff0000) | ((n >>> 8) & 0xff00) | ((n >>> 24) & 0xff);

  for (const keyLen of [16, 24, 32]) {
    const key = Uint8Array.from({ length: keyLen }, (_, i) => (i * 29 + 5) & 0xff);
    const { w, nr } = expandSpec(key);
    const tw = (nr + 1) * 4;
    for (let i = 0; i < tw; i++) XK[i] = le32(w, i * 4);

    // 1. Verify CBC Encrypt against textbook FIPS 197 across 5 blocks.
    const iv = Uint8Array.from({ length: 16 }, (_, i) => (i * 13 + 3) & 0xff);
    const pt = Uint8Array.from({ length: 80 }, (_, i) => (i * 41 + 9) & 0xff);
    const expectedCbc = new Uint8Array(80);
    let chain = Uint8Array.from(iv);
    for (let off = 0; off < 80; off += 16) {
      const inp = Uint8Array.from(chain, (b, j) => b ^ pt[off + j]);
      chain = aesEncryptSpec(key, inp);
      expectedCbc.set(chain, off);
    }
    const gotCbc = new Int32Array(pt.length / 4);
    compiled.cbcEncLoop(
      le32(iv, 0),
      le32(iv, 4),
      le32(iv, 8),
      le32(iv, 12),
      words(pt),
      gotCbc,
      20,
      tw - 40
    );
    assert.deepEqual(gotCbc, words(expectedCbc), `cbcEncLoop AES-${keyLen * 8}`);

    // 2. Verify CTR chunk (both BE and LE) across 6 blocks.
    for (const isCtrLE of [false, true]) {
      const nonce = Uint8Array.from({ length: 16 }, (_, i) => (i * 17 + 1) & 0xff);
      if (isCtrLE) nonce[0] = 0xfa;
      else nonce[15] = 0xfa; // 6 blocks: 0xfa..0xff
      const c0 = le32(nonce, 0),
        c1 = le32(nonce, 4),
        c2 = le32(nonce, 8),
        c3 = le32(nonce, 12);
      const ctrNum = (isCtrLE ? c0 : bswap(c3)) >>> 0;
      const expectedCtr = new Uint8Array(96);
      for (let b = 0; b < 6; b++) {
        const ctrBlk = Uint8Array.from(nonce);
        if (isCtrLE) ctrBlk[0] = (nonce[0] + b) & 0xff;
        else ctrBlk[15] = (nonce[15] + b) & 0xff;
        const ks = aesEncryptSpec(key, ctrBlk);
        for (let j = 0; j < 16; j++) expectedCtr[b * 16 + j] = pt[(b * 16 + j) % 80] ^ ks[j];
      }
      const ctrSrc = Uint8Array.from({ length: 96 }, (_, i) => pt[i % 80]);
      const ctrDst = new Int32Array(ctrSrc.length / 4);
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
      let r1_t0_base, t1i, t2i, t3i;
      if (isCtrLE) {
        const s0i = ctrNum ^ k0,
          s1c = c1 ^ k1,
          s2c = c2 ^ k2,
          s3c = c3 ^ k3;
        r1_t0_base = TE1[(s1c >>> 8) & 0xff] ^ TE2[(s2c >>> 16) & 0xff] ^ TE3[s3c >>> 24] ^ k4;
        t1i =
          TE0[s1c & 0xff] ^
          TE1[(s2c >>> 8) & 0xff] ^
          TE2[(s3c >>> 16) & 0xff] ^
          TE3[s0i >>> 24] ^
          k5;
        t2i =
          TE0[s2c & 0xff] ^
          TE1[(s3c >>> 8) & 0xff] ^
          TE2[(s0i >>> 16) & 0xff] ^
          TE3[s1c >>> 24] ^
          k6;
        t3i =
          TE0[s3c & 0xff] ^
          TE1[(s0i >>> 8) & 0xff] ^
          TE2[(s1c >>> 16) & 0xff] ^
          TE3[s2c >>> 24] ^
          k7;
      } else {
        const s0c = c0 ^ k0,
          s1c = c1 ^ k1,
          s2c = c2 ^ k2,
          s3i = bswap(ctrNum) ^ k3;
        r1_t0_base = TE0[s0c & 0xff] ^ TE1[(s1c >>> 8) & 0xff] ^ TE2[(s2c >>> 16) & 0xff] ^ k4;
        t1i =
          TE0[s1c & 0xff] ^
          TE1[(s2c >>> 8) & 0xff] ^
          TE2[(s3i >>> 16) & 0xff] ^
          TE3[s0c >>> 24] ^
          k5;
        t2i =
          TE0[s2c & 0xff] ^
          TE1[(s3i >>> 8) & 0xff] ^
          TE2[(s0c >>> 16) & 0xff] ^
          TE3[s1c >>> 24] ^
          k6;
        t3i =
          TE0[s3i & 0xff] ^
          TE1[(s0c >>> 8) & 0xff] ^
          TE2[(s1c >>> 16) & 0xff] ^
          TE3[s2c >>> 24] ^
          k7;
      }
      const u0 = TE1[(t1i >>> 8) & 0xff] ^ TE2[(t2i >>> 16) & 0xff] ^ TE3[t3i >>> 24] ^ k8;
      const u1 = TE0[t1i & 0xff] ^ TE1[(t2i >>> 8) & 0xff] ^ TE2[(t3i >>> 16) & 0xff] ^ k9;
      const u2 = TE0[t2i & 0xff] ^ TE1[(t3i >>> 8) & 0xff] ^ TE3[t1i >>> 24] ^ k10;
      const u3 = TE0[t3i & 0xff] ^ TE2[(t1i >>> 16) & 0xff] ^ TE3[t2i >>> 24] ^ k11;
      compiled.ctrChunkR12Univ(
        r1_t0_base,
        u0,
        u1,
        u2,
        u3,
        ctrNum & 0xff,
        isCtrLE ? k0 & 0xff : k3 >>> 24,
        isCtrLE,
        words(ctrSrc),
        ctrDst,
        0,
        24,
        tw - 32
      );
      assert.deepEqual(ctrDst, words(expectedCtr), `ctrChunkR12Univ AES-${keyLen * 8} LE=${isCtrLE}`);
    }

    // 3. Verify CBC Decrypt recovers plaintext identically (and in-place).
    const half = tw >>> 1;
    for (let i = 0; i < half; i += 4) {
      const j = tw - 4 - i;
      for (let k = 0; k < 4; k++) {
        const a = XK[i + k];
        XK[i + k] = XK[j + k];
        XK[j + k] = a;
      }
    }
    for (let i = 4; i < tw - 4; i++) {
      const x = XK[i];
      XK[i] =
        TD0[sbox[x & 0xff]] ^
        TD1[sbox[(x >>> 8) & 0xff]] ^
        TD2[sbox[(x >>> 16) & 0xff]] ^
        TD3[sbox[x >>> 24]];
    }
    const decBuf = words(expectedCbc);
    compiled.cbcDecLoop(
      le32(iv, 0),
      le32(iv, 4),
      le32(iv, 8),
      le32(iv, 12),
      decBuf,
      decBuf,
      20,
      tw - 40
    );
    assert.deepEqual(decBuf, words(pt), `cbcDecLoop AES-${keyLen * 8}`);
  }
}

function replaceRegion(source, startMarker, endMarker, generated) {
  const start = source.indexOf(startMarker);
  const end = source.indexOf(endMarker, start);
  assert.notEqual(start, -1, `missing source marker: ${startMarker}`);
  assert.notEqual(end, -1, `missing source marker: ${endMarker}`);
  return source.slice(0, start) + generated + source.slice(end + endMarker.length);
}

function checkRegion(source, startMarker, endMarker, generated) {
  const start = source.indexOf(startMarker);
  const end = source.indexOf(endMarker, start);
  assert.notEqual(start, -1, `missing source marker: ${startMarker}`);
  assert.notEqual(end, -1, `missing source marker: ${endMarker}`);
  assert.equal(source.slice(start, end + endMarker.length), generated);
}

export function checkSource() {
  verifyMath();
  const ctrCode = generateCtr();
  const cbcCode = generateCbc();
  const target = new URL('../../src/aes.ts', import.meta.url);
  const source = readFileSync(target, 'utf8');
  checkRegion(source, CTR_START, CTR_END, ctrCode);
  checkRegion(source, CBC_START, CBC_END, cbcCode);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  if (process.argv[2] === '--check') {
    checkSource();
    console.log('src/aes.ts universal flat-loop CTR and CBC kernels match generator');
  } else {
    verifyMath();
    const ctrCode = generateCtr();
    const cbcCode = generateCbc();
    const target = new URL('../../src/aes.ts', import.meta.url);
    if (process.argv[2] === '--write') {
      let source = readFileSync(target, 'utf8');
      source = replaceRegion(source, CTR_START, CTR_END, ctrCode);
      source = replaceRegion(source, CBC_START, CBC_END, cbcCode);
      writeFileSync(target, source);
      console.log('updated src/aes.ts universal flat-loop CTR and CBC kernels');
    } else if (process.argv.length === 2) {
      console.log(ctrCode + '\n\n' + cbcCode);
    } else {
      console.error('Usage: node test/misc/unrolled-aes.js [--check|--write]');
      process.exitCode = 1;
    }
  }
}
