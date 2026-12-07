/**
 * Generates the unrolled 6x22-bit Poly1305 field kernels in src/_poly1305.ts.
 *
 * Represents field elements modulo p = 2^130 - 5 in 6 limbs of 22 bits (mod 2^132 - 20 = 4p)
 * during block accumulation, folding to canonical mod p in _polyInitR2() and _polyFinalize().
 * The 2-way loop computes h = ((h + A) * r^2 + B * r) mod (2^132 - 20) in IEEE-754 float64
 * with all products strictly below 2^53 and all carries strictly below 2^31.
 */
import assert from 'node:assert/strict';
import { readFileSync, writeFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';

const START = '// BEGIN generated Poly1305 6x22-bit field kernels';
const END = '// END generated Poly1305 6x22-bit field kernels';

// RFC 8439 §2.5 / §2.5.1 parameters.
const P = (1n << 130n) - 5n;
const LIMBS = 6;
const LIMB_BITS = 22;
const TOP_BITS = 20; // 5 * 22 + 20 = 130
const LIMB_MASK = (1 << LIMB_BITS) - 1; // 0x3fffff
const TOP_MASK = (1 << TOP_BITS) - 1; // 0xfffff
const FOLD_132 = Number((1n << BigInt(LIMBS * LIMB_BITS)) % P); // 2^132 mod (2^130 - 5) = 20
const HIBIT = 1 << (128 - (LIMBS - 1) * LIMB_BITS); // 2^128 placed into limb 5 = 0x40000
// RFC 8439 §2.5.1 r clamping: clear top 4 bits of bytes 3,7,11,15 and bottom 2 bits of bytes 4,8,12.
const CLAMP_MASK = 0x0ffffffc0ffffffc0ffffffc0fffffffn;
const CLAMP_WORDS = Array.from({ length: 4 }, (_, i) =>
  Number((CLAMP_MASK >> BigInt(i * 32)) & 0xffffffffn)
);

const hex = (n) => '0x' + n.toString(16);

// Derive the JS expression extracting 22-bit limb `k` from four 32-bit LE words `words[0..3]`.
function unpack32To22(words, k, hibitExpr = '') {
  const bitLo = k * LIMB_BITS;
  const bitHi = Math.min(128, bitLo + LIMB_BITS);
  const parts = [];
  for (let w = 0; w < 4; w++) {
    const wLo = w * 32;
    const wHi = wLo + 32;
    const lo = Math.max(bitLo, wLo);
    const hi = Math.min(bitHi, wHi);
    if (lo >= hi) continue;
    const shiftRight = lo - wLo;
    const shiftLeft = lo - bitLo;
    if (shiftRight > 0) parts.push(`(${words[w]} >>> ${shiftRight})`);
    else if (shiftLeft > 0) parts.push(`(${words[w]} << ${shiftLeft})`);
    else parts.push(words[w]);
  }
  const width = bitHi - bitLo;
  let expr = parts.length === 1 ? parts[0] : `(${parts.join(' | ')})`;
  // Only mask if the top contributing word has bits above `bitHi`.
  const lastW = Math.floor((bitHi - 1) / 32);
  const topBitInLastW = bitHi - lastW * 32;
  if (topBitInLastW < 32 && width === LIMB_BITS) expr = `${expr} & ${hex(LIMB_MASK)}`;
  else if (parts.length === 1 && expr.startsWith('(') && expr.endsWith(')') && !hibitExpr)
    expr = expr.slice(1, -1);
  if (hibitExpr) expr = `${expr} | ${hibitExpr}`;
  return expr;
}

// Derive the JS expression repacking 6x22-bit limbs `limbs[0..5]` into 32-bit LE word `w`.
function repack22To32(limbs, w) {
  const bitLo = w * 32;
  const bitHi = bitLo + 32;
  const parts = [];
  for (let k = 0; k < LIMBS; k++) {
    const kLo = k * LIMB_BITS;
    const kHi = kLo + LIMB_BITS;
    const lo = Math.max(bitLo, kLo);
    const hi = Math.min(bitHi, kHi);
    if (lo >= hi) continue;
    const shiftRight = lo - kLo;
    const shiftLeft = lo - bitLo;
    if (shiftRight > 0) parts.push(`(${limbs[k]} >>> ${shiftRight})`);
    else if (shiftLeft > 0) parts.push(`(${limbs[k]} << ${shiftLeft})`);
    else parts.push(limbs[k]);
  }
  return `(${parts.join(' | ')}) >>> 0`;
}

// Schoolbook modular product terms for output limb `k` of `(lhs * rhs) mod (2^132 - 20)`.
function convTerms(lhs, rhs, scaledRhs, k) {
  const terms = [];
  for (let j = 0; j < LIMBS; j++) {
    if (j <= k) terms.push(`${lhs}${j} * ${rhs}${k - j}`);
    else terms.push(`${lhs}${j} * ${scaledRhs}${LIMBS + k - j}`);
  }
  return terms.join(' + ');
}

// Two-stage parallel carry reduction modulo 2^132 - 20.
function emitCarryReduce(dst, ind) {
  const lines = [];
  for (let k = 0; k < LIMBS; k++) lines.push(`${ind}const c${k} = (d${k} * INV_22) | 0;`);
  lines.push(`${ind}const t0 = (d0 & ${hex(LIMB_MASK)}) + c${LIMBS - 1} * ${FOLD_132};`);
  for (let k = 1; k < LIMBS; k++)
    lines.push(`${ind}const t${k} = (d${k} & ${hex(LIMB_MASK)}) + c${k - 1};`);
  lines.push(
    `${ind}${dst(0)} = (t0 & ${hex(LIMB_MASK)}) + (t${LIMBS - 1} >>> ${LIMB_BITS}) * ${FOLD_132};`
  );
  for (let k = 1; k < LIMBS; k++)
    lines.push(`${ind}${dst(k)} = (t${k} & ${hex(LIMB_MASK)}) + (t${k - 1} >>> ${LIMB_BITS});`);
  return lines;
}

// Independent algebraic & overflow-bound verification of the generated 6x22-bit representation.
function verifyMath() {
  assert.equal((LIMBS - 1) * LIMB_BITS + TOP_BITS, 130);
  assert.equal((1n << BigInt(LIMBS * LIMB_BITS)) % P, BigInt(FOLD_132));
  assert.equal(1 << (128 - (LIMBS - 1) * LIMB_BITS), HIBIT);
  assert.deepEqual(CLAMP_WORDS, [0x0fffffff, 0x0ffffffc, 0x0ffffffc, 0x0ffffffc]);

  // Verify unpack32To22 and repack22To32 match BigInt bit-slicing on extremal 128-bit values.
  const evalUnpack = new Function(
    'w0',
    'w1',
    'w2',
    'w3',
    `return [${Array.from({ length: LIMBS }, (_, k) => unpack32To22(['w0', 'w1', 'w2', 'w3'], k)).join(', ')}];`
  );
  const evalRepack = new Function(
    'h0',
    'h1',
    'h2',
    'h3',
    'h4',
    'h5',
    `return [${Array.from({ length: 4 }, (_, w) => repack22To32(['h0', 'h1', 'h2', 'h3', 'h4', 'h5'], w)).join(', ')}];`
  );
  const samples = [
    0n,
    (1n << 128n) - 1n,
    CLAMP_MASK,
    0xfedcba98765432100123456789abcdefn,
    ...Array.from({ length: 128 }, (_, b) => 1n << BigInt(b)),
  ];
  for (const x of samples) {
    const w = Array.from({ length: 4 }, (_, i) => Number((x >> BigInt(i * 32)) & 0xffffffffn) | 0);
    const limbs = evalUnpack(...w);
    let rebuilt = 0n;
    for (let k = 0; k < LIMBS; k++) {
      assert.equal(limbs[k], Number((x >> BigInt(k * LIMB_BITS)) & BigInt(LIMB_MASK)));
      rebuilt |= BigInt(limbs[k]) << BigInt(k * LIMB_BITS);
    }
    assert.equal(rebuilt, x);
    const wordsOut = evalRepack(...limbs);
    for (let i = 0; i < 4; i++) assert.equal(wordsOut[i], w[i] >>> 0);
  }

  // Verify worst-case fixed-point float64 (< 2^53) and int32 (< 2^31) bounds in 2-way loop.
  const rMax = evalUnpack(...CLAMP_WORDS.map((v) => v | 0));
  const qMax = [LIMB_MASK, LIMB_MASK + 1, LIMB_MASK, LIMB_MASK, LIMB_MASK, TOP_MASK];
  const mMax = [LIMB_MASK, LIMB_MASK, LIMB_MASK, LIMB_MASK, LIMB_MASK, (1 << 18) - 1 + HIBIT];
  let hMax = [0, 0, 0, 0, 0, 0];
  for (let iter = 0; iter < 10; iter++) {
    const a = hMax.map((v, k) => v + mMax[k]);
    const d = Array.from({ length: LIMBS }, (_, k) => {
      let sum = 0n;
      for (let j = 0; j < LIMBS; j++) {
        const idx = j <= k ? k - j : LIMBS + k - j;
        const mul = j <= k ? 1n : BigInt(FOLD_132);
        sum += BigInt(a[j]) * BigInt(qMax[idx]) * mul + BigInt(mMax[j]) * BigInt(rMax[idx]) * mul;
      }
      return sum;
    });
    for (const dk of d) assert.ok(dk <= BigInt(Number.MAX_SAFE_INTEGER), `d overflow: ${dk}`);
    const c = d.map((dk) => dk >> BigInt(LIMB_BITS));
    for (const ck of c) assert.ok(ck < 1n << 31n, `c int32 overflow: ${ck}`);
    const t = d.map(
      (_, k) => BigInt(LIMB_MASK) + (k === 0 ? c[LIMBS - 1] * BigInt(FOLD_132) : c[k - 1])
    );
    for (const tk of t) assert.ok(tk < 1n << 31n, `t int32 overflow: ${tk}`);
    hMax = t.map((_, k) => {
      const carry = Number((k === 0 ? t[LIMBS - 1] : t[k - 1]) >> BigInt(LIMB_BITS));
      return LIMB_MASK + (k === 0 ? carry * FOLD_132 : carry);
    });
  }

  // Verify modular convolution matches BigInt multiplication mod p on maximal inputs.
  const evalConv = new Function(
    'a0',
    'a1',
    'a2',
    'a3',
    'a4',
    'a5',
    'b0',
    'b1',
    'b2',
    'b3',
    'b4',
    'b5',
    `const s1 = ${FOLD_132} * b1, s2 = ${FOLD_132} * b2, s3 = ${FOLD_132} * b3, s4 = ${FOLD_132} * b4, s5 = ${FOLD_132} * b5;
     return [${Array.from({ length: LIMBS }, (_, k) => convTerms('a', 'b', 's', k)).join(', ')}];`
  );
  const prodLimbs = evalConv(...mMax, ...rMax);
  const toBig = (ls) => ls.reduce((acc, v, k) => acc + (BigInt(v) << BigInt(k * LIMB_BITS)), 0n);
  assert.equal(toBig(prodLimbs) % P, (toBig(mMax) * toBig(rMax)) % P);
}

function genInitR2() {
  const lines = [
    '/**',
    ' * Computes `r^2 mod (2^130 - 5)` into `st[12..17]` from `r` in `st[6..11]`.',
    ' * @param st - 18-element Float64Array holding `[h0..h5, r0..r5, r2_0..r2_5]`.',
    ' */',
    '// prettier-ignore',
    'export function _polyInitR2(st: Float64Array): void {',
    ...Array.from({ length: LIMBS }, (_, k) => `  const r${k} = st[${6 + k}];`),
    ...Array.from({ length: LIMBS - 1 }, (_, k) => `  const s${k + 1} = ${FOLD_132} * r${k + 1};`),
    ...Array.from({ length: LIMBS }, (_, k) => `  st[${12 + k}] = ${convTerms('r', 'r', 's', k)};`),
    '  polyCarryFold(st, 12);',
    '}',
  ];
  return lines.join('\n');
}

function genBlocks2Way() {
  const wordsA = ['a0', 'a1', 'a2', 'a3'];
  const wordsB = ['b0', 'b1', 'b2', 'b3'];
  const lines = [
    '/**',
    ' * Processes an even number of full 16-byte blocks in pairs using `(r, r^2)` modulo `2^132 - 20`.',
    ' * @param st - 18-element Poly1305 state with `r^2` initialized in `st[12..17]`.',
    ' * @param m32 - Little-endian 32-bit word view of full input blocks.',
    ' * @param n32 - Number of 32-bit words to process (must be a multiple of 8).',
    ' */',
    '// prettier-ignore',
    'export function _polyBlocks2Way(st: Float64Array, m32: Int32Array, n32: number): void {',
    ...Array.from({ length: LIMBS }, (_, k) => `  let h${k} = st[${k}];`),
    ...Array.from({ length: LIMBS }, (_, k) => `  const r${k} = st[${6 + k}];`),
    ...Array.from({ length: LIMBS }, (_, k) => `  const q${k} = st[${12 + k}];`),
    ...Array.from({ length: LIMBS - 1 }, (_, k) => `  const s${k + 1} = ${FOLD_132} * r${k + 1};`),
    ...Array.from({ length: LIMBS - 1 }, (_, k) => `  const p${k + 1} = ${FOLD_132} * q${k + 1};`),
    '  // Each pair computes h = ((h + A) * r^2 + B * r) mod (2^132 - 20).',
    '  // Max d_k < 2^53 (exact float64); carries c_k < 2^31 and t_k < 2^31 (signed int32).',
    '  for (let i = 0; i < n32; i += 8) {',
    '    const a0 = m32[i];',
    '    const a1 = m32[i + 1];',
    '    const a2 = m32[i + 2];',
    '    const a3 = m32[i + 3];',
    '    const b0 = m32[i + 4];',
    '    const b1 = m32[i + 5];',
    '    const b2 = m32[i + 6];',
    '    const b3 = m32[i + 7];',
    ...Array.from(
      { length: LIMBS },
      (_, k) => `    h${k} += ${unpack32To22(wordsA, k, k === LIMBS - 1 ? hex(HIBIT) : '')};`
    ),
    ...Array.from(
      { length: LIMBS },
      (_, k) => `    const m${k} = ${unpack32To22(wordsB, k, k === LIMBS - 1 ? hex(HIBIT) : '')};`
    ),
    ...Array.from(
      { length: LIMBS },
      (_, k) => `    const d${k} = ${convTerms('h', 'q', 'p', k)} + ${convTerms('m', 'r', 's', k)};`
    ),
    ...emitCarryReduce((k) => `h${k}`, '    '),
    '  }',
    ...Array.from({ length: LIMBS }, (_, k) => `  st[${k}] = h${k};`),
    '}',
  ];
  return lines.join('\n');
}

function genStep1() {
  const words = ['w0', 'w1', 'w2', 'w3'];
  const lines = [
    '/**',
    ' * Absorbs a single 16-byte block given as four little-endian 32-bit words.',
    ' * @param st - Poly1305 state holding `[h0..h5, r0..r5, ...]`.',
    ' * @param w0 - Word 0 (bytes 0..3).',
    ' * @param w1 - Word 1 (bytes 4..7).',
    ' * @param w2 - Word 2 (bytes 8..11).',
    ' * @param w3 - Word 3 (bytes 12..15).',
    ' * @param hibit - High bit (`0x40000` for full 16-byte blocks, `0` for padded final short block).',
    ' */',
    '// prettier-ignore',
    'export function _polyStep1(',
    '  st: Float64Array,',
    '  w0: number,',
    '  w1: number,',
    '  w2: number,',
    '  w3: number,',
    `  hibit = ${hex(HIBIT)}`,
    '): void {',
    ...Array.from({ length: LIMBS }, (_, k) => `  const r${k} = st[${6 + k}];`),
    ...Array.from({ length: LIMBS - 1 }, (_, k) => `  const s${k + 1} = ${FOLD_132} * r${k + 1};`),
    ...Array.from(
      { length: LIMBS },
      (_, k) =>
        `  const h${k} = st[${k}] + (${unpack32To22(words, k, k === LIMBS - 1 ? 'hibit' : '')});`
    ),
    ...Array.from({ length: LIMBS }, (_, k) => `  const d${k} = ${convTerms('h', 'r', 's', k)};`),
    ...emitCarryReduce((k) => `st[${k}]`, '  '),
    '}',
  ];
  return lines.join('\n');
}

function genInitKey() {
  const words = ['k0', 'k1', 'k2', 'k3'];
  const lines = [
    '/**',
    ' * Clamps `r` per RFC 8439 §2.5.1, resets accumulator `h = 0`, and optionally precomputes `r^2`.',
    ' * @param st - 18-element Poly1305 state buffer.',
    ' * @param k0 - Key word 0 (bytes 0..3).',
    ' * @param k1 - Key word 1 (bytes 4..7).',
    ' * @param k2 - Key word 2 (bytes 8..11).',
    ' * @param k3 - Key word 3 (bytes 12..15).',
    ' * @param wantR2 - Whether to precompute `r^2` immediately for 2-way block loops.',
    ' */',
    '// prettier-ignore',
    'export function _polyInitKey(',
    '  st: Float64Array,',
    '  k0: number,',
    '  k1: number,',
    '  k2: number,',
    '  k3: number,',
    '  wantR2: boolean',
    '): void {',
    ...CLAMP_WORDS.map((m, i) => `  k${i} &= 0x${m.toString(16).padStart(8, '0')};`),
    `  st.fill(0, 0, ${LIMBS});`,
    ...Array.from({ length: LIMBS }, (_, k) => `  st[${6 + k}] = ${unpack32To22(words, k)};`),
    '  if (wantR2) _polyInitR2(st);',
    '}',
  ];
  return lines.join('\n');
}

function genFinalize() {
  const limbs = Array.from({ length: LIMBS }, (_, k) => `h${k}`);
  const repack = Array.from({ length: 4 }, (_, w) => repack22To32(limbs, w));
  const lines = [
    '/**',
    ' * Reduces `h` canonically modulo `2^130 - 5`, adds `pad`, and writes the 16-byte tag',
    ' * at `out[off..]`.',
    ' * @param st - Poly1305 state holding `[h0..h5, ...]`.',
    ' * @param pad - Four unsigned 32-bit `s` words (bytes 16..31 of the one-time key).',
    ' * @param out - Destination buffer for the 16-byte tag.',
    ' * @param off - Byte offset in `out`.',
    ' */',
    '// prettier-ignore',
    'export function _polyFinalize(',
    '  st: Float64Array,',
    '  pad: Uint32Array,',
    '  out: Uint8Array,',
    '  off: number',
    '): void {',
    '  polyCarryFold(st, 0);',
    ...Array.from({ length: LIMBS }, (_, k) => `  let h${k} = st[${k}];`),
    '  // Constant-time conditional subtraction of p = 2^130 - 5 (test h + 5 >= 2^130).',
    `  let g0 = h0 + 5; let c = g0 >>> ${LIMB_BITS}; g0 &= ${hex(LIMB_MASK)};`,
    ...Array.from(
      { length: LIMBS - 2 },
      (_, idx) =>
        `  let g${idx + 1} = h${idx + 1} + c; c = g${idx + 1} >>> ${LIMB_BITS}; g${idx + 1} &= ${hex(LIMB_MASK)};`
    ),
    `  let g${LIMBS - 1} = h${LIMBS - 1} + c; c = g${LIMBS - 1} >>> ${TOP_BITS}; g${LIMBS - 1} &= ${hex(TOP_MASK)};`,
    '  const mask = -c; const nmask = ~mask;',
    ...Array.from({ length: LIMBS }, (_, k) => `  h${k} = (h${k} & nmask) | (g${k} & mask);`),
    '  // Repack 6x22-bit limbs into four 32-bit words, add s mod 2^128, and serialize LE.',
    '  let f = 0;',
    '  for (let i = 0; i < 4; i++) {',
    `    const oi = i === 0 ? ${repack[0]} : i === 1 ? ${repack[1]} : i === 2 ? ${repack[2]} : ${repack[3]};`,
    '    f = oi + pad[i] + Math.floor(f * INV_32);',
    '    const w = f | 0;',
    '    out[off + i * 4] = w; out[off + i * 4 + 1] = w >>> 8;',
    '    out[off + i * 4 + 2] = w >>> 16; out[off + i * 4 + 3] = w >>> 24;',
    '  }',
    '}',
  ];
  return lines.join('\n');
}

export function generate() {
  return [
    START,
    '// Generated by test/misc/unrolled-poly1305.js from RFC 8439. Do not edit by hand.',
    genInitR2(),
    '',
    genBlocks2Way(),
    '',
    genStep1(),
    '',
    genInitKey(),
    '',
    genFinalize(),
    END,
  ].join('\n');
}

export function checkSource() {
  verifyMath();
  const generated = generate();
  const target = new URL('../../src/_poly1305.ts', import.meta.url);
  const source = readFileSync(target, 'utf8');
  const start = source.indexOf(START);
  const end = source.indexOf(END, start);
  assert.notEqual(start, -1, `missing source marker: ${START}`);
  assert.notEqual(end, -1, `missing source marker: ${END}`);
  assert.equal(source.slice(start, end + END.length), generated);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  if (process.argv[2] === '--check') {
    checkSource();
    console.log('src/_poly1305.ts 6x22-bit field kernels match generator');
  } else {
    verifyMath();
    const generated = generate();
    const target = new URL('../../src/_poly1305.ts', import.meta.url);
    if (process.argv[2] === '--write') {
      const source = readFileSync(target, 'utf8');
      const start = source.indexOf(START);
      const end = source.indexOf(END, start);
      assert.notEqual(start, -1, `missing source marker: ${START}`);
      assert.notEqual(end, -1, `missing source marker: ${END}`);
      writeFileSync(target, source.slice(0, start) + generated + source.slice(end + END.length));
      console.log('updated src/_poly1305.ts 6x22-bit field kernels');
    } else if (process.argv.length === 2) {
      console.log(generated);
    } else {
      console.error('Usage: node test/misc/unrolled-poly1305.js [--check|--write]');
      process.exitCode = 1;
    }
  }
}
