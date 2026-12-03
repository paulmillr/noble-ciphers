import { describe, it } from '@paulmillr/jsbt/test.js';
import * as fc from '@paulmillr/jsbt/random.js';
import { deepStrictEqual as eql, throws } from 'node:assert';
import { pathToFileURL } from 'node:url';
import { runInNewContext } from 'node:vm';
import * as u from '../src/utils.ts';
import {
  bytesToHex,
  bytesToUtf8,
  concatBytes,
  getOutput,
  hexToBytes,
  overlapBytes,
  u64Lengths,
} from '../src/utils.ts';
import { TYPE_TEST, unalign } from './utils.ts';
const BT = { describe, it };

function hexa() {
  const items = '0123456789abcdef';
  return fc.integer({ min: 0, max: 15 }).map((n) => items[n]);
}
function hexaString(constraints = {}) {
  return fc.string({ ...constraints, unit: hexa() });
}

export function test({ describe, it } = BT) {
  describe('utils', () => {
    const staticHexVectors = [
      { bytes: Uint8Array.from([]), hex: '' },
      { bytes: Uint8Array.from([0xbe]), hex: 'be' },
      { bytes: Uint8Array.from([0xca, 0xfe]), hex: 'cafe' },
      { bytes: Uint8Array.from(new Array(1024).fill(0x69)), hex: '69'.repeat(1024) },
    ];
    it('hexToBytes', () => {
      for (let v of staticHexVectors) eql(hexToBytes(v.hex), v.bytes);
      for (let v of staticHexVectors) eql(hexToBytes(v.hex.toUpperCase()), v.bytes);
      for (let v of TYPE_TEST.hex) {
        throws(() => hexToBytes(v));
      }
      throws(() => hexToBytes(1 as any), TypeError);
      throws(() => hexToBytes('a'), RangeError);
      throws(() => hexToBytes('gg'), RangeError);
    });
    it('bytesToHex', () => {
      for (let v of staticHexVectors) eql(bytesToHex(v.bytes), v.hex);
      for (let v of TYPE_TEST.bytes) {
        throws(() => bytesToHex(v));
      }
    });
    it('bytesToHex encodes full and partial batches from an offset view', () => {
      const cycle = Uint8Array.from({ length: 256 }, (_, i) => i);
      const expected = Array.from(cycle, (byte) => byte.toString(16).padStart(2, '0')).join('');
      const data = new Uint8Array(1024 * 1024 + 1).subarray(1);
      for (let i = 0; i < data.length; i += cycle.length) data.set(cycle, i);
      for (const len of [0, 4095, 4096, 4097, 8193, data.length]) {
        eql(
          bytesToHex(data.subarray(0, len)),
          expected.repeat(Math.ceil(len / 256)).slice(0, 2 * len)
        );
      }
    });
    it('bytesToHex rejects detached byte arrays', () => {
      const data = Uint8Array.of(0xab, 0xcd);
      structuredClone(data.buffer, { transfer: [data.buffer] });
      throws(() => bytesToHex(data), TypeError);
    });
    it('hexToBytes <=> bytesToHex roundtrip', () =>
      fc.assert(
        fc.property(hexaString({ minLength: 2, maxLength: 64 }), (hex) => {
          if (hex.length % 2 !== 0) return;
          eql(hex, bytesToHex(hexToBytes(hex)));
          eql(hex, bytesToHex(hexToBytes(hex.toUpperCase())));
          if (typeof Buffer !== 'undefined')
            eql(hexToBytes(hex), Uint8Array.from(Buffer.from(hex, 'hex')));
        })
      ));
    it('concatBytes', () => {
      const a = 1;
      const b = 2;
      const c = 0xff;
      const aa = Uint8Array.from([a]);
      const bb = Uint8Array.from([b]);
      const cc = Uint8Array.from([c]);
      eql(concatBytes(), Uint8Array.of());
      eql(concatBytes(aa, bb), Uint8Array.from([a, b]));
      eql(concatBytes(aa, bb, cc), Uint8Array.from([a, b, c]));
      for (let v of TYPE_TEST.bytes)
        throws(() => {
          concatBytes(v);
        });
    });
    it('concatBytes random', () =>
      fc.assert(
        fc.property(fc.uint8Array(), fc.uint8Array(), fc.uint8Array(), (a, b, c) => {
          const expected = Uint8Array.from([...a, ...b, ...c]);
          eql(concatBytes(a.slice(), b.slice(), c.slice()), expected);
        })
      ));
    it('overlapBytes', () => {
      // Basic
      const buffer = new ArrayBuffer(20);
      const a = new Uint8Array(buffer, 0, 10); // Bytes 0-9
      const b = new Uint8Array(buffer, 5, 10); // Bytes 5-14
      const c = new Uint8Array(buffer, 10, 10); // Bytes 10-19
      const d = new Uint8Array(new ArrayBuffer(20), 0, 10); // Different buffer
      eql(overlapBytes(a, b), true);
      eql(overlapBytes(a, c), false);
      eql(overlapBytes(b, c), true);
      eql(overlapBytes(a, d), false);
      // Scan
      const res = [];
      const main = new Uint8Array(8 + 4); // 2byte + first + 2byte
      const first = main.subarray(2).subarray(0, 8);
      for (let i = 0; i < main.length; i++) {
        const second = main.subarray(i).subarray(0, 1); // one byte window
        eql(second, new Uint8Array(1));
        res.push(overlapBytes(first, second));
      }
      eql(res, [false, false, true, true, true, true, true, true, true, true, false, false]);
      const main2 = new Uint8Array(buffer, 5, 10); // main
      const inside = new Uint8Array(buffer, 6, 4); // left overlap
      const leftOverlap = new Uint8Array(buffer, 0, 6); // left overlap
      const rightOverlap = new Uint8Array(buffer, 9, 10); // right overlap
      const before = new Uint8Array(buffer, 0, 5); // before
      const after = new Uint8Array(buffer, 15, 5); // after

      eql(overlapBytes(before, main2), false);
      eql(overlapBytes(after, main2), false);
      eql(overlapBytes(leftOverlap, rightOverlap), false);

      eql(overlapBytes(main2, leftOverlap), true);
      eql(overlapBytes(main2, rightOverlap), true);
      eql(overlapBytes(main2, inside), true);

      const emptyInside = new Uint8Array(buffer, 6, 0);
      eql(overlapBytes(main2, emptyInside), false);
      eql(overlapBytes(emptyInside, main2), false);
    });
    it('bytesToUtf8', () => {
      eql(bytesToUtf8(new Uint8Array([97, 98, 99])), 'abc');
    });
    it('hexToNumber', () => {
      eql(u.hexToNumber(''), 0n);
      eql(u.hexToNumber('ff'), 255n);
      throws(() => u.hexToNumber(1 as any), TypeError);
    });
    it('numberToBytesBE', () => {
      eql(u.numberToBytesBE(1, 2), Uint8Array.of(0, 1));
      throws(() => u.numberToBytesBE('1' as any, 2), TypeError);
      throws(() => u.numberToBytesBE(true as any, 2), TypeError);
      throws(() => u.numberToBytesBE(1, '2' as any), TypeError);
      throws(() => u.numberToBytesBE(-1n, 1), /positive bigint expected, got -1/);
    });
    it('utf8ToBytes', () => {
      eql(u.utf8ToBytes('abc'), new Uint8Array([97, 98, 99]));
      throws(() => u.utf8ToBytes(1 as any), TypeError);
    });
    it('getOutput', () => {
      eql(getOutput(32), new Uint8Array(32));
      throws(() => getOutput(32, new Uint8Array(31)));
      throws(() => getOutput(32, new Uint8Array(33)));
      const t = new Uint8Array(33).subarray(1);
      throws(() => getOutput(32, t));
      eql(getOutput(32, t, false), new Uint8Array(32));
      if (typeof Buffer !== 'undefined') {
        const out = Buffer.alloc(32);
        eql(getOutput(32, out as any, false), out);
      }
      throws(() => getOutput(32, { length: 32, byteOffset: 0 } as any, false), TypeError);
      throws(() => getOutput(32, t, undefined), /aligned/); // undefined keeps the aligned default
      for (const bad of [0, 1, 'false', null, {}])
        throws(() => getOutput(32, undefined, bad as any), /onlyAligned.*expected boolean/);
      for (const bad of ['32', null, 32n, undefined])
        throws(() => getOutput(bad as any), TypeError);
      for (const bad of [-1, 1.5, NaN, Infinity]) throws(() => getOutput(bad), RangeError);
    });
    it('checkOpts', () => {
      eql(u.checkOpts({ a: 1 }, { a: 2 }), { a: 2 });
      throws(() => u.checkOpts({}, null as any), {
        name: 'TypeError',
        message: '"opts" expected object, got null',
      });
      for (const bad of [undefined, 1, 'x', true])
        throws(() => u.checkOpts({}, bad as any), /"opts" expected object, got type=/);
      for (const bad of [[], new Uint8Array(1), new DataView(new ArrayBuffer(1))])
        throws(() => u.checkOpts({}, bad as any), TypeError);
      // Unknown own enumerable keys are still merged.
      eql(u.checkOpts({ a: 1 }, { b: 2 } as any), { a: 1, b: 2 });
      const proto = Object.prototype as any;
      // (a) Object.prototype pollution of a known key is ignored; the default stays own.
      proto.a = 5;
      try {
        const res = u.checkOpts({ a: 1 }, {});
        eql(res, { a: 1 });
        eql(Object.prototype.hasOwnProperty.call(res, 'a'), true);
        eql(u.checkOpts({ a: 1 }, Object.create(null)), { a: 1 });
      } finally {
        delete proto.a;
      }
      // (b) Known keys inherited from any other prototype throw.
      throws(() => u.checkOpts({ a: 1 }, Object.create({ a: 2 })), {
        name: 'TypeError',
        message: '"a" option must be an own property',
      });
      // Unknown inherited keys are ignored (never copied), as with Object.assign.
      eql(u.checkOpts({ a: 1 }, Object.create({ b: 2 })), { a: 1 });
      // (c) class instance, (d) cross-realm object, (e) null-prototype object
      class Opts {
        a = 3;
      }
      eql(u.checkOpts({ a: 1 }, new Opts()), { a: 3 });
      eql(u.checkOpts({ a: 1 }, runInNewContext('({ a: 3 })')), { a: 3 });
      eql(u.checkOpts({ a: 1 }, Object.assign(Object.create(null), { a: 3 })), { a: 3 });
      eql(u.checkOpts({ a: 1 }, new Proxy({ a: 3 }, {})), { a: 3 });
      // Exotic built-ins are not empty option bags.
      for (const o of [
        new Date(),
        new Map(),
        new Set(),
        /x/,
        new Error('x'),
        Promise.resolve(),
        Object(1),
        Object('s'),
        new ArrayBuffer(1),
        (function () {
          return arguments;
        })(),
        runInNewContext('new Map()'),
      ])
        throws(() => u.checkOpts({ a: 1 }, o as any), TypeError);
      // Own "__proto__" would set the merged object's prototype through Object.assign.
      throws(() => u.checkOpts({ a: 1 }, JSON.parse('{"__proto__":{"a":2}}')), {
        name: 'TypeError',
        message: '"opts.__proto__" is not allowed',
      });
    });
    it('_getOwnOption', () => {
      eql(u._getOwnOption({ a: 1 }, 'a'), 1);
      eql(u._getOwnOption({}, 'a'), undefined);
      eql(u._getOwnOption(Object.create(null), 'a'), undefined);
      eql(
        u._getOwnOption(
          {
            get a() {
              return 2;
            },
          },
          'a'
        ),
        2
      );
      // Inherited Object.prototype members are treated as absent.
      eql(u._getOwnOption({}, 'toString'), undefined);
      const child = Object.create(Object.create({ a: 1 }));
      throws(() => u._getOwnOption(child, 'a'), TypeError);
    });
    it('u64Lengths', () => {
      eql(
        bytesToHex(u64Lengths(new Uint8Array(10).length, 0, true)),
        '00000000000000000a00000000000000'
      );
      eql(
        bytesToHex(u64Lengths(new Uint8Array(10).length, new Uint8Array(7).length, true)),
        '07000000000000000a00000000000000'
      );
      throws(() => u64Lengths('10' as any, 0, true), TypeError);
      throws(() => u64Lengths(10, '7' as any, true), TypeError);
    });
  });

  describe('assert', () => {
    it('abool', () => {
      eql(u.abool(true), true);
      throws(() => u.abool('1' as any), TypeError);
      throws(() => u.abool(1 as any), TypeError);
    });
    it('anumber', () => {
      eql(u.anumber(10), 10);
      throws(() => u.anumber(1.2), RangeError);
      throws(() => u.anumber('1' as any), TypeError);
      throws(() => u.anumber(true as any), TypeError);
      throws(() => u.anumber(NaN), RangeError);
    });
    it('abytes', () => {
      eql(u.abytes(new Uint8Array(0)), new Uint8Array(0));
      if (typeof Buffer !== 'undefined') eql(u.abytes(Buffer.alloc(10)), Buffer.alloc(10));
      eql(u.abytes(new Uint8Array(10)), new Uint8Array(10));
      u.abytes(new Uint8Array(11), 11, '11');
      u.abytes(new Uint8Array(12), 12, '12');
      throws(() => u.abytes('test' as any), TypeError);
      throws(() => u.abytes(new Uint8Array(10), 11, '11'), RangeError);
      throws(() => u.abytes(new Uint8Array(10), 12, '12'), RangeError);
    });
    it('aexists', () => {
      eql(u.aexists({}), undefined);
      throws(() => u.aexists({ destroyed: true }));
      eql(u.aexists({ finished: true }, false), undefined);
      eql(u.aexists({}, undefined), undefined);
      throws(() => u.aexists({ finished: true }), /digest\(\) was already called/);
      for (const bad of [null, 0, 1, '', 'true', {}])
        throws(() => u.aexists({}, bad as any), {
          name: 'TypeError',
          message: /"checkFinished" expected boolean/,
        });
    });
    it('aoutput', () => {
      eql(u.aoutput(new Uint8Array(10), { outputLen: 5 }), undefined);
      throws(() => u.aoutput(new Uint8Array(1), { outputLen: 5 }), RangeError);
    });
  });

  describe('utils etc', () => {
    it('wrapMacConstructor', () => {
      class Hash16 {
        blockLen = 7;
        outputLen = 3;
        finished = false;
        destroyed = false;

        constructor(key: Uint8Array) {
          if (key.length !== 16) throw new Error(`expected 16-byte key, got ${key.length}`);
        }
        update(_msg: Uint8Array): this {
          return this;
        }
        digestInto(out: Uint8Array): void {
          out.set([1, 2, 3]);
        }
        digest(): Uint8Array {
          return Uint8Array.from([1, 2, 3]);
        }
        destroy(): void {
          this.destroyed = true;
        }
      }

      const hash = u.wrapMacConstructor(16, (key) => new Hash16(key));
      eql(hash.outputLen, 3);
      eql(hash.blockLen, 7);
      eql(Array.from(hash(new Uint8Array([9]), new Uint8Array(16))), [1, 2, 3]);
    });
    it('complexOverlapBytes', () => {
      const buffer = new Uint8Array(10);
      const input = buffer.subarray(0, 4);
      throws(() => u.complexOverlapBytes(input, buffer.subarray(2, 6)), {
        name: 'RangeError',
        message: /complex overlap/,
      });
      // Exact in-place and output-before-input layouts do not overwrite unread input.
      eql(u.complexOverlapBytes(input, input), undefined);
      eql(u.complexOverlapBytes(buffer.subarray(2, 6), buffer.subarray(0, 4)), undefined);
      // Adjacent and unrelated views do not overlap.
      eql(u.complexOverlapBytes(input, buffer.subarray(4, 8)), undefined);
      eql(u.complexOverlapBytes(input, new Uint8Array(4)), undefined);
    });
    it('copyBytes', () => {
      const out = u.copyBytes(Uint8Array.of(1, 2, 3));
      eql(out, Uint8Array.of(1, 2, 3));
      if (typeof Buffer !== 'undefined') {
        const src = Buffer.from([1, 2, 3]);
        const copy = u.copyBytes(src as any);
        eql(copy, Uint8Array.of(1, 2, 3));
        copy[0] = 9;
        eql(src, Buffer.from([1, 2, 3]));
      }
      throws(() => u.copyBytes('ab' as any), TypeError);
      throws(() => u.copyBytes([257, -1, 2.9] as any), TypeError);
      throws(() => u.copyBytes(new Uint16Array([0x0102, 0x0304]) as any), TypeError);
      throws(() => u.copyBytes(new DataView(new ArrayBuffer(4)) as any), TypeError);
    });
    it('randomBytes', () => {
      eql(u.randomBytes(0).length, 0);
      throws(() => u.randomBytes(1.5 as any), RangeError);
      throws(() => u.randomBytes('2' as any), TypeError);
      throws(() => u.randomBytes(true as any), TypeError);
    });
    it('managedNonce does not wipe plaintext when wrapped encrypt aliases it', () => {
      const fn = ((_: Uint8Array, __: Uint8Array) => ({
        encrypt(plaintext: Uint8Array) {
          return plaintext;
        },
        decrypt(ciphertext: Uint8Array) {
          return ciphertext;
        },
      })) as any;
      fn.nonceLength = 2;
      const wrapped = u.managedNonce(fn, () => Uint8Array.of(9, 8));
      const key = Uint8Array.of(1, 2, 3, 4);
      const plaintext = Uint8Array.of(1, 2, 3);
      eql(wrapped(key).encrypt(plaintext), Uint8Array.of(9, 8, 1, 2, 3));
      eql(plaintext, Uint8Array.of(1, 2, 3));
    });
    it('unalign', () => {
      const arr = new Uint8Array([1, 2, 3]);
      for (let i = 0; i < 16; i++) {
        const tmp = unalign(arr, i);
        eql(tmp, arr);
        eql(tmp.byteOffset, i);
        // check that it doesn't modify original
        tmp[1] = 9;
        eql(tmp, new Uint8Array([1, 9, 3]));
        eql(arr, new Uint8Array([1, 2, 3]));
      }
    });
  });
}

if (import.meta.url === pathToFileURL(process.argv[1]).href) test();
it.runWhen(import.meta.url);
