import { describe, it } from '@paulmillr/jsbt/test.js';
import { deepStrictEqual as eql, throws } from 'node:assert';
import { __TESTS, BinaryFF1, FF1 } from '../src/ff1.ts';
import { hexToBytes, json } from './utils.ts';

const fromHex = (hex) => {
  return hex ? hexToBytes(hex) : Uint8Array.from([]);
};

// NIST Vectors: https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Standards-and-Guidelines/documents/examples/FF1samples.pdf
const VECTORS = [
  // AES-128
  {
    // key: fromHex('2B 7E 15 16 28 AE D2 A6 AB F7 15 88 09 CF 4F 3C'),
    key: fromHex('2B7E151628AED2A6ABF7158809CF4F3C'),
    radix: 10,
    tweak: Uint8Array.of(),
    PT: '0123456789',
    X: [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    CT: '2433477484',
    AB: [2, 4, 3, 3, 4, 7, 7, 4, 8, 4],
  },
  {
    key: fromHex('2B7E151628AED2A6ABF7158809CF4F3C'),
    radix: 10,
    tweak: fromHex('39383736353433323130'),
    PT: '0123456789',
    X: [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    CT: '6124200773',
    AB: [6, 1, 2, 4, 2, 0, 0, 7, 7, 3],
  },
  {
    key: fromHex('2B7E151628AED2A6ABF7158809CF4F3C'),
    radix: 36,
    tweak: fromHex('3737373770717273373737'),
    PT: '0123456789abcdefghi',
    X: [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18],
    CT: 'a9tv40mll9kdu509eum',
    AB: [10, 9, 29, 31, 4, 0, 22, 21, 21, 9, 20, 13, 30, 5, 0, 9, 14, 30, 22],
  },
  // AES-192 (FF1samples.pdf samples 4-6)
  {
    key: fromHex('2B7E151628AED2A6ABF7158809CF4F3CEF4359D8D580AA4F'),
    radix: 10,
    tweak: Uint8Array.of(),
    PT: '0123456789',
    X: [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    CT: '2830668132',
    AB: [2, 8, 3, 0, 6, 6, 8, 1, 3, 2],
  },
  {
    key: fromHex('2B7E151628AED2A6ABF7158809CF4F3CEF4359D8D580AA4F'),
    radix: 10,
    tweak: fromHex('39383736353433323130'),
    PT: '0123456789',
    X: [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    CT: '2496655549',
    AB: [2, 4, 9, 6, 6, 5, 5, 5, 4, 9],
  },
  {
    key: fromHex('2B7E151628AED2A6ABF7158809CF4F3CEF4359D8D580AA4F'),
    radix: 36,
    tweak: fromHex('3737373770717273373737'),
    PT: '0123456789abcdefghi',
    X: [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18],
    CT: 'xbj3kv35jrawxv32ysr',
    AB: [33, 11, 19, 3, 20, 31, 3, 5, 19, 27, 10, 32, 33, 31, 3, 2, 34, 28, 27],
  },
  // AES-256
  {
    key: fromHex('2B7E151628AED2A6ABF7158809CF4F3CEF4359D8D580AA4F7F036D6F04FC6A94'),
    radix: 10,
    tweak: fromHex(''),
    PT: '0123456789',
    X: [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    CT: '6657667009',
    AB: [6, 6, 5, 7, 6, 6, 7, 0, 0, 9],
  },
  {
    key: fromHex('2B7E151628AED2A6ABF7158809CF4F3CEF4359D8D580AA4F7F036D6F04FC6A94'),
    radix: 10,
    tweak: fromHex('39383736353433323130'),
    PT: '0123456789',
    X: [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    CT: '1001623463',
    AB: [1, 0, 0, 1, 6, 2, 3, 4, 6, 3],
  },
  {
    key: fromHex('2B7E151628AED2A6ABF7158809CF4F3CEF4359D8D580AA4F7F036D6F04FC6A94'),
    radix: 36,
    tweak: fromHex('3737373770717273373737'),
    PT: '0123456789abcdefghi',
    X: [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18],
    CT: 'xs8a0azh2avyalyzuwd',
    AB: [33, 28, 8, 10, 0, 10, 35, 17, 2, 10, 31, 34, 10, 21, 34, 35, 30, 32, 13],
  },
];

describe('FF1', () => {
  it('FF1: simple test', () => {
    const bytes = new Uint8Array([
      156, 161, 238, 80, 84, 230, 40, 147, 212, 166, 85, 71, 189, 19, 216, 222, 239, 239, 247, 244,
      254, 223, 161, 182, 178, 156, 92, 134, 113, 32, 54, 74,
    ]);
    const ff1 = BinaryFF1(bytes);
    let res = ff1.encrypt([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    eql(res, new Uint8Array([59, 246, 250, 31, 131, 191, 69, 99, 200, 167, 19]));
  });

  for (let i = 0; i < VECTORS.length; i++) {
    const v = VECTORS[i];
    const ff1 = FF1(v.radix, v.key, v.tweak);
    it(`NIST vector (${i}): encrypt`, () => {
      eql(ff1.encrypt(v.X), v.AB);
    });
    it(`NIST vector (${i}): decrypt`, () => {
      eql(ff1.decrypt(v.AB), v.X);
    });
  }
  it('support high radices within the current 16-bit encoding bound', () => {
    for (const v of [
      {
        radix: 256,
        key: 'ad65778960d778c614e2673dee073acb',
        tweak: '4505f45a8fa30b90',
        msg: [138, 147],
        ct: [134, 221],
      },
      {
        radix: 65535,
        key: 'ad65778960d778c614e2673dee073acb',
        tweak: '4505f45a8fa30b90',
        msg: [8180, 50027],
        ct: [21511, 48399],
      },
    ]) {
      const ff1 = FF1(v.radix, fromHex(v.key), fromHex(v.tweak));
      eql(ff1.encrypt(v.msg), v.ct);
      eql(ff1.decrypt(v.ct), v.msg);
    }
  });

  it('calculates b with exact integer arithmetic', () => {
    eql(__TESTS.getFF1RadixBytes(2, 8), 1);
    eql(__TESTS.getFF1RadixBytes(2, 9), 2);
    eql(__TESTS.getFF1RadixBytes(256, 1), 1);
    eql(__TESTS.getFF1RadixBytes(256, 2), 2);
    // Floating point underallocates this valid SP 800-38G input by one byte.
    eql(Math.ceil(Math.ceil(680993 * Math.log2(29370)) / 8), 1263417);
    eql(__TESTS.getFF1RadixBytes(29370, 680993), 1263418);
  });

  it(`Binary FF1 encrypt`, () => {
    const BIN_VECTORS = json('./vectors/ff1.json').v;
    for (let i = 0; i < BIN_VECTORS.length; i++) {
      const v = BIN_VECTORS[i];
      const ff1 = BinaryFF1(fromHex(v.key));
      // minLen is 2 by spec
      if (v.data.length < 2) continue;
      const res = ff1.encrypt(fromHex(v.data));
      eql(res, fromHex(v.exp), i);
    }

    for (let i = 0; i < BIN_VECTORS.length; i++) {
      const v = BIN_VECTORS[i];
      const ff1 = BinaryFF1(fromHex(v.key));
      // minLen is 2 by spec
      if (v.data.length < 2) continue;
      const res = ff1.decrypt(fromHex(v.exp));
      eql(res, fromHex(v.data), i);
    }
  });

  it('preserves ciphertext for long decimal and binary numeral strings', () => {
    const key = fromHex('2b7e151628aed2a6abf7158809cf4f3c');
    const tweak = fromHex('39383736353433323130');
    const decimal = FF1(10, key, tweak);
    const digits = Array.from({ length: 130 }, (_, i) => (i * 7) % 10);
    const encryptedDigits = Array.from(
      '77129272758761213604762115016581645147075417626759537028173026369' +
        '81379510456393940245471691428757533206652741514048994525152293892',
      Number
    );
    eql(decimal.encrypt(digits), encryptedDigits);
    eql(decimal.decrypt(encryptedDigits), digits);

    const binary = BinaryFF1(key, tweak);
    const bytes = Uint8Array.from({ length: 100 }, (_, i) => i * 37);
    const encryptedBytes = fromHex(
      'af9377ee06ed906cd8dca06a07a71c7820a72a36c3dbf93ba37a59e9b89d7a9a' +
        'cdfe853b4defe4ec115fdf48b468e31dfe15e9334073983d1ac4caa0af2868f3' +
        '9a5c81481d4fab12b045bc1a9044c1b48907a0dd9a4d368853e79757df8254a0030d087f'
    );
    eql(binary.encrypt(bytes), encryptedBytes);
    eql(binary.decrypt(encryptedBytes), bytes);
    for (const len of [127, 128, 129, 130, 257]) {
      const ff1 = FF1(65535, key, tweak);
      const x = Array.from({ length: len }, (_, i) => (i * 1009) % 65535);
      eql(ff1.decrypt(ff1.encrypt(x)), x);
    }
  });

  it('rejects byte arguments after the input and accepts use as a map callback', () => {
    const key = new Uint8Array(16);
    const bytes = Uint8Array.of(1, 2, 3);
    function check<T>(cipher: { encrypt(x: T): T; decrypt(x: T): T }, data: T) {
      for (const fn of [cipher.encrypt, cipher.decrypt]) {
        throws(() => (fn as any)(data, bytes), {
          name: 'TypeError',
          message: /tweak.*output not supported/,
        });
        eql([data].map(fn), [fn(data)]);
      }
    }
    check(FF1(10, key), [1, 2, 3]);
    check(BinaryFF1(key), bytes);
  });

  it('checks the borrowed tweak length before encoding its four-byte field', () => {
    const key = new Uint8Array(16);
    const tweak = new Uint8Array(0);
    const digits = FF1(10, key, tweak);
    const binary = BinaryFF1(key, tweak);
    // Report the boundary length on the first read only, so a regression cannot allocate 4 GiB.
    let length: number;
    Object.defineProperty(tweak, 'length', {
      get() {
        const current = length;
        length = 0;
        return current;
      },
    });
    for (const method of ['encrypt', 'decrypt'] as const) {
      length = 2 ** 32;
      throws(() => digits[method]([1, 2, 3]), /tweak should be less than 4gb/);
      length = 2 ** 32;
      throws(() => binary[method](Uint8Array.of(1)), /tweak should be less than 4gb/);
    }
  });

  it('throw on wrong radix', () => {
    throws(() => FF1(1, new Uint8Array(16)).encrypt([1]));
  });
  it('enforce minLen: radix**minlen >= 100 and minlen >= 2', () => {
    const key = new Uint8Array(16);
    // radix 10: minLen 2
    throws(() => FF1(10, key).encrypt([1]));
    eql(FF1(10, key).decrypt(FF1(10, key).encrypt([1, 2])), [1, 2]);
    // radix 2: minLen 7 (2**7 = 128 >= 100)
    throws(() => FF1(2, key).encrypt([1, 0, 1, 0, 1, 0]));
    const bits7 = [1, 0, 1, 0, 1, 0, 1];
    eql(FF1(2, key).decrypt(FF1(2, key).encrypt(bits7)), bits7);
    // radix 65535: minLen 2 (65535**2 >= 100)
    throws(() => FF1(65535, key).encrypt([12345]));
  });
  it('reject digits outside the radix domain', () => {
    const ff1 = FF1(10, new Uint8Array(16));
    for (const x of [
      [10, 0],
      [-1, 2, 3],
      [1.5, 0],
    ]) {
      throws(() => ff1.encrypt(x));
      throws(() => ff1.decrypt(x));
    }
  });
});

it.runWhen(import.meta.url);
