import { describe, it } from '@paulmillr/jsbt/test.js';
import { deepStrictEqual as eql, throws } from 'node:assert';
import { Buffer } from 'node:buffer';
import { rngAesCtrDrbg128, rngAesCtrDrbg256 } from '../src/aes.ts';
import { rngChacha20, rngChacha8 } from '../src/chacha.ts';
import { hexToBytes } from '../src/utils.ts';
import { json, jsonGZ } from './utils.ts';

const AVCP_VECTORS = jsonGZ('./vectors/acvp-vectors/acvp/ctrDRBG-1.0/internalProjection.json.gz'); // AES-CTR-DRBG

/**
 * Cryptographically Secure PRNG (CSPRNG) Notes
 *
 * 1. Forward Secrecy
 *    - If an attacker obtains the internal state, they should NOT be able to reconstruct
 *      previously generated values (important for long-running processes).
 *    - Hash-based PRNGs generally only allow predicting future outputs.
 *    - Counter-based ciphers (e.g. AES-CTR) allow recovering past and future values if the key
 *      and counter are known.
 *      • Mitigation: periodic re-keying (e.g. AES-CTR DRBG).
 *      • Reference: [Re-keying in AES-CTR DRBG](https://blog.cr.yp.to/20170723-random.html)
 *    - KeccakPRNG supports a “forget” operation, but this is Keccak-specific:
 *      • Invertibility if state is leaked: [Inverting Keccak-f](https://red0xff.github.io/posts/inverting_keccak_f/)
 *      • Equivalent to XOR’ing in zero entropy, which would not erase state in other designs.
 *
 * 2. Entropy Injection
 *    - Breaking pure determinism is required to prevent unbounded prediction.
 *    - Without fresh entropy, a PRNG degenerates into an XOF hash function.
 *
 * 3. Consistent Read Sizes
 *    - Desirable that read(2) || read(2) === read(4) for test reproducibility.
 *    - AES-CTR DRBG does not guarantee this by default.
 *      • Can be patched via an internal buffer for leftover bytes, but this diverges
 *        from other implementations.
 *
 * 4. Variable-Size Seed / Entropy Support
 *    - Nice to have, but not universally supported.
 *
 * Possible Use Cases
 * -----------------
 * - Testing: generate non-deterministic data + test vectors.
 * - Hardening: improve a biased or faulty random source (e.g. hardware faults).
 *   • Requires entropy injection.
 * - Performance: faster than environment’s randomBytes for high-throughput use.
 * - Auditing: encrypt & record seed to replay outputs exactly.
 *
 * ChaCha20-Based PRNG Landscape
 * -----------------------------
 * There is no single ChaCha20 PRNG standard—numerous incompatible implementations exist:
 *
 *  • [Linux kernel random.c](https://github.com/torvalds/linux/blob/aaf724ed69264719550ec4f194d3ab17b886af9a/drivers/char/random.c)
 *    – ChaCha + BLAKE2 hybrid, no tests, tightly coupled to kernel entropy.
 *
 *  • [OpenBSD arc4random.c](http://bxr.su/OpenBSD/lib/libc/crypt/arc4random.c)
 *    – Clean structure, no tests, unpredictable re-key interval.
 *
 *  • [LibTomCrypt prngs/chacha20.c](https://github.com/libtom/libtomcrypt/blob/develop/src/prngs/chacha20.c)
 *    – Single test, reasonable behavior; used in libtomcrypt.
 *
 *  • [RustCrypto RNG](https://github.com/RustCrypto/stream-ciphers/blob/master/chacha20/src/rng.rs)
 *    – Widely used in Rust; no entropy injection, complex multi-stream logic,
 *      inconsistent read-size behavior.
 *
 *  • [libsodium deterministic randombytes](https://github.com/jedisct1/libsodium/blob/master/src/libsodium/randombytes/randombytes_buf_deterministic)
 *    – Essentially a single-use ChaCha20; no reseeding, nonce = library name.
 *
 *  • [libsodium internal random](https://github.com/jedisct1/libsodium/blob/master/src/libsodium/randombytes/internal/randombytes_internal_random.c)
 *    – Untestable, seeds with current time.
 *
 *  • [Supercop knownrandombytes](https://github.com/jedisct1/supercop/blob/master/knownrandombytes/knownrandombytes.c)
 *    – Generates a large chunk, then uses first 32 bytes as next key.
 *
 *  • [chacha20_drng (smuellerDD)](https://github.com/smuellerDD/chacha20_drng/blob/master/chacha20_drng.c)
 *    – Tests & entropy injection; reseeds every 600 s—breaks determinism.
 *
 *  • [nanorand-rs chacha.rs](https://github.com/Absolucy/nanorand-rs/blob/main/src/rand/chacha.rs)
 *    – Tests; reseed wipes state, no injection.
 *
 * Conclusion
 * ----------
 * Implementing a secure, interoperable ChaCha20 PRNG is surprisingly complex and fragmented.
 * For production use, prefer:
 *    • KeccakPRNG
 *    • NIST-approved hash-based DRBGs
 * Unless you only need a PRNG for testing purposes.
 */

describe('PRNG', () => {
  it('documents unsupported CTR_DRBG vector groups', () => {
    let derivationFunction = 0;
    let aes192 = 0;
    for (const group of AVCP_VECTORS.testGroups) {
      if (group.derFunc) derivationFunction += group.tests.length;
      else if (group.mode === 'AES-192') aes192 += group.tests.length;
    }
    // The public API implements AES-128/256 CTR_DRBG without a derivation function.
    // Keep unsupported vector coverage visible so new modes cannot be added silently.
    eql({ derivationFunction, aes192 }, { derivationFunction: 120, aes192: 30 });
  });
  it('AES', () => {
    for (const g of AVCP_VECTORS.testGroups) {
      if (g.derFunc) continue; // Unsupported: public factories implement no-DF mode only.
      if (!g.mode.startsWith('AES-')) continue;
      const bits = +g.mode.slice(4);
      for (const t of g.tests) {
        if (bits === 192) continue; // Unsupported: there is no AES-192 DRBG factory.
        let fn = bits === 128 ? rngAesCtrDrbg128 : rngAesCtrDrbg256;
        const drbg = fn(hexToBytes(t.entropyInput), hexToBytes(t.persoString));
        let lastVal;
        for (const i of t.otherInput) {
          if (i.intendedUse === 'reSeed') {
            drbg.addEntropy(hexToBytes(i.entropyInput), hexToBytes(i.additionalInput));
          } else if (i.intendedUse === 'generate') {
            if (g.predResistance) {
              drbg.addEntropy(hexToBytes(i.entropyInput), hexToBytes(i.additionalInput));
              lastVal = drbg.randomBytes(g.returnedBitsLen / 8);
            } else lastVal = drbg.randomBytes(g.returnedBitsLen / 8, hexToBytes(i.additionalInput));
          } else {
            throw new Error('unknown op');
          }
        }
        eql(lastVal, hexToBytes(t.returnedBits));
      }
    }
  });
  it('AES additional input is bounded by state width', () => {
    const drbg128 = rngAesCtrDrbg128(new Uint8Array(32));
    const drbg256 = rngAesCtrDrbg256(new Uint8Array(48));
    drbg128.randomBytes(16, new Uint8Array(32));
    drbg128.addEntropy(new Uint8Array(32), new Uint8Array(32));
    drbg256.randomBytes(16, new Uint8Array(48));
    drbg256.addEntropy(new Uint8Array(48), new Uint8Array(48));
    throws(() => drbg128.randomBytes(16, new Uint8Array(33)));
    throws(() => drbg128.addEntropy(new Uint8Array(32), new Uint8Array(33)));
    throws(() => drbg256.randomBytes(16, new Uint8Array(49)));
    throws(() => drbg256.addEntropy(new Uint8Array(48), new Uint8Array(49)));
  });
  it('AES preserves Buffer entropy when instantiating and reseeding', () => {
    for (const [create, len] of [
      [rngAesCtrDrbg128, 32],
      [rngAesCtrDrbg256, 48],
    ] as const) {
      const expected = Uint8Array.from({ length: len }, (_, i) => i + 1);
      const seed = Buffer.from(expected);
      const info = Uint8Array.of(0xff);
      const reference = create(expected, info);
      const drbg = create(seed, info);
      eql(Uint8Array.from(seed), expected);
      eql(drbg.randomBytes(17), reference.randomBytes(17));
      drbg.addEntropy(seed, info);
      reference.addEntropy(expected, info);
      eql(Uint8Array.from(seed), expected);
      eql(drbg.randomBytes(17), reference.randomBytes(17));
    }
  });
  it('AES treats empty additional input as absent', () => {
    // NIST CAVP CTR_DRBG.rsp, AES-128 no df, no reseed, AdditionalInputLen = 0, COUNT = 0.
    const seed = hexToBytes('ce50f33da5d4c1d3d4004eb35244b7f2cd7f2e5076fbf6780a7ff634b249a5fc');
    const returnedBits = hexToBytes(
      '6545c0529d372443b392ceb3ae3a99a30f963eaf313280f1d1a1e87f9db373d3' +
        '61e75d18018266499cccd64d9bbb8de0185f213383080faddec46bae1f784e5a'
    );
    for (const info of [undefined, new Uint8Array(0)]) {
      const drbg = rngAesCtrDrbg128(seed);
      drbg.randomBytes(64, info);
      eql(drbg.randomBytes(64, info), returnedBits);
    }
  });
  it('AES DRBG info/personalization accepts only undefined or Uint8Array', () => {
    for (const [create, len] of [
      [rngAesCtrDrbg128, 32],
      [rngAesCtrDrbg256, 48],
    ] as const) {
      const seed = new Uint8Array(len).fill(7);
      const reference = create(seed);
      const drbg = create(seed, new Uint8Array(0));
      for (const bad of [null, 0, '', false, 'x', [], {}]) {
        throws(() => (create as any)(seed, bad), TypeError);
        throws(() => drbg.randomBytes(16, bad as any), TypeError);
        throws(() => drbg.addEntropy(seed, bad as any), TypeError);
      }
      // Rejected calls do not change state; empty Uint8Array keeps "no additional input" output.
      eql(drbg.randomBytes(32, new Uint8Array(0)), reference.randomBytes(32));
      drbg.addEntropy(seed, new Uint8Array(0));
      reference.addEntropy(seed);
      eql(drbg.randomBytes(32), reference.randomBytes(32));
      throws(() => drbg.randomBytes(16, new Uint8Array(len + 17)), RangeError);
    }
  });
  it('AES permits a generate call when reseed_counter equals 2^48', () => {
    const drbg = rngAesCtrDrbg128(new Uint8Array(32)) as ReturnType<typeof rngAesCtrDrbg128> & {
      reseedCnt: number;
    };
    drbg.reseedCnt = 2 ** 48;
    eql(drbg.randomBytes(16).length, 16);
  });
  it('AES rejects generate requests above 2^19 bits', () => {
    const drbg = rngAesCtrDrbg128(new Uint8Array(32));
    throws(() => drbg.randomBytes(65537), RangeError);
  });
  it('randomBytes requires a non-negative safe integer length', () => {
    const generators = [
      rngChacha20(Uint8Array.from({ length: 40 }, (_, i) => i + 1)),
      rngChacha8(Uint8Array.from({ length: 44 }, (_, i) => i + 1)),
      rngAesCtrDrbg128(Uint8Array.from({ length: 32 }, (_, i) => i + 1)),
      rngAesCtrDrbg256(Uint8Array.from({ length: 48 }, (_, i) => i + 1)),
    ];
    for (const prg of generators) {
      for (const bad of ['8', null, undefined, 8n, true])
        throws(() => prg.randomBytes(bad as any), TypeError);
      for (const bad of [-1, 1.5, NaN, Infinity, 2 ** 53])
        throws(() => prg.randomBytes(bad), RangeError);
      eql(prg.randomBytes(0).length, 0);
    }
  });
  // Compatible with: https://github.com/libtom/libtomcrypt/blob/develop/src/prngs/chacha20.c
  // Features:
  // - entropy injection
  // - variable seed/entropy length
  // - no forward secrecy by default (==no re-key)
  // - read(2)||read(2) === read(4)
  it('ChaCha20', () => {
    const ent = new Uint8Array([
      0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
      0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e,
      0x1f, 0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d,
      0x2e, 0x2f, 0x30, 0x31, 0x32,
    ]);
    const t1 = new Uint8Array([0x59, 0xb2, 0x26, 0x95, 0x2b, 0x01, 0x8f, 0x05, 0xbe, 0xd8]);
    const t2 = new Uint8Array([0x47, 0xc9, 0x0d, 0x03, 0xe4, 0x75, 0x34, 0x27, 0xbd, 0xde]);
    const t3 = new Uint8Array([0xbc, 0xfa, 0xef, 0x59, 0x37, 0x7f, 0x1a, 0x91, 0x1a, 0xa6]);
    const prng = rngChacha20(ent);
    eql(prng.randomBytes(10), t1, 't1');
    prng.randomBytes(500); // skip(500)
    prng.addEntropy(ent); // rekey
    prng.randomBytes(500); // skip(500)
    const clone = prng.clone();
    prng.randomBytes(500); // skip(500)
    eql(prng.randomBytes(10), t2, 't2');
    clone.randomBytes(500); // skip(500)
    eql(clone.randomBytes(10), t3, 't3');
  });
  it('ChaCha20 preflights oversized reads before consuming keystream', () => {
    const seed = Uint8Array.from({ length: 40 }, (_, i) => i + 1);
    const create = () => rngChacha20(seed) as ReturnType<typeof rngChacha20> & { ctr: number };
    const ok = create();
    ok.ctr = 0xfffffffe;
    const first = ok.randomBytes(64);
    const broken = create();
    broken.ctr = 0xfffffffe;
    throws(() => broken.randomBytes(128));
    eql(broken.ctr, 0xfffffffe);
    eql(broken.randomBytes(64), first);
  });
  it('rejected addEntropy leaves PRG state unchanged', () => {
    const expectRejectedAddEntropyStable = (
      create: () => {
        addEntropy: (...args: any[]) => void;
        randomBytes: (len: number) => Uint8Array;
      },
      fail: (prg: { addEntropy: (...args: any[]) => void }) => void
    ) => {
      const control = create();
      const broken = create();
      broken.randomBytes(17);
      control.randomBytes(17);
      fail(broken);
      eql(broken.randomBytes(64), control.randomBytes(64));
    };
    const createChaCha20 = () => rngChacha20(Uint8Array.from({ length: 40 }, (_, i) => i + 1));
    const createChaCha8 = () => rngChacha8(Uint8Array.from({ length: 44 }, (_, i) => i + 1));
    const createAes128 = () => rngAesCtrDrbg128(Uint8Array.from({ length: 32 }, (_, i) => i + 1));
    const createAes256 = () => rngAesCtrDrbg256(Uint8Array.from({ length: 48 }, (_, i) => i + 1));

    expectRejectedAddEntropyStable(createChaCha20, (prg) =>
      throws(() => prg.addEntropy(new Uint8Array(0)), /entropy required/)
    );
    expectRejectedAddEntropyStable(createChaCha8, (prg) =>
      throws(() => prg.addEntropy(new Uint8Array(0)), /entropy required/)
    );
    expectRejectedAddEntropyStable(createAes128, (prg) =>
      throws(() => prg.addEntropy(new Uint8Array(31)), /expected Uint8Array of length 32/)
    );
    expectRejectedAddEntropyStable(createAes256, (prg) =>
      throws(() => prg.addEntropy(new Uint8Array(48), new Uint8Array(49)), {
        name: 'RangeError',
        message: /info length is too big/,
      })
    );
  });
  it('ChaCha rejects personalization and additional input before changing state', () => {
    const seed = Uint8Array.of(1, 2, 3, 4);
    for (const create of [rngChacha8, rngChacha20]) {
      const [reference] = [seed].map(create);
      const prg = create(seed);
      for (const info of [new Uint8Array(0), Uint8Array.of(1)]) {
        throws(() => (create as any)(seed, info), {
          name: 'TypeError',
          message: /personalization not supported/,
        });
        throws(() => (prg as any).addEntropy(seed, info), {
          name: 'TypeError',
          message: /info not supported/,
        });
        throws(() => (prg as any).randomBytes(8, info), {
          name: 'TypeError',
          message: /info not supported/,
        });
      }
      eql(prg.randomBytes(64), reference.randomBytes(64));
    }
  });
  it('clean destroys ChaCha generators', () => {
    const generators = [
      rngChacha20(Uint8Array.from({ length: 40 }, (_, i) => i + 1)),
      rngChacha8(Uint8Array.from({ length: 44 }, (_, i) => i + 1)),
    ];
    for (const prg of generators) {
      // Leave a partially consumed block buffered before wiping it. Previously clean() reset the
      // cursor to the start of that zeroed buffer, so randomBytes() returned literal zero bytes.
      prg.randomBytes(17);
      prg.clean();
      prg.clean(); // Cleanup remains idempotent.
      throws(() => prg.randomBytes(1), /destroyed/);
      throws(() => prg.addEntropy(new Uint8Array([1])), /destroyed/);
      throws(() => prg.clone(), /destroyed/);
    }
  });
  it('clean destroys AES-CTR DRBG generators', () => {
    const generators = [
      {
        drbg: rngAesCtrDrbg128(Uint8Array.from({ length: 32 }, (_, i) => i + 1)),
        entropy: new Uint8Array(32),
      },
      {
        drbg: rngAesCtrDrbg256(Uint8Array.from({ length: 48 }, (_, i) => i + 1)),
        entropy: new Uint8Array(48),
      },
    ];
    for (const { drbg, entropy } of generators) {
      drbg.randomBytes(17);
      drbg.clean();
      drbg.clean(); // Cleanup remains idempotent.
      throws(() => drbg.randomBytes(1), /destroyed/);
      throws(() => drbg.addEntropy(entropy), /destroyed/);
    }
  });
});

it.runWhen(import.meta.url);
