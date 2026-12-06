# misc

Miscellaneous items that can be useful when developing or testing.

`micro-aes.ts` and `micro-ciphers.ts` provide compact, loop-based reference implementations for
auditability; tests keep them aligned with production code.

`unrolled-poly1305.js` generates the 6x22-bit Poly1305 field kernels in `src/_poly1305.ts`
(`_polyInitR2`, `_polyBlocks2Way`, `_polyStep1`, `_polyInitKey`, `_polyFinalize`), deriving all
bit-slicing, RFC 8439 §2.5.1 clamping, modular convolution modulo `2^132 - 20 = 4(2^130 - 5)`,
and two-stage carry reduction from spec constants. It also independently verifies worst-case
float64 (`< 2^53`) and int32 (`< 2^31`) bounds and bit-repacking roundtrips; run it with
`--check` to ensure the generator and `src/_poly1305.ts` stay in sync, or `--write` to regenerate.

`unrolled-aes.js` generates the universal flat-loop AES-CTR (`ctrChunkR12Univ`, 256-block
Round-1/2 counter-cached BE/LE) and AES-CBC (`cbcEncLoop`, `cbcDecLoop`) kernels in `src/aes.ts`
directly from FIPS 197 ShiftRows / InvShiftRows permutations. It independently cross-checks every
generated kernel and the equivalent-inverse key-schedule identity against a textbook byte-level
FIPS 197 AES reference across AES-128, AES-192, and AES-256; run it with `--check` to ensure the
generator and `src/aes.ts` stay in sync, or `--write` to regenerate.
