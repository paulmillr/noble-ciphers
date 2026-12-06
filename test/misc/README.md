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
