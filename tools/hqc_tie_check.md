# Check: how does the HQC library break ties?

Trenza-AV uses HQC through `pqcrypto` 1.0.0, which embeds the Rust crate
`backbone-hqc` 0.2.0. This file records how its inner decoder resolves an
exact tie, and how to repeat the check. See `SPEC.md`, sections 3 and 10.

## Result (16 December 2026)

The inner decoder (`src/reed_muller.rs`, function `find_peaks`) replaces the
current peak only when a later value is strictly larger. On an exact tie it
keeps the **lowest index**. When the byte that was sent has the higher index,
it loses the tie and the block decodes to the other byte.

```
tie between 0x05 and 0x23 (distance 32 per copy): decoder returned 0x05, lowest index is 0x05
tie between 0x23 and 0x05 (distance 32 per copy): decoder returned 0x05, lowest index is 0x05
tie between 0x11 and 0x7e (distance 32 per copy): decoder returned 0x11, lowest index is 0x11
tie between 0x85 and 0x23 (distance 32 per copy): decoder returned 0x85, lowest index is 0x85
tie between 0x05 and 0xa3 (distance 32 per copy): decoder returned 0x05, lowest index is 0x05
tie between 0xc1 and 0xfe (distance 32 per copy): decoder returned 0xc1, lowest index is 0xc1
```

In each line the first byte is the one that was encoded. The index is the low
7 bits of the byte.

## Limits of this check

- It was run on the published source of the crate, version 0.2.0, the version
  whose file paths appear in the library binary. The binary itself was not
  rebuilt or compared.
- It covers the tie rule only. It says nothing about the failure rate.
- It was run with the HQC-128 parameters of the crate (three copies per
  block). The peak search is the same function for every parameter set.

## How to repeat it

1. Download and unpack the crate:
   `https://static.crates.io/crates/backbone-hqc/backbone-hqc-0.2.0.crate`
   (a gzip-compressed tar archive).
2. In `src/reed_muller.rs`, paste the test below inside `mod tests`.
3. Run `cargo test --locked --lib trenza_two_way -- --nocapture`.

The test builds, for several pairs of bytes, a received word at the same
distance from the two codewords and farther from every other one. It confirms
that by comparing against all 256 codewords, runs the crate's decoder, and
checks which byte comes out.

```rust
    /// Added for Trenza-AV (not part of the crate): which codeword wins an
    /// exact two-way tie in the inner decoder?
    #[test]
    fn trenza_two_way_tie_goes_to_the_lowest_index() {
        extern crate std;
        use std::vec::Vec;

        fn cw(byte: u8) -> [u64; 2] {
            let mut c = [0u64; 2];
            encode_byte(&mut c, byte);
            c
        }
        fn dist(x: &[u64; 2], y: &[u64; 2]) -> u32 {
            (x[0] ^ y[0]).count_ones() + (x[1] ^ y[1]).count_ones()
        }

        let pairs: [(u8, u8); 6] = [
            (0x05, 0x23),
            (0x23, 0x05),
            (0x11, 0x7e),
            (0x85, 0x23),
            (0x05, 0xa3),
            (0xc1, 0xfe),
        ];
        let mut checked = 0;
        for (a, b) in pairs {
            let ca = cw(a);
            let cb = cw(b);
            let diff = [ca[0] ^ cb[0], ca[1] ^ cb[1]];
            let pos: Vec<usize> = (0..128usize)
                .filter(|i| (diff[i / 64] >> (i % 64)) & 1 == 1)
                .collect();
            assert_eq!(pos.len(), 64);

            for shift in 0..64usize {
                // 32 of the 64 differing positions: 31 in a row, skip one, one more.
                let mut e = [0u64; 2];
                for k in 0..31usize {
                    let p = pos[(shift + k) % 64];
                    e[p / 64] |= 1u64 << (p % 64);
                }
                let p = pos[(shift + 32) % 64];
                e[p / 64] |= 1u64 << (p % 64);
                let word = [ca[0] ^ e[0], ca[1] ^ e[1]];

                let mut nearest: Vec<u8> = Vec::new();
                let mut best = u32::MAX;
                for byte in 0..=255u8 {
                    let d = dist(&word, &cw(byte));
                    if d < best {
                        best = d;
                        nearest.clear();
                    }
                    if d == best {
                        nearest.push(byte);
                    }
                }
                if !(best == 32 && nearest.len() == 2) {
                    continue;
                }
                assert!(nearest.contains(&a) && nearest.contains(&b));

                // Full HQC-128 codeword: 46 blocks, each RM word repeated 3 times.
                let mut msg = [0u8; 46];
                msg[0] = a;
                let mut enc = [0u64; 276];
                encode::<Hqc128>(&mut enc, &msg);
                for copy in 0..3usize {
                    enc[2 * copy] ^= e[0];
                    enc[2 * copy + 1] ^= e[1];
                }
                let mut dec = [0u8; 46];
                decode::<Hqc128>(&mut dec, &enc);

                let lowest = if (a & 0x7f) < (b & 0x7f) { a } else { b };
                std::println!(
                    "tie between {:#04x} and {:#04x} (distance {} per copy): decoder returned {:#04x}, lowest index is {:#04x}",
                    a, b, best, dec[0], lowest
                );
                assert_eq!(dec[0], lowest, "tie not resolved to the lowest index");
                checked += 1;
                break;
            }
        }
        assert_eq!(checked, pairs.len(), "no exact two-way tie found for some pair");
    }
```
