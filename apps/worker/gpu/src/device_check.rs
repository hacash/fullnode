//! Check device results against the CPU implementation.

use super::{digest, Device, Filter, CHECK_BATCH};
use anyhow::{ensure, Result};

impl Device {
    pub(super) fn verify(&mut self, full: bool) -> Result<()> {
        let mut seen = 0u16;
        let mut checked = 0;
        for len in [89, 61, 93] {
            let mut input: Vec<_> = (0..len).map(|i| (i * 7 + 3) as u8).collect();
            let first = if len == 89 {
                u32::MAX as u64 - 128
            } else {
                u64::MAX - 128
            };
            let rounds: &[u32] = if full {
                &[
                    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 33, 2048,
                ]
            } else {
                &[1, 16]
            };
            for &r in rounds {
                let total = if r == 2048 {
                    3
                } else if full {
                    521
                } else {
                    97
                };
                if full {
                    // Vary non-nonce bytes between launches, including the last message byte.
                    input[0] = r as u8;
                    input[len - 1] = self.global as u8;
                }
                let mut pos = 0;
                while pos < total {
                    let n = self.capacity().min(total - pos).min(CHECK_BATCH);
                    let start = first.wrapping_add(pos as u64);
                    let filter = if len == 89 {
                        Filter::Block([255; 32])
                    } else {
                        Filter::Diamond(1)
                    };
                    self.prepare(&input, r, filter, 1)?;
                    self.launch(start, n)?;
                    let mut words = vec![0u32; n * 8];
                    // SAFETY: the lanes allocation always covers CHECK_BATCH hashes.
                    unsafe {
                        self.queue.enqueue_read_buffer(
                            &self.lanes,
                            super::CL_BLOCKING,
                            0,
                            &mut words,
                            &[],
                        )?;
                    }
                    let hashes = words.chunks_exact(8).map(digest).collect::<Vec<_>>();
                    for (i, actual) in hashes.iter().enumerate() {
                        let nonce = start.wrapping_add(i as u64).to_be_bytes();
                        if len == 89 {
                            input[79..83].copy_from_slice(&nonce[4..])
                        } else {
                            input[32..40].copy_from_slice(&nonce)
                        }
                        let seed = sys::calculate_hash(&input);
                        let branch = seed[28] & 15;
                        if r == 1 {
                            seen |= 1 << branch;
                        }
                        let expected = hacash_x16rs::x16rs_hash(r as i32, &seed);
                        ensure!(*actual==expected,"OpenCL mismatch len={len} rounds={r} branch={branch} index={} GPU={actual:02x?} CPU={expected:02x?}",pos+i);
                        checked += 1;
                    }
                    // Exercise the actual reduction and output ABI as well as the diagnostic path.
                    if len == 89 {
                        let (idx, &best) =
                            hashes.iter().enumerate().min_by_key(|(_, h)| *h).unwrap();
                        let sample = self.search(&input, start, r, n, Filter::Block(best))?;
                        ensure!(
                            sample.best == best && sample.hits == [idx as u32],
                            "PoW minimum or inclusive target mismatch"
                        );
                        let mut below = best;
                        if let Some(i) = below.iter().rposition(|b| *b != 0) {
                            below[i] -= 1;
                            below[i + 1..].fill(255);
                            let miss = self.search(&input, start, r, n, Filter::Block(below))?;
                            ensure!(
                                miss.best == best && miss.hits.is_empty(),
                                "PoW target mismatch"
                            );
                        }
                    } else {
                        let mut hits = vec![];
                        let mut best = hashes[0];
                        let mut score = 0;
                        for (idx, &hash) in hashes.iter().enumerate() {
                            let mut base = 13;
                            let mut digits = [0; 16];
                            for (digit, pair) in digits.iter_mut().zip(hash.chunks_exact(2)) {
                                *digit = base * u32::from(pair[0]) * u32::from(pair[1]) % 17;
                                base = if *digit == 0 { 13 } else { *digit };
                            }
                            let zeros = digits.iter().take_while(|&&d| d == 0).count();
                            if zeros > score {
                                best = hash;
                                score = zeros;
                            }
                            if zeros == 10 && !digits[10..].contains(&0) {
                                hits.push(idx as u32)
                            }
                        }
                        let sample = self.search(&input, start, r, n, filter)?;
                        ensure!(
                            sample.best == best && sample.hits == hits,
                            "HACD reduction or filter mismatch"
                        );
                    }
                    pos += n;
                }
            }
        }
        ensure!(seen == u16::MAX, "incomplete X16RS coverage");
        eprintln!("{} verified {checked} hashes, 16 branches", self.name);
        Ok(())
    }
}
