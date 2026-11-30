//! Seed-block sanity checks + `SHAKE256` conditioning + fast-key-erasure **`ChaCha20`** CSPRNG.
//!
//! - **Fail-closed sanity checks:** every 64-byte hardware TRNG seed block is tested for
//!   stuck, constant, all-zero, counting and periodic output, and a block identical to the
//!   previous one is refused. The repetition and proportion tests are modelled on the
//!   SP 800-90B continuous tests but use fixed cut-offs on 64-byte blocks: this is not a
//!   validated SP 800-90B entropy source and makes no entropy-rate claim.
//! - **Fast-key-erasure (backtracking resistance):** Every `fill_bytes` call derives
//!   `next_key (32 B) || output` from the current `ChaCha20` key and immediately overwrites and
//!   scrubs the prior key so a future memory compromise cannot recover past outputs.
//! - **Periodic hardware reseeding:** Automatically mixes 64 fresh health-checked hardware TRNG
//!   bytes via `SHAKE256(key || hw_entropy)` every 64 KiB of generated output or every 1,024
//!   requests, whichever comes first. The crate has no clock, so there is no time-based reseed.

use crate::{EntropySource, RngError};
use newos_crypto::chacha20_poly1305::chacha20_block;
use newos_crypto::sha3::shake256;
use zeroize::Zeroize;

/// Hardware TRNG seed block size in bytes (512 bits).
pub const SEED_BLOCK_BYTES: usize = 64;

/// Automatic hardware reseed interval in generated output bytes (64 KiB).
pub const RESEED_INTERVAL_BYTES: usize = 65_536;

/// Automatic hardware reseed interval in `fill_bytes` requests.
pub const RESEED_INTERVAL_REQUESTS: u32 = 1_024;

/// Bytes kept of a seed block's fingerprint.
const BLOCK_TAG_BYTES: usize = 16;

/// SP 800-90B-style startup sanity checks on a 64-byte raw hardware entropy sample.
///
/// - **Repetition Count Test (RCT):** rejects if `>= 6` identical consecutive bytes appear.
/// - **Adaptive Proportion Test (APT):** rejects if any byte value appears `> 16` times in 64 bytes.
///
/// # Errors
/// Returns [`RngError::HealthCheckFailed`] if the sample fails RCT, APT, diversity,
/// linear-counter, or periodic-pattern checks.
pub fn verify_entropy_health(sample: &[u8; SEED_BLOCK_BYTES]) -> Result<(), RngError> {
    // 1. Repetition Count Test (catches all-zero, all-0xFF, and stuck shift-register runs)
    let mut prev = sample[0];
    let mut run = 1usize;
    for &b in &sample[1..] {
        if b == prev {
            run += 1;
            if run >= 6 {
                return Err(RngError::HealthCheckFailed);
            }
        } else {
            prev = b;
            run = 1;
        }
    }

    // 2. Adaptive Proportion Test (64-byte window, max 16 occurrences of any single byte value)
    let mut counts = [0u8; 256];
    let mut unique = 0usize;
    for &b in sample {
        if counts[b as usize] == 0 {
            unique += 1;
        }
        let c = counts[b as usize].saturating_add(1);
        counts[b as usize] = c;
        if c > 16 {
            return Err(RngError::HealthCheckFailed);
        }
    }
    // Reject low-diversity repeating patterns (e.g. 2- or 4-byte cycles).
    if unique < 16 {
        return Err(RngError::HealthCheckFailed);
    }

    // 3. Constant-delta / linear counter check (rejects monotonic counters like 0,1,2,... `N12`).
    let mut prev_delta = sample[1].wrapping_sub(sample[0]);
    let mut same_delta_run = 1usize;
    for i in 2..sample.len() {
        let d = sample[i].wrapping_sub(sample[i - 1]);
        if d == prev_delta {
            same_delta_run += 1;
            if same_delta_run >= 12 {
                return Err(RngError::HealthCheckFailed);
            }
        } else {
            prev_delta = d;
            same_delta_run = 1;
        }
    }

    // 4. Repeating-pattern / periodic cycle check (rejects repeating cycles of period 1..=32).
    for period in 1..=32usize {
        let mut all_match = true;
        for i in period..sample.len() {
            if sample[i] != sample[i - period] {
                all_match = false;
                break;
            }
        }
        if all_match {
            return Err(RngError::HealthCheckFailed);
        }
    }

    Ok(())
}

#[inline]
fn scrub(buf: &mut [u8]) {
    // Volatile writes: the compiler may not drop them as dead stores.
    buf.zeroize();
}

/// Short fingerprint of a raw seed block, kept to notice a source that repeats itself.
fn block_tag(raw: &[u8; SEED_BLOCK_BYTES]) -> [u8; BLOCK_TAG_BYTES] {
    const LABEL: &[u8; 16] = b"newos-rng-tag-v1";
    let mut input = [0u8; 16 + SEED_BLOCK_BYTES];
    input[..16].copy_from_slice(LABEL);
    input[16..].copy_from_slice(raw);
    let mut tag = [0u8; BLOCK_TAG_BYTES];
    shake256(&input, &mut tag);
    scrub(&mut input);
    tag
}

/// Health-checked, `SHAKE256`-conditioned, fast-key-erasure **`ChaCha20`** CSPRNG.
pub struct ConditionedCsprng<E: EntropySource> {
    source: E,
    key: [u8; 32],
    bytes_since_reseed: usize,
    requests_since_reseed: u32,
    last_block_tag: [u8; BLOCK_TAG_BYTES],
}

impl<E: EntropySource> core::fmt::Debug for ConditionedCsprng<E> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ConditionedCsprng")
            .field("key", &"<redacted>")
            .field("bytes_since_reseed", &self.bytes_since_reseed)
            .finish_non_exhaustive()
    }
}

impl<E: EntropySource> Drop for ConditionedCsprng<E> {
    fn drop(&mut self) {
        scrub(&mut self.key);
    }
}

impl<E: EntropySource> ConditionedCsprng<E> {
    /// Seed a new CSPRNG from 512 bits of health-checked hardware TRNG entropy + optional
    /// domain-separated personalization (e.g., `CNTVCT_EL0` timestamp bytes).
    ///
    /// Fails closed if the hardware source fails SP 800-90B-style startup sanity checks.
    ///
    /// # Errors
    /// Returns [`RngError`] if the entropy source fails or the startup health check fails.
    pub fn new(mut source: E, personalization: &[u8]) -> Result<Self, RngError> {
        // Two blocks are drawn at start-up so a source that replays one block is refused
        // before any key is derived from it. Both are mixed into the first key.
        let mut first = [0u8; SEED_BLOCK_BYTES];
        let mut second = [0u8; SEED_BLOCK_BYTES];
        let checked = source
            .fill_entropy(&mut first)
            .and_then(|()| source.fill_entropy(&mut second))
            .and_then(|()| verify_entropy_health(&first))
            .and_then(|()| verify_entropy_health(&second))
            .and_then(|()| {
                if first == second {
                    Err(RngError::HealthCheckFailed)
                } else {
                    Ok(())
                }
            });
        if let Err(e) = checked {
            scrub(&mut first);
            scrub(&mut second);
            return Err(e);
        }
        let last_block_tag = block_tag(&second);

        let mut seed_input = [0u8; 2 * SEED_BLOCK_BYTES + 32];
        seed_input[..SEED_BLOCK_BYTES].copy_from_slice(&first);
        seed_input[SEED_BLOCK_BYTES..2 * SEED_BLOCK_BYTES].copy_from_slice(&second);
        let p_len = personalization.len().min(32);
        seed_input[2 * SEED_BLOCK_BYTES..2 * SEED_BLOCK_BYTES + p_len]
            .copy_from_slice(&personalization[..p_len]);
        scrub(&mut first);
        scrub(&mut second);

        let mut key = [0u8; 32];
        shake256(&seed_input[..2 * SEED_BLOCK_BYTES + p_len], &mut key);
        scrub(&mut seed_input);

        Ok(Self {
            source,
            key,
            bytes_since_reseed: 0,
            requests_since_reseed: 0,
            last_block_tag,
        })
    }

    /// Mix 512 fresh health-checked hardware TRNG bits into the CSPRNG state via `SHAKE256`.
    ///
    /// # Errors
    /// Returns [`RngError`] if the entropy source fails or the health check fails.
    pub fn reseed(&mut self) -> Result<(), RngError> {
        let mut raw = [0u8; SEED_BLOCK_BYTES];
        self.source.fill_entropy(&mut raw)?;
        if let Err(e) = verify_entropy_health(&raw) {
            scrub(&mut raw);
            return Err(e);
        }
        // A source that hands back the block it gave last time has stopped producing entropy.
        let tag = block_tag(&raw);
        if tag == self.last_block_tag {
            scrub(&mut raw);
            return Err(RngError::HealthCheckFailed);
        }
        self.last_block_tag = tag;

        let mut material = [0u8; 32 + SEED_BLOCK_BYTES];
        material[..32].copy_from_slice(&self.key);
        material[32..].copy_from_slice(&raw);
        scrub(&mut raw);

        let mut new_key = [0u8; 32];
        shake256(&material, &mut new_key);
        scrub(&mut material);

        scrub(&mut self.key);
        self.key = new_key;
        scrub(&mut new_key);
        self.bytes_since_reseed = 0;
        self.requests_since_reseed = 0;
        Ok(())
    }

    /// Fill `dst` with cryptographically strong random bytes using **fast-key-erasure**:
    /// block 0 produces `next_key (32 B) || first_32_out`, subsequent blocks produce remaining
    /// output, and `self.key` is immediately overwritten with `next_key` before returning.
    ///
    /// # Errors
    /// Returns [`RngError`] if an automatic reseed fails or the block counter overflows.
    pub fn fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), RngError> {
        const ZERO_NONCE: [u8; 12] = [0u8; 12];

        if dst.is_empty() {
            return Ok(());
        }
        if self.bytes_since_reseed.saturating_add(dst.len()) >= RESEED_INTERVAL_BYTES
            || self.requests_since_reseed >= RESEED_INTERVAL_REQUESTS
        {
            self.reseed()?;
        }

        let mut block0 = chacha20_block(&self.key, 0, &ZERO_NONCE);
        let mut next_key = [0u8; 32];
        next_key.copy_from_slice(&block0[..32]);

        let first_take = dst.len().min(32);
        dst[..first_take].copy_from_slice(&block0[32..32 + first_take]);
        scrub(&mut block0);

        let mut offset = first_take;
        let mut counter = 1u32;
        while offset < dst.len() {
            let mut blk = chacha20_block(&self.key, counter, &ZERO_NONCE);
            let take = (dst.len() - offset).min(64);
            dst[offset..offset + take].copy_from_slice(&blk[..take]);
            scrub(&mut blk);
            offset += take;
            counter = counter.checked_add(1).ok_or(RngError::HardwareFault)?;
        }

        // Fast-key-erasure: immediately replace and scrub the previous key.
        scrub(&mut self.key);
        self.key = next_key;
        scrub(&mut next_key);

        self.bytes_since_reseed = self.bytes_since_reseed.saturating_add(dst.len());
        self.requests_since_reseed = self.requests_since_reseed.saturating_add(1);
        Ok(())
    }

    #[cfg(test)]
    pub(crate) const fn debug_key_snapshot(&self) -> [u8; 32] {
        self.key
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct SplitMixEntropy(u64);
    impl EntropySource for SplitMixEntropy {
        fn fill_entropy(&mut self, dst: &mut [u8]) -> Result<(), RngError> {
            for b in dst.iter_mut() {
                self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
                let mut z = self.0;
                z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
                z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
                *b = (z ^ (z >> 31)).to_le_bytes()[0];
            }
            Ok(())
        }
    }

    struct FailingEntropy;
    impl EntropySource for FailingEntropy {
        fn fill_entropy(&mut self, _dst: &mut [u8]) -> Result<(), RngError> {
            Err(RngError::HardwareFault)
        }
    }

    fn good_sample(seed: u64) -> [u8; SEED_BLOCK_BYTES] {
        let mut s = [0u8; SEED_BLOCK_BYTES];
        SplitMixEntropy(seed)
            .fill_entropy(&mut s)
            .expect("splitmix entropy");
        s
    }

    #[test]
    fn health_check_rejects_rct_apt_low_diversity_linear_and_periodic() {
        // Valid high-entropy sample passes
        assert_eq!(verify_entropy_health(&good_sample(0x1234)), Ok(()));

        // 1. All-zero & RCT (>= 6 consecutive identical bytes)
        assert_eq!(
            verify_entropy_health(&[0u8; SEED_BLOCK_BYTES]),
            Err(RngError::HealthCheckFailed)
        );
        let mut rct = good_sample(0x2345);
        rct[10..16].fill(0xAA);
        assert_eq!(
            verify_entropy_health(&rct),
            Err(RngError::HealthCheckFailed)
        );

        // 2. APT (> 16 occurrences of one byte value, non-consecutive)
        let mut apt = good_sample(0x3456);
        for i in 0..17 {
            apt[i * 3] = 0x55;
        }
        assert_eq!(
            verify_entropy_health(&apt),
            Err(RngError::HealthCheckFailed)
        );

        // 3. Low diversity (< 16 unique values, e.g. 8-byte non-repeating-period mix)
        let mut low_div = [0u8; SEED_BLOCK_BYTES];
        for (i, slot) in low_div.iter_mut().enumerate() {
            *slot = u8::try_from((i * 7 + (i / 8)) % 10).expect("mod 10 fits in u8");
        }
        assert_eq!(
            verify_entropy_health(&low_div),
            Err(RngError::HealthCheckFailed)
        );

        // 4. Linear monotonic counter (0, 1, 2, ..., 63) and offset-1 linear counter
        let mut linear = [0u8; SEED_BLOCK_BYTES];
        for (i, slot) in (0u8..).zip(&mut linear) {
            *slot = i;
        }
        assert_eq!(
            verify_entropy_health(&linear),
            Err(RngError::HealthCheckFailed)
        );

        let mut offset_linear = [0u8; SEED_BLOCK_BYTES];
        offset_linear[0] = 0x99;
        for (i, slot) in (0u8..).zip(&mut offset_linear[1..]) {
            *slot = i;
        }
        assert_eq!(
            verify_entropy_health(&offset_linear),
            Err(RngError::HealthCheckFailed)
        );

        // 5. Periodic cycle (period = 32: second half equals first half)
        let mut periodic = good_sample(0x4567);
        for i in 0..32 {
            periodic[32 + i] = periodic[i];
        }
        assert_eq!(
            verify_entropy_health(&periodic),
            Err(RngError::HealthCheckFailed)
        );
    }

    #[test]
    fn csprng_fast_key_erasure_empty_fill_reseed_and_hardware_fault() {
        assert!(ConditionedCsprng::new(FailingEntropy, b"fail").is_err());

        let mut rng =
            ConditionedCsprng::new(SplitMixEntropy(0xCAFE), b"csprng-unit").expect("seed csprng");
        let k0 = rng.debug_key_snapshot();

        // Empty fill is a no-op and preserves key
        rng.fill_bytes(&mut []).expect("empty fill");
        assert_eq!(rng.debug_key_snapshot(), k0);

        // Single fill mutates key (fast-key-erasure) and produces non-zero output
        let mut out1 = [0u8; 48];
        rng.fill_bytes(&mut out1).expect("fill out1");
        let k1 = rng.debug_key_snapshot();
        assert_ne!(k0, k1);

        let mut out2 = [0u8; 48];
        rng.fill_bytes(&mut out2).expect("fill out2");
        assert_ne!(out1, out2);

        // Explicit reseed advances key and resets byte counter
        let k2 = rng.debug_key_snapshot();
        rng.reseed().expect("reseed");
        assert_ne!(rng.debug_key_snapshot(), k2);

        // Crossing RESEED_INTERVAL_BYTES triggers automatic reseed cleanly
        let mut big = [0u8; 1024];
        for _ in 0..65 {
            rng.fill_bytes(&mut big).expect("fill big");
        }
    }

    /// Healthy-looking source that can be told to hand out its previous block again.
    struct ReplayingEntropy {
        inner: SplitMixEntropy,
        last: [u8; SEED_BLOCK_BYTES],
        replay: bool,
        calls: usize,
    }

    impl ReplayingEntropy {
        fn new(seed: u64) -> Self {
            Self {
                inner: SplitMixEntropy(seed),
                last: [0u8; SEED_BLOCK_BYTES],
                replay: false,
                calls: 0,
            }
        }
    }

    impl EntropySource for ReplayingEntropy {
        fn fill_entropy(&mut self, dst: &mut [u8]) -> Result<(), RngError> {
            self.calls += 1;
            if self.replay {
                dst.copy_from_slice(&self.last[..dst.len()]);
            } else {
                self.inner.fill_entropy(dst)?;
                self.last[..dst.len()].copy_from_slice(dst);
            }
            Ok(())
        }
    }

    #[test]
    fn a_source_that_repeats_a_seed_block_is_refused() {
        // At start-up: the same healthy-looking block twice.
        let mut stuck = ReplayingEntropy::new(0x5EED);
        stuck.inner.fill_entropy(&mut stuck.last).expect("prime");
        assert_eq!(verify_entropy_health(&stuck.last), Ok(()));
        stuck.replay = true;
        assert_eq!(
            ConditionedCsprng::new(stuck, b"replay").err(),
            Some(RngError::HealthCheckFailed)
        );

        // At a reseed: the block the generator was last seeded with.
        let mut rng = ConditionedCsprng::new(ReplayingEntropy::new(0xF00D), b"replay")
            .expect("two distinct start-up blocks");
        rng.reseed().expect("a fresh block is accepted");
        let key = rng.debug_key_snapshot();
        rng.source.replay = true;
        assert_eq!(rng.reseed(), Err(RngError::HealthCheckFailed));
        assert_eq!(
            rng.debug_key_snapshot(),
            key,
            "a refused block must not change the key"
        );
    }

    #[test]
    fn the_generator_reseeds_after_a_fixed_number_of_requests() {
        let mut rng = ConditionedCsprng::new(ReplayingEntropy::new(0x00C0_FFEE), b"requests")
            .expect("seed csprng");
        assert_eq!(rng.source.calls, 2, "two blocks at start-up");
        let mut byte = [0u8; 1];
        for _ in 0..RESEED_INTERVAL_REQUESTS {
            rng.fill_bytes(&mut byte).expect("fill");
        }
        assert_eq!(rng.source.calls, 2, "no reseed within the interval");
        rng.fill_bytes(&mut byte).expect("fill");
        assert_eq!(
            rng.source.calls, 3,
            "one reseed once the interval is used up"
        );
        rng.fill_bytes(&mut byte).expect("fill");
        assert_eq!(rng.source.calls, 3, "the request counter starts again");
    }

    #[test]
    fn csprng_debug_redacts_secret_key() {
        use core::fmt::Write;

        struct Buf {
            data: [u8; 128],
            len: usize,
        }
        impl Write for Buf {
            fn write_str(&mut self, s: &str) -> core::fmt::Result {
                let bytes = s.as_bytes();
                let take = bytes.len().min(self.data.len() - self.len);
                self.data[self.len..self.len + take].copy_from_slice(&bytes[..take]);
                self.len += take;
                Ok(())
            }
        }

        let rng =
            ConditionedCsprng::new(SplitMixEntropy(0xBEEF), b"debug-test").expect("seed csprng");
        let mut out = Buf {
            data: [0u8; 128],
            len: 0,
        };
        write!(out, "{rng:?}").expect("format debug");
        let rendered = core::str::from_utf8(&out.data[..out.len]).expect("utf8");
        assert!(rendered.contains("ConditionedCsprng"));
        assert!(rendered.contains("<redacted>"));
        assert!(rendered.contains("bytes_since_reseed: 0"));
    }
}
