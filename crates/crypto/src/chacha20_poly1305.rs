//! Constant-time
//! **`chacha20-poly1305@openssh.com`** AEAD packet cipher (RFC 8439 + OpenSSH spec).
//!
//! - `k_len` (32 B): encrypts/decrypts the 4-byte SSH packet length (`counter = 0`).
//! - `k_main` (32 B): `counter = 0` derives the 32-byte one-time Poly1305 key;
//!   `counter >= 1` encrypts/decrypts the packet payload.
//! - Poly1305 authenticates `encrypted_length (4 B) || encrypted_payload` in constant time
//!   (`subtle::ConstantTimeEq`).
//! - Zero lookup tables (pure ARX + 26-bit limb arithmetic), zero assembly (`x18`/KCFI safe),
//!   and automatic `ZeroizeOnDrop` on all key material.

use crate::{AeadCipher, CryptoError};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Poly1305 authentication tag length in bytes.
pub const TAG_LEN: usize = 16;

#[inline]
const fn quarter_round(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    state[a] = state[a].wrapping_add(state[b]);
    state[d] = (state[d] ^ state[a]).rotate_left(16);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_left(12);
    state[a] = state[a].wrapping_add(state[b]);
    state[d] = (state[d] ^ state[a]).rotate_left(8);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_left(7);
}

/// RFC 8439 `ChaCha20` 64-byte block function with 32-bit counter and 96-bit nonce.
///
/// The working state is wiped before returning. Also used by the `newos-rng` generator.
#[must_use]
pub fn chacha20_block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    let mut state = [
        0x6170_7865,
        0x3320_646e,
        0x7962_2d32,
        0x6b20_6574,
        u32::from_le_bytes([key[0], key[1], key[2], key[3]]),
        u32::from_le_bytes([key[4], key[5], key[6], key[7]]),
        u32::from_le_bytes([key[8], key[9], key[10], key[11]]),
        u32::from_le_bytes([key[12], key[13], key[14], key[15]]),
        u32::from_le_bytes([key[16], key[17], key[18], key[19]]),
        u32::from_le_bytes([key[20], key[21], key[22], key[23]]),
        u32::from_le_bytes([key[24], key[25], key[26], key[27]]),
        u32::from_le_bytes([key[28], key[29], key[30], key[31]]),
        counter,
        u32::from_le_bytes([nonce[0], nonce[1], nonce[2], nonce[3]]),
        u32::from_le_bytes([nonce[4], nonce[5], nonce[6], nonce[7]]),
        u32::from_le_bytes([nonce[8], nonce[9], nonce[10], nonce[11]]),
    ];
    let mut initial = state;
    for _ in 0..10 {
        quarter_round(&mut state, 0, 4, 8, 12);
        quarter_round(&mut state, 1, 5, 9, 13);
        quarter_round(&mut state, 2, 6, 10, 14);
        quarter_round(&mut state, 3, 7, 11, 15);
        quarter_round(&mut state, 0, 5, 10, 15);
        quarter_round(&mut state, 1, 6, 11, 12);
        quarter_round(&mut state, 2, 7, 8, 13);
        quarter_round(&mut state, 3, 4, 9, 14);
    }
    let mut out = [0u8; 64];
    for i in 0..16 {
        let w = state[i].wrapping_add(initial[i]).to_le_bytes();
        out[i * 4..i * 4 + 4].copy_from_slice(&w);
    }
    state.zeroize();
    initial.zeroize();
    out
}

fn chacha20_xor(key: &[u8; 32], mut counter: u32, nonce: &[u8; 12], data: &mut [u8]) {
    let mut offset = 0;
    while offset < data.len() {
        let mut ks = chacha20_block(key, counter, nonce);
        let take = (data.len() - offset).min(64);
        for i in 0..take {
            data[offset + i] ^= ks[i];
        }
        ks.zeroize();
        offset += take;
        counter = counter.wrapping_add(1);
    }
}

/// Constant-time RFC 8439 Poly1305 authenticator using 5 × 26-bit limbs (mod `2^130 - 5`).
pub(crate) fn poly1305_mac(otk: &[u8; 32], msg: &[u8]) -> [u8; TAG_LEN] {
    // Clamp r per RFC 8439 Section 2.5
    let mut r_bytes = [0u8; 16];
    r_bytes.copy_from_slice(&otk[..16]);
    r_bytes[3] &= 0x0f;
    r_bytes[7] &= 0x0f;
    r_bytes[11] &= 0x0f;
    r_bytes[15] &= 0x0f;
    r_bytes[4] &= 0xfc;
    r_bytes[8] &= 0xfc;
    r_bytes[12] &= 0xfc;

    let t0 = u32::from_le_bytes([r_bytes[0], r_bytes[1], r_bytes[2], r_bytes[3]]);
    let t1 = u32::from_le_bytes([r_bytes[4], r_bytes[5], r_bytes[6], r_bytes[7]]);
    let t2 = u32::from_le_bytes([r_bytes[8], r_bytes[9], r_bytes[10], r_bytes[11]]);
    let t3 = u32::from_le_bytes([r_bytes[12], r_bytes[13], r_bytes[14], r_bytes[15]]);
    r_bytes.zeroize();

    // The key limbs and the accumulator live in arrays so they can be wiped before returning.
    let mut r = [
        u64::from(t0 & 0x03ff_ffff),
        u64::from(((t0 >> 26) | (t1 << 6)) & 0x03ff_ffff),
        u64::from(((t1 >> 20) | (t2 << 12)) & 0x03ff_ffff),
        u64::from(((t2 >> 14) | (t3 << 18)) & 0x03ff_ffff),
        u64::from(t3 >> 8),
    ];
    // `s[i] = 5 * r[i]`; `s[0]` is unused.
    let mut s = [0, r[1] * 5, r[2] * 5, r[3] * 5, r[4] * 5];
    let mut h = [0u64; 5];

    let mut offset = 0;
    while offset < msg.len() {
        let mut block = [0u8; 17];
        let take = (msg.len() - offset).min(16);
        block[..take].copy_from_slice(&msg[offset..offset + take]);
        block[take] = 1; // RFC 8439 hibit
        offset += take;

        let b0 = u32::from_le_bytes([block[0], block[1], block[2], block[3]]);
        let b1 = u32::from_le_bytes([block[4], block[5], block[6], block[7]]);
        let b2 = u32::from_le_bytes([block[8], block[9], block[10], block[11]]);
        let b3 = u32::from_le_bytes([block[12], block[13], block[14], block[15]]);

        h[0] += u64::from(b0 & 0x03ff_ffff);
        h[1] += u64::from(((b0 >> 26) | (b1 << 6)) & 0x03ff_ffff);
        h[2] += u64::from(((b1 >> 20) | (b2 << 12)) & 0x03ff_ffff);
        h[3] += u64::from(((b2 >> 14) | (b3 << 18)) & 0x03ff_ffff);
        h[4] += u64::from((b3 >> 8) | (u32::from(block[16]) << 24));

        let d0 = h[0] * r[0] + h[1] * s[4] + h[2] * s[3] + h[3] * s[2] + h[4] * s[1];
        let d1 = h[0] * r[1] + h[1] * r[0] + h[2] * s[4] + h[3] * s[3] + h[4] * s[2];
        let d2 = h[0] * r[2] + h[1] * r[1] + h[2] * r[0] + h[3] * s[4] + h[4] * s[3];
        let d3 = h[0] * r[3] + h[1] * r[2] + h[2] * r[1] + h[3] * r[0] + h[4] * s[4];
        let d4 = h[0] * r[4] + h[1] * r[3] + h[2] * r[2] + h[3] * r[1] + h[4] * r[0];

        let mut c = d0 >> 26;
        h[0] = d0 & 0x03ff_ffff;
        let d1 = d1 + c;
        c = d1 >> 26;
        h[1] = d1 & 0x03ff_ffff;
        let d2 = d2 + c;
        c = d2 >> 26;
        h[2] = d2 & 0x03ff_ffff;
        let d3 = d3 + c;
        c = d3 >> 26;
        h[3] = d3 & 0x03ff_ffff;
        let d4 = d4 + c;
        c = d4 >> 26;
        h[4] = d4 & 0x03ff_ffff;
        h[0] += c * 5;
        c = h[0] >> 26;
        h[0] &= 0x03ff_ffff;
        h[1] += c;
    }

    let tag = poly1305_finalize(h, otk);
    r.zeroize();
    s.zeroize();
    h.zeroize();
    tag
}

#[inline]
fn poly1305_finalize(limbs: [u64; 5], otk: &[u8; 32]) -> [u8; TAG_LEN] {
    let [mut h0, mut h1, mut h2, mut h3, mut h4] = limbs;

    // Final carry propagation
    let mut c = h1 >> 26;
    h1 &= 0x03ff_ffff;
    h2 += c;
    c = h2 >> 26;
    h2 &= 0x03ff_ffff;
    h3 += c;
    c = h3 >> 26;
    h3 &= 0x03ff_ffff;
    h4 += c;
    c = h4 >> 26;
    h4 &= 0x03ff_ffff;
    h0 += c * 5;
    c = h0 >> 26;
    h0 &= 0x03ff_ffff;
    h1 += c;

    // Constant-time conditional subtraction of p = 2^130 - 5
    let mut g0 = h0.wrapping_add(5);
    c = g0 >> 26;
    g0 &= 0x03ff_ffff;
    let mut g1 = h1.wrapping_add(c);
    c = g1 >> 26;
    g1 &= 0x03ff_ffff;
    let mut g2 = h2.wrapping_add(c);
    c = g2 >> 26;
    g2 &= 0x03ff_ffff;
    let mut g3 = h3.wrapping_add(c);
    c = g3 >> 26;
    g3 &= 0x03ff_ffff;
    let g4 = h4.wrapping_add(c).wrapping_sub(1 << 26);

    let mask = (g4 >> 63).wrapping_sub(1);
    let nmask = !mask;
    h0 = (h0 & nmask) | (g0 & mask);
    h1 = (h1 & nmask) | (g1 & mask);
    h2 = (h2 & nmask) | (g2 & mask);
    h3 = (h3 & nmask) | (g3 & mask);
    h4 = (h4 & nmask) | (g4 & mask);

    // Reassemble 128-bit integer and add pad `s` (otk[16..32])
    let f0 = (h0 | (h1 << 26)) & 0xffff_ffff;
    let f1 = ((h1 >> 6) | (h2 << 20)) & 0xffff_ffff;
    let f2 = ((h2 >> 12) | (h3 << 14)) & 0xffff_ffff;
    let f3 = ((h3 >> 18) | (h4 << 8)) & 0xffff_ffff;

    let s0 = u64::from(u32::from_le_bytes([otk[16], otk[17], otk[18], otk[19]]));
    let s1 = u64::from(u32::from_le_bytes([otk[20], otk[21], otk[22], otk[23]]));
    let s2 = u64::from(u32::from_le_bytes([otk[24], otk[25], otk[26], otk[27]]));
    let s3 = u64::from(u32::from_le_bytes([otk[28], otk[29], otk[30], otk[31]]));

    let mut tag = [0u8; TAG_LEN];
    let mut acc = f0 + s0;
    tag[0..4].copy_from_slice(&acc.to_le_bytes()[..4]);
    acc = (acc >> 32) + f1 + s1;
    tag[4..8].copy_from_slice(&acc.to_le_bytes()[..4]);
    acc = (acc >> 32) + f2 + s2;
    tag[8..12].copy_from_slice(&acc.to_le_bytes()[..4]);
    acc = (acc >> 32) + f3 + s3;
    tag[12..16].copy_from_slice(&acc.to_le_bytes()[..4]);
    tag
}

#[inline]
fn seq_nonce(seq: u64) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[4..12].copy_from_slice(&seq.to_be_bytes());
    nonce
}

/// Directional `chacha20-poly1305@openssh.com` cipher state (automatically zeroized on drop).
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct OpenSshChaCha20Poly1305 {
    k_main: [u8; 32],
    k_len: [u8; 32],
}

impl core::fmt::Debug for OpenSshChaCha20Poly1305 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("OpenSshChaCha20Poly1305")
            .field("k_main", &"[REDACTED]")
            .field("k_len", &"[REDACTED]")
            .finish()
    }
}

impl OpenSshChaCha20Poly1305 {
    /// Construct from 64 bytes of `SHAKE256`-derived key material (`k_main[0..32] || k_len[32..64]`).
    #[must_use]
    pub fn new(key_64: &[u8; 64]) -> Self {
        let mut k_main = [0u8; 32];
        let mut k_len = [0u8; 32];
        k_main.copy_from_slice(&key_64[0..32]);
        k_len.copy_from_slice(&key_64[32..64]);
        Self { k_main, k_len }
    }

    /// Encrypt a 4-byte length prefix + payload in-place (`buf[0..4]` = len, `buf[4..4+plen]` = body)
    /// and return the 16-byte Poly1305 tag covering `buf[0..4+plen]`.
    ///
    /// # Panics
    ///
    /// Panics if `packet_with_len.len() < 4`. Prefer [`AeadCipher::seal_packet`] for fallible
    /// length-checked sealing.
    #[must_use]
    pub fn seal_in_place(&self, seq: u64, packet_with_len: &mut [u8]) -> [u8; TAG_LEN] {
        let nonce = seq_nonce(seq);
        let mut poly_blk = chacha20_block(&self.k_main, 0, &nonce);
        let mut otk = [0u8; 32];
        otk.copy_from_slice(&poly_blk[..32]);
        poly_blk.zeroize();

        chacha20_xor(&self.k_len, 0, &nonce, &mut packet_with_len[..4]);
        chacha20_xor(&self.k_main, 1, &nonce, &mut packet_with_len[4..]);

        let tag = poly1305_mac(&otk, packet_with_len);
        otk.zeroize();
        tag
    }

    /// Decrypt the 4-byte SSH packet length header without modifying the ciphertext buffer.
    #[must_use]
    pub fn decrypt_length(&self, seq: u64, enc_len: [u8; 4]) -> u32 {
        let nonce = seq_nonce(seq);
        let mut dec = enc_len;
        chacha20_xor(&self.k_len, 0, &nonce, &mut dec);
        u32::from_be_bytes(dec)
    }

    /// Verify the 16-byte Poly1305 tag in constant time, then decrypt `packet_with_len[4..]` in place.
    ///
    /// Returns `false` if `packet_with_len.len() < 4` or if tag verification fails.
    #[must_use]
    pub fn open_in_place(&self, seq: u64, packet_with_len: &mut [u8], tag: &[u8; TAG_LEN]) -> bool {
        if packet_with_len.len() < 4 {
            return false;
        }
        let nonce = seq_nonce(seq);
        let mut poly_blk = chacha20_block(&self.k_main, 0, &nonce);
        let mut otk = [0u8; 32];
        otk.copy_from_slice(&poly_blk[..32]);
        poly_blk.zeroize();

        let expected = poly1305_mac(&otk, packet_with_len);
        otk.zeroize();

        if !bool::from(expected.ct_eq(tag)) {
            return false;
        }
        chacha20_xor(&self.k_main, 1, &nonce, &mut packet_with_len[4..]);
        true
    }
}

impl AeadCipher for OpenSshChaCha20Poly1305 {
    const NAME: &'static str = "chacha20-poly1305@openssh.com";
    const KEY_LEN: usize = 64;
    const TAG_LEN: usize = TAG_LEN;

    fn seal_packet(&self, seq: u64, packet_with_len: &mut [u8]) -> Result<[u8; 16], CryptoError> {
        if packet_with_len.len() < 4 {
            return Err(CryptoError::InvalidInput);
        }
        Ok(self.seal_in_place(seq, packet_with_len))
    }

    fn open_packet(
        &self,
        seq: u64,
        packet_with_len: &mut [u8],
        tag: &[u8; 16],
    ) -> Result<(), CryptoError> {
        if packet_with_len.len() < 4 {
            return Err(CryptoError::InvalidInput);
        }
        if self.open_in_place(seq, packet_with_len, tag) {
            Ok(())
        } else {
            Err(CryptoError::AuthenticationFailed)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // The in-tree code is compared against independent implementations: the `chacha20` and
    // `poly1305` crates (dev-dependencies). The fixed vectors in the tables below are kept
    // as known answers, and each is also checked against those crates in the same test, so
    // nothing here rests on a value that cannot be recomputed.
    use ::chacha20::cipher::{KeyIvInit, StreamCipher, StreamCipherSeek};

    /// `ChaCha20` with a 96-bit nonce (RFC 8439), from the reference crate.
    fn reference_chacha20_xor(key: &[u8; 32], counter: u32, nonce: &[u8; 12], data: &mut [u8]) {
        let mut cipher = ::chacha20::ChaCha20::new(key.into(), nonce.into());
        cipher.seek(u64::from(counter) * 64);
        cipher.apply_keystream(data);
    }

    /// Poly1305 over `msg` with a one-time key, from the reference crate.
    fn reference_poly1305(otk: &[u8; 32], msg: &[u8]) -> [u8; TAG_LEN] {
        use ::poly1305::universal_hash::KeyInit;
        let tag = ::poly1305::Poly1305::new(otk.into()).compute_unpadded(msg);
        let mut out = [0u8; TAG_LEN];
        out.copy_from_slice(tag.as_slice());
        out
    }

    /// `chacha20-poly1305@openssh.com` built from the reference crates.
    ///
    /// Follows `PROTOCOL.chacha20poly1305` from `OpenSSH`: the 64-bit-nonce `ChaCha20` with
    /// the sequence number as a big-endian nonce; the second key half encrypts the length;
    /// the first key half derives the Poly1305 key from block 0 and encrypts the payload
    /// from block 1; the tag covers the encrypted length and payload.
    fn reference_openssh_seal(key: &[u8; 64], seq: u64, packet: &mut [u8]) -> [u8; TAG_LEN] {
        let nonce = seq.to_be_bytes();
        let (main_key, header_key) = key.split_at(32);
        let (len_field, payload) = packet.split_at_mut(4);

        let mut header = ::chacha20::ChaCha20Legacy::new_from_slices(header_key, &nonce)
            .expect("32-byte key, 8-byte nonce");
        header.apply_keystream(len_field);

        let mut main = ::chacha20::ChaCha20Legacy::new_from_slices(main_key, &nonce)
            .expect("32-byte key, 8-byte nonce");
        let mut poly_key = [0u8; 32];
        main.apply_keystream(&mut poly_key);
        main.seek(64u64);
        main.apply_keystream(payload);

        reference_poly1305(&poly_key, packet)
    }

    fn pattern(data: &mut [u8], mul: usize, add: usize) {
        for (i, b) in data.iter_mut().enumerate() {
            *b = (i * mul + add).to_le_bytes()[0];
        }
    }

    #[test]
    fn poly1305_matches_reference_implementation_at_every_length_up_to_300() {
        // Empty input, every position around the 16-byte block boundary, and the packet
        // sizes production authenticates.
        let mut otk = [0u8; 32];
        pattern(&mut otk, 13, 7);
        let mut msg = [0u8; 300];
        pattern(&mut msg, 31, 1);
        for len in 0..=msg.len() {
            assert_eq!(
                poly1305_mac(&otk, &msg[..len]),
                reference_poly1305(&otk, &msg[..len]),
                "Poly1305 mismatch at message length {len}"
            );
        }
    }

    #[test]
    fn chacha20_matches_reference_implementation_across_lengths_and_counters() {
        let mut key = [0u8; 32];
        pattern(&mut key, 3, 9);
        let mut nonce = [0u8; 12];
        pattern(&mut nonce, 17, 2);
        let mut plain = [0u8; 300];
        pattern(&mut plain, 7, 3);
        // Counter 0 and 1 are the two the packet construction uses; the last value sits
        // just below the 32-bit counter limit.
        for counter in [0u32, 1, 2, 0x0001_0000, 0xFFFF_FFF0] {
            for len in [0usize, 1, 31, 63, 64, 65, 127, 128, 129, 200, 300] {
                let mut ours = plain;
                let mut theirs = plain;
                chacha20_xor(&key, counter, &nonce, &mut ours[..len]);
                reference_chacha20_xor(&key, counter, &nonce, &mut theirs[..len]);
                assert_eq!(
                    ours, theirs,
                    "ChaCha20 mismatch at counter {counter}, length {len}"
                );
            }
        }
    }

    #[test]
    fn openssh_packet_matches_reference_construction_across_sizes_and_sequence_numbers() {
        let mut key = [0u8; 64];
        pattern(&mut key, 5, 1);
        let cipher = OpenSshChaCha20Poly1305::new(&key);
        // Payload sizes: the smallest packet, block boundaries, and a full-size shell packet.
        for payload_len in [8usize, 12, 28, 60, 64, 68, 124, 252, 1024] {
            for seq in [
                0u64,
                1,
                0x0102_0304_0506_0708,
                u64::from(u32::MAX),
                u64::MAX,
            ] {
                let mut buf = [0u8; 4 + 1024];
                let packet = &mut buf[..4 + payload_len];
                let len_be = u32::try_from(payload_len).expect("small").to_be_bytes();
                packet[..4].copy_from_slice(&len_be);
                pattern(&mut packet[4..], 11, 2);

                let mut theirs = [0u8; 4 + 1024];
                let theirs = &mut theirs[..4 + payload_len];
                theirs.copy_from_slice(packet);

                let tag = cipher.seal_in_place(seq, packet);
                let reference_tag = reference_openssh_seal(&key, seq, theirs);
                assert_eq!(
                    packet, theirs,
                    "ciphertext mismatch: {payload_len} bytes, seq {seq}"
                );
                assert_eq!(
                    tag, reference_tag,
                    "tag mismatch: {payload_len} bytes, seq {seq}"
                );
            }
        }
    }

    fn unhex(hex: &str, out: &mut [u8]) -> usize {
        assert_eq!(hex.len() % 2, 0);
        let n = hex.len() / 2;
        assert!(n <= out.len());
        for (slot, pair) in out.iter_mut().zip(hex.as_bytes().chunks(2)) {
            let pair = core::str::from_utf8(pair).expect("ascii");
            *slot = u8::from_str_radix(pair, 16).expect("hex digit");
        }
        n
    }

    #[test]
    #[allow(clippy::too_many_lines)] // One table of reference cases.
    fn poly1305_known_answers_on_boundary_and_reduction_cases() {
        // (description, one-time key, message, expected tag)
        let cases: &[(&str, &str, &str, &str)] = &[
            (
                "empty message",
                "e66ce773d65ccbb29d90a6c41218610a9f04dd59425a45ef459618dfece4844b",
                "",
                "9f04dd59425a45ef459618dfece4844b",
            ),
            (
                "15 bytes",
                "2c331d457c7976188453f81eec098b2b9aa7814ccaa4a5fa1078e518846e1d46",
                "46070ca5e54c834e8ea734cc8bd39a",
                "0697b0e6bbafbaffce22fcc5b37d0335",
            ),
            (
                "exactly one block",
                "82d9285898cf7a511e21f248faf4ec2892c9ec585cc54091285f088aba23b197",
                "909dc181e69046995db466a553d85fc6",
                "4869ccc83ad15eee7e6e045a94aba5ac",
            ),
            (
                "one block plus one byte",
                "bcbd6168ecafa1da718905b610ce75a6118703221bad6216aa36320775d076b6",
                "75884b424eaab2325e4dae5de3987fe28a",
                "d794f5d748206186a3a23ed70237fd36",
            ),
            (
                "all-ones key and message (maximal limbs)",
                "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
                concat!(
                    "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
                    "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
                ),
                "900fe32bc15fa8d7bca8efe4c7e37eb1",
            ),
            (
                "accumulator ends at p - 1 (no final subtraction)",
                "0100000000000000000000000000000000000000000000000000000000000000",
                "fffffffffffffffffffffffffffffffffbffffffffffffffffffffffffffffff",
                "faffffffffffffffffffffffffffffff",
            ),
            (
                "accumulator ends at exactly p (reduces to 0)",
                "0100000000000000000000000000000000000000000000000000000000000000",
                "fffffffffffffffffffffffffffffffffcffffffffffffffffffffffffffffff",
                "00000000000000000000000000000000",
            ),
            (
                "accumulator ends at p + 1 (reduces to 1)",
                "0100000000000000000000000000000000000000000000000000000000000000",
                "fffffffffffffffffffffffffffffffffdffffffffffffffffffffffffffffff",
                "01000000000000000000000000000000",
            ),
            (
                "r = 2 with all-ones block",
                "0200000000000000000000000000000000000000000000000000000000000000",
                "ffffffffffffffffffffffffffffffff",
                "03000000000000000000000000000000",
            ),
            (
                "s addition carries out of 128 bits",
                "02000000000000000000000000000000ffffffffffffffffffffffffffffffff",
                "02000000000000000000000000000000",
                "03000000000000000000000000000000",
            ),
            (
                "random 31 bytes",
                "00f921b87fefbf9f0f98b86bce28b8eb44289b552770ae2fbc4444bebd8d3fb3",
                "037aa16735b1159337fd0c51bd5f8af2115087f3ad1dd28a859a839658780d",
                "b782655a3a8f590313499b3dd5e1237d",
            ),
            (
                "random 32 bytes",
                "ba8e27113ea2c34ae49c9c8661b7a28ae294c433932bb459422886e23e45f96e",
                "eb9d33effbc69c7fd175778fb0a34fe87e65959031815b8ae42158aabf66c97e",
                "3a5ceee4b5c847f0268cec9d2196f2ca",
            ),
            (
                "random 33 bytes",
                "49592472c82955d831707a3cf4bbf7e0658605b32e3d9ebe850a4c3389bd0d08",
                concat!(
                    "08953ea4acf80b112589a740dfacfb716615874335fa4881d00f696570e88e1a",
                    "29",
                ),
                "9db21468a646501bf0c8d4d1c5ededf6",
            ),
            (
                "random 63 bytes",
                "1e92f8fd7521edd8021b530f1b80fbbc3737b25daebe0da8df7e27eacbd9fd21",
                concat!(
                    "9119c78c5d99066cc75f491499a5e231e7a99c5b8abf195f9e412663e5350003",
                    "e6099d16dd26c0adbd9f5cf4210d0a2dd2e8d9a983e6eef1dcb6448109b9e5",
                ),
                "78cbc26a1444da4670e09bc1aa1e8de5",
            ),
            (
                "random 64 bytes",
                "028e0b5222ea591a36a6527ceab9b529a82afd7e1df992bf0a2c687bb0e4ab34",
                concat!(
                    "8ac062cc8981bd113d25f23f90273d361f3ab4338b82865ff038aac80bc03108",
                    "7e9ca0bdd9f351b694bc8e31bd9ae46dba0af3199c2d05894a4782e7b8005249",
                ),
                "a0e44f0357f93c3f81a526e0ecf56feb",
            ),
            (
                "random 65 bytes",
                "955c2b905c5d01a80b6aa7961ade99fcfef7cf8d2f1a092ab5f2aa923a99c0cf",
                concat!(
                    "49e4e3996927789c94e64a083ea50b5c5c7f7b571b5e21796e3f4cb7709e91f7",
                    "95f4bed289a4b05d88605675e3607b40aa8afe59c53e19af2da6ce667a280b34",
                    "4d",
                ),
                "c6019044b2e9552bd0bd6c834f3915e0",
            ),
            (
                "random 80 bytes",
                "08a30f56f13f9d4c5bb92ee44805ee21605f5fcfe693e8e0ff917122984282bc",
                concat!(
                    "9b044c18496cbb3f87c7ded856f6e7f48debaa749d344a4b0e6d75ca59d050bd",
                    "e4daf5f58e19d9234b52d960879036961a6a57ab72038946264b6c964c5fdc66",
                    "32bc92741d3de89aaf820d5ef488b1c5",
                ),
                "9678460570843f05b1e3d76d8eb31fad",
            ),
        ];
        for (name, otk_hex, msg_hex, tag_hex) in cases {
            let mut otk = [0u8; 32];
            assert_eq!(unhex(otk_hex, &mut otk), 32);
            let mut msg = [0u8; 96];
            let msg_len = unhex(msg_hex, &mut msg);
            let mut tag = [0u8; TAG_LEN];
            assert_eq!(unhex(tag_hex, &mut tag), TAG_LEN);
            assert_eq!(poly1305_mac(&otk, &msg[..msg_len]), tag, "Poly1305: {name}");
            assert_eq!(
                reference_poly1305(&otk, &msg[..msg_len]),
                tag,
                "the reference crate disagrees with the stored tag: {name}"
            );
        }
    }

    #[test]
    fn chacha20_keystream_known_answer_across_block_boundaries() {
        // 200 bytes starting at block counter 1: three full blocks and a partial one.
        let mut key = [0u8; 32];
        assert_eq!(
            unhex(
                "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
                &mut key
            ),
            32
        );
        let mut nonce = [0u8; 12];
        assert_eq!(unhex("000000000000004a00000000", &mut nonce), 12);
        let mut data = [0u8; 200];
        for (i, b) in data.iter_mut().enumerate() {
            *b = (i * 7 + 3).to_le_bytes()[0];
        }
        let mut expected = [0u8; 200];
        assert_eq!(
            unhex(
                concat!(
                    "214540eb5f3df4d5149c6e3fef3d7881ff699e0ab2ba9b46d5fd732c593d1aa4",
                    "69d1fb5b8d660786ae5b5dfdda15d6782a16db28a948494961b3b5ec57d3f40b",
                    "aa6ca547e085e2b5d9c8f738fb53e15215ee75253fefd117989bbcba4382ccd9",
                    "9a21df62a545e15d1a85033d67e37b27e079552b5c1627e5c3a9e5885effb191",
                    "4b6797d4f13530f48ab72731908e16095a548a4ece5bb06ebd1af3ef4104748c",
                    "691822d58749032403ce97d8c5781ba99e5a9723755761134a2f9f9c29fb5e2f",
                    "ed99a4bfa5eb6428",
                ),
                &mut expected
            ),
            200
        );
        let mut theirs = data;
        reference_chacha20_xor(&key, 1, &nonce, &mut theirs);
        assert_eq!(
            theirs, expected,
            "the reference crate disagrees with the stored bytes"
        );
        chacha20_xor(&key, 1, &nonce, &mut data);
        assert_eq!(data, expected);
    }

    #[test]
    fn openssh_packet_known_answer() {
        // Fixes the key split (first half encrypts the payload and derives the Poly1305 key,
        // second half encrypts the length), the nonce layout and the counter values.
        let mut key = [0u8; 64];
        for (i, b) in key.iter_mut().enumerate() {
            *b = (i * 5 + 1).to_le_bytes()[0];
        }
        let mut packet = [0u8; 36];
        packet[..4].copy_from_slice(&32u32.to_be_bytes());
        for (i, b) in packet[4..].iter_mut().enumerate() {
            *b = (i * 11 + 2).to_le_bytes()[0];
        }
        let plain = packet;
        let mut expected = [0u8; 36];
        assert_eq!(
            unhex(
                concat!(
                    "04bc91ecd2dec35fb075a8214a44302f95b69ab85430c18e1ab5151af58f9975",
                    "fefc77da",
                ),
                &mut expected
            ),
            36
        );
        let mut expected_tag = [0u8; TAG_LEN];
        assert_eq!(
            unhex("aa6d487455f37d85b5d51cf7cd7720e8", &mut expected_tag),
            TAG_LEN
        );

        let cipher = OpenSshChaCha20Poly1305::new(&key);
        let seq = 0x0102_0304_0506_0708_u64;
        let mut theirs = plain;
        let reference_tag = reference_openssh_seal(&key, seq, &mut theirs);
        assert_eq!(
            theirs, expected,
            "the reference crates disagree with the stored bytes"
        );
        assert_eq!(reference_tag, expected_tag);
        let tag = cipher.seal_in_place(seq, &mut packet);
        assert_eq!(packet, expected);
        assert_eq!(tag, expected_tag);
        assert_eq!(
            cipher.decrypt_length(seq, [packet[0], packet[1], packet[2], packet[3]]),
            32
        );
        assert!(cipher.open_in_place(seq, &mut packet, &tag));
        assert_eq!(packet[4..], plain[4..]);
    }

    #[test]
    fn rfc8439_poly1305_known_answer_vector() {
        // RFC 8439 Section 2.5.2 test vector
        let otk: [u8; 32] = [
            0x85, 0xd6, 0xbe, 0x78, 0x57, 0x55, 0x6d, 0x33, 0x7f, 0x44, 0x52, 0xfe, 0x42, 0xd5,
            0x06, 0xa8, 0x01, 0x03, 0x80, 0x8a, 0xfb, 0x0d, 0xb2, 0xfd, 0x4a, 0xbf, 0xf6, 0xaf,
            0x41, 0x49, 0xf5, 0x1b,
        ];
        let msg = b"Cryptographic Forum Research Group";
        let expected: [u8; 16] = [
            0xa8, 0x06, 0x1d, 0xc1, 0x30, 0x51, 0x36, 0xc6, 0xc2, 0x2b, 0x8b, 0xaf, 0x0c, 0x01,
            0x27, 0xa9,
        ];
        assert_eq!(poly1305_mac(&otk, msg), expected);
    }

    #[test]
    fn openssh_chacha20_poly1305_seal_open_and_tamper_rejection() {
        let key = [0x42u8; 64];
        let cipher = OpenSshChaCha20Poly1305::new(&key);

        let mut pkt = [0u8; 4 + 16];
        pkt[0..4].copy_from_slice(&16u32.to_be_bytes());
        pkt[4..20].copy_from_slice(b"hello-pq-ssh-v1!");
        let orig_body = *b"hello-pq-ssh-v1!";

        let tag = cipher.seal_in_place(7, &mut pkt);
        assert_ne!(&pkt[4..20], &orig_body);
        assert_eq!(
            cipher.decrypt_length(7, [pkt[0], pkt[1], pkt[2], pkt[3]]),
            16
        );

        // Tampered ciphertext MUST fail constant-time tag verification
        let mut tampered = pkt;
        tampered[10] ^= 0x01;
        assert!(!cipher.open_in_place(7, &mut tampered, &tag));

        // Wrong sequence number MUST fail
        let mut wrong_seq = pkt;
        assert!(!cipher.open_in_place(8, &mut wrong_seq, &tag));

        // Valid open restores plaintext
        assert!(cipher.open_in_place(7, &mut pkt, &tag));
        assert_eq!(&pkt[4..20], &orig_body);
    }

    #[test]
    fn rfc8439_section_2_3_2_chacha20_block_kat() {
        // RFC 8439 Section 2.3.2 Test Vector for the ChaCha20 Block Function
        let key: [u8; 32] = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b,
            0x1c, 0x1d, 0x1e, 0x1f,
        ];
        let nonce: [u8; 12] = [
            0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x4a, 0x00, 0x00, 0x00, 0x00,
        ];
        let expected: [u8; 64] = [
            0x10, 0xf1, 0xe7, 0xe4, 0xd1, 0x3b, 0x59, 0x15, 0x50, 0x0f, 0xdd, 0x1f, 0xa3, 0x20,
            0x71, 0xc4, 0xc7, 0xd1, 0xf4, 0xc7, 0x33, 0xc0, 0x68, 0x03, 0x04, 0x22, 0xaa, 0x9a,
            0xc3, 0xd4, 0x6c, 0x4e, 0xd2, 0x82, 0x64, 0x46, 0x07, 0x9f, 0xaa, 0x09, 0x14, 0xc2,
            0xd7, 0x05, 0xd9, 0x8b, 0x02, 0xa2, 0xb5, 0x12, 0x9c, 0xd1, 0xde, 0x16, 0x4e, 0xb9,
            0xcb, 0xd0, 0x83, 0xe8, 0xa2, 0x50, 0x3c, 0x4e,
        ];
        let block = chacha20_block(&key, 1, &nonce);
        assert_eq!(block, expected);
    }

    #[test]
    fn rfc8439_section_2_5_2_poly1305_kat() {
        // RFC 8439 Section 2.5.2 Poly1305 Test Vector
        let otk: [u8; 32] = [
            0x85, 0xd6, 0xbe, 0x78, 0x57, 0x55, 0x6d, 0x33, 0x7f, 0x44, 0x52, 0xfe, 0x42, 0xd5,
            0x06, 0xa8, 0x01, 0x03, 0x80, 0x8a, 0xfb, 0x0d, 0xb2, 0xfd, 0x4a, 0xbf, 0xf6, 0xaf,
            0x41, 0x49, 0xf5, 0x1b,
        ];
        let msg = b"Cryptographic Forum Research Group";
        let expected_tag: [u8; 16] = [
            0xa8, 0x06, 0x1d, 0xc1, 0x30, 0x51, 0x36, 0xc6, 0xc2, 0x2b, 0x8b, 0xaf, 0x0c, 0x01,
            0x27, 0xa9,
        ];
        assert_eq!(poly1305_mac(&otk, msg), expected_tag);
    }

    #[test]
    fn aead_cipher_trait_roundtrip_and_errors() {
        let key = [0x5Au8; 64];
        let cipher = OpenSshChaCha20Poly1305::new(&key);

        let mut short = [0u8; 3];
        assert_eq!(
            cipher.seal_packet(0, &mut short),
            Err(CryptoError::InvalidInput)
        );
        assert_eq!(
            cipher.open_packet(0, &mut short, &[0u8; TAG_LEN]),
            Err(CryptoError::InvalidInput)
        );

        let mut pkt = [0u8; 4 + 8];
        pkt[0..4].copy_from_slice(&8u32.to_be_bytes());
        pkt[4..12].copy_from_slice(b"newos-pq");
        let sealed = cipher.seal_packet(3, &mut pkt);
        assert!(sealed.is_ok());
        if let Ok(mut tag) = sealed {
            tag[0] ^= 0x80;
            assert_eq!(
                cipher.open_packet(3, &mut pkt, &tag),
                Err(CryptoError::AuthenticationFailed)
            );
            tag[0] ^= 0x80;
            assert_eq!(cipher.open_packet(3, &mut pkt, &tag), Ok(()));
            assert_eq!(&pkt[4..12], b"newos-pq");
        }
    }

    #[test]
    fn open_in_place_short_buffer_returns_false_without_panic() {
        let cipher = OpenSshChaCha20Poly1305::new(&[0x11u8; 64]);
        let tag = [0u8; TAG_LEN];
        assert!(!cipher.open_in_place(0, &mut [], &tag));
        assert!(!cipher.open_in_place(0, &mut [1u8; 1], &tag));
        assert!(!cipher.open_in_place(0, &mut [1u8; 3], &tag));
    }

    #[test]
    fn debug_redacts_key_material() {
        use core::fmt::Write as _;

        struct StackWriter {
            buf: [u8; 128],
            len: usize,
        }

        impl core::fmt::Write for StackWriter {
            fn write_str(&mut self, s: &str) -> core::fmt::Result {
                let bytes = s.as_bytes();
                let avail = self.buf.len().saturating_sub(self.len);
                let copy = bytes.len().min(avail);
                self.buf[self.len..self.len + copy].copy_from_slice(&bytes[..copy]);
                self.len += copy;
                Ok(())
            }
        }

        let cipher = OpenSshChaCha20Poly1305::new(&[0xABu8; 64]);
        let mut writer = StackWriter {
            buf: [0u8; 128],
            len: 0,
        };
        assert!(write!(&mut writer, "{cipher:?}").is_ok());
        let formatted = core::str::from_utf8(&writer.buf[..writer.len]).unwrap_or("");
        assert!(formatted.contains("OpenSshChaCha20Poly1305"));
        assert!(formatted.contains("[REDACTED]"));
        assert!(!formatted.contains("171"));
    }
}

// There is no Kani proof for this module. A seal/open round-trip harness existed, but the
// verifier never finished it (stopped after 25 minutes with an arbitrary key, and after
// 4 minutes with a fixed key): Poly1305 arithmetic is out of reach for a bit-level solver.
// The round trip and tamper rejection are covered by the unit tests and the property test.
