#![no_main]
//! A full secure-shell session, then fuzzing of everything that happens after login.
//!
//! Each run performs a real handshake between the client and server engines (real key
//! vault, real ML-KEM / ML-DSA / ChaCha20-Poly1305, fixed seeds), so the input is spent on
//! the authenticated session rather than on getting past the key exchange. The input is
//! then read as a list of steps:
//!
//! - shell input from the client and shell output from the server, which must arrive
//!   byte for byte;
//! - arbitrary authenticated packets in either direction (any message type, any body),
//!   sent with the fuzz-only `fuzz_send_raw_payload` hook;
//! - a genuine packet with one bit flipped, which must be refused;
//! - raw bytes that were never encrypted, which must never turn into shell input.
use libfuzzer_sys::fuzz_target;
use ml_dsa::{B32, Keypair, MlDsa87, SigningKey};
use newos_abi::key_ipc::{MLDSA87_PK_BYTES, MLDSA87_SIG_BYTES};
use newos_abi::sha3::sha3_512;
use newos_key_vault::KeyVault;
use newos_rng::{EntropySource, RngError};
use newos_ssh_proto::{
    ClientState, HostKeyPolicy, KexSignature, KeyVaultClient, SshClient, SshError, SshServer,
};

/// Fixed-seed entropy: the session keys are the same on every run, which keeps runs
/// reproducible. The cryptography is exercised, not attacked.
struct FixedEntropy(u64);

impl EntropySource for FixedEntropy {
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

struct Vault {
    vault: KeyVault<FixedEntropy>,
    clock_ms: i64,
}

impl KeyVaultClient for Vault {
    fn host_public_key(&mut self) -> Result<[u8; MLDSA87_PK_BYTES], SshError> {
        Ok(*self.vault.host_public_key())
    }

    fn random_32(&mut self) -> Result<[u8; 32], SshError> {
        let mut out = [0u8; 32];
        for chunk in out.as_chunks_mut::<8>().0 {
            let v = self
                .vault
                .get_random_u64()
                .map_err(|_| SshError::VaultError)?;
            *chunk = v.to_le_bytes();
        }
        Ok(out)
    }

    fn sign_kex_hash(&mut self, transcript_hash: &[u8; 64]) -> Result<KexSignature, SshError> {
        self.clock_ms += 1_000;
        self.vault
            .sign_kex_hash(transcript_hash, self.clock_ms)
            .map(|signed| KexSignature {
                signature: signed.signature,
                nonce: signed.nonce,
            })
            .map_err(|_| SshError::VaultError)
    }

    fn verify_user_auth(
        &mut self,
        client_pk: &[u8; MLDSA87_PK_BYTES],
        signed_data: &[u8],
        sig: &[u8; MLDSA87_SIG_BYTES],
    ) -> Result<bool, SshError> {
        Ok(self
            .vault
            .verify_user_auth(client_pk, signed_data, sig)
            .is_ok())
    }

    fn close_session(&mut self) {
        self.vault.close_session();
    }
}

struct Session {
    server: Box<SshServer>,
    client: Box<SshClient>,
    vault: Vault,
}

const COOKIE: [u8; 16] = [0x11; 16];
const SIGN_RND: [u8; 32] = [0x22; 32];

impl Session {
    /// A logged-in session with the shell channel open on both sides.
    fn open() -> Self {
        let mut user_seed = B32::default();
        user_seed.as_mut_slice().fill(0x5A);
        let user_key = SigningKey::<MlDsa87>::from_seed(&user_seed);
        let mut user_pk = [0u8; MLDSA87_PK_BYTES];
        user_pk.copy_from_slice(user_key.verifying_key().encode().as_slice());
        // The vault wants a `'static` list of authorised keys; the same key every run.
        static AUTHORISED: std::sync::OnceLock<[[u8; MLDSA87_PK_BYTES]; 1]> =
            std::sync::OnceLock::new();
        let authorised = AUTHORISED.get_or_init(|| [user_pk]);

        let vault = KeyVault::new(FixedEntropy(0xF0CC_5E55), b"fuzz-ssh-session", authorised)
            .expect("key vault");
        let fingerprint = sha3_512(vault.host_public_key());
        let mut session = Self {
            server: Box::new(SshServer::new()),
            client: Box::new(SshClient::new_with_policy(
                "newos",
                user_key,
                HostKeyPolicy::Pinned(fingerprint),
                &[0x33u8; 64],
            )),
            vault: Vault { vault, clock_ms: 0 },
        };
        let mut sink = [0u8; 1024];
        for _ in 0..16 {
            let to_client = session.take_server_tx();
            session
                .client
                .feed_rx(&to_client, COOKIE, SIGN_RND, &mut sink)
                .expect("client handshake");
            let to_server = session.take_client_tx();
            session
                .server
                .feed_rx(&to_server, &mut session.vault, &mut sink)
                .expect("server handshake");
            if session.is_open() {
                break;
            }
        }
        assert!(session.is_open(), "handshake with fixed keys did not complete");
        session
    }

    fn is_open(&self) -> bool {
        self.server.is_shell_open() && self.client.state() == ClientState::ShellOpen
    }

    fn take_server_tx(&mut self) -> Vec<u8> {
        let wire = self.server.pending_tx().to_vec();
        self.server.consume_tx(wire.len());
        wire
    }

    fn take_client_tx(&mut self) -> Vec<u8> {
        let wire = self.client.pending_tx().to_vec();
        self.client.consume_tx(wire.len());
        wire
    }

    /// Deliver `wire` to the server; `Ok` holds the shell input it produced.
    fn to_server(&mut self, wire: &[u8]) -> Result<Vec<u8>, SshError> {
        let mut shell_in = [0u8; 2048];
        let n = self.server.feed_rx(wire, &mut self.vault, &mut shell_in)?;
        Ok(shell_in[..n].to_vec())
    }

    /// Deliver `wire` to the client; `Ok` holds the shell output it produced.
    fn to_client(&mut self, wire: &[u8]) -> Result<Vec<u8>, SshError> {
        let mut shell_out = [0u8; 2048];
        let n = self.client.feed_rx(wire, COOKIE, SIGN_RND, &mut shell_out)?;
        Ok(shell_out[..n].to_vec())
    }

    /// Carry whatever each side has queued to the other (window updates and the like).
    /// Returns `false` once either side reports an error: the session is over.
    fn settle(&mut self) -> bool {
        for _ in 0..4 {
            let to_client = self.take_server_tx();
            let to_server = self.take_client_tx();
            if to_client.is_empty() && to_server.is_empty() {
                return true;
            }
            if self.to_client(&to_client).is_err() || self.to_server(&to_server).is_err() {
                return false;
            }
        }
        true
    }
}

fuzz_target!(|data: &[u8]| {
    let mut session = Session::open();
    // While only genuine shell traffic has been exchanged, delivery must be exact. After an
    // arbitrary authenticated packet the engines may legitimately have changed state
    // (closed the channel, for one), so from then on only crashes and forgeries count.
    let mut exact = true;
    let mut rest = data;
    while let [op, len, tail @ ..] = rest {
        let take = usize::from(*len).min(tail.len());
        let (body, next) = tail.split_at(take);
        rest = next;
        match op % 6 {
            0 => {
                let accepted = session.client.send_shell_input(body).unwrap_or(0);
                let wire = session.take_client_tx();
                match session.to_server(&wire) {
                    Ok(got) if exact => assert_eq!(got, body[..accepted], "shell input changed"),
                    Ok(_) => {}
                    Err(_) => {
                        assert!(!exact, "the server refused genuine shell input");
                        return;
                    }
                }
            }
            1 => {
                let accepted = session.server.send_shell_output(body).unwrap_or(0);
                let wire = session.take_server_tx();
                match session.to_client(&wire) {
                    Ok(got) if exact => assert_eq!(got, body[..accepted], "shell output changed"),
                    Ok(_) => {}
                    Err(_) => {
                        assert!(!exact, "the client refused genuine shell output");
                        return;
                    }
                }
            }
            2 => {
                exact = false;
                if session.client.fuzz_send_raw_payload(body).is_err() {
                    continue;
                }
                let wire = session.take_client_tx();
                if session.to_server(&wire).is_err() {
                    return;
                }
            }
            3 => {
                exact = false;
                if session.server.fuzz_send_raw_payload(body).is_err() {
                    continue;
                }
                let wire = session.take_server_tx();
                if session.to_client(&wire).is_err() {
                    return;
                }
            }
            4 => {
                // One flipped bit in a genuine packet: the server must refuse it.
                let Some((&pick, input)) = body.split_first() else {
                    continue;
                };
                if input.is_empty() || session.client.send_shell_input(input).unwrap_or(0) == 0 {
                    continue;
                }
                let mut wire = session.take_client_tx();
                let bit = usize::from(pick) % (wire.len() * 8);
                wire[bit / 8] ^= 1 << (bit % 8);
                match session.to_server(&wire) {
                    Err(_) => {}
                    // A flip in the encrypted length field can make the server wait for
                    // bytes that never come instead of failing; anywhere else it must fail.
                    Ok(got) => {
                        assert!(got.is_empty(), "a tampered packet became shell input");
                        assert!(bit < 32, "the server accepted a packet with a flipped bit");
                    }
                }
                return;
            }
            _ => {
                // Bytes that were never encrypted under the session keys.
                if let Ok(got) = session.to_server(body) {
                    assert!(got.is_empty(), "unauthenticated bytes became shell input");
                }
                return;
            }
        }
        if !session.settle() {
            return;
        }
    }
});
