#![no_main]
//! Arbitrary bytes from the network into the server-side protocol engine, before and
//! during the key exchange. The first byte picks how the rest is split across `feed_rx`
//! calls, so packets straddle calls in many ways.
use libfuzzer_sys::fuzz_target;
use newos_abi::key_ipc::{MLDSA87_PK_BYTES, MLDSA87_SIG_BYTES};
use newos_abi::sha3::KEX_NONCE_BYTES;
use newos_ssh_proto::{KexSignature, KeyVaultClient, SshError, SshServer};

/// A vault with fixed answers: the engine's parsing is the target, not the cryptography.
struct FixedVault;

impl KeyVaultClient for FixedVault {
    fn host_public_key(&mut self) -> Result<[u8; MLDSA87_PK_BYTES], SshError> {
        Ok([0x11; MLDSA87_PK_BYTES])
    }

    fn random_32(&mut self) -> Result<[u8; 32], SshError> {
        Ok([0x22; 32])
    }

    fn sign_kex_hash(&mut self, _transcript_hash: &[u8; 64]) -> Result<KexSignature, SshError> {
        Ok(KexSignature {
            signature: [0x33; MLDSA87_SIG_BYTES],
            nonce: [0x44; KEX_NONCE_BYTES],
        })
    }

    fn verify_user_auth(
        &mut self,
        _client_pk: &[u8; MLDSA87_PK_BYTES],
        _signed_data: &[u8],
        _sig: &[u8; MLDSA87_SIG_BYTES],
    ) -> Result<bool, SshError> {
        Ok(false)
    }

    fn close_session(&mut self) {}
}

fuzz_target!(|data: &[u8]| {
    let Some((split, rest)) = data.split_first() else {
        return;
    };
    let chunk = usize::from(*split) + 1;
    let mut server = Box::new(SshServer::new());
    let mut vault = FixedVault;
    let mut shell_in = [0u8; 1024];
    for part in rest.chunks(chunk) {
        if server.feed_rx(part, &mut vault, &mut shell_in).is_err() {
            break;
        }
        // An unauthenticated peer must never be handed shell access.
        assert!(!server.is_shell_open());
        let queued = server.pending_tx().len();
        server.consume_tx(queued);
    }
});
