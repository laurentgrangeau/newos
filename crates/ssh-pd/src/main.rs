#![no_std]
#![no_main]

//! Isolated EL0 `SSHv2` protection domain (`newos-ssh-pd`, PD 4).
//!
//! Strict least-privilege capability set:
//! - `CapId::BOOTSTRAP_NET_EP` (`R|W`, badge 4) — opaque TCP byte stream from `newos-net-pd`
//! - `CapId::BOOTSTRAP_KEY_EP` (`R|W`, badge 4) — narrow RPCs to `newos-key-pd`
//! - `CapId::BOOTSTRAP_SSH_SHELL_EP` (`R|W`, badge 4) — auth-gated shell bytes to `newos-supervisor-pd`
//! - `CapId::BOOTSTRAP_LOG_EP` (`W`, badge 4) — write-only audit log
//!
//! Explicitly holds **ZERO** MMIO capabilities, **ZERO** `VSpace`, **ZERO** `AUTH_GATE_EP`,
//! **ZERO** `CONSOLE`/`POWER`/`UNTYPED`/`THREAD`/`CNODE`, and **ZERO** access to the
//! ML-DSA-87 host private key.

use core::fmt::Write;
use core::panic::PanicInfo;
use newos_abi::key_ipc::{MLDSA87_PK_BYTES, MLDSA87_SIG_BYTES};
use newos_abi::ring::StagedBytes;
use newos_abi::{CapId, SysError, key_ipc, log_ipc, net_ipc};
use newos_ssh_proto::{KexSignature, KeyVaultClient, SshError, SshServer};
use newos_user_rt::IpcLogConsole;

fn ipc_call_retry(ep: CapId, word: u64) -> Result<u64, SysError> {
    for _ in 0..10_000 {
        match newos_user_rt::ipc_call(ep, word) {
            Ok((_badge, reply)) => return Ok(reply),
            Err(SysError::WouldBlock) => {
                let _ = newos_user_rt::sleep_ms(1);
            }
            Err(e) => return Err(e),
        }
    }
    Err(SysError::WouldBlock)
}

/// How long a handshake waits for a signing token before giving up: 40 attempts, 100 ms apart.
const SIGN_COMMIT_ATTEMPTS: usize = 40;
const SIGN_COMMIT_RETRY_MS: u64 = 100;

/// RPC client talking exclusively to `newos-key-pd` (PD 3) over `CapId::BOOTSTRAP_KEY_EP`.
struct IpcKeyVault;

impl KeyVaultClient for IpcKeyVault {
    fn host_public_key(&mut self) -> Result<[u8; MLDSA87_PK_BYTES], SshError> {
        let mut pk = [0u8; MLDSA87_PK_BYTES];
        let words = MLDSA87_PK_BYTES.div_ceil(8);
        for i in 0..words {
            let idx = u32::try_from(i).map_err(|_| SshError::VaultError)?;
            let w = ipc_call_retry(
                CapId::BOOTSTRAP_KEY_EP,
                key_ipc::encode_word_req(key_ipc::OP_GET_HOST_PK_WORD, idx),
            )
            .map_err(|_| SshError::VaultError)?;
            let bytes = w.to_le_bytes();
            let off = i * 8;
            let take = (MLDSA87_PK_BYTES - off).min(8);
            pk[off..off + take].copy_from_slice(&bytes[..take]);
        }
        Ok(pk)
    }

    fn random_32(&mut self) -> Result<[u8; 32], SshError> {
        // Fetch 8 tagged 4-byte CSPRNG chunks (`N1`): fail closed on any non-OK status tag
        // so `REPLY_DENIED` (0) can NEVER become all-zero ML-KEM randomness.
        let mut out = [0u8; 32];
        for i in 0..8 {
            let w = ipc_call_retry(
                CapId::BOOTSTRAP_KEY_EP,
                key_ipc::encode_word_req(key_ipc::OP_GET_RANDOM_U64, 0),
            )
            .map_err(|_| SshError::VaultError)?;
            let word32 = key_ipc::decode_random_u32_reply(w).ok_or(SshError::VaultError)?;
            out[i * 4..i * 4 + 4].copy_from_slice(&word32.to_le_bytes());
        }
        Ok(out)
    }

    fn sign_kex_hash(&mut self, transcript_hash: &[u8; 64]) -> Result<KexSignature, SshError> {
        if ipc_call_retry(
            CapId::BOOTSTRAP_KEY_EP,
            key_ipc::encode_word_req(key_ipc::OP_SIGN_KEX_RESET, 0),
        ) != Ok(key_ipc::REPLY_OK)
        {
            return Err(SshError::VaultError);
        }
        for chunk in transcript_hash.chunks(key_ipc::MAX_CHUNK_BYTES) {
            if ipc_call_retry(
                CapId::BOOTSTRAP_KEY_EP,
                key_ipc::encode_chunk_req(key_ipc::OP_SIGN_KEX_PUSH_BASE, chunk),
            ) != Ok(key_ipc::REPLY_OK)
            {
                return Err(SshError::VaultError);
            }
        }
        // The vault limits how often it signs. A handshake that arrives while the bucket is
        // empty waits for the next token (one every 250 ms) instead of being dropped, so a peer
        // that burns tokens with throwaway handshakes delays a legitimate login but cannot
        // lock it out. The transcript hash stays staged in the vault between attempts.
        let mut committed = false;
        for _ in 0..SIGN_COMMIT_ATTEMPTS {
            match ipc_call_retry(
                CapId::BOOTSTRAP_KEY_EP,
                key_ipc::encode_word_req(key_ipc::OP_SIGN_KEX_COMMIT, 0),
            ) {
                Ok(key_ipc::REPLY_OK) => {
                    committed = true;
                    break;
                }
                Ok(key_ipc::REPLY_RATE_LIMITED) => {
                    let _ = newos_user_rt::sleep_ms(SIGN_COMMIT_RETRY_MS);
                }
                _ => break,
            }
        }
        if !committed {
            return Err(SshError::VaultError);
        }
        let mut sig = [0u8; MLDSA87_SIG_BYTES];
        let words = MLDSA87_SIG_BYTES.div_ceil(8);
        for i in 0..words {
            let idx = u32::try_from(i).map_err(|_| SshError::VaultError)?;
            let w = ipc_call_retry(
                CapId::BOOTSTRAP_KEY_EP,
                key_ipc::encode_word_req(key_ipc::OP_SIGN_KEX_READ_WORD, idx),
            )
            .map_err(|_| SshError::VaultError)?;
            let bytes = w.to_le_bytes();
            let off = i * 8;
            let take = (MLDSA87_SIG_BYTES - off).min(8);
            sig[off..off + take].copy_from_slice(&bytes[..take]);
        }
        // The nonce the vault bound this signature to; the client needs it to derive the
        // same exchange hash.
        let mut nonce = [0u8; newos_abi::sha3::KEX_NONCE_BYTES];
        for (i, word) in nonce.chunks_mut(8).enumerate() {
            let idx = u32::try_from(i).map_err(|_| SshError::VaultError)?;
            let w = ipc_call_retry(
                CapId::BOOTSTRAP_KEY_EP,
                key_ipc::encode_word_req(key_ipc::OP_SIGN_KEX_READ_NONCE_WORD, idx),
            )
            .map_err(|_| SshError::VaultError)?;
            word.copy_from_slice(&w.to_le_bytes());
        }
        Ok(KexSignature {
            signature: sig,
            nonce,
        })
    }

    fn verify_user_auth(
        &mut self,
        client_pk: &[u8; MLDSA87_PK_BYTES],
        signed_data: &[u8],
        sig: &[u8; MLDSA87_SIG_BYTES],
    ) -> Result<bool, SshError> {
        if ipc_call_retry(
            CapId::BOOTSTRAP_KEY_EP,
            key_ipc::encode_word_req(key_ipc::OP_VERIFY_RESET, 0),
        ) != Ok(key_ipc::REPLY_OK)
        {
            return Err(SshError::VaultError);
        }
        for c in client_pk.chunks(key_ipc::MAX_CHUNK_BYTES) {
            let _ = ipc_call_retry(
                CapId::BOOTSTRAP_KEY_EP,
                key_ipc::encode_chunk_req(key_ipc::OP_VERIFY_PUSH_PK_BASE, c),
            )
            .map_err(|_| SshError::VaultError)?;
        }
        for c in signed_data.chunks(key_ipc::MAX_CHUNK_BYTES) {
            let _ = ipc_call_retry(
                CapId::BOOTSTRAP_KEY_EP,
                key_ipc::encode_chunk_req(key_ipc::OP_VERIFY_PUSH_MSG_BASE, c),
            )
            .map_err(|_| SshError::VaultError)?;
        }
        for c in sig.chunks(key_ipc::MAX_CHUNK_BYTES) {
            let _ = ipc_call_retry(
                CapId::BOOTSTRAP_KEY_EP,
                key_ipc::encode_chunk_req(key_ipc::OP_VERIFY_PUSH_SIG_BASE, c),
            )
            .map_err(|_| SshError::VaultError)?;
        }
        let res = ipc_call_retry(
            CapId::BOOTSTRAP_KEY_EP,
            key_ipc::encode_word_req(key_ipc::OP_VERIFY_COMMIT, 0),
        )
        .map_err(|_| SshError::VaultError)?;
        Ok(res == key_ipc::REPLY_OK)
    }

    fn close_session(&mut self) {
        let _ = ipc_call_retry(
            CapId::BOOTSTRAP_KEY_EP,
            key_ipc::encode_word_req(key_ipc::OP_CLOSE_SESSION, 0),
        );
    }
}

const NET_SSH_RING_VADDR: u64 = 0x0000_6000_0000_0000;
const SSH_KEY_RING_VADDR: u64 = 0x0000_6000_0001_0000;
const NET_TX_DOORBELL_BIT: u64 = 1 << 1;
const LOGIN_GRACE_MS: u64 = 30_000;
const IDLE_TIMEOUT_MS: u64 = 600_000;

#[derive(Debug, Clone, Copy)]
struct ActiveSession {
    start_ms: u64,
    last_activity_ms: u64,
}

impl ActiveSession {
    const fn is_timed_out(self, shell_open: bool, now_ms: u64) -> bool {
        (!shell_open && now_ms.saturating_sub(self.start_ms) >= LOGIN_GRACE_MS)
            || now_ms.saturating_sub(self.last_activity_ms) >= IDLE_TIMEOUT_MS
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RxOutcome {
    Empty,
    Data(usize),
    Eof,
}

/// Throw away bytes that belong to a connection or shell session that has ended, so they are
/// never delivered to the next one: inbound TCP bytes still in the shared ring, and shell
/// output still queued on `BOOTSTRAP_SSH_OUT_EP`.
fn discard_stale_session_bytes(net_ssh_ring: Option<&newos_user_rt::SharedRingPair>) {
    let mut scratch = [0u8; 256];
    if let Some(ring) = net_ssh_ring {
        for _ in 0..16 {
            if ring.a_to_b.try_pop_bytes(&mut scratch).is_none() {
                break;
            }
        }
    }
    for _ in 0..64 {
        if newos_user_rt::ipc_recv(CapId::BOOTSTRAP_SSH_OUT_EP).is_err() {
            break;
        }
    }
}

fn reset_session(
    vault: &mut IpcKeyVault,
    server: &mut SshServer,
    session: &mut Option<ActiveSession>,
    net_ssh_ring: Option<&newos_user_rt::SharedRingPair>,
) {
    vault.close_session();
    server.reset();
    *session = None;
    discard_stale_session_bytes(net_ssh_ring);
}

fn flush_ssh_tx(server: &mut SshServer, net_ssh_ring: Option<&newos_user_rt::SharedRingPair>) {
    if let Some(ring) = net_ssh_ring {
        // With a shared ring, every outbound byte goes through it. When the ring is full the
        // rest waits for the next pass. Falling back to the IPC path here would let later
        // bytes overtake earlier ones still queued in the ring.
        let mut pushed_ring_tx = false;
        while !server.pending_tx().is_empty() {
            let chunk_len = server.pending_tx().len().min(256);
            match ring
                .b_to_a
                .try_push_bytes(&server.pending_tx()[..chunk_len])
            {
                Ok(pushed) if pushed > 0 => {
                    server.consume_tx(pushed);
                    pushed_ring_tx = true;
                }
                _ => break,
            }
        }
        if pushed_ring_tx || !server.pending_tx().is_empty() {
            let _ = newos_user_rt::notify_signal(CapId::BOOTSTRAP_NET_NOTIF, NET_TX_DOORBELL_BIT);
        }
        return;
    }
    while !server.pending_tx().is_empty() {
        let chunk_len = server.pending_tx().len().min(net_ipc::MAX_CHUNK_BYTES);
        let req = net_ipc::encode_send_chunk(&server.pending_tx()[..chunk_len]);
        match ipc_call_retry(CapId::BOOTSTRAP_NET_EP, req) {
            Ok(sent) if sent > 0 => {
                let clamped = usize::try_from(sent).unwrap_or(chunk_len).min(chunk_len);
                server.consume_tx(clamped);
            }
            _ => break,
        }
    }
}

fn poll_ssh_rx(
    net_ssh_ring: Option<&newos_user_rt::SharedRingPair>,
    flags: u64,
    rx_batch: &mut [u8; 256],
) -> RxOutcome {
    let mut rx_len = net_ssh_ring
        .and_then(|ring| ring.a_to_b.try_pop_bytes(rx_batch))
        .unwrap_or(0);
    if rx_len == 0 && (flags & net_ipc::STATUS_RX_AVAIL) != 0 {
        while rx_len + net_ipc::MAX_CHUNK_BYTES <= rx_batch.len() {
            match ipc_call_retry(CapId::BOOTSTRAP_NET_EP, net_ipc::encode_recv_chunk()) {
                Ok(word) => {
                    let tag = (word >> 56) as u8;
                    if tag == net_ipc::REPLY_EOF {
                        return RxOutcome::Eof;
                    }
                    let (bytes, raw_n) = log_ipc::decode_chunk(word);
                    let n = raw_n.min(rx_batch.len().saturating_sub(rx_len));
                    if n == 0 {
                        break;
                    }
                    rx_batch[rx_len..rx_len + n].copy_from_slice(&bytes[..n]);
                    rx_len += n;
                }
                Err(_) => break,
            }
        }
    }
    if rx_len > 0 {
        RxOutcome::Data(rx_len)
    } else {
        RxOutcome::Empty
    }
}

fn forward_shell_input(input: &[u8]) {
    // Forward decrypted shell input chunks to `newos-shell-pd` with bounded retry (`N9`).
    for chunk in input.chunks(log_ipc::MAX_CHUNK_BYTES) {
        let word = log_ipc::encode_chunk(chunk);
        for _ in 0..256 {
            match newos_user_rt::ipc_send(CapId::BOOTSTRAP_SSH_SHELL_EP, word) {
                Err(newos_abi::SysError::WouldBlock) => {
                    let _ = newos_user_rt::sleep_ms(1);
                }
                Ok(()) | Err(_) => break,
            }
        }
    }
}

/// Shell output chunks discarded per loop pass while no shell session is open.
const SHELL_OUTPUT_DISCARD_PER_PASS: u32 = 64;

/// Times `ssh-pd` yields for the next shell output chunk before returning to its session loop.
const SHELL_OUTPUT_EMPTY_POLLS: u32 = 4;

fn drain_shell_output(server: &mut SshServer, staged: &mut StagedBytes<256>) {
    if !server.is_shell_open() {
        // No session to deliver to: throw away whatever the shell is still writing for a
        // session that has ended, so the shell is not left waiting on a full endpoint.
        staged.clear();
        for _ in 0..SHELL_OUTPUT_DISCARD_PER_PASS {
            if newos_user_rt::ipc_recv(CapId::BOOTSTRAP_SSH_OUT_EP).is_err() {
                break;
            }
        }
        return;
    }
    // Shell output already taken from the endpoint stays staged until the SSH transport has
    // room for it. More is taken from the endpoint only once the staged bytes are gone, so
    // a slow client pushes back on the shell instead of losing output.
    staged.refill(|buf| {
        let mut len = 0usize;
        let mut empty_polls = 0u32;
        while len + log_ipc::MAX_CHUNK_BYTES <= buf.len() {
            match newos_user_rt::ipc_recv(CapId::BOOTSTRAP_SSH_OUT_EP) {
                Ok((_badge, word)) => {
                    let (bytes, n) = log_ipc::decode_chunk(word);
                    buf[len..len + n].copy_from_slice(&bytes[..n]);
                    len += n;
                    empty_polls = 0;
                }
                // The endpoint holds one chunk at a time. While the shell is in the middle
                // of a write, let it run to queue the next chunk instead of returning to
                // the session loop with a few bytes.
                Err(_) if len > 0 && empty_polls < SHELL_OUTPUT_EMPTY_POLLS => {
                    empty_polls += 1;
                    let _ = newos_user_rt::yield_now();
                }
                Err(_) => break,
            }
        }
        len
    });
    if let Ok(accepted) = server.send_shell_output(staged.pending()) {
        staged.consume(accepted);
    }
}

fn wait_for_peer_reset() -> bool {
    matches!(
        newos_user_rt::notify_wait(CapId::BOOTSTRAP_SSH_NOTIF, u64::MAX, 5_000_000),
        Ok((bits, _)) if (bits & newos_abi::RING_PEER_RESET_BIT) != 0
    )
}

newos_user_rt::entry!(main);

fn main() -> ! {
    let mut out = IpcLogConsole::<256>::new(CapId::BOOTSTRAP_LOG_EP);
    let _ = writeln!(
        out,
        "[ssh-pd] online (mlkem1024-sha3-512@newos + mldsa87@newos + chacha20-poly1305)"
    );
    out.flush();

    let net_ssh_ring = newos_user_rt::map_shared_ring_pair(
        CapId::BOOTSTRAP_VSPACE,
        CapId::BOOTSTRAP_NET_SSH_RING,
        NET_SSH_RING_VADDR,
    )
    .ok();
    let _ssh_key_ring = newos_user_rt::map_shared_ring_pair(
        CapId::BOOTSTRAP_VSPACE,
        CapId::BOOTSTRAP_SSH_KEY_RING,
        SSH_KEY_RING_VADDR,
    )
    .ok();

    let mut vault = IpcKeyVault;
    let mut server = SshServer::new();
    let mut session: Option<ActiveSession> = None;
    let freq_hz = newos_user_rt::timer_freq_hz();
    let cycles_per_ms = (freq_hz / 1_000).max(1);
    let mut shell_in = [0u8; 1024];
    let mut staged_shell_out = StagedBytes::<256>::new();

    loop {
        let now_ms = newos_user_rt::read_cycles().unwrap_or(0) / cycles_per_ms;
        let Ok(status_word) =
            ipc_call_retry(CapId::BOOTSTRAP_NET_EP, net_ipc::encode_poll_status())
        else {
            if wait_for_peer_reset() {
                reset_session(&mut vault, &mut server, &mut session, net_ssh_ring);
            }
            continue;
        };
        let (flags, _ip) = net_ipc::decode_status_reply(status_word);
        let connected = (flags & net_ipc::STATUS_CONNECTED) != 0;

        if !connected {
            if session.is_some() {
                reset_session(&mut vault, &mut server, &mut session, net_ssh_ring);
            }
            if wait_for_peer_reset() {
                reset_session(&mut vault, &mut server, &mut session, net_ssh_ring);
            }
            continue;
        }
        let active = session.get_or_insert(ActiveSession {
            start_ms: now_ms,
            last_activity_ms: now_ms,
        });

        // Enforce unauthenticated login grace timer (30s) and idle session timeout (10m) (`N3`).
        if active.is_timed_out(server.is_shell_open(), now_ms) {
            let _ = writeln!(out, "[ssh-pd] closing session: timeout");
            out.flush();
            let _ = ipc_call_retry(CapId::BOOTSTRAP_NET_EP, net_ipc::encode_abort());
            reset_session(&mut vault, &mut server, &mut session, net_ssh_ring);
            continue;
        }

        // 1. Flush pending SSH wire TX bytes to `newos-net-pd` (prefer shared `SpscRing`, fallback to IPC)
        flush_ssh_tx(&mut server, net_ssh_ring);

        // 2. Pull incoming TCP RX chunks from `newos-net-pd` (shared `SpscRing` first, then IPC fallback)
        let mut rx_batch = [0u8; 256];
        match poll_ssh_rx(net_ssh_ring, flags, &mut rx_batch) {
            RxOutcome::Eof => {
                // On EOF, discard any leftover bytes from the dead connection (`N10`).
                reset_session(&mut vault, &mut server, &mut session, net_ssh_ring);
                continue;
            }
            RxOutcome::Data(rx_len) => {
                active.last_activity_ms = now_ms;
                match server.feed_rx(&rx_batch[..rx_len], &mut vault, &mut shell_in) {
                    Ok(n_shell) if n_shell > 0 && server.is_shell_open() => {
                        forward_shell_input(&shell_in[..n_shell]);
                    }
                    Ok(_) => {}
                    Err(err) => {
                        let _ = writeln!(out, "[ssh-pd] closing session: {err:?}");
                        out.flush();
                        let op = match err {
                            SshError::StrictKexViolation
                            | SshError::UnsupportedAlgorithm
                            | SshError::CryptoFailure => net_ipc::encode_abort(),
                            _ => net_ipc::encode_close(),
                        };
                        let _ = ipc_call_retry(CapId::BOOTSTRAP_NET_EP, op);
                        reset_session(&mut vault, &mut server, &mut session, net_ssh_ring);
                        continue;
                    }
                }
            }
            RxOutcome::Empty => {}
        }

        // 3. Drain shell output from `newos-supervisor-pd` when an authenticated shell is open
        drain_shell_output(&mut server, &mut staged_shell_out);

        if wait_for_peer_reset() {
            reset_session(&mut vault, &mut server, &mut session, net_ssh_ring);
        }
    }
}

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    // Best-effort fail-closed auth-gate close before terminating (`M13`).
    let _ = newos_user_rt::ipc_call(
        CapId::BOOTSTRAP_KEY_EP,
        key_ipc::encode_word_req(key_ipc::OP_CLOSE_SESSION, 0),
    );
    let _ = newos_user_rt::ipc_log_write(CapId::BOOTSTRAP_LOG_EP, "[ssh-pd] PANIC in EL0\n");
    // Fault rather than exit: only a fault is reported to the supervisor for respawn.
    newos_user_rt::trigger_user_fault()
}
