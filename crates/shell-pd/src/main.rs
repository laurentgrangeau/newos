#![no_std]
#![no_main]

//! Standalone Isolated EL0 Typed Pipeline Shell (`newos-shell-pd`).
//!
//! Runs in its own `TTBR0_EL1` address space supervised by PD 0 (`newos-supervisor-pd`).
//! Holds zero MMIO capabilities and zero `PowerControl` write rights; if `newos-shell-pd`
//! crashes, PD 0 reclaims all of its frames and respawns it automatically.

use core::fmt::Write;
use core::panic::PanicInfo;
use newos_abi::{CapId, ShutdownStatus, SysError, auth_gate_ipc, log_ipc};
use newos_shell_core::net_client::{
    NetPdClient, StackStrWriter, handle_net_via_net_pd, poll_status,
};
use newos_shell_core::shell::{NullWriter, OutputMode, RecordStream, Shell, ShellHost, SysInfo};
use newos_user_rt::{BufferedConsole, IpcLogAssembler};

struct UserRtNetClient;

impl NetPdClient for UserRtNetClient {
    fn ipc_call(&mut self, req: u64) -> Result<u64, SysError> {
        newos_user_rt::ipc_call(CapId::BOOTSTRAP_NET_EP, req).map(|(_badge, reply)| reply)
    }

    fn sleep_ms(&mut self, ms: u64) {
        let _ = newos_user_rt::sleep_ms(ms);
    }
}

newos_user_rt::entry!(main);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InputSource {
    Console,
    Ssh,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SshAuthState {
    Closed,
    Authorized { active_source: InputSource },
}

struct StandaloneShellHost {
    log_rx: IpcLogAssembler<256>,
    ssh_in_buf: [u8; 7],
    ssh_in_pos: usize,
    ssh_in_len: usize,
    ssh_auth: SshAuthState,
}

impl StandaloneShellHost {
    const fn new() -> Self {
        Self {
            log_rx: IpcLogAssembler::new(),
            ssh_in_buf: [0; 7],
            ssh_in_pos: 0,
            ssh_in_len: 0,
            ssh_auth: SshAuthState::Closed,
        }
    }

    const fn is_ssh_active(&self) -> bool {
        matches!(
            self.ssh_auth,
            SshAuthState::Authorized {
                active_source: InputSource::Ssh
            }
        )
    }

    fn poll_auth_gate(&mut self) {
        while let Ok((badge, payload)) = newos_user_rt::ipc_recv(CapId::BOOTSTRAP_AUTH_GATE_EP) {
            if badge != auth_gate_ipc::BADGE_KEY {
                continue;
            }
            if payload == auth_gate_ipc::SESSION_OPEN {
                if matches!(self.ssh_auth, SshAuthState::Closed) {
                    // Nothing sent before this session was authorised may run in it.
                    self.discard_ssh_input();
                    self.ssh_auth = SshAuthState::Authorized {
                        active_source: InputSource::Console,
                    };
                }
            } else if payload == auth_gate_ipc::SESSION_CLOSE {
                self.ssh_auth = SshAuthState::Closed;
                self.discard_ssh_input();
            }
        }
        if matches!(self.ssh_auth, SshAuthState::Closed) {
            // While the gate is closed, shell input is drained and dropped so it cannot sit
            // in the endpoint waiting for the next authenticated session.
            self.discard_ssh_input();
        }
    }

    /// Drop buffered SSH shell input and anything still queued on `BOOTSTRAP_SSH_SHELL_EP`.
    fn discard_ssh_input(&mut self) {
        self.ssh_in_pos = 0;
        self.ssh_in_len = 0;
        for _ in 0..8 {
            if newos_user_rt::ipc_recv(CapId::BOOTSTRAP_SSH_SHELL_EP).is_err() {
                break;
            }
        }
    }

    /// Send one shell-output chunk to `ssh-pd`, waiting while the one-message endpoint is
    /// busy. `ssh-pd` stops taking chunks while the SSH client is not reading, so this is
    /// where a slow client holds the shell back; it gives up after about two seconds so a
    /// client that has stopped reading altogether cannot stall the shell indefinitely.
    /// Returns `false` if `ssh-pd` did not take the chunk in time, or the session ended
    /// while waiting.
    ///
    /// The authorisation gate is polled while waiting. Otherwise a session that closes while
    /// output is still being written leaves its close signal unread for the whole wait, and
    /// because the gate holds one signal at a time, `key-pd` cannot deliver the next
    /// session's open signal and refuses that login.
    fn send_ssh_output_chunk(&mut self, word: u64) -> bool {
        for attempt in 0..2_008u32 {
            if attempt >= 8 {
                self.poll_auth_gate();
                if !self.is_ssh_active() {
                    return false;
                }
            }
            match newos_user_rt::ipc_send(CapId::BOOTSTRAP_SSH_OUT_EP, word) {
                Ok(()) => return true,
                // `ssh-pd` usually takes the previous chunk as soon as it runs: hand it the
                // CPU a few times before falling back to timed waits.
                Err(SysError::WouldBlock) if attempt < 8 => {
                    let _ = newos_user_rt::yield_now();
                }
                Err(SysError::WouldBlock) => {
                    let _ = newos_user_rt::sleep_ms(1);
                }
                Err(_) => return false,
            }
        }
        false
    }
}

impl ShellHost for StandaloneShellHost {
    fn write_debug(&mut self, s: &str) {
        if self.is_ssh_active() {
            // Route SSH shell output exclusively to `ssh-pd` without leaking to serial console (`M14`).
            let bytes = s.as_bytes();
            let mut off = 0usize;
            while off < bytes.len() {
                let end = (off + log_ipc::MAX_CHUNK_BYTES).min(bytes.len());
                let word = log_ipc::encode_chunk(&bytes[off..end]);
                // The endpoint holds one chunk at a time: wait for `ssh-pd` to take each one
                // rather than dropping everything after the first. If `ssh-pd` has stopped
                // reading, give up on the rest of this write instead of stalling the shell.
                if !self.send_ssh_output_chunk(word) {
                    break;
                }
                off = end;
            }
        } else {
            let mut out = BufferedConsole::<256>::new();
            let _ = out.write_str(s);
            out.flush();
        }
    }

    newos_user_rt::forward_shell_host_syscalls!();

    fn read_debug_byte(&mut self) -> Result<u8, SysError> {
        self.poll_auth_gate();
        if self.ssh_in_pos < self.ssh_in_len {
            let b = self.ssh_in_buf[self.ssh_in_pos];
            self.ssh_in_pos += 1;
            if let SshAuthState::Authorized { active_source } = &mut self.ssh_auth {
                *active_source = InputSource::Ssh;
            }
            return Ok(b);
        }
        if let SshAuthState::Authorized { active_source } = &mut self.ssh_auth
            && let Ok((badge, word)) = newos_user_rt::ipc_recv(CapId::BOOTSTRAP_SSH_SHELL_EP)
            // Shell input is accepted only from `ssh-pd`, identified by its kernel-stamped badge.
            && badge == newos_abi::key_ipc::BADGE_SSH
        {
            let (chunk, len) = log_ipc::decode_chunk(word);
            if len > 0 {
                self.ssh_in_buf = chunk;
                self.ssh_in_len = len;
                self.ssh_in_pos = 1;
                *active_source = InputSource::Ssh;
                return Ok(chunk[0]);
            }
        }
        let res = newos_user_rt::debug_read_byte();
        if res.is_ok()
            && let SshAuthState::Authorized { active_source } = &mut self.ssh_auth
        {
            *active_source = InputSource::Console;
        }
        res
    }

    fn poll_background_log(&mut self, out: &mut [u8]) -> Option<(u64, usize)> {
        self.log_rx.poll_line(CapId::BOOTSTRAP_LOG_EP, out)
    }

    fn trigger_user_fault(&mut self) {
        if self.is_ssh_active() {
            // Do not allow remote SSH users to deliberately fault the shell domain (`M14`).
            self.write_debug("[ssh] fault/crash command is disabled over SSH\n");
            return;
        }
        newos_user_rt::trigger_user_fault()
    }

    fn exit(&mut self, code: ShutdownStatus) -> ! {
        let _ = newos_user_rt::notify_signal(
            CapId::BOOTSTRAP_FAULT_NOTIF,
            newos_abi::supervisor_notif::encode_shutdown(code),
        );
        newos_user_rt::thread_exit()
    }

    fn handle_net(
        &mut self,
        subcmd: &str,
        arg: Option<&str>,
        stream: &mut RecordStream,
        mode: OutputMode,
    ) {
        let mut client = UserRtNetClient;
        if mode.is_silent() {
            let mut sink = NullWriter;
            if let Ok(status_word) = poll_status(&mut client) {
                handle_net_via_net_pd(&mut client, subcmd, arg, stream, &mut sink, status_word);
            }
        } else {
            let mut out = StackStrWriter::<1024>::new();
            if let Ok(status_word) = poll_status(&mut client) {
                handle_net_via_net_pd(&mut client, subcmd, arg, stream, &mut out, status_word);
            } else if subcmd.is_empty() {
                let _ = writeln!(out, "net: no net-pd available");
            } else {
                let _ = writeln!(out, "net {subcmd}: no net-pd available");
            }
            let s = out.as_str();
            if !s.is_empty() {
                self.write_debug(s);
            }
        }
    }
}

fn main() -> ! {
    if !newos_user_rt::sys_info().interactive_shell {
        // In automated `cargo xtask test` mode, avoid competing with `supervisor-pd` on
        // `BOOTSTRAP_LOG_EP` and PL011 RX while still verifying `shell-pd` spawns in EL0.
        let mut out = BufferedConsole::<64>::new();
        let _ = out.write_str("[shell-pd] online (test mode)\n");
        out.flush();
        loop {
            let _ = newos_user_rt::yield_now();
        }
    }
    let mut sh = Shell::new(StandaloneShellHost::new());
    sh.run_interactive()
}

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    let mut out = BufferedConsole::<128>::new();
    let _ = out.write_str("[newos-shell-pd] PANIC in isolated EL0 shell; exiting for respawn\n");
    out.flush();
    // Fault rather than exit: only a fault is reported to the supervisor, which respawns
    // this domain. A plain `ThreadExit` would leave the shell down until reboot.
    newos_user_rt::trigger_user_fault()
}
