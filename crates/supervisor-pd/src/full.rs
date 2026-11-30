//! EL0 Root Task (`supervisor-pd`), Crash Supervisor, Content-Addressed Object Store (CAOS),
//! and Typed Pipeline Shell (`newos-shell-pd`).
//!

use core::fmt::Write;
#[cfg(feature = "net")]
use newos_abi::net_ipc;
use newos_abi::ring::SpscRing;
use newos_abi::{CapId, ShutdownStatus, SysError, worker_ipc};
#[cfg(all(feature = "net", feature = "ipv4"))]
use newos_net::{GemDma, MmioDmaTransport, VirtioNetDma};
#[cfg(feature = "net")]
use newos_net::{NetConfig, NicKind};
#[cfg(feature = "net")]
use newos_shell_core::net_client::{self, NetPdClient, StackStrWriter};
#[cfg(feature = "net")]
use newos_shell_core::shell::{NullWriter, Record};
use newos_shell_core::shell::{OutputMode, RecordStream, Shell, ShellHost, SysInfo};
use newos_user_rt::{BufferedConsole, IpcLogAssembler};

/// Static EL0 DMA rings & packet buffers (`Sync` via atomics).
#[cfg(all(feature = "net", feature = "ipv4"))]
pub static VIRTIO_DMA: VirtioNetDma = VirtioNetDma::new();
/// Static EL0 64-bit DMA rings & packet buffers for Raspberry Pi 5 RP1 Cadence GEM.
#[cfg(all(feature = "net", feature = "ipv4"))]
pub static GEM_DMA: GemDma = GemDma::new();

/// Capability-scoped MMIO + `VirtToPhys` transport for EL0 NIC drivers.
#[cfg(all(feature = "net", feature = "ipv4"))]
pub struct CapMmioDmaTransport;

#[cfg(all(feature = "net", feature = "ipv4"))]
impl MmioDmaTransport for CapMmioDmaTransport {
    fn read32(&self, offset: u64) -> Result<u32, SysError> {
        newos_user_rt::mmio_read32(CapId::BOOTSTRAP_NET_MMIO, offset)
    }

    fn write32(&self, offset: u64, val: u32) -> Result<(), SysError> {
        newos_user_rt::mmio_write32(CapId::BOOTSTRAP_NET_MMIO, offset, val)
    }

    fn virt_to_phys<T>(&self, r: &T) -> Result<u64, SysError> {
        newos_user_rt::virt_to_phys(r)
    }

    fn dma_clean<T>(&self, r: &T) -> Result<(), SysError> {
        newos_user_rt::dma_clean(r).map(|_| ())
    }

    fn dma_invalidate<T>(&self, r: &T) -> Result<(), SysError> {
        newos_user_rt::dma_invalidate(r).map(|_| ())
    }
}

#[cfg(feature = "net")]
struct UserRtNetClient;

#[cfg(feature = "net")]
impl NetPdClient for UserRtNetClient {
    fn ipc_call(&mut self, req: u64) -> Result<u64, SysError> {
        newos_user_rt::ipc_call(CapId::BOOTSTRAP_NET_EP, req).map(|(_badge, reply)| reply)
    }

    fn sleep_ms(&mut self, ms: u64) {
        let _ = newos_user_rt::sleep_ms(ms);
    }
}

#[cfg(feature = "net")]
fn net_pd_call(req: u64) -> Result<u64, SysError> {
    net_client::call_with_retry(&mut UserRtNetClient, req)
}

#[cfg(all(feature = "net", feature = "ipv4", feature = "icmp"))]
fn net_pd_ping(target: [u8; 4]) -> Result<(u16, u32), net_client::NetPdError> {
    net_client::ping_ipv4(&mut UserRtNetClient, target)
}

#[cfg(feature = "net")]
#[derive(Debug, Clone, Copy)]
enum NicProbeCache {
    Unprobed,
    Absent,
    Found(NicKind),
}

/// EL0 `ShellHost` adapter connecting `newos-shell-core` to `newos-user-rt`, `newos-net`,
/// and the `newos-key-pd`-gated `newos-ssh-pd` interactive shell channel.
struct SupervisorShellHost {
    #[cfg(feature = "net")]
    net_cfg: Option<NetConfig>,
    #[cfg(feature = "net")]
    cached_nic: NicProbeCache,
    log_rx: IpcLogAssembler<256>,
    ssh_session_authorized: bool,
    ssh_rx_buf: [u8; 64],
    ssh_rx_pos: usize,
    ssh_rx_len: usize,
}

impl SupervisorShellHost {
    const fn new() -> Self {
        Self::with_log_rx(IpcLogAssembler::new())
    }

    const fn with_log_rx(log_rx: IpcLogAssembler<256>) -> Self {
        Self {
            #[cfg(feature = "net")]
            net_cfg: None,
            #[cfg(feature = "net")]
            cached_nic: NicProbeCache::Unprobed,
            log_rx,
            ssh_session_authorized: false,
            ssh_rx_buf: [0u8; 64],
            ssh_rx_pos: 0,
            ssh_rx_len: 0,
        }
    }

    /// Poll `CapId::BOOTSTRAP_AUTH_GATE_EP` (`newos-key-pd` PD 3 write-only -> `supervisor-pd` read-only)
    /// to open/close the SSH shell channel strictly on `key-pd`'s ML-DSA-87 verification.
    fn poll_ssh_auth_gate(&mut self) {
        while let Ok((badge, word)) = newos_user_rt::ipc_recv(CapId::BOOTSTRAP_AUTH_GATE_EP) {
            if badge != newos_abi::auth_gate_ipc::BADGE_KEY {
                continue;
            }
            match word {
                newos_abi::auth_gate_ipc::SESSION_OPEN => {
                    self.ssh_session_authorized = true;
                }
                newos_abi::auth_gate_ipc::SESSION_CLOSE => {
                    self.ssh_session_authorized = false;
                    self.ssh_rx_pos = 0;
                    self.ssh_rx_len = 0;
                }
                _ => {}
            }
        }
    }

    #[cfg(feature = "net")]
    fn probe_nic_cached(&mut self) -> Option<NicKind> {
        match self.cached_nic {
            NicProbeCache::Found(nic) => Some(nic),
            NicProbeCache::Absent => None,
            NicProbeCache::Unprobed => {
                let nic = newos_net::probe_nic(|off| {
                    newos_user_rt::mmio_read32(CapId::BOOTSTRAP_NET_MMIO, off)
                });
                self.cached_nic = nic.map_or(NicProbeCache::Absent, NicProbeCache::Found);
                nic
            }
        }
    }

    #[cfg(feature = "net")]
    fn handle_net_with<W: Write>(
        &mut self,
        subcmd: &str,
        arg: Option<&str>,
        stream: &mut RecordStream,
        out: &mut W,
    ) {
        let _ = arg;
        let nic = self.probe_nic_cached();
        let mac = nic
            .as_ref()
            .map_or([0x52, 0x54, 0x00, 0x12, 0x34, 0x56], NicKind::mac);
        if let Some(n) = nic {
            match subcmd {
                #[cfg(feature = "ipv4")]
                "dhcp" => self.handle_net_direct_dhcp(n, stream, out),
                #[cfg(all(feature = "ipv4", feature = "icmp"))]
                "ping" => self.handle_net_direct_ping(n, arg, stream, out),
                #[cfg(all(feature = "ipv4", feature = "dns"))]
                "resolve" => self.handle_net_direct_resolve(n, arg, stream, out),
                _ => self.handle_net_direct_info(n, mac, stream, out),
            }
        } else if let Ok(status_word) = net_client::poll_status(&mut UserRtNetClient) {
            net_client::handle_net_via_net_pd(
                &mut UserRtNetClient,
                subcmd,
                arg,
                stream,
                out,
                status_word,
            );
        } else {
            match subcmd {
                "dhcp" | "ping" | "resolve" => {
                    let _ = writeln!(out, "net {subcmd}: no NIC or net-pd available");
                }
                _ =>
                {
                    #[cfg(all(feature = "ipv4", feature = "udp"))]
                    if let Ok(frame_len) = newos_net::verify_smoltcp_el0_stack(mac) {
                        stream.push(Record::Metric {
                            label: "smoltcp.tx.frame",
                            value: frame_len as u64,
                            unit: "bytes (EL0 IPv4)",
                        });
                    }
                }
            }
        }
    }

    #[cfg(all(feature = "net", feature = "ipv4"))]
    fn handle_net_direct_dhcp<W: Write>(
        &mut self,
        n: NicKind,
        stream: &mut RecordStream,
        out: &mut W,
    ) {
        match newos_net::live_dhcp_v4(CapMmioDmaTransport, n, &VIRTIO_DMA, &GEM_DMA) {
            Ok(cfg) => {
                self.net_cfg = Some(cfg);
                let gw = cfg.gateway.unwrap_or([0; 4]);
                let dns = cfg.dns.unwrap_or([0; 4]);
                let _ = writeln!(
                    out,
                    "net dhcp ({}): ip={}.{}.{}.{}/{}, gw={}.{}.{}.{}, dns={}.{}.{}.{}",
                    n.driver_name(),
                    cfg.ip[0],
                    cfg.ip[1],
                    cfg.ip[2],
                    cfg.ip[3],
                    cfg.prefix_len,
                    gw[0],
                    gw[1],
                    gw[2],
                    gw[3],
                    dns[0],
                    dns[1],
                    dns[2],
                    dns[3],
                );
                stream.push(Record::Metric {
                    label: "dhcp.prefix",
                    value: u64::from(cfg.prefix_len),
                    unit: "bits (IPv4 leased)",
                });
            }
            Err(e) => {
                let _ = writeln!(out, "net dhcp: {e}");
            }
        }
    }

    #[cfg(all(feature = "net", feature = "ipv4", feature = "icmp"))]
    fn handle_net_direct_ping<W: Write>(
        &self,
        n: NicKind,
        arg: Option<&str>,
        stream: &mut RecordStream,
        out: &mut W,
    ) {
        let cfg = self.net_cfg.unwrap_or(NetConfig::QEMU_DEFAULT);
        let target = match arg {
            None => cfg.gateway.unwrap_or([10, 0, 2, 2]),
            Some(raw) => {
                if let Some(ip) = newos_net::parse_ipv4(raw) {
                    ip
                } else if raw.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
                    let _ = writeln!(out, "net ping: invalid IPv4 address '{raw}'");
                    return;
                } else {
                    #[cfg(feature = "dns")]
                    {
                        let cycles_per_ms = (newos_user_rt::timer_freq_hz() / 1_000).max(1);
                        let mut clock = newos_net::CycleClock::new(
                            || newos_user_rt::read_cycles().unwrap_or(0),
                            cycles_per_ms,
                        );
                        match newos_net::live_dns_resolve_with_clock(
                            CapMmioDmaTransport,
                            &mut clock,
                            n,
                            &cfg,
                            raw,
                            5_000,
                            &VIRTIO_DMA,
                            &GEM_DMA,
                        ) {
                            Ok(ip) => ip,
                            Err(e) => {
                                let _ = writeln!(out, "net ping: could not resolve '{raw}' ({e})");
                                return;
                            }
                        }
                    }
                    #[cfg(not(feature = "dns"))]
                    {
                        let _ = writeln!(
                            out,
                            "net ping: DNS disabled; pass an IPv4 address instead of '{raw}'"
                        );
                        return;
                    }
                }
            }
        };
        match newos_net::live_icmp_ping(CapMmioDmaTransport, n, &cfg, target, &VIRTIO_DMA, &GEM_DMA)
        {
            Ok(res) => {
                let _ = writeln!(
                    out,
                    "ICMP EchoReply from {}.{}.{}.{} (seq={}, driver={})",
                    res.target[0],
                    res.target[1],
                    res.target[2],
                    res.target[3],
                    res.seq,
                    n.driver_name(),
                );
                stream.push(Record::Metric {
                    label: "icmp.reply.seq",
                    value: u64::from(res.seq),
                    unit: "(ok)",
                });
            }
            Err(e) => {
                let _ = writeln!(out, "net ping: {e}");
            }
        }
    }

    #[cfg(all(feature = "net", feature = "ipv4", feature = "dns"))]
    fn handle_net_direct_resolve<W: Write>(
        &self,
        n: NicKind,
        arg: Option<&str>,
        stream: &mut RecordStream,
        out: &mut W,
    ) {
        let Some(host) = arg else {
            let _ = writeln!(out, "usage: net resolve <hostname>");
            return;
        };
        let cfg = self.net_cfg.unwrap_or(NetConfig::QEMU_DEFAULT);
        let cycles_per_ms = (newos_user_rt::timer_freq_hz() / 1_000).max(1);
        let mut clock =
            newos_net::CycleClock::new(|| newos_user_rt::read_cycles().unwrap_or(0), cycles_per_ms);
        match newos_net::live_dns_resolve_with_clock(
            CapMmioDmaTransport,
            &mut clock,
            n,
            &cfg,
            host,
            5_000,
            &VIRTIO_DMA,
            &GEM_DMA,
        ) {
            Ok(ip) => {
                let _ = writeln!(out, "{host} -> {}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3]);
                stream.push(Record::Metric {
                    label: "dns.resolved",
                    value: u64::from(u32::from_be_bytes(ip)),
                    unit: "(ipv4 u32)",
                });
            }
            Err(e) => {
                let _ = writeln!(out, "net resolve: {e}");
            }
        }
    }

    #[cfg(feature = "net")]
    fn handle_net_direct_info<W: Write>(
        &self,
        n: NicKind,
        mac: [u8; 6],
        stream: &mut RecordStream,
        out: &mut W,
    ) {
        let _ = writeln!(
            out,
            "nic: driver={} mac={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            n.driver_name(),
            mac[0],
            mac[1],
            mac[2],
            mac[3],
            mac[4],
            mac[5],
        );
        if let Some(cfg) = self.net_cfg {
            let gw = cfg.gateway.unwrap_or([0; 4]);
            let dns = cfg.dns.unwrap_or([0; 4]);
            let _ = writeln!(
                out,
                "ipv4: {}.{}.{}.{}/{} gw={}.{}.{}.{} dns={}.{}.{}.{}",
                cfg.ip[0],
                cfg.ip[1],
                cfg.ip[2],
                cfg.ip[3],
                cfg.prefix_len,
                gw[0],
                gw[1],
                gw[2],
                gw[3],
                dns[0],
                dns[1],
                dns[2],
                dns[3],
            );
        }
        match n {
            newos_net::NicKind::Virtio(v) => {
                stream.push(Record::Metric {
                    label: "virtio.net.slot",
                    value: u64::from(v.slot),
                    unit: "(mmio cap)",
                });
                stream.push(Record::Metric {
                    label: "virtio.net.ver",
                    value: u64::from(v.version),
                    unit: "(virtio)",
                });
            }
            newos_net::NicKind::CadenceGem(g) => {
                stream.push(Record::Metric {
                    label: "rp1.gem.mid",
                    value: u64::from(g.module_id),
                    unit: "(rpi5 cadence gem)",
                });
            }
        }
    }
}

impl ShellHost for SupervisorShellHost {
    fn write_debug(&mut self, s: &str) {
        let _ = newos_user_rt::debug_write_all(s);
        if self.ssh_session_authorized {
            for chunk in s.as_bytes().chunks(newos_abi::log_ipc::MAX_CHUNK_BYTES) {
                let word = newos_abi::log_ipc::encode_chunk(chunk);
                for _ in 0..128 {
                    match newos_user_rt::ipc_send(CapId::BOOTSTRAP_SSH_OUT_EP, word) {
                        Err(SysError::WouldBlock) => {
                            let _ = newos_user_rt::yield_now();
                        }
                        Ok(()) | Err(_) => break,
                    }
                }
            }
        }
    }

    newos_user_rt::forward_shell_host_syscalls!();

    fn read_debug_byte(&mut self) -> Result<u8, SysError> {
        self.poll_ssh_auth_gate();
        if self.ssh_session_authorized {
            if self.ssh_rx_pos < self.ssh_rx_len {
                let b = self.ssh_rx_buf[self.ssh_rx_pos];
                self.ssh_rx_pos += 1;
                if self.ssh_rx_pos == self.ssh_rx_len {
                    self.ssh_rx_pos = 0;
                    self.ssh_rx_len = 0;
                }
                return Ok(b);
            }
            if let Ok((badge, word)) = newos_user_rt::ipc_recv(CapId::BOOTSTRAP_SSH_SHELL_EP)
                && badge == newos_abi::key_ipc::BADGE_SSH
            {
                let (bytes, n) = newos_abi::log_ipc::decode_chunk(word);
                if n > 0 {
                    self.ssh_rx_buf[..n].copy_from_slice(&bytes[..n]);
                    self.ssh_rx_len = n;
                    self.ssh_rx_pos = 1;
                    return Ok(self.ssh_rx_buf[0]);
                }
            }
        } else {
            // Drain and discard any unsolicited SSH shell bytes while auth-gate is closed.
            let _ = newos_user_rt::ipc_recv(CapId::BOOTSTRAP_SSH_SHELL_EP);
        }
        newos_user_rt::debug_read_byte()
    }

    fn trigger_user_fault(&mut self) {
        newos_user_rt::trigger_user_fault()
    }

    fn exit(&mut self, code: ShutdownStatus) -> ! {
        newos_user_rt::exit(code)
    }

    fn handle_net(
        &mut self,
        subcmd: &str,
        arg: Option<&str>,
        stream: &mut RecordStream,
        mode: OutputMode,
    ) {
        #[cfg(not(feature = "net"))]
        {
            let _ = (subcmd, arg, stream);
            if !mode.is_silent() {
                self.write_debug("net: disabled in this build profile\n");
            }
        }
        #[cfg(feature = "net")]
        if mode.is_silent() {
            let mut sink = NullWriter;
            self.handle_net_with(subcmd, arg, stream, &mut sink);
        } else {
            let mut out = StackStrWriter::<1024>::new();
            self.handle_net_with(subcmd, arg, stream, &mut out);
            let s = out.as_str();
            if !s.is_empty() {
                self.write_debug(s);
            }
        }
    }

    fn poll_background_log(&mut self, out: &mut [u8]) -> Option<(u64, usize)> {
        self.log_rx.poll_line(CapId::BOOTSTRAP_LOG_EP, out)
    }
}

/// EL0 supervisor fault-recovery entry point.
///
/// Re-entrancy invariant: `supervisor-pd` is single-threaded. On any EL0 hardware fault (including a
/// subsequent fault inside a recovered interactive shell), the kernel discards the faulted
/// context and resets `SP_EL0` to the 16-byte-aligned top of the 64 KiB
/// `SUPERVISOR_RECOVERY_STACK` before entering `supervisor_recover`. No stack growth occurs
/// across repeated faults, and `SUPERVISOR_RECOVERY_STACK` is never aliased by Rust references.
extern "C" fn supervisor_recover() -> ! {
    let mut out = BufferedConsole::<1024>::new();
    let info = newos_user_rt::sys_info();

    match newos_user_rt::notify_poll(CapId::BOOTSTRAP_FAULT_NOTIF) {
        Ok(bits) if bits != 0 => {
            if info.interactive_shell {
                let _ = writeln!(
                    out,
                    "[supervisor-pd] recovered from EL0 fault (bits={bits:#x}) — resuming root supervisor!"
                );
                out.flush();
                let _ = newos_user_rt::set_fault_handler(supervisor_recover);
                run_root_supervisor(&mut out, bits)
            } else if bits == newos_abi::supervisor_notif::SUPERVISOR_SELF_FAULT_BIT {
                let _ = writeln!(
                    out,
                    "[supervisor-pd] EL0 fault isolation & supervisor recovery: OK (fault_bits={bits:#x})"
                );
                out.flush();
                newos_user_rt::exit(ShutdownStatus::Success)
            }
            let _ = writeln!(out, "[supervisor-pd] FAIL: unexpected fault bits {bits:#x}");
        }
        other => {
            let _ = writeln!(
                out,
                "[supervisor-pd] FAIL: unexpected fault notification bits: {other:?}"
            );
        }
    }
    out.flush();
    newos_user_rt::exit(ShutdownStatus::Failed)
}

/// Drain `worker`'s startup log line over `CapId::BOOTSTRAP_LOG_EP` as the sole console owner.
///
/// Prints any complete protection domain lines that arrive concurrently and waits until `worker` (verified
/// via its kernel-stamped `role_badge::ROLE_WORKER` tag, independent of PD) finishes its boot
/// line so `supervisor-pd` does not block on `BOOTSTRAP_EP` while `worker` is still writing to
/// `BOOTSTRAP_LOG_EP`. Bounded by `MAX_BOOT_LOG_YIELDS` so `supervisor-pd` cannot hang forever if
/// `worker` fails to start or `BOOTSTRAP_LOG_EP` is revoked.
fn drain_worker_boot_log<const N: usize>(
    log_rx: &mut IpcLogAssembler<256>,
    out: &mut BufferedConsole<N>,
) {
    const MAX_BOOT_LOG_YIELDS: usize = 10_000;
    let mut line_buf = [0u8; 256];
    for _ in 0..MAX_BOOT_LOG_YIELDS {
        while let Some((badge, n)) = log_rx.poll_line(CapId::BOOTSTRAP_LOG_EP, &mut line_buf) {
            let role = newos_abi::role_badge::decode_log_role(badge);
            let pd_id = newos_abi::role_badge::decode_log_pd_id(badge);
            let role_name = newos_abi::role_badge::role_name(role);
            if let Ok(line) = core::str::from_utf8(&line_buf[..n]) {
                // Stamp with kernel-verified sender role + diagnostic PD so no protection domain can forge
                // another's prefix (`N17`).
                let _ = writeln!(out, "[{role_name} pd={pd_id}] {line}");
                out.flush();
            }
            if role == newos_abi::role_badge::ROLE_WORKER {
                return;
            }
        }
        if newos_user_rt::yield_now().is_err() {
            return;
        }
    }
}

#[cfg(feature = "wdt")]
struct CapWdtTransport;

#[cfg(feature = "wdt")]
impl newos_wdt::WdtTransport for CapWdtTransport {
    fn read32(&self, offset: u64) -> Result<u32, SysError> {
        newos_user_rt::mmio_read32(CapId::BOOTSTRAP_WDT_MMIO, offset)
    }

    fn write32(&self, offset: u64, val: u32) -> Result<(), SysError> {
        newos_user_rt::mmio_write32(CapId::BOOTSTRAP_WDT_MMIO, offset, val)
    }
}

use newos_abi::supervision::{MAX_RESTARTS_IN_WINDOW, RestartDecision, RestartPolicy};

struct RestartTracker {
    policy: RestartPolicy,
}

impl RestartTracker {
    const fn new(window_ticks: u64, cooldown_ticks: u64) -> Self {
        Self {
            policy: RestartPolicy::new(window_ticks, cooldown_ticks),
        }
    }

    fn respawn(role: newos_abi::DomainRoleId, why: &str, out: &mut BufferedConsole<1024>) {
        match newos_user_rt::domain_respawn(role) {
            Ok(new_pd_id) => {
                let _ = writeln!(
                    out,
                    "[supervisor-pd] respawned {role:?} as pd={new_pd_id} ({why})"
                );
            }
            Err(e) => {
                let _ = writeln!(out, "[supervisor-pd] respawn failed for {role:?}: {e:?}");
            }
        }
        out.flush();
    }

    /// Give every role whose circuit breaker has cooled down one probe restart.
    fn retry_tripped(&mut self, out: &mut BufferedConsole<1024>) {
        let now = newos_user_rt::read_cycles().unwrap_or(0);
        while let Some(role) = self.policy.take_due_probe(now) {
            Self::respawn(role, "circuit-breaker probe", out);
        }
    }

    fn handle_pd_fault(&mut self, pd_id: usize, out: &mut BufferedConsole<1024>) {
        let Ok((role, esr, elr)) = newos_user_rt::domain_get_fault_info(pd_id) else {
            return;
        };
        let _ = writeln!(
            out,
            "[supervisor-pd] isolated fault pd={pd_id} role={role:?} ESR={esr:#x} ELR={elr:#018x}"
        );
        out.flush();
        let is_permanent = matches!(
            role,
            newos_abi::DomainRoleId::Shell
                | newos_abi::DomainRoleId::Net
                | newos_abi::DomainRoleId::Key
                | newos_abi::DomainRoleId::Ssh
        );
        if !is_permanent {
            return;
        }
        let now = newos_user_rt::read_cycles().unwrap_or(0);
        match self.policy.on_fault(role, now) {
            RestartDecision::Tripped => {
                let _ = writeln!(
                    out,
                    "[supervisor] circuit-breaker open for {role:?} (>= {MAX_RESTARTS_IN_WINDOW} crashes/10s); will probe after cooldown"
                );
                out.flush();
            }
            RestartDecision::Respawn { delay_ms } => {
                let _ = newos_user_rt::sleep_ms(delay_ms);
                Self::respawn(role, "after backoff", out);
            }
        }
    }

    /// Act on a set of bits read from `BOOTSTRAP_FAULT_NOTIF`: a shutdown request ends the
    /// system, and each per-domain fault bit is handled in turn.
    fn handle_notification_bits(&mut self, bits: u64, out: &mut BufferedConsole<1024>) {
        if let Some(status) = newos_abi::supervisor_notif::decode_shutdown(bits) {
            newos_user_rt::exit(status);
        }
        for pd_id in 1..8usize {
            if (bits & (1u64 << pd_id)) != 0 {
                self.handle_pd_fault(pd_id, out);
            }
        }
    }
}

/// Interactive-mode minimal Root Supervisor loop (PD 0).
///
/// Arms the Raspberry Pi 5 `Bcm2712Watchdog` (8,000 ms timeout) when `BOOTSTRAP_WDT_MMIO` is
/// provisioned and `wdt` feature is enabled, pets it every 2,000 ms, and listens on
/// `BOOTSTRAP_FAULT_NOTIF` via `NotifyWait` to inspect and respawn crashed permanent protection domains
/// (`Shell`, `Net`, `Key`, `Ssh`) with exponential backoff and restart-intensity limits.
///
/// `pending_bits` are notification bits the caller already consumed (the supervisor's own
/// fault recovery polls the notification before re-entering) and are handled first, so a
/// child fault or shutdown request that arrived at the same time is not lost.
fn run_root_supervisor(out: &mut BufferedConsole<1024>, pending_bits: u64) -> ! {
    #[cfg(feature = "wdt")]
    let wdt = {
        let mut candidate = newos_wdt::Bcm2712Watchdog::new(CapWdtTransport);
        if candidate.arm(8_000).is_ok() {
            let _ = writeln!(
                out,
                "[supervisor] BCM2712 hardware watchdog armed (8000 ms)"
            );
            out.flush();
            Some(candidate)
        } else {
            None
        }
    };

    let freq = newos_user_rt::timer_freq_hz().max(1);
    // 10 s intensity window; an open circuit breaker is probed after 30 s.
    let mut tracker = RestartTracker::new(freq.saturating_mul(10), freq.saturating_mul(30));
    tracker.handle_notification_bits(pending_bits, out);

    loop {
        match newos_user_rt::notify_wait(
            CapId::BOOTSTRAP_FAULT_NOTIF,
            newos_abi::supervisor_notif::WAIT_MASK,
            2_000_000_000,
        ) {
            Ok((bits, _timed_out)) => {
                #[cfg(feature = "wdt")]
                if let Some(ref armed_wdt) = wdt {
                    let _ = armed_wdt.pet();
                }
                // Runs on every wake-up, including the 2 s timeout, so a tripped role is
                // retried even when no further fault ever arrives.
                tracker.retry_tripped(out);
                tracker.handle_notification_bits(bits, out);
            }
            Err(_) => {
                let _ = newos_user_rt::sleep_ms(50);
            }
        }
    }
}

fn destroy_domain_retry(thread_cap: CapId) -> Result<(), SysError> {
    for attempt in 0..250usize {
        match newos_user_rt::domain_destroy(thread_cap) {
            Ok(()) => return Ok(()),
            Err(SysError::WouldBlock) => {
                if attempt < 16 {
                    let _ = newos_user_rt::yield_now();
                } else {
                    let _ = newos_user_rt::sleep_ms(2);
                }
            }
            Err(e) => return Err(e),
        }
    }
    Err(SysError::WouldBlock)
}

fn run_ipc_and_ring_selftest(out: &mut BufferedConsole<1024>) {
    const PING_PAYLOAD: u64 = 0xA110_C0DE;
    const RING_BURST: usize = 32;
    const ROUNDTRIPS: u64 = 100;

    // Multi-process TTBR0_EL1 IPC ping-pong with isolated EL0 `worker` process (1-syscall `IpcCall`)
    if newos_user_rt::ipc_call(CapId::BOOTSTRAP_EP, PING_PAYLOAD) != Ok((0x5E14, PING_PAYLOAD + 1))
    {
        let _ = writeln!(out, "[supervisor-pd] FAIL: missing IPC reply from worker");
        out.flush();
        newos_user_rt::exit(ShutdownStatus::Failed);
    }
    let _ = writeln!(
        out,
        "[supervisor-pd] multi-process isolated TTBR0_EL1 IPC ping-pong with `worker`: OK"
    );

    // 64-bit Notification coalescing + userspace SpscRing check
    if newos_user_rt::notify_signal(CapId::BOOTSTRAP_NOTIF, 1 << 0).is_err()
        || newos_user_rt::notify_signal(CapId::BOOTSTRAP_NOTIF, 1 << 2).is_err()
        || newos_user_rt::notify_poll(CapId::BOOTSTRAP_NOTIF) != Ok(0b101)
        || newos_user_rt::notify_poll(CapId::BOOTSTRAP_NOTIF) != Ok(0)
    {
        let _ = writeln!(
            out,
            "[supervisor-pd] FAIL: Notification capability check failed"
        );
        out.flush();
        newos_user_rt::exit(ShutdownStatus::Failed);
    }

    let ring = SpscRing::<64>::new();
    let mut tx_batch = [0u64; RING_BURST];
    for (i, slot) in tx_batch.iter_mut().enumerate() {
        *slot = (i as u64) * 7;
    }
    if ring.try_push_slice(&tx_batch) != RING_BURST {
        let _ = writeln!(out, "[supervisor-pd] FAIL: SpscRing batch push failed");
        out.flush();
        newos_user_rt::exit(ShutdownStatus::Failed);
    }
    let _ = newos_user_rt::notify_signal(CapId::BOOTSTRAP_NOTIF, 1);
    let mut rx_batch = [0u64; RING_BURST];
    if newos_user_rt::notify_poll(CapId::BOOTSTRAP_NOTIF) != Ok(1)
        || ring.try_pop_slice(&mut rx_batch) != RING_BURST
        || rx_batch != tx_batch
    {
        let _ = writeln!(
            out,
            "[supervisor-pd] FAIL: SpscRing batch pop/notify mismatch"
        );
        out.flush();
        newos_user_rt::exit(ShutdownStatus::Failed);
    }

    // Hardware TTBR0_EL1 context-switch latency benchmark
    let t0 = newos_user_rt::read_cycles().unwrap_or(0);
    for _ in 0..ROUNDTRIPS {
        let _ = newos_user_rt::yield_now();
    }
    let t1 = newos_user_rt::read_cycles().unwrap_or(0);
    let avg_cycles = t1.saturating_sub(t0) / (ROUNDTRIPS * 2);
    let _ = writeln!(
        out,
        "[supervisor-pd] IPC, notifications & TTBR0 switch: OK (~{avg_cycles} cycles/TTBR0-switch)"
    );
}

fn run_shell_selftest(out: &mut BufferedConsole<1024>) {
    // EL0 CAOS + Typed Pipeline Shell (`newos-shell-pd`) self-check
    let mut sh = Shell::new(SupervisorShellHost::new());
    if let Err(msg) = sh.run_self_test() {
        let _ = writeln!(
            out,
            "[supervisor-pd] FAIL: EL0 CAOS & typed pipeline self-check: {msg}"
        );
        out.flush();
        newos_user_rt::exit(ShutdownStatus::Failed);
    }
    let _ = writeln!(
        out,
        "[supervisor-pd] EL0 CAOS (dedup/rollback/seal) & typed `|` pipeline self-check: OK"
    );
}

#[cfg(all(
    feature = "net",
    any(feature = "ipv4", all(feature = "ipv6", feature = "udp"))
))]
fn run_net_selftest(out: &mut BufferedConsole<1024>) {
    // EL0 Networking: capability-scoped NIC (Pi 5 RP1 GEM or QEMU VirtIO-net) + live DHCPv4 / IPv6 check
    let detected_nic =
        newos_net::probe_nic(|off| newos_user_rt::mmio_read32(CapId::BOOTSTRAP_NET_MMIO, off));
    let mac = detected_nic
        .as_ref()
        .map_or([0x52, 0x54, 0x00, 0x12, 0x34, 0x56], NicKind::mac);
    #[cfg(all(feature = "ipv4", any(feature = "udp", feature = "icmp")))]
    if let Some(nic) = detected_nic {
        run_net_direct_selftest(nic, mac, out);
    } else {
        run_net_pd_selftest(mac, out);
    }
    #[cfg(all(feature = "ipv4", not(any(feature = "udp", feature = "icmp"))))]
    if let Some(nic) = detected_nic {
        run_net_direct_selftest(nic, mac, out);
    }
    #[cfg(all(not(feature = "ipv4"), feature = "ipv6", feature = "udp"))]
    {
        let _ = detected_nic;
        match newos_net::verify_smoltcp_ipv6_el0_stack(mac) {
            Ok(frame_len) => {
                let _ = writeln!(
                    out,
                    "[supervisor-pd] EL0 smoltcp IPv6/UDP stack ({frame_len}B Ethernet frame): OK"
                );
            }
            Err(msg) => {
                let _ = writeln!(
                    out,
                    "[supervisor-pd] FAIL: EL0 smoltcp IPv6 stack check: {msg}"
                );
                out.flush();
                newos_user_rt::exit(ShutdownStatus::Failed);
            }
        }
    }
}

#[cfg(all(feature = "net", feature = "ipv4"))]
fn run_net_direct_selftest(nic: NicKind, mac: [u8; 6], out: &mut BufferedConsole<1024>) {
    let cfg = match newos_net::live_dhcp_v4(CapMmioDmaTransport, nic, &VIRTIO_DMA, &GEM_DMA) {
        Ok(leased) => {
            let gw = leased.gateway.unwrap_or([0; 4]);
            let dns = leased.dns.unwrap_or([0; 4]);
            let _ = writeln!(
                out,
                "[supervisor-pd] EL0 LIVE DHCPv4 ({}, mac={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}): ip={}.{}.{}.{}/{}, gw={}.{}.{}.{}, dns={}.{}.{}.{}",
                nic.driver_name(),
                mac[0],
                mac[1],
                mac[2],
                mac[3],
                mac[4],
                mac[5],
                leased.ip[0],
                leased.ip[1],
                leased.ip[2],
                leased.ip[3],
                leased.prefix_len,
                gw[0],
                gw[1],
                gw[2],
                gw[3],
                dns[0],
                dns[1],
                dns[2],
                dns[3],
            );
            leased
        }
        Err(msg) => {
            let _ = writeln!(out, "[supervisor-pd] FAIL: live DHCPv4 lease: {msg}");
            out.flush();
            newos_user_rt::exit(ShutdownStatus::Failed);
        }
    };

    #[cfg(feature = "icmp")]
    {
        let target = cfg
            .gateway
            .or(NetConfig::QEMU_DEFAULT.gateway)
            .unwrap_or([10, 0, 2, 2]);
        match newos_net::live_icmp_ping(
            CapMmioDmaTransport,
            nic,
            &cfg,
            target,
            &VIRTIO_DMA,
            &GEM_DMA,
        ) {
            Ok(res) => {
                let _ = writeln!(
                    out,
                    "[supervisor-pd] EL0 LIVE ICMP ping {}.{}.{}.{} ({}): OK (seq={})",
                    res.target[0],
                    res.target[1],
                    res.target[2],
                    res.target[3],
                    nic.driver_name(),
                    res.seq,
                );
            }
            Err(msg) => {
                let _ = writeln!(out, "[supervisor-pd] FAIL: live ICMP ping: {msg}");
                out.flush();
                newos_user_rt::exit(ShutdownStatus::Failed);
            }
        }
    }
    #[cfg(not(feature = "icmp"))]
    let _ = cfg;
}

#[cfg(all(
    feature = "net",
    feature = "ipv4",
    any(feature = "udp", feature = "icmp")
))]
fn run_net_pd_selftest(mac: [u8; 6], out: &mut BufferedConsole<1024>) {
    #[cfg(feature = "udp")]
    match newos_net::verify_smoltcp_el0_stack(mac) {
        Ok(frame_len) => {
            let _ = writeln!(
                out,
                "[supervisor-pd] EL0 smoltcp IPv4/UDP stack ({frame_len}B Ethernet frame): OK"
            );
        }
        Err(msg) => {
            let _ = writeln!(out, "[supervisor-pd] FAIL: EL0 smoltcp stack check: {msg}");
            out.flush();
            newos_user_rt::exit(ShutdownStatus::Failed);
        }
    }
    #[cfg(not(feature = "udp"))]
    let _ = mac;

    #[cfg(feature = "icmp")]
    if !newos_user_rt::sys_info().interactive_shell
        && let Ok(status_word) = net_pd_call(net_ipc::encode_poll_status())
    {
        let (_flags, ip) = net_ipc::decode_status_reply(status_word);
        let gw = net_pd_call(net_ipc::encode_get_net_info(net_ipc::INFO_GATEWAY_PREFIX))
            .ok()
            .and_then(|w| net_ipc::decode_gateway_prefix_reply(w).0)
            .unwrap_or([10, 0, 2, 2]);
        if ip != [0, 0, 0, 0] {
            match net_pd_ping(gw) {
                Ok((seq, rtt_ms)) => {
                    let _ = writeln!(
                        out,
                        "[supervisor-pd] EL0 LIVE ICMP ping {}.{}.{}.{} (via net-pd): OK (seq={seq}, rtt={rtt_ms}ms)",
                        gw[0], gw[1], gw[2], gw[3],
                    );
                }
                Err(msg) => {
                    let _ = writeln!(
                        out,
                        "[supervisor-pd] FAIL: live ICMP ping via net-pd: {msg}"
                    );
                    out.flush();
                    newos_user_rt::exit(ShutdownStatus::Failed);
                }
            }
        }
    }
}

fn run_phase1_el1_selftest(out: &mut BufferedConsole<1024>) {
    // Unauthorized MMIO capability rejection
    if newos_user_rt::mmio_read32(CapId::NULL, 0) != Err(SysError::InvalidCapability) {
        let _ = writeln!(
            out,
            "[supervisor-pd] FAIL: unauthorized MMIO read was not rejected"
        );
        out.flush();
        newos_user_rt::exit(ShutdownStatus::Failed);
    }

    // Phase 1 EL1 hardening & blocking event primitives self-test:
    // 1. NotifyWait: zero-mask rejection, partial-mask fastpath, timeout wakeup, preserved bits.
    if newos_user_rt::notify_wait(CapId::BOOTSTRAP_NOTIF, 0, 0) != Err(SysError::InvalidArgument) {
        let _ = writeln!(
            out,
            "[supervisor-pd] FAIL: NotifyWait(mask=0) was not rejected"
        );
        out.flush();
        newos_user_rt::exit(ShutdownStatus::Failed);
    }
    let _ = newos_user_rt::notify_poll(CapId::BOOTSTRAP_NOTIF);
    if newos_user_rt::notify_signal(CapId::BOOTSTRAP_NOTIF, 0b1010_0101).is_err()
        || newos_user_rt::notify_wait(CapId::BOOTSTRAP_NOTIF, 0b0000_1111, 0)
            != Ok((0b0000_0101, false))
        || newos_user_rt::notify_wait(CapId::BOOTSTRAP_NOTIF, 0b0000_1111, 5_000_000)
            != Ok((0, true))
        || newos_user_rt::notify_wait(CapId::BOOTSTRAP_NOTIF, 0b1111_0000, 0)
            != Ok((0b1010_0000, false))
    {
        let _ = writeln!(
            out,
            "[supervisor-pd] FAIL: NotifyWait fastpath/timeout/preserve check"
        );
        out.flush();
        newos_user_rt::exit(ShutdownStatus::Failed);
    }
    // 2. SleepUntil / sleep_ms: immediate past deadline + timed sleep across idle WFI.
    let t0 = newos_user_rt::read_cycles().unwrap_or(0);
    let freq = newos_user_rt::timer_freq_hz().max(1);
    let min_ticks = (freq / 100).max(1); // 10 ms
    if newos_user_rt::sleep_until(0).is_err()
        || newos_user_rt::sleep_ms(10).is_err()
        || newos_user_rt::read_cycles().unwrap_or(0).saturating_sub(t0) < min_ticks
    {
        let _ = writeln!(
            out,
            "[supervisor-pd] FAIL: SleepUntil/sleep_ms deadline check"
        );
        out.flush();
        newos_user_rt::exit(ShutdownStatus::Failed);
    }
    // 3. IrqBind / IrqAck: validation, binding, duplicate rejection, and ack.
    if newos_user_rt::irq_bind(
        CapId::NULL,
        CapId::BOOTSTRAP_NOTIF,
        0,
        newos_abi::IrqTriggerMode::LevelHigh,
    ) != Err(SysError::InvalidCapability)
        || newos_user_rt::irq_bind(
            CapId::BOOTSTRAP_UART_IRQ,
            CapId::BOOTSTRAP_NOTIF,
            64,
            newos_abi::IrqTriggerMode::LevelHigh,
        ) != Err(SysError::InvalidArgument)
        || newos_user_rt::irq_bind(
            CapId::BOOTSTRAP_UART_IRQ,
            CapId::BOOTSTRAP_NOTIF,
            1,
            newos_abi::IrqTriggerMode::LevelHigh,
        )
        .is_err()
        || newos_user_rt::irq_bind(
            CapId::BOOTSTRAP_UART_IRQ,
            CapId::BOOTSTRAP_NOTIF,
            1,
            newos_abi::IrqTriggerMode::LevelHigh,
        ) != Err(SysError::SlotOccupied)
        || newos_user_rt::irq_ack(CapId::BOOTSTRAP_UART_IRQ).is_err()
    {
        let _ = writeln!(out, "[supervisor-pd] FAIL: IrqBind/IrqAck check");
        out.flush();
        newos_user_rt::exit(ShutdownStatus::Failed);
    }
    // 4. MmioMap: unaligned VA, invalid cap, and sub-page shared MMIO rejection.
    if newos_user_rt::mmio_map(CapId::BOOTSTRAP_VSPACE, CapId::BOOTSTRAP_NET_MMIO, 0x1234)
        != Err(SysError::InvalidArgument)
        || newos_user_rt::mmio_map(CapId::BOOTSTRAP_VSPACE, CapId::NULL, 0x2000_0000)
            != Err(SysError::InvalidCapability)
    {
        let _ = writeln!(out, "[supervisor-pd] FAIL: MmioMap validation check");
        out.flush();
        newos_user_rt::exit(ShutdownStatus::Failed);
    }
    let _ = writeln!(
        out,
        "[supervisor-pd] Phase 1 EL1 primitives (NotifyWait, SleepUntil, IrqBind/IrqAck, MmioMap): OK"
    );
}

fn run_phase2_worker_cycle(
    cycle: usize,
    log_rx: &mut IpcLogAssembler<256>,
    out: &mut BufferedConsole<1024>,
) -> u64 {
    if newos_user_rt::ipc_call(CapId::BOOTSTRAP_EP, 0xDEAD_C0DE) != Err(SysError::InvalidCapability)
    {
        let _ = writeln!(
            out,
            "[supervisor-pd] FAIL: Phase 2 worker crash trigger (cycle={cycle})"
        );
        out.flush();
        newos_user_rt::exit(ShutdownStatus::Failed);
    }
    let Ok((fault_bits, timed_out)) =
        newos_user_rt::notify_wait(CapId::BOOTSTRAP_FAULT_NOTIF, !0u64, 1_000_000_000)
    else {
        let _ = writeln!(
            out,
            "[supervisor-pd] FAIL: Phase 2 fault NotifyWait (cycle={cycle})"
        );
        out.flush();
        newos_user_rt::exit(ShutdownStatus::Failed);
    };
    if timed_out || fault_bits == 0 {
        let _ = writeln!(
            out,
            "[supervisor-pd] FAIL: Phase 2 fault NotifyWait (cycle={cycle})"
        );
        out.flush();
        newos_user_rt::exit(ShutdownStatus::Failed);
    }
    let worker_pd = fault_bits.trailing_zeros() as usize;
    match newos_user_rt::domain_get_fault_info(worker_pd) {
        Ok((newos_abi::DomainRoleId::Worker, esr, _elr)) if (esr >> 26) == 0 => {}
        other => {
            let _ = writeln!(
                out,
                "[supervisor-pd] FAIL: Phase 2 DomainGetFaultInfo mismatch (cycle={cycle}): {other:?}"
            );
            out.flush();
            newos_user_rt::exit(ShutdownStatus::Failed);
        }
    }
    let (rem_frames, reclaimed_len) = match newos_user_rt::mem_stats() {
        Ok(s) => s,
        Err(e) => {
            let _ = writeln!(out, "[supervisor-pd] FAIL: Phase 2 MemStats error: {e:?}");
            out.flush();
            newos_user_rt::exit(ShutdownStatus::Failed);
        }
    };
    if reclaimed_len == 0 {
        let _ = writeln!(
            out,
            "[supervisor-pd] FAIL: Phase 2 expected reclaimed frames > 0"
        );
        out.flush();
        newos_user_rt::exit(ShutdownStatus::Failed);
    }
    if newos_user_rt::domain_respawn(newos_abi::DomainRoleId::Worker) != Ok(worker_pd) {
        let _ = writeln!(
            out,
            "[supervisor-pd] FAIL: Phase 2 DomainRespawn(Worker) (cycle={cycle})"
        );
        out.flush();
        newos_user_rt::exit(ShutdownStatus::Failed);
    }
    drain_worker_boot_log(log_rx, out);
    let probe = 0xBEEF_0001u64 + cycle as u64;
    if newos_user_rt::ipc_call(CapId::BOOTSTRAP_EP, probe) != Ok((0x5E14, probe + 1)) {
        let _ = writeln!(
            out,
            "[supervisor-pd] FAIL: Phase 2 respawned worker IPC check (cycle={cycle})"
        );
        out.flush();
        newos_user_rt::exit(ShutdownStatus::Failed);
    }
    rem_frames
}

fn run_phase2_worker_chaos_selftest(
    log_rx: &mut IpcLogAssembler<256>,
    out: &mut BufferedConsole<1024>,
) {
    // Phase 2 Chaos Respawn & Zero-Leak Reclamation self-test:
    // First confirm no child protection domain faulted unexpectedly during boot (e.g., stack overflow).
    let pre_phase2_faults = newos_user_rt::notify_poll(CapId::BOOTSTRAP_FAULT_NOTIF).unwrap_or(0)
        & newos_abi::supervisor_notif::FAULT_PD_MASK;
    if pre_phase2_faults != 0 {
        let _ = writeln!(
            out,
            "[supervisor-pd] FAIL: unexpected boot EL0 fault bits before Phase 2 ({pre_phase2_faults:#x})"
        );
        out.flush();
        newos_user_rt::exit(ShutdownStatus::Failed);
    }
    // Deliberately crash `worker` at least twice via `udf #0` (`0xDEAD_C0DE`), verify fault notification +
    // `DomainGetFaultInfo`, verify `DomainRespawn` restores IPC service, and prove exact 0-frame leak.
    //
    // Other domains may still be starting and taking frames of their own while this runs, so
    // one unequal pair of readings proves nothing. A leak costs frames on every cycle and so
    // never gives two equal readings in a row; a neighbour's one-off allocation stops
    // disturbing the readings once it has happened. The test repeats until two consecutive
    // cycles agree and fails if none do within `MAX_CYCLES`.
    const MAX_CYCLES: usize = 6;
    let mut readings = [0u64; MAX_CYCLES];
    let mut taken = 0usize;
    let mut stable = false;
    while taken < MAX_CYCLES && !stable {
        let remaining = run_phase2_worker_cycle(taken, log_rx, out);
        stable = taken > 0 && readings[taken - 1] == remaining;
        readings[taken] = remaining;
        taken += 1;
    }
    if !stable {
        let _ = writeln!(
            out,
            "[supervisor-pd] FAIL: Phase 2 frame leak across respawn cycles ({:?})",
            &readings[..taken]
        );
        out.flush();
        newos_user_rt::exit(ShutdownStatus::Failed);
    }
    let _ = writeln!(
        out,
        "[supervisor-pd] Phase 2 chaos respawn & zero-leak reclamation ({taken} cycles, remaining_frames={}): OK",
        readings[taken - 1]
    );
}

#[cfg(all(feature = "net", feature = "ipv4", feature = "icmp"))]
fn verify_respawned_net_pd(out: &mut BufferedConsole<1024>) {
    // Wait briefly for respawned `net-pd` to re-initialize VirtIO-Net and respond on BOOTSTRAP_NET_EP.
    for _ in 0..20usize {
        if net_pd_ping([10, 0, 2, 2]).is_ok() {
            return;
        }
        let _ = newos_user_rt::sleep_ms(25);
    }
    let _ = writeln!(
        out,
        "[supervisor-pd] FAIL: Phase 2b respawned net-pd did not pass live ICMP ping"
    );
    out.flush();
    newos_user_rt::exit(ShutdownStatus::Failed);
}

fn selftest_fail(out: &mut BufferedConsole<1024>, what: &str) -> ! {
    let _ = writeln!(out, "[supervisor-pd] FAIL: {what}");
    out.flush();
    newos_user_rt::exit(ShutdownStatus::Failed)
}

/// Wait until `word` arrives on `BOOTSTRAP_LOG_EP` from the worker, forwarding any log chunks
/// from other domains that arrive in the meantime. Returns `false` on timeout.
fn wait_worker_log_ep_word(
    word: u64,
    log_rx: &mut IpcLogAssembler<256>,
    out: &mut BufferedConsole<1024>,
) -> bool {
    let mut line_buf = [0u8; 256];
    for _ in 0..2_000usize {
        match newos_user_rt::ipc_recv(CapId::BOOTSTRAP_LOG_EP) {
            Ok((badge, payload)) => {
                let from_worker = newos_abi::role_badge::decode_log_role(badge)
                    == newos_abi::role_badge::ROLE_WORKER;
                if from_worker && payload == word {
                    return true;
                }
                if let Some((line_badge, n)) = log_rx.push_chunk(badge, payload, &mut line_buf)
                    && let Ok(line) = core::str::from_utf8(&line_buf[..n])
                {
                    let role = newos_abi::role_badge::decode_log_role(line_badge);
                    let pd_id = newos_abi::role_badge::decode_log_pd_id(line_badge);
                    let role_name = newos_abi::role_badge::role_name(role);
                    let _ = writeln!(out, "[{role_name} pd={pd_id}] {line}");
                    out.flush();
                }
            }
            Err(SysError::WouldBlock) => {
                let _ = newos_user_rt::sleep_ms(1);
            }
            Err(_) => return false,
        }
    }
    false
}

/// Ask the worker to make an `IpcCall` on `BOOTSTRAP_LOG_EP`. The command is a plain send, so
/// the supervisor is not itself blocked waiting on the worker while the worker calls it.
fn trigger_worker_call(out: &mut BufferedConsole<1024>) {
    for _ in 0..2_000usize {
        match newos_user_rt::ipc_send(CapId::BOOTSTRAP_EP, worker_ipc::CMD_CALL_SUPERVISOR) {
            Ok(()) => return,
            Err(SysError::WouldBlock) => {
                let _ = newos_user_rt::sleep_ms(1);
            }
            Err(_) => break,
        }
    }
    selftest_fail(out, "Phase 2d could not deliver the call command to worker");
}

/// Answer the worker's pending call with `value` and wait for the worker to confirm that its
/// call returned.
fn reply_to_worker_call(
    value: u64,
    log_rx: &mut IpcLogAssembler<256>,
    out: &mut BufferedConsole<1024>,
) {
    match newos_user_rt::ipc_reply_recv(CapId::BOOTSTRAP_LOG_EP, value, true) {
        Ok((_, worker_ipc::CALL_DONE_WORD)) => return,
        Ok(_) | Err(SysError::WouldBlock) => {}
        Err(_) => selftest_fail(out, "Phase 2d reply to worker call was rejected"),
    }
    if !wait_worker_log_ep_word(worker_ipc::CALL_DONE_WORD, log_rx, out) {
        selftest_fail(out, "Phase 2d worker call did not return after the reply");
    }
}

/// Ask the worker what its last call returned.
fn query_worker_call_result(out: &mut BufferedConsole<1024>) -> u64 {
    for _ in 0..2_000usize {
        match newos_user_rt::ipc_call(CapId::BOOTSTRAP_EP, worker_ipc::CMD_QUERY_CALL_RESULT) {
            Ok((_, value)) => return value,
            Err(SysError::WouldBlock) => {
                let _ = newos_user_rt::sleep_ms(1);
            }
            Err(_) => break,
        }
    }
    selftest_fail(out, "Phase 2d could not query the worker's call result");
}

fn run_phase2d_reply_right_selftest(
    log_rx: &mut IpcLogAssembler<256>,
    out: &mut BufferedConsole<1024>,
) {
    // Phase 2d Reply-Right Negative Self-Test:
    //
    // 1. A call picked up with plain `IpcRecv` can still be answered.
    // 2. A reply withheld from a caller that is then destroyed must not be delivered to the
    //    new domain spawned into the same slot, even though that domain is itself blocked
    //    waiting for a reply on the same endpoint.
    const FIRST_REPLY: u64 = 0x600D_0000_0000_000A;
    const STALE_REPLY: u64 = 0x57A1_E000_0000_0000;
    const FRESH_REPLY: u64 = 0x600D_0000_0000_000B;

    // Part 1.
    trigger_worker_call(out);
    if !wait_worker_log_ep_word(worker_ipc::CALL_WORD, log_rx, out) {
        selftest_fail(out, "Phase 2d worker call never arrived (part 1)");
    }
    reply_to_worker_call(FIRST_REPLY, log_rx, out);
    if query_worker_call_result(out) != FIRST_REPLY {
        selftest_fail(
            out,
            "Phase 2d call received with IpcRecv did not get its reply",
        );
    }

    // Part 2: take the old worker's call and withhold the reply...
    trigger_worker_call(out);
    if !wait_worker_log_ep_word(worker_ipc::CALL_WORD, log_rx, out) {
        selftest_fail(out, "Phase 2d worker call never arrived (part 2)");
    }
    // ...destroy it while it is blocked on that call, and respawn a new worker.
    if destroy_domain_retry(CapId::BOOTSTRAP_WORKER_THREAD).is_err() {
        selftest_fail(out, "Phase 2d DomainDestroy(Worker)");
    }
    if newos_user_rt::domain_respawn(newos_abi::DomainRoleId::Worker).is_err() {
        selftest_fail(out, "Phase 2d DomainRespawn(Worker)");
    }
    drain_worker_boot_log(log_rx, out);
    // The new worker makes its own call and blocks waiting for the reply.
    trigger_worker_call(out);
    let _ = newos_user_rt::sleep_ms(50);
    // Now try to deliver the reply that was withheld from the old worker. The kernel must
    // drop it. The receive half may hand over the new worker's call straight away.
    let new_call_received = matches!(
        newos_user_rt::ipc_reply_recv(CapId::BOOTSTRAP_LOG_EP, STALE_REPLY, true),
        Ok((_, worker_ipc::CALL_WORD))
    );
    if !new_call_received && !wait_worker_log_ep_word(worker_ipc::CALL_WORD, log_rx, out) {
        selftest_fail(
            out,
            "Phase 2d new worker's call never arrived: it was woken by a stale reply",
        );
    }
    reply_to_worker_call(FRESH_REPLY, log_rx, out);
    let got = query_worker_call_result(out);
    if got != FRESH_REPLY {
        let _ = writeln!(
            out,
            "[supervisor-pd] FAIL: Phase 2d respawned worker received {got:#x}, expected {FRESH_REPLY:#x} (stale reply is {STALE_REPLY:#x})"
        );
        out.flush();
        newos_user_rt::exit(ShutdownStatus::Failed);
    }
    let _ = writeln!(
        out,
        "[supervisor-pd] Phase 2d reply rights (IpcRecv reply, stale reply after respawn dropped): OK"
    );
    out.flush();
}

fn run_phase2e_panic_respawn_selftest(
    log_rx: &mut IpcLogAssembler<256>,
    out: &mut BufferedConsole<1024>,
) {
    // Phase 2e Panic Reporting Self-Test: a Rust panic in a protection domain must reach the
    // supervisor as a fault (with a fault record), not disappear as a silent exit, because
    // the fault notification is the only thing that triggers a respawn.
    let mut delivered = false;
    for _ in 0..2_000usize {
        match newos_user_rt::ipc_send(CapId::BOOTSTRAP_EP, worker_ipc::CMD_PANIC) {
            Ok(()) => {
                delivered = true;
                break;
            }
            Err(SysError::WouldBlock) => {
                let _ = newos_user_rt::sleep_ms(1);
            }
            Err(_) => break,
        }
    }
    if !delivered {
        selftest_fail(
            out,
            "Phase 2e could not deliver the panic command to worker",
        );
    }
    let fault_bits = match newos_user_rt::notify_wait(
        CapId::BOOTSTRAP_FAULT_NOTIF,
        newos_abi::supervisor_notif::FAULT_PD_MASK,
        2_000_000_000,
    ) {
        Ok((bits, false)) if bits != 0 => bits,
        _ => selftest_fail(
            out,
            "Phase 2e no fault notification after a panic in worker (panic was not reported)",
        ),
    };
    let worker_pd = fault_bits.trailing_zeros() as usize;
    match newos_user_rt::domain_get_fault_info(worker_pd) {
        Ok((newos_abi::DomainRoleId::Worker, _esr, _elr)) => {}
        _ => selftest_fail(out, "Phase 2e fault record missing or not for Worker"),
    }
    if newos_user_rt::domain_respawn(newos_abi::DomainRoleId::Worker).is_err() {
        selftest_fail(out, "Phase 2e DomainRespawn(Worker)");
    }
    drain_worker_boot_log(log_rx, out);
    const PROBE: u64 = 0xBEEF_2E00;
    if newos_user_rt::ipc_call(CapId::BOOTSTRAP_EP, PROBE) != Ok((0x5E14, PROBE + 1)) {
        selftest_fail(out, "Phase 2e respawned worker IPC check");
    }
    let _ = writeln!(
        out,
        "[supervisor-pd] Phase 2e panic reported as fault and worker respawned: OK"
    );
    out.flush();
}

fn run_phase2f_phys_addr_selftest(out: &mut BufferedConsole<1024>) {
    // Phase 2f Physical Address Self-Test: the kernel gives out a physical address only to
    // a caller that presents an `IoSpace`, never on the strength of a `VSpace` alone.
    static PROBE: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
    for not_an_iospace in [
        CapId::BOOTSTRAP_EP,
        CapId::BOOTSTRAP_VSPACE,
        CapId::BOOTSTRAP_NOTIF,
    ] {
        if newos_user_rt::virt_to_phys_with_cap(CapId::BOOTSTRAP_VSPACE, not_an_iospace, &PROBE)
            .is_ok()
        {
            selftest_fail(out, "Phase 2f physical address given without an IoSpace");
        }
    }
    let first = newos_user_rt::virt_to_phys(&PROBE);
    let second = newos_user_rt::virt_to_phys(&PROBE);
    match (first, second) {
        (Ok(a), Ok(b)) if a == b && a != 0 => {}
        _ => selftest_fail(out, "Phase 2f physical address with an IoSpace"),
    }
    let _ = writeln!(
        out,
        "[supervisor-pd] Phase 2f physical address needs an IoSpace: OK"
    );
    out.flush();
}

fn run_phase2g_stale_thread_cap_selftest(
    log_rx: &mut IpcLogAssembler<256>,
    out: &mut BufferedConsole<1024>,
) {
    // Phase 2g Stale Thread Capability Self-Test: a `Thread` capability names one domain
    // instance. After that domain is destroyed and a new one takes its slot, an old copy of
    // the capability must not control the newcomer.
    let Ok(stale) = newos_user_rt::cap_copy(CapId::BOOTSTRAP_WORKER_THREAD, None) else {
        selftest_fail(out, "Phase 2g could not copy the worker Thread capability");
    };
    if newos_user_rt::set_priority(stale, 100).is_err() {
        selftest_fail(out, "Phase 2g copy does not control the live worker");
    }
    if destroy_domain_retry(CapId::BOOTSTRAP_WORKER_THREAD).is_err() {
        selftest_fail(out, "Phase 2g DomainDestroy(Worker)");
    }
    if newos_user_rt::domain_respawn(newos_abi::DomainRoleId::Worker).is_err() {
        selftest_fail(out, "Phase 2g DomainRespawn(Worker)");
    }
    drain_worker_boot_log(log_rx, out);
    if newos_user_rt::set_priority(stale, 1).is_ok() {
        selftest_fail(
            out,
            "Phase 2g stale Thread capability changed the new worker's priority",
        );
    }
    if newos_user_rt::domain_destroy(stale).is_ok() {
        selftest_fail(
            out,
            "Phase 2g stale Thread capability destroyed the new worker",
        );
    }
    const PROBE: u64 = 0xBEEF_2600;
    if newos_user_rt::ipc_call(CapId::BOOTSTRAP_EP, PROBE) != Ok((0x5E14, PROBE + 1)) {
        selftest_fail(
            out,
            "Phase 2g new worker does not answer after stale-capability use",
        );
    }
    let _ = newos_user_rt::cap_delete(stale);
    let _ = writeln!(
        out,
        "[supervisor-pd] Phase 2g stale Thread capability cannot control a respawned domain: OK"
    );
    out.flush();
}

fn run_phase2h_pinned_frame_selftest(out: &mut BufferedConsole<1024>) {
    // Phase 2h Pinned Frame Self-Test: a frame whose address was given to a device must not
    // go back to the free pool when its capability is deleted, or the device would keep
    // writing into memory that now belongs to something else.
    let remaining = |out: &mut BufferedConsole<1024>| match newos_user_rt::mem_stats() {
        Ok((frames, _)) => frames,
        Err(_) => selftest_fail(out, "Phase 2h MemStats"),
    };
    let retype = |out: &mut BufferedConsole<1024>| match newos_user_rt::untyped_retype(
        CapId::BOOTSTRAP_UNTYPED,
        newos_abi::ObjectType::Frame,
        None,
    ) {
        Ok(cap) => cap,
        Err(_) => selftest_fail(out, "Phase 2h UntypedRetype(Frame)"),
    };

    // Control: an unpinned frame comes back when its only capability is deleted.
    let before = remaining(out);
    let plain = retype(out);
    if remaining(out) != before - 1 {
        selftest_fail(
            out,
            "Phase 2h retyping a frame did not take one from the pool",
        );
    }
    if newos_user_rt::cap_delete(plain).is_err() || remaining(out) != before {
        selftest_fail(out, "Phase 2h an unpinned frame was not returned on delete");
    }

    // A pinned frame does not. It stays out of the pool for good: with its capability gone
    // nothing can unpin it, which is the price of the test (one 4 KiB frame).
    let pinned = retype(out);
    if newos_user_rt::dma_map(CapId::BOOTSTRAP_IOSPACE, pinned, 0, 0).is_err() {
        selftest_fail(out, "Phase 2h DmaMap of a retyped frame");
    }
    if newos_user_rt::cap_delete(pinned).is_err() {
        selftest_fail(out, "Phase 2h CapDelete of a pinned frame");
    }
    if remaining(out) != before - 1 {
        selftest_fail(
            out,
            "Phase 2h a frame pinned for DMA was returned to the free pool",
        );
    }
    let _ = writeln!(
        out,
        "[supervisor-pd] Phase 2h frame pinned for DMA is not reclaimed on delete: OK"
    );
    out.flush();
}

fn run_phase2i_capability_authority_selftest(out: &mut BufferedConsole<1024>) {
    // Phase 2i Capability Authority Negative Self-Test, through the real system call path:
    // a derived capability never carries more than it was given, a badge cannot be changed,
    // revoked and deleted capabilities stop working, and a page cannot be writable and
    // executable at once.
    use newos_abi::Rights;
    use newos_user_rt::{cap_delete, cap_mint, cap_revoke, notify_signal};

    // Two bits of the general notification that nothing else uses.
    const SIGNAL_BIT: u64 = 1 << 50;
    const BADGE_BIT: u64 = 1 << 51;
    const TEST_BITS: u64 = SIGNAL_BIT | BADGE_BIT;
    const SOURCE: CapId = CapId::BOOTSTRAP_NOTIF;
    // Collect (and clear) the test bits through `cap`, leaving all other bits alone.
    let take = |cap: CapId| newos_user_rt::notify_wait(cap, TEST_BITS, 1_000_000).map(|r| r.0);
    let _ = take(SOURCE);

    // 1. Rights are attenuated: a read-only copy can read but cannot signal.
    let Ok(read_only) = cap_mint(SOURCE, None, Rights::READ, None) else {
        selftest_fail(out, "Phase 2i could not mint a read-only capability");
    };
    if notify_signal(read_only, SIGNAL_BIT) != Err(SysError::InsufficientRights) {
        selftest_fail(out, "Phase 2i a read-only capability was allowed to signal");
    }
    if take(SOURCE) != Ok(0) {
        selftest_fail(out, "Phase 2i a refused signal was delivered anyway");
    }

    // 2. Rights cannot be regained: without GRANT nothing can be derived at all, and with
    //    GRANT a request for every right still yields only what the parent has.
    if cap_mint(read_only, None, Rights::ALL, None) != Err(SysError::InsufficientRights) {
        selftest_fail(out, "Phase 2i a capability without GRANT was derived from");
    }
    let no_revoke = Rights::READ.union(Rights::WRITE).union(Rights::GRANT);
    let Ok(parent) = cap_mint(SOURCE, None, no_revoke, None) else {
        selftest_fail(out, "Phase 2i could not mint the parent capability");
    };
    let Ok(child) = cap_mint(parent, None, Rights::ALL, None) else {
        selftest_fail(out, "Phase 2i could not mint the child capability");
    };
    if cap_revoke(child) != Err(SysError::InsufficientRights) {
        selftest_fail(
            out,
            "Phase 2i a child gained a right its parent does not have",
        );
    }
    if notify_signal(child, SIGNAL_BIT).is_err() || take(read_only) != Ok(SIGNAL_BIT) {
        selftest_fail(
            out,
            "Phase 2i attenuated capabilities lost the rights they do have",
        );
    }

    // 3. A badge is fixed once set, and overrides whatever the holder tries to send.
    let Ok(badged) = cap_mint(SOURCE, None, Rights::ALL, Some(BADGE_BIT)) else {
        selftest_fail(out, "Phase 2i could not mint a badged capability");
    };
    if cap_mint(badged, None, Rights::ALL, Some(SIGNAL_BIT)) != Err(SysError::InsufficientRights)
        || cap_mint(SOURCE, None, Rights::ALL, Some(0)) != Err(SysError::InvalidArgument)
    {
        selftest_fail(out, "Phase 2i a badge could be replaced or set to zero");
    }
    if notify_signal(badged, SIGNAL_BIT).is_err() || take(SOURCE) != Ok(BADGE_BIT) {
        selftest_fail(
            out,
            "Phase 2i a badged capability sent something other than its badge",
        );
    }

    // 4. Revoking removes every descendant and leaves the revoked capability itself usable.
    let Ok(grandchild) = cap_mint(badged, None, Rights::READ.union(Rights::WRITE), None) else {
        selftest_fail(out, "Phase 2i could not mint under the badged capability");
    };
    if !matches!(cap_revoke(badged), Ok(n) if n >= 1) {
        selftest_fail(out, "Phase 2i CapRevoke removed nothing");
    }
    if notify_signal(grandchild, SIGNAL_BIT) != Err(SysError::InvalidCapability) {
        selftest_fail(out, "Phase 2i a revoked capability still works");
    }
    if notify_signal(badged, SIGNAL_BIT).is_err() || take(SOURCE) != Ok(BADGE_BIT) {
        selftest_fail(
            out,
            "Phase 2i CapRevoke damaged the capability it was called on",
        );
    }
    if notify_signal(child, SIGNAL_BIT).is_err() || take(SOURCE) != Ok(SIGNAL_BIT) {
        selftest_fail(out, "Phase 2i CapRevoke removed an unrelated capability");
    }

    // 5. A deleted capability is dead, and stays dead.
    if cap_delete(badged).is_err()
        || notify_signal(badged, SIGNAL_BIT) != Err(SysError::InvalidCapability)
        || cap_delete(badged) != Err(SysError::InvalidCapability)
    {
        selftest_fail(
            out,
            "Phase 2i a deleted capability still works or deleted twice",
        );
    }

    // 6. A capability of the wrong kind is refused, and so is a writable+executable page.
    if notify_signal(CapId::BOOTSTRAP_EP, SIGNAL_BIT) != Err(SysError::InvalidArgument) {
        selftest_fail(out, "Phase 2i an Endpoint was accepted as a Notification");
    }
    if newos_user_rt::map_page(0x3000_0000, Rights::WRITE.union(Rights::EXEC))
        != Err(SysError::InvalidArgument)
    {
        selftest_fail(out, "Phase 2i a writable and executable page was mapped");
    }

    if cap_delete(child).is_err() || cap_delete(parent).is_err() || cap_delete(read_only).is_err() {
        selftest_fail(out, "Phase 2i cleanup");
    }
    if take(SOURCE) != Ok(0) {
        selftest_fail(out, "Phase 2i left signal bits behind");
    }
    let _ = writeln!(
        out,
        "[supervisor-pd] Phase 2i capability authority (attenuation, badge, revoke, delete, W^X): OK"
    );
    out.flush();
}

fn run_phase2b_server_chaos_selftest(out: &mut BufferedConsole<1024>) {
    // Phase 2b All-Server Chaos Respawn & Zero-Leak Verification:
    // Destroy and respawn every isolated permanent server (Shell, Net, Key, Ssh) via its
    // deterministic child `Thread` capability and verify frame reclamation + post-respawn liveness.
    let servers = [
        (
            "Shell",
            CapId::BOOTSTRAP_SHELL_THREAD,
            newos_abi::DomainRoleId::Shell,
        ),
        (
            "Net",
            CapId::BOOTSTRAP_NET_THREAD,
            newos_abi::DomainRoleId::Net,
        ),
        (
            "Key",
            CapId::BOOTSTRAP_KEY_THREAD,
            newos_abi::DomainRoleId::Key,
        ),
        (
            "Ssh",
            CapId::BOOTSTRAP_SSH_THREAD,
            newos_abi::DomainRoleId::Ssh,
        ),
    ];
    let mut respawned_count = 0usize;
    #[cfg(all(feature = "net", feature = "ipv4", feature = "icmp"))]
    let mut net_respawned = false;
    for (name, cap, role) in servers {
        match destroy_domain_retry(cap) {
            Ok(()) => {}
            Err(SysError::InvalidCapability) => continue,
            Err(e) => {
                let _ = writeln!(
                    out,
                    "[supervisor-pd] FAIL: Phase 2b DomainDestroy({name}) error: {e:?}"
                );
                out.flush();
                newos_user_rt::exit(ShutdownStatus::Failed);
            }
        }
        let Ok((_rem, reclaimed)) = newos_user_rt::mem_stats() else {
            let _ = writeln!(out, "[supervisor-pd] FAIL: Phase 2b MemStats({name})");
            out.flush();
            newos_user_rt::exit(ShutdownStatus::Failed);
        };
        if reclaimed == 0 {
            let _ = writeln!(
                out,
                "[supervisor-pd] FAIL: Phase 2b expected reclaimed frames > 0 after destroying {name}"
            );
            out.flush();
            newos_user_rt::exit(ShutdownStatus::Failed);
        }
        if let Err(e) = newos_user_rt::domain_respawn(role) {
            let _ = writeln!(
                out,
                "[supervisor-pd] FAIL: Phase 2b DomainRespawn({name}) error: {e:?}"
            );
            out.flush();
            newos_user_rt::exit(ShutdownStatus::Failed);
        }
        respawned_count += 1;
        #[cfg(all(feature = "net", feature = "ipv4", feature = "icmp"))]
        if role == newos_abi::DomainRoleId::Net {
            net_respawned = true;
        }
    }
    if respawned_count > 0 {
        let _ = newos_user_rt::sleep_ms(30);
        let post_faults = newos_user_rt::notify_poll(CapId::BOOTSTRAP_FAULT_NOTIF).unwrap_or(0)
            & newos_abi::supervisor_notif::FAULT_PD_MASK;
        if post_faults != 0 {
            let _ = writeln!(
                out,
                "[supervisor-pd] FAIL: Phase 2b unexpected fault after server respawn ({post_faults:#x})"
            );
            out.flush();
            newos_user_rt::exit(ShutdownStatus::Failed);
        }
    }
    #[cfg(all(feature = "net", feature = "ipv4", feature = "icmp"))]
    if net_respawned {
        verify_respawned_net_pd(out);
    }
    let _ = writeln!(
        out,
        "[supervisor-pd] Phase 2b multi-server chaos respawn (respawned={respawned_count}): OK"
    );
    out.flush();
}

fn run_phase3a_aarch64_bench(out: &mut BufferedConsole<1024>) {
    // Phase 3a On-Target AArch64 Cycle & Tail-Latency Benchmark Suite (256 samples each):
    // Measures real EL0<->EL1<->EL0 IpcCall round-trip, NotifySignal+NotifyWait fastpath,
    // and shared-memory SpscRing 4 KiB framed byte burst on AArch64 CNTVCT_EL0.
    const SAMPLES: usize = 256;
    let mut ipc_samples = [0u64; SAMPLES];
    for (i, slot) in ipc_samples.iter_mut().enumerate() {
        let t0 = newos_user_rt::read_cycles().unwrap_or(0);
        let _ = newos_user_rt::ipc_call(CapId::BOOTSTRAP_EP, 0x3A00_0000 + i as u64);
        let t1 = newos_user_rt::read_cycles().unwrap_or(0);
        *slot = t1.saturating_sub(t0);
    }
    ipc_samples.sort_unstable();
    let ipc_p50 = ipc_samples[SAMPLES / 2];
    let ipc_p99 = ipc_samples[(SAMPLES * 99) / 100];
    let ipc_p999 = ipc_samples[(SAMPLES * 999) / 1000];
    let ipc_max = ipc_samples[SAMPLES - 1];

    let _ = newos_user_rt::notify_poll(CapId::BOOTSTRAP_NOTIF);
    let mut notif_samples = [0u64; SAMPLES];
    for slot in &mut notif_samples {
        let t0 = newos_user_rt::read_cycles().unwrap_or(0);
        let _ = newos_user_rt::notify_signal(CapId::BOOTSTRAP_NOTIF, 1);
        let _ = newos_user_rt::notify_wait(CapId::BOOTSTRAP_NOTIF, 1, 0);
        let t1 = newos_user_rt::read_cycles().unwrap_or(0);
        *slot = t1.saturating_sub(t0);
    }
    notif_samples.sort_unstable();
    let notif_p50 = notif_samples[SAMPLES / 2];
    let notif_p99 = notif_samples[(SAMPLES * 99) / 100];
    let notif_p999 = notif_samples[(SAMPLES * 999) / 1000];
    let notif_max = notif_samples[SAMPLES - 1];

    let ring = newos_abi::ring::SpscRing::<64>::new();
    let src = [0x5Au8; 256];
    let mut dst = [0u8; 256];
    let t0 = newos_user_rt::read_cycles().unwrap_or(0);
    for _ in 0..16usize {
        // 16 x 256 B = 4 KiB framed SpscRing burst (zero syscalls in data path)
        if ring.try_push_bytes(&src) != Ok(256) || ring.try_pop_bytes(&mut dst) != Some(256) {
            let _ = writeln!(
                out,
                "[supervisor-pd] FAIL: Phase 3a SpscRing byte burst check"
            );
            out.flush();
            newos_user_rt::exit(ShutdownStatus::Failed);
        }
    }
    let ring_4k_cycles = newos_user_rt::read_cycles().unwrap_or(0).saturating_sub(t0);
    let _ = writeln!(
        out,
        "[bench-aarch64] IpcCall(ticks): p50={ipc_p50} p99={ipc_p99} p99.9={ipc_p999} max={ipc_max} | NotifyWait(ticks): p50={notif_p50} p99={notif_p99} p99.9={notif_p999} max={notif_max} | SpscRing-4KiB(ticks): {ring_4k_cycles} (0 syscalls)"
    );
}

pub fn main() -> ! {
    let mut out = BufferedConsole::<1024>::new();
    let mut log_rx = IpcLogAssembler::<256>::new();
    let info = newos_user_rt::sys_info();
    let _ = newos_user_rt::set_fault_handler(supervisor_recover);

    let boot_notif = newos_user_rt::notify_poll(CapId::BOOTSTRAP_FAULT_NOTIF).unwrap_or(0);
    if (boot_notif & newos_abi::supervisor_notif::SUPERVISOR_RESPAWNED_BIT) != 0 {
        if info.interactive_shell {
            let _ = writeln!(
                out,
                "[supervisor-pd] resumed in fresh TTBR0_EL1 VSpace after PD 0 respawn"
            );
            out.flush();
            run_root_supervisor(&mut out, 0)
        }
        let _ = writeln!(
            out,
            "[supervisor-pd] Phase 2c PD 0 fresh-VSpace respawn: OK"
        );
        let _ = writeln!(
            out,
            "[supervisor-pd] triggering deliberate EL0 hardware fault (`udf #0`) to verify crash isolation..."
        );
        out.flush();
        newos_user_rt::trigger_user_fault()
    }

    if info.interactive_shell {
        // Standalone `newos-shell-pd` runs in its own isolated EL0 process; PD 0 serves as the
        // minimal root supervisor + hardware watchdog loop.
        run_root_supervisor(&mut out, 0)
    }

    // Automated self-test mode (`cargo xtask test`)
    let _ = writeln!(
        out,
        "[supervisor-pd] hello from EL0 (isolated TTBR0_EL1 VSpace)!"
    );
    out.flush();

    if info.domain_count > 1 {
        drain_worker_boot_log(&mut log_rx, &mut out);
    }

    run_ipc_and_ring_selftest(&mut out);
    run_shell_selftest(&mut out);
    #[cfg(all(
        feature = "net",
        any(feature = "ipv4", all(feature = "ipv6", feature = "udp"))
    ))]
    run_net_selftest(&mut out);
    run_phase1_el1_selftest(&mut out);
    run_phase2_worker_chaos_selftest(&mut log_rx, &mut out);
    run_phase2d_reply_right_selftest(&mut log_rx, &mut out);
    run_phase2e_panic_respawn_selftest(&mut log_rx, &mut out);
    run_phase2f_phys_addr_selftest(&mut out);
    run_phase2g_stale_thread_cap_selftest(&mut log_rx, &mut out);
    run_phase2h_pinned_frame_selftest(&mut out);
    run_phase2i_capability_authority_selftest(&mut out);
    run_phase2b_server_chaos_selftest(&mut out);
    run_phase3a_aarch64_bench(&mut out);

    // Phase 2c: Request a full fresh-VSpace PD 0 respawn via `ThreadExit`.
    // On re-entry, `main()` observes `SUPERVISOR_RESPAWNED_BIT`, logs Phase 2c OK, and triggers
    // the deliberate `udf #0` EL0 fault to verify in-place `supervisor_recover()` as well.
    let _ = writeln!(
        out,
        "[supervisor-pd] triggering fresh-VSpace PD 0 respawn (`ThreadExit`) to verify supervisor self-healing..."
    );
    out.flush();
    newos_user_rt::thread_exit()
}
