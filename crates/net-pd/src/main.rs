#![no_std]
#![no_main]

//! Isolated EL0 Network & DMA Plane Protection Domain (`newos-net-pd`, PD 2).
//!
//! Strict least-privilege capability set:
//! - `CapId::BOOTSTRAP_NET_MMIO` (`R|W`) — RP1 Cadence GEM (Pi 5) or VirtIO-Net (QEMU)
//! - `CapId::BOOTSTRAP_VSPACE` (`R` only) — `VirtToPhys` DMA translation only
//! - `CapId::BOOTSTRAP_NET_EP` (`R|W`) — server endpoint for `newos-ssh-pd` (`0x1004`), `supervisor-pd` (`0x1000`), and `shell-pd` (`0x1005`)
//! - `CapId::BOOTSTRAP_LOG_EP` (`W`, badge 2) — write-only diagnostic log
//!
//! Explicitly holds ZERO access to `RNG_MMIO`, `KEY_EP`, `AUTH_GATE_EP`, `SSH_SHELL_EP`,
//! `CONSOLE`, `POWER`, `UNTYPED`, `THREAD`, or `CNODE`.

use core::fmt::Write;
use core::panic::PanicInfo;
use core::sync::atomic::Ordering;
use newos_abi::CapId;
use newos_abi::dma::DmaPage;
#[cfg(feature = "tcp")]
use newos_abi::ring::StagedBytes;
#[cfg(feature = "tcp")]
use newos_abi::{SysError, net_ipc};
#[cfg(all(feature = "tcp", feature = "ipv4", feature = "dns"))]
use newos_net::DnsStatus;
#[cfg(all(
    feature = "tcp",
    any(feature = "driver-virtio", feature = "driver-gem")
))]
use newos_net::MmioDmaTransport;
#[cfg(all(feature = "tcp", feature = "ipv4", feature = "icmp"))]
use newos_net::PingStatus;
#[cfg(feature = "tcp")]
use newos_net::{
    CycleClock, NetClock, NetConfig, NetDevice, NetStack, NetStackStorage, NicKind, SSH_PORT,
    TcpEvent,
};
#[cfg(all(feature = "tcp", feature = "driver-gem"))]
use newos_net::{GemDma, GemNetDevice};
#[cfg(all(feature = "tcp", feature = "driver-virtio"))]
use newos_net::{VirtioNetDevice, VirtioNetDma};
use newos_user_rt::IpcLogConsole;

const NET_DMA_RING_VADDR: u64 = 0x0000_6000_0002_0000;
#[cfg(feature = "tcp")]
const NET_SSH_RING_VADDR: u64 = 0x0000_6000_0000_0000;
#[cfg(feature = "tcp")]
const IRQ_BIT: u64 = 1 << 0;
#[cfg(feature = "tcp")]
const TX_DOORBELL_BIT: u64 = 1 << 1;
#[cfg(feature = "tcp")]
const SSH_RX_READY_BIT: u64 = 1 << 0;

/// Static EL0 DMA rings & packet buffers (`Sync` via atomics).
#[cfg(all(feature = "tcp", feature = "driver-virtio"))]
static VIRTIO_DMA: VirtioNetDma = VirtioNetDma::new();
#[cfg(all(feature = "tcp", feature = "driver-gem"))]
static GEM_DMA: GemDma = GemDma::new();

#[cfg(all(
    feature = "tcp",
    any(feature = "driver-virtio", feature = "driver-gem")
))]
struct CapNetTransport;

#[cfg(all(
    feature = "tcp",
    any(feature = "driver-virtio", feature = "driver-gem")
))]
impl MmioDmaTransport for CapNetTransport {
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

#[cfg(feature = "tcp")]
struct SupervisorDnsBuf {
    buf: [u8; 128],
    len: usize,
}

#[cfg(feature = "tcp")]
impl SupervisorDnsBuf {
    const fn new() -> Self {
        Self {
            buf: [0u8; 128],
            len: 0,
        }
    }

    const fn reset(&mut self) {
        self.len = 0;
    }

    fn push(&mut self, bytes: &[u8]) -> Option<usize> {
        let new_len = self.len.checked_add(bytes.len())?;
        if new_len > self.buf.len() {
            return None;
        }
        self.buf[self.len..new_len].copy_from_slice(bytes);
        self.len = new_len;
        Some(self.len)
    }

    #[cfg(all(feature = "ipv4", feature = "dns"))]
    fn as_str(&self) -> Option<&str> {
        core::str::from_utf8(&self.buf[..self.len]).ok()
    }
}

#[cfg(feature = "tcp")]
struct NetIpcRequest<'a> {
    badge: u64,
    op: u8,
    raw_req: u64,
    payload: &'a [u8],
    now_ms: i64,
}

#[cfg(feature = "tcp")]
fn pump_ring_tx<D: NetDevice>(
    stack: &mut NetStack<'_, D>,
    net_ssh_ring: Option<&newos_user_rt::SharedRingPair>,
    staged: &mut StagedBytes<256>,
) {
    /// Upper bound on frames moved per pass, so a peer that keeps pushing cannot keep this
    /// domain from polling the network stack and serving control requests.
    const MAX_FRAMES_PER_PASS: usize = 16;
    // Drain outbound TCP payloads submitted by `ssh-pd` over the shared `SpscRing` (`b_to_a`).
    let Some(ring) = net_ssh_ring else {
        return;
    };
    if !stack.is_connected() {
        // No connection to send on: whatever is staged or queued belongs to a connection
        // that has ended and must not leak into the next one.
        staged.clear();
        let mut scratch = [0u8; 256];
        for _ in 0..MAX_FRAMES_PER_PASS {
            if ring.b_to_a.try_pop_bytes(&mut scratch).is_none() {
                break;
            }
        }
        return;
    }
    for _ in 0..MAX_FRAMES_PER_PASS {
        if staged.refill(|buf| ring.b_to_a.try_pop_bytes(buf).unwrap_or(0)) == 0 {
            break;
        }
        // The socket may accept only part of the frame. Keep the rest staged and offer it
        // again next pass instead of dropping it.
        let sent = stack.send(staged.pending());
        staged.consume(sent);
        if !staged.is_empty() {
            break;
        }
    }
}

#[cfg(feature = "tcp")]
fn pump_ring_rx<D: NetDevice>(
    stack: &mut NetStack<'_, D>,
    net_ssh_ring: Option<&newos_user_rt::SharedRingPair>,
    staged: &mut StagedBytes<256>,
) {
    // Forward inbound TCP payloads into the shared `SpscRing` (`a_to_b`) and ring `ssh-pd`'s doorbell.
    if let Some(ring) = net_ssh_ring {
        if !stack.is_connected() && !stack.can_recv() {
            staged.clear();
        }
        let mut pushed_any = false;
        for _ in 0..4 {
            // Bytes already taken from the socket stay staged until the ring accepts them;
            // only then is more read from the socket.
            if staged.refill(|buf| stack.recv(buf)) == 0 {
                break;
            }
            if staged.flush_to_ring(&ring.a_to_b) {
                pushed_any = true;
            } else {
                break;
            }
        }
        if pushed_any || !staged.is_empty() {
            let _ = newos_user_rt::notify_signal(CapId::BOOTSTRAP_SSH_NOTIF, SSH_RX_READY_BIT);
        }
    }
}

#[cfg(feature = "tcp")]
fn wait_net_events<D: NetDevice + newos_net::IrqAckDevice>(
    stack: &mut NetStack<'_, D>,
    now_ms: i64,
    irq_bound: bool,
) {
    let max_delay = if stack.has_pending_control_op() {
        5
    } else {
        50
    };
    let delay_ms = stack
        .poll_delay_ms(now_ms)
        .unwrap_or(20)
        .clamp(1, max_delay);
    let mask = IRQ_BIT | TX_DOORBELL_BIT | newos_abi::RING_PEER_RESET_BIT;
    if let Ok((bits, _timed_out)) = newos_user_rt::notify_wait(
        CapId::BOOTSTRAP_NET_NOTIF,
        mask,
        delay_ms.saturating_mul(1_000_000),
    ) {
        if (bits & newos_abi::RING_PEER_RESET_BIT) != 0 {
            stack.abort();
        }
        if irq_bound && (bits & IRQ_BIT) != 0 {
            stack.device().ack_interrupts();
            let _ = newos_user_rt::irq_ack(CapId::BOOTSTRAP_NET_IRQ);
        }
    } else {
        let _ = newos_user_rt::sleep_ms(delay_ms);
    }
}

#[cfg(feature = "tcp")]
fn serve_net_loop<D: NetDevice + newos_net::IrqAckDevice>(
    mut stack: NetStack<'_, D>,
    driver_id: u8,
    mut clock: CycleClock<fn() -> u64>,
    out: &mut IpcLogConsole<256>,
) -> ! {
    let mut pending_reply: Option<u64> = None;
    let mut last_ip = stack.config().ip;
    let mut dns_buf = SupervisorDnsBuf::new();

    let net_ssh_ring = newos_user_rt::map_shared_ring_pair(
        CapId::BOOTSTRAP_VSPACE,
        CapId::BOOTSTRAP_NET_SSH_RING,
        NET_SSH_RING_VADDR,
    )
    .ok();

    let irq_bound = newos_user_rt::irq_bind(
        CapId::BOOTSTRAP_NET_IRQ,
        CapId::BOOTSTRAP_NET_NOTIF,
        0,
        newos_abi::IrqTriggerMode::LevelHigh,
    )
    .is_ok();

    let mut staged_tx = StagedBytes::<256>::new();
    let mut staged_rx = StagedBytes::<256>::new();

    loop {
        pump_ring_tx(&mut stack, net_ssh_ring, &mut staged_tx);

        let now_ms = clock.now_millis();
        match stack.poll(now_ms) {
            TcpEvent::Connected => {
                let _ = writeln!(
                    out,
                    "[net-pd] TCP :{} client connected",
                    stack.listen_port()
                );
                out.flush();
                let _ = newos_user_rt::notify_signal(CapId::BOOTSTRAP_SSH_NOTIF, SSH_RX_READY_BIT);
            }
            TcpEvent::Disconnected => {
                let _ = writeln!(
                    out,
                    "[net-pd] TCP :{} client disconnected",
                    stack.listen_port()
                );
                out.flush();
                let _ = newos_user_rt::notify_signal(CapId::BOOTSTRAP_SSH_NOTIF, SSH_RX_READY_BIT);
            }
            TcpEvent::None => {}
        }

        pump_ring_rx(&mut stack, net_ssh_ring, &mut staged_rx);

        let cur_ip = stack.config().ip;
        if cur_ip != last_ip {
            last_ip = cur_ip;
            let _ = writeln!(
                out,
                "[net-pd] IPv4 updated: {}.{}.{}.{}/{}",
                cur_ip[0],
                cur_ip[1],
                cur_ip[2],
                cur_ip[3],
                stack.config().prefix_len
            );
            out.flush();
        }

        match newos_user_rt::ipc_reply_recv(
            CapId::BOOTSTRAP_NET_EP,
            pending_reply.unwrap_or(0),
            pending_reply.is_some(),
        ) {
            Ok((badge, raw_req)) => {
                let (op, buf, len) = net_ipc::decode_request(raw_req);
                let req = NetIpcRequest {
                    badge,
                    op,
                    raw_req,
                    payload: &buf[..len],
                    now_ms,
                };
                pending_reply = Some(handle_request(&mut stack, driver_id, &mut dns_buf, &req));
            }
            Err(SysError::WouldBlock) => {
                pending_reply = None;
                wait_net_events(&mut stack, now_ms, irq_bound);
            }
            Err(err) => {
                let _ = writeln!(
                    out,
                    "[net-pd] fatal IPC error (code={}); exiting",
                    err as u64
                );
                out.flush();
                newos_user_rt::thread_exit();
            }
        }
    }
}

#[cfg(feature = "tcp")]
fn handle_request<D: NetDevice>(
    stack: &mut NetStack<'_, D>,
    driver_id: u8,
    dns_buf: &mut SupervisorDnsBuf,
    req: &NetIpcRequest<'_>,
) -> u64 {
    if matches!(req.badge, net_ipc::BADGE_SUPERVISOR | net_ipc::BADGE_SHELL) {
        handle_control_request(stack, driver_id, dns_buf, req)
    } else if req.badge == net_ipc::BADGE_SSH {
        handle_ssh_request(stack, req)
    } else {
        0
    }
}

#[cfg(feature = "tcp")]
fn handle_supervisor_dns_request<D: NetDevice>(
    stack: &mut NetStack<'_, D>,
    dns_buf: &mut SupervisorDnsBuf,
    req: &NetIpcRequest<'_>,
) -> u64 {
    #[cfg(not(all(feature = "ipv4", feature = "dns")))]
    let _ = (stack, req.now_ms);
    match req.op {
        net_ipc::OP_DNS_CHUNK_BASE => {
            if req.payload.is_empty() {
                dns_buf.reset();
                0
            } else {
                dns_buf.push(req.payload).map_or(u64::MAX, |n| n as u64)
            }
        }
        net_ipc::OP_DNS_START => {
            #[cfg(all(feature = "ipv4", feature = "dns"))]
            {
                let Some(host) = dns_buf.as_str() else {
                    return net_ipc::encode_dns_reply(net_ipc::DNS_ERR, [0; 4]);
                };
                if host.is_empty() {
                    return net_ipc::encode_dns_reply(net_ipc::DNS_ERR, [0; 4]);
                }
                match stack.dns_start(host, req.now_ms) {
                    Ok(()) => net_ipc::encode_dns_reply(net_ipc::DNS_PENDING, [0; 4]),
                    Err(_) => net_ipc::encode_dns_reply(net_ipc::DNS_ERR, [0; 4]),
                }
            }
            #[cfg(not(all(feature = "ipv4", feature = "dns")))]
            {
                net_ipc::encode_dns_reply(net_ipc::DNS_ERR, [0; 4])
            }
        }
        net_ipc::OP_DNS_POLL => {
            #[cfg(all(feature = "ipv4", feature = "dns"))]
            {
                match stack.dns_status() {
                    DnsStatus::Idle => net_ipc::encode_dns_reply(net_ipc::DNS_IDLE, [0; 4]),
                    DnsStatus::Pending => net_ipc::encode_dns_reply(net_ipc::DNS_PENDING, [0; 4]),
                    DnsStatus::Resolved(ip) => net_ipc::encode_dns_reply(net_ipc::DNS_OK, ip),
                    DnsStatus::Timeout => net_ipc::encode_dns_reply(net_ipc::DNS_TIMEOUT, [0; 4]),
                    DnsStatus::Failed => net_ipc::encode_dns_reply(net_ipc::DNS_ERR, [0; 4]),
                }
            }
            #[cfg(not(all(feature = "ipv4", feature = "dns")))]
            {
                net_ipc::encode_dns_reply(net_ipc::DNS_ERR, [0; 4])
            }
        }
        _ => 0,
    }
}

#[cfg(feature = "tcp")]
fn handle_control_request<D: NetDevice>(
    stack: &mut NetStack<'_, D>,
    driver_id: u8,
    dns_buf: &mut SupervisorDnsBuf,
    req: &NetIpcRequest<'_>,
) -> u64 {
    // `newos-supervisor-pd` and `newos-shell-pd`: diagnostic/control ops only
    // (NEVER raw SSH TCP stream ops).
    let _ = req.now_ms;
    match req.op {
        net_ipc::OP_POLL_STATUS => encode_status(stack),
        net_ipc::OP_GET_NET_INFO => {
            let cfg = stack.config();
            match net_ipc::decode_get_net_info_selector(req.raw_req) {
                net_ipc::INFO_GATEWAY_PREFIX => {
                    net_ipc::encode_gateway_prefix_reply(cfg.gateway, cfg.prefix_len, driver_id)
                }
                net_ipc::INFO_DNS => net_ipc::encode_dns_info_reply(cfg.dns),
                net_ipc::INFO_MAC => net_ipc::encode_mac_reply(stack.mac()),
                _ => 0,
            }
        }
        net_ipc::OP_PING_START => {
            #[cfg(all(feature = "ipv4", feature = "icmp"))]
            {
                let target = net_ipc::decode_ping_start(req.raw_req);
                stack.ping_start(target, req.now_ms).map_or_else(
                    |_| net_ipc::encode_ping_reply(net_ipc::PING_ERR, 0, 0),
                    |seq| net_ipc::encode_ping_reply(net_ipc::PING_PENDING, seq, 0),
                )
            }
            #[cfg(not(all(feature = "ipv4", feature = "icmp")))]
            {
                net_ipc::encode_ping_reply(net_ipc::PING_ERR, 0, 0)
            }
        }
        net_ipc::OP_PING_POLL => {
            #[cfg(all(feature = "ipv4", feature = "icmp"))]
            {
                match stack.ping_status() {
                    PingStatus::Idle => net_ipc::encode_ping_reply(net_ipc::PING_IDLE, 0, 0),
                    PingStatus::Pending => net_ipc::encode_ping_reply(net_ipc::PING_PENDING, 0, 0),
                    PingStatus::Reply { seq, rtt_ms, .. } => {
                        net_ipc::encode_ping_reply(net_ipc::PING_OK, seq, rtt_ms)
                    }
                    PingStatus::Timeout => net_ipc::encode_ping_reply(net_ipc::PING_TIMEOUT, 0, 0),
                }
            }
            #[cfg(not(all(feature = "ipv4", feature = "icmp")))]
            {
                net_ipc::encode_ping_reply(net_ipc::PING_ERR, 0, 0)
            }
        }
        net_ipc::OP_DNS_CHUNK_BASE | net_ipc::OP_DNS_START | net_ipc::OP_DNS_POLL => {
            handle_supervisor_dns_request(stack, dns_buf, req)
        }
        net_ipc::OP_DHCP_RENEW => {
            #[cfg(feature = "ipv4")]
            {
                stack.dhcp_reset();
                1
            }
            #[cfg(not(feature = "ipv4"))]
            {
                0
            }
        }
        _ => 0,
    }
}

#[cfg(feature = "tcp")]
fn handle_ssh_request<D: NetDevice>(stack: &mut NetStack<'_, D>, req: &NetIpcRequest<'_>) -> u64 {
    match req.op {
        net_ipc::OP_POLL_STATUS => encode_status(stack),
        net_ipc::OP_RECV_CHUNK => {
            if !stack.is_connected() && !stack.can_recv() {
                return net_ipc::encode_recv_eof();
            }
            let mut tmp = [0u8; net_ipc::MAX_CHUNK_BYTES];
            let n = stack.recv(&mut tmp);
            net_ipc::encode_recv_reply(&tmp[..n])
        }
        net_ipc::OP_SEND_BASE => stack.send(req.payload) as u64,
        net_ipc::OP_CLOSE => {
            stack.close();
            1
        }
        net_ipc::OP_ABORT => {
            stack.abort();
            1
        }
        _ => 0,
    }
}

#[cfg(feature = "tcp")]
fn encode_status<D: NetDevice>(stack: &NetStack<'_, D>) -> u64 {
    let mut flags = 0u64;
    if stack.is_connected() {
        flags |= net_ipc::STATUS_CONNECTED;
    }
    if stack.can_recv() {
        flags |= net_ipc::STATUS_RX_AVAIL;
    }
    if stack.can_send() {
        flags |= net_ipc::STATUS_TX_READY;
    }
    net_ipc::encode_status_reply(flags, stack.config().ip)
}

#[cfg(feature = "tcp")]
fn read_cycles_or_zero() -> u64 {
    newos_user_rt::read_cycles().unwrap_or(0)
}

#[cfg(feature = "tcp")]
#[cfg_attr(not(feature = "driver-gem"), allow(unused_variables))]
fn start_tcp_server(
    nic: NicKind,
    ring_page: Option<&'static DmaPage>,
    freq_hz: u64,
    out: &mut IpcLogConsole<256>,
) -> ! {
    let cycles_per_ms = (freq_hz / 1_000).max(1);
    let mut clock = CycleClock::new(read_cycles_or_zero as fn() -> u64, cycles_per_ms);
    let mac = nic.mac();
    let _ = writeln!(
        out,
        "[net-pd] online ({}, ipv4={}, ipv6={}, mac={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}, tcp=:{} cntfrq={}Hz)",
        nic.driver_name(),
        cfg!(feature = "ipv4"),
        cfg!(feature = "ipv6"),
        mac[0],
        mac[1],
        mac[2],
        mac[3],
        mac[4],
        mac[5],
        SSH_PORT,
        freq_hz,
    );
    out.flush();

    let mut storage = NetStackStorage::new();
    let now_ms = clock.now_millis();
    let entropy_seed = newos_user_rt::read_cycles().unwrap_or(0) ^ (freq_hz.rotate_left(23));
    match nic {
        #[cfg(feature = "driver-virtio")]
        NicKind::Virtio(v) => match VirtioNetDevice::init(CapNetTransport, v.slot, &VIRTIO_DMA) {
            Ok(dev) => {
                let stack = NetStack::new_with_seed(
                    dev,
                    mac,
                    NetConfig::QEMU_DEFAULT,
                    SSH_PORT,
                    now_ms,
                    entropy_seed,
                    &mut storage,
                );
                serve_net_loop(stack, net_ipc::DRIVER_VIRTIO, clock, out)
            }
            Err(e) => {
                let _ = writeln!(out, "[net-pd] virtio-net init failed: {e}");
                out.flush();
                newos_user_rt::thread_exit();
            }
        },
        #[cfg(feature = "driver-gem")]
        // With the non-cacheable page the descriptor rings need no cache maintenance; without
        // it the driver falls back to cacheable rings and explicit cleaning.
        NicKind::CadenceGem(g) => match ring_page.map_or_else(
            || GemNetDevice::init(CapNetTransport, g, &GEM_DMA),
            |page| GemNetDevice::init_coherent(CapNetTransport, g, &GEM_DMA, page),
        ) {
            Ok(dev) => {
                // Follow the speed the PHY negotiated. This runs once: a link that comes up
                // later, or renegotiates, keeps the 1 Gbit/s full-duplex default.
                if let Ok(Some(mode)) = dev.sync_link_mode(newos_net::gem::RPI5_PHY_ADDR) {
                    let _ = writeln!(
                        out,
                        "[net-pd] link {} Mbit/s, full duplex: {}",
                        mode.speed_mbps, mode.full_duplex
                    );
                    out.flush();
                }
                // On real Raspberry Pi 5 hardware, start unconfigured (0.0.0.0) until DHCPv4
                // leases an address — never fall back to QEMU's 10.0.2.15/24 on a real LAN.
                let rpi5_init_cfg = NetConfig {
                    ip: [0, 0, 0, 0],
                    prefix_len: 0,
                    gateway: None,
                    dns: None,
                };
                let stack = NetStack::new_with_seed(
                    dev,
                    mac,
                    rpi5_init_cfg,
                    SSH_PORT,
                    now_ms,
                    entropy_seed,
                    &mut storage,
                );
                serve_net_loop(stack, net_ipc::DRIVER_GEM, clock, out)
            }
            Err(e) => {
                let _ = writeln!(out, "[net-pd] rpi5-rp1-gem init failed: {e}");
                out.flush();
                newos_user_rt::thread_exit();
            }
        },
        #[cfg(all(not(feature = "driver-virtio"), not(feature = "driver-gem")))]
        _ => newos_user_rt::thread_exit(),
    }
}

newos_user_rt::entry!(main);

fn main() -> ! {
    let mut out = IpcLogConsole::<256>::new(CapId::BOOTSTRAP_LOG_EP);

    // One non-cacheable page for the NIC's descriptor rings. It is mapped and checked on
    // every board; only the GEM driver places its rings there.
    let ring_page = match newos_user_rt::dma_map_page(
        CapId::BOOTSTRAP_IOSPACE,
        CapId::BOOTSTRAP_NET_DMA_RING,
        NET_DMA_RING_VADDR,
    ) {
        Ok(page) => {
            // Write and read back the last word: the rings never reach it.
            const PROBE: u32 = 0x5EED_D0A1;
            let last = &page.0[newos_abi::dma::DMA_PAGE_WORDS - 1];
            last.store(PROBE, Ordering::Release);
            let ok = last.load(Ordering::Acquire) == PROBE;
            last.store(0, Ordering::Release);
            if ok {
                let _ = writeln!(out, "[net-pd] DMA ring page ready (non-cacheable)");
            } else {
                let _ = writeln!(out, "[net-pd] DMA ring page read-back mismatch");
            }
            out.flush();
            ok.then_some(page)
        }
        Err(e) => {
            let _ = writeln!(out, "[net-pd] DMA ring page unavailable: {e}");
            out.flush();
            None
        }
    };

    let Some(nic) =
        newos_net::probe_nic(|off| newos_user_rt::mmio_read32(CapId::BOOTSTRAP_NET_MMIO, off))
    else {
        let _ = writeln!(
            out,
            "[net-pd] no NIC detected via BOOTSTRAP_NET_MMIO; exiting"
        );
        out.flush();
        newos_user_rt::thread_exit();
    };

    #[cfg(not(feature = "tcp"))]
    {
        let _ = ring_page;
        let _ = writeln!(
            out,
            "[net-pd] online ({}, ipv4={}, ipv6={}, tcp=false; no TCP listener started)",
            nic.driver_name(),
            cfg!(feature = "ipv4"),
            cfg!(feature = "ipv6"),
        );
        out.flush();
        loop {
            let _ = newos_user_rt::notify_wait(CapId::BOOTSTRAP_NET_NOTIF, u64::MAX, 100_000_000);
        }
    }

    #[cfg(feature = "tcp")]
    {
        let freq_hz = newos_user_rt::timer_freq_hz();
        start_tcp_server(nic, ring_page, freq_hz, &mut out)
    }
}

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    let _ = newos_user_rt::ipc_log_write(CapId::BOOTSTRAP_LOG_EP, "[net-pd] PANIC in EL0\n");
    // Fault rather than exit: only a fault is reported to the supervisor for respawn.
    newos_user_rt::trigger_user_fault()
}
