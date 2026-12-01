#![no_std]

//! Shared ABI contract between the microkernel (EL1) and EL0 protection domains.

pub mod dma;
pub mod ring;
pub mod timestamp;
#[cfg(feature = "sha3")]
pub use newos_crypto::sha3;

/// Unforgeable handle indexing a slot inside a protection domain's capability space (`CSpace`).
///
/// # EL0↔EL1 Wire ABI Invariant
///
/// `CapId` is `#[repr(transparent)]` over a raw `u64` register value:
/// - `0` (`CapId::NULL`) represents an empty / null capability slot at the syscall register boundary.
/// - Non-zero handles pack `(generation: u32) << 32 | (slot: u32)`.
///
/// Use [`CapId::try_from_raw`] or [`CapId::as_non_zero`] at Rust boundaries that require a
/// validated non-null capability handle.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(transparent)]
pub struct CapId(u64);

impl CapId {
    /// Sentinel representing an empty / null capability slot.
    pub const NULL: Self = Self(0);

    /// Construct a bootstrap capability handle in generation 1 at `slot`.
    #[inline]
    const fn bootstrap(slot: u32) -> Self {
        Self::from_parts(1, slot)
    }

    /// Well-known bootstrap `Notification` capability installed in `supervisor-pd`'s `CSpace` (slot 1, gen 1).
    pub const BOOTSTRAP_NOTIF: Self = Self::bootstrap(1);

    /// Well-known bootstrap `Endpoint` capability installed in `supervisor-pd`'s `CSpace` (slot 2, gen 1).
    pub const BOOTSTRAP_EP: Self = Self::bootstrap(2);

    /// Well-known bootstrap Fault `Notification` capability (slot 3, gen 1) signaled on EL0 faults.
    pub const BOOTSTRAP_FAULT_NOTIF: Self = Self::bootstrap(3);

    /// Well-known bootstrap NIC MMIO capability (slot 4, gen 1) for EL0 NIC drivers.
    pub const BOOTSTRAP_NET_MMIO: Self = Self::bootstrap(4);

    /// Well-known bootstrap Console capability (slot 5, gen 1) gating `DebugRead`/`DebugWrite`.
    pub const BOOTSTRAP_CONSOLE: Self = Self::bootstrap(5);

    /// Well-known bootstrap Power/Platform capability (slot 6, gen 1) gating `Exit`/`SysInfo`.
    pub const BOOTSTRAP_POWER: Self = Self::bootstrap(6);

    /// Well-known bootstrap `VSpace` capability (slot 7, gen 1) gating `MapPage`/`UnmapPage`/`VirtToPhys`.
    pub const BOOTSTRAP_VSPACE: Self = Self::bootstrap(7);

    /// Well-known bootstrap `Thread` capability (slot 8, gen 1) for the caller's own thread.
    pub const BOOTSTRAP_SELF_THREAD: Self = Self::bootstrap(8);

    /// Well-known bootstrap `CNode` capability (slot 9, gen 1) for the caller's own `CSpace`.
    pub const BOOTSTRAP_SELF_CNODE: Self = Self::bootstrap(9);

    /// Well-known bootstrap `Untyped` physical memory capability (slot 10, gen 1) for `UntypedRetype`.
    pub const BOOTSTRAP_UNTYPED: Self = Self::bootstrap(10);

    /// Well-known bootstrap Console Log `Endpoint` capability (slot 11, gen 1).
    ///
    /// PD 0 (`supervisor-pd`, console owner) holds `Rights::ALL`; non-supervisor protection domains
    /// (`pd_id >= 1`) hold write-only (`Rights::WRITE`) with an immutable kernel-stamped badge.
    pub const BOOTSTRAP_LOG_EP: Self = Self::bootstrap(11);

    /// Well-known bootstrap Hardware RNG MMIO capability (slot 12, gen 1), exclusively owned
    /// by `newos-key-pd` (BCM2712 RNG200 on Raspberry Pi 5 or VirtIO-RNG slot on QEMU).
    pub const BOOTSTRAP_RNG_MMIO: Self = Self::bootstrap(12);

    /// Well-known bootstrap Network Data-Plane `Endpoint` capability (slot 13, gen 1)
    /// connecting `newos-net-pd` to `newos-ssh-pd` and `newos-supervisor-pd`.
    pub const BOOTSTRAP_NET_EP: Self = Self::bootstrap(13);

    /// Well-known bootstrap Cryptographic Vault `Endpoint` capability (slot 14, gen 1)
    /// connecting `newos-key-pd` exclusively to `newos-ssh-pd`.
    pub const BOOTSTRAP_KEY_EP: Self = Self::bootstrap(14);

    /// Well-known bootstrap SSH Shell input `Endpoint` capability (slot 15, gen 1):
    /// unidirectional `newos-ssh-pd` (`Rights::WRITE`) -> `newos-supervisor-pd` (`Rights::READ`),
    /// gated by `BOOTSTRAP_AUTH_GATE_EP`.
    pub const BOOTSTRAP_SSH_SHELL_EP: Self = Self::bootstrap(15);

    /// Well-known bootstrap Cryptographic Auth-Gate `Endpoint` capability (slot 16, gen 1).
    /// `newos-key-pd` holds write-only (`Rights::WRITE`); `newos-supervisor-pd` holds read-only
    /// (`Rights::READ`). `newos-ssh-pd` explicitly does NOT hold this capability.
    pub const BOOTSTRAP_AUTH_GATE_EP: Self = Self::bootstrap(16);

    /// Well-known bootstrap SSH Shell output `Endpoint` capability (slot 17, gen 1):
    /// unidirectional `newos-supervisor-pd` (`Rights::WRITE`) -> `newos-ssh-pd` (`Rights::READ`).
    pub const BOOTSTRAP_SSH_OUT_EP: Self = Self::bootstrap(17);

    /// Well-known bootstrap Hardware Watchdog MMIO capability (slot 18, gen 1),
    /// exposing the Raspberry Pi 5 BCM2712 PM/Watchdog block (`0x10_7D20_0000`, `0x100` bytes).
    pub const BOOTSTRAP_WDT_MMIO: Self = Self::bootstrap(18);

    /// Well-known bootstrap RP1 40-pin GPIO MMIO capability (slot 19, gen 1),
    /// covering `IO_BANK0` (`0x1F_000D_0000`), `RIO0` (`0x1F_000E_0000`), and `PADS_BANK0` (`0x1F_000F_0000`).
    pub const BOOTSTRAP_GPIO_MMIO: Self = Self::bootstrap(19);

    /// Well-known bootstrap BCM2712 `VideoCore` Property Mailbox MMIO capability (slot 20, gen 1),
    /// covering `0x10_7C01_3000` (Mailbox at offset `0x880`).
    pub const BOOTSTRAP_MBOX_MMIO: Self = Self::bootstrap(20);

    /// Well-known bootstrap BCM2712 AVS TMON Thermal Sensor MMIO capability (slot 21, gen 1),
    /// covering `0x10_7D5D_2000` (TMON registers at offset `0x200`).
    pub const BOOTSTRAP_THERMAL_MMIO: Self = Self::bootstrap(21);

    /// Well-known bootstrap RP1 40-pin Bus Peripherals MMIO capability (slot 22, gen 1),
    /// covering RP1 `UART0` (`0x1F_0003_0000`), `SPI0` (`0x1F_0005_0000`), `I2C0`/`I2C1` (`0x1F_0007_0000`),
    /// and `PWM0` (`0x1F_0009_8000`).
    pub const BOOTSTRAP_RP1_PERIPH_MMIO: Self = Self::bootstrap(22);

    /// Well-known bootstrap BCM2712 microSD SDHCI MMIO capability (slot 23, gen 1, `0x10_00FF_F000`).
    pub const BOOTSTRAP_SDHCI_MMIO: Self = Self::bootstrap(23);

    /// Well-known bootstrap RP1 USB 3.0/2.0 xHCI0 MMIO capability (slot 24, gen 1, `0x1F_0020_0000`).
    pub const BOOTSTRAP_XHCI0_MMIO: Self = Self::bootstrap(24);

    /// Well-known bootstrap RP1 USB 3.0/2.0 xHCI1 MMIO capability (slot 25, gen 1, `0x1F_0030_0000`).
    pub const BOOTSTRAP_XHCI1_MMIO: Self = Self::bootstrap(25);

    /// Well-known bootstrap `PCIe` ECAM configuration space MMIO capability (slot 26, gen 1).
    pub const BOOTSTRAP_PCIE_ECAM_MMIO: Self = Self::bootstrap(26);

    /// Well-known bootstrap UEFI GOP / Limine Framebuffer MMIO capability (slot 27, gen 1).
    pub const BOOTSTRAP_FB_MMIO: Self = Self::bootstrap(27);

    /// Well-known bootstrap `VideoCore` VII V3D 7.1 GPU MMIO capability (slot 28, gen 1, `0x10_0200_0000`).
    pub const BOOTSTRAP_V3D_MMIO: Self = Self::bootstrap(28);

    /// Well-known bootstrap BCM2712 IOMMU (`brcm,bcm2712-iommu`) MMIO capability (slot 29, gen 1, `0x10_0000_5000`).
    pub const BOOTSTRAP_IOMMU_MMIO: Self = Self::bootstrap(29);

    /// Well-known bootstrap network controller `IrqHandler` capability (slot 30, gen 1).
    pub const BOOTSTRAP_NET_IRQ: Self = Self::bootstrap(30);

    /// Well-known bootstrap hardware RNG `IrqHandler` capability (slot 31, gen 1).
    pub const BOOTSTRAP_RNG_IRQ: Self = Self::bootstrap(31);

    /// Well-known bootstrap console UART `IrqHandler` capability (slot 32, gen 1).
    pub const BOOTSTRAP_UART_IRQ: Self = Self::bootstrap(32);

    /// Well-known bootstrap `net-pd` event `Notification` capability (slot 33, gen 1).
    pub const BOOTSTRAP_NET_NOTIF: Self = Self::bootstrap(33);

    /// Well-known bootstrap `ssh-pd` event `Notification` capability (slot 34, gen 1).
    pub const BOOTSTRAP_SSH_NOTIF: Self = Self::bootstrap(34);

    /// Well-known bootstrap `key-pd` event `Notification` capability (slot 35, gen 1).
    pub const BOOTSTRAP_KEY_NOTIF: Self = Self::bootstrap(35);

    /// Well-known bootstrap shared-memory `Frame` capability for `net-pd` <-> `ssh-pd` `SpscRing` (slot 36, gen 1).
    pub const BOOTSTRAP_NET_SSH_RING: Self = Self::bootstrap(36);

    /// Well-known bootstrap shared-memory `Frame` capability for `ssh-pd` <-> `key-pd` `SpscRing` (slot 37, gen 1).
    pub const BOOTSTRAP_SSH_KEY_RING: Self = Self::bootstrap(37);

    /// Well-known bootstrap `IoSpace` capability for DMA-pinned frame translation (slot 38, gen 1).
    pub const BOOTSTRAP_IOSPACE: Self = Self::bootstrap(38);

    /// Well-known bootstrap Normal-NC DMA descriptor ring `Frame` capability for `net-pd` (slot 39, gen 1).
    pub const BOOTSTRAP_NET_DMA_RING: Self = Self::bootstrap(39);

    /// Well-known bootstrap child `Thread` capability for `newos-shell-pd` in PD 0's `CSpace` (slot 40, gen 1).
    pub const BOOTSTRAP_SHELL_THREAD: Self = Self::bootstrap(40);

    /// Well-known bootstrap child `Thread` capability for `newos-worker-pd` in PD 0's `CSpace` (slot 41, gen 1).
    pub const BOOTSTRAP_WORKER_THREAD: Self = Self::bootstrap(41);

    /// Well-known bootstrap child `Thread` capability for `newos-net-pd` in PD 0's `CSpace` (slot 42, gen 1).
    pub const BOOTSTRAP_NET_THREAD: Self = Self::bootstrap(42);

    /// Well-known bootstrap child `Thread` capability for `newos-key-pd` in PD 0's `CSpace` (slot 43, gen 1).
    pub const BOOTSTRAP_KEY_THREAD: Self = Self::bootstrap(43);

    /// Well-known bootstrap child `Thread` capability for `newos-ssh-pd` in PD 0's `CSpace` (slot 44, gen 1).
    pub const BOOTSTRAP_SSH_THREAD: Self = Self::bootstrap(44);

    #[inline]
    #[must_use]
    pub const fn new(raw: u64) -> Self {
        Self(raw)
    }

    /// Pack `(generation, slot)` into a capability handle.
    #[inline]
    #[must_use]
    pub const fn from_parts(generation: u32, slot: u32) -> Self {
        Self(((generation as u64) << 32) | (slot as u64))
    }

    /// Extract the 32-bit `CSpace` slot index.
    #[inline]
    #[must_use]
    pub const fn slot(self) -> u32 {
        (self.0 & 0xFFFF_FFFF) as u32
    }

    /// Extract the 32-bit monotonic generation counter.
    #[inline]
    #[must_use]
    pub const fn generation(self) -> u32 {
        (self.0 >> 32) as u32
    }

    /// Parse a raw register value into a non-null [`CapId`], returning `None` for `0` (`CapId::NULL`).
    #[inline]
    #[must_use]
    pub const fn try_from_raw(raw: u64) -> Option<Self> {
        if raw == 0 { None } else { Some(Self(raw)) }
    }

    /// Construct a guaranteed non-null [`CapId`] from a [`core::num::NonZeroU64`].
    #[inline]
    #[must_use]
    pub const fn from_non_zero(nz: core::num::NonZeroU64) -> Self {
        Self(nz.get())
    }

    /// Convert to [`core::num::NonZeroU64`], returning `None` if this handle is [`CapId::NULL`].
    #[inline]
    #[must_use]
    pub const fn as_non_zero(self) -> Option<core::num::NonZeroU64> {
        core::num::NonZeroU64::new(self.0)
    }

    #[inline]
    #[must_use]
    pub const fn raw(self) -> u64 {
        self.0
    }

    #[inline]
    #[must_use]
    pub const fn is_null(self) -> bool {
        self.0 == 0
    }
}

impl core::fmt::Display for CapId {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        if self.is_null() {
            f.write_str("CapId(null)")
        } else {
            write!(f, "CapId(gen={}, slot={})", self.generation(), self.slot())
        }
    }
}

impl From<core::num::NonZeroU64> for CapId {
    #[inline]
    fn from(nz: core::num::NonZeroU64) -> Self {
        Self::from_non_zero(nz)
    }
}

impl From<CapId> for u64 {
    #[inline]
    fn from(cap: CapId) -> Self {
        cap.0
    }
}

/// Bitmask of permissions attached to a capability.
///
/// Rights may only ever be attenuated (narrowed via intersection), never escalated.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(transparent)]
pub struct Rights(u8);

impl Rights {
    pub const NONE: Self = Self(0);
    pub const READ: Self = Self(1 << 0);
    pub const WRITE: Self = Self(1 << 1);
    pub const EXEC: Self = Self(1 << 2);
    pub const GRANT: Self = Self(1 << 3);
    pub const REVOKE: Self = Self(1 << 4);
    pub const ALL: Self = Self(0b0001_1111);

    #[inline]
    #[must_use]
    pub const fn bits(self) -> u8 {
        self.0
    }

    /// Construct a `Rights` bitmask from raw bits, returning `None` if any unknown bit is set.
    #[inline]
    #[must_use]
    pub const fn from_bits(bits: u8) -> Option<Self> {
        if (bits & !Self::ALL.0) == 0 {
            Some(Self(bits))
        } else {
            None
        }
    }

    /// Construct a `Rights` bitmask from raw bits, truncating any unknown bits.
    #[inline]
    #[must_use]
    pub const fn from_bits_truncate(bits: u8) -> Self {
        Self(bits & Self::ALL.0)
    }

    #[inline]
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self((self.0 | other.0) & Self::ALL.0)
    }

    /// Strictly attenuate rights: the resulting set is always a subset of `self`.
    #[inline]
    #[must_use]
    pub const fn attenuate(self, mask: Self) -> Self {
        Self(self.0 & mask.0)
    }

    #[inline]
    #[must_use]
    pub const fn contains(self, required: Self) -> bool {
        (self.0 & required.0) == required.0
    }
}

impl core::fmt::Display for Rights {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        if self.0 == 0 {
            return f.write_str("NONE");
        }
        let flags = [
            (Self::READ, "R"),
            (Self::WRITE, "W"),
            (Self::EXEC, "X"),
            (Self::GRANT, "G"),
            (Self::REVOKE, "K"),
        ];
        for (flag, ch) in flags {
            if self.contains(flag) {
                f.write_str(ch)?;
            }
        }
        Ok(())
    }
}

impl From<Rights> for u8 {
    #[inline]
    fn from(rights: Rights) -> Self {
        rights.0
    }
}

impl TryFrom<u8> for Rights {
    type Error = SysError;

    #[inline]
    fn try_from(bits: u8) -> Result<Self, Self::Error> {
        Self::from_bits(bits).ok_or(SysError::InvalidArgument)
    }
}

/// Kernel object types created by retyping `Untyped` memory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum ObjectType {
    Untyped = 0,
    Frame = 1,
    PageTable = 2,
    VSpace = 3,
    CNode = 4,
    Thread = 5,
    Endpoint = 6,
    Notification = 7,
    IrqHandler = 8,
    MmioRegion = 9,
    Console = 10,
    PowerControl = 11,
    IoSpace = 12,
}

impl ObjectType {
    #[inline]
    #[must_use]
    pub const fn from_u64(raw: u64) -> Option<Self> {
        match raw {
            0 => Some(Self::Untyped),
            1 => Some(Self::Frame),
            2 => Some(Self::PageTable),
            3 => Some(Self::VSpace),
            4 => Some(Self::CNode),
            5 => Some(Self::Thread),
            6 => Some(Self::Endpoint),
            7 => Some(Self::Notification),
            8 => Some(Self::IrqHandler),
            9 => Some(Self::MmioRegion),
            10 => Some(Self::Console),
            11 => Some(Self::PowerControl),
            12 => Some(Self::IoSpace),
            _ => None,
        }
    }
}

impl core::fmt::Display for ObjectType {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let name = match self {
            Self::Untyped => "Untyped",
            Self::Frame => "Frame",
            Self::PageTable => "PageTable",
            Self::VSpace => "VSpace",
            Self::CNode => "CNode",
            Self::Thread => "Thread",
            Self::Endpoint => "Endpoint",
            Self::Notification => "Notification",
            Self::IrqHandler => "IrqHandler",
            Self::MmioRegion => "MmioRegion",
            Self::Console => "Console",
            Self::PowerControl => "PowerControl",
            Self::IoSpace => "IoSpace",
        };
        f.write_str(name)
    }
}

impl From<ObjectType> for u8 {
    #[inline]
    fn from(obj: ObjectType) -> Self {
        obj as Self
    }
}

impl From<ObjectType> for u64 {
    #[inline]
    fn from(obj: ObjectType) -> Self {
        obj as Self
    }
}

impl TryFrom<u64> for ObjectType {
    type Error = SysError;

    #[inline]
    fn try_from(raw: u64) -> Result<Self, Self::Error> {
        Self::from_u64(raw).ok_or(SysError::InvalidArgument)
    }
}

/// Flag bit in `a2` of `SyscallNumber::DmaMap` requesting a Normal Non-Cacheable (`MAIR 0x44`)
/// EL0 mapping for coherent DMA descriptor rings (e.g., Raspberry Pi 5 RP1 Cadence GEM, `H4`).
pub const DMA_FLAG_NON_CACHEABLE: u64 = 1 << 0;

/// Flag bit in `a2` of `SyscallNumber::CapMint` / `CapGrant` indicating `a3` carries a new badge.
pub const CAP_MINT_SET_BADGE: u64 = 1 << 8;

/// Pure 64-bit syscall numbers (`x8` on `aarch64` `svc #0` instruction).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u64)]
pub enum SyscallNumber {
    /// Write diagnostic UTF-8 slice `(console_cap, ptr, len)` to the early debug console (`Rights::WRITE`).
    DebugWrite = 1,
    /// Yield the current thread's remaining time slice to the scheduler.
    Yield = 2,
    /// Terminate the system via PSCI `SYSTEM_OFF`: `(power_cap, exit_code)` (`Rights::WRITE`).
    Exit = 3,
    /// Bitwise-OR a 64-bit badge word into a `Notification` capability (`cap_id, badge`).
    NotifySignal = 4,
    /// Atomically read and clear the 64-bit badge word of a `Notification` capability (`cap_id`).
    NotifyPoll = 5,
    /// Send a register-only fastpath IPC word to an `Endpoint` capability (`cap_id, payload`).
    IpcSend = 6,
    /// Receive a pending register-only fastpath IPC word from an `Endpoint` capability (`cap_id`).
    IpcRecv = 7,
    /// Read the CPU monotonic timestamp counter (cycles) for IPC/syscall benchmarking.
    ReadCycles = 8,
    /// Register EL0 supervisor fault-recovery entry `(pc, sp)` for crash isolation.
    SetFaultHandler = 9,
    /// Capability-scoped 32-bit MMIO read `(mmio_cap_id, byte_offset)` for EL0 drivers.
    MmioRead32 = 10,
    /// Non-blocking 1-byte read from the early debug serial console: `(console_cap)` (`Rights::READ`).
    DebugRead = 11,
    /// Read packed system info `(power_cap)` (`Rights::READ`) -> `(role_table << 40) | (interactive << 32) | (domain_count << 16) | online_cpus` (see [`sys_info_roles`]).
    SysInfo = 12,
    /// Capability-scoped 32-bit MMIO write `(mmio_cap_id, byte_offset, value)` for EL0 drivers.
    MmioWrite32 = 13,
    /// Translate a canonical EL0 virtual address in the designated `VSpace` to its physical address: `(vspace_cap, vaddr)` (`Rights::READ`).
    VirtToPhys = 14,
    /// Synchronous fastpath IPC call: send `(cap_id, payload)` and receive the server's reply in 1 syscall.
    IpcCall = 15,
    /// Synchronous fastpath IPC server loop: optionally reply `(cap_id, reply_payload, has_reply)` and wait for next request.
    IpcReplyRecv = 16,
    /// Derive a capability in the caller's `CSpace`: `(src_cap, dst_slot_or_0, rights | flags, badge)` -> `new_cap_id`.
    CapMint = 17,
    /// Copy a capability verbatim in the caller's `CSpace`: `(src_cap, dst_slot_or_0)` -> `new_cap_id`.
    CapCopy = 18,
    /// Move a capability to another slot in the caller's `CSpace`: `(src_cap, dst_slot_or_0)` -> `new_cap_id`.
    CapMove = 19,
    /// Delete a single capability from the caller's `CSpace`: `(cap_id)`.
    CapDelete = 20,
    /// Transitively revoke all CDT descendants of `cap_id` in the caller's `CSpace` -> `revoked_count`.
    CapRevoke = 21,
    /// Grant an attenuated capability into the `CNode` designated by `dst_cnode_cap` (`Rights::WRITE`):
    /// `(dst_cnode_cap, src_cap, rights | flags, badge)` -> `dst_cap_id` (preserves cross-domain CDT).
    CapGrant = 22,
    /// Set scheduling priority (`0..=255`, higher = higher priority) on `thread_cap` (`Rights::WRITE`):
    /// `(thread_cap, priority)`.
    SetPriority = 23,
    /// Map a fresh zeroed 4 KiB page into the designated `VSpace` with W^X `Rights`: `(vspace_cap, vaddr, rights)` (`Rights::WRITE`).
    MapPage = 24,
    /// Unmap a 4 KiB page from the designated `VSpace` and reclaim its physical frame: `(vspace_cap, vaddr)` (`Rights::WRITE`).
    UnmapPage = 25,
    /// Retype a kernel object (`Frame`, `Endpoint`, `Notification`) from a designated `Untyped` capability:
    /// `(untyped_cap, object_type, dst_slot_or_0)` -> `new_cap_id` (`Rights::WRITE`).
    UntypedRetype = 26,
    /// Map a designated `Frame` capability into a designated `VSpace` capability with W^X `Rights`:
    /// `(vspace_cap, frame_cap, vaddr, rights)`.
    FrameMap = 27,
    /// Read the architectural Generic Timer frequency (`CNTFRQ_EL0`) in Hz.
    TimerFreq = 28,
    /// Terminate the calling EL0 thread cleanly without requiring a `PowerControl` capability.
    ThreadExit = 29,
    /// Acknowledge and unmask a hardware IRQ via a designated `IrqHandler` capability (`irq_cap`).
    IrqAck = 30,
    /// Perform PAN-safe DMA cache maintenance on a caller-mapped EL0 range:
    /// `(vspace_cap, vaddr, len, op)` where `op` is a [`DmaCacheOp`] discriminant.
    DmaCacheOp = 31,
    /// Read probed ARMv8.2-A Cortex-A76 ISA feature bitmask & cache/PA geometry: `(power_cap)` (`Rights::READ`).
    CpuFeatures = 32,
    /// Block until `(notif_word & mask) != 0` or `timeout_ns` elapses (`0` = wait forever):
    /// `(notif_cap, mask, timeout_ns)` -> `(x0 = 0, x1 = matched_bits, x2 = flags)`.
    NotifyWait = 33,
    /// Bind an `IrqHandler` cap (`Rights::WRITE`) to a `Notification` cap (`Rights::WRITE`):
    /// `(irq_cap, notif_cap, badge_bit_index, trigger_mode)` -> `0`.
    IrqBind = 34,
    /// Sleep until `CNTVCT_EL0 >= deadline_ticks` (returns `0` immediately if already reached):
    /// `(deadline_ticks)` -> `0`.
    SleepUntil = 35,
    /// Map a page-aligned, page-isolated `MmioRegion` cap into `vspace_cap` (`Rights::WRITE`)
    /// with `Device-nGnRnE` + `UXN` + `PXN`: `(vspace_cap, mmio_cap, vaddr)` -> mapped byte length.
    MmioMap = 36,
    /// Respawn an exited/crashed EL0 protection domain from its immutable boot module with fresh ASLR:
    /// `(power_cap, role_discriminant)` (`Rights::WRITE` on `power_cap`) -> `new_pd_id`.
    DomainRespawn = 37,
    /// Terminate and tear down a non-supervisor EL0 protection domain via its `Thread` capability
    /// (`Rights::WRITE`): `(thread_cap)` -> `0`. Rejects PD 0 with `InvalidArgument`.
    DomainDestroy = 38,
    /// Read and clear the last recorded hardware fault info for `pd_id` (`power_cap` `Rights::READ`):
    /// `(power_cap, pd_id)` -> `(x0 = 0, x1 = (role << 56) | (esr & 0x00FF_FFFF_FFFF_FFFF), x2 = elr)`.
    DomainGetFaultInfo = 39,
    /// Read kernel physical memory reclamation statistics (`power_cap` `Rights::READ`):
    /// `(power_cap)` -> `(x0 = 0, x1 = remaining_frames, x2 = reclaimed_cache_len)`.
    MemStats = 40,
    /// Pin a caller-owned `Frame` capability in an `IoSpace` for DMA (`H2`/`H4`):
    /// `(iospace_cap, frame_cap, flags, optional_nc_vaddr)` -> `iova`.
    DmaMap = 41,
    /// Unpin a previously DMA-mapped `Frame` capability from an `IoSpace`:
    /// `(iospace_cap, frame_cap)` -> `0`.
    DmaUnmap = 42,
}

impl SyscallNumber {
    #[inline]
    #[must_use]
    pub const fn from_u64(raw: u64) -> Option<Self> {
        match raw {
            1 => Some(Self::DebugWrite),
            2 => Some(Self::Yield),
            3 => Some(Self::Exit),
            4 => Some(Self::NotifySignal),
            5 => Some(Self::NotifyPoll),
            6 => Some(Self::IpcSend),
            7 => Some(Self::IpcRecv),
            8 => Some(Self::ReadCycles),
            9 => Some(Self::SetFaultHandler),
            10 => Some(Self::MmioRead32),
            11 => Some(Self::DebugRead),
            12 => Some(Self::SysInfo),
            13 => Some(Self::MmioWrite32),
            14 => Some(Self::VirtToPhys),
            15 => Some(Self::IpcCall),
            16 => Some(Self::IpcReplyRecv),
            17 => Some(Self::CapMint),
            18 => Some(Self::CapCopy),
            19 => Some(Self::CapMove),
            20 => Some(Self::CapDelete),
            21 => Some(Self::CapRevoke),
            22 => Some(Self::CapGrant),
            23 => Some(Self::SetPriority),
            24 => Some(Self::MapPage),
            25 => Some(Self::UnmapPage),
            26 => Some(Self::UntypedRetype),
            27 => Some(Self::FrameMap),
            28 => Some(Self::TimerFreq),
            29 => Some(Self::ThreadExit),
            30 => Some(Self::IrqAck),
            31 => Some(Self::DmaCacheOp),
            32 => Some(Self::CpuFeatures),
            33 => Some(Self::NotifyWait),
            34 => Some(Self::IrqBind),
            35 => Some(Self::SleepUntil),
            36 => Some(Self::MmioMap),
            37 => Some(Self::DomainRespawn),
            38 => Some(Self::DomainDestroy),
            39 => Some(Self::DomainGetFaultInfo),
            40 => Some(Self::MemStats),
            41 => Some(Self::DmaMap),
            42 => Some(Self::DmaUnmap),
            _ => None,
        }
    }
}

impl core::fmt::Display for SyscallNumber {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        core::fmt::Debug::fmt(self, f)
    }
}

impl From<SyscallNumber> for u64 {
    #[inline]
    fn from(num: SyscallNumber) -> Self {
        num as Self
    }
}

impl TryFrom<u64> for SyscallNumber {
    type Error = SysError;

    #[inline]
    fn try_from(raw: u64) -> Result<Self, Self::Error> {
        Self::from_u64(raw).ok_or(SysError::InvalidArgument)
    }
}

/// Stable EL0 protection domain role discriminant used by [`SyscallNumber::DomainRespawn`] and
/// [`SyscallNumber::DomainGetFaultInfo`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u64)]
pub enum DomainRoleId {
    Supervisor = 0,
    Shell = 1,
    Worker = 2,
    Net = 3,
    Key = 4,
    Ssh = 5,
}

/// Layout of the role table in the upper bits of the `SysInfo` word: three bits per
/// protection-domain slot, `0` for an empty slot and `role + 1` for an active one.
pub mod sys_info_roles {
    use super::DomainRoleId;

    /// Bit position of slot 0's entry in the `SysInfo` word.
    pub const SHIFT: u32 = 40;
    /// Bits per slot.
    pub const BITS_PER_SLOT: u32 = 3;
    /// Number of slots the table can describe.
    pub const MAX_SLOTS: usize = 8;

    /// Table entry for an active domain of `role` in `slot` (0 if the slot is out of range).
    #[must_use]
    #[allow(clippy::cast_possible_truncation)] // `slot < MAX_SLOTS` is checked first.
    pub const fn encode(slot: usize, role: DomainRoleId) -> u32 {
        if slot >= MAX_SLOTS {
            return 0;
        }
        ((role as u32) + 1) << (slot as u32 * BITS_PER_SLOT)
    }

    /// Role of the active domain in `slot`, if any.
    #[must_use]
    #[allow(clippy::cast_possible_truncation)] // `slot < MAX_SLOTS` is checked first.
    pub const fn decode(table: u32, slot: usize) -> Option<DomainRoleId> {
        if slot >= MAX_SLOTS {
            return None;
        }
        let entry = (table >> (slot as u32 * BITS_PER_SLOT)) & 0b111;
        if entry == 0 {
            None
        } else {
            DomainRoleId::from_u64(entry as u64 - 1)
        }
    }
}

impl DomainRoleId {
    #[inline]
    #[must_use]
    pub const fn from_u64(raw: u64) -> Option<Self> {
        match raw {
            0 => Some(Self::Supervisor),
            1 => Some(Self::Shell),
            2 => Some(Self::Worker),
            3 => Some(Self::Net),
            4 => Some(Self::Key),
            5 => Some(Self::Ssh),
            _ => None,
        }
    }
}

impl core::fmt::Display for DomainRoleId {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let name = match self {
            Self::Supervisor => "supervisor-pd",
            Self::Shell => "shell-pd",
            Self::Worker => "worker-pd",
            Self::Net => "net-pd",
            Self::Key => "key-pd",
            Self::Ssh => "ssh-pd",
        };
        f.write_str(name)
    }
}

impl From<DomainRoleId> for u64 {
    #[inline]
    fn from(role: DomainRoleId) -> Self {
        role as Self
    }
}

impl TryFrom<u64> for DomainRoleId {
    type Error = SysError;

    #[inline]
    fn try_from(raw: u64) -> Result<Self, Self::Error> {
        Self::from_u64(raw).ok_or(SysError::InvalidArgument)
    }
}

/// Flag returned in `x2` by [`SyscallNumber::NotifyWait`] when the wait timed out without matching bits.
pub const NOTIFY_WAIT_TIMEOUT: u64 = 1;

/// Notification badge bit signaled by the kernel when a shared-ring peer is respawned and its
/// shared `SpscRing` frame has been zeroed/reset.
pub const RING_PEER_RESET_BIT: u64 = 1 << 63;

/// Hardware interrupt trigger mode for [`SyscallNumber::IrqBind`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u64)]
pub enum IrqTriggerMode {
    /// Active-high level-sensitive interrupt (GIC `ICFGR` bit 1 = 0).
    LevelHigh = 0,
    /// Rising-edge triggered interrupt (GIC `ICFGR` bit 1 = 1).
    EdgeRising = 1,
}

impl IrqTriggerMode {
    #[inline]
    #[must_use]
    pub const fn from_u64(raw: u64) -> Option<Self> {
        match raw {
            0 => Some(Self::LevelHigh),
            1 => Some(Self::EdgeRising),
            _ => None,
        }
    }
}

impl core::fmt::Display for IrqTriggerMode {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let name = match self {
            Self::LevelHigh => "level-high",
            Self::EdgeRising => "edge-rising",
        };
        f.write_str(name)
    }
}

impl From<IrqTriggerMode> for u64 {
    #[inline]
    fn from(mode: IrqTriggerMode) -> Self {
        mode as Self
    }
}

impl TryFrom<u64> for IrqTriggerMode {
    type Error = SysError;

    #[inline]
    fn try_from(raw: u64) -> Result<Self, Self::Error> {
        Self::from_u64(raw).ok_or(SysError::InvalidArgument)
    }
}

/// Cache maintenance operation for [`SyscallNumber::DmaCacheOp`] (non-coherent DMA on Pi 5 RP1/PCIe).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u64)]
pub enum DmaCacheOp {
    /// Clean data cache lines to Point of Coherency (`dc cvac`) before outbound DMA.
    Clean = 0,
    /// Clean & invalidate data cache lines to Point of Coherency (`dc civac`) before/after inbound DMA.
    Invalidate = 1,
    /// Clean & invalidate data cache lines (`dc civac`) for bidirectional DMA buffers.
    CleanInvalidate = 2,
}

impl DmaCacheOp {
    #[inline]
    #[must_use]
    pub const fn from_u64(raw: u64) -> Option<Self> {
        match raw {
            0 => Some(Self::Clean),
            1 => Some(Self::Invalidate),
            2 => Some(Self::CleanInvalidate),
            _ => None,
        }
    }
}

impl core::fmt::Display for DmaCacheOp {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let name = match self {
            Self::Clean => "clean",
            Self::Invalidate => "invalidate",
            Self::CleanInvalidate => "clean-invalidate",
        };
        f.write_str(name)
    }
}

impl From<DmaCacheOp> for u64 {
    #[inline]
    fn from(op: DmaCacheOp) -> Self {
        op as Self
    }
}

impl TryFrom<u64> for DmaCacheOp {
    type Error = SysError;

    #[inline]
    fn try_from(raw: u64) -> Result<Self, Self::Error> {
        Self::from_u64(raw).ok_or(SysError::InvalidArgument)
    }
}

/// Bitfield layout returned by [`SyscallNumber::CpuFeatures`] (ARMv8.2-A Cortex-A76 / BCM2712).
pub mod cpu_isa {
    /// ARMv8.1-A Large System Extensions (atomic CAS/LDADD/SWP).
    pub const LSE: u64 = 1 << 0;
    /// ARMv8.0-A CRC32 instructions.
    pub const CRC32: u64 = 1 << 1;
    /// ARMv8.0-A AES cryptographic instructions (`FEAT_AES`).
    pub const AES: u64 = 1 << 2;
    /// ARMv8.0-A Polynomial Multiply Long (`FEAT_PMULL`).
    pub const PMULL: u64 = 1 << 3;
    /// ARMv8.0-A SHA-1 cryptographic instructions (`FEAT_SHA1`).
    pub const SHA1: u64 = 1 << 4;
    /// ARMv8.0-A SHA-256 cryptographic instructions (`FEAT_SHA256`).
    pub const SHA256: u64 = 1 << 5;
    /// ARMv8.2-A Dot Product SIMD instructions (`FEAT_DotProd`).
    pub const DOTPROD: u64 = 1 << 6;
    /// ARMv8.2-A Half-Precision Floating Point (`FEAT_FP16`).
    pub const FP16: u64 = 1 << 7;
    /// ARMv8.0-A Advanced SIMD / NEON (`AdvSIMD`).
    pub const ASIMD: u64 = 1 << 8;
    /// ARMv8.2-A Performance Monitors Extension (`PMUv3` / `PMCCNTR_EL0`).
    pub const PMUV3: u64 = 1 << 9;

    /// Pack ISA feature flags together with probed physical address width (`pa_bits`)
    /// and D-cache minimum line size (`dcache_line_bytes`) into one 64-bit syscall return word.
    #[inline]
    #[must_use]
    pub const fn pack(flags: u64, pa_bits: u8, dcache_line_bytes: u16) -> u64 {
        (flags & 0xFFFF_FFFF)
            | ((pa_bits as u64) << 32)
            | (((dcache_line_bytes as u64) & 0xFFFF) << 40)
    }

    #[inline]
    #[must_use]
    pub const fn pa_bits(packed: u64) -> u8 {
        ((packed >> 32) & 0xFF) as u8
    }

    #[inline]
    #[must_use]
    pub const fn dcache_line_bytes(packed: u64) -> u16 {
        ((packed >> 40) & 0xFFFF) as u16
    }
}

/// Error returned when converting an unrecognized raw syscall discriminant into [`SysError`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct UnknownSysError(pub u64);

impl core::fmt::Display for UnknownSysError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "unknown syscall error code: {}", self.0)
    }
}

impl core::error::Error for UnknownSysError {}

/// Typed syscall error codes — invalid userspace inputs always return an error, never a kernel panic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u64)]
pub enum SysError {
    InvalidCapability = 1,
    InsufficientRights = 2,
    OutOfMemory = 3,
    InvalidArgument = 4,
    SlotOccupied = 5,
    WouldBlock = 6,
    Unsupported = 7,
}

impl SysError {
    #[inline]
    #[must_use]
    pub const fn from_u64(raw: u64) -> Option<Self> {
        match raw {
            1 => Some(Self::InvalidCapability),
            2 => Some(Self::InsufficientRights),
            3 => Some(Self::OutOfMemory),
            4 => Some(Self::InvalidArgument),
            5 => Some(Self::SlotOccupied),
            6 => Some(Self::WouldBlock),
            7 => Some(Self::Unsupported),
            _ => None,
        }
    }

    /// Return the stable `u64` wire discriminant for this syscall error.
    #[inline]
    #[must_use]
    pub const fn as_u64(self) -> u64 {
        self as u64
    }

    /// Return a static human-readable description of this syscall error.
    #[inline]
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidCapability => "invalid capability",
            Self::InsufficientRights => "insufficient rights",
            Self::OutOfMemory => "out of memory",
            Self::InvalidArgument => "invalid argument",
            Self::SlotOccupied => "slot occupied",
            Self::WouldBlock => "would block",
            Self::Unsupported => "unsupported",
        }
    }
}

impl core::fmt::Display for SysError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl core::error::Error for SysError {}

impl From<SysError> for u64 {
    #[inline]
    fn from(err: SysError) -> Self {
        err.as_u64()
    }
}

impl TryFrom<u64> for SysError {
    type Error = UnknownSysError;

    #[inline]
    fn try_from(raw: u64) -> Result<Self, Self::Error> {
        Self::from_u64(raw).ok_or(UnknownSysError(raw))
    }
}

/// Shutdown/reset status reported on PSCI `SYSTEM_OFF` / `SYSTEM_RESET` (Raspberry Pi 5 & QEMU `aarch64` `virt`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u32)]
pub enum ShutdownStatus {
    Success = 0,
    Failed = 1,
    Reboot = 2,
}

impl ShutdownStatus {
    #[inline]
    #[must_use]
    pub const fn from_u32(raw: u32) -> Option<Self> {
        match raw {
            0 => Some(Self::Success),
            1 => Some(Self::Failed),
            2 => Some(Self::Reboot),
            _ => None,
        }
    }

    #[inline]
    #[must_use]
    pub const fn from_u64(raw: u64) -> Option<Self> {
        match raw {
            0 => Some(Self::Success),
            1 => Some(Self::Failed),
            2 => Some(Self::Reboot),
            _ => None,
        }
    }
}

impl core::fmt::Display for ShutdownStatus {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let name = match self {
            Self::Success => "OK",
            Self::Failed => "FAILED",
            Self::Reboot => "REBOOT",
        };
        f.write_str(name)
    }
}

impl From<ShutdownStatus> for u32 {
    #[inline]
    fn from(status: ShutdownStatus) -> Self {
        status as Self
    }
}

impl From<ShutdownStatus> for u64 {
    #[inline]
    fn from(status: ShutdownStatus) -> Self {
        status as Self
    }
}

impl TryFrom<u32> for ShutdownStatus {
    type Error = SysError;

    #[inline]
    fn try_from(raw: u32) -> Result<Self, Self::Error> {
        Self::from_u32(raw).ok_or(SysError::InvalidArgument)
    }
}

impl TryFrom<u64> for ShutdownStatus {
    type Error = SysError;

    #[inline]
    fn try_from(raw: u64) -> Result<Self, Self::Error> {
        Self::from_u64(raw).ok_or(SysError::InvalidArgument)
    }
}

/// Restart policy of the root supervisor.
///
/// Exponential backoff, a restart-intensity limit, and a circuit breaker that opens when the
/// limit is hit and lets one probe restart through after a cooldown. Pure state machine over
/// caller-supplied timestamps, so it can be tested on the host and is the single definition
/// the supervisor runs.
pub mod supervision {
    use crate::DomainRoleId;

    /// Number of role slots tracked (`DomainRoleId` discriminants `0..ROLE_COUNT`).
    pub const ROLE_COUNT: usize = 6;
    /// Restarts allowed per intensity window before the breaker opens.
    pub const MAX_RESTARTS_IN_WINDOW: u32 = 5;
    /// First backoff delay; doubles on every restart in the window.
    pub const INITIAL_BACKOFF_MS: u64 = 10;
    /// Upper bound of the backoff delay.
    pub const MAX_BACKOFF_MS: u64 = 1_000;

    /// What the supervisor should do about a faulted domain.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum RestartDecision {
        /// Wait `delay_ms`, then respawn the domain.
        Respawn { delay_ms: u64 },
        /// The breaker is open for this role: do not respawn now. A probe restart becomes
        /// due after the cooldown (see [`RestartPolicy::take_due_probe`]).
        Tripped,
    }

    /// Per-role restart bookkeeping.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct RestartPolicy {
        restarts: [u32; ROLE_COUNT],
        backoff_ms: [u64; ROLE_COUNT],
        window_start: [u64; ROLE_COUNT],
        tripped_at: [Option<u64>; ROLE_COUNT],
        window_ticks: u64,
        cooldown_ticks: u64,
    }

    impl RestartPolicy {
        /// `window_ticks` is the restart-intensity window and `cooldown_ticks` how long an
        /// open breaker waits before allowing a probe, both in the caller's time unit.
        #[must_use]
        pub const fn new(window_ticks: u64, cooldown_ticks: u64) -> Self {
            Self {
                restarts: [0; ROLE_COUNT],
                backoff_ms: [INITIAL_BACKOFF_MS; ROLE_COUNT],
                window_start: [0; ROLE_COUNT],
                tripped_at: [None; ROLE_COUNT],
                window_ticks,
                cooldown_ticks,
            }
        }

        const fn index(role: DomainRoleId) -> usize {
            let idx = role as usize;
            if idx < ROLE_COUNT {
                idx
            } else {
                ROLE_COUNT - 1
            }
        }

        /// Whether the breaker is currently open for `role`.
        #[must_use]
        pub const fn is_tripped(&self, role: DomainRoleId) -> bool {
            self.tripped_at[Self::index(role)].is_some()
        }

        /// Record a fault of `role` at time `now` and decide what to do.
        pub fn on_fault(&mut self, role: DomainRoleId, now: u64) -> RestartDecision {
            let idx = Self::index(role);
            if self.tripped_at[idx].is_some() {
                return RestartDecision::Tripped;
            }
            if now.saturating_sub(self.window_start[idx]) > self.window_ticks {
                self.window_start[idx] = now;
                self.restarts[idx] = 0;
                self.backoff_ms[idx] = INITIAL_BACKOFF_MS;
            }
            if self.restarts[idx] >= MAX_RESTARTS_IN_WINDOW {
                self.tripped_at[idx] = Some(now);
                return RestartDecision::Tripped;
            }
            let delay_ms = self.backoff_ms[idx];
            self.backoff_ms[idx] = delay_ms.saturating_mul(2).min(MAX_BACKOFF_MS);
            self.restarts[idx] += 1;
            RestartDecision::Respawn { delay_ms }
        }

        /// If some role's breaker has been open for at least the cooldown, close it and
        /// return that role so the caller can attempt one probe restart. A further fault in
        /// the new window opens the breaker again straight away.
        pub fn take_due_probe(&mut self, now: u64) -> Option<DomainRoleId> {
            for idx in 0..ROLE_COUNT {
                if let Some(tripped) = self.tripped_at[idx]
                    && now.saturating_sub(tripped) >= self.cooldown_ticks
                    && let Some(role) = DomainRoleId::from_u64(idx as u64)
                {
                    self.tripped_at[idx] = None;
                    self.window_start[idx] = now;
                    self.restarts[idx] = MAX_RESTARTS_IN_WINDOW;
                    self.backoff_ms[idx] = MAX_BACKOFF_MS;
                    return Some(role);
                }
            }
            None
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        const WINDOW: u64 = 10_000;
        const COOLDOWN: u64 = 30_000;

        #[test]
        fn crash_loop_backs_off_then_trips() {
            let mut policy = RestartPolicy::new(WINDOW, COOLDOWN);
            let mut now = 1_000;
            for want in [10, 20, 40, 80, 160] {
                assert_eq!(
                    policy.on_fault(DomainRoleId::Ssh, now),
                    RestartDecision::Respawn { delay_ms: want }
                );
                now += want;
            }
            assert_eq!(
                policy.on_fault(DomainRoleId::Ssh, now),
                RestartDecision::Tripped
            );
            assert!(policy.is_tripped(DomainRoleId::Ssh));
            // Other roles are unaffected.
            assert!(!policy.is_tripped(DomainRoleId::Net));
            assert_eq!(
                policy.on_fault(DomainRoleId::Net, now),
                RestartDecision::Respawn { delay_ms: 10 }
            );
        }

        #[test]
        fn tripped_breaker_allows_a_probe_after_the_cooldown() {
            let mut policy = RestartPolicy::new(WINDOW, COOLDOWN);
            let mut now = 0;
            for _ in 0..MAX_RESTARTS_IN_WINDOW {
                let _ = policy.on_fault(DomainRoleId::Key, now);
                now += 1;
            }
            assert_eq!(
                policy.on_fault(DomainRoleId::Key, now),
                RestartDecision::Tripped
            );
            let tripped_at = now;
            // Not due before the cooldown has elapsed; the domain stays down.
            assert_eq!(policy.take_due_probe(tripped_at + COOLDOWN - 1), None);
            assert!(policy.is_tripped(DomainRoleId::Key));
            // Due exactly once at the cooldown.
            let probe_time = tripped_at + COOLDOWN;
            assert_eq!(policy.take_due_probe(probe_time), Some(DomainRoleId::Key));
            assert_eq!(policy.take_due_probe(probe_time), None);
            assert!(!policy.is_tripped(DomainRoleId::Key));
            // If the probed domain crashes again within the window, the breaker reopens
            // immediately instead of starting another fast crash loop.
            assert_eq!(
                policy.on_fault(DomainRoleId::Key, probe_time + 5),
                RestartDecision::Tripped
            );
            assert_eq!(policy.take_due_probe(probe_time + 5 + COOLDOWN - 1), None);
            assert_eq!(
                policy.take_due_probe(probe_time + 5 + COOLDOWN),
                Some(DomainRoleId::Key)
            );
        }

        #[test]
        fn a_probe_that_survives_the_window_restores_normal_backoff() {
            let mut policy = RestartPolicy::new(WINDOW, COOLDOWN);
            for now in 0..=u64::from(MAX_RESTARTS_IN_WINDOW) {
                let _ = policy.on_fault(DomainRoleId::Shell, now);
            }
            let probe_time = u64::from(MAX_RESTARTS_IN_WINDOW) + COOLDOWN;
            assert_eq!(policy.take_due_probe(probe_time), Some(DomainRoleId::Shell));
            // A fault long after the probe starts a fresh window with the initial backoff.
            assert_eq!(
                policy.on_fault(DomainRoleId::Shell, probe_time + WINDOW + 1),
                RestartDecision::Respawn {
                    delay_ms: INITIAL_BACKOFF_MS
                }
            );
        }

        #[test]
        fn faults_spread_beyond_the_window_never_trip() {
            let mut policy = RestartPolicy::new(WINDOW, COOLDOWN);
            let mut now = 0;
            for _ in 0..20 {
                assert_eq!(
                    policy.on_fault(DomainRoleId::Net, now),
                    RestartDecision::Respawn {
                        delay_ms: INITIAL_BACKOFF_MS
                    }
                );
                now += WINDOW + 1;
            }
            assert!(!policy.is_tripped(DomainRoleId::Net));
        }
    }
}

/// Command words understood by `newos-worker-pd`, the IPC echo and fault-injection domain used
/// by the on-target self-tests, and the words it sends back on `CapId::BOOTSTRAP_LOG_EP`.
///
/// The words sent on the log endpoint have a length byte above
/// [`log_ipc::MAX_CHUNK_BYTES`], so they can never be mistaken for a log chunk.
pub mod worker_ipc {
    /// Sent to the worker's endpoint: make one `IpcCall` on `BOOTSTRAP_LOG_EP` carrying
    /// [`CALL_WORD`], remember the reply, then send [`CALL_DONE_WORD`] on the same endpoint.
    pub const CMD_CALL_SUPERVISOR: u64 = 0xCA11_5E1F_0000_0001;
    /// Called on the worker's endpoint: reply with the value the last
    /// [`CMD_CALL_SUPERVISOR`] call returned (or [`CALL_FAILED_BASE`] plus the error code).
    pub const CMD_QUERY_CALL_RESULT: u64 = 0xCA11_5E1F_0000_0002;
    /// Payload of the worker's call on `BOOTSTRAP_LOG_EP`.
    pub const CALL_WORD: u64 = 0xFF00_CA11_0000_0001;
    /// Sent by the worker on `BOOTSTRAP_LOG_EP` once its call has returned.
    pub const CALL_DONE_WORD: u64 = 0xFF00_CA11_0000_0002;
    /// Sent to the worker's endpoint: panic. Exercises the path from a Rust panic in a
    /// protection domain to the supervisor's fault notification.
    pub const CMD_PANIC: u64 = 0xCA11_5E1F_0000_0003;
    /// Base of the value reported when the worker's call failed.
    pub const CALL_FAILED_BASE: u64 = 0xFA11_0000_0000_0000;

    const _: () = assert!((CALL_WORD >> 56) as usize > super::log_ipc::MAX_CHUNK_BYTES);
    const _: () = assert!((CALL_DONE_WORD >> 56) as usize > super::log_ipc::MAX_CHUNK_BYTES);
}

/// Register-only IPC log chunk framing for `CapId::BOOTSTRAP_LOG_EP`.
///
/// Packs up to 7 UTF-8 bytes into a single 64-bit `Endpoint` payload register:
/// - bits `56..64`: chunk byte length (`0..=7`)
/// - bits `0..56`: little-endian payload bytes `0..len`
pub mod log_ipc {
    /// Buffer size for [`lost_note`].
    pub const LOST_NOTE_BYTES: usize = 48;

    /// Text a domain sends ahead of its next log line after `lost` earlier writes could not
    /// be delivered, for example `[3 earlier log writes lost]`.
    #[must_use]
    pub fn lost_note(lost: u32, buf: &mut [u8; LOST_NOTE_BYTES]) -> &str {
        const TAIL: &[u8] = b" earlier log writes lost]\n";
        let mut digits = [0u8; 10];
        let mut n = lost;
        let mut count = 0;
        loop {
            digits[count] = b'0' + (n % 10).to_le_bytes()[0];
            count += 1;
            n /= 10;
            if n == 0 {
                break;
            }
        }
        let mut len = 0;
        buf[len] = b'[';
        len += 1;
        for d in digits[..count].iter().rev() {
            buf[len] = *d;
            len += 1;
        }
        buf[len..len + TAIL.len()].copy_from_slice(TAIL);
        len += TAIL.len();
        core::str::from_utf8(&buf[..len]).unwrap_or("[log writes lost]\n")
    }

    /// Maximum UTF-8 bytes carried in a single 64-bit fastpath IPC log message.
    pub const MAX_CHUNK_BYTES: usize = 7;

    /// Pack up to [`MAX_CHUNK_BYTES`] bytes into a single 64-bit IPC register payload.
    #[inline]
    #[must_use]
    pub const fn encode_chunk(bytes: &[u8]) -> u64 {
        let len = if bytes.len() > MAX_CHUNK_BYTES {
            MAX_CHUNK_BYTES
        } else {
            bytes.len()
        };
        let mut word = (len as u64) << 56;
        let mut i = 0;
        while i < len {
            word |= (bytes[i] as u64) << (i * 8);
            i += 1;
        }
        word
    }

    /// Unpack a 64-bit IPC log payload into `([u8; 7], len)`.
    #[inline]
    #[must_use]
    pub const fn decode_chunk(word: u64) -> ([u8; MAX_CHUNK_BYTES], usize) {
        let raw_len = (word >> 56) as usize;
        let len = if raw_len > MAX_CHUNK_BYTES {
            MAX_CHUNK_BYTES
        } else {
            raw_len
        };
        let mut buf = [0u8; MAX_CHUNK_BYTES];
        let mut i = 0;
        while i < len {
            buf[i] = ((word >> (i * 8)) & 0xFF) as u8;
            i += 1;
        }
        (buf, len)
    }
}

/// Kernel-minted opaque role tags for capability-native IPC caller identity.
///
/// The kernel stamps these role tags into bootstrap endpoint capability badges according to
/// `DomainRole` rather than raw PD ID, making IPC caller authentication completely independent
/// of spawn order, omitted optional modules, or PD slot reuse.
pub mod role_badge {
    /// Role tag for `newos-supervisor-pd`.
    pub const ROLE_SUPERVISOR: u32 = 0x1000;
    /// Role tag for `newos-worker-pd`.
    pub const ROLE_WORKER: u32 = 0x1001;
    /// Role tag for `newos-net-pd`.
    pub const ROLE_NET: u32 = 0x1002;
    /// Role tag for `newos-key-pd`.
    pub const ROLE_KEY: u32 = 0x1003;
    /// Role tag for `newos-ssh-pd`.
    pub const ROLE_SSH: u32 = 0x1004;
    /// Role tag for `newos-shell-pd`.
    pub const ROLE_SHELL: u32 = 0x1005;

    /// Pack a `(role_tag, diagnostic_pd_id)` pair into a single 64-bit `BOOTSTRAP_LOG_EP` badge.
    #[inline]
    #[must_use]
    pub const fn encode_log_badge(role: u32, pd_id: u32) -> u64 {
        ((role as u64) << 32) | (pd_id as u64)
    }

    /// Extract the kernel-verified `role_tag` from a `BOOTSTRAP_LOG_EP` badge.
    #[inline]
    #[must_use]
    pub const fn decode_log_role(badge: u64) -> u32 {
        (badge >> 32) as u32
    }

    /// Extract the diagnostic PD ID from a `BOOTSTRAP_LOG_EP` badge.
    #[inline]
    #[must_use]
    pub const fn decode_log_pd_id(badge: u64) -> u32 {
        (badge & 0xFFFF_FFFF) as u32
    }

    /// Human-readable role name for console log prefixes.
    #[inline]
    #[must_use]
    pub const fn role_name(role: u32) -> &'static str {
        match role {
            ROLE_SUPERVISOR => "supervisor",
            ROLE_WORKER => "worker",
            ROLE_NET => "net-pd",
            ROLE_KEY => "key-pd",
            ROLE_SSH => "ssh-pd",
            ROLE_SHELL => "shell-pd",
            _ => "pd",
        }
    }
}

/// Register-only IPC wire protocol for `CapId::BOOTSTRAP_NET_EP` (`newos-net-pd` <-> `newos-ssh-pd`/`supervisor-pd`/`shell-pd`).
///
/// Each 64-bit request word carries an opcode in bits `56..64` and up to 7 payload bytes in bits `0..56`:
/// - `OP_POLL_STATUS (0x01)`: query connection/readiness bits + active IPv4 address
/// - `OP_RECV_CHUNK  (0x02)`: pull up to 7 TCP RX bytes (reply: `0..=7` len in bits `56..64`, or `REPLY_EOF`)
/// - `OP_GET_NET_INFO (0x03)`: supervisor-only query for gateway/prefix/driver, DNS server, or MAC
/// - `OP_PING_START  (0x04)`: supervisor-only start non-blocking `ICMPv4` echo request to IPv4 target
/// - `OP_PING_POLL   (0x05)`: supervisor-only poll active `ICMPv4` ping status/seq/rtt
/// - `OP_DNS_START   (0x06)`: supervisor-only start non-blocking DNS A-record query for buffered hostname
/// - `OP_DNS_POLL    (0x07)`: supervisor-only poll active DNS query status/IPv4
/// - `OP_DHCP_RENEW  (0x08)`: supervisor-only trigger `DHCPv4` lease renewal/discovery
/// - `OP_CLOSE       (0x0E)`: graceful TCP FIN close (`ssh-pd` only)
/// - `OP_ABORT       (0x0F)`: immediate TCP RST abort (`ssh-pd` only)
/// - `OP_SEND_BASE..=OP_SEND_BASE+7 (0x10..=0x17)`: push `len` (`0..=7`) TCP TX bytes (`ssh-pd` only)
/// - `OP_DNS_CHUNK_BASE..=OP_DNS_CHUNK_BASE+7 (0x20..=0x27)`: reset (`len=0`) or append DNS hostname bytes (`supervisor-pd` only)
pub mod net_ipc {
    pub const MAX_CHUNK_BYTES: usize = 7;
    const MAX_CHUNK_BYTES_U8: u8 = 7;

    pub const OP_POLL_STATUS: u8 = 0x01;
    pub const OP_RECV_CHUNK: u8 = 0x02;
    pub const OP_GET_NET_INFO: u8 = 0x03;
    pub const OP_PING_START: u8 = 0x04;
    pub const OP_PING_POLL: u8 = 0x05;
    pub const OP_DNS_START: u8 = 0x06;
    pub const OP_DNS_POLL: u8 = 0x07;
    pub const OP_DHCP_RENEW: u8 = 0x08;
    pub const OP_CLOSE: u8 = 0x0E;
    pub const OP_ABORT: u8 = 0x0F;
    pub const OP_SEND_BASE: u8 = 0x10;
    pub const OP_DNS_CHUNK_BASE: u8 = 0x20;

    /// Sub-selectors for `OP_GET_NET_INFO`.
    pub const INFO_GATEWAY_PREFIX: u8 = 0;
    pub const INFO_DNS: u8 = 1;
    pub const INFO_MAC: u8 = 2;

    /// Driver IDs encoded in `INFO_GATEWAY_PREFIX` reply bits `8..16`.
    pub const DRIVER_UNKNOWN: u8 = 0;
    pub const DRIVER_VIRTIO: u8 = 1;
    pub const DRIVER_GEM: u8 = 2;

    /// Status tags in bits `56..64` for `OP_PING_START` / `OP_PING_POLL`.
    pub const PING_IDLE: u8 = 0;
    pub const PING_PENDING: u8 = 1;
    pub const PING_OK: u8 = 2;
    pub const PING_TIMEOUT: u8 = 3;
    pub const PING_ERR: u8 = 4;

    /// Status tags in bits `56..64` for `OP_DNS_START` / `OP_DNS_POLL`.
    pub const DNS_IDLE: u8 = 0;
    pub const DNS_PENDING: u8 = 1;
    pub const DNS_OK: u8 = 2;
    pub const DNS_TIMEOUT: u8 = 3;
    pub const DNS_ERR: u8 = 4;

    /// Reply sentinel in bits `56..64` for `OP_RECV_CHUNK` when no active TCP connection exists.
    pub const REPLY_EOF: u8 = 0xFF;

    /// Status bitmask flags returned in the low 32 bits of `OP_POLL_STATUS`.
    pub const STATUS_CONNECTED: u64 = 1 << 0;
    pub const STATUS_RX_AVAIL: u64 = 1 << 1;
    pub const STATUS_TX_READY: u64 = 1 << 2;

    /// Kernel-stamped IPC role badge for `newos-supervisor-pd` querying `newos-net-pd` status.
    pub const BADGE_SUPERVISOR: u64 = crate::role_badge::ROLE_SUPERVISOR as u64;
    /// Kernel-stamped IPC role badge for `newos-ssh-pd` owning the TCP :22 stream.
    pub const BADGE_SSH: u64 = crate::role_badge::ROLE_SSH as u64;
    /// Kernel-stamped IPC role badge for `newos-shell-pd` issuing diagnostic/control network commands.
    pub const BADGE_SHELL: u64 = crate::role_badge::ROLE_SHELL as u64;

    #[inline]
    #[must_use]
    pub const fn encode_poll_status() -> u64 {
        (OP_POLL_STATUS as u64) << 56
    }

    #[inline]
    #[must_use]
    pub const fn encode_recv_chunk() -> u64 {
        (OP_RECV_CHUNK as u64) << 56
    }

    #[inline]
    #[must_use]
    pub const fn encode_get_net_info(selector: u8) -> u64 {
        ((OP_GET_NET_INFO as u64) << 56) | (selector as u64)
    }

    #[inline]
    #[must_use]
    pub const fn decode_get_net_info_selector(word: u64) -> u8 {
        (word & 0xFF) as u8
    }

    #[inline]
    #[must_use]
    pub const fn encode_gateway_prefix_reply(
        gateway: Option<[u8; 4]>,
        prefix_len: u8,
        driver_id: u8,
    ) -> u64 {
        let (gw_u32, has_gw) = match gateway {
            Some(gw) => (u32::from_be_bytes(gw) as u64, 1u64),
            None => (0u64, 0u64),
        };
        (gw_u32 << 32) | (has_gw << 16) | ((driver_id as u64) << 8) | (prefix_len as u64)
    }

    #[inline]
    #[must_use]
    pub const fn decode_gateway_prefix_reply(word: u64) -> (Option<[u8; 4]>, u8, u8) {
        let prefix_len = (word & 0xFF) as u8;
        let driver_id = ((word >> 8) & 0xFF) as u8;
        let has_gw = ((word >> 16) & 1) != 0;
        let gw = if has_gw {
            Some(((word >> 32) as u32).to_be_bytes())
        } else {
            None
        };
        (gw, prefix_len, driver_id)
    }

    #[inline]
    #[must_use]
    pub const fn encode_dns_info_reply(dns: Option<[u8; 4]>) -> u64 {
        match dns {
            Some(ip) => ((u32::from_be_bytes(ip) as u64) << 32) | 1,
            None => 0,
        }
    }

    #[inline]
    #[must_use]
    pub const fn decode_dns_info_reply(word: u64) -> Option<[u8; 4]> {
        if (word & 1) != 0 {
            Some(((word >> 32) as u32).to_be_bytes())
        } else {
            None
        }
    }

    #[inline]
    #[must_use]
    pub const fn encode_mac_reply(mac: [u8; 6]) -> u64 {
        (mac[0] as u64)
            | ((mac[1] as u64) << 8)
            | ((mac[2] as u64) << 16)
            | ((mac[3] as u64) << 24)
            | ((mac[4] as u64) << 32)
            | ((mac[5] as u64) << 40)
    }

    #[inline]
    #[must_use]
    pub const fn decode_mac_reply(word: u64) -> [u8; 6] {
        [
            (word & 0xFF) as u8,
            ((word >> 8) & 0xFF) as u8,
            ((word >> 16) & 0xFF) as u8,
            ((word >> 24) & 0xFF) as u8,
            ((word >> 32) & 0xFF) as u8,
            ((word >> 40) & 0xFF) as u8,
        ]
    }

    #[inline]
    #[must_use]
    pub const fn encode_ping_start(target: [u8; 4]) -> u64 {
        ((OP_PING_START as u64) << 56) | (u32::from_be_bytes(target) as u64)
    }

    #[inline]
    #[must_use]
    pub const fn decode_ping_start(word: u64) -> [u8; 4] {
        ((word & 0xFFFF_FFFF) as u32).to_be_bytes()
    }

    #[inline]
    #[must_use]
    pub const fn encode_ping_poll() -> u64 {
        (OP_PING_POLL as u64) << 56
    }

    #[inline]
    #[must_use]
    pub const fn encode_ping_reply(status: u8, seq: u16, rtt_ms: u32) -> u64 {
        ((status as u64) << 56) | ((seq as u64) << 32) | (rtt_ms as u64)
    }

    #[inline]
    #[must_use]
    pub const fn decode_ping_reply(word: u64) -> (u8, u16, u32) {
        let status = (word >> 56) as u8;
        let seq = ((word >> 32) & 0xFFFF) as u16;
        let rtt_ms = (word & 0xFFFF_FFFF) as u32;
        (status, seq, rtt_ms)
    }

    #[inline]
    #[must_use]
    pub const fn encode_dns_chunk(bytes: &[u8]) -> u64 {
        let len = if bytes.len() > MAX_CHUNK_BYTES {
            MAX_CHUNK_BYTES
        } else {
            bytes.len()
        };
        let mut word = ((OP_DNS_CHUNK_BASE as u64) + (len as u64)) << 56;
        let mut i = 0;
        while i < len {
            word |= (bytes[i] as u64) << (i * 8);
            i += 1;
        }
        word
    }

    #[inline]
    #[must_use]
    pub const fn encode_dns_start() -> u64 {
        (OP_DNS_START as u64) << 56
    }

    #[inline]
    #[must_use]
    pub const fn encode_dns_poll() -> u64 {
        (OP_DNS_POLL as u64) << 56
    }

    #[inline]
    #[must_use]
    pub const fn encode_dns_reply(status: u8, ipv4: [u8; 4]) -> u64 {
        ((status as u64) << 56) | (u32::from_be_bytes(ipv4) as u64)
    }

    #[inline]
    #[must_use]
    pub const fn decode_dns_reply(word: u64) -> (u8, [u8; 4]) {
        let status = (word >> 56) as u8;
        let ip = ((word & 0xFFFF_FFFF) as u32).to_be_bytes();
        (status, ip)
    }

    #[inline]
    #[must_use]
    pub const fn encode_dhcp_renew() -> u64 {
        (OP_DHCP_RENEW as u64) << 56
    }

    #[inline]
    #[must_use]
    pub const fn encode_close() -> u64 {
        (OP_CLOSE as u64) << 56
    }

    #[inline]
    #[must_use]
    pub const fn encode_abort() -> u64 {
        (OP_ABORT as u64) << 56
    }

    #[inline]
    #[must_use]
    pub const fn encode_send_chunk(bytes: &[u8]) -> u64 {
        let len = if bytes.len() > MAX_CHUNK_BYTES {
            MAX_CHUNK_BYTES
        } else {
            bytes.len()
        };
        let mut word = ((OP_SEND_BASE as u64) + (len as u64)) << 56;
        let mut i = 0;
        while i < len {
            word |= (bytes[i] as u64) << (i * 8);
            i += 1;
        }
        word
    }

    #[inline]
    #[must_use]
    pub const fn encode_status_reply(flags: u64, ipv4: [u8; 4]) -> u64 {
        let ip_u32 = u32::from_be_bytes(ipv4) as u64;
        (ip_u32 << 32) | (flags & 0xFFFF_FFFF)
    }

    #[inline]
    #[must_use]
    pub const fn decode_status_reply(word: u64) -> (u64, [u8; 4]) {
        let flags = word & 0xFFFF_FFFF;
        let ip = ((word >> 32) as u32).to_be_bytes();
        (flags, ip)
    }

    #[inline]
    #[must_use]
    pub const fn encode_recv_reply(bytes: &[u8]) -> u64 {
        crate::log_ipc::encode_chunk(bytes)
    }

    #[inline]
    #[must_use]
    pub const fn encode_recv_eof() -> u64 {
        (REPLY_EOF as u64) << 56
    }

    /// Decode an `OP_RECV_CHUNK` reply word, returning `None` on [`REPLY_EOF`].
    #[inline]
    #[must_use]
    pub const fn decode_recv_reply(word: u64) -> Option<([u8; MAX_CHUNK_BYTES], usize)> {
        if ((word >> 56) as u8) == REPLY_EOF {
            None
        } else {
            Some(crate::log_ipc::decode_chunk(word))
        }
    }

    /// Decode a `net_ipc` request word into `(opcode, [u8; 7], payload_len)`.
    #[inline]
    #[must_use]
    pub const fn decode_request(word: u64) -> (u8, [u8; MAX_CHUNK_BYTES], usize) {
        let op = (word >> 56) as u8;
        if op >= OP_SEND_BASE && op <= OP_SEND_BASE + MAX_CHUNK_BYTES_U8 {
            let len = (op - OP_SEND_BASE) as usize;
            let mut buf = [0u8; MAX_CHUNK_BYTES];
            let mut i = 0;
            while i < len {
                buf[i] = ((word >> (i * 8)) & 0xFF) as u8;
                i += 1;
            }
            (OP_SEND_BASE, buf, len)
        } else if op >= OP_DNS_CHUNK_BASE && op <= OP_DNS_CHUNK_BASE + MAX_CHUNK_BYTES_U8 {
            let len = (op - OP_DNS_CHUNK_BASE) as usize;
            let mut buf = [0u8; MAX_CHUNK_BYTES];
            let mut i = 0;
            while i < len {
                buf[i] = ((word >> (i * 8)) & 0xFF) as u8;
                i += 1;
            }
            (OP_DNS_CHUNK_BASE, buf, len)
        } else {
            (op, [0u8; MAX_CHUNK_BYTES], 0)
        }
    }
}

/// Cryptographic shell auth-gate signals sent over `CapId::BOOTSTRAP_AUTH_GATE_EP`
/// (`newos-key-pd` write-only -> `newos-supervisor-pd` read-only).
pub mod auth_gate_ipc {
    /// Kernel-stamped IPC role badge of `newos-key-pd`.
    pub const BADGE_KEY: u64 = crate::role_badge::ROLE_KEY as u64;
    /// Signal `newos-supervisor-pd` to open `BOOTSTRAP_SSH_SHELL_EP` after valid ML-DSA-87 userauth.
    pub const SESSION_OPEN: u64 = 0x5345_5353_4F50_454E;
    /// Signal `newos-supervisor-pd` to close `BOOTSTRAP_SSH_SHELL_EP` on disconnect.
    pub const SESSION_CLOSE: u64 = 0x5345_5353_434C_4F53;
}

/// Bitmask protocol on `CapId::BOOTSTRAP_FAULT_NOTIF` (`Notification { id: 1 }`)
/// between the microkernel / `newos-shell-pd` and PD 0 (`newos-supervisor-pd`).
///
/// - Bits `0..=7` (`FAULT_PD_MASK`): isolated EL0 hardware fault notifications stamped by EL1.
/// - Bits `8..=10` (`SHUTDOWN_MASK`): graceful shutdown/reboot requests signaled by `newos-shell-pd`
///   via its write-only `CapId::BOOTSTRAP_FAULT_NOTIF` capability.
pub mod supervisor_notif {
    use crate::ShutdownStatus;

    /// Bitmask covering isolated PD fault bits (`1 << pd_id` for `pd_id` in `0..8`).
    pub const FAULT_PD_MASK: u64 = 0xFF;
    /// Request clean system power-off (`ShutdownStatus::Success` -> PSCI `SYSTEM_OFF`).
    pub const SHUTDOWN_OK: u64 = 1u64 << 8;
    /// Request error system power-off (`ShutdownStatus::Failed` -> PSCI `SYSTEM_OFF`).
    pub const SHUTDOWN_FAIL: u64 = 1u64 << 9;
    /// Request clean system reboot (`ShutdownStatus::Reboot` -> PSCI `SYSTEM_RESET`).
    pub const REBOOT: u64 = 1u64 << 10;
    /// Bitmask covering all shutdown/reboot request bits.
    pub const SHUTDOWN_MASK: u64 = SHUTDOWN_OK | SHUTDOWN_FAIL | REBOOT;
    /// Stamped by EL1 on PD 0's `BOOTSTRAP_FAULT_NOTIF` after a fresh-VSpace `supervisor-pd` respawn.
    pub const SUPERVISOR_RESPAWNED_BIT: u64 = 1u64 << 11;
    /// Stamped by EL1 on PD 0's `BOOTSTRAP_FAULT_NOTIF` when `supervisor-pd` itself faulted.
    ///
    /// The supervisor was redirected to its registered recovery handler. Deliberately outside
    /// [`FAULT_PD_MASK`], so it can never be read as "protection domain N faulted".
    pub const SUPERVISOR_SELF_FAULT_BIT: u64 = 1u64 << 12;
    const _: () = assert!(SUPERVISOR_SELF_FAULT_BIT & (FAULT_PD_MASK | SHUTDOWN_MASK) == 0);
    const _: () = assert!(SUPERVISOR_SELF_FAULT_BIT != SUPERVISOR_RESPAWNED_BIT);
    /// Combined wait mask used by `newos-supervisor-pd` in `run_root_supervisor`.
    pub const WAIT_MASK: u64 = FAULT_PD_MASK | SHUTDOWN_MASK;

    /// Encode a `ShutdownStatus` into its corresponding supervisor notification bit.
    #[inline]
    #[must_use]
    pub const fn encode_shutdown(status: ShutdownStatus) -> u64 {
        match status {
            ShutdownStatus::Success => SHUTDOWN_OK,
            ShutdownStatus::Failed => SHUTDOWN_FAIL,
            ShutdownStatus::Reboot => REBOOT,
        }
    }

    /// Decode a shutdown/reboot request from a received notification bitmask.
    #[inline]
    #[must_use]
    pub const fn decode_shutdown(bits: u64) -> Option<ShutdownStatus> {
        if (bits & REBOOT) != 0 {
            Some(ShutdownStatus::Reboot)
        } else if (bits & SHUTDOWN_FAIL) != 0 {
            Some(ShutdownStatus::Failed)
        } else if (bits & SHUTDOWN_OK) != 0 {
            Some(ShutdownStatus::Success)
        } else {
            None
        }
    }
}

/// Narrow, register-only IPC RPC protocol for `CapId::BOOTSTRAP_KEY_EP`
/// (`newos-ssh-pd` -> `newos-key-pd`).
///
/// The ML-DSA-87 host private key never leaves `newos-key-pd`.
pub mod key_ipc {
    /// ML-DSA-87 (NIST FIPS 204) public key size in bytes.
    pub const MLDSA87_PK_BYTES: usize = 2592;
    /// ML-DSA-87 (NIST FIPS 204) signature size in bytes.
    pub const MLDSA87_SIG_BYTES: usize = 4627;
    /// FIPS 204 context string for host signatures over the key-exchange hash.
    pub const CTX_KEX: &[u8] = b"newos-ssh-kex-v1";
    /// FIPS 204 context string for client public-key authentication signatures.
    pub const CTX_USERAUTH: &[u8] = b"newos-ssh-userauth-v1";
    /// Maximum random bytes `newos-ssh-pd` may request per KEX window (`<= 256 B` cap with margin).
    pub const MAX_RANDOM_BYTES_PER_WINDOW: usize = 256;
    /// Maximum chunk payload bytes carried in a single 64-bit IPC register word.
    pub const MAX_CHUNK_BYTES: usize = 7;
    const MAX_CHUNK_BYTES_U8: u8 = 7;

    /// Kernel-stamped IPC role badge of `newos-ssh-pd`.
    pub const BADGE_SSH: u64 = crate::role_badge::ROLE_SSH as u64;

    /// Opcode tags in bits `56..64` of the 64-bit IPC request word.
    pub const OP_GET_HOST_PK_WORD: u8 = 0x01;
    pub const OP_GET_RANDOM_U64: u8 = 0x02;
    pub const OP_SIGN_KEX_RESET: u8 = 0x03;
    pub const OP_SIGN_KEX_PUSH_BASE: u8 = 0x10; // 0x10..=0x17 carries 0..=7 bytes
    pub const OP_SIGN_KEX_COMMIT: u8 = 0x04;
    pub const OP_SIGN_KEX_READ_WORD: u8 = 0x05;
    pub const OP_VERIFY_RESET: u8 = 0x06;
    pub const OP_VERIFY_PUSH_PK_BASE: u8 = 0x20; // 0x20..=0x27 carries 0..=7 bytes
    pub const OP_VERIFY_PUSH_MSG_BASE: u8 = 0x30; // 0x30..=0x37 carries 0..=7 bytes
    pub const OP_VERIFY_PUSH_SIG_BASE: u8 = 0x40; // 0x40..=0x47 carries 0..=7 bytes
    pub const OP_VERIFY_COMMIT: u8 = 0x07;
    pub const OP_CLOSE_SESSION: u8 = 0x08;
    /// Read word `idx` (`0..4`) of the 32-byte nonce the vault drew for the signature made by
    /// the last `OP_SIGN_KEX_COMMIT`.
    pub const OP_SIGN_KEX_READ_NONCE_WORD: u8 = 0x09;

    /// Reply status codes.
    pub const REPLY_DENIED: u64 = 0;
    pub const REPLY_OK: u64 = 1;
    pub const REPLY_RATE_LIMITED: u64 = 2;

    /// Encode 4 bytes of CSPRNG output with a non-zero `REPLY_OK` tag in bits `32..64` so a
    /// `REPLY_DENIED` (0) or `REPLY_RATE_LIMITED` (2) error can NEVER be mistaken for random bytes (`N1`).
    #[inline]
    #[must_use]
    pub const fn encode_random_u32_reply(val: u32) -> u64 {
        (REPLY_OK << 32) | (val as u64)
    }

    /// Decode a tagged 4-byte CSPRNG reply, returning `None` on any error status (`N1`).
    #[inline]
    #[must_use]
    pub const fn decode_random_u32_reply(word: u64) -> Option<u32> {
        if (word >> 32) == REPLY_OK {
            Some((word & 0xFFFF_FFFF) as u32)
        } else {
            None
        }
    }

    #[inline]
    #[must_use]
    pub const fn encode_word_req(op: u8, word_index: u32) -> u64 {
        ((op as u64) << 56) | (word_index as u64)
    }

    #[inline]
    #[must_use]
    pub const fn encode_chunk_req(base_op: u8, bytes: &[u8]) -> u64 {
        let len = if bytes.len() > MAX_CHUNK_BYTES {
            MAX_CHUNK_BYTES
        } else {
            bytes.len()
        };
        let mut word = (((base_op as u64) + (len as u64)) & 0xFF) << 56;
        let mut i = 0;
        while i < len {
            word |= (bytes[i] as u64) << (i * 8);
            i += 1;
        }
        word
    }

    #[inline]
    #[must_use]
    pub const fn decode_chunk_req(
        word: u64,
        base_op: u8,
    ) -> Option<([u8; MAX_CHUNK_BYTES], usize)> {
        let op = (word >> 56) as u8;
        if op < base_op || op > base_op.saturating_add(MAX_CHUNK_BYTES_U8) {
            return None;
        }
        let len = (op - base_op) as usize;
        let mut buf = [0u8; MAX_CHUNK_BYTES];
        let mut i = 0;
        while i < len {
            buf[i] = ((word >> (i * 8)) & 0xFF) as u8;
            i += 1;
        }
        Some((buf, len))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rights_attenuation_never_escalates() {
        let base = Rights::READ.union(Rights::WRITE);
        let derived = base.attenuate(Rights::READ.union(Rights::GRANT));

        assert!(derived.contains(Rights::READ));
        assert!(!derived.contains(Rights::WRITE));
        assert!(!derived.contains(Rights::GRANT));
    }

    #[test]
    fn null_cap_is_recognized() {
        assert!(CapId::NULL.is_null());
        assert!(!CapId::new(1).is_null());
    }

    #[test]
    fn syscall_and_error_roundtrip() {
        let expected_syscalls = [
            (1, SyscallNumber::DebugWrite),
            (2, SyscallNumber::Yield),
            (3, SyscallNumber::Exit),
            (4, SyscallNumber::NotifySignal),
            (5, SyscallNumber::NotifyPoll),
            (6, SyscallNumber::IpcSend),
            (7, SyscallNumber::IpcRecv),
            (8, SyscallNumber::ReadCycles),
            (9, SyscallNumber::SetFaultHandler),
            (10, SyscallNumber::MmioRead32),
            (11, SyscallNumber::DebugRead),
            (12, SyscallNumber::SysInfo),
            (13, SyscallNumber::MmioWrite32),
            (14, SyscallNumber::VirtToPhys),
            (15, SyscallNumber::IpcCall),
            (16, SyscallNumber::IpcReplyRecv),
            (17, SyscallNumber::CapMint),
            (18, SyscallNumber::CapCopy),
            (19, SyscallNumber::CapMove),
            (20, SyscallNumber::CapDelete),
            (21, SyscallNumber::CapRevoke),
            (22, SyscallNumber::CapGrant),
            (23, SyscallNumber::SetPriority),
            (24, SyscallNumber::MapPage),
            (25, SyscallNumber::UnmapPage),
            (26, SyscallNumber::UntypedRetype),
            (27, SyscallNumber::FrameMap),
            (28, SyscallNumber::TimerFreq),
            (29, SyscallNumber::ThreadExit),
            (30, SyscallNumber::IrqAck),
            (31, SyscallNumber::DmaCacheOp),
            (32, SyscallNumber::CpuFeatures),
            (33, SyscallNumber::NotifyWait),
            (34, SyscallNumber::IrqBind),
            (35, SyscallNumber::SleepUntil),
            (36, SyscallNumber::MmioMap),
            (37, SyscallNumber::DomainRespawn),
            (38, SyscallNumber::DomainDestroy),
            (39, SyscallNumber::DomainGetFaultInfo),
            (40, SyscallNumber::MemStats),
            (41, SyscallNumber::DmaMap),
            (42, SyscallNumber::DmaUnmap),
        ];
        assert_eq!(SyscallNumber::from_u64(0), None);
        for (raw, variant) in expected_syscalls {
            assert_eq!(variant as u64, raw);
            assert_eq!(SyscallNumber::from_u64(raw), Some(variant));
        }
        assert_eq!(SyscallNumber::from_u64(43), None);
        assert_eq!(SyscallNumber::from_u64(99), None);

        for (raw, role) in [
            (0, DomainRoleId::Supervisor),
            (1, DomainRoleId::Shell),
            (2, DomainRoleId::Worker),
            (3, DomainRoleId::Net),
            (4, DomainRoleId::Key),
            (5, DomainRoleId::Ssh),
        ] {
            assert_eq!(role as u64, raw);
            assert_eq!(DomainRoleId::from_u64(raw), Some(role));
        }
        assert_eq!(DomainRoleId::from_u64(6), None);

        assert_eq!(IrqTriggerMode::from_u64(0), Some(IrqTriggerMode::LevelHigh));
        assert_eq!(
            IrqTriggerMode::from_u64(1),
            Some(IrqTriggerMode::EdgeRising)
        );
        assert_eq!(IrqTriggerMode::from_u64(2), None);
        assert_eq!(NOTIFY_WAIT_TIMEOUT, 1);

        assert_eq!(DmaCacheOp::from_u64(0), Some(DmaCacheOp::Clean));
        assert_eq!(DmaCacheOp::from_u64(1), Some(DmaCacheOp::Invalidate));
        assert_eq!(DmaCacheOp::from_u64(2), Some(DmaCacheOp::CleanInvalidate));
        assert_eq!(DmaCacheOp::from_u64(3), None);

        let packed = cpu_isa::pack(cpu_isa::LSE | cpu_isa::AES | cpu_isa::PMUV3, 40, 64);
        assert_eq!(cpu_isa::pa_bits(packed), 40);
        assert_eq!(cpu_isa::dcache_line_bytes(packed), 64);
        assert_ne!(packed & cpu_isa::LSE, 0);
        assert_ne!(packed & cpu_isa::PMUV3, 0);

        let expected_errors = [
            (1, SysError::InvalidCapability),
            (2, SysError::InsufficientRights),
            (3, SysError::OutOfMemory),
            (4, SysError::InvalidArgument),
            (5, SysError::SlotOccupied),
            (6, SysError::WouldBlock),
            (7, SysError::Unsupported),
        ];
        assert_eq!(SysError::from_u64(0), None);
        for (raw, err) in expected_errors {
            assert_eq!(err as u64, raw);
            assert_eq!(SysError::from_u64(raw), Some(err));
        }
        assert_eq!(SysError::from_u64(8), None);
    }

    #[test]
    fn log_ipc_chunk_roundtrip_and_bounds() {
        let (buf, len) = log_ipc::decode_chunk(log_ipc::encode_chunk(b""));
        assert_eq!(len, 0);
        assert_eq!(&buf[..len], b"");

        let (buf, len) = log_ipc::decode_chunk(log_ipc::encode_chunk(b"hi\n"));
        assert_eq!(len, 3);
        assert_eq!(&buf[..len], b"hi\n");

        let (buf, len) = log_ipc::decode_chunk(log_ipc::encode_chunk(b"1234567"));
        assert_eq!(len, 7);
        assert_eq!(&buf[..len], b"1234567");

        // Oversized slices clamp cleanly to 7 bytes; corrupted lengths clamp to 7.
        let (buf, len) = log_ipc::decode_chunk(log_ipc::encode_chunk(b"123456789"));
        assert_eq!(len, 7);
        assert_eq!(&buf[..len], b"1234567");

        let (_, clamped) = log_ipc::decode_chunk(0xFFu64 << 56);
        assert_eq!(clamped, 7);
    }

    #[test]
    fn rights_from_bits_rejects_unknown_bits_and_accepts_valid_mask() {
        for raw in 0..=Rights::ALL.bits() {
            assert_eq!(
                Rights::from_bits(raw),
                Some(Rights::from_bits_truncate(raw))
            );
        }
        for raw in (Rights::ALL.bits() + 1)..=u8::MAX {
            assert_eq!(Rights::from_bits(raw), None);
        }
        assert_eq!(Rights::from_bits(0), Some(Rights::NONE));
        assert_eq!(Rights::from_bits(0xFF), None);
        assert_eq!(Rights::from_bits(1 << 5), None);
        assert_eq!(Rights::from_bits_truncate(0xFF), Rights::ALL);
    }

    #[test]
    fn object_type_cap_id_and_extreme_boundary_values() {
        for raw in 0..=12u64 {
            assert_eq!(ObjectType::from_u64(raw).map(|o| o as u64), Some(raw));
        }
        assert_eq!(ObjectType::from_u64(13), None);
        assert_eq!(ObjectType::from_u64(u64::MAX), None);

        assert_eq!(SyscallNumber::from_u64(u64::MAX), None);
        assert_eq!(SysError::from_u64(u64::MAX), None);

        assert!(CapId::new(0).is_null());
        assert_eq!(CapId::new(u64::MAX).raw(), u64::MAX);
        assert!(!CapId::new(u64::MAX).is_null());
    }

    #[test]
    fn supervisor_notif_shutdown_encoding_and_disjoint_masks() {
        assert_eq!(
            supervisor_notif::FAULT_PD_MASK & supervisor_notif::SHUTDOWN_MASK,
            0
        );
        assert_eq!(
            supervisor_notif::WAIT_MASK,
            supervisor_notif::FAULT_PD_MASK | supervisor_notif::SHUTDOWN_MASK
        );

        assert_eq!(supervisor_notif::decode_shutdown(0), None);
        assert_eq!(
            supervisor_notif::decode_shutdown(supervisor_notif::FAULT_PD_MASK),
            None
        );

        for status in [
            ShutdownStatus::Success,
            ShutdownStatus::Failed,
            ShutdownStatus::Reboot,
        ] {
            let bit = supervisor_notif::encode_shutdown(status);
            assert_ne!(bit & supervisor_notif::SHUTDOWN_MASK, 0);
            assert_eq!(bit & supervisor_notif::FAULT_PD_MASK, 0);
            assert_eq!(supervisor_notif::decode_shutdown(bit), Some(status));
            // Fault bits alongside a shutdown request still decode the shutdown status.
            assert_eq!(
                supervisor_notif::decode_shutdown(bit | (1u64 << 2)),
                Some(status)
            );
        }
    }

    #[test]
    fn net_ipc_supervisor_control_roundtrips() {
        let info_req = net_ipc::encode_get_net_info(net_ipc::INFO_GATEWAY_PREFIX);
        assert_eq!(
            net_ipc::decode_request(info_req).0,
            net_ipc::OP_GET_NET_INFO
        );
        assert_eq!(
            net_ipc::decode_get_net_info_selector(info_req),
            net_ipc::INFO_GATEWAY_PREFIX
        );

        let gw_reply =
            net_ipc::encode_gateway_prefix_reply(Some([192, 168, 1, 1]), 24, net_ipc::DRIVER_GEM);
        assert_eq!(
            net_ipc::decode_gateway_prefix_reply(gw_reply),
            (Some([192, 168, 1, 1]), 24, net_ipc::DRIVER_GEM)
        );
        let no_gw_reply = net_ipc::encode_gateway_prefix_reply(None, 0, net_ipc::DRIVER_VIRTIO);
        assert_eq!(
            net_ipc::decode_gateway_prefix_reply(no_gw_reply),
            (None, 0, net_ipc::DRIVER_VIRTIO)
        );

        assert_eq!(
            net_ipc::decode_dns_info_reply(net_ipc::encode_dns_info_reply(Some([1, 1, 1, 1]))),
            Some([1, 1, 1, 1])
        );
        assert_eq!(
            net_ipc::decode_dns_info_reply(net_ipc::encode_dns_info_reply(None)),
            None
        );

        let mac = [0xd8, 0x3a, 0xdd, 0x11, 0x22, 0x33];
        assert_eq!(
            net_ipc::decode_mac_reply(net_ipc::encode_mac_reply(mac)),
            mac
        );

        let ping_req = net_ipc::encode_ping_start([8, 8, 8, 8]);
        assert_eq!(net_ipc::decode_request(ping_req).0, net_ipc::OP_PING_START);
        assert_eq!(net_ipc::decode_ping_start(ping_req), [8, 8, 8, 8]);

        let ping_reply = net_ipc::encode_ping_reply(net_ipc::PING_OK, 7, 14);
        assert_eq!(
            net_ipc::decode_ping_reply(ping_reply),
            (net_ipc::PING_OK, 7, 14)
        );

        let reset = net_ipc::encode_dns_chunk(b"");
        let (op, buf, len) = net_ipc::decode_request(reset);
        assert_eq!(op, net_ipc::OP_DNS_CHUNK_BASE);
        assert_eq!(len, 0);
        assert_eq!(&buf[..len], b"");

        let chunk = net_ipc::encode_dns_chunk(b"google.");
        let (op, buf, len) = net_ipc::decode_request(chunk);
        assert_eq!(op, net_ipc::OP_DNS_CHUNK_BASE);
        assert_eq!(len, 7);
        assert_eq!(&buf[..len], b"google.");

        assert_eq!(
            net_ipc::decode_dns_reply(net_ipc::encode_dns_reply(
                net_ipc::DNS_OK,
                [142, 250, 74, 14]
            )),
            (net_ipc::DNS_OK, [142, 250, 74, 14])
        );
        assert_eq!(
            net_ipc::decode_request(net_ipc::encode_dhcp_renew()).0,
            net_ipc::OP_DHCP_RENEW
        );
    }

    #[test]
    fn child_thread_caps_and_supervisor_respawned_bit_are_disjoint() {
        let caps = [
            CapId::BOOTSTRAP_SHELL_THREAD,
            CapId::BOOTSTRAP_WORKER_THREAD,
            CapId::BOOTSTRAP_NET_THREAD,
            CapId::BOOTSTRAP_KEY_THREAD,
            CapId::BOOTSTRAP_SSH_THREAD,
        ];
        for (i, c) in caps.iter().enumerate() {
            assert_eq!(c.raw() >> 32, 1);
            assert_eq!(c.raw() & 0xFFFF_FFFF, (40 + i) as u64);
        }
        assert_eq!(
            supervisor_notif::SUPERVISOR_RESPAWNED_BIT & supervisor_notif::FAULT_PD_MASK,
            0
        );
        assert_eq!(
            supervisor_notif::SUPERVISOR_RESPAWNED_BIT & supervisor_notif::SHUTDOWN_MASK,
            0
        );
    }

    struct StackFmt {
        buf: [u8; 128],
        len: usize,
    }

    impl StackFmt {
        const fn new() -> Self {
            Self {
                buf: [0u8; 128],
                len: 0,
            }
        }

        fn as_str(&self) -> &str {
            core::str::from_utf8(&self.buf[..self.len]).unwrap_or("")
        }
    }

    impl core::fmt::Write for StackFmt {
        fn write_str(&mut self, s: &str) -> core::fmt::Result {
            let bytes = s.as_bytes();
            let avail = self.buf.len().saturating_sub(self.len);
            let copy = bytes.len().min(avail);
            self.buf[self.len..self.len + copy].copy_from_slice(&bytes[..copy]);
            self.len += copy;
            Ok(())
        }
    }

    fn fmt_display<T: core::fmt::Display>(val: T, out: &mut StackFmt) {
        use core::fmt::Write as _;
        out.len = 0;
        assert!(write!(out, "{val}").is_ok());
    }

    #[test]
    fn sys_error_display_core_error_and_try_from_roundtrip() {
        fn assert_core_error<E: core::error::Error>(_: &E) {}

        let mut out = StackFmt::new();
        for raw in 1..=7u64 {
            let err = SysError::try_from(raw);
            assert!(err.is_ok());
            if let Ok(code) = err {
                assert_core_error(&code);
                assert_eq!(code.as_u64(), raw);
                assert_eq!(u64::from(code), raw);
                fmt_display(code, &mut out);
                assert_eq!(out.as_str(), code.as_str());
                assert_ne!(out.as_str(), "");
            }
        }

        for invalid in [0u64, 8, u64::MAX] {
            let unknown = SysError::try_from(invalid);
            assert_eq!(unknown, Err(UnknownSysError(invalid)));
            if let Err(err) = unknown {
                assert_core_error(&err);
                fmt_display(err, &mut out);
                assert!(out.as_str().contains("unknown syscall error code:"));
            }
        }
    }

    #[test]
    fn cap_id_parts_non_zero_default_and_display() {
        assert_eq!(CapId::default(), CapId::NULL);
        assert_eq!(CapId::try_from_raw(0), None);
        assert_eq!(CapId::NULL.as_non_zero(), None);
        assert_eq!(u64::from(CapId::NULL), 0);

        let raw = CapId::BOOTSTRAP_SSH_THREAD.raw();
        assert_eq!(CapId::try_from_raw(raw), Some(CapId::BOOTSTRAP_SSH_THREAD));
        assert_eq!(CapId::BOOTSTRAP_SSH_THREAD.generation(), 1);
        assert_eq!(CapId::BOOTSTRAP_SSH_THREAD.slot(), 44);
        assert_eq!(CapId::from_parts(1, 44), CapId::BOOTSTRAP_SSH_THREAD);

        let nz = core::num::NonZeroU64::new(raw);
        assert!(nz.is_some());
        if let Some(non_zero) = nz {
            assert_eq!(CapId::from_non_zero(non_zero), CapId::BOOTSTRAP_SSH_THREAD);
            assert_eq!(CapId::from(non_zero), CapId::BOOTSTRAP_SSH_THREAD);
            assert_eq!(CapId::BOOTSTRAP_SSH_THREAD.as_non_zero(), Some(non_zero));
        }

        let mut out = StackFmt::new();
        fmt_display(CapId::NULL, &mut out);
        assert_eq!(out.as_str(), "CapId(null)");
        fmt_display(CapId::BOOTSTRAP_NOTIF, &mut out);
        assert_eq!(out.as_str(), "CapId(gen=1, slot=1)");
    }

    #[test]
    fn rights_default_try_from_and_display() {
        assert_eq!(Rights::default(), Rights::NONE);
        assert_eq!(u8::from(Rights::ALL), 0b0001_1111);
        assert_eq!(Rights::try_from(0b0001_1111), Ok(Rights::ALL));
        assert_eq!(
            Rights::try_from(0b0010_0000),
            Err(SysError::InvalidArgument)
        );

        let mut out = StackFmt::new();
        fmt_display(Rights::NONE, &mut out);
        assert_eq!(out.as_str(), "NONE");
        fmt_display(Rights::ALL, &mut out);
        assert_eq!(out.as_str(), "RWXGK");
        fmt_display(Rights::READ.union(Rights::WRITE), &mut out);
        assert_eq!(out.as_str(), "RW");
    }

    #[test]
    fn abi_enums_try_from_from_and_display() {
        let mut out = StackFmt::new();

        for raw in 0..=12u64 {
            let obj = ObjectType::try_from(raw);
            assert!(obj.is_ok());
            if let Ok(val) = obj {
                assert_eq!(u64::from(val), raw);
                assert_eq!(u64::from(u8::from(val)), raw);
                fmt_display(val, &mut out);
                assert_ne!(out.as_str(), "");
            }
        }
        assert_eq!(ObjectType::try_from(13), Err(SysError::InvalidArgument));

        for raw in 1..=42u64 {
            let sc = SyscallNumber::try_from(raw);
            assert!(sc.is_ok());
            if let Ok(val) = sc {
                assert_eq!(u64::from(val), raw);
                fmt_display(val, &mut out);
                assert_ne!(out.as_str(), "");
            }
        }
        assert_eq!(SyscallNumber::try_from(0), Err(SysError::InvalidArgument));

        for raw in 0..=5u64 {
            let role = DomainRoleId::try_from(raw);
            assert!(role.is_ok());
            if let Ok(val) = role {
                assert_eq!(u64::from(val), raw);
                fmt_display(val, &mut out);
                assert!(out.as_str().ends_with("-pd"));
            }
        }
        assert_eq!(DomainRoleId::try_from(6), Err(SysError::InvalidArgument));

        for raw in 0..=1u64 {
            let trig = IrqTriggerMode::try_from(raw);
            assert!(trig.is_ok());
            if let Ok(val) = trig {
                assert_eq!(u64::from(val), raw);
                fmt_display(val, &mut out);
                assert_ne!(out.as_str(), "");
            }
        }
        assert_eq!(IrqTriggerMode::try_from(2), Err(SysError::InvalidArgument));

        for raw in 0..=2u64 {
            let op = DmaCacheOp::try_from(raw);
            assert!(op.is_ok());
            if let Ok(val) = op {
                assert_eq!(u64::from(val), raw);
                fmt_display(val, &mut out);
                assert_ne!(out.as_str(), "");
            }
        }
        assert_eq!(DmaCacheOp::try_from(3), Err(SysError::InvalidArgument));

        for raw in 0..=2u32 {
            let status = ShutdownStatus::try_from(raw);
            assert!(status.is_ok());
            if let Ok(val) = status {
                assert_eq!(u32::from(val), raw);
                assert_eq!(u64::from(val), u64::from(raw));
                assert_eq!(ShutdownStatus::try_from(u64::from(raw)), Ok(val));
                fmt_display(val, &mut out);
                assert_ne!(out.as_str(), "");
            }
        }
        assert_eq!(
            ShutdownStatus::try_from(3u32),
            Err(SysError::InvalidArgument)
        );
        assert_eq!(
            ShutdownStatus::try_from(3u64),
            Err(SysError::InvalidArgument)
        );
    }

    #[test]
    fn net_ipc_decode_recv_reply_and_key_ipc_high_base_op() {
        let word = net_ipc::encode_recv_reply(b"hello");
        assert_eq!(
            net_ipc::decode_recv_reply(word).map(|(b, l)| (b[..l] == *b"hello", l)),
            Some((true, 5))
        );
        assert_eq!(net_ipc::decode_recv_reply(net_ipc::encode_recv_eof()), None);

        // High base_op near u8::MAX must never overflow in decode_chunk_req.
        for base_op in 0xFC..=0xFFu8 {
            let req = key_ipc::encode_chunk_req(base_op, b"");
            assert_eq!(key_ipc::decode_chunk_req(req, base_op), Some(([0u8; 7], 0)));
            assert_eq!(key_ipc::decode_chunk_req(0, base_op), None);
        }
    }

    #[test]
    fn sys_info_role_table_roundtrips_every_slot_and_role() {
        use super::sys_info_roles::{MAX_SLOTS, decode, encode};
        let roles = [
            DomainRoleId::Supervisor,
            DomainRoleId::Shell,
            DomainRoleId::Worker,
            DomainRoleId::Net,
            DomainRoleId::Key,
            DomainRoleId::Ssh,
        ];
        let mut table = 0u32;
        for (slot, role) in roles.iter().enumerate() {
            table |= encode(slot, *role);
        }
        for (slot, role) in roles.iter().enumerate() {
            assert_eq!(decode(table, slot), Some(*role));
        }
        assert_eq!(decode(table, 6), None, "empty slot");
        assert_eq!(decode(table, MAX_SLOTS), None, "slot outside the table");
        assert_eq!(encode(MAX_SLOTS, DomainRoleId::Ssh), 0);
        assert_eq!(
            u64::from(table) << super::sys_info_roles::SHIFT >> 40,
            u64::from(table)
        );
    }

    #[test]
    fn the_lost_log_note_names_the_count() {
        let mut buf = [0u8; log_ipc::LOST_NOTE_BYTES];
        assert_eq!(
            log_ipc::lost_note(1, &mut buf),
            "[1 earlier log writes lost]\n"
        );
        assert_eq!(
            log_ipc::lost_note(42, &mut buf),
            "[42 earlier log writes lost]\n"
        );
        assert_eq!(
            log_ipc::lost_note(u32::MAX, &mut buf),
            "[4294967295 earlier log writes lost]\n"
        );
    }
}
