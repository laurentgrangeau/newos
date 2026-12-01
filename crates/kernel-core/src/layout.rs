//! Kernel virtual-address layout of the EL1 half (`TTBR1_EL1`, 48-bit VA).
//!
//! Every fixed kernel window is declared here, once, so that two windows can never be given
//! the same address by accident. [`WINDOWS`] is checked for overlap at compile time.
//!
//! Kernel stacks live in their own region whose base is a single run of high one-bits, so the
//! EL1 exception entry can classify `SP` with one `eor` and one `tst` (see
//! [`KERNEL_STACK_BASE`] and [`KERNEL_STACK_WINDOW_MASK`]) before it pushes anything.

/// Address span reserved for each device window (4 GiB).
pub const WINDOW_SPAN: u64 = 1 << 32;

const MMIO_REGION_BASE: u64 = 0xffff_b000_0000_0000;

const fn mmio_slot(index: u64) -> u64 {
    MMIO_REGION_BASE + index * WINDOW_SPAN
}

/// Boot and console PL011 UART.
pub const UART_VIRT: u64 = mmio_slot(0x00);
/// Network controller MMIO (RP1 GEM or VirtIO-MMIO slots).
pub const NET_MMIO_VIRT: u64 = mmio_slot(0x01);
/// GIC distributor (one page).
pub const GICD_VIRT: u64 = mmio_slot(0x02);
/// GIC CPU interface, directly above the distributor page.
pub const GICC_VIRT: u64 = GICD_VIRT + 0x1000;
/// Scratch page used while copying ACPI tables.
pub const ACPI_SCRATCH_VIRT: u64 = mmio_slot(0x03);
/// Hardware random number generator MMIO.
pub const RNG_MMIO_VIRT: u64 = mmio_slot(0x05);
/// Hardware watchdog MMIO.
pub const WDT_MMIO_VIRT: u64 = mmio_slot(0x06);
/// RP1 GPIO banks.
pub const RP1_GPIO_VIRT: u64 = mmio_slot(0x07);
/// `VideoCore` property mailbox.
pub const MBOX_VIRT: u64 = mmio_slot(0x08);
/// Thermal sensor.
pub const THERMAL_VIRT: u64 = mmio_slot(0x09);
/// RP1 low-speed peripherals.
pub const RP1_PERIPH_VIRT: u64 = mmio_slot(0x0a);
/// BCM2712 MIP MSI-X controller.
pub const MIP_VIRT: u64 = mmio_slot(0x0b);
/// microSD SDHCI controller.
pub const SDHCI_VIRT: u64 = mmio_slot(0x0c);
/// First RP1 xHCI controller.
pub const XHCI0_VIRT: u64 = mmio_slot(0x0d);
/// Second RP1 xHCI controller.
pub const XHCI1_VIRT: u64 = mmio_slot(0x0e);
/// `VideoCore` VII V3D registers.
pub const V3D_VIRT: u64 = mmio_slot(0x11);
/// Linear framebuffer.
pub const FRAMEBUFFER_VIRT: u64 = mmio_slot(0x12);

/// Base of the per-CPU kernel stack region. Bits 63..46 set and nothing else, which is a valid
/// `AArch64` logical immediate.
pub const KERNEL_STACK_BASE: u64 = 0xffff_c000_0000_0000;
/// Number of per-CPU kernel stack slots.
pub const MAX_KERNEL_STACKS: usize = 8;
/// Bytes of mapped stack per CPU.
pub const KERNEL_STACK_BYTES: u64 = 0x8000;
/// Bytes per CPU slot: an unmapped guard half below a mapped stack half.
pub const KERNEL_STACK_SLOT_BYTES: u64 = 2 * KERNEL_STACK_BYTES;
/// Bytes of unmapped guard below each stack.
pub const KERNEL_STACK_GUARD_BYTES: u64 = KERNEL_STACK_SLOT_BYTES - KERNEL_STACK_BYTES;
/// Total bytes of the kernel stack region.
pub const KERNEL_STACK_WINDOW_BYTES: u64 = KERNEL_STACK_SLOT_BYTES * MAX_KERNEL_STACKS as u64;
/// Mask of the address bits that are zero in `addr ^ KERNEL_STACK_BASE` exactly when `addr`
/// lies in the kernel stack region.
pub const KERNEL_STACK_WINDOW_MASK: u64 = !(KERNEL_STACK_WINDOW_BYTES - 1);
/// Bit of a stack-region address that is set in the mapped half of a slot and clear in the guard.
pub const KERNEL_STACK_MAPPED_BIT: u32 = KERNEL_STACK_BYTES.trailing_zeros();

/// A named, fixed range of kernel virtual addresses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Window {
    pub name: &'static str,
    pub base: u64,
    pub len: u64,
}

impl Window {
    const fn slot(name: &'static str, base: u64) -> Self {
        Self {
            name,
            base,
            len: WINDOW_SPAN,
        }
    }
}

/// Every fixed kernel window. Adding a window means adding it here.
pub const WINDOWS: [Window; 18] = [
    Window::slot("uart", UART_VIRT),
    Window::slot("net", NET_MMIO_VIRT),
    Window {
        name: "gicd",
        base: GICD_VIRT,
        len: 0x1000,
    },
    Window {
        name: "gicc",
        base: GICC_VIRT,
        len: WINDOW_SPAN - 0x1000,
    },
    Window::slot("acpi-scratch", ACPI_SCRATCH_VIRT),
    Window::slot("rng", RNG_MMIO_VIRT),
    Window::slot("wdt", WDT_MMIO_VIRT),
    Window::slot("rp1-gpio", RP1_GPIO_VIRT),
    Window::slot("mailbox", MBOX_VIRT),
    Window::slot("thermal", THERMAL_VIRT),
    Window::slot("rp1-periph", RP1_PERIPH_VIRT),
    Window::slot("mip", MIP_VIRT),
    Window::slot("sdhci", SDHCI_VIRT),
    Window::slot("xhci0", XHCI0_VIRT),
    Window::slot("xhci1", XHCI1_VIRT),
    Window::slot("v3d", V3D_VIRT),
    Window::slot("framebuffer", FRAMEBUFFER_VIRT),
    Window {
        name: "kernel-stacks",
        base: KERNEL_STACK_BASE,
        len: KERNEL_STACK_WINDOW_BYTES,
    },
];

/// Whether no two windows overlap and none wraps the address space.
#[must_use]
pub const fn windows_disjoint(windows: &[Window]) -> bool {
    let mut i = 0;
    while i < windows.len() {
        let a = windows[i];
        if a.len == 0 || a.base.checked_add(a.len - 1).is_none() {
            return false;
        }
        let mut j = i + 1;
        while j < windows.len() {
            let b = windows[j];
            if b.len == 0 {
                return false;
            }
            let a_last = a.base + (a.len - 1);
            let Some(b_last) = b.base.checked_add(b.len - 1) else {
                return false;
            };
            if a.base <= b_last && b.base <= a_last {
                return false;
            }
            j += 1;
        }
        i += 1;
    }
    true
}

const _: () = assert!(windows_disjoint(&WINDOWS));
const _: () = assert!(KERNEL_STACK_BYTES.is_power_of_two());
const _: () = assert!(KERNEL_STACK_WINDOW_BYTES.is_power_of_two());
const _: () = assert!(KERNEL_STACK_BASE & (KERNEL_STACK_WINDOW_BYTES - 1) == 0);

/// Lowest mapped address of `cpu`'s kernel stack, or `None` if `cpu` has no slot.
#[must_use]
pub const fn kernel_stack_bottom(cpu: usize) -> Option<u64> {
    if cpu >= MAX_KERNEL_STACKS {
        return None;
    }
    Some(KERNEL_STACK_BASE + cpu as u64 * KERNEL_STACK_SLOT_BYTES + KERNEL_STACK_GUARD_BYTES)
}

/// One past the highest address of `cpu`'s kernel stack (its initial `SP`), or `None`.
#[must_use]
pub const fn kernel_stack_top(cpu: usize) -> Option<u64> {
    match kernel_stack_bottom(cpu) {
        Some(bottom) => Some(bottom + KERNEL_STACK_BYTES),
        None => None,
    }
}

/// Whether `addr` lies in the kernel stack region.
#[must_use]
pub const fn is_kernel_stack_addr(addr: u64) -> bool {
    (addr ^ KERNEL_STACK_BASE) & KERNEL_STACK_WINDOW_MASK == 0
}

/// Whether `addr` lies in the unmapped guard below some CPU's kernel stack.
#[must_use]
pub const fn is_kernel_stack_guard(addr: u64) -> bool {
    is_kernel_stack_addr(addr) && (addr >> KERNEL_STACK_MAPPED_BIT) & 1 == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn production_windows_are_disjoint() {
        assert!(windows_disjoint(&WINDOWS));
    }

    #[test]
    fn overlapping_identical_and_wrapping_windows_are_rejected() {
        let a = Window::slot("a", mmio_slot(0x10));
        let same_base = Window {
            name: "b",
            base: a.base,
            len: 0x1000,
        };
        assert!(!windows_disjoint(&[a, same_base]));

        let tail_overlap = Window {
            name: "c",
            base: a.base + WINDOW_SPAN - 1,
            len: 2,
        };
        assert!(!windows_disjoint(&[a, tail_overlap]));

        let adjacent = Window::slot("d", a.base + WINDOW_SPAN);
        assert!(windows_disjoint(&[a, adjacent]));

        let wrapping = Window {
            name: "e",
            base: u64::MAX,
            len: 2,
        };
        assert!(!windows_disjoint(&[wrapping]));
        let empty = Window {
            name: "f",
            base: 0x1000,
            len: 0,
        };
        assert!(!windows_disjoint(&[empty]));
        assert!(!windows_disjoint(&[a, empty]));
    }

    #[test]
    fn v3d_window_does_not_touch_kernel_stacks() {
        for cpu in 0..MAX_KERNEL_STACKS {
            let bottom = kernel_stack_bottom(cpu).expect("slot");
            let guard = bottom - KERNEL_STACK_GUARD_BYTES;
            for addr in [guard, bottom, bottom + KERNEL_STACK_BYTES - 1] {
                assert!(!(V3D_VIRT..V3D_VIRT + WINDOW_SPAN).contains(&addr));
            }
        }
    }

    #[test]
    fn stack_slots_have_guard_below_and_do_not_overlap() {
        assert_eq!(kernel_stack_bottom(MAX_KERNEL_STACKS), None);
        assert_eq!(kernel_stack_top(MAX_KERNEL_STACKS), None);
        let mut prev_top = KERNEL_STACK_BASE;
        for cpu in 0..MAX_KERNEL_STACKS {
            let bottom = kernel_stack_bottom(cpu).expect("slot");
            let top = kernel_stack_top(cpu).expect("slot");
            assert_eq!(top - bottom, KERNEL_STACK_BYTES);
            assert_eq!(bottom - prev_top, KERNEL_STACK_GUARD_BYTES);
            assert_eq!(top % 16, 0);
            prev_top = top;
        }
        assert_eq!(prev_top, KERNEL_STACK_BASE + KERNEL_STACK_WINDOW_BYTES);
    }

    #[test]
    fn guard_classification_matches_slot_geometry() {
        for cpu in 0..MAX_KERNEL_STACKS {
            let bottom = kernel_stack_bottom(cpu).expect("slot");
            let top = kernel_stack_top(cpu).expect("slot");
            assert!(is_kernel_stack_guard(bottom - 1));
            assert!(is_kernel_stack_guard(bottom - KERNEL_STACK_GUARD_BYTES));
            assert!(!is_kernel_stack_guard(bottom));
            assert!(!is_kernel_stack_guard(top - 1));
            assert!(is_kernel_stack_addr(top - 1));
        }
        // Addresses outside the region are never classified as a guard, whatever their low bits.
        assert!(!is_kernel_stack_guard(0xffff_0000_4000_0000));
        assert!(!is_kernel_stack_guard(UART_VIRT));
        assert!(!is_kernel_stack_guard(
            KERNEL_STACK_BASE + KERNEL_STACK_WINDOW_BYTES
        ));
        assert!(!is_kernel_stack_addr(KERNEL_STACK_BASE - 1));
    }

    #[test]
    fn entry_stub_constants_are_single_runs_of_high_ones() {
        // The EL1 sync entry uses these as `eor`/`tst` immediates, which must be bitmask
        // immediates: here, one contiguous run of ones ending at bit 63.
        for value in [KERNEL_STACK_BASE, KERNEL_STACK_WINDOW_MASK] {
            assert_eq!(value.leading_ones() + value.trailing_zeros(), 64);
        }
        assert_eq!(KERNEL_STACK_MAPPED_BIT, 15);
    }
}
