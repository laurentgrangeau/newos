# Experimental driver crates

The crates in this directory are **not part of any boot image** and have **never been run
on hardware**. They build, and their unit tests run against register models written
alongside them, which shows the code does what its author expected, not that a real
device accepts it.

| Crate | What it models | Known gaps |
| --- | --- | --- |
| `newos-usb` | RP1 xHCI host controller | Commands are queued but the event ring is never read, so no command completion or device enumeration exists. |
| `newos-gpu` | Framebuffer canvas, BCM2712 IOMMU, V3D | No display or render path has been exercised. |
| `newos-ai` | NEON compute helpers, Hailo NPU over PCIe | No device has been attached. |
| `newos-gpio` | RP1 GPIO bank 0 | Register sequences unverified on a board. |
| `newos-board` | VideoCore mailbox, thermal, RTC, RP1 UART/I2C/SPI/PWM | Register sequences unverified on a board. |
| `newos-storage` | PCIe ECAM, SDHCI, NVMe, content-addressed block store | Only the block-store snapshot code is used, by one host test; the controllers are unverified. |

They remain workspace members so they keep compiling and their tests keep running. A crate
moves to `crates/` when it is linked into a protection domain and exercised on QEMU or on
a board.
