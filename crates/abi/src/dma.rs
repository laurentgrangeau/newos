//! Memory shared with a DMA-capable device.

use core::sync::atomic::AtomicU32;

/// Number of 32-bit words in a [`DmaPage`].
pub const DMA_PAGE_WORDS: usize = 1024;

/// One 4 KiB page of 32-bit words a device reads and writes behind the program's back.
///
/// Every word is atomic, so any bit pattern is a valid value and shared access from the
/// driver while the device writes is not a data race. Drivers lay their descriptor rings out
/// over the words by index.
#[repr(C, align(4096))]
pub struct DmaPage(pub [AtomicU32; DMA_PAGE_WORDS]);

const _: () = {
    assert!(core::mem::size_of::<DmaPage>() == 4096);
    assert!(core::mem::align_of::<DmaPage>() == 4096);
};

impl DmaPage {
    /// A zeroed page.
    #[must_use]
    pub const fn new() -> Self {
        Self([const { AtomicU32::new(0) }; DMA_PAGE_WORDS])
    }
}

impl Default for DmaPage {
    fn default() -> Self {
        Self::new()
    }
}

impl core::fmt::Debug for DmaPage {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DmaPage").finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::sync::atomic::Ordering;

    #[test]
    fn a_new_page_is_zeroed_and_page_sized() {
        let page = DmaPage::default();
        assert!(page.0.iter().all(|w| w.load(Ordering::Relaxed) == 0));
        assert_eq!(core::mem::size_of_val(&page), 4096);
    }
}
