#![no_main]
//! Arbitrary bytes as a stored object-store snapshot. Whatever decodes must encode again and
//! decode to a store of the same size.
use libfuzzer_sys::fuzz_target;
use newos_shell_core::caos::ObjectStore;

fuzz_target!(|data: &[u8]| {
    let Ok(store) = ObjectStore::decode_snapshot(data) else {
        return;
    };
    let mut out = vec![0u8; data.len() + 4096];
    if let Ok(len) = store.encode_snapshot(&mut out) {
        let again = ObjectStore::decode_snapshot(&out[..len])
            .expect("a snapshot the store wrote must decode");
        assert_eq!(again.object_count(), store.object_count());
    }
});
