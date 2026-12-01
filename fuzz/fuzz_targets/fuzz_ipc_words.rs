#![no_main]
//! Arbitrary 64-bit IPC words through every register-word decoder a protection domain
//! applies to input from another domain. Lengths they return must stay within the chunk.
use libfuzzer_sys::fuzz_target;
use newos_abi::{key_ipc, log_ipc, net_ipc, sys_info_roles};

fuzz_target!(|data: &[u8]| {
    let (words, _) = data.as_chunks::<8>();
    for raw in words {
        let word = u64::from_le_bytes(*raw);

        let (_, len) = log_ipc::decode_chunk(word);
        assert!(len <= log_ipc::MAX_CHUNK_BYTES);

        let (_, _, len) = net_ipc::decode_request(word);
        assert!(len <= net_ipc::MAX_CHUNK_BYTES);
        if let Some((_, len)) = net_ipc::decode_recv_reply(word) {
            assert!(len <= net_ipc::MAX_CHUNK_BYTES);
        }
        let _ = net_ipc::decode_status_reply(word);
        let _ = net_ipc::decode_ping_start(word);
        let _ = net_ipc::decode_ping_reply(word);
        let _ = net_ipc::decode_dns_reply(word);
        let _ = net_ipc::decode_dns_info_reply(word);
        let _ = net_ipc::decode_mac_reply(word);
        let _ = net_ipc::decode_gateway_prefix_reply(word);
        let _ = net_ipc::decode_get_net_info_selector(word);

        let _ = key_ipc::decode_random_u32_reply(word);

        let table = (word >> sys_info_roles::SHIFT).to_le_bytes();
        let table = u32::from_le_bytes([table[0], table[1], table[2], 0]);
        for slot in 0..=sys_info_roles::MAX_SLOTS {
            let _ = sys_info_roles::decode(table, slot);
        }
    }
});
