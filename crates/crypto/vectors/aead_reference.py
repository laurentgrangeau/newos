#!/usr/bin/env python3
"""Independent reference for ChaCha20, Poly1305 and chacha20-poly1305@openssh.com.

Written from RFC 8439 and OpenSSH's PROTOCOL.chacha20poly1305 with Python big integers, not
derived from the in-tree Rust code. Checked against the RFC 8439 section 2.3.2 and 2.5.2
vectors before any other vector is trusted, then prints Rust test source.
"""
import struct, random

MASK = 0xFFFFFFFF
def rotl(v, n): return ((v << n) & MASK) | (v >> (32 - n))
def qr(s, a, b, c, d):
    s[a] = (s[a] + s[b]) & MASK; s[d] = rotl(s[d] ^ s[a], 16)
    s[c] = (s[c] + s[d]) & MASK; s[b] = rotl(s[b] ^ s[c], 12)
    s[a] = (s[a] + s[b]) & MASK; s[d] = rotl(s[d] ^ s[a], 8)
    s[c] = (s[c] + s[d]) & MASK; s[b] = rotl(s[b] ^ s[c], 7)
def core(state):
    w = list(state)
    for _ in range(10):
        qr(w,0,4,8,12); qr(w,1,5,9,13); qr(w,2,6,10,14); qr(w,3,7,11,15)
        qr(w,0,5,10,15); qr(w,1,6,11,12); qr(w,2,7,8,13); qr(w,3,4,9,14)
    return struct.pack('<16I', *[(w[i] + state[i]) & MASK for i in range(16)])
CONST = struct.unpack('<4I', b'expand 32-byte k')
def block_ietf(key, counter, nonce12):
    return core(list(CONST) + list(struct.unpack('<8I', key)) + [counter] + list(struct.unpack('<3I', nonce12)))
def xor_ietf(key, counter, nonce12, data):
    out = bytearray()
    for i in range(0, len(data), 64):
        ks = block_ietf(key, counter + i // 64, nonce12)
        out += bytes(a ^ b for a, b in zip(data[i:i+64], ks))
    return bytes(out)
def block_djb(key, counter64, nonce8):
    """Original ChaCha20: 64-bit block counter, 64-bit nonce (what OpenSSH specifies)."""
    return core(list(CONST) + list(struct.unpack('<8I', key)) + [counter64 & MASK, counter64 >> 32] + list(struct.unpack('<2I', nonce8)))
def xor_djb(key, counter64, nonce8, data):
    out = bytearray()
    for i in range(0, len(data), 64):
        ks = block_djb(key, counter64 + i // 64, nonce8)
        out += bytes(a ^ b for a, b in zip(data[i:i+64], ks))
    return bytes(out)
P = (1 << 130) - 5
def poly1305(otk, msg):
    r = int.from_bytes(otk[:16], 'little') & 0x0ffffffc0ffffffc0ffffffc0fffffff
    s = int.from_bytes(otk[16:], 'little')
    h = 0
    for i in range(0, len(msg), 16):
        blk = msg[i:i+16]
        h = ((h + int.from_bytes(blk, 'little') + (1 << (8 * len(blk)))) * r) % P
    return ((h + s) & ((1 << 128) - 1)).to_bytes(16, 'little')
def openssh_seal(key64, seq, packet):
    """packet = 4-byte length || payload. Returns encrypted packet and tag."""
    k_main, k_len = key64[:32], key64[32:]
    nonce = struct.pack('>Q', seq)
    otk = block_djb(k_main, 0, nonce)[:32]
    enc = xor_djb(k_len, 0, nonce, packet[:4]) + xor_djb(k_main, 1, nonce, packet[4:])
    return enc, poly1305(otk, enc)

# --- anchor against the official RFC 8439 vectors (also asserted by the existing Rust tests)
key = bytes(range(32)); nonce = bytes.fromhex('000000090000004a00000000')
assert block_ietf(key, 1, nonce).hex() == ('10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4e'
                                           'd2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e')
otk = bytes.fromhex('85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b')
assert poly1305(otk, b'Cryptographic Forum Research Group').hex() == 'a8061dc1305136c6c22b8baf0c0127a9'
# The two ChaCha20 forms agree where they overlap, as RFC 8439 says they must.
assert block_djb(key, 5, bytes(range(8))) == block_ietf(key, 5, b'\0\0\0\0' + bytes(range(8)))

rnd = random.Random(0x4E65774F53)  # fixed seed: the vectors are reproducible
def rb(n): return bytes(rnd.randrange(256) for _ in range(n))

poly_cases = []
def add(name, otk, msg): poly_cases.append((name, otk, msg, poly1305(otk, msg)))
add('empty message', rb(32), b'')
add('15 bytes', rb(32), rb(15))
add('exactly one block', rb(32), rb(16))
add('one block plus one byte', rb(32), rb(17))
add('all-ones key and message (maximal limbs)', b'\xff' * 32, b'\xff' * 64)
one = (1).to_bytes(16, 'little') + bytes(16)
add('accumulator ends at p - 1 (no final subtraction)', one, b'\xff' * 16 + b'\xfb' + b'\xff' * 15)
add('accumulator ends at exactly p (reduces to 0)', one, b'\xff' * 16 + b'\xfc' + b'\xff' * 15)
add('accumulator ends at p + 1 (reduces to 1)', one, b'\xff' * 16 + b'\xfd' + b'\xff' * 15)
add('r = 2 with all-ones block', (2).to_bytes(16, 'little') + bytes(16), b'\xff' * 16)
add('s addition carries out of 128 bits', (2).to_bytes(16, 'little') + b'\xff' * 16, b'\x02' + bytes(15))
for n in (31, 32, 33, 63, 64, 65, 80):
    add(f'random {n} bytes', rb(32), rb(n))

ck, cn = bytes(range(32)), bytes.fromhex('000000000000004a00000000')
cpt = bytes((i * 7 + 3) & 0xFF for i in range(200))
cct = xor_ietf(ck, 1, cn, cpt)

okey = bytes((i * 5 + 1) & 0xFF for i in range(64))
oseq = 0x0102030405060708
opkt = struct.pack('>I', 32) + bytes((i * 11 + 2) & 0xFF for i in range(32))
oenc, otag = openssh_seal(okey, oseq, opkt)

def lit(b, indent=12, width=64):
    h = b.hex()
    if not h: return '""'
    parts = [h[i:i+width] for i in range(0, len(h), width)]
    if len(parts) == 1: return f'"{parts[0]}"'
    pad = ' ' * indent
    return 'concat!(\n' + ''.join(f'{pad}    "{p}",\n' for p in parts) + pad + ')'

print('    // Vectors below were produced by an independent big-integer reference written from')
print('    // RFC 8439 and OpenSSH PROTOCOL.chacha20poly1305, first checked against the RFC 8439')
print('    // section 2.3.2 and 2.5.2 vectors that this module also asserts. Regenerate with')
print('    // `python3 crates/crypto/vectors/aead_reference.py`.')
print('    fn unhex(hex: &str, out: &mut [u8]) -> usize {')
print('        assert_eq!(hex.len() % 2, 0);')
print('        let n = hex.len() / 2;')
print('        assert!(n <= out.len());')
print('        for (slot, pair) in out.iter_mut().zip(hex.as_bytes().chunks(2)) {')
print('            let pair = core::str::from_utf8(pair).expect("ascii");')
print('            *slot = u8::from_str_radix(pair, 16).expect("hex digit");')
print('        }')
print('        n')
print('    }')
print()
print('    #[test]')
print('    fn poly1305_matches_reference_on_boundary_and_reduction_cases() {')
print('        // (description, one-time key, message, expected tag)')
print('        let cases: &[(&str, &str, &str, &str)] = &[')
for name, otk_, msg, tag in poly_cases:
    print('            (')
    print(f'                "{name}",')
    print(f'                {lit(otk_, 16)},')
    print(f'                {lit(msg, 16)},')
    print(f'                {lit(tag, 16)},')
    print('            ),')
print('        ];')
print('        for (name, otk_hex, msg_hex, tag_hex) in cases {')
print('            let mut otk = [0u8; 32];')
print('            assert_eq!(unhex(otk_hex, &mut otk), 32);')
print('            let mut msg = [0u8; 96];')
print('            let msg_len = unhex(msg_hex, &mut msg);')
print('            let mut tag = [0u8; TAG_LEN];')
print('            assert_eq!(unhex(tag_hex, &mut tag), TAG_LEN);')
print('            assert_eq!(poly1305_mac(&otk, &msg[..msg_len]), tag, "Poly1305: {name}");')
print('        }')
print('    }')
print()
print('    #[test]')
print('    fn chacha20_keystream_matches_reference_across_block_boundaries() {')
print('        // 200 bytes starting at block counter 1: three full blocks and a partial one.')
print('        let mut key = [0u8; 32];')
print(f'        assert_eq!(unhex({lit(ck)}, &mut key), 32);')
print('        let mut nonce = [0u8; 12];')
print(f'        assert_eq!(unhex("{cn.hex()}", &mut nonce), 12);')
print('        let mut data = [0u8; 200];')
print('        for (i, b) in data.iter_mut().enumerate() {')
print('            *b = (i * 7 + 3).to_le_bytes()[0];')
print('        }')
print('        let mut expected = [0u8; 200];')
print('        assert_eq!(')
print('            unhex(')
print(f'                {lit(cct, 16)},')
print('                &mut expected')
print('            ),')
print('            200')
print('        );')
print('        chacha20_xor(&key, 1, &nonce, &mut data);')
print('        assert_eq!(data, expected);')
print('    }')
print()
print('    #[test]')
print('    fn openssh_packet_matches_reference_construction() {')
print('        // Fixes the key split (first half encrypts the payload and derives the Poly1305 key,')
print('        // second half encrypts the length), the nonce layout and the counter values.')
print('        let mut key = [0u8; 64];')
print('        for (i, b) in key.iter_mut().enumerate() {')
print('            *b = (i * 5 + 1).to_le_bytes()[0];')
print('        }')
print('        let mut packet = [0u8; 36];')
print('        packet[..4].copy_from_slice(&32u32.to_be_bytes());')
print('        for (i, b) in packet[4..].iter_mut().enumerate() {')
print('            *b = (i * 11 + 2).to_le_bytes()[0];')
print('        }')
print('        let plain = packet;')
print('        let mut expected = [0u8; 36];')
print('        assert_eq!(')
print('            unhex(')
print(f'                {lit(oenc, 16)},')
print('                &mut expected')
print('            ),')
print('            36')
print('        );')
print('        let mut expected_tag = [0u8; TAG_LEN];')
print(f'        assert_eq!(unhex("{otag.hex()}", &mut expected_tag), TAG_LEN);')
print()
print('        let cipher = OpenSshChaCha20Poly1305::new(&key);')
print(f'        let seq = 0x{oseq:016x}_u64;')
print('        let tag = cipher.seal_in_place(seq, &mut packet);')
print('        assert_eq!(packet, expected);')
print('        assert_eq!(tag, expected_tag);')
print('        assert_eq!(')
print('            cipher.decrypt_length(seq, [packet[0], packet[1], packet[2], packet[3]]),')
print('            32')
print('        );')
print('        assert!(cipher.open_in_place(seq, &mut packet, &tag));')
print('        assert_eq!(packet[4..], plain[4..]);')
print('    }')
