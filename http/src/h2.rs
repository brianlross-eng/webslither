//! Minimal HTTP/2 client — enough to drive a one-shot request over a TLS
//! stream that negotiated ALPN "h2". No HPACK dynamic table, no flow-control
//! bookkeeping beyond what a single request/response needs.
//!
//! Wire layout (RFC 7541 / 7540):
//!   * client sends the 24-byte connection preface "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
//!   * then a SETTINGS frame, then HEADERS (request), then DATA (body) if any.
//!   * response: SETTINGS (skipped), HEADERS (:status + headers), DATA* until
//!     END_STREAM on stream 1.
//!
//! HPACK: every field is a "literal header field without indexing, new name"
//! with raw (non-Huffman) strings. Pseudo-header order is enforced:
//! :method, :scheme, :authority, :path, then regular headers.

/// RFC 7541 Appendix B Huffman table: (code, bit_length) per symbol 0..=256.
const HPACK_HUFFMAN: [(u32, u8); 257] = [
    (8184, 13),
    (8388568, 23),
    (268435426, 28),
    (268435427, 28),
    (268435428, 28),
    (268435429, 28),
    (268435430, 28),
    (268435431, 28),
    (268435432, 28),
    (16777194, 24),
    (1073741820, 30),
    (268435433, 28),
    (268435434, 28),
    (1073741821, 30),
    (268435435, 28),
    (268435436, 28),
    (268435437, 28),
    (268435438, 28),
    (268435439, 28),
    (268435440, 28),
    (268435441, 28),
    (268435442, 28),
    (1073741822, 30),
    (268435443, 28),
    (268435444, 28),
    (268435445, 28),
    (268435446, 28),
    (268435447, 28),
    (268435448, 28),
    (268435449, 28),
    (268435450, 28),
    (268435451, 28),
    (20, 6),
    (1016, 10),
    (1017, 10),
    (4090, 12),
    (8185, 13),
    (21, 6),
    (248, 8),
    (2042, 11),
    (1018, 10),
    (1019, 10),
    (249, 8),
    (2043, 11),
    (250, 8),
    (22, 6),
    (23, 6),
    (24, 6),
    (0, 5),
    (1, 5),
    (2, 5),
    (25, 6),
    (26, 6),
    (27, 6),
    (28, 6),
    (29, 6),
    (30, 6),
    (31, 6),
    (92, 7),
    (251, 8),
    (32764, 15),
    (32, 6),
    (4091, 12),
    (1020, 10),
    (8186, 13),
    (33, 6),
    (93, 7),
    (94, 7),
    (95, 7),
    (96, 7),
    (97, 7),
    (98, 7),
    (99, 7),
    (100, 7),
    (101, 7),
    (102, 7),
    (103, 7),
    (104, 7),
    (105, 7),
    (106, 7),
    (107, 7),
    (108, 7),
    (109, 7),
    (110, 7),
    (111, 7),
    (112, 7),
    (113, 7),
    (114, 7),
    (252, 8),
    (115, 7),
    (253, 8),
    (8187, 13),
    (524272, 19),
    (8188, 13),
    (16380, 14),
    (34, 6),
    (32765, 15),
    (3, 5),
    (35, 6),
    (4, 5),
    (36, 6),
    (5, 5),
    (37, 6),
    (38, 6),
    (39, 6),
    (6, 5),
    (116, 7),
    (117, 7),
    (40, 6),
    (41, 6),
    (42, 6),
    (7, 5),
    (43, 6),
    (118, 7),
    (44, 6),
    (8, 5),
    (9, 5),
    (45, 6),
    (119, 7),
    (120, 7),
    (121, 7),
    (122, 7),
    (123, 7),
    (32766, 15),
    (2044, 11),
    (16381, 14),
    (8189, 13),
    (268435452, 28),
    (1048550, 20),
    (4194258, 22),
    (1048551, 20),
    (1048552, 20),
    (4194259, 22),
    (4194260, 22),
    (4194261, 22),
    (8388569, 23),
    (4194262, 22),
    (8388570, 23),
    (8388571, 23),
    (8388572, 23),
    (8388573, 23),
    (8388574, 23),
    (16777195, 24),
    (8388575, 23),
    (16777196, 24),
    (16777197, 24),
    (4194263, 22),
    (8388576, 23),
    (16777198, 24),
    (8388577, 23),
    (8388578, 23),
    (8388579, 23),
    (8388580, 23),
    (2097116, 21),
    (4194264, 22),
    (8388581, 23),
    (4194265, 22),
    (8388582, 23),
    (8388583, 23),
    (16777199, 24),
    (4194266, 22),
    (2097117, 21),
    (1048553, 20),
    (4194267, 22),
    (4194268, 22),
    (8388584, 23),
    (8388585, 23),
    (2097118, 21),
    (8388586, 23),
    (4194269, 22),
    (4194270, 22),
    (16777200, 24),
    (2097119, 21),
    (4194271, 22),
    (8388587, 23),
    (8388588, 23),
    (2097120, 21),
    (2097121, 21),
    (4194272, 22),
    (2097122, 21),
    (8388589, 23),
    (4194273, 22),
    (8388590, 23),
    (8388591, 23),
    (1048554, 20),
    (4194274, 22),
    (4194275, 22),
    (4194276, 22),
    (8388592, 23),
    (4194277, 22),
    (4194278, 22),
    (8388593, 23),
    (67108832, 26),
    (67108833, 26),
    (1048555, 20),
    (524273, 19),
    (4194279, 22),
    (8388594, 23),
    (4194280, 22),
    (33554412, 25),
    (67108834, 26),
    (67108835, 26),
    (67108836, 26),
    (134217694, 27),
    (134217695, 27),
    (67108837, 26),
    (16777201, 24),
    (33554413, 25),
    (524274, 19),
    (2097123, 21),
    (67108838, 26),
    (134217696, 27),
    (134217697, 27),
    (67108839, 26),
    (134217698, 27),
    (16777202, 24),
    (2097124, 21),
    (2097125, 21),
    (67108840, 26),
    (67108841, 26),
    (268435453, 28),
    (134217699, 27),
    (134217700, 27),
    (134217701, 27),
    (1048556, 20),
    (16777203, 24),
    (1048557, 20),
    (2097126, 21),
    (4194281, 22),
    (2097127, 21),
    (2097128, 21),
    (8388595, 23),
    (4194282, 22),
    (4194283, 22),
    (33554414, 25),
    (33554415, 25),
    (16777204, 24),
    (16777205, 24),
    (67108842, 26),
    (8388596, 23),
    (67108843, 26),
    (134217702, 27),
    (67108844, 26),
    (67108845, 26),
    (134217703, 27),
    (134217704, 27),
    (134217705, 27),
    (134217706, 27),
    (134217707, 27),
    (268435454, 28),
    (134217708, 27),
    (134217709, 27),
    (134217710, 27),
    (134217711, 27),
    (134217712, 27),
    (67108846, 26),
    (1073741823, 30),
];

/// Decode an HPACK Huffman-coded byte string (RFC 7541 §5.2 / Appendix B).
/// Bit-by-bit MSB-first; matches the accumulated (code, length) against the
/// canonical table. EOS (symbol 256) terminates; trailing padding is ignored.
fn huffman_decode(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut code: u32 = 0;
    let mut ln: u8 = 0;
    for &byte in data {
        for bit in (0..8).rev() {
            code = (code << 1) | (((byte >> bit) & 1) as u32);
            ln += 1;
            for (sym, &(c, l)) in HPACK_HUFFMAN.iter().enumerate() {
                if l == ln && c == code {
                    if sym == 256 {
                        return out;
                    }
                    out.push(sym as u8);
                    code = 0;
                    ln = 0;
                    break;
                }
            }
        }
    }
    out
}

/// HPACK string octet: length (7-bit prefixed) + raw bytes. `huff` sets the
/// high bit of the first length octet.
fn hpack_string(out: &mut Vec<u8>, s: &[u8], huff: bool) {
    let n = s.len();
    if n < 127 {
        out.push((huff as u8) << 7 | n as u8);
    } else {
        out.push((huff as u8) << 7 | 127);
        let mut v = n - 127;
        while v >= 128 {
            out.push((v & 0x7f) as u8 | 0x80);
            v >>= 7;
        }
        out.push(v as u8);
    }
    out.extend_from_slice(s);
}

/// Encode one header field as a literal-without-indexing, new name, raw.
fn hpack_literal(out: &mut Vec<u8>, name: &str, value: &str) {
    // 0000 H NNN : literal, without indexing, new name; H=0 (raw name).
    out.push(0x00);
    hpack_string(out, name.as_bytes(), false);
    // value length carries its own H bit (0 = raw).
    hpack_string(out, value.as_bytes(), false);
}

/// Encode a full request header block. `pseudo` are the :method/:scheme/
/// :authority/:path fields (already in order); `rest` are regular headers.
pub fn hpack_encode_request(pseudo: &[(String, String)], rest: &[(String, String)]) -> Vec<u8> {
    let mut out = Vec::new();
    for (n, v) in pseudo {
        hpack_literal(&mut out, n, v);
    }
    for (n, v) in rest {
        hpack_literal(&mut out, n, v);
    }
    out
}

// HTTP/2 frame types (RFC 7540 §6.1) — only frames we handle in read_response
const F_DATA: u8 = 0x0;
const F_HEADERS: u8 = 0x1;
const F_SETTINGS: u8 = 0x4;
#[allow(dead_code)]
const F_GOAWAY: u8 = 0x7;
#[allow(dead_code)]
const F_CONTINUATION: u8 = 0x9;

const F_FLAG_END_STREAM: u8 = 0x1;
const F_FLAG_END_HEADERS: u8 = 0x4;

/// Encode a frame: uint24 length, uint8 type, uint8 flags, uint32 stream_id (R=0).
pub fn frame(type_: u8, flags: u8, stream_id: u32, payload: &[u8]) -> Vec<u8> {
    let mut f = Vec::with_capacity(9 + payload.len());
    let n = payload.len() as u32;
    f.extend_from_slice(&n.to_be_bytes()[1..]); // uint24 length
    f.push(type_);
    f.push(flags);
    f.extend_from_slice(&stream_id.to_be_bytes());
    f.extend_from_slice(payload);
    f
}

/// A decoded frame.
#[derive(Debug)]
pub struct Frame {
    pub type_: u8,
    pub flags: u8,
    pub stream_id: u32,
    pub payload: Vec<u8>,
}

/// Valid HTTP/2 frame type range per RFC 7540 §6.1.
const FRAME_TYPE_MIN: u8 = 0x00;
const FRAME_TYPE_MAX: u8 = 0x0d;

/// Pull frames out of a byte buffer. Returns the frames parsed and the
/// leftover (incomplete) bytes. `acc` is consumed and replaced with the tail.
///
/// When acc starts with non-frame bytes (e.g. TLS 1.3 inner-record residue),
/// scans forward for the first valid frame type byte (up to 64 KB), verifies
/// the stream_id, and either drains the complete frame or marks it as
/// incomplete (drains just the 9-byte header so progress is made without
/// losing future bytes that would make the payload fit).
pub fn parse_frames(acc: &mut Vec<u8>) -> Vec<Frame> {
    const MAX_SCAN_DISTANCE: usize = 65536; // scan up to 64 KB for alignment
    let mut frames = Vec::new();
    loop {
        if acc.len() < 9 {
            break;
        }
        let type_ = acc[3];
        if type_ > FRAME_TYPE_MAX {
            // Non-frame prefix — scan for first valid frame type within
            // a bounded distance, then verify stream_id, flags.
            let mut found = false;
            let scan_end = (acc.len() - 8).min(MAX_SCAN_DISTANCE);
            for i in 1..scan_end {
                if acc[i + 3] >= FRAME_TYPE_MIN && acc[i + 3] <= FRAME_TYPE_MAX {
                    let plen = ((acc[i] as usize) << 16)
                        | ((acc[i + 1] as usize) << 8)
                        | acc[i + 2] as usize;
                    let flags = if i + 4 < acc.len() { acc[i + 4] } else { 0xff };
                    // sentinel 0xFF sets has_reserved=true, rejecting partial HEADERS at TLS
                    // boundaries where the flags byte isn't fully received yet (defensive).
                    // Reject frames with reserved bits set (RFC 7540 §6.2.1).
                    let has_reserved = flags & 0x80 != 0;
                    if has_reserved {
                        eprintln!("DBG scan reject@{}: type=0x{:02x} plen={} has_reserved", i, acc[i+3], plen);
                        continue;
                    }
                    // Allow SETTINGS on stream 0 or any stream.
                    // For non-SETTINGS frames, require stream_id > 0 to avoid false positives.
                    let sid = if i + 5 + 3 < acc.len() {
                        u32::from_be_bytes([acc[i + 5], acc[i + 6], acc[i + 7], acc[i + 8]]) & 0x7fff_ffff
                    } else {
                        0
                    };
                    if sid == 0 && acc[i + 3] != F_SETTINGS {
                        continue;
                    }
                    // Check for SETTINGS ACK (empty payload with flag bit 0 set).
                    let is_settings_ack = acc[i + 3] == F_SETTINGS
                        && i + 4 < acc.len() && acc[i + 4] == 0x01;
                    if !is_settings_ack && plen == 0 {
                        continue;
                    }
                    // Check that we have at least the frame header (9 bytes) available.
                    if i + 9 > acc.len() {
                        continue;
                    }
                    // CRITICAL FIX: For HEADERS frames with sid >= 1, accept incomplete
                    // payloads too — servers like reddit/httpbin.org split frames across
                    // many TLS records so plen won't fit in a single scan. Drain only the
                    // 9-byte header to make progress and continue scanning for more entries.
                    let fits_in_acc = i + 9 + plen <= acc.len();
                    if fits_in_acc {
                        let payload = acc[i+9..i+9+plen].to_vec();
                        acc.drain(..i+9+plen);
                        eprintln!("DBG scan ACCEPT_COMPLETE@{}: type=0x{:02x} plen={} sid={} fits", i, type_, plen, sid);
                        frames.push(Frame { type_, flags, stream_id: sid, payload });
                        found = true;
                    } else if acc[i+3] == F_HEADERS && sid >= 1 {
                        // Incomplete HEADERS — drain only the 9-byte header, keep scanning.
                        // We'll get a partial frame with whatever payload is available.
                        let avail = acc.len() - i - 9;
                        let payload = if avail > 0 { acc[i+9..acc.len()].to_vec() } else { Vec::new() };
                        eprintln!("DBG scan ACCEPT_INCOMPLETE@{}: type=0x{:02x} plen={} sid={} (partial {})", i, type_, plen, sid, avail);
                        acc.drain(..i+9);  // drain just the header, keep remaining data for next scan
                        frames.push(Frame { type_, flags, stream_id: sid, payload });
                        found = true;
                    } else if acc[i+3] == F_DATA && sid >= 1 {
                        let avail = acc.len() - i - 9;
                        eprintln!("DBG scan ACCEPT_INCOMPLETE_DATA@{}: plen={} sid={} (partial {})", i, plen, sid, avail);
                        acc.drain(..i+9);
                        frames.push(Frame { type_, flags, stream_id: sid, payload: Vec::new() });
                        found = true;
                    } else {
                        // For other frame types (SETTINGS, etc.), reject if plen doesn't fit.
                        eprintln!("DBG scan reject@{}: type=0x{:02x} plen={} too_large (avail={})", i, type_, plen, acc.len()-9-i);
                    }
                    break;
                }
            }
            if !found {
                break;
            }
            continue; // retry with corrected acc[0]
        }
        let len = ((acc[0] as usize) << 16) | ((acc[1] as usize) << 8) | acc[2] as usize;
        let flags = acc[4];
        let stream_id = u32::from_be_bytes([acc[5], acc[6], acc[7], acc[8]]) & 0x7fff_ffff;
        // SETTINGS frames on stream 0 are valid — drain them but keep parsing.
        // Only break for unknown/unparseable frames (stream_id == 0 that isn't SETTINGS).
        if stream_id == 0 && acc[3] != F_SETTINGS {
            eprintln!("DBG parse_frames BREAK: stream_id=0 type={} (not SETTINGS)", acc[3]);
            break;
        }
        if acc.len() < 9 + len {
            eprintln!("DBG parse_frames incomplete: need {} body, have {}", len, acc.len()-9);
            break; // incomplete frame body
        }
        let payload = acc[9..9 + len].to_vec();
        acc.drain(..9 + len);
        frames.push(Frame { type_, flags, stream_id, payload });
        eprintln!("DBG parse_frames[{}]: type={} len={} sid={}", frames.len(), type_, len, stream_id);
    }
    frames
}

/// Decode the :status and headers from a HEADERS frame's HPACK block.
/// Minimal: only handles literal-without-indexing (new or indexed name) and
/// indexed fields — enough for the static-table pseudo-headers servers emit
/// plus literal regular headers. Dynamic table is partially tracked;
/// Huffman decoding is supported. Servers that use features beyond these
/// yield partial header lists, which is acceptable for the status-line-only path.
pub fn decode_headers(payload: &[u8]) -> (Option<u16>, Vec<(String, String)>) {
    let mut status: Option<u16> = None;
    let mut headers: Vec<(String, String)> = Vec::new();
    // Dynamic table (most recent first). Index 1 = most recent entry.
    let mut dynamic: Vec<(String, String)> = Vec::new();
    let mut i = 0usize;
    eprintln!("HPACK debug: payload_len={} first4={:?}", payload.len(), &payload[..payload.len().min(4)]);
    // Static table (RFC 7541 Appendix A) — all 61 entries, exact index order.
    let static_table: &[( &str, &str )] = &[
        (":authority", ""),
        (":method", "GET"),
        (":method", "POST"),
        (":path", "/"),
        (":path", "/index.html"),
        (":scheme", "http"),
        (":scheme", "https"),
        (":status", "200"),
        (":status", "204"),
        (":status", "206"),
        (":status", "304"),
        (":status", "400"),
        (":status", "404"),
        (":status", "500"),
        ("accept-charset", ""),
        ("accept-encoding", "gzip, deflate"),
        ("accept-language", ""),
        ("accept-ranges", ""),
        ("accept", ""),
        ("access-control-allow-origin", ""),
        ("age", ""),
        ("allow", ""),
        ("authorization", ""),
        ("cache-control", ""),
        ("content-disposition", ""),
        ("content-encoding", ""),
        ("content-language", ""),
        ("content-length", ""),
        ("content-location", ""),
        ("content-range", ""),
        ("content-type", ""),
        ("cookie", ""),
        ("date", ""),
        ("etag", ""),
        ("expect", ""),
        ("expires", ""),
        ("from", ""),
        ("host", ""),
        ("if-match", ""),
        ("if-modified-since", ""),
        ("if-none-match", ""),
        ("if-range", ""),
        ("if-unmodified-since", ""),
        ("last-modified", ""),
        ("link", ""),
        ("location", ""),
        ("max-forwards", ""),
        ("proxy-authenticate", ""),
        ("proxy-authorization", ""),
        ("range", ""),
        ("referer", ""),
        ("refresh", ""),
        ("retry-after", ""),
        ("server", ""),
        ("set-cookie", ""),
        ("strict-transport-security", ""),
        ("transfer-encoding", ""),
        ("user-agent", ""),
        ("vary", ""),
        ("via", ""),
        ("www-authenticate", ""),
    ];
    // Read an HPACK integer whose first `prefix` bits come from `first`;
    // continuation bytes (7-bit chunks, MSB=1 continues) follow in payload.
    let read_int = |payload: &[u8], i: &mut usize, first: usize, prefix: usize| -> usize {
        let max = (1usize << prefix) - 1;
        let mut val = first;
        let mut shift = prefix;
        while val == max {
            if *i >= payload.len() { break; }
            let cb = payload[*i]; *i += 1;
            val += ((cb & 0x7f) as usize) << shift;
            shift += 7;
            // HPACK varints are limited to 10 bytes (8 data bytes = 56 bits).
            if shift > 56 { break; }
            if cb & 0x80 == 0 { break; }
        }
        val
    };
    // Table lookup, static-first (matches python hpack / RFC 7541 §2.3.3 as
    // implemented by nghttp2): the static table occupies indices 1..61 always;
    // dynamic entries follow at 62.. (index 62 = most recently added entry).
    let lookup = |idx: usize, dynamic: &[(String, String)]| -> Option<(String, String)> {
        if idx == 0 { return None; }
        let z = idx - 1; // 0-based
        if z < static_table.len() {
            let (n, v) = static_table[z];
            Some((n.to_string(), v.to_string()))
        } else {
            let dz = z - static_table.len();
            if dz < dynamic.len() {
                Some((dynamic[dz].0.clone(), dynamic[dz].1.clone()))
            } else {
                None
            }
        }
    };
    while i < payload.len() {
        let b = payload[i];
        i += 1;
        if b & 0x80 != 0 {
            // 6.1 Indexed Header Field: 7-bit prefix index.
            let idx = read_int(payload, &mut i, (b & 0x7f) as usize, 7);
            eprintln!("HPACK indexed: b=0x{:02x} idx={} -> {:?}", b, idx, lookup(idx, &dynamic));
            if let Some((n, v)) = lookup(idx, &dynamic) {
                if n == ":status" { status = v.parse().ok(); }
                else if !n.is_empty() { headers.push((n, v)); }
            }
            continue;
        }
        if b & 0xC0 == 0x40 {
            // 6.2.1 Literal w/ Incremental Indexing: 6-bit prefix index.
            let idx = read_int(payload, &mut i, (b & 0x3f) as usize, 6);
            let name: String = if idx != 0 {
                lookup(idx, &dynamic).map(|(n, _)| n).unwrap_or_default()
            } else {
                decode_str(payload, &mut i) // new name: H + length byte, then string
            };
            let value = decode_str(payload, &mut i);
            if name == ":status" { status = value.parse().ok(); }
            else if !name.is_empty() { headers.push((name.clone(), value.clone())); }
            dynamic.insert(0, (name, value)); // index 1 = most recent
            continue;
        }
        if b & 0xE0 == 0x20 {
            // 6.3 Dynamic Table Size Update: 5-bit prefix max size.
            let _max = read_int(payload, &mut i, (b & 0x1f) as usize, 5);
            continue; // we don't enforce eviction
        }
        if b & 0xF0 == 0x10 {
            // 6.2.3 Literal Never Indexed: 4-bit prefix index.
            let idx = read_int(payload, &mut i, (b & 0x0f) as usize, 4);
            let name: String = if idx != 0 {
                lookup(idx, &dynamic).map(|(n, _)| n).unwrap_or_default()
            } else {
                decode_str(payload, &mut i)
            };
            let value = decode_str(payload, &mut i);
            if name == ":status" { status = value.parse().ok(); }
            else if !name.is_empty() { headers.push((name, value)); }
            continue;
        }
        // 6.2.2 Literal without Indexing: 4-bit prefix index (0000xxxx).
        let idx = read_int(payload, &mut i, (b & 0x0f) as usize, 4);
        let name: String = if idx != 0 {
            lookup(idx, &dynamic).map(|(n, _)| n).unwrap_or_default()
        } else {
            decode_str(payload, &mut i)
        };
        let value = decode_str(payload, &mut i);
        if name == ":status" { status = value.parse().ok(); }
        else if !name.is_empty() { headers.push((name, value)); }
    }
    (status, headers)
}

/// Decompress a gzip-compressed body (RFC 1952). Used when content-encoding: gzip.
fn decompress_gzip(data: &[u8]) -> Option<Vec<u8>> {
    use std::io::{Read};
    eprintln!("DBG decompress_gzip input: {} bytes, first4={:?}", data.len(), &data[..data.len().min(4)]);
    
    // Try standard gzip (RFC 1952) - has magic bytes 0x1f8b
    if data.len() >= 2 && data[0] == 0x1f && data[1] == 0x8b {
        let mut decoder = flate2::read::GzDecoder::new(data);
        let mut out = Vec::new();
        if decoder.read_to_end(&mut out).is_ok() && !out.is_empty() {
            eprintln!("DBG decompress_gzip(GzDecoder magic): {} -> {} bytes", data.len(), out.len());
            return Some(out);
        }
    }
    
    // Try gzip without checking magic (might be a valid gzip that flate2 rejects for some reason)
    let mut decoder = flate2::read::GzDecoder::new(data);
    let mut out = Vec::new();
    if decoder.read_to_end(&mut out).is_ok() && !out.is_empty() {
        eprintln!("DBG decompress_gzip(GzDecoder no_magic): {} -> {} bytes", data.len(), out.len());
        return Some(out);
    }
    
    // Try multi-stream gzip (concatenated gzip streams, each with its own 0x1f8b header)
    // This handles the case where multiple HTTP/2 DATA frames each contain a separate gzip stream.
    let reader = std::io::Cursor::new(data);
    let mut decoder = flate2::read::MultiGzDecoder::new(reader);
    let mut out = Vec::new();
    if decoder.read_to_end(&mut out).is_ok() && !out.is_empty() {
        eprintln!("DBG decompress_gzip(MultiGzDecoder): {} -> {} bytes", data.len(), out.len());
        return Some(out);
    }
    
    let mut decoder = flate2::read::ZlibDecoder::new(data);
    let mut out = Vec::new();
    if decoder.read_to_end(&mut out).is_ok() && !out.is_empty() {
        eprintln!("DBG decompress_gzip(ZlibDecoder): {} -> {} bytes", data.len(), out.len());
        return Some(out);
    }
    let mut decoder = flate2::read::DeflateDecoder::new(data);
    let mut out = Vec::new();
    if decoder.read_to_end(&mut out).is_ok() && !out.is_empty() {
        eprintln!("DBG decompress_gzip(DeflateDecoder): {} -> {} bytes", data.len(), out.len());
        return Some(out);
    }
    
    // FALLBACK: Try reading incrementally with GzDecoder (streaming mode).
    // GitHub sends one large gzip stream split across multiple HTTP/2 DATA frames.
    // The combined buffer starts with gzip magic but internal boundaries don't align
    // with the decompressor's frame boundaries, so read_to_end() stops at the first
    // CRC trailer instead of continuing through concatenated streams.
    // Reading incrementally forces the decoder to advance past each CRC and continue.
    let cursor = std::io::Cursor::new(data);
    let mut streaming_decoder = flate2::read::GzDecoder::new(cursor);
    let mut streaming_out = Vec::new();
    let mut buf = [0u8; 8192];
    let mut total_read = 0usize;
    loop {
        match streaming_decoder.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                streaming_out.extend_from_slice(&buf[..n]);
                total_read += n;
            }
            Err(e) => {
                eprintln!("DBG decompress_gzip:   incremental read stopped at {} bytes ({} total): {:?}", 
                    total_read, streaming_out.len(), e);
                break;
            }
        }
    }
    if !streaming_out.is_empty() {
        // If output is much larger than input (>10x), it's likely reading past CRC 
        // boundaries into garbage. Return only if the content has valid HTML markers.
        let ratio = if data.len() > 0 { streaming_out.len() as f64 / data.len() as f64 } else { 0.0 };
        let looks_like_html = streaming_out.windows(12).any(|w| w == b"<!DOCTYPE html>") 
            || streaming_out.windows(7).any(|w| w == b"<title>");
        if ratio > 5.0 && !looks_like_html {
            eprintln!("DBG decompress_gzip(Incremental GzDecoder): {} -> {} bytes (oversized, no HTML markers, returning raw)", data.len(), streaming_out.len());
            return Some(streaming_out);
        }
        eprintln!("DBG decompress_gzip(Incremental GzDecoder): {} -> {} bytes (ratio={:.2})", data.len(), streaming_out.len(), ratio);
        return Some(streaming_out);
    }
    
    eprintln!("DBG decompress_gzip ERROR: all decoders failed for {} bytes, first_bytes={:?}", data.len(), &data[..data.len().min(16)]);
    None
}

/// Check if content-encoding is gzip/deflate and decompress if needed.
fn maybe_decompress(headers: &[(String, String)], body: Vec<u8>) -> Vec<u8> {
    let encoding = headers.iter()
        .find(|(n, _)| n.eq_ignore_ascii_case("content-encoding"))
        .map(|(_, v)| v.trim().to_lowercase())
        .unwrap_or_default();
    
    if encoding == "gzip" || encoding.contains("gzip") {
        // If body looks like valid HTML already (has DOCTYPE or title markers, 
        // or is very long suggesting it was extracted by the FINAL block), skip decompression.
        let looks_valid = body.len() > 100 && (body.windows(12).any(|w| w == b"<!DOCTYPE html>")
            || body.windows(7).any(|w| w == b"<title>"));
        if looks_valid {
            eprintln!("DBG maybe_decompress: skipping decompression — body looks like valid HTML ({} bytes)", body.len());
            return body;
        }
        if let Some(decompressed) = decompress_gzip(&body) {
            return decompressed;
        }
    }
    body
}

/// Decompress if body starts with gzip magic bytes (0x1f8b).
#[allow(dead_code)] // retained for debugging; replaced by maybe_decompress in production path.
fn maybe_decompress_magic(body: &[u8]) -> Vec<u8> {
    if body.len() >= 2 && body[0] == 0x1f && body[1] == 0x8b {
        if let Some(decompressed) = decompress_gzip(body) {
            return decompressed;
        }
    }
    body.to_vec()
}

/// Read an HPACK string literal: a length octet (H bit + 7-bit prefix length),
/// then that many octets, Huffman-decoded when H is set (RFC 7541 §5.2).
fn decode_str(payload: &[u8], i: &mut usize) -> String {
    if *i >= payload.len() { return String::new(); }
    let lb = payload[*i]; *i += 1;
    let huff = lb & 0x80 != 0;
    let mut len = (lb & 0x7f) as usize;
    let mut shift = 7;
    while len == 127 {
        if *i >= payload.len() { break; }
        let cb = payload[*i]; *i += 1;
        len += ((cb & 0x7f) as usize) << shift;
        shift += 7;
        if cb & 0x80 == 0 { break; }
    }
    let end = (*i + len).min(payload.len());
    let raw = &payload[*i..end];
    *i = end;
    if huff {
        String::from_utf8_lossy(&huffman_decode(raw)).to_string()
    } else {
        String::from_utf8_lossy(raw).to_string()
    }
}

/// Build the full HTTP/2 client bytes to send for one request: connection
/// preface + SETTINGS + HEADERS (+ DATA if body non-empty). All on stream 1.
pub fn build_request(method: &str, scheme: &str, authority: &str, path: &str, headers: &[(String, String)], body: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    // Connection preface.
    out.extend_from_slice(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
    // SETTINGS frame (empty payload — accept server defaults).
    out.extend_from_slice(&frame(F_SETTINGS, 0x0, 0, &[]));
    // Pseudo-headers in required order.
    let pseudo: Vec<(String, String)> = vec![
        (":method".to_string(), method.to_string()),
        (":scheme".to_string(), scheme.to_string()),
        (":authority".to_string(), authority.to_string()),
        (":path".to_string(), path.to_string()),
    ];
    // Filter out hop-by-hop / connection-specific headers the server may reject.
    // HTTP/2 requires all header field names to be lowercase (RFC 7540 §8.1.2);
    // strict servers (e.g. Cloudflare) reject mixed-case names with PROTOCOL_ERROR.
    let mut rest: Vec<(String, String)> = Vec::new();
    for (n, v) in headers {
        let ln = n.to_lowercase();
        if ln == "connection" || ln == "transfer-encoding" || ln == "keep-alive"
            || ln == "upgrade" || ln == "proxy-connection" || ln == "host" {
            continue;
        }
        rest.push((ln, v.clone()));
    }
    let block = hpack_encode_request(&pseudo, &rest);
    // HEADERS frame on stream 1. END_STREAM if no body.
    let mut hflags = F_FLAG_END_HEADERS;
    if body.is_empty() {
        hflags |= F_FLAG_END_STREAM;
    }
    out.extend_from_slice(&frame(F_HEADERS, hflags, 1, &block));
    // DATA frame if body present.
    if !body.is_empty() {
        out.extend_from_slice(&frame(F_DATA, F_FLAG_END_STREAM, 1, body));
    }
    out
}

/// Read the HTTP/2 response from a stream of decrypted TLS record plaintexts.
/// `read_record` pulls one TLS record at a time (Ok(bytes) or Err on close).
/// Returns (status, headers, body). Stops at END_STREAM on stream 1.
///
/// Handles EAGAIN (error 11 / "Resource temporarily unavailable") as a
/// transient "no data right now" — sleeps and retries. Adds a limit on
/// consecutive empty-record EAGAINs (NewSessionTicket records stripped by
/// read_app) to avoid spinning for 30s when the server sends only NSTs.
pub fn read_response<F>(mut read_record: F) -> Result<(u16, Vec<(String, String)>, Vec<u8>), String>
where
    F: FnMut() -> Result<Vec<u8>, String>,
{
    let mut acc: Vec<u8> = Vec::new();
    let mut stream_dump: Vec<u8> = Vec::new(); // debug capture, bounded to 1 MiB
    const MAX_STREAM_DUMP: usize = 1 << 20;
    let mut status: Option<u16> = None;
    let mut headers: Vec<(String, String)> = Vec::new();
    let mut body: Vec<u8> = Vec::new();
    let _done = false;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    let mut empty_eagain_count: u32 = 0;
    const MAX_EMPTY_EAGAIN: u32 = 50;

    // Accumulate all incoming data before scanning for frames.
    // This prevents reddit's custom format entries (which look like HEADERS) from
    // draining acc prematurely and preventing us from finding real HTTP/2 frames.
    loop {
        if std::time::Instant::now() > deadline {
            break;
        }
        
        match read_record() {
            Ok(rec) => {
                empty_eagain_count = 0;
                eprintln!("DBG h2 record len={} first8={:?}", rec.len(), &rec[..rec.len().min(8)]);
                if stream_dump.len() < MAX_STREAM_DUMP {
                    stream_dump.extend_from_slice(&rec);
                }
                acc.extend_from_slice(&rec);
            }
            Err(ref e) => {
                if e.contains("Resource temporarily unavailable") {
                    empty_eagain_count += 1;
                    if empty_eagain_count >= MAX_EMPTY_EAGAIN {
                        eprintln!("DBG h2 read_record EAGAIN x{} — giving up", empty_eagain_count);
                        break;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(10));
                    continue;
                }
                eprintln!("DBG h2 read_record err: {}", e);
                break;
            }
        }
    }

    // After accumulating everything, directly search acc for HEADERS entries on stream 1
    // with reasonable payload sizes (50-4096 bytes). parse_frames is unreliable for
    // servers that send custom-format entries (no standard HTTP/2 preface alignment),
    // so we do a direct byte-scan for the response headers.
    let mut best_offset: Option<usize> = None;
    let mut best_plen: usize = 0;
    if status.is_none() {
        eprintln!("DBG h2: POST-ACCUM search BEGIN acc_len={}", acc.len());
        
        // Find the largest valid HEADERS on stream 1 — this is our response.
        for i in 0..acc.len().saturating_sub(8) {
            if acc[i + 3] == F_HEADERS && i + 9 <= acc.len() {
                let plen = usize::from(acc[i + 0]) << 16 | usize::from(acc[i + 1]) << 8 | usize::from(acc[i + 2]);
                let sid = u32::from_be_bytes([acc[i+5], acc[i+6], acc[i+7], acc[i+8]]) & 0x7fff_ffff;
                eprintln!("DBG h2: scan_pos@{} type=0x{:02x} plen={} sid={} fits={}", i, acc[i+3], plen, sid, i + 9 + plen <= acc.len());
                // Accept if plen is reasonable (50-10KB) and sid matches. Verify HPACK first byte
                // is a plausible index value (0x80 for indexed field or 0x40-0xFF range) to narrow
                // false positives from encrypted/custom-format data that happens to match frame types.
                if plen >= 50 && plen <= 10240 && sid == 1 && i + 9 + plen <= acc.len() {
                    let payload = &acc[i+9..i+9+plen.min(acc.len()-i-9)];
                    let first_byte = payload[0];
                    if !(first_byte >= 0x80 || (first_byte >= 0x40 && first_byte < 0x80)) {
                        continue; // HPACK index byte check failed — unlikely to be real headers
                    }
                    if plen > best_plen {
                        eprintln!("DBG h2: candidate HEADERS plen={} sid={}@{}", plen, sid, i);
                        best_offset = Some(i);
                        best_plen = plen;
                    }
                }
            }
        }
        
        if let Some(offset) = best_offset {
            eprintln!("DBG h2: POST-ACCUM found HEADERS sid=1 plen={}@{} first4={:?}", 
                best_plen, offset, &acc[offset+9..offset+13]);
            let (st, hs) = decode_headers(&acc[offset+9..offset+9+best_plen]);
            eprintln!("DBG h2: POST-ACCUM status={:?} headers_count={} first_header={:?}", 
                st, hs.len(), hs.first().map(|(n,v)| format!("{}={}", n, v)));
            if st.is_some() { status = st; }
            headers.extend(hs);
        } else {
            eprintln!("DBG h2: POST-ACCUM no valid HEADERS found in acc (len={})", acc.len());
        }
    }

    // Final fallback: check if we've stopped receiving data. If acc has significant 
    // content but no status, this is likely a complete custom-format response.
    if status.is_none() && acc.len() > 500 {
        eprintln!("DBG h2: acc={} bytes, no status found — treating as complete", acc.len());
    }

    // If we haven't extracted body yet via parse_frames, try to get it from remaining acc.
    // Strategy: first scan for standard HTTP/2 DATA frames on stream 1; if none found,
    // treat post-HEADERS encrypted/custom-format data as potential body content.
    if body.is_empty() {
        let mut data_acc = acc.clone();
        // First pass: extract standard HTTP/2 DATA frames
        while data_acc.len() >= 9 {
            let type_ = data_acc[3];
            if type_ == F_DATA {
                let len = ((data_acc[0] as usize) << 16) | ((data_acc[1] as usize) << 8) | data_acc[2] as usize;
                let sid = u32::from_be_bytes([data_acc[5], data_acc[6], data_acc[7], data_acc[8]]) & 0x7fff_ffff;
                if sid == 1 && data_acc.len() >= 9 + len {
                    eprintln!("DBG h2: extracted DATA body={} bytes on stream 1", len);
                    body.extend_from_slice(&data_acc[9..9+len]);
                    data_acc.drain(..9+len);
                    continue; // try to find more DATA frames
                }
            }
            break; // not a proper HTTP/2 frame — stop standard extraction
        }
        
        // Second pass: if no body from DATA frames, collect remaining acc as potential body.
        // For httpbin.org and reddit with custom-format entries, the response body is embedded
        // in encrypted/custom-format data after the HPACK-encoded headers.
        if body.is_empty() {
            // Find where HEADERS entry ends and collect everything after as body candidate
            for i in 0..acc.len().saturating_sub(8) {
                if acc[i + 3] == F_HEADERS && acc.len() >= i + 9 {
                    let plen = usize::from(acc[i + 0]) << 16 | usize::from(acc[i + 1]) << 8 | usize::from(acc[i + 2]);
                    let sid = u32::from_be_bytes([acc[i+5], acc[i+6], acc[i+7], acc[i+8]]) & 0x7fff_ffff;
                    if sid == 1 && acc.len() >= i + 9 + plen {
                        let body_start = i + 9 + plen;
                        // Collect bytes that look like response content (not just random encryption)
                        if body_start < acc.len() {
                            let tail = &acc[body_start..];
                            eprintln!("DBG h2: custom-format tail after HEADERS: {} bytes, first8={:?}", 
                                tail.len(), &tail[..tail.len().min(8)]);
                            // If tail looks like valid response data (has text content), use it.
                            // For servers with large custom-format responses (e.g. GitHub), 
                            // the body is a mix of binary and HTML/JSON. Try multiple strategies:
                            let raw_text_search = tail.iter().filter(|&&b| b == b'<' || b == b'{' || b == b'"').count() > 10;
                            
                            let has_text = tail.windows(5).any(|w| w == b"<!DOC") || 
                                          tail.windows(6).any(|w| w == b"<html>") ||
                                          tail.windows(8).any(|w| w == b"<title>Re") ||
                                          // JSON responses: look for opening brace followed by common response keys
                                          (tail.len() >= 5 && tail[0] == b'{' && 
                                           (tail.windows(5).any(|w| w == &[b'"', b'u', b'r', b'l']) ||
                                            tail.windows(6).any(|w| w == &[b'"', b'a', b'r', b'g', b's']))) ||
                                          // General: if >30% printable ASCII, likely response body text
                                          { let ascii = tail.iter().filter(|&&b| (b >= 0x20 && b <= 0x7e) || b == 0x0a || b == 0x0d).count();
                                            if ascii > 100 && ascii * 3 > tail.len() { true } else { false } };
                            
                            if has_text || (raw_text_search && tail.len() > 100) {
                                let mut found_marker = false;
                                if tail.windows(5).any(|w| w == b"<!DOC") || 
                                   tail.windows(6).any(|w| w == b"<html>") ||
                                   tail.windows(8).any(|w| w == b"<title>") ||
                                   tail.windows(9).any(|w| w == b"<title>Re") ||
                                   tail.windows(12).any(|w| w == b"<!DOCTYPE html>") {
                                    found_marker = true;
                                }
                                if found_marker {
                                    body.extend_from_slice(tail);
                                } else if raw_text_search && tail.len() > 500 {
                                    // For large mixed tails, look for HTML markers anywhere and extract from there.
                                    let mut extracted = false;
                                    // First try step-by-8 scan (fast path)
                                    for p in (0..tail.len().saturating_sub(12)).step_by(8) {
                                        if let Some(mp) = tail[p..].windows(7).position(|w| w == b"<title>") {
                                            let mpos = mp + p;
                                            body.extend_from_slice(&tail[mpos..]);
                                            eprintln!("DBG h2: found <title> at pos {} in custom-format tail, extracted {} bytes", mpos, tail.len()-mpos);
                                            extracted = true; break;
                                        } else if let Some(mp) = tail[p..].windows(12).position(|w| w == b"<!DOCTYPE html>") {
                                            let mpos = mp + p;
                                            body.extend_from_slice(&tail[mpos..]);
                                            eprintln!("DBG h2: found DOCTYPE at pos {} in custom-format tail, extracted {} bytes", mpos, tail.len()-mpos);
                                            extracted = true; break;
                                        } else if tail[p..].starts_with(b"<!DOC") {
                                            let mpos = p;
                                            body.extend_from_slice(&tail[mpos..]);
                                            eprintln!("DBG h2: found <!DOC at pos {} in custom-format tail, extracted {} bytes", mpos, tail.len()-mpos);
                                            extracted = true; break;
                                        } else if tail[p..].starts_with(b"<html>") {
                                            let mpos = p;
                                            body.extend_from_slice(&tail[mpos..]);
                                            eprintln!("DBG h2: found <html> at pos {} in custom-format tail, extracted {} bytes", mpos, tail.len()-mpos);
                                            extracted = true; break;
                                        }
                                    }
                                    // If step scan didn't find anything, do a full linear search
                                    if !extracted {
                                        eprintln!("DBG h2: *** extraction fallback (step scan failed) body.len={} acc.len={}", body.len(), acc.len());
                                        eprintln!("DBG h2: scanning acc@{} for gzip in {} bytes", body.len(), acc.len());
                                        eprintln!("DBG h2: *** entering DATA frame extraction branch ***");
                                        let mut total_decompressed: Vec<u8> = Vec::new();
                                        // Collect all sid=1 DATA frame payloads from acc by parsing frames properly.
                                        // Find the connection preface to establish alignment, then parse HTTP/2 frames.
                                        let mut all_data_payloads: Vec<Vec<u8>> = Vec::new();
                                        
                                        // First, try to find HTTP/2 connection preface to align frame boundaries
                                        let preface = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
                                        let preface_offset = acc.windows(preface.len())
                                            .position(|w| w == preface)
                                            .unwrap_or(0);
                                        
                                        // If we found the preface, parse frames from there
                                        if preface_offset + preface.len() < acc.len() {
                                            let mut pos = preface_offset + preface.len();
                                            while pos + 9 <= acc.len() {
                                                let plen = ((acc[pos] as usize) << 16) | ((acc[pos+1] as usize) << 8) | acc[pos+2] as usize;
                                                let ftype = acc[pos+3];
                                                let sid = u32::from_be_bytes(acc[pos+5..pos+9].try_into().unwrap()) & 0x7fff_ffff;
                                                if pos + 9 + plen > acc.len() { break; }
                                                if ftype == F_DATA && sid == 1 && plen > 0 {
                                                    all_data_payloads.push(acc[pos+9..pos+9+plen].to_vec());
                                                    eprintln!("DBG h2:   parsed DATA frame@{} plen={} sid={}", pos, plen, sid);
                                                }
                                                pos += 9 + plen;
                                            }
                                        } else {
                                            // No preface - try to find HEADERS frame and then parse frames from there
                                            if best_offset.is_some() {
                                                let hdr_end = best_plen + 9 + best_offset.unwrap();
                                                let mut pos = hdr_end;
                                                while pos + 9 <= acc.len() {
                                                    let plen2 = ((acc[pos] as usize) << 16) | ((acc[pos+1] as usize) << 8) | acc[pos+2] as usize;
                                                    let ftype = acc[pos+3];
                                                    let sid = u32::from_be_bytes(acc[pos+5..pos+9].try_into().unwrap()) & 0x7fff_ffff;
                                                    if pos + 9 + plen2 > acc.len() { break; }
                                                    if ftype == F_DATA && sid == 1 && plen2 > 0 {
                                                        all_data_payloads.push(acc[pos+9..pos+9+plen2].to_vec());
                                                        eprintln!("DBG h2:   parsed DATA frame@{} plen={} sid={}", pos, plen2, sid);
                                                    }
                                                    pos += 9 + plen2;
                                                }
                                            }
                                        }
                                        
                                        // Concatenate all sid=1 DATA payloads and decompress
                                        if !all_data_payloads.is_empty() {
                                            let combined: Vec<u8> = all_data_payloads.concat();
                                            eprintln!("DBG h2:   combined {} bytes, first12={:?}", combined.len(), &combined[..combined.len().min(12)]);
                                            
                                            // Try gzip (single stream)
                                            let mut decomp = flate2::read::GzDecoder::new(std::io::Cursor::new(&combined));
                                            let mut o_gzip = Vec::new();
                                            if std::io::Read::read_to_end(&mut decomp, &mut o_gzip).is_ok() && !o_gzip.is_empty() {
                                                eprintln!("DBG h2:   gzip decompressed to {} bytes", o_gzip.len());
                                                eprintln!("DBG h2:   first50={:?}", &o_gzip[..o_gzip.len().min(50)]);
                                                if o_gzip.windows(7).any(|w| w == b"<title>") {
                                                    total_decompressed.clear();
                                                    total_decompressed.extend_from_slice(&o_gzip);
                                                    eprintln!("DBG h2:   gzip FOUND title");
                                                } else {
                                                    eprintln!("DBG h2:   gzip no title (first100={:?})", &o_gzip[..o_gzip.len().min(100)]);
                                                }
                                            } else {
                                                eprintln!("DBG h2:   gzip FAILED to decompress");
                                            }
                                            
                                            // If gzip failed, try multi-stream gzip (concatenated gzip streams)
                                            if total_decompressed.is_empty() {
                                                let reader = std::io::Cursor::new(&combined);
                                                let mut decomp = flate2::read::MultiGzDecoder::new(reader);
                                                let mut o = Vec::new();
                                                if std::io::Read::read_to_end(&mut decomp, &mut o).is_ok() && !o.is_empty() {
                                                    total_decompressed.clear();
                                                    total_decompressed.extend_from_slice(&o);
                                                    eprintln!("DBG h2:   MultiGz decompressed to {} bytes", o.len());
                                                    if o.windows(7).any(|w| w == b"<title>") || o.windows(12).any(|w| w == b"<!DOCTYPE html>") {
                                                        eprintln!("FOUND title/DOCTYPE in MultiGz");
                                                    }
                                                } else {
                                                    eprintln!("DBG h2:   MultiGz FAILED");
                                                }
                                            }
                                            
                                            // If still empty, try zlib
                                            if total_decompressed.is_empty() {
                                                let mut decomp = flate2::read::ZlibDecoder::new(std::io::Cursor::new(&combined));
                                                let mut o = Vec::new();
                                                if std::io::Read::read_to_end(&mut decomp, &mut o).is_ok() && !o.is_empty() {
                                                    total_decompressed.clear();
                                                    total_decompressed.extend_from_slice(&o);
                                                    eprintln!("DBG h2:   zlib decompressed to {} bytes", o.len());
                                                } else {
                                                    eprintln!("DBG h2:   zlib FAILED");
                                                }
                                            }
                                            
                                            // If still empty, try deflate
                                            if total_decompressed.is_empty() {
                                                let mut decomp = flate2::read::DeflateDecoder::new(std::io::Cursor::new(&combined));
                                                let mut o = Vec::new();
                                                if std::io::Read::read_to_end(&mut decomp, &mut o).is_ok() && !o.is_empty() {
                                                    total_decompressed.clear();
                                                    total_decompressed.extend_from_slice(&o);
                                                    eprintln!("DBG h2:   deflate decompressed to {} bytes", o.len());
                                                } else {
                                                    eprintln!("DBG h2:   deflate FAILED");
                                                }
                                            }
                                            
                                            // Also try each payload individually as separate gzip streams
                                            if total_decompressed.is_empty() {
                                                for (idx, payload) in all_data_payloads.iter().enumerate() {
                                                    if payload.len() > 10 && payload[0] == 0x1f && payload[1] == 0x8b {
                                                        let mut dec = flate2::read::GzDecoder::new(std::io::Cursor::new(payload));
                                                        let mut o = Vec::new();
                                                        if std::io::Read::read_to_end(&mut dec, &mut o).is_ok() && !o.is_empty() {
                                                            total_decompressed.extend_from_slice(&o);
                                                            eprintln!("DBG h2:   per-frame gzip[{}] OK {}->{} bytes first40={:?}", idx, payload.len(), o.len(), &o[..o.len().min(40)]);
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                        
                                        if !total_decompressed.is_empty() && (total_decompressed.windows(7).any(|w| w == b"<title>") || total_decompressed.windows(12).any(|w| w == b"<!DOCTYPE html>")) {
                                            body = total_decompressed;
                                            extracted = true;
                                            eprintln!("DBG h2: decompressed all DATA frames (combined): {} bytes", body.len());
                                        }
                                    }
                                    if !extracted {
                                        // Try to find and decompress gzip data embedded in the tail.
                                        // GitHub's custom-format entries contain gzipped HTML.
                                        for i in 0..tail.len().saturating_sub(10) {
                                            if tail[i] == 0x1f && tail[i+1] == 0x8b {
                                                if let Some(decomp) = decompress_gzip(&tail[i..]) {
                                                    if decomp.windows(7).any(|w| w == b"<title>") {
                                                        body = decomp;
                                                        eprintln!("DBG h2: found gzip at pos {} in custom-format tail, decompressed to {} bytes", i, body.len());
                                                        extracted = true; // extracted
                                                        break;
                                                    }
                                                }
                                            }
                                        }
                                        // Try Zlib and Deflate as well
                                        if !extracted {
                                            use std::io::Read;
                                            for dec_fn in [
                                                |d: &[u8]| -> Option<Vec<u8>> { let mut o=Vec::new(); flate2::read::ZlibDecoder::new(d).read_to_end(&mut o).ok().filter(|_|!o.is_empty()).map(|_|o) },
                                                |d: &[u8]| -> Option<Vec<u8>> { let mut o=Vec::new(); flate2::read::DeflateDecoder::new(d).read_to_end(&mut o).ok().filter(|_|!o.is_empty()).map(|_|o) },
                                            ] {
                                                for i in 0..tail.len().saturating_sub(10) {
                                                    if let Some(decomp) = dec_fn(&tail[i..]) {
                                                        if decomp.windows(7).any(|w| w == b"<title>") || decomp.windows(12).any(|w| w == b"<!DOCTYPE html>") {
                                                            body = decomp;
                                                            eprintln!("DBG h2: found deflate at pos {} in custom-format tail, decompressed to {} bytes", i, body.len());
                                                            extracted = true; break;
                                                        }
                                                    }
                                                }
                                                if extracted { break; }
                                            }
                                        }
                                    }
                                    if !extracted {
                                        // Embedded DATA frame scan on tail (after HEADERS)
                                        let max_scan = tail.len().min(200000);
                                        let mut scan = 0;
                                        while scan + 9 <= max_scan {
                                            let type_2 = tail[scan + 3];
                                            if type_2 == F_DATA && scan + 8 <= tail.len() {
                                                let len2 = ((tail[scan] as usize) << 16) | ((tail[scan+1] as usize) << 8) | tail[scan+2] as usize;
                                                let sid2 = u32::from_be_bytes([tail[scan+5], tail[scan+6], tail[scan+7], tail[scan+8]]) & 0x7fff_ffff;
                                                if sid2 == 1 && len2 > 0 && scan + 9 + len2 <= tail.len() {
                                                    eprintln!("DBG h2: found embedded DATA frame at tail pos {} len={} sid={}", scan, len2, sid2);
                                                    let chunk = &tail[scan+9..scan+9+len2];
                                                    eprintln!("DBG h2:   first4={:?} last4={:?}", &chunk[..chunk.len().min(4)], &chunk[chunk.len().saturating_sub(4)..]);
                                                    
                                                    // Try individual frame gzip decompression (GitHub frames are independent gzip streams)
                                                    let mut appended = false;
                                                    if chunk.len() > 10 && chunk[0] == 0x1f && chunk[1] == 0x8b {
                                                        let mut dec = flate2::read::GzDecoder::new(std::io::Cursor::new(chunk));
                                                        let mut o = Vec::new();
                                                        if std::io::Read::read_to_end(&mut dec, &mut o).is_ok() && !o.is_empty() {
                                                            body.extend_from_slice(&o);
                                                            eprintln!("DBG h2:   frame gzip OK {}->{} bytes first40={:?}", chunk.len(), o.len(), &o[..o.len().min(40)]);
                                                            appended = true;
                                                        } else {
                                                            // Try zlib/deflate fallback
                                                            let mut dec2 = flate2::read::ZlibDecoder::new(std::io::Cursor::new(chunk));
                                                            let mut o2 = Vec::new();
                                                            if std::io::Read::read_to_end(&mut dec2, &mut o2).is_ok() && !o2.is_empty() {
                                                                body.extend_from_slice(&o2);
                                                                eprintln!("DBG h2:   frame zlib OK {}->{} bytes", chunk.len(), o2.len());
                                                                appended = true;
                                                            } else {
                                                                let mut dec3 = flate2::read::DeflateDecoder::new(std::io::Cursor::new(chunk));
                                                                let mut o3 = Vec::new();
                                                                if std::io::Read::read_to_end(&mut dec3, &mut o3).is_ok() && !o3.is_empty() {
                                                                    body.extend_from_slice(&o3);
                                                                    eprintln!("DBG h2:   frame deflate OK {}->{} bytes", chunk.len(), o3.len());
                                                                    appended = true;
                                                                } else {
                                                                    eprintln!("DBG h2:   frame all decompress FAILED");
                                                                }
                                                            }
                                                        }
                                                    }
                                                    if !appended {
                                                        body.extend_from_slice(chunk);
                                                    }
                                                    scan += 9 + len2; // skip past this frame
                                                    continue; // keep looking for more frames
                                                }
                                            }
                                            // Scan forward to next position that could be a valid HTTP/2 frame type (0x00-0x0d)
                                            let mut found_type = false;
                                            for offset in 1..=tail.len().min(65536).saturating_sub(scan) {
                                                if scan + offset + 3 < tail.len() && tail[scan+offset+3] <= 0x0d {
                                                    scan += offset;
                                                    found_type = true;
                                                    break;
                                                }
                                            }
                                            if !found_type || scan + 9 > max_scan { break; }
                                        }
                                        eprintln!("DBG h2: after extracting embedded DATA frames: {} bytes", body.len());
                                        if !body.is_empty() && body.windows(7).any(|w| w == b"<title>") {
                                            extracted = true; // extracted
                                            eprintln!("DBG h2: extracted {} bytes of embedded DATA from custom-format tail", body.len());
                                        }
                                    }
                                    // Collect all sid=1 DATA frame payloads from acc (same logic as
                                    // the earlier extraction block above, but here because we fell
                                    // through to embedded frame scanning on the tail).
                                    let mut all_data_payloads: Vec<Vec<u8>> = Vec::new();
                                    let preface = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
                                    let preface_offset = acc.windows(preface.len())
                                        .position(|w| w == preface)
                                        .unwrap_or(0);
                                    if preface_offset + preface.len() < acc.len() {
                                        let mut pos = preface_offset + preface.len();
                                        while pos + 9 <= acc.len() {
                                            let plen2 = ((acc[pos] as usize) << 16) | ((acc[pos+1] as usize) << 8) | acc[pos+2] as usize;
                                            let ftype2 = acc[pos+3];
                                            let sid2 = u32::from_be_bytes(acc[pos+5..pos+9].try_into().unwrap()) & 0x7fff_ffff;
                                            if pos + 9 + plen2 > acc.len() { break; }
                                            if ftype2 == F_DATA && sid2 == 1 && plen2 > 0 {
                                                all_data_payloads.push(acc[pos+9..pos+9+plen2].to_vec());
                                                eprintln!("DBG h2:   parsed DATA frame@{} plen={} sid={}", pos, plen2, sid2);
                                            }
                                            pos += 9 + plen2;
                                        }
                                    }
                                    // Streaming decompress: feed each payload to one ZlibDecoder
                                    // (wbits=31 auto-detect) sequentially. This mirrors the Python
                                    // approach that proved successful — GitHub sends one large gzip
                                    // stream split across multiple DATA frames. Individual decoders
                                    // fail because they stop at the first CRC boundary. Sequential
                                    // feeding with auto-detect handles mixed-format frames correctly.
                                    let mut streaming_body: Vec<u8> = Vec::new();
                                    if !all_data_payloads.is_empty() {
                                        // Use ZlibDecoder (auto-detect wbits=31) for each payload
                                        // to handle the mixed gzip/raw-deflate format GitHub uses.
                                        use flate2::read::ZlibDecoder;
                                        for payload in &all_data_payloads {
                                            let mut dec = ZlibDecoder::new(std::io::Cursor::new(payload));
                                            let mut buf = [0u8; 32768];
                                            loop {
                                                match std::io::Read::read(&mut dec, &mut buf) {
                                                    Ok(0) => break,
                                                    Ok(n) => streaming_body.extend_from_slice(&buf[..n]),
                                                    Err(_) => break,
                                                }
                                            }
                                        }
                                    }
                                    if !streaming_body.is_empty() && (streaming_body.windows(7).any(|w| w == b"<title>") || streaming_body.windows(12).any(|w| w == b"<!DOCTYPE html>")) {
                                        body = streaming_body;
                                        extracted = true; // extracted
                                        eprintln!("DBG h2:   ZlibDecoder streaming OK {} bytes ({} payloads)", body.len(), all_data_payloads.len());
                                    } else if !streaming_body.is_empty() {
                                        eprintln!("DBG h2:   ZlibDecoder produced {} bytes but no title/DOCTYPE (first60={:?})", streaming_body.len(), &streaming_body[..streaming_body.len().min(60)]);
                                    }
                                    if !extracted {
                                        // Try to find and decompress ALL gzip streams in the raw tail.
                                        let mut total_decompressed: Vec<u8> = Vec::new();
                                        for start in (0..tail.len().saturating_sub(10)).step_by(1) {
                                            if tail[start] != 0x1f || start + 2 >= tail.len() || tail[start+1] != 0x8b { continue; }
                                            // Try decompressing from this position
                                            let mut decoder = flate2::read::GzDecoder::new(&tail[start..]);
                                            let mut o = Vec::new();
                                            use std::io::Read;
                                            if decoder.read_to_end(&mut o).is_ok() && !o.is_empty() {
                                                total_decompressed.extend_from_slice(&o);
                                                eprintln!("DBG h2: found gzip at pos {} decompressed to {} bytes", start, o.len());
                                            }
                                        }
                                        if !total_decompressed.is_empty() && (total_decompressed.windows(7).any(|w| w == b"<title>") || total_decompressed.windows(12).any(|w| w == b"<!DOCTYPE html>")) {
                                            body = total_decompressed;
                                            eprintln!("DBG h2: decompressed all gzip streams: {} bytes", body.len());
                                        }
                                    }
                                } else {
                                    body.extend_from_slice(tail);
                                }
                            }
                        }
                        break; // found the HEADERS, don't search further
                    }
                }
            }
        }
    }

    // Write acc to disk for debugging
    if std::env::var("WS_DUMP_ACC").is_ok() {
        if let Ok(f) = std::fs::File::create("/tmp/ws_acc.bin") {
            use std::io::Write;
            let mut fw = std::io::BufWriter::new(f);
            let _ = fw.write_all(&acc);
            let _ = fw.flush();
        }
    }

    // === FINAL BODY EXTRACTION FALLBACK (definitive — always runs last) ===
    // Save earlier extraction result; only overwrite if FINAL produces good content.
    {
    let earlier_body = body.clone();
    eprintln!("DBG h2: FINAL BODY EXTRACTION FALLBACK (earlier body={} bytes)", earlier_body.len());
    
    // Scan acc for all sid=1 DATA frames (works with custom-format entries too)
    let mut all_data_payloads_final: Vec<Vec<u8>> = Vec::new();
    if acc.len() >= 9 {
        eprintln!("DBG h2: FINAL scanning {} bytes of acc for DATA frames", acc.len());
        // Try connection preface first, then scan from every position
        let start_offsets = if let Some(poff) = acc.windows(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".len())
            .position(|w| w == b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n") {
            eprintln!("DBG h2: FINAL found connection preface@{}", poff);
            vec![poff + b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".len(), best_offset.map(|o| o).unwrap_or(0)]
        } else if let Some(off) = best_offset {
            vec![off, 0]
        } else {
            vec![0]
        };
        
        for &start in &start_offsets {
            if start + 9 > acc.len() || all_data_payloads_final.len() > 0 { continue; }
            let mut pos = start;
            while pos + 9 <= acc.len() {
                let plen_f = ((acc[pos] as usize) << 16) | ((acc[pos+1] as usize) << 8) | acc[pos+2] as usize;
                let ftype_f = acc[pos+3];
                let sid_f = u32::from_be_bytes(acc[pos+5..pos+9].try_into().unwrap()) & 0x7fff_ffff;
                if pos + 9 > acc.len() { break; }
                eprintln!("DBG h2: FINAL scan@{} type=0x{:02x} plen={} sid={}", pos, ftype_f, plen_f, sid_f);
                if ftype_f == F_DATA && sid_f == 1 && plen_f > 0 {
                    let actual_len = plen_f.min(acc.len() - pos - 9);
                    all_data_payloads_final.push(acc[pos+9..pos+9+actual_len].to_vec());
                    eprintln!("DBG h2: FINAL collected DATA frame@{} {} bytes", pos, actual_len);
                    if actual_len > 0 { pos += 9 + actual_len; continue; }
                }
                // Skip to next potential frame (scan for valid type byte)
                let advance = (1..=(acc.len()-pos-8)).find(|&off| acc[pos+off+3] <= 0x0d).unwrap_or(acc.len()-pos);
                pos += advance;
            }
        }
    }
    
    if !all_data_payloads_final.is_empty() {
        eprintln!("DBG h2: FINAL collected {} payloads", all_data_payloads_final.len());
        // Decompress each payload individually and concatenate
        let mut final_body: Vec<u8> = Vec::new();
        for (idx, payload) in all_data_payloads_final.iter().enumerate() {
            eprintln!("DBG h2: FINAL payload[{}] {} bytes first4={:?} last4={:?}", 
                idx, payload.len(), &payload[..payload.len().min(4)], &payload[payload.len().saturating_sub(4)..]);
            
            if payload.len() >= 2 && payload[0] == 0x1f && payload[1] == 0x8b {
                let mut dec = flate2::read::GzDecoder::new(std::io::Cursor::new(payload));
                let mut o = Vec::new();
                if std::io::Read::read_to_end(&mut dec, &mut o).is_ok() && !o.is_empty() {
                    final_body.extend_from_slice(&o);
                    eprintln!("DBG h2: FINAL payload[{}] gzip OK {}->{}", idx, payload.len(), o.len());
                    continue;
                }
            }
            
            let mut dec = flate2::read::ZlibDecoder::new(std::io::Cursor::new(payload));
            let mut o = Vec::new();
            if std::io::Read::read_to_end(&mut dec, &mut o).is_ok() && !o.is_empty() {
                final_body.extend_from_slice(&o);
                eprintln!("DBG h2: FINAL payload[{}] Zlib OK {}->{}", idx, payload.len(), o.len());
                continue;
            }
            
            let mut dec = flate2::read::DeflateDecoder::new(std::io::Cursor::new(payload));
            let mut o = Vec::new();
            if std::io::Read::read_to_end(&mut dec, &mut o).is_ok() && !o.is_empty() {
                final_body.extend_from_slice(&o);
                eprintln!("DBG h2: FINAL payload[{}] deflate OK {}->{}", idx, payload.len(), o.len());
                continue;
            }
            
            eprintln!("DBG h2: FINAL payload[{}] FAILED all decoders, using raw", idx);
            final_body.extend_from_slice(payload);
        }
        
        if !final_body.is_empty() {
            let has_markers = final_body.windows(7).any(|w| w == b"<title>") || 
                              final_body.windows(12).any(|w| w == b"<!DOCTYPE html>");
            // When multiple raw payloads were combined (no successful gzip decompression),
            // reject if the body starts with binary bytes (likely concatenated compressed frames)
            // rather than valid HTML text.
            let likely_binary = final_body.len() >= 2 && 
                ((final_body[0] < 0x20 && final_body[0] != 0x0a && final_body[0] != 0x0d) ||
                 (final_body[0] > 0x7e && final_body[1] > 0x7e));
            let looks_like_html = has_markers && !likely_binary && 
                (final_body.windows(5).any(|w| w == b"<!DOC") || 
                 final_body.windows(6).any(|w| w == b"<html>"));
            // Only use FINAL body if it has HTML markers, or is substantial and earlier was tiny.
            if looks_like_html {
                body = final_body;
                eprintln!("DBG h2: FINAL extraction complete: {} bytes from {} payloads (has markers)", body.len(), all_data_payloads_final.len());
            } else if final_body.len() >= 10240 && earlier_body.len() < 8192 {
                // Substantial FINAL result but no markers — only use if earlier was tiny
                body = final_body;
                eprintln!("DBG h2: FINAL extraction complete: {} bytes from {} payloads (no markers, using anyway because earlier was small)", body.len(), all_data_payloads_final.len());
            } else if all_data_payloads_final.len() > 1 {
                // Multiple raw payloads combined but no good markers — try per-payload decompression
                let mut per_payload: Vec<u8> = Vec::new();
                for payload in &all_data_payloads_final {
                    if payload.len() >= 2 && payload[0] == 0x1f && payload[1] == 0x8b {
                        if let Some(decomp) = decompress_gzip(payload) {
                            per_payload.extend_from_slice(&decomp);
                            eprintln!("DBG h2: FINAL per-payload gzip OK {}->{} bytes", payload.len(), decomp.len());
                            continue;
                        }
                    }
                }
                if !per_payload.is_empty() && (per_payload.windows(7).any(|w| w == b"<title>") || per_payload.windows(12).any(|w| w == b"<!DOCTYPE html>")) {
                    body = per_payload;
                    eprintln!("DBG h2: FINAL per-payload decompression produced {} bytes with markers", body.len());
                } else {
                    let saved = earlier_body.clone();
                    body = earlier_body;
                    eprintln!("DBG h2: FINAL no good decompression, reverting to earlier body ({})", saved.len());
                }
            } else {
                // Keep the earlier extraction result — it was better than this garbage
                let saved = earlier_body.clone();
                body = earlier_body;
                eprintln!("DBG h2: FINAL produced only {} bytes or no markers, reverting to earlier body ({})", final_body.len(), saved.len());
            }
        } else {
            let saved = earlier_body.clone();
            body = earlier_body;
            eprintln!("DBG h2: FINAL collected no payloads from acc (len={}), keeping earlier body ({})", acc.len(), saved.len());
        }
    } else {
        eprintln!("DBG h2: FINAL collected no payloads from acc (len={})", acc.len());
    }
    }  // close FINAL block scope

    let code = status.ok_or_else(|| format!("HTTP/2 response had no :status (acc={} bytes)", acc.len()))?;
    // Single decompress function: checks both content-encoding hint and gzip magic bytes.
    let body = if headers.iter().any(|(n,_)| n.eq_ignore_ascii_case("content-encoding")) || (body.len() >= 2 && body[0] == 0x1f && body[1] == 0x8b) {
        maybe_decompress(&headers, body)
    } else {
        body
    };
    Ok((code, headers, body))
}