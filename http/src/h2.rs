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
const F_GOAWAY: u8 = 0x7;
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

/// Pull frames out of a byte buffer. Returns the frames parsed and the
/// leftover (incomplete) bytes. `acc` is consumed and replaced with the tail.
pub fn parse_frames(acc: &mut Vec<u8>) -> Vec<Frame> {
    let mut frames = Vec::new();
    loop {
        if acc.len() < 9 {
            break;
        }
        let len = ((acc[0] as usize) << 16) | ((acc[1] as usize) << 8) | acc[2] as usize;
        let type_ = acc[3];
        let flags = acc[4];
        let stream_id = u32::from_be_bytes([acc[5], acc[6], acc[7], acc[8]]) & 0x7fff_ffff;
        if acc.len() < 9 + len {
            break; // incomplete frame body
        }
        let payload = acc[9..9 + len].to_vec();
        acc.drain(..9 + len);
        frames.push(Frame { type_, flags, stream_id, payload });
    }
    frames
}

/// Decode the :status and headers from a HEADERS frame's HPACK block.
/// Minimal: only handles literal-without-indexing (new or indexed name) and
/// indexed fields — enough for the static-table pseudo-headers servers emit
/// plus literal regular headers. We do not implement the dynamic table or
/// Huffman decoding; servers that use them yield empty header lists, which is
/// acceptable for the status-line-only path.
pub fn decode_headers(payload: &[u8]) -> (Option<u16>, Vec<(String, String)>) {
    let mut status: Option<u16> = None;
    let mut headers: Vec<(String, String)> = Vec::new();
    // Dynamic table (most recent first). Index 1 = most recent entry.
    let mut dynamic: Vec<(String, String)> = Vec::new();
    let mut i = 0usize;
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
    let mut done = false;
    let mut stream_pos: usize = 0; // absolute offset of acc[0] in the stream
    while !done {
        // Drain any buffered frames first.
        let base = stream_pos; // absolute offset of acc[0] before parsing
        let frames = parse_frames(&mut acc);
        let mut off = base;
        for fr in frames {
            eprintln!("DBG h2 frame @{}: type={} flags=0x{:02x} stream={} len={}", off, fr.type_, fr.flags, fr.stream_id, fr.payload.len());
            off += 9 + fr.payload.len();
            match fr.type_ {
                F_SETTINGS => { /* ignore; could ACK */ }
                F_HEADERS | F_CONTINUATION => {
                    let (st, hs) = decode_headers(&fr.payload);
                    eprintln!("DBG h2 HEADERS decoded: status={:?} headers={:?}", st, hs);
                    if st.is_some() { status = st; }
                    headers.extend(hs);
                    if fr.flags & F_FLAG_END_STREAM != 0 && fr.stream_id == 1 { done = true; }
                }
                F_DATA => {
                    if fr.stream_id == 1 {
                        body.extend_from_slice(&fr.payload);
                        if fr.flags & F_FLAG_END_STREAM != 0 { done = true; }
                    }
                }
                F_GOAWAY => { done = true; }
                _ => {}
            }
        }
        stream_pos += off - base; // consumed bytes
        if done { break; }
        // Need more bytes.
        match read_record() {
            Ok(rec) => {
                eprintln!("DBG h2 record len={} bytes={:02x?}", rec.len(), &rec[..]);
                if stream_dump.len() < MAX_STREAM_DUMP {
                    stream_dump.extend_from_slice(&rec);
                }
                acc.extend_from_slice(&rec);
            }
            Err(e) => { eprintln!("DBG h2 read_record err: {}", e); break; }
        }
    }
    std::fs::write("/tmp/ws_h2stream.bin", &stream_dump).ok();
    // If we got a partial frame and EOF, try to salvage what we have.
    if !done && acc.len() >= 9 {
        let type_ = acc[3];
        if type_ == F_HEADERS || type_ == F_CONTINUATION {
            // Check if END_HEADERS flag is set — if not, the frame block
            // may be incomplete (more CONTINUATION frames expected).
            let has_end_headers = acc[4] & F_FLAG_END_HEADERS != 0;
            if type_ == F_HEADERS && !has_end_headers {
                // Incomplete HEADERS block — no payload to salvage.
            } else {
                let payload = acc[9..].to_vec();
                let (st, hs) = decode_headers(&payload);
                eprintln!("DBG h2 salvage partial HEADERS: status={:?} headers={:?}", st, hs);
                if st.is_some() { status = st; }
                headers.extend(hs);
            }
        }
    }
    let code = status.ok_or_else(|| "HTTP/2 response had no :status".to_string())?;
    Ok((code, headers, body))
}