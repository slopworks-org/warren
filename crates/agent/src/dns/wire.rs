//! Minimal RFC 1035 DNS wire parser and response encoder for the local split-DNS stub.

use std::net::Ipv4Addr;

/// Length of the fixed DNS header in bytes.
pub const HEADER_LEN: usize = 12;
/// DNS class IN (Internet).
pub const CLASS_IN: u16 = 1;
/// DNS class ANY (`*`).
pub const CLASS_ANY: u16 = 255;
/// DNS record type A (IPv4 address).
pub const TYPE_A: u16 = 1;
/// DNS record type AAAA (IPv6 address).
#[cfg(test)]
pub const TYPE_AAAA: u16 = 28;
/// DNS record type ANY (`*`).
pub const TYPE_ANY: u16 = 255;
/// TTL in seconds for locally synthesized internal device A records.
pub const INTERNAL_TTL: u32 = 60;

const MAX_NAME_LEN: usize = 253;
const MAX_LABEL_LEN: usize = 63;
const MAX_POINTER_HOPS: usize = 16;

const FLAG_QR: u16 = 0x8000;
const FLAG_OPCODE_MASK: u16 = 0x7800;
const FLAG_AA: u16 = 0x0400;
const FLAG_RD: u16 = 0x0100;
const FLAG_RA: u16 = 0x0080;

/// RFC 1035 DNS response codes emitted by the local resolver.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ResponseCode {
    /// No error condition (also used for NODATA with 0 answers).
    NoError = 0,
    /// Format error: the query could not be interpreted.
    FormErr = 1,
    /// Server failure: upstream resolvers failed or timed out.
    ServFail = 2,
    /// Name error: queried domain does not exist in the authoritative zone.
    NxDomain = 3,
    /// Query refused: domain is outside Warren's internal and split-DNS zones.
    Refused = 5,
}

/// Parsed first question of an incoming standard DNS query.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DnsQuery {
    /// 16-bit transaction identifier from the request header.
    pub id: u16,
    /// Whether the client requested recursion (`RD` flag).
    pub rd: bool,
    /// Normalized lowercase QNAME without trailing dot (empty for root `.`).
    pub qname: String,
    /// Original wire labels preserving ASCII case for response echo.
    pub raw_labels: Vec<Vec<u8>>,
    /// Queried RR type (`QTYPE`).
    pub qtype: u16,
    /// Queried RR class (`QCLASS`).
    pub qclass: u16,
}

/// Outcome of parsing an incoming UDP payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ParseResult {
    /// Packet is too short for a DNS header or is already a response (`QR=1`).
    Ignore,
    /// Packet has a readable header ID but malformed opcode or question section.
    FormErr { id: u16, rd: bool },
    /// Valid standard query ready for routing.
    Query(DnsQuery),
}

fn read_u16(buf: &[u8], offset: usize) -> Option<u16> {
    let bytes: [u8; 2] = buf.get(offset..offset.checked_add(2)?)?.try_into().ok()?;
    Some(u16::from_be_bytes(bytes))
}

fn parse_qname(packet: &[u8], start: usize) -> Option<(Vec<Vec<u8>>, usize)> {
    let mut offset = start;
    let mut end_offset: Option<usize> = None;
    let mut hops = 0usize;
    let mut visited = Vec::with_capacity(MAX_POINTER_HOPS);
    let mut labels: Vec<Vec<u8>> = Vec::new();
    let mut total_len = 0usize;

    loop {
        if visited.contains(&offset) {
            return None;
        }
        let &len = packet.get(offset)?;
        if len == 0 {
            if end_offset.is_none() {
                end_offset = offset.checked_add(1);
            }
            break;
        }
        match len & 0xC0 {
            0xC0 => {
                let &lo = packet.get(offset.checked_add(1)?)?;
                let target = (usize::from(len & 0x3F) << 8) | usize::from(lo);
                if target >= packet.len() || hops >= MAX_POINTER_HOPS {
                    return None;
                }
                if end_offset.is_none() {
                    end_offset = offset.checked_add(2);
                }
                visited.push(offset);
                hops += 1;
                offset = target;
            }
            0x00 => {
                let label_len = usize::from(len);
                if label_len > MAX_LABEL_LEN {
                    return None;
                }
                let label_start = offset.checked_add(1)?;
                let label_end = label_start.checked_add(label_len)?;
                let bytes = packet.get(label_start..label_end)?;
                if bytes.contains(&0) || bytes.contains(&b'.') {
                    return None;
                }
                let added = if labels.is_empty() { label_len } else { label_len.checked_add(1)? };
                total_len = total_len.checked_add(added)?;
                if total_len > MAX_NAME_LEN {
                    return None;
                }
                labels.push(bytes.to_vec());
                offset = label_end;
            }
            _ => return None,
        }
    }

    Some((labels, end_offset.unwrap_or(offset)))
}

fn normalize_labels(labels: &[Vec<u8>]) -> String {
    let mut out = String::new();
    for (idx, label) in labels.iter().enumerate() {
        if idx > 0 {
            out.push('.');
        }
        for &b in label {
            if b.is_ascii() {
                out.push(char::from(b.to_ascii_lowercase()));
            } else {
                out.push(char::REPLACEMENT_CHARACTER);
            }
        }
    }
    out
}

/// Parses an incoming UDP DNS request packet, extracting the first question.
///
/// Extra records such as EDNS0 OPT in `ARCOUNT` are tolerated safely; responses
/// synthesized locally omit them with `ARCOUNT=0`.
#[must_use]
pub fn parse_query(packet: &[u8]) -> ParseResult {
    if packet.len() < HEADER_LEN {
        return ParseResult::Ignore;
    }
    let (Some(id), Some(flags), Some(qdcount)) = (read_u16(packet, 0), read_u16(packet, 2), read_u16(packet, 4)) else {
        return ParseResult::Ignore;
    };
    if (flags & FLAG_QR) != 0 {
        return ParseResult::Ignore;
    }
    let rd = (flags & FLAG_RD) != 0;
    let opcode = flags & FLAG_OPCODE_MASK;
    if opcode != 0 || qdcount == 0 {
        return ParseResult::FormErr { id, rd };
    }
    let Some((raw_labels, after_name)) = parse_qname(packet, HEADER_LEN) else {
        return ParseResult::FormErr { id, rd };
    };
    let (Some(qtype), Some(qclass)) = (read_u16(packet, after_name), read_u16(packet, after_name + 2)) else {
        return ParseResult::FormErr { id, rd };
    };
    let qname = normalize_labels(&raw_labels);
    ParseResult::Query(DnsQuery { id, rd, qname, raw_labels, qtype, qclass })
}

const fn response_flags(rd: bool, authoritative: bool, rcode: ResponseCode) -> u16 {
    let mut flags = FLAG_QR | FLAG_RA | (rcode as u16);
    if authoritative {
        flags |= FLAG_AA;
    }
    if rd {
        flags |= FLAG_RD;
    }
    flags
}

fn write_header(buf: &mut Vec<u8>, id: u16, flags: u16, qdcount: u16, ancount: u16) {
    buf.extend_from_slice(&id.to_be_bytes());
    buf.extend_from_slice(&flags.to_be_bytes());
    buf.extend_from_slice(&qdcount.to_be_bytes());
    buf.extend_from_slice(&ancount.to_be_bytes());
    buf.extend_from_slice(&0u16.to_be_bytes());
    buf.extend_from_slice(&0u16.to_be_bytes());
}

fn write_question(buf: &mut Vec<u8>, query: &DnsQuery) {
    for label in &query.raw_labels {
        if let Ok(len) = u8::try_from(label.len()) {
            buf.push(len);
            buf.extend_from_slice(label);
        }
    }
    buf.push(0);
    buf.extend_from_slice(&query.qtype.to_be_bytes());
    buf.extend_from_slice(&query.qclass.to_be_bytes());
}

/// Encodes an authoritative IPv4 `A` answer for `query`.
#[must_use]
pub fn encode_a_response(query: &DnsQuery, ip: Ipv4Addr, ttl: u32) -> Vec<u8> {
    let mut buf = Vec::with_capacity(64);
    write_header(&mut buf, query.id, response_flags(query.rd, true, ResponseCode::NoError), 1, 1);
    write_question(&mut buf, query);
    // Compression pointer to QNAME at offset 12.
    buf.extend_from_slice(&[0xC0, 0x0C]);
    buf.extend_from_slice(&TYPE_A.to_be_bytes());
    buf.extend_from_slice(&CLASS_IN.to_be_bytes());
    buf.extend_from_slice(&ttl.to_be_bytes());
    buf.extend_from_slice(&4u16.to_be_bytes());
    buf.extend_from_slice(&ip.octets());
    buf
}

/// Encodes a zero-answer response (`NODATA`, `NXDOMAIN`, `SERVFAIL`, or `REFUSED`).
#[must_use]
pub fn encode_empty_response(query: &DnsQuery, rcode: ResponseCode, authoritative: bool) -> Vec<u8> {
    let mut buf = Vec::with_capacity(48);
    write_header(&mut buf, query.id, response_flags(query.rd, authoritative, rcode), 1, 0);
    write_question(&mut buf, query);
    buf
}

/// Encodes a header-only `FORMERR` response when the question cannot be echoed.
#[must_use]
pub fn encode_formerr(id: u16, rd: bool) -> [u8; HEADER_LEN] {
    let flags = response_flags(rd, false, ResponseCode::FormErr);
    let mut out = [0u8; HEADER_LEN];
    out[0..2].copy_from_slice(&id.to_be_bytes());
    out[2..4].copy_from_slice(&flags.to_be_bytes());
    out
}

/// Validates that an upstream UDP packet is a DNS response matching `query`'s transaction ID.
#[must_use]
pub fn is_valid_upstream_reply(query: &[u8], reply: &[u8]) -> bool {
    query.len() >= HEADER_LEN && reply.len() >= HEADER_LEN && reply[0..2] == query[0..2] && (reply[2] & 0x80) != 0
}

#[cfg(test)]
pub(crate) fn encode_query(id: u16, name: &str, qtype: u16) -> Vec<u8> {
    let mut buf = Vec::with_capacity(48);
    write_header(&mut buf, id, FLAG_RD, 1, 0);
    if !name.is_empty() {
        for label in name.trim_end_matches('.').split('.') {
            buf.push(u8::try_from(label.len()).expect("test label fits in u8"));
            buf.extend_from_slice(label.as_bytes());
        }
    }
    buf.push(0);
    buf.extend_from_slice(&qtype.to_be_bytes());
    buf.extend_from_slice(&CLASS_IN.to_be_bytes());
    buf
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_standard_query_and_edns0_opt() {
        let mut pkt = encode_query(0x1234, "Nas.Warren.Internal", TYPE_A);
        // Append an EDNS0 OPT pseudo-record in ARCOUNT=1.
        pkt[10..12].copy_from_slice(&1u16.to_be_bytes());
        pkt.extend_from_slice(&[0x00, 0x00, 0x29, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);

        let ParseResult::Query(q) = parse_query(&pkt) else {
            panic!("expected valid query");
        };
        assert_eq!(q.id, 0x1234);
        assert!(q.rd);
        assert_eq!(q.qname, "nas.warren.internal");
        assert_eq!(q.qtype, TYPE_A);
        assert_eq!(q.qclass, CLASS_IN);

        let resp = encode_a_response(&q, Ipv4Addr::new(10, 77, 0, 2), INTERNAL_TTL);
        assert_eq!(read_u16(&resp, 0), Some(0x1234));
        let flags = read_u16(&resp, 2).unwrap();
        assert_ne!(flags & FLAG_QR, 0);
        assert_ne!(flags & FLAG_AA, 0);
        assert_ne!(flags & FLAG_RD, 0);
        assert_ne!(flags & FLAG_RA, 0);
        assert_eq!(flags & 0x000F, ResponseCode::NoError as u16);
        assert_eq!(read_u16(&resp, 4), Some(1));
        assert_eq!(read_u16(&resp, 6), Some(1));
        assert_eq!(read_u16(&resp, 10), Some(0));
        assert_eq!(&resp[resp.len() - 4..], &[10, 77, 0, 2]);
    }

    #[test]
    fn parses_compressed_qname_and_rejects_cycles_and_malformed_packets() {
        // Ignore truncated header and response packets.
        assert_eq!(parse_query(&[0; 11]), ParseResult::Ignore);
        let mut response_pkt = encode_query(0x9999, "a.test", TYPE_A);
        response_pkt[2] |= 0x80;
        assert_eq!(parse_query(&response_pkt), ParseResult::Ignore);

        // Zero questions -> FORMERR.
        let mut zero_q = [0u8; 12];
        zero_q[0..2].copy_from_slice(&0xABCDu16.to_be_bytes());
        zero_q[2..4].copy_from_slice(&FLAG_RD.to_be_bytes());
        assert_eq!(parse_query(&zero_q), ParseResult::FormErr { id: 0xABCD, rd: true });

        // Truncated question -> FORMERR.
        let pkt = encode_query(0x2222, "host.warren.internal", TYPE_A);
        assert_eq!(parse_query(&pkt[..pkt.len() - 1]), ParseResult::FormErr { id: 0x2222, rd: true });

        // Self-referential compression pointer cycle at offset 12 -> FORMERR.
        let mut cyclic = Vec::new();
        write_header(&mut cyclic, 0x3333, FLAG_RD, 1, 0);
        cyclic.extend_from_slice(&[0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01]);
        assert_eq!(parse_query(&cyclic), ParseResult::FormErr { id: 0x3333, rd: true });

        // Mutual two-hop cycle -> FORMERR.
        let mut two_hop = Vec::new();
        write_header(&mut two_hop, 0x3334, FLAG_RD, 1, 0);
        // offset 12 -> pointer to 14; offset 14 -> pointer to 12.
        two_hop.extend_from_slice(&[0xC0, 0x0E, 0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01]);
        assert_eq!(parse_query(&two_hop), ParseResult::FormErr { id: 0x3334, rd: true });

        // Invalid label type bits (0x40 / 0x80) -> FORMERR.
        let mut bad_bits = Vec::new();
        write_header(&mut bad_bits, 0x3335, FLAG_RD, 1, 0);
        bad_bits.extend_from_slice(&[0x41, b'a', 0x00, 0x00, 0x01, 0x00, 0x01]);
        assert_eq!(parse_query(&bad_bits), ParseResult::FormErr { id: 0x3335, rd: true });

        // Embedded dot in label -> FORMERR.
        let mut dot_label = Vec::new();
        write_header(&mut dot_label, 0x3336, FLAG_RD, 1, 0);
        dot_label.extend_from_slice(&[0x03, b'a', b'.', b'b', 0x00, 0x00, 0x01, 0x00, 0x01]);
        assert_eq!(parse_query(&dot_label), ParseResult::FormErr { id: 0x3336, rd: true });

        // Valid compression pointer in QNAME (points to trailing label inside packet).
        let mut compressed = Vec::new();
        write_header(&mut compressed, 0x4444, FLAG_RD, 1, 0);
        // offset 12: label "app" (4 bytes), pointer to offset 22 (2 bytes), qtype(2), qclass(2) => ends at 22.
        compressed.extend_from_slice(&[3, b'a', b'p', b'p', 0xC0, 22, 0x00, 0x01, 0x00, 0x01]);
        // offset 22: "corp" + root
        compressed.extend_from_slice(&[4, b'c', b'o', b'r', b'p', 0]);
        let ParseResult::Query(q) = parse_query(&compressed) else {
            panic!("expected compressed query to parse");
        };
        assert_eq!(q.qname, "app.corp");
        assert_eq!(q.qtype, TYPE_A);
    }

    #[test]
    fn encodes_nodata_nxdomain_servfail_refused_and_formerr() {
        let ParseResult::Query(q) = parse_query(&encode_query(0x5555, "nas.warren.internal", TYPE_AAAA)) else {
            panic!("expected query");
        };
        for (rcode, aa) in [
            (ResponseCode::NoError, true),
            (ResponseCode::NxDomain, true),
            (ResponseCode::ServFail, false),
            (ResponseCode::Refused, false),
        ] {
            let resp = encode_empty_response(&q, rcode, aa);
            let flags = read_u16(&resp, 2).unwrap();
            assert_eq!(read_u16(&resp, 0), Some(0x5555));
            assert_eq!(flags & 0x000F, u16::from(rcode as u8));
            assert_eq!((flags & FLAG_AA) != 0, aa);
            assert_eq!(read_u16(&resp, 4), Some(1));
            assert_eq!(read_u16(&resp, 6), Some(0));
            assert!(is_valid_upstream_reply(&encode_query(0x5555, "nas.warren.internal", TYPE_AAAA), &resp));
            assert!(!is_valid_upstream_reply(&encode_query(0x5556, "nas.warren.internal", TYPE_AAAA), &resp));
        }

        let fe = encode_formerr(0x7777, false);
        assert_eq!(read_u16(&fe, 0), Some(0x7777));
        let flags = read_u16(&fe, 2).unwrap();
        assert_eq!(flags & 0x000F, u16::from(ResponseCode::FormErr as u8));
        assert_eq!(flags & FLAG_RD, 0);
        assert_eq!(read_u16(&fe, 4), Some(0));
    }
}
