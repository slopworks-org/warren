//! Minimal RFC 1035 DNS wire parser and response encoder for the local split-DNS stub.

use std::net::Ipv4Addr;

pub const HEADER_LEN: usize = 12;
pub const CLASS_IN: u16 = 1;
pub const CLASS_ANY: u16 = 255;
pub const TYPE_A: u16 = 1;
#[cfg(test)]
pub const TYPE_AAAA: u16 = 28;
pub const TYPE_ANY: u16 = 255;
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
    NoError = 0,
    FormErr = 1,
    ServFail = 2,
    NxDomain = 3,
    Refused = 5,
}

/// Parsed first question of an incoming standard DNS query.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DnsQuery {
    pub id: u16,
    pub rd: bool,
    pub qname: String,
    pub raw_labels: Vec<Vec<u8>>,
    pub qtype: u16,
    pub qclass: u16,
}

/// Outcome of parsing an incoming UDP payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ParseResult {
    Ignore,
    FormErr { id: u16, rd: bool },
    Query(DnsQuery),
}

fn read_u16(buf: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_be_bytes(buf.get(offset..offset.checked_add(2)?)?.try_into().ok()?))
}

fn parse_qname(packet: &[u8], start: usize) -> Option<(Vec<Vec<u8>>, usize)> {
    let (mut offset, mut end_offset, mut hops, mut total_len) = (start, None, 0usize, 0usize);
    let (mut visited, mut labels) = (Vec::with_capacity(MAX_POINTER_HOPS), Vec::<Vec<u8>>::new());
    loop {
        if visited.contains(&offset) {
            return None;
        }
        let &len = packet.get(offset)?;
        if len == 0 {
            return Some((labels, end_offset.or_else(|| offset.checked_add(1))?));
        }
        match len & 0xC0 {
            0xC0 => {
                let target = (usize::from(len & 0x3F) << 8) | usize::from(*packet.get(offset.checked_add(1)?)?);
                if target >= packet.len() || hops >= MAX_POINTER_HOPS {
                    return None;
                }
                end_offset = end_offset.or_else(|| offset.checked_add(2));
                visited.push(offset);
                hops += 1;
                offset = target;
            }
            0x00 => {
                let label_len = usize::from(len);
                let label_end = offset.checked_add(1)?.checked_add(label_len)?;
                let bytes = packet.get(offset + 1..label_end)?;
                if label_len > MAX_LABEL_LEN || bytes.contains(&0) || bytes.contains(&b'.') {
                    return None;
                }
                total_len = total_len.checked_add(label_len + usize::from(!labels.is_empty()))?;
                if total_len > MAX_NAME_LEN {
                    return None;
                }
                labels.push(bytes.to_vec());
                offset = label_end;
            }
            _ => return None,
        }
    }
}

fn normalize_labels(labels: &[Vec<u8>]) -> String {
    labels
        .iter()
        .map(|l| {
            l.iter()
                .map(|&b| if b.is_ascii() { char::from(b.to_ascii_lowercase()) } else { char::REPLACEMENT_CHARACTER })
                .collect::<String>()
        })
        .collect::<Vec<_>>()
        .join(".")
}

/// Parses an incoming UDP DNS request packet, extracting the first question.
#[must_use]
pub fn parse_query(packet: &[u8]) -> ParseResult {
    let (Some(id), Some(flags), Some(qdcount)) = (read_u16(packet, 0), read_u16(packet, 2), read_u16(packet, 4)) else {
        return ParseResult::Ignore;
    };
    if packet.len() < HEADER_LEN || (flags & FLAG_QR) != 0 {
        return ParseResult::Ignore;
    }
    let rd = (flags & FLAG_RD) != 0;
    if (flags & FLAG_OPCODE_MASK) != 0 || qdcount == 0 {
        return ParseResult::FormErr { id, rd };
    }
    let Some((raw_labels, after_name)) = parse_qname(packet, HEADER_LEN) else {
        return ParseResult::FormErr { id, rd };
    };
    let (Some(qtype), Some(qclass)) = (read_u16(packet, after_name), read_u16(packet, after_name + 2)) else {
        return ParseResult::FormErr { id, rd };
    };
    ParseResult::Query(DnsQuery { id, rd, qname: normalize_labels(&raw_labels), raw_labels, qtype, qclass })
}

const fn response_flags(rd: bool, authoritative: bool, rcode: ResponseCode) -> u16 {
    FLAG_QR | FLAG_RA | (rcode as u16) | if authoritative { FLAG_AA } else { 0 } | if rd { FLAG_RD } else { 0 }
}

fn write_header(buf: &mut Vec<u8>, id: u16, flags: u16, qdcount: u16, ancount: u16) {
    for word in [id, flags, qdcount, ancount, 0, 0] {
        buf.extend_from_slice(&word.to_be_bytes());
    }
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
    for word in [TYPE_A, CLASS_IN] {
        buf.extend_from_slice(&word.to_be_bytes());
    }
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
    let mut out = [0u8; HEADER_LEN];
    out[0..2].copy_from_slice(&id.to_be_bytes());
    out[2..4].copy_from_slice(&response_flags(rd, false, ResponseCode::FormErr).to_be_bytes());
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

    fn raw_pkt(id: u16, qd: u16, body: &[u8]) -> Vec<u8> {
        let mut buf = Vec::new();
        write_header(&mut buf, id, FLAG_RD, qd, 0);
        buf.extend_from_slice(body);
        buf
    }

    #[test]
    fn parses_standard_query_edns0_and_encodes_responses() {
        let mut pkt = encode_query(0x1234, "Nas.Warren.Internal", TYPE_A);
        pkt[10..12].copy_from_slice(&1u16.to_be_bytes());
        pkt.extend_from_slice(&[0x00, 0x00, 0x29, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
        let ParseResult::Query(q) = parse_query(&pkt) else { panic!("expected valid query") };
        assert_eq!(
            (q.id, q.rd, q.qname.as_str(), q.qtype, q.qclass),
            (0x1234, true, "nas.warren.internal", TYPE_A, CLASS_IN)
        );

        let resp = encode_a_response(&q, Ipv4Addr::new(10, 77, 0, 2), INTERNAL_TTL);
        let flags = read_u16(&resp, 2).unwrap();
        assert_eq!(read_u16(&resp, 0), Some(0x1234));
        assert_eq!(flags & (FLAG_QR | FLAG_AA | FLAG_RD | FLAG_RA | 0x000F), FLAG_QR | FLAG_AA | FLAG_RD | FLAG_RA);
        assert_eq!((read_u16(&resp, 4), read_u16(&resp, 6), read_u16(&resp, 10)), (Some(1), Some(1), Some(0)));
        assert_eq!(&resp[resp.len() - 4..], &[10, 77, 0, 2]);

        let ParseResult::Query(q6) = parse_query(&encode_query(0x5555, "nas.warren.internal", TYPE_AAAA)) else {
            panic!()
        };
        for (rcode, aa) in [
            (ResponseCode::NoError, true),
            (ResponseCode::NxDomain, true),
            (ResponseCode::ServFail, false),
            (ResponseCode::Refused, false),
        ] {
            let r = encode_empty_response(&q6, rcode, aa);
            let f = read_u16(&r, 2).unwrap();
            assert_eq!(
                (read_u16(&r, 0), f & 0x000F, (f & FLAG_AA) != 0, read_u16(&r, 4), read_u16(&r, 6)),
                (Some(0x5555), u16::from(rcode as u8), aa, Some(1), Some(0))
            );
            assert!(is_valid_upstream_reply(&encode_query(0x5555, "nas.warren.internal", TYPE_AAAA), &r));
            assert!(!is_valid_upstream_reply(&encode_query(0x5556, "nas.warren.internal", TYPE_AAAA), &r));
        }

        let fe = encode_formerr(0x7777, false);
        let f = read_u16(&fe, 2).unwrap();
        assert_eq!(
            (read_u16(&fe, 0), f & 0x000F, f & FLAG_RD, read_u16(&fe, 4)),
            (Some(0x7777), u16::from(ResponseCode::FormErr as u8), 0, Some(0))
        );
    }

    #[test]
    fn parses_compressed_qname_and_rejects_cycles_and_malformed_packets() {
        assert_eq!(parse_query(&[0; 11]), ParseResult::Ignore);
        let mut resp = encode_query(0x9999, "a.test", TYPE_A);
        resp[2] |= 0x80;
        assert_eq!(parse_query(&resp), ParseResult::Ignore);

        let pkt = encode_query(0x2222, "host.warren.internal", TYPE_A);
        assert_eq!(parse_query(&pkt[..pkt.len() - 1]), ParseResult::FormErr { id: 0x2222, rd: true });
        for (id, qd, body) in [
            (0xABCD, 0, &[][..]),
            (0x3333, 1, &[0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01][..]),
            (0x3334, 1, &[0xC0, 0x0E, 0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01][..]),
            (0x3335, 1, &[0x41, b'a', 0x00, 0x00, 0x01, 0x00, 0x01][..]),
            (0x3336, 1, &[0x03, b'a', b'.', b'b', 0x00, 0x00, 0x01, 0x00, 0x01][..]),
        ] {
            assert_eq!(parse_query(&raw_pkt(id, qd, body)), ParseResult::FormErr { id, rd: true });
        }

        let compressed =
            raw_pkt(0x4444, 1, &[3, b'a', b'p', b'p', 0xC0, 22, 0x00, 0x01, 0x00, 0x01, 4, b'c', b'o', b'r', b'p', 0]);
        let ParseResult::Query(q) = parse_query(&compressed) else { panic!("expected compressed query") };
        assert_eq!((q.qname.as_str(), q.qtype), ("app.corp", TYPE_A));
    }
}
