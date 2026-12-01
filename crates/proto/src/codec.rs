//! Minimal base32, base64 and hex codecs.

const STD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

const BASE32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

// Encode a stream of bytes as fixed-width symbols, with a zero-filled final symbol.
fn encode(input: &[u8], alphabet: &[u8], width: u32, capacity: usize) -> String {
    let mut out = String::with_capacity(capacity);
    let mask = (1_u16 << width) - 1;
    let (mut buffer, mut bits) = (0_u16, 0);
    for &byte in input {
        buffer = (buffer << 8) | u16::from(byte);
        bits += 8;
        while bits >= width {
            bits -= width;
            out.push(char::from(alphabet[usize::from((buffer >> bits) & mask)]));
        }
    }
    if bits > 0 {
        out.push(char::from(alphabet[usize::from((buffer << (width - bits)) & mask)]));
    }
    out
}

// Return the value of the unused trailing bits. Base64 requires zeros, while
// authenticator secrets have historically ignored those bits.
fn decode(symbols: impl Iterator<Item = u8>, alphabet: &[u8], width: u32, capacity: usize) -> Option<(Vec<u8>, u16)> {
    let mut out = Vec::with_capacity(capacity);
    let (mut buffer, mut bits) = (0_u16, 0);
    for symbol in symbols {
        let digit = u16::try_from(alphabet.iter().position(|&s| s == symbol)?).ok()?;
        buffer = (buffer << width) | digit;
        bits += width;
        if bits >= 8 {
            bits -= 8;
            out.push((buffer >> bits).to_le_bytes()[0]);
            buffer &= (1 << bits) - 1;
        }
    }
    Some((out, buffer))
}

fn decode64(input: &str, alphabet: &[u8; 64]) -> Option<Vec<u8>> {
    let data = input.trim_end_matches('=');
    let padding = input.len() - data.len();
    if data.len() % 4 == 1 || (padding > 0 && (padding > 2 || !input.len().is_multiple_of(4))) {
        return None;
    }
    let (bytes, tail) = decode(data.bytes(), alphabet, 6, data.len() * 3 / 4)?;
    (tail == 0).then_some(bytes)
}

/// RFC 4648 base32 without padding, as authenticator apps expect.
#[must_use]
pub fn base32_encode(data: &[u8]) -> String {
    encode(data, BASE32, 5, 0)
}

/// Decodes base32, ignoring ASCII case, spaces, padding and unused tail bits.
#[must_use]
pub fn base32_decode(input: &str) -> Option<Vec<u8>> {
    let symbols = input.bytes().filter(|&b| b != b' ' && b != b'=').map(|b| b.to_ascii_uppercase());
    decode(symbols, BASE32, 5, 0).map(|(bytes, _)| bytes)
}

/// Standard base64 with padding.
#[must_use]
pub fn b64_encode(input: &[u8]) -> String {
    let mut out = encode(input, STD, 6, input.len().div_ceil(3) * 4);
    out.extend(std::iter::repeat_n('=', out.len().next_multiple_of(4) - out.len()));
    out
}

/// Decodes standard base64; padding is optional. `None` on invalid or non-canonical input.
#[must_use]
pub fn b64_decode(input: &str) -> Option<Vec<u8>> {
    decode64(input, STD)
}

/// URL-safe base64 without padding.
#[must_use]
pub fn b64url_encode(input: &[u8]) -> String {
    encode(input, URL, 6, input.len().div_ceil(3) * 4)
}

/// Decodes URL-safe base64. `None` on invalid or non-canonical input.
#[must_use]
pub fn b64url_decode(input: &str) -> Option<Vec<u8>> {
    decode64(input, URL)
}

/// Encodes a 32-byte WireGuard key the way `wg(8)` prints it.
#[must_use]
pub fn encode_key(key: &[u8; 32]) -> String {
    b64_encode(key)
}

/// Decodes a key printed by [`encode_key`].
#[must_use]
pub fn decode_key(s: &str) -> Option<[u8; 32]> {
    if s.len() != 44 {
        return None;
    }
    b64_decode(s)?.try_into().ok()
}

/// Lowercase hex.
#[must_use]
pub fn hex_encode(input: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(input.len() * 2);
    for b in input {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 15) as usize] as char);
    }
    s
}

/// Decodes hex of either case. `None` on odd length or a non-hex digit.
#[must_use]
pub fn hex_decode(s: &str) -> Option<Vec<u8>> {
    // from_str_radix alone would also accept a sign, e.g. "+f".
    if !s.len().is_multiple_of(2) || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok()).collect()
}

/// Constant-time comparison for MACs and secrets.
#[must_use]
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    subtle::ConstantTimeEq::ct_eq(a, b).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn optional_padding_matches_the_final_quantum() {
        for bytes in [&b""[..], b"a", b"ab", b"abc", b"abcd"] {
            let encoded = b64_encode(bytes);
            let bare = encoded.trim_end_matches('=');
            for count in 0..=4 {
                let input = format!("{bare}{}", "=".repeat(count));
                let expected = (count == 0 || input == encoded).then_some(bytes);
                assert_eq!(b64_decode(&input).as_deref(), expected, "{input:?}");
                assert_eq!(b64url_decode(&input).as_deref(), expected, "{input:?}");
            }
        }
    }

    #[test]
    fn base64_matches_rfc4648_vectors() {
        let cases = [("", ""), ("f", "Zg=="), ("fo", "Zm8="), ("foo", "Zm9v"), ("foobar", "Zm9vYmFy")];
        for (plain, enc) in cases {
            assert_eq!(b64_encode(plain.as_bytes()), enc);
            assert_eq!(b64_decode(enc).unwrap(), plain.as_bytes());
        }
        assert_eq!(b64url_encode(&[0xfb, 0xff]), "-_8");
        assert_eq!(b64url_decode("-_8").unwrap(), vec![0xfb, 0xff]);
        assert!(b64_decode("Zh==").is_none(), "non-canonical trailing bits");
        assert!(b64_decode("Z").is_none());
        assert!(b64_decode("Zm9v!").is_none());
    }

    #[test]
    fn keys_and_hex() {
        let key = [0xabu8; 32];
        let enc = encode_key(&key);
        assert_eq!(enc.len(), 44);
        assert_eq!(decode_key(&enc), Some(key));
        assert_eq!(decode_key("short"), None);
        assert_eq!(hex_encode(&[0, 15, 255]), "000fff");
        assert_eq!(hex_decode("000fff"), Some(vec![0, 15, 255]));
        assert_eq!(hex_decode("0g"), None);
        assert_eq!(hex_decode("+f"), None, "no signs");
        assert!(ct_eq(b"abc", b"abc") && !ct_eq(b"abc", b"abd") && !ct_eq(b"a", b"ab"));
    }
}
