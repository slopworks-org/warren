//! Small helpers: randomness, hashing, time, encodings.

use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::time::{SystemTime, UNIX_EPOCH};
use warren_proto::codec::b64url_encode;

/// Seconds since the Unix epoch.
#[must_use]
pub fn now() -> i64 {
    unix(SystemTime::now())
}

/// Converts a `SystemTime` to Unix seconds, clamping times before 1970 to 0.
#[must_use]
pub fn unix(t: SystemTime) -> i64 {
    t.duration_since(UNIX_EPOCH).ok().and_then(|d| i64::try_from(d.as_secs()).ok()).unwrap_or(0)
}

/// Fills an array from the OS CSPRNG.
///
/// # Panics
/// Never in practice: `getrandom` fails only when the OS has no entropy
/// source at all, and then nothing secure can run, so the process aborts.
#[expect(clippy::panic, reason = "running without an OS RNG would compromise every secret")]
#[must_use]
pub fn random<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    if let Err(e) = getrandom::getrandom(&mut b) {
        panic!("the operating system's random number generator failed: {e}");
    }
    b
}

/// A random URL-safe token with 256 bits of entropy.
#[must_use]
pub fn token() -> String {
    b64url_encode(&random::<32>())
}

pub use warren_proto::asset_sha256 as sha256_hex;

/// HMAC-SHA256 of `parts` joined by `|`.
///
/// # Panics
/// Never: HMAC accepts keys of any length.
#[expect(clippy::expect_used, reason = "HMAC accepts keys of any length, so new_from_slice cannot fail")]
#[must_use]
pub fn hmac(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut m = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("HMAC takes any key length");
    for (i, p) in parts.iter().enumerate() {
        if i > 0 {
            m.update(b"|");
        }
        m.update(p);
    }
    m.finalize().into_bytes().into()
}

pub use warren_proto::codec::{base32_decode, base32_encode};
pub use warren_proto::fnv64;

/// Escapes text for HTML element content and attribute values.
#[must_use]
pub fn html_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base32_rfc4648() {
        assert_eq!(base32_encode(b"foobar"), "MZXW6YTBOI");
        assert_eq!(base32_decode("mzxw6ytboi======").unwrap(), b"foobar");
        assert_eq!(base32_decode("1"), None);
        let r = random::<20>();
        assert_eq!(base32_decode(&base32_encode(&r)).unwrap(), r);
    }

    #[test]
    fn misc() {
        assert_eq!(html_escape("<a href=\"x\">&'"), "&lt;a href=&quot;x&quot;&gt;&amp;&#39;");
        assert_ne!(token(), token());
        assert_eq!(sha256_hex(b"abc").len(), 64);
        assert_ne!(fnv64(b"a"), fnv64(b"b"));
        assert_ne!(hmac(b"k", &[b"a", b"b"]), hmac(b"k", &[b"ab"]));
    }
}
