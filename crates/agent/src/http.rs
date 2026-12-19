//! Tiny blocking HTTP/1.0 client: one request per connection.
//!
//! Only plain HTTP is spoken: registration is authenticated by MACs and the
//! control channel runs inside the WireGuard tunnel. HTTP/1.0 keeps servers
//! from using chunked encoding; bodies end at `Content-Length` or EOF.

use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

const MAX_RESPONSE: usize = 256 * 1024;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Reads wake up this often to notice a stop signal promptly.
const READ_SLICE: Duration = Duration::from_secs(1);

pub struct Response {
    pub status: u16,
    pub body: String,
}

fn stopped() -> io::Error {
    io::Error::new(io::ErrorKind::Interrupted, "stopping")
}

fn reloading_err() -> io::Error {
    io::Error::new(io::ErrorKind::Interrupted, "reloading")
}

pub fn request(
    addr: &str,
    host: &str,
    method: &str,
    path: &str,
    body: Option<&str>,
    timeout: Duration,
) -> io::Result<Response> {
    let (status, body) = exchange(addr, host, method, path, body, timeout, MAX_RESPONSE, false)?;
    Ok(Response { status, body: String::from_utf8_lossy(&body).into_owned() })
}

pub fn request_poll(addr: &str, host: &str, method: &str, path: &str, timeout: Duration) -> io::Result<Response> {
    let (status, body) = exchange(addr, host, method, path, None, timeout, MAX_RESPONSE, true)?;
    Ok(Response { status, body: String::from_utf8_lossy(&body).into_owned() })
}

#[expect(clippy::too_many_arguments, reason = "internal HTTP/1.0 exchange helper")]
fn exchange(
    addr: &str,
    host: &str,
    method: &str,
    path: &str,
    body: Option<&str>,
    timeout: Duration,
    max: usize,
    interrupt_on_reload: bool,
) -> io::Result<(u16, Vec<u8>)> {
    let addrs: Vec<SocketAddr> = addr.to_socket_addrs()?.collect();
    let mut last = io::Error::new(io::ErrorKind::NotFound, format!("{addr} did not resolve"));
    let mut stream = None;
    for a in addrs {
        if crate::stopping() {
            return Err(stopped());
        }
        if interrupt_on_reload && crate::reloading() {
            return Err(reloading_err());
        }
        match TcpStream::connect_timeout(&a, CONNECT_TIMEOUT) {
            Ok(s) => {
                stream = Some(s);
                break;
            }
            Err(e) => last = e,
        }
    }
    let mut s = stream.ok_or(last)?;
    s.set_write_timeout(Some(Duration::from_secs(10)))?;

    let body = body.unwrap_or("");
    let req = format!(
        "{method} {path} HTTP/1.0\r\nHost: {host}\r\nUser-Agent: warren-agent/{}\r\n\
         Content-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\n\r\n{body}",
        warren_proto::VERSION,
        body.len()
    );
    s.write_all(req.as_bytes())?;

    let deadline = Instant::now() + timeout;
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        if crate::stopping() {
            return Err(stopped());
        }
        if interrupt_on_reload && crate::reloading() {
            return Err(reloading_err());
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "no response in time"));
        }
        s.set_read_timeout(Some(remaining.min(READ_SLICE)))?;
        match s.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if buf.len() > max {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "response too large"));
                }
                if complete(&buf) {
                    break;
                }
            }
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted
                ) => {}
            Err(e) => return Err(e),
        }
    }
    parse(&buf)
}

fn header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|p| p + 4)
}

fn header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines().filter_map(|l| l.split_once(':')).find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.trim())
}

fn content_length(head: &str) -> io::Result<Option<usize>> {
    let Some(value) = header(head, "content-length") else { return Ok(None) };
    if value.bytes().all(|b| b.is_ascii_digit())
        && let Ok(n) = value.parse()
    {
        return Ok(Some(n));
    }
    Err(io::Error::new(io::ErrorKind::InvalidData, "invalid content length"))
}

fn complete(buf: &[u8]) -> bool {
    let Some(end) = header_end(buf) else { return false };
    let head = String::from_utf8_lossy(&buf[..end]);
    match content_length(&head) {
        Ok(length) => length.is_some_and(|n| buf.len() - end >= n),
        Err(_) => true, // Stop reading so parse can report the framing error.
    }
}

/// Parses a complete response; a body shorter than its `Content-Length`
/// (the connection dropped) is an error, never a silently partial config.
fn parse(buf: &[u8]) -> io::Result<(u16, Vec<u8>)> {
    let bad = |m: &str| io::Error::new(io::ErrorKind::InvalidData, m.to_string());
    let end = header_end(buf).ok_or_else(|| bad("incomplete response head"))?;
    let head = String::from_utf8_lossy(&buf[..end]);
    let status = head.split(' ').nth(1).and_then(|s| s.parse().ok()).ok_or_else(|| bad("bad status line"))?;
    if header(&head, "transfer-encoding").is_some() {
        return Err(bad("unsupported transfer encoding"));
    }
    let mut body = &buf[end..];
    if let Some(n) = content_length(&head)? {
        body = body.get(..n).ok_or_else(|| bad("truncated response body"))?;
    }
    Ok((status, body.to_vec()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn response_deadline_applies_while_bytes_are_arriving() {
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        std::thread::scope(|scope| {
            scope.spawn(|| {
                let (mut client, _) = listener.accept().unwrap();
                client.read_exact(&mut [0; 1]).unwrap();
                client.write_all(b"HTTP/1.0 200 OK\r\nContent-Length: 3\r\n\r\n").unwrap();
                for byte in b"abc" {
                    std::thread::sleep(Duration::from_millis(25));
                    if client.write_all(&[*byte]).is_err() {
                        break;
                    }
                }
            });
            let result = exchange(&addr, "localhost", "GET", "/", None, Duration::from_millis(40), MAX_RESPONSE, false);
            assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
        });
    }

    #[test]
    fn an_invalid_declared_length_is_a_framing_error() {
        assert!(parse(b"HTTP/1.0 200 OK\r\nContent-Length: unknown\r\n\r\n").is_err());
        assert_eq!(parse(b"HTTP/1.0 200 OK\r\n\r\nabc").unwrap().1, b"abc");
    }

    #[test]
    fn parses_response() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nX: y\r\n\r\nabcdef";
        assert!(complete(raw));
        assert_eq!(parse(raw).unwrap(), (200, b"abc".to_vec()));
        assert!(!complete(b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nabc"));
        assert!(parse(b"garbage").is_err());
        assert!(parse(b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nabc").is_err(), "truncated");
        assert!(parse(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc").is_err());
        assert_eq!(parse(b"HTTP/1.0 304 Not Modified\r\n\r\n").unwrap().0, 304);
    }
}
