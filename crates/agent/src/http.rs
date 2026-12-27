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

fn check_interrupt(interrupt_on_reload: bool) -> io::Result<()> {
    if crate::stopping() {
        Err(io::Error::new(io::ErrorKind::Interrupted, "stopping"))
    } else if interrupt_on_reload && crate::reloading() {
        Err(io::Error::new(io::ErrorKind::Interrupted, "reloading"))
    } else {
        Ok(())
    }
}

/// Applies Linux `SO_MARK` (`fwmark`) to an open socket file descriptor; no-op on other OSes.
#[cfg(target_os = "linux")]
pub fn set_so_mark(fd: std::os::fd::RawFd, mark: u32) -> io::Result<()> {
    let len = libc::socklen_t::try_from(std::mem::size_of::<u32>()).unwrap_or(4);
    // SAFETY: `mark` is a valid `u32` and `len` matches `size_of::<u32>()`.
    let ret = unsafe { libc::setsockopt(fd, libc::SOL_SOCKET, libc::SO_MARK, std::ptr::from_ref(&mark).cast(), len) };
    if ret == 0 { Ok(()) } else { Err(io::Error::last_os_error()) }
}

#[cfg(not(target_os = "linux"))]
#[expect(clippy::unnecessary_wraps, reason = "matches Linux SO_MARK helper signature")]
pub fn set_so_mark(_fd: std::os::fd::RawFd, _mark: u32) -> io::Result<()> {
    Ok(())
}

pub fn request_with_fwmark(
    addr: &str,
    host: &str,
    method: &str,
    path: &str,
    body: Option<&str>,
    timeout: Duration,
    fwmark: u32,
) -> io::Result<Response> {
    let (status, body) = exchange(addr, host, method, path, body, timeout, MAX_RESPONSE, false, fwmark)?;
    Ok(Response { status, body: String::from_utf8_lossy(&body).into_owned() })
}

pub fn request_poll(addr: &str, host: &str, method: &str, path: &str, timeout: Duration) -> io::Result<Response> {
    let (status, body) = exchange(addr, host, method, path, None, timeout, MAX_RESPONSE, true, 0)?;
    Ok(Response { status, body: String::from_utf8_lossy(&body).into_owned() })
}

#[cfg(target_os = "linux")]
fn connect_with_fwmark(addr: SocketAddr, timeout: Duration, fwmark: u32) -> io::Result<TcpStream> {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    let family = if addr.is_ipv4() { libc::AF_INET } else { libc::AF_INET6 };
    // SAFETY: `socket` has no memory-safety preconditions.
    let raw = unsafe { libc::socket(family, libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC, 0) };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw` is a freshly created descriptor owned solely by `fd`.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    set_so_mark(fd.as_raw_fd(), fwmark)?;

    let connect_res = match addr {
        SocketAddr::V4(v4) => {
            let sin = libc::sockaddr_in {
                sin_family: libc::sa_family_t::try_from(libc::AF_INET).unwrap_or_default(),
                sin_port: v4.port().to_be(),
                sin_addr: libc::in_addr { s_addr: u32::from(*v4.ip()).to_be() },
                sin_zero: [0; 8],
            };
            let len = libc::socklen_t::try_from(std::mem::size_of::<libc::sockaddr_in>()).unwrap_or_default();
            // SAFETY: `sin` is a valid initialized `sockaddr_in` and `len` matches its size.
            unsafe { libc::connect(fd.as_raw_fd(), std::ptr::from_ref(&sin).cast(), len) }
        }
        SocketAddr::V6(v6) => {
            let sin6 = libc::sockaddr_in6 {
                sin6_family: libc::sa_family_t::try_from(libc::AF_INET6).unwrap_or_default(),
                sin6_port: v6.port().to_be(),
                sin6_flowinfo: v6.flowinfo().to_be(),
                sin6_addr: libc::in6_addr { s6_addr: v6.ip().octets() },
                sin6_scope_id: v6.scope_id(),
            };
            let len = libc::socklen_t::try_from(std::mem::size_of::<libc::sockaddr_in6>()).unwrap_or_default();
            // SAFETY: `sin6` is a valid initialized `sockaddr_in6` and `len` matches its size.
            unsafe { libc::connect(fd.as_raw_fd(), std::ptr::from_ref(&sin6).cast(), len) }
        }
    };
    if connect_res < 0 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::EINPROGRESS) {
            return Err(err);
        }
        let deadline = Instant::now() + timeout;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(io::Error::new(io::ErrorKind::TimedOut, "connection timed out"));
            }
            let wait_ms = libc::c_int::try_from(remaining.as_millis().clamp(1, i32::MAX as u128)).unwrap_or(i32::MAX);
            let mut pfd = libc::pollfd { fd: fd.as_raw_fd(), events: libc::POLLOUT, revents: 0 };
            // SAFETY: `pfd` points to a single initialized `pollfd`.
            let ready = unsafe { libc::poll(&raw mut pfd, 1, wait_ms) };
            if ready < 0 {
                let poll_err = io::Error::last_os_error();
                if poll_err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(poll_err);
            }
            if ready == 0 {
                return Err(io::Error::new(io::ErrorKind::TimedOut, "connection timed out"));
            }
            break;
        }
        let mut so_err: libc::c_int = 0;
        let mut err_len = libc::socklen_t::try_from(std::mem::size_of::<libc::c_int>()).unwrap_or(4);
        // SAFETY: `so_err` and `err_len` are writable for the duration of `getsockopt`.
        let r = unsafe {
            libc::getsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_ERROR,
                std::ptr::from_mut(&mut so_err).cast(),
                &raw mut err_len,
            )
        };
        if r != 0 {
            return Err(io::Error::last_os_error());
        }
        if so_err != 0 {
            return Err(io::Error::from_raw_os_error(so_err));
        }
    }

    // Restore blocking mode so the returned TcpStream matches TcpStream::connect_timeout.
    // SAFETY: `fcntl(F_GETFL)` and `fcntl(F_SETFL)` operate on our owned live descriptor.
    let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFL) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: clearing `O_NONBLOCK` on our owned descriptor has no memory-safety preconditions.
    if unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, flags & !libc::O_NONBLOCK) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(TcpStream::from(fd))
}

fn connect_tcp(addr: SocketAddr, timeout: Duration, fwmark: u32) -> io::Result<TcpStream> {
    #[cfg(target_os = "linux")]
    if fwmark != 0 {
        return connect_with_fwmark(addr, timeout, fwmark);
    }
    #[cfg(not(target_os = "linux"))]
    let _ = fwmark;
    TcpStream::connect_timeout(&addr, timeout)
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
    fwmark: u32,
) -> io::Result<(u16, Vec<u8>)> {
    let addrs: Vec<SocketAddr> = addr.to_socket_addrs()?.collect();
    let mut last = io::Error::new(io::ErrorKind::NotFound, format!("{addr} did not resolve"));
    let mut stream = None;
    for a in addrs {
        check_interrupt(interrupt_on_reload)?;
        match connect_tcp(a, CONNECT_TIMEOUT, fwmark) {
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
        check_interrupt(interrupt_on_reload)?;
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
            let result =
                exchange(&addr, "localhost", "GET", "/", None, Duration::from_millis(40), MAX_RESPONSE, false, 0);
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

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "requires CAP_NET_ADMIN for SO_MARK"]
    fn connect_with_fwmark_sets_so_mark_before_connect() {
        use std::os::fd::AsRawFd;

        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = std::thread::spawn(move || {
            let (_s, _) = listener.accept().unwrap();
        });
        let stream = connect_with_fwmark(addr, Duration::from_secs(2), 0x0020_0000).unwrap();
        let mut mark: u32 = 0;
        let mut len = libc::socklen_t::try_from(std::mem::size_of::<u32>()).unwrap();
        // SAFETY: `mark` and `len` are valid writable buffers for getsockopt.
        let ret = unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_MARK,
                std::ptr::from_mut(&mut mark).cast(),
                &raw mut len,
            )
        };
        assert_eq!(ret, 0);
        assert_eq!(mark, 0x0020_0000);
        drop(stream);
        handle.join().unwrap();
    }
}
