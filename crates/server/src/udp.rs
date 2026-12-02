//! Keep the destination address of each registration. On a multihomed VPS the
//! default source address on the route back to a NAT can differ from the
//! address the NAT allowed. Linux packet info supplies that address per send.

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
#[cfg(target_os = "linux")]
use std::net::{Ipv6Addr, SocketAddrV6};
#[cfg(target_os = "linux")]
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::time::Duration;
#[cfg(target_os = "linux")]
use tokio::io::Interest;
use tokio::net::UdpSocket;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct DatagramPath {
    pub(crate) remote: SocketAddr,
    pub(crate) local: IpAddr,
}

pub(crate) async fn next_datagram(socket: &UdpSocket, buf: &mut [u8], transport: &str) -> (usize, DatagramPath) {
    loop {
        match receive(socket, buf).await {
            Ok(datagram) => return datagram,
            Err(error) => {
                tracing::warn!(%error, transport, "UDP receive failed");
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

// These are sizes of concrete kernel socket structs, checked at compile time.
#[cfg(target_os = "linux")]
const fn socklen<T>() -> libc::socklen_t {
    const {
        assert!(size_of::<T>() <= libc::socklen_t::MAX as usize);
    }
    #[expect(clippy::cast_possible_truncation, reason = "the const assertion bounds each instantiation")]
    {
        size_of::<T>() as libc::socklen_t
    }
}

// Ancillary buffers are small fixed arrays; u16 widens losslessly to both
// glibc's usize and musl's socklen_t (u32) msg_controllen field.
#[cfg(target_os = "linux")]
const fn controllen<T>(_: &T) -> u16 {
    const {
        assert!(size_of::<T>() <= u16::MAX as usize);
    }
    #[expect(clippy::cast_possible_truncation, reason = "the const assertion bounds each instantiation")]
    {
        size_of::<T>() as u16
    }
}

#[cfg(target_os = "linux")]
fn option(s: &impl AsRawFd, level: i32, name: i32, value: libc::c_int) -> io::Result<()> {
    // SAFETY: all options used below take one int and s owns a live socket.
    let result =
        unsafe { libc::setsockopt(s.as_raw_fd(), level, name, (&raw const value).cast(), socklen::<libc::c_int>()) };
    if result < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
}

#[cfg(target_os = "linux")]
fn dual_stack(port: u16) -> io::Result<std::net::UdpSocket> {
    // SAFETY: socket takes integer constants and returns a fresh descriptor on success.
    let raw = unsafe { libc::socket(libc::AF_INET6, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: this is the unique owner of the newly created socket.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    option(&fd, libc::IPPROTO_IPV6, libc::IPV6_V6ONLY, 0)?;
    // SAFETY: all-zero initializes the wildcard address and all padding.
    let mut addr: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
    addr.sin6_family = libc::sa_family_t::try_from(libc::AF_INET6).unwrap_or_default();
    addr.sin6_port = port.to_be();
    // SAFETY: addr is a complete initialized IPv6 address for the duration of bind.
    if unsafe { libc::bind(fd.as_raw_fd(), (&raw const addr).cast(), socklen::<libc::sockaddr_in6>()) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(fd.into())
}

#[cfg(target_os = "linux")]
pub(crate) fn bind(port: u16) -> io::Result<UdpSocket> {
    let s = match dual_stack(port) {
        Err(e)
            if matches!(e.raw_os_error(), Some(libc::EAFNOSUPPORT | libc::EADDRNOTAVAIL | libc::EPROTONOSUPPORT)) =>
        {
            std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, port))?
        }
        result => result?,
    };
    option(&s, libc::IPPROTO_IP, libc::IP_PKTINFO, 1)?;
    if s.local_addr()?.is_ipv6() {
        option(&s, libc::IPPROTO_IPV6, libc::IPV6_RECVPKTINFO, 1)?;
    }
    s.set_nonblocking(true)?;
    UdpSocket::from_std(s)
}

#[cfg(target_os = "linux")]
async fn receive(s: &UdpSocket, buf: &mut [u8]) -> io::Result<(usize, DatagramPath)> {
    s.async_io(Interest::READABLE, || {
        let mut iov = libc::iovec { iov_base: buf.as_mut_ptr().cast(), iov_len: buf.len() };
        let mut ancillary = [0usize; 16];
        // SAFETY: all-zero is a valid initial sockaddr_storage and msghdr.
        let (mut addr, mut msg): (libc::sockaddr_storage, libc::msghdr) = unsafe { std::mem::zeroed() };
        msg.msg_name = (&raw mut addr).cast();
        msg.msg_namelen = socklen::<libc::sockaddr_storage>();
        msg.msg_iov = &raw mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = ancillary.as_mut_ptr().cast();
        msg.msg_controllen = controllen(&ancillary).into();
        // SAFETY: all the above buffers remain live and writable for recvmsg.
        let n = unsafe { libc::recvmsg(s.as_raw_fd(), &raw mut msg, 0) };
        let n = usize::try_from(n).map_err(|_| io::Error::last_os_error())?;
        let remote = match i32::from(addr.ss_family) {
            libc::AF_INET => {
                // SAFETY: the kernel filled an AF_INET address in aligned storage.
                let a = unsafe { *(&raw const addr).cast::<libc::sockaddr_in>() };
                SocketAddr::from((Ipv4Addr::from(a.sin_addr.s_addr.to_ne_bytes()), u16::from_be(a.sin_port)))
            }
            libc::AF_INET6 => {
                // SAFETY: the kernel filled an AF_INET6 address in aligned storage.
                let a = unsafe { *(&raw const addr).cast::<libc::sockaddr_in6>() };
                SocketAddr::V6(SocketAddrV6::new(
                    a.sin6_addr.s6_addr.into(),
                    u16::from_be(a.sin6_port),
                    0,
                    a.sin6_scope_id,
                ))
            }
            _ => return Err(io::Error::other("unexpected relay address family")),
        };
        // SAFETY: recvmsg populated this aligned control buffer. Walk kernel
        // headers with the CMSG accessors and read only matching packet-info types.
        unsafe {
            let mut c = libc::CMSG_FIRSTHDR(&raw const msg);
            while !c.is_null() {
                let info = libc::CMSG_DATA(c);
                let local = match ((*c).cmsg_level, (*c).cmsg_type) {
                    (libc::IPPROTO_IP, libc::IP_PKTINFO) => Some(IpAddr::V4(Ipv4Addr::from(
                        (*info.cast::<libc::in_pktinfo>()).ipi_addr.s_addr.to_ne_bytes(),
                    ))),
                    (libc::IPPROTO_IPV6, libc::IPV6_PKTINFO) => Some(
                        IpAddr::V6(Ipv6Addr::from((*info.cast::<libc::in6_pktinfo>()).ipi6_addr.s6_addr))
                            .to_canonical(),
                    ),
                    _ => None,
                };
                if let Some(local) = local {
                    return Ok((n, DatagramPath { remote, local }));
                }
                c = libc::CMSG_NXTHDR(&raw const msg, c);
            }
        }
        Err(io::Error::other("missing relay destination address"))
    })
    .await
}

#[cfg(target_os = "linux")]
pub(crate) fn send(s: &UdpSocket, p: DatagramPath, bytes: &[u8]) {
    // SAFETY: all-zero is a valid initial value for these kernel socket structs.
    let (mut addr, mut msg): (libc::sockaddr_storage, libc::msghdr) = unsafe { std::mem::zeroed() };
    let mut control = [0usize; 8];
    let mut iov = libc::iovec { iov_base: bytes.as_ptr().cast_mut().cast(), iov_len: bytes.len() };
    msg.msg_name = (&raw mut addr).cast();
    msg.msg_iov = &raw mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.as_mut_ptr().cast();
    msg.msg_controllen = controllen(&control).into();
    // SAFETY: sockaddr_storage fits either address, control is cmsghdr-aligned
    // and fits one in6_pktinfo or in_pktinfo. sendmsg only reads these buffers.
    unsafe {
        match p.remote {
            SocketAddr::V4(a) => {
                let sa = &mut *(&raw mut addr).cast::<libc::sockaddr_in>();
                sa.sin_family = libc::sa_family_t::try_from(libc::AF_INET).unwrap_or_default();
                sa.sin_port = a.port().to_be();
                sa.sin_addr.s_addr = u32::from_ne_bytes(a.ip().octets());
                msg.msg_namelen = socklen::<libc::sockaddr_in>();
            }
            SocketAddr::V6(a) => {
                let sa = &mut *(&raw mut addr).cast::<libc::sockaddr_in6>();
                sa.sin6_family = libc::sa_family_t::try_from(libc::AF_INET6).unwrap_or_default();
                sa.sin6_port = a.port().to_be();
                sa.sin6_addr.s6_addr = a.ip().octets();
                sa.sin6_scope_id = a.scope_id();
                msg.msg_namelen = socklen::<libc::sockaddr_in6>();
            }
        }
        let c = libc::CMSG_FIRSTHDR(&raw const msg);
        let len = match p.local {
            IpAddr::V4(ip) => {
                (*c).cmsg_level = libc::IPPROTO_IP;
                (*c).cmsg_type = libc::IP_PKTINFO;
                let info = libc::CMSG_DATA(c).cast::<libc::in_pktinfo>();
                (*info).ipi_spec_dst.s_addr = u32::from_ne_bytes(ip.octets());
                socklen::<libc::in_pktinfo>()
            }
            IpAddr::V6(ip) => {
                (*c).cmsg_level = libc::IPPROTO_IPV6;
                (*c).cmsg_type = libc::IPV6_PKTINFO;
                (*libc::CMSG_DATA(c).cast::<libc::in6_pktinfo>()).ipi6_addr.s6_addr = ip.octets();
                socklen::<libc::in6_pktinfo>()
            }
        };
        (*c).cmsg_len = libc::CMSG_LEN(len) as _;
        msg.msg_controllen = libc::CMSG_SPACE(len) as _;
        libc::sendmsg(s.as_raw_fd(), &raw const msg, libc::MSG_DONTWAIT);
    }
}

// Tunnel backends are Linux-only. The portable transport also supports local
// control-plane and relay tests on other development platforms.
#[cfg(not(target_os = "linux"))]
pub(crate) fn bind(port: u16) -> io::Result<UdpSocket> {
    let socket = std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, port))?;
    socket.set_nonblocking(true)?;
    UdpSocket::from_std(socket)
}

#[cfg(not(target_os = "linux"))]
async fn receive(socket: &UdpSocket, buf: &mut [u8]) -> io::Result<(usize, DatagramPath)> {
    socket.recv_from(buf).await.map(|(n, remote)| (n, DatagramPath { remote, local: Ipv4Addr::UNSPECIFIED.into() }))
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn send(socket: &UdpSocket, path: DatagramPath, buf: &[u8]) {
    let _ = socket.try_send_to(buf, path.remote);
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[tokio::test]
    async fn receive_error_backs_off_then_recovers() {
        let server = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let target = server.local_addr().unwrap();
        let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        client.send_to(b"missing pktinfo", target).await.unwrap();
        server.readable().await.unwrap();
        let mut buf = [0; 32];
        let started = tokio::time::Instant::now();
        let n = {
            let receive = next_datagram(&server, &mut buf, "relay");
            tokio::pin!(receive);
            tokio::select! {
                biased;
                _ = &mut receive => panic!("a packet without destination information was accepted"),
                () = std::future::ready(()) => {}
            }
            option(&server, libc::IPPROTO_IP, libc::IP_PKTINFO, 1).unwrap();
            client.send_to(b"recovered", target).await.unwrap();
            tokio::time::timeout(Duration::from_secs(2), receive).await.unwrap().0
        };
        assert!(started.elapsed() >= Duration::from_millis(100));
        assert_eq!(&buf[..n], b"recovered");
    }

    #[tokio::test]
    async fn replies_from_each_original_destination_on_one_port() {
        let server = bind(0).unwrap();
        let port = server.local_addr().unwrap().port();
        let mut targets = vec![IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2))];
        if server.local_addr().unwrap().is_ipv6() {
            targets.push(Ipv6Addr::LOCALHOST.into());
        }
        for target in targets {
            let client = UdpSocket::bind((target, 0)).await.unwrap();
            client.send_to(b"request", (target, port)).await.unwrap();
            let mut buf = [0; 16];
            let (n, path) = receive(&server, &mut buf).await.unwrap();
            assert_eq!(path.local, target);
            send(&server, path, &buf[..n]);
            let (n, from) = tokio::time::timeout(std::time::Duration::from_secs(2), client.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert_eq!((&buf[..n], from), (b"request".as_slice(), SocketAddr::new(target, port)));
        }
    }
}
