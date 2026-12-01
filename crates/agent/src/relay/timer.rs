//! Wake the UDP worker at lease expiry, including immediately after sleep.

use super::Lease;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

pub(super) struct Timer(OwnedFd);

impl AsRawFd for Timer {
    fn as_raw_fd(&self) -> std::os::fd::RawFd {
        self.0.as_raw_fd()
    }
}

impl Timer {
    pub fn open() -> io::Result<Self> {
        #[cfg(target_os = "linux")]
        // SAFETY: timerfd_create takes only a clock identifier and flags.
        let fd = unsafe { libc::timerfd_create(libc::CLOCK_BOOTTIME, libc::TFD_CLOEXEC | libc::TFD_NONBLOCK) };
        #[cfg(target_os = "macos")]
        // SAFETY: kqueue takes no arguments.
        let fd = unsafe { libc::kqueue() };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: the successful call returned a new descriptor owned by this process.
        let timer = Self(unsafe { OwnedFd::from_raw_fd(fd) });
        #[cfg(target_os = "macos")]
        // SAFETY: the descriptor is live and F_SETFD takes an integer flag.
        if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(timer)
    }

    #[cfg(target_os = "linux")]
    pub fn arm(&self, lease: Lease) -> io::Result<()> {
        let deadline = lease.0.unwrap_or_default();
        let value = libc::itimerspec {
            it_interval: libc::timespec { tv_sec: 0, tv_nsec: 0 },
            it_value: libc::timespec {
                tv_sec: deadline.as_secs().try_into().map_err(io::Error::other)?,
                tv_nsec: deadline.subsec_nanos().cast_signed().into(),
            },
        };
        // SAFETY: the descriptor is a timerfd, value is initialized and no previous setting is requested.
        if unsafe {
            libc::timerfd_settime(self.as_raw_fd(), libc::TFD_TIMER_ABSTIME, &raw const value, std::ptr::null_mut())
        } < 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    #[cfg(target_os = "macos")]
    pub fn arm(&self, lease: Lease) -> io::Result<()> {
        let change = libc::kevent {
            ident: 1,
            filter: libc::EVFILT_TIMER,
            flags: libc::EV_ADD | libc::EV_ONESHOT,
            fflags: libc::NOTE_NSECONDS | libc::NOTE_MACH_CONTINUOUS_TIME,
            data: lease.remaining().as_nanos().max(1).try_into().map_err(io::Error::other)?,
            udata: std::ptr::null_mut(),
        };
        // SAFETY: change is one initialized event. No events are read during registration.
        if unsafe { libc::kevent(self.as_raw_fd(), &raw const change, 1, std::ptr::null_mut(), 0, std::ptr::null()) }
            < 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    pub fn consume(&self) {
        #[cfg(target_os = "linux")]
        {
            let mut count = 0u64;
            // SAFETY: read writes at most one u64 to count. The descriptor is nonblocking.
            unsafe { libc::read(self.as_raw_fd(), (&raw mut count).cast(), size_of::<u64>()) };
        }
        #[cfg(target_os = "macos")]
        {
            let mut event = std::mem::MaybeUninit::uninit();
            let timeout = libc::timespec { tv_sec: 0, tv_nsec: 0 };
            // SAFETY: one writable event slot is supplied and the zero timeout prevents blocking.
            unsafe { libc::kevent(self.as_raw_fd(), std::ptr::null(), 0, event.as_mut_ptr(), 1, &raw const timeout) };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn rearmed_deadline_wakes_the_socket_poll_once() {
        let timer = Timer::open().unwrap();
        timer.arm(Lease::from_poll_start()).unwrap();
        timer.arm(Lease::for_duration(Duration::from_millis(20))).unwrap();
        let mut event = libc::pollfd { fd: timer.as_raw_fd(), events: libc::POLLIN, revents: 0 };
        // SAFETY: event references the live timer and is writable for both polls.
        assert_eq!(unsafe { libc::poll(&raw mut event, 1, 2000) }, 1);
        assert_eq!(event.revents, libc::POLLIN);
        timer.consume();
        // SAFETY: event remains a writable single-entry descriptor array.
        assert_eq!(unsafe { libc::poll(&raw mut event, 1, 0) }, 0);
    }
}
