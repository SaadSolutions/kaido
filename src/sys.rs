//! OS-level helpers: open-file limits and socket error classification.

use std::io;
use std::time::Duration;

/// Raise the soft open-file limit toward `want` (unix only) and return the
/// limit now in force. Each in-flight probe holds one socket, so this caps
/// the useful concurrency. Returns `None` where there is no such limit.
#[cfg(unix)]
pub fn raise_fd_limit(want: u64) -> Option<u64> {
    // SAFETY: getrlimit/setrlimit only read/write the struct we pass.
    unsafe {
        let mut lim: libc::rlimit = std::mem::zeroed();
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) != 0 {
            return None;
        }
        let current = lim.rlim_cur as u64;
        if current >= want {
            return Some(current);
        }
        let hard = lim.rlim_max as u64;
        // macOS refuses values above OPEN_MAX (10240) even with an unlimited hard cap.
        for target in [want.min(hard), 10_240u64.min(hard)] {
            if target <= current {
                continue;
            }
            let mut new = lim;
            new.rlim_cur = target as libc::rlim_t;
            if libc::setrlimit(libc::RLIMIT_NOFILE, &new) == 0 {
                return Some(target);
            }
        }
        Some(current)
    }
}

#[cfg(not(unix))]
pub fn raise_fd_limit(_want: u64) -> Option<u64> {
    None
}

/// True when a socket call failed because *this machine* ran out of sockets,
/// file descriptors or buffers. Such failures say nothing about the target and
/// must be retried rather than recorded as "filtered".
pub fn is_local_exhaustion(e: &io::Error) -> bool {
    let Some(code) = e.raw_os_error() else { return false };
    #[cfg(unix)]
    {
        code == libc::EMFILE
            || code == libc::ENFILE
            || code == libc::ENOBUFS
            || code == libc::EADDRNOTAVAIL
            || code == libc::EAGAIN
    }
    #[cfg(windows)]
    {
        // WSAEMFILE, WSAENOBUFS, WSAEADDRNOTAVAIL
        code == 10024 || code == 10055 || code == 10049
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = code;
        false
    }
}

/// Backoff between retries after local resource exhaustion.
pub fn exhaustion_backoff(attempt: u32) -> Duration {
    Duration::from_millis(50u64 << attempt.min(5))
}

/// Number of attempts before giving up on local exhaustion.
pub const EXHAUSTION_RETRIES: u32 = 6;
