//! Original signed external Runner FD inheritance boundary (development).
//!
//! Core launches a fresh process with `close_fds=True`, no `pass_fds`,
//! stdin=private WASM pipe, stdout=/dev/null and supervised stderr. Check
//! those invariants independently in the Runner BEFORE reading guest WASM.
//! This is an admission check, not a proof of future fd safety or a
//! substitute for mandatory namespace/cgroup/landlock isolation.
use wasmtime::{Error, Result};

pub fn require_clean_inherited_fds() -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        // Reading /proc/self/fd temporarily opens one *self-owned* directory
        // fd; collect entries and DROP that iterator BEFORE testing whether
        // any non-stdio descriptor is still open. No untrusted guest code has
        // executed yet and this Runner uses Tokio's current-thread runtime.
        let mut observed = Vec::new();
        let directory = std::fs::read_dir("/proc/self/fd")
            .map_err(|_| Error::msg("signed Runner cannot audit inherited descriptors"))?;
        for entry in directory {
            let entry = entry
                .map_err(|_| Error::msg("signed Runner descriptor audit unavailable"))?;
            if observed.len() >= 256 {
                return Err(Error::msg("signed Runner inherited descriptor budget exceeded"));
            }
            let name = entry.file_name();
            let fd: libc::c_int = name.to_str()
                .ok_or_else(|| Error::msg("signed Runner unexpected descriptor entry"))?
                .parse()
                .map_err(|_| Error::msg("signed Runner invalid descriptor entry"))?;
            if fd < 0 {
                return Err(Error::msg("signed Runner invalid descriptor number"));
            }
            observed.push(fd);
        }
        // Exactly the three Core-supervised stdio endpoints must remain
        // present; allowing fd 3+ could expose secrets, sockets or a
        // pre-created io_uring ring outside the syscall policy.
        for fd in 0..=2 {
            if unsafe {libc::fcntl(fd, libc::F_GETFD)} < 0 {
                return Err(Error::msg("signed Runner stdio descriptor missing"));
            }
        }
        for fd in observed {
            if fd <= 2 { continue; }
            if unsafe {libc::fcntl(fd, libc::F_GETFD)} >= 0 {
                return Err(Error::msg("signed Runner inherited unsafe descriptor"));
            }
            if std::io::Error::last_os_error().raw_os_error() != Some(libc::EBADF) {
                return Err(Error::msg("signed Runner descriptor audit failed closed"));
            }
        }
        Ok(())
    }
    #[cfg(not(target_os = "linux"))]
    {
        Err(Error::msg("signed descriptor audit requires Linux /proc"))
    }
}

/// The persistent Core's fixed fixture Runner has no stdin WASM upload,
/// stdout response or stderr sink. All three are independently required
/// to be the original /dev/null character device, before confinement.
pub fn require_null_stdio() -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::{FileTypeExt, MetadataExt};
        let null = std::fs::metadata("/dev/null")
            .map_err(|_| Error::msg("original Runner null device unavailable"))?;
        if !null.file_type().is_char_device() {
            return Err(Error::msg("original Runner null device invalid"));
        }
        for fd in 0..=2 {
            let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
            if unsafe {libc::fstat(fd,st.as_mut_ptr())} != 0 {
                return Err(Error::msg("original Runner stdio audit refused"));
            }
            let st=unsafe {st.assume_init()};
            if st.st_mode & libc::S_IFMT != libc::S_IFCHR || st.st_rdev as u64 != null.rdev() {
                return Err(Error::msg("original Runner inherited non-null stdio"));
            }
        }
        Ok(())
    }
    #[cfg(not(target_os = "linux"))]
    { Err(Error::msg("original Runner requires Linux null descriptor proof")) }
}
