//! Optional Linux Landlock filesystem policy for signed external Wasmtime.
//!
//! The trusted Core, not the plugin, chooses whether this restrictive host
//! process filesystem policy is required. No guest-side WASI filesystem is
//! exposed. We allow only the already Core-owned private Unix IPC directory
//! for socket creation/removal; all other path-based file reads/writes/exec
//! are denied. NOT a mount namespace, chroot or protection against inherited
//! pre-opened file descriptors.
//!
//! Requires Landlock ABI >= 3 to deny TRUNCATE and REFER; kernel absence is
//! fatal when the Core explicitly requested this mode.
use std::path::Path;
use wasmtime::{Error, Result};

fn requested(value: Option<&str>) -> Result<bool> {
    match value {
        None => Ok(false),
        Some("1") => Ok(true),
        _ => Err(Error::msg("unrecognized Core Landlock filesystem policy")),
    }
}

#[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
mod native {
    use super::*;
    use std::os::fd::RawFd;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    // Upstream Linux uapi/linux/landlock.h. The Linux native syscall table
    // uses 444/445/446 on both x86_64 and aarch64.
    const LL_CREATE: libc::c_long = 444;
    const LL_ADD_RULE: libc::c_long = 445;
    const LL_RESTRICT: libc::c_long = 446;
    const LL_RULE_PATH_BENEATH: libc::c_int = 1;
    const LL_CREATE_VERSION: u32 = 1;

    const EXECUTE: u64 = 1 << 0;
    const WRITE_FILE: u64 = 1 << 1;
    const READ_FILE: u64 = 1 << 2;
    const READ_DIR: u64 = 1 << 3;
    const REMOVE_DIR: u64 = 1 << 4;
    const REMOVE_FILE: u64 = 1 << 5;
    const MAKE_CHAR: u64 = 1 << 6;
    const MAKE_DIR: u64 = 1 << 7;
    const MAKE_REG: u64 = 1 << 8;
    const MAKE_SOCK: u64 = 1 << 9;
    const MAKE_FIFO: u64 = 1 << 10;
    const MAKE_BLOCK: u64 = 1 << 11;
    const MAKE_SYM: u64 = 1 << 12;
    const REFER: u64 = 1 << 13;
    const TRUNCATE: u64 = 1 << 14;
    const IOCTL_DEV: u64 = 1 << 15;

    #[repr(C)]
    struct RulesetAttr { handled_access_fs: u64 }
    #[repr(C)]
    struct PathBeneathAttr {
        allowed_access: u64,
        parent_fd: libc::c_int,
        reserved: u32,
    }

    struct Fd(RawFd);
    impl Drop for Fd {
        fn drop(&mut self) {
            if self.0 >= 0 { unsafe {libc::close(self.0)}; }
        }
    }
    fn kernel_err(context: &'static str) -> Error {
        Error::msg(format!("{context}: {}",std::io::Error::last_os_error()))
    }
    fn rights(abi: u32) -> Result<u64> {
        if abi < 3 {
            return Err(Error::msg(
                "signed filesystem confinement needs Landlock ABI >= 3",
            ));
        }
        let base = EXECUTE | WRITE_FILE | READ_FILE | READ_DIR
            | REMOVE_DIR | REMOVE_FILE | MAKE_CHAR | MAKE_DIR | MAKE_REG
            | MAKE_SOCK | MAKE_FIFO | MAKE_BLOCK | MAKE_SYM | REFER | TRUNCATE;
        Ok(base | if abi >= 5 { IOCTL_DEV } else { 0 })
    }

    pub(super) fn enforce(socket_path: &Path) -> Result<()> {
        if unsafe {libc::getuid()} == 0 || unsafe {libc::geteuid()} == 0 {
            return Err(Error::msg("signed Landlock requires original nonroot UID"));
        }
        let parent = socket_path.parent()
            .ok_or_else(|| Error::msg("signed Unix IPC path needs parent"))?;
        if !socket_path.is_absolute() || !parent.is_absolute() {
            return Err(Error::msg("signed filesystem confinement path must be absolute"));
        }
        // Reconfirm the exact Core-selected directory; reject all symlink
        // ancestors and public directories, even if a signed archive points
        // at a different location. The path is not a guest-controlled input.
        let meta = std::fs::symlink_metadata(parent)
            .map_err(|_| Error::msg("signed IPC directory unavailable"))?;
        if !meta.file_type().is_dir() || meta.uid() != unsafe {libc::geteuid()}
            || meta.permissions().mode() & 0o777 != 0o700
            || std::fs::canonicalize(parent)? != parent
        {
            return Err(Error::msg("Landlock requires private nonsymlink 0700 IPC dir"));
        }

        // Landlock is installed after Core's explicit PR_SET_NO_NEW_PRIVS,
        // checked again here rather than assuming a caller sequence.
        if unsafe {libc::prctl(libc::PR_GET_NO_NEW_PRIVS,0,0,0,0)} != 1 {
            return Err(Error::msg("signed Landlock requires no_new_privs"));
        }
        let abi = unsafe {libc::syscall(LL_CREATE,std::ptr::null::<u8>(),0_usize,LL_CREATE_VERSION)};
        if abi < 0 { return Err(kernel_err("kernel Landlock unavailable")); }
        let handled = rights(abi as u32)?;
        let attr = RulesetAttr {handled_access_fs:handled};
        let ruleset = Fd(unsafe {
            libc::syscall(
                LL_CREATE,&attr as *const RulesetAttr,
                std::mem::size_of::<RulesetAttr>(),0_u32,
            ) as RawFd
        });
        if ruleset.0 < 0 { return Err(kernel_err("cannot create signed Landlock ruleset")); }

        use std::os::unix::ffi::OsStrExt;
        let cpath = std::ffi::CString::new(parent.as_os_str().as_bytes())
            .map_err(|_| Error::msg("NUL in Core IPC directory"))?;
        // O_PATH prevents opening a writable or readable directory stream;
        // the inode is pinned for Landlock despite later path replacement.
        let dir = Fd(unsafe {
            libc::open(cpath.as_ptr(),
                       libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        });
        if dir.0 < 0 { return Err(kernel_err("cannot pin signed IPC directory")); }
        let beneath = PathBeneathAttr {
            // Only UNIX socket creation, its eventual cleanup and directory
            // enumeration. No reading/writing/creating regular files.
            allowed_access:READ_DIR | MAKE_SOCK | REMOVE_FILE,
            parent_fd:dir.0,reserved:0,
        };
        let rc = unsafe {
            libc::syscall(
                LL_ADD_RULE,ruleset.0,LL_RULE_PATH_BENEATH,
                &beneath as *const PathBeneathAttr,0_u32,
            )
        };
        if rc != 0 { return Err(kernel_err("cannot add signed IPC Landlock exception")); }
        let rc = unsafe {libc::syscall(LL_RESTRICT,ruleset.0,0_u32)};
        if rc != 0 { return Err(kernel_err("kernel refused signed filesystem confinement")); }
        Ok(())
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        #[test]
        fn landlock_never_omits_truncate_or_refer_and_handles_dev_ioctl_when_supported() {
            assert!(rights(1).is_err());
            assert!(rights(2).is_err());
            let v3=rights(3).unwrap();
            assert!(v3 & TRUNCATE != 0 && v3 & REFER != 0);
            assert!(v3 & READ_FILE != 0 && v3 & WRITE_FILE != 0);
            assert_eq!(v3 & IOCTL_DEV,0);
            assert_ne!(rights(5).unwrap() & IOCTL_DEV,0);
        }
    }
}

pub fn enforce_if_requested(socket_path: &Path) -> Result<bool> {
    let value = match std::env::var("POSTMASTER_V10_REQUIRE_LANDLOCK") {
        Ok(v) => Some(v),
        Err(std::env::VarError::NotPresent) => None,
        Err(_) => return Err(Error::msg("non-UTF8 signed Landlock policy")),
    };
    if !requested(value.as_deref())? { return Ok(false); }
    #[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        native::enforce(socket_path)?;
        Ok(true)
    }
    #[cfg(not(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64"))))]
    { let _ = socket_path; Err(Error::msg("signed Landlock needs supported Linux architecture")) }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_opt_in_required() {
        assert!(!requested(None).unwrap());
        assert!(requested(Some("1")).unwrap());
        for v in ["", "0", "true", "on", "yes"] {
            assert!(requested(Some(v)).is_err());
        }
    }
}
