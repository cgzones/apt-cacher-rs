//! statx(2) for what `std` does not expose: mount IDs, and birth times on
//! targets where `std::fs::Metadata` carries none.

use std::fs::Metadata;
use std::io;
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::fs::MetadataExt as _;
use std::path::Path;
use std::time::{Duration, SystemTime};

use nix::fcntl::{AT_FDCWD, AtFlags};
use nix::sys::stat::makedev;
use nix::{NixPath, errno::Errno, libc};

/// The result's `stx_mask` tells which of the fields in `mask` the kernel
/// filled in. Retried when interrupted.
pub(crate) fn statx<P: ?Sized + NixPath>(
    dir: BorrowedFd<'_>,
    path: &P,
    flags: AtFlags,
    mask: libc::c_uint,
) -> nix::Result<libc::statx> {
    use std::os::fd::AsRawFd as _;

    path.with_nix_path(|path| {
        let mut stat = std::mem::MaybeUninit::<libc::statx>::zeroed();
        loop {
            // SAFETY: the C string lives through the call and stat points to a
            // writable statx-sized buffer. A successful call fills the result.
            let result = unsafe {
                libc::statx(
                    dir.as_raw_fd(),
                    path.as_ptr(),
                    flags.bits(),
                    mask,
                    stat.as_mut_ptr(),
                )
            };
            match Errno::result(result) {
                Ok(_zero) => break,
                Err(Errno::EINTR) => {}
                Err(err) => return Err(err),
            }
        }
        // SAFETY: the buffer was zero-initialized and statx succeeded.
        Ok(unsafe { stat.assume_init() })
    })?
}

/// The birth time of the open `file`, whose stat is `metadata`.
///
/// `std` stats with statx(2) on glibc only; elsewhere `Metadata::created`
/// always fails and the birth time costs a syscall of its own. Every reader
/// goes through here or [`birth_time_at`]: a 304 may only move a cached
/// file's mtime if the content date is read from the birth time everywhere.
#[expect(clippy::disallowed_methods, reason = "glibc only")]
pub(crate) fn birth_time(file: impl AsFd, metadata: &Metadata) -> io::Result<SystemTime> {
    if cfg!(target_env = "gnu") {
        metadata.created()
    } else {
        statx_birth_time(file.as_fd())
    }
}

/// [`birth_time`] of the file whose `lstat` by `path` is `metadata`.
#[expect(clippy::disallowed_methods, reason = "glibc only")]
pub(crate) fn birth_time_at(path: &Path, metadata: &Metadata) -> io::Result<SystemTime> {
    if cfg!(target_env = "gnu") {
        metadata.created()
    } else {
        statx_birth_time_at(path, metadata)
    }
}

fn statx_birth_time(file: BorrowedFd<'_>) -> io::Result<SystemTime> {
    let stat = statx(file, "", AtFlags::AT_EMPTY_PATH, libc::STATX_BTIME)?;
    birth_time_of(&stat)
}

/// `NotFound` if `path` no longer names the inode `metadata` describes: a rename
/// keeps the birth time, so the replacement's can be older.
fn statx_birth_time_at(path: &Path, metadata: &Metadata) -> io::Result<SystemTime> {
    let stat = statx(
        AT_FDCWD,
        path,
        AtFlags::AT_SYMLINK_NOFOLLOW,
        libc::STATX_BTIME | libc::STATX_INO,
    )?;
    let dev = makedev(stat.stx_dev_major.into(), stat.stx_dev_minor.into());
    if (dev, stat.stx_ino) != (metadata.dev(), metadata.ino()) {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "replaced since it was inspected",
        ));
    }
    birth_time_of(&stat)
}

fn birth_time_of(stat: &libc::statx) -> io::Result<SystemTime> {
    // Also how musl's emulation for a kernel without statx(2) answers.
    if stat.stx_mask & libc::STATX_BTIME == 0 {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "the filesystem or kernel provides no birth time",
        ));
    }
    system_time(stat.stx_btime.tv_sec, stat.stx_btime.tv_nsec)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "birth time out of range"))
}

fn system_time(secs: i64, nanos: u32) -> Option<SystemTime> {
    let whole = Duration::from_secs(secs.unsigned_abs());
    let base = if secs < 0 {
        SystemTime::UNIX_EPOCH.checked_sub(whole)
    } else {
        SystemTime::UNIX_EPOCH.checked_add(whole)
    };
    base?.checked_add(Duration::from_nanos(nanos.into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Fails on musl if the birth time is read through `Metadata::created`.
    #[test]
    fn birth_time_is_read_wherever_the_filesystem_has_one() {
        let file = tempfile::NamedTempFile::new().expect("create temp file");
        let metadata = file.as_file().metadata().expect("stat");
        let by_fd = birth_time(file.as_file(), &metadata).ok();
        assert_eq!(by_fd, birth_time_at(file.path(), &metadata).ok());

        // stat(1) is independent of both `std` and this module. It prints 0
        // for no birth time; BusyBox knows no `%W` and prints no number.
        let output = std::process::Command::new("stat")
            .args(["-c", "%W"])
            .arg(file.path())
            .output()
            .expect("run stat(1)");
        assert!(output.status.success(), "stat(1) failed: {output:?}");
        if let Ok(secs) = String::from_utf8_lossy(&output.stdout).trim().parse() {
            let by_fd = by_fd.map(|t| t.duration_since(SystemTime::UNIX_EPOCH).unwrap());
            assert_eq!(by_fd.map_or(0, |since| since.as_secs()), secs);
        }
    }

    /// Runs the non-glibc path on glibc too, against `std`'s own statx.
    #[cfg(target_env = "gnu")]
    #[test]
    #[expect(clippy::disallowed_methods, reason = "glibc only")]
    fn statx_birth_time_matches_std() {
        let file = tempfile::NamedTempFile::new().expect("create temp file");
        let metadata = file.as_file().metadata().expect("stat");
        let created = metadata.created().ok();
        assert_eq!(statx_birth_time(file.as_file().as_fd()).ok(), created);
        assert_eq!(statx_birth_time_at(file.path(), &metadata).ok(), created);
    }

    #[test]
    fn a_replaced_file_lends_no_birth_time() {
        let listed = tempfile::NamedTempFile::new().expect("create temp file");
        let metadata = listed.as_file().metadata().expect("stat");
        let other = tempfile::NamedTempFile::new().expect("create temp file");
        std::fs::rename(other.path(), listed.path()).expect("replace");
        let err = statx_birth_time_at(listed.path(), &metadata).expect_err("another inode");
        assert_eq!(err.kind(), io::ErrorKind::NotFound, "{err}");
    }

    #[test]
    fn a_birth_time_before_the_epoch_keeps_its_nanoseconds() {
        assert_eq!(
            system_time(-2, 500_000_000),
            SystemTime::UNIX_EPOCH.checked_sub(Duration::from_millis(1500))
        );
        assert_eq!(
            system_time(2, 1),
            SystemTime::UNIX_EPOCH.checked_add(Duration::new(2, 1))
        );
        assert_eq!(system_time(i64::MAX, u32::MAX), None);
    }
}
