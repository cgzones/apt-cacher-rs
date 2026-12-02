//! Cache-filesystem access primitives: symlink-refusing opens and stats,
//! and the per-file kernel hints (readahead, volatile mtime touch) that every
//! serve path applies. An async caller holds an open cache file as a
//! [`CacheFile`], which exposes the descriptor only and is converted for
//! body I/O.
//!
//! The `*nofollow*_options()` helpers are the clippy `disallowed-methods`
//! blessed construction sites for [`NoFollowOptions`]. Its private options
//! cannot be extracted or have their `custom_flags` overwritten, so every
//! open through these options refuses a symlink at the final component.

use std::{
    os::fd::{AsFd, AsRawFd, BorrowedFd, RawFd},
    path::Path,
};

use tracing::error;

use crate::transfer_error::CacheError;
use crate::volatile_metrics::Renewal;
use crate::{
    error::ErrorReport, log_once::Logged, log_value::LogPathExt as _, metrics, warn_once_or_debug,
};

/// File options whose `O_NOFOLLOW` flag cannot be cleared by a caller.
/// Deliberately exposes neither `custom_flags`, `Deref` nor a conversion to
/// raw options: adding an unrelated flag must not silently allow symlinks.
#[derive(Debug)]
pub(crate) struct NoFollowOptions(std::fs::OpenOptions);

impl NoFollowOptions {
    fn new(flags: nix::libc::c_int) -> Self {
        use std::os::unix::fs::OpenOptionsExt as _;

        #[expect(
            clippy::disallowed_methods,
            reason = "single blessed construction site"
        )]
        let mut options = std::fs::OpenOptions::new();
        options.custom_flags(nix::libc::O_NOFOLLOW | flags);
        Self(options)
    }

    pub(crate) fn read(&mut self, read: bool) -> &mut Self {
        self.0.read(read);
        self
    }

    pub(crate) fn write(&mut self, write: bool) -> &mut Self {
        self.0.write(write);
        self
    }

    pub(crate) fn append(&mut self, append: bool) -> &mut Self {
        self.0.append(append);
        self
    }

    pub(crate) fn truncate(&mut self, truncate: bool) -> &mut Self {
        self.0.truncate(truncate);
        self
    }

    pub(crate) fn create(&mut self, create: bool) -> &mut Self {
        self.0.create(create);
        self
    }

    pub(crate) fn create_new(&mut self, create_new: bool) -> &mut Self {
        self.0.create_new(create_new);
        self
    }

    pub(crate) fn mode(&mut self, mode: u32) -> &mut Self {
        use std::os::unix::fs::OpenOptionsExt as _;

        self.0.mode(mode);
        self
    }

    pub(crate) fn open(&self, path: impl AsRef<Path>) -> std::io::Result<std::fs::File> {
        self.0.open(path)
    }
}

/// An open cache file owned by an async task, which hands out only its
/// descriptor.
///
/// Deliberately implements none of `Read`/`Write`/`Seek` and offers no
/// borrow of the inner file, so no body I/O can run on a runtime worker by
/// accident. Use [`Self::into_tokio`] for async I/O, or [`Self::into_std`] to
/// hand the file to blocking jobs.
///
/// Holding one permits no inline syscall by itself. Each operation on the
/// descriptor states its own requirement: xattr access and
/// [`touch_volatile_mtime`] can wait on the filesystem and belong in the
/// caller's `block_in_place` section (`xattr_helpers`' module doc).
#[derive(Debug)]
pub(crate) struct CacheFile(std::fs::File);

impl CacheFile {
    /// Open a cache file for reading on the calling thread, for a cache hit.
    ///
    /// Through [`tokio::fs`] the `openat` is a blocking-pool round trip on
    /// every hit, where the call itself resolves a hot dentry in about a
    /// microsecond. `block_in_place` would not save the handoff: it moves
    /// the worker's core to another thread through the same blocking pool.
    /// `O_NONBLOCK` keeps a FIFO planted at the path from blocking the
    /// worker in `open`; [`Self::into_regular`] rejects every non-regular
    /// file afterwards.
    pub(crate) fn open_read_inline(path: &Path) -> std::io::Result<Self> {
        nofollow_nonblock_options().read(true).open(path).map(Self)
    }

    /// [`Self::open_read_inline`] on a blocking thread, for a path that is
    /// not known to be hot; `None` if the file is missing.
    ///
    /// Counts any other failed open and leaves reporting to the caller. A
    /// job cancelled by runtime shutdown is an error that counts nothing: no
    /// file operation failed.
    pub(crate) async fn open_read(path: &Path) -> std::io::Result<Option<Self>> {
        let path = path.to_owned();
        match tokio::task::spawn_blocking(move || Self::open_read_inline(&path)).await? {
            Ok(file) => Ok(Some(file)),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(err) => {
                count_cache_failure(&err);
                Err(err)
            }
        }
    }

    #[must_use]
    pub(crate) fn into_tokio(self) -> tokio::fs::File {
        tokio::fs::File::from_std(self.0)
    }

    /// Only for handing the file to blocking jobs: the conversion itself does
    /// no I/O, but nothing stops the result from blocking a runtime worker.
    #[must_use]
    pub(crate) fn into_std(self) -> std::fs::File {
        self.0
    }
}

impl From<std::fs::File> for CacheFile {
    fn from(file: std::fs::File) -> Self {
        Self(file)
    }
}

impl From<std::os::fd::OwnedFd> for CacheFile {
    fn from(fd: std::os::fd::OwnedFd) -> Self {
        Self(fd.into())
    }
}

impl AsFd for CacheFile {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.0.as_fd()
    }
}

impl AsRawFd for CacheFile {
    fn as_raw_fd(&self) -> RawFd {
        self.0.as_raw_fd()
    }
}

impl xattr::FileExt for CacheFile {}

pub(crate) fn nofollow_options() -> NoFollowOptions {
    NoFollowOptions::new(0)
}

/// [`nofollow_options`] plus `O_NONBLOCK`, for opening a cache path that may
/// have been replaced by a non-regular file since it was last stat'd.
///
/// `open(O_RDONLY)` on a FIFO with no writer blocks indefinitely, which on a
/// blocking-pool thread strands that thread for the life of the process; the
/// same applies to some character devices. `O_NONBLOCK` is inert for regular
/// files, so the expected case is unaffected and the caller can reject anything
/// else after `fstat`. Use this instead of pre-stat'ing the path: an lstat only
/// narrows the race, it does not close it.
pub(crate) fn nofollow_nonblock_options() -> NoFollowOptions {
    NoFollowOptions::new(nix::libc::O_NONBLOCK)
}

/// Whether a failed syscall on a cache path failed because something other
/// than a regular file sits there: a symlink `O_NOFOLLOW` refused (`ELOOP`),
/// a directory opened for writing or read as a file (`EISDIR`), or a socket
/// (`ENXIO`).
///
/// Decided on the raw errno, so it must see the syscall's own error: a
/// wrapper built with `io::Error::new` answers `None` from `raw_os_error`.
#[must_use]
pub(crate) fn is_non_regular_errno(err: &std::io::Error) -> bool {
    matches!(
        err.raw_os_error(),
        Some(nix::libc::ELOOP | nix::libc::EISDIR | nix::libc::ENXIO)
    )
}

pub(crate) fn count_cache_failure(err: &std::io::Error) {
    if is_non_regular_errno(err) {
        metrics::CACHE_NON_REGULAR.increment();
    } else {
        metrics::CACHE_IO_FAILURE.increment();
    }
}

/// Marker for a cache-file access that failed and was already logged, with
/// the matching `CACHE_IO_FAILURE` / `CACHE_NON_REGULAR` bump. Callers only
/// map it to their transport's 500 - never log it a second time; the carried
/// [`Logged`] is the proof.
#[derive(Debug)]
pub(crate) struct CacheAccessFailure(pub(crate) Logged);

/// Inspect the open inode through std's birth-time-aware stat. Volatile
/// entries with a birth time use it for the content date and mtime for freshness.
/// Counts failures and leaves reporting to the caller.
pub(crate) fn regular_file_metadata_typed(
    file: &CacheFile,
    path: &Path,
    operation: &'static str,
) -> Result<std::fs::Metadata, CacheError> {
    regular_metadata_blocking(&file.0, path, operation)
}

/// [`regular_file_metadata_typed`] for a blocking job's own file.
pub(crate) fn regular_metadata_blocking(
    file: &std::fs::File,
    path: &Path,
    operation: &'static str,
) -> Result<std::fs::Metadata, CacheError> {
    // A signal delivered mid-`statx` is not a cache anomaly: retry it here so
    // no caller has to carry an EINTR arm of its own.
    let metadata = loop {
        match file.metadata() {
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => {}
            other => break other,
        }
    };
    match metadata {
        Ok(md) if md.file_type().is_file() => Ok(md),
        Ok(_) => {
            metrics::CACHE_NON_REGULAR.increment();
            Err(CacheError::invalid(
                operation,
                format!("{} is not a regular file", path.log_path()),
            ))
        }
        Err(err) => Err(CacheError::counted_io(operation, path, err)),
    }
}

/// An open cache file that passed the regular-file check, with the stat that
/// proved it: what a serve path reads its size and dates from. The metadata
/// is the open inode's at that moment; a file still being written is stat'ed
/// again for its size ([`regular_file_metadata_typed`]).
#[derive(Debug)]
pub(crate) struct RegularCacheFile {
    file: CacheFile,
    metadata: std::fs::Metadata,
}

impl RegularCacheFile {
    #[must_use]
    pub(crate) fn file(&self) -> &CacheFile {
        &self.file
    }

    #[must_use]
    pub(crate) fn metadata(&self) -> &std::fs::Metadata {
        &self.metadata
    }

    #[must_use]
    pub(crate) fn into_tokio(self) -> tokio::fs::File {
        self.file.into_tokio()
    }
}

impl CacheFile {
    /// Stat the open inode and refuse anything but a regular file. Counts
    /// the failure and leaves reporting to the caller.
    pub(crate) fn into_regular_typed(
        self,
        path: &Path,
        operation: &'static str,
    ) -> Result<RegularCacheFile, CacheError> {
        let metadata = regular_file_metadata_typed(&self, path, operation)?;
        Ok(RegularCacheFile {
            file: self,
            metadata,
        })
    }

    /// [`Self::into_regular_typed`] for callers that return an
    /// already-logged cache failure.
    pub(crate) fn into_regular(self, path: &Path) -> Result<RegularCacheFile, CacheAccessFailure> {
        self.into_regular_typed(path, "inspect cache file")
            .map_err(|err| {
                CacheAccessFailure(Logged::error(format_args!(
                    "Cache access failed; refusing to serve the file:  {}",
                    ErrorReport(&err)
                )))
            })
    }
}

/// Renew a volatile inode with birth time. The caller owns the blocking
/// section and preserves mtime on filesystems where it dates the content.
pub(crate) fn touch_volatile_mtime(file: &CacheFile, display_path: &Path) -> Renewal {
    use nix::sys::{stat::futimens, time::TimeSpec};
    match futimens(file, &TimeSpec::UTIME_OMIT, &TimeSpec::UTIME_NOW) {
        Ok(()) => Renewal::Renewed,
        Err(err) => {
            metrics::CACHE_IO_FAILURE.increment();
            error!(
                "Failed to update the modification time of {}; its volatile freshness window is not reset:  {}",
                display_path.log_path(),
                ErrorReport(&err)
            );
            Renewal::Failed
        }
    }
}

/// Transfers below this size don't get a readahead hint: the kernel's
/// default readahead window (128 KiB) already covers them, so the
/// `posix_fadvise` syscall would be pure per-request overhead — hot small
/// index files are the dominant request class.
const SEQUENTIAL_HINT_MIN_SIZE: u64 = 256 * 1024;

/// Hint to the kernel that `file` will be read sequentially from start to end,
/// so the page-cache readahead window can grow more aggressively.
/// `transfer_size` is the number of bytes about to be read (`u64::MAX` when
/// unknown, e.g. a still-growing download); small transfers skip the syscall.
/// Failure is non-fatal.
pub(crate) fn hint_sequential_read(file: impl AsFd, transfer_size: u64, display_path: &Path) {
    use nix::fcntl::{PosixFadviseAdvice, posix_fadvise};

    if transfer_size < SEQUENTIAL_HINT_MIN_SIZE {
        return;
    }

    // Avoid using `tokio::task::block_in_place`, since no real I/O is involved.
    // SEQUENTIAL only (not NOREUSE): a cache proxy wants the pages retained for
    // reuse across clients, which NOREUSE would drop after this read.
    if let Err(errno) = posix_fadvise(file, 0, 0, PosixFadviseAdvice::POSIX_FADV_SEQUENTIAL) {
        warn_once_or_debug!(
            "Failed to hint sequential reads via posix_fadvise(2) for {}; falling back to the kernel's default readahead:  {}",
            display_path.log_path(),
            ErrorReport(&errno)
        );
    }
}

/// Tell the kernel the pages of `file` are no longer needed, after a full
/// read that was not on behalf of a client.
///
/// Cleanup hashes its way through the whole cache on a schedule; without
/// this, one pass streams every file through the page cache and evicts the
/// hot serving set. Deliberately NOT used at commit time, where the file was
/// just written and may be served within milliseconds. Failure is non-fatal.
pub(crate) fn release_page_cache(file: impl AsFd, display_path: &Path) {
    use nix::fcntl::{PosixFadviseAdvice, posix_fadvise};

    // Offset 0, length 0: the whole file, per posix_fadvise(2).
    if let Err(errno) = posix_fadvise(file, 0, 0, PosixFadviseAdvice::POSIX_FADV_DONTNEED) {
        warn_once_or_debug!(
            "Failed to release the page cache via posix_fadvise(2) for {}; the cleanup pass keeps its pages resident:  {}",
            display_path.log_path(),
            ErrorReport(&errno)
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Returns the path of a symlink to a regular file, both under `dir`.
    fn planted_symlink(dir: &Path) -> std::path::PathBuf {
        let target = dir.join("target");
        std::fs::write(&target, b"x").expect("write target");
        let link = dir.join("link");
        std::os::unix::fs::symlink(&target, &link).expect("symlink");
        link
    }

    #[test]
    fn nofollow_options_refuse_a_symlink_with_eloop() {
        let dir = tempfile::tempdir().expect("tempdir");
        let link = planted_symlink(dir.path());

        for mut options in [nofollow_options(), nofollow_nonblock_options()] {
            let err = options
                .read(true)
                .open(&link)
                .expect_err("O_NOFOLLOW must refuse a symlink at the final component");
            // `ErrorKind::FilesystemLoop` is nightly-only, so every caller
            // matching a refused symlink compares the raw errno instead.
            assert_eq!(
                err.raw_os_error(),
                Some(nix::libc::ELOOP),
                "a refused symlink is recognized by ELOOP"
            );
        }
    }

    #[tokio::test]
    async fn open_read_refuses_and_counts_a_symlink() {
        let dir = tempfile::tempdir().expect("tempdir");
        let link = planted_symlink(dir.path());
        let before = metrics::CACHE_NON_REGULAR.get();

        let err = CacheFile::open_read(&link)
            .await
            .expect_err("O_NOFOLLOW must refuse a symlink at the final component");
        assert_eq!(
            err.raw_os_error(),
            Some(nix::libc::ELOOP),
            "a refused symlink is recognized by ELOOP"
        );
        assert_eq!(metrics::CACHE_NON_REGULAR.get(), before + 1);
    }

    #[tokio::test]
    async fn open_read_of_a_missing_file_counts_nothing() {
        let dir = tempfile::tempdir().expect("tempdir");
        let before = metrics::CACHE_IO_FAILURE.get();

        let file = CacheFile::open_read(&dir.path().join("missing")).await;

        assert!(file.expect("a missing file is no error").is_none());
        assert_eq!(metrics::CACHE_IO_FAILURE.get(), before);
    }

    #[test]
    fn open_errnos_of_a_non_regular_entry_count_as_non_regular() {
        let dir = tempfile::tempdir().expect("tempdir");
        let link = planted_symlink(dir.path());
        let symlink_err = nofollow_options()
            .read(true)
            .open(&link)
            .expect_err("refused symlink");
        let dir_err = nofollow_options()
            .write(true)
            .open(dir.path())
            .expect_err("a directory cannot be opened for writing");
        let missing_err = nofollow_options()
            .read(true)
            .open(dir.path().join("missing"))
            .expect_err("missing file");
        assert!(is_non_regular_errno(&symlink_err));
        assert!(is_non_regular_errno(&dir_err));
        assert!(!is_non_regular_errno(&missing_err));
        // A wrapper hides the errno: classify before wrapping.
        assert!(!is_non_regular_errno(&std::io::Error::new(
            symlink_err.kind(),
            "wrapped"
        )));

        let non_regular = metrics::CACHE_NON_REGULAR.get();
        let io_failure = metrics::CACHE_IO_FAILURE.get();
        count_cache_failure(&symlink_err);
        let _counted = CacheError::counted_io("open cache file", &link, dir_err);
        assert_eq!(metrics::CACHE_NON_REGULAR.get(), non_regular + 2);
        assert_eq!(metrics::CACHE_IO_FAILURE.get(), io_failure);
        count_cache_failure(&missing_err);
        assert_eq!(metrics::CACHE_IO_FAILURE.get(), io_failure + 1);
    }

    /// `custom_flags` overwrites rather than ORs, so a stray second call
    /// would silently drop `O_NONBLOCK`.
    #[test]
    fn only_the_nonblock_variant_sets_o_nonblock() {
        use nix::fcntl::{FcntlArg, OFlag, fcntl};
        use std::os::fd::AsFd as _;

        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("regular");
        std::fs::write(&path, b"x").expect("write");

        let flags_of = |file: &std::fs::File| {
            OFlag::from_bits_truncate(fcntl(file.as_fd(), FcntlArg::F_GETFL).expect("F_GETFL"))
        };

        let nonblock = nofollow_nonblock_options()
            .read(true)
            .open(&path)
            .expect("open");
        assert!(
            flags_of(&nonblock).contains(OFlag::O_NONBLOCK),
            "the nonblock variant must keep O_NONBLOCK, got {:?}",
            flags_of(&nonblock)
        );

        let plain = nofollow_options().read(true).open(&path).expect("open");
        assert!(
            !flags_of(&plain).contains(OFlag::O_NONBLOCK),
            "the plain variant sets only O_NOFOLLOW, got {:?}",
            flags_of(&plain)
        );
    }

    #[test]
    fn into_regular_stats_the_open_inode_with_birth_time() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("cached.deb");
        std::fs::write(&path, b"0123456789").expect("write");
        let file = CacheFile::open_read_inline(&path).expect("open");
        let via_path = std::fs::metadata(&path).expect("path stat");
        std::fs::remove_file(&path).expect("unlink open file");

        let cached = file.into_regular(&path).expect("regular file");
        let meta = cached.metadata();

        assert_eq!(meta.len(), 10);
        // Compared against a path-based std stat (the same statx) so the
        // check fails on a regression to fstat(2), which carries no btime,
        // while staying green on a filesystem that reports none.
        assert_eq!(
            meta.created().is_ok(),
            via_path.created().is_ok(),
            "the stat must stay statx-backed; an fstat(2) loses btime"
        );
    }

    #[test]
    fn typed_metadata_rejects_a_fifo_without_waiting_for_a_writer() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("fifo");
        nix::unistd::mkfifo(&path, nix::sys::stat::Mode::S_IRWXU).expect("mkfifo");
        let file = crate::test_support::fifo_read_timeout(&path, async {
            CacheFile::open_read(&path)
                .await
                .expect("open fifo without a writer")
                .expect("fifo exists")
        });
        let before = metrics::CACHE_NON_REGULAR.get();
        let err = regular_file_metadata_typed(&file, &path, "cache file metadata")
            .expect_err("fifo is not regular");
        assert_eq!(metrics::CACHE_NON_REGULAR.get(), before + 1);
        assert!(err.to_string().contains("fifo"), "path in the error: {err}");
    }

    #[test]
    fn into_regular_rejects_a_directory() {
        let dir = tempfile::tempdir().expect("tempdir");
        let file = CacheFile::open_read_inline(dir.path()).expect("open dir");
        let before = metrics::CACHE_NON_REGULAR.get();
        let before_io = metrics::CACHE_IO_FAILURE.get();

        assert!(
            file.into_regular(dir.path()).is_err(),
            "a directory is not a regular file and must be refused"
        );
        assert_eq!(
            metrics::CACHE_NON_REGULAR.get(),
            before + 1,
            "the reporting adapter must not count the failure twice"
        );
        assert_eq!(metrics::CACHE_IO_FAILURE.get(), before_io);
    }

    #[test]
    fn metadata_failure_keeps_path_operation_and_errno_once() {
        use crate::transfer_error::DeliveryFailure;
        let before = metrics::CACHE_IO_FAILURE.get();
        let error = CacheError::counted_io(
            "growing-file metadata",
            Path::new("injected.partial"),
            std::io::Error::from_raw_os_error(nix::libc::EIO),
        );
        let report = ErrorReport(&error).to_string();
        assert_eq!(report.matches("injected.partial").count(), 1, "{report}");
        assert_eq!(
            report.matches("growing-file metadata").count(),
            1,
            "{report}"
        );
        assert_eq!(report.matches("(os error").count(), 1, "{report}");
        assert_eq!(metrics::CACHE_IO_FAILURE.get(), before + 1);
        assert!(!DeliveryFailure::from(error).is_peer_disconnect());
    }

    #[test]
    fn touch_volatile_mtime_reports_the_write_outcome() {
        use nix::{
            fcntl::{OFlag, open},
            sys::stat::Mode,
        };

        let temp = tempfile::NamedTempFile::new().expect("create temp file");
        let path = temp.path();
        let before = metrics::CACHE_IO_FAILURE.get();

        let file = CacheFile::open_read_inline(path).expect("open");
        assert_eq!(touch_volatile_mtime(&file, path), Renewal::Renewed);
        assert_eq!(metrics::CACHE_IO_FAILURE.get(), before);

        // futimens(3) refuses an `O_PATH` descriptor with `EBADF`, whatever
        // the filesystem or the user.
        let path_only = open(path, OFlag::O_PATH | OFlag::O_CLOEXEC, Mode::empty())
            .expect("open a path-only descriptor");
        assert_eq!(
            touch_volatile_mtime(&path_only.into(), path),
            Renewal::Failed
        );
        assert_eq!(metrics::CACHE_IO_FAILURE.get(), before + 1);
    }
}
