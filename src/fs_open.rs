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
    sync::{Arc, OnceLock},
    time::SystemTime,
};

use tracing::error;

use crate::statx::birth_time;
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
/// accident. A served file is read through [`PositionalReader`]; use
/// [`Self::into_std`] to hand the file to blocking jobs.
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
    #[cfg(any(test, feature = "hyper", feature = "splice"))]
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

    #[cfg(test)]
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

/// The read side of a download's file, published in the download's status
/// and shared by every joiner. It is the inode the writer writes, pinned: no
/// joiner resolves a path, so none can open another file or lose this one to
/// a removal.
///
/// One read-only open file description for all of them, so it is read at
/// explicit offsets only (`sendfile(2)` with an offset,
/// [`PositionalReader`]); its file position is never used.
#[derive(Debug)]
pub(crate) struct SharedCacheFile(CacheFile);

impl SharedCacheFile {
    /// `file` must be a description nothing reads through its position.
    #[must_use]
    pub(crate) fn new(file: CacheFile) -> Arc<Self> {
        Arc::new(Self(file))
    }

    /// Open `path` for the readers of the download writing through `writer`,
    /// in the blocking job that just created or validated it, and prove it
    /// is the writer's inode, which the writer pins. A path changed
    /// underneath the daemon fails the download instead of feeding joiners
    /// another file. `O_NONBLOCK` keeps a FIFO planted there from stranding
    /// the blocking thread.
    ///
    /// A second open, not a duplicate of the writer: a reader that used the
    /// file position by mistake would otherwise move the writer's.
    pub(crate) fn open_beside(
        writer: &std::fs::File,
        path: &Path,
    ) -> Result<Arc<Self>, CacheError> {
        use std::os::unix::fs::MetadataExt as _;

        const OPERATION: &str = "open download file for readers";
        let reader = nofollow_nonblock_options()
            .read(true)
            .open(path)
            .map_err(|err| CacheError::counted_io(OPERATION, path, err))?;
        let written = writer
            .metadata()
            .map_err(|err| CacheError::counted_io(OPERATION, path, err))?;
        let read = regular_metadata_blocking(&reader, path, OPERATION)?;
        if (written.dev(), written.ino()) != (read.dev(), read.ino()) {
            return Err(CacheError::invalid(
                OPERATION,
                format!("{} no longer names the file being written", path.log_path()),
            ));
        }
        Ok(Self::new(CacheFile(reader)))
    }
}

impl Drop for SharedCacheFile {
    fn drop(&mut self) {
        // The types cannot stop a reader from duplicating the descriptor
        // into a cursor-based one; this catches it in every debug run.
        if cfg!(debug_assertions) && !std::thread::panicking() {
            let position = nix::unistd::lseek(&self.0, 0, nix::unistd::Whence::SeekCur);
            debug_assert!(
                matches!(position, Ok(0) | Err(_)),
                "a shared cache file was read through its file position: {position:?}"
            );
        }
    }
}

/// For `create_new` opens, which never open an existing file, and for the
/// operator-chosen log file, which may deliberately be a FIFO. Any other
/// cache path takes [`nofollow_nonblock_options`].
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

/// Count a failed read of a cached index; whether it was an I/O failure.
/// Only a failed syscall counts: bad content carries no errno, a non-regular
/// file found by its `fstat` was counted there, and a missing file was
/// removed since it was listed or requested.
pub(crate) fn count_index_read_failure(err: &std::io::Error) -> bool {
    if err.raw_os_error().is_none() || err.kind() == std::io::ErrorKind::NotFound {
        return false;
    }
    count_cache_failure(err);
    !is_non_regular_errno(err)
}

/// Marker for a cache-file access that failed and was already logged, with
/// the matching `CACHE_IO_FAILURE` / `CACHE_NON_REGULAR` bump. Callers only
/// map it to their transport's 500 - never log it a second time; the carried
/// [`Logged`] is the proof.
#[derive(Debug)]
pub(crate) struct CacheAccessFailure(pub(crate) Logged);

/// Inspect the open inode. Only on glibc does this stat carry the birth
/// time, so read that through [`birth_time`]. Counts failures and leaves
/// reporting to the caller.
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
///
/// The descriptor may be a download's [`SharedCacheFile`], so no serve path
/// reads through the file position.
#[derive(Debug)]
pub(crate) struct RegularCacheFile {
    file: Handle,
    metadata: std::fs::Metadata,
    /// Read on first use: it can cost a syscall ([`birth_time`]).
    birth_time: OnceLock<Option<SystemTime>>,
}

#[derive(Debug)]
enum Handle {
    Own(CacheFile),
    Shared(Arc<SharedCacheFile>),
}

impl RegularCacheFile {
    /// A joiner's view of a download's file, with its own stat.
    pub(crate) fn shared(
        file: Arc<SharedCacheFile>,
        path: &Path,
    ) -> Result<Self, CacheAccessFailure> {
        let metadata = regular_file_metadata_typed(&file.0, path, "inspect cache file")
            .map_err(access_failure)?;
        Ok(Self {
            file: Handle::Shared(file),
            metadata,
            birth_time: OnceLock::new(),
        })
    }

    /// Make the file shareable and hand out the shared handle beside it:
    /// for the originator that publishes a cached file it revalidated.
    #[must_use]
    pub(crate) fn into_shared(self) -> (Self, Arc<SharedCacheFile>) {
        let shared = match self.file {
            Handle::Own(file) => SharedCacheFile::new(file),
            Handle::Shared(shared) => shared,
        };
        let file = Handle::Shared(Arc::clone(&shared));
        (Self { file, ..self }, shared)
    }

    #[must_use]
    pub(crate) fn file(&self) -> &CacheFile {
        match &self.file {
            Handle::Own(file) => file,
            Handle::Shared(file) => &file.0,
        }
    }

    #[must_use]
    pub(crate) fn metadata(&self) -> &std::fs::Metadata {
        &self.metadata
    }

    /// When the inode was created, which dates a volatile entry's content
    /// while its mtime carries the freshness. `None` where no birth time can
    /// be read.
    #[must_use]
    pub(crate) fn birth_time(&self) -> Option<SystemTime> {
        *self
            .birth_time
            .get_or_init(|| birth_time(self.file(), &self.metadata).ok())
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
            file: Handle::Own(self),
            metadata,
            birth_time: OnceLock::new(),
        })
    }

    /// [`Self::into_regular_typed`] for callers that return an
    /// already-logged cache failure.
    pub(crate) fn into_regular(self, path: &Path) -> Result<RegularCacheFile, CacheAccessFailure> {
        self.into_regular_typed(path, "inspect cache file")
            .map_err(access_failure)
    }
}

#[expect(
    clippy::needless_pass_by_value,
    reason = "a `map_err` adapter: the error ends here"
)]
fn access_failure(err: CacheError) -> CacheAccessFailure {
    CacheAccessFailure(Logged::error(format_args!(
        "Cache access failed; refusing to serve the file:  {}",
        ErrorReport(&err)
    )))
}

/// Reads a cache file front to back without its file position, which a
/// [`SharedCacheFile`] shares with every other reader: each read is a
/// `pread(2)` on the blocking pool at this reader's own offset.
#[cfg(any(feature = "hyper", feature = "splice"))]
#[derive(Debug)]
pub(crate) struct PositionalReader {
    file: Arc<RegularCacheFile>,
    offset: u64,
    /// One buffer for the reader's whole life, lent to each read job and
    /// handed back: allocating and zeroing one per read cost a 1 GiB
    /// transfer about 7 % of its wall time. `buf[taken..filled]` is read but
    /// not yet handed out (the next poll may bring a smaller buffer).
    buf: Vec<u8>,
    filled: usize,
    taken: usize,
    read: Option<ReadJob>,
}

/// The lent buffer back, with how much of it the read filled.
#[cfg(any(feature = "hyper", feature = "splice"))]
type ReadJob = tokio::task::JoinHandle<std::io::Result<(Vec<u8>, usize)>>;

#[cfg(any(feature = "hyper", feature = "splice"))]
impl PositionalReader {
    /// Like `tokio::fs::File`, which this replaces.
    pub(crate) const MAX_READ: usize = 2 * 1024 * 1024;

    #[must_use]
    pub(crate) fn new(file: RegularCacheFile, offset: u64) -> Self {
        Self {
            file: Arc::new(file),
            offset,
            buf: Vec::new(),
            filled: 0,
            taken: 0,
            read: None,
        }
    }
}

#[cfg(any(feature = "hyper", feature = "splice"))]
impl tokio::io::AsyncRead for PositionalReader {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        use std::{future::Future as _, os::unix::fs::FileExt as _, task::Poll};

        let this = &mut *self;
        let out = buf;
        if out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if this.taken == this.filled {
            let read = this.read.get_or_insert_with(|| {
                let file = Arc::clone(&this.file);
                let offset = this.offset;
                let want = out.remaining().min(Self::MAX_READ);
                let mut buf = std::mem::take(&mut this.buf);
                tokio::task::spawn_blocking(move || {
                    if buf.len() < want {
                        buf.resize(want, 0);
                    }
                    let read = loop {
                        match file.file().0.read_at(&mut buf[..want], offset) {
                            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => {}
                            other => break other,
                        }
                    }?;
                    Ok((buf, read))
                })
            });
            let done = std::task::ready!(std::pin::Pin::new(read).poll(cx));
            this.read = None;
            // A job the runtime cancelled at shutdown, like `tokio::fs`.
            let (buf, read) = done.map_err(std::io::Error::other)??;
            this.offset += read as u64;
            (this.buf, this.filled, this.taken) = (buf, read, 0);
        }
        // Nothing read is the end of the file: nothing is filled.
        let end = this.filled.min(this.taken + out.remaining());
        out.put_slice(&this.buf[this.taken..end]);
        this.taken = end;
        Poll::Ready(Ok(()))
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
    use crate::statx::birth_time_at;

    /// Two readers of one shared description, read in turns through small
    /// buffers from different offsets: each sees its own bytes in order, and
    /// the description's file position never moves (the handle's drop
    /// asserts that).
    #[cfg(any(feature = "hyper", feature = "splice"))]
    #[tokio::test]
    async fn positional_readers_share_a_description_without_its_position() {
        use tokio::io::AsyncReadExt as _;

        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("download");
        std::fs::write(&path, b"0123456789").expect("fill");
        let writer = std::fs::File::open(&path).expect("open");
        let shared = SharedCacheFile::open_beside(&writer, &path).expect("same inode");
        let reader = |offset| {
            let file = RegularCacheFile::shared(Arc::clone(&shared), &path)
                .map_err(|CacheAccessFailure(_)| ())
                .expect("regular file");
            PositionalReader::new(file, offset)
        };
        let (mut head, mut tail) = (reader(0), reader(6));
        let (mut from_head, mut from_tail) = (Vec::new(), Vec::new());
        let mut buf = [0; 3];
        loop {
            let read = head.read(&mut buf).await.expect("read head");
            from_head.extend_from_slice(&buf[..read]);
            let also = tail.read(&mut buf).await.expect("read tail");
            from_tail.extend_from_slice(&buf[..also]);
            if read == 0 && also == 0 {
                break;
            }
        }
        assert_eq!(from_head, b"0123456789");
        assert_eq!(from_tail, b"6789");
        assert_eq!(
            nix::unistd::lseek(&shared.0, 0, nix::unistd::Whence::SeekCur),
            Ok(0)
        );
    }

    /// The read handle is the writer's inode or nothing: a path that names
    /// another file by then, or a FIFO, is refused without blocking, and a
    /// handle once opened no longer depends on the path.
    #[test]
    fn the_read_handle_is_the_writers_inode_or_nothing() {
        use std::os::unix::fs::{FileExt as _, MetadataExt as _};

        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("download.partial");
        std::fs::write(&path, b"the download").expect("fill");
        let writer = std::fs::File::open(&path).expect("open");
        let reader = SharedCacheFile::open_beside(&writer, &path).expect("same inode");

        std::fs::remove_file(&path).expect("unlink");
        std::fs::write(&path, b"another file").expect("replace");
        let refused = SharedCacheFile::open_beside(&writer, &path).expect_err("another inode");
        assert!(refused.to_string().contains("no longer names"), "{refused}");
        std::fs::remove_file(&path).expect("unlink");
        nix::unistd::mkfifo(&path, nix::sys::stat::Mode::S_IRWXU).expect("mkfifo");
        let before_non_regular = metrics::CACHE_NON_REGULAR.get();
        let before_io = metrics::CACHE_IO_FAILURE.get();
        let refused = SharedCacheFile::open_beside(&writer, &path).expect_err("FIFO");
        assert!(
            refused.to_string().contains("is not a regular file"),
            "{refused}"
        );
        assert_eq!(metrics::CACHE_NON_REGULAR.get(), before_non_regular + 1);
        assert_eq!(metrics::CACHE_IO_FAILURE.get(), before_io);

        assert_eq!(
            reader.0.0.metadata().expect("stat").ino(),
            writer.metadata().expect("stat").ino()
        );
        let mut bytes = [0; 12];
        reader.0.0.read_exact_at(&mut bytes, 0).expect("read");
        assert_eq!(&bytes, b"the download");
    }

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
        let expected = birth_time_at(&path, &via_path).ok();
        std::fs::remove_file(&path).expect("unlink open file");

        let cached = file.into_regular(&path).expect("regular file");

        assert_eq!(cached.metadata().len(), 10);
        // Compared against a path-based read, so the check stays green on a
        // filesystem that reports no birth time.
        assert_eq!(cached.birth_time(), expected);
        let (cached, _shared) = cached.into_shared();
        assert_eq!(cached.birth_time(), expected);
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
