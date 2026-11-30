//! Body transfer for the splice proxy: the zero-copy loop
//! [`splice_proxy_body`] (socket -> pipe -> tee -> client + cache file) and
//! the userspace-TLS loop [`splice_proxy_body_tls`], sharing [`BodyTransfer`],
//! plus client demotion to file serving and [`CacheBatch`], both loops'
//! policy for when received bytes reach the cache file.
//!
//! Both loops also run client-less: an absent client (the parallel-hack
//! nudge's detached download, `super::detached`) starts the transfer in
//! [`ClientStatus::Absent`], which every client-facing step already treats
//! as cache-only.

use std::{
    future::Future as _,
    io::ErrorKind,
    num::NonZero,
    ops::Range,
    os::fd::{AsFd as _, OwnedFd},
    sync::{Arc, OnceLock},
    task::Poll,
    time::Duration,
};

use bytes::Bytes;
use nix::fcntl::{SpliceFFlags, splice, tee};
use tokio::{
    io::{AsyncReadExt as _, Interest},
    net::{TcpStream, unix::pipe},
};
use tracing::{debug, info};

use crate::error::{ErrorReport, errno_to_io_error};
use crate::fs_open::{CacheFile, hint_sequential_read};
use crate::guards::{DownloadBarrier, DownloadWriteLease};
use crate::humanfmt::HumanFmt;
use crate::index_parser::{HashAlgo, StreamHasher, StreamedDigest};
use crate::rate_checker::{InsufficientRate, RateChecker};
use crate::sendfile_conn::{
    async_sendfile_unfinished, raw_socket_io, wait_readable_rated, wait_writable_rated,
};
use crate::{
    Never, cache_paths::CachePath, client_counter, client_info::ClientInfo, global_config, metrics,
    static_assert, sticky, warn_once_or_info,
};

use super::upstream::UpstreamConn;

/// Pre-computed byte offsets for range-filtering the splice loop output.
/// `skip` bytes are suppressed at the start, then `send` bytes are forwarded.
#[derive(Clone, Copy)]
pub(super) struct SpliceRangeFilter {
    pub(super) skip: u64,
    pub(super) send: u64,
}

impl SpliceRangeFilter {
    /// The next client-range edge past body offset `at`, and whether the
    /// bytes from `at` up to it are the client's.
    const fn next_edge(self, at: u64) -> (u64, bool) {
        let range_end = self.skip + self.send;
        if at < self.skip {
            (self.skip, false)
        } else if at < range_end {
            (range_end, true)
        } else {
            (u64::MAX, false)
        }
    }
}

/// Default pipe buffer size on Linux is 16 pages (64 KiB on most systems).
/// We increase it to 1 MiB to reduce the number of splice syscall pairs needed.
const PIPE_BUFFER_SIZE: i32 = 1024 * 1024;

const RATE_TICK_PERIOD: Duration = Duration::from_secs(1);

/// Write-only `/dev/null`, the destination of the `splice(2)` calls that
/// discard pipe contents. `O_NONBLOCK` so `splice(2)` never parks a Tokio
/// runtime thread: `/dev/null` accepts any amount instantly, so only an
/// empty pipe yields `EAGAIN`.
static DEV_NULL: OnceLock<std::fs::File> = OnceLock::new();

fn dev_null() -> std::io::Result<&'static std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt as _;

    if let Some(f) = DEV_NULL.get() {
        return Ok(f);
    }
    #[expect(
        clippy::disallowed_methods,
        reason = "/dev/null sink, not a cache path; needs its own custom_flags which would overwrite the helper's O_NOFOLLOW"
    )]
    // std adds `O_CLOEXEC` to every open itself.
    let f = std::fs::OpenOptions::new()
        .write(true)
        .custom_flags(nix::libc::O_NONBLOCK)
        .open("/dev/null")?;
    Ok(DEV_NULL.get_or_init(|| f))
}

/// Create a pipe and try to grow its buffer to `PIPE_BUFFER_SIZE`.
fn create_pipe() -> std::io::Result<(pipe::Sender, pipe::Receiver)> {
    use nix::fcntl::{FcntlArg, fcntl};

    let (sender, receiver) = pipe::pipe()?;

    // A failed resize is non-fatal: just fewer bytes per round trip.
    static_assert!(PIPE_BUFFER_SIZE > 0);
    if let Err(errno) = fcntl(sender.as_fd(), FcntlArg::F_SETPIPE_SZ(PIPE_BUFFER_SIZE)) {
        // `EPERM` is the kernel's quota answer for an unprivileged user: the
        // pipe keeps its default size, which a user already over the quota
        // got at creation as just two pages. Each download over the quota
        // then lands a cache batch every few KiB, so the operator needs the
        // cause and a count, not a generic resize failure.
        if errno == nix::errno::Errno::EPERM {
            metrics::PIPE_RESIZE_REFUSED.increment();
            warn_once_or_info!(
                "splice proxy: the kernel refused to grow a download pipe to {size} (the service user's pipe quota fs.pipe-user-pages-soft is exhausted, or fs.pipe-max-size is below {size}); continuing with the default pipe size, which lands cache writes every few KiB instead of every {size}. Each concurrent plain-HTTP download reserves two such pipes: raise fs.pipe-user-pages-soft or lower max_upstream_downloads:  {}",
                ErrorReport(&errno),
                size = HumanFmt::Size(PIPE_BUFFER_SIZE.unsigned_abs().into()),
            );
        } else {
            warn_once_or_info!(
                "splice proxy: failed to increase the pipe buffer size; continuing with the default size:  {}",
                ErrorReport(&errno)
            );
        }
    }

    Ok((sender, receiver))
}

// Force-clear Tokio's cached readiness on a pipe end after a raw `splice`/
// `tee` returned `EAGAIN` (see `sendfile_conn::raw_socket_io` for why the
// cache would otherwise stay "ready"). Unlike a socket, a pipe cannot race
// the clear: this task alone drives both ends of `pipe_A` and `pipe_B` (the
// cache drain runs while the task awaits it), so nothing changes between the
// `EAGAIN` and the clear. A not yet published event for an earlier change
// can wake the next wait once; the loop then retries and parks again.

fn clear_pipe_readable_cache(receiver: &pipe::Receiver) {
    let _ignore = receiver.try_io(|| -> std::io::Result<()> { Err(ErrorKind::WouldBlock.into()) });
}

fn clear_pipe_writable_cache(sender: &pipe::Sender) {
    let _ignore = sender.try_io(|| -> std::io::Result<()> { Err(ErrorKind::WouldBlock.into()) });
}

use crate::transfer_error::{
    CacheError, ClientError, DeliveryFailure, Descriptors, DownloadFailure, EndsDelivery as _,
    InternalError, MixedFailure, ReportedDelivery, UpstreamError, classify_mixed_descriptor,
};
use crate::transfer_error::{DeliveryEnd, TransferOutcome};

/// The demoted file-serve task: its bytes and the delivery end it concluded.
pub(super) type DemotedDelivery = tokio::task::JoinHandle<TransferOutcome<ReportedDelivery>>;

fn upstream_io(err: std::io::Error) -> DownloadFailure {
    UpstreamError::io("splice upstream body read", err).into()
}

/// A splice error can come from either descriptor: the shared errno table
/// attributes the socket's errnos to the upstream. This direction writes
/// into the pipe, so `EPIPE` names that destination.
fn upstream_splice_failure(errno: nix::errno::Errno) -> DownloadFailure {
    match classify_mixed_descriptor(errno, Descriptors::SocketToPipe) {
        MixedFailure::Socket(error) => UpstreamError::io("splice upstream socket", error).into(),
        MixedFailure::Internal(error) => {
            InternalError::io("splice upstream-to-pipe operation", error).into()
        }
    }
}

/// `splice(2)` returning zero means source EOF. With a duplicated pipe head
/// still recorded, that is an internal state failure, not proof of peer loss.
fn zero_client_splice_failure() -> DeliveryFailure {
    InternalError::invalid(
        "splice pipe-to-client operation",
        "source pipe ended with duplicated bytes still pending",
    )
    .into()
}

/// The pipe-to-client direction writes into the socket, so `EPIPE` there is
/// the peer hanging up.
fn client_splice_failure(errno: nix::errno::Errno) -> DeliveryFailure {
    match classify_mixed_descriptor(errno, Descriptors::PipeToSocket) {
        MixedFailure::Socket(error) => ClientError::io("splice client socket", error).into(),
        MixedFailure::Internal(error) => {
            InternalError::io("splice pipe-to-client operation", error).into()
        }
    }
}

/// Half-close the client socket: tell the peer the response is over so it
/// stops waiting for the `Content-Length` this proxy promised and can no
/// longer deliver. Without it a client whose delivery was aborted mid-body
/// keeps its read blocked until the cache-only remainder of the download
/// finishes and the connection task drops the socket.
///
/// The result is discarded: every path reaching here ends as
/// `SpliceProxyOutcome::ClientLost`, which closes the connection anyway.
/// Not `sendfile_conn::graceful_close`: that one also drains the read side
/// and is for a connection the task is about to drop, while this one runs
/// mid-transfer and leaves the download running.
pub(super) fn shutdown_client_write(client: &TcpStream) {
    use std::os::fd::AsRawFd as _;

    if nix::sys::socket::shutdown(client.as_raw_fd(), nix::sys::socket::Shutdown::Write).is_err() {}
}

fn internal_io(err: std::io::Error) -> DownloadFailure {
    InternalError::io("splice pipe operation", err).into()
}

/// The client a body transfer starts with.
///
/// Only `Attached` arms the client-side accounting and has a socket to
/// write to; the other two run the loop cache-only from the first chunk and
/// differ only in how the transfer ends ([`ClientEnd`]).
#[derive(Clone)]
pub(super) enum BodyClient<'a> {
    /// The connection's client, still receiving, and who it is (a
    /// client-side failure counts against it, `client_trouble`).
    Attached(&'a TcpStream, ClientInfo),
    /// There never was one: the parallel-hack nudge answered the request
    /// and the download runs detached.
    Absent,
    /// A header or prefix write already failed and was concluded: its
    /// response is short and nothing more may be written to it.
    Aborted(ReportedDelivery),
}

impl BodyClient<'_> {
    /// How the transfer ends when no body loop runs at all (the whole body
    /// was in the prefix).
    pub(super) fn settled(self) -> ClientEnd {
        match self {
            Self::Attached(_, _) => ClientEnd::Served,
            Self::Absent => ClientEnd::Absent,
            Self::Aborted(failure) => ClientEnd::Aborted(failure),
        }
    }
}

/// How the client came out of a body transfer.
///
/// A `Demoted` handle is awaited only in `commit::ClientSettlement::settle`,
/// which exists only after `DownloadBarrier::begin_rename` dropped the watch
/// sender the task may be parked on; awaiting it anywhere a `DownloadBarrier`
/// is still owned would wait for a wake-up that cannot come.
pub(super) enum ClientEnd {
    /// Every byte the response promised went out on the connection itself.
    Served,
    /// There never was a client ([`BodyClient::Absent`]).
    Absent,
    /// The client is gone, or was never written to again after its prefix
    /// failed ([`BodyClient::Aborted`]); the response is short, and the
    /// failure that ended it is concluded.
    Aborted(ReportedDelivery),
    /// The client was handed to a file-serve task that is still writing the
    /// response through a duplicate of the connection's socket.
    Demoted(DemotedDelivery),
}

/// The single append owner of the cache file: cursor, pending batch bytes,
/// digest and write lease. A direct write flushes no batch, so it must
/// precede the body loop's ([`Self::write_owned`]).
pub(super) struct CacheWriter {
    core: CacheWriterCore,
    sink: CacheSink,
}

pub(super) struct CacheWriterCore {
    path: CachePath,
    file: Arc<CacheFile>,
    // Each blocking write takes the lease and hands it back on join. Cancelling
    // the await permanently disables further writes and commit on this writer.
    write_lease: Option<Arc<DownloadWriteLease>>,
    file_offset: i64,
    hasher: Option<StreamHasher>,
    /// Some byte of this transfer reached the file (a body prefix or a
    /// batch): the barrier's unbatched first ping went out with it, so the
    /// batch no longer needs its eager first flush.
    landed_once: sticky::Bool,
}

impl std::ops::Deref for CacheWriter {
    type Target = CacheWriterCore;
    fn deref(&self) -> &Self::Target {
        &self.core
    }
}

/// Typed borrow of the active sink. The owner retains the sink across failure
/// and cancellation so the salvage path can still land its bytes.
pub(super) struct CacheWriterRef<'a, S> {
    core: &'a mut CacheWriterCore,
    sink: &'a mut S,
}

impl<S> std::ops::Deref for CacheWriterRef<'_, S> {
    type Target = CacheWriterCore;
    fn deref(&self) -> &Self::Target {
        self.core
    }
}

/// The file and digest from a writer that joined its last write and drained its batch.
pub(crate) struct DrainedCacheWriter {
    file: CacheFile,
    digest: Option<StreamedDigest>,
}

impl DrainedCacheWriter {
    pub(crate) fn into_parts(self) -> (CacheFile, Option<StreamedDigest>) {
        (self.file, self.digest)
    }
}

fn unfinished_write() -> CacheError {
    CacheError::invalid("splice cache write", "previous write did not finish")
}

/// The batch a [`CacheWriter`] lands from, installed by the body loop that
/// fills it.
pub(super) enum CacheSink {
    /// No body loop yet: a prefix or a fully buffered body writes straight
    /// through, with nothing batched.
    Direct,
    /// The zero-copy loop's pipes, with `pipe_B` as its batch.
    Pipes(SplicePipes),
    /// The userspace loop's read buffer, which is its batch.
    Buffer(CacheBatch<BufferSink>),
}

impl CacheWriter {
    /// Take ownership before the first prefix/body write; all writes use
    /// this owner's explicit offset.
    pub(super) fn new(
        tempfile: CacheFile,
        file_offset: i64,
        hash: Option<HashAlgo>,
        dbarrier: &DownloadBarrier,
        path: &CachePath,
    ) -> Self {
        // A resumed download cannot supply a whole-file digest.
        let hasher = hash.filter(|_| file_offset == 0).map(StreamHasher::new);
        Self {
            core: CacheWriterCore {
                path: path.clone(),
                file: Arc::new(tempfile),
                write_lease: Some(dbarrier.write_lease()),
                file_offset,
                hasher,
                landed_once: sticky::Bool::new(),
            },
            sink: CacheSink::Direct,
        }
    }

    /// `pwrite` a body prefix or a fully buffered body at the current
    /// offset, before a body loop installs its batch. The caller publishes
    /// the progress, and only after this returns.
    pub(super) async fn write_owned(&mut self, mut buf: Bytes) -> Result<(), DownloadFailure> {
        debug_assert!(
            matches!(self.sink, CacheSink::Direct),
            "a direct write precedes the body loop's batch"
        );
        let len = buf.len();
        self.core.append(&mut buf, 0..len).await?;
        Ok(())
    }

    /// Install the zero-copy loop's pipes as the batch. Its bytes never
    /// reach userspace, so the transfer has no streamed digest.
    pub(super) fn install_pipes(
        &mut self,
    ) -> Result<CacheWriterRef<'_, SplicePipes>, DownloadFailure> {
        self.sink = CacheSink::Pipes(SplicePipes::new().map_err(internal_io)?);
        self.core.hasher = None;
        match &mut self.sink {
            CacheSink::Pipes(pipes) => Ok(CacheWriterRef {
                core: &mut self.core,
                sink: pipes,
            }),
            CacheSink::Direct | CacheSink::Buffer(_) => {
                Err(InternalError::invalid("install pipe writer", "unexpected sink").into())
            }
        }
    }

    /// Install the userspace loop's read buffer as the batch, for a body of
    /// `body_len` bytes.
    pub(super) fn install_buffer(
        &mut self,
        body_len: u64,
    ) -> Result<CacheWriterRef<'_, CacheBatch<BufferSink>>, DownloadFailure> {
        self.sink = CacheSink::Buffer(CacheBatch::with_sink(BufferSink::new(body_len)));
        match &mut self.sink {
            CacheSink::Buffer(batch) => Ok(CacheWriterRef {
                core: &mut self.core,
                sink: batch,
            }),
            CacheSink::Direct | CacheSink::Pipes(_) => {
                Err(InternalError::invalid("install buffer writer", "unexpected sink").into())
            }
        }
    }

    /// Join the final write and consume the writer before handing its file to commit.
    pub(super) async fn finish(mut self) -> Result<DrainedCacheWriter, DownloadFailure> {
        self.sink.flush(&mut self.core).await?;
        let digest = self.core.hasher.take().map(StreamHasher::finalize);
        Ok(DrainedCacheWriter {
            file: self.core.into_file()?,
            digest,
        })
    }

    /// Preserve received bytes on failure. They were consumed from the
    /// upstream socket, so nothing delivers them again; without this the
    /// `.partial` a later attempt resumes from would be short of what was
    /// received.
    ///
    /// Nothing lands twice: the pipe owner resolves duplicate bytes before
    /// appending the unique tail, and the read buffer lands only its
    /// unwritten tail. The writer needs its own write lease for this; one
    /// that lost it to a failed or cancelled write lands nothing more. The
    /// barrier is not pinged (the guarded runner publishes the retained
    /// failure after draining, or on cancellation) and nothing is counted (the
    /// bytes were counted as downloaded when they arrived).
    pub(super) async fn salvage(mut self) -> Result<std::fs::File, DownloadFailure> {
        match self.sink {
            CacheSink::Direct => {}
            CacheSink::Pipes(pipes) => pipes.salvage_into(&mut self.core).await?,
            CacheSink::Buffer(mut batch) => land_buffer(&mut self.core, &mut batch).await?,
        }
        Ok(self.core.into_file()?.into_std())
    }
}

impl CacheWriterCore {
    /// Only a writer whose final blocking write returned still owns both.
    fn into_file(self) -> Result<CacheFile, CacheError> {
        let _lease = self.write_lease.ok_or_else(unfinished_write)?;
        Arc::into_inner(self.file).ok_or_else(unfinished_write)
    }

    /// Borrow the owned descriptor for explicit-offset reads of the cached prefix.
    pub(super) fn file(&self) -> &CacheFile {
        &self.file
    }

    pub(super) fn position(&self) -> u64 {
        self.file_offset
            .try_into()
            .expect("cache offsets are non-negative")
    }

    async fn run_write<T: Send + 'static>(
        &mut self,
        operation: impl FnOnce(&CacheFile) -> std::io::Result<T> + Send + 'static,
    ) -> Result<T, CacheError> {
        let lease = self.write_lease.take().ok_or_else(unfinished_write)?;
        let file = Arc::clone(&self.file);
        // A cancelled caller never sees this job's error, which then goes
        // unreported: its download has failed already, and rollback measures
        // whatever the write left in the file.
        let (lease, result) = tokio::task::spawn_blocking(move || {
            let result = operation(&file);
            drop(file);
            (lease, result)
        })
        .await
        .map_err(|err| CacheError::io("run splice cache write", std::io::Error::other(err)))?;
        let value =
            result.map_err(|err| CacheError::counted_io("splice cache write", &self.path, err))?;
        self.write_lease = Some(lease);
        Ok(value)
    }

    /// Reuse the buffer after a successful write. A failed or cancelled write
    /// leaves the writer without the lease needed to append or commit.
    async fn append<B: AsRef<[u8]> + Default + Send + 'static>(
        &mut self,
        buf: &mut B,
        range: Range<usize>,
    ) -> Result<(), CacheError> {
        let count = range.len();
        if count == 0 {
            return Ok(());
        }
        let offset = self.file_offset;
        let owned = std::mem::take(buf);
        let mut hasher = self.hasher.take();
        (*buf, self.hasher) = self
            .run_write(move |file| {
                let bytes = &owned.as_ref()[range];
                pwrite_all(file, bytes, offset)?;
                if let Some(hasher) = &mut hasher {
                    hasher.update(bytes);
                }
                Ok((owned, hasher))
            })
            .await?;
        self.file_offset += i64::try_from(count).expect("a buffer fits in i64");
        self.landed_once.set();
        Ok(())
    }

    async fn drain_pipe(&mut self, rx: &Arc<OwnedFd>) -> Result<(), CacheError> {
        let src = Arc::clone(rx);
        let start = self.file_offset;
        self.file_offset = self
            .run_write(move |file| drain_pipe_to_file(&src, file, start))
            .await?;
        if self.file_offset > start {
            self.landed_once.set();
        }
        Ok(())
    }
}

pub(super) trait CacheMode {
    fn cache_due(&self, landed_once: bool) -> bool;
    fn flush(
        &mut self,
        core: &mut CacheWriterCore,
    ) -> impl Future<Output = Result<(), DownloadFailure>> + Send;
}

impl CacheMode for CacheSink {
    fn cache_due(&self, landed_once: bool) -> bool {
        match self {
            Self::Direct => false,
            Self::Pipes(pipes) => pipes.cache_due(landed_once),
            Self::Buffer(batch) => batch.is_due(landed_once),
        }
    }
    async fn flush(&mut self, core: &mut CacheWriterCore) -> Result<(), DownloadFailure> {
        match self {
            Self::Direct => Ok(()),
            Self::Pipes(pipes) => pipes.flush(core).await,
            Self::Buffer(batch) => CacheMode::flush(batch, core).await,
        }
    }
}

impl CacheMode for SplicePipes {
    fn cache_due(&self, landed_once: bool) -> bool {
        self.cache.is_due(landed_once)
    }
    async fn flush(&mut self, core: &mut CacheWriterCore) -> Result<(), DownloadFailure> {
        if self.cache.is_empty() {
            return Ok(());
        }
        self.cache.mark_flushed();
        core.drain_pipe(&self.cache.sink.rx).await?;
        Ok(())
    }
}

impl CacheMode for CacheBatch<BufferSink> {
    fn cache_due(&self, landed_once: bool) -> bool {
        self.is_due(landed_once)
    }
    async fn flush(&mut self, core: &mut CacheWriterCore) -> Result<(), DownloadFailure> {
        if self.is_empty() {
            return Ok(());
        }
        self.mark_flushed();
        land_buffer(core, self).await?;
        Ok(())
    }
}

async fn land_buffer(
    core: &mut CacheWriterCore,
    batch: &mut CacheBatch<BufferSink>,
) -> Result<(), CacheError> {
    let BufferSink { buf, landed } = &mut batch.sink;
    core.append(buf, *landed..buf.len()).await?;
    *landed = buf.len();
    Ok(())
}

impl<S: CacheMode> CacheWriterRef<'_, S> {
    async fn flush(&mut self) -> Result<(), DownloadFailure> {
        self.sink.flush(self.core).await
    }
    async fn flush_if_due(&mut self) -> Result<(), DownloadFailure> {
        if self.sink.cache_due(self.core.landed_once.get()) {
            self.flush().await?;
        }
        Ok(())
    }
}

impl CacheWriterRef<'_, SplicePipes> {
    fn pipes(&self) -> &SplicePipes {
        self.sink
    }
    fn pipes_mut(&mut self) -> &mut SplicePipes {
        self.sink
    }
    fn batch(&self) -> &CacheBatch<PipeSink> {
        &self.sink.cache
    }
    async fn write_through(&mut self) -> Result<(), DownloadFailure> {
        self.flush().await?;
        self.core.drain_pipe(&self.sink.upstream_fd).await?;
        Ok(())
    }
}

impl CacheWriterRef<'_, CacheBatch<BufferSink>> {
    fn buffer(&self) -> &CacheBatch<BufferSink> {
        self.sink
    }
    fn buffer_mut(&mut self) -> &mut CacheBatch<BufferSink> {
        self.sink
    }
}

/// The demotion floor: an attached client reading far below what its mirror
/// has delivered is demoted even while it stays above `min_download_rate`.
///
/// A client paces the whole download until it is demoted (the loops pull
/// from upstream only as fast as they push to the client), and the download
/// holds one global `max_upstream_downloads` slot until `begin_rename`. A
/// few clients reading just above `min_download_rate` would so pin the
/// slots for their whole slow transfers and starve every other client's
/// cache miss into a 503; the upstream checker cannot catch them, since it
/// measures the same paced rate. Demoted, the client keeps reading the
/// growing cache file from its own task, and the download finishes at the
/// mirror's pace.
///
/// The reference is the mirror's peak throughput (`mirror_perf`), which no
/// slow client's paced download can drag down. Without one (no download of
/// 1 MiB or more from the mirror has committed since start) there is no
/// floor. The window is `rate_check_timeframe`, so a body the client
/// finishes within it is never floor-demoted; `min_download_rate` being
/// disabled does not disarm it. A demotion costs the client little (the
/// same bytes, from the page cache), so the divisor only has to keep
/// clients near the mirror's pace out of it.
struct DemotionFloor {
    /// Checks the client against `peak / PEAK_DIVISOR`.
    checker: RateChecker,
    peak: NonZero<u64>,
    /// When one full `rate_check_timeframe` has passed since the transfer
    /// started. The checker counts its window full once it holds that many
    /// per-second samples, the newest still filling -- with a one-second
    /// window, after the very first write -- so the floor judges nothing
    /// before this instant.
    window_ends: coarsetime::Instant,
}

impl DemotionFloor {
    /// How far below the mirror's peak throughput a client must read.
    const PEAK_DIVISOR: u64 = 8;

    /// The floor for a client of a mirror whose peak throughput is
    /// `mirror_peak`; `None` without a peak, or when the floor would not sit
    /// above `min_download_rate` (that checker trips first anyway).
    fn new(mirror_peak: Option<NonZero<u64>>, config: &crate::config::Config) -> Option<Self> {
        let peak = mirror_peak?;
        let floor =
            NonZero::new(usize::try_from(peak.get() / Self::PEAK_DIVISOR).unwrap_or(usize::MAX))?;
        if config.min_download_rate.is_some_and(|min| floor <= min) {
            return None;
        }
        let window = coarsetime::Duration::from_secs(config.rate_check_timeframe.get() as u64);
        Some(Self {
            checker: RateChecker::with_timeframe(floor, config.rate_check_timeframe),
            peak,
            window_ends: coarsetime::Instant::now() + window,
        })
    }

    /// Feed `sent` client bytes; the trigger once a full window, elapsed
    /// since the transfer started, read below the floor.
    fn note(&mut self, sent: usize) -> Option<DemoteTrigger> {
        self.checker.add(sent);
        if coarsetime::Instant::now() < self.window_ends {
            return None;
        }
        self.checker.check_fail().map(|rate| DemoteTrigger::Floor {
            rate,
            peak: self.peak,
        })
    }
}

/// Which client checker asked for a demotion; renders the reason clause of
/// the demotion line.
#[derive(Clone, Copy, Debug)]
enum DemoteTrigger {
    /// The client read below `min_download_rate`.
    MinRate(InsufficientRate),
    /// The client read below the [`DemotionFloor`] (`rate.min_rate`)
    /// derived from the mirror's `peak` throughput.
    Floor {
        rate: InsufficientRate,
        peak: NonZero<u64>,
    },
}

impl std::fmt::Display for DemoteTrigger {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (Self::MinRate(rate) | Self::Floor { rate, peak: _ }) = self;
        let window = Duration::from_secs(rate.timeframe.get() as u64);
        let second = Duration::from_secs(1);
        write!(
            f,
            "the client read {} over the last {}, below ",
            HumanFmt::Rate(rate.transferred as u64, window),
            HumanFmt::Time(window),
        )?;
        match self {
            Self::MinRate(_) => write!(
                f,
                "`min_download_rate` ({})",
                HumanFmt::Rate(rate.min_rate.get() as u64, second)
            ),
            Self::Floor { rate: _, peak } => write!(
                f,
                "the demotion floor of {} (1/{} of the mirror's peak throughput of {})",
                HumanFmt::Rate(rate.min_rate.get() as u64, second),
                DemotionFloor::PEAK_DIVISOR,
                HumanFmt::Rate(peak.get(), second),
            ),
        }
    }
}

/// Per-body bookkeeping shared by the two body loops, which differ only in
/// how they pull a chunk from upstream and hand it to the cache file and the
/// client.
///
/// A client-less transfer ([`BodyClient::Absent`], [`BodyClient::Aborted`])
/// starts the state machine in the matching [`ClientStatus`] with the
/// client-side accounting (`counter`, `client_rate_checker`,
/// `demotion_floor`) unarmed; the socket itself is reachable only through
/// [`ClientStatus::client_to_write`], so the client-less form needs no arms
/// of its own.
pub(super) struct BodyTransfer<'a, S> {
    /// Dropped at the demotion transition, where the spawned file-serve
    /// task's own `ClientDownload` (in `async_sendfile_unfinished`) takes
    /// over the accounting. `None` from the start for a client-less
    /// transfer, which must not bump `ACTIVE_CLIENT_DOWNLOADS`.
    counter: Option<client_counter::ClientDownload>,
    cache: CacheWriterRef<'a, S>,
    barrier: &'a mut DownloadBarrier,
    rate_checker: Option<RateChecker>,
    client_rate_checker: Option<RateChecker>,
    demotion_floor: Option<DemotionFloor>,
    /// Body bytes still to be pulled from upstream.
    remaining: u64,
    client_status: ClientStatus<'a>,
    /// Body bytes pulled from upstream so far (the next chunk starts here).
    bytes_done: u64,
    /// Absolute cache-file offset of the next byte the client expects: with
    /// `client_remaining`, the exact resume point and length a demotion
    /// hands to the file-serve task, whatever the resume offset, body-prefix
    /// advance or 206 range filtering.
    client_file_pos: u64,
    /// Bytes still owed to the client.
    client_remaining: u64,
    range_filter: SpliceRangeFilter,
    /// Who the delivery is for: a client-side failure counts against it
    /// (`client_trouble`), here and in a demoted file-serve task. `None`
    /// for a client-less transfer.
    peer: Option<ClientInfo>,
}

/// What a body loop hands back to `splice_proxy`.
pub(super) struct BodyOutcome {
    pub(super) client: ClientEnd,
    /// Bytes this loop delivered to the client.
    pub(super) client_bytes: u64,
}

impl<'a, S> BodyTransfer<'a, S> {
    /// `content_length` is the byte count the loop has to pull from
    /// upstream; the cache writer, with the loop's batch installed,
    /// supplies its starting file offset.
    pub(super) fn new(
        client: BodyClient<'a>,
        cache: CacheWriterRef<'a, S>,
        barrier: &'a mut DownloadBarrier,
        range_filter: SpliceRangeFilter,
        content_length: u64,
        mirror_peak: Option<NonZero<u64>>,
        config: &crate::config::Config,
    ) -> Self {
        let file_start_offset = cache.core.position();
        let rate_checker = RateChecker::from_config(config);
        // A transfer that ships no bytes to any client must not bump
        // `ACTIVE_CLIENT_DOWNLOADS`. (`REQUESTS_SPLICE` is counted by
        // `splice_proxy` with the response headers, since the body loops are
        // skipped when the whole response fits in the body prefix.)
        let (counter, client_rate_checker, demotion_floor, client_status, peer) = match client {
            BodyClient::Attached(stream, peer) => (
                Some(client_counter::ClientDownload::new()),
                RateChecker::from_config(config),
                DemotionFloor::new(mirror_peak, config),
                ClientStatus::Active(stream),
                Some(peer),
            ),
            BodyClient::Absent => (None, None, None, ClientStatus::Absent, None),
            BodyClient::Aborted(failure) => {
                (None, None, None, ClientStatus::Aborted(failure), None)
            }
        };

        Self {
            counter,
            cache,
            barrier,
            rate_checker,
            client_rate_checker,
            demotion_floor,
            remaining: content_length,
            client_status,
            bytes_done: 0,
            client_file_pos: file_start_offset + range_filter.skip,
            client_remaining: range_filter.send,
            range_filter,
            peer,
        }
    }
}

impl<'a, S: CacheMode> BodyTransfer<'a, S> {
    fn check_upstream_rate(&self) -> Result<(), DownloadFailure> {
        if let Some(rate) = self.rate_checker.as_ref().and_then(RateChecker::check_fail) {
            return Err(UpstreamError::rate(rate).into());
        }
        Ok(())
    }

    fn publish_progress(&mut self, before: u64) {
        let written = self.cache.position() - before;
        if written != 0 {
            self.barrier.ping_batched(written);
        }
    }

    async fn flush(&mut self) -> Result<(), DownloadFailure> {
        let before = self.cache.position();
        self.cache.flush().await?;
        self.publish_progress(before);
        Ok(())
    }

    async fn flush_if_due(&mut self) -> Result<(), DownloadFailure> {
        let before = self.cache.position();
        self.cache.flush_if_due().await?;
        self.publish_progress(before);
        Ok(())
    }

    /// Account a chunk just pulled from upstream and return the body-offset
    /// range it covers. `BYTES_DOWNLOADED_UPSTREAM` is not bumped here but
    /// where the bytes arrive, in the accumulation loops: a chunk can fail
    /// between arriving and being noted, and the exit salvage that lands it
    /// then must not have to know whether it was counted.
    ///
    /// The upstream RC is fed up-front so the `DemoteRequested` adjudication
    /// in [`Self::maybe_demote`] later in this iteration sees the freshest
    /// window, not one a chunk behind the client RC's.
    fn note_chunk(&mut self, got: usize) -> Range<u64> {
        if let Some(ref mut rate_checker) = self.rate_checker {
            rate_checker.add(got);
        }
        let start = self.bytes_done;
        let end = start + got as u64;
        self.bytes_done = end;
        self.remaining = self
            .remaining
            .checked_sub(got as u64)
            .expect("upstream should not deliver more than requested");
        start..end
    }

    /// Record bytes just delivered to the client and feed them to both
    /// client checkers. Returns why the client is to be demoted when one of
    /// them tripped, `min_download_rate` first; the caller lands the batch
    /// and hands the trigger to [`Self::request_demote`]. Never for the
    /// client's last bytes, which leave nothing to hand over.
    ///
    /// Only a successful write feeds the floor. A parked write ticks the
    /// `min_download_rate` checker alone (`wait_writable_rated`), whose
    /// breach there aborts the delivery; the floor never aborts anything,
    /// and its next `add` back-fills the parked seconds with zeros.
    #[must_use]
    fn note_client_bytes(&mut self, sent: usize) -> Option<DemoteTrigger> {
        metrics::BYTES_SERVED_SPLICE.increment_by(sent as u64);
        self.client_file_pos += sent as u64;
        self.client_remaining = self
            .client_remaining
            .checked_sub(sent as u64)
            .expect("client_remaining tracks bytes still owed to the client");
        if self.client_remaining == 0 {
            return None;
        }

        let below_min = self.client_rate_checker.as_mut().and_then(|rc| {
            rc.add(sent);
            rc.check_fail()
        });
        let below_floor = self
            .demotion_floor
            .as_mut()
            .and_then(|floor| floor.note(sent));
        below_min.map(DemoteTrigger::MinRate).or(below_floor)
    }

    /// A client checker tripped after progress: the cache already has the
    /// bytes, so hand off to [`Self::maybe_demote`] for adjudication.
    fn request_demote(&mut self, client: &'a TcpStream, trigger: DemoteTrigger) {
        self.client_status = ClientStatus::DemoteRequested { client, trigger };
    }

    /// Only this delivery stops; the download continues cache-only.
    fn abort_client(&mut self, failure: DeliveryFailure) {
        // The response is short from here on: half-close so the peer stops
        // waiting for the promised length instead of blocking until the
        // cache-only remainder of the download releases the connection. A
        // `DemoteRequested` socket is still this transfer's own -- the demote
        // it asked for is what just failed, so no other writer exists. Never
        // `Demoted`: the spawned file-serve task writes through a dup of this
        // socket and `shutdown(2)` is socket-wide, so it would cut off a
        // delivery that is still running.
        if let ClientStatus::Active(client) | ClientStatus::DemoteRequested { client, trigger: _ } =
            self.client_status
        {
            shutdown_client_write(client);
        }
        self.client_status = ClientStatus::Aborted(self.conclude_delivery(failure));
    }

    /// Whether a zero-copy batch ending at body offset `chunk_end` is teed
    /// to the client: an attached client's batch inside its range
    /// (`in_range`, decided with `edge`) is, every other batch is cache-only.
    ///
    /// The batch cap stops every batch at `edge`, so a batch reaching past it
    /// is an invariant breach, caught by `drive_batches`'s `debug_assert!`.
    /// In a release build it aborts the client and the batch goes cache-only:
    /// teeing it would send out-of-range bytes, or skip in-range ones, and
    /// corrupt a 206. The client gets a short body instead, and the download
    /// continues.
    fn batch_to_client(&mut self, chunk_end: u64, edge: u64, in_range: bool) -> bool {
        if chunk_end > edge && self.client_status.client_to_write().is_some() {
            self.abort_client(
                InternalError::invalid(
                    "splice body loop",
                    format!("a batch ending at body offset {chunk_end} straddled the client-range edge at {edge}"),
                )
                .into(),
            );
        }
        in_range && self.client_status.client_to_write().is_some()
    }

    fn conclude_delivery(&self, failure: DeliveryFailure) -> ReportedDelivery {
        let client_total = self.range_filter.send;
        let client_sent = client_total - self.client_remaining;
        failure.conclude(self.peer.as_ref(), format_args!(
            "splice proxy: delivery of {} stopped after {} of the {} streamed past the body prefix; continuing cache-only",
            self.cache.path,
            HumanFmt::Size(client_sent),
            HumanFmt::Size(client_total),
        ))
    }

    /// Adjudicate a `DemoteRequested` client: no-op in every other state.
    ///
    /// Slow upstream is the most common reason the client RC trips, so the
    /// upstream rate is checked first and its failure surfaces the root
    /// cause instead of spinning up a doomed file-serve task. Once the whole
    /// body arrived, that check is skipped: failing would discard a complete
    /// download. If no failure surfaces, the client is the bottleneck:
    /// accounting is handed to the spawned task (its
    /// `async_sendfile_unfinished` creates its own `ClientDownload`, so
    /// `ACTIVE_CLIENT_DOWNLOADS` stays at 1 across the transition).
    fn maybe_demote(&mut self) -> Result<(), DownloadFailure> {
        let ClientStatus::DemoteRequested { client, trigger } = self.client_status else {
            return Ok(());
        };

        if self.remaining > 0 {
            self.check_upstream_rate()?;
        }

        let demote_pos = self.client_file_pos;
        let demote_remaining = self.client_remaining;
        let client_total = self.range_filter.send;
        #[expect(clippy::cast_precision_loss, reason = "only for display purpose")]
        let demote_remaining_percent = 100.0 * demote_remaining as f32 / client_total as f32;
        info!(
            "splice proxy: demoting slow client to file-serve of {} at cache offset {} with {} remaining out of {} ({:.1}%): {trigger}",
            self.cache.path,
            HumanFmt::Size(demote_pos),
            HumanFmt::Size(demote_remaining),
            HumanFmt::Size(client_total),
            demote_remaining_percent,
        );
        drop(self.counter.take());
        match spawn_file_serve(
            client,
            &self.cache,
            demote_pos,
            demote_remaining,
            self.barrier,
            self.peer,
        ) {
            Ok(task) => self.client_status = ClientStatus::Demoted(task),
            Err(err) => {
                self.abort_client(InternalError::io("prepare demoted delivery", err).into());
            }
        }
        Ok(())
    }

    fn finish(mut self) -> BodyOutcome {
        let client = match std::mem::replace(&mut self.client_status, ClientStatus::Absent) {
            ClientStatus::Active(_) => ClientEnd::Served,
            ClientStatus::Absent => ClientEnd::Absent,
            ClientStatus::Aborted(reported) => ClientEnd::Aborted(reported),
            // Every loop adjudicates a `DemoteRequested` on the iteration
            // that raised it, so a body cannot end in it -- and if one ever
            // did, the bytes it still owes would have no sender: a short
            // response, concluded like any other.
            ClientStatus::DemoteRequested { client, trigger: _ } => {
                shutdown_client_write(client);
                ClientEnd::Aborted(
                    self.conclude_delivery(
                        InternalError::invalid(
                            "splice body loop",
                            "the body ended with a demotion still unadjudicated",
                        )
                        .into(),
                    ),
                )
            }
            ClientStatus::Demoted(handle) => ClientEnd::Demoted(handle),
        };
        let Self {
            counter: _counter,
            cache: _,
            barrier: _,
            rate_checker: _,
            client_rate_checker: _,
            demotion_floor: _,
            remaining,
            client_status: _,
            bytes_done: _,
            client_file_pos: _,
            client_remaining,
            range_filter,
            peer: _,
        } = self;
        debug_assert_eq!(
            remaining, 0,
            "the body loop runs until the body is exhausted"
        );
        BodyOutcome {
            client,
            client_bytes: range_filter.send - client_remaining,
        }
    }
}

impl BodyTransfer<'_, SplicePipes> {
    /// End the client's delivery partway through a teed batch and drop the
    /// duplicate it will no longer take; the cache keeps its copy.
    async fn abort_client_mid_tee(
        &mut self,
        failure: DeliveryFailure,
    ) -> Result<(), DownloadFailure> {
        self.abort_client(failure);
        self.cache
            .pipes_mut()
            .discard_duplicate()
            .await
            .map_err(internal_io)
    }

    async fn write_through(&mut self) -> Result<(), DownloadFailure> {
        let before = self.cache.position();
        self.cache.write_through().await?;
        self.publish_progress(before);
        Ok(())
    }

    /// Hand the `got` bytes `pipe_A` holds to the cache alone (no client
    /// to write: absent, gone or demoted, or the bytes are outside its
    /// Range). They join the `pipe_B` batch and land under the
    /// [`CacheBatch`] policy, like a teed batch: draining `pipe_A` straight
    /// to the file would cost one blocking-pool round trip per batch, and a
    /// batch ends at every `EAGAIN`, a few KiB apart on a trickling upstream.
    async fn write_cache_only(&mut self, got: usize) -> Result<(), DownloadFailure> {
        let mut remaining = got;
        while remaining > 0 {
            match self.cache.pipes_mut().stash(remaining) {
                Ok(0) => {
                    return Err(internal_io(std::io::Error::new(
                        ErrorKind::UnexpectedEof,
                        "pipe closed while moving bytes to the cache batch",
                    )));
                }
                Ok(n) => remaining -= n,
                Err(nix::errno::Errno::EINTR) => {}
                // `pipe_B` is full; landing it empties it.
                Err(nix::errno::Errno::EAGAIN) if !self.cache.batch().is_empty() => {
                    self.flush().await?;
                }
                // No room in an empty `pipe_B`: land `pipe_A` directly
                // instead, which is what it holds.
                Err(nix::errno::Errno::EAGAIN) => {
                    return self.write_through().await;
                }
                Err(err) => {
                    return Err(internal_io(errno_to_io_error(
                        err,
                        "splice to the cache batch failed",
                    )));
                }
            }
        }
        self.flush_if_due().await
    }
}

/// Splice data from upstream TCP socket to client socket, with zero-copy tee to a cache file.
///
/// Data flow (all in kernel space, zero userspace copies):
///
/// ```text
///   upstream -> splice -> pipe_A --tee--> pipe_B -> splice -> cache_file
///                                  |
///                                  `--> splice -> client
/// ```
///
/// On error the upstream is left mid-message (fewer than `content_length`
/// bytes consumed), so its socket still holds undelivered bytes -- the caller
/// drops the unfinished response, keeping the connection out of the pool.
pub(super) async fn splice_proxy_body(
    mut xfer: BodyTransfer<'_, SplicePipes>,
    upstream: &TcpStream,
) -> Result<BodyOutcome, DownloadFailure> {
    drive_batches(&mut xfer, upstream).await?;
    xfer.flush().await?;
    Ok(xfer.finish())
}

/// The batch loop of [`splice_proxy_body`]: pull a batch from upstream into
/// `pipe_A`, fan it out, repeat until the body is exhausted.
///
/// Every failure returns straight out; the caller's [`CacheWriter::salvage`]
/// lands whatever either pipe still holds.
async fn drive_batches(
    xfer: &mut BodyTransfer<'_, SplicePipes>,
    upstream: &TcpStream,
) -> Result<(), DownloadFailure> {
    let config = global_config();

    let range_filter = xfer.range_filter;

    while xfer.remaining > 0 {
        xfer.check_upstream_rate()?;

        // Cap the batch at the next client-range edge so a batch is either
        // wholly inside or wholly outside the range: a tee moves a whole
        // batch, so one reaching across an edge could not be split between
        // the client and the cache.
        let (edge, in_range) = range_filter.next_edge(xfer.bytes_done);
        static_assert!(PIPE_BUFFER_SIZE > 0 && (PIPE_BUFFER_SIZE as u64) < usize::MAX as u64);
        #[expect(
            clippy::cast_possible_truncation,
            reason = "PIPE_BUFFER_SIZE is checked to be < usize::MAX above"
        )]
        let batch_cap = xfer
            .remaining
            .min(PIPE_BUFFER_SIZE as u64)
            .min(edge - xfer.bytes_done) as usize;

        // Step 1: splice upstream -> pipe_A, accumulating until the socket
        // runs dry or the batch cap is reached.
        // Both fds are non-blocking; splice() never waits on I/O and reads
        // kernel buffer state directly rather than Tokio's userspace ready-flag.
        // Try the syscall optimistically and only park on EAGAIN: that way the
        // rated wait (with its rc.add(0) ticks and http_timeout budget) only
        // runs when we're actually about to park, instead of being cancelled
        // mid-flight by `select!` on every busy iteration.
        //
        // Accumulating keeps the fan-out off the per-read treadmill: a busy
        // socket hands back one segment's worth per splice(2), so one
        // fan-out per splice would mean one tee, one blocking-pool
        // splice-to-file and one client splice per segment. Never park to
        // fill the pipe, though: the EAGAIN-with-bytes break below keeps the
        // loop streaming instead of turning a sub-cap download into
        // store-and-forward.
        //
        // A terminal error simply returns, whatever the batch already holds:
        // the caller's `CacheWriter::salvage` lands the bytes in `pipe_A` in
        // the `.partial`. That is why EOF is reported at once instead of
        // fanning the partial batch out first.
        let mut got: usize = 0;
        loop {
            let budget = batch_cap - got;
            if budget == 0 {
                // Batch cap reached, or the body is exhausted. `batch_cap` is
                // at least one byte while `remaining > 0`, so `got > 0` here.
                break;
            }

            let res = raw_socket_io(upstream, Interest::READABLE, || {
                xfer.cache.pipes_mut().receive(upstream, budget)
            });

            let _: Never = match res {
                Ok(0) => {
                    return Err(UpstreamError::protocol(format!(
                        "upstream closed prematurely (remaining={}, batched={got}, budget={budget})", xfer.remaining
                    )).into());
                }
                Ok(n) => {
                    metrics::BYTES_DOWNLOADED_UPSTREAM.increment_by(n as u64);
                    got += n;
                    continue;
                }
                Err(nix::errno::Errno::EINTR) => continue,
                // The socket ran dry and the batch already holds bytes: fan
                // them out now instead of parking.
                Err(nix::errno::Errno::EAGAIN) if got > 0 => break,
                Err(nix::errno::Errno::EAGAIN) => {
                    // We can't tell from EAGAIN which side is the blocker, so
                    // wake on whichever next produces a fresh epoll event:
                    // `raw_socket_io` already cleared the upstream's cache,
                    // the pipe's is cleared here. The third arm is the batch-age
                    // bound of [`CacheBatch`]: a stale batch is flushed
                    // *during* the park, not merely checked before it, so a
                    // client joining a long stall never reads a file more
                    // than `MAX_BATCH_AGE` behind. The flush restarts the
                    // rated wait, at most once per park, so its http_timeout
                    // slack is bounded by the same constant.
                    clear_pipe_writable_cache(&xfer.cache.pipes().upstream_tx);
                    let batch_is_stale = tokio::select! {
                        r = wait_readable_rated(
                            upstream,
                            &mut xfer.rate_checker,
                            config.http_timeout,
                        ) => {
                            r?;
                            false
                        }
                        w = xfer.cache.pipes().upstream_tx.writable() => {
                            w.map_err(internal_io)?;
                            false
                        }
                        () = xfer.cache.batch().until_stale(), if !xfer.cache.batch().is_empty() => true,
                    };
                    if batch_is_stale {
                        xfer.flush().await?;
                    }
                    continue;
                }
                Err(err) => {
                    return Err(upstream_splice_failure(err));
                }
            };
        }
        debug_assert!(
            got > 0,
            "a batch only ends with bytes; every failure returns"
        );

        let chunk = xfer.note_chunk(got);
        debug_assert!(
            chunk.end <= edge,
            "the batch cap keeps every chunk on one side of both client-range edges"
        );

        if xfer.batch_to_client(chunk.end, edge, in_range) {
            tee_and_splice(xfer, got).await?;
            xfer.maybe_demote()?;
        } else {
            // Outside the client range, or no client to write: cache only.
            xfer.write_cache_only(got).await?;
        }
    }

    Ok(())
}

/// Write at the cache cursor without moving the open-file cursor shared with readers.
fn pwrite_all(file: &CacheFile, mut bytes: &[u8], mut offset: i64) -> std::io::Result<()> {
    while !bytes.is_empty() {
        match nix::sys::uio::pwrite(file, bytes, offset) {
            Ok(0) => {
                return Err(std::io::Error::new(
                    ErrorKind::WriteZero,
                    "pwrite returned 0",
                ));
            }
            Ok(n) => {
                bytes = &bytes[n..];
                offset +=
                    i64::try_from(n).expect("pwrite(2) does not write more than i64::MAX bytes");
            }
            Err(nix::errno::Errno::EINTR) => {}
            Err(errno) => return Err(errno_to_io_error(errno, "pwrite(2) failed")),
        }
    }
    Ok(())
}

/// Transfer body from TLS upstream to client+cache in userspace.
///
/// Data flow:
///   `tls_stream` →[async read]→ batch buffer →[write]→ `client_socket`
///                                            →\[pwrite, once due\]→ `cache_file`
///
/// Once the bytes have been decrypted into userspace a pipe+tee fan-out
/// adds no zero-copy benefit -- `write` into a pipe copies user→kernel
/// exactly like a direct socket `write`, and `splice` pipe→file copies
/// into the page cache exactly like `pwrite` -- so the direct form saves
/// three syscalls per chunk.
///
/// The read buffer is this loop's [`CacheBatch`] ([`BufferSink`]): the
/// client gets each read's bytes at once, and the cache file gets them when
/// the batch is due, under the same policy as the zero-copy loop's `pipe_B`.
///
/// Errors leave the upstream as [`splice_proxy_body`]'s do.
pub(super) async fn splice_proxy_body_tls(
    mut xfer: BodyTransfer<'_, CacheBatch<BufferSink>>,
    upstream: &mut UpstreamConn,
) -> Result<BodyOutcome, DownloadFailure> {
    drive_reads(&mut xfer, upstream).await?;
    xfer.flush().await?;
    Ok(xfer.finish())
}

/// The read loop of [`splice_proxy_body_tls`]: accumulate a read into the
/// batch buffer, land the batch when due, deliver the read to the client,
/// repeat until the body is exhausted.
///
/// Every failure returns straight out, leaving the not-yet-written bytes in
/// the batch for the caller's [`CacheWriter::salvage`].
async fn drive_reads(
    xfer: &mut BodyTransfer<'_, CacheBatch<BufferSink>>,
    upstream: &mut UpstreamConn,
) -> Result<(), DownloadFailure> {
    let config = global_config();
    let range_filter = xfer.range_filter;

    // One pinned re-armable sleep per body for the http_timeout deadline
    // and one for the rate-check tick, instead of two fresh `Timeout`
    // futures per chunk (see `wait_socket_rated` for the rationale).
    let outer = tokio::time::sleep(config.http_timeout);
    tokio::pin!(outer);
    let tick = tokio::time::sleep(RATE_TICK_PERIOD);
    tokio::pin!(tick);

    while xfer.remaining > 0 {
        xfer.check_upstream_rate()?;

        // Every delivery out of the buffer has finished by now, so once all
        // of it is on disk it is reused from its start. A full buffer still
        // holding unwritten bytes (an early flush left its batch below the
        // threshold) is landed first.
        if xfer.cache.buffer().sink.is_full() {
            xfer.flush().await?;
        }
        xfer.cache.buffer_mut().sink.recycle();

        // Step 1: async read from TLS stream into the batch buffer
        // The outer http_timeout ensures a fully stalled connection is killed even if
        // rate_check_timeframe > http_timeout.
        let start = xfer.cache.buffer().sink.buf.len();
        let to_read = xfer.remaining.min((BufferSink::CAPACITY - start) as u64);
        debug_assert!(
            to_read <= (xfer.cache.buffer().sink.buf.capacity() - start) as u64,
            "a read never outgrows the buffer sized by BufferSink::new"
        );
        outer
            .as_mut()
            .reset(tokio::time::Instant::now() + config.http_timeout);

        loop {
            let filled = xfer.cache.buffer().sink.buf.len() - start;
            let budget = to_read - filled as u64;
            if budget == 0 {
                // Buffer full, or the body is exhausted.
                break;
            }

            if filled > 0 {
                // Bytes in hand: probe the stream once and hand them on the
                // moment it runs dry. One `poll_read` on a `TlsStream` yields
                // about one 16 KiB TLS record however much capacity it is
                // offered, so without this the loop would pay a client write
                // per record. Never *park* to fill the buffer, though -- that
                // would turn a sub-buffer download into store-and-forward.
                // (Dropping a `Pending` `read_buf` future loses nothing: it
                // polls the stream once and any decrypted plaintext stays in
                // the TLS session's own buffer.)
                let mut taken = (&mut *upstream).take(budget);
                let read_fut = taken.read_buf(&mut xfer.cache.buffer_mut().sink.buf);
                tokio::pin!(read_fut);
                match std::future::poll_fn(|cx| Poll::Ready(read_fut.as_mut().poll(cx))).await {
                    Poll::Pending => break,
                    Poll::Ready(Ok(0)) => return Err(tls_premature_eof()),
                    Poll::Ready(Ok(n)) => {
                        metrics::BYTES_DOWNLOADED_UPSTREAM.increment_by(n as u64);
                        continue;
                    }
                    Poll::Ready(Err(err)) => return Err(upstream_io(err)),
                }
            }

            // Empty-handed: this is the transfer's genuine stall point, so it
            // keeps the rate tick and the `http_timeout` deadline, and it is
            // where an aging batch is landed (see [`CacheBatch`]). The read
            // borrows the buffer the flush writes from, so a stale batch
            // ends the park: the read is dropped (losing nothing, as above),
            // the batch lands, and the park starts over.
            let parked = {
                let batch = xfer.cache.buffer();
                let stale_armed = !batch.is_empty();
                let stale = batch.until_stale();
                tokio::pin!(stale);
                let mut taken = (&mut *upstream).take(budget);
                let read_fut = taken.read_buf(&mut xfer.cache.buffer_mut().sink.buf);
                tokio::pin!(read_fut);
                loop {
                    tokio::select! {
                        biased;
                        // The pinned future is re-polled (not re-created) after a
                        // tick fires, so no read progress is ever cancelled.
                        result = &mut read_fut => match result {
                            Ok(n) => break Some(n),
                            Err(err) => return Err(upstream_io(err)),
                        },
                        () = &mut tick, if xfer.rate_checker.is_some() => {
                            let rc = xfer
                                .rate_checker
                                .as_mut()
                                .expect("guarded by rate_checker.is_some()");
                            rc.add(0);
                            if let Some(rate) = rc.check_fail() {
                                return Err(UpstreamError::rate(rate).into());
                            }
                            tick.as_mut()
                                .reset(tokio::time::Instant::now() + RATE_TICK_PERIOD);
                        }
                        () = &mut outer => {
                            metrics::HTTP_TIMEOUT_UPSTREAM_READ.increment();
                            return Err(UpstreamError::timeout("upstream TLS read timed out", config.http_timeout).into());
                        }
                        () = &mut stale, if stale_armed => break None,
                    }
                }
            };
            let Some(n) = parked else {
                xfer.flush().await?;
                continue;
            };
            if n == 0 {
                return Err(tls_premature_eof());
            }
            metrics::BYTES_DOWNLOADED_UPSTREAM.increment_by(n as u64);
        }
        let got = xfer.cache.buffer().sink.buf.len() - start;
        debug_assert!(
            got > 0,
            "a batch only ends with bytes; every failure returns"
        );

        let chunk = xfer.note_chunk(got);

        // Step 2: queue the read for the cache and land the batch once it is
        // due. A due batch is written before the client write below, so
        // concurrent clients see progress without being gated on this
        // client's send speed.
        xfer.cache.buffer_mut().queue(got);
        xfer.flush_if_due().await?;

        // Step 3: deliver the read. It stays in the buffer until the next
        // iteration, landed or not, so the delivery reads it in place.
        let client_range = range_overlap(chunk.start, got, range_filter.skip, range_filter.send);
        if let Some(client) = xfer.client_status.client_to_write()
            && !client_range.is_empty()
        {
            let batched = start + client_range.start..start + client_range.end;
            write_client_or_demote(xfer, client, batched).await?;
            xfer.maybe_demote()?;
        }
    }

    Ok(())
}

fn tls_premature_eof() -> DownloadFailure {
    UpstreamError::protocol("TLS upstream closed prematurely").into()
}

/// Write `batched`, a range of the userspace loop's batch buffer, to the
/// client with rate checking, translating client failures into
/// [`ClientStatus`] transitions instead of hard errors: a slow or gone client
/// must not abort the download (late joiners depend on it).
///
/// A client rate-check trip after progress leaves `DemoteRequested` (the
/// caller adjudicates via [`BodyTransfer::maybe_demote`]); every client
/// failure goes through [`BodyTransfer::abort_client`] and leaves `Aborted`,
/// so the download continues cache-only. The only error returned is a cache
/// failure from one of the two [`CacheBatch`] flush points in here: before
/// parking on a back-pressuring client, and before a demotion hand-off,
/// whose file-serve task reads the partial from `client_file_pos`.
///
/// The range is read in place on every write attempt: the delivery flushes
/// the batch, which borrows the buffer, so it cannot hold a slice of it
/// across one.
async fn write_client_or_demote<'a>(
    xfer: &mut BodyTransfer<'a, CacheBatch<BufferSink>>,
    client: &'a TcpStream,
    batched: Range<usize>,
) -> Result<(), DownloadFailure> {
    let mut written = 0;
    while written < batched.len() {
        let unsent = &xfer.cache.buffer().sink.buf[batched.start + written..batched.end];
        match client.try_write(unsent) {
            Ok(0) => {
                xfer.abort_client(
                    ClientError::io("write client body", ErrorKind::WriteZero.into()).into(),
                );
                return Ok(());
            }
            Ok(n) => {
                written += n;
                if let Some(trigger) = xfer.note_client_bytes(n) {
                    xfer.flush().await?;
                    xfer.request_demote(client, trigger);
                    return Ok(());
                }
            }
            Err(err) if err.kind() == ErrorKind::WouldBlock => {
                // Nothing grows the partial while this task waits here, so a
                // slow client would otherwise throttle every other reader.
                xfer.flush().await?;
                if let Err(err) = wait_writable_rated(
                    client,
                    &mut xfer.client_rate_checker,
                    global_config().http_timeout,
                )
                .await
                {
                    xfer.abort_client(err.into());
                    return Ok(());
                }
            }
            Err(err) => {
                xfer.abort_client(ClientError::io("splice client write", err).into());
                return Ok(());
            }
        }
    }
    Ok(())
}

/// Hand the client to a task that serves the remaining bytes of the
/// download from the cache file via [`async_sendfile_unfinished`], like a
/// sendfile late joiner. The request was already counted as
/// `REQUESTS_SPLICE` when its response headers were emitted; only the bytes
/// flow through `BYTES_SERVED_SENDFILE`.
///
/// The task owns duplicates of both descriptors, so the handoff stays valid
/// across the producer's rename or unlink. Its `JoinHandle` leaves the loop
/// as [`ClientEnd::Demoted`]; see [`ClientEnd`] for where it may be awaited.
fn spawn_file_serve(
    client: &TcpStream,
    cache: &CacheWriterCore,
    content_start: u64,
    content_length: u64,
    barrier: &DownloadBarrier,
    peer: Option<ClientInfo>,
) -> std::io::Result<DemotedDelivery> {
    // The duplicate shares the Tokio socket's nonblocking flag.
    let client = TcpStream::from_std(client.as_fd().try_clone_to_owned()?.into())?;
    // A duplicate keeps the inode readable across rename or unlink and leaves
    // the write lease with the producer. Both sides use explicit offsets.
    let file = CacheFile::from(cache.file().as_fd().try_clone_to_owned()?);
    let cache_path = cache.path.clone();
    let receiver = barrier.subscribe();
    let status = Arc::clone(barrier.status());

    Ok(tokio::spawn(async move {
        debug!(
            "splice proxy: starting to serve remaining bytes of {cache_path} from the cache file for the demoted client at offset {content_start} ({content_length} bytes remaining)"
        );

        // The final size is unknown (file still growing), so always hint.
        hint_sequential_read(&file, u64::MAX, &cache_path);

        metrics::CLIENTS_DEMOTED.increment();

        let TransferOutcome { transferred, end } = async_sendfile_unfinished(
            &client,
            &file,
            &cache_path,
            content_start,
            content_length,
            receiver,
            status,
        )
        .await;
        let end = match end {
            DeliveryEnd::Complete => {
                debug!(
                    "splice proxy: demoted client file-serve complete, sent {transferred} bytes from cache offset {content_start}"
                );
                DeliveryEnd::Complete
            }
            DeliveryEnd::Aborted(failure) => {
                // The connection task still owns the original descriptor while
                // it fills the cache. Dropping this task's dup alone sends no FIN.
                shutdown_client_write(&client);
                DeliveryEnd::Aborted(failure.conclude(peer.as_ref(), format_args!(
                    "splice proxy: demoted client delivery of {cache_path} stopped at cache offset {}; the client did not get the full body",
                    content_start + transferred,
                )))
            }
        };
        TransferOutcome { transferred, end }
    }))
}

/// The leading bytes of pipe A. Only pipe operations change this state, so
/// callers cannot forget to account a tee or a partial client splice.
enum PipeHead {
    Unique,
    Duplicated(NonZero<usize>),
}

/// Owns both pipes and their fan-out state. Received bytes are unique until
/// `duplicate` tees them; `send_to_client` and `discard_duplicate` retire only
/// that duplicated head. Failure recovery first lands B, discards A's copies,
/// then lands its unique tail, including a tail behind a partial tee.
pub(super) struct SplicePipes {
    upstream_tx: pipe::Sender,
    upstream_rx: pipe::Receiver,
    upstream_fd: Arc<OwnedFd>,
    cache: CacheBatch<PipeSink>,
    head: PipeHead,
}

impl SplicePipes {
    fn new() -> std::io::Result<Self> {
        let (upstream_tx, upstream_rx) = create_pipe()?;
        let upstream_fd = Arc::new(upstream_rx.as_fd().try_clone_to_owned()?);
        let (cache_tx, cache_rx) = create_pipe()?;
        Ok(Self {
            upstream_tx,
            upstream_rx,
            upstream_fd,
            cache: CacheBatch::with_sink(PipeSink::new(cache_rx, cache_tx)?),
            head: PipeHead::Unique,
        })
    }

    fn receive(&mut self, upstream: &impl std::os::fd::AsFd, budget: usize) -> nix::Result<usize> {
        debug_assert!(
            !self.has_duplicate(),
            "the previous fan-out must consume its duplicated head before receiving"
        );
        // The previous fan-out consumed its whole batch. This transition is
        // inside the receive operation, including when it ends in EOF/error.
        self.head = PipeHead::Unique;
        splice(
            upstream,
            None,
            &self.upstream_tx,
            None,
            budget,
            SpliceFFlags::SPLICE_F_MOVE | SpliceFFlags::SPLICE_F_MORE,
        )
    }

    fn duplicate(&mut self, count: usize) -> nix::Result<usize> {
        debug_assert!(
            matches!(self.head, PipeHead::Unique),
            "tee must not duplicate a head already queued for the cache"
        );
        let teed = tee(
            &self.upstream_rx,
            &self.cache.sink.tx,
            count,
            SpliceFFlags::empty(),
        )?;
        if let Some(count) = NonZero::new(teed) {
            self.head = PipeHead::Duplicated(count);
            self.cache.queue(teed);
        }
        Ok(teed)
    }

    const fn has_duplicate(&self) -> bool {
        matches!(self.head, PipeHead::Duplicated(_))
    }

    /// Move up to `count` unique bytes from `pipe_A` behind the pending
    /// `pipe_B` batch: the cache-only fan-out. A pipe-to-pipe splice moves
    /// page references, with no copy and no blocking-pool hop. A `pipe_B`
    /// out of room -- bytes or buffer slots, which small segments use up
    /// first -- takes a short count or returns `EAGAIN`, never a wait.
    fn stash(&mut self, count: usize) -> nix::Result<usize> {
        debug_assert!(
            matches!(self.head, PipeHead::Unique),
            "cache-only writes consume unique pipe bytes"
        );
        let moved = splice(
            &self.upstream_rx,
            None,
            &self.cache.sink.tx,
            None,
            count,
            SpliceFFlags::SPLICE_F_MOVE | SpliceFFlags::SPLICE_F_NONBLOCK,
        )?;
        if moved > 0 {
            self.cache.queue(moved);
        }
        Ok(moved)
    }

    fn send_to_client(
        &mut self,
        client: &impl std::os::fd::AsFd,
        limit: usize,
    ) -> nix::Result<usize> {
        let PipeHead::Duplicated(remaining) = self.head else {
            unreachable!("client splices only consume bytes already teed to the cache");
        };
        let sent = splice(
            &self.upstream_rx,
            None,
            client,
            None,
            remaining.get().min(limit),
            SpliceFFlags::SPLICE_F_MOVE | SpliceFFlags::SPLICE_F_MORE,
        )?;
        self.head =
            NonZero::new(remaining.get() - sent).map_or(PipeHead::Unique, PipeHead::Duplicated);
        Ok(sent)
    }

    async fn discard_duplicate(&mut self) -> std::io::Result<()> {
        while self.has_duplicate() {
            match self.send_to_client(dev_null()?, usize::MAX) {
                Ok(0) => {
                    return Err(std::io::Error::new(
                        ErrorKind::UnexpectedEof,
                        "pipe closed while discarding duplicated bytes",
                    ));
                }
                Ok(_) | Err(nix::errno::Errno::EINTR) => {}
                Err(nix::errno::Errno::EAGAIN) => {
                    clear_pipe_readable_cache(&self.upstream_rx);
                    self.upstream_rx.readable().await?;
                }
                Err(err) => return Err(errno_to_io_error(err, "discarding duplicated pipe bytes")),
            }
        }
        Ok(())
    }

    async fn salvage_into(mut self, core: &mut CacheWriterCore) -> Result<(), DownloadFailure> {
        core.drain_pipe(&self.cache.sink.rx).await?;
        self.discard_duplicate().await.map_err(internal_io)?;
        core.drain_pipe(&self.upstream_fd).await?;
        Ok(())
    }
}

/// Both body loops' cache-file batch: the bytes received but not yet in the
/// cache file, held by a sink -- `pipe_B` for the zero-copy loop
/// ([`PipeSink`]), the read buffer for the userspace loop ([`BufferSink`])
/// -- plus the policy for when they are landed.
///
/// Landing costs one blocking-pool round trip ([`drain_pipe_to_file`] or
/// [`pwrite_all`] runs on the pool), and a busy socket or a TLS
/// stream hands back about one segment or one 16 KiB record per read, so
/// landing every read would mean one round trip per read. Letting the
/// bytes sit turns that into one per [`Self::FLUSH_THRESHOLD`]. The flush
/// points, and why each exists:
///
/// - the threshold, and the very first bytes of the transfer -- eager,
///   mirroring `DownloadBarrier::ping_batched`'s unbatched first ping: a
///   download below the threshold would otherwise put nothing on disk until
///   it finished, and a joiner or a demoted client, both of which read the
///   partial file, would see pure store-and-forward latency. Only while
///   nothing is on disk yet: a body prefix that landed before the loop
///   already carried that first ping, and an eager flush behind it would
///   cost a pool round trip that wakes nobody;
/// - the sink full: a full `pipe_B` would park the tee on a pipe nothing
///   else drains, and a full read buffer has no room for the next read;
/// - before parking on a back-pressuring client: nothing grows the partial
///   while the loop waits there, so a slow client would otherwise throttle
///   every other reader;
/// - before the demotion hand-off: the file-serve task reads the partial
///   from `client_file_pos`;
/// - before anything else writes the cache file (a direct `pipe_A` drain):
///   `CacheWriter::file_offset` is one cursor and the pending bytes come
///   earlier in the body ([`CacheWriterRef::write_through`] pairs the two
///   drains). The zero-copy loop's cache-only batches do not write directly:
///   they join `pipe_B` ([`BodyTransfer::write_cache_only`]);
/// - a batch older than [`Self::MAX_BATCH_AGE`] while parked for upstream.
///   That park is deliberately not an unconditional flush point: every batch
///   ends on an EAGAIN probe (a `Pending` read on the TLS stream), so
///   flushing there would give back all of the batching, and joiners already
///   blocked in `receiver.changed()` lose nothing, since `ping_batched` wakes
///   them at this granularity anyway. A client that *joins* during the park
///   reads the file's current size, though, so the age bounds how far behind
///   the received bytes that size may be;
/// - loop end ([`CacheWriterRef::flush`] at the exit of both loops), and the
///   exit [`CacheWriter::salvage`] on failure.
///
/// Neither sink ever makes the client wait for the cache file: the client
/// gets each read as it arrives, and the batch lands behind it.
///
/// `pending` is a heuristic for that policy, never a splice count: the
/// pipe drains empty the pipe whatever it says, so a drift could only
/// mis-time a flush, not wedge one.
pub(super) struct CacheBatch<S> {
    sink: S,
    /// Bytes queued since the last flush.
    pending: usize,
    /// When the oldest byte of the current batch was queued; `None` while
    /// the batch is empty.
    queued_at: Option<coarsetime::Instant>,
}

impl<S> CacheBatch<S> {
    /// Matches `PIPE_BUFFER_SIZE` (so a full `pipe_B` is exactly a due
    /// batch) and `DownloadBarrier::ping_batched`'s threshold (so the file
    /// grows on the same granularity joiners are woken at).
    const FLUSH_THRESHOLD: usize = PIPE_BUFFER_SIZE as usize;

    /// How stale the on-disk file may get while the loop is parked waiting
    /// for upstream. Long enough that a saturated upstream fills a whole
    /// batch first (so the batching is untouched where it pays), short
    /// enough that a client joining a trickling download reads a file that
    /// is current to within a fraction of a second.
    const MAX_BATCH_AGE: coarsetime::Duration = coarsetime::Duration::from_millis(200);

    fn with_sink(sink: S) -> Self {
        Self {
            sink,
            pending: 0,
            queued_at: None,
        }
    }

    const fn is_empty(&self) -> bool {
        self.pending == 0
    }

    /// Track pending cache bytes for the flush policy. The sink state
    /// belongs to the owner that filled it.
    fn queue(&mut self, count: usize) {
        self.pending += count;
        self.queued_at.get_or_insert_with(coarsetime::Instant::now);
    }

    /// Whether the batch is due: at the threshold, or while no byte of the
    /// transfer has `landed_once` in the file.
    const fn is_due(&self, landed_once: bool) -> bool {
        self.pending >= Self::FLUSH_THRESHOLD || (!landed_once && !self.is_empty())
    }

    /// Reset the policy for a flush that is about to land every pending byte.
    fn mark_flushed(&mut self) {
        self.pending = 0;
        self.queued_at = None;
    }

    /// Sleep until the current batch reaches [`Self::MAX_BATCH_AGE`]; for
    /// the `select!` of the upstream park, guarded by `!is_empty()`.
    fn until_stale(&self) -> tokio::time::Sleep {
        let age = self
            .queued_at
            .map_or(coarsetime::Duration::from_secs(0), |at| at.elapsed());
        tokio::time::sleep(Self::MAX_BATCH_AGE.saturating_sub(age).into())
    }
}

/// The zero-copy loop's sink: `pipe_B`, holding the bytes teed from `pipe_A`.
struct PipeSink {
    // Only blocking drains read pipe_B; release its reactor registration and
    // retain the nonblocking descriptor directly for those jobs.
    rx: Arc<OwnedFd>,
    tx: pipe::Sender,
}

impl PipeSink {
    fn new(rx: pipe::Receiver, tx: pipe::Sender) -> std::io::Result<Self> {
        Ok(Self {
            rx: Arc::new(rx.into_nonblocking_fd()?),
            tx,
        })
    }
}

/// The userspace loop's sink: its read buffer. Reads append to it; the
/// bytes before `landed` are in the cache file, the rest are the batch.
/// Landed bytes stay until [`Self::recycle`], because a delivery may still
/// be reading them: the client is written from the buffer in place.
pub(super) struct BufferSink {
    buf: Vec<u8>,
    landed: usize,
}

impl BufferSink {
    /// One batch: a full buffer is exactly a due batch when nothing of it
    /// landed early.
    const CAPACITY: usize = CacheBatch::<Self>::FLUSH_THRESHOLD;

    /// A buffer for a body of `body_len` bytes: one batch, or the whole body
    /// when it is smaller. The reads never outgrow that allocation -- the
    /// buffer only ever holds bytes of this body, and each read is capped at
    /// the room left below [`Self::CAPACITY`] -- so a small index does not
    /// pin a whole batch's worth of memory for the transfer.
    fn new(body_len: u64) -> Self {
        let capacity =
            usize::try_from(body_len).map_or(Self::CAPACITY, |len| len.min(Self::CAPACITY));
        Self {
            buf: Vec::with_capacity(capacity),
            landed: 0,
        }
    }

    fn is_full(&self) -> bool {
        self.buf.len() >= Self::CAPACITY
    }

    /// Every byte in the buffer is in the cache file. The batch's `pending`
    /// count cannot answer this: a flush resets it before the write that
    /// may fail.
    const fn is_landed(&self) -> bool {
        self.landed == self.buf.len()
    }

    /// Reuse the buffer from its start once every byte in it is on disk.
    /// Only between reads, when no delivery is reading it any more.
    fn recycle(&mut self) {
        if self.is_landed() {
            self.buf.clear();
            self.landed = 0;
        }
    }
}

/// Status of the first (splice) client after a tee+splice iteration.
///
/// The socket lives in the two variants that still own one, so "is there a
/// client to write to" and "where is it" are one question -- answered by
/// [`Self::client_to_write`], the only way to reach the socket at all.
enum ClientStatus<'a> {
    /// Client is still connected and receiving data at acceptable speed.
    Active(&'a TcpStream),
    /// No client was ever attached (parallel-hack nudge): cache-only from
    /// the first byte. Unlike [`Self::Aborted`] there is no metric and
    /// no log line -- nothing was lost -- and the transfer ends as
    /// [`ClientEnd::Absent`], not [`ClientEnd::Aborted`].
    Absent,
    /// The delivery ended mid-transfer; its failure is concluded.
    Aborted(ReportedDelivery),
    /// A client checker (`trigger`) asked for a demotion and the teed bytes
    /// still in `pipe_A` have been drained; `BodyTransfer::maybe_demote`
    /// adjudicates.
    DemoteRequested {
        /// The socket the spawned file-serve task takes over.
        client: &'a TcpStream,
        /// Which client checker asked for the demotion, for its log line.
        trigger: DemoteTrigger,
    },
    /// A file-serve task has been spawned and is now responsible for the
    /// client; the loop carries on cache-only.
    Demoted(DemotedDelivery),
}

impl<'a> ClientStatus<'a> {
    /// The socket this transfer may still write body bytes to.  `None`
    /// once the client is absent, gone, or owned by a file-serve task --
    /// all of which mean "carry on cache-only".
    const fn client_to_write(&self) -> Option<&'a TcpStream> {
        // `DemoteRequested` still holds the socket, but the bytes it owes are
        // the file-serve task's to send once `maybe_demote` hands it over;
        // every other non-`Active` state has nothing attached at all.
        match self {
            Self::Active(client) => Some(client),
            Self::Absent | Self::Aborted(_) | Self::DemoteRequested { .. } | Self::Demoted(_) => {
                None
            }
        }
    }
}

/// Shared tee+splice fan-out: consume `got` bytes from `pipe_A`, duplicate to `pipe_B`,
/// splice `pipe_A→client` and, once the batch is due, `pipe_B→cache`.
///
/// If the client disconnects mid-transfer, the function continues to drain `pipe_A` and
/// write to the cache file so concurrent clients can still complete. A
/// tripped client checker leaves `ClientStatus::DemoteRequested` for
/// [`BodyTransfer::maybe_demote`].
async fn tee_and_splice(
    xfer: &mut BodyTransfer<'_, SplicePipes>,
    got: usize,
) -> Result<(), DownloadFailure> {
    let mut remaining = got;

    while remaining > 0 {
        if let Some(client) = xfer.client_status.client_to_write() {
            // Step 2: tee pipe_A → pipe_B (duplicates without consuming from pipe_A)
            // Same optimistic-then-park pattern as Step 1: try tee first and
            // only `select!`-park on EAGAIN, after clearing both caches.
            let teed: usize = loop {
                let res = xfer.cache.pipes_mut().duplicate(remaining);

                let _: Never = match res {
                    Ok(0) => {
                        return Err(internal_io(std::io::Error::new(
                            ErrorKind::UnexpectedEof,
                            "tee returned 0",
                        )));
                    }
                    Ok(n) => break n,
                    Err(nix::errno::Errno::EINTR) => continue,
                    // `pipe_B` is full: nothing but this loop drains it, so
                    // parking on its writability would hang. This is also the
                    // path that keeps the batch correct when `F_SETPIPE_SZ`
                    // failed and the pipe is smaller than
                    // `CacheBatch::FLUSH_THRESHOLD`.
                    Err(nix::errno::Errno::EAGAIN) if !xfer.cache.batch().is_empty() => {
                        xfer.flush().await?;
                        continue;
                    }
                    Err(nix::errno::Errno::EAGAIN) => {
                        clear_pipe_readable_cache(&xfer.cache.pipes().upstream_rx);
                        clear_pipe_writable_cache(&xfer.cache.batch().sink.tx);
                        tokio::select! {
                            r = xfer.cache.pipes().upstream_rx.readable() => r.map_err(internal_io)?,
                            w = xfer.cache.batch().sink.tx.writable() => w.map_err(internal_io)?,
                        }
                        continue;
                    }
                    Err(err) => {
                        return Err(internal_io(errno_to_io_error(err, "tee failed")));
                    }
                };
            };

            // Step 3: hand the teed bytes to the cache batch, which drains
            // `pipe_B` to the file once the batch is due (see [`CacheBatch`]).
            // A due batch is written before the client splice below, so
            // concurrent clients still see progress without being gated on a
            // potentially slow first client.
            xfer.flush_if_due().await?;

            // Step 4: splice pipe_A → client (may be slow, but no longer blocks cache)
            // pipe_A always has data on entry (just filled by tee), so try the
            // splice optimistically and only park on EAGAIN. This keeps
            // `wait_writable_rated`'s rc.add(0) ticks and http_timeout intact
            // — they only run when the client is actually back-pressuring,
            // not on every busy iteration where pipe-readable would otherwise
            // win the `select!` race and cancel them mid-flight.
            while xfer.cache.pipes().has_duplicate() {
                let result = raw_socket_io(client, Interest::WRITABLE, || {
                    xfer.cache.pipes_mut().send_to_client(client, usize::MAX)
                });

                let _: Never = match result {
                    Ok(0) => {
                        xfer.abort_client_mid_tee(zero_client_splice_failure())
                            .await?;
                        break;
                    }
                    Ok(n) => {
                        if let Some(trigger) = xfer.note_client_bytes(n) {
                            // A client checker tripped: discard the remaining
                            // teed bytes (the cache already has them) and
                            // hand off to the caller's `maybe_demote`.
                            xfer.cache
                                .pipes_mut()
                                .discard_duplicate()
                                .await
                                .map_err(internal_io)?;

                            // The file-serve task the caller may spawn
                            // takes over from `client_file_pos` by reading
                            // the partial file, so every byte delivered so
                            // far has to be on disk first.
                            xfer.flush().await?;
                            xfer.request_demote(client, trigger);
                            break;
                        }

                        continue;
                    }
                    Err(nix::errno::Errno::EINTR) => continue,
                    Err(nix::errno::Errno::EAGAIN) => {
                        // About to park on a back-pressuring client. Land the
                        // batch first: a joiner reads the partial file, and
                        // nothing else grows it while this task waits here, so
                        // deferring would let one slow client throttle every
                        // other reader until it recovers, times out or is
                        // demoted. Parking on *upstream* is deliberately not a
                        // flush point -- see [`CacheBatch`]. A wakeup from the
                        // client draining during the flush stays cached:
                        // `raw_socket_io` cleared the cache at the EAGAIN, not
                        // after the flush. Waiting on the client alone
                        // suffices: `pipe_A` already holds the bytes and only
                        // this task writes to it.
                        xfer.flush().await?;
                        if let Err(err) = wait_writable_rated(
                            client,
                            &mut xfer.client_rate_checker,
                            global_config().http_timeout,
                        )
                        .await
                        {
                            xfer.abort_client_mid_tee(err.into()).await?;
                            break;
                        }
                        continue;
                    }
                    Err(err) => {
                        xfer.abort_client_mid_tee(client_splice_failure(err))
                            .await?;
                        break;
                    }
                };
            }

            remaining = remaining
                .checked_sub(teed)
                .expect("splice should not return more than requested");
        } else {
            // Client is absent, gone or demoted — cache only (no tee
            // needed). The batch's `remaining` bytes are all `pipe_A` holds.
            xfer.write_cache_only(remaining).await?;
            remaining = 0;
        }
    }

    Ok(())
}

/// Return the sub-slice of `buf` (which represents file bytes at
/// `[buf_file_start, buf_file_start + buf.len())`) that overlaps the client
/// range `[range_start, range_start + range_len)`.
#[must_use]
pub(super) fn range_slice(
    buf: &[u8],
    buf_file_start: u64,
    range_start: u64,
    range_len: u64,
) -> &[u8] {
    &buf[range_overlap(buf_file_start, buf.len(), range_start, range_len)]
}

/// The index range within a buffer of `buf_len` bytes at file offset
/// `buf_file_start` that overlaps the client range `[range_start,
/// range_start + range_len)`; empty when they do not overlap.
#[must_use]
fn range_overlap(
    buf_file_start: u64,
    buf_len: usize,
    range_start: u64,
    range_len: u64,
) -> Range<usize> {
    let buf_end = buf_file_start + buf_len as u64;
    let range_end = range_start + range_len;
    let overlap_start = buf_file_start.max(range_start);
    let overlap_end = buf_end.min(range_end);
    if overlap_start >= overlap_end {
        return 0..0;
    }
    #[expect(
        clippy::cast_possible_truncation,
        reason = "overlap offsets are bounded by buf_len which fits in usize"
    )]
    let local_start = (overlap_start - buf_file_start) as usize;
    #[expect(
        clippy::cast_possible_truncation,
        reason = "overlap offsets are bounded by buf_len which fits in usize"
    )]
    let local_end = (overlap_end - buf_file_start) as usize;
    local_start..local_end
}

/// Splice everything a pipe holds into the cache file at `offset`, and
/// return the offset behind what landed.
///
/// Count-free by design. Every caller wants the pipe emptied -- `pipe_B`'s
/// batch, `pipe_A` when it cannot join it, either pipe on the exit salvage --
/// and taking a byte count instead would make the caller's bookkeeping a
/// correctness input: a count larger than the pipe's contents waits for bytes
/// nobody will ever write (the write ends live in the caller's frame) and
/// wedges the download with every joiner behind its barrier. The pipe is
/// `O_NONBLOCK` (tokio owns it) and the destination is a regular file, which
/// never returns `EAGAIN`, so `EAGAIN` here means exactly "the pipe is empty"
/// and ends the drain; `Ok(0)` (write end closed and pipe empty) cannot happen
/// while the caller holds the write end, and ends it too.
///
/// Blocking: splicing into a file is a disk write. The whole loop runs in one
/// [`CacheWriterCore::run_write`] job, which keeps both descriptors open if
/// its awaiting future is cancelled.
///
/// A partial write followed by an error ends the writer. Quota rollback
/// measures the file after the job has released its lease.
fn drain_pipe_to_file(src: &OwnedFd, file: &CacheFile, mut offset: i64) -> std::io::Result<i64> {
    loop {
        static_assert!(PIPE_BUFFER_SIZE > 0);
        match splice(
            src.as_fd(),
            None,
            file.as_fd(),
            Some(&mut offset),
            PIPE_BUFFER_SIZE as usize,
            SpliceFFlags::SPLICE_F_MOVE,
        ) {
            Ok(0) | Err(nix::errno::Errno::EAGAIN) => return Ok(offset),
            Ok(_) | Err(nix::errno::Errno::EINTR) => {}
            Err(err) => return Err(errno_to_io_error(err, "splice to cache file failed")),
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::test_support::{
        connected_tcp_pair, connection_details, download_barrier, install_runtime_details,
        kept_partial, local_client,
    };
    use std::task::{Context, Waker};

    use super::*;
    use crate::{
        active_downloads::{AbortReason, ActiveDownloadStatus},
        guards::Consequence,
        partial_file::{DownloadTarget, create_scratch_file},
    };

    #[tokio::test]
    async fn zero_length_client_splice_is_source_eof_not_peer_loss() {
        let failure = zero_client_splice_failure();
        assert!(matches!(failure, DeliveryFailure::Internal(_)));
        assert!(!failure.is_peer_disconnect());
        let before = metrics::CLIENT_DISCONNECTED_MID_BODY.get();
        let _reported = failure.conclude(None, format_args!("zero-length client splice"));
        assert_eq!(metrics::CLIENT_DISCONNECTED_MID_BODY.get(), before);
    }

    async fn assert_demotion_suffix(delivery: DemotedDelivery, mut peer: TcpStream) {
        tokio::time::timeout(Duration::from_secs(5), async {
            let outcome = delivery.await.unwrap();
            assert!(matches!(outcome.end, DeliveryEnd::Complete), "{outcome:?}");
            assert_eq!(outcome.transferred, 6);
            let mut payload = Vec::new();
            peer.read_to_end(&mut payload).await.unwrap();
            assert_eq!(payload, b"suffix");
        })
        .await
        .expect("the demoted task delivers the suffix and releases its socket");
    }

    #[test]
    fn demotion_serves_the_renamed_inode_after_the_writer_releases_its_lease() {
        install_runtime_details();
        // Keep sendfile queued until the producer has released its lease.
        let (runtime, resume) = paused_blocking_runtime();
        runtime.block_on(async {
            let scratch = ScratchFile::new();
            std::fs::write(&scratch.path, b"prefix-suffix").unwrap();
            nix::unistd::lseek(&scratch.file, 3, nix::unistd::Whence::SeekSet).unwrap();
            let barrier = cache_barrier(&scratch.path).await;
            let lease = Arc::downgrade(&barrier.write_lease());
            let writer = CacheWriter::new(scratch.file, 13, None, &barrier, &scratch.path);
            std::fs::rename(&scratch.path, scratch.path.with_extension("complete")).unwrap();
            std::fs::write(&scratch.path, b"wrong contents").unwrap();
            let (peer, client) = connected_tcp_pair().await;
            let delivery = spawn_file_serve(&client, &writer, 7, 6, &barrier, None).unwrap();
            drop(client);
            let (file, _) = writer.finish().await.unwrap().into_parts();
            drop(barrier);
            assert!(
                lease.upgrade().is_none(),
                "the queued reader owns no write lease"
            );

            resume.send(()).unwrap();
            assert_demotion_suffix(delivery, peer).await;
            assert_eq!(
                nix::unistd::lseek(&file, 0, nix::unistd::Whence::SeekCur).unwrap(),
                3
            );
        });
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn demotion_reads_bytes_appended_after_the_volatile_file_is_unlinked() {
        install_runtime_details();
        let dir = tempfile::tempdir().unwrap();
        let DownloadTarget {
            writer: file,
            guard: path,
            ..
        } = create_scratch_file(dir.path().join("volatile").into(), None)
            .await
            .unwrap();
        let mut barrier = cache_barrier(&path).await;
        let mut writer = CacheWriter::new(file, 0, None, &barrier, &path);
        writer
            .write_owned(Bytes::from_static(b"prefix-suf"))
            .await
            .unwrap();
        std::fs::remove_file(&*path).unwrap();
        path.defuse();
        let (peer, client) = connected_tcp_pair().await;
        let delivery = spawn_file_serve(&client, &writer, 7, 6, &barrier, None).unwrap();
        drop(client);
        // The reader has started sending from the unlinked inode and still
        // needs three bytes that the producer has yet to write.
        let mut first = [0];
        let n = tokio::time::timeout(Duration::from_secs(5), peer.peek(&mut first))
            .await
            .expect("the available suffix starts arriving")
            .unwrap();
        assert_eq!(&first[..n], b"s");
        writer
            .write_owned(Bytes::from_static(b"fix"))
            .await
            .unwrap();
        barrier.ping();
        drop(writer);
        let _rename = barrier.begin_rename();
        assert_demotion_suffix(delivery, peer).await;
    }

    fn owned_fd(fd: &impl std::os::fd::AsFd) -> Arc<OwnedFd> {
        Arc::new(fd.as_fd().try_clone_to_owned().unwrap())
    }

    async fn scratch_writer(scratch: &ScratchFile) -> CacheWriter {
        let barrier = cache_barrier(&scratch.path).await;
        CacheWriter::new(
            scratch.file.as_fd().try_clone_to_owned().unwrap().into(),
            0,
            None,
            &barrier,
            &scratch.path,
        )
    }

    /// Keep queued I/O from finishing until the test releases the sender.
    /// Dropping the sender also releases the thread if an assertion unwinds.
    fn paused_blocking_runtime() -> (tokio::runtime::Runtime, std::sync::mpsc::Sender<()>) {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .max_blocking_threads(1)
            .build()
            .unwrap();
        let resume = crate::test_support::pause_blocking_pool(&runtime);
        (runtime, resume)
    }

    #[test]
    fn cancelled_prefix_keeps_its_inode_and_write_lease_until_the_job_finishes() {
        let (runtime, resume) = paused_blocking_runtime();
        runtime.block_on(async {
            let scratch = ScratchFile::new();
            let barrier = cache_barrier(&scratch.path).await;
            let lifetime = Arc::downgrade(&barrier.write_lease());
            let mut writer = CacheWriter::new(scratch.file, 0, None, &barrier, &scratch.path);
            let mut write = Box::pin(writer.write_owned(Bytes::from_static(b"prefix")));
            assert!(
                write
                    .as_mut()
                    .poll(&mut Context::from_waker(Waker::noop()))
                    .is_pending()
            );
            drop(write);
            assert!(
                writer
                    .write_owned(Bytes::from_static(b"retry"))
                    .await
                    .is_err()
            );
            drop(barrier);
            assert!(
                lifetime.upgrade().is_some(),
                "the queued prefix retains the lease"
            );
            let original_path = scratch.path.with_extension("original");
            std::fs::rename(&scratch.path, &original_path).unwrap();
            std::fs::write(&scratch.path, b"replacement").unwrap();
            resume.send(()).unwrap();
            tokio::task::spawn_blocking(|| ()).await.unwrap();
            assert!(lifetime.upgrade().is_none());
            assert!(
                writer.finish().await.is_err(),
                "the detached write finished without handing its state back"
            );
            assert_eq!(std::fs::read(original_path).unwrap(), b"prefix");
            assert_eq!(std::fs::read(&scratch.path).unwrap(), b"replacement");
        });
    }

    #[test]
    fn cancelled_drain_keeps_both_fds_until_the_queued_job_finishes() {
        let (runtime, resume) = paused_blocking_runtime();
        runtime.block_on(async {
            let scratch = ScratchFile::new();
            let (tx, rx) = create_pipe().unwrap();
            nix::unistd::write(&tx, b"body").unwrap();
            let mut writer = scratch_writer(&scratch).await;
            let source = owned_fd(&rx);
            let file_lifetime = Arc::downgrade(&writer.core.file);
            let pipe_lifetime = Arc::downgrade(&source);
            let mut drain = Box::pin(writer.core.drain_pipe(&source));
            assert!(
                drain
                    .as_mut()
                    .poll(&mut Context::from_waker(Waker::noop()))
                    .is_pending()
            );
            drop(drain);
            assert!(
                writer.finish().await.is_err(),
                "a cancelled pipe write cannot commit"
            );
            drop(source);
            drop(scratch.file);
            drop(rx);
            drop(tx);
            assert!(
                file_lifetime.upgrade().is_some(),
                "the queued job owns its file"
            );
            assert!(
                pipe_lifetime.upgrade().is_some(),
                "the queued job owns its pipe"
            );

            let original_path = scratch.path.with_extension("original");
            std::fs::rename(&scratch.path, &original_path).unwrap();
            std::fs::write(&scratch.path, b"replacement").unwrap();
            resume.send(()).unwrap();
            tokio::task::spawn_blocking(|| ()).await.unwrap();
            assert!(
                file_lifetime.upgrade().is_none(),
                "the completed job releases its file"
            );
            assert!(
                pipe_lifetime.upgrade().is_none(),
                "the completed job releases its pipe"
            );
            assert_eq!(std::fs::read(original_path).unwrap(), b"body");
            assert_eq!(std::fs::read(&scratch.path).unwrap(), b"replacement");
        });
    }

    #[test]
    fn shutdown_fails_cache_writes_without_counting_a_disk_error() {
        use futures_util::FutureExt as _;

        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .worker_threads(1)
            .build()
            .unwrap();
        // Each writer claims its own partial.
        let (scratch, pipe_scratch) = (ScratchFile::new(), ScratchFile::new());
        let (mut writer, mut pipe_writer, pipe) = runtime.block_on(async {
            let (_, rx) = create_pipe().unwrap();
            (
                scratch_writer(&scratch).await,
                scratch_writer(&pipe_scratch).await,
                owned_fd(&rx),
            )
        });
        let handle = runtime.handle().clone();
        runtime.shutdown_background();
        let _context = handle.enter();
        let before = metrics::CACHE_IO_FAILURE.get();
        let body = Bytes::from_static(b"buffered volatile body");
        let failure = writer.write_owned(body.clone()).now_or_never().unwrap();
        assert!(matches!(failure, Err(DownloadFailure::Cache(_))));
        assert_eq!(body.as_ref(), b"buffered volatile body");
        assert!(
            pipe_writer
                .core
                .drain_pipe(&pipe)
                .now_or_never()
                .unwrap()
                .is_err()
        );
        assert_eq!(metrics::CACHE_IO_FAILURE.get(), before);
    }

    #[test]
    fn cancelled_download_accounts_for_a_write_that_finishes_after_abort() {
        use crate::cache_quota::CacheQuota;

        let (runtime, resume) = paused_blocking_runtime();
        runtime.block_on(async {
            let scratch = ScratchFile::new();
            let quota = CacheQuota::new(0, None);
            let (guard, reserved) = kept_partial(&scratch.path, &quota, 0);
            let (_, barrier) = download_barrier(
                &connection_details("writer.deb"),
                guard,
                &quota,
                Some(reserved),
            )
            .await;
            let reserved = quota.current_size();
            let mut writer = CacheWriter::new(scratch.file, 0, None, &barrier, &scratch.path);
            let (submitted, ready) = tokio::sync::oneshot::channel();
            let task = tokio::spawn(async move {
                let mut write = Box::pin(writer.write_owned(Bytes::from(vec![42; 8192])));
                assert!(
                    write
                        .as_mut()
                        .poll(&mut Context::from_waker(Waker::noop()))
                        .is_pending()
                );
                submitted.send(()).unwrap();
                write.await.unwrap();
                drop(barrier);
            });
            ready.await.unwrap();
            task.abort();
            assert!(task.await.unwrap_err().is_cancelled());
            assert_eq!(quota.current_size(), reserved);
            resume.send(()).unwrap();
            tokio::task::spawn_blocking(|| ()).await.unwrap();
            assert_eq!(std::fs::metadata(&scratch.path).unwrap().len(), 8192);
            assert_eq!(quota.current_size(), 8192);
        });
    }

    /// A cache file for the salvage tests, plus its contents so far.
    struct ScratchFile {
        _dir: tempfile::TempDir,
        path: CachePath,
        file: CacheFile,
    }

    impl ScratchFile {
        fn new() -> Self {
            let dir = tempfile::tempdir().expect("tempdir");
            let path = dir.path().join("salvage.partial");
            let file = CacheFile::from(
                crate::fs_open::nofollow_options()
                    .create_new(true)
                    .read(true)
                    .write(true)
                    .open(&path)
                    .expect("create the scratch file"),
            );
            Self {
                _dir: dir,
                path: path.into(),
                file,
            }
        }

        fn contents(&self) -> Vec<u8> {
            std::fs::read(&self.path).expect("read the scratch file")
        }
    }

    const HASHED: Option<HashAlgo> = Some(HashAlgo::Sha256);

    async fn cache_barrier(path: &CachePath) -> DownloadBarrier {
        use crate::cache_quota::CacheQuota;

        let quota = CacheQuota::new(0, None);
        let (guard, _unaccounted) = kept_partial(path, &quota, 0);
        download_barrier(&connection_details("writer.deb"), guard, &quota, None)
            .await
            .1
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn cache_prefix_error_reaches_shared_status_without_worker_registration() {
        let scratch = ScratchFile::new();
        let barrier = cache_barrier(&scratch.path).await;
        let status = Arc::clone(barrier.status());
        let mut receiver = barrier.subscribe();
        let lease = Arc::downgrade(&barrier.write_lease());
        let readonly = CacheFile::from(
            crate::fs_open::nofollow_options()
                .read(true)
                .open(&scratch.path)
                .unwrap(),
        );
        let mut writer = CacheWriter::new(readonly, 0, None, &barrier, &scratch.path);
        let before_write = metrics::CACHE_IO_FAILURE.get();
        let failure = barrier
            .run(Consequence::CloseConnection, async |_barrier| {
                writer.write_owned(Bytes::from_static(b"prefix")).await
            })
            .await
            .expect_err("read-only cache descriptor rejects writes");
        assert!(matches!(failure.failure(), DownloadFailure::Cache(_)));
        let primary = ErrorReport(failure.failure()).to_string();
        assert!(writer.finish().await.is_err());
        let _reported = failure.into_reported();
        assert_eq!(metrics::CACHE_IO_FAILURE.get(), before_write + 1);
        assert!(
            receiver.changed().await.is_err(),
            "terminal publication closes progress"
        );
        let observed = {
            let state = status.snapshot();
            let observed = match &state {
                ActiveDownloadStatus::Aborted(AbortReason::Failed(failure)) => {
                    Some(Arc::clone(failure))
                }
                ActiveDownloadStatus::Init(_)
                | ActiveDownloadStatus::Download { .. }
                | ActiveDownloadStatus::Verifying { .. }
                | ActiveDownloadStatus::Finished { .. }
                | ActiveDownloadStatus::Aborted(
                    AbortReason::Discarded { .. } | AbortReason::Declined(_),
                ) => None,
            };
            assert!(
                observed.is_some(),
                "a worker error must publish its retained cause: {state:?}"
            );
            observed.expect("asserted above")
        };
        assert!(
            matches!(observed.as_ref(), DownloadFailure::Cache(_)),
            "the published abort carries the retained cause: {observed:?}"
        );
        assert_eq!(ErrorReport(observed.as_ref()).to_string(), primary);
        assert!(
            lease.upgrade().is_none(),
            "the failed write has released its lease"
        );
        assert_eq!(scratch.contents(), [] as [u8; 0]);
    }

    /// A starved upstream surfaces as the upstream-rate failure before any
    /// file-serve task is spawned, and `finish` then concludes the un-served
    /// remainder as an internal failure.
    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn slow_upstream_wins_over_demotion() {
        use crate::nonzero;

        let scratch = ScratchFile::new();
        let mut barrier = cache_barrier(&scratch.path).await;
        let mut writer = CacheWriter::new(scratch.file, 7, None, &barrier, &scratch.path);
        let (_peer, client) = connected_tcp_pair().await;

        // A one-second window that one noted byte fills, far below the rate
        // floor: the upstream checker trips on the first check.
        let mut config = crate::config::Config::default();
        config.min_download_rate = Some(nonzero!(1_000_000));
        config.rate_check_timeframe = nonzero!(1);
        let mut xfer = BodyTransfer::new(
            BodyClient::Attached(&client, local_client()),
            writer.install_buffer(1).unwrap(),
            &mut barrier,
            SpliceRangeFilter { skip: 2, send: 1 },
            2,
            None,
            &config,
        );
        assert!(matches!(xfer.client_status, ClientStatus::Active(_)));
        assert_eq!(xfer.note_chunk(1), 0..1);
        assert!(xfer.check_upstream_rate().is_err(), "the window is armed");

        let mut starved = RateChecker::with_timeframe(nonzero!(1_000_000), nonzero!(1));
        starved.add(0);
        let trigger = DemoteTrigger::MinRate(starved.check_fail().expect("0 B in a 1 s window"));
        xfer.request_demote(&client, trigger);
        assert_eq!(xfer.client_file_pos, 9);
        assert_eq!(xfer.client_remaining, 1);
        assert!(xfer.client_status.client_to_write().is_none());
        let err = xfer
            .maybe_demote()
            .expect_err("a starved upstream must win over the demote");
        assert!(
            matches!(err, DownloadFailure::Upstream(ref upstream) if upstream.is_rate()),
            "the typed upstream-rate failure surfaces: {err:?}"
        );
        assert!(
            matches!(
                xfer.client_status,
                ClientStatus::DemoteRequested {
                    client: _,
                    trigger: DemoteTrigger::MinRate(_),
                }
            ),
            "no file-serve task may have been spawned"
        );
        assert!(
            xfer.counter.is_some(),
            "the client accounting is not handed off"
        );

        assert_eq!(xfer.note_chunk(1), 1..2);
        let outcome = xfer.finish();
        assert!(
            matches!(
                outcome.client,
                ClientEnd::Aborted(ref reported)
                    if matches!(reported.get(), DeliveryFailure::Internal(_))
            ),
            "an unadjudicated demote is a short response"
        );
        assert_eq!(outcome.client_bytes, 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn resumed_prefix_uses_original_descriptor_and_preserves_cursor() {
        use crate::cache_conditional::ServeParams;

        install_runtime_details();
        let details = connection_details("writer.deb");
        for replace in [false, true] {
            let scratch = ScratchFile::new();
            std::fs::write(&scratch.path, b"0123456789").unwrap();
            nix::unistd::lseek(&scratch.file, 3, nix::unistd::Whence::SeekSet).unwrap();
            let barrier = cache_barrier(&scratch.path).await;
            let writer = CacheWriter::new(scratch.file, 6, None, &barrier, &scratch.path);
            // No promise about outside changes: a path that is gone, or
            // names another file, is how this shows that the prefix comes
            // from the download's descriptor and no path is resolved.
            std::fs::remove_file(&scratch.path).unwrap();
            if replace {
                std::fs::write(&scratch.path, b"replacement").unwrap();
            }
            for (start, length, expected) in [(2, 5, b"2345".as_slice()), (7, 2, b"".as_slice())] {
                let (mut peer, client) = connected_tcp_pair().await;
                let range = ServeParams::Partial(
                    crate::http_range::ContentRange::new(start, start + length - 1, 10).unwrap(),
                );
                let (state, sent) = super::super::send_resumed_prefix(
                    BodyClient::Attached(&client, local_client()),
                    &details,
                    writer.file(),
                    &range,
                    6,
                )
                .await;
                assert!(matches!(state, BodyClient::Attached(..)));
                assert_eq!(sent, expected.len() as u64);
                drop(client);
                let mut received = Vec::new();
                tokio::time::timeout(Duration::from_secs(5), peer.read_to_end(&mut received))
                    .await
                    .expect("prefix delivery completes")
                    .unwrap();
                assert_eq!(received, expected, "replace={replace}, start={start}");
                assert_eq!(
                    nix::unistd::lseek(writer.file(), 0, nix::unistd::Whence::SeekCur).unwrap(),
                    3
                );
            }
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn successful_demotion_serves_only_the_remaining_range_after_client_progress() {
        use crate::nonzero;
        use tokio::io::AsyncWriteExt as _;

        install_runtime_details();
        let scratch = ScratchFile::new();
        std::fs::write(&scratch.path, b"resume-").unwrap();
        let mut barrier = cache_barrier(&scratch.path).await;
        let mut writer = CacheWriter::new(scratch.file, 7, None, &barrier, &scratch.path);
        let (mut peer, mut client) = connected_tcp_pair().await;
        client.write_all(b"sent").await.unwrap();
        let mut delivered = [0; 4];
        peer.read_exact(&mut delivered).await.unwrap();
        assert_eq!(&delivered, b"sent");

        let mut config = crate::config::Config::default();
        config.min_download_rate = Some(nonzero!(10));
        config.rate_check_timeframe = nonzero!(1);
        let mut xfer = BodyTransfer::new(
            BodyClient::Attached(&client, local_client()),
            writer.install_pipes().unwrap(),
            &mut barrier,
            SpliceRangeFilter { skip: 2, send: 10 },
            20,
            None,
            &config,
        );
        // The range excludes both "xx" and "-outside" from the resumed body.
        accumulate(xfer.cache.pipes_mut(), b"xxsentsuffix-outside");
        xfer.write_cache_only(20).await.unwrap();
        assert_eq!(xfer.note_chunk(20), 0..20);
        let trigger = xfer
            .note_client_bytes(4)
            .expect("4 client bytes fall below the 10 B/s floor");
        assert_eq!(xfer.client_file_pos, 13);
        assert_eq!(xfer.client_remaining, 6);
        xfer.check_upstream_rate()
            .expect("20 upstream bytes exceed the 10 B/s floor");
        xfer.request_demote(&client, trigger);
        assert!(xfer.client_status.client_to_write().is_none());
        xfer.maybe_demote().unwrap();
        assert!(xfer.counter.is_none(), "client accounting was handed off");
        let outcome = xfer.finish();
        assert_eq!(outcome.client_bytes, 4);
        let ClientEnd::Demoted(handle) = outcome.client else {
            unreachable!("a healthy upstream permits the demotion handoff");
        };
        drop(client);

        let _rename = barrier.begin_rename();
        assert_demotion_suffix(handle, peer).await;
    }

    /// With the whole body received, a slow upstream window fails nothing:
    /// the client is demoted and reads the rest from the complete file.
    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn a_complete_body_is_not_failed_by_the_upstream_rate() {
        use crate::nonzero;

        install_runtime_details();
        let scratch = ScratchFile::new();
        let mut barrier = cache_barrier(&scratch.path).await;
        let mut writer = CacheWriter::new(scratch.file, 0, None, &barrier, &scratch.path);
        let (peer, client) = connected_tcp_pair().await;

        let mut config = crate::config::Config::default();
        config.min_download_rate = Some(nonzero!(1_000_000));
        config.rate_check_timeframe = nonzero!(1);
        let mut xfer = BodyTransfer::new(
            BodyClient::Attached(&client, local_client()),
            writer.install_pipes().unwrap(),
            &mut barrier,
            SpliceRangeFilter { skip: 0, send: 10 },
            10,
            None,
            &config,
        );
        accumulate(xfer.cache.pipes_mut(), b"sentsuffix");
        xfer.write_cache_only(10).await.unwrap();
        xfer.flush().await.unwrap();
        assert_eq!(xfer.note_chunk(10), 0..10);
        assert!(xfer.check_upstream_rate().is_err(), "the window is armed");
        let trigger = xfer
            .note_client_bytes(4)
            .expect("4 client bytes fall below the minimum");
        xfer.request_demote(&client, trigger);
        xfer.maybe_demote()
            .expect("no upstream byte is left to be slow");

        let delivery = match xfer.finish().client {
            ClientEnd::Demoted(handle) => Some(handle),
            ClientEnd::Served | ClientEnd::Absent | ClientEnd::Aborted(_) => None,
        };
        let handle = delivery.expect("the unsent bytes are the file-serve task's");
        drop(client);

        let _rename = barrier.begin_rename();
        assert_demotion_suffix(handle, peer).await;
    }

    #[test]
    fn demotion_floor_needs_a_peak_above_the_minimum_rate() {
        use crate::nonzero;

        let mut config = crate::config::Config::default();
        config.min_download_rate = Some(nonzero!(10_000));
        let peak = |rate: u64| NonZero::new(rate);
        assert!(DemotionFloor::new(None, &config).is_none(), "no reference");
        assert!(
            DemotionFloor::new(peak(7), &config).is_none(),
            "a peak below the divisor makes no floor"
        );
        assert!(
            DemotionFloor::new(peak(80_000), &config).is_none(),
            "a floor at min_download_rate adds nothing"
        );
        assert!(DemotionFloor::new(peak(80_008), &config).is_some());
        config.min_download_rate = None;
        assert!(DemotionFloor::new(peak(8), &config).is_some());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn client_bytes_feed_the_demotion_floor() {
        use crate::nonzero;

        let scratch = ScratchFile::new();
        let mut barrier = cache_barrier(&scratch.path).await;
        let mut writer = CacheWriter::new(scratch.file, 0, None, &barrier, &scratch.path);
        let (_peer, client) = connected_tcp_pair().await;

        let mut config = crate::config::Config::default();
        config.min_download_rate = Some(nonzero!(1_000));
        config.rate_check_timeframe = nonzero!(1);
        let filter = SpliceRangeFilter {
            skip: 0,
            send: 4_500,
        };
        let mut xfer = BodyTransfer::new(
            BodyClient::Attached(&client, local_client()),
            writer.install_buffer(4_000).unwrap(),
            &mut barrier,
            filter,
            4_500,
            NonZero::new(8 * 1_000_000),
            &config,
        );
        assert!(
            xfer.note_client_bytes(2_000).is_none(),
            "no floor verdict before a full window has elapsed"
        );
        tokio::time::sleep(Duration::from_millis(1_100)).await;
        let trigger = xfer
            .note_client_bytes(2_000)
            .expect("2 kB/s is below the 1 MB/s floor");
        assert!(
            matches!(trigger, DemoteTrigger::Floor { rate, peak }
                if rate.transferred == 2_000
                    && rate.min_rate.get() == 1_000_000
                    && peak.get() == 8_000_000),
            "the floor alone trips: {trigger:?}"
        );
        assert_eq!(
            trigger.to_string(),
            "the client read 2.00kB/s over the last 1.00s, below the demotion floor of 1.00MB/s (1/8 of the mirror's peak throughput of 8.00MB/s)"
        );
        assert!(
            xfer.note_client_bytes(500).is_none(),
            "a fully served client has nothing to demote"
        );
        drop(xfer);

        let mut xfer = BodyTransfer::new(
            BodyClient::Attached(&client, local_client()),
            writer.install_buffer(4_000).unwrap(),
            &mut barrier,
            filter,
            4_500,
            NonZero::new(8 * 1_000_000),
            &config,
        );
        let trigger = xfer
            .note_client_bytes(500)
            .expect("500 B/s is below both checkers");
        assert!(
            matches!(trigger, DemoteTrigger::MinRate(rate) if rate.transferred == 500),
            "min_download_rate wins: {trigger:?}"
        );
        assert!(
            xfer.demotion_floor
                .as_ref()
                .is_some_and(|floor| floor.checker.check_fail().is_some()),
            "the floor saw the same bytes"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn write_through_lands_the_pending_tee_first_at_the_resume_offset() {
        let scratch = ScratchFile::new();
        std::fs::write(&scratch.path, b"resume-").unwrap();
        let mut barrier = cache_barrier(&scratch.path).await;
        let receiver = barrier.subscribe();
        let mut writer = CacheWriter::new(scratch.file, 7, None, &barrier, &scratch.path);
        let mut xfer = BodyTransfer::new(
            BodyClient::Absent,
            writer.install_pipes().unwrap(),
            &mut barrier,
            SpliceRangeFilter { skip: 0, send: 0 },
            11,
            None,
            &crate::config::Config::default(),
        );
        // Model an earlier teed batch whose client bytes have been delivered:
        // switching to cache-only must land it before the unique tail.
        queue_cache(xfer.cache.pipes_mut(), b"queued-").await;
        accumulate(xfer.cache.pipes_mut(), b"tail");
        xfer.write_through().await.unwrap();
        assert_eq!(xfer.cache.file_offset, 18);
        assert!(receiver.has_changed().unwrap());
        assert!(xfer.cache.batch().is_empty());
        drop(xfer);
        drop(writer);
        assert_eq!(std::fs::read(&scratch.path).unwrap(), b"resume-queued-tail");
    }

    /// Cache-only batches join `pipe_B` and land under the batch policy:
    /// the first at once, later ones when `pipe_B` fills or at the exit
    /// flush, in body order.
    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn cache_only_batches_join_the_pipe_b_batch() {
        let scratch = ScratchFile::new();
        let mut barrier = cache_barrier(&scratch.path).await;
        let mut writer = CacheWriter::new(scratch.file, 0, None, &barrier, &scratch.path);
        let filter = SpliceRangeFilter { skip: 0, send: 0 };
        let mut xfer = BodyTransfer::new(
            BodyClient::Absent,
            writer.install_pipes().unwrap(),
            &mut barrier,
            filter,
            1,
            None,
            &crate::config::Config::default(),
        );

        // Nothing of the transfer is on disk yet, so the first batch lands.
        let mut expected = b"first-".to_vec();
        accumulate(xfer.cache.pipes_mut(), &expected);
        xfer.write_cache_only(expected.len()).await.unwrap();
        assert_eq!(xfer.cache.file_offset, 6);
        assert!(xfer.cache.batch().is_empty());

        // Each small batch arrives as one pipe buffer, so 300 of them
        // outrun `pipe_B`'s buffer slots (256 at 1 MiB) long before its
        // byte capacity: the full pipe lands and the stash goes on.
        for i in 0..300_u32 {
            let chunk = format!("{i:04}-");
            accumulate(xfer.cache.pipes_mut(), chunk.as_bytes());
            xfer.write_cache_only(chunk.len()).await.unwrap();
            expected.extend_from_slice(chunk.as_bytes());
        }
        assert!(
            xfer.cache.file_offset > 6,
            "a full pipe_B landed on the way"
        );
        assert!(
            !xfer.cache.batch().is_empty(),
            "small batches wait for the threshold"
        );
        xfer.flush().await.unwrap();
        assert_eq!(
            xfer.cache.file_offset,
            i64::try_from(expected.len()).unwrap()
        );
        drop(xfer);
        drop(writer);
        assert_eq!(std::fs::read(&scratch.path).unwrap(), expected);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn cache_writer_keeps_small_batches_after_the_first_flush() {
        let scratch = ScratchFile::new();
        let barrier = cache_barrier(&scratch.path).await;
        let mut writer = CacheWriter::new(scratch.file, 0, None, &barrier, &scratch.path);
        let mut view = writer.install_pipes().unwrap();
        queue_cache(view.pipes_mut(), b"first").await;
        view.flush_if_due().await.unwrap();
        assert_eq!(std::fs::read(&scratch.path).unwrap(), b"first");
        queue_cache(view.pipes_mut(), b"second").await;
        view.flush_if_due().await.unwrap();
        assert_eq!(std::fs::read(&scratch.path).unwrap(), b"first");
        assert_eq!(view.batch().pending, 6);
        let (_file, _digest) = writer
            .finish()
            .await
            .expect("drained pending pipe batch")
            .into_parts();
        assert_eq!(std::fs::read(&scratch.path).unwrap(), b"firstsecond");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn cache_writer_keeps_small_batches_after_a_write_through() {
        let scratch = ScratchFile::new();
        let barrier = cache_barrier(&scratch.path).await;
        let mut writer = CacheWriter::new(scratch.file, 0, None, &barrier, &scratch.path);
        let mut view = writer.install_pipes().unwrap();
        accumulate(view.pipes_mut(), b"first");
        view.write_through().await.unwrap();
        assert_eq!(std::fs::read(&scratch.path).unwrap(), b"first");
        queue_cache(view.pipes_mut(), b"second").await;
        view.flush_if_due().await.unwrap();
        assert_eq!(std::fs::read(&scratch.path).unwrap(), b"first");
        assert_eq!(view.batch().pending, 6);
        let (_file, _digest) = writer
            .finish()
            .await
            .expect("drained pending pipe batch")
            .into_parts();
        assert_eq!(std::fs::read(&scratch.path).unwrap(), b"firstsecond");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn cache_writer_hashes_prefix_and_userspace_body_once() {
        use sha2::Digest as _;
        let scratch = ScratchFile::new();
        let barrier = cache_barrier(&scratch.path).await;
        let mut writer = CacheWriter::new(scratch.file, 0, HASHED, &barrier, &scratch.path);
        writer
            .write_owned(Bytes::from_static(b"prefix-"))
            .await
            .unwrap();
        writer
            .write_owned(Bytes::from_static(b"body"))
            .await
            .unwrap();
        let (_file, digest) = writer.finish().await.expect("drained writer").into_parts();
        let digest = digest.unwrap();
        assert_eq!(std::fs::read(&scratch.path).unwrap(), b"prefix-body");
        assert_eq!(digest.bytes, 11);
        assert_eq!(
            digest.digest.as_slice(),
            sha2::Sha256::digest(b"prefix-body").to_vec()
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn finalization_lands_pending_buffer_before_exposing_digest() {
        use sha2::Digest as _;
        let scratch = ScratchFile::new();
        let barrier = cache_barrier(&scratch.path).await;
        let mut writer = CacheWriter::new(scratch.file, 0, HASHED, &barrier, &scratch.path);
        let mut view = writer.install_buffer(7).unwrap();
        view.buffer_mut().sink.buf.extend_from_slice(b"pending");
        view.buffer_mut().queue(7);
        assert_eq!(std::fs::read(&scratch.path).unwrap(), b"");
        let (_file, digest) = writer
            .finish()
            .await
            .expect("drained pending buffer")
            .into_parts();
        let digest = digest.expect("userspace digest");
        assert_eq!(std::fs::read(&scratch.path).unwrap(), b"pending");
        assert_eq!(digest.bytes, 7);
        assert_eq!(
            digest.digest.as_slice(),
            sha2::Sha256::digest(b"pending").as_slice()
        );
    }

    /// The userspace-TLS loop's batch buffer across several batches: reads
    /// of an odd size (so they straddle the batch edge), a prefix landed
    /// before the loop, early flushes that the next read continues behind
    /// without recycling (the stale-batch flush during an upstream park,
    /// the only path that lands a batch from a non-zero `landed`) and
    /// full-buffer recycling. The cache file and the streamed digest must
    /// each cover every byte exactly once, in order.
    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn buffer_sink_lands_and_hashes_every_byte_once_across_batches() {
        use sha2::Digest as _;

        const READ: usize = 16_411;
        let prefix = b"prefix-".as_slice();
        let body: Vec<u8> = (0..BufferSink::CAPACITY * 5 / 2)
            .map(|i| u8::try_from(i * 7 % 251).expect("below 251"))
            .collect();

        let scratch = ScratchFile::new();
        let barrier = cache_barrier(&scratch.path).await;
        let mut writer = CacheWriter::new(scratch.file, 0, HASHED, &barrier, &scratch.path);
        writer
            .write_owned(Bytes::copy_from_slice(prefix))
            .await
            .unwrap();
        let mut view = writer
            .install_buffer(u64::try_from(body.len()).unwrap())
            .unwrap();

        let mut sent = 0;
        let mut reads = 0;
        let mut recycled = 0;
        let mut stale_flushed = false;
        let mut landed_mid_buffer = 0;
        while sent < body.len() {
            // The loop's make-room step, as in `drive_reads` -- skipped
            // after a stale flush, which continues the accumulation instead.
            if view.buffer().sink.is_full() {
                view.flush().await.unwrap();
            }
            if stale_flushed {
                stale_flushed = false;
                if view.buffer().sink.landed != 0 {
                    landed_mid_buffer += 1;
                }
            } else {
                let before = view.buffer().sink.buf.len();
                view.buffer_mut().sink.recycle();
                if before != 0 && view.buffer().sink.buf.is_empty() {
                    recycled += 1;
                }
            }
            // One read, capped at the room left in the batch.
            let room = BufferSink::CAPACITY - view.buffer().sink.buf.len();
            let got = READ.min(room).min(body.len() - sent);
            view.buffer_mut()
                .sink
                .buf
                .extend_from_slice(&body[sent..sent + got]);
            sent += got;
            reads += 1;
            view.buffer_mut().queue(got);
            view.flush_if_due().await.unwrap();
            // A stale-batch flush below the threshold every few reads.
            if reads % 5 == 0 {
                view.flush().await.unwrap();
                stale_flushed = true;
            }
        }
        view.flush().await.unwrap();
        assert!(recycled >= 2, "the buffer wrapped: {recycled}");
        assert!(
            landed_mid_buffer >= 2,
            "batches landed from a non-zero cursor: {landed_mid_buffer}"
        );

        let (_file, digest) = writer.finish().await.expect("drained writer").into_parts();
        let digest = digest.expect("a fresh userspace transfer streams a digest");
        let mut expected = prefix.to_vec();
        expected.extend_from_slice(&body);
        assert!(
            std::fs::read(&scratch.path).unwrap() == expected,
            "the cache file holds the prefix and the body once, in order"
        );
        assert_eq!(digest.bytes, u64::try_from(expected.len()).unwrap());
        assert_eq!(
            digest.digest.as_slice(),
            sha2::Sha256::digest(&expected).to_vec()
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn cache_writer_prefix_uses_resume_offset_without_hashing_the_suffix() {
        let scratch = ScratchFile::new();
        std::fs::write(&scratch.path, b"resume-").unwrap();
        // The open descriptor's cursor is still zero. Only the writer's
        // explicit resume offset may determine where the prefix lands.
        let barrier = cache_barrier(&scratch.path).await;
        let mut writer = CacheWriter::new(scratch.file, 7, HASHED, &barrier, &scratch.path);
        writer
            .write_owned(Bytes::from_static(b"prefix-"))
            .await
            .unwrap();
        writer
            .write_owned(Bytes::from_static(b"body"))
            .await
            .unwrap();
        let (_file, digest) = writer.finish().await.expect("drained writer").into_parts();
        assert!(digest.is_none(), "a suffix is not a whole-file digest");
        assert_eq!(std::fs::read(&scratch.path).unwrap(), b"resume-prefix-body");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn cache_writer_finishes_a_prefix_only_digest() {
        use sha2::Digest as _;

        let scratch = ScratchFile::new();
        let barrier = cache_barrier(&scratch.path).await;
        let mut writer = CacheWriter::new(scratch.file, 0, HASHED, &barrier, &scratch.path);
        writer
            .write_owned(Bytes::from_static(b"whole body"))
            .await
            .unwrap();
        writer.write_owned(Bytes::from_static(b"")).await.unwrap();
        let (_file, digest) = writer.finish().await.expect("drained writer").into_parts();
        let digest = digest.unwrap();
        assert_eq!(digest.bytes, 10);
        assert_eq!(
            digest.digest.as_slice(),
            sha2::Sha256::digest(b"whole body").to_vec()
        );
    }

    /// Feed the actual receive operation so salvageability does not rely on
    /// test-only calls to stage or unstage a batch.
    fn accumulate(pipes: &mut SplicePipes, bytes: &[u8]) {
        let (tx, rx) = create_pipe().unwrap();
        assert_eq!(nix::unistd::write(&tx, bytes).unwrap(), bytes.len());
        assert_eq!(pipes.receive(&rx, bytes.len()).unwrap(), bytes.len());
    }

    async fn queue_cache(pipes: &mut SplicePipes, bytes: &[u8]) {
        accumulate(pipes, bytes);
        assert_eq!(pipes.duplicate(bytes.len()).unwrap(), bytes.len());
        pipes.discard_duplicate().await.unwrap();
    }

    async fn read_unique(pipes: &mut SplicePipes, count: usize) -> Vec<u8> {
        assert!(
            matches!(pipes.head, PipeHead::Unique),
            "only unique bytes are read back"
        );
        let mut buf = vec![0; count];
        pipes.upstream_rx.read_exact(&mut buf).await.unwrap();
        buf
    }

    #[test]
    fn next_edge_classifies_the_bytes_it_bounds() {
        let filter = SpliceRangeFilter { skip: 2, send: 10 };
        assert_eq!(filter.next_edge(0), (2, false));
        assert_eq!(filter.next_edge(1), (2, false));
        assert_eq!(filter.next_edge(2), (12, true));
        assert_eq!(filter.next_edge(11), (12, true));
        assert_eq!(filter.next_edge(12), (u64::MAX, false));
        let whole = SpliceRangeFilter { skip: 0, send: 20 };
        assert_eq!(whole.next_edge(0), (20, true));
        assert_eq!(whole.next_edge(20), (u64::MAX, false));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn a_batch_straddling_a_client_range_edge_aborts_the_client() {
        let scratch = ScratchFile::new();
        let mut barrier = cache_barrier(&scratch.path).await;
        let mut writer = CacheWriter::new(scratch.file, 0, None, &barrier, &scratch.path);
        let (mut peer, client) = connected_tcp_pair().await;
        let config = crate::config::Config::default();
        let filter = SpliceRangeFilter { skip: 2, send: 10 };
        let mut xfer = BodyTransfer::new(
            BodyClient::Attached(&client, local_client()),
            writer.install_buffer(0).unwrap(),
            &mut barrier,
            filter,
            0, // No loop runs here; `finish` checks nothing is left to pull.
            None,
            &config,
        );
        assert!(!xfer.batch_to_client(2, 2, false), "before the range");
        assert!(xfer.batch_to_client(12, 12, true), "inside the range");
        assert!(xfer.client_status.client_to_write().is_some());

        assert!(
            !xfer.batch_to_client(13, 12, true),
            "straddles the range end"
        );
        assert!(xfer.client_status.client_to_write().is_none());
        let outcome = xfer.finish();
        assert!(
            matches!(
                outcome.client,
                ClientEnd::Aborted(ref reported)
                    if matches!(reported.get(), DeliveryFailure::Internal(_))
            ),
            "a straddling batch is a short response"
        );
        let mut rest = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), peer.read_to_end(&mut rest))
            .await
            .expect("the aborted client's socket is half-closed")
            .unwrap();
        assert_eq!(rest, b"", "nothing more reaches the aborted client");

        let mut xfer = BodyTransfer::new(
            BodyClient::Absent,
            writer.install_buffer(0).unwrap(),
            &mut barrier,
            filter,
            0,
            None,
            &config,
        );
        assert!(!xfer.batch_to_client(3, 2, false));
        assert!(matches!(xfer.finish().client, ClientEnd::Absent));
    }

    /// However much of a batch was teed, and however much of that reached
    /// the client, salvage lands every byte once.
    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn salvage_lands_a_partly_teed_batch_once() {
        for (teed, sent) in [(8, 3), (3, 1)] {
            let scratch = ScratchFile::new();
            let mut pipes = SplicePipes::new().unwrap();
            accumulate(&mut pipes, b"abcdefgh");
            assert_eq!(pipes.duplicate(teed).unwrap(), teed);
            assert_eq!(
                pipes.send_to_client(dev_null().unwrap(), sent).unwrap(),
                sent
            );
            let mut writer = scratch_writer(&scratch).await;
            pipes.salvage_into(&mut writer.core).await.unwrap();
            assert_eq!(scratch.contents(), b"abcdefgh", "teed={teed}, sent={sent}");
            assert_eq!(writer.position(), 8);
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn salvage_discard_failure_does_not_count_against_the_partial() {
        let scratch = ScratchFile::new();
        let mut writer = scratch_writer(&scratch).await;
        let mut pipes = SplicePipes::new().unwrap();
        accumulate(&mut pipes, b"abc");
        assert_eq!(pipes.duplicate(2).unwrap(), 2);

        // Give the discard an EOF while the cache pipe still holds good bytes.
        let (tx, closed) = create_pipe().unwrap();
        drop(tx);
        pipes.upstream_rx = closed;
        let before_io = metrics::CACHE_IO_FAILURE.get();
        let before_type = metrics::CACHE_NON_REGULAR.get();
        assert!(matches!(
            pipes.salvage_into(&mut writer.core).await,
            Err(DownloadFailure::Internal(_))
        ));
        assert_eq!(metrics::CACHE_IO_FAILURE.get(), before_io);
        assert_eq!(metrics::CACHE_NON_REGULAR.get(), before_type);
        assert_eq!(scratch.contents(), b"ab");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn salvage_lands_accumulated_bytes_after_the_pending_batch_on_eof() {
        let scratch = ScratchFile::new();
        let mut pipes = SplicePipes::new().unwrap();
        queue_cache(&mut pipes, b"abc").await;
        accumulate(&mut pipes, b"defgh");
        let (tx, rx) = create_pipe().unwrap();
        drop(tx);
        assert_eq!(pipes.receive(&rx, 10).unwrap(), 0);
        let mut writer = scratch_writer(&scratch).await;
        pipes.salvage_into(&mut writer.core).await.unwrap();
        assert_eq!(scratch.contents(), b"abcdefgh");
        assert_eq!(writer.position(), 8);
    }

    #[test]
    fn range_slice_clips_a_chunk_to_the_client_range() {
        let buf: &[u8] = &[10, 20, 30, 40, 50];
        // (chunk, range start, range length, expected); every chunk starts at file offset 100.
        let cases: &[(&[u8], u64, u64, &[u8])] = &[
            (buf, 0, 50, &[]),
            (buf, 200, 50, &[]),
            (buf, 0, 200, buf),
            (buf, 100, 5, buf),
            (buf, 102, 100, &[30, 40, 50]),
            (buf, 0, 103, &[10, 20, 30]),
            (buf, 101, 3, &[20, 30, 40]),
            (buf, 102, 1, &[30]),
            (buf, 102, 0, &[]),
            (&[], 100, 50, &[]),
            (&buf[..3], 103, 5, &[]),
            (&buf[..3], 97, 3, &[]),
            (&buf[..3], 102, 5, &[30]),
            (&buf[..3], 99, 2, &[10]),
        ];
        for &(chunk, start, len, expected) in cases {
            assert_eq!(
                range_slice(chunk, 100, start, len),
                expected,
                "chunk {chunk:?}, range start {start}, length {len}"
            );
        }
    }

    #[test]
    fn test_dev_null_accessor_is_nonblocking() {
        use nix::fcntl::{FcntlArg, OFlag, fcntl};
        use std::os::fd::AsFd as _;
        let f = dev_null().expect("open /dev/null");
        let flags = fcntl(f.as_fd(), FcntlArg::F_GETFL).expect("F_GETFL");
        let flags = OFlag::from_bits_truncate(flags);
        assert!(
            flags.contains(OFlag::O_NONBLOCK),
            "dev_null fd must be O_NONBLOCK so splice(2) returns EAGAIN instead of blocking the runtime, got flags = {flags:?}",
        );
    }

    #[tokio::test]
    async fn discard_duplicate_preserves_the_unique_tail() {
        let mut pipes = SplicePipes::new().unwrap();
        accumulate(&mut pipes, b"abcdefgh");
        assert_eq!(pipes.duplicate(3).unwrap(), 3);
        pipes.discard_duplicate().await.unwrap();
        assert!(!pipes.has_duplicate());
        assert_eq!(read_unique(&mut pipes, 5).await, b"defgh");
    }

    #[tokio::test]
    async fn discard_without_a_duplicate_does_not_consume_unique_bytes() {
        let mut pipes = SplicePipes::new().unwrap();
        accumulate(&mut pipes, b"body");
        pipes.discard_duplicate().await.unwrap();
        assert_eq!(read_unique(&mut pipes, 4).await, b"body");
    }
}
