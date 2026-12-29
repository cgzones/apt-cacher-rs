//! Coordinated state for in-flight downloads.
//!
//! [`ActiveDownloads`] tracks in-flight downloads by [cache entry](CacheEntryKey)
//! for every backend and enforces
//! `max_upstream_downloads`: a new origination at the cap returns
//! `AtCapacity` from [`ActiveDownloads::register`]. Joiners need no slot.
//! The registry counts admissions, joins and refusals once, before any
//! handoff between backends.
//!
//! The cap counts [`UpstreamSlot`]s, not entries. An entry outlives its slot
//! on purpose -- it stays mapped through verification and rename so a joiner
//! arriving in that window finds it rather than missing both the entry and
//! the cache file -- which is why [`ActiveDownloads::len`] and
//! [`ActiveDownloads::upstream_slots`] are two different numbers.
//!
//! A download's [status](ActiveDownloadStatus) moves only forward.
//!
//! | Current phase | Possible next phases |
//! | --- | --- |
//! | Init | Download, Finished (upstream 304), Aborted |
//! | Download | Verifying, Draining, Aborted |
//! | Draining | Aborted with the original failure |
//! | Verifying | Finished, Aborted |
//!
//! While a failed transfer drains, new joiners get its failure immediately.
//! Readers with a file get the same failure when the drain ends. Cancelling
//! the drain wakes them even if a blocking write is still in flight.
//!
//! One watch channel carries the status and the progress pings. The change
//! that ends a [reader's](StatusReader) wait is also what wakes it. The
//! sender passes from [registration](Registration) through
//! [download](DownloadStatusWriter) to [commit](CommitStatusWriter).
//! Each transition consumes its predecessor, so only the current writer
//! can advance the status.

use std::num::NonZero;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock};

use hashbrown::{Equivalent, HashMap, hash_map::EntryRef};
use http::StatusCode;
use tokio::sync::watch;
use tracing::{debug, info};

use crate::cache_layout::{
    CacheEntryKey, CacheEntryKeyRef, CachedFlavor, ConnectionDetails, ResourceKind,
};
use crate::cache_metadata::UpstreamMetadata;
use crate::client_info::ClientInfo;
use crate::error::ErrorReport;
use crate::fs_open::{CacheAccessFailure, RegularCacheFile, SharedCacheFile};
use crate::humanfmt::HumanFmt;
use crate::mem_usage::{ARC_HEADER, Footprint};
use crate::relay_limiter;
use crate::transfer_error::{DeliveryFailure, DownloadFailure, ReportedDownloadFailure};
use crate::upstream_head::{ContentLength, ResponseRejection};
use crate::{cache_paths::CachePath, metrics, verify_throttle, warn_once_or_info};

/// The shared `Cancelled` every unexplained drop publishes.
pub(crate) static CANCELLED_DOWNLOAD: LazyLock<Arc<DownloadFailure>> =
    LazyLock::new(|| Arc::new(DownloadFailure::Cancelled));

/// Why an originator ended its registry entry without downloading anything:
/// it answered its client from the upstream's head or from its own policy.
/// A joiner answers what the originator answered ([`Self::response_parts`]),
/// where a `Cancelled` abort would claim a failure of unknown cause.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Declined {
    /// The upstream answer, with this status, is relayed, not cached.
    Relay(StatusCode),
    /// The download planner refused the upstream response.
    Rejected(ResponseRejection),
    /// The upstream answer was to be relayed, but `max_passthrough_relays`
    /// relays were already active.
    RelayRefused,
    /// A buffered volatile body turned out to be empty.
    #[cfg(feature = "splice")]
    EmptyVolatileBody,
    /// The cache quota refused the download.
    QuotaExceeded,
    /// Recent checksum failures throttle downloads of this file.
    VerifyThrottled { remaining: std::time::Duration },
}

impl Declined {
    /// The status + body a joiner answers with: the originator's own answer,
    /// except that a relayed upstream body cannot be replayed.
    #[must_use]
    pub(crate) fn response_parts(self) -> (StatusCode, &'static str) {
        match self {
            Self::Relay(status) => (status, status.canonical_reason().unwrap_or("")),
            Self::Rejected(reason) => (StatusCode::BAD_GATEWAY, reason.body()),
            Self::RelayRefused => (StatusCode::SERVICE_UNAVAILABLE, relay_limiter::REFUSAL_BODY),
            #[cfg(feature = "splice")]
            Self::EmptyVolatileBody => (StatusCode::BAD_GATEWAY, "zero-length body"),
            Self::QuotaExceeded => (StatusCode::SERVICE_UNAVAILABLE, "Disk quota reached"),
            Self::VerifyThrottled { remaining: _ } => (
                StatusCode::SERVICE_UNAVAILABLE,
                "Recently failed checksum verification",
            ),
        }
    }

    #[must_use]
    pub(crate) fn retry_after(self) -> Option<std::time::Duration> {
        match self {
            Self::VerifyThrottled { remaining } => Some(remaining),
            Self::Relay(_) | Self::Rejected(_) | Self::RelayRefused | Self::QuotaExceeded => None,
            #[cfg(feature = "splice")]
            Self::EmptyVolatileBody => None,
        }
    }
}

impl std::fmt::Display for Declined {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Relay(status) => write!(f, "upstream answered {status}"),
            Self::Rejected(reason) => write!(f, "upstream response rejected: {}", reason.detail()),
            Self::RelayRefused => f.write_str("too many concurrent relays"),
            #[cfg(feature = "splice")]
            Self::EmptyVolatileBody => f.write_str("empty volatile body"),
            Self::QuotaExceeded => f.write_str("disk quota reached"),
            Self::VerifyThrottled { remaining } => write!(
                f,
                "recently failed checksum verification, retry in {}",
                HumanFmt::Time(*remaining)
            ),
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) enum AbortReason {
    /// The incomplete download's terminal cause.
    Failed(Arc<DownloadFailure>),
    Declined(Declined),
    /// Every upstream byte was written, but `RenameBarrier::commit`
    /// discarded the download (checksum mismatch, verify I/O or rename
    /// failure). Readers holding an open handle drain it like `Verifying`
    /// (apt verifies the bytes itself), while anyone still looking for the
    /// file fails: the download file may already be unlinked.
    Discarded(DiscardReason),
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum DiscardReason {
    Cache,
    /// Arms the verify throttle, so a joiner answers with its 503.
    ChecksumMismatch,
}

impl AbortReason {
    /// Called once, by the transition that publishes it. An abort bumps
    /// `DOWNLOADS_ABORTED` with its cause, so the causes sum to the total; a
    /// decline is none.
    fn count(&self) {
        let cause = match self {
            Self::Declined(_) => {
                metrics::DOWNLOADS_DECLINED.increment();
                return;
            }
            Self::Discarded(DiscardReason::ChecksumMismatch) => {
                &metrics::DOWNLOADS_ABORTED_CHECKSUM
            }
            Self::Discarded(DiscardReason::Cache) => &metrics::DOWNLOADS_ABORTED_CACHE,
            Self::Failed(failure) => match failure.as_ref() {
                DownloadFailure::Upstream(_) => &metrics::DOWNLOADS_ABORTED_UPSTREAM,
                DownloadFailure::Cache(_) => &metrics::DOWNLOADS_ABORTED_CACHE,
                DownloadFailure::Internal(_) => &metrics::DOWNLOADS_ABORTED_INTERNAL,
                DownloadFailure::Cancelled => &metrics::DOWNLOADS_ABORTED_CANCELLED,
            },
        };
        metrics::DOWNLOADS_ABORTED.increment();
        cause.increment();
    }
}

#[derive(Clone, Debug)]
pub(crate) enum ActiveDownloadStatus {
    /// Registered, with no file yet.
    Init,
    File(PublishedFile),
    /// The worker failed. No new delivery can start, but the writer may
    /// still append bytes it received before the failure.
    Draining(Arc<DownloadFailure>),
    Aborted(AbortReason),
}

/// The descriptor and its validators stay together for the entire download.
/// The path is for diagnostics only. A retry can reuse a partial's path and
/// a committed file can be swept or replaced.
#[derive(Clone, Debug)]
pub(crate) struct PublishedFile {
    pub(crate) file: Arc<SharedCacheFile>,
    pub(crate) path: CachePath,
    pub(crate) meta: Arc<UpstreamMetadata>,
    pub(crate) phase: FilePhase,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum FilePhase {
    Download(ContentLength),
    /// All bytes are present. Readers can drain the file during the commit.
    Verifying,
    /// Renamed into the cache or confirmed by an upstream 304.
    Finished,
}

impl ActiveDownloadStatus {
    /// The same admission rule applies before and after the joiner's stat.
    /// Only the first look needs to clone the file.
    fn for_join(&self) -> Result<&PublishedFile, AbortReason> {
        match self {
            Self::Init => unreachable!("a joiner waits for the end of Init"),
            Self::File(file) => Ok(file),
            Self::Draining(cause) => Err(AbortReason::Failed(Arc::clone(cause))),
            Self::Aborted(reason) => Err(reason.clone()),
        }
    }

    /// A reader that already has the descriptor can drain even a discarded
    /// file. After a transfer fails, the reader waits for the drain guard
    /// to drop.
    fn ended(&self) -> Option<Result<(), DeliveryFailure>> {
        match self {
            Self::Init | Self::Draining(_) => None,
            Self::File(file) => match file.phase {
                FilePhase::Download(_) => None,
                FilePhase::Verifying | FilePhase::Finished => Some(Ok(())),
            },
            Self::Aborted(AbortReason::Discarded(_)) => Some(Ok(())),
            Self::Aborted(AbortReason::Failed(failure)) => {
                Some(Err(DeliveryFailure::Download(Arc::clone(failure))))
            }
            // Only Init declines, before any reader can have the file.
            Self::Aborted(AbortReason::Declined(_)) => Some(Err(DeliveryFailure::Download(
                Arc::clone(&CANCELLED_DOWNLOAD),
            ))),
        }
    }
}

/// The joiners' and readers' side of a download's status: it can be read and
/// awaited. Only the barrier holding the sender can change it.
///
/// The channel's lock is reached only through these methods, so nothing holds
/// it across an `.await`. The former async lock deadlocked shutdown of a
/// one-worker runtime: that worker waited in the writer's `Drop` for a read
/// guard a joiner held across its file open, which only dropping the joiner on
/// the same worker would have released.
#[derive(Clone, Debug)]
pub(crate) struct StatusReader(watch::Receiver<ActiveDownloadStatus>);

impl StatusReader {
    fn read<T>(&self, f: impl FnOnce(&ActiveDownloadStatus) -> T) -> T {
        f(&self.0.borrow())
    }

    /// Take a snapshot once the originator has answered or started writing.
    async fn started(&mut self) -> Result<PublishedFile, AbortReason> {
        self.0
            .wait_for(|status| !matches!(status, ActiveDownloadStatus::Init))
            .await
            .map_err(|watch::error::RecvError { .. }| {
                AbortReason::Failed(Arc::clone(&CANCELLED_DOWNLOAD))
            })?
            .for_join()
            .cloned()
    }

    /// Wait at the end of a growing file until there may be more to read.
    /// On `Some`, read the remaining bytes and end the delivery with the
    /// [reported outcome](ActiveDownloadStatus::ended). A retry may already
    /// be appending the rest of the same representation.
    ///
    /// Needs no timeout. The last writer always publishes the end, and
    /// no holder of the download's barrier ever awaits a reader first.
    pub(crate) async fn progress(&mut self) -> Option<Result<(), DeliveryFailure>> {
        // Closed only behind a terminal status, which `ended` reports.
        let (Ok(()) | Err(watch::error::RecvError { .. })) = self.0.changed().await;
        // A transition to Draining can coalesce with a ping. Let the reader
        // check the file even if the last write is still pending.
        self.0.borrow_and_update().ended()
    }

    /// How the download ended for a reader that already holds its open file;
    /// `None` while it may still grow. Admission of new joiners stays
    /// separate ([`await_serveable`]): a discarded file may be unlinked.
    #[cfg(any(feature = "sendfile", test))]
    pub(crate) fn ended(&self) -> Option<Result<(), DeliveryFailure>> {
        self.read(ActiveDownloadStatus::ended)
    }
}

#[cfg(test)]
impl StatusReader {
    /// An owned copy: its paths and handles are cheap to clone.
    pub(crate) fn snapshot(&self) -> ActiveDownloadStatus {
        self.read(ActiveDownloadStatus::clone)
    }

    /// Whether the channel has notified this reader.
    #[cfg(feature = "splice")]
    pub(crate) fn is_woken(&self) -> bool {
        self.0.has_changed().unwrap_or(true)
    }
}

/// The only sender. A dropped barrier wakes readers with `Cancelled`.
/// After [`DownloadStatusWriter::failed`] only this guard remains. Its drop
/// ends the drain with the cause the joiners already see.
#[must_use = "dropping this guard publishes the failure"]
#[derive(Debug)]
pub(crate) struct PendingAbort {
    tx: watch::Sender<ActiveDownloadStatus>,
}

impl PendingAbort {
    fn new() -> (Self, StatusReader) {
        let (tx, rx) = watch::channel(ActiveDownloadStatus::Init);
        (Self { tx }, StatusReader(rx))
    }

    /// Keep the latest value even with no readers. Dropping the old value
    /// can close the file, so do that outside the channel lock.
    fn publish(&self, status: ActiveDownloadStatus) {
        drop(self.tx.send_replace(status));
    }

    /// A transfer can only advance the phase and rename the file. Neither
    /// the descriptor nor the validators need to move out of the channel.
    fn update_file(&self, update: impl FnOnce(&mut FilePhase, &mut CachePath)) {
        self.tx.send_modify(|status| {
            let ActiveDownloadStatus::File(file) = status else {
                unreachable!("only a writer with a published file can advance it");
            };
            update(&mut file.phase, &mut file.path);
        });
    }

    fn abort(&self, reason: AbortReason) {
        reason.count();
        self.publish(ActiveDownloadStatus::Aborted(reason));
    }
}

impl Drop for PendingAbort {
    fn drop(&mut self) {
        // The channel is the only record of the outcome. The sole sender
        // can release its read lock before publishing without a race.
        let cause = match &*self.tx.borrow() {
            ActiveDownloadStatus::Aborted(_) => return,
            ActiveDownloadStatus::Draining(cause) => Arc::clone(cause),
            ActiveDownloadStatus::Init => Arc::clone(&CANCELLED_DOWNLOAD),
            ActiveDownloadStatus::File(file) => match file.phase {
                FilePhase::Finished => return,
                FilePhase::Download(_) | FilePhase::Verifying => Arc::clone(&CANCELLED_DOWNLOAD),
            },
        };
        self.abort(AbortReason::Failed(cause));
    }
}

/// The growing file. Only this writer can ping readers or begin verification.
#[must_use]
pub(crate) struct DownloadStatusWriter {
    status: PendingAbort,
    /// The cache metadata store's share, handed on only on a successful commit.
    meta: Arc<UpstreamMetadata>,
}

impl DownloadStatusWriter {
    fn start(
        status: PendingAbort,
        file: Arc<SharedCacheFile>,
        path: CachePath,
        content_length: ContentLength,
        meta: Arc<UpstreamMetadata>,
    ) -> Self {
        status.publish(ActiveDownloadStatus::File(PublishedFile {
            file,
            path,
            phase: FilePhase::Download(content_length),
            meta: Arc::clone(&meta),
        }));
        Self { status, meta }
    }

    /// Counts everything up to now as seen. Read the file only after this.
    pub(crate) fn reader(&self) -> StatusReader {
        StatusReader(self.status.tx.subscribe())
    }

    pub(crate) fn ping(&self) {
        self.status.tx.send_modify(|_status| {});
    }

    /// Stop handing out the file. Successful salvage drains pending writes
    /// before dropping this guard. A failed or cancelled drain still reports
    /// the original cause. Any outstanding write keeps the entry registered
    /// until it finishes.
    pub(crate) fn failed(self, failure: &ReportedDownloadFailure) -> PendingAbort {
        self.status
            .publish(ActiveDownloadStatus::Draining(failure.shared()));
        self.status
    }

    /// Wake readers to drain the file, even if the last write had no ping.
    pub(crate) fn begin_verify(self) -> CommitStatusWriter {
        let Self { status, meta } = self;
        status.update_file(|phase, _path| *phase = FilePhase::Verifying);
        CommitStatusWriter { status, meta }
    }
}

/// Verification can change the name of the file, never its identity or
/// validators. Discarding it turns away new joiners.
#[must_use]
pub(crate) struct CommitStatusWriter {
    status: PendingAbort,
    meta: Arc<UpstreamMetadata>,
}

impl CommitStatusWriter {
    pub(crate) fn finish(self, mut path: CachePath) -> Arc<UpstreamMetadata> {
        self.status.update_file(|phase, current| {
            *phase = FilePhase::Finished;
            std::mem::swap(current, &mut path);
        });
        self.meta
    }

    pub(crate) fn discard(self, reason: DiscardReason) {
        self.status.abort(AbortReason::Discarded(reason));
    }
}

#[cfg(test)]
impl DownloadStatusWriter {
    /// Start a download without a registry, following the same transitions.
    pub(crate) fn unregistered(
        file: Arc<SharedCacheFile>,
        path: CachePath,
        content_length: ContentLength,
        meta: Arc<UpstreamMetadata>,
    ) -> (Self, StatusReader) {
        let (status, _) = PendingAbort::new();
        let writer = Self::start(status, file, path, content_length, meta);
        let reader = writer.reader();
        (writer, reader)
    }

    /// Wait until the last [`StatusReader`] is gone.
    #[cfg(feature = "hyper")]
    pub(crate) async fn abandoned(&self) {
        self.status.tx.closed().await;
    }
}

/// A joiner's view of an in-flight download once it has left `Init`:
/// the download's own file and its validators. Produced by
/// [`await_serveable`].
pub(crate) enum Serveable {
    /// The writer is still streaming.
    InProgress(GrowingFile),
    /// Every byte is on disk (`Verifying` or `Finished`): serve `file` as a
    /// complete cached copy.
    Complete {
        file: RegularCacheFile,
        path: CachePath,
        meta: Arc<UpstreamMetadata>,
    },
}

/// The partial and the subscription that saw it growing. Follow it with
/// [`StatusReader::progress`] so a ping during the joiner's stat still counts.
pub(crate) struct GrowingFile {
    pub(crate) file: RegularCacheFile,
    pub(crate) path: CachePath,
    pub(crate) content_length: ContentLength,
    pub(crate) meta: Arc<UpstreamMetadata>,
    pub(crate) status: StatusReader,
}

/// Why a joiner could not be served. The site that detected the failure
/// already logged and counted it where applicable. [`Self::response_parts`]
/// supplies the response for either transport.
#[derive(Clone, Debug)]
pub(crate) enum JoinFailure {
    /// The writer's download failed: answered as the writer answered
    /// ([`DownloadFailure::response_parts`]), except that a stalled mirror
    /// (`min_download_rate`) is the joiner's 504.
    Aborted(Arc<DownloadFailure>),
    /// Every byte was written but the commit discarded them (a verify I/O or
    /// rename failure; a checksum mismatch with an expired throttle).
    Discarded,
    /// The originator answered without downloading -- or the writer
    /// discarded the download on a checksum mismatch and the verify
    /// throttle is armed for the resource, which is answered as the
    /// pre-upstream gate's `Declined::VerifyThrottled` (503 with
    /// `Retry-After`).
    Declined(Declined),
    /// The stat of the download's file failed (`CACHE_IO_FAILURE` bumped).
    CacheAccess,
}

impl JoinFailure {
    #[must_use]
    pub(crate) fn response_parts(&self) -> (StatusCode, &'static str) {
        match self {
            Self::Aborted(failure) if failure.is_rate() => {
                (StatusCode::GATEWAY_TIMEOUT, "Upstream Download Timeout")
            }
            Self::Aborted(failure) => failure.response_parts(),
            Self::Discarded => (StatusCode::INTERNAL_SERVER_ERROR, "Download Aborted"),
            Self::Declined(why) => why.response_parts(),
            Self::CacheAccess => (StatusCode::INTERNAL_SERVER_ERROR, "Cache Access Failure"),
        }
    }

    /// Whether the originator declined on a gate `client` is exempt from, so
    /// the caller fetches the resource itself instead of answering this
    /// failure: a 503 would make cleanup skip the mirror, so its synthetic
    /// client passes the verify throttle and the quota, and takes no relay
    /// slot.
    #[must_use]
    pub(crate) fn exempts(&self, client: &ClientInfo) -> bool {
        matches!(
            self,
            Self::Declined(
                Declined::VerifyThrottled { remaining: _ }
                    | Declined::QuotaExceeded
                    | Declined::RelayRefused
            )
        ) && client.is_cleanup_synthetic()
    }

    #[must_use]
    pub(crate) fn retry_after(&self) -> Option<std::time::Duration> {
        match self {
            Self::Declined(why) => why.retry_after(),
            Self::Aborted(_) | Self::Discarded | Self::CacheAccess => None,
        }
    }
}

/// Wait for the originator to answer or publish its file. A joiner gets
/// the original descriptor and validators even if a retry reuses the path.
/// Check admission again after the stat, in case the worker failed or the
/// commit discarded the file during it. A reader admitted to a growing
/// file keeps the subscription so it can drain the last write.
pub(crate) async fn await_serveable(
    status: StatusReader,
    conn_details: &ConnectionDetails,
) -> Result<Serveable, JoinFailure> {
    join_with(status, conn_details, RegularCacheFile::shared).await
}

async fn join_with(
    mut status: StatusReader,
    conn_details: &ConnectionDetails,
    stat: impl FnOnce(
        Arc<SharedCacheFile>,
        &std::path::Path,
    ) -> Result<RegularCacheFile, CacheAccessFailure>,
) -> Result<Serveable, JoinFailure> {
    let PublishedFile {
        file,
        path,
        phase,
        meta,
    } = status
        .started()
        .await
        .map_err(|reason| reason.join_failure(conn_details))?;

    // Stat without the channel lock. Recheck admission without consuming
    // a ping that might have arrived during the syscall. After this look
    // the reader has its file and follows the delivery rules.
    let file = stat(file, &path).map_err(|CacheAccessFailure(_)| JoinFailure::CacheAccess)?;
    if let Some(reason) = status.read(|current| current.for_join().err()) {
        return Err(reason.join_failure(conn_details));
    }

    Ok(match phase {
        FilePhase::Download(content_length) => Serveable::InProgress(GrowingFile {
            file,
            path,
            content_length,
            meta,
            status,
        }),
        FilePhase::Verifying | FilePhase::Finished => Serveable::Complete { file, path, meta },
    })
}

impl AbortReason {
    /// Answer outside the channel lock, including the throttle lookup.
    fn join_failure(self, conn_details: &ConnectionDetails) -> JoinFailure {
        match self {
            Self::Failed(cause) => {
                let failure = JoinFailure::Aborted(Arc::clone(&cause));
                info!(
                    "Download of {} from mirror {}{} was aborted; returning {} to joining client {}:  {}",
                    conn_details.cache_name,
                    conn_details.mirror,
                    conn_details.alias_suffix(),
                    failure.response_parts().0.as_u16(),
                    conn_details.client,
                    ErrorReport(cause.as_ref()),
                );
                failure
            }
            Self::Declined(why) => {
                let failure = JoinFailure::Declined(why);
                if failure.exempts(&conn_details.client) {
                    // Not rejected: the caller fetches it itself, as
                    // the gate would have let it.
                    debug!(
                        "Download of {} from mirror {}{} was declined ({why}); the exempt joining client {} fetches it itself",
                        conn_details.cache_name,
                        conn_details.mirror,
                        conn_details.alias_suffix(),
                        conn_details.client,
                    );
                    return failure;
                }
                // A request the throttle rejected, counted like the
                // originator's own.
                if let Declined::VerifyThrottled { remaining: _ } = why {
                    metrics::DOWNLOAD_REJECTED_VERIFY_THROTTLE.increment();
                }
                debug!(
                    "Download of {} from mirror {}{} was declined ({why}); returning {} to joining client {}",
                    conn_details.cache_name,
                    conn_details.mirror,
                    conn_details.alias_suffix(),
                    failure.response_parts().0.as_u16(),
                    conn_details.client,
                );
                failure
            }
            Self::Discarded(reason) => discarded_join(reason, conn_details),
        }
    }
}

/// A joiner of a download the commit discarded. The writer armed the throttle
/// before publishing this status, so a joiner landing here gets the answer it
/// would get from the pre-upstream gate a moment later; cleanup's synthetic
/// client is exempt there and stays exempt here.
fn discarded_join(reason: DiscardReason, conn_details: &ConnectionDetails) -> JoinFailure {
    if matches!(reason, DiscardReason::ChecksumMismatch)
        && let Some(why) = verify_throttle::refusal(conn_details, "Rejecting")
    {
        return JoinFailure::Declined(why);
    }
    let failure = JoinFailure::Discarded;
    info!(
        "Download of {} from mirror {}{} was discarded after completion; returning {} to joining client {}",
        conn_details.cache_name,
        conn_details.mirror,
        conn_details.alias_suffix(),
        failure.response_parts().0.as_u16(),
        conn_details.client,
    );
    failure
}

#[derive(Debug)]
struct ActiveDownloadEntry {
    status: StatusReader,
    /// Joiners so far; only ever grows, so the peak it feeds is joiners per
    /// download, not concurrent joiners.
    joiners: AtomicUsize,
}

impl ActiveDownloadEntry {
    fn new(status: StatusReader) -> Self {
        Self {
            status,
            joiners: AtomicUsize::new(0),
        }
    }

    /// Returns the cumulative count; the caller records it only after
    /// dropping the registry guard.
    fn join(&self) -> (StatusReader, usize) {
        // The registry lock pins this entry. The count orders no other data.
        let count = self.joiners.fetch_add(1, Ordering::Relaxed) + 1;
        (self.status.clone(), count)
    }
}

/// Only client demand for volatile indexes contributes to the role counters.
/// Account for each decision before any backend handoff.
fn record_volatile(details: &ConnectionDetails, counter: &metrics::Counter) {
    if details.cached_flavor() == CachedFlavor::Volatile && !details.client.is_cleanup_synthetic() {
        counter.increment();
    }
}

fn record_join(details: &ConnectionDetails, count: usize) {
    metrics::JOINERS_TOTAL.increment();
    metrics::JOINER_PEAK_PER_DOWNLOAD.update(count as u64);
    record_volatile(details, &metrics::VOLATILE_JOINERS);
}

#[derive(Debug)]
struct Registry {
    /// Keyed by the allocation the download's barrier chain names its entry
    /// with ([`Registration::key`]).
    entries: HashMap<Arc<CacheEntryKey>, ActiveDownloadEntry>,
    slots: UpstreamSlots,
    #[cfg(test)]
    last_retirement: Option<Retirement>,
}

/// What was still held when an entry was retired.
#[cfg(test)]
#[derive(Debug)]
pub(crate) struct Retirement {
    pub(crate) upstream_slots: usize,
    pub(crate) claimed_partials: hashbrown::HashSet<CachePath>,
}

// Lets the registry be looked up by a borrowed key. `Arc<T>: Hash` delegates
// to `T: Hash`, so the hash matches `CacheEntryKey`'s and the ref's.
impl Equivalent<Arc<CacheEntryKey>> for CacheEntryKeyRef<'_> {
    fn equivalent(&self, key: &Arc<CacheEntryKey>) -> bool {
        <Self as Equivalent<CacheEntryKey>>::equivalent(self, key.as_ref())
    }
}

#[derive(Clone)]
pub(crate) struct ActiveDownloads {
    inner: Arc<parking_lot::RwLock<Registry>>,
}

impl std::fmt::Debug for ActiveDownloads {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let guard = self.inner.read();
        f.debug_struct("ActiveDownloads")
            .field("entries", &guard.entries)
            .field("upstream_slots", &guard.slots.in_use)
            .finish()
    }
}

/// The unit `max_upstream_downloads` counts: one upstream connection opened
/// on behalf of a download, released by drop: in
/// `DownloadBarrier::begin_rename`, before the `fsync`, verify and rename.
/// The entry stays mapped until that commit ends, because joiners still need
/// to find it.
///
/// Every holder drops it before a status that ends the transfer is published:
/// that wakes the readers, whose next request must not find the slot taken.
#[must_use = "dropping the slot is what frees it; hold it for as long as the upstream connection is open"]
pub(crate) struct UpstreamSlot {
    registry: ActiveDownloads,
}

impl std::fmt::Debug for UpstreamSlot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UpstreamSlot").finish_non_exhaustive()
    }
}

/// The cap applies while the upstream is in use, independently of
/// registrations that live on through verification and rename.
#[derive(Debug, Default)]
struct UpstreamSlots {
    limit: Option<NonZero<usize>>,
    in_use: usize,
    /// Count a new saturation episode only after a full drain.
    saturated_since_idle: bool,
}

impl UpstreamSlots {
    fn reached_limit(&self) -> Option<NonZero<usize>> {
        self.limit.filter(|max| self.in_use >= max.get())
    }

    /// Called only for a vacant entry under the registry's write lock.
    fn try_acquire(&mut self) -> Result<usize, NonZero<usize>> {
        if let Some(max) = self.reached_limit() {
            return Err(max);
        }
        self.in_use += 1;
        metrics::UPSTREAM_DOWNLOADS_ADMITTED.increment();
        if self.reached_limit().is_some() {
            metrics::UPSTREAM_DOWNLOAD_CAP_CLOCK.enter();
            if !self.saturated_since_idle {
                self.saturated_since_idle = true;
                metrics::UPSTREAM_DOWNLOAD_CAP_TRANSITIONS.increment();
            }
        }
        Ok(self.in_use)
    }

    fn release(&mut self) {
        // A refill can start another clock span in the same episode.
        if self.reached_limit().is_some() {
            metrics::UPSTREAM_DOWNLOAD_CAP_CLOCK.leave();
        }
        self.in_use = self
            .in_use
            .checked_sub(1)
            .expect("every released slot was acquired");
        if self.in_use == 0 {
            self.saturated_since_idle = false;
        }
    }
}

impl Drop for UpstreamSlot {
    fn drop(&mut self) {
        self.registry.inner.write().slots.release();
    }
}

/// Only an origination mints one. Its last holder retires the entry.
/// A partial claim can outlive setup while a blocking unlink is pending.
#[derive(Debug)]
pub(crate) struct EntryGuard {
    registry: ActiveDownloads,
    key: Arc<CacheEntryKey>,
}

impl EntryGuard {
    #[must_use]
    pub(crate) const fn key(&self) -> &Arc<CacheEntryKey> {
        &self.key
    }
}

impl Drop for EntryGuard {
    fn drop(&mut self) {
        self.registry.retire(self.key.as_ref().as_ref());
    }
}

/// Proof that the originator answered or started its download. Hyper returns
/// one with every successful setup so no answer can leave the entry to a
/// drop's `Cancelled`.
#[must_use = "the barrier's sink is only proven by handing this on"]
#[derive(Debug)]
pub(crate) struct Settled(());

/// The entry and sender while the download is in `Init`. Retire the entry
/// before publishing an answer so a retry cannot rejoin it. Field order
/// does the same on cancellation. Only a file operation still using
/// the path can keep the entry registered longer than the sender.
#[derive(Debug)]
pub(crate) struct Registration {
    entry: Arc<EntryGuard>,
    status: PendingAbort,
}

impl Registration {
    /// Keep a retry off a path a blocking file operation can still touch.
    pub(crate) fn hold_entry(&self) -> Arc<EntryGuard> {
        Arc::clone(&self.entry)
    }

    #[must_use]
    pub(crate) fn key(&self) -> &Arc<CacheEntryKey> {
        self.entry.key()
    }

    #[cfg(test)]
    pub(crate) fn reader(&self) -> StatusReader {
        StatusReader(self.status.tx.subscribe())
    }

    pub(crate) fn start_download(
        self,
        file: Arc<SharedCacheFile>,
        path: CachePath,
        content_length: ContentLength,
        meta: Arc<UpstreamMetadata>,
    ) -> (Settled, Arc<EntryGuard>, DownloadStatusWriter) {
        let writer = DownloadStatusWriter::start(self.status, file, path, content_length, meta);
        (Settled(()), self.entry, writer)
    }

    fn retire(self) -> PendingAbort {
        drop(self.entry);
        self.status
    }

    pub(crate) fn fail(self, failure: &ReportedDownloadFailure) {
        self.retire().abort(AbortReason::Failed(failure.shared()));
    }

    pub(crate) fn decline(self, why: Declined) -> Settled {
        self.retire().abort(AbortReason::Declined(why));
        Settled(())
    }

    /// An upstream 304 confirmed this cached file.
    pub(crate) fn revalidated(
        self,
        file: Arc<SharedCacheFile>,
        path: CachePath,
        meta: Arc<UpstreamMetadata>,
    ) -> Settled {
        self.retire()
            .publish(ActiveDownloadStatus::File(PublishedFile {
                file,
                path,
                meta,
                phase: FilePhase::Finished,
            }));
        Settled(())
    }
}

/// What a successful origination hands its backend. Consumed whole by
/// `InitBarrier::new`, so no backend can register a download without also
/// taking custody of its slot.
pub(crate) struct Origination {
    /// Declared first: see [`UpstreamSlot`].
    pub(crate) slot: UpstreamSlot,
    pub(crate) registration: Registration,
    /// Use the same classification for integrity checks as for the cache key.
    pub(crate) resource_kind: ResourceKind,
}

/// Outcome of [`ActiveDownloads::register`]. Admission accounting is
/// already complete when this returns; the status handle stays alive even
/// after the registry entry is retired.
pub(crate) enum Admission {
    Originator(Origination),
    Joiner {
        status: StatusReader,
    },
    /// A new origination was refused because `max` downloads were already in
    /// flight; nothing was inserted and `UPSTREAM_DOWNLOAD_REJECTED_CAP` is
    /// already bumped. The caller answers from [`at_capacity_refusal`].
    AtCapacity {
        max: NonZero<usize>,
    },
}

/// Log the refusal of an origination at the `max_upstream_downloads` cap and
/// return the 503 every backend answers it with.
#[must_use]
pub(crate) fn at_capacity_refusal(
    max: NonZero<usize>,
    conn_details: &ConnectionDetails,
) -> (StatusCode, &'static str) {
    warn_once_or_info!(
        "Max upstream downloads ({max}) exceeded for {} from client {}; returning 503",
        conn_details.cache_name,
        conn_details.client
    );
    (
        StatusCode::SERVICE_UNAVAILABLE,
        "Too many concurrent upstream downloads",
    )
}

impl ActiveDownloads {
    #[must_use]
    pub(crate) fn with_limit(limit: Option<NonZero<usize>>) -> Self {
        Self {
            inner: Arc::new(parking_lot::RwLock::new(Registry {
                entries: HashMap::new(),
                slots: UpstreamSlots {
                    limit,
                    ..UpstreamSlots::default()
                },
                #[cfg(test)]
                last_retirement: None,
            })),
        }
    }

    #[cfg(test)]
    pub(crate) fn new() -> Self {
        Self::with_limit(None)
    }

    /// Every mapped entry, whether or not its upstream connection is still
    /// open: the downloads this process would drop if it stopped now. The
    /// cap and the parallel-hack probability read [`Self::upstream_slots`].
    #[must_use]
    pub(crate) fn len(&self) -> usize {
        self.inner.read().entries.len()
    }

    /// Count the table and each entry's shared key, guard and status once.
    /// The estimate skips the watch channel's own fields and the length
    /// of the status' path.
    pub(crate) fn footprint(&self) -> Footprint {
        let inner = self.inner.read();
        let keys: usize = inner
            .entries
            .keys()
            .map(|key| {
                ARC_HEADER
                    + size_of::<CacheEntryKey>()
                    + key.mirror.heap_bytes()
                    + key.cache_name.capacity()
            })
            .sum();
        let entries = inner.entries.len();
        let guards = entries * (ARC_HEADER + size_of::<EntryGuard>());
        let statuses = entries * (ARC_HEADER + size_of::<ActiveDownloadStatus>());
        Footprint {
            entries,
            bytes: inner.entries.allocation_size() + keys + guards + statuses,
        }
    }

    /// Downloads with an upstream connection open right now: what
    /// `max_upstream_downloads` is compared against.
    #[must_use]
    pub(crate) fn upstream_slots(&self) -> usize {
        self.inner.read().slots.in_use
    }

    /// Originate or join a download after a cache miss. The caller has
    /// counted the miss. Record the admission before any backend handoff.
    #[must_use]
    pub(crate) fn register(&self, details: &ConnectionDetails) -> Admission {
        // The cap check and insert share the write lock. An occupied
        // entry never needs a new slot.
        let keyref = details.key();
        let mut guard = self.inner.write();
        let registry = &mut *guard;
        let ventry = match registry.entries.entry_ref(&keyref) {
            EntryRef::Occupied(oentry) => {
                let (status, count) = oentry.get().join();
                drop(guard);
                record_join(details, count);
                return Admission::Joiner { status };
            }
            EntryRef::Vacant(ventry) => ventry,
        };
        let in_use = match registry.slots.try_acquire() {
            Ok(count) => count,
            Err(max) => {
                drop(guard);
                metrics::UPSTREAM_DOWNLOAD_REJECTED_CAP.increment();
                record_volatile(details, &metrics::VOLATILE_ADMISSION_REFUSED);
                return Admission::AtCapacity { max };
            }
        };
        let key = Arc::new(keyref.to_owned());
        let (writer, status) = PendingAbort::new();
        ventry.insert_with_key(Arc::clone(&key), ActiveDownloadEntry::new(status));
        drop(guard);

        metrics::ACTIVE_UPSTREAM_DOWNLOADS_PEAK.update(in_use as u64);
        record_volatile(details, &metrics::VOLATILE_ORIGINATORS);
        Admission::Originator(Origination {
            resource_kind: details.resource_kind,
            slot: UpstreamSlot {
                registry: self.clone(),
            },
            registration: Registration {
                entry: Arc::new(EntryGuard {
                    registry: self.clone(),
                    key,
                }),
                status: writer,
            },
        })
    }

    /// Tests that need a newly registered download.
    #[cfg(test)]
    pub(crate) fn originate(&self, details: &ConnectionDetails) -> Origination {
        let Admission::Originator(origin) = self.register(details) else {
            unreachable!("test download must have a vacant key and a free slot");
        };
        origin
    }

    /// Whether `key` is still registered, for the download `status` is of.
    #[cfg(test)]
    pub(crate) fn is_registered(&self, key: CacheEntryKeyRef<'_>, status: &StatusReader) -> bool {
        self.inner
            .read()
            .entries
            .get(&key)
            .is_some_and(|entry| entry.status.0.same_channel(&status.0))
    }

    /// Retire `key`'s entry, for the [`EntryGuard`]. The cap and its latch
    /// follow the [`UpstreamSlot`], not the entry.
    fn retire(&self, key: CacheEntryKeyRef<'_>) {
        let mut guard = self.inner.write();
        let retired = guard.entries.remove(&key);
        #[cfg(test)]
        {
            guard.last_retirement = Some(Retirement {
                upstream_slots: guard.slots.in_use,
                claimed_partials: crate::partial_claim::claimed(),
            });
        }
        drop(guard);
        assert!(retired.is_some(), "an entry is retired by its only guard");
    }

    /// The last retirement of an entry; `None` if there was none since the
    /// previous call.
    #[cfg(test)]
    pub(crate) fn take_retirement(&self) -> Option<Retirement> {
        self.inner.write().last_retirement.take()
    }

    /// Probe before looking on disk. A successful join counts as both a
    /// cache miss and an admission. On a miss here, the disk lookup still
    /// has to decide whether the request is a hit or miss.
    ///
    /// When `serve_unfinished_sendfile` cannot frame the response (upstream
    /// omitted Content-Length) the returned status travels to hyper inside
    /// `HandoffPlan::JoinDownload`, so the joiner is never re-registered via
    /// `register()`.
    #[cfg(feature = "sendfile")]
    #[must_use]
    pub(crate) fn join(&self, details: &ConnectionDetails) -> Option<StatusReader> {
        use crate::cache_layout::{LookupOutcome, MissReason};

        // Sendfile probes every cacheable request. Both a miss and a join
        // take a single lookup under the shared lock.
        let key = details.key();
        let (status, count) = self.inner.read().entries.get(&key)?.join();
        details.count_lookup(LookupOutcome::Miss(MissReason::InFlight));
        record_join(details, count);
        Some(status)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::deb_mirror::Mirror;
    use crate::test_support::{connection_details, structured_mirror};
    use crate::transfer_error::UpstreamError;

    fn test_mirror() -> Mirror {
        structured_mirror("deb.debian.org", "debian")
    }

    /// The status hands out the download's own file under its own
    /// validators: what the partial path or the destination names by now
    /// does not matter.
    #[tokio::test]
    async fn a_joiner_gets_the_downloads_own_file_whatever_its_path_names() {
        use std::os::unix::fs::MetadataExt as _;

        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("a.deb.partial");
        std::fs::write(&path, b"complete").unwrap();
        let writer = std::fs::File::open(&path).unwrap();
        let file = SharedCacheFile::open_beside(&writer, &path).unwrap();
        let inode = writer.metadata().unwrap().ino();
        // The next download of the resource creates its partial at the same
        // path; a finished file can be swept before a joiner arrives.
        std::fs::remove_file(&path).unwrap();
        std::fs::write(&path, b"the next download, still growing").unwrap();

        let meta = Arc::new(UpstreamMetadata::default());
        let conn = connection_details("a.deb");
        let (download, status) = DownloadStatusWriter::unregistered(
            file,
            path.into(),
            ContentLength::Unknown(crate::nonzero!(16)),
            Arc::clone(&meta),
        );
        let check = |served: Serveable| {
            let (Serveable::InProgress(GrowingFile {
                file,
                meta: validators,
                ..
            })
            | Serveable::Complete {
                file,
                meta: validators,
                ..
            }) = served;
            assert_eq!(file.metadata().ino(), inode);
            assert_eq!(file.metadata().len(), 8);
            assert!(Arc::ptr_eq(&validators, &meta));
        };
        let growing = await_serveable(status.clone(), &conn).await.unwrap();
        assert!(matches!(growing, Serveable::InProgress(_)));
        check(growing);

        let commit = download.begin_verify();
        let verifying = await_serveable(status.clone(), &conn).await.unwrap();
        assert!(matches!(verifying, Serveable::Complete { .. }));
        check(verifying);

        let validators = commit.finish(dir.path().join("swept.deb").into());
        assert!(Arc::ptr_eq(&validators, &meta));
        let finished = await_serveable(status, &conn).await.unwrap();
        assert!(matches!(finished, Serveable::Complete { .. }));
        check(finished);
    }

    fn downloading() -> (DownloadStatusWriter, StatusReader) {
        DownloadStatusWriter::unregistered(
            crate::test_support::shared_cache_file(b"body"),
            "read.deb.partial".into(),
            ContentLength::Exact(crate::nonzero!(8)),
            Arc::default(),
        )
    }

    #[tokio::test]
    async fn a_joiner_keeps_the_ping_sent_during_its_stat() {
        use futures_util::FutureExt as _;

        let conn = connection_details("growing.deb");
        let (download, status) = downloading();
        let joined = join_with(status, &conn, |file, path| {
            let result = RegularCacheFile::shared(file, path);
            download.ping();
            result
        })
        .await
        .unwrap();
        let Serveable::InProgress(mut growing) = joined else {
            unreachable!("the writer is still downloading");
        };
        assert!(matches!(
            growing.status.progress().now_or_never(),
            Some(None)
        ));
        assert!(growing.status.progress().now_or_never().is_none());
    }

    /// An aborted status holds no file, so a rejection is exact: whoever
    /// reads the status after it gets none.
    #[tokio::test]
    async fn an_abort_takes_the_file_out_of_the_status() {
        crate::test_support::install_runtime_details();
        let conn = connection_details("rejected.deb");
        for reason in [
            Some(DiscardReason::ChecksumMismatch),
            Some(DiscardReason::Cache),
            None,
        ] {
            let (download, status) = downloading();
            let file = status.read(|state| Arc::downgrade(&state.for_join().unwrap().file));
            let commit = download.begin_verify();
            match reason {
                Some(reason) => commit.discard(reason),
                None => drop(commit),
            }
            assert!(file.upgrade().is_none());
            assert!(await_serveable(status, &conn).await.is_err());
        }
    }

    #[tokio::test]
    async fn a_rejection_published_during_the_joiners_stat_turns_it_away() {
        crate::test_support::install_runtime_details();
        let conn = connection_details("raced.deb");
        let (download, status) = downloading();
        let commit = download.begin_verify();
        let joined = join_with(status, &conn, |file, path| {
            let result = RegularCacheFile::shared(file, path);
            commit.discard(DiscardReason::ChecksumMismatch);
            result
        })
        .await;
        assert!(matches!(joined, Err(JoinFailure::Discarded)));
    }

    /// An in-progress joiner that missed the abort would answer 200 and then
    /// break off the body.
    #[tokio::test]
    async fn a_failure_published_during_the_in_progress_joiners_stat_turns_it_away() {
        crate::test_support::install_runtime_details();
        let conn = connection_details("raced.deb");
        let (download, status) = downloading();
        let failure = DownloadFailure::from(UpstreamError::protocol("short body"))
            .conclude(&conn.mirror, format_args!("short body"));
        let joined = join_with(status, &conn, |file, path| {
            let result = RegularCacheFile::shared(file, path);
            drop(download.failed(&failure));
            result
        })
        .await;
        let error = joined.err().expect("the joiner fails");
        assert!(
            matches!(&error, JoinFailure::Aborted(actual) if Arc::ptr_eq(actual, &failure.shared())),
            "expected the published upstream failure, got {error:?}"
        );
        assert_eq!(
            error.response_parts(),
            (StatusCode::BAD_GATEWAY, "Upstream Error")
        );
    }

    /// Once the worker fails there will never be a complete response. A
    /// joiner must learn that even while the last cache write is pending.
    #[tokio::test]
    async fn a_drain_starting_during_the_joiners_stat_turns_it_away() {
        crate::test_support::install_runtime_details();
        let conn = connection_details("draining.deb");
        let (download, status) = downloading();
        let failure = DownloadFailure::from(UpstreamError::protocol("short body"))
            .conclude(&conn.mirror, format_args!("short body"));
        let mut drain = None;
        let joined = join_with(status, &conn, |file, path| {
            let result = RegularCacheFile::shared(file, path);
            drain = Some(download.failed(&failure));
            result
        })
        .await;
        assert!(matches!(joined, Err(JoinFailure::Aborted(actual))
            if Arc::ptr_eq(&actual, &failure.shared())));
        drop(drain);
    }

    /// A reader with the file open drains a complete download, a discarded
    /// one included, and gets the published cause of any other end.
    #[test]
    fn an_open_reader_learns_how_the_download_ended() {
        let (download, status) = downloading();
        assert!(status.ended().is_none());
        let commit = download.begin_verify();
        assert!(matches!(status.ended(), Some(Ok(()))));
        commit.discard(DiscardReason::ChecksumMismatch);
        assert!(matches!(status.ended(), Some(Ok(()))));

        let (download, status) = downloading();
        drop(download);
        assert!(
            matches!(status.ended(), Some(Err(DeliveryFailure::Download(actual)))
                if Arc::ptr_eq(&actual, &CANCELLED_DOWNLOAD))
        );
    }

    /// The channel that wakes a reader is the one the status is in, so a
    /// reader is woken by every ping and every end, whatever became of the
    /// writer since.
    #[tokio::test]
    async fn a_reader_is_woken_by_pings_and_by_the_end() {
        use futures_util::FutureExt as _;

        let (writer, mut status) = downloading();
        assert!(status.progress().now_or_never().is_none(), "nothing new");
        writer.ping();
        assert!(matches!(status.progress().now_or_never(), Some(None)));
        assert!(status.progress().now_or_never().is_none(), "ping consumed");
        // Coalesced into the end behind it.
        writer.ping();
        let _commit = writer.begin_verify();
        assert!(matches!(
            status.progress().now_or_never(),
            Some(Some(Ok(())))
        ));

        let (writer, mut status) = downloading();
        drop(writer);
        for look in ["first", "repeated"] {
            assert!(
                matches!(status.progress().now_or_never(),
                    Some(Some(Err(DeliveryFailure::Download(cause))))
                        if Arc::ptr_eq(&cause, &CANCELLED_DOWNLOAD)),
                "{look} look at a writer that is gone"
            );
        }
    }

    #[tokio::test]
    async fn a_drain_keeps_a_ping_the_reader_has_not_seen_yet() {
        use futures_util::FutureExt as _;

        crate::test_support::install_runtime_details();
        let (writer, mut reader) = downloading();
        let failure = DownloadFailure::from(UpstreamError::protocol("short body"))
            .conclude(&test_mirror(), format_args!("short body"));
        let mut progress = Box::pin(reader.progress());
        assert!(progress.as_mut().now_or_never().is_none());
        writer.ping();
        let drain = writer.failed(&failure);

        // The watch channel now holds Draining. The bytes announced by the
        // earlier ping are readable even while the last write is pending.
        assert!(matches!(progress.now_or_never(), Some(None)));
        assert!(reader.progress().now_or_never().is_none());
        drop(drain);
        assert!(matches!(reader.progress().now_or_never(),
            Some(Some(Err(DeliveryFailure::Download(cause))))
                if Arc::ptr_eq(&cause, &failure.shared())));
    }

    /// One subscriber follows the entire registration. The partial's path
    /// moves into the channel and stays there until the rename.
    #[test]
    fn a_status_moves_only_forward() {
        let ad = ActiveDownloads::new();
        let Origination {
            slot, registration, ..
        } = ad.originate(&connection_details("a.deb"));
        let status = registration.reader();
        assert!(matches!(status.snapshot(), ActiveDownloadStatus::Init));
        assert!(status.ended().is_none());
        let allocation = |path: &CachePath| path.as_os_str().as_encoded_bytes().as_ptr();
        let partial = CachePath::from("a.deb.partial");
        let original = allocation(&partial);
        let length = ContentLength::Exact(crate::nonzero!(4));
        let file = crate::test_support::shared_cache_file(b"body");
        let (_settled, entry, download) =
            registration.start_download(Arc::clone(&file), partial, length, Arc::default());
        let check_partial = |phase| {
            status.read(|state| {
                let published = state.for_join().unwrap();
                assert_eq!(published.phase, phase);
                assert_eq!(allocation(&published.path), original);
                assert!(Arc::ptr_eq(&file, &published.file));
            });
        };
        check_partial(FilePhase::Download(length));
        drop(slot);
        let commit = download.begin_verify();
        check_partial(FilePhase::Verifying);
        let meta = commit.finish("a.deb".into());
        drop(entry);
        status.read(|state| {
            let finished = state.for_join().unwrap();
            assert_eq!(finished.phase, FilePhase::Finished);
            assert_eq!(finished.path, CachePath::from("a.deb"));
            assert!(Arc::ptr_eq(&file, &finished.file));
            assert!(Arc::ptr_eq(&meta, &finished.meta));
        });
    }

    /// Every joiner of an origination nobody drove is answered.
    #[tokio::test]
    async fn an_origination_dropped_undriven_ends_cancelled_and_retired() {
        crate::test_support::install_runtime_details();
        let ad = ActiveDownloads::new();
        let conn = connection_details("a.deb");
        let origination = ad.originate(&conn);
        let Admission::Joiner { status } = ad.register(&conn) else {
            unreachable!("the key is registered");
        };
        let joiner = tokio::spawn({
            let ad = ad.clone();
            async move {
                let failure = await_serveable(status, &conn).await.err();
                (failure, ad.len(), ad.upstream_slots())
            }
        });
        tokio::task::yield_now().await;
        let status = origination.registration.reader();
        let cancelled = metrics::DOWNLOADS_ABORTED_CANCELLED.get();
        drop(origination);
        let (failure, entries, slots) = joiner.await.unwrap();
        assert!(matches!(failure, Some(JoinFailure::Aborted(_))));
        assert_eq!((entries, slots), (0, 0));
        // A joiner would also take a closed channel for a cancellation.
        assert!(matches!(
            status.snapshot(),
            ActiveDownloadStatus::Aborted(AbortReason::Failed(cause))
                if Arc::ptr_eq(&cause, &CANCELLED_DOWNLOAD)
        ));
        assert_eq!(metrics::DOWNLOADS_ABORTED_CANCELLED.get(), cancelled + 1);
    }

    #[test]
    fn registration_joiner_peak_counts_per_entry() {
        let ad = ActiveDownloads::new();
        let details = connection_details("foo.deb");
        let _orig = ad.originate(&details);
        for _ in 0..3 {
            let _join = ad.register(&details);
        }
        let key = details.key();
        let joiners = ad
            .inner
            .read()
            .entries
            .get(&key)
            .expect("entry exists")
            .joiners
            .load(Ordering::Relaxed);
        assert_eq!(joiners, 3, "1 originator + 3 joiners -> peak 3");
    }

    #[cfg(feature = "sendfile")]
    #[test]
    fn concurrent_joins_count_once_and_follow_the_same_download() {
        let active = ActiveDownloads::new();
        let mut details = connection_details("sid_Release");
        details.resource_kind = ResourceKind::Release;
        let key = details.key();
        assert!(active.join(&details).is_none());
        let download = active.originate(&details);
        let reader = download.registration.reader();
        let start = std::sync::Barrier::new(4);
        let (done, completed) = std::sync::mpsc::channel();
        std::thread::scope(|scope| {
            // Keep a reader until the joins finish. On timeout this guard
            // drops before the scope waits for any blocked writers.
            let registry = active.inner.read();
            for _ in 0..4 {
                scope.spawn(|| {
                    start.wait();
                    for _ in 0..64 {
                        let joined = active.join(&details).expect("still registered");
                        assert!(joined.0.same_channel(&reader.0));
                    }
                    done.send(()).unwrap();
                });
            }
            for _ in 0..4 {
                completed
                    .recv_timeout(std::time::Duration::from_secs(5))
                    .expect("joining must work under a shared registry lock");
            }
            let entry = registry.entries.get(&key).expect("still registered");
            let count = entry.joiners.load(Ordering::Relaxed);
            drop(registry);
            assert_eq!(count, 256);
        });
        drop(download);
        assert!(active.join(&details).is_none());
        assert_eq!(metrics::JOINERS_TOTAL.get(), 256);
        assert_eq!(metrics::JOINER_PEAK_PER_DOWNLOAD.get(), 256);
        assert_eq!(metrics::VOLATILE_JOINERS.get(), 256);
        assert_eq!(metrics::VOLATILE_REFETCHED.get(), 256);
        assert_eq!(metrics::VOLATILE_IN_FLIGHT.get(), 256);
    }

    #[test]
    fn registration_originates_up_to_the_cap_and_rejects_past_it() {
        let names = ["a.deb", "b.deb", "c.deb"];
        for cap in [1, 2] {
            let max = NonZero::new(cap).expect("nonzero");
            let ad = ActiveDownloads::with_limit(Some(max));
            let (below, at) = names.split_at(cap);
            // Held: dropping an origination frees its slot.
            let admitted: Vec<_> = below
                .iter()
                .map(|name| ad.register(&connection_details(name)))
                .collect();
            assert!(
                admitted
                    .iter()
                    .all(|admission| matches!(admission, Admission::Originator(_)))
            );
            let rejected = ad.register(&connection_details(at[0]));
            assert!(matches!(rejected, Admission::AtCapacity { max: m } if m == max));
            assert_eq!(ad.len(), cap, "rejected origination must not insert");
            assert_eq!(
                ad.upstream_slots(),
                cap,
                "rejected origination must not mint a slot"
            );
        }
    }

    #[test]
    fn registration_allows_join_at_cap() {
        let max = NonZero::new(1).expect("nonzero");
        let ad = ActiveDownloads::with_limit(Some(max));
        let first = ad.register(&connection_details("a.deb"));
        assert!(matches!(first, Admission::Originator(_)));
        let join = ad.register(&connection_details("a.deb"));
        assert!(matches!(join, Admission::Joiner { .. }));
        assert_eq!(ad.upstream_slots(), 1, "a join mints no slot");
    }

    /// Both keys race for the sole slot. The other request for the winning
    /// key joins it, even when it runs after both refusals.
    #[test]
    fn concurrent_registrations_share_the_last_slot_only_for_the_same_key() {
        let active = &ActiveDownloads::with_limit(NonZero::new(1));
        let [a, b] = ["stable_Release", "sid_Release"].map(|name| {
            let mut details = connection_details(name);
            details.resource_kind = ResourceKind::Release;
            details
        });
        let requests = [&a, &b, &a, &b];
        let start = &std::sync::Barrier::new(requests.len());
        // Keep the winning registration until all four decisions are final.
        let admissions = std::thread::scope(|scope| {
            requests
                .map(|details| {
                    scope.spawn(move || {
                        start.wait();
                        active.register(details)
                    })
                })
                .map(|thread| thread.join().unwrap())
        });

        let winner = admissions
            .iter()
            .find_map(|admission| match admission {
                Admission::Originator(origin) => Some(&origin.registration),
                Admission::Joiner { .. } | Admission::AtCapacity { .. } => None,
            })
            .expect("one free slot");
        let reader = winner.reader();
        for (request, admission) in requests.into_iter().zip(&admissions) {
            let same_key = request.key().equivalent(winner.key());
            match admission {
                Admission::Originator(_) => assert!(same_key),
                Admission::Joiner { status } => {
                    assert!(same_key);
                    assert!(status.0.same_channel(&reader.0));
                }
                Admission::AtCapacity { .. } => assert!(!same_key),
            }
        }
        assert_eq!((active.len(), active.upstream_slots()), (1, 1));
        assert_eq!(metrics::VOLATILE_ORIGINATORS.get(), 1);
        assert_eq!(metrics::VOLATILE_JOINERS.get(), 1);
        assert_eq!(metrics::VOLATILE_ADMISSION_REFUSED.get(), 2);
        drop(admissions);
        assert_eq!((active.len(), active.upstream_slots()), (0, 0));
    }

    /// The cap follows the slot, not the entry: an entry whose slot is gone
    /// (its upstream connection is back in the pool, the commit still
    /// running) admits a new origination, and an entry retired with its slot
    /// still held does not.
    #[test]
    fn cap_frees_when_the_slot_drops_not_when_the_entry_goes() {
        let max = NonZero::new(1).expect("nonzero");
        let ad = ActiveDownloads::with_limit(Some(max));
        let first = ad.register(&connection_details("a.deb"));
        let Admission::Originator(Origination {
            slot,
            registration: _registration,
            ..
        }) = first
        else {
            unreachable!("an empty registry originates");
        };

        // Slot released, entry still mapped: the download is committing.
        drop(slot);
        assert_eq!(ad.len(), 1, "the entry outlives its slot");
        assert_eq!(ad.upstream_slots(), 0, "dropping the slot frees it");
        let second = ad.register(&connection_details("b.deb"));
        let Admission::Originator(Origination {
            slot: second_slot,
            registration: second_registration,
            ..
        }) = second
        else {
            unreachable!("a committing entry holds no slot, so the cap admits the origination");
        };

        // Entry retired, slot still held: nothing the cap counts changed.
        drop(second_registration);
        assert_eq!(ad.upstream_slots(), 1, "the entry does not hold the slot");
        let third = ad.register(&connection_details("c.deb"));
        assert!(matches!(third, Admission::AtCapacity { max: _ }));
        drop(second_slot);
        assert_eq!(ad.upstream_slots(), 0);
    }

    #[test]
    fn saturation_latches_until_full_drain_and_is_owned_by_each_registry() {
        let registry = ActiveDownloads::with_limit(NonZero::new(2));
        let other = ActiveDownloads::with_limit(NonZero::new(2));
        let admit =
            |registry: &ActiveDownloads, name| registry.originate(&connection_details(name));
        let clock = &metrics::UPSTREAM_DOWNLOAD_CAP_CLOCK;
        let episodes = &metrics::UPSTREAM_DOWNLOAD_CAP_TRANSITIONS;
        let first = admit(&registry, "a.deb");
        assert!(!clock.is_at_cap());
        let second = admit(&registry, "b.deb");
        assert!(clock.is_at_cap());
        assert_eq!(episodes.get(), 1);
        drop(second);
        assert!(!clock.is_at_cap());
        let refill = admit(&registry, "b.deb");
        assert!(clock.is_at_cap());
        assert_eq!(episodes.get(), 1, "partial drain keeps the episode");
        drop(first);
        drop(refill);
        assert!(!clock.is_at_cap());

        let first = admit(&registry, "a.deb");
        let second = admit(&registry, "b.deb");
        assert_eq!(episodes.get(), 2, "full drain ends the episode");
        drop(admit(&other, "a.deb"));
        assert!(
            clock.is_at_cap(),
            "an unrelated release cannot stop the clock"
        );
        drop(first);
        drop(second);
        assert!(!clock.is_at_cap());
    }

    #[test]
    fn registration_unlimited_without_cap() {
        let ad = ActiveDownloads::new();
        let mut admissions = Vec::new();
        for name in ["a.deb", "b.deb", "c.deb", "d.deb"] {
            let result = ad.register(&connection_details(name));
            assert!(matches!(result, Admission::Originator(_)));
            admissions.push(result);
        }
        assert_eq!(ad.upstream_slots(), admissions.len());
        assert_eq!(ad.len(), admissions.len());
    }
}
