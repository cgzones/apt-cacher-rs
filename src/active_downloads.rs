//! Coordinated state for in-flight downloads.
//!
//! [`ActiveDownloads`] answers "is a download for this (mirror, cache name)
//! currently in flight?" for every backend, and enforces
//! `max_upstream_downloads`: a new origination at the cap returns
//! `AtCapacity` from [`ActiveDownloads::register`] (joiners are exempt:
//! they open no new upstream connection). It drives the joiner,
//! cap-saturation and cap-rejection metrics itself.
//!
//! The cap counts [`UpstreamSlot`]s, not entries. An entry outlives its slot
//! on purpose -- it stays mapped through verification and rename so a joiner
//! arriving in that window finds it rather than missing both the entry and
//! the cache file -- which is why [`ActiveDownloads::len`] and
//! [`ActiveDownloads::upstream_slots`] are two different numbers.
//!
//! A download's [`ActiveDownloadStatus`] moves only forward:
//!
//! ```text
//! Init --> Download --> Verifying --> Finished
//!   |         |             |
//!   |         +-------------+-------> Aborted
//!   +--> Finished (an upstream 304) or Aborted
//! ```
//!
//! One watch channel carries it, and the progress pings too: whatever a
//! [`StatusReader`] waits for, the change of status that ends the wait is
//! also what wakes it. The [`Registration`] is the other end. It owns the
//! entry and the only [`StatusWriter`], and the barrier chain in `guards.rs`
//! owns it.

use std::num::NonZero;
use std::sync::{Arc, LazyLock};

use hashbrown::{Equivalent, HashMap, hash_map::EntryRef};
use http::StatusCode;
use tokio::sync::watch;
use tracing::{debug, info};

use crate::cache_layout::{CacheEntryKey, CacheEntryKeyRef, ConnectionDetails};
use crate::cache_metadata::UpstreamMetadata;
use crate::client_info::ClientInfo;
use crate::error::ErrorReport;
use crate::fs_open::{CacheAccessFailure, RegularCacheFile, SharedCacheFile};
use crate::humanfmt::HumanFmt;
use crate::mem_usage::{ARC_HEADER, Footprint};
use crate::relay_limiter;
use crate::transfer_error::{DeliveryFailure, DownloadFailure};
use crate::upstream_head::{ContentLength, ResponseRejection};
use crate::{cache_paths::CachePath, global_config, metrics, verify_throttle, warn_once_or_info};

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
    /// The originating client's own `Range` was unsatisfiable. Nothing is
    /// wrong with the resource; the joiner still has no bytes to serve.
    #[cfg(feature = "splice")]
    RangeNotSatisfiable,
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
            #[cfg(feature = "splice")]
            Self::RangeNotSatisfiable => (StatusCode::INTERNAL_SERVER_ERROR, "Download Aborted"),
        }
    }

    #[must_use]
    pub(crate) fn retry_after(self) -> Option<std::time::Duration> {
        match self {
            Self::VerifyThrottled { remaining } => Some(remaining),
            Self::Relay(_) | Self::Rejected(_) | Self::RelayRefused | Self::QuotaExceeded => None,
            #[cfg(feature = "splice")]
            Self::EmptyVolatileBody | Self::RangeNotSatisfiable => None,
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
            #[cfg(feature = "splice")]
            Self::RangeNotSatisfiable => {
                f.write_str("the originating client's Range was not satisfiable")
            }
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
    /// `checksum_mismatch` marks the verdict that armed the verify throttle,
    /// so a joiner reading this status answers with the throttle's 503.
    Discarded {
        checksum_mismatch: bool,
    },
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
            Self::Discarded {
                checksum_mismatch: true,
            } => &metrics::DOWNLOADS_ABORTED_CHECKSUM,
            Self::Discarded {
                checksum_mismatch: false,
            } => &metrics::DOWNLOADS_ABORTED_CACHE,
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

/// Every status with bytes to serve carries the `file` they are in and the
/// `meta` that describes them: a joiner takes both from one status value and
/// never resolves `path`, which is kept for log lines. A path is no
/// identity: the partial's is reused by the next download of the resource,
/// and the destination's file can be swept or replaced.
#[derive(Clone, Debug)]
pub(crate) enum ActiveDownloadStatus {
    /// Registered; the originator has no file yet.
    Init,
    Download {
        file: Arc<SharedCacheFile>,
        path: CachePath,
        content_length: ContentLength,
        meta: Arc<UpstreamMetadata>,
    },
    /// All upstream bytes are in `file`, which `RenameBarrier::commit` is
    /// still hashing and renaming. Readers can drain it as a complete copy.
    Verifying {
        file: Arc<SharedCacheFile>,
        path: CachePath,
        meta: Arc<UpstreamMetadata>,
    },
    /// The download's file renamed into the cache, or the cached file an
    /// upstream 304 confirmed (`InitBarrier::revalidated`).
    Finished {
        file: Arc<SharedCacheFile>,
        path: CachePath,
        meta: Arc<UpstreamMetadata>,
    },
    Aborted(AbortReason),
}

/// The joiners' and readers' side of a download's status: it can be read and
/// awaited, but only the [`StatusWriter`] changes it.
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

    /// Wait for the status that follows `Init`.
    async fn started(&mut self) -> ActiveDownloadStatus {
        self.0
            .wait_for(|status| !matches!(status, ActiveDownloadStatus::Init))
            .await
            .map_or_else(
                // A dropped writer has published a terminal status.
                |_err @ watch::error::RecvError { .. }| {
                    ActiveDownloadStatus::Aborted(AbortReason::Failed(Arc::clone(
                        &CANCELLED_DOWNLOAD,
                    )))
                },
                |status| status.clone(),
            )
    }

    /// Wait, at the end of a growing download file, until there may be more
    /// to read. `Some` says that the writer is gone and how it ended
    /// ([`Self::ended`]): read what is left of the file, then end the
    /// delivery with it. A retry may be resuming a failed download's file by
    /// then: it appends the rest of the same representation.
    ///
    /// Needs no timeout: every way out of `Download` changes the status, and
    /// no holder of the download's barrier ever awaits a reader first.
    pub(crate) async fn progress(&mut self) -> Option<Result<(), DeliveryFailure>> {
        // Closed only behind a terminal status, which `ended` reports.
        let (Ok(()) | Err(watch::error::RecvError { .. })) = self.0.changed().await;
        self.ended()
    }

    /// How the download ended for a reader that already holds its open file;
    /// `None` while it may still grow. Admission of new joiners stays
    /// separate ([`await_serveable`]): a discarded file may be unlinked.
    pub(crate) fn ended(&self) -> Option<Result<(), DeliveryFailure>> {
        self.read(|status| match status {
            ActiveDownloadStatus::Init | ActiveDownloadStatus::Download { .. } => None,
            ActiveDownloadStatus::Verifying { .. }
            | ActiveDownloadStatus::Finished { .. }
            | ActiveDownloadStatus::Aborted(AbortReason::Discarded { .. }) => Some(Ok(())),
            ActiveDownloadStatus::Aborted(AbortReason::Failed(failure)) => {
                Some(Err(DeliveryFailure::Download(Arc::clone(failure))))
            }
            // Only `Init` declines, and there is no file to open before
            // `Download`; such a reader would have no bytes coming either.
            ActiveDownloadStatus::Aborted(AbortReason::Declined(_)) => Some(Err(
                DeliveryFailure::Download(Arc::clone(&CANCELLED_DOWNLOAD)),
            )),
        })
    }
}

#[cfg(test)]
impl StatusReader {
    /// An owned copy: its paths and handles are cheap to clone.
    pub(crate) fn snapshot(&self) -> ActiveDownloadStatus {
        self.read(ActiveDownloadStatus::clone)
    }

    /// Whether [`Self::progress`] would return at once.
    #[cfg(feature = "splice")]
    pub(crate) fn is_woken(&self) -> bool {
        self.0.has_changed().unwrap_or(true)
    }
}

/// The barrier chain's side of a download's status. Only a registration mints
/// one and it is not `Clone`, so nothing else can end or advance a download.
///
/// Each transition checks the state it leaves, and `Finished` and `Aborted`
/// are terminal: whatever published first stands. Its drop publishes
/// `Cancelled`, or the failure set by [`Self::fail_with`], if nothing terminal
/// was published, so a reader never waits for a writer that is gone.
#[derive(Debug)]
pub(crate) struct StatusWriter {
    tx: watch::Sender<ActiveDownloadStatus>,
    failure: Arc<DownloadFailure>,
}

impl StatusWriter {
    fn new(status: ActiveDownloadStatus) -> (Self, StatusReader) {
        let (tx, rx) = watch::channel(status);
        let failure = Arc::clone(&CANCELLED_DOWNLOAD);
        (Self { tx, failure }, StatusReader(rx))
    }

    /// The failure the drop publishes. Nobody learns of it earlier: received
    /// bytes may still be on their way into the file.
    pub(crate) fn fail_with(&mut self, failure: Arc<DownloadFailure>) {
        self.failure = failure;
    }

    /// A reader that counts everything up to now as seen: open or read the
    /// file only after this.
    #[must_use]
    pub(crate) fn reader(&self) -> StatusReader {
        StatusReader(self.tx.subscribe())
    }

    /// Wake the readers of the growing file, which read it on waking.
    pub(crate) fn ping(&self) {
        self.tx.send_modify(|_status| {});
    }

    /// Swap in the status `next` derives from the current one and wake the
    /// readers; whether it did. `next` runs with the status locked, but the
    /// replaced status is dropped after that, since it can close the
    /// download's file.
    fn transition(
        &self,
        next: impl FnOnce(&ActiveDownloadStatus) -> Option<ActiveDownloadStatus>,
    ) -> bool {
        let mut replaced = None;
        let published = self.tx.send_if_modified(|status| {
            let Some(next) = next(status) else {
                return false;
            };
            replaced = Some(std::mem::replace(status, next));
            true
        });
        drop(replaced);
        published
    }

    fn leave_init(&self, next: ActiveDownloadStatus) -> bool {
        self.transition(|status| matches!(status, ActiveDownloadStatus::Init).then_some(next))
    }

    /// `Init -> Download`.
    pub(crate) fn start_download(
        &self,
        file: Arc<SharedCacheFile>,
        path: CachePath,
        content_length: ContentLength,
        meta: Arc<UpstreamMetadata>,
    ) -> bool {
        self.leave_init(ActiveDownloadStatus::Download {
            file,
            path,
            content_length,
            meta,
        })
    }

    /// `Download -> Verifying`.
    pub(crate) fn begin_verify(&self) -> bool {
        self.transition(|status| match status {
            ActiveDownloadStatus::Download {
                file,
                path,
                content_length: _,
                meta,
            } => Some(ActiveDownloadStatus::Verifying {
                file: Arc::clone(file),
                path: path.clone(),
                meta: Arc::clone(meta),
            }),
            ActiveDownloadStatus::Init
            | ActiveDownloadStatus::Verifying { .. }
            | ActiveDownloadStatus::Finished { .. }
            | ActiveDownloadStatus::Aborted(_) => None,
        })
    }

    /// `Verifying -> Finished` at `path`, the download's file renamed there;
    /// its validators if the status was `Verifying`.
    pub(crate) fn finish_committed(&self, path: CachePath) -> Option<Arc<UpstreamMetadata>> {
        let mut validators = None;
        self.transition(|status| match status {
            ActiveDownloadStatus::Verifying {
                file,
                path: _,
                meta,
            } => {
                validators = Some(Arc::clone(meta));
                Some(ActiveDownloadStatus::Finished {
                    file: Arc::clone(file),
                    path,
                    meta: Arc::clone(meta),
                })
            }
            ActiveDownloadStatus::Init
            | ActiveDownloadStatus::Download { .. }
            | ActiveDownloadStatus::Finished { .. }
            | ActiveDownloadStatus::Aborted(_) => None,
        });
        validators
    }

    /// `Init -> Finished`: the cached `file` an upstream 304 confirmed.
    pub(crate) fn finish_revalidated(
        &self,
        file: Arc<SharedCacheFile>,
        path: CachePath,
        meta: Arc<UpstreamMetadata>,
    ) -> bool {
        self.leave_init(ActiveDownloadStatus::Finished { file, path, meta })
    }

    /// Any nonterminal status `-> Aborted`.
    pub(crate) fn abort(&self, reason: AbortReason) -> bool {
        self.transition(|status| match status {
            ActiveDownloadStatus::Init
            | ActiveDownloadStatus::Download { .. }
            | ActiveDownloadStatus::Verifying { .. } => {
                reason.count();
                Some(ActiveDownloadStatus::Aborted(reason))
            }
            ActiveDownloadStatus::Finished { .. } | ActiveDownloadStatus::Aborted(_) => None,
        })
    }
}

impl Drop for StatusWriter {
    fn drop(&mut self) {
        self.abort(AbortReason::Failed(Arc::clone(&self.failure)));
    }
}

#[cfg(test)]
impl StatusWriter {
    /// The status of a download no registry knows.
    #[cfg(any(feature = "hyper", feature = "sendfile"))]
    pub(crate) fn unregistered(status: ActiveDownloadStatus) -> (Self, StatusReader) {
        Self::new(status)
    }

    /// Wait until the last [`StatusReader`] is gone.
    #[cfg(feature = "hyper")]
    pub(crate) async fn abandoned(&self) {
        self.tx.closed().await;
    }
}

/// A joiner's view of an in-flight download once it has left `Init`:
/// the download's own file and its validators. Produced by
/// [`await_serveable`].
pub(crate) enum Serveable {
    /// The writer is still streaming: serve from the growing partial file,
    /// following it with [`StatusReader::progress`].
    InProgress {
        file: RegularCacheFile,
        path: CachePath,
        content_length: ContentLength,
        meta: Arc<UpstreamMetadata>,
    },
    /// Every byte is on disk (`Verifying` or `Finished`): serve `file` as a
    /// complete cached copy.
    Complete {
        file: RegularCacheFile,
        path: CachePath,
        meta: Arc<UpstreamMetadata>,
    },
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
    /// failure: cleanup's synthetic client skips the pre-upstream
    /// verify-throttle gate (a 503 would bail the mirror's cleanup), so a
    /// throttled originator's decline is no answer for it.
    #[must_use]
    pub(crate) fn exempts(&self, client: &ClientInfo) -> bool {
        matches!(
            self,
            Self::Declined(Declined::VerifyThrottled { remaining: _ })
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

/// Wait for an in-flight download to leave `Init`, then take the file a joiner
/// serves from out of its status.
///
/// Nothing is opened: the status holds the download's own file beside the
/// validators that describe it, so a joiner cannot get another download's
/// partial or a replaced destination. Nor a file whose download was aborted
/// before the joiner had its stat: an aborted status holds none, and a file
/// is returned only if the status is not aborted once the stat is done.
pub(crate) async fn await_serveable(
    status: &mut StatusReader,
    conn_details: &ConnectionDetails,
) -> Result<Serveable, JoinFailure> {
    /// The joiner's own stat of the shared file, logged and counted if it
    /// fails. Never with the status locked.
    fn regular(
        file: Arc<SharedCacheFile>,
        path: &CachePath,
    ) -> Result<RegularCacheFile, JoinFailure> {
        RegularCacheFile::shared(file, path)
            .map_err(|CacheAccessFailure(_)| JoinFailure::CacheAccess)
    }

    /// The second look after [`regular`]: the stat is a syscall, and an abort
    /// published during it must still turn this joiner away. One published
    /// after this read finds a reader with an open file, which drains a discarded
    /// file and fails on a failed download.
    fn aborted_meanwhile(status: &StatusReader) -> bool {
        status.read(|status| matches!(status, ActiveDownloadStatus::Aborted(_)))
    }

    loop {
        match status.started().await {
            ActiveDownloadStatus::Download {
                file,
                path,
                content_length,
                meta,
            } => {
                let file = regular(file, &path)?;
                if aborted_meanwhile(status) {
                    continue;
                }
                return Ok(Serveable::InProgress {
                    file,
                    path,
                    content_length,
                    meta,
                });
            }
            ActiveDownloadStatus::Verifying { file, path, meta }
            | ActiveDownloadStatus::Finished { file, path, meta } => {
                let file = regular(file, &path)?;
                if aborted_meanwhile(status) {
                    continue;
                }
                return Ok(Serveable::Complete { file, path, meta });
            }
            // `started` waits this one out.
            ActiveDownloadStatus::Init => {}
            ActiveDownloadStatus::Aborted(reason) => {
                return Err(match reason {
                    AbortReason::Failed(cause) => {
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
                    AbortReason::Declined(why) => {
                        let failure = JoinFailure::Declined(why);
                        if failure.exempts(&conn_details.client) {
                            // Not rejected: the caller fetches it itself, as
                            // the pre-upstream gate would have let it.
                            debug!(
                                "Download of {} from mirror {}{} was declined ({why}); the exempt joining client {} fetches it itself",
                                conn_details.cache_name,
                                conn_details.mirror,
                                conn_details.alias_suffix(),
                                conn_details.client,
                            );
                            return Err(failure);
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
                    AbortReason::Discarded { checksum_mismatch } => {
                        discarded_join(checksum_mismatch, conn_details)
                    }
                });
            }
        }
    }
}

/// A joiner of a download the commit discarded. The writer armed the throttle
/// before publishing this status, so a joiner landing here gets the answer it
/// would get from the pre-upstream gate a moment later; cleanup's synthetic
/// client is exempt there and stays exempt here.
fn discarded_join(checksum_mismatch: bool, conn_details: &ConnectionDetails) -> JoinFailure {
    if checksum_mismatch && let Some(why) = verify_throttle::refusal(conn_details, "Rejecting") {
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
    joiners: usize,
}

impl ActiveDownloadEntry {
    /// Returns the cumulative count; the caller records it only after
    /// dropping the registry guard.
    fn join(&mut self) -> (StatusReader, usize) {
        self.joiners += 1;
        (self.status.clone(), self.joiners)
    }
}

#[derive(Debug)]
struct Registry {
    /// Keyed by the allocation the download's barrier chain names its entry
    /// with ([`Registration::key`]).
    entries: HashMap<Arc<CacheEntryKey>, ActiveDownloadEntry>,
    /// Alive [`UpstreamSlot`] tokens, which is what `max_upstream_downloads`
    /// caps. Written only by [`UpstreamSlot::mint`] and [`UpstreamSlot`]'s
    /// `Drop`, which also move the saturation latch.
    upstream_slots: usize,
    /// Count a saturation episode once until every slot drains.
    at_cap: bool,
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
            .field("upstream_slots", &guard.upstream_slots)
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

impl UpstreamSlot {
    /// Called under the registry's write lock, after the caller has refused
    /// the origination if the count is at `max`.
    fn mint(
        upstream_slots: &mut usize,
        at_cap: &mut bool,
        registry: &ActiveDownloads,
        max: Option<NonZero<usize>>,
    ) -> Self {
        *upstream_slots += 1;
        metrics::UPSTREAM_DOWNLOADS_ADMITTED.increment();
        record_cap_saturation(*upstream_slots, max, at_cap);
        Self {
            registry: registry.clone(),
        }
    }
}

impl Drop for UpstreamSlot {
    fn drop(&mut self) {
        let mut guard = self.registry.inner.write();
        guard.upstream_slots = guard
            .upstream_slots
            .checked_sub(1)
            .expect("every released slot was minted");
        let Registry {
            upstream_slots,
            at_cap,
            ..
        } = &mut *guard;
        record_cap_drain(*upstream_slots, at_cap);
        drop(guard);
    }
}

/// Retires its registry entry when dropped. Only an origination mints one, so
/// an entry is retired once, by whoever holds the download then.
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

/// Exclusive ownership of a download's registry entry and its status.
///
/// Dropping it retires the entry and publishes `Cancelled` if nothing
/// terminal was, in this order: a joiner that learns of the end looks the
/// resource up without finding the ended download again.
///
/// Only a running download splits it, as a blocking write can hold the entry
/// for longer than the status (`guards::DownloadWriteLease`).
#[derive(Debug)]
pub(crate) struct Registration {
    pub(crate) entry: EntryGuard,
    pub(crate) status: StatusWriter,
}

impl Registration {
    #[must_use]
    pub(crate) const fn key(&self) -> &Arc<CacheEntryKey> {
        self.entry.key()
    }

    /// End the download with the status `publish` sets, its entry retired
    /// first.
    pub(crate) fn end<T>(self, publish: impl FnOnce(&StatusWriter) -> T) -> T {
        let Self { entry, status } = self;
        drop(entry);
        publish(&status)
    }
}

/// What a successful origination hands its backend. Consumed whole by
/// `InitBarrier::new`, so no backend can register a download without also
/// taking custody of its slot.
pub(crate) struct Origination {
    /// Declared first: see [`UpstreamSlot`].
    pub(crate) slot: UpstreamSlot,
    pub(crate) registration: Registration,
}

/// Outcome of [`ActiveDownloads::register`]. Joiner accounting is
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

/// Called under the registry's write lock: counts the first saturation since
/// the last full drain.
fn record_cap_saturation(upstream_slots: usize, max: Option<NonZero<usize>>, at_cap: &mut bool) {
    if max.is_some_and(|max| upstream_slots >= max.get()) {
        metrics::UPSTREAM_DOWNLOAD_CAP_CLOCK.enter();
        if !*at_cap {
            *at_cap = true;
            metrics::UPSTREAM_DOWNLOAD_CAP_TRANSITIONS.increment();
        }
    }
}

/// Any release stops the time-at-cap span, but only a full drain clears
/// the transition latch.
fn record_cap_drain(upstream_slots: usize, at_cap: &mut bool) {
    metrics::UPSTREAM_DOWNLOAD_CAP_CLOCK.leave();
    if upstream_slots == 0 {
        *at_cap = false;
    }
}

impl ActiveDownloads {
    #[must_use]
    pub(crate) fn new() -> Self {
        Self {
            inner: Arc::new(parking_lot::RwLock::new(Registry {
                entries: HashMap::new(),
                upstream_slots: 0,
                at_cap: false,
                #[cfg(test)]
                last_retirement: None,
            })),
        }
    }

    /// Every mapped entry, whether or not its upstream connection is still
    /// open: the downloads this process would drop if it stopped now. The
    /// cap and the parallel-hack probability read [`Self::upstream_slots`].
    #[must_use]
    pub(crate) fn len(&self) -> usize {
        self.inner.read().entries.len()
    }

    /// Entries and the heap they take: the table, each shared key with its
    /// mirror and name, and each entry's shared status. The estimate skips
    /// the watch channel's own fields and the length of the status' path.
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
        let statuses = inner.entries.len() * (ARC_HEADER + size_of::<ActiveDownloadStatus>());
        Footprint {
            entries: inner.entries.len(),
            bytes: inner.entries.allocation_size() + keys + statuses,
        }
    }

    /// Downloads with an upstream connection open right now: what
    /// `max_upstream_downloads` is compared against.
    #[must_use]
    pub(crate) fn upstream_slots(&self) -> usize {
        self.inner.read().upstream_slots
    }

    /// [`Self::register`] with an explicit cap, so unit tests need no global
    /// configuration.
    ///
    /// The cap check happens under the same write lock as the insert and the
    /// slot mint, so no check-then-insert race can overshoot it. Joiners
    /// are exempt: an occupied entry opens no new upstream connection.
    fn lookup_or_insert(
        &self,
        keyref: CacheEntryKeyRef<'_>,
        max_upstream_downloads: Option<NonZero<usize>>,
    ) -> Admission {
        let mut guard = self.inner.write();
        let Registry {
            entries,
            upstream_slots,
            at_cap,
            #[cfg(test)]
                last_retirement: _,
        } = &mut *guard;
        let ventry = match entries.entry_ref(&keyref) {
            EntryRef::Occupied(mut oentry) => {
                let (status, peak) = oentry.get_mut().join();
                drop(guard);

                metrics::JOINERS_TOTAL.increment();
                metrics::JOINER_PEAK_PER_DOWNLOAD.update(peak as u64);
                return Admission::Joiner { status };
            }
            EntryRef::Vacant(ventry) => ventry,
        };
        // The slot count, not the map length: an entry whose upstream
        // connection is already back in the pool holds nothing the cap
        // protects.
        let outcome = if let Some(max) =
            max_upstream_downloads.filter(|max| *upstream_slots >= max.get())
        {
            Admission::AtCapacity { max }
        } else {
            let key = Arc::new(keyref.to_owned());
            let (writer, status) = StatusWriter::new(ActiveDownloadStatus::Init);
            ventry.insert_with_key(Arc::clone(&key), ActiveDownloadEntry { status, joiners: 0 });
            Admission::Originator(Origination {
                slot: UpstreamSlot::mint(upstream_slots, at_cap, self, max_upstream_downloads),
                registration: Registration {
                    entry: EntryGuard {
                        registry: self.clone(),
                        key,
                    },
                    status: writer,
                },
            })
        };
        let upstream_slots = *upstream_slots;
        drop(guard);

        metrics::ACTIVE_UPSTREAM_DOWNLOADS_PEAK.update(upstream_slots as u64);
        if matches!(outcome, Admission::AtCapacity { max: _ }) {
            metrics::UPSTREAM_DOWNLOAD_REJECTED_CAP.increment();
        }
        outcome
    }

    /// Originate a new download, or join the one already in flight.
    #[must_use]
    pub(crate) fn register(&self, key: CacheEntryKeyRef<'_>) -> Admission {
        self.lookup_or_insert(key, global_config().max_upstream_downloads)
    }

    /// Build the ordinary slot-owning origination without process globals.
    #[cfg(test)]
    pub(crate) fn originate_uncapped(&self, key: CacheEntryKeyRef<'_>) -> Origination {
        match self.lookup_or_insert(key, None) {
            Admission::Originator(origination) => Some(origination),
            Admission::Joiner { .. } | Admission::AtCapacity { .. } => None,
        }
        .expect("test key must be newly registered")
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
                upstream_slots: guard.upstream_slots,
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

    /// Join an in-flight download; `None` if none is in flight for this key.
    ///
    /// When `serve_unfinished_sendfile` cannot frame the response (upstream
    /// omitted Content-Length) the returned status travels to hyper inside
    /// `HandoffPlan::JoinDownload`, so the joiner is never re-registered via
    /// `register()`.
    #[cfg(feature = "sendfile")]
    #[must_use]
    pub(crate) fn join(&self, key: CacheEntryKeyRef<'_>) -> Option<StatusReader> {
        // Fast path under the shared lock: this runs on every cacheable
        // sendfile request and almost always misses (nothing in flight for
        // the key), so don't pay the exclusive lock for a pure lookup.
        if !self.inner.read().entries.contains_key(&key) {
            return None;
        }

        // Re-check under the write lock — the entry may have been removed
        // between the two acquisitions.
        let mut guard = self.inner.write();
        let entry = guard.entries.get_mut(&key)?;
        let (status, peak) = entry.join();
        drop(guard);

        metrics::JOINERS_TOTAL.increment();
        metrics::JOINER_PEAK_PER_DOWNLOAD.update(peak as u64);
        Some(status)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::deb_mirror::Mirror;
    use crate::test_support::{structured_mirror, structured_pool_key as key};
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
        let conn = crate::test_support::connection_details("a.deb");
        let statuses = [
            ActiveDownloadStatus::Download {
                file: Arc::clone(&file),
                path: path.clone().into(),
                content_length: ContentLength::Unknown(crate::nonzero!(1)),
                meta: Arc::clone(&meta),
            },
            ActiveDownloadStatus::Verifying {
                file: Arc::clone(&file),
                path: path.clone().into(),
                meta: Arc::clone(&meta),
            },
            ActiveDownloadStatus::Finished {
                file: Arc::clone(&file),
                path: dir.path().join("swept.deb").into(),
                meta: Arc::clone(&meta),
            },
        ];
        for status in statuses {
            let (_writer, mut status) = StatusWriter::new(status);
            let (joined, validators) = match await_serveable(&mut status, &conn).await {
                Ok(
                    Serveable::InProgress {
                        file,
                        path: _,
                        content_length: _,
                        meta,
                    }
                    | Serveable::Complete {
                        file,
                        path: _,
                        meta,
                    },
                ) => Some((file, meta)),
                Err(_) => None,
            }
            .expect("the download's file is served");
            assert_eq!(joined.metadata().ino(), inode);
            assert_eq!(joined.metadata().len(), 8);
            assert!(Arc::ptr_eq(&validators, &meta));
        }
    }

    /// An aborted status holds no file, so a rejection is exact: whoever
    /// reads the status after it gets none.
    #[tokio::test]
    async fn an_abort_takes_the_file_out_of_the_status() {
        crate::test_support::install_runtime_details();
        let conn = crate::test_support::connection_details("rejected.deb");
        let reasons = [
            AbortReason::Discarded {
                checksum_mismatch: true,
            },
            AbortReason::Discarded {
                checksum_mismatch: false,
            },
            AbortReason::Failed(Arc::clone(&CANCELLED_DOWNLOAD)),
        ];
        for reason in reasons {
            let file = crate::test_support::shared_cache_file(b"rejected");
            let (writer, mut status) = StatusWriter::new(ActiveDownloadStatus::Verifying {
                file: Arc::clone(&file),
                path: "rejected.deb.partial".into(),
                meta: Arc::default(),
            });
            assert!(writer.abort(reason));
            assert_eq!(Arc::strong_count(&file), 1);
            assert!(await_serveable(&mut status, &conn).await.is_err());
        }
    }

    /// Races `reason` against a joiner's stat until an abort lands between
    /// the snapshot and the post-stat status check. A second thread aborts
    /// as soon as the snapshot shows in the file's reference count. When it
    /// misses that window, `served` checks the file view the joiner gets.
    async fn race_an_abort_against_the_joiners_stat(
        status: fn(Arc<SharedCacheFile>) -> ActiveDownloadStatus,
        reason: AbortReason,
        served: fn(&Serveable) -> bool,
    ) -> JoinFailure {
        use std::sync::atomic::{AtomicBool, Ordering};

        // Only a failing run takes this long: a round is under a microsecond.
        const BUDGET_SECS: u64 = 30;

        crate::test_support::install_runtime_details();
        let conn = crate::test_support::connection_details("raced.deb");
        let file = crate::test_support::shared_cache_file(b"raced");
        let round = Arc::new(parking_lot::Mutex::new(None::<StatusWriter>));
        let stop = Arc::new(AtomicBool::new(false));

        let aborter = std::thread::spawn({
            let (file, round, stop) = (Arc::clone(&file), Arc::clone(&round), Arc::clone(&stop));
            move || {
                // This thread's handle, the test's and the round's status;
                // the joiner's snapshot is the next one.
                const WITHOUT_A_JOINER: usize = 3;
                while !stop.load(Ordering::Relaxed) {
                    // Under the round's lock, so never a status whose joiner
                    // has yet to take its snapshot.
                    if let Some(status) = round.lock().as_ref()
                        && Arc::strong_count(&file) > WITHOUT_A_JOINER
                    {
                        status.abort(reason.clone());
                    }
                    std::hint::spin_loop();
                }
            }
        });

        let started = coarsetime::Instant::now();
        let mut rounds = 0_u64;
        let failure = loop {
            rounds += 1;
            let (writer, mut status) = StatusWriter::new(status(Arc::clone(&file)));
            *round.lock() = Some(writer);
            let joined = await_serveable(&mut status, &conn).await;
            // Before the joiner's handle and the status go, which the next
            // round's count must not include.
            *round.lock() = None;
            match joined {
                // Only the second look can have observed the abort.
                Err(failure) => break Some(failure),
                Ok(serveable) => assert!(served(&serveable)),
            }
            if started.elapsed().as_secs() >= BUDGET_SECS {
                break None;
            }
        };
        stop.store(true, Ordering::Relaxed);
        aborter.join().unwrap();

        assert!(
            failure.is_some(),
            "no abort landed between a joiner's snapshot and its post-stat check in {rounds} rounds"
        );
        failure.expect("asserted above")
    }

    #[tokio::test]
    async fn a_rejection_published_during_the_joiners_stat_turns_it_away() {
        let failure = race_an_abort_against_the_joiners_stat(
            |file| ActiveDownloadStatus::Verifying {
                file,
                path: "raced.deb.partial".into(),
                meta: Arc::default(),
            },
            AbortReason::Discarded {
                checksum_mismatch: true,
            },
            |served| matches!(served, Serveable::Complete { .. }),
        )
        .await;
        assert!(
            matches!(failure, JoinFailure::Discarded),
            "expected a discarded download, got {failure:?}"
        );
    }

    /// An in-progress joiner that missed the abort would answer 200 and then
    /// break off the body.
    #[tokio::test]
    async fn a_failure_published_during_the_in_progress_joiners_stat_turns_it_away() {
        let upstream_failure = Arc::new(UpstreamError::protocol("short body").into());
        let failure = race_an_abort_against_the_joiners_stat(
            |file| ActiveDownloadStatus::Download {
                file,
                path: "raced.deb.partial".into(),
                content_length: ContentLength::Exact(crate::nonzero!(5)),
                meta: Arc::default(),
            },
            AbortReason::Failed(Arc::clone(&upstream_failure)),
            |served| matches!(served, Serveable::InProgress { .. }),
        )
        .await;
        assert!(
            matches!(&failure, JoinFailure::Aborted(actual) if Arc::ptr_eq(actual, &upstream_failure)),
            "expected the published upstream failure, got {failure:?}"
        );
        assert_eq!(
            failure.response_parts(),
            (StatusCode::BAD_GATEWAY, "Upstream Error")
        );
    }

    fn verifying() -> ActiveDownloadStatus {
        ActiveDownloadStatus::Verifying {
            file: crate::test_support::shared_cache_file(b"body"),
            path: "read.deb.partial".into(),
            meta: Arc::default(),
        }
    }

    fn downloading() -> ActiveDownloadStatus {
        ActiveDownloadStatus::Download {
            file: crate::test_support::shared_cache_file(b"body"),
            path: "read.deb.partial".into(),
            content_length: ContentLength::Exact(crate::nonzero!(8)),
            meta: Arc::default(),
        }
    }

    /// A reader with the file open drains a complete download, a discarded
    /// one included, and gets the published cause of any other end.
    #[test]
    fn an_open_reader_learns_how_the_download_ended() {
        let ended = |status| StatusWriter::new(status).0.reader().ended();
        assert!(ended(ActiveDownloadStatus::Init).is_none());
        assert!(ended(downloading()).is_none());
        assert!(matches!(ended(verifying()), Some(Ok(()))));
        let discarded = ActiveDownloadStatus::Aborted(AbortReason::Discarded {
            checksum_mismatch: true,
        });
        assert!(matches!(ended(discarded), Some(Ok(()))));
        let cause = Arc::new(DownloadFailure::Cancelled);
        let failed = ActiveDownloadStatus::Aborted(AbortReason::Failed(Arc::clone(&cause)));
        assert!(
            matches!(ended(failed), Some(Err(DeliveryFailure::Download(actual)))
                if Arc::ptr_eq(&actual, &cause))
        );
    }

    /// The channel that wakes a reader is the one the status is in, so a
    /// reader is woken by every ping and every end, whatever became of the
    /// writer since.
    #[tokio::test]
    async fn a_reader_is_woken_by_pings_and_by_the_end() {
        use futures_util::FutureExt as _;

        let (writer, _) = StatusWriter::new(downloading());
        let mut status = writer.reader();
        assert!(status.progress().now_or_never().is_none(), "nothing new");
        writer.ping();
        assert!(matches!(status.progress().now_or_never(), Some(None)));
        assert!(status.progress().now_or_never().is_none(), "ping consumed");
        // Coalesced into the end behind it.
        writer.ping();
        assert!(writer.begin_verify());
        assert!(matches!(
            status.progress().now_or_never(),
            Some(Some(Ok(())))
        ));

        let (writer, _) = StatusWriter::new(downloading());
        let mut status = writer.reader();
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

    /// Terminal states stand, and each transition leaves only its own state.
    #[test]
    fn a_status_moves_only_forward() {
        let failed = || AbortReason::Failed(Arc::new(DownloadFailure::Cancelled));
        let file = || crate::test_support::shared_cache_file(b"body");

        let (writer, _) = StatusWriter::new(ActiveDownloadStatus::Init);
        assert!(!writer.begin_verify());
        assert!(writer.finish_committed("a.deb".into()).is_none());
        assert!(writer.start_download(
            file(),
            "a.deb.partial".into(),
            ContentLength::Exact(crate::nonzero!(4)),
            Arc::default(),
        ));
        assert!(!writer.finish_revalidated(file(), "a.deb".into(), Arc::default()));
        assert!(writer.finish_committed("a.deb".into()).is_none());
        assert!(writer.begin_verify());
        assert!(!writer.begin_verify());
        assert!(writer.finish_committed("a.deb".into()).is_some());
        assert!(!writer.abort(failed()));
        let status = writer.reader();
        drop(writer);
        assert!(matches!(
            status.snapshot(),
            ActiveDownloadStatus::Finished { .. }
        ));
    }

    /// Every joiner of an origination nobody drove is answered.
    #[tokio::test]
    async fn an_origination_dropped_undriven_ends_cancelled_and_retired() {
        crate::test_support::install_runtime_details();
        let ad = ActiveDownloads::new();
        let mirror = test_mirror();
        let origination = ad.originate_uncapped(key(&mirror, "a.deb"));
        let Admission::Joiner { mut status } = ad.lookup_or_insert(key(&mirror, "a.deb"), None)
        else {
            unreachable!("the key is registered");
        };
        let conn = crate::test_support::connection_details("a.deb");
        let joiner = tokio::spawn({
            let ad = ad.clone();
            async move {
                let failure = await_serveable(&mut status, &conn).await.err();
                (failure, ad.len(), ad.upstream_slots())
            }
        });
        tokio::task::yield_now().await;
        let status = origination.registration.status.reader();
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
    fn lookup_or_insert_joiner_peak_counts_per_entry() {
        let ad = ActiveDownloads::new();
        let mirror = test_mirror();
        let _orig = ad.lookup_or_insert(key(&mirror, "foo.deb"), None);
        for _ in 0..3 {
            let _join = ad.lookup_or_insert(key(&mirror, "foo.deb"), None);
        }
        let key = key(&mirror, "foo.deb");
        let joiners = ad
            .inner
            .read()
            .entries
            .get(&key)
            .expect("entry exists")
            .joiners;
        assert_eq!(joiners, 3, "1 originator + 3 joiners -> peak 3");
    }

    #[test]
    fn lookup_or_insert_originates_up_to_the_cap_and_rejects_past_it() {
        let mirror = test_mirror();
        let names = ["a.deb", "b.deb", "c.deb"];
        for cap in [1, 2] {
            let ad = ActiveDownloads::new();
            let max = NonZero::new(cap).expect("nonzero");
            let (below, at) = names.split_at(cap);
            // Held: dropping an origination frees its slot.
            let admitted: Vec<_> = below
                .iter()
                .map(|name| ad.lookup_or_insert(key(&mirror, name), Some(max)))
                .collect();
            assert!(
                admitted
                    .iter()
                    .all(|admission| matches!(admission, Admission::Originator(_)))
            );
            let rejected = ad.lookup_or_insert(key(&mirror, at[0]), Some(max));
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
    fn lookup_or_insert_allows_join_at_cap() {
        let ad = ActiveDownloads::new();
        let mirror = test_mirror();
        let max = NonZero::new(1).expect("nonzero");
        let first = ad.lookup_or_insert(key(&mirror, "a.deb"), Some(max));
        assert!(matches!(first, Admission::Originator(_)));
        let join = ad.lookup_or_insert(key(&mirror, "a.deb"), Some(max));
        assert!(matches!(join, Admission::Joiner { .. }));
        assert_eq!(ad.upstream_slots(), 1, "a join mints no slot");
    }

    /// The cap follows the slot, not the entry: an entry whose slot is gone
    /// (its upstream connection is back in the pool, the commit still
    /// running) admits a new origination, and an entry retired with its slot
    /// still held does not.
    #[test]
    fn cap_frees_when_the_slot_drops_not_when_the_entry_goes() {
        let ad = ActiveDownloads::new();
        let mirror = test_mirror();
        let max = NonZero::new(1).expect("nonzero");
        let first = ad.lookup_or_insert(key(&mirror, "a.deb"), Some(max));
        let Admission::Originator(Origination {
            slot,
            registration: _registration,
        }) = first
        else {
            unreachable!("an empty registry originates");
        };

        // Slot released, entry still mapped: the download is committing.
        drop(slot);
        assert_eq!(ad.len(), 1, "the entry outlives its slot");
        assert_eq!(ad.upstream_slots(), 0, "dropping the slot frees it");
        let second = ad.lookup_or_insert(key(&mirror, "b.deb"), Some(max));
        let Admission::Originator(Origination {
            slot: second_slot,
            registration: second_registration,
        }) = second
        else {
            unreachable!("a committing entry holds no slot, so the cap admits the origination");
        };

        // Entry retired, slot still held: nothing the cap counts changed.
        drop(second_registration);
        assert_eq!(ad.upstream_slots(), 1, "the entry does not hold the slot");
        let third = ad.lookup_or_insert(key(&mirror, "c.deb"), Some(max));
        assert!(matches!(third, Admission::AtCapacity { max: _ }));
        drop(second_slot);
        assert_eq!(ad.upstream_slots(), 0);
    }

    #[test]
    fn saturation_latches_until_full_drain_and_is_owned_by_each_registry() {
        let registry = ActiveDownloads::new();
        let other = ActiveDownloads::new();
        let max = NonZero::new(2);
        let mint = |registry: &ActiveDownloads| {
            let mut state = registry.inner.write();
            let Registry {
                upstream_slots,
                at_cap,
                ..
            } = &mut *state;
            let slot = UpstreamSlot::mint(upstream_slots, at_cap, registry, max);
            drop(state);
            slot
        };
        let first = mint(&registry);
        assert!(!registry.inner.read().at_cap);
        let second = mint(&registry);
        assert!(registry.inner.read().at_cap);
        drop(second);
        assert!(
            registry.inner.read().at_cap,
            "partial drain keeps the episode"
        );
        let refill = mint(&registry);
        drop(first);
        drop(refill);
        assert!(!registry.inner.read().at_cap, "full drain ends the episode");
        let first = mint(&registry);
        let second = mint(&registry);
        let other_slot = mint(&other);
        drop(other_slot);
        assert!(
            registry.inner.read().at_cap,
            "another registry cannot clear the latch"
        );
        drop(first);
        drop(second);
    }

    #[test]
    fn lookup_or_insert_unlimited_without_cap() {
        let ad = ActiveDownloads::new();
        let mirror = test_mirror();
        let mut admissions = Vec::new();
        for name in ["a.deb", "b.deb", "c.deb", "d.deb"] {
            let result = ad.lookup_or_insert(key(&mirror, name), None);
            assert!(matches!(result, Admission::Originator(_)));
            admissions.push(result);
        }
        assert_eq!(ad.upstream_slots(), admissions.len());
        assert_eq!(ad.len(), admissions.len());
    }
}
