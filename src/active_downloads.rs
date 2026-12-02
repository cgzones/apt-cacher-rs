//! Coordinated state for in-flight downloads.
//!
//! [`ActiveDownloads`] answers "is a download for this (mirror, debname)
//! currently in flight?" for every backend, and enforces
//! `max_upstream_downloads`: a new origination at the cap returns
//! `AtCapacity` from [`ActiveDownloads::register`] (late joiners are exempt:
//! they open no new upstream connection). It drives the late-joiner,
//! cap-saturation and cap-rejection metrics itself.
//!
//! The cap counts [`UpstreamSlot`]s, not entries. An entry outlives its slot
//! on purpose -- it stays mapped through verification and rename so a joiner
//! arriving in that window finds it rather than missing both the entry and
//! the cache file -- which is why [`ActiveDownloads::len`] and
//! [`ActiveDownloads::upstream_slots`] are two different numbers.

use std::num::NonZero;
use std::sync::Arc;

use hashbrown::{Equivalent, HashMap, hash_map::EntryRef};
use http::StatusCode;
use tracing::{debug, error, info};

use crate::cache_layout::{CacheEntryKey, CacheEntryKeyRef, ConnectionDetails};
use crate::cache_metadata::UpstreamMetadata;
use crate::client_info::ClientInfo;
use crate::error::ErrorReport;
use crate::fs_open::{CacheAccessFailure, CacheFile, RegularCacheFile};
use crate::guards::CANCELLED_DOWNLOAD;
use crate::humanfmt::HumanFmt;
use crate::mem_usage::{ARC_HEADER, Footprint};
use crate::passthrough_limiter;
use crate::transfer_error::{DeliveryFailure, DownloadFailure, InternalError};
use crate::upstream_head::{ContentLength, RejectReason};
use crate::{cache_paths::CachePath, global_config, metrics, verify_throttle, warn_once_or_info};

/// Why an originator ended its registry entry without downloading anything:
/// it answered its client from the upstream's head or from its own policy.
/// A joiner answers what the originator answered ([`Self::response_parts`]),
/// where a `Cancelled` abort would claim a failure of unknown cause.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Declined {
    /// The upstream answered with a status that is relayed, not cached.
    Passthrough(StatusCode),
    /// The download planner refused the upstream response.
    Rejected(RejectReason),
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
            Self::Passthrough(status) => (status, status.canonical_reason().unwrap_or("")),
            Self::Rejected(reason) => (StatusCode::BAD_GATEWAY, reason.body()),
            Self::RelayRefused => (
                StatusCode::SERVICE_UNAVAILABLE,
                passthrough_limiter::REFUSAL_BODY,
            ),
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
            Self::Passthrough(_) | Self::Rejected(_) | Self::RelayRefused | Self::QuotaExceeded => {
                None
            }
            #[cfg(feature = "splice")]
            Self::EmptyVolatileBody | Self::RangeNotSatisfiable => None,
        }
    }
}

impl std::fmt::Display for Declined {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Passthrough(status) => write!(f, "upstream answered {status}"),
            Self::Rejected(reason) => write!(f, "upstream response rejected: {}", reason.detail()),
            Self::RelayRefused => f.write_str("too many concurrent passthrough relays"),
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

#[derive(Debug)]
pub(crate) enum AbortReason {
    /// The incomplete download's terminal cause.
    Failed(Arc<DownloadFailure>),
    Declined(Declined),
    /// Every upstream byte was written, but `RenameBarrier::commit`
    /// discarded the download (checksum mismatch, verify I/O or rename
    /// failure). Readers holding an open handle drain it like `Verifying`
    /// (apt verifies the bytes itself), while anyone still looking for the
    /// file fails: the temp file may already be unlinked.
    /// `checksum_mismatch` marks the verdict that armed the verify throttle,
    /// so a joiner reading this status answers with the throttle's 503.
    Discarded {
        checksum_mismatch: bool,
    },
}

#[derive(Debug)]
pub(crate) enum ActiveDownloadStatus {
    Init(tokio::sync::watch::Receiver<()>),
    /// `meta` carries the upstream `ETag` / `Last-Modified` for late
    /// joiners, avoiding xattr reads on the temp file while it is still
    /// being written.
    Download {
        path: CachePath,
        content_length: ContentLength,
        rx: tokio::sync::watch::Receiver<()>,
        meta: Arc<UpstreamMetadata>,
    },
    /// All upstream bytes are in `path` (the partial / temp file), which
    /// `RenameBarrier::commit` is still hashing and renaming. Readers can
    /// drain it as a complete copy: open handles stay valid across the
    /// rename. The watch sender is already dropped, so this is what late
    /// joiners see after `RecvError`.
    Verifying {
        path: CachePath,
        meta: Arc<UpstreamMetadata>,
    },
    /// Rename-completed (or revalidation-confirmed) cached file. `meta` is
    /// `None` when the entry was produced by `InitBarrier::finished` (e.g.
    /// a volatile-revalidation 304); readers then fall through to the
    /// [`crate::cache_metadata`] cache, which lazy-loads from xattrs.
    Finished {
        path: CachePath,
        meta: Option<Arc<UpstreamMetadata>>,
    },
    Aborted(AbortReason),
}

/// Lifecycle interpretation for readers that already hold an open file.
/// Admission for new joiners stays separate: a discarded file may be unlinked.
#[derive(Debug)]
pub(crate) enum AttachedReaderState {
    /// The writer is still streaming (`Download`) or has not started yet
    /// (`Init`); no consumer can act on the difference.
    Incomplete,
    Drainable,
    Failed(Arc<DownloadFailure>),
}

impl ActiveDownloadStatus {
    pub(crate) fn attached_reader(&self) -> AttachedReaderState {
        match self {
            Self::Download { .. } | Self::Init(_) => AttachedReaderState::Incomplete,
            Self::Verifying { .. }
            | Self::Finished { .. }
            | Self::Aborted(AbortReason::Discarded { .. }) => AttachedReaderState::Drainable,
            Self::Aborted(AbortReason::Failed(failure)) => {
                AttachedReaderState::Failed(Arc::clone(failure))
            }
            // Only `Init` declines, and no reader attaches before `Download`;
            // a reader that somehow did has no bytes coming either.
            Self::Aborted(AbortReason::Declined(_)) => {
                AttachedReaderState::Failed(Arc::clone(&CANCELLED_DOWNLOAD))
            }
        }
    }
}

/// What a reader of a growing download file learned from [`await_progress`].
pub(crate) enum Progress {
    /// A progress ping: more bytes may be on disk.
    More,
    /// The writer is gone and every byte is on disk: read to the end and stop.
    Drained,
}

/// Wait for the next progress ping of the download a growing-file reader
/// follows, and on the writer's end map its terminal state: a complete file
/// drains, a failed download fails the delivery, and a sender closed in a
/// nonterminal state is a logic error, reported as `op`/`detail`.
///
/// Needs no timeout: the wait ends at the latest when the writer drops the
/// sender, which `DownloadBarrier::begin_rename` and every barrier `Drop`
/// do, and no holder of that barrier ever awaits the reader first.
pub(crate) async fn await_progress(
    receiver: &mut tokio::sync::watch::Receiver<()>,
    status: &tokio::sync::RwLock<ActiveDownloadStatus>,
    op: &'static str,
    detail: &'static str,
) -> Result<Progress, DeliveryFailure> {
    match receiver.changed().await {
        Ok(()) => Ok(Progress::More),
        Err(_err @ tokio::sync::watch::error::RecvError { .. }) => {
            let state = status.read().await.attached_reader();
            match state {
                AttachedReaderState::Drainable => Ok(Progress::Drained),
                AttachedReaderState::Failed(failure) => Err(DeliveryFailure::Download(failure)),
                AttachedReaderState::Incomplete => Err(InternalError::invalid(op, detail).into()),
            }
        }
    }
}

/// A late joiner's view of an in-flight download once it has left `Init`,
/// with the file already open. Produced by [`await_serveable`].
pub(crate) enum Serveable {
    /// The writer is still streaming: serve from the growing partial file,
    /// tailing `rx` for progress pings. The serving backend checks the inode
    /// after deciding whether it can frame the response.
    InProgress {
        file: CacheFile,
        path: CachePath,
        content_length: ContentLength,
        rx: tokio::sync::watch::Receiver<()>,
        meta: Arc<UpstreamMetadata>,
    },
    /// Every byte is on disk (`Verifying` or `Finished`): serve `file` as a
    /// complete cached copy. `meta` is `None` only for a `Finished` entry
    /// produced by `InitBarrier::finished` (see `ActiveDownloadStatus`).
    Complete {
        file: RegularCacheFile,
        path: CachePath,
        meta: Option<Arc<UpstreamMetadata>>,
    },
}

/// Why a late joiner could not be served. The site that detected the failure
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
    /// Still `Init` after the writer signalled - a logic error.
    StateCorrupted,
    /// Opening the file or its regular-file check failed (`CACHE_IO_FAILURE`
    /// or `CACHE_NON_REGULAR` bumped). Or, counted nowhere, the file vanished
    /// before it could be opened (a concurrent removal) or runtime shutdown
    /// cancelled the open.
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
            Self::StateCorrupted => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "Download State Corrupted",
            ),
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
            Self::Aborted(_) | Self::Discarded | Self::StateCorrupted | Self::CacheAccess => None,
        }
    }
}

/// Wait for an in-flight download to leave `Init`, then open the file a late
/// joiner serves from.
///
/// `Download` opens the partial under the status read lock: the writer can
/// only move the file after flipping to `Verifying`, which needs the write
/// lock, so the path cannot go stale mid-open. `Verifying` and `Finished`
/// open after releasing the lock; a `Verifying` open that loses the race
/// with the commit (`ENOENT`) re-reads the status until it is `Finished`
/// with the new path after a rename, or `Aborted` after a mismatching file
/// was unlinked. One that wins it re-reads the status once: the commit
/// publishes a mismatch before the unlink, and neither a file known to be
/// bad nor one whose commit was cancelled is handed out.
pub(crate) async fn await_serveable(
    status: &Arc<tokio::sync::RwLock<ActiveDownloadStatus>>,
    conn_details: &ConnectionDetails,
) -> Result<Serveable, JoinFailure> {
    /// Open the file a joiner serves from; `Ok(None)` if it is gone
    /// (`ENOENT`), which each state treats differently, so that is left to
    /// the caller. Any other failure is logged here.
    async fn open(
        what: &str,
        path: &CachePath,
        conn_details: &ConnectionDetails,
    ) -> Result<Option<CacheFile>, JoinFailure> {
        CacheFile::open_read(path).await.map_err(|err| {
            error!(
                "Failed to open {what} file {path} for joining client {}; returning 500:  {}",
                conn_details.client,
                ErrorReport(&err)
            );
            JoinFailure::CacheAccess
        })
    }

    /// Removed since it was published (cleanup evicting a finished file): a
    /// concurrent removal, not an I/O failure, so it counts nothing.
    fn vanished(what: &str, path: &CachePath, conn_details: &ConnectionDetails) -> JoinFailure {
        info!(
            "The {what} file {path} vanished before joining client {} could open it; returning 500",
            conn_details.client,
        );
        JoinFailure::CacheAccess
    }

    /// Refuse a non-regular file, counted and logged. Never under the status
    /// lock: the open descriptor already pins the inode, and a held read
    /// lock keeps the download from moving on to its rename.
    fn regular(file: CacheFile, path: &CachePath) -> Result<RegularCacheFile, JoinFailure> {
        file.into_regular(path)
            .map_err(|CacheAccessFailure(_)| JoinFailure::CacheAccess)
    }

    let mut init_waited = false;

    loop {
        let st = status.read().await;

        match &*st {
            ActiveDownloadStatus::Init(init_rx) => {
                let mut init_rx = init_rx.clone();
                drop(st);

                debug_assert!(
                    !init_waited,
                    "state should change once a ping is received or the downloading task dropped the sender"
                );
                if init_waited {
                    error!(
                        "Download state still Init after waiting for download of {} from mirror {}{}; returning 500",
                        conn_details.debname,
                        conn_details.mirror,
                        conn_details.alias_suffix()
                    );
                    return Err(JoinFailure::StateCorrupted);
                }

                // Either the state changed manually by the downloading task,
                // or the downloading task just dropped the sender.
                if let Err(_err @ tokio::sync::watch::error::RecvError { .. }) =
                    init_rx.changed().await
                {}
                init_waited = true;
            }
            ActiveDownloadStatus::Download {
                path,
                content_length,
                rx,
                meta,
            } => {
                // Opened under the lock, so the path still names the partial:
                // the rename that moves it away needs the write lock.
                let Some(file) = open("downloading", path, conn_details).await? else {
                    return Err(vanished("downloading", path, conn_details));
                };
                let path = path.clone();
                let content_length = *content_length;
                let rx = rx.clone();
                let meta = Arc::clone(meta);
                drop(st);
                return Ok(Serveable::InProgress {
                    file,
                    path,
                    content_length,
                    rx,
                    meta,
                });
            }
            ActiveDownloadStatus::Verifying { path, meta } => {
                let path = path.clone();
                let meta = Some(Arc::clone(meta));
                drop(st);
                let Some(file) = open("verifying", &path, conn_details).await? else {
                    // Lost the race with the commit's rename or unlink;
                    // re-read status.
                    continue;
                };
                let file = regular(file, &path)?;
                // The commit publishes a mismatch before it unlinks the
                // file, so this open can have succeeded on a rejected one. A
                // cancelled commit keeps `Cancelled` whatever its job then
                // finds. The `Aborted` arm answers both.
                let withdrawn = matches!(
                    &*status.read().await,
                    ActiveDownloadStatus::Aborted(
                        AbortReason::Discarded {
                            checksum_mismatch: true,
                        } | AbortReason::Failed(_)
                    )
                );
                if withdrawn {
                    continue;
                }
                return Ok(Serveable::Complete { file, path, meta });
            }
            ActiveDownloadStatus::Finished { path, meta } => {
                let path = path.clone();
                let meta = meta.clone();
                drop(st);
                let Some(file) = open("finished", &path, conn_details).await? else {
                    return Err(vanished("finished", &path, conn_details));
                };
                let file = regular(file, &path)?;
                return Ok(Serveable::Complete { file, path, meta });
            }
            ActiveDownloadStatus::Aborted(reason) => {
                let failure = match reason {
                    AbortReason::Failed(failure) => JoinFailure::Aborted(Arc::clone(failure)),
                    AbortReason::Declined(why) => {
                        let why = *why;
                        let failure = JoinFailure::Declined(why);
                        if failure.exempts(&conn_details.client) {
                            // Not rejected: the caller fetches it itself, as
                            // the pre-upstream gate would have let it.
                            drop(st);
                            debug!(
                                "Download of {} from mirror {}{} was declined ({why}); the exempt joining client {} fetches it itself",
                                conn_details.debname,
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
                        failure
                    }
                    AbortReason::Discarded { checksum_mismatch } => {
                        let checksum_mismatch = *checksum_mismatch;
                        drop(st);
                        return Err(discarded_join(checksum_mismatch, conn_details));
                    }
                };
                drop(st);
                let (status, _) = failure.response_parts();
                match &failure {
                    JoinFailure::Aborted(cause) => info!(
                        "Download of {} from mirror {}{} was aborted; returning {} to joining client {}:  {}",
                        conn_details.debname,
                        conn_details.mirror,
                        conn_details.alias_suffix(),
                        status.as_u16(),
                        conn_details.client,
                        ErrorReport(cause.as_ref()),
                    ),
                    JoinFailure::Declined(why) => debug!(
                        "Download of {} from mirror {}{} was declined ({why}); returning {} to joining client {}",
                        conn_details.debname,
                        conn_details.mirror,
                        conn_details.alias_suffix(),
                        status.as_u16(),
                        conn_details.client,
                    ),
                    JoinFailure::Discarded
                    | JoinFailure::StateCorrupted
                    | JoinFailure::CacheAccess => {}
                }
                return Err(failure);
            }
        }
    }
}

/// A joiner of a download the commit discarded. The writer armed the throttle
/// before publishing this status (same write lock), so a joiner landing here
/// gets the answer it would get from the pre-upstream gate a moment later;
/// cleanup's synthetic client is exempt there and stays exempt here.
fn discarded_join(checksum_mismatch: bool, conn_details: &ConnectionDetails) -> JoinFailure {
    if checksum_mismatch && let Some(why) = verify_throttle::refusal(conn_details, "Rejecting") {
        return JoinFailure::Declined(why);
    }
    let failure = JoinFailure::Discarded;
    info!(
        "Download of {} from mirror {}{} was discarded after completion; returning {} to joining client {}",
        conn_details.debname,
        conn_details.mirror,
        conn_details.alias_suffix(),
        failure.response_parts().0.as_u16(),
        conn_details.client,
    );
    failure
}

#[derive(Debug)]
struct ActiveDownloadEntry {
    status: Arc<tokio::sync::RwLock<ActiveDownloadStatus>>,
    /// Late joiners attached so far; only ever grows, so the peak it feeds
    /// is joiners per download, not concurrent joiners.
    late_joiners: usize,
}

impl ActiveDownloadEntry {
    /// Returns the cumulative count; the caller records it only after
    /// dropping the registry guard.
    fn join(&mut self) -> (Arc<tokio::sync::RwLock<ActiveDownloadStatus>>, usize) {
        self.late_joiners += 1;
        (Arc::clone(&self.status), self.late_joiners)
    }
}

#[derive(Debug)]
struct Registry {
    /// Keyed by the allocation the download's barrier chain names its entry
    /// with ([`Origination::key`]).
    entries: HashMap<Arc<CacheEntryKey>, ActiveDownloadEntry>,
    /// Alive [`UpstreamSlot`] tokens, which is what `max_upstream_downloads`
    /// caps. Written only by [`UpstreamSlot::mint`] and [`UpstreamSlot`]'s
    /// `Drop`, which also move the saturation latch.
    upstream_slots: usize,
    /// Count a saturation episode once until every slot drains.
    at_cap: bool,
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

/// What a successful origination hands its backend. Consumed whole by
/// `InitBarrier::new`, so no backend can register a download without also
/// taking custody of its slot.
pub(crate) struct Origination {
    pub(crate) key: Arc<CacheEntryKey>,
    /// Dropped by the barrier when it leaves `Init`.
    pub(crate) init_tx: tokio::sync::watch::Sender<()>,
    pub(crate) status: Arc<tokio::sync::RwLock<ActiveDownloadStatus>>,
    pub(crate) slot: UpstreamSlot,
}

/// Outcome of [`ActiveDownloads::register`]. Late-joiner accounting is
/// already complete when this returns; the status handle stays alive even
/// after the registry entry is retired.
pub(crate) enum Admission {
    Originator(Origination),
    LateJoiner {
        status: Arc<tokio::sync::RwLock<ActiveDownloadStatus>>,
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
        conn_details.debname,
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
    /// mirror and name, and each entry's shared status. A `Download` status
    /// also owns its temp path, whose length the estimate skips (it lives
    /// behind an async lock).
    pub(crate) fn footprint(&self) -> Footprint {
        let inner = self.inner.read();
        let keys: usize = inner
            .entries
            .keys()
            .map(|key| {
                ARC_HEADER
                    + size_of::<CacheEntryKey>()
                    + key.mirror.heap_bytes()
                    + key.debname.capacity()
            })
            .sum();
        let statuses = inner.entries.len()
            * (ARC_HEADER + size_of::<tokio::sync::RwLock<ActiveDownloadStatus>>());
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
    /// slot mint, so no check-then-insert race can overshoot it. Late joiners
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
        } = &mut *guard;
        let ventry = match entries.entry_ref(&keyref) {
            EntryRef::Occupied(mut oentry) => {
                let (status, peak) = oentry.get_mut().join();
                drop(guard);

                metrics::LATE_JOINERS_TOTAL.increment();
                metrics::LATE_JOINER_PEAK_PER_DOWNLOAD.update(peak as u64);
                return Admission::LateJoiner { status };
            }
            EntryRef::Vacant(ventry) => ventry,
        };
        // The slot count, not the map length: an entry whose upstream
        // connection is already back in the pool holds nothing the cap
        // protects.
        let outcome =
            if let Some(max) = max_upstream_downloads.filter(|max| *upstream_slots >= max.get()) {
                Admission::AtCapacity { max }
            } else {
                let key = Arc::new(keyref.to_owned());
                let (tx, rx) = tokio::sync::watch::channel(());
                let status = Arc::new(tokio::sync::RwLock::new(ActiveDownloadStatus::Init(rx)));
                ventry.insert_with_key(
                    Arc::clone(&key),
                    ActiveDownloadEntry {
                        status: Arc::clone(&status),
                        late_joiners: 0,
                    },
                );
                Admission::Originator(Origination {
                    key,
                    init_tx: tx,
                    status,
                    slot: UpstreamSlot::mint(upstream_slots, at_cap, self, max_upstream_downloads),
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

    /// Originate a new download, or attach as a late joiner if one is
    /// already in flight.
    #[must_use]
    pub(crate) fn register(&self, key: CacheEntryKeyRef<'_>) -> Admission {
        self.lookup_or_insert(key, global_config().max_upstream_downloads)
    }

    /// Register `key` without the `max_upstream_downloads` gate and hand
    /// back its status handle, so tests can build a barrier over a real
    /// registry entry (`remove` asserts the entry was registered). The slot
    /// is dropped on the spot.
    #[cfg(test)]
    pub(crate) fn insert_uncapped(
        &self,
        key: CacheEntryKeyRef<'_>,
    ) -> Arc<tokio::sync::RwLock<ActiveDownloadStatus>> {
        match self.lookup_or_insert(key, None) {
            Admission::Originator(Origination {
                key: _,
                init_tx: _,
                status,
                slot: _,
            })
            | Admission::LateJoiner { status } => Some(status),
            Admission::AtCapacity { max: _ } => None,
        }
        .expect("no cap was passed, so origination cannot be refused")
    }

    /// Build the ordinary slot-owning origination without process globals.
    #[cfg(test)]
    pub(crate) fn originate_uncapped(&self, key: CacheEntryKeyRef<'_>) -> Origination {
        match self.lookup_or_insert(key, None) {
            Admission::Originator(origination) => Some(origination),
            Admission::LateJoiner { .. } | Admission::AtCapacity { .. } => None,
        }
        .expect("test key must be newly registered")
    }

    /// Retire `key`'s entry. The cap and its latch follow the
    /// [`UpstreamSlot`], not the entry.
    pub(crate) fn remove(&self, key: CacheEntryKeyRef<'_>) {
        let was_present = self.inner.write().entries.remove(&key);
        assert!(
            was_present.is_some(),
            "callers must own active downloads they are removing"
        );
    }

    /// Attach as a late joiner to an in-flight download; `None` if none is
    /// in flight for this key.
    ///
    /// When `serve_unfinished_sendfile` cannot frame the response (upstream
    /// omitted Content-Length) the returned status travels to hyper inside
    /// `HandoffPlan::JoinDownload`, so the joiner is never re-registered via
    /// `register()`.
    #[cfg(feature = "sendfile")]
    #[must_use]
    pub(crate) fn attach(
        &self,
        key: CacheEntryKeyRef<'_>,
    ) -> Option<Arc<tokio::sync::RwLock<ActiveDownloadStatus>>> {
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

        metrics::LATE_JOINERS_TOTAL.increment();
        metrics::LATE_JOINER_PEAK_PER_DOWNLOAD.update(peak as u64);
        Some(status)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::deb_mirror::Mirror;
    use crate::test_support::{structured_mirror, structured_pool_key as key};

    fn test_mirror() -> Mirror {
        structured_mirror("deb.debian.org", "")
    }

    #[test]
    fn a_joiner_whose_open_was_in_flight_learns_the_rejection() {
        use crate::test_support::{
            connection_details, install_runtime_details, pause_blocking_pool,
        };
        use futures_util::FutureExt as _;

        install_runtime_details();
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .max_blocking_threads(1)
            .enable_all()
            .build()
            .unwrap();
        // The commit job's verdict, published before it unlinks the file,
        // and a cancelled commit's status, which hides that verdict.
        let rejected = || AbortReason::Discarded {
            checksum_mismatch: true,
        };
        let cancelled = || AbortReason::Failed(Arc::clone(&CANCELLED_DOWNLOAD));
        for published in [rejected, cancelled] {
            runtime.block_on(async {
                let file = tempfile::NamedTempFile::new().expect("create temp file");
                let status = Arc::new(tokio::sync::RwLock::new(ActiveDownloadStatus::Verifying {
                    path: file.path().into(),
                    meta: Arc::default(),
                }));
                let conn = connection_details("rejected.deb");
                let resume = pause_blocking_pool(&runtime);
                let mut joiner = Box::pin(await_serveable(&status, &conn));
                assert!(
                    joiner.as_mut().now_or_never().is_none(),
                    "the open is queued"
                );
                *status.write().await = ActiveDownloadStatus::Aborted(published());
                resume.send(()).unwrap();
                let outcome = joiner.await;
                assert!(
                    outcome.is_err(),
                    "the file is still there to open, but no longer vouched for: {:?}",
                    status.read().await
                );
            });
        }
    }

    #[test]
    fn a_join_open_cancelled_by_shutdown_is_no_disk_failure() {
        use crate::test_support::{connection_details, levels_during, shut_down_runtime};
        use futures_util::FutureExt as _;

        let file = tempfile::NamedTempFile::new().expect("create temp file");
        let status = Arc::new(tokio::sync::RwLock::new(ActiveDownloadStatus::Finished {
            path: file.path().into(),
            meta: None,
        }));
        let conn = connection_details("test.deb");
        let handle = shut_down_runtime();
        let _context = handle.enter();
        let before = metrics::CACHE_IO_FAILURE.get();

        let levels = levels_during(|| {
            let joined = await_serveable(&status, &conn).now_or_never();
            assert!(matches!(
                joined.expect("cancelled").err(),
                Some(JoinFailure::CacheAccess)
            ));
        });

        assert_eq!(levels, [tracing::Level::ERROR]);
        assert_eq!(metrics::CACHE_IO_FAILURE.get(), before);
    }

    #[test]
    fn fifo_joiner_releases_the_status_lock_for_the_writer() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("partial");
        nix::unistd::mkfifo(&path, nix::sys::stat::Mode::S_IRWXU).expect("mkfifo");
        let (_tx, rx) = tokio::sync::watch::channel(());
        let meta = Arc::new(UpstreamMetadata::default());
        let status = Arc::new(tokio::sync::RwLock::new(ActiveDownloadStatus::Download {
            path: path.clone().into(),
            content_length: ContentLength::Unknown(crate::nonzero!(1)),
            rx,
            meta: Arc::clone(&meta),
        }));
        let conn = crate::test_support::connection_details("test.deb");
        let before = metrics::CACHE_NON_REGULAR.get();
        let before_io = metrics::CACHE_IO_FAILURE.get();

        crate::test_support::fifo_read_timeout(&path, async {
            let joiner = async {
                // Sendfile can hand this unknown-length join to Hyper before
                // inspecting the descriptor. The backend that serves it checks once.
                let joined = await_serveable(&status, &conn).await.unwrap();
                assert_eq!(metrics::CACHE_NON_REGULAR.get(), before);
                assert!(match joined {
                    Serveable::InProgress {
                        file,
                        path,
                        content_length: _,
                        rx: _,
                        meta: _,
                    } => file.into_regular(&path).is_err(),
                    Serveable::Complete { .. } => false,
                });
            };
            let writer = async {
                *status.write().await = ActiveDownloadStatus::Verifying {
                    path: path.clone().into(),
                    meta: Arc::clone(&meta),
                };
            };
            // Poll the joiner first so its open owns the read lock before
            // the writer attempts the transition that needs the write lock.
            tokio::join!(biased; joiner, writer);
            assert!(matches!(
                &*status.read().await,
                ActiveDownloadStatus::Verifying { .. }
            ));
        });
        assert_eq!(metrics::CACHE_NON_REGULAR.get(), before + 1);
        assert_eq!(metrics::CACHE_IO_FAILURE.get(), before_io);
    }

    #[test]
    fn attached_reader_projection_distinguishes_complete_discard_and_failure() {
        let (_tx, rx) = tokio::sync::watch::channel(());
        assert!(matches!(
            ActiveDownloadStatus::Init(rx).attached_reader(),
            AttachedReaderState::Incomplete
        ));
        let complete = ActiveDownloadStatus::Aborted(AbortReason::Discarded {
            checksum_mismatch: true,
        });
        assert!(matches!(
            complete.attached_reader(),
            AttachedReaderState::Drainable
        ));
        let failure = Arc::new(DownloadFailure::Cancelled);
        let incomplete = ActiveDownloadStatus::Aborted(AbortReason::Failed(Arc::clone(&failure)));
        let AttachedReaderState::Failed(actual) = incomplete.attached_reader() else {
            unreachable!("incomplete failure must propagate");
        };
        assert!(Arc::ptr_eq(&actual, &failure));
    }

    #[test]
    fn lookup_or_insert_late_joiner_peak_counts_per_entry() {
        let ad = ActiveDownloads::new();
        let mirror = test_mirror();
        let _orig = ad.lookup_or_insert(key(&mirror, "foo.deb"), None);
        for _ in 0..3 {
            let _join = ad.lookup_or_insert(key(&mirror, "foo.deb"), None);
        }
        let key = key(&mirror, "foo.deb");
        let late_joiners = ad
            .inner
            .read()
            .entries
            .get(&key)
            .expect("entry exists")
            .late_joiners;
        assert_eq!(late_joiners, 3, "1 originator + 3 joiners -> peak 3");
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
    fn lookup_or_insert_allows_late_join_at_cap() {
        let ad = ActiveDownloads::new();
        let mirror = test_mirror();
        let max = NonZero::new(1).expect("nonzero");
        let first = ad.lookup_or_insert(key(&mirror, "a.deb"), Some(max));
        assert!(matches!(first, Admission::Originator(_)));
        let join = ad.lookup_or_insert(key(&mirror, "a.deb"), Some(max));
        assert!(matches!(join, Admission::LateJoiner { .. }));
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
        let Admission::Originator(Origination { slot, .. }) = first else {
            unreachable!("an empty registry originates");
        };

        // Slot released, entry still mapped: the download is committing.
        drop(slot);
        assert_eq!(ad.len(), 1, "the entry outlives its slot");
        assert_eq!(ad.upstream_slots(), 0, "dropping the slot frees it");
        let second = ad.lookup_or_insert(key(&mirror, "b.deb"), Some(max));
        let Admission::Originator(Origination {
            slot: second_slot, ..
        }) = second
        else {
            unreachable!("a committing entry holds no slot, so the cap admits the origination");
        };

        // Entry retired, slot still held: nothing the cap counts changed.
        ad.remove(key(&mirror, "b.deb"));
        assert_eq!(ad.upstream_slots(), 1, "remove() does not touch the slot");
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
