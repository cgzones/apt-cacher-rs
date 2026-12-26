//! The barrier chain every download is registered, driven and finished
//! through, shared by all backends.
//!
//! One barrier at a time owns a download's `active_downloads` entry, and each
//! step consumes its predecessor, so an entry is ended exactly once:
//!
//! - [`InitBarrier`] (registered, nothing fetched) ends at one sink:
//!   [`InitBarrier::finished`] (the file on disk stays valid),
//!   [`InitBarrier::decline`] (joiners answer what the originator answered)
//!   or [`InitBarrier::download`] (takes the partial's guard and the
//!   `QuotaReservation` by value; the write lease owns both from then on).
//!   One merely dropped publishes `Cancelled`, which joiners report as a
//!   failure of unknown cause -- so hyper's `InitBarrier::run_settled`
//!   worker must return the [`Settled`] proof of a sink, and splice's
//!   `InitBarrier::run` publishes a failing worker's concluded cause itself.
//! - [`DownloadBarrier`] (bytes flowing, readers ping-woken): a failure
//!   turns it into a [`FailedDownload`]. After draining any received bytes,
//!   its drop publishes the concluded cause and releases the upstream slot.
//!   The write lease can keep the partial claimed through a background sync.
//!   A cache write failure skips salvage.
//! - [`DownloadBarrier::begin_rename`] takes back the [`WriterLease`], which
//!   only a drained cache writer gives up, and drops the
//!   `max_upstream_downloads` slot and the watch sender before verification
//!   starts. Nothing else releases the slot of a live download; a barrier
//!   that ends any other way drops it with its state.
//! - [`RenameBarrier::commit`] is the only way a download finishes and the
//!   only constructor of an `integrity::RenamePlan`, so a new plan field is a
//!   compile error there and nowhere else. Its blocking job owns the
//!   outcome: it publishes the terminal status through the write lease and
//!   arms or clears `verify_throttle` ([`DownloadWriteLease::finish`],
//!   [`DownloadWriteLease::reject_checksum`]), so cancelling the commit
//!   future changes nothing.
//!
//! Only the chain holds the `StatusWriter`, and terminal states are never
//! overwritten. The write lease's drop retires the entry and publishes
//! `Cancelled` first if nothing terminal was published.
//!
//! No backend commits on its connection task, so a completed response never
//! proves the cache file exists: hyper spawns `download_file`, splice spawns
//! `splice/commit.rs::CommitTail`, `splice/detached.rs` is already
//! off-connection, and `splice/volatile.rs` spawns the tail
//! (`CommitTail::spawn_before_serving`) and serves from memory while it
//! commits.

use std::{
    fmt,
    sync::{Arc, LazyLock},
};

use hashbrown::Equivalent as _;
use tracing::{error, info, trace};

use crate::{
    active_downloads::{
        AbortReason, ActiveDownloadStatus, ActiveDownloads, Declined, Origination, StatusCell,
        StatusWriter, UpstreamSlot,
    },
    cache_layout::{CacheEntryKey, CacheEntryKeyRef, CacheLayout, ConnectionDetails, ResourceKind},
    cache_metadata::{self, UpstreamMetadata},
    cache_paths::{CachePath, MirrorSite},
    cache_quota::QuotaReservation,
    deb_mirror::Mirror,
    error::ErrorReport,
    fs_open::SharedCacheFile,
    global_verify_throttle,
    humanfmt::HumanFmt,
    integrity::{self, CommitError, RenamePlan},
    metrics,
    mirror_health::{self, MirrorFault},
    partial_file::{self, DownloadPath},
    sticky,
    transfer_error::{DownloadFailure, ReportedDownloadFailure},
    upstream_head::ContentLength,
    verify_throttle::VerifyThrottle,
};
/// The shared `Cancelled` every unexplained drop publishes.
pub(crate) static CANCELLED_DOWNLOAD: LazyLock<Arc<DownloadFailure>> =
    LazyLock::new(|| Arc::new(DownloadFailure::Cancelled));

/// What the caller does after the runner reported the failure. It ends the
/// abort log line as its consequence clause.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Consequence {
    /// Nothing went out yet, so the failure still becomes a response.
    Respond,
    /// The response head is already on the wire.
    #[cfg(any(feature = "splice", test))]
    CloseConnection,
    /// No response depends on the download any more: the detached download
    /// has no client, the buffered volatile path serves its client from
    /// memory.
    Abandon,
}

/// Publish `failure` as the entry's terminal status and count the abort.
/// Registry retirement is separate: a download's write lease can outlive its
/// failure notification.
///
/// A terminal status already published stands, uncounted a second time.
fn publish_abort(status: &StatusWriter, failure: Arc<DownloadFailure>) {
    let cause = match failure.as_ref() {
        DownloadFailure::Upstream(_) => &metrics::DOWNLOADS_ABORTED_UPSTREAM,
        DownloadFailure::Cache(_) => &metrics::DOWNLOADS_ABORTED_CACHE,
        DownloadFailure::Internal(_) => &metrics::DOWNLOADS_ABORTED_INTERNAL,
        DownloadFailure::Cancelled => &metrics::DOWNLOADS_ABORTED_CANCELLED,
    };
    if status.abort_once(AbortReason::Failed(failure)) {
        count_abort(cause);
    }
}

/// Bumps `DOWNLOADS_ABORTED` with its cause, so the causes sum to the total.
fn count_abort(cause: &metrics::Signal) {
    metrics::DOWNLOADS_ABORTED.increment();
    cause.increment();
}

fn conclude(
    failure: DownloadFailure,
    key: CacheEntryKeyRef<'_>,
    consequence: Consequence,
) -> ReportedDownloadFailure {
    let status = failure.response_parts().0.as_u16();
    let consequence = fmt::from_fn(|f| match consequence {
        Consequence::Respond => write!(f, "; returning {status}"),
        #[cfg(any(feature = "splice", test))]
        Consequence::CloseConnection => f.write_str("; closing the connection"),
        Consequence::Abandon => f.write_str("; abandoning the download"),
    });
    failure.conclude(
        key.mirror,
        format_args!(
            "Aborted downloading file {} from mirror {}{consequence}",
            key.cache_name, key.mirror,
        ),
    )
}

/// Proof that an [`InitBarrier`] reached a sink. A worker driven by
/// `InitBarrier::run_settled` returns one on every success path, so an
/// answered request cannot leave the entry to `Drop`'s `Cancelled`.
#[must_use = "the init barrier's sink is only proven by handing this on"]
pub(crate) struct Settled(());

/// Exclusive ownership of a download's registry entry. The cache writer
/// shares the lease with the barrier ([`WriterLease`]) so a failed download
/// stays registered until that writer has stopped touching the partial.
/// Notifying readers of an abort cannot admit a replacement writer during
/// salvage or a blocking write.
///
/// It owns the partial's guard and the quota reservation. After the writer
/// drains, it can release the reservation while keeping the guard through
/// the sync. The claim must end before the entry retires so the next request
/// can inspect the partial.
///
/// Its drop retires the entry and first publishes `Cancelled` if nothing
/// terminal was published, so no entry is retired while its status still
/// promises bytes. That covers a rename barrier dropped without a commit and
/// a commit job the runtime never ran. The barriers before those publish on
/// their own, at once, since readers must learn of a failure while a blocking
/// write still holds the lease.
pub(crate) struct DownloadWriteLease {
    partial: parking_lot::Mutex<Option<DownloadPartial>>,
    status: StatusWriter,
    /// The window [`Self::reject_checksum`] armed, reported once the entry
    /// is retired.
    throttled: parking_lot::Mutex<Option<(std::time::Duration, u32)>>,
    active_downloads: ActiveDownloads,
    key: Arc<CacheEntryKey>,
}

/// The cache writer's share of a [`DownloadWriteLease`], which every blocking
/// write holds. There is one per download, minted with its barrier, and
/// [`DownloadBarrier::begin_rename`] takes it back: no write can be running
/// then, and the rename barrier holds the last lease.
#[must_use]
pub(crate) struct WriterLease(Arc<DownloadWriteLease>);

impl WriterLease {
    /// Give the share back to the barrier holding `lease`. The types cannot
    /// tell two downloads' writers apart, and mixing them up would commit a
    /// partial that is still being written.
    fn give_back(self, lease: &Arc<DownloadWriteLease>) -> Arc<DownloadWriteLease> {
        assert!(
            Arc::ptr_eq(&self.0, lease),
            "a writer lease goes back to its own download"
        );
        self.0
    }
}

#[cfg(all(test, feature = "splice"))]
impl WriterLease {
    /// Tells whether any lease of the download is left.
    pub(crate) fn downgrade(&self) -> std::sync::Weak<DownloadWriteLease> {
        Arc::downgrade(&self.0)
    }
}

struct DownloadPartial {
    guard: DownloadPath,
    /// Taken when the last write has drained and the partial only needs a
    /// sync. Otherwise the commit job takes both fields, or the lease drops
    /// them in order before admitting a replacement writer.
    reservation: Option<QuotaReservation>,
}

impl DownloadWriteLease {
    /// Keep this entry reserved until the actual blocking operation finishes,
    /// even if its awaiting future or returned handle is dropped.
    pub(crate) fn spawn_blocking<F, T>(self: Arc<Self>, operation: F) -> tokio::task::JoinHandle<T>
    where
        F: FnOnce(&Self) -> T + Send + 'static,
        T: Send + 'static,
    {
        tokio::task::spawn_blocking(move || operation(&self))
    }

    /// Roll back the reservation once the writer has drained. The kept
    /// partial's bytes still count and its guard stays in the lease.
    fn prepare_partial_sync(&self) -> Option<CachePath> {
        let mut state = self.partial.lock();
        let partial = state.as_mut()?;
        let path = partial.guard.kept_path()?.clone();
        let reservation = partial.reservation.take();
        drop(state);
        drop(reservation);
        Some(path)
    }

    /// Sync the prefix on the original writer in the background. The job
    /// holds the claim until it finishes recording the length.
    fn sync_for_resume(self: Arc<Self>, file: std::fs::File, path: CachePath) {
        drop(self.spawn_blocking(move |_lease| {
            if let Err(err) = partial_file::sync_for_resume(&file, &path) {
                error!(
                    "Failed to save partial download {path} for resume; the next request will check its last synced length:  {}",
                    ErrorReport(&err)
                );
            }
        }));
    }

    /// For the commit job, once it runs. A job the runtime never ran leaves
    /// both here, where `Drop` releases them ahead of the retirement.
    pub(crate) fn take_partial(&self) -> Option<(DownloadPath, QuotaReservation)> {
        let DownloadPartial { guard, reservation } = self.partial.lock().take()?;
        Some((guard, reservation.expect("commit owns a live reservation")))
    }

    /// A successful rename changes the bytes even if the async commit owner
    /// has been cancelled. Invalidate old validators before releasing its
    /// registry entry so the next request reloads the new inode's metadata.
    pub(crate) fn invalidate_metadata(&self) {
        cache_metadata::store().invalidate(&self.key.as_ref().as_ref());
    }

    /// The commit job renamed the download's file to `dest_path`: publish
    /// `Finished`, memoize its validators and clear the re-download throttle.
    /// Called by the job, so cancelling the commit cannot undo a success.
    pub(crate) fn finish(&self, dest_path: CachePath) {
        let key = self.key.as_ref().as_ref();
        if let Some(meta) = self.status.finish_committed(dest_path) {
            cache_metadata::store().set(&key, meta);
        } else {
            // Nothing to memoize: the job already dropped the previous
            // version's validators.
            error!(
                "Commit of {} from mirror {} found a non-Verifying status; leaving it untouched and publishing no cache metadata: {:?}",
                self.key.cache_name,
                self.key.mirror,
                self.status.cell().snapshot()
            );
        }
        global_verify_throttle().record_success(key);
    }

    /// The commit job could not read back, flush or rename the finished
    /// file: this disk's fault, transient. `Discarded`, not a failure: every byte is on
    /// disk, so readers that already hold the file drain it instead of
    /// truncating the body.
    pub(crate) fn discard(&self) {
        if self.status.abort_once(AbortReason::Discarded {
            checksum_mismatch: false,
        }) {
            count_abort(&metrics::DOWNLOADS_ABORTED_CACHE);
        }
    }

    /// The commit job's verdict on a file whose digest does not match,
    /// called before the job unlinks it: no joiner may be handed a file
    /// already known to be bad.
    ///
    /// The re-download throttle is armed first, so a joiner that reads
    /// `Aborted(Discarded)` finds the throttle its answer comes from.
    pub(crate) fn reject_checksum(&self) {
        self.reject_checksum_with(global_verify_throttle());
    }

    fn reject_checksum_with(&self, throttle: &VerifyThrottle) {
        *self.throttled.lock() = throttle.record_failure(self.key.as_ref().as_ref());
        if self.status.abort_once(AbortReason::Discarded {
            checksum_mismatch: true,
        }) {
            count_abort(&metrics::DOWNLOADS_ABORTED_CHECKSUM);
        }
        mirror_health::record(&self.key.mirror, MirrorFault::Checksum);
    }
}

impl Drop for DownloadWriteLease {
    fn drop(&mut self) {
        publish_abort(&self.status, Arc::clone(&CANCELLED_DOWNLOAD));
        let partial = self.partial.get_mut().take();
        let salvaged = partial
            .as_ref()
            .is_some_and(|partial| partial.reservation.is_none());
        drop(partial);
        self.active_downloads.remove(self.key.as_ref().as_ref());
        if salvaged {
            // Resume tests wait for this line before starting a new request.
            trace!(
                "Retired failed download of {} from mirror {} after partial salvage",
                self.key.cache_name, self.key.mirror
            );
        }
        if let Some((window, failures)) = self.throttled.get_mut().take() {
            // Integration tests use this line as the "throttle is
            // observable" sync point: it must stay after the entry removal
            // above, so a request sent on seeing it reaches the gate.
            info!(
                "Throttling downloads of {} from mirror {} for {} after checksum verification failure (consecutive failures: {failures})",
                self.key.cache_name,
                self.key.mirror,
                HumanFmt::Time(window),
            );
        }
    }
}

struct InitBarrierData {
    status: StatusWriter,
    /// Also names the registry the entry is in.
    slot: UpstreamSlot,
    resource_kind: ResourceKind,
    raw_uri_path: String,
    /// Unused, receivers just need to get notified by drop.
    _tx: tokio::sync::watch::Sender<()>,
}

impl InitBarrierData {
    /// Free the slot, then retire the entry: a retry that finds the entry
    /// gone must not be refused for the slot of the download it follows.
    fn retire(self, key: CacheEntryKeyRef<'_>) {
        let registry = self.slot.registry().clone();
        drop(self.slot);
        registry.remove(key);
    }
}

#[must_use]
pub(crate) struct InitBarrier {
    data: Option<InitBarrierData>,
    /// Outside `data`: every sink takes `data`, and a worker may reach a sink
    /// and only then fail, so the key that names the entry in the abort
    /// report has to outlive them.
    key: Arc<CacheEntryKey>,
}

impl InitBarrier {
    /// `raw_uri_path` is the client's request path exactly as received
    /// (pre-normalisation, and for the splice backend pre-redirect and
    /// query-stripped) - both backends must agree, or registry keys diverge.
    pub(crate) fn new(
        origination: Origination,
        conn_details: &ConnectionDetails,
        raw_uri_path: &str,
    ) -> Self {
        let Origination {
            key,
            init_tx,
            status,
            slot,
        } = origination;
        debug_assert!(
            conn_details.key().equivalent(key.as_ref()),
            "the origination was registered for this request's key"
        );
        Self {
            key,
            data: Some(InitBarrierData {
                status,
                slot,
                resource_kind: conn_details.resource_kind,
                raw_uri_path: raw_uri_path.to_owned(),
                _tx: init_tx,
            }),
        }
    }

    /// Drive one fallible step of registered-download setup, handing the
    /// barrier back for the next step. A worker failure is concluded and
    /// published before this returns, and consumes the barrier. The worker
    /// may have reached a sink before failing.
    #[cfg(feature = "splice")]
    pub(crate) async fn run<T>(
        mut self,
        worker: impl AsyncFnOnce(&mut Self) -> Result<T, DownloadFailure>,
    ) -> Result<(Self, T), ReportedDownloadFailure> {
        match worker(&mut self).await {
            Ok(result) => Ok((self, result)),
            Err(failure) => Err(self.fail(failure)),
        }
    }

    /// `Self::run` for a worker that owns the whole setup: every success
    /// path returns the [`Settled`] proof of the sink it reached.
    #[cfg(feature = "hyper")]
    pub(crate) async fn run_settled<T>(
        mut self,
        worker: impl AsyncFnOnce(&mut Self) -> Result<(Settled, T), DownloadFailure>,
    ) -> Result<T, ReportedDownloadFailure> {
        match worker(&mut self).await {
            Ok((Settled(()), result)) => Ok(result),
            Err(failure) => Err(self.fail(failure)),
        }
    }

    fn fail(mut self, failure: DownloadFailure) -> ReportedDownloadFailure {
        let reported = conclude(failure, self.key.as_ref().as_ref(), Consequence::Respond);
        if let Some(data) = self.data.take() {
            publish_abort(&data.status, reported.shared());
            data.retire(self.key.as_ref().as_ref());
        }
        reported
    }

    /// Finalise the entry without going through `Download`: an upstream 304
    /// confirmed the cached `file`, which joiners serve under the `meta` the
    /// originator revalidated it with.
    pub(crate) fn finished(
        &mut self,
        file: Arc<SharedCacheFile>,
        path: CachePath,
        meta: Arc<UpstreamMetadata>,
    ) -> Settled {
        self.settle(|status| status.finish_revalidated(file, path, meta))
    }

    /// End the entry without a download: the upstream answered with nothing
    /// to cache, or this proxy refused to fetch it. Joiners answer from
    /// `why` what the originator answered.
    pub(crate) fn decline(&mut self, why: Declined) -> Settled {
        let settled = self.settle(|status| status.decline(why));
        metrics::DOWNLOADS_DECLINED.increment();
        settled
    }

    /// Publish a final status and retire the entry.
    fn settle(&mut self, publish: impl FnOnce(&StatusWriter) -> bool) -> Settled {
        let data = self.data.take().expect("every sink consumes the instance");
        let published = publish(&data.status);
        debug_assert!(published, "an init barrier owns an `Init` status");
        data.retire(self.key.as_ref().as_ref());
        Settled(())
    }

    /// Takes over the partial's guard: from here on the write lease owns it.
    /// `reader` is the read handle of the file `guard` names
    /// (`partial_file::DownloadTarget`), which every joiner shares.
    pub(crate) fn download(
        &mut self,
        guard: DownloadPath,
        reader: Arc<SharedCacheFile>,
        content_length: ContentLength,
        quota_reservation: QuotaReservation,
        meta: Arc<UpstreamMetadata>,
    ) -> (Settled, DownloadBarrier, WriterLease) {
        let data = self.data.take().expect("every sink consumes the instance");
        let (tx, rx) = tokio::sync::watch::channel(());
        let path = CachePath::clone(&guard);
        let published = data
            .status
            .start_download(reader, path, content_length, rx, meta);
        debug_assert!(published, "an init barrier owns an `Init` status");

        let lease = Arc::new(DownloadWriteLease {
            partial: parking_lot::Mutex::new(Some(DownloadPartial {
                guard,
                reservation: Some(quota_reservation),
            })),
            status: data.status,
            throttled: parking_lot::Mutex::new(None),
            active_downloads: data.slot.registry().clone(),
            key: Arc::clone(&self.key),
        });
        let writer = WriterLease(Arc::clone(&lease));
        let download = DownloadBarrier {
            lease,
            _slot: data.slot,
            resource_kind: data.resource_kind,
            raw_uri_path: data.raw_uri_path,
            tx,
            bytes_since_ping: 0,
            pinged_once: sticky::Bool::new(),
        };
        (Settled(()), download, writer)
    }

    #[must_use]
    pub(crate) fn cache_name(&self) -> &str {
        &self.key.cache_name
    }

    #[must_use]
    pub(crate) fn mirror(&self) -> &Mirror {
        &self.key.mirror
    }

    /// Read before [`Self::download`] takes the state, so a download can
    /// decide up front which digest it will be verified against
    /// (`integrity::stream_hash_algo_for_download`) using the very string the
    /// verifier later derives its registry key from.
    #[cfg(feature = "splice")]
    #[must_use]
    pub(crate) fn raw_uri_path(&self) -> &str {
        let data = self.data.as_ref();
        &data.expect("every sink consumes the instance").raw_uri_path
    }

    #[must_use]
    pub(crate) fn layout(&self) -> CacheLayout {
        self.key.layout
    }

    /// The alias-resolved on-disk identity of the download's mirror, the
    /// same site `ConnectionDetails::site` resolves, so the `.partial` lands
    /// in the same tree as the eventual rename target.
    #[must_use]
    pub(crate) fn site(&self) -> MirrorSite<'_> {
        self.key.mirror.site()
    }
}

impl fmt::Debug for InitBarrier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self { data, key } = self;
        f.debug_struct("InitBarrier")
            .field("key", key)
            .field("live", &data.is_some())
            .finish()
    }
}

impl Drop for InitBarrier {
    fn drop(&mut self) {
        if let Some(data) = self.data.take() {
            publish_abort(&data.status, Arc::clone(&CANCELLED_DOWNLOAD));
            data.retire(self.key.as_ref().as_ref());
        }
    }
}

/// Its drop ends a download still in `Download` as `Cancelled`. One that
/// [`Self::begin_rename`] moved on, or whose failure [`FailedDownload`]
/// published, is left alone.
#[must_use]
pub(crate) struct DownloadBarrier {
    /// Held until [`Self::begin_rename`] or until the failure is published
    /// and the barrier drops. Declared before `lease`, which may retire the
    /// entry, and `tx`, whose drop tells the readers that the download
    /// ended: neither a retry nor a reader's next request may find it taken.
    _slot: UpstreamSlot,
    lease: Arc<DownloadWriteLease>,
    resource_kind: ResourceKind,
    raw_uri_path: String,
    tx: tokio::sync::watch::Sender<()>,
    bytes_since_ping: u64,
    /// Whether any ping was sent yet — the first one is unbatched.
    pinged_once: sticky::Bool,
}

impl DownloadBarrier {
    /// Accumulate `bytes`; whether a ping is due: `PING_BATCH_THRESHOLD` is
    /// crossed, or none was sent yet. The very first ping is unbatched: the
    /// originating client reads the partial file itself, so a download
    /// smaller than the threshold would otherwise deliver its first byte
    /// only when finished.
    #[must_use]
    pub(crate) fn ping_due(&mut self, bytes: u64) -> bool {
        /// Roughly 1 MiB; tunes between wake-up overhead and joiner latency.
        const PING_BATCH_THRESHOLD: u64 = 1024 * 1024;

        self.bytes_since_ping = self.bytes_since_ping.saturating_add(bytes);
        !self.pinged_once.get() || self.bytes_since_ping >= PING_BATCH_THRESHOLD
    }

    /// Wake the readers of the growing file. They read it on waking, so
    /// every byte counted so far must already be readable there.
    pub(crate) fn ping(&mut self) {
        // A send error only means there are no receivers.
        let _sent = self.tx.send(());
        self.bytes_since_ping = 0;
        self.pinged_once.set();
    }

    /// [`Self::ping_due`] then [`Self::ping`], for a writer whose bytes are
    /// in the file as soon as it counts them.
    #[cfg(feature = "splice")]
    pub(crate) fn ping_batched(&mut self, bytes: u64) {
        if self.ping_due(bytes) {
            self.ping();
        }
    }

    /// A worker failure is concluded before this returns, and the barrier
    /// becomes the [`FailedDownload`] that publishes it. `consequence` is
    /// what the caller does once this returns; it ends the reported line.
    pub(crate) async fn run<T>(
        mut self,
        consequence: Consequence,
        worker: impl AsyncFnOnce(&mut Self) -> Result<T, DownloadFailure>,
    ) -> Result<(Self, T), FailedDownload> {
        match worker(&mut self).await {
            Ok(result) => Ok((self, result)),
            Err(failure) => {
                let reported = conclude(failure, self.lease.key.as_ref().as_ref(), consequence);
                Err(FailedDownload {
                    barrier: self,
                    reported,
                })
            }
        }
    }

    /// `writer` is this download's own, back from the drained cache writer.
    pub(crate) fn begin_rename(mut self, writer: WriterLease) -> RenameBarrier {
        let lease = writer.give_back(&self.lease);
        // Ordering matters: flush the final ping, flip `Download -> Verifying`,
        // then drop `tx`. A reader woken by the sender drop (`RecvError`)
        // re-reads `status` and so sees `Verifying`, `Finished` or `Aborted`,
        // never a stale `Download`.
        if self.bytes_since_ping > 0 {
            self.ping();
        }
        if !self.lease.status.begin_verify() {
            error!(
                "Download barrier begin_rename reached with non-Download status for {} from mirror {}; leaving the status untouched: {:?}",
                self.lease.key.cache_name,
                self.lease.key.mirror,
                self.lease.status.cell().snapshot()
            );
        }
        // `self` drops on return, and with it the slot and then `tx`.
        RenameBarrier {
            lease,
            resource_kind: self.resource_kind,
            raw_uri_path: std::mem::take(&mut self.raw_uri_path),
        }
    }

    #[cfg(feature = "splice")]
    pub(crate) fn subscribe(&self) -> tokio::sync::watch::Receiver<()> {
        self.tx.subscribe()
    }

    pub(crate) fn status(&self) -> &Arc<StatusCell> {
        self.lease.status.cell()
    }
}

impl fmt::Debug for DownloadBarrier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DownloadBarrier")
            .field("key", &self.lease.key)
            .finish_non_exhaustive()
    }
}

impl Drop for DownloadBarrier {
    fn drop(&mut self) {
        let status = &self.lease.status;
        if status
            .cell()
            .read(|status| matches!(status, ActiveDownloadStatus::Download { .. }))
        {
            publish_abort(status, Arc::clone(&CANCELLED_DOWNLOAD));
        }
    }
}

/// A download whose runner concluded a terminal failure. It still owns the
/// progress sender and upstream slot while any remaining bytes are drained.
/// Dropping it publishes the concluded cause, including on cancellation of
/// the drain. The write lease keeps the registry entry and the partial claim
/// until the last write or sync finishes.
#[must_use = "dropping a failed download publishes its failure; salvage it first"]
pub(crate) struct FailedDownload {
    barrier: DownloadBarrier,
    reported: ReportedDownloadFailure,
}

impl FailedDownload {
    pub(crate) fn failure(&self) -> &DownloadFailure {
        self.reported.failure()
    }

    /// Once the upstream exchange is closed, drain received bytes, release
    /// unused quota for a kept partial, and publish the primary failure.
    /// The write lease then owns the sync. A cache write failure skips
    /// salvage and leaves the prior sync marker in place.
    pub(crate) async fn salvage(
        self,
        drain: impl Future<Output = Result<(std::fs::File, WriterLease), DownloadFailure>>,
    ) -> ReportedDownloadFailure {
        if !matches!(self.failure(), DownloadFailure::Cache(_)) {
            match drain.await {
                Ok((file, writer)) => {
                    let lease = writer.give_back(&self.barrier.lease);
                    let sync_path = lease.prepare_partial_sync();
                    // Release the slot and wake the readers while the lease
                    // still prevents a retry from opening the partial.
                    let reported = self.into_reported();
                    if let Some(path) = sync_path {
                        lease.sync_for_resume(file, path);
                    }
                    return reported;
                }
                Err(err) => {
                    error!(
                        "Failed to salvage download {} from mirror {}; the next request will check the partial's last synced length:  {}",
                        self.barrier.lease.key.cache_name,
                        self.barrier.lease.key.mirror,
                        ErrorReport(&err)
                    );
                }
            }
        }
        self.into_reported()
    }

    /// Publish the failure now and hand its proof on.
    pub(crate) fn into_reported(self) -> ReportedDownloadFailure {
        self.reported.clone()
    }
}

impl fmt::Debug for FailedDownload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self { barrier, reported } = self;
        f.debug_struct("FailedDownload")
            .field("key", &barrier.lease.key)
            .field("failure", reported.failure())
            .finish()
    }
}

impl Drop for FailedDownload {
    fn drop(&mut self) {
        publish_abort(&self.barrier.lease.status, self.reported.shared());
    }
}

/// Holds the last lease, as the [`WriterLease`] is back. One dropped without
/// a commit thus ends in the lease's drop, as `Cancelled`.
#[must_use]
pub(crate) struct RenameBarrier {
    lease: Arc<DownloadWriteLease>,
    resource_kind: ResourceKind,
    raw_uri_path: String,
}

impl RenameBarrier {
    /// Verify the finished download file, rename it into the cache, publish
    /// `Finished` with its validators and retire the entry.
    ///
    /// All of it is one blocking job (`integrity::verify_and_rename`), which
    /// holds the registry lease and publishes whatever it reaches through
    /// it: the `fstat` that sizes the quota finalisation, verification, the
    /// `fsync`, then the `rename(2)` and `Finished`, or the rejection and
    /// unlink of a mismatching file
    /// ([`DownloadWriteLease::reject_checksum`]), or `Aborted(Discarded)`
    /// for a failed read, flush or rename.
    ///
    /// Cancellation: once spawned, the job runs to completion, so a dropped
    /// `commit` future changes nothing about the outcome or what joiners
    /// see. A job the runtime never ran (shutdown) drops the lease, which
    /// publishes `Cancelled`. Only runtime shutdown cancels a commit today:
    /// every caller awaits it on a detached task that nothing aborts.
    ///
    /// On a re-download the metadata store still holds the previous
    /// version's validators, and `resolve` answers from it without stat'ing
    /// the file, so the job invalidates the entry after the rename. Aborts
    /// before the rename invalidate nothing: the cached file is untouched,
    /// and on a filesystem without xattrs the store is the validators' only
    /// carrier.
    ///
    /// `finished` must be idle (every write flushed). On success the
    /// partial's guard is defused, on a checksum mismatch or a failed flush
    /// the file is unlinked, and on a transient verify/rename failure the
    /// guard's `OnDrop::Keep` keeps it for resumption. Every failure is logged and
    /// counted by the job.
    pub(crate) async fn commit(
        self,
        finished: integrity::FinishedCacheFile,
        dest_path: CachePath,
    ) -> Result<(), CommitError> {
        let Self {
            lease,
            resource_kind,
            raw_uri_path,
        } = self;
        let plan = RenamePlan {
            dest_path,
            resource_kind,
            key: Arc::clone(&lease.key),
            raw_uri_path,
        };
        integrity::verify_and_rename(&plan, finished, lease).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(feature = "splice")]
    use crate::test_support::pause_blocking_pool;
    use crate::{
        active_downloads::ActiveDownloadStatus,
        cache_quota::CacheQuota,
        config::WireHost,
        deb_mirror::MirrorKind,
        partial_claim::{PartialClaim, is_claimed},
        test_support::{
            assert_progress_closed, levels_during, probed_events_during, shared_cache_file,
        },
    };
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn key(cache_name: &str) -> CacheEntryKey {
        key_on("guards.test", cache_name)
    }

    fn key_on(host: &str, cache_name: &str) -> CacheEntryKey {
        CacheEntryKey {
            mirror: Mirror::new(
                WireHost::new(host).expect("valid host"),
                std::num::NonZero::new(80),
                "/debian".into(),
                MirrorKind::Structured,
            ),
            cache_name: cache_name.into(),
            layout: CacheLayout::StructuredPool,
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cancellation_during_cleanup_preserves_the_worker_failure() {
        use crate::transfer_error::CacheError;
        let active = ActiveDownloads::new();
        let key = key("failed-before-cleanup.deb");
        let (barrier, _) = downloading(&active, &key).await;
        let status = Arc::clone(barrier.status());
        let progress = barrier.tx.subscribe();
        let (failed, observed) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            let result = barrier
                .run(
                    Consequence::CloseConnection,
                    async |_barrier| -> Result<(), DownloadFailure> {
                        let operation: Result<(), CacheError> = Err(CacheError::io(
                            "injected cache write",
                            std::io::ErrorKind::StorageFull.into(),
                        ));
                        operation?;
                        Ok(())
                    },
                )
                .await;
            let failure = result.expect_err("worker failed");
            failed
                .send(failure.reported.shared())
                .expect("receiver live");
            // Model an uncompleted salvage flush after the runner returned.
            std::future::pending::<()>().await;
            drop(failure);
        });
        let expected = observed.await.expect("worker reached cleanup");
        task.abort();
        assert!(task.await.expect_err("cancelled task").is_cancelled());
        assert_progress_closed(&progress);
        let state = status.snapshot();
        let actual = match &state {
            ActiveDownloadStatus::Aborted(AbortReason::Failed(failure)) => Some(failure),
            ActiveDownloadStatus::Init(_)
            | ActiveDownloadStatus::Download { .. }
            | ActiveDownloadStatus::Verifying { .. }
            | ActiveDownloadStatus::Finished { .. }
            | ActiveDownloadStatus::Aborted(
                AbortReason::Discarded { .. } | AbortReason::Declined(_),
            ) => None,
        };
        assert!(
            actual.is_some(),
            "cancelled cleanup must publish its failure: {state:?}"
        );
        assert!(
            Arc::ptr_eq(actual.expect("asserted above"), &expected),
            "Drop must publish the retained allocation, including after cancellation"
        );
        assert_eq!(active.len(), 0, "writer lease retires the entry");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dropping_a_worker_without_observed_failure_is_cancelled() {
        let active = ActiveDownloads::new();
        let key = key("cancelled-worker.deb");
        let (barrier, _) = downloading(&active, &key).await;
        let status = Arc::clone(barrier.status());
        drop(barrier);
        assert!(is_cancelled(&status));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn failed_download_salvages_unless_the_cache_failed() {
        use crate::transfer_error::{CacheError, InternalError};
        let active = ActiveDownloads::new();
        let key = key("salvage.deb");
        for (failure, salvages, cause) in [
            (
                DownloadFailure::from(CacheError::io(
                    "write download cache file",
                    std::io::ErrorKind::StorageFull.into(),
                )),
                false,
                &metrics::DOWNLOADS_ABORTED_CACHE,
            ),
            (
                InternalError::invalid("pipe", "broken").into(),
                true,
                &metrics::DOWNLOADS_ABORTED_INTERNAL,
            ),
        ] {
            let (barrier, writer) = downloading(&active, &key).await;
            let status = Arc::clone(barrier.status());
            let (aborted, caused) = (metrics::DOWNLOADS_ABORTED.get(), cause.get());
            let failed = barrier
                .run(Consequence::Abandon, async |_barrier| Err::<(), _>(failure))
                .await
                .expect_err("worker failed");
            let mut ran = false;
            let reported = failed
                .salvage(async {
                    ran = true;
                    Ok((tempfile::tempfile().unwrap(), writer))
                })
                .await;
            // Publishing the primary failure counts it once.
            assert_eq!(metrics::DOWNLOADS_ABORTED.get(), aborted + 1);
            assert_eq!(cause.get(), caused + 1, "the abort names its cause");
            assert_eq!(ran, salvages, "{:?}", reported.failure());
            assert!(matches!(&status.snapshot(),
                ActiveDownloadStatus::Aborted(AbortReason::Failed(published))
                    if Arc::ptr_eq(published, &reported.shared())));
        }
    }

    #[test]
    fn pending_partial_sync_releases_the_upstream_slot_and_unused_quota() {
        use crate::{
            cache_quota::accounted_size,
            fs_open::nofollow_options,
            http_etag::ETag,
            nonzero,
            test_support::{download_barrier, kept_partial, pause_blocking_pool},
            transfer_error::UpstreamError,
            xattr_helpers::{self, SyncedSize},
        };
        use futures_util::FutureExt as _;
        use std::io::Write as _;

        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .max_blocking_threads(1)
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let dir = tempfile::tempdir().unwrap();
            let path = CachePath::from(dir.path().join("download.partial"));
            let prefix = [b'p'; 4095];
            let appended = b"received tail";
            let adopted = prefix.len() as u64;
            let received = adopted + appended.len() as u64;
            let mut file = nofollow_options()
                .create_new(true)
                .write(true)
                .open(&path)
                .unwrap();
            file.write_all(&prefix).unwrap();
            let has_xattrs = xattr_helpers::tests::plant_raw::<ETag>(&file, b"\"example\"");
            if has_xattrs {
                partial_file::sync_for_resume(&file, &path).unwrap();
            }
            let quota = CacheQuota::new(accounted_size(adopted), Some(nonzero!(1024 * 1024)));
            let (guard, reserved) = kept_partial(&path, &quota, adopted);
            let key = key("syncing.deb");
            let details = details_for(&key);
            let (active, barrier, lease) =
                download_barrier(&details, guard, &quota, Some(reserved)).await;
            assert_eq!(quota.current_size(), 1024 * 1024);
            file.write_all(appended).unwrap();
            let status = Arc::clone(barrier.status());
            let progress = barrier.tx.subscribe();
            let failed = barrier
                .run(Consequence::Abandon, async |_barrier| {
                    Err::<(), DownloadFailure>(UpstreamError::protocol("short body").into())
                })
                .await
                .unwrap_err();

            let resume = pause_blocking_pool(&runtime);
            let reported = failed
                .salvage(async { Ok((file, lease)) })
                .now_or_never()
                .expect("the download ends while the sync is queued");
            assert_eq!(active.upstream_slots(), 0);
            assert_progress_closed(&progress);
            assert!(matches!(&status.snapshot(),
                ActiveDownloadStatus::Aborted(AbortReason::Failed(published))
                    if Arc::ptr_eq(published, &reported.shared())));
            assert!(is_claimed(&path));
            assert!(Arc::ptr_eq(&active.insert_uncapped(key.as_ref()), &status));
            assert_eq!(quota.current_size(), accounted_size(received));
            if has_xattrs {
                let file = nofollow_options().read(true).open(&path).unwrap();
                assert_eq!(
                    xattr_helpers::read::<SyncedSize>(&file, &path),
                    Some(SyncedSize(adopted))
                );
            }
            let other = quota
                .acquire(
                    &details.client,
                    ContentLength::Exact(nonzero!(64 * 1024)),
                    0,
                    None,
                    "other.deb",
                )
                .await
                .expect("an unrelated download can reserve the released quota");
            drop(other);

            resume.send(()).unwrap();
            tokio::task::spawn_blocking(|| ()).await.unwrap();
            if has_xattrs {
                let file = nofollow_options().read(true).open(&path).unwrap();
                assert_eq!(
                    xattr_helpers::read::<SyncedSize>(&file, &path),
                    Some(SyncedSize(received))
                );
            }
            assert!(!is_claimed(&path));
            assert_eq!(quota.current_size(), accounted_size(received));
            assert_eq!(active.len(), 0);
        });
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn declined_setup_tells_joiners_what_the_originator_answered() {
        use crate::active_downloads::{JoinFailure, await_serveable};
        let active = ActiveDownloads::new();
        let key = key("declined.deb");
        let details = details_for(&key);
        let declined = metrics::DOWNLOADS_DECLINED.get();
        let status = decline(&active, &key, Declined::Relay(http::StatusCode::NOT_FOUND));
        // An abort is counted where it is published (`publish_abort`), so the
        // status says none was; `DOWNLOADS_ABORTED` itself is process-wide.
        assert!(matches!(
            &status.snapshot(),
            ActiveDownloadStatus::Aborted(AbortReason::Declined(_))
        ));
        assert!(metrics::DOWNLOADS_DECLINED.get() > declined);
        assert_eq!(active.len(), 0, "the declined entry is retired");
        let failure = await_serveable(&status, &details).await.err();
        assert!(
            matches!(failure, Some(JoinFailure::Declined(_))),
            "{failure:?}"
        );
        assert_eq!(
            failure.expect("asserted above").response_parts(),
            (http::StatusCode::NOT_FOUND, "Not Found")
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn verify_throttled_decline_counts_its_joiners() {
        use crate::active_downloads::{JoinFailure, await_serveable};
        let active = ActiveDownloads::new();
        let key = key("throttled.deb");
        let details = details_for(&key);
        let status = decline(&active, &key, THROTTLED);
        let rejected = metrics::DOWNLOAD_REJECTED_VERIFY_THROTTLE.get();
        let failure = await_serveable(&status, &details).await.err();
        assert!(
            matches!(
                failure,
                Some(JoinFailure::Declined(Declined::VerifyThrottled { .. }))
            ),
            "{failure:?}"
        );
        assert_eq!(
            metrics::DOWNLOAD_REJECTED_VERIFY_THROTTLE.get(),
            rejected + 1
        );
    }

    /// Cleanup's synthetic client skips the pre-upstream verify-throttle
    /// gate, so a throttled originator's decline neither rejects nor counts
    /// it: the joiner is told to fetch the file itself.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn verify_throttled_decline_exempts_a_cleanup_joiner() {
        use crate::active_downloads::await_serveable;
        use crate::client_info::ClientInfo;
        use crate::test_support::events_during;
        use futures_util::FutureExt as _;
        let active = ActiveDownloads::new();
        let key = key("cleanup-throttled.deb");
        let details = details_for(&key);
        let status = decline(&active, &key, THROTTLED);
        let cleanup = ConnectionDetails {
            client: ClientInfo::new_cleanup(),
            ..details_for(&key)
        };
        let mut joined = None;
        let events = events_during(|| joined = await_serveable(&status, &cleanup).now_or_never());
        let failure = joined
            .expect("a retired entry answers at once")
            .err()
            .expect("a declined download serves nothing");
        assert!(failure.exempts(&cleanup.client), "{failure:?}");
        assert!(!failure.exempts(&details.client), "{failure:?}");
        // The exempt branch returns ahead of the rejection counter, which is
        // process-wide and so cannot be compared here.
        assert!(
            events
                .iter()
                .any(|(_, message)| message.contains("the exempt joining client")),
            "{events:?}"
        );
    }

    #[cfg(feature = "splice")]
    #[test]
    fn cancelled_rename_job_keeps_the_partial_registered_until_it_finishes() {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .max_blocking_threads(1)
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let directory = tempfile::tempdir().unwrap();
            let source = directory.path().join("download.partial");
            let destination = directory.path().join("download.deb");
            std::fs::write(&source, b"verified body").unwrap();
            let active = ActiveDownloads::new();
            let key = key("queued-rename.deb");
            let old_metadata = Arc::new(UpstreamMetadata::from_upstream(
                Some("\"previous-version\""),
                None,
            ));
            cache_metadata::store().set(&key.as_ref(), Arc::clone(&old_metadata));
            let (barrier, writer) = downloading(&active, &key).await;
            let barrier = barrier.begin_rename(writer);
            let status = Arc::clone(barrier.lease.status.cell());
            let resume = pause_blocking_pool(&runtime);
            let renamed = destination.clone();
            let job = barrier.lease.spawn_blocking(move |lease| {
                std::fs::rename(source, renamed).map(|()| lease.invalidate_metadata())
            });

            drop(job);
            assert!(matches!(
                status.snapshot(),
                ActiveDownloadStatus::Verifying { .. }
            ));
            assert!(
                Arc::ptr_eq(&active.insert_uncapped(key.as_ref()), &status,),
                "cancellation cannot admit a writer before the queued rename"
            );

            resume.send(()).unwrap();
            tokio::task::spawn_blocking(|| ()).await.unwrap();
            assert_eq!(active.len(), 0, "the completed rename releases the entry");
            assert!(is_cancelled(&status), "this job published nothing");
            assert_eq!(std::fs::read(destination).unwrap(), b"verified body");
            assert_eq!(
                Arc::strong_count(&old_metadata),
                1,
                "the detached rename invalidates the previous version's validators"
            );
        });
    }

    fn details_for(key: &CacheEntryKey) -> ConnectionDetails {
        ConnectionDetails {
            client: crate::test_support::local_client(),
            request_received_at: crate::precise_instant::PreciseInstant::now(),
            upstream_host: key.mirror.host().clone(),
            remapped_from: None,
            mirror: key.mirror.clone(),
            cache_name: key.cache_name.clone(),
            resource_kind: ResourceKind::Pool,
            origin_fields: None,
        }
    }

    const THROTTLED: Declined = Declined::VerifyThrottled {
        remaining: std::time::Duration::from_secs(5),
    };

    /// Originate `key` and decline it with `why`; returns the status its
    /// joiners wait on.
    fn decline(active: &ActiveDownloads, key: &CacheEntryKey, why: Declined) -> Arc<StatusCell> {
        let origination = active.originate_uncapped(key.as_ref());
        let status = Arc::clone(origination.status.cell());
        let mut barrier = InitBarrier::new(origination, &details_for(key), "/debian/pool/test.deb");
        let _settled = barrier.decline(why);
        drop(barrier);
        status
    }

    async fn downloading(
        active: &ActiveDownloads,
        key: &CacheEntryKey,
    ) -> (DownloadBarrier, WriterLease) {
        downloading_into(active, key, partial_guard()).await
    }

    async fn downloading_into(
        active: &ActiveDownloads,
        key: &CacheEntryKey,
        guard: DownloadPath,
    ) -> (DownloadBarrier, WriterLease) {
        let details = details_for(key);
        let length = ContentLength::Exact(std::num::NonZero::new(1024).unwrap());
        let quota = CacheQuota::new(0, None)
            .acquire(&details.client, length, 0, None, &key.cache_name)
            .await
            .expect("unlimited quota");
        let mut init = InitBarrier::new(
            active.originate_uncapped(key.as_ref()),
            &details,
            "/debian/pool/test.deb",
        );
        let (_settled, barrier, writer) = init.download(
            guard,
            shared_cache_file(b""),
            length,
            quota,
            Arc::new(UpstreamMetadata::default()),
        );
        (barrier, writer)
    }

    /// A retry that finds the entry gone must not be refused for the slot of
    /// the download it follows.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_ended_download_frees_its_slot_before_its_entry() {
        type End = fn(InitBarrier);

        let active = ActiveDownloads::new();
        let key = key("retried.deb");
        let (barrier, _) = downloading(&active, &key).await;
        drop(barrier);
        assert_eq!(active.take_slots_at_retirement(), Some(0));

        let ends: [(&str, End); 3] = [
            ("dropped", drop),
            ("declined", |mut barrier| {
                let _settled = barrier.decline(THROTTLED);
            }),
            ("failed", |barrier| {
                let failure = crate::transfer_error::InternalError::invalid("pipe", "broken");
                drop(barrier.fail(failure.into()));
            }),
        ];
        for (name, end) in ends {
            let origination = active.originate_uncapped(key.as_ref());
            let barrier = InitBarrier::new(origination, &details_for(&key), "/test.deb");
            end(barrier);
            assert_eq!(active.take_slots_at_retirement(), Some(0), "{name}");
        }
    }

    /// Runs its closure when the progress channel wakes it, which the sender
    /// does from within its own send or drop.
    struct OnWake<F>(F);
    impl<F: Fn() + Send + Sync> std::task::Wake for OnWake<F> {
        fn wake(self: Arc<Self>) {
            (self.0)();
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_progress_sender_drops_after_the_status_and_the_slot_moved_on() {
        for renames in [true, false] {
            let active = ActiveDownloads::new();
            let (barrier, writer) = downloading(&active, &key("woken.deb")).await;
            let mut progress = barrier.tx.subscribe();
            let seen = Arc::new(parking_lot::Mutex::new(Vec::new()));
            let waker = std::task::Waker::from(Arc::new(OnWake({
                let (active, status) = (active.clone(), Arc::clone(barrier.status()));
                let seen = Arc::clone(&seen);
                move || {
                    let live = status
                        .read(|status| matches!(status, ActiveDownloadStatus::Download { .. }));
                    seen.lock().push((live, active.upstream_slots()));
                }
            })));
            let mut changed = std::pin::pin!(progress.changed());
            let mut context = std::task::Context::from_waker(&waker);
            assert!(changed.as_mut().poll(&mut context).is_pending());
            if renames {
                drop(barrier.begin_rename(writer));
            } else {
                drop(barrier);
            }
            assert_eq!(*seen.lock(), [(false, 0)], "renames: {renames}");
        }
    }

    /// The guard of a kept partial that need not exist. Each call claims a
    /// path of its own: claims are process-wide, and tests may share a process.
    fn partial_guard() -> DownloadPath {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = format!("test-{}.partial", NEXT.fetch_add(1, Ordering::Relaxed));
        let claim = PartialClaim::acquire(path.into()).expect("unclaimed test path");
        DownloadPath::keeping(claim, CacheQuota::new(0, None))
    }

    /// No caller can hold the guard, so the claim on the partial ends with
    /// the last lease -- and before that lease retires the entry, or a retry
    /// admitted in between would find the partial still claimed. The
    /// reservation, dropped after the guard, logs one line in between.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_last_lease_releases_the_partial_before_it_retires_the_entry() {
        let active = ActiveDownloads::new();
        let guard = partial_guard();
        let path = CachePath::clone(&guard);
        let (barrier, writer) = downloading_into(&active, &key("claimed.deb"), guard).await;

        drop(barrier);
        assert!(is_claimed(&path));
        assert_eq!(active.len(), 1);

        let state = {
            let (active, path) = (active.clone(), path.clone());
            move || (is_claimed(&path), active.len())
        };
        let events = probed_events_during(state, || drop(writer));
        let (_, _, at_revert) = events
            .iter()
            .find(|(_, message, _)| message.starts_with("Reverting quota reservation"))
            .expect("the reservation logs its revert");
        assert_eq!(*at_revert, (false, 1), "{events:?}");
        assert!(!is_claimed(&path));
        assert_eq!(active.len(), 0);
    }

    #[cfg(feature = "splice")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn aborted_download_reserves_partial_until_last_writer_finishes() {
        let active = ActiveDownloads::new();
        let key = key("salvaging.deb");
        let (barrier, writer) = downloading(&active, &key).await;
        let status = Arc::clone(barrier.status());
        let progress = barrier.subscribe();

        drop(barrier);
        assert_progress_closed(&progress);
        assert!(matches!(
            status.snapshot(),
            ActiveDownloadStatus::Aborted(_)
        ));
        assert_eq!(active.upstream_slots(), 0, "the upstream slot is released");
        assert!(
            Arc::ptr_eq(&active.insert_uncapped(key.as_ref()), &status,),
            "a retry must still join the failed writer's entry"
        );

        drop(writer);
        assert_eq!(active.len(), 0, "a retry may now originate a new writer");
    }

    #[cfg(feature = "splice")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn completed_download_passes_its_lease_to_verification() {
        let active = ActiveDownloads::new();
        let key = key("verifying.deb");
        let (barrier, writer) = downloading(&active, &key).await;
        let status = Arc::clone(barrier.status());
        let progress = barrier.subscribe();

        let rename = barrier.begin_rename(writer);
        assert_progress_closed(&progress);
        assert!(matches!(
            status.snapshot(),
            ActiveDownloadStatus::Verifying { .. }
        ));
        assert_eq!(active.upstream_slots(), 0);
        assert_eq!(active.len(), 1, "verification still owns the entry");
        drop(rename);
        assert_eq!(active.len(), 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_rename_barrier_dropped_without_a_commit_ends_cancelled() {
        let active = ActiveDownloads::new();
        let (barrier, writer) = downloading(&active, &key("uncommitted.deb")).await;
        let status = Arc::clone(barrier.status());
        let rename = barrier.begin_rename(writer);
        let cancelled = metrics::DOWNLOADS_ABORTED_CANCELLED.get();

        drop(rename);

        assert!(is_cancelled(&status));
        assert_eq!(metrics::DOWNLOADS_ABORTED_CANCELLED.get(), cancelled + 1);
        assert_eq!(active.len(), 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[should_panic(expected = "goes back to its own download")]
    async fn a_rename_refuses_the_writer_lease_of_another_download() {
        let active = ActiveDownloads::new();
        let (barrier, _writer) = downloading(&active, &key("own.deb")).await;
        let (_other, writer) = downloading(&active, &key("other.deb")).await;
        drop(barrier.begin_rename(writer));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[should_panic(expected = "goes back to its own download")]
    async fn a_salvage_refuses_the_writer_lease_of_another_download() {
        let active = ActiveDownloads::new();
        let (barrier, _writer) = downloading(&active, &key("own.deb")).await;
        let (_other, writer) = downloading(&active, &key("other.deb")).await;
        let failed = barrier
            .run(Consequence::Abandon, async |_barrier| {
                Err::<(), _>(DownloadFailure::Cancelled)
            })
            .await
            .expect_err("the worker failed");
        let file = tempfile::tempfile().unwrap();
        drop(failed.salvage(async { Ok((file, writer)) }).await);
    }

    fn is_cancelled(status: &StatusCell) -> bool {
        status.read(|status| {
            matches!(status, ActiveDownloadStatus::Aborted(AbortReason::Failed(failure))
                if Arc::ptr_eq(failure, &CANCELLED_DOWNLOAD))
        })
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_checksum_verdict_reports_its_throttle_once_the_entry_is_retired() {
        let active = ActiveDownloads::new();
        let key = key("rejected.deb");
        let (barrier, writer) = downloading(&active, &key).await;
        let RenameBarrier { lease, .. } = barrier.begin_rename(writer);
        let status = Arc::clone(lease.status.cell());
        let minute = std::time::Duration::from_secs(60);
        let throttle = VerifyThrottle::new(minute, minute);

        lease.reject_checksum_with(&throttle);

        assert!(
            matches!(
                &status.snapshot(),
                ActiveDownloadStatus::Aborted(AbortReason::Discarded {
                    checksum_mismatch: true
                })
            ),
            "published before the entry is retired"
        );
        assert!(throttle.check(key.as_ref()).is_some(), "throttle armed");
        let events = probed_events_during(move || active.len(), || drop(lease));
        assert!(
            events.iter().any(|(_, message, registered)| {
                message.starts_with("Throttling downloads of ") && *registered == 0
            }),
            "reported once the entry is retired: {events:?}"
        );
    }

    /// A commit that could verify nothing against a digest, up to its
    /// spawned-but-unpolled future, for the two cancellation tests below.
    struct PendingCommit {
        dir: tempfile::TempDir,
        partial: CachePath,
        destination: CachePath,
        active: ActiveDownloads,
        status: Arc<StatusCell>,
        rename: RenameBarrier,
        finished: integrity::FinishedCacheFile,
    }

    async fn pending_commit() -> PendingCommit {
        use crate::test_support::{connection_details, download_barrier, kept_partial};

        let dir = tempfile::tempdir().unwrap();
        let partial = CachePath::from(dir.path().join("pkg.partial"));
        let destination = CachePath::from(dir.path().join("pkg.deb"));
        let quota = CacheQuota::new(0, None);
        let details = connection_details("pkg.deb");
        let (guard, reserved) = kept_partial(&partial, &quota, 0);
        std::fs::write(&partial, b"the package").unwrap();
        let file = std::fs::File::open(&partial).unwrap();
        let (active, barrier, lease) =
            download_barrier(&details, guard, &quota, Some(reserved)).await;
        let status = Arc::clone(barrier.status());
        PendingCommit {
            dir,
            partial,
            destination,
            active,
            status,
            rename: barrier.begin_rename(lease),
            finished: integrity::FinishedCacheFile::from_flushed(file),
        }
    }

    /// The job owns the outcome: a commit future dropped while its job is
    /// still queued changes nothing about what the job then publishes.
    #[test]
    fn a_cancelled_commit_whose_job_succeeds_ends_finished() {
        use crate::test_support::{install_runtime_details, pause_blocking_pool};
        use futures_util::FutureExt as _;

        install_runtime_details();
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .max_blocking_threads(1)
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let PendingCommit {
                dir: _dir,
                partial,
                destination,
                active,
                status,
                rename,
                finished,
            } = pending_commit().await;
            let aborted = metrics::DOWNLOADS_ABORTED.get();
            let resume = pause_blocking_pool(&runtime);
            let mut commit = Box::pin(rename.commit(finished, destination.clone()));
            assert!(commit.as_mut().now_or_never().is_none());
            drop(commit);
            assert!(matches!(
                status.snapshot(),
                ActiveDownloadStatus::Verifying { .. }
            ));
            resume.send(()).unwrap();
            // The sole blocking worker runs this after the commit job.
            tokio::task::spawn_blocking(|| ()).await.unwrap();

            assert!(
                matches!(status.snapshot(), ActiveDownloadStatus::Finished { file: _, path, meta: _ }
                    if path == destination),
                "{:?}",
                status.snapshot()
            );
            assert_eq!(std::fs::read(&destination).unwrap(), b"the package");
            assert!(!partial.exists());
            assert_eq!(active.len(), 0);
            assert_eq!(metrics::DOWNLOADS_ABORTED.get(), aborted);
        });
    }

    /// A file whose data could not be flushed never gets a cache name, and
    /// is not kept for a resume either. A pipe stands in for the failing
    /// disk: `fsync(2)` refuses it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_download_that_cannot_be_flushed_is_not_committed() {
        crate::test_support::install_runtime_details();
        let PendingCommit {
            dir: _dir,
            partial,
            destination,
            active,
            status,
            rename,
            finished: _,
        } = pending_commit().await;
        let io_failures = metrics::CACHE_IO_FAILURE.get();
        let (unsyncable, _writer) = std::io::pipe().unwrap();
        let unsyncable = std::fs::File::from(std::os::fd::OwnedFd::from(unsyncable));

        let outcome = rename
            .commit(
                integrity::FinishedCacheFile::from_flushed(unsyncable),
                destination.clone(),
            )
            .await;

        assert!(matches!(outcome, Err(CommitError::Flush(_))), "{outcome:?}");
        assert!(matches!(
            status.snapshot(),
            ActiveDownloadStatus::Aborted(AbortReason::Discarded {
                checksum_mismatch: false
            })
        ));
        assert!(!destination.exists(), "nothing was renamed into the cache");
        assert!(!partial.exists(), "an unflushed file is no resume state");
        assert_eq!(active.len(), 0);
        assert_eq!(metrics::CACHE_IO_FAILURE.get(), io_failures + 1);
    }

    /// A file that cannot be renamed into the cache is discarded for this
    /// request but kept for a resume: the job publishes the discard, the
    /// partial loses its claim and the entry is retired. The directory at
    /// the destination is only the means: it stands for a full or read-only
    /// disk.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_download_that_cannot_be_renamed_is_kept_for_a_resume() {
        use crate::xattr_helpers::{self, SyncedSize};

        crate::test_support::install_runtime_details();
        let PendingCommit {
            dir: _dir,
            partial,
            destination,
            active,
            status,
            rename,
            finished,
        } = pending_commit().await;
        std::fs::create_dir(&destination).unwrap();
        let cache_aborts = metrics::DOWNLOADS_ABORTED_CACHE.get();
        let non_regular = metrics::CACHE_NON_REGULAR.get();

        let outcome = rename.commit(finished, destination.clone()).await;

        assert!(
            matches!(outcome, Err(CommitError::Rename(_))),
            "{outcome:?}"
        );
        assert!(matches!(
            status.snapshot(),
            ActiveDownloadStatus::Aborted(AbortReason::Discarded {
                checksum_mismatch: false
            })
        ));
        assert!(destination.is_dir(), "nothing was renamed into the cache");
        assert_eq!(std::fs::read(&partial).unwrap(), b"the package");
        if xattr_helpers::tests::supports_user_xattrs(&partial) {
            let file = std::fs::File::open(&partial).unwrap();
            assert_eq!(
                xattr_helpers::read::<SyncedSize>(&file, &partial),
                Some(SyncedSize(11))
            );
        }
        assert!(!is_claimed(&partial), "the next download can resume it");
        assert_eq!(active.len(), 0);
        assert_eq!(metrics::DOWNLOADS_ABORTED_CACHE.get(), cache_aborts + 1);
        // `EISDIR` counts as a non-regular entry (`report_rename_failure`).
        assert_eq!(metrics::CACHE_NON_REGULAR.get(), non_regular + 1);
    }

    /// A commit job the runtime never ran publishes nothing itself. Its
    /// lease does when the job is dropped, and releases the partial before
    /// it retires the entry.
    #[test]
    fn a_commit_job_that_never_ran_ends_cancelled() {
        use crate::test_support::{install_runtime_details, shut_down_runtime};
        use futures_util::FutureExt as _;

        install_runtime_details();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let PendingCommit {
            dir: _dir,
            partial,
            destination,
            active,
            status,
            rename,
            finished,
        } = runtime.block_on(pending_commit());
        let cancelled = metrics::DOWNLOADS_ABORTED_CANCELLED.get();

        let handle = shut_down_runtime();
        let context = handle.enter();
        let outcome = rename.commit(finished, destination.clone()).now_or_never();
        drop(context);

        assert!(matches!(outcome, Some(Err(CommitError::VerifyIo(_)))));
        assert!(matches!(
            status.snapshot(),
            ActiveDownloadStatus::Aborted(AbortReason::Failed(failure))
                if matches!(failure.as_ref(), DownloadFailure::Cancelled)
        ));
        assert_eq!(metrics::DOWNLOADS_ABORTED_CANCELLED.get(), cancelled + 1);
        assert_eq!(active.len(), 0);
        assert!(!is_claimed(&partial), "the claim went before the entry");
        assert!(partial.exists(), "the partial is kept for a resume");
        assert!(!destination.exists());
    }

    /// The commit's blocking job publishes the checksum verdict itself, so a
    /// commit cancelled afterwards cannot replace it with `Cancelled`.
    #[test]
    fn checksum_verdict_survives_a_commit_cancelled_after_it() {
        use crate::{
            cache_layout::ByHashContent,
            cache_quota::CacheQuota,
            index_parser::HashAlgo,
            integrity::FinishedCacheFile,
            test_support::{
                connection_details, download_barrier, install_runtime_details, kept_partial,
                pause_blocking_pool,
            },
        };
        use futures_util::FutureExt as _;

        fn rejected(status: &ActiveDownloadStatus) -> bool {
            matches!(
                status,
                ActiveDownloadStatus::Aborted(AbortReason::Discarded {
                    checksum_mismatch: true
                })
            )
        }

        install_runtime_details();
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .max_blocking_threads(1)
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let dir = tempfile::tempdir().unwrap();
            let path = CachePath::from(dir.path().join("rejected.partial"));
            let quota = CacheQuota::new(0, None);
            // A by-hash name announces the digest its content must have.
            let mut details = connection_details(&"00".repeat(32));
            details.resource_kind = ResourceKind::ByHash(HashAlgo::Sha256, ByHashContent::Other);
            let (guard, reserved) = kept_partial(&path, &quota, 0);
            std::fs::write(&path, b"not what the name announces").unwrap();
            let file = std::fs::File::open(&path).unwrap();
            let (active, barrier, lease) =
                download_barrier(&details, guard, &quota, Some(reserved)).await;
            let status = Arc::clone(barrier.status());
            let rename = barrier.begin_rename(lease);
            let resume = pause_blocking_pool(&runtime);
            let mut commit = Box::pin(rename.commit(
                FinishedCacheFile::from_flushed(file),
                dir.path().join("destination").into(),
            ));
            assert!(commit.as_mut().now_or_never().is_none());
            resume.send(()).unwrap();
            // The sole blocking worker runs this after the commit job.
            tokio::task::spawn_blocking(|| ()).await.unwrap();

            assert!(
                rejected(&status.snapshot()),
                "published by the job, not by the commit that was not polled again"
            );
            assert!(!path.exists(), "the rejected file is gone");
            drop(commit);
            assert!(
                rejected(&status.snapshot()),
                "a later cancellation leaves the verdict"
            );
            assert_eq!(active.len(), 0);
        });
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn barrier_transitions_share_identity_without_retaining_the_write_lease() {
        use crate::cache_quota::CacheQuota;

        let active = ActiveDownloads::new();
        let key = key("shared-key.deb");
        let details = details_for(&key);
        let mut init = InitBarrier::new(
            active.originate_uncapped(key.as_ref()),
            &details,
            "/test.deb",
        );
        let identity = Arc::clone(&init.key);
        let length = ContentLength::Exact(std::num::NonZero::new(1024).unwrap());
        let quota = CacheQuota::new(0, None)
            .acquire(&details.client, length, 0, None, &key.cache_name)
            .await
            .expect("unlimited quota");
        let (_settled, download, writer) = init.download(
            partial_guard(),
            shared_cache_file(b""),
            length,
            quota,
            Arc::new(UpstreamMetadata::default()),
        );
        assert!(Arc::ptr_eq(&identity, &download.lease.key));
        let rename = download.begin_rename(writer);
        assert!(Arc::ptr_eq(&identity, &rename.lease.key));
        drop(rename);
        assert_eq!(
            active.len(),
            0,
            "the consumed init barrier's key must not retain the write lease"
        );
        assert_eq!(active.upstream_slots(), 0);
        drop(init);
        assert_eq!(Arc::strong_count(&identity), 1);
    }

    #[cfg(feature = "splice")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn runner_reports_after_a_consumed_sink() {
        let active = ActiveDownloads::new();
        let key = key("consumed-then-failed.deb");
        let details = details_for(&key);
        let origination = active.originate_uncapped(key.as_ref());
        let barrier = InitBarrier::new(origination, &details, "/debian/pool/test.deb");
        let result = barrier
            .run(async |barrier| {
                let _settled = barrier.finished(
                    shared_cache_file(b""),
                    CachePath::from("test.deb"),
                    Arc::default(),
                );
                Err::<(), _>(DownloadFailure::Cancelled)
            })
            .await;
        let reported = result.expect_err("worker failed after consuming the sink");
        assert!(matches!(reported.failure(), DownloadFailure::Cancelled));
    }

    #[test]
    fn connect_failures_are_once_gated_per_host_and_body_failures_are_not() {
        use crate::{transfer_error::UpstreamError, upstream_retry::RetryStop};

        // Hosts no other test uses, so this test owns their gates.
        let key = key_on("gated-a.guards.test", "gated.deb");
        let other = key_on("gated-b.guards.test", "gated.deb");
        let connect = || {
            DownloadFailure::Upstream(UpstreamError::connect(
                "connect upstream",
                std::io::ErrorKind::ConnectionRefused.into(),
                2,
                RetryStop::Attempts,
            ))
        };
        let body = || DownloadFailure::Upstream(UpstreamError::protocol("short body"));
        let levels = levels_during(|| {
            drop(conclude(connect(), key.as_ref(), Consequence::Respond));
            drop(conclude(connect(), key.as_ref(), Consequence::Respond));
            drop(conclude(connect(), other.as_ref(), Consequence::Respond));
            drop(conclude(body(), key.as_ref(), Consequence::CloseConnection));
            drop(conclude(body(), key.as_ref(), Consequence::CloseConnection));
        });
        assert_eq!(
            levels,
            [
                tracing::Level::WARN, // first connect failure of host a
                tracing::Level::INFO, // its repeat
                tracing::Level::WARN, // host b's first is not demoted by a's
                tracing::Level::WARN, // body failures are ungated
                tracing::Level::WARN,
            ]
        );
    }

    /// On a filesystem without xattrs the store is the validators' only
    /// carrier and `resolve` negatively caches a miss for the life of the
    /// process, so dropping them before the rename would make every
    /// `If-None-Match` on that file re-send the whole body.
    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn dropping_a_rename_barrier_keeps_the_cached_validators() {
        let store = cache_metadata::store();
        let key = key("kept-validators.deb");
        let metadata = Arc::new(UpstreamMetadata::from_upstream(
            Some("\"current-version\""),
            None,
        ));
        store.set(&key.as_ref(), Arc::clone(&metadata));
        // Count ownership of this unique entry, independent of concurrent
        // tests; resolve would reload the entry and hide accidental removal.
        assert_eq!(Arc::strong_count(&metadata), 2, "the store owns the entry");

        let (barrier, writer) = downloading(&ActiveDownloads::new(), &key).await;
        drop(barrier.begin_rename(writer));

        assert_eq!(
            Arc::strong_count(&metadata),
            2,
            "the cached file is unchanged, so its memoized validators must survive"
        );
    }
}
