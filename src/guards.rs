//! The barrier chain every download is registered, driven and finished
//! through, shared by all backends.
//!
//! One barrier at a time owns a download, and each step consumes its
//! predecessor, so a download is ended exactly once:
//!
//! - [`InitBarrier`] (registered, nothing fetched) holds the partial the
//!   download may resume. It ends at a sink, [`InitBarrier::revalidated`] (the
//!   file on disk stays valid) or [`InitBarrier::decline`] (joiners answer
//!   what the originator answered), or [`InitBarrier::download`] opens the
//!   file, whose write lease takes over the partial and the
//!   `QuotaReservation`. Every sink returns the [`Settled`] proof. A barrier
//!   merely dropped publishes `Cancelled`, which joiners report as a failure
//!   of unknown cause, so a failing setup step's concluded cause is published
//!   by the barrier that ran it.
//! - [`DownloadBarrier`] (bytes flowing, readers ping-woken): a failure
//!   turns it into a [`FailedDownload`]. New joiners get the cause at once.
//!   Readers get it on drop, after draining any received bytes.
//!   A background sync can keep the partial claimed for longer.
//!   A cache write failure skips salvage.
//! - [`DownloadBarrier::begin_rename`] takes back the [`WriterLease`], which
//!   only a drained cache writer gives up. The barrier then owns the write
//!   lease alone and hands it to the commit job.
//! - [`RenameBarrier::commit`] is the only way a download finishes and the
//!   only constructor of an `integrity::RenamePlan`, so a new plan field is a
//!   compile error there and nowhere else. Its blocking job owns the
//!   [`PendingCommit`] and with it the outcome: it publishes the terminal
//!   status and arms or clears `verify_throttle`, so cancelling the commit
//!   future changes nothing.
//!
//! What a download holds is released by drop, in a fixed order. The
//! `max_upstream_downloads` slot goes before any status that ends the
//! transfer: publishing one wakes the readers, whose next request must not
//! find the slot taken. The claim on the partial goes before the registry
//! entry, so the next originator can resume it. The entry goes before the
//! status that tells the joiners and readers of the end, so that a retry does
//! not join the ended download. A blocking operation on the partial, a
//! cache write, a sync or the commit job can keep the entry longer.
//!
//! No client's departure ends a download: the setup runs where its originator's
//! hang-up goes unnoticed, on a task of its own in hyper.
//!
//! No backend commits on its connection task, so a completed response never
//! proves the cache file exists: hyper spawns `download_file`, splice spawns
//! `splice/commit.rs::CommitTail`, `splice/detached.rs` is already
//! off-connection, and `splice/volatile.rs` spawns the tail
//! (`CommitTail::spawn_before_serving`) and serves from memory while it
//! commits.

use std::{fmt, sync::Arc};

use hashbrown::Equivalent as _;
use tracing::{error, info, trace, warn};

use crate::{
    active_downloads::{
        CommitStatusWriter, Declined, DiscardReason, DownloadStatusWriter, EntryGuard, Origination,
        PendingAbort, Registration, Settled, StatusReader, UpstreamSlot,
    },
    cache_layout::{
        CacheEntryKey, CacheEntryKeyRef, CachedFlavor, ConnectionDetails, ResourceKind,
    },
    cache_metadata::{self, UpstreamMetadata},
    cache_paths::CachePath,
    cache_quota::{QuotaExceeded, QuotaReservation},
    client_info::ClientInfo,
    error::ErrorReport,
    fs_open::{CacheFile, RegularCacheFile},
    global_cache_quota, global_verify_throttle,
    humanfmt::HumanFmt,
    integrity::{self, CommitError, RenamePlan},
    mirror_health::{self, MirrorFault},
    partial_file::{self, DownloadPath, DownloadTarget, PartialDownload, ResumeLog},
    transfer_error::{CacheError, DownloadFailure, ReportedDownloadFailure},
    upstream_head::ContentLength,
    verify_throttle::VerifyThrottle,
};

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

/// What a download holds until nothing touches its file any more: the claim on
/// the partial, the quota reservation and the registry entry. The cache writer
/// shares the lease with the barrier ([`WriterLease`]), so a failed download
/// stays registered until that writer has stopped touching the partial, and
/// its readers learn of the failure at once: the status is the barrier's.
///
/// The fields drop in order: the claim ends before the entry is retired, so
/// the next request can inspect the partial.
pub(crate) struct DownloadWriteLease {
    guard: DownloadPath,
    reservation: QuotaReservation,
    entry: Arc<EntryGuard>,
}

impl DownloadWriteLease {
    /// Return the unused quota and keep only a partial that needs syncing.
    /// A scratch file releases its entry here, before the failure is published.
    fn salvage(self) -> Option<SalvagedPartial> {
        drop(self.reservation);
        self.guard.kept_path().is_some().then_some(SalvagedPartial {
            guard: self.guard,
            entry: self.entry,
        })
    }

    /// Rollback measures the kept bytes before the unlink. Only then can
    /// another download take the entry and reuse the partial's path.
    fn remove(self) {
        drop(self.reservation);
        self.guard.remove_blocking();
        drop(self.entry);
    }
}

/// The cache writer's share of a [`DownloadWriteLease`], which every blocking
/// write holds. There is one per download, minted with its barrier, and its
/// return proves that no write is running.
#[must_use]
pub(crate) struct WriterLease(Arc<DownloadWriteLease>);

impl WriterLease {
    pub(crate) fn with_file(self, file: CacheFile) -> LeasedFile {
        LeasedFile {
            target: Some((file, self)),
        }
    }

    /// Give the share back to the barrier holding `lease`, which owns the
    /// lease alone from then on. The types cannot tell two downloads' writers
    /// apart, and mixing them up would commit a partial that is still being
    /// written.
    fn give_back(self, lease: Arc<DownloadWriteLease>) -> DownloadWriteLease {
        assert!(
            Arc::ptr_eq(&self.0, &lease),
            "a writer lease goes back to its own download"
        );
        drop(self);
        Arc::into_inner(lease).expect("a download has one writer lease")
    }
}

#[cfg(all(test, feature = "splice"))]
impl WriterLease {
    /// Tells whether any lease of the download is left.
    pub(crate) fn downgrade(&self) -> std::sync::Weak<DownloadWriteLease> {
        Arc::downgrade(&self.0)
    }
}

/// The descriptor and its lease move into each blocking write together.
/// Only a successful write returns them. Cancelling the await leaves the
/// writer unable to append or commit, while rollback waits for the job.
pub(crate) struct LeasedFile {
    target: Option<(CacheFile, WriterLease)>,
}

impl LeasedFile {
    /// The splice producer borrows the descriptor before the first write
    /// or after flushing a batch to hand the client over to sendfile.
    #[cfg(feature = "splice")]
    pub(crate) fn file(&self) -> Result<&CacheFile, CacheError> {
        let (file, _) = self.target.as_ref().ok_or_else(Self::unfinished_write)?;
        Ok(file)
    }

    fn unfinished_write() -> CacheError {
        CacheError::invalid("write download cache file", "previous write did not finish")
    }

    pub(crate) fn take(&mut self) -> Result<(CacheFile, WriterLease), CacheError> {
        self.target.take().ok_or_else(Self::unfinished_write)
    }

    pub(crate) async fn write<T: Send + 'static>(
        &mut self,
        operation: &'static str,
        write: impl FnOnce(&std::fs::File) -> std::io::Result<T> + Send + 'static,
    ) -> Result<T, CacheError> {
        let (file, lease) = self.take()?;
        let (file, lease, result) = tokio::task::spawn_blocking(move || {
            let file = file.into_std();
            let result = write(&file);
            (CacheFile::from(file), lease, result)
        })
        .await
        .map_err(|err| CacheError::io("run download cache write", std::io::Error::other(err)))?;
        // A cancelled caller never sees this error. The download has
        // already failed, and rollback measures the bytes that landed.
        let value = result.map_err(|err| CacheError::counted_io(operation, &lease.0.guard, err))?;
        self.target = Some((file, lease));
        Ok(value)
    }
}

/// The partial a failed download keeps, claimed and registered until it is
/// synced. The fields drop in order, as [`DownloadWriteLease`]'s do.
struct SalvagedPartial {
    guard: DownloadPath,
    entry: Arc<EntryGuard>,
}

impl SalvagedPartial {
    /// Sync the prefix on the original writer in the background, then let the
    /// next request have it.
    fn sync_for_resume(self, file: std::fs::File) {
        drop(tokio::task::spawn_blocking(move || {
            self.sync_and_retire(file);
        }));
    }

    fn sync_and_retire(self, file: std::fs::File) {
        if let Err(err) = partial_file::sync_for_resume(&file, &self.guard) {
            error!(
                "Failed to save partial download {} for resume; the next request will check its last synced length:  {}",
                self.guard,
                ErrorReport(&err)
            );
        }
        let key = Arc::clone(self.entry.key());
        drop(file);
        drop(self);
        // The integration tests send their next request on this line.
        trace!(
            "Retired failed download of {} from mirror {} after partial salvage",
            key.cache_name, key.mirror
        );
    }
}

/// A completely written download that is not in the cache yet: what its
/// commit job owns. Each way to end it takes it by value.
///
/// Dropped without one (no commit, or a job the runtime never ran), it ends
/// as `Cancelled`. Drop the lease before waking readers on cancellation.
pub(crate) struct PendingCommit {
    lease: DownloadWriteLease,
    status: CommitStatusWriter,
}

impl PendingCommit {
    pub(crate) const fn path(&self) -> &DownloadPath {
        &self.lease.guard
    }

    fn key(&self) -> &Arc<CacheEntryKey> {
        self.lease.entry.key()
    }

    /// The download's file, `bytes_received` long, was renamed to `dest_path`:
    /// publish `Finished`, memoize its validators and clear the re-download
    /// throttle.
    pub(crate) fn finish(self, dest_path: CachePath, bytes_received: u64) {
        let DownloadWriteLease {
            guard,
            reservation,
            entry,
        } = self.lease;
        let key = entry.key().as_ref().as_ref();
        // Invalidate first, since the other steps can wait for a lock:
        // until then the new file is served under the old validators.
        cache_metadata::store().invalidate(&key);
        // The file no longer exists under its old name.
        guard.defuse();
        reservation.finalize(bytes_received);
        integrity::forget_ingest(&dest_path);
        let meta = self.status.finish(dest_path);
        cache_metadata::store().set(&key, meta);
        global_verify_throttle().record_success(key);
    }

    /// The file could not be read back or renamed: this disk's fault,
    /// transient, so a partial is kept for a resume. `Discarded`, not a
    /// failure: every byte is on disk, so readers that already hold the file
    /// drain it instead of truncating the body.
    pub(crate) fn discard(self) {
        self.status.discard(DiscardReason::Cache);
    }

    /// [`Self::discard`] for a file that could not be flushed, whose bytes no
    /// resume may build on.
    pub(crate) fn discard_unflushed(self) {
        self.status.discard(DiscardReason::Cache);
        self.lease.remove();
    }

    /// The digest does not match. Published before the file is unlinked, so no
    /// joiner is handed bytes already known to be bad.
    pub(crate) fn reject_checksum(self) {
        self.reject_checksum_with(global_verify_throttle());
    }

    fn reject_checksum_with(self, throttle: &VerifyThrottle) {
        let key = Arc::clone(self.key());
        let CacheEntryKey {
            cache_name, mirror, ..
        } = key.as_ref();
        // Armed first, so a joiner that reads `Aborted(Discarded)` finds the
        // throttle its answer comes from.
        let armed = throttle.record_failure(key.as_ref().as_ref());
        self.status.discard(DiscardReason::ChecksumMismatch);
        mirror_health::record(mirror, MirrorFault::Checksum);
        warn!(
            "Checksum mismatch for {cache_name} from mirror {mirror}; discarding the download, not caching"
        );
        self.lease.remove();
        // The integration tests send their next request on this line.
        if let Some((window, failures)) = armed {
            info!(
                "Throttling downloads of {cache_name} from mirror {mirror} for {} after checksum verification failure (consecutive failures: {failures})",
                HumanFmt::Time(window),
            );
        }
    }
}

/// Dropped without a sink, it ends as `Cancelled` with its [`Registration`].
#[must_use]
pub(crate) struct InitBarrier {
    /// Declared first: see [`UpstreamSlot`].
    slot: UpstreamSlot,
    /// Before the registration: its claim ends before the entry is retired.
    partial: PartialDownload,
    registration: Registration,
    resource_kind: ResourceKind,
    raw_uri_path: String,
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
        debug_assert!(
            conn_details
                .key()
                .equivalent(origination.registration.key().as_ref()),
            "the origination was registered for this request's key"
        );
        let Origination { slot, registration } = origination;
        Self {
            slot,
            partial: PartialDownload::Scratch,
            registration,
            resource_kind: conn_details.resource_kind,
            raw_uri_path: raw_uri_path.to_owned(),
        }
    }

    /// Drive one fallible step of registered-download setup, handing the
    /// barrier back for the next step. A failure is concluded and published
    /// before this returns, and consumes the barrier.
    pub(crate) async fn run<T>(
        mut self,
        step: impl AsyncFnOnce(&mut Self) -> Result<T, DownloadFailure>,
    ) -> Result<(Self, T), ReportedDownloadFailure> {
        match step(&mut self).await {
            Ok(result) => Ok((self, result)),
            Err(failure) => Err(self.fail(failure)),
        }
    }

    /// Claim and inspect what an earlier attempt left of this file, for the
    /// barrier to hold from here on.
    pub(crate) async fn prepare_partial(
        &mut self,
        flavor: CachedFlavor,
        speaker: ResumeLog,
    ) -> Result<&mut PartialDownload, CacheError> {
        self.partial =
            partial_file::prepare_partial_resume(&self.registration, flavor, speaker).await?;
        Ok(&mut self.partial)
    }

    /// A scratch download until [`Self::prepare_partial`] ran.
    #[must_use]
    pub(crate) const fn partial(&self) -> &PartialDownload {
        &self.partial
    }

    /// Reserve the quota for a file of `total` bytes, a resumed prefix
    /// included, that replaces a cached copy of `prev_file_size`.
    pub(crate) async fn reserve(
        &self,
        client: &ClientInfo,
        total: ContentLength,
        prev_file_size: u64,
    ) -> Result<QuotaReservation, QuotaExceeded> {
        let cache_name = &self.registration.key().cache_name;
        let partial = self.partial.reserved_partial();
        global_cache_quota()
            .acquire(client, total, prev_file_size, partial, cache_name)
            .await
    }

    /// Start the download: joiners share the file's read handle, and the
    /// caller receives the matching [`LeasedFile`] for its cache writes.
    ///
    /// `open` turns the partial into that file
    /// ([`PartialDownload::into_target`]), along with whatever else may fail
    /// before the download starts. On a failure all that `open` owns is dropped
    /// before the slot is freed, so hyper hands it the upstream's body.
    pub(crate) async fn download<T>(
        mut self,
        reservation: QuotaReservation,
        content_length: ContentLength,
        meta: Arc<UpstreamMetadata>,
        open: impl AsyncFnOnce(PartialDownload) -> Result<(DownloadTarget, T), DownloadFailure>,
    ) -> Result<(Settled, DownloadBarrier, LeasedFile, T), ReportedDownloadFailure> {
        let partial = std::mem::replace(&mut self.partial, PartialDownload::Scratch);
        let (target, opened) = match open(partial).await {
            Ok(opened) => opened,
            Err(failure) => {
                drop(reservation);
                return Err(self.fail(failure));
            }
        };
        let DownloadTarget {
            writer: file,
            reader,
            guard,
        } = target;
        let Self {
            slot,
            partial: _,
            registration,
            resource_kind,
            raw_uri_path,
        } = self;
        let (settled, entry, status) =
            registration.start_download(reader, CachePath::clone(&guard), content_length, meta);
        let lease = Arc::new(DownloadWriteLease {
            guard,
            reservation,
            entry,
        });
        let writer = WriterLease(Arc::clone(&lease)).with_file(file);
        let download = DownloadBarrier {
            transfer: Transfer { slot, lease },
            status,
            resource_kind,
            raw_uri_path,
            bytes_until_ping: 0,
        };
        Ok((settled, download, writer, opened))
    }

    fn fail(self, failure: DownloadFailure) -> ReportedDownloadFailure {
        let reported = conclude(
            failure,
            self.registration.key().as_ref().as_ref(),
            Consequence::Respond,
        );
        self.end_setup().fail(&reported);
        reported
    }

    /// End the entry without a download: an upstream 304 confirmed the `cached`
    /// copy. Renews its freshness and its validators from `update`; joiners
    /// serve this very file under them, as the caller does.
    pub(crate) fn revalidated(
        self,
        conn_details: &ConnectionDetails,
        cached: RegularCacheFile,
        path: &CachePath,
        update: UpstreamMetadata,
    ) -> (Settled, RegularCacheFile, Arc<UpstreamMetadata>) {
        integrity::note_cached_index_touch(conn_details, &self.raw_uri_path, path);
        integrity::note_release_revalidated(conn_details, &self.raw_uri_path);
        let (meta, renewal) = cache_metadata::revalidate(conn_details.key(), &cached, path, update);
        renewal.record(conn_details);
        let (cached, shared) = cached.into_shared();
        let settled = self
            .end_setup()
            .revalidated(shared, path.clone(), Arc::clone(&meta));
        (settled, cached, meta)
    }

    /// End the entry without a download: the upstream answered with nothing
    /// to cache, or this proxy refused to fetch it. Joiners answer from
    /// `why` what the originator answered.
    pub(crate) fn decline(self, why: Declined) -> Settled {
        self.end_setup().decline(why)
    }

    /// Release the slot and the partial before the registration retires
    /// the entry and wakes the joiners.
    fn end_setup(self) -> Registration {
        drop(self.slot);
        drop(self.partial);
        self.registration
    }

    /// Read before the download starts, so it can decide up front which
    /// digest it will be verified against
    /// (`integrity::stream_hash_algo_for_download`) using the very string the
    /// verifier later derives its registry key from.
    #[cfg(feature = "splice")]
    #[must_use]
    pub(crate) fn raw_uri_path(&self) -> &str {
        &self.raw_uri_path
    }
}

impl fmt::Debug for InitBarrier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InitBarrier")
            .field("key", self.registration.key())
            .finish_non_exhaustive()
    }
}

/// Held while receiving bytes and while draining a failed download. Both
/// commit and salvage need the drained writer, with its upstream slot freed.
struct Transfer {
    /// Declared first: see [`UpstreamSlot`].
    slot: UpstreamSlot,
    lease: Arc<DownloadWriteLease>,
}

impl Transfer {
    fn key(&self) -> &CacheEntryKey {
        self.lease.entry.key()
    }

    fn drained(self, writer: WriterLease) -> DownloadWriteLease {
        drop(self.slot);
        writer.give_back(self.lease)
    }
}

/// Dropping a running download publishes `Cancelled` at once, however long a
/// blocking write keeps the lease.
#[must_use]
pub(crate) struct DownloadBarrier {
    /// Before the status: unless the cache writer still shares the lease,
    /// retire the entry before readers learn of the end and retry.
    transfer: Transfer,
    status: DownloadStatusWriter,
    resource_kind: ResourceKind,
    raw_uri_path: String,
    /// Zero initially so even a small download wakes readers on its first
    /// write. Only publishing the ping starts a new batch.
    bytes_until_ping: u64,
}

impl DownloadBarrier {
    /// Count received bytes. If a ping is due the caller first flushes
    /// any buffered bytes, then calls [`Self::ping`].
    #[must_use]
    pub(crate) fn ping_due(&mut self, bytes: u64) -> bool {
        self.bytes_until_ping = self.bytes_until_ping.saturating_sub(bytes);
        self.bytes_until_ping == 0
    }

    /// Wake the readers of the growing file. They read it on waking, so
    /// every byte counted so far must already be readable there.
    pub(crate) fn ping(&mut self) {
        const PING_BATCH_THRESHOLD: u64 = 1024 * 1024;

        self.status.ping();
        self.bytes_until_ping = PING_BATCH_THRESHOLD;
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
                let reported = conclude(failure, self.transfer.key().as_ref(), consequence);
                Err(FailedDownload {
                    transfer: self.transfer,
                    abort: self.status.failed(&reported),
                    reported,
                })
            }
        }
    }

    /// `writer` is this download's own, back from the drained cache writer.
    pub(crate) fn begin_rename(self, writer: WriterLease) -> RenameBarrier {
        let lease = self.transfer.drained(writer);
        let download = PendingCommit {
            lease,
            status: self.status.begin_verify(),
        };
        RenameBarrier {
            download,
            resource_kind: self.resource_kind,
            raw_uri_path: self.raw_uri_path,
        }
    }

    #[cfg(feature = "splice")]
    pub(crate) fn path(&self) -> &CachePath {
        &self.transfer.lease.guard
    }

    /// A reader of the growing file ([`DownloadStatusWriter::reader`]).
    pub(crate) fn status(&self) -> StatusReader {
        self.status.reader()
    }
}

impl fmt::Debug for DownloadBarrier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DownloadBarrier")
            .field("key", self.transfer.key())
            .finish_non_exhaustive()
    }
}

/// A download whose runner concluded a terminal failure. While `Draining`,
/// joiners get the cause and readers can still receive bytes. Dropping this
/// guard releases the upstream slot and ends the read with that same cause,
/// including on cancellation. The write lease keeps the registry entry and
/// the partial claim until the last write or sync finishes.
#[must_use = "dropping a failed download publishes its failure; salvage it first"]
pub(crate) struct FailedDownload {
    // Same drop order as DownloadBarrier. Only the failure can be published.
    transfer: Transfer,
    abort: PendingAbort,
    reported: ReportedDownloadFailure,
}

impl FailedDownload {
    pub(crate) fn failure(&self) -> &DownloadFailure {
        self.reported.failure()
    }

    /// Once the upstream exchange is closed, drain received bytes, release
    /// the slot, the unused quota and the readers, and only then sync a kept
    /// partial. A cache write failure skips salvage and leaves the prior sync
    /// marker in place.
    pub(crate) async fn salvage(
        self,
        drain: impl Future<Output = Result<(std::fs::File, WriterLease), DownloadFailure>>,
    ) -> ReportedDownloadFailure {
        if matches!(self.failure(), DownloadFailure::Cache(_)) {
            // Current writes lose their lease on error. Keep this order
            // even for a writer that passes its lease into the drain.
            drop(drain);
            return self.into_reported();
        }
        let (file, writer) = match drain.await {
            Ok(drained) => drained,
            Err(err) => {
                error!(
                    "Failed to salvage download {} from mirror {}; the next request will check the partial's last synced length:  {}",
                    self.transfer.key().cache_name,
                    self.transfer.key().mirror,
                    ErrorReport(&err)
                );
                return self.into_reported();
            }
        };
        let salvaged = self.transfer.drained(writer).salvage();
        // Until the sync ends, the entry keeps a retry off the partial.
        // Readers do not wait for that.
        drop(self.abort);
        if let Some(partial) = salvaged {
            partial.sync_for_resume(file);
        }
        self.reported
    }

    /// Publish the failure now and hand its proof on.
    pub(crate) fn into_reported(self) -> ReportedDownloadFailure {
        self.reported
    }
}

impl fmt::Debug for FailedDownload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FailedDownload")
            .field("key", self.transfer.key())
            .field("failure", self.failure())
            .finish_non_exhaustive()
    }
}

/// Dropped without a commit, it ends as `Cancelled` with its
/// [`PendingCommit`].
#[must_use]
pub(crate) struct RenameBarrier {
    download: PendingCommit,
    resource_kind: ResourceKind,
    raw_uri_path: String,
}

impl RenameBarrier {
    /// Verify the finished download file, rename it into the cache, publish
    /// `Finished` with its validators and retire the entry.
    ///
    /// All of it is one blocking job (`integrity::verify_and_rename`), which
    /// owns the [`PendingCommit`] and publishes whatever it reaches: the
    /// `fstat` that sizes the quota finalisation, verification, the `fsync`,
    /// then the `rename(2)` and `Finished`, or the rejection and unlink of a
    /// mismatching file ([`PendingCommit::reject_checksum`]), or
    /// `Aborted(Discarded)` for a failed read, flush or rename.
    ///
    /// Cancellation: once spawned, the job runs to completion, so a dropped
    /// `commit` future changes nothing about the outcome or what joiners
    /// see. A job the runtime never ran (shutdown) drops the download, which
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
            download,
            resource_kind,
            raw_uri_path,
        } = self;
        let plan = RenamePlan {
            dest_path,
            resource_kind,
            key: Arc::clone(download.key()),
            raw_uri_path,
        };
        integrity::verify_and_rename(&plan, finished, download).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        active_downloads::{
            AbortReason, ActiveDownloadStatus, ActiveDownloads, CANCELLED_DOWNLOAD, FilePhase,
            PublishedFile,
        },
        cache_layout::CacheLayout,
        cache_quota::CacheQuota,
        config::WireHost,
        deb_mirror::{Mirror, MirrorKind},
        metrics,
        partial_claim::{PartialClaim, is_claimed},
        test_support::{download_target, levels_during, probed_events_during},
    };
    use futures_util::FutureExt as _;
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

    #[tokio::test]
    async fn a_failed_download_turns_away_joiners_while_its_reader_waits_for_the_drain() {
        use crate::active_downloads::{Admission, JoinFailure, Serveable, await_serveable};
        use crate::transfer_error::{DeliveryFailure, UpstreamError};

        crate::test_support::install_runtime_details();
        let active = ActiveDownloads::new();
        let key = key("draining.deb");
        let details = details_for(&key);
        let (barrier, writer) = downloading(&active, &key).await;
        let served = await_serveable(barrier.status(), &details).await.unwrap();
        let Serveable::InProgress(mut growing) = served else {
            unreachable!("the worker is still downloading");
        };
        let before = metrics::DOWNLOADS_ABORTED_UPSTREAM.get();
        let failed = barrier
            .run(Consequence::Abandon, async |_barrier| {
                Err::<(), _>(UpstreamError::protocol("short body").into())
            })
            .await
            .unwrap_err();
        let expected = failed.reported.shared();
        let mut salvage = Box::pin(failed.salvage(std::future::pending()));
        assert!(salvage.as_mut().now_or_never().is_none());
        let Admission::Joiner { status } = active.register(key.as_ref()) else {
            unreachable!("the drain still holds the entry");
        };
        let joined = await_serveable(status, &details).now_or_never();
        assert!(matches!(joined, Some(Err(JoinFailure::Aborted(actual)))
            if Arc::ptr_eq(&actual, &expected)));
        assert!(growing.status.ended().is_none());
        assert!(matches!(
            growing.status.progress().now_or_never(),
            Some(None)
        ));
        assert!(growing.status.progress().now_or_never().is_none());
        assert_eq!(metrics::DOWNLOADS_ABORTED_UPSTREAM.get(), before);

        drop(writer);
        drop(salvage);
        assert!(matches!(growing.status.progress().now_or_never(),
            Some(Some(Err(DeliveryFailure::Download(actual))))
                if Arc::ptr_eq(&actual, &expected)));
        assert_eq!(metrics::DOWNLOADS_ABORTED_UPSTREAM.get(), before + 1);
        assert_eq!(active.upstream_slots(), 0);
        assert_eq!(active.len(), 0);
    }

    #[tokio::test]
    async fn cancellation_during_cleanup_preserves_the_worker_failure() {
        let active = ActiveDownloads::new();
        let key = key("failed-before-cleanup.deb");
        let (barrier, writer) = downloading(&active, &key).await;
        let status = barrier.status();
        let failed = barrier
            .run(Consequence::CloseConnection, async |_barrier| {
                Err::<(), _>(broken_pipe())
            })
            .await
            .unwrap_err();
        let expected = failed.reported.shared();
        let mut salvage = Box::pin(failed.salvage(std::future::pending()));
        assert!(salvage.as_mut().now_or_never().is_none());
        assert!(status.ended().is_none(), "received bytes can still land");
        assert_eq!(active.upstream_slots(), 1);
        drop(salvage);

        assert!(matches!(status.snapshot(),
            ActiveDownloadStatus::Aborted(AbortReason::Failed(actual))
                if Arc::ptr_eq(&actual, &expected)));
        assert_eq!(active.upstream_slots(), 0);
        assert!(active.is_registered(key.as_ref(), &status));
        drop(writer);
        assert_eq!(active.len(), 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dropping_a_worker_without_observed_failure_is_cancelled() {
        let active = ActiveDownloads::new();
        let key = key("cancelled-worker.deb");
        let (barrier, _) = downloading(&active, &key).await;
        let status = barrier.status();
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
            let status = barrier.status();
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
            let status = barrier.status();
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
            assert!(matches!(&status.snapshot(),
                ActiveDownloadStatus::Aborted(AbortReason::Failed(published))
                    if Arc::ptr_eq(published, &reported.shared())));
            assert!(is_claimed(&path));
            assert!(active.is_registered(key.as_ref(), &status));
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
            assert_eq!(quota.current_size(), accounted_size(received));
            assert_eq!(active.len(), 0);
            let retired = active.take_retirement().expect("the entry is retired");
            assert!(!retired.claimed_partials.contains(&path));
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
        // An abort is counted by its reason, so the status says none was;
        // `DOWNLOADS_ABORTED` itself is process-wide.
        assert!(matches!(
            &status.snapshot(),
            ActiveDownloadStatus::Aborted(AbortReason::Declined(_))
        ));
        assert!(metrics::DOWNLOADS_DECLINED.get() > declined);
        assert_eq!(active.len(), 0, "the declined entry is retired");
        let failure = await_serveable(status, &details).await.err();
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
        let failure = await_serveable(status, &details).await.err();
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

    /// Cleanup is exempt from these refusals, so a joining one is neither
    /// rejected nor counted: it is told to fetch the file itself. An answer
    /// about the resource holds for it as for any joiner.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_refusal_cleanup_is_exempt_from_does_not_bind_it_as_a_joiner() {
        use crate::active_downloads::await_serveable;
        use crate::client_info::ClientInfo;
        use crate::test_support::events_during;
        use crate::upstream_head::ResponseRejection;
        use futures_util::FutureExt as _;
        let active = ActiveDownloads::new();
        let key = key("cleanup-refused.deb");
        let details = details_for(&key);
        let cleanup = ConnectionDetails {
            client: ClientInfo::new_cleanup(),
            ..details_for(&key)
        };
        for (why, exempt) in [
            (THROTTLED, true),
            (Declined::QuotaExceeded, true),
            (Declined::RelayRefused, true),
            (Declined::Relay(http::StatusCode::NOT_FOUND), false),
            (
                Declined::Rejected(ResponseRejection::ZeroContentLength),
                false,
            ),
        ] {
            let status = decline(&active, &key, why);
            let mut joined = None;
            let events = events_during(|| {
                joined = await_serveable(status, &cleanup).now_or_never();
            });
            let failure = joined
                .expect("a retired entry answers at once")
                .err()
                .expect("a declined download serves nothing");
            assert_eq!(failure.exempts(&cleanup.client), exempt, "{failure:?}");
            assert!(!failure.exempts(&details.client), "{failure:?}");
            // The exempt branch returns ahead of the rejection counter, which
            // is process-wide and so cannot be compared here.
            assert_eq!(
                events
                    .iter()
                    .any(|(_, message)| message.contains("the exempt joining client")),
                exempt,
                "{events:?}"
            );
        }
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
    fn decline(active: &ActiveDownloads, key: &CacheEntryKey, why: Declined) -> StatusReader {
        let origination = active.originate_uncapped(key.as_ref());
        let status = origination.registration.reader();
        let barrier = InitBarrier::new(origination, &details_for(key), "/debian/pool/test.deb");
        let _settled = barrier.decline(why);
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
        let init = InitBarrier::new(
            active.originate_uncapped(key.as_ref()),
            &details,
            "/debian/pool/test.deb",
        );
        let meta = Arc::new(UpstreamMetadata::default());
        let (_settled, barrier, mut file, ()) = init
            .download(quota, length, meta, async |_partial| {
                Ok((download_target(guard), ()))
            })
            .await
            .expect("the file opens");
        let (_, writer) = file.take().unwrap();
        (barrier, writer)
    }

    #[tokio::test]
    async fn a_failed_write_reports_the_leased_path_and_disables_commit() {
        use std::io::Write as _;

        let partial = tempfile::NamedTempFile::new().unwrap();
        let path = CachePath::from(partial.path());
        let (guard, _) = crate::test_support::kept_partial(&path, &CacheQuota::new(0, None), 0);
        let active = ActiveDownloads::new();
        let (_barrier, lease) = downloading_into(&active, &key("readonly.deb"), guard).await;
        let mut target = lease.with_file(CacheFile::open_read_inline(&path).unwrap());
        let before = metrics::CACHE_IO_FAILURE.get();
        let error = target
            .write("write test partial", |mut file| file.write_all(b"body"))
            .await
            .expect_err("the descriptor is read-only");
        let report = ErrorReport(&error).to_string();
        assert!(report.contains(&path.to_string()), "{report}");
        assert!(target.take().is_err(), "a failed write cannot commit");
        assert_eq!(metrics::CACHE_IO_FAILURE.get(), before + 1);
    }

    #[tokio::test]
    async fn only_publishing_a_ping_starts_the_next_batch() {
        const MIB: u64 = 1024 * 1024;

        let active = ActiveDownloads::new();
        let (mut download, _writer) = downloading(&active, &key("ping.deb")).await;
        let mut reader = download.status();

        assert!(download.ping_due(1), "the first byte is unbatched");
        assert!(
            reader.progress().now_or_never().is_none(),
            "still buffering"
        );
        download.ping();
        assert!(matches!(reader.progress().now_or_never(), Some(None)));

        assert!(!download.ping_due(MIB - 1));
        assert!(download.ping_due(1));
        assert!(download.ping_due(1), "still due until published");
        assert!(reader.progress().now_or_never().is_none());
        download.ping();
        assert!(matches!(reader.progress().now_or_never(), Some(None)));
        assert!(!download.ping_due(MIB - 1), "a fresh batch");
    }

    fn broken_pipe() -> DownloadFailure {
        crate::transfer_error::InternalError::invalid("pipe", "broken").into()
    }

    /// Originate `key` with a kept partial at the returned path, and reserve
    /// the quota for it.
    async fn holding_partial(
        active: &ActiveDownloads,
        key: &CacheEntryKey,
    ) -> (InitBarrier, QuotaReservation, CachePath) {
        let details = details_for(key);
        let mut barrier = InitBarrier::new(
            active.originate_uncapped(key.as_ref()),
            &details,
            "/test.deb",
        );
        let guard = partial_guard();
        let path = CachePath::clone(&guard);
        barrier.partial = PartialDownload::Fresh(guard);
        let reservation = CacheQuota::new(0, None)
            .acquire(
                &details.client,
                ContentLength::Exact(crate::nonzero!(1024)),
                0,
                barrier.partial().reserved_partial(),
                &key.cache_name,
            )
            .await
            .expect("unlimited quota");
        (barrier, reservation, path)
    }

    /// [`PartialDownload::into_target`] without the file system.
    fn open_fresh(partial: PartialDownload) -> Result<DownloadTarget, DownloadFailure> {
        match partial {
            PartialDownload::Fresh(guard) => Ok(download_target(guard)),
            PartialDownload::Scratch | PartialDownload::Resumable(_) => Err(broken_pipe()),
        }
    }

    /// The next originator must neither be refused for the slot of the download
    /// it follows, nor find the partial it could resume still claimed.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_ended_download_frees_its_slot_and_partial_before_its_entry() {
        type End<B> = (&'static str, fn(B));

        let active = ActiveDownloads::new();
        let key = key("retried.deb");
        let assert_freed = |path: &CachePath, end: &str| {
            let retired = active.take_retirement().expect(end);
            assert_eq!(retired.upstream_slots, 0, "{end}");
            assert!(!retired.claimed_partials.contains(path), "{end}");
        };

        let init_ends: [End<InitBarrier>; 3] = [
            ("init dropped", drop),
            ("init declined", |barrier| {
                let _settled = barrier.decline(THROTTLED);
            }),
            ("init failed", |barrier| drop(barrier.fail(broken_pipe()))),
        ];
        for (name, end) in init_ends {
            let (barrier, reservation, path) = holding_partial(&active, &key).await;
            drop(reservation);
            assert!(is_claimed(&path), "{name}");
            end(barrier);
            assert_freed(&path, name);
        }

        let download_ends: [End<(DownloadBarrier, WriterLease)>; 2] = [
            ("download dropped", drop),
            ("commit dropped", |(barrier, writer)| {
                drop(barrier.begin_rename(writer));
            }),
        ];
        let length = ContentLength::Exact(crate::nonzero!(1024));
        let meta = Arc::new(UpstreamMetadata::default());
        for (name, end) in download_ends {
            let (barrier, reservation, path) = holding_partial(&active, &key).await;
            let (_settled, barrier, mut file, ()) = barrier
                .download(reservation, length, Arc::clone(&meta), async |partial| {
                    Ok((open_fresh(partial)?, ()))
                })
                .await
                .expect(name);
            assert!(is_claimed(&path), "{name}");
            let (_file, writer) = file.take().unwrap();
            end((barrier, writer));
            assert_freed(&path, name);
        }

        let (barrier, reservation, path) = holding_partial(&active, &key).await;
        let failed = barrier
            .download(reservation, length, Arc::clone(&meta), async |_partial| {
                Err::<(DownloadTarget, ()), _>(broken_pipe())
            })
            .await;
        assert!(failed.is_err());
        assert_freed(&path, "open failed");

        let (barrier, reservation, path) = holding_partial(&active, &key).await;
        let opening = barrier.download(reservation, length, meta, async |_partial| {
            std::future::pending::<Result<(DownloadTarget, ()), _>>().await
        });
        assert!(opening.now_or_never().is_none());
        assert_freed(&path, "open cancelled");
    }

    /// A step may own the upstream's body, whose connection the slot counts.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_failed_step_drops_what_it_owns_before_the_slot_is_freed() {
        struct Body<'a>(&'a ActiveDownloads, &'a parking_lot::Mutex<Vec<usize>>);
        impl Drop for Body<'_> {
            fn drop(&mut self) {
                self.1.lock().push(self.0.upstream_slots());
            }
        }

        let active = ActiveDownloads::new();
        let key = key("unopened.deb");
        let at_drop = parking_lot::Mutex::new(Vec::new());

        let body = Body(&active, &at_drop);
        let (barrier, reservation, _) = holding_partial(&active, &key).await;
        let length = ContentLength::Exact(crate::nonzero!(1024));
        let meta = Arc::new(UpstreamMetadata::default());
        let failed = barrier
            .download(reservation, length, meta, async |_partial| {
                Ok((open_fresh(PartialDownload::Scratch)?, body))
            })
            .await;
        assert!(failed.is_err());

        let body = Body(&active, &at_drop);
        let (barrier, ..) = holding_partial(&active, &key).await;
        let failed = barrier
            .run(async |_barrier| {
                open_fresh(PartialDownload::Scratch)?;
                Ok(body)
            })
            .await;
        assert!(failed.is_err());

        assert_eq!(*at_drop.lock(), [1, 1]);
        assert_eq!(active.upstream_slots(), 0);
    }

    /// Runs its closure when the progress channel wakes it, which the sender
    /// does from within its own send or drop.
    struct OnWake<F>(F);
    impl<F: Fn() + Send + Sync> std::task::Wake for OnWake<F> {
        fn wake(self: Arc<Self>) {
            (self.0)();
        }
    }

    /// Consume any pending progress, then record whether the download has
    /// ended and how many slots and entries remain when `end` wakes the reader.
    fn at_wake(
        active: &ActiveDownloads,
        mut status: StatusReader,
        end: impl FnOnce(),
    ) -> Vec<(bool, usize, usize)> {
        let seen = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let waker = std::task::Waker::from(Arc::new(OnWake({
            let (active, status) = (active.clone(), status.clone());
            let seen = Arc::clone(&seen);
            move || {
                let ended = status.ended().is_some();
                let state = (ended, active.upstream_slots(), active.len());
                seen.lock().push(state);
            }
        })));
        let mut progress = std::pin::pin!(async { while status.progress().await.is_none() {} });
        let mut context = std::task::Context::from_waker(&waker);
        assert!(progress.as_mut().poll(&mut context).is_pending());
        end();
        seen.lock().clone()
    }

    /// A skipped drain can still own the writer. Once a cache failure wakes
    /// the reader, a retry should be able to take the partial immediately.
    #[tokio::test]
    async fn a_skipped_drain_releases_its_writer_before_waking_readers() {
        let active = ActiveDownloads::new();
        let (barrier, writer) = downloading(&active, &key("skipped.deb")).await;
        let status = barrier.status();
        let failed = barrier
            .run(Consequence::Abandon, async |_barrier| {
                Err::<(), _>(CacheError::invalid("write", "failed").into())
            })
            .await
            .unwrap_err();
        let seen = at_wake(&active, status, || {
            let salvage =
                failed.salvage(async move { Ok((tempfile::tempfile().unwrap(), writer)) });
            assert!(salvage.now_or_never().is_some());
        });
        assert_eq!(seen, [(true, 0, 0)]);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_revalidation_retires_before_publishing_the_renewed_file() {
        use crate::test_support::{install_runtime_details, shared_cache_file};

        install_runtime_details();
        let active = ActiveDownloads::new();
        let key = key("confirmed.deb");
        let details = details_for(&key);
        let origination = active.originate_uncapped(key.as_ref());
        let status = origination.registration.reader();
        let barrier = InitBarrier::new(origination, &details, "/confirmed.deb");
        let path = CachePath::from("confirmed.deb");
        let file = shared_cache_file(b"cached");
        let cached = RegularCacheFile::shared(Arc::clone(&file), &path).unwrap();
        let update = UpstreamMetadata::from_upstream(Some("\"renewed\""), None);
        let seen = at_wake(&active, status.clone(), || {
            let (_settled, _, renewed) = barrier.revalidated(&details, cached, &path, update);
            assert!(matches!(status.snapshot(),
                ActiveDownloadStatus::File(PublishedFile { phase: FilePhase::Finished, file: published, path: name, meta })
                    if Arc::ptr_eq(&file, &published) && name == path && Arc::ptr_eq(&renewed, &meta)));
        });
        assert_eq!(seen, [(true, 0, 0)]);
    }

    /// Neither a reader's next request nor a joiner's may find the slot of the
    /// download whose end just woke it. Nor its entry, unless a write, a sync
    /// or the commit still needs it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_end_of_a_download_wakes_its_readers_once_it_can_be_retried() {
        type End = (&'static str, usize, fn(DownloadBarrier, WriterLease));

        let ends: [End; 3] = [
            ("commit begun", 1, |barrier, writer| {
                drop(barrier.begin_rename(writer));
            }),
            ("dropped during a write", 1, |barrier, _writer| {
                drop(barrier);
            }),
            ("dropped after a failed write", 0, |barrier, writer| {
                drop(writer);
                drop(barrier);
            }),
        ];
        let active = ActiveDownloads::new();
        let key = key("woken.deb");
        for (name, entries, end) in ends {
            let (barrier, writer) = downloading(&active, &key).await;
            let seen = at_wake(&active, barrier.status(), || end(barrier, writer));
            assert_eq!(seen, [(true, 0, entries)], "{name}");
        }

        let dir = tempfile::tempdir().unwrap();
        let scratch = partial_file::create_scratch_file(dir.path().join("InRelease").into(), None)
            .await
            .unwrap()
            .guard;
        for (name, entries, guard) in [("partial", 1, partial_guard()), ("scratch", 0, scratch)] {
            let (barrier, writer) = downloading_into(&active, &key, guard).await;
            let status = barrier.status();
            let failed = barrier
                .run(Consequence::Abandon, async |_barrier| {
                    Err::<(), _>(broken_pipe())
                })
                .await
                .unwrap_err();
            let file = tempfile::tempfile().unwrap();
            let seen = at_wake(&active, status, || {
                let salvage = failed.salvage(async { Ok((file, writer)) });
                assert!(salvage.now_or_never().is_some());
            });
            assert_eq!(seen, [(true, 0, entries)], "salvaged {name}");
            while active.len() > 0 {
                tokio::task::yield_now().await;
            }
        }

        let originate = || {
            let origination = active.originate_uncapped(key.as_ref());
            let status = origination.registration.reader();
            (origination, status)
        };
        let (origination, status) = originate();
        let seen = at_wake(&active, status, || drop(origination));
        assert_eq!(seen, [(true, 0, 0)], "never driven");

        let (origination, status) = originate();
        let barrier = InitBarrier::new(origination, &details_for(&key), "/test.deb");
        let seen = at_wake(&active, status, || {
            let _settled = barrier.decline(THROTTLED);
        });
        assert_eq!(seen, [(true, 0, 0)], "declined");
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
        let status = barrier.status();

        drop(barrier);
        assert!(matches!(
            status.snapshot(),
            ActiveDownloadStatus::Aborted(_)
        ));
        assert_eq!(active.upstream_slots(), 0, "the upstream slot is released");
        assert!(
            active.is_registered(key.as_ref(), &status),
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
        let status = barrier.status();

        let rename = barrier.begin_rename(writer);
        assert!(matches!(
            status.snapshot(),
            ActiveDownloadStatus::File(PublishedFile {
                phase: FilePhase::Verifying,
                ..
            })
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
        let mut status = barrier.status();
        let rename = barrier.begin_rename(writer);
        // Consume the wake for Verifying so the next one is cancellation.
        assert!(matches!(
            status.progress().now_or_never(),
            Some(Some(Ok(())))
        ));
        let cancelled = metrics::DOWNLOADS_ABORTED_CANCELLED.get();

        let seen = at_wake(&active, status.clone(), || drop(rename));

        assert_eq!(seen, [(true, 0, 0)], "retire before waking readers");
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

    fn is_cancelled(status: &StatusReader) -> bool {
        matches!(status.snapshot(), ActiveDownloadStatus::Aborted(AbortReason::Failed(failure))
            if Arc::ptr_eq(&failure, &CANCELLED_DOWNLOAD))
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_checksum_verdict_reports_its_throttle_once_the_entry_is_retired() {
        let active = ActiveDownloads::new();
        let key = key("rejected.deb");
        let (barrier, writer) = downloading(&active, &key).await;
        let status = barrier.status();
        let RenameBarrier { download, .. } = barrier.begin_rename(writer);
        let minute = std::time::Duration::from_secs(60);
        let throttle = VerifyThrottle::new(minute, minute);

        let probe = move || {
            let rejected = matches!(
                status.snapshot(),
                ActiveDownloadStatus::Aborted(AbortReason::Discarded(
                    DiscardReason::ChecksumMismatch
                ))
            );
            (rejected, active.len())
        };
        let events = probed_events_during(probe, || download.reject_checksum_with(&throttle));

        let at = |line: &str| {
            events
                .iter()
                .find(|(_, message, _)| message.starts_with(line))
                .map(|(_, _, state)| *state)
        };
        assert_eq!(
            at("Checksum mismatch for "),
            Some((true, 1)),
            "published before the entry is retired: {events:?}"
        );
        assert_eq!(
            at("Throttling downloads of "),
            Some((true, 0)),
            "reported once the entry is retired: {events:?}"
        );
        assert!(throttle.check(key.as_ref()).is_some(), "throttle armed");
    }

    /// A commit that could verify nothing against a digest, up to its
    /// spawned-but-unpolled future, for the two cancellation tests below.
    struct CommitFixture {
        quota: CacheQuota,
        dir: tempfile::TempDir,
        partial: CachePath,
        destination: CachePath,
        active: ActiveDownloads,
        status: StatusReader,
        rename: RenameBarrier,
        finished: integrity::FinishedCacheFile,
    }

    async fn commit_fixture() -> CommitFixture {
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
        let status = barrier.status();
        CommitFixture {
            quota,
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
            let CommitFixture {
                quota: _,
                dir: _dir,
                partial,
                destination,
                active,
                status,
                rename,
                finished,
            } = commit_fixture().await;
            let key = Arc::clone(rename.download.key());
            let replaced = Arc::new(UpstreamMetadata::from_upstream(
                Some("\"previous-version\""),
                None,
            ));
            cache_metadata::store().set(&key.as_ref().as_ref(), Arc::clone(&replaced));
            let aborted = metrics::DOWNLOADS_ABORTED.get();
            let resume = pause_blocking_pool(&runtime);
            let mut commit = Box::pin(rename.commit(finished, destination.clone()));
            assert!(commit.as_mut().now_or_never().is_none());
            drop(commit);
            assert!(matches!(
                status.snapshot(),
                ActiveDownloadStatus::File(PublishedFile { phase: FilePhase::Verifying, .. })
            ));
            assert!(
                active.is_registered(key.as_ref().as_ref(), &status),
                "cancellation cannot admit a writer before the queued rename"
            );
            resume.send(()).unwrap();
            // The sole blocking worker runs this after the commit job.
            tokio::task::spawn_blocking(|| ()).await.unwrap();

            assert!(
                matches!(status.snapshot(), ActiveDownloadStatus::File(PublishedFile { phase: FilePhase::Finished, path, .. })
                    if path == destination),
                "{:?}",
                status.snapshot()
            );
            assert_eq!(std::fs::read(&destination).unwrap(), b"the package");
            assert!(!partial.exists());
            assert_eq!(active.len(), 0);
            assert_eq!(metrics::DOWNLOADS_ABORTED.get(), aborted);
            assert_eq!(
                Arc::strong_count(&replaced),
                1,
                "the previous version's validators are forgotten"
            );
        });
    }

    /// Until they are gone, a request that names the old version is told that
    /// the new file is still the one it has.
    #[test]
    fn a_commit_drops_the_old_validators_before_it_waits_for_a_lock() {
        crate::test_support::install_runtime_details();
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let CommitFixture {
            quota,
            dir: _dir,
            partial: _,
            destination,
            active: _,
            status,
            rename,
            finished,
        } = runtime.block_on(commit_fixture());
        let key = Arc::clone(rename.download.key());
        let replaced = Arc::new(UpstreamMetadata::default());
        cache_metadata::store().set(&key.as_ref().as_ref(), Arc::clone(&replaced));

        let locks = (quota.hold(), integrity::hold_ingest_ledger());
        let commit = runtime.spawn(rename.commit(finished, destination));
        let forgotten = async {
            while Arc::strong_count(&replaced) > 1 {
                tokio::time::sleep(std::time::Duration::from_millis(1)).await;
            }
        };
        runtime
            .block_on(async {
                tokio::time::timeout(std::time::Duration::from_secs(5), forgotten).await
            })
            .expect("the old validators are dropped");
        assert!(matches!(
            status.snapshot(),
            ActiveDownloadStatus::File(PublishedFile {
                phase: FilePhase::Verifying,
                ..
            })
        ));
        drop(locks);
        runtime.block_on(commit).unwrap().unwrap();
    }

    /// A file whose data could not be flushed never gets a cache name, and
    /// is not kept for a resume either. A pipe stands in for the failing
    /// disk: `fsync(2)` refuses it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_download_that_cannot_be_flushed_is_not_committed() {
        crate::test_support::install_runtime_details();
        let CommitFixture {
            quota: _,
            dir: _dir,
            partial,
            destination,
            active,
            status,
            rename,
            finished: _,
        } = commit_fixture().await;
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
            ActiveDownloadStatus::Aborted(AbortReason::Discarded(DiscardReason::Cache))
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
        let CommitFixture {
            quota: _,
            dir: _dir,
            partial,
            destination,
            active,
            status,
            rename,
            finished,
        } = commit_fixture().await;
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
            ActiveDownloadStatus::Aborted(AbortReason::Discarded(DiscardReason::Cache))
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
    /// [`PendingCommit`] does when the job is dropped, and releases the partial
    /// before it retires the entry.
    #[test]
    fn a_commit_job_that_never_ran_ends_cancelled() {
        use crate::test_support::{install_runtime_details, shut_down_runtime};
        use futures_util::FutureExt as _;

        install_runtime_details();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let CommitFixture {
            quota: _,
            dir: _dir,
            partial,
            destination,
            active,
            status,
            rename,
            finished,
        } = runtime.block_on(commit_fixture());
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
        let retired = active.take_retirement().expect("the entry is retired");
        assert!(!retired.claimed_partials.contains(&partial));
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
                ActiveDownloadStatus::Aborted(AbortReason::Discarded(
                    DiscardReason::ChecksumMismatch
                ))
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
            let status = barrier.status();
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
    async fn barrier_transitions_share_the_key_of_the_entry() {
        use crate::cache_quota::CacheQuota;

        let active = ActiveDownloads::new();
        let key = key("shared-key.deb");
        let details = details_for(&key);
        let init = InitBarrier::new(
            active.originate_uncapped(key.as_ref()),
            &details,
            "/test.deb",
        );
        let identity = Arc::clone(init.registration.key());
        let length = ContentLength::Exact(std::num::NonZero::new(1024).unwrap());
        let quota = CacheQuota::new(0, None)
            .acquire(&details.client, length, 0, None, &key.cache_name)
            .await
            .expect("unlimited quota");
        let meta = Arc::new(UpstreamMetadata::default());
        let (_settled, download, mut file, ()) = init
            .download(quota, length, meta, async |_partial| {
                Ok((download_target(partial_guard()), ()))
            })
            .await
            .expect("the file opens");
        let (_, writer) = file.take().unwrap();
        let rename = download.begin_rename(writer);
        assert!(Arc::ptr_eq(&identity, rename.download.key()));
        drop(rename);
        assert_eq!(active.len(), 0);
        assert_eq!(active.upstream_slots(), 0);
        assert_eq!(Arc::strong_count(&identity), 1);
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
