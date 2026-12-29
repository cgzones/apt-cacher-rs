//! The barrier chain every download is registered, driven and finished
//! through, shared by all backends.
//!
//! Each transition consumes the previous guard. The two backends use the
//! same sequence and cannot advance a download after it fails.
//!
//! - [Setup](InitBarrier) can revalidate a cached file, decline the fetch
//!   or [reserve](InitBarrier::reserve) space for the whole download.
//!   The originator gets a [proof](Settled) when it answers or starts a
//!   transfer. Failed steps publish their cause. An unexplained drop
//!   publishes `Cancelled`.
//! - [Opening the file](ReservedDownload::download) ties the partial, quota
//!   and validators to the registered key. An open job that outlives its
//!   caller still holds the entry and quota.
//! - [Transfer](DownloadBarrier) wakes readers after writes. On failure,
//!   [`FailedDownload`] turns away new joiners, drains received bytes and
//!   then ends existing deliveries. A cache write failure skips salvage.
//! - [Verification](DownloadBarrier::begin_rename) takes back the
//!   [drained file](DrainedFile). The descriptor, digest and write lease
//!   travel together from the last write through the commit job.
//! - [Commit](RenameBarrier) is the only way a transfer finishes.
//!   The blocking job owns the [outcome](PendingCommit), publishes the
//!   terminal status and updates the verification throttle. Cancelling
//!   the wait for that job leaves it in charge.
//!
//! Release the upstream slot before publishing the end of the transfer.
//! Release the partial claim before retiring the entry so a retry can
//! resume it. Retire the entry before waking readers to retry unless an
//! open, write, sync or commit still needs the file.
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

use tracing::{error, info, trace, warn};

use crate::{
    active_downloads::{
        CommitStatusWriter, Declined, DiscardReason, DownloadStatusWriter, EntryGuard, Origination,
        PendingAbort, Registration, Settled, StatusReader, UpstreamSlot,
    },
    cache_layout::{CacheEntryKey, CacheEntryKeyRef, CachedFlavor, ConnectionDetails},
    cache_metadata::{self, UpstreamMetadata},
    cache_paths::CachePath,
    cache_quota::{CacheQuota, QuotaExceeded, QuotaReservation},
    client_info::ClientInfo,
    error::ErrorReport,
    fs_open::{CacheFile, RegularCacheFile},
    global_cache_quota, global_verify_throttle,
    humanfmt::HumanFmt,
    index_parser::StreamedDigest,
    integrity::{self, CommitError, DownloadResource},
    mirror_health::{self, MirrorFault},
    partial_file::{self, DownloadPath, DownloadTarget, PartialDownload, ResumeLog, TargetSetup},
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

/// Keep the step and its barrier in one future, in drop order. A step
/// can own the upstream body or the cache writer. Drop it before the
/// barrier releases its slot and wakes readers, even if nobody ever polls
/// the future. Return the result before the barrier for the same reason
/// if the caller drops the whole completed step.
async fn run_step<B, T, E>(
    (step, mut barrier): (impl AsyncFnOnce(&mut B) -> Result<T, DownloadFailure>, B),
    fail: impl FnOnce(B, DownloadFailure) -> E,
) -> Result<(T, B), E> {
    match step(&mut barrier).await {
        Ok(result) => Ok((result, barrier)),
        Err(failure) => Err(fail(barrier, failure)),
    }
}

/// What a download holds until nothing touches its file any more: the claim on
/// the partial, the quota reservation and the registry entry. The cache writer
/// shares the lease with the barrier ([`LeasedFile`]). A failed download
/// stays registered until the writer stops touching the partial, even if
/// the barrier has already ended the delivery.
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

/// The only way a backend can hand the file back for commit or salvage.
/// A failed or cancelled write cannot yield one. The lease identifies the
/// download that wrote these bytes and travels with the descriptor.
#[must_use]
pub(crate) struct DrainedFile {
    file: std::fs::File,
    digest: Option<StreamedDigest>,
    lease: Arc<DownloadWriteLease>,
}

#[cfg(all(test, feature = "splice"))]
impl DrainedFile {
    pub(crate) fn into_digest(self) -> Option<StreamedDigest> {
        self.digest
    }
}

/// The descriptor and its lease move into each blocking write together.
/// Only a successful write returns them. Cancelling the await leaves the
/// writer unable to append or commit, while rollback waits for the job.
pub(crate) struct LeasedFile {
    target: Option<(CacheFile, Arc<DownloadWriteLease>)>,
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

    /// Hand back the descriptor once the backend has flushed its last
    /// batch. No more writes or drains can follow.
    pub(crate) fn drain(self, digest: Option<StreamedDigest>) -> Result<DrainedFile, CacheError> {
        let (file, lease) = self.target.ok_or_else(Self::unfinished_write)?;
        Ok(DrainedFile {
            file: file.into_std(),
            digest,
            lease,
        })
    }

    #[cfg(all(test, feature = "splice"))]
    pub(crate) fn downgrade(&self) -> std::sync::Weak<DownloadWriteLease> {
        Arc::downgrade(&self.target.as_ref().expect("writer holds its lease").1)
    }

    pub(crate) async fn write<T: Send + 'static>(
        &mut self,
        operation: &'static str,
        write: impl FnOnce(&std::fs::File) -> std::io::Result<T> + Send + 'static,
    ) -> Result<T, CacheError> {
        let (file, lease) = self.target.take().ok_or_else(Self::unfinished_write)?;
        let (file, lease, result) = tokio::task::spawn_blocking(move || {
            let file = file.into_std();
            let result = write(&file);
            (CacheFile::from(file), lease, result)
        })
        .await
        .map_err(|err| CacheError::io("run download cache write", std::io::Error::other(err)))?;
        // A cancelled caller never sees this error. The download has
        // already failed, and rollback measures the bytes that landed.
        let value = result.map_err(|err| CacheError::counted_io(operation, &lease.guard, err))?;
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
    file: std::fs::File,
    digest: Option<StreamedDigest>,
    lease: DownloadWriteLease,
    status: CommitStatusWriter,
}

impl PendingCommit {
    /// The original writer, now exclusively held by the commit job.
    pub(crate) const fn file(&self) -> &std::fs::File {
        &self.file
    }

    /// Only a writer that hashed the entire file can supply a digest.
    pub(crate) fn take_digest(&mut self) -> Option<StreamedDigest> {
        self.digest.take()
    }

    pub(crate) const fn path(&self) -> &DownloadPath {
        &self.lease.guard
    }

    pub(crate) fn key(&self) -> &Arc<CacheEntryKey> {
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
    resource: DownloadResource,
}

impl InitBarrier {
    /// `raw_uri_path` is the client's request path exactly as received
    /// (pre-normalisation, and for the splice backend pre-redirect and
    /// query-stripped) - both backends must agree, or registry keys diverge.
    pub(crate) fn new(origination: Origination, raw_uri_path: &str) -> Self {
        let Origination {
            slot,
            registration,
            resource_kind,
        } = origination;
        Self {
            slot,
            partial: PartialDownload::Scratch(resource_kind.cached_flavor()),
            registration,
            resource: DownloadResource {
                kind: resource_kind,
                raw_uri_path: raw_uri_path.to_owned(),
            },
        }
    }

    /// Drive one fallible step of registered-download setup, handing the
    /// barrier back for the next step. A failure is concluded and published
    /// before this returns, and consumes the barrier.
    pub(crate) fn run<T>(
        self,
        step: impl AsyncFnOnce(&mut Self) -> Result<T, DownloadFailure>,
    ) -> impl Future<Output = Result<(T, Self), ReportedDownloadFailure>> {
        run_step((step, self), Self::fail)
    }

    /// Only a permanent download can claim a partial. Keep any existing
    /// claim when the caller inspects it again.
    pub(crate) async fn prepare_partial(
        &mut self,
        speaker: ResumeLog,
    ) -> Result<&mut PartialDownload, CacheError> {
        if matches!(
            self.partial,
            PartialDownload::Scratch(CachedFlavor::Permanent)
        ) {
            self.partial =
                partial_file::prepare_partial_resume(&self.registration, speaker).await?;
        }
        Ok(&mut self.partial)
    }

    /// Bytes already present and still valid after any upstream retry.
    #[must_use]
    pub(crate) fn resume_offset(&self) -> u64 {
        self.partial.offset()
    }

    /// Reserve the total size, including a resumed prefix. On refusal,
    /// settle the entry and return the same answer the joiners receive.
    pub(crate) async fn reserve(
        self,
        client: &ClientInfo,
        total: ContentLength,
        prev_file_size: u64,
    ) -> Result<ReservedDownload, (Settled, Declined)> {
        self.reserve_from(global_cache_quota(), client, total, prev_file_size)
            .await
    }

    async fn reserve_from(
        self,
        quota: &CacheQuota,
        client: &ClientInfo,
        total: ContentLength,
        prev_file_size: u64,
    ) -> Result<ReservedDownload, (Settled, Declined)> {
        let cache_name = &self.registration.key().cache_name;
        let partial = self.partial.reserved_partial();
        match quota
            .acquire(client, total, prev_file_size, partial, cache_name)
            .await
        {
            Ok(reservation) => Ok(ReservedDownload::new(self, reservation, total)),
            Err(QuotaExceeded) => Err(self.decline(Declined::QuotaExceeded)),
        }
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
        integrity::note_cached_index_touch(conn_details, &self.resource.raw_uri_path, path);
        integrity::note_release_revalidated(conn_details, &self.resource.raw_uri_path);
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
    pub(crate) fn decline(self, why: Declined) -> (Settled, Declined) {
        (self.end_setup().decline(why), why)
    }

    /// Release the slot and the partial before the registration retires
    /// the entry and wakes the joiners.
    fn end_setup(self) -> Registration {
        drop(self.slot);
        drop(self.partial);
        self.registration
    }

    /// Select a streaming digest using the same key and request as commit.
    #[cfg(feature = "splice")]
    #[must_use]
    pub(crate) fn stream_hash_algo(&self) -> Option<crate::index_parser::HashAlgo> {
        self.resource.stream_hash_algo(self.registration.key())
    }
}

impl fmt::Debug for InitBarrier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InitBarrier")
            .field("key", self.registration.key())
            .finish_non_exhaustive()
    }
}

/// Keep the total and its reservation with the partial they account for.
/// The reservation can also hold a partial claim, so drop it before the
/// init barrier retires the entry.
#[must_use]
pub(crate) struct ReservedDownload {
    reservation: Arc<QuotaReservation>,
    init: InitBarrier,
    total: ContentLength,
}

/// The backend's inspection result can include the upstream body.
/// Drop it and the writer before the barrier releases its slot and wakes
/// readers if the caller abandons this whole result.
#[must_use]
pub(crate) struct StartedDownload<T> {
    pub(crate) settled: Settled,
    pub(crate) inspected: T,
    pub(crate) writer: LeasedFile,
    pub(crate) barrier: DownloadBarrier,
}

impl ReservedDownload {
    fn new(init: InitBarrier, reservation: QuotaReservation, total: ContentLength) -> Self {
        Self {
            reservation: Arc::new(reservation),
            init,
            total,
        }
    }

    /// Tests with an already open file supply its existing reservation.
    #[cfg(test)]
    pub(crate) fn for_test(
        init: InitBarrier,
        reservation: QuotaReservation,
        total: ContentLength,
        target: DownloadTarget,
    ) -> (DownloadBarrier, LeasedFile) {
        let reserved = Self::new(init, reservation, total);
        let started = reserved.start(target, Arc::default(), ());
        (started.barrier, started.writer)
    }

    /// Open the registered file and settle its validators once for both
    /// the file and its joiners. Let the backend inspect it before publishing
    /// it. Hyper hands the upstream body to `inspect` so even an open that
    /// fails or is cancelled drops the body before releasing the slot.
    pub(crate) fn download<T>(
        self,
        upstream: UpstreamMetadata,
        inspect: impl FnOnce(&DownloadTarget, &UpstreamMetadata) -> Result<T, DownloadFailure>,
    ) -> impl Future<Output = Result<StartedDownload<T>, ReportedDownloadFailure>> {
        let open = async move |reserved: &mut Self| {
            let partial = reserved.init.partial.take();
            let metadata = partial.target_metadata(upstream, reserved.total);
            let validators = Arc::clone(&metadata.validators);
            let setup = TargetSetup {
                metadata,
                reservation: Arc::clone(&reserved.reservation),
                entry: reserved.init.registration.hold_entry(),
            };
            let filename = std::path::Path::new(&reserved.init.registration.key().cache_name);
            assert!(
                filename.is_relative(),
                "path construction must not contain absolute components"
            );
            let target = partial.into_target(filename, Some(setup)).await?;
            let inspected = inspect(&target, &validators)?;
            Ok((target, validators, inspected))
        };
        let opening = run_step((open, self), Self::fail);
        async move {
            let ((target, validators, inspected), reserved) = opening.await?;
            Ok(reserved.start(target, validators, inspected))
        }
    }

    fn fail(self, failure: DownloadFailure) -> ReportedDownloadFailure {
        drop(self.reservation);
        self.init.fail(failure)
    }

    fn start<T>(
        self,
        target: DownloadTarget,
        validators: Arc<UpstreamMetadata>,
        inspected: T,
    ) -> StartedDownload<T> {
        let DownloadTarget {
            writer: file,
            reader,
            guard,
        } = target;
        let reservation =
            Arc::into_inner(self.reservation).expect("the file open returned its reservation");
        let (settled, entry, status) = self.init.registration.start_download(
            reader,
            CachePath::clone(&guard),
            self.total,
            validators,
        );
        let lease = Arc::new(DownloadWriteLease {
            guard,
            reservation,
            entry,
        });
        let writer = LeasedFile {
            target: Some((file, Arc::clone(&lease))),
        };
        let download = DownloadBarrier {
            transfer: Transfer {
                slot: self.init.slot,
                lease,
            },
            status,
            resource: self.init.resource,
            bytes_until_ping: 0,
        };
        StartedDownload {
            settled,
            inspected,
            writer,
            barrier: download,
        }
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

    /// Only the writer and the barrier hold this lease. The types cannot
    /// distinguish writers of different downloads, so check their identity
    /// before giving the barrier exclusive access to the partial.
    fn drained(self, writer: Arc<DownloadWriteLease>) -> DownloadWriteLease {
        drop(self.slot);
        assert!(
            Arc::ptr_eq(&writer, &self.lease),
            "a writer lease goes back to its own download"
        );
        drop(writer);
        Arc::into_inner(self.lease).expect("a download has one writer lease")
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
    resource: DownloadResource,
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
    pub(crate) fn run<T>(
        self,
        consequence: Consequence,
        worker: impl AsyncFnOnce(&mut Self) -> Result<T, DownloadFailure>,
    ) -> impl Future<Output = Result<(T, Self), FailedDownload>> {
        run_step((worker, self), move |barrier, failure| {
            let reported = conclude(failure, barrier.transfer.key().as_ref(), consequence);
            FailedDownload {
                transfer: barrier.transfer,
                abort: barrier.status.failed(&reported),
                reported,
            }
        })
    }

    /// The last batch can still fail. Keep the upstream slot and the file
    /// in `Download` until the writer has returned its descriptor and lease.
    /// A failed final write has nothing left to salvage.
    pub(crate) fn begin_rename(
        self,
        drain: impl Future<Output = Result<DrainedFile, DownloadFailure>>,
    ) -> impl Future<Output = Result<RenameBarrier, ReportedDownloadFailure>> {
        let finishing = self.run(Consequence::Abandon, async |_barrier| drain.await);
        async move {
            let (drained, barrier) = finishing.await.map_err(FailedDownload::into_reported)?;
            Ok(barrier.into_rename(drained))
        }
    }

    fn into_rename(self, drained: DrainedFile) -> RenameBarrier {
        let download = PendingCommit {
            file: drained.file,
            digest: drained.digest,
            lease: self.transfer.drained(drained.lease),
            status: self.status.begin_verify(),
        };
        RenameBarrier {
            download,
            resource: self.resource,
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
    pub(crate) fn salvage(
        self,
        drain: impl Future<Output = Result<DrainedFile, DownloadFailure>>,
    ) -> impl Future<Output = ReportedDownloadFailure> {
        // As in run_step, an unpolled drain must give up its writer first.
        let pending = (drain, self);
        async move {
            let (drain, failed) = pending;
            if matches!(failed.failure(), DownloadFailure::Cache(_)) {
                // Current writes lose their lease on error. Keep this order
                // even for a writer that passes its lease into the drain.
                drop(drain);
                return failed.into_reported();
            }
            let drained = match drain.await {
                Ok(drained) => drained,
                Err(err) => {
                    error!(
                        "Failed to salvage download {} from mirror {}; the next request will check the partial's last synced length:  {}",
                        failed.transfer.key().cache_name,
                        failed.transfer.key().mirror,
                        ErrorReport(&err)
                    );
                    return failed.into_reported();
                }
            };
            let salvaged = failed.transfer.drained(drained.lease).salvage();
            // Until the sync ends, the entry keeps a retry off the partial.
            // Readers do not wait for that.
            drop(failed.abort);
            if let Some(partial) = salvaged {
                partial.sync_for_resume(drained.file);
            }
            failed.reported
        }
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
    resource: DownloadResource,
}

impl RenameBarrier {
    /// Run the same [commit](Self::commit_with) without inspecting the path.
    #[cfg(any(feature = "splice", test))]
    pub(crate) fn commit(self) -> impl Future<Output = Result<(), CommitError>> {
        self.commit_with(|_| {})
    }

    /// Verify the finished download file, rename it into the cache, publish
    /// `Finished` with its validators and retire the entry. The caller can
    /// inspect the destination for diagnostics before the job starts.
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
    /// Success defuses the path guard. A checksum mismatch or a failed flush
    /// unlinks the file. A transient verify or rename failure leaves a partial
    /// for resumption. The job logs and counts every failure.
    pub(crate) fn commit_with(
        self,
        inspect: impl FnOnce(&CachePath),
    ) -> impl Future<Output = Result<(), CommitError>> {
        let key: &CacheEntryKey = self.download.key();
        let path = key.as_ref().cache_file_path();
        inspect(&path);
        integrity::verify_and_rename(self.resource, path, self.download)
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
        cache_layout::{CacheLayout, ResourceKind},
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
                "debian".into(),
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
        let Admission::Joiner { status } = active.register(&details) else {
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
                    Ok(writer)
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
            let target = DownloadTarget::new(file, guard).unwrap();
            let (active, barrier, mut writer) =
                download_barrier(&details, target, &quota, Some(reserved)).await;
            assert_eq!(quota.current_size(), 1024 * 1024);
            writer
                .write("write test partial", move |mut file| {
                    file.write_all(appended)
                })
                .await
                .unwrap();
            let status = barrier.status();
            let failed = barrier
                .run(Consequence::Abandon, async |_barrier| {
                    Err::<(), DownloadFailure>(UpstreamError::protocol("short body").into())
                })
                .await
                .unwrap_err();

            let resume = pause_blocking_pool(&runtime);
            let reported = failed
                .salvage(async { Ok(writer.drain(None)?) })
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
        let origination = active.originate(&details_for(key));
        let status = origination.registration.reader();
        let barrier = InitBarrier::new(origination, "/debian/pool/test.deb");
        let (_settled, _) = barrier.decline(why);
        status
    }

    async fn downloading(
        active: &ActiveDownloads,
        key: &CacheEntryKey,
    ) -> (DownloadBarrier, DrainedFile) {
        downloading_into(active, key, partial_guard()).await
    }

    async fn downloading_into(
        active: &ActiveDownloads,
        key: &CacheEntryKey,
        guard: DownloadPath,
    ) -> (DownloadBarrier, DrainedFile) {
        let details = details_for(key);
        let length = ContentLength::Exact(std::num::NonZero::new(1024).unwrap());
        let init = InitBarrier::new(active.originate(&details), "/debian/pool/test.deb");
        let started = init
            .reserve_from(&CacheQuota::new(0, None), &details.client, length, 0)
            .await
            .expect("unlimited quota")
            .start(download_target(guard), Arc::default(), ());
        let writer = started.writer.drain(None).unwrap();
        (started.barrier, writer)
    }

    #[tokio::test]
    async fn a_failed_write_reports_the_leased_path_and_disables_commit() {
        use std::io::Write as _;

        let partial = tempfile::NamedTempFile::new().unwrap();
        let path = CachePath::from(partial.path());
        let quota = CacheQuota::new(0, None);
        let (guard, reserved) = crate::test_support::kept_partial(&path, &quota, 0);
        let readonly = DownloadTarget::new(std::fs::File::open(&path).unwrap(), guard).unwrap();
        let (active, barrier, mut target) = crate::test_support::download_barrier(
            &details_for(&key("readonly.deb")),
            readonly,
            &quota,
            Some(reserved),
        )
        .await;
        let before = metrics::CACHE_IO_FAILURE.get();
        let status = barrier.status();
        let failure = barrier
            .begin_rename(async move {
                let error = target
                    .write("write test partial", |mut file| file.write_all(b"body"))
                    .await
                    .expect_err("the descriptor is read-only");
                assert!(target.drain(None).is_err(), "a failed write cannot commit");
                Err(error.into())
            })
            .await
            .err()
            .expect("the last write failed");
        let report = ErrorReport(failure.failure()).to_string();
        assert!(report.contains(&path.to_string()), "{report}");
        assert!(matches!(status.snapshot(),
            ActiveDownloadStatus::Aborted(AbortReason::Failed(actual))
                if Arc::ptr_eq(&actual, &failure.shared())));
        assert_eq!(metrics::CACHE_IO_FAILURE.get(), before + 1);
        assert_eq!((active.len(), active.upstream_slots()), (0, 0));
    }

    #[test]
    fn verification_waits_for_the_last_write_and_keeps_its_descriptor() {
        use crate::test_support::{download_barrier, kept_partial, pause_blocking_pool};
        use std::{io::Write as _, os::unix::fs::MetadataExt as _};

        let runtime = tokio::runtime::Builder::new_current_thread()
            .max_blocking_threads(1)
            .build()
            .unwrap();
        runtime.block_on(async {
            let partial = tempfile::NamedTempFile::new().unwrap();
            let path = CachePath::from(partial.path());
            let quota = CacheQuota::new(0, None);
            let (guard, reserved) = kept_partial(&path, &quota, 0);
            let file = partial.reopen().unwrap();
            let inode = file.metadata().unwrap().ino();
            let target = DownloadTarget::new(file, guard).unwrap();
            let details = details_for(&key("last-write.deb"));
            let (active, barrier, mut writer) =
                download_barrier(&details, target, &quota, Some(reserved)).await;
            let mut reader = barrier.status();
            let resume = pause_blocking_pool(&runtime);
            let mut rename = Box::pin(barrier.begin_rename(async move {
                writer
                    .write("write test partial", |mut file| file.write_all(b"tail"))
                    .await?;
                Ok(writer.drain(None)?)
            }));
            assert!(rename.as_mut().now_or_never().is_none());
            assert!(reader.progress().now_or_never().is_none());
            assert_eq!(active.upstream_slots(), 1);
            assert!(is_claimed(&path));
            resume.send(()).unwrap();

            let rename = rename.await.unwrap();
            let meta = rename.download.file().metadata().unwrap();
            assert_eq!((meta.ino(), meta.len()), (inode, 4));
            assert!(matches!(
                reader.progress().now_or_never(),
                Some(Some(Ok(())))
            ));
            assert_eq!((active.len(), active.upstream_slots()), (1, 0));
            assert!(is_claimed(&path));
            drop(rename);
            assert!(!is_claimed(&path));
            assert_eq!(active.len(), 0);
        });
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

    #[tokio::test]
    async fn a_volatile_download_can_revalidate_without_claiming_a_partial() {
        use crate::upstream_head::FetchMode;

        let active = ActiveDownloads::new();
        let mut details = crate::test_support::connection_details("sid_Release");
        details.resource_kind = ResourceKind::Release;
        let mut barrier = InitBarrier::new(active.originate(&details), "/debian/dists/sid/Release");
        let target = barrier
            .prepare_partial(ResumeLog::Unprefixed)
            .await
            .unwrap();
        assert_eq!(
            target.fetch_mode(None::<()>),
            FetchMode::Fresh(CachedFlavor::Volatile)
        );
        assert_eq!(target.fetch_mode(Some(())), FetchMode::Revalidate(()));
        assert!(target.reserved_partial().is_none());
    }

    #[tokio::test]
    async fn preparing_a_permanent_download_twice_keeps_the_same_claim() {
        use crate::upstream_head::FetchMode;

        let _dir = crate::test_support::install_test_cache();
        let active = ActiveDownloads::new();
        let details = crate::test_support::connection_details("pkg.deb");
        let mut barrier = InitBarrier::new(active.originate(&details), "/debian/pool/pkg.deb");
        for _ in 0..2 {
            let target = barrier
                .prepare_partial(ResumeLog::Unprefixed)
                .await
                .unwrap();
            assert!(target.reserved_partial().is_some());
            assert_eq!(
                target.fetch_mode(None::<()>),
                FetchMode::Fresh(CachedFlavor::Permanent)
            );
        }
        assert_eq!(metrics::PARTIAL_CLAIM_CONTENDED.get(), 0);
        drop(barrier);
        assert!(crate::partial_claim::claimed().is_empty());
    }

    fn broken_pipe() -> DownloadFailure {
        crate::transfer_error::InternalError::invalid("pipe", "broken").into()
    }

    fn holding_partial(
        active: &ActiveDownloads,
        key: &CacheEntryKey,
        path: &CachePath,
    ) -> InitBarrier {
        let mut barrier = InitBarrier::new(active.originate(&details_for(key)), "/test.deb");
        barrier.partial = PartialDownload::Fresh(DownloadPath::keeping(
            PartialClaim::for_entry(path.clone(), barrier.registration.hold_entry()).unwrap(),
            CacheQuota::new(0, None),
        ));
        barrier
    }

    async fn reserved_partial(
        active: &ActiveDownloads,
        key: &CacheEntryKey,
        path: &CachePath,
    ) -> ReservedDownload {
        holding_partial(active, key, path)
            .reserve_from(
                &CacheQuota::new(0, None),
                &details_for(key).client,
                ContentLength::Exact(crate::nonzero!(1024)),
                0,
            )
            .await
            .expect("unlimited quota")
    }

    /// The next originator must neither be refused for the slot of the download
    /// it follows, nor find the partial it could resume still claimed.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_ended_download_frees_its_slot_and_partial_before_its_entry() {
        type End<B> = (&'static str, fn(B));

        let active = ActiveDownloads::new();
        let key = key("retried.deb");
        let dir = tempfile::tempdir().unwrap();
        let path = CachePath::from(dir.path().join("retried.partial"));
        let assert_freed = |end: &str| {
            let retired = active.take_retirement().expect(end);
            assert_eq!(retired.upstream_slots, 0, "{end}");
            assert!(!retired.claimed_partials.contains(&path), "{end}");
        };

        let init_ends: [End<InitBarrier>; 3] = [
            ("init dropped", drop),
            ("init declined", |barrier| {
                let (_settled, _) = barrier.decline(THROTTLED);
            }),
            ("init failed", |barrier| drop(barrier.fail(broken_pipe()))),
        ];
        for (name, end) in init_ends {
            let barrier = holding_partial(&active, &key, &path);
            assert!(is_claimed(&path), "{name}");
            end(barrier);
            assert_freed(name);
        }

        let barrier = holding_partial(&active, &key, &path);
        let status = barrier.registration.reader();
        let refused = barrier
            .reserve_from(
                &CacheQuota::new(0, Some(crate::nonzero!(1))),
                &details_for(&key).client,
                ContentLength::Exact(crate::nonzero!(1024)),
                0,
            )
            .await;
        assert!(matches!(refused, Err((_, Declined::QuotaExceeded))));
        assert!(matches!(
            status.snapshot(),
            ActiveDownloadStatus::Aborted(AbortReason::Declined(Declined::QuotaExceeded))
        ));
        assert_freed("quota refused");

        let reserved = reserved_partial(&active, &key, &path).await;
        drop(reserved);
        assert_freed("reservation dropped");

        let download_ends: [End<(DownloadBarrier, DrainedFile)>; 2] = [
            ("download dropped", drop),
            ("commit dropped", |(barrier, writer)| {
                drop(barrier.into_rename(writer));
            }),
        ];
        for (name, end) in download_ends {
            let barrier = reserved_partial(&active, &key, &path).await;
            let started = barrier
                .download(UpstreamMetadata::default(), |_, _| Ok(()))
                .await
                .expect(name);
            assert!(is_claimed(&path), "{name}");
            let writer = started.writer.drain(None).unwrap();
            end((started.barrier, writer));
            assert_freed(name);
        }

        let barrier = reserved_partial(&active, &key, &path).await;
        let failed = barrier
            .download(UpstreamMetadata::default(), |_, _| {
                Err::<(), _>(broken_pipe())
            })
            .await;
        assert!(failed.is_err());
        assert_freed("open failed");

        let barrier = reserved_partial(&active, &key, &path).await;
        drop(barrier.download(UpstreamMetadata::default(), |_, _| Ok(())));
        assert_freed("open never polled");
    }

    #[test]
    fn a_cancelled_open_holds_the_entry_and_quota_until_its_job_finishes() {
        use crate::test_support::pause_blocking_pool;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .max_blocking_threads(1)
            .build()
            .unwrap();
        runtime.block_on(async {
            let active = ActiveDownloads::new();
            let key = key("queued.deb");
            let quota = CacheQuota::new(0, None);
            let dir = tempfile::tempdir().unwrap();
            let path = CachePath::from(dir.path().join("queued.partial"));
            for queued in [true, false] {
                let init = holding_partial(&active, &key, &path);
                let status = init.registration.reader();
                let length = ContentLength::Exact(crate::nonzero!(8192));
                let reserved = init
                    .reserve_from(&quota, &details_for(&key).client, length, 0)
                    .await
                    .unwrap();
                let mut resume = Some(pause_blocking_pool(&runtime));
                let mut opening =
                    Box::pin(reserved.download(UpstreamMetadata::default(), |_, _| Ok(())));
                assert!(opening.as_mut().now_or_never().is_none());
                if !queued {
                    // The file is ready, but the caller has yet to collect it.
                    drop(resume.take());
                    tokio::task::spawn_blocking(|| ()).await.unwrap();
                }
                let seen = at_wake(&active, status.clone(), || drop(opening));
                assert!(is_cancelled(&status));
                assert_eq!(seen, [(true, 0, usize::from(queued))]);
                if queued {
                    assert!(is_claimed(&path));
                    assert!(active.is_registered(key.as_ref(), &status));
                    assert_eq!(quota.current_size(), 8192);
                    drop(resume);
                    tokio::task::spawn_blocking(|| ()).await.unwrap();
                }
                assert!(path.exists());
                let retired = active.take_retirement().expect("job released the entry");
                assert_eq!(retired.upstream_slots, 0);
                assert!(!retired.claimed_partials.contains(&path));
                assert_eq!(quota.current_size(), 0);
                assert_eq!(active.len(), 0);
            }
        });
    }

    /// A step may own the upstream's body, whose connection the slot counts.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_step_drops_the_upstream_body_before_freeing_its_slot() {
        struct Body<'a>(&'a ActiveDownloads, &'a parking_lot::Mutex<Vec<usize>>);
        impl Drop for Body<'_> {
            fn drop(&mut self) {
                self.1.lock().push(self.0.upstream_slots());
            }
        }

        let active = ActiveDownloads::new();
        let key = key("unopened.deb");
        let at_drop = parking_lot::Mutex::new(Vec::new());

        let dir = tempfile::tempdir().unwrap();
        let blocker = dir.path().join("file");
        std::fs::write(&blocker, []).unwrap();
        let path = CachePath::from(blocker.join("unopened.partial"));
        let body = Body(&active, &at_drop);
        let barrier = reserved_partial(&active, &key, &path).await;
        let failed = barrier
            .download(UpstreamMetadata::default(), |_, _| Ok(body))
            .await;
        assert!(failed.is_err());

        let body = Body(&active, &at_drop);
        let barrier = reserved_partial(&active, &key, &path).await;
        drop(barrier.download(UpstreamMetadata::default(), |_, _| Ok(body)));

        let body = Body(&active, &at_drop);
        let barrier = holding_partial(&active, &key, &path);
        let failed = barrier
            .run(async |_barrier| Err::<(), _>(broken_pipe()).map(|()| body))
            .await;
        assert!(failed.is_err());

        let body = Body(&active, &at_drop);
        let barrier = holding_partial(&active, &key, &path);
        drop(barrier.run(async |_barrier| Ok(body)));
        let body = Body(&active, &at_drop);
        let (barrier, writer) = downloading(&active, &key).await;
        drop(barrier.run(Consequence::Abandon, async |_barrier| Ok(body)));
        drop(writer);

        // The caller can also discard a completed step without taking it apart.
        let body = Body(&active, &at_drop);
        let barrier = holding_partial(&active, &key, &path);
        drop(barrier.run(async |_barrier| Ok(body)).await.unwrap());
        let body = Body(&active, &at_drop);
        let (barrier, writer) = downloading(&active, &key).await;
        drop(
            barrier
                .run(Consequence::Abandon, async |_barrier| Ok(body))
                .await
                .unwrap(),
        );
        drop(writer);

        let body = Body(&active, &at_drop);
        let path = CachePath::from(dir.path().join("opened.partial"));
        let barrier = reserved_partial(&active, &key, &path).await;
        let started = barrier
            .download(UpstreamMetadata::default(), |_, _| Ok(body))
            .await
            .unwrap();
        let seen = at_wake(&active, started.barrier.status(), || drop(started));
        assert_eq!(*at_drop.lock(), [1; 8]);
        assert_eq!(seen, [(true, 0, 0)]);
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

    #[tokio::test]
    async fn cancelling_an_unpolled_salvage_releases_the_writer_before_waking_readers() {
        let active = ActiveDownloads::new();
        let (barrier, writer) = downloading(&active, &key("unpolled.deb")).await;
        let status = barrier.status();
        let failed = barrier
            .run(Consequence::Abandon, async |_barrier| {
                Err::<(), _>(broken_pipe())
            })
            .await
            .unwrap_err();
        let seen = at_wake(&active, status, || {
            drop(failed.salvage(async move { Ok(writer) }));
        });
        assert_eq!(seen, [(true, 0, 0)]);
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
            let salvage = failed.salvage(async move { Ok(writer) });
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
        let origination = active.originate(&details);
        let status = origination.registration.reader();
        let barrier = InitBarrier::new(origination, "/confirmed.deb");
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
        type End = (&'static str, usize, fn(DownloadBarrier, DrainedFile));

        let ends: [End; 4] = [
            ("commit never polled", 0, |barrier, writer| {
                drop(barrier.begin_rename(async move { Ok(writer) }));
            }),
            ("commit begun", 1, |barrier, writer| {
                drop(barrier.into_rename(writer));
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
            let seen = at_wake(&active, status, || {
                let salvage = failed.salvage(async { Ok(writer) });
                assert!(salvage.now_or_never().is_some());
            });
            assert_eq!(seen, [(true, 0, entries)], "salvaged {name}");
            while active.len() > 0 {
                tokio::task::yield_now().await;
            }
        }

        let originate = || {
            let origination = active.originate(&details_for(&key));
            let status = origination.registration.reader();
            (origination, status)
        };
        let (origination, status) = originate();
        let seen = at_wake(&active, status, || drop(origination));
        assert_eq!(seen, [(true, 0, 0)], "never driven");

        let (origination, status) = originate();
        let barrier = InitBarrier::new(origination, "/test.deb");
        let seen = at_wake(&active, status, || {
            let (_settled, _) = barrier.decline(THROTTLED);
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

        let rename = barrier.into_rename(writer);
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
        let rename = barrier.into_rename(writer);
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
        drop(barrier.into_rename(writer));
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
        drop(failed.salvage(async { Ok(writer) }).await);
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
        let RenameBarrier { download, .. } = barrier.into_rename(writer);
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

    #[tokio::test]
    async fn a_successful_commit_releases_the_registered_partial_before_retirement() {
        use std::io::Write as _;

        let active = ActiveDownloads::new();
        let key = key("pkg.deb");
        let dir = crate::test_support::install_test_cache();
        let partial = CachePath::from(dir.path().join("pkg.partial"));
        let destination = details_for(&key).cache_file_path();
        let mut started = reserved_partial(&active, &key, &partial)
            .await
            .download(UpstreamMetadata::default(), |_, _| Ok(()))
            .await
            .unwrap();
        started
            .writer
            .write("write test partial", |mut file| file.write_all(&[42; 1024]))
            .await
            .unwrap();
        let rename = started
            .barrier
            .begin_rename(async move { Ok(started.writer.drain(None)?) })
            .await
            .unwrap();
        assert!(is_claimed(&partial));
        assert_eq!((active.len(), active.upstream_slots()), (1, 0));
        rename
            .commit_with(|path| assert_eq!(*path, destination))
            .await
            .unwrap();

        assert_eq!(std::fs::read(&destination).unwrap(), [42; 1024]);
        assert_eq!(active.len(), 0);
        let retired = active.take_retirement().expect("commit retired the entry");
        assert!(!retired.claimed_partials.contains(&partial));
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
    }

    async fn commit_fixture() -> CommitFixture {
        use crate::test_support::{connection_details, download_barrier, kept_partial};

        let dir = crate::test_support::install_test_cache();
        let partial = CachePath::from(dir.path().join("pkg.partial"));
        let quota = CacheQuota::new(0, None);
        let details = connection_details("pkg.deb");
        let destination = details.cache_file_path();
        let (guard, reserved) = kept_partial(&partial, &quota, 0);
        std::fs::write(&partial, b"the package").unwrap();
        let file = std::fs::File::open(&partial).unwrap();
        let target = DownloadTarget::new(file, guard).unwrap();
        let (active, barrier, writer) =
            download_barrier(&details, target, &quota, Some(reserved)).await;
        let status = barrier.status();
        CommitFixture {
            quota,
            dir,
            partial,
            destination,
            active,
            status,
            rename: barrier.into_rename(writer.drain(None).unwrap()),
        }
    }

    /// The job owns the outcome: a commit future dropped while its job is
    /// still queued changes nothing about what the job then publishes.
    #[test]
    fn a_cancelled_commit_whose_job_succeeds_ends_finished() {
        use crate::test_support::pause_blocking_pool;
        use futures_util::FutureExt as _;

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
            } = commit_fixture().await;
            let key = Arc::clone(rename.download.key());
            let replaced = Arc::new(UpstreamMetadata::from_upstream(
                Some("\"previous-version\""),
                None,
            ));
            cache_metadata::store().set(&key.as_ref().as_ref(), Arc::clone(&replaced));
            let aborted = metrics::DOWNLOADS_ABORTED.get();
            let resume = pause_blocking_pool(&runtime);
            let mut commit = Box::pin(rename.commit());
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
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let CommitFixture {
            quota,
            dir: _dir,
            partial: _,
            destination: _,
            active: _,
            status,
            rename,
        } = runtime.block_on(commit_fixture());
        let key = Arc::clone(rename.download.key());
        let replaced = Arc::new(UpstreamMetadata::default());
        cache_metadata::store().set(&key.as_ref().as_ref(), Arc::clone(&replaced));

        let locks = (quota.hold(), integrity::hold_ingest_ledger());
        let commit = runtime.spawn(rename.commit());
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
        let CommitFixture {
            quota: _,
            dir: _dir,
            partial,
            destination,
            active,
            status,
            mut rename,
        } = commit_fixture().await;
        let io_failures = metrics::CACHE_IO_FAILURE.get();
        let (unsyncable, _writer) = std::io::pipe().unwrap();
        let unsyncable = std::fs::File::from(std::os::fd::OwnedFd::from(unsyncable));

        rename.download.file = unsyncable;
        let outcome = rename.commit().await;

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

        let CommitFixture {
            quota: _,
            dir: _dir,
            partial,
            destination,
            active,
            status,
            rename,
        } = commit_fixture().await;
        std::fs::create_dir_all(&destination).unwrap();
        let cache_aborts = metrics::DOWNLOADS_ABORTED_CACHE.get();
        let non_regular = metrics::CACHE_NON_REGULAR.get();

        let outcome = rename.commit().await;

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
        use crate::test_support::shut_down_runtime;
        use futures_util::FutureExt as _;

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
        } = runtime.block_on(commit_fixture());
        let cancelled = metrics::DOWNLOADS_ABORTED_CANCELLED.get();

        let handle = shut_down_runtime();
        let context = handle.enter();
        let outcome = rename.commit().now_or_never();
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
            test_support::{
                connection_details, download_barrier, kept_partial, pause_blocking_pool,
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

        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .max_blocking_threads(1)
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let dir = crate::test_support::install_test_cache();
            let path = CachePath::from(dir.path().join("rejected.partial"));
            let quota = CacheQuota::new(0, None);
            // A by-hash name announces the digest its content must have.
            let mut details = connection_details(&"00".repeat(32));
            details.resource_kind = ResourceKind::ByHash(HashAlgo::Sha256, ByHashContent::Other);
            let (guard, reserved) = kept_partial(&path, &quota, 0);
            std::fs::write(&path, b"not what the name announces").unwrap();
            let file = std::fs::File::open(&path).unwrap();
            let target = DownloadTarget::new(file, guard).unwrap();
            let (active, barrier, writer) =
                download_barrier(&details, target, &quota, Some(reserved)).await;
            let status = barrier.status();
            let rename = barrier.into_rename(writer.drain(None).unwrap());
            let resume = pause_blocking_pool(&runtime);
            let mut commit = Box::pin(rename.commit());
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
        let init = InitBarrier::new(active.originate(&details), "/test.deb");
        let identity = Arc::clone(init.registration.key());
        let length = ContentLength::Exact(std::num::NonZero::new(1024).unwrap());
        let started = init
            .reserve_from(&CacheQuota::new(0, None), &details.client, length, 0)
            .await
            .expect("unlimited quota")
            .start(download_target(partial_guard()), Arc::default(), ());
        let writer = started.writer.drain(None).unwrap();
        let rename = started.barrier.into_rename(writer);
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
        drop(barrier.into_rename(writer));

        assert_eq!(
            Arc::strong_count(&metadata),
            2,
            "the cached file is unchanged, so its memoized validators must survive"
        );
    }
}
