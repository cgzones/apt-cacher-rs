//! Partial-download file lifecycle: the `.partial` file a permanent download
//! is written to, the scratch file a volatile one uses, and the
//! [`DownloadPath`] guard that decides what happens to either on drop.
//!
//! [`prepare_partial_resume`] opens or reserves a permanent file's partial.
//! [`PartialDownload::into_target`] opens the writer. [`crate::guards::RenameBarrier`]
//! consumes the [`DownloadPath`] on the atomic rename. The `.partial` lives in
//! the `tmp/` sibling of the rename target ([`CachePaths::partial_file`]) so
//! that rename never crosses a filesystem.
//!
//! [`prepare_partial_resume`] claims the `.partial` path before it touches it
//! (`partial_claim`), and every guard over a kept partial carries that claim,
//! so cleanup's `tmp/` reap leaves the file alone for as long as the download
//! may still use it.
//!
//! An interrupted writer syncs its partial before recording its length. A retry requires that length and a
//! strong upstream `ETag`. Appending beyond the recorded length makes the file
//! ineligible until its writer syncs again.

use std::{fmt, num::NonZero, ops::Deref, path::Path, sync::Arc};

use tracing::{debug, error, info, warn};

use crate::{
    active_downloads::{EntryGuard, Registration},
    cache_layout::{CacheEntryKey, CachedFlavor, ConnectionDetails},
    cache_metadata::{TargetFile, UpstreamMetadata, write_upstream_metadata_blocking},
    cache_paths::{CachePath, CachePaths},
    cache_quota::{CacheQuota, QuotaReservation, ReservedPartial, partial_len},
    deb_mirror,
    error::ErrorReport,
    fs_open::{
        CacheFile, SharedCacheFile, count_cache_failure, nofollow_nonblock_options,
        nofollow_options, regular_metadata_blocking,
    },
    global_cache_quota,
    http_etag::{ETag, StrongETag},
    http_last_modified::LastModified,
    humanfmt::HumanFmt,
    metrics,
    partial_claim::PartialClaim,
    transfer_error::CacheError,
    upstream_head::{ContentLength, FetchMode, ResumeState},
    warn_once_or_info,
    xattr_helpers::{self, SyncedSize},
};

/// The metadata of a download ([`PartialDownload::target_metadata`]),
/// persisted on its file before the first byte, so that it survives an
/// interruption.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct TargetMetadata {
    pub(crate) validators: Arc<UpstreamMetadata>,
    expected_size: Option<u64>,
    target: TargetFile,
}

/// The file open can outlive its caller. Hold the quota and entry until
/// the last operation on the path finishes or its result is dropped.
pub(crate) struct TargetSetup {
    pub(crate) metadata: TargetMetadata,
    pub(crate) reservation: Arc<QuotaReservation>,
    pub(crate) entry: Arc<EntryGuard>,
}

/// Drop the open file and its path guard before giving up the lease, even
/// if cancellation leaves the job queued or its result uncollected.
async fn open_job(
    operation: &'static str,
    setup: Option<TargetSetup>,
    open: impl FnOnce(Option<TargetMetadata>) -> Result<DownloadTarget, CacheError> + Send + 'static,
) -> Result<DownloadTarget, CacheError> {
    let (metadata, lease) = setup
        .map(|setup| (setup.metadata, (setup.reservation, setup.entry)))
        .unzip();
    let job = (open, lease);
    let (result, _lease) = tokio::task::spawn_blocking(move || {
        let (open, lease) = job;
        (open(metadata), lease)
    })
    .await
    .map_err(|err| job_failed(operation, err))?;
    result
}

/// Hand over a target file acquired in a blocking job, persisting `initial`
/// in that same job first.
fn finish_target(
    file: std::fs::File,
    guard: DownloadPath,
    initial: Option<TargetMetadata>,
) -> Result<DownloadTarget, CacheError> {
    if let Some(TargetMetadata {
        validators,
        expected_size,
        target,
    }) = initial
        && xattr_helpers::xattr_supported()
    {
        write_upstream_metadata_blocking(&file, &guard, &validators, expected_size, target);
    }
    DownloadTarget::new(file, guard)
}

/// Exclusively create the readable/writable file a download is written into.
fn create_exclusive(path: &Path) -> std::io::Result<std::fs::File> {
    nofollow_options()
        .create_new(true)
        .read(true)
        .write(true)
        .mode(PARTIAL_FILE_MODE)
        .open(path)
}

/// Tri-state of an in-progress download's partial-file handling.
///
/// - `Scratch` carries the cache flavor. Volatile indexes can revalidate.
///   A permanent file uses scratch when its partial is busy and always
///   fetches the whole file in that case.
/// - `Fresh`: permanent cache flavor with no valid existing partial; the guard reserves
///   the deterministic partial path so a failed download can be resumed on the next attempt.
/// - `Resumable`: permanent cache flavor with an existing valid partial whose file handle
///   has been held open since the size/ETag check (avoiding TOCTOU). Acquiring the
///   target seeks to the verified offset. `stored` holds the validators the first attempt persisted
///   on the partial (its `ETag` is always set: it is what made the partial resumable).
///
/// Both guards are `OnDrop::Keep`: a partial survives a transient failure
/// (upstream 5xx, a fallback to another backend) and is picked up by the next
/// attempt. Discarding one is always explicit: [`Self::discard_resume`] for
/// a stale partial (a 200 answering an unsupported `Range`, a 416, an invalid
/// `Content-Range`), `DownloadPath::remove_blocking` for known-bad bytes.
pub(crate) enum PartialDownload {
    Scratch(CachedFlavor),
    Fresh(DownloadPath),
    Resumable(ResumablePartial),
}

/// Evidence read from the open partial. Only this module can construct it.
pub(crate) struct ResumablePartial {
    file: std::fs::File,
    guard: DownloadPath,
    stored: UpstreamMetadata,
    offset: NonZero<u64>,
    expected_total: Option<u64>,
    validator: StrongETag,
}

impl PartialDownload {
    #[must_use]
    pub(crate) const fn flavor(&self) -> CachedFlavor {
        match self {
            Self::Scratch(flavor) => *flavor,
            Self::Fresh(_) | Self::Resumable(_) => CachedFlavor::Permanent,
        }
    }

    /// The caller takes custody of any claimed path.
    pub(crate) fn take(&mut self) -> Self {
        let scratch = Self::Scratch(self.flavor());
        std::mem::replace(self, scratch)
    }

    /// Downgrade a `Resumable` state to `Fresh` by removing the stale partial file and
    /// re-creating the guard for the same path.  No-op for `Fresh` and `Scratch`.
    pub(crate) async fn discard_resume(&mut self) -> Result<(), CacheError> {
        *self = match self.take() {
            unchanged @ (Self::Scratch(_) | Self::Fresh(_)) => unchanged,
            Self::Resumable(ResumablePartial { file, guard, .. }) => {
                drop(file);
                Self::Fresh(guard.renew().await?)
            }
        };
        Ok(())
    }

    /// Settle the metadata of the download the upstream answered with, from
    /// its checked validators and the whole file's length.
    pub(crate) fn target_metadata(
        &self,
        upstream: UpstreamMetadata,
        total: ContentLength,
    ) -> TargetMetadata {
        // Only a resumed partial can carry xattrs of an earlier attempt; the
        // others are created with `O_EXCL`.
        let (resumed, target) = match self {
            Self::Resumable(ResumablePartial { stored, .. }) => (Some(stored), TargetFile::Resumed),
            Self::Fresh(_) | Self::Scratch(_) => (None, TargetFile::New),
        };
        // Lets a resume detect an upstream change; a scratch file is never
        // resumed.
        let expected_size = match (self, total) {
            (Self::Resumable(_) | Self::Fresh(_), ContentLength::Exact(total)) => Some(total.get()),
            (Self::Scratch(_), _) | (_, ContentLength::Unknown(_)) => None,
        };
        TargetMetadata {
            validators: Arc::new(upstream.inherit_resumed(resumed)),
            expected_size,
            target,
        }
    }

    pub(crate) fn offset(&self) -> u64 {
        match self {
            Self::Resumable(partial) => partial.offset.get(),
            Self::Fresh(_) | Self::Scratch(_) => 0,
        }
    }

    /// Select the same mode for the initial request, redirects and planning
    /// the response. Only volatile scratch downloads can revalidate.
    pub(crate) fn fetch_mode<C>(&self, cached: Option<C>) -> FetchMode<'_, C> {
        match self {
            Self::Resumable(partial) => FetchMode::Resume(ResumeState::new(
                partial.offset,
                partial.expected_total,
                &partial.validator,
            )),
            Self::Fresh(_) | Self::Scratch(CachedFlavor::Permanent) => {
                FetchMode::Fresh(CachedFlavor::Permanent)
            }
            Self::Scratch(CachedFlavor::Volatile) => cached.map_or(
                FetchMode::Fresh(CachedFlavor::Volatile),
                FetchMode::Revalidate,
            ),
        }
    }

    /// The partial a quota reservation for this download accounts: `None`
    /// for a scratch file, which is never kept. It shares the guard's claim
    /// on the path, which the reservation's drop still measures.
    pub(crate) fn reserved_partial(&self) -> Option<ReservedPartial> {
        match self {
            Self::Scratch(_) => None,
            Self::Fresh(guard) => guard
                .claim()
                .map(|claim| ReservedPartial::new(claim.clone(), 0)),
            Self::Resumable(ResumablePartial { guard, offset, .. }) => guard
                .claim()
                .map(|claim| ReservedPartial::new(claim.clone(), offset.get())),
        }
    }

    /// Open or create the file the body is written into, taking over the path
    /// guard; the caller reports the failure.
    ///
    /// A `Resumable` whose length disagrees with `resume_offset`, or that
    /// gained a hard link since inspection, is a consistency failure, not a
    /// syscall failure: it leaves `CACHE_IO_FAILURE` alone.
    pub(crate) async fn into_target(
        self,
        filename: &Path,
        setup: Option<TargetSetup>,
    ) -> Result<DownloadTarget, CacheError> {
        use std::{io::Seek as _, os::unix::fs::MetadataExt as _};

        match self {
            Self::Resumable(ResumablePartial {
                mut file,
                guard,
                offset,
                ..
            }) => {
                open_job("prepare partial resume", setup, move |initial| {
                    let size = file.seek(std::io::SeekFrom::End(0)).map_err(|err| {
                        CacheError::counted_io("seek partial cache file", &guard, err)
                    })?;
                    let resume_offset = offset.get();
                    if size != resume_offset {
                        return Err(CacheError::invalid(
                            "validate resumed partial size",
                            format!("file has {size} bytes; expected {resume_offset}"),
                        ));
                    }
                    // Inspection checked the links before the upstream exchange;
                    // a link made since (a `cp -al` backup) would see the append.
                    // The upstream already answered for this offset, so fail and
                    // leave the partial to the next download's inspection.
                    // No `PARTIAL_HARDLINKED` bump: that inspection counts the
                    // link, and one link would otherwise count twice.
                    let nlink =
                        regular_metadata_blocking(&file, &guard, "stat resumed partial")?.nlink();
                    if nlink != 1 {
                        return Err(CacheError::invalid(
                            "validate resumed partial links",
                            format!("file has {nlink} hard links instead of one"),
                        ));
                    }
                    finish_target(file, guard, initial)
                })
                .await
            }
            Self::Fresh(guard) => create_partial_file(guard, setup).await,
            Self::Scratch(_) => {
                let path = CachePaths::global().scratch_file(filename);
                create_scratch_file(path, setup).await
            }
        }
    }
}

/// Inspect the registered permanent file for a resumable partial.
///
/// Strong-validator requirement: a partial is only resumable when it carries
/// a stored upstream `ETag` that is strong (no `W/`).  RFC 9110 §13.1.5
/// forbids a weak entity tag in `If-Range`, and §8.8.2.2 requires a strong
/// validator for it; `Last-Modified` / mtime are weak when the origin does not
/// guarantee sub-second-unique change detection — Debian mirror infrastructure
/// does not — and the stored total-size xattr is insufficient to detect a
/// same-size replacement within the mtime granularity.  Partials without an
/// `ETag` are therefore discarded rather than risk silent concatenation of
/// bytes from two different upstream revisions.
///
/// `speaker` renders the start of every emitted log line: see [`ResumeLog`].
///
/// The path is claimed first (see `partial_claim`). A path another download
/// still claims is not waited for: the download goes to a scratch file like
/// a volatile one, never touching the partial.
///
/// On `Err` the partial path is left untouched on the filesystem.
pub(crate) async fn prepare_partial_resume(
    registration: &Registration,
    speaker: ResumeLog,
) -> Result<PartialDownload, CacheError> {
    let key = registration.key();
    let path = partial_path_for_key(CachePaths::global(), key);
    let claim = PartialClaim::for_entry(path, registration.hold_entry());
    let quota = global_cache_quota().clone();
    prepare_partial_resume_at(claim, quota, &key.cache_name, &key.mirror, speaker).await
}

/// Which backend's voice the log lines of a resume take. The hyper path logs
/// unprefixed sentences, the splice path its subsystem prefix, and the two
/// capitalize the first word differently, so the line start is rendered here
/// rather than by concatenating a prefix.
#[derive(Clone, Copy, Debug)]
pub(crate) enum ResumeLog {
    #[cfg(any(feature = "hyper", test))]
    Unprefixed,
    #[cfg(any(feature = "splice", test))]
    SpliceProxy,
}

impl ResumeLog {
    /// `word` as a line's first word: capitalized when unprefixed, lowercase
    /// after the `splice proxy:` prefix.
    fn lead(self, word: &'static str) -> impl fmt::Display {
        fmt::from_fn(move |f| match self {
            #[cfg(any(feature = "hyper", test))]
            Self::Unprefixed => {
                let mut chars = word.chars();
                match chars.next() {
                    Some(first) => write!(f, "{}{}", first.to_ascii_uppercase(), chars.as_str()),
                    None => Ok(()),
                }
            }
            #[cfg(any(feature = "splice", test))]
            Self::SpliceProxy => write!(f, "splice proxy: {word}"),
        })
    }
}

/// Report that a transfer continues at `offset`, with `body` of its `total`
/// bytes still to come; silent for one from the start.
pub(crate) fn log_resume(
    speaker: ResumeLog,
    conn_details: &ConnectionDetails,
    offset: u64,
    total: NonZero<u64>,
    body: NonZero<u64>,
) {
    if offset == 0 {
        return;
    }
    #[expect(clippy::cast_precision_loss, reason = "only for display purpose")]
    let remaining_percent = body.get() as f32 / total.get() as f32 * 100.0;
    info!(
        "{} of {} from mirror {} at {} ({} ({remaining_percent:.1}%) remaining of {} total)",
        speaker.lead("resuming download"),
        conn_details.cache_name,
        conn_details.mirror,
        HumanFmt::Size(offset),
        HumanFmt::Size(body.get()),
        HumanFmt::Size(total.get())
    );
}

/// [`prepare_partial_resume`] free of the global lookups, for unit tests.
async fn prepare_partial_resume_at(
    claim: Result<PartialClaim, CachePath>,
    quota: CacheQuota,
    cache_name: &str,
    mirror: &deb_mirror::Mirror,
    speaker: ResumeLog,
) -> Result<PartialDownload, CacheError> {
    let claim = match claim {
        Ok(claim) => claim,
        Err(path) => {
            metrics::PARTIAL_CLAIM_CONTENDED.increment();
            warn_once_or_info!(
                "{} download {path} for {cache_name} from mirror {mirror} is still held by an earlier download of it; downloading into a scratch file without resuming",
                speaker.lead("partial")
            );
            return Ok(PartialDownload::Scratch(CachedFlavor::Permanent));
        }
    };
    let mut guard = DownloadPath::keeping(claim, quota);
    // The job only inspects the file. Keeping the guard here lets a cancelled
    // request release its claim even while inspection waits for a worker.
    let path = CachePath::clone(&guard);
    let inspection = tokio::task::spawn_blocking(move || inspect_partial_file(&path))
        .await
        .map_err(|err| job_failed("open partial file", err))??;
    match inspection {
        PartialInspection::Resumable {
            file,
            offset,
            validator,
            last_modified,
            expected_total,
        } => {
            if let Some(total) = expected_total {
                info!(
                    "{} partial download ({} out of {}) for {cache_name} from mirror {mirror}, will attempt resume",
                    speaker.lead("found"),
                    HumanFmt::Size(offset.get()),
                    HumanFmt::Size(total),
                );
            } else {
                info!(
                    "{} partial download ({}, total size unknown) for {cache_name} from mirror {mirror}, will attempt resume",
                    speaker.lead("found"),
                    HumanFmt::Size(offset.get()),
                );
            }
            Ok(PartialDownload::Resumable(ResumablePartial {
                file,
                guard,
                stored: UpstreamMetadata {
                    etag: Some(validator.as_etag().clone()),
                    last_modified,
                },
                offset,
                expected_total,
                validator,
            }))
        }
        PartialInspection::Missing => {
            guard.set_on_disk(false);
            Ok(PartialDownload::Fresh(guard))
        }
        PartialInspection::Empty => Ok(PartialDownload::Fresh(guard)),
        PartialInspection::NoStrongETag => {
            warn!(
                "{} download for {cache_name} from mirror {mirror} lacks a strong upstream ETag, discarding instead of resuming",
                speaker.lead("partial"),
            );
            guard.renew().await.map(PartialDownload::Fresh)
        }
        PartialInspection::Unsynced => {
            info!(
                "{} download {guard} for {cache_name} from mirror {mirror} has no synced length matching its size; downloading again from the start",
                speaker.lead("partial")
            );
            guard.renew().await.map(PartialDownload::Fresh)
        }
        PartialInspection::HardLinked(nlink) => {
            metrics::PARTIAL_HARDLINKED.increment();
            warn!(
                "{} download {guard} for {cache_name} from mirror {mirror} has {nlink} hard links instead of one, discarding instead of resuming to leave the other links untouched",
                speaker.lead("partial")
            );
            guard.renew().await.map(PartialDownload::Fresh)
        }
    }
}

/// What [`DownloadPath`]'s `Drop` does with the file it guards.
enum OnDrop {
    /// Leave it on disk: a `.partial` at its deterministic path, which a
    /// retried download resumes from. The guard holds the download's claim
    /// on the path until it drops.
    Keep {
        claim: PartialClaim,
        quota: CacheQuota,
        /// Whether a file may sit at the path. A guard whose path was found
        /// empty or whose file it unlinked releases its claim without
        /// reporting a kept partial.
        on_disk: bool,
    },
    /// Unlink it: a scratch file with a randomised name that nothing can
    /// find again.
    Remove(CachePath),
    Defused,
}

/// A guard over a download file's path.
pub(crate) struct DownloadPath {
    on_drop: OnDrop,
}

impl DownloadPath {
    /// The deterministic path on which a later request can resume.
    pub(crate) fn kept_path(&self) -> Option<&CachePath> {
        self.claim().map(PartialClaim::path)
    }

    /// The guard of a kept partial, which stays on disk when dropped.
    pub(crate) fn keeping(claim: PartialClaim, quota: CacheQuota) -> Self {
        Self {
            on_drop: OnDrop::Keep {
                claim,
                quota,
                on_disk: true,
            },
        }
    }

    fn scratch(path: CachePath) -> Self {
        Self {
            on_drop: OnDrop::Remove(path),
        }
    }

    fn claim(&self) -> Option<&PartialClaim> {
        match &self.on_drop {
            OnDrop::Keep {
                claim,
                quota: _,
                on_disk: _,
            } => Some(claim),
            OnDrop::Remove(_) | OnDrop::Defused => None,
        }
    }

    fn quota(&self) -> Option<&CacheQuota> {
        match &self.on_drop {
            OnDrop::Keep {
                claim: _,
                quota,
                on_disk: _,
            } => Some(quota),
            OnDrop::Remove(_) | OnDrop::Defused => None,
        }
    }

    /// Record whether a kept partial's path may hold a file; a scratch guard
    /// always owns its file.
    fn set_on_disk(&mut self, present: bool) {
        match &mut self.on_drop {
            OnDrop::Keep {
                claim: _,
                quota: _,
                on_disk,
            } => *on_disk = present,
            OnDrop::Remove(_) | OnDrop::Defused => {}
        }
    }

    pub(crate) fn defuse(mut self) {
        self.on_drop = OnDrop::Defused;
    }

    /// Force deletion of the underlying file regardless of [`OnDrop`],
    /// releasing a kept partial's bytes from the quota.
    ///
    /// Used for a partial whose content is known to be bad (checksum
    /// mismatch): keeping it would only feed a resume of the same wrong
    /// bytes. Readers still holding the open file are unaffected by the
    /// unlink.
    ///
    /// Blocking, for a caller already running in a blocking job; the claim
    /// on the path is released only after the unlink.
    pub(crate) fn remove_blocking(self) {
        if let Err(err) = remove_and_release(&self, self.quota()) {
            count_cache_failure(&err);
            error!(
                "Failed to remove partial file {self}; it stays on disk:  {}",
                ErrorReport(&err)
            );
        }
        // Defused either way: an explicit removal never reports a kept file.
        self.defuse();
    }

    /// Remove the underlying file and hand back the same guard, still
    /// `OnDrop::Keep` so a retried download can be resumed on failure. The
    /// claim is held throughout.
    ///
    /// A failed unlink fails the download: a reservation for a fresh one
    /// adopts nothing, so its rollback would charge the surviving file again.
    async fn renew(mut self) -> Result<Self, CacheError> {
        tokio::task::spawn_blocking(move || {
            remove_and_release(&self, self.quota())
                .map_err(|err| CacheError::counted_io("remove stale partial file", &self, err))?;
            self.set_on_disk(false);
            Ok(self)
        })
        .await
        .unwrap_or_else(|err| Err(job_failed("discard stale partial file", err)))
    }
}

/// Unlink the partial at `path` and release the bytes it held from `quota`.
///
/// The size is read right before the unlink; the download's claim on the
/// path keeps every other writer, cleanup's reap included, off it in
/// between.
fn unlink_and_release(path: &Path, quota: Option<&CacheQuota>) -> std::io::Result<()> {
    // A missing partial fails the unlink below.
    let len = partial_len(path);
    std::fs::remove_file(path)?;
    if let Some(quota) = quota {
        quota.release_removed_partial(len);
    }
    Ok(())
}

/// [`unlink_and_release`] for a path its guard expects to hold a file: one
/// already gone is no failure.
fn remove_and_release(path: &CachePath, quota: Option<&CacheQuota>) -> std::io::Result<()> {
    match unlink_and_release(path, quota) {
        // Still a WARN: something outside us deleted it (operator, FS
        // issue), since cleanup leaves a claimed partial alone.
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            warn!(
                "Failed to remove partial file {path}; continuing without it:  {}",
                ErrorReport(&err)
            );
            Ok(())
        }
        result @ (Ok(()) | Err(_)) => result,
    }
}

impl fmt::Debug for DownloadPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.on_drop {
            OnDrop::Keep {
                claim,
                quota: _,
                on_disk,
            } => f
                .debug_struct("Keep")
                .field("path", claim.path())
                .field("on_disk", on_disk)
                .finish(),
            OnDrop::Remove(path) => f.debug_tuple("Remove").field(path).finish(),
            OnDrop::Defused => f.write_str("Defused"),
        }
    }
}

impl Drop for DownloadPath {
    fn drop(&mut self) {
        match std::mem::replace(&mut self.on_drop, OnDrop::Defused) {
            OnDrop::Defused
            | OnDrop::Keep {
                claim: _,
                quota: _,
                on_disk: false,
            } => {}
            OnDrop::Keep {
                claim,
                quota: _,
                on_disk: true,
            } => {
                debug!(
                    "Keeping partial download file {} for inspection on retry",
                    claim.path()
                );
            }
            OnDrop::Remove(path) => {
                // A runtime that is shutting down discards this job, so the
                // scratch file of a write still running then stays on disk.
                // Accepted: nothing reads it, and the next start clears the
                // scratch directory (`task_setup`).
                tokio::task::spawn_blocking(move || {
                    if let Err(err) = std::fs::remove_file(&path) {
                        // A scratch file gone already is a concurrent removal,
                        // which counts nowhere.
                        if err.kind() != std::io::ErrorKind::NotFound {
                            count_cache_failure(&err);
                        }
                        error!(
                            "Failed to remove download file {path}; it stays on disk:  {}",
                            ErrorReport(&err)
                        );
                    } else {
                        debug!("Removed download file {path}");
                    }
                });
            }
        }
    }
}

impl Deref for DownloadPath {
    type Target = CachePath;

    fn deref(&self) -> &Self::Target {
        match &self.on_drop {
            OnDrop::Keep {
                claim,
                quota: _,
                on_disk: _,
            } => claim.path(),
            OnDrop::Remove(path) => path,
            OnDrop::Defused => unreachable!("defusing consumes the guard"),
        }
    }
}

impl fmt::Display for DownloadPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.deref().fmt(f)
    }
}

/// Appended to a `cache_name` to name its resumable download in the mirror's
/// `tmp/` directory; `cache_layout::MAX_CACHE_NAME_LEN` reserves room for it.
pub(crate) const PARTIAL_SUFFIX: &str = ".partial";

/// Runtime shutdown cancels a job spawned meanwhile. That fails the download,
/// as with `tokio::fs`; a panic would abort a release build. Intentionally does
/// not bump `CACHE_IO_FAILURE`: no file operation failed.
fn job_failed(operation: &'static str, err: tokio::task::JoinError) -> CacheError {
    CacheError::io(operation, std::io::Error::other(err))
}

/// The mode of every file a download writes into.
const PARTIAL_FILE_MODE: u32 = 0o640;

/// The file a download writes into, the read handle its joiners share and
/// the guard of its path.
#[derive(Debug)]
pub(crate) struct DownloadTarget {
    pub(crate) writer: CacheFile,
    pub(crate) reader: Arc<SharedCacheFile>,
    pub(crate) guard: DownloadPath,
}

impl DownloadTarget {
    /// Blocking: opens the read handle beside the writer, in the job that
    /// created or validated it.
    pub(crate) fn new(writer: std::fs::File, guard: DownloadPath) -> Result<Self, CacheError> {
        let reader = SharedCacheFile::open_beside(&writer, &guard)?;
        Ok(Self {
            writer: writer.into(),
            reader,
            guard,
        })
    }
}

/// Create a readable/writable scratch file with a unique extension.
/// Splice demotion duplicates this descriptor to read the growing file without
/// reopening its pathname.
pub(crate) async fn create_scratch_file(
    mut path: CachePath,
    setup: Option<TargetSetup>,
) -> Result<DownloadTarget, CacheError> {
    open_job("create temporary cache file", setup, move |initial| {
        let mut rng = fastrand::Rng::new();

        let mut tries = 0;
        loop {
            const MAX_RETRIES: u32 = 10;

            let extension: String = std::iter::repeat_with(|| rng.alphanumeric())
                .take(6)
                .collect();

            assert!(
                path.set_extension(&extension),
                "scratch file path must have a filename"
            );

            // A retry's `set_extension` replaces the name that collided.
            match create_exclusive(&path) {
                Ok(file) => {
                    let guard = DownloadPath::scratch(path);
                    return finish_target(file, guard, initial);
                }
                Err(err)
                    if err.kind() == tokio::io::ErrorKind::AlreadyExists && tries < MAX_RETRIES =>
                {
                    tries += 1;
                }
                Err(err) => {
                    return Err(CacheError::counted_io(
                        "create temporary cache file",
                        &path,
                        err,
                    ));
                }
            }
        }
    })
    .await
}

/// The `tmp/` sibling of the eventual rename target
/// (`{anchor}/tmp/{cache_name}.partial`), so the atomic `rename(2)` after the
/// download finishes stays within the same filesystem.
///
/// Use the same alias-resolved mirror and layout as the committed file.
fn partial_path_for_key(paths: CachePaths<'_>, key: &CacheEntryKey) -> CachePath {
    let CacheEntryKey {
        mirror,
        cache_name,
        layout,
    } = key;
    let filename = format!("{cache_name}{PARTIAL_SUFFIX}");
    paths.partial_file(*layout, mirror.site(), Path::new(&filename))
}

enum PartialInspection {
    Missing,
    Empty,
    HardLinked(u64),
    NoStrongETag,
    Unsynced,
    Resumable {
        file: std::fs::File,
        offset: NonZero<u64>,
        validator: StrongETag,
        last_modified: Option<LastModified>,
        expected_total: Option<u64>,
    },
}

/// Record a resume offset only after the original writer has synced its data.
/// A later open can miss a writeback error recorded on this description.
/// Resumes only append, so any further write invalidates the stored length.
pub(crate) fn sync_for_resume(file: &std::fs::File, path: &CachePath) -> Result<(), CacheError> {
    sync_for_resume_with(file, path, std::fs::File::sync_data)
}

fn sync_for_resume_with(
    file: &std::fs::File,
    path: &CachePath,
    sync_data: impl FnOnce(&std::fs::File) -> std::io::Result<()>,
) -> Result<(), CacheError> {
    if xattr_helpers::read::<ETag>(file, path).is_some_and(|tag| tag.is_strong()) {
        let len = regular_metadata_blocking(file, path, "stat partial download for resume")?.len();
        if len != 0 {
            sync_data(file).map_err(|err| {
                CacheError::counted_io("sync partial download for resume", path, err)
            })?;
            xattr_helpers::write(file, path, &SyncedSize(len));
        }
    }
    Ok(())
}

/// Inspect the claimed path, keeping the open inode only for a valid resume.
fn inspect_partial_file(path: &CachePath) -> Result<PartialInspection, CacheError> {
    use std::os::unix::fs::MetadataExt as _;

    // Splice uses explicit offsets, which are incompatible with O_APPEND.
    let file = match nofollow_nonblock_options()
        .write(true)
        .read(true)
        .open(path)
    {
        Ok(file) => file,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Ok(PartialInspection::Missing);
        }
        Err(err) => return Err(CacheError::counted_io("open partial file", path, err)),
    };
    let metadata = regular_metadata_blocking(&file, path, "inspect partial file")?;
    // A resumed write would also change every other name of a shared inode.
    if metadata.nlink() != 1 {
        return Ok(PartialInspection::HardLinked(metadata.nlink()));
    }
    let Some(offset) = NonZero::new(metadata.len()) else {
        return Ok(PartialInspection::Empty);
    };
    let Some(validator) = xattr_helpers::read::<ETag>(&file, path).and_then(ETag::into_strong)
    else {
        return Ok(PartialInspection::NoStrongETag);
    };
    if xattr_helpers::read::<SyncedSize>(&file, path) != Some(SyncedSize(offset.get())) {
        return Ok(PartialInspection::Unsynced);
    }
    Ok(PartialInspection::Resumable {
        last_modified: xattr_helpers::read::<LastModified>(&file, path),
        expected_total: xattr_helpers::read::<xattr_helpers::ExpectedSize>(&file, path)
            .map(|size| size.0),
        file,
        offset,
        validator,
    })
}

/// A file already at the path (e.g. the empty partial an attempt that failed
/// before its first byte left behind) is unlinked and replaced, not
/// truncated: the download must start on a new inode, or it would inherit
/// the old attempt's creation date -- which a synthesized `Last-Modified`
/// reports -- and any xattrs it wrote.
async fn create_partial_file(
    guard: DownloadPath,
    setup: Option<TargetSetup>,
) -> Result<DownloadTarget, CacheError> {
    fn file_ops(guard: &mut DownloadPath) -> Result<std::fs::File, CacheError> {
        // Open first: a missing parent or an existing leftover each allow one
        // recovery step before we retry exclusive creation.
        match create_exclusive(guard) {
            Ok(file) => {
                guard.set_on_disk(true);
                return Ok(file);
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                if let Some(parent) = guard.parent() {
                    std::fs::create_dir_all(parent).map_err(|err| {
                        CacheError::counted_io("create partial cache directory", parent, err)
                    })?;
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                if let Err(err) = unlink_and_release(guard, guard.quota())
                    && err.kind() != std::io::ErrorKind::NotFound
                {
                    return Err(CacheError::counted_io(
                        "remove leftover partial cache file",
                        guard,
                        err,
                    ));
                }
                guard.set_on_disk(false);
            }
            Err(err) => {
                return Err(CacheError::counted_io(
                    "create partial cache file",
                    guard,
                    err,
                ));
            }
        }
        let file = create_exclusive(guard)
            .map_err(|err| CacheError::counted_io("create partial cache file", guard, err))?;
        guard.set_on_disk(true);
        Ok(file)
    }

    // The guard, and so the download's claim on the path, stays with the job
    // across the leftover's unlink and the create.
    open_job("create partial cache file", setup, move |initial| {
        let mut guard = guard;
        let file = file_ops(&mut guard)?;
        finish_target(file, guard, initial)
    })
    .await
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use tokio::io::AsyncWriteExt as _;

    use super::*;
    use crate::cache_quota::{QUOTA_BLOCK_SIZE, accounted_size};
    use crate::partial_claim::is_claimed;
    use crate::{
        test_support::{events_during, pause_blocking_pool, shut_down_runtime, structured_mirror},
        xattr_helpers::tests::plant_raw,
    };

    fn partial_path(dir: &tempfile::TempDir) -> PathBuf {
        dir.path().join("mirror/tmp/foo_1.0_amd64.deb.partial")
    }

    fn seed(path: &Path, bytes: &[u8]) {
        std::fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
        std::fs::write(path, bytes).expect("write");
    }

    fn plant_resumable(file: &std::fs::File) -> bool {
        if !plant_raw::<ETag>(file, b"\"strong\"") {
            return false;
        }
        let len = file.metadata().unwrap().len().to_string();
        assert!(plant_raw::<SyncedSize>(file, len.as_bytes()));
        true
    }

    fn quota_for(path: &Path) -> CacheQuota {
        CacheQuota::new(accounted_size(partial_len(path)), None)
    }

    fn reports_kept(guard: DownloadPath) -> bool {
        events_during(|| drop(guard))
            .iter()
            .any(|(_, message)| message.starts_with("Keeping partial download file "))
    }

    async fn prepare(path: &Path) -> Result<PartialDownload, CacheError> {
        prepare_with_quota(path, quota_for(path)).await
    }

    async fn prepare_with_quota(
        path: &Path,
        quota: CacheQuota,
    ) -> Result<PartialDownload, CacheError> {
        let mirror = structured_mirror("deb.example.org", "debian");
        prepare_partial_resume_at(
            PartialClaim::acquire(path.into()),
            quota,
            "foo_1.0_amd64.deb",
            &mirror,
            ResumeLog::Unprefixed,
        )
        .await
    }

    fn assert_resume_request(resume: &PartialDownload, expected_total: Option<u64>) {
        use crate::xattr_helpers::XattrValue as _;
        let tag = ETag::parse("\"strong\"").unwrap().into_strong().unwrap();
        assert_eq!(
            resume.fetch_mode::<()>(None),
            FetchMode::Resume(ResumeState::new(crate::nonzero!(13), expected_total, &tag))
        );
    }

    fn expect_fresh(partial: PartialDownload, why: &str) -> DownloadPath {
        let guard = match partial {
            PartialDownload::Fresh(guard) => Some(guard),
            PartialDownload::Scratch(_) | PartialDownload::Resumable(_) => None,
        };
        assert!(guard.is_some(), "expected a fresh download: {why}");
        guard.expect("asserted above")
    }

    fn claim(path: &Path) -> PartialClaim {
        PartialClaim::acquire(path.into()).expect("unclaimed partial")
    }

    #[test]
    fn resume_log_capitalizes_only_an_unprefixed_line() {
        assert_eq!(ResumeLog::Unprefixed.lead("found").to_string(), "Found");
        assert_eq!(
            ResumeLog::SpliceProxy.lead("found").to_string(),
            "splice proxy: found"
        );
    }

    #[test]
    fn only_a_resumable_download_persists_its_exact_total() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = partial_path(&dir);
        let fresh = PartialDownload::Fresh(DownloadPath::keeping(
            claim(&path),
            CacheQuota::new(0, None),
        ));
        let exact = ContentLength::Exact(crate::nonzero!(4096));
        for (partial, total, expected) in [
            (&fresh, exact, Some(4096)),
            (&fresh, ContentLength::Unknown(crate::nonzero!(4096)), None),
            (
                &PartialDownload::Scratch(CachedFlavor::Permanent),
                exact,
                None,
            ),
            (
                &PartialDownload::Scratch(CachedFlavor::Volatile),
                exact,
                None,
            ),
        ] {
            let metadata = partial.target_metadata(UpstreamMetadata::default(), total);
            assert_eq!(metadata.expected_size, expected, "{total}");
        }
    }

    #[tokio::test]
    async fn the_claim_lasts_until_guard_and_reservation_are_gone() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = partial_path(&dir);

        let resume = prepare(&path)
            .await
            .expect("no partial is a fresh download");
        let reserved = resume.reserved_partial().expect("a kept partial");
        let guard = expect_fresh(resume, "no partial on disk");
        assert!(is_claimed(&path), "claimed");
        assert!(
            !reports_kept(guard),
            "an empty path reports no kept partial"
        );
        assert!(is_claimed(&path), "the reservation still measures the path");
        drop(reserved);
        assert!(!is_claimed(&path), "released");
    }

    #[tokio::test]
    async fn a_claimed_partial_degrades_the_download_to_a_scratch_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = partial_path(&dir);
        seed(&path, b"somebody's resume state");
        let held = claim(&path);

        let before = metrics::PARTIAL_CLAIM_CONTENDED.get();
        let resume = prepare(&path)
            .await
            .expect("a scratch download, not a failure");
        assert_eq!(resume.offset(), 0);
        assert!(matches!(
            resume,
            PartialDownload::Scratch(CachedFlavor::Permanent)
        ));
        assert_eq!(
            resume.fetch_mode(Some(())),
            FetchMode::Fresh(CachedFlavor::Permanent)
        );
        assert!(resume.reserved_partial().is_none());
        assert_eq!(metrics::PARTIAL_CLAIM_CONTENDED.get(), before + 1);
        assert_eq!(
            std::fs::read(&path).expect("read"),
            b"somebody's resume state"
        );
        drop(held);
    }

    /// A path below a regular file fails with `ENOTDIR`, standing in for an
    /// `EIO`.
    #[test]
    fn unlink_and_release_reports_a_failed_stat() {
        let dir = tempfile::tempdir().expect("tempdir");
        let file = dir.path().join("file");
        std::fs::write(&file, b"x").expect("seed");
        let before = metrics::CACHE_IO_FAILURE.get();
        assert!(unlink_and_release(&file.join("x.partial"), None).is_err());
        assert_eq!(
            metrics::CACHE_IO_FAILURE.get() - before,
            1,
            "the failed stat is counted"
        );

        // A missing partial is nothing to release, not an I/O failure (the
        // failed unlink is the caller's to report).
        let before = metrics::CACHE_IO_FAILURE.get();
        assert!(unlink_and_release(&dir.path().join("gone.partial"), None).is_err());
        assert_eq!(metrics::CACHE_IO_FAILURE.get(), before);
    }

    #[tokio::test]
    async fn into_target_rejects_a_size_mismatch_without_counting_io() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("x.partial");
        seed(&path, b"1234");
        let file = nofollow_options().write(true).open(&path).unwrap();
        if !plant_resumable(&file) {
            return;
        }
        let resume = prepare(&path).await.expect("inspect the four-byte partial");
        file.set_len(5)
            .expect("change the size before acquiring the target");
        let before = metrics::CACHE_IO_FAILURE.get();
        let err = resume
            .into_target(Path::new("x.deb"), None)
            .await
            .expect_err("the inspected size must still match");
        assert_eq!(metrics::CACHE_IO_FAILURE.get(), before);
        assert!(
            err.to_string().contains("validate resumed partial size"),
            "{err}"
        );
    }

    /// A hard link made while the upstream answers (a `cp -al` backup) must
    /// not have the resume append into the shared inode.
    #[tokio::test]
    async fn into_target_refuses_a_partial_linked_after_inspection() {
        use std::os::unix::fs::MetadataExt as _;

        let dir = tempfile::tempdir().expect("tempdir");
        let path = partial_path(&dir);
        seed(&path, b"partial-bytes");
        let std_file = std::fs::File::open(&path).expect("open");
        if !plant_resumable(&std_file) {
            return;
        }
        drop(std_file);
        let quota = quota_for(&path);
        let resume = prepare_with_quota(&path, quota.clone())
            .await
            .expect("the partial reopens");
        assert!(matches!(resume, PartialDownload::Resumable(_)));

        let backup = dir.path().join("backup.partial");
        std::fs::hard_link(&path, &backup).expect("link the partial");
        let hardlinked = metrics::PARTIAL_HARDLINKED.get();
        let io_failure = metrics::CACHE_IO_FAILURE.get();
        let err = resume
            .into_target(Path::new("x.deb"), None)
            .await
            .expect_err("a shared inode is never resumed");
        assert!(err.to_string().contains("hard links"), "{err}");
        assert_eq!(
            metrics::PARTIAL_HARDLINKED.get(),
            hardlinked,
            "left to the next inspection"
        );
        assert_eq!(metrics::CACHE_IO_FAILURE.get(), io_failure);
        assert_eq!(std::fs::read(&backup).unwrap(), b"partial-bytes");
        assert!(!is_claimed(&path), "the failed download released the path");

        // The next download discards the partial's own name and starts fresh.
        let next = prepare_with_quota(&path, quota.clone())
            .await
            .expect("a fresh download");
        assert_eq!(
            metrics::PARTIAL_HARDLINKED.get() - hardlinked,
            1,
            "counted once"
        );
        let guard = expect_fresh(next, "the partial still has another link");
        assert!(!path.exists(), "the partial's own name is unlinked");
        assert_eq!(quota.current_size(), 0, "its bytes are released once");
        drop(guard);
        assert_eq!(std::fs::metadata(&backup).unwrap().nlink(), 1);
        assert_eq!(std::fs::read(&backup).unwrap(), b"partial-bytes");
    }

    #[tokio::test]
    async fn tempfile_create_failure_keeps_attempted_random_path() {
        let dir = tempfile::tempdir().expect("tempdir");
        let base = dir.path().join("missing/volatile");
        let before = metrics::CACHE_IO_FAILURE.get();
        let error = create_scratch_file(base.as_path().into(), None)
            .await
            .expect_err("missing parent");
        let report = ErrorReport(&error).to_string();
        let attempted = Path::new(report.split('`').nth(1).expect("quoted path"));
        assert_eq!(attempted.parent(), base.parent(), "{report}");
        assert_eq!(attempted.file_stem(), base.file_name(), "{report}");
        assert!(
            attempted.extension().is_some(),
            "random extension missing: {report}"
        );
        assert_eq!(
            report.matches("create temporary cache file").count(),
            1,
            "{report}"
        );
        assert_eq!(report.matches("(os error").count(), 1, "{report}");
        assert_eq!(metrics::CACHE_IO_FAILURE.get(), before + 1);
    }

    #[cfg(feature = "splice")]
    #[test]
    fn cancelled_scratch_open_unlinks_the_uncollected_file() {
        use std::task::{Context, Waker};

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("volatile");
        let runtime = tokio::runtime::Builder::new_current_thread()
            .max_blocking_threads(1)
            .build()
            .unwrap();
        let resume = pause_blocking_pool(&runtime);
        runtime.block_on(async {
            let mut opening = Box::pin(create_scratch_file(path.as_path().into(), None));
            assert!(
                opening
                    .as_mut()
                    .poll(&mut Context::from_waker(Waker::noop()))
                    .is_pending()
            );
            drop(resume);
            tokio::task::spawn_blocking(|| ()).await.unwrap();
            assert_eq!(dir.path().read_dir().unwrap().count(), 1);
            drop(opening);
            tokio::task::spawn_blocking(|| ()).await.unwrap();
            assert_eq!(dir.path().read_dir().unwrap().count(), 0);
        });
    }

    #[test]
    fn tempfile_is_removed_on_drop_and_kept_after_defuse() {
        let dir = tempfile::tempdir().expect("tempdir");
        let base = dir.path().join("volatile");
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("test runtime");
        let (removed, kept) = runtime.block_on(async {
            let DownloadTarget {
                writer: file,
                guard,
                ..
            } = create_scratch_file(base.as_path().into(), None)
                .await
                .expect("scratch file");
            let removed = guard.to_path_buf();
            assert_ne!(removed, base, "the scratch file gets a random extension");
            assert!(removed.is_file(), "scratch file exists while guarded");
            drop(file);
            drop(guard);

            let DownloadTarget {
                writer: file,
                guard,
                ..
            } = create_scratch_file(dir.path().join("keep").into(), None)
                .await
                .expect("scratch file");
            let kept = guard.to_path_buf();
            guard.defuse();
            drop(file);
            // Runtime shutdown may cancel a queued blocking job that has not
            // started, so wait behind any unlink the defused guard queued.
            tokio::task::spawn_blocking(|| ())
                .await
                .expect("blocking sentinel");
            (removed, kept)
        });
        // Join the blocking workers, and with them any unlink still running.
        drop(runtime);
        assert!(
            !removed.exists(),
            "dropping the guard unlinks the scratch file"
        );
        assert!(kept.is_file(), "defuse hands the file over intact");
    }

    #[tokio::test]
    async fn a_fresh_partial_keeps_its_bytes_for_the_next_attempt() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = partial_path(&dir);
        let fresh = prepare(&path).await.expect("inspect missing partial");
        let DownloadTarget {
            writer: file,
            guard,
            ..
        } = fresh
            .into_target(Path::new("x.deb"), None)
            .await
            .expect("create partial");
        let mut file = file.into_tokio();
        file.write_all(b"hello").await.expect("write");
        file.flush().await.expect("flush");
        drop(file);
        drop(guard);
        assert_eq!(std::fs::read(&path).unwrap(), b"hello");
        assert!(!is_claimed(&path), "the next attempt can claim the partial");
    }

    #[test]
    fn a_request_cancelled_before_inspection_releases_its_claim_at_once() {
        use std::task::{Context, Waker};
        let dir = tempfile::tempdir().expect("tempdir");
        let path = partial_path(&dir);
        seed(&path, b"resumable bytes");
        let runtime = tokio::runtime::Builder::new_current_thread()
            .max_blocking_threads(1)
            .build()
            .unwrap();
        let resume = pause_blocking_pool(&runtime);
        runtime.block_on(async {
            let mut preparing = Box::pin(prepare(&path));
            assert!(
                preparing
                    .as_mut()
                    .poll(&mut Context::from_waker(Waker::noop()))
                    .is_pending()
            );
            drop(preparing);
            // The job still waits for a worker. A retry of the same download
            // must be able to claim the partial and resume it.
            assert!(!is_claimed(&path), "a queued inspection holds no claim");
            drop(resume);
            tokio::task::spawn_blocking(|| ()).await.unwrap();
        });
        assert!(!is_claimed(&path));
        assert_eq!(std::fs::read(&path).unwrap(), b"resumable bytes");
    }

    #[test]
    fn cancelled_stale_partial_removal_holds_the_entry_until_the_unlink() {
        use crate::{active_downloads::ActiveDownloads, test_support::connection_details};
        use futures_util::FutureExt as _;

        let dir = tempfile::tempdir().unwrap();
        let path = partial_path(&dir);
        seed(&path, b"no validator");
        let active = ActiveDownloads::new();
        let details = connection_details("foo_1.0_amd64.deb");
        let runtime = tokio::runtime::Builder::new_current_thread()
            .max_blocking_threads(1)
            .build()
            .unwrap();
        runtime.block_on(async {
            let origin = active.originate(&details);
            let status = origin.registration.reader();
            let quota = quota_for(&path);
            let mut prepare = Box::pin(prepare_partial_resume_at(
                PartialClaim::for_entry(path.as_path().into(), origin.registration.hold_entry()),
                quota.clone(),
                &details.cache_name,
                &details.mirror,
                ResumeLog::Unprefixed,
            ));
            // Collect the inspection but leave the stale file's unlink queued.
            let resume = pause_blocking_pool(&runtime);
            assert!(prepare.as_mut().now_or_never().is_none());
            drop(resume);
            tokio::task::spawn_blocking(|| ()).await.unwrap();
            let resume = pause_blocking_pool(&runtime);
            assert!(prepare.as_mut().now_or_never().is_none());
            drop(prepare);
            drop(origin);
            assert!(status.ended().is_some());
            assert_eq!(active.upstream_slots(), 0);
            assert!(is_claimed(&path));
            assert!(active.is_registered(details.key(), &status));
            drop(resume);
            tokio::task::spawn_blocking(|| ()).await.unwrap();
            assert!(!path.exists());
            assert!(!is_claimed(&path));
            assert_eq!(quota.current_size(), 0);
            assert_eq!(active.len(), 0);
        });
    }

    #[test]
    fn cancelled_create_keeps_the_claim_until_its_job_finishes() {
        use futures_util::FutureExt as _;

        let runtime = tokio::runtime::Builder::new_current_thread()
            .max_blocking_threads(1)
            .build()
            .expect("test runtime");
        let dir = tempfile::tempdir().expect("tempdir");
        let path = partial_path(&dir);
        seed(&path, b"leftover");
        runtime.block_on(async {
            let guard = DownloadPath::keeping(claim(&path), quota_for(&path));
            let mut create = Box::pin(create_partial_file(guard, None));

            // Queue the one job (exclusive open, leftover unlink, retried
            // create) behind a paused worker, then cancel the request.
            let paused = pause_blocking_pool(&runtime);
            assert!(create.as_mut().now_or_never().is_none());
            drop(create);
            assert!(is_claimed(&path), "the queued job still owns the claim");
            drop(paused);
        });
        drop(runtime);
        assert_eq!(
            std::fs::read(&path).expect("read replacement"),
            b"",
            "the queued job replaced the leftover with a new partial"
        );
        assert!(!is_claimed(&path), "the finished job released the claim");
    }

    /// The runtime cancels a job a still running worker spawns during
    /// shutdown.
    #[test]
    fn a_job_cancelled_by_shutdown_is_an_error() {
        use crate::xattr_helpers::XattrValue as _;
        use futures_util::FutureExt as _;

        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("x.partial");
        seed(&path, b"12345");
        let handle = shut_down_runtime();
        let _context = handle.enter();
        let io_failure = metrics::CACHE_IO_FAILURE.get();

        let scratch = create_scratch_file(dir.path().join("volatile").into(), None);
        assert!(scratch.now_or_never().expect("cancelled").is_err());
        assert!(prepare(&path).now_or_never().expect("cancelled").is_err());
        let create =
            create_partial_file(DownloadPath::keeping(claim(&path), quota_for(&path)), None);
        assert!(create.now_or_never().expect("cancelled").is_err());
        let resume = PartialDownload::Resumable(ResumablePartial {
            file: nofollow_options().read(true).open(&path).unwrap(),
            guard: DownloadPath::keeping(claim(&path), quota_for(&path)),
            stored: UpstreamMetadata::default(),
            offset: crate::nonzero!(5),
            expected_total: None,
            validator: ETag::parse("\"strong\"").unwrap().into_strong().unwrap(),
        })
        .into_target(Path::new("x.deb"), None);
        assert!(resume.now_or_never().expect("cancelled").is_err());
        let renew = DownloadPath::keeping(claim(&path), quota_for(&path)).renew();
        assert!(renew.now_or_never().expect("cancelled").is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"12345");
        assert!(!is_claimed(&path), "every failure released the claim");
        assert_eq!(metrics::CACHE_IO_FAILURE.get(), io_failure);
    }

    #[test]
    fn cancelled_commit_still_reports_and_removes_a_checksum_mismatch() {
        use crate::{
            cache_layout::{ByHashContent, ResourceKind},
            config::WireHost,
            deb_mirror::{Mirror, MirrorKind},
            index_parser::HashAlgo,
            test_support::{
                ThreadEvents, connection_details, download_barrier, install_test_cache,
            },
        };
        use futures_util::FutureExt as _;
        use std::io::Write as _;
        use std::num::NonZero;
        let dir = install_test_cache();
        // The commit job logs on the blocking worker.
        let events = ThreadEvents::new();
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .max_blocking_threads(1)
            .on_thread_start({
                let events = events.clone();
                move || events.install()
            })
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let path = CachePath::from(partial_path(&dir));
            let other_bytes = QUOTA_BLOCK_SIZE;
            let quota = CacheQuota::new(other_bytes, None);
            let partial = prepare_with_quota(&path, quota.clone()).await.unwrap();
            let mut details = connection_details(&"00".repeat(32));
            // On a port of its own, which the verdict's line must name.
            details.mirror = Mirror::new(
                WireHost::new("fixture.test").expect("valid host"),
                NonZero::new(8080),
                "debian".into(),
                MirrorKind::Structured,
            );
            details.resource_kind = ResourceKind::ByHash(HashAlgo::Sha256, ByHashContent::Other);
            let reserved = partial.reserved_partial();
            let target = partial
                .into_target(Path::new(&details.cache_name), None)
                .await
                .unwrap();
            let (active, barrier, mut writer) =
                download_barrier(&details, target, &quota, reserved).await;
            writer
                .write("write test partial", |mut file| {
                    file.write_all(&vec![42; 1024 * 1024])
                })
                .await
                .unwrap();
            let rename = barrier
                .begin_rename(async { Ok(writer.drain(None)?) })
                .await
                .unwrap();
            let destination = details.cache_file_path();
            let resume = pause_blocking_pool(&runtime);
            let mut commit = Box::pin(rename.commit());
            assert!(commit.as_mut().now_or_never().is_none());
            drop(commit);
            assert!(path.exists());
            assert_eq!(active.len(), 1);
            resume.send(()).unwrap();
            tokio::task::spawn_blocking(|| ()).await.unwrap();
            assert!(!path.exists());
            assert!(!destination.exists());
            assert_eq!(active.len(), 0);
            assert_eq!(quota.current_size(), other_bytes);
        });
        assert!(
            events.seen().iter().any(|(level, message)| {
                *level == tracing::Level::WARN
                    && message.starts_with("Checksum mismatch for ")
                    && message.contains(" from mirror fixture.test:8080/debian;")
            }),
            "the job reports the verdict its cancelled commit cannot"
        );
    }

    #[tokio::test]
    async fn create_partial_file_replaces_a_leftover_instead_of_truncating_it() {
        use std::os::unix::fs::MetadataExt as _;

        let dir = tempfile::tempdir().expect("tempdir");
        let path = partial_path(&dir);
        seed(&path, b"");
        // Held open across the call, so the old inode stays allocated and its
        // number cannot be handed straight back to the new file.
        let leftover = std::fs::File::open(&path).expect("open leftover");
        let planted = plant_raw::<ETag>(&leftover, b"\"old\"");
        let old_ino = leftover.metadata().expect("stat leftover").ino();

        let DownloadTarget {
            writer: file,
            guard,
            ..
        } = create_partial_file(DownloadPath::keeping(claim(&path), quota_for(&path)), None)
            .await
            .expect("create over a leftover");
        let file = file.into_regular(&path).expect("stat new partial");
        assert_eq!(guard.as_ref(), path.as_path());
        assert_ne!(
            file.metadata().ino(),
            old_ino,
            "the download starts on a new inode"
        );
        if planted {
            assert!(
                xattr_helpers::read::<ETag>(file.file(), &path).is_none(),
                "the leftover's xattrs stay with the leftover"
            );
        }
        assert!(reports_kept(guard), "the created partial is reported kept");
        drop(leftover);
    }

    #[tokio::test]
    async fn preparing_a_non_regular_partial_leaves_it_untouched() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = partial_path(&dir);
        std::fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
        nix::unistd::mkfifo(&path, nix::sys::stat::Mode::S_IRWXU).expect("mkfifo");

        let before = metrics::CACHE_NON_REGULAR.get();
        let failure = prepare(&path).await.err().expect("a FIFO is not a partial");
        assert!(
            metrics::CACHE_NON_REGULAR.get() > before,
            "the anomaly is counted"
        );
        drop(failure);
        assert!(path.exists(), "the guard keeps the path untouched");
    }

    /// The FIFO test above cannot catch a lost `O_NONBLOCK`: Linux opens a
    /// FIFO read-write without blocking either way.
    #[tokio::test]
    async fn a_resumable_partial_is_opened_nonblocking() {
        use nix::fcntl::{FcntlArg, OFlag, fcntl};
        use std::os::fd::AsFd as _;

        let dir = tempfile::tempdir().expect("tempdir");
        let path = partial_path(&dir);
        seed(&path, b"partial-bytes");
        let std_file = std::fs::File::open(&path).expect("open");
        if !plant_resumable(&std_file) {
            return;
        }
        drop(std_file);

        let resume = prepare(&path).await.expect("the partial reopens");
        let file = match &resume {
            PartialDownload::Resumable(ResumablePartial { file, .. }) => Some(file),
            PartialDownload::Fresh(_) | PartialDownload::Scratch(_) => None,
        };
        assert!(file.is_some(), "the partial is resumable");
        let flags = OFlag::from_bits_truncate(
            fcntl(file.expect("asserted above").as_fd(), FcntlArg::F_GETFL).expect("F_GETFL"),
        );
        assert!(
            flags.contains(OFlag::O_NONBLOCK),
            "inspection must open without blocking, got {flags:?}"
        );
    }

    #[tokio::test]
    async fn prepare_partial_resume_discards_a_hardlinked_partial() {
        use std::os::unix::fs::MetadataExt as _;

        let dir = tempfile::tempdir().expect("tempdir");
        let path = partial_path(&dir);
        let other = dir.path().join("verified.deb");
        let original = b"previously verified package bytes";
        std::fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
        std::fs::write(&other, original).expect("seed the other name");
        std::fs::hard_link(&other, &path).expect("link the partial to it");

        let before = metrics::PARTIAL_HARDLINKED.get();
        let resume = prepare(&path)
            .await
            .expect("a hardlinked partial is a fresh download");
        assert_eq!(metrics::PARTIAL_HARDLINKED.get() - before, 1, "counted");
        assert_eq!(resume.offset(), 0);
        let guard = expect_fresh(resume, "a shared inode is never resumed");
        assert!(!path.exists(), "the partial's own name is unlinked");
        assert_eq!(
            guard.as_ref(),
            path.as_path(),
            "the guard still reserves the path"
        );

        assert!(
            !reports_kept(guard),
            "the unlinked partial is not reported kept"
        );
        let other_meta = std::fs::metadata(&other).expect("the other name stays");
        assert_eq!(other_meta.nlink(), 1, "only the partial's link is gone");
        assert_eq!(
            std::fs::read(&other).expect("read the other name"),
            original
        );
    }

    #[tokio::test]
    async fn prepare_partial_resume_discards_a_partial_without_etag() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = partial_path(&dir);
        seed(&path, b"stale");

        let resume = prepare(&path)
            .await
            .expect("a discarded partial is a fresh download");
        assert_eq!(resume.offset(), 0);
        let guard = expect_fresh(resume, "no ETag means no resume");
        assert!(!path.exists(), "the stale partial is unlinked");
        assert_eq!(
            guard.as_ref(),
            path.as_path(),
            "the guard still reserves the path"
        );
    }

    #[tokio::test]
    async fn an_unremovable_stale_partial_fails_the_download() {
        use std::os::unix::fs::PermissionsExt as _;

        if nix::unistd::Uid::effective().is_root() {
            // root ignores mode bits, so the unlink would succeed.
            return;
        }
        let dir = tempfile::tempdir().expect("tempdir");
        let path = partial_path(&dir);
        seed(&path, b"stale");
        let parent = path.parent().expect("parent");
        let mode = |mode| std::fs::Permissions::from_mode(mode);
        std::fs::set_permissions(parent, mode(0o500)).expect("chmod");

        let before = metrics::CACHE_IO_FAILURE.get();
        let prepared = prepare(&path).await;
        std::fs::set_permissions(parent, mode(0o700)).expect("chmod back");

        // A fresh download would reserve quota adopting nothing, and its
        // rollback would charge the surviving file a second time.
        assert!(
            prepared.is_err(),
            "the surviving partial must not start a fresh download"
        );
        assert!(
            metrics::CACHE_IO_FAILURE.get() > before,
            "the failed unlink is counted"
        );
        assert!(path.exists(), "the partial stays on disk");
    }

    #[tokio::test]
    async fn prepare_partial_resume_discards_a_partial_with_a_weak_etag() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = partial_path(&dir);
        seed(&path, b"partial-bytes");
        let std_file = std::fs::File::open(&path).expect("open");
        if !plant_raw::<ETag>(&std_file, b"W/\"weak\"") {
            // Filesystem without user xattrs: nothing to gate on here.
            return;
        }
        drop(std_file);

        let resume = prepare(&path)
            .await
            .expect("a discarded partial is a fresh download");
        assert_eq!(resume.offset(), 0);
        assert_eq!(
            resume.fetch_mode::<()>(None),
            FetchMode::Fresh(CachedFlavor::Permanent),
            "a weak tag must never be sent as If-Range"
        );
        assert!(
            matches!(resume, PartialDownload::Fresh(_)),
            "a weak ETag makes the partial unresumable"
        );
        assert!(!path.exists(), "the stale partial is unlinked");
    }

    #[tokio::test]
    async fn resume_requires_the_current_length_to_have_been_synced() {
        use std::io::Write as _;

        let dir = tempfile::tempdir().unwrap();
        let path: CachePath = partial_path(&dir).into();
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let mut writer = nofollow_options()
            .create_new(true)
            .write(true)
            .open(&path)
            .unwrap();
        writer.write_all(b"first").unwrap();
        if !plant_raw::<ETag>(&writer, b"\"strong\"") {
            return;
        }

        assert!(matches!(
            inspect_partial_file(&path).unwrap(),
            PartialInspection::Unsynced
        ));
        sync_for_resume(&writer, &path).unwrap();
        assert_eq!(prepare(&path).await.unwrap().offset(), 5);

        // A cancelled or failed append leaves the previous sync marker behind.
        writer.write_all(b" tail").unwrap();
        let failures = metrics::CACHE_IO_FAILURE.get();
        let failed = sync_for_resume_with(&writer, &path, |_file| {
            Err(std::io::ErrorKind::StorageFull.into())
        });
        assert!(failed.is_err());
        assert_eq!(metrics::CACHE_IO_FAILURE.get(), failures + 1);
        assert_eq!(
            xattr_helpers::read::<SyncedSize>(&writer, &path),
            Some(SyncedSize(5))
        );
        drop(writer);
        let quota = quota_for(&path);
        let next = prepare_with_quota(&path, quota.clone()).await.unwrap();
        drop(expect_fresh(
            next,
            "the stored length only covers the first write",
        ));
        assert!(!path.exists());
        assert_eq!(quota.current_size(), 0);
    }

    #[tokio::test]
    async fn prepare_partial_resume_resumes_a_partial_with_etag() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = partial_path(&dir);
        seed(&path, b"partial-bytes");
        let std_file = std::fs::File::open(&path).expect("open");
        if !plant_resumable(&std_file) {
            // Filesystem without user xattrs: the resume branch cannot be
            // exercised here.
            return;
        }
        let stored_lm = "Thu, 01 Jan 2004 00:00:00 GMT";
        assert!(
            plant_raw::<LastModified>(&std_file, stored_lm.as_bytes()),
            "the ETag planted, so the Last-Modified attribute must too"
        );
        drop(std_file);

        let mut resume = prepare(&path).await.expect("the partial reopens");
        assert_resume_request(&resume, None);
        let nothing_repeated = UpstreamMetadata::default();
        let total = ContentLength::Exact(crate::nonzero!(4096));
        assert_eq!(
            resume.target_metadata(nothing_repeated.clone(), total),
            TargetMetadata {
                validators: Arc::new(UpstreamMetadata::from_upstream(
                    Some("\"strong\""),
                    Some(stored_lm)
                )),
                expected_size: Some(4096),
                target: TargetFile::Resumed,
            }
        );

        // A rejected resume (416 upstream) downgrades to a fresh download on
        // the same path.
        resume.discard_resume().await.unwrap();
        assert_eq!(resume.offset(), 0);
        assert!(
            matches!(resume, PartialDownload::Fresh(_)),
            "discard_resume yields Fresh"
        );
        assert_eq!(
            resume.target_metadata(nothing_repeated, total),
            TargetMetadata {
                validators: Arc::default(),
                expected_size: Some(4096),
                target: TargetFile::New,
            },
            "a discarded partial's validators describe nothing the download serves"
        );
        assert!(!path.exists(), "the stale partial is unlinked");
    }

    #[tokio::test]
    async fn a_resumed_target_appends_at_the_offset_sent_upstream() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = partial_path(&dir);
        seed(&path, b"partial-bytes");
        let std_file = std::fs::File::open(&path).expect("open");
        if !plant_resumable(&std_file) {
            // Filesystem without user xattrs: the resume branch cannot be
            // exercised here.
            return;
        }
        assert!(
            plant_raw::<xattr_helpers::ExpectedSize>(&std_file, b"4096"),
            "the ETag planted, so the expected-size attribute must too"
        );
        drop(std_file);

        let resume = prepare(&path).await.expect("the partial reopens");
        assert_resume_request(&resume, Some(4096));
        let DownloadTarget {
            writer: file,
            guard,
            ..
        } = resume
            .into_target(Path::new("x.deb"), None)
            .await
            .expect("acquire resume target");
        let mut file = file.into_tokio();
        file.write_all(b"!")
            .await
            .expect("append after the inspected prefix");
        file.flush().await.expect("flush");
        assert_eq!(std::fs::read(&path).unwrap(), b"partial-bytes!");
        guard.remove_blocking();
        assert!(!path.exists(), "explicit removal unlinks the partial");
        assert!(!is_claimed(&path), "removal releases the claim");
    }

    #[tokio::test]
    async fn removing_a_kept_partial_releases_its_bytes() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = partial_path(&dir);
        seed(&path, b"stale");
        // Ten blocks of cached files plus the 5-byte kept partial, accounted
        // as one block.
        let quota = CacheQuota::new(11 * QUOTA_BLOCK_SIZE, None);

        // Without an ETag the partial is discarded.
        let resume = prepare_with_quota(&path, quota.clone())
            .await
            .expect("a discarded partial is a fresh download");
        assert_eq!(quota.current_size(), 10 * QUOTA_BLOCK_SIZE);
        let guard = expect_fresh(resume, "no ETag means no resume");

        std::fs::write(&path, b"leftover!").expect("plant leftover");
        let DownloadTarget {
            writer: file,
            guard,
            ..
        } = create_partial_file(guard, None)
            .await
            .expect("create over a leftover");
        assert_eq!(
            quota.current_size(),
            9 * QUOTA_BLOCK_SIZE,
            "the 9-byte leftover's block is released"
        );
        drop(file);
        drop(guard);
    }

    #[tokio::test]
    async fn prepare_partial_resume_treats_an_empty_partial_as_fresh() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = partial_path(&dir);
        seed(&path, b"");

        let resume = prepare(&path)
            .await
            .expect("an empty partial is a fresh download");
        assert_eq!(resume.offset(), 0);
        assert!(matches!(resume, PartialDownload::Fresh(_)));
    }
}
