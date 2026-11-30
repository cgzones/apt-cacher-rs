//! Partial-download file lifecycle: the `.partial` file a permanent download
//! is written to, the random temp file a volatile one uses, and the
//! [`TempPath`] guard that decides what happens to either on drop.
//!
//! One download runs `InitBarrier` (`guards.rs`) -> [`prepare_partial_resume`]
//! (open or reserve the `.partial`) -> [`PartialDownload::into_target`] ->
//! `RenameBarrier::commit` (`guards.rs`), which consumes the [`TempPath`] on
//! the atomic rename. The `.partial` lives in the `tmp/` sibling of the
//! rename target ([`CachePaths::partial_file`]) so that rename never crosses
//! a filesystem.
//!
//! [`prepare_partial_resume`] claims the `.partial` path before it touches it
//! (`partial_claim`), and every guard over a kept partial carries that claim,
//! so cleanup's `tmp/` reap leaves the file alone for as long as the download
//! may still use it.

use std::{fmt, ops::Deref, path::Path};

use tracing::{debug, error, info, warn};

use crate::{
    cache_metadata::{TargetFile, UpstreamMetadata, write_upstream_metadata_blocking},
    cache_paths::{CachePath, CachePaths},
    cache_quota::{CacheQuota, ReservedPartial, partial_len},
    deb_mirror,
    error::ErrorReport,
    fs_open::{count_cache_failure, nofollow_options},
    global_cache_quota,
    guards::InitBarrier,
    http_etag::{ETag, StrongETag},
    http_last_modified::LastModified,
    humanfmt::HumanFmt,
    metrics,
    partial_claim::PartialClaim,
    transfer_error::CacheError,
    warn_once_or_info, xattr_helpers,
};

/// Validators to persist when Hyper acquires its output file. Splice waits
/// for its range decision before writing the same attributes.
pub(crate) struct TargetMetadata {
    pub(crate) validators: std::sync::Arc<UpstreamMetadata>,
    pub(crate) expected_size: Option<u64>,
}

impl TargetMetadata {
    fn write(&self, file: &std::fs::File, path: &Path, target: TargetFile) {
        if xattr_helpers::xattr_supported() {
            write_upstream_metadata_blocking(
                file,
                path,
                &self.validators,
                self.expected_size,
                target,
            );
        }
    }
}

/// Tri-state of an in-progress download's partial-file handling.
///
/// - `Scratch`: non-permanent cache flavor — no partial-file semantics; caller creates a
///   random temp file for the download.
/// - `Fresh`: permanent cache flavor with no valid existing partial; the guard reserves
///   the deterministic partial path so a failed download can be resumed on the next attempt.
/// - `Resumable`: permanent cache flavor with an existing valid partial whose file handle
///   has been held open since the size/ETag check (avoiding TOCTOU); caller resumes from
///   `file`'s current offset. `stored` holds the validators the first attempt persisted
///   on the partial (its `ETag` is always set: it is what made the partial resumable).
///
/// Both guards are `OnDrop::Keep`: a partial survives a transient failure
/// (upstream 5xx, a fallback to another backend) and is picked up by the next
/// attempt. Discarding one is always explicit: [`Self::discard_resume`] for
/// a stale partial (a 200 answering an unsupported `Range`, a 416, an invalid
/// `Content-Range`), `TempPath::remove_blocking` for known-bad bytes.
pub(crate) enum PartialDownload {
    Scratch,
    Fresh(TempPath),
    Resumable(ResumablePartial),
}

/// Evidence read from the open partial. Only this module can construct it.
pub(crate) struct ResumablePartial {
    file: std::fs::File,
    guard: TempPath,
    stored: UpstreamMetadata,
    offset: std::num::NonZero<u64>,
    expected_total: Option<u64>,
    validator: StrongETag,
}

impl PartialDownload {
    /// Downgrade a `Resumable` state to `Fresh` by removing the stale partial file and
    /// re-creating the guard for the same path.  No-op for `Fresh` and `Scratch`.
    pub(crate) async fn discard_resume(&mut self) {
        *self = match std::mem::replace(self, Self::Scratch) {
            Self::Scratch => Self::Scratch,
            Self::Fresh(guard) => Self::Fresh(guard),
            Self::Resumable(ResumablePartial { file, guard, .. }) => {
                drop(file);
                Self::Fresh(guard.renew().await)
            }
        };
    }

    /// The validators the partial's first attempt stored, while the download
    /// still resumes it, for [`UpstreamMetadata::inherit_resumed`].
    pub(crate) fn resumed_validators(&self) -> Option<&UpstreamMetadata> {
        match self {
            Self::Resumable(ResumablePartial { stored, .. }) => Some(stored),
            Self::Fresh(_) | Self::Scratch => None,
        }
    }

    pub(crate) fn offset(&self) -> u64 {
        match self {
            Self::Resumable(partial) => partial.offset.get(),
            Self::Fresh(_) | Self::Scratch => 0,
        }
    }

    #[cfg(test)]
    fn expected_total(&self) -> Option<u64> {
        match self {
            Self::Resumable(partial) => partial.expected_total,
            Self::Fresh(_) | Self::Scratch => None,
        }
    }

    pub(crate) fn resume_state(&self) -> Option<crate::upstream_head::ResumeState<'_>> {
        match self {
            Self::Resumable(partial) => Some(crate::upstream_head::ResumeState::new(
                partial.offset,
                partial.expected_total,
                &partial.validator,
            )),
            Self::Fresh(_) | Self::Scratch => None,
        }
    }

    /// Select exactly one kind of upstream request. Scratch targets are also
    /// used for permanent files whose deterministic partial is still claimed.
    pub(crate) fn fetch_mode<C>(
        &self,
        flavor: crate::cache_layout::CachedFlavor,
        cached: Option<C>,
    ) -> crate::upstream_head::FetchMode<'_, C> {
        use crate::{cache_layout::CachedFlavor, upstream_head::FetchMode};
        match flavor {
            CachedFlavor::Permanent => self
                .resume_state()
                .map_or(FetchMode::Fresh(flavor), FetchMode::Resume),
            CachedFlavor::Volatile => {
                cached.map_or(FetchMode::Fresh(flavor), FetchMode::Revalidate)
            }
        }
    }

    #[cfg(test)]
    fn if_range(&self) -> Option<&str> {
        self.resume_state().map(|state| state.if_range().as_ref())
    }

    /// The partial a quota reservation for this download accounts: `None`
    /// for a scratch file, which is never kept. It shares the guard's claim
    /// on the path, which the reservation's drop still measures.
    pub(crate) fn reserved_partial(&self) -> Option<ReservedPartial> {
        match self {
            Self::Scratch => None,
            Self::Fresh(guard) => guard.claim().map(|claim| ReservedPartial::new(claim, 0)),
            Self::Resumable(ResumablePartial { guard, offset, .. }) => guard
                .claim()
                .map(|claim| ReservedPartial::new(claim, offset.get())),
        }
    }

    /// Only a resumed partial can carry xattrs of an earlier attempt; a
    /// `Fresh` partial and a scratch file are created with `O_EXCL`.
    #[cfg(feature = "splice")]
    pub(crate) fn target_file(&self) -> TargetFile {
        match self {
            Self::Resumable(_) => TargetFile::Resumed,
            Self::Fresh(_) | Self::Scratch => TargetFile::New,
        }
    }

    /// Open or create the file the body is written into, taking over the path
    /// guard; the caller reports the failure.
    ///
    /// A `Resumable` whose length disagrees with `resume_offset` is a
    /// consistency failure, not a syscall failure: it leaves
    /// `CACHE_IO_FAILURE` alone.
    pub(crate) async fn into_target(
        self,
        filename: &Path,
        initial: Option<TargetMetadata>,
    ) -> Result<(tokio::fs::File, TempPath), CacheError> {
        use std::io::Seek as _;

        match self {
            Self::Resumable(ResumablePartial {
                mut file,
                guard,
                offset,
                ..
            }) => tokio::task::spawn_blocking(move || {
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
                if let Some(initial) = initial {
                    initial.write(&file, &guard, TargetFile::Resumed);
                }
                Ok((tokio::fs::File::from_std(file), guard))
            })
            .await
            .unwrap_or_else(|err| Err(job_failed("prepare partial resume", err))),
            Self::Fresh(guard) => create_partial_file(guard, 0o640, initial).await,
            Self::Scratch => {
                let path = CachePaths::global().scratch_file(filename);
                tokio_tempfile(path, 0o640, initial).await
            }
        }
    }
}

/// Open any existing partial download for `ibarrier`'s target and decide
/// whether it can be safely resumed.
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
    ibarrier: &InitBarrier,
    speaker: ResumeLog,
) -> Result<PartialDownload, PartialOpenFailure> {
    let path = partial_path_for_barrier(CachePaths::global(), ibarrier);
    let quota = Some(global_cache_quota().clone());
    prepare_partial_resume_at(path, quota, ibarrier.debname(), ibarrier.mirror(), speaker).await
}

/// Which backend's voice [`prepare_partial_resume`]'s lines take. The hyper
/// path logs unprefixed sentences, the splice path its subsystem prefix,
/// and the two capitalize the first word differently, so the line start is
/// rendered here rather than by concatenating a prefix.
#[derive(Clone, Copy, Debug)]
pub(crate) enum ResumeLog {
    #[cfg_attr(
        not(any(feature = "hyper", test)),
        expect(dead_code, reason = "only the hyper backend logs unprefixed")
    )]
    Unprefixed,
    #[cfg_attr(
        not(any(feature = "splice", test)),
        expect(dead_code, reason = "only the splice backend carries a prefix")
    )]
    SpliceProxy,
}

impl ResumeLog {
    /// `word` as a line's first word: capitalized when unprefixed, lowercase
    /// after the `splice proxy:` prefix.
    fn lead(self, word: &'static str) -> impl fmt::Display {
        fmt::from_fn(move |f| match self {
            Self::Unprefixed => {
                let mut chars = word.chars();
                match chars.next() {
                    Some(first) => write!(f, "{}{}", first.to_ascii_uppercase(), chars.as_str()),
                    None => Ok(()),
                }
            }
            Self::SpliceProxy => write!(f, "splice proxy: {word}"),
        })
    }
}

/// [`prepare_partial_resume`] free of the global lookups, for unit tests.
async fn prepare_partial_resume_at(
    path: CachePath,
    quota: Option<CacheQuota>,
    debname: &str,
    mirror: &deb_mirror::Mirror,
    speaker: ResumeLog,
) -> Result<PartialDownload, PartialOpenFailure> {
    let claim = match PartialClaim::acquire(path) {
        Ok(claim) => claim,
        Err(path) => {
            metrics::PARTIAL_CLAIM_CONTENDED.increment();
            warn_once_or_info!(
                "{} download {path} for {debname} from mirror {mirror} is still held by an earlier download of it; downloading into a scratch file without resuming",
                speaker.lead("partial")
            );
            return Ok(PartialDownload::Scratch);
        }
    };
    match open_partial_file(claim, quota).await {
        Ok((
            OpenedPartial {
                file,
                size,
                validators,
            },
            guard,
        )) if size > 0 => {
            if let Some(ResumeValidators {
                if_range,
                last_modified,
                expected_total,
            }) = validators
            {
                let stored = UpstreamMetadata {
                    etag: Some(if_range.as_etag().clone()),
                    last_modified,
                };
                if let Some(total) = expected_total {
                    info!(
                        "{} partial download ({} out of {}) for {debname} from mirror {mirror}, will attempt resume",
                        speaker.lead("found"),
                        HumanFmt::Size(size),
                        HumanFmt::Size(total),
                    );
                } else {
                    info!(
                        "{} partial download ({}, total size unknown) for {debname} from mirror {mirror}, will attempt resume",
                        speaker.lead("found"),
                        HumanFmt::Size(size),
                    );
                }

                Ok(PartialDownload::Resumable(ResumablePartial {
                    file,
                    guard,
                    stored,
                    offset: std::num::NonZero::new(size).expect("nonempty partial"),
                    expected_total,
                    validator: if_range,
                }))
            } else {
                warn!(
                    "{} download for {debname} from mirror {mirror} lacks a strong upstream ETag, discarding instead of resuming",
                    speaker.lead("partial"),
                );
                drop(file);
                Ok(PartialDownload::Fresh(guard.renew().await))
            }
        }
        Ok((_, guard)) | Err(PartialOpenError::NotFound(guard)) => {
            Ok(PartialDownload::Fresh(guard))
        }
        // Recoverable without touching the other names: unlinking ours
        // removes one link, and the fresh download starts on a new inode.
        Err(PartialOpenError::HardLinked { nlink, guard }) => {
            metrics::PARTIAL_HARDLINKED.increment();
            warn!(
                "{} download {guard} for {debname} from mirror {mirror} has {nlink} hard links instead of one, discarding instead of resuming to leave the other links untouched",
                speaker.lead("partial")
            );
            Ok(PartialDownload::Fresh(guard.renew().await))
        }
        Err(PartialOpenError::Failed { failure, guard }) => {
            Err(PartialOpenFailure { failure, guard })
        }
    }
}

/// Why `open_partial_file` did not hand back a resumable file.
#[derive(Debug)]
enum PartialOpenError {
    /// The normal fresh-download case, not logged and not counted.
    NotFound(TempPath),
    /// A regular file whose link count is `nlink`, not one: resuming would
    /// write an inode other names share.
    HardLinked { nlink: u64, guard: TempPath },
    /// Any other open/stat/seek failure, already counted, or a cancelled or
    /// panicked open job ([`job_failed`]), which counts nowhere.
    Failed {
        failure: CacheError,
        guard: TempPath,
    },
}

/// [`prepare_partial_resume`] could not open the deterministic partial path.
/// The guard is `OnDrop::Keep`, so dropping it touches nothing on disk.
#[derive(Debug)]
pub(crate) struct PartialOpenFailure {
    pub(crate) failure: CacheError,
    pub(crate) guard: TempPath,
}

/// What [`TempPath`]'s `Drop` does with the file it guards.
enum OnDrop {
    /// Leave it on disk: a `.partial` at its deterministic path, which a
    /// retried download resumes from. The guard holds the download's claim
    /// on the path until it drops.
    Keep {
        claim: PartialClaim,
        quota: Option<CacheQuota>,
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

/// A guard over a temporary file path.
pub(crate) struct TempPath {
    on_drop: OnDrop,
}

impl TempPath {
    fn keeping(claim: PartialClaim, quota: Option<CacheQuota>) -> Self {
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

    fn claim(&self) -> Option<PartialClaim> {
        match &self.on_drop {
            OnDrop::Keep {
                claim,
                quota: _,
                on_disk: _,
            } => Some(claim.clone()),
            OnDrop::Remove(_) | OnDrop::Defused => None,
        }
    }

    fn quota(&self) -> Option<&CacheQuota> {
        match &self.on_drop {
            OnDrop::Keep {
                claim: _,
                quota,
                on_disk: _,
            } => quota.as_ref(),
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

    #[cfg(test)]
    fn keeps_file(&self) -> bool {
        matches!(
            self.on_drop,
            OnDrop::Keep {
                claim: _,
                quota: _,
                on_disk: true,
            }
        )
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
        // Defused either way: an explicit removal never reports a kept file.
        let _freed = remove_and_release(&self, self.quota());
        self.defuse();
    }

    /// Remove the underlying file and hand back the same guard, still
    /// `OnDrop::Keep` so a retried download can be resumed on failure. The
    /// claim is held throughout.
    async fn renew(mut self) -> Self {
        tokio::task::spawn_blocking(move || {
            let freed = remove_and_release(&self, self.quota());
            self.set_on_disk(!freed);
            self
        })
        .await
        .expect("partial removal should not panic")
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

/// [`unlink_and_release`] that logs a failure; whether the path is free.
#[must_use]
fn remove_and_release(path: &CachePath, quota: Option<&CacheQuota>) -> bool {
    if let Err(err) = unlink_and_release(path, quota) {
        // NotFound is still a WARN here: the path is supposed to exist for the
        // lifetime of the TempPath guard, so a missing file means something
        // outside us deleted it (operator, FS issue): cleanup leaves a
        // claimed partial alone.
        if err.kind() == std::io::ErrorKind::NotFound {
            warn!(
                "Failed to remove partial file {path}; continuing without it:  {}",
                ErrorReport(&err)
            );
        } else {
            count_cache_failure(&err);
            error!(
                "Failed to remove partial file {path}; it stays on disk:  {}",
                ErrorReport(&err)
            );
            return false;
        }
    }
    true
}

impl fmt::Debug for TempPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.on_drop {
            OnDrop::Keep {
                claim,
                quota,
                on_disk,
            } => f
                .debug_struct("Keep")
                .field("path", claim.path())
                .field("accounted", &quota.is_some())
                .field("on_disk", on_disk)
                .finish(),
            OnDrop::Remove(path) => f.debug_tuple("Remove").field(path).finish(),
            OnDrop::Defused => f.write_str("Defused"),
        }
    }
}

impl Drop for TempPath {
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
                    "Keeping partial download file {} for future resumption",
                    claim.path()
                );
            }
            OnDrop::Remove(path) => {
                tokio::task::spawn_blocking(move || {
                    if let Err(err) = std::fs::remove_file(&path) {
                        // A scratch file gone already is a concurrent removal,
                        // which counts nowhere.
                        if err.kind() != std::io::ErrorKind::NotFound {
                            count_cache_failure(&err);
                        }
                        error!(
                            "Failed to remove temporary file {path}; it stays on disk:  {}",
                            ErrorReport(&err)
                        );
                    } else {
                        debug!("Removed temporary file {path}");
                    }
                });
            }
        }
    }
}

impl Deref for TempPath {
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

impl fmt::Display for TempPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.deref().fmt(f)
    }
}

impl AsRef<Path> for TempPath {
    fn as_ref(&self) -> &Path {
        self
    }
}

/// Appended to a `debname` to name its resumable download in the mirror's
/// `tmp/` directory; `cache_layout::MAX_DEBNAME_LEN` reserves room for it.
pub(crate) const PARTIAL_SUFFIX: &str = ".partial";

/// Runtime shutdown cancels a job spawned meanwhile. That fails the download,
/// as with `tokio::fs`; a panic would abort a release build. Intentionally does
/// not bump `CACHE_IO_FAILURE`: no file operation failed.
fn job_failed(operation: &'static str, err: tokio::task::JoinError) -> CacheError {
    CacheError::io(operation, std::io::Error::other(err))
}

/// Create a readable/writable temporary file with a unique extension.
/// Splice demotion duplicates this descriptor to read the growing file without
/// reopening its pathname.
pub(crate) async fn tokio_tempfile(
    mut path: CachePath,
    mode: u32,
    initial: Option<TargetMetadata>,
) -> Result<(tokio::fs::File, TempPath), CacheError> {
    tokio::task::spawn_blocking(move || {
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
            match nofollow_options()
                .create_new(true)
                .read(true)
                .write(true)
                .mode(mode)
                .open(&path)
            {
                Ok(file) => {
                    let guard = TempPath::scratch(path);
                    if let Some(initial) = initial {
                        initial.write(&file, &guard, TargetFile::New);
                    }
                    return Ok((tokio::fs::File::from_std(file), guard));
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
    .unwrap_or_else(|err| Err(job_failed("create temporary cache file", err)))
}

/// The `tmp/` sibling of the eventual rename target
/// (`{anchor}/tmp/{debname}.partial`), so the atomic `rename(2)` after the
/// download finishes stays within the same filesystem.
///
/// The site comes from [`InitBarrier::site`], which resolves the alias'
/// main host exactly like `ConnectionDetails::site` does for the rename
/// target; using the same host on both sides is what keeps the sibling
/// guarantee.
fn partial_path_for_barrier(paths: CachePaths<'_>, ibarrier: &InitBarrier) -> CachePath {
    let filename = format!("{debname}{PARTIAL_SUFFIX}", debname = ibarrier.debname());
    paths.partial_file(ibarrier.layout(), ibarrier.site(), Path::new(&filename))
}

struct OpenedPartial {
    file: std::fs::File,
    size: u64,
    validators: Option<ResumeValidators>,
}

struct ResumeValidators {
    if_range: StrongETag,
    last_modified: Option<LastModified>,
    expected_total: Option<u64>,
}

impl ResumeValidators {
    fn read(file: &std::fs::File, path: &Path) -> Option<Self> {
        let if_range = xattr_helpers::read::<ETag>(file, path)?.into_strong()?;
        Some(Self {
            if_range,
            last_modified: xattr_helpers::read::<LastModified>(file, path),
            expected_total: xattr_helpers::read::<xattr_helpers::ExpectedSize>(file, path)
                .map(|size| size.0),
        })
    }
}

/// Open the existing partial file at the claimed path for writing at the end,
/// returning the file, its current size, and an `OnDrop::Keep` `TempPath`
/// guard holding the claim.
///
/// Uses `write(true)` + seek instead of `append(true)` so that splice(2) can use explicit
/// file offsets (`O_APPEND` is incompatible with splice's offset parameter).
///
/// A file whose link count is not one is not resumed
/// ([`PartialOpenError::HardLinked`]): writing its inode would also change
/// every other name of it, e.g. the copy a hard-link backup snapshot or a
/// deduplication tool made. `O_NOFOLLOW` only rejects symlinks.
async fn open_partial_file(
    claim: PartialClaim,
    quota: Option<CacheQuota>,
) -> Result<(OpenedPartial, TempPath), PartialOpenError> {
    use std::{io::Seek as _, os::unix::fs::MetadataExt as _};

    enum FileOpsError {
        NotFound,
        HardLinked(u64),
        Failed(CacheError),
    }

    fn file_ops(path: &CachePath) -> Result<OpenedPartial, FileOpsError> {
        let mut file = nofollow_options()
            .write(true)
            .read(true)
            .open(path)
            .map_err(|err| {
                if err.kind() == tokio::io::ErrorKind::NotFound {
                    FileOpsError::NotFound
                } else {
                    FileOpsError::Failed(CacheError::counted_io("open partial file", path, err))
                }
            })?;

        let mdata = file.metadata().map_err(|err| {
            FileOpsError::Failed(CacheError::counted_io(
                "get metadata of partial file",
                path,
                err,
            ))
        })?;
        if !mdata.file_type().is_file() {
            metrics::CACHE_NON_REGULAR.increment();
            return Err(FileOpsError::Failed(CacheError::invalid(
                "partial file metadata",
                format!("{path} is not a regular file"),
            )));
        }
        if mdata.nlink() != 1 {
            return Err(FileOpsError::HardLinked(mdata.nlink()));
        }

        let size = file.seek(std::io::SeekFrom::End(0)).map_err(|err| {
            FileOpsError::Failed(CacheError::counted_io("seek partial file", path, err))
        })?;

        let validators = if size == 0 {
            None
        } else {
            ResumeValidators::read(&file, path)
        };
        Ok(OpenedPartial {
            file,
            size,
            validators,
        })
    }

    let mut guard = TempPath::keeping(claim, quota);
    // The guard stays with the request: one cancelled while the open waits
    // for a worker releases its claim at once, so a retry can resume.
    let path = CachePath::clone(&guard);
    let result = tokio::task::spawn_blocking(move || file_ops(&path))
        .await
        .unwrap_or_else(|err| Err(FileOpsError::Failed(job_failed("open partial file", err))));
    match result {
        Ok(opened) => Ok((opened, guard)),
        Err(FileOpsError::NotFound) => {
            guard.set_on_disk(false);
            Err(PartialOpenError::NotFound(guard))
        }
        Err(FileOpsError::HardLinked(nlink)) => Err(PartialOpenError::HardLinked { nlink, guard }),
        Err(FileOpsError::Failed(failure)) => Err(PartialOpenError::Failed { failure, guard }),
    }
}

/// A file already at the path (e.g. the empty partial an attempt that failed
/// before its first byte left behind) is unlinked and replaced, not
/// truncated: the download must start on a new inode, or it would inherit
/// the old attempt's creation date -- which a synthesized `Last-Modified`
/// reports -- and any xattrs it wrote.
async fn create_partial_file(
    guard: TempPath,
    mode: u32,
    initial: Option<TargetMetadata>,
) -> Result<(tokio::fs::File, TempPath), CacheError> {
    fn open(path: &Path, mode: u32) -> std::io::Result<std::fs::File> {
        nofollow_options()
            .create_new(true)
            .write(true)
            .read(true)
            .mode(mode)
            .open(path)
    }

    fn file_ops(guard: &mut TempPath, mode: u32) -> Result<std::fs::File, CacheError> {
        // Open first: a missing parent or an existing leftover each allow one
        // recovery step before we retry exclusive creation.
        match open(guard, mode) {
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
        let file = open(guard, mode)
            .map_err(|err| CacheError::counted_io("create partial cache file", guard, err))?;
        guard.set_on_disk(true);
        Ok(file)
    }

    // The guard, and so the download's claim on the path, stays with the job
    // across the leftover's unlink and the create.
    tokio::task::spawn_blocking(move || {
        let mut guard = guard;
        let file = file_ops(&mut guard, mode)?;
        if let Some(initial) = initial {
            initial.write(&file, &guard, TargetFile::New);
        }
        Ok((tokio::fs::File::from_std(file), guard))
    })
    .await
    .unwrap_or_else(|err| Err(job_failed("create partial cache file", err)))
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use tokio::io::AsyncWriteExt as _;

    use super::*;
    use crate::cache_quota::QUOTA_BLOCK_SIZE;
    use crate::partial_claim::is_claimed;
    use crate::{
        test_support::{pause_blocking_pool, structured_mirror},
        xattr_helpers::tests::plant_raw,
    };

    fn partial_path(dir: &tempfile::TempDir) -> PathBuf {
        dir.path().join("mirror/tmp/foo_1.0_amd64.deb.partial")
    }

    fn seed(path: &Path, bytes: &[u8]) {
        std::fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
        std::fs::write(path, bytes).expect("write");
    }

    async fn prepare(
        path: &Path,
        quota: Option<CacheQuota>,
    ) -> Result<PartialDownload, PartialOpenFailure> {
        let mirror = structured_mirror("deb.example.org", "debian");
        prepare_partial_resume_at(
            path.into(),
            quota,
            "foo_1.0_amd64.deb",
            &mirror,
            ResumeLog::Unprefixed,
        )
        .await
    }

    fn expect_fresh(partial: PartialDownload, why: &str) -> TempPath {
        let guard = match partial {
            PartialDownload::Fresh(guard) => Some(guard),
            PartialDownload::Scratch | PartialDownload::Resumable(_) => None,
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

    #[tokio::test]
    async fn the_claim_lasts_until_guard_and_reservation_are_gone() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = partial_path(&dir);

        let resume = prepare(&path, None)
            .await
            .expect("no partial is a fresh download");
        let reserved = resume.reserved_partial().expect("a kept partial");
        let guard = expect_fresh(resume, "no partial on disk");
        assert!(!guard.keeps_file(), "an empty path reports no kept partial");
        assert!(is_claimed(&path), "claimed");
        drop(guard);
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
        let resume = prepare(&path, None)
            .await
            .expect("a scratch download, not a failure");
        assert_eq!(resume.offset(), 0);
        assert!(matches!(resume, PartialDownload::Scratch));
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
        use crate::xattr_helpers::XattrValue as _;
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("x.partial");
        tokio::fs::write(&path, b"12345").await.expect("seed");
        let (OpenedPartial { file, .. }, guard) =
            open_partial_file(claim(&path), None).await.expect("reopen");
        let before = metrics::CACHE_IO_FAILURE.get();
        let err = PartialDownload::Resumable(ResumablePartial {
            file,
            guard,
            stored: UpstreamMetadata::from_upstream(Some("\"strong\""), None),
            offset: crate::nonzero!(4),
            expected_total: None,
            validator: ETag::parse("\"strong\"").unwrap().into_strong().unwrap(),
        })
        .into_target(Path::new("x.deb"), None)
        .await
        .expect_err("5 != 4");
        assert_eq!(metrics::CACHE_IO_FAILURE.get(), before);
        assert!(
            err.to_string().contains("validate resumed partial size"),
            "{err}"
        );
    }

    #[tokio::test]
    async fn tempfile_create_failure_keeps_attempted_random_path() {
        let dir = tempfile::tempdir().expect("tempdir");
        let base = dir.path().join("missing/volatile");
        let before = metrics::CACHE_IO_FAILURE.get();
        let error = tokio_tempfile(base.as_path().into(), 0o640, None)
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
            let mut opening = Box::pin(tokio_tempfile(path.as_path().into(), 0o640, None));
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
            let (file, guard) = tokio_tempfile(base.as_path().into(), 0o640, None)
                .await
                .expect("tempfile");
            let removed = guard.to_path_buf();
            assert_ne!(removed, base, "the temp file gets a random extension");
            assert!(removed.is_file(), "temp file exists while guarded");
            drop(file);
            drop(guard);

            let (file, guard) = tokio_tempfile(dir.path().join("keep").into(), 0o640, None)
                .await
                .expect("tempfile");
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
            "dropping the guard unlinks the temp file"
        );
        assert!(kept.is_file(), "defuse hands the file over intact");
    }

    #[tokio::test]
    async fn partial_lifecycle_create_keep_reopen_remove() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = partial_path(&dir);

        let guard = match open_partial_file(claim(&path), None).await {
            Err(PartialOpenError::NotFound(guard)) => Some(guard),
            Ok(_) | Err(PartialOpenError::HardLinked { .. } | PartialOpenError::Failed { .. }) => {
                None
            }
        }
        .expect("no partial exists yet");
        assert_eq!(guard.as_ref(), path.as_path());

        let (mut file, guard) = create_partial_file(guard, 0o640, None)
            .await
            .expect("create partial");
        file.write_all(b"hello").await.expect("write");
        file.flush().await.expect("flush");
        drop(file);
        drop(guard);
        tokio::task::yield_now().await;
        assert!(path.is_file(), "a partial survives its guard");

        let (OpenedPartial { mut file, size, .. }, guard) = open_partial_file(claim(&path), None)
            .await
            .expect("partial reopens");
        assert_eq!(size, 5);
        std::io::Write::write_all(&mut file, b"!").expect("resume write");
        assert_eq!(std::fs::read(&path).expect("read resumed file"), b"hello!");
        drop(file);

        guard.remove_blocking();
        assert!(!path.exists(), "remove unlinks regardless of OnDrop");
        assert!(!is_claimed(&path), "the removed guard's claim is released");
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
            let mut preparing = Box::pin(prepare(&path, None));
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
            let guard = TempPath::keeping(claim(&path), None);
            let mut create = Box::pin(create_partial_file(guard, 0o640, None));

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
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("test runtime");
        let handle = runtime.handle().clone();
        runtime.shutdown_background();
        let _context = handle.enter();
        let io_failure = metrics::CACHE_IO_FAILURE.get();

        let scratch = tokio_tempfile(dir.path().join("volatile").into(), 0o640, None);
        assert!(scratch.now_or_never().expect("cancelled").is_err());
        assert!(matches!(
            open_partial_file(claim(&path), None).now_or_never(),
            Some(Err(PartialOpenError::Failed {
                failure: _,
                guard: _
            }))
        ));
        let create = create_partial_file(TempPath::keeping(claim(&path), None), 0o640, None);
        assert!(create.now_or_never().expect("cancelled").is_err());
        let resume = PartialDownload::Resumable(ResumablePartial {
            file: nofollow_options().read(true).open(&path).unwrap(),
            guard: TempPath::keeping(claim(&path), None),
            stored: UpstreamMetadata::default(),
            offset: std::num::NonZero::new(5).unwrap(),
            expected_total: None,
            validator: ETag::parse("\"strong\"").unwrap().into_strong().unwrap(),
        })
        .into_target(Path::new("x.deb"), None);
        assert!(resume.now_or_never().expect("cancelled").is_err());
        assert!(!is_claimed(&path), "every failure released the claim");
        assert_eq!(metrics::CACHE_IO_FAILURE.get(), io_failure);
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

        let (file, guard) = create_partial_file(TempPath::keeping(claim(&path), None), 0o640, None)
            .await
            .expect("create over a leftover");
        assert_eq!(guard.as_ref(), path.as_path());
        assert!(guard.keeps_file(), "the created partial is kept on failure");
        assert_ne!(
            file.metadata().await.expect("stat new").ino(),
            old_ino,
            "the download starts on a new inode"
        );
        if planted {
            assert!(
                xattr_helpers::read::<ETag>(&xattr_helpers::XattrFile(&file), &path).is_none(),
                "the leftover's xattrs stay with the leftover"
            );
        }
        drop(leftover);
    }

    #[tokio::test]
    async fn open_partial_file_rejects_a_non_regular_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = partial_path(&dir);
        std::fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
        nix::unistd::mkfifo(&path, nix::sys::stat::Mode::S_IRWXU).expect("mkfifo");

        let before = metrics::CACHE_NON_REGULAR.get();
        let guard = match open_partial_file(claim(&path), None).await {
            Err(PartialOpenError::Failed { failure: _, guard }) => Some(guard),
            Ok(_) | Err(PartialOpenError::NotFound(_) | PartialOpenError::HardLinked { .. }) => {
                None
            }
        }
        .expect("a FIFO is not a partial");
        assert!(
            metrics::CACHE_NON_REGULAR.get() > before,
            "the anomaly is counted"
        );
        drop(guard);
        tokio::task::yield_now().await;
        assert!(path.exists(), "the guard keeps the path untouched");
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
        let resume = prepare(&path, None)
            .await
            .expect("a hardlinked partial is a fresh download");
        assert_eq!(metrics::PARTIAL_HARDLINKED.get() - before, 1, "counted");
        assert_eq!(resume.offset(), 0);
        assert_eq!(resume.if_range(), None);
        let guard = expect_fresh(resume, "a shared inode is never resumed");
        assert!(!path.exists(), "the partial's own name is unlinked");
        assert!(
            !guard.keeps_file(),
            "the unlinked partial is not reported kept"
        );
        assert_eq!(
            guard.as_ref(),
            path.as_path(),
            "the guard still reserves the path"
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

        let resume = prepare(&path, None)
            .await
            .expect("a discarded partial is a fresh download");
        assert_eq!(resume.offset(), 0);
        assert_eq!(resume.expected_total(), None);
        assert_eq!(resume.if_range(), None);
        let guard = expect_fresh(resume, "no ETag means no resume");
        assert!(!path.exists(), "the stale partial is unlinked");
        assert_eq!(
            guard.as_ref(),
            path.as_path(),
            "the guard still reserves the path"
        );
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

        let resume = prepare(&path, None)
            .await
            .expect("a discarded partial is a fresh download");
        assert_eq!(resume.offset(), 0);
        assert_eq!(
            resume.if_range(),
            None,
            "a weak tag must never be sent as If-Range"
        );
        assert!(
            matches!(resume, PartialDownload::Fresh(_)),
            "a weak ETag makes the partial unresumable"
        );
        assert!(!path.exists(), "the stale partial is unlinked");
    }

    #[tokio::test]
    async fn prepare_partial_resume_resumes_a_partial_with_etag() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = partial_path(&dir);
        seed(&path, b"partial-bytes");
        let std_file = std::fs::File::open(&path).expect("open");
        if !plant_raw::<ETag>(&std_file, b"\"strong\"") {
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

        let mut resume = prepare(&path, None).await.expect("the partial reopens");
        assert_eq!(resume.offset(), 13);
        assert_eq!(resume.expected_total(), None, "no expected-size xattr");
        assert_eq!(resume.if_range(), Some("\"strong\""));
        assert!(
            matches!(resume, PartialDownload::Resumable(_)),
            "a strong ETag makes the partial resumable"
        );
        assert_eq!(
            resume.resumed_validators(),
            Some(&UpstreamMetadata::from_upstream(
                Some("\"strong\""),
                Some(stored_lm)
            ))
        );

        // A rejected resume (416 upstream) downgrades to a fresh download on
        // the same path.
        resume.discard_resume().await;
        assert_eq!(resume.offset(), 0);
        assert_eq!(resume.expected_total(), None);
        assert!(
            matches!(resume, PartialDownload::Fresh(_)),
            "discard_resume yields Fresh"
        );
        assert_eq!(
            resume.resumed_validators(),
            None,
            "a discarded partial's validators describe nothing the download serves"
        );
        assert!(!path.exists(), "the stale partial is unlinked");
    }

    #[tokio::test]
    async fn prepare_partial_resume_reports_the_expected_total_from_xattr() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = partial_path(&dir);
        seed(&path, b"partial-bytes");
        let std_file = std::fs::File::open(&path).expect("open");
        if !plant_raw::<ETag>(&std_file, b"\"strong\"") {
            // Filesystem without user xattrs: the resume branch cannot be
            // exercised here.
            return;
        }
        assert!(
            plant_raw::<xattr_helpers::ExpectedSize>(&std_file, b"4096"),
            "the ETag planted, so the expected-size attribute must too"
        );
        drop(std_file);

        let resume = prepare(&path, None).await.expect("the partial reopens");
        assert_eq!(resume.offset(), 13);
        assert_eq!(
            resume.expected_total(),
            Some(4096),
            "the stored total is what lets a resume detect an upstream size change"
        );
        assert_eq!(resume.if_range(), Some("\"strong\""));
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
        let resume = prepare(&path, Some(quota.clone()))
            .await
            .expect("a discarded partial is a fresh download");
        assert_eq!(quota.current_size(), 10 * QUOTA_BLOCK_SIZE);
        let guard = expect_fresh(resume, "no ETag means no resume");

        std::fs::write(&path, b"leftover!").expect("plant leftover");
        let (file, guard) = create_partial_file(guard, 0o640, None)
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

        let resume = prepare(&path, None)
            .await
            .expect("an empty partial is a fresh download");
        assert_eq!(resume.offset(), 0);
        assert!(matches!(resume, PartialDownload::Fresh(_)));
    }
}
