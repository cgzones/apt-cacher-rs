//! Verify a finished download and commit it under its write lease.

use std::borrow::Cow;
use std::fs::Metadata;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use tracing::{error, warn};

use super::{INGEST_LEDGER, registry::RegistryMiss, registry_path_from_uri, schedule_ingest};
use crate::{
    cache_layout::{CacheEntryKey, ResourceKind},
    cache_paths::CachePath,
    error::ErrorReport,
    fs_open::{count_cache_failure, hint_sequential_read},
    global_checksum_registry, global_config,
    guards::DownloadWriteLease,
    index_parser::{self, Digest, HashAlgo, StreamedDigest},
    log_value::LogPathExt as _,
    metrics,
    verified_marker::{self, FileIdentity},
    warn_once_or_debug_gated, warn_once_or_info, xattr_helpers,
};

/// Why a download could not be committed to the cache. Every variant retires
/// the active-downloads entry and skips the DB records;
/// [`Self::ChecksumMismatch`] additionally arms the verify throttle and
/// unlinks the download file, [`Self::Flush`] unlinks it too, all in
/// [`verify_and_rename`]'s job, while the two transient variants keep it for
/// a later resume.
///
/// `Display` carries the message only; the `io::Error` hangs off `source()`,
/// so report it through [`ErrorReport`].
#[derive(Debug, thiserror::Error)]
pub(crate) enum CommitError {
    #[error("checksum mismatch")]
    ChecksumMismatch,
    /// Reading the download file back for verification, or the `fstat` that ties
    /// the rename to the verified file, failed. Fail-closed. Counted
    /// (`CACHE_IO_FAILURE`) and logged where it arises. Also a job cancelled
    /// by runtime shutdown, which is logged but not counted as an I/O failure.
    #[error("verification I/O error")]
    VerifyIo(#[source] std::io::Error),
    /// The `fsync` before the rename failed. Fail-closed, counted and logged
    /// where it arises. The download file is removed, not kept: after a failed
    /// flush the kernel may have dropped pages it could not write while the
    /// page cache still reads back whole, so a resume could build on bytes
    /// that never reached the disk.
    #[error("flush failed")]
    Flush(#[source] std::io::Error),
    /// The `rename(2)` (or the `create_dir_all` it falls back to) failed, the
    /// path no longer named the verified file, or the job died while
    /// renaming. Counted and logged once, by [`verify_and_rename`].
    #[error("rename failed")]
    Rename(#[source] std::io::Error),
}

/// What the download file is verified against.
enum VerifyKind {
    /// For a by-hash resource the algorithm is the one from the `<algo>` URL
    /// path segment, never inferred from the digest length; for a
    /// registry-backed one it is always SHA256.
    Expected(Digest),
    /// The resource *could* have been verified but no expected digest is
    /// known - a registry miss, or a by-hash URL whose algorithm segment and
    /// digest did not agree. Cached unverified and counted as a coverage gap
    /// (`CHECKSUM_UNVERIFIED`).
    Unknown,
    /// Not verifiable by this module today (other indexes, flat-pool .debs
    /// with Layer-B path-alignment deferred): cached unverified *without*
    /// counting a coverage gap.
    Unverifiable,
}

/// `algo` is the one the parser took from the URL's `<algo>` segment (never
/// re-read from the raw path, where an earlier decoy `by-hash` segment could
/// name another). A digest length that disagrees with it degrades to
/// [`VerifyKind::Unknown`] instead of hashing with a guessed algorithm.
fn byhash_verify_kind(algo: HashAlgo, filename: &str) -> VerifyKind {
    let Some(digest) = index_parser::byhash_digest_for_algo(algo, filename) else {
        // The URL parser already rejects this, so reaching here means the
        // parser and the digest decoder diverged.
        warn_once_or_info!(
            "By-hash digest did not decode for its URL algorithm; caching `{}` unverified",
            filename.escape_debug()
        );
        return VerifyKind::Unknown;
    };
    VerifyKind::Expected(digest)
}

/// Verify through the finished descriptor and return its identity for the
/// rename. Even an unverified download needs the metadata check. The writer
/// has finished, so size and mtime stay valid through hashing and stamping.
fn verify_download_file(
    file: &std::fs::File,
    download_path: &Path,
    kind: VerifyKind,
    streamed: Option<StreamedDigest>,
) -> Result<Metadata, CommitError> {
    let meta = file.metadata().map_err(|err| {
        metrics::CACHE_IO_FAILURE.increment();
        error!(
            "Failed to stat download file {} before rename; discarding the download, not caching:  {}",
            download_path.log_path(),
            ErrorReport(&err)
        );
        CommitError::VerifyIo(err)
    })?;
    let expected = match kind {
        VerifyKind::Expected(digest) => digest,
        VerifyKind::Unknown => {
            metrics::CHECKSUM_UNVERIFIED.increment();
            return Ok(meta);
        }
        VerifyKind::Unverifiable => return Ok(meta),
    };

    let algo = expected.algo();
    let computed =
        download_digest(file, meta.len(), download_path, algo, streamed).map_err(|err| {
            metrics::CACHE_IO_FAILURE.increment();
            error!(
                "Failed to read {} for {} verification; discarding the download, not caching:  {}",
                download_path.log_path(),
                algo.as_str(),
                ErrorReport(&err),
            );
            CommitError::VerifyIo(err)
        })?;
    if computed != expected {
        metrics::CHECKSUM_MISMATCH.increment();
        return Err(CommitError::ChecksumMismatch);
    }

    metrics::CHECKSUM_VERIFIED.increment();
    // The writer is done and rename preserves the inode and mtime. A
    // best-effort stamp here saves cleanup a cold read of the entire file.
    verified_marker::stamp(file, download_path, FileIdentity::of(&meta), &expected);
    Ok(meta)
}

/// Reuse the body loop's digest only when it covers the entire finished file
/// with the requested algorithm. Otherwise hash the open descriptor, never
/// reopening the path. Only a size discrepancy indicates a writer bug.
fn download_digest(
    file: &std::fs::File,
    size: u64,
    path: &Path,
    algo: HashAlgo,
    streamed: Option<StreamedDigest>,
) -> std::io::Result<Digest> {
    use std::io::Seek as _;

    if let Some(streamed) = streamed
        && streamed.digest.algo() == algo
    {
        if streamed.bytes == size {
            return Ok(streamed.digest);
        }
        error!(
            "Streamed {} digest of {} covered {} bytes but the file holds {}; re-reading the file instead of trusting the digest",
            algo.as_str(),
            path.log_path(),
            streamed.bytes,
            size,
        );
    }

    // The writer's cursor may be at EOF. Other users of this descriptor
    // (pwrite and sendfile) use explicit offsets, so rewinding is safe.
    let mut reader = file;
    reader.rewind()?;
    hint_sequential_read(file, size, path);
    index_parser::hash_open_file(algo, &mut reader, size)
}

/// Rename paths and resource identity for `verify_and_rename`.
pub(crate) struct RenamePlan {
    pub(crate) dest_path: CachePath,
    pub(crate) resource_kind: ResourceKind,
    /// The download's cache entry, shared with its write lease.
    ///
    /// `cache_name` is the on-disk leaf name. For a by-hash resource this is the
    /// hex digest; for `Pool` it is the basename used directly as the
    /// registry-lookup key; for other kinds it is kept only for log context.
    ///
    /// `mirror` is the alias-resolved mirror. Its authority (host and port) and
    /// repo-prefix path are the registry key, so two distinct mirrors served
    /// from the same host (e.g. `host/m1/pool/...` vs `host/m2/pool/...`, or
    /// one repository per port) cannot poison each other's expected digests
    /// via same-named packages.
    pub(crate) key: Arc<CacheEntryKey>,
    /// The raw request URI path (pre-normalisation). Used for `Release`
    /// relative-path resolution and as the relative-key component of the
    /// `Packages` registry lookup (see `verify_and_rename`).
    pub(crate) raw_uri_path: String,
}

/// Where the digest a download is verified against comes from.
#[derive(Debug, PartialEq, Eq)]
enum DigestSource<'a> {
    /// Self-verifying by-hash URL: the digest is the URL leaf, hashed with
    /// the algorithm its `<algo>` segment named.
    InUrl(HashAlgo),
    /// The checksum registry, under this key, always SHA-256 (layer B: a
    /// pool `.deb`'s bare basename; layer C: a `Packages` index's
    /// host-relative path).
    Registry(Cow<'a, str>),
    /// No digest: verification is disabled, or the kind has none today
    /// ([`VerifyKind::Unverifiable`]).
    Absent,
}

/// Shared by [`verify_and_rename`]'s commit-time decision and the
/// splice-only `stream_hash_algo_for_download`'s pre-download one, which
/// must agree about which digest decides a download.
fn digest_source<'a>(
    resource_kind: ResourceKind,
    cache_name: &'a str,
    raw_uri_path: &'a str,
    verify_enabled: bool,
) -> DigestSource<'a> {
    if !verify_enabled {
        return DigestSource::Absent;
    }
    match resource_kind {
        ResourceKind::ByHash(algo, _) | ResourceKind::FlatByHash(algo, _) => {
            DigestSource::InUrl(algo)
        }
        // Layer B: a pool .deb's key is its bare basename, the form
        // `package_slot` registers. Flat-pool downloads are
        // not verified this way, so no flat variant is needed.
        ResourceKind::Pool => DigestSource::Registry(Cow::Borrowed(cache_name)),
        // Layer C: the full host-relative URI path, normalized like the
        // `release_dir` `ingest_release_file` inserted it under
        // ("<release_dir>/<rel>").
        ResourceKind::Packages => DigestSource::Registry(registry_path_from_uri(raw_uri_path)),
        // A pdiff patch: APT checks it against `SHA256-Download` in its
        // `Packages.diff/Index`; ingesting that `Index` to verify here too is
        // a possible follow-up.
        ResourceKind::Release
        | ResourceKind::ComponentRelease
        | ResourceKind::Sources
        | ResourceKind::Translation
        | ResourceKind::Icon
        | ResourceKind::FlatIndex
        | ResourceKind::FlatPool
        | ResourceKind::Pdiff => DigestSource::Absent,
    }
}

/// Which digest, if any, a download will be verified against, decided from
/// the request alone so a body loop can hash incrementally and spare
/// [`verify_download_file`] its re-read of the finished file.
///
/// A [`DigestSource::Registry`] kind is not simply `Some(Sha256)`: when the
/// lookup misses (the ordinary state on a cold cache) `verify_download_file`
/// hashes nothing, so a several-hundred-megabyte `.deb` would be hashed
/// inline on the worker for a digest nothing ever compares. A disagreement
/// with the commit-time decision (the registry gained or lost the digest in
/// between) is safe: a registry that gains the digest falls back to the
/// re-read, and one that loses it discards a digest.
#[cfg(feature = "splice")]
#[must_use]
pub(crate) fn stream_hash_algo_for_download(
    resource_kind: ResourceKind,
    raw_uri_path: &str,
    cache_name: &str,
    authority: &str,
    mirror_path: &str,
) -> Option<HashAlgo> {
    match digest_source(
        resource_kind,
        cache_name,
        raw_uri_path,
        global_config().verify_checksums,
    ) {
        DigestSource::InUrl(algo) => Some(algo),
        DigestSource::Registry(key) => global_checksum_registry()
            .lookup(authority, mirror_path, &key)
            .map(|_digest| HashAlgo::Sha256),
        DigestSource::Absent => None,
    }
}

/// A miss is expected while the registry is still cold (the first
/// `apt install` after startup), but a *persistent* one means the key
/// derived here disagrees with the key ingest inserted. Each case has its
/// own once-gate: the cold miss nearly every start produces must not spend
/// the one WARN of the miss worth looking into.
fn log_registry_miss(plan: &RenamePlan, key: &str, miss: RegistryMiss) {
    static COLD: AtomicBool = AtomicBool::new(false);
    static UNLISTED: AtomicBool = AtomicBool::new(false);

    warn_once_or_debug_gated!(
        if miss.held == 0 { &COLD } else { &UNLISTED },
        "No expected digest in the checksum registry for host {} mirror {} key `{}` ({miss}); caching {} unverified",
        // With the port, as the registry scopes it.
        plan.key.mirror.format_authority(),
        plan.key.mirror.path(),
        key.escape_debug(),
        plan.key.cache_name
    );
}

fn registry_verify_kind(plan: &RenamePlan, key: &str) -> VerifyKind {
    let registry = global_checksum_registry();
    let mirror = &plan.key.mirror;
    let (authority, mirror_path) = (mirror.format_authority(), mirror.path());
    registry.lookup(authority, mirror_path, key).map_or_else(
        || {
            let miss = registry.explain_miss(authority, mirror_path, key);
            log_registry_miss(plan, key, miss);
            VerifyKind::Unknown
        },
        |digest| VerifyKind::Expected(Digest::Sha256(Box::new(digest))),
    )
}

/// `rename(2)` the finished download file into the cache, creating the
/// destination directory only when it turns out to be missing, so the
/// steady state costs no `mkdir`.
///
/// `rename(2)` reports `ENOENT` for a missing *source* too, so a lost download
/// file costs one wasted `mkdir` before failing with the same errno. A
/// `create_dir_all` failure surfaces through `CommitError::Rename`.
fn rename_into_cache(download_path: &Path, dest_path: &Path) -> std::io::Result<()> {
    match std::fs::rename(download_path, dest_path) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        result => return result,
    }

    if let Some(parent) = dest_path.parent() {
        std::fs::create_dir_all(parent)?;
    }

    std::fs::rename(download_path, dest_path)
}

/// Whether `path` still names the file `verified` was taken from (same device
/// and inode, `lstat`, so a symlink planted in its place fails too).
///
/// The commit verifies the open descriptor but renames by path, so a
/// process of the same user that replaced the download file between the two
/// would otherwise have its file renamed into the cache unverified. The
/// check narrows that window from the whole verification (a full hash of
/// a large download) to the gap between the `lstat` and the `rename(2)`;
/// closing it outright needs a rename by descriptor, which
/// Linux does not offer without privileges (`linkat` of `/proc/self/fd`
/// needs `CAP_DAC_READ_SEARCH`).
fn check_path_names_file(path: &Path, verified: &Metadata) -> std::io::Result<()> {
    use std::os::unix::fs::MetadataExt as _;

    let at_path = std::fs::symlink_metadata(path)?;
    if at_path.dev() == verified.dev() && at_path.ino() == verified.ino() {
        Ok(())
    } else {
        Err(std::io::Error::other(
            "the download file's path no longer names the verified file (replaced after verification)",
        ))
    }
}

/// A file whose writer has completed and flushed all pending I/O, handed to
/// the commit job whole. Commit consumes this proof rather than accepting an
/// arbitrary writable file.
pub(crate) struct FinishedCacheFile {
    /// The open descriptor: the job's `fstat`, and the read the verification
    /// may need.
    file: std::fs::File,
    /// The digest the download computed incrementally over the bytes it
    /// wrote, when it could; spares `verify_download_file` the re-read. `None`
    /// from every path that cannot produce one -- the zero-copy splice loop
    /// (the plaintext never reaches userspace), a resumed
    /// download whose download file already held a prefix, `volatile.rs`, and the
    /// hyper backend, which verifies the completed file at commit.
    digest: Option<StreamedDigest>,
}

impl FinishedCacheFile {
    /// Hyper has landed its buffered tail and joined every write to this file.
    #[cfg(any(feature = "hyper", test))]
    pub(crate) fn from_flushed(file: std::fs::File) -> Self {
        Self { file, digest: None }
    }

    #[cfg(feature = "splice")]
    pub(crate) fn from_writer(writer: crate::splice::DrainedCacheWriter) -> Self {
        let (file, digest) = writer.into_parts();
        Self {
            file: file.into_std(),
            digest,
        }
    }

    fn verify_and_sync(
        self,
        kind: VerifyKind,
        path: &CachePath,
    ) -> Result<(std::fs::File, Metadata), CommitError> {
        let Self { file, digest } = self;
        let meta = verify_download_file(&file, path, kind, digest)?;
        file.sync_all().map_err(|err| {
            metrics::CACHE_IO_FAILURE.increment();
            error!(
                "Failed to sync download file {path} before rename; discarding the download, not caching:  {}",
                ErrorReport(&err)
            );
            CommitError::Flush(err)
        })?;
        Ok((file, meta))
    }
}

/// Verify the finished download file and rename it into the cache.
///
/// Everything that touches the disk runs as **one** blocking job owning the
/// descriptor, the write lease and the reservation, in order: an `fstat`,
/// the verification (on the open descriptor, never a reopen of the path),
/// an `fsync`, [`check_path_names_file`], then the `rename(2)`.
///
/// The `fsync` is what keeps a partly written file from ever standing under
/// a final cache name after a crash or power loss (`docs/threat-model.md`).
/// The rename itself is not flushed: the latest commits may be lost, never
/// broken.
///
/// The quota reservation is finalised inside that job, right after the
/// `rename(2)` succeeds: a `spawn_blocking` closure runs to completion even
/// when the awaiting future is dropped, so a cancelled commit can never
/// leave the file in the cache with its reservation reverted, nor a verified
/// download behind as a `.partial`.
///
/// The job owns the registry lease and the outcome. It publishes, counts and
/// reports whatever it reaches through the lease, so cancelling the commit
/// changes neither what joiners see nor what an operator reads, and cannot
/// permit a retry to modify the file while it is read or to replace the
/// partial before the queued rename runs. A cancellation skips only the
/// post-commit ingest scheduling. A job the runtime never ran leaves the
/// partial's guard and the reservation in the lease, whose drop releases
/// them, publishes `Cancelled` and retires the entry.
pub(crate) async fn verify_and_rename(
    plan: &RenamePlan,
    finished: FinishedCacheFile,
    lease: Arc<DownloadWriteLease>,
) -> Result<(), CommitError> {
    let verify_enabled = global_config().verify_checksums;
    let key = plan.key.as_ref().as_ref();

    // Registry lookups happen here, before `spawn_blocking`, so the decision
    // stays global-free.
    let kind = match digest_source(
        plan.resource_kind,
        key.cache_name,
        &plan.raw_uri_path,
        verify_enabled,
    ) {
        DigestSource::InUrl(algo) => byhash_verify_kind(algo, key.cache_name),
        DigestSource::Registry(key) => registry_verify_kind(plan, &key),
        DigestSource::Absent => VerifyKind::Unverifiable,
    };

    // For the rename-failure line of a job that died with the guard.
    let download_path = lease.partial_path().expect("commit runs once per barrier");

    // Set just before the rename, so a job that dies is attributed to the
    // step it died in: the two keep their distinct messages and variants.
    let renaming = Arc::new(AtomicBool::new(false));
    let job = {
        let dest_path = plan.dest_path.clone();
        let key = Arc::clone(&plan.key);
        let renaming = Arc::clone(&renaming);
        move |lease: &DownloadWriteLease| -> Result<(), CommitError> {
            // Taken only now, and by the job, not the awaiting future: a
            // cancelled commit cannot race the job's `rename(2)` with a
            // scratch guard's unlink. The job defuses the guard after the
            // rename and removes known-bad bytes on a mismatch.
            let (guard, reservation) = lease.take_partial().expect("commit runs once per barrier");
            let (file, verified_meta) = match finished.verify_and_sync(kind, &guard) {
                Ok(verified) => verified,
                Err(err) => {
                    // Publish the rejection before unlinking, so no joiner
                    // is handed bytes already known to be bad.
                    if matches!(err, CommitError::ChecksumMismatch) {
                        lease.reject_checksum();
                        warn!(
                            "Checksum mismatch for {} from host {} mirror {}; discarding the download, not caching",
                            key.cache_name,
                            key.mirror.format_authority(),
                            key.mirror.path(),
                        );
                    } else {
                        lease.discard();
                    }
                    if matches!(err, CommitError::ChecksumMismatch | CommitError::Flush(_)) {
                        // Rollback measures the kept bytes before unlink.
                        drop(reservation);
                        guard.remove_blocking();
                    }
                    return Err(err);
                }
            };
            let bytes_received = verified_meta.len();
            renaming.store(true, Ordering::Relaxed);
            if let Err(err) = check_path_names_file(&guard, &verified_meta)
                .and_then(|()| rename_into_cache(&guard, &dest_path))
            {
                if let Some(path) = guard.kept_path() {
                    xattr_helpers::write(&file, path, &xattr_helpers::SyncedSize(bytes_received));
                }
                report_rename_failure(&guard, &dest_path, &err);
                lease.discard();
                return Err(CommitError::Rename(err));
            }
            // The file no longer exists under its old name.
            guard.defuse();
            reservation.finalize(bytes_received);
            lease.invalidate_metadata();
            // The old mark must be gone even if cancellation skips scheduling.
            if verify_enabled {
                INGEST_LEDGER.invalidate(&dest_path);
            }
            lease.finish(dest_path);
            Ok(())
        }
    };

    match lease.spawn_blocking(job).await {
        Ok(Ok(())) => {
            // Post-commit, best-effort: ingest index files into the registry
            // so future downloads are verifiable. Detached so the client
            // connection is never delayed by decompression/parsing.
            let _queued =
                schedule_ingest(plan.resource_kind, key, &plan.raw_uri_path, &plan.dest_path);
            Ok(())
        }
        // Published, counted and reported by the job.
        Ok(Err(error)) => Err(error),
        // The job died, or the runtime never ran it: dropping its lease
        // published `Cancelled`.
        Err(join_err) if renaming.load(Ordering::Relaxed) => {
            let err = std::io::Error::other(join_err);
            report_rename_failure(&download_path, &plan.dest_path, &err);
            Err(CommitError::Rename(err))
        }
        // Runtime shutdown cancelled the job. Intentionally does not bump
        // `CACHE_IO_FAILURE`: no file operation failed.
        Err(join_err) => {
            error!(
                "Failed to run the verification task for {} from host {}; discarding the download, not caching:  {}",
                key.cache_name,
                key.mirror.format_authority(),
                ErrorReport(&join_err),
            );
            Err(CommitError::VerifyIo(std::io::Error::other(join_err)))
        }
    }
}

/// A directory planted at the destination fails the rename with `EISDIR`: a
/// non-regular entry, not a failed syscall. The inode-mismatch and dead-job
/// errors carry no errno and stay `CACHE_IO_FAILURE`.
fn report_rename_failure(download_path: &CachePath, dest_path: &CachePath, err: &std::io::Error) {
    count_cache_failure(err);
    error!(
        "Failed to rename download file {download_path} to {dest_path}; leaving the download uncached:  {}",
        ErrorReport(err)
    );
}

#[cfg(test)]
mod tests {
    use super::super::tests::{HELLO_SHA256, temp_file_with};
    use super::*;
    use crate::{
        cache_layout::ByHashContent, fs_open::nofollow_options, test_support::events_during,
    };
    use std::io::Write as _;

    #[test]
    fn verify_download_file_table() {
        let expected = || byhash_verify_kind(HashAlgo::Sha256, HELLO_SHA256);
        let hello = || {
            index_parser::byhash_digest_for_algo(HashAlgo::Sha256, HELLO_SHA256)
                .expect("HELLO_SHA256 is valid hex")
        };
        let zero256 = || Digest::Sha256(Box::new([0u8; 32]));
        let zero512 = || Digest::Sha512(Box::new([0u8; 64]));
        let streamed = |digest, bytes| Some(StreamedDigest { digest, bytes });
        for (label, content, kind, streamed, matches) in [
            ("by-hash match", "hello world", expected(), None, true),
            ("by-hash mismatch", "tampered", expected(), None, false),
            // The on-disk body is wrong, so passing proves it was not re-read.
            (
                "streamed digest used instead of a re-read",
                "not hello at all",
                expected(),
                streamed(hello(), 16),
                true,
            ),
            (
                "streamed digest mismatch",
                "hello world",
                expected(),
                streamed(zero256(), 11),
                false,
            ),
            (
                "streamed digest of another algorithm: re-read",
                "hello world",
                expected(),
                streamed(zero512(), 11),
                true,
            ),
            (
                "streamed digest over more bytes than the file holds: re-read",
                "hello world",
                expected(),
                streamed(zero256(), 999),
                true,
            ),
            (
                "unverifiable kind",
                "anything",
                VerifyKind::Unverifiable,
                None,
                true,
            ),
            (
                "unknown digest",
                "some deb",
                VerifyKind::Unknown,
                None,
                true,
            ),
        ] {
            let f = temp_file_with(content.as_bytes());
            let result = verify_download_file(f.as_file(), f.path(), kind, streamed);
            if matches {
                assert!(result.is_ok(), "{label}: {result:?}");
            } else {
                assert!(
                    matches!(result, Err(CommitError::ChecksumMismatch)),
                    "{label}: {result:?}"
                );
            }
        }
    }

    #[test]
    fn digest_source_table() {
        const POOL: &str = "/debian/pool/main/h/hello/hello_1.0_amd64.deb";

        assert_eq!(
            digest_source(
                ResourceKind::ByHash(HashAlgo::Sha512, ByHashContent::Other),
                "x",
                POOL,
                true
            ),
            DigestSource::InUrl(HashAlgo::Sha512)
        );
        assert_eq!(
            digest_source(
                ResourceKind::FlatByHash(HashAlgo::Sha256, ByHashContent::Other),
                "x",
                POOL,
                true
            ),
            DigestSource::InUrl(HashAlgo::Sha256)
        );
        assert_eq!(
            digest_source(ResourceKind::Pool, "hello_1.0_amd64.deb", POOL, true),
            DigestSource::Registry("hello_1.0_amd64.deb".into())
        );
        assert_eq!(
            digest_source(
                ResourceKind::Packages,
                "Packages.xz",
                "/dists/sid/main/binary-amd64/Packages.xz",
                true
            ),
            DigestSource::Registry("dists/sid/main/binary-amd64/Packages.xz".into())
        );
        // Every spelling of one URL looks up the key a normalized
        // `release_dir` registered.
        assert_eq!(
            digest_source(
                ResourceKind::Packages,
                "Packages.xz",
                "/debian//dists/./sid/main/binary-amd64/Packages.xz",
                true
            ),
            DigestSource::Registry("debian/dists/sid/main/binary-amd64/Packages.xz".into())
        );
        for kind in [
            ResourceKind::Release,
            ResourceKind::ComponentRelease,
            ResourceKind::Sources,
            ResourceKind::Translation,
            ResourceKind::Icon,
            ResourceKind::FlatIndex,
            ResourceKind::FlatPool,
            ResourceKind::Pdiff,
        ] {
            assert_eq!(
                digest_source(kind, "hello_1.0_amd64.deb", POOL, true),
                DigestSource::Absent,
                "{kind:?}"
            );
        }
    }

    #[test]
    fn disabled_yields_no_digest_source() {
        const BYHASH: ResourceKind = ResourceKind::ByHash(HashAlgo::Sha256, ByHashContent::Other);
        assert_eq!(
            digest_source(BYHASH, HELLO_SHA256, "/x", false),
            DigestSource::Absent
        );
        assert_eq!(
            digest_source(ResourceKind::Pool, "hello_1.0_amd64.deb", "/x", false),
            DigestSource::Absent
        );
    }

    #[test]
    fn unreadable_download_file_returns_reject_verifyio() {
        let f = temp_file_with(b"hello world");
        let write_only = nofollow_options()
            .write(true)
            .open(f.path())
            .expect("open write-only");
        let kind = byhash_verify_kind(HashAlgo::Sha256, HELLO_SHA256);
        assert!(matches!(
            verify_download_file(&write_only, f.path(), kind, None),
            Err(CommitError::VerifyIo(_))
        ));
    }

    /// Verification bypass: a decoy `by-hash/X/` in front of the validated
    /// (last) one must not hide the algorithm and get the object cached
    /// unverified.
    #[test]
    fn byhash_decoy_segment_does_not_disable_verification() {
        use crate::{
            cache_layout::classify_request, deb_mirror::parse_request_path,
            test_support::local_client,
        };

        for path in [
            format!("debian/dists/by-hash/X/by-hash/SHA256/{HELLO_SHA256}"),
            format!(
                "debian/dists/sid/main/binary-amd64/by-hash/MD5Sum/by-hash/SHA256/{HELLO_SHA256}"
            ),
        ] {
            let resource = parse_request_path(&path).expect("parses as a by-hash object");
            let class = classify_request(&resource, &local_client()).expect("classifies");
            let algo = if let ResourceKind::ByHash(algo, _) = class.resource_kind {
                Some(algo)
            } else {
                None
            };
            assert_eq!(algo, Some(HashAlgo::Sha256), "{path}");
            let algo = algo.expect("asserted above");

            let f = temp_file_with(b"not hello world");
            let kind = byhash_verify_kind(algo, &class.cache_name);
            assert!(
                matches!(
                    verify_download_file(f.as_file(), f.path(), kind, None),
                    Err(CommitError::ChecksumMismatch)
                ),
                "{path}"
            );
        }
    }

    #[test]
    fn byhash_length_algo_mismatch_caches_unverified() {
        // A SHA512 URL segment carrying a 64-hex digest must NOT be hashed as
        // SHA256: cached unverified, never a spurious mismatch.
        let kind = byhash_verify_kind(HashAlgo::Sha512, HELLO_SHA256);
        assert!(
            matches!(kind, VerifyKind::Unknown),
            "a digest whose length contradicts its URL algorithm must not become an expectation"
        );
        let f = temp_file_with(b"hello world");
        verify_download_file(f.as_file(), f.path(), kind, None).expect("cache unverified");
    }

    #[test]
    fn byhash_well_formed_pair_becomes_an_expectation() {
        let resolved = match byhash_verify_kind(HashAlgo::Sha256, HELLO_SHA256) {
            VerifyKind::Expected(digest) => Some((digest.algo(), digest)),
            VerifyKind::Unknown | VerifyKind::Unverifiable => None,
        };
        let (algo, digest) = resolved.expect("a matching algorithm/digest pair must be verifiable");
        assert_eq!(algo, HashAlgo::Sha256);
        assert_eq!(index_parser::hex_encode(&digest), HELLO_SHA256);
    }

    #[test]
    fn registry_uri_identity_decodes_validated_segments_exactly_once() {
        for path in [
            "/debian/dists/sid/main/binary-amd64/Packages",
            "/%64ebian//dists/./%73id/%6dain/binary-%61md64/Packages",
        ] {
            assert_eq!(
                digest_source(ResourceKind::Packages, "Packages", path, true),
                DigestSource::Registry("debian/dists/sid/main/binary-amd64/Packages".into())
            );
        }
        assert_eq!(
            registry_path_from_uri("/debian/dists/%2573id/Release"),
            "debian/dists/%73id/Release"
        );
    }

    #[test]
    fn verify_download_file_stamps_the_cleanup_marker_on_a_registry_match() {
        use crate::verified_marker::has_valid_marker;

        let dir = tempfile::tempdir().expect("tempdir");
        let download_path = dir.path().join("pkg.deb.part");
        let payload = b"a small deb body";
        // Read + write, like a real download file; the cursor is left at
        // the end, so verification has to rewind before hashing.
        let mut download_file = nofollow_options()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&download_path)
            .expect("create");
        download_file.write_all(payload).expect("write");
        let digest: [u8; 32] = {
            use sha2::Digest as _;
            sha2::Sha256::digest(payload).into()
        };

        let kind = VerifyKind::Expected(Digest::Sha256(Box::new(digest)));
        verify_download_file(&download_file, &download_path, kind, None).expect("registry match");

        let file = std::fs::File::open(&download_path).expect("reopen");
        let meta = file.metadata().expect("metadata");
        assert!(
            has_valid_marker(
                &file,
                &download_path,
                FileIdentity::of(&meta),
                &Digest::from_bytes(HashAlgo::Sha256, &digest).expect("matching digest length")
            ),
            "commit must leave a marker cleanup accepts, or the first cleanup pass re-hashes every fresh download"
        );
    }

    #[test]
    fn check_path_names_file_accepts_only_the_verified_file() {
        let dir = tempfile::tempdir().expect("create tempdir");
        let path = dir.path().join("pkg.deb.partial");
        std::fs::write(&path, b"verified").expect("write temp");
        let verified = std::fs::symlink_metadata(&path).expect("stat temp");
        check_path_names_file(&path, &verified).expect("the path still names the file");

        // Replaced by rename: same path, different inode.
        let other = dir.path().join("other");
        std::fs::write(&other, b"swapped").expect("write replacement");
        std::fs::rename(&other, &path).expect("swap the download file");
        assert!(check_path_names_file(&path, &verified).is_err());

        // Replaced by a symlink to a file with the right content elsewhere.
        std::fs::remove_file(&path).expect("remove replacement");
        let target = dir.path().join("target");
        std::fs::write(&target, b"verified").expect("write target");
        std::os::unix::fs::symlink(&target, &path).expect("plant symlink");
        assert!(check_path_names_file(&path, &verified).is_err());

        // Gone.
        std::fs::remove_file(&path).expect("remove symlink");
        assert!(check_path_names_file(&path, &verified).is_err());
    }

    #[test]
    fn rename_into_cache_creates_the_directory_only_when_missing() {
        // Two missing levels: `entry_dir` can be several segments below the
        // mirror anchor (`dists/<distribution>/<component>/by-hash/SHA256`).
        for dest in ["dest.deb", "dists/distribution/by-hash/dest.deb"] {
            let dir = tempfile::tempdir().expect("create tempdir");
            let src = dir.path().join("src.partial");
            std::fs::write(&src, b"payload").expect("write source");
            let dest = dir.path().join(dest);

            rename_into_cache(&src, &dest).expect("rename");

            assert!(!src.exists(), "{dest:?}: the source must be gone");
            assert_eq!(std::fs::read(&dest).expect("read destination"), b"payload");
        }
    }

    #[test]
    fn a_commit_cancelled_by_shutdown_is_no_disk_failure() {
        use crate::{
            cache_quota::CacheQuota,
            test_support::{
                connection_details, download_barrier, install_runtime_details, kept_partial,
                shut_down_runtime,
            },
        };
        use futures_util::FutureExt as _;

        install_runtime_details();
        let dir = tempfile::tempdir().expect("create tempdir");
        let destination = dir.path().join("test.deb");
        let path = CachePath::from(dir.path().join("test.partial"));
        let file = std::fs::File::create(&path).expect("create the partial");
        let rename = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("test runtime")
            .block_on(async {
                let quota = CacheQuota::new(0, None);
                let (guard, _unaccounted) = kept_partial(&path, &quota, 0);
                let (_active, barrier) =
                    download_barrier(&connection_details("test.deb"), guard, &quota, None).await;
                barrier.begin_rename()
            });
        let finished = FinishedCacheFile { file, digest: None };
        let handle = shut_down_runtime();
        let _context = handle.enter();
        let before = metrics::CACHE_IO_FAILURE.get();

        let events = events_during(|| {
            let committed = rename
                .commit(finished, destination.clone().into())
                .now_or_never();
            assert!(matches!(
                committed.expect("cancelled"),
                Err(CommitError::VerifyIo(_))
            ));
        });

        let errors = events
            .iter()
            .filter(|(level, _)| *level == tracing::Level::ERROR)
            .count();
        assert_eq!(errors, 1, "{events:?}");
        assert!(!destination.exists());
        assert_eq!(metrics::CACHE_IO_FAILURE.get(), before);
    }

    #[test]
    fn rename_into_cache_reports_a_missing_source() {
        let dir = tempfile::tempdir().expect("create tempdir");
        let src = dir.path().join("absent.partial");
        let dest = dir.path().join("sub/dest.deb");

        let err = rename_into_cache(&src, &dest).expect_err("a missing source cannot be renamed");

        // `rename(2)` reports ENOENT for a missing source as well as a
        // missing destination directory, so the fallback runs and fails
        // again with the same errno rather than masking it.
        assert_eq!(
            err.kind(),
            std::io::ErrorKind::NotFound,
            "a missing source must surface as NotFound, not as a directory error"
        );
    }
}
