//! Download-commit integrity verification.
//!
//! Before a finished download is renamed into the cache, verify its content
//! against the repository's own indexes: by-hash files self-verify (digest
//! in the URL); `.deb` (Pool) and `Packages` files are checked against an
//! in-memory registry populated from streamed `Release` / `Packages` ingest.
//! Coupled into `guards::RenameBarrier::commit` so no download backend can
//! skip it.
//!
//! Defence in depth only -- APT's client-side GPG check remains the
//! cryptographic root of trust.
//!
//! Scope: verification gates *caching*, not in-flight *delivery*. A client
//! served concurrently from the same download (a joiner streaming the
//! growing partial file, or one joining during the post-download
//! `Verifying` hash window) receives its bytes before the digest is known. A
//! mismatch then blocks the `rename` but cannot unsend what was already
//! streamed. That is by design: the concurrent client's own APT GPG check is
//! the backstop.
//!
//! The registry learns an index's digests when the index is committed, and
//! again whenever a request for it is answered without a commit (a cache
//! hit, a client or upstream 304) while its digests are missing: after a
//! restart, an eviction from its scope, or a skipped or transiently failed
//! ingest. Every backend calls [`note_cached_index_touch`] where it answers
//! an index from cache; `ingest_ledger` keeps that cheap for a warm index.
//! At startup [`ingest_cached_indexes`] registers the indexes already
//! cached, which a client whose lists are current never requests again.
//! Cleanup's own fetches count too: a client updating by pdiff never
//! requests a whole `Packages`. Hyper builds commit them, hyper-less ones
//! call `ingest_uncached_index`. The registered `Release` may be outdated by
//! then, so cleanup refreshes it with [`ingest_fetched_release`].

mod commit;
mod registry;
mod restore;

#[cfg(feature = "splice")]
pub(crate) use commit::stream_hash_algo_for_download;
pub(crate) use commit::{CommitError, FinishedCacheFile, RenamePlan, verify_and_rename};
pub(crate) use registry::ChecksumRegistry;
pub(crate) use restore::ingest_cached_indexes;

use std::borrow::Cow;
use std::fs::Metadata;
use std::num::NonZero;
use std::path::Path;
use std::sync::LazyLock;

use tokio::sync::{Semaphore, SemaphorePermit, TryAcquireError};
use tracing::debug;

use crate::{
    cache_layout::{ByHashContent, CacheEntryKeyRef, ConnectionDetails, ResourceKind},
    deb_mirror::{Mirror, normalize_uri_path},
    error::ErrorReport,
    fs_open::{count_index_read_failure, nofollow_nonblock_options},
    global_checksum_registry, global_config,
    http_range::HttpDate,
    index_parser::{self, ReleaseHeader, StanzaStream},
    ingest_ledger::{Claim, IngestLedger, Outcome, Unclaimed},
    limits::{self, PackagesCompression},
    log_value::LogPathExt as _,
    mem_usage::Footprint,
    metrics,
    mirror_indexes::{self, DistributionIndex},
    verified_marker::FileIdentity,
    warn_once_or_debug,
};
use registry::{ReleaseStamp, Slot};

/// How many `Packages` ingests decode at once. An upstream serving many
/// hostile indexes would otherwise hold one blocking-pool thread each for a
/// full decode up to the size caps (seconds each) and starve every other
/// `spawn_blocking` user (`tokio::fs`, verification). Two keep an
/// `apt update` over several components flowing while bounding that.
/// `Release` ingest reads a capped, uncompressed file and takes no decode
/// permit.
const PACKAGES_INGEST_CONCURRENCY: usize = 2;

static PACKAGES_INGEST_PERMITS: Semaphore = Semaphore::const_new(PACKAGES_INGEST_CONCURRENCY);

/// `Packages` ingests that may wait for a decode permit at once. The permits
/// bound the CPU, not the line in front of them: without a bound, a mirror
/// serving cap-sized indexes would queue one task per committed or touched
/// index. Sixty-four holds the burst the first `apt update` after a restart
/// touches (tens of indexes for a multi-distribution, multi-arch Debian mirror).
const INGEST_QUEUE: usize = 64;

/// One slot per scheduled `Packages` ingest, from before its spawn to its
/// end. Taken synchronously in [`admit`], so together with
/// [`RELEASE_INGEST_SLOTS`] it bounds the paths `Running` in the ingest
/// ledger (whose cap never drops `Running` entries).
static INGEST_SLOTS: Semaphore = Semaphore::const_new(PACKAGES_INGEST_CONCURRENCY + INGEST_QUEUE);

/// How many `Release`/`InRelease` ingests may be admitted at once, in a pool
/// separate from [`INGEST_SLOTS`]: a hostile permitted mirror committing
/// cap-sized `.xz` `Packages` indexes can hold every slot of that line, and
/// every other mirror's `Release` ingest would then be refused too.
const RELEASE_INGEST_QUEUE: usize = 16;

static RELEASE_INGEST_SLOTS: Semaphore = Semaphore::const_new(RELEASE_INGEST_QUEUE);

enum IngestAdmission<'l, 's> {
    /// Ingested under the current epoch, failed for good, or already running.
    Nothing,
    /// No slot free; the path stays unmarked for its next touch.
    Refused,
    /// Run it: the ledger claim and the slot, both held by the job.
    Admitted(Claim<'l>, SemaphorePermit<'s>),
}

/// Claim `path` in `ledger`, then take a slot. A refused claim is dropped,
/// which leaves the path unmarked.
fn admit<'l, 's>(
    ledger: &'l IngestLedger,
    slots: &'s Semaphore,
    path: &Path,
    epoch: u64,
) -> IngestAdmission<'l, 's> {
    let Ok(claim) = ledger.claim(path, epoch) else {
        return IngestAdmission::Nothing;
    };
    match slots.try_acquire() {
        Ok(slot) => IngestAdmission::Admitted(claim, slot),
        Err(_err @ (TryAcquireError::NoPermits | TryAcquireError::Closed)) => {
            drop(claim);
            IngestAdmission::Refused
        }
    }
}

async fn with_decode_permit<F: Future>(permits: &Semaphore, ingest: F) -> F::Output {
    let _permit = permits
        .acquire()
        .await
        .expect("the ingest semaphore is never closed");
    ingest.await
}

/// Paths the ledger tracks at most; see [`IngestLedger::claim`].
#[expect(
    clippy::decimal_literal_representation,
    reason = "16384 reads as a round entry-count cap, not a bit-width constant"
)]
const INGEST_LEDGER_CAP: usize = 16_384;

static INGEST_LEDGER: LazyLock<IngestLedger> =
    LazyLock::new(|| IngestLedger::new(INGEST_LEDGER_CAP));

#[must_use]
pub(crate) fn ingest_ledger_footprint() -> (Footprint, usize) {
    (INGEST_LEDGER.footprint(), INGEST_LEDGER_CAP)
}

/// Queue the ingest of `path` unless the ledger says its digests are
/// already registered, it failed for good, or an ingest of it is running;
/// whether one was queued.
///
/// With verification disabled no download consults the registry, so skip
/// decompression and parsing altogether.
fn schedule_ingest(
    resource_kind: ResourceKind,
    key: CacheEntryKeyRef<'_>,
    raw_uri_path: &str,
    path: &Path,
) -> bool {
    let config = global_config();
    if !config.verify_checksums {
        return false;
    }
    let Some(kind) = ingest_kind(resource_kind, key.cache_name, raw_uri_path) else {
        return false;
    };
    let registry = global_checksum_registry();
    let (authority, mirror_path) = (key.mirror.format_authority(), key.mirror.path());
    let epoch = registry.scope_epoch(authority, mirror_path);
    let (mut claim, slot) = match admit(&INGEST_LEDGER, kind.slots(), path, epoch) {
        IngestAdmission::Nothing => return false,
        IngestAdmission::Refused => {
            metrics::INGEST_SKIPPED_QUEUE_FULL.increment();
            warn_once_or_debug!(
                "Skipping registry ingest of index {} for mirror {authority}/{mirror_path} (ingest queue full); retrying on its next request",
                path.log_path(),
            );
            return false;
        }
        IngestAdmission::Admitted(claim, slot) => (claim, slot),
    };
    let mirror = key.mirror.clone();
    tokio::spawn(async move {
        // Keep the slot for the whole job, including reruns.
        let _slot = slot;
        ingest_claimed(
            registry,
            &mut claim,
            &kind,
            &mirror,
            config.buffer_size,
            None,
        )
        .await;
    });
    true
}

/// Answer a request for a cached index without a commit (a cache hit, a
/// client or upstream 304): re-ingest it if the registry lacks its digests.
pub(crate) fn note_cached_index_touch(
    conn_details: &ConnectionDetails,
    raw_uri_path: &str,
    cache_path: &Path,
) {
    if schedule_ingest(
        conn_details.resource_kind,
        conn_details.key(),
        raw_uri_path,
        cache_path,
    ) {
        metrics::INGEST_TOUCH_TRIGGERED.increment();
    }
}

/// An index that contradicted the registered `Release`.
#[cfg(any(not(feature = "hyper"), test))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Contradicted {
    digest: [u8; 32],
    /// [`ChecksumRegistry::date_loss_count`] before the comparison.
    date_losses: u64,
}

/// Register the digests of a `Packages` index cleanup fetched without caching
/// it. Awaited rather than queued, so that `body` stays within the memory
/// bound of cleanup's own buffering.
///
/// `refused` is an earlier refusal of the same `body`. After one, only a
/// `Release` listing the index will do, and only while the scope keeps its
/// `Release` dates: an eviction may have dropped the digest that contradicted
/// the index, or the date that would hold off an older `Release`.
#[cfg(not(feature = "hyper"))]
pub(crate) async fn ingest_uncached_index(
    conn_details: &ConnectionDetails,
    raw_uri_path: &str,
    body: &bytes::Bytes,
    refused: Option<Contradicted>,
) -> Result<(), Contradicted> {
    let config = global_config();
    if !config.verify_checksums {
        return Ok(());
    }
    if let Some(IngestKind::Packages {
        compression: Some(compression),
    }) = ingest_kind(
        conn_details.resource_kind,
        &conn_details.cache_name,
        raw_uri_path,
    ) {
        ingest_packages_bytes(
            global_checksum_registry(),
            &conn_details.mirror,
            raw_uri_path,
            compression,
            body,
            config.buffer_size,
            refused,
        )
        .await?;
    }
    Ok(())
}

/// [`ingest_uncached_index`] on a given registry. Like a commit, refuses an
/// index that contradicts the digest its `Release` registered.
#[cfg(any(not(feature = "hyper"), test))]
async fn ingest_packages_bytes(
    registry: &ChecksumRegistry,
    mirror: &Mirror,
    raw_uri_path: &str,
    compression: PackagesCompression,
    body: &bytes::Bytes,
    buffer_size: usize,
    refused: Option<Contradicted>,
) -> Result<(), Contradicted> {
    use sha2::Digest as _;

    let (authority, mirror_path) = (mirror.format_authority(), mirror.path());
    let name = format!("`{}`", raw_uri_path.escape_debug());
    let key = registry_path_from_uri(raw_uri_path);
    let date_losses = registry.date_loss_count(authority, mirror_path);
    let listed = registry.lookup(authority, mirror_path, &key);
    if let Some(refused) = refused {
        if listed != Some(refused.digest)
            || registry.date_loss_count(authority, mirror_path) != refused.date_losses
        {
            return Err(refused);
        }
    } else if let Some(listed) = listed {
        let body = body.clone();
        let hashed =
            tokio::task::spawn_blocking(move || <[u8; 32]>::from(sha2::Sha256::digest(&body)));
        // Only runtime shutdown cancels the job.
        let Ok(digest) = hashed.await else {
            return Ok(());
        };
        if digest != listed {
            return Err(Contradicted {
                digest,
                date_losses,
            });
        }
    }
    let index = PackagesSource {
        input: limits::PackagesInput::Bytes(body.clone()),
        size: body.len() as u64,
        compression,
        name: name.clone(),
    };
    let registered = with_decode_permit(
        &PACKAGES_INGEST_PERMITS,
        register_packages(registry, authority, mirror_path, index, buffer_size, None),
    )
    .await;
    match registered {
        Ok(()) => debug!("Index ingestion completed for {name}"),
        // Cleanup reads the same bytes next and reports the failure.
        Err(err) => debug!(
            "Failed to ingest index {name} for mirror {authority}/{mirror_path}; its remaining digests stay unregistered:  {}",
            ErrorReport(&err)
        ),
    }
    Ok(())
}

/// Register the `Packages` digests of a `Release`/`InRelease` cleanup fetched
/// without caching it, unless a newer one is registered. Not recorded in
/// `mirror_indexes`, which covers what clients are served.
pub(crate) fn ingest_fetched_release(mirror: &Mirror, raw_uri_path: &str, body: &[u8]) {
    let Some(release_dir) = release_dir_from_uri_path(raw_uri_path) else {
        return;
    };
    let Ok(content) = str::from_utf8(body) else {
        debug!(
            "Not registering index `{}` for mirror {mirror}; it is not UTF-8",
            raw_uri_path.escape_debug()
        );
        return;
    };
    insert_release(
        global_checksum_registry(),
        mirror.format_authority(),
        mirror.path(),
        &release_dir,
        content,
    );
}

/// The upstream answered a revalidation of a cached `Release`/`InRelease`
/// with a 304: the mirror still serves it, so its distribution counts as confirmed
/// now (`mirror_indexes`). A distribution no ingest recorded yet -- the touch
/// ingest `note_cached_index_touch` just scheduled may still be running --
/// takes the confirmation once it is recorded.
pub(crate) fn note_release_revalidated(conn_details: &ConnectionDetails, raw_uri_path: &str) {
    if conn_details.resource_kind != ResourceKind::Release || !global_config().verify_checksums {
        return;
    }
    let Some(release_dir) = release_dir_from_uri_path(raw_uri_path) else {
        return;
    };
    mirror_indexes::confirm(
        &conn_details.mirror,
        &release_dir,
        coarsetime::Clock::now_since_epoch().as_secs(),
    );
}

/// One claimed path's ingest, run again while commits keep replacing the
/// file under it; the outcome of its last run.
///
/// `vouched` (see [`ingest_once`]) guards the first run only: a rerun reads
/// the file a commit wrote meanwhile, whose own ingest, finding the path
/// claimed, it left to this rerun, so the rerun ingests it as that commit's
/// ingest would have (unguarded, whatever the commit verified it against).
async fn ingest_claimed(
    registry: &ChecksumRegistry,
    claim: &mut Claim<'_>,
    kind: &IngestKind,
    mirror: &Mirror,
    buffer_size: usize,
    mut vouched: Option<Vouched<'_>>,
) -> Outcome {
    let (authority, mirror_path) = (mirror.format_authority(), mirror.path());
    loop {
        let result = ingest_once(
            registry,
            kind,
            mirror,
            claim.path(),
            buffer_size,
            vouched.take(),
        )
        .await;
        let outcome = report_ingest(&result, mirror, claim.path());
        if !claim.finish(outcome, registry.scope_epoch(authority, mirror_path)) {
            return outcome;
        }
    }
}

/// [`schedule_ingest`] for a caller that can wait: the slot is awaited
/// rather than refused, so the startup pass leaves the queue to client
/// touches. Whether the file's digests are in the registry: ingested now or
/// already. `false` for a file that failed (now or before), hit an I/O
/// error, was superseded or changed since its verification (`vouched`),
/// for one another task is ingesting, whose outcome is unknown yet, and
/// for one whose run an eviction from its scope overlapped, which may have
/// dropped what it registered (the ledger leaves it unmarked too): the
/// caller tries its next candidate, at worst decoding the same digests once
/// more per candidate.
async fn ingest_awaited(
    registry: &ChecksumRegistry,
    kind: &IngestKind,
    mirror: &Mirror,
    path: &Path,
    buffer_size: usize,
    vouched: Option<Vouched<'_>>,
) -> bool {
    let epoch = registry.scope_epoch(mirror.format_authority(), mirror.path());
    let mut claim = match INGEST_LEDGER.claim(path, epoch) {
        Ok(claim) => claim,
        Err(Unclaimed::Ingested) => return true,
        Err(Unclaimed::Failed | Unclaimed::Running) => return false,
    };
    let _slot = kind
        .slots()
        .acquire()
        .await
        .expect("the ingest slots are never closed");
    let outcome = ingest_claimed(registry, &mut claim, kind, mirror, buffer_size, vouched).await;
    outcome == Outcome::Ingested
        && registry.scope_epoch(mirror.format_authority(), mirror.path()) == epoch
}

/// `vouched`: for a `Packages` file the startup pass matched against a
/// cached `Release`, that source and the file it checked; the digests
/// register only from that file and while that source is current
/// ([`ChecksumRegistry::insert_packages`]). A `Release` ingest ignores it.
async fn ingest_once(
    registry: &ChecksumRegistry,
    kind: &IngestKind,
    mirror: &Mirror,
    dest: &Path,
    buffer_size: usize,
    vouched: Option<Vouched<'_>>,
) -> Result<(), IngestError> {
    let (authority, mirror_path) = (mirror.format_authority(), mirror.path());
    match kind {
        IngestKind::Packages { compression } => {
            with_decode_permit(
                &PACKAGES_INGEST_PERMITS,
                ingest_packages_file(
                    registry,
                    authority,
                    mirror_path,
                    dest,
                    *compression,
                    buffer_size,
                    vouched,
                ),
            )
            .await
        }
        IngestKind::Release { release_dir } => {
            let seen =
                ingest_release_file(registry, authority, mirror_path, dest, release_dir).await?;
            // Even a superseded Release is what this mirror served last.
            mirror_indexes::record(mirror, release_dir, seen);
            Ok(())
        }
    }
}

#[derive(Debug, thiserror::Error)]
enum IngestError {
    #[error(transparent)]
    Io(#[from] std::io::Error),
    /// A concurrent update or eviction invalidated the startup pass's Release.
    #[error(
        "a newer Release/InRelease of the distribution is registered, or an eviction dropped its dates"
    )]
    Superseded,
    /// The reopened path no longer names the file the startup pass verified.
    #[error("cached index changed or vanished since its verification")]
    ChangedSinceVerify,
}

/// Report one run and decide how the ledger should handle the next touch.
/// Only a repeatable decode or size failure marks the file as failed.
fn report_ingest(result: &Result<(), IngestError>, mirror: &Mirror, dest: &Path) -> Outcome {
    let (authority, mirror_path) = (mirror.format_authority(), mirror.path());
    match result {
        Ok(()) => {
            // Sync point for `wait_for_log("Index ingestion completed")`.
            debug!("Index ingestion completed for {}", dest.log_path());
            Outcome::Ingested
        }
        Err(IngestError::ChangedSinceVerify) => {
            debug!(
                "Not registering index {} for mirror {authority}/{mirror_path}; it changed or vanished since the startup pass verified it",
                dest.log_path(),
            );
            Outcome::Retry
        }
        Err(IngestError::Superseded) => {
            debug!(
                "Not registering the rest of index {} for mirror {authority}/{mirror_path}; a newer Release/InRelease of its distribution is registered, or an eviction dropped the distribution's registered dates",
                dest.log_path(),
            );
            Outcome::Retry
        }
        Err(IngestError::Io(err)) if retryable_io(err) => {
            count_index_read_failure(err);
            warn_once_or_debug!(
                "Failed to ingest index {} for mirror {authority}/{mirror_path}; retrying on its next request:  {}",
                dest.log_path(),
                ErrorReport(err),
            );
            Outcome::Retry
        }
        Err(IngestError::Io(err)) => {
            metrics::INGEST_FAILED_MARKED.increment();
            warn_once_or_debug!(
                "Failed to ingest index {} for mirror {authority}/{mirror_path}; not retried until the file changes:  {}",
                dest.log_path(),
                ErrorReport(err),
            );
            Outcome::Failed
        }
    }
}

/// A `Packages` file the startup pass matched against a cached `Release`:
/// that source, and the identity of the file it checked, which the ingest
/// reopens by path.
#[derive(Clone, Copy, Debug)]
struct Vouched<'a> {
    stamp: ReleaseStamp<'a>,
    identity: FileIdentity,
}

enum IngestKind {
    Packages {
        /// `None`: unknown, so the ingest sniffs magic bytes. APT with
        /// `Acquire::By-Hash: yes` fetches `Packages.xz` via
        /// `/by-hash/SHA256/<hex>` URLs that carry no extension.
        compression: Option<PackagesCompression>,
    },
    Release {
        release_dir: String,
    },
}

impl IngestKind {
    fn slots(&self) -> &'static Semaphore {
        match self {
            Self::Release { release_dir: _ } => &RELEASE_INGEST_SLOTS,
            Self::Packages { compression: _ } => &INGEST_SLOTS,
        }
    }
}

/// Shared by commits and cache hits. Only structured indexes feed the
/// registry. A flat mirror can share the same host and repository path.
fn ingest_kind(resource: ResourceKind, cache_name: &str, raw_uri_path: &str) -> Option<IngestKind> {
    match resource {
        ResourceKind::Packages => {
            // Structured cache names join the path segments with underscores.
            let leaf = cache_name
                .rsplit_once('_')
                .map_or(cache_name, |(_, leaf)| leaf);
            Some(IngestKind::Packages {
                compression: Some(PackagesCompression::from_filename(leaf)?),
            })
        }
        ResourceKind::Release => Some(IngestKind::Release {
            release_dir: release_dir_from_uri_path(raw_uri_path)?,
        }),
        // Trust the classifier's validated directory. A by-hash filename
        // has no extension, so the decoder will sniff the compression.
        ResourceKind::ByHash(_, ByHashContent::MaybePackages) => {
            Some(IngestKind::Packages { compression: None })
        }
        ResourceKind::FlatIndex
        | ResourceKind::FlatByHash(_, _)
        | ResourceKind::ByHash(_, ByHashContent::Other)
        | ResourceKind::ComponentRelease
        | ResourceKind::Pool
        | ResourceKind::Sources
        | ResourceKind::Translation
        | ResourceKind::Icon
        | ResourceKind::FlatPool
        | ResourceKind::Pdiff => None,
    }
}

/// A filesystem anomaly that may be corrected before the next request,
/// unlike decode failures that repeat on the same index bytes.
#[derive(Debug, thiserror::Error)]
#[error("cached index is not a regular file")]
struct NonRegularIndex;

fn retryable_io(err: &std::io::Error) -> bool {
    err.raw_os_error().is_some()
        || matches!(err.get_ref(), Some(cause) if cause.is::<NonRegularIndex>())
}

/// Registry identity of an already-classified URI path. Routing validates
/// fields before this boundary, for cleanup's synthetic requests too
/// (`PackagesIndex::check_routed`); decode the path once, after collapsing
/// redundant separators and dot segments. `Release` entry paths are literal
/// filesystem names and must never pass through this URI-only helper.
fn registry_path_from_uri(raw_uri_path: &str) -> Cow<'_, str> {
    let normalized = normalize_uri_path(raw_uri_path);
    if normalized.contains('%') {
        Cow::Owned(
            percent_encoding::percent_decode_str(normalized.trim_start_matches('/'))
                .decode_utf8()
                .expect("classified URI path is valid UTF-8")
                .into_owned(),
        )
    } else {
        match normalized {
            Cow::Borrowed(path) => Cow::Borrowed(path.trim_start_matches('/')),
            Cow::Owned(path) => Cow::Owned(path.trim_start_matches('/').to_owned()),
        }
    }
}

/// The host-relative directory a `dists/.../Release` file lives in,
/// normalized like the cache path (`//` runs and `.` segments collapse), so
/// every spelling of one `Release` registers the keys `digest_source`
/// looks up.
///
/// `Release.gpg` is a detached signature with no SHA256 section, so it is
/// excluded.
fn release_dir_from_uri_path(raw_uri_path: &str) -> Option<String> {
    let normalized = registry_path_from_uri(raw_uri_path);
    let (dir, leaf) = normalized.rsplit_once('/')?;
    if !matches!(leaf, "Release" | "InRelease") {
        return None;
    }
    Some(dir.to_owned())
}

/// Detect Packages compression from magic bytes, for by-hash content whose
/// URL leaf carries no extension. Falls back to `Raw`: a corrupt or
/// unexpected payload then yields zero stanzas.
///
/// Read at offset zero so the decoder starts at the first byte of this descriptor.
fn sniff_packages_compression(file: &std::fs::File) -> std::io::Result<PackagesCompression> {
    use std::os::unix::fs::FileExt as _;
    // Tolerate short reads and early EOF (a tiny raw `Packages` file is
    // valid and classifies as `Raw`, not an error).
    let mut buf = [0u8; 6];
    let mut n = 0;
    while n < buf.len() {
        match file.read_at(&mut buf[n..], n as u64) {
            Ok(0) => break,
            Ok(read) => n += read,
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => {}
            Err(err) => return Err(err),
        }
    }
    // gzip: 1F 8B; xz: FD 37 7A 58 5A 00.
    if n >= 2 && buf[0] == 0x1F && buf[1] == 0x8B {
        Ok(PackagesCompression::Gz)
    } else if n >= 6 && &buf[..6] == b"\xfd7zXZ\x00" {
        Ok(PackagesCompression::Xz)
    } else {
        Ok(PackagesCompression::Raw)
    }
}

/// [`register_packages`] for a cached file. A `None` `compression` is
/// sniffed from the file's magic bytes.
///
/// With `vouched`, check the reopened file before reading any bytes and
/// stop at the first batch whose `Release` is no longer current.
async fn ingest_packages_file(
    registry: &ChecksumRegistry,
    authority: &str,
    mirror_path: &str,
    path: &Path,
    compression: Option<PackagesCompression>,
    buffer_size: usize,
    vouched: Option<Vouched<'_>>,
) -> Result<(), IngestError> {
    let owned_path = path.to_owned();
    let verified = vouched.map(|vouched| vouched.identity);
    let (file, size, compression) = tokio::task::spawn_blocking(move || {
        let (file, metadata) = match open_regular_index(&owned_path) {
            Err(err) if verified.is_some() && err.kind() == std::io::ErrorKind::NotFound => {
                return Err(IngestError::ChangedSinceVerify);
            }
            opened => opened?,
        };
        if verified
            .is_some_and(|identity| !identity.same_inode_and_size(&FileIdentity::of(&metadata)))
        {
            return Err(IngestError::ChangedSinceVerify);
        }
        let compression = match compression {
            Some(known) => known,
            None => sniff_packages_compression(&file)?,
        };
        Ok((file, metadata.len(), compression))
    })
    .await
    .map_err(std::io::Error::other)??;
    let index = PackagesSource {
        input: limits::PackagesInput::File(file),
        size,
        compression,
        name: path.log_path().to_string(),
    };
    let as_of = vouched.map(|vouched| vouched.stamp);
    register_packages(registry, authority, mirror_path, index, buffer_size, as_of).await
}

/// A `Packages` index for [`register_packages`] to decode.
struct PackagesSource {
    input: limits::PackagesInput,
    /// Bytes in `input`.
    size: u64,
    compression: PackagesCompression,
    /// Names the index in log lines, delimiters included.
    name: String,
}

/// Stream a (possibly compressed) `Packages` index and insert every
/// `(Filename, SHA256)` pair into `registry`.
///
/// Guards against decompression bombs: [`crate::limits::decompressed_limit`]
/// caps total decompressed output, and line length is capped at
/// [`crate::limits::MAX_INDEX_LINE_LEN`]. What was read before a cap (or
/// any other error) stays registered.
async fn register_packages(
    registry: &ChecksumRegistry,
    authority: &str,
    mirror_path: &str,
    index: PackagesSource,
    buffer_size: usize,
    as_of: Option<ReleaseStamp<'_>>,
) -> Result<(), IngestError> {
    let PackagesSource {
        input,
        size,
        compression,
        name,
    } = index;
    limits::check_packages_file_size(compression, size)?;
    let reader = limits::packages_reader(
        input,
        compression,
        limits::decompressed_limit(NonZero::new(size)),
        buffer_size,
    );

    let mut stanzas = StanzaStream::new(
        reader,
        index_parser::Stanza::new_sha256_only()
            .with_source(format!("{authority}/{mirror_path} index {name}")),
    );
    let mut pending = Vec::new();
    let flush = |slots: &mut Vec<Slot>| {
        if !registry.insert_packages(authority, mirror_path, as_of, slots) {
            return Err(IngestError::Superseded);
        }
        slots.clear();
        Ok(())
    };
    loop {
        match stanzas.next().await {
            Ok(Some(stanza)) => {
                let Some(slot) = package_slot(stanza, authority, mirror_path) else {
                    continue;
                };
                pending.push(slot);
                if pending.len() == DIGEST_BATCH {
                    flush(&mut pending)?;
                }
            }
            Ok(None) => return flush(&mut pending),
            Err(err) => {
                // Register the valid prefix, preserving the original read error
                // even if the Release was superseded in the meantime.
                let _registered = flush(&mut pending);
                warn_once_or_debug!(
                    "Failed to read {name} during Packages ingestion (may exceed size/line limits); aborting the ingest of this index:  {}",
                    ErrorReport(&err),
                );
                return Err(err.into());
            }
        }
    }
}

/// Compute fingerprints outside the registry lock and take it once per
/// batch, keeping lookups responsive while a large index is parsed.
const DIGEST_BATCH: usize = 256;

fn package_slot(stanza: &index_parser::Stanza, authority: &str, mirror_path: &str) -> Option<Slot> {
    let sha256 = stanza.sha256?;
    let filename = stanza.filename()?;
    let Some(key) = stanza.registry_key() else {
        // Stanza already rejected unsafe names. Only the length gate remains.
        warn_once_or_debug!(
            "Not registering the digest of a {} byte Filename value from mirror {authority}/{mirror_path}; no cache file can have that name",
            filename.len(),
        );
        return None;
    };
    Some(Slot::package(key, sha256))
}

/// Read a cached `Release` / `InRelease` file with the cache's standard
/// hardening: a nonblocking, symlink-refusing open, a regular-file check,
/// and a read capped at `MAX_RELEASE_SIZE`, so a hostile or buggy mirror
/// serving a multi-GB `Release` (which passes the `max_object_size`
/// admission check) cannot balloon memory. An over-cap file fails with
/// `io::ErrorKind::InvalidData` rather than truncating silently.
pub(crate) async fn read_release_to_string(path: &Path) -> std::io::Result<String> {
    read_release(path).await.map(|(content, _mtime)| content)
}

/// [`read_release_to_string`], with the modification time of the file read
/// (its `fstat`, so the pair describes one inode).
///
/// One blocking-pool hop for the whole read; through `tokio::fs` the open,
/// the `fstat` and every read are a hop each, about fifteen for the
/// 50-200 KiB `InRelease` a commit ingests after every index download.
async fn read_release(path: &Path) -> std::io::Result<(String, std::time::SystemTime)> {
    let path = path.to_owned();
    tokio::task::spawn_blocking(move || read_release_sync(&path))
        .await
        .map_err(std::io::Error::other)?
}

// Validate the opened descriptor before sniffing or decoding: a FIFO would block the read.
fn open_regular_index(path: &Path) -> std::io::Result<(std::fs::File, Metadata)> {
    let file = nofollow_nonblock_options().read(true).open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        metrics::CACHE_NON_REGULAR.increment();
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            NonRegularIndex,
        ));
    }
    Ok((file, metadata))
}

fn read_release_sync(path: &Path) -> std::io::Result<(String, std::time::SystemTime)> {
    use std::io::Read as _;

    let (file, metadata) = open_regular_index(path)?;
    let mtime = metadata
        .modified()
        .expect("Platform should support modification timestamps via setup check");
    let limit = limits::MAX_RELEASE_SIZE.get();
    // Sized from the fstat so the buffer never regrows; a file grown since is
    // still bounded by the `take` below. The read is three calls, not two:
    // `Take` passes no size hint, so std starts with an 8 KiB read before it
    // fills the rest and probes for EOF.
    let capacity = usize::try_from(metadata.len().min(limit)).unwrap_or(0);
    let mut buf = String::with_capacity(capacity);
    // One byte past the cap tells an over-cap file from one exactly at it.
    let read = (&file).take(limit + 1).read_to_string(&mut buf)?;
    if read as u64 > limit {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "Release file exceeds the size limit",
        ));
    }
    Ok((buf, mtime))
}

/// Allow a day of clock skew. Treat a date further in the future as
/// absent, so a bad clock or forged HTTP response cannot pin the registry
/// to an index that later, correctly dated releases can never supersede.
/// Apply the same rule to startup selection and registration.
fn cached_release_header(content: &str) -> ReleaseHeader {
    const TOLERANCE_SECS: i64 = 24 * 60 * 60;
    let mut header = index_parser::parse_release_header(content);
    header.date = header.date.filter(|&date| {
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        date <= now.saturating_add(TOLERANCE_SECS)
    });
    header
}

/// Parse a `Release` / `InRelease` text and insert its `Packages*` entries
/// (the only `Release`-listed resources the proxy verifies, layer C) into
/// the registry. `release_dir` is the host-relative directory the file
/// lives in; its entry paths are relative to it.
///
/// An older `Date:` than the directory's registered one registers nothing.
fn insert_release(
    registry: &ChecksumRegistry,
    authority: &str,
    mirror_path: &str,
    release_dir: &str,
    content: &str,
) -> ReleaseHeader {
    let header = cached_release_header(content);
    let dir = release_dir.trim_end_matches('/');
    let slots: Vec<Slot> = index_parser::parse_release_checksums(content, |rel| {
        let leaf = rel.rsplit_once('/').map_or(rel, |(_, leaf)| leaf);
        PackagesCompression::from_filename(leaf).is_some()
    })
    .map(|(rel, digest)| Slot::index(dir, rel, digest))
    .collect();
    if !registry.insert_release(authority, mirror_path, release_dir, header.date, &slots) {
        debug!(
            "Not registering a Release/InRelease for mirror {authority}/{mirror_path}; a newer one of `{release_dir}` is already registered",
        );
    }
    header
}

/// [`insert_release`] of a cached file; `Ok` also for a superseded one.
///
/// Returns what the file said about its age for `mirror_indexes`, with the
/// file's mtime as the time the mirror last served or confirmed it (a
/// commit writes the file, an upstream 304 touches it).
async fn ingest_release_file(
    registry: &ChecksumRegistry,
    authority: &str,
    mirror_path: &str,
    path: &Path,
    release_dir: &str,
) -> std::io::Result<DistributionIndex> {
    let (content, mtime) = read_release(path).await?;
    let header = insert_release(registry, authority, mirror_path, release_dir, &content);
    Ok(DistributionIndex {
        header,
        // Truncated, not rounded up like a validator: `DistributionIndex::expired`
        // compares it with `Valid-Until:` to the second.
        confirmed_at: HttpDate::truncated(mtime).unix_secs(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        fs_open::nofollow_options,
        index_parser::HashAlgo,
        test_support::{events_during, gzip, structured_mirror},
    };
    use std::io::Write as _;
    use std::path::PathBuf;

    fn assert_invalid_data(err: &IngestError) {
        assert!(
            matches!(err, IngestError::Io(io) if io.kind() == std::io::ErrorKind::InvalidData),
            "expected invalid index data, got {err}"
        );
    }

    pub(super) fn temp_file_with(content: &[u8]) -> tempfile::NamedTempFile {
        let mut f = tempfile::NamedTempFile::new().expect("create temp file");
        f.write_all(content).expect("write temp file");
        f.flush().expect("flush");
        f
    }

    // sha256("hello world")
    pub(super) const HELLO_SHA256: &str =
        "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9";

    #[tokio::test]
    async fn packages_ingests_run_at_most_two_at_a_time() {
        use std::cell::Cell;

        let running = Cell::new(0);
        // Other tests may ingest through the process-global decode semaphore.
        let permits = Semaphore::new(PACKAGES_INGEST_CONCURRENCY);
        let release = Semaphore::new(0);
        let mut tasks: Vec<_> = std::iter::repeat_with(|| {
            Box::pin(with_decode_permit(&permits, async {
                running.set(running.get() + 1);
                release
                    .acquire()
                    .await
                    .expect("release gate stays open")
                    .forget();
                running.set(running.get() - 1);
            }))
        })
        .take(6)
        .collect();
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        for task in &mut tasks {
            assert!(task.as_mut().poll(&mut cx).is_pending());
        }
        assert_eq!(running.get(), PACKAGES_INGEST_CONCURRENCY);
        release.add_permits(tasks.len());
        futures_util::future::join_all(tasks).await;
        assert_eq!(running.get(), 0);
        assert_eq!(permits.available_permits(), PACKAGES_INGEST_CONCURRENCY);
    }

    /// A decoy `by-hash/` run in front of the validated (last) one must not
    /// flip the answer either way.
    #[test]
    fn byhash_ingest_is_decided_by_the_parsed_directory() {
        use crate::{
            cache_layout::classify_request, deb_mirror::parse_request_path,
            test_support::local_client,
        };

        for (path, expected) in [
            ("debian/dists/sid/main/binary-amd64", true),
            ("debian/dists/sid/main/source", true),
            // Deeper than the origin scope, still a `Packages` directory.
            ("debian/dists/sid/main/debian-installer/binary-amd64", true),
            ("debian/dists/sid/main/dep11", false),
            ("debian/dists/sid/main", false),
            ("debian/dists", false),
            ("debian/dists/sid/main/binary-amd64/Packages.diff", false),
            // Decoys: the directory before the first `by-hash` said otherwise.
            ("debian/dists/sid/main/binary-amd64/by-hash/MD5Sum", false),
            ("debian/dists/sid/main/i18n/by-hash/X/binary-amd64", true),
            // A flat repository feeds no registry.
            ("apt/binary-amd64", false),
            ("apt", false),
        ] {
            let path = format!("{path}/by-hash/SHA256/{HELLO_SHA256}");
            let resource = parse_request_path(&path).expect("parses as a by-hash object");
            let class = classify_request(&resource, &local_client()).expect("classifies");
            let raw_uri_path = format!("/{path}");
            let kind = ingest_kind(class.resource_kind, &class.cache_name, &raw_uri_path);
            let sniffed = matches!(kind, Some(IngestKind::Packages { compression: None }));
            assert!(sniffed || kind.is_none(), "{path}: unexpected ingest kind");
            assert_eq!(sniffed, expected, "{path}");
        }
    }

    #[test]
    fn release_dir_extraction() {
        // Normalized and decoded like the Packages lookup key.
        for path in [
            "/debian/dists/sid/Release",
            "/debian/dists/sid/InRelease",
            "/debian//dists/./sid/InRelease",
            "/%64ebian/dists/%73id/Release",
        ] {
            assert_eq!(
                release_dir_from_uri_path(path).as_deref(),
                Some("debian/dists/sid"),
                "{path}"
            );
        }
        assert_eq!(release_dir_from_uri_path("/debian/pool/x/foo.deb"), None);
        // Release.gpg has no SHA256 section.
        assert_eq!(
            release_dir_from_uri_path("/debian/dists/sid/Release.gpg"),
            None
        );
    }

    #[tokio::test]
    async fn ingest_release_populates_packages_digests() {
        let reg = ChecksumRegistry::new(NonZero::new(100).unwrap(), Vec::new());
        let pkg_sha = [0x77u8; 32];
        let release = format!(
            "Origin: Test\nSHA256:\n 0000000000000000000000000000000000000000000000000000000000000000 1 main/binary-amd64/Release\n {} 4242 main/binary-amd64/Packages.xz\n",
            index_parser::hex_encode(&pkg_sha),
        );
        let f = temp_file_with(release.as_bytes());

        // The Release file lives at dists/sid/Release; its entries are relative
        // to dists/sid/.
        ingest_release_file(
            &reg,
            "deb.debian.org",
            "debian",
            f.path(),
            "debian/dists/sid",
        )
        .await
        .expect("ingest ok");

        assert_eq!(
            reg.lookup(
                "deb.debian.org",
                "debian",
                "debian/dists/sid/main/binary-amd64/Packages.xz"
            ),
            Some(pkg_sha),
        );
    }

    pub(super) fn hello_packages(sha: [u8; 32]) -> String {
        format!(
            "Package: hello\nFilename: pool/main/h/hello/hello_1.0_amd64.deb\nSHA256: {}\n",
            index_parser::hex_encode(&sha),
        )
    }

    #[tokio::test]
    async fn a_restored_packages_ingest_stops_once_its_release_is_superseded() {
        const DIR: &str = "debian/dists/sid";
        let (old_sha, new_sha) = ([0x01; 32], [0x02; 32]);
        let f = temp_file_with(hello_packages(old_sha).as_bytes());
        let reg = ChecksumRegistry::new(NonZero::new(100).expect("non-zero"), Vec::new());
        reg.insert("h", "debian", "hello_1.0_amd64.deb", new_sha);
        assert!(reg.insert_release("h", "debian", DIR, Some(200), &[]));
        let ingest = |date| {
            ingest_packages_file(
                &reg,
                "h",
                "debian",
                f.path(),
                Some(PackagesCompression::Raw),
                64 * 1024,
                Some(vouched(
                    f.path(),
                    ReleaseStamp {
                        dir: DIR,
                        date,
                        date_losses: 0,
                    },
                )),
            )
        };

        for stale in [Some(199), None] {
            let err = ingest(stale).await.expect_err("superseded");
            assert!(matches!(err, IngestError::Superseded), "{stale:?}");
            assert_eq!(
                report_ingest(&Err(err), &structured_mirror("h", "debian"), f.path()),
                Outcome::Retry,
                "{stale:?}"
            );
            assert_eq!(
                reg.lookup("h", "debian", "hello_1.0_amd64.deb"),
                Some(new_sha),
                "{stale:?}"
            );
        }
        ingest(Some(200))
            .await
            .expect("the registered source itself");
        assert_eq!(
            reg.lookup("h", "debian", "hello_1.0_amd64.deb"),
            Some(old_sha)
        );
    }

    #[tokio::test]
    async fn a_superseded_restore_registers_no_full_batch() {
        const DIR: &str = "debian/dists/sid";
        use std::fmt::Write as _;

        let mut packages = String::new();
        for n in 0..=DIGEST_BATCH {
            writeln!(
                packages,
                "Package: p{n}\nFilename: pool/main/p/p{n}/p{n}_1_amd64.deb\nSHA256: {}\n",
                index_parser::hex_encode(&[0x01; 32]),
            )
            .expect("writing to a String");
        }
        let f = temp_file_with(packages.as_bytes());
        let reg = ChecksumRegistry::new(NonZero::new(1000).expect("non-zero"), Vec::new());
        reg.insert("h", "debian", "p0_1_amd64.deb", [0x02; 32]);
        assert!(reg.insert_release("h", "debian", DIR, Some(200), &[]));
        let err = ingest_packages_file(
            &reg,
            "h",
            "debian",
            f.path(),
            Some(PackagesCompression::Raw),
            64 * 1024,
            Some(vouched(
                f.path(),
                ReleaseStamp {
                    dir: DIR,
                    date: Some(100),
                    date_losses: 0,
                },
            )),
        )
        .await
        .expect_err("superseded at the first full batch");
        assert!(matches!(err, IngestError::Superseded));
        assert_eq!(
            reg.lookup("h", "debian", "p0_1_amd64.deb"),
            Some([0x02; 32])
        );
        assert_eq!(reg.len(), 1, "nothing of the stale file registered");
    }

    #[tokio::test]
    async fn a_restore_stops_once_an_eviction_drained_its_scope_dates() {
        const DIR: &str = "debian/dists/sid";
        const INDEX: &str = "debian/dists/sid/main/binary-amd64/Packages";
        let reg = ChecksumRegistry::new(NonZero::new(8).unwrap(), Vec::new());
        assert!(reg.insert_release(
            "z.test",
            "debian",
            DIR,
            Some(100),
            &[Slot::for_key(INDEX, [1; 32])]
        ));
        let old = ReleaseStamp {
            dir: DIR,
            date: Some(100),
            date_losses: reg.date_loss_count("z.test", "debian"),
        };
        // A client's update registers the newer source ...
        assert!(reg.insert_release(
            "z.test",
            "debian",
            DIR,
            Some(200),
            &[Slot::for_key(INDEX, [2; 32])]
        ));
        // ... other mirrors' digests drain the whole scope, dates included ...
        for n in 0..8 {
            reg.insert(
                &format!("a{n}.test"),
                "debian",
                "other_1.0_amd64.deb",
                [3; 32],
            );
        }
        assert!(!reg.has_scope("z.test", "debian"));
        // ... and its `Packages` recreates the scope, undated.
        let fresh = temp_file_with(hello_packages([0x22; 32]).as_bytes());
        ingest_packages_file(
            &reg,
            "z.test",
            "debian",
            fresh.path(),
            Some(PackagesCompression::Raw),
            64 * 1024,
            None,
        )
        .await
        .expect("the newer Packages");

        let stale = temp_file_with(hello_packages([0x11; 32]).as_bytes());
        let err = ingest_packages_file(
            &reg,
            "z.test",
            "debian",
            stale.path(),
            Some(PackagesCompression::Raw),
            64 * 1024,
            Some(vouched(stale.path(), old)),
        )
        .await
        .expect_err("the drained dates cannot vouch for the old source");
        assert!(matches!(err, IngestError::Superseded));
        assert_eq!(
            reg.lookup("z.test", "debian", "hello_1.0_amd64.deb"),
            Some([0x22; 32])
        );
    }

    #[tokio::test]
    async fn a_rerun_after_a_commit_ingests_the_new_file_unguarded() {
        const DIR: &str = "debian/dists/sid";
        let reg = ChecksumRegistry::new(NonZero::new(100).expect("non-zero"), Vec::new());
        assert!(reg.insert_release("rerun.test", "debian", DIR, Some(200), &[]));
        let f = temp_file_with(hello_packages([0x22; 32]).as_bytes());
        let mut claim = INGEST_LEDGER.claim(f.path(), 0).expect("claim");
        // A commit replaced the file while the restore held its claim.
        INGEST_LEDGER.invalidate(f.path());
        let outcome = ingest_claimed(
            &reg,
            &mut claim,
            &IngestKind::Packages {
                compression: Some(PackagesCompression::Raw),
            },
            &structured_mirror("rerun.test", "debian"),
            64 * 1024,
            Some(vouched(
                f.path(),
                ReleaseStamp {
                    dir: DIR,
                    date: Some(100),
                    date_losses: 0,
                },
            )),
        )
        .await;
        assert_eq!(outcome, Outcome::Ingested);
        assert_eq!(
            reg.lookup("rerun.test", "debian", "hello_1.0_amd64.deb"),
            Some([0x22; 32])
        );
    }

    /// The startup pass's vouch for the file now at `path`.
    fn vouched<'a>(path: &Path, stamp: ReleaseStamp<'a>) -> Vouched<'a> {
        Vouched {
            stamp,
            identity: FileIdentity::of(&std::fs::metadata(path).expect("stat")),
        }
    }

    /// Rename a new file over `path`, as a commit does.
    fn replace_with(path: &Path, content: &[u8]) {
        let temp = path.with_extension("partial");
        std::fs::write(&temp, content).expect("write");
        std::fs::rename(&temp, path).expect("rename");
    }

    const VOUCH_DIR: &str = "debian/dists/sid";
    const VOUCH_STAMP: ReleaseStamp<'static> = ReleaseStamp {
        dir: VOUCH_DIR,
        date: Some(100),
        date_losses: 0,
    };

    /// A registry whose `VOUCH_DIR` source is `VOUCH_STAMP`, and a cached
    /// `Packages` listing `hello` with `deb_sha`.
    fn vouch_fixture(
        host: &str,
        deb_sha: [u8; 32],
    ) -> (ChecksumRegistry, tempfile::TempDir, PathBuf) {
        let reg = ChecksumRegistry::new(NonZero::new(100).expect("non-zero"), Vec::new());
        assert!(reg.insert_release(host, "debian", VOUCH_DIR, Some(100), &[]));
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("Packages");
        std::fs::write(&path, hello_packages(deb_sha)).expect("write");
        (reg, dir, path)
    }

    const RAW_PACKAGES: IngestKind = IngestKind::Packages {
        compression: Some(PackagesCompression::Raw),
    };

    #[tokio::test]
    async fn a_vouched_ingest_of_a_replaced_index_registers_nothing() {
        const HOST: &str = "vouch-replaced.test";
        let (reg, _dir, path) = vouch_fixture(HOST, [0x11; 32]);
        let verified = vouched(&path, VOUCH_STAMP);
        replace_with(&path, hello_packages([0x22; 32]).as_bytes());

        let err = ingest_packages_file(
            &reg,
            HOST,
            "debian",
            &path,
            Some(PackagesCompression::Raw),
            64 * 1024,
            Some(verified),
        )
        .await
        .expect_err("replaced since its verification");
        assert!(matches!(err, IngestError::ChangedSinceVerify), "{err}");
        assert_eq!(
            report_ingest(&Err(err), &structured_mirror(HOST, "debian"), &path),
            Outcome::Retry
        );
        assert_eq!(reg.lookup(HOST, "debian", "hello_1.0_amd64.deb"), None);
    }

    #[tokio::test]
    async fn a_vouched_ingest_accepts_a_renewed_mtime() {
        const HOST: &str = "vouch-renewed.test";
        let (reg, _dir, path) = vouch_fixture(HOST, [0x11; 32]);
        let verified = vouched(&path, VOUCH_STAMP);
        // A 304 renews a volatile index's mtime (`touch_volatile_mtime`).
        nofollow_options()
            .write(true)
            .open(&path)
            .expect("open")
            .set_modified(std::time::SystemTime::now() + std::time::Duration::from_secs(60))
            .expect("set mtime");

        ingest_packages_file(
            &reg,
            HOST,
            "debian",
            &path,
            Some(PackagesCompression::Raw),
            64 * 1024,
            Some(verified),
        )
        .await
        .expect("the verified bytes, renewed");
        assert_eq!(
            reg.lookup(HOST, "debian", "hello_1.0_amd64.deb"),
            Some([0x11; 32])
        );
    }

    #[test]
    fn a_vouched_ingest_of_a_removed_index_retries_quietly() {
        use tracing::Level;

        const HOST: &str = "vouch-removed.test";
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("test runtime");
        let (reg, _dir, path) = vouch_fixture(HOST, [0x11; 32]);
        let verified = vouched(&path, VOUCH_STAMP);
        std::fs::remove_file(&path).expect("remove");

        let ledger = IngestLedger::new(16);
        let epoch = reg.scope_epoch(HOST, "debian");
        let mut claim = ledger.claim(&path, epoch).expect("claim");
        let mut outcome = None;
        let events = events_during(|| {
            outcome = Some(runtime.block_on(ingest_claimed(
                &reg,
                &mut claim,
                &RAW_PACKAGES,
                &structured_mirror(HOST, "debian"),
                64 * 1024,
                Some(verified),
            )));
        });
        drop(claim);
        assert_eq!(outcome, Some(Outcome::Retry));
        assert!(
            events.iter().all(|&(level, _)| level > Level::WARN),
            "{events:?}"
        );
        assert!(ledger.claim(&path, epoch).is_ok(), "left unmarked");
    }

    #[tokio::test]
    async fn a_replaced_index_with_a_pending_rerun_ingests_the_new_file() {
        const HOST: &str = "vouch-rerun.test";
        let (reg, _dir, path) = vouch_fixture(HOST, [0x11; 32]);
        let verified = vouched(&path, VOUCH_STAMP);
        let ledger = IngestLedger::new(16);
        let epoch = reg.scope_epoch(HOST, "debian");
        let mut claim = ledger.claim(&path, epoch).expect("claim");
        // A commit replaced the file while the restore held its claim.
        replace_with(&path, hello_packages([0x22; 32]).as_bytes());
        ledger.invalidate(&path);

        let outcome = ingest_claimed(
            &reg,
            &mut claim,
            &RAW_PACKAGES,
            &structured_mirror(HOST, "debian"),
            64 * 1024,
            Some(verified),
        )
        .await;
        drop(claim);
        assert_eq!(outcome, Outcome::Ingested);
        assert_eq!(
            reg.lookup(HOST, "debian", "hello_1.0_amd64.deb"),
            Some([0x22; 32])
        );
        assert_eq!(ledger.claim(&path, epoch).err(), Some(Unclaimed::Ingested));
    }

    #[tokio::test]
    async fn ingest_awaited_falls_through_a_file_replaced_since_its_verification() {
        const HOST: &str = "vouch-awaited.test";
        let (reg, _dir, path) = vouch_fixture(HOST, [0x11; 32]);
        let verified = vouched(&path, VOUCH_STAMP);
        replace_with(&path, hello_packages([0x22; 32]).as_bytes());

        let restored = ingest_awaited(
            &reg,
            &RAW_PACKAGES,
            &structured_mirror(HOST, "debian"),
            &path,
            64 * 1024,
            Some(verified),
        )
        .await;
        assert!(!restored);
        assert_eq!(reg.lookup(HOST, "debian", "hello_1.0_amd64.deb"), None);
        assert!(
            INGEST_LEDGER
                .claim(&path, reg.scope_epoch(HOST, "debian"))
                .is_ok(),
            "left unmarked"
        );
    }

    fn release_file(
        dir: &tempfile::TempDir,
        name: &str,
        date: Option<&str>,
        digest_hex: &str,
    ) -> PathBuf {
        let date_line = date.map_or(String::new(), |d| format!("Date: {d}\n"));
        let body = format!(
            "Origin: Test\n{date_line}SHA256:\n {digest_hex} 10 main/binary-amd64/Packages.xz\n"
        );
        let path = dir.path().join(name);
        std::fs::write(&path, body).expect("write release");
        path
    }

    #[tokio::test]
    async fn a_newer_release_date_wins_whatever_the_ingest_order() {
        let newer = "Sun, 20 Sep 2026 08:53:33 UTC";
        let older = "Sat, 19 Sep 2026 08:53:33 UTC";
        let new_hex = "11".repeat(32);
        let old_hex = "22".repeat(32);
        let key = "debian/dists/sid/main/binary-amd64/Packages.xz";
        let dir = tempfile::tempdir().expect("tempdir");
        let inrelease = release_file(&dir, "InRelease", Some(newer), &new_hex);
        let release = release_file(&dir, "Release", Some(older), &old_hex);
        for newer_first in [true, false] {
            let reg = ChecksumRegistry::new(NonZero::new(100).unwrap(), Vec::new());
            let ingest_order = if newer_first {
                [&inrelease, &release]
            } else {
                [&release, &inrelease]
            };
            for path in ingest_order {
                ingest_release_file(&reg, "h", "debian", path, "debian/dists/sid")
                    .await
                    .expect("a superseded source is still a success");
            }
            assert_eq!(
                reg.lookup("h", "debian", key),
                Some([0x11; 32]),
                "newer_first={newer_first}"
            );
        }
    }

    #[tokio::test]
    async fn an_undated_release_never_overwrites_a_dated_one() {
        let dir = tempfile::tempdir().expect("tempdir");
        let dated = release_file(
            &dir,
            "InRelease",
            Some("Sun, 20 Sep 2026 08:53:33 UTC"),
            &"11".repeat(32),
        );
        let undated = release_file(&dir, "Release", None, &"22".repeat(32));
        let reg = ChecksumRegistry::new(NonZero::new(100).unwrap(), Vec::new());
        ingest_release_file(&reg, "h", "debian", &dated, "debian/dists/sid")
            .await
            .expect("ingest");
        ingest_release_file(&reg, "h", "debian", &undated, "debian/dists/sid")
            .await
            .expect("ingest");
        assert_eq!(
            reg.lookup(
                "h",
                "debian",
                "debian/dists/sid/main/binary-amd64/Packages.xz"
            ),
            Some([0x11; 32])
        );
    }

    #[tokio::test]
    async fn a_release_ingest_reports_its_dates_and_mtime() {
        let reg = ChecksumRegistry::new(NonZero::new(64).expect("non-zero"), Vec::new());
        let release = temp_file_with(
            b"Date: Sun, 20 Sep 2026 08:53:33 UTC\nValid-Until: Sun, 27 Sep 2026 08:53:33 UTC\nSHA256:\n",
        );
        std::fs::set_times(
            release.path(),
            std::fs::FileTimes::new().set_modified(
                std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_789_900_000),
            ),
        )
        .expect("set mtime");
        let seen = ingest_release_file(&reg, "h", "debian", release.path(), "debian/dists/sid")
            .await
            .expect("ingest");
        assert_eq!(
            seen,
            DistributionIndex {
                header: ReleaseHeader {
                    date: Some(1_789_894_413),
                    valid_until: Some(1_789_894_413 + 7 * 86_400),
                },
                confirmed_at: 1_789_900_000,
            }
        );
    }

    /// An mtime outside the years `time` represents is clamped, not a panic
    /// (the startup ingest reads every cached `Release`).
    #[tokio::test]
    async fn a_release_with_an_extreme_mtime_clamps_its_confirmation() {
        let reg = ChecksumRegistry::new(NonZero::new(64).expect("non-zero"), Vec::new());
        let release = temp_file_with(b"SHA256:\n");
        for (mtime, confirmed_at) in [
            (
                std::time::UNIX_EPOCH + std::time::Duration::from_secs(300_000_000_001),
                253_402_300_799,
            ),
            (std::time::UNIX_EPOCH - std::time::Duration::from_secs(1), 0),
            (
                std::time::UNIX_EPOCH + std::time::Duration::new(1_789_900_000, 1),
                1_789_900_000,
            ),
        ] {
            std::fs::set_times(
                release.path(),
                std::fs::FileTimes::new().set_modified(mtime),
            )
            .expect("set mtime");
            // ext4 stores no mtime past the year 2446 and clamps it; the
            // daemon's own clamp then has nothing left to do.
            let stored = std::fs::metadata(release.path())
                .and_then(|meta| meta.modified())
                .expect("read mtime");
            let confirmed_at = if stored == mtime {
                confirmed_at
            } else {
                HttpDate::truncated(stored).unix_secs()
            };
            let seen = ingest_release_file(&reg, "h", "debian", release.path(), "debian/dists/sid")
                .await
                .expect("ingest");
            assert_eq!(seen.confirmed_at, confirmed_at);
        }
    }

    /// One byte over fails as `InvalidData` without an OS error (cleanup's
    /// by-hash reconcile counts no cache I/O failure for it).
    #[tokio::test]
    async fn read_release_refuses_a_file_over_the_cap() {
        let cap = limits::MAX_RELEASE_SIZE.get();
        let file = tempfile::NamedTempFile::new().expect("temp file");
        file.as_file().set_len(cap).expect("size file at cap");
        let read = read_release_to_string(file.path())
            .await
            .expect("a file at the cap reads");
        assert_eq!(read.len(), usize::try_from(cap).expect("cap fits usize"));
        drop(read);

        file.as_file().set_len(cap + 1).expect("size file over cap");
        let err = read_release_to_string(file.path())
            .await
            .expect_err("a file over the cap fails");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
        assert_eq!(err.raw_os_error(), None);
    }

    #[tokio::test]
    async fn a_future_dated_release_is_treated_as_undated() {
        use time::format_description::well_known::Rfc2822;

        let now = time::OffsetDateTime::now_utc();
        let far_future = (now + time::Duration::days(400))
            .format(&Rfc2822)
            .expect("format far-future date");
        let later_dated = (now - time::Duration::days(1))
            .format(&Rfc2822)
            .expect("format dated");
        let future_hex = "11".repeat(32);
        let dated_hex = "22".repeat(32);
        let key = "debian/dists/sid/main/binary-amd64/Packages.xz";

        let dir = tempfile::tempdir().expect("tempdir");
        let future_release = release_file(&dir, "Release", Some(&far_future), &future_hex);
        let reg = ChecksumRegistry::new(NonZero::new(100).unwrap(), Vec::new());

        ingest_release_file(&reg, "h", "debian", &future_release, "debian/dists/sid")
            .await
            .expect("a clamped date is still a successful ingest");
        // The far-future date registers its entries (a cold cache still
        // verifies against them) but as undated, per `cached_release_header`.
        assert_eq!(
            reg.lookup("h", "debian", key),
            Some([0x11; 32]),
            "the future-dated source still registers its digests"
        );

        // A later, honestly-dated Release must still overwrite it: an
        // undated source never blocks a dated one from superseding it.
        let dated_release = release_file(&dir, "InRelease", Some(&later_dated), &dated_hex);
        ingest_release_file(&reg, "h", "debian", &dated_release, "debian/dists/sid")
            .await
            .expect("ingest ok");
        assert_eq!(
            reg.lookup("h", "debian", key),
            Some([0x22; 32]),
            "a correctly-dated Release must overwrite the clamped future one"
        );
    }

    #[test]
    fn index_ingests_reject_fifos_and_retry_after_correction() {
        for kind in [
            IngestKind::Packages {
                compression: Some(PackagesCompression::Raw),
            },
            IngestKind::Packages { compression: None },
            IngestKind::Release {
                release_dir: "debian/dists/sid".to_owned(),
            },
        ] {
            let dir = tempfile::tempdir().expect("tempdir");
            let path = dir.path().join("index");
            nix::unistd::mkfifo(&path, nix::sys::stat::Mode::S_IRWXU).expect("mkfifo");
            let reg = ChecksumRegistry::new(crate::nonzero!(16), Vec::new());
            let ledger = IngestLedger::new(16);
            let slots = Semaphore::new(1);
            let mirror = structured_mirror("fifo.test", "debian");
            let before = metrics::CACHE_NON_REGULAR.get();
            let before_io = metrics::CACHE_IO_FAILURE.get();
            let before_failed = metrics::INGEST_FAILED_MARKED.get();
            crate::test_support::fifo_read_timeout(&path, async {
                let IngestAdmission::Admitted(mut claim, slot) = admit(&ledger, &slots, &path, 0)
                else {
                    unreachable!("first ingest must be admitted");
                };
                let result = ingest_once(&reg, &kind, &mirror, &path, 64 * 1024, None).await;
                assert!(
                    result.is_err(),
                    "a FIFO must fail before sniffing or parsing"
                );
                let outcome = report_ingest(&result, &mirror, &path);
                assert_eq!(outcome, Outcome::Retry);
                assert!(!claim.finish(outcome, 0));
                drop((claim, slot));
                assert_eq!(slots.available_permits(), 1, "admission slot released");
                assert_eq!(
                    PACKAGES_INGEST_PERMITS.available_permits(),
                    PACKAGES_INGEST_CONCURRENCY,
                    "decoder permits released"
                );
                assert_eq!(metrics::CACHE_NON_REGULAR.get(), before + 1);
                assert_eq!(metrics::CACHE_IO_FAILURE.get(), before_io);
                assert_eq!(metrics::INGEST_FAILED_MARKED.get(), before_failed);

                // Correct the path without a commit invalidating the ledger:
                // the very next touch must be able to ingest it.
                std::fs::remove_file(&path).expect("remove FIFO");
                let (content, key) = match &kind {
                    IngestKind::Packages { .. } => (
                        format!(
                            "Package: a\nFilename: pool/main/a/a/a_1_amd64.deb\nSHA256: {HELLO_SHA256}\n"
                        ),
                        "a_1_amd64.deb",
                    ),
                    IngestKind::Release { .. } => (
                        format!("SHA256:\n {HELLO_SHA256} 1 main/binary-amd64/Packages.xz\n"),
                        "debian/dists/sid/main/binary-amd64/Packages.xz",
                    ),
                };
                std::fs::write(&path, content).expect("write regular index");
                let IngestAdmission::Admitted(mut claim, slot) = admit(&ledger, &slots, &path, 0)
                else {
                    unreachable!("a corrected path must remain retryable");
                };
                let result = ingest_once(&reg, &kind, &mirror, &path, 64 * 1024, None).await;
                result.as_ref().expect("corrected index ingests");
                assert!(!claim.finish(report_ingest(&result, &mirror, &path), 0));
                drop((claim, slot));
                assert_eq!(
                    reg.lookup("fifo.test", "debian", key),
                    Some(index_parser::hex_decode_exact::<32>(HELLO_SHA256).unwrap())
                );
                assert_eq!(slots.available_permits(), 1);
                assert!(matches!(
                    admit(&ledger, &slots, &path, 0),
                    IngestAdmission::Nothing
                ));
            });
        }
    }

    #[tokio::test]
    async fn ingest_packages_populates_registry() {
        let reg = ChecksumRegistry::new(NonZero::new(100).unwrap(), Vec::new());
        let sha_a = [0xaau8; 32];
        let sha_b = [0xbbu8; 32];
        let packages = format!(
            "Package: a\nFilename: pool/main/a/a/a_1_amd64.deb\nSHA256: {}\n\n\
             Package: b\nFilename: pool/main/b/b/b_2_amd64.deb\nSHA256: {}\n",
            index_parser::hex_encode(&sha_a),
            index_parser::hex_encode(&sha_b),
        );
        let f = temp_file_with(packages.as_bytes());

        ingest_packages_file(
            &reg,
            "deb.debian.org",
            "debian",
            f.path(),
            Some(PackagesCompression::Raw),
            64 * 1024,
            None,
        )
        .await
        .expect("ingest ok");

        assert_eq!(
            reg.lookup("deb.debian.org", "debian", "a_1_amd64.deb"),
            Some(sha_a)
        );
        assert_eq!(
            reg.lookup("deb.debian.org", "debian", "b_2_amd64.deb"),
            Some(sha_b)
        );
    }

    /// Cleanup's uncached copy registers unless its `Release` contradicts it.
    #[tokio::test]
    async fn an_uncached_index_registers_unless_its_release_contradicts_it() {
        use sha2::Digest as _;

        const PATH: &str = "/debian/dists/sid/main/binary-amd64/Packages.gz";
        let deb_sha = [0x5a; 32];
        let body = bytes::Bytes::from(gzip(hello_packages(deb_sha).as_bytes()));
        let mirror = structured_mirror("uncached.test", "debian");
        let digest = <[u8; 32]>::from(sha2::Sha256::digest(&body));
        let contradicted = Contradicted {
            digest,
            date_losses: 0,
        };
        let refused = Some(contradicted);
        for (label, refused_before, listed, registered) in [
            ("no Release", None, None, true),
            ("matching", None, Some(digest), true),
            ("contradicting", None, Some([0; 32]), false),
            ("refused, now unlisted", refused, None, false),
            ("refused, now matching", refused, Some(digest), true),
            (
                "refused, still contradicting",
                refused,
                Some([0; 32]),
                false,
            ),
        ] {
            let reg = ChecksumRegistry::new(NonZero::new(100).expect("non-zero"), Vec::new());
            if let Some(digest) = listed {
                reg.insert(
                    "uncached.test",
                    "debian",
                    PATH.trim_start_matches('/'),
                    digest,
                );
            }
            let outcome = ingest_packages_bytes(
                &reg,
                &mirror,
                PATH,
                PackagesCompression::Gz,
                &body,
                64 * 1024,
                refused_before,
            )
            .await;
            let expected = if registered {
                Ok(())
            } else {
                Err(contradicted)
            };
            assert_eq!(outcome, expected, "{label}");
            assert_eq!(
                reg.lookup("uncached.test", "debian", "hello_1.0_amd64.deb"),
                registered.then_some(deb_sha),
                "{label}"
            );
        }
    }

    /// Once an eviction dropped the newer date, an older `Release` registers
    /// again; it must not vouch for an index the newer one contradicted.
    #[tokio::test]
    async fn an_older_release_cannot_vouch_after_the_newer_date_was_evicted() {
        use sha2::Digest as _;

        const HOST: &str = "uncached-evicted.test";
        const DIR: &str = "debian/dists/sid";
        const PATH: &str = "/debian/dists/sid/main/binary-amd64/Packages";
        let deb_sha = [0x5a; 32];
        let body = bytes::Bytes::from(hello_packages(deb_sha));
        let digest = sha2::Sha256::digest(&body).into();
        let mirror = structured_mirror(HOST, "debian");
        let reg = ChecksumRegistry::new(NonZero::new(2).expect("non-zero"), Vec::new());
        let ingest = async |refused| {
            let raw = PackagesCompression::Raw;
            ingest_packages_bytes(&reg, &mirror, PATH, raw, &body, 64 * 1024, refused).await
        };
        let index = |digest| Slot::index(DIR, "main/binary-amd64/Packages", digest);

        let newer = [
            index([0; 32]),
            Slot::index(DIR, "main/binary-arm64/Packages", [0; 32]),
        ];
        assert!(reg.insert_release(HOST, "debian", DIR, Some(200), &newer));
        let refused = ingest(None).await.expect_err("contradicted");

        reg.insert_packages(
            "a.test",
            "debian",
            None,
            &["a", "b"].map(|name| Slot::for_key(name, [1; 32])),
        );
        assert!(reg.insert_release(HOST, "debian", DIR, Some(100), &[index(digest)]));
        assert_eq!(
            reg.lookup(HOST, "debian", PATH.trim_start_matches('/')),
            Some(digest),
            "the older Release registered"
        );
        assert_eq!(ingest(Some(refused)).await, Err(refused));
        assert_eq!(reg.lookup(HOST, "debian", "hello_1.0_amd64.deb"), None);
    }

    #[tokio::test]
    async fn ingest_packages_reads_only_tracked_fields_as_utf8() {
        let sha = [0xaau8; 32];
        let stanza = format!(
            "Filename: pool/main/a/a/a_1_amd64.deb\nSHA256: {}\n\n",
            index_parser::hex_encode(&sha),
        );
        let ingest = async |packages: &[u8]| {
            let reg = ChecksumRegistry::new(NonZero::new(100).expect("non-zero"), Vec::new());
            let f = temp_file_with(packages);
            let result = ingest_packages_file(
                &reg,
                "deb.debian.org",
                "debian",
                f.path(),
                Some(PackagesCompression::Raw),
                64 * 1024,
                None,
            )
            .await;
            let registered = reg.lookup("deb.debian.org", "debian", "a_1_amd64.deb");
            (result, registered)
        };

        let latin1 = [
            b"Package: a\nDescription: \xe9t\xe9 cr\xe8me\n na\xefve\n".as_slice(),
            stanza.as_bytes(),
        ]
        .concat();
        let (result, registered) = ingest(&latin1).await;
        result.expect("a Latin-1 Description is never decoded");
        assert_eq!(registered, Some(sha));

        let bad_filename = [
            stanza.as_bytes(),
            b"Package: b\nFilename: pool/main/b/b/\xe9_1_amd64.deb\n".as_slice(),
        ]
        .concat();
        let (result, registered) = ingest(&bad_filename).await;
        let err = result.expect_err("a Filename that is not UTF-8 fails the ingest");
        assert_invalid_data(&err);
        assert_eq!(registered, Some(sha), "what was read before it registers");
    }

    #[tokio::test]
    async fn ingest_registers_every_stanza_across_batches() {
        let count = 2 * DIGEST_BATCH + 7;
        let reg = ChecksumRegistry::new(NonZero::new(4 * count).expect("non-zero"), Vec::new());
        let digest = |i: usize| {
            let mut digest = [0u8; 32];
            digest[..8].copy_from_slice(&(i as u64).to_be_bytes());
            digest
        };
        let mut packages = String::new();
        for i in 0..count {
            crate::swrite!(
                packages,
                "Package: p{i}\nFilename: pool/main/p/p{i}/p{i}_1_amd64.deb\nSHA256: {}\n\n",
                index_parser::hex_encode(&digest(i)),
            );
        }
        let f = temp_file_with(packages.as_bytes());

        ingest_packages_file(
            &reg,
            "deb.debian.org",
            "debian",
            f.path(),
            Some(PackagesCompression::Raw),
            64 * 1024,
            None,
        )
        .await
        .expect("ingest ok");

        assert_eq!(reg.len(), count);
        for i in [0, DIGEST_BATCH - 1, DIGEST_BATCH, count - 1] {
            assert_eq!(
                reg.lookup("deb.debian.org", "debian", &format!("p{i}_1_amd64.deb")),
                Some(digest(i)),
                "stanza {i}"
            );
        }
    }

    #[tokio::test]
    async fn ingest_scopes_digests_by_port() {
        use crate::{
            config::WireHost,
            deb_mirror::{Mirror, MirrorKind},
        };

        let reg = ChecksumRegistry::new(NonZero::new(100).unwrap(), Vec::new());
        let sha = [0xaau8; 32];
        let packages = format!(
            "Package: a\nFilename: pool/main/a/a/a_1_amd64.deb\nSHA256: {}\n",
            index_parser::hex_encode(&sha),
        );
        let f = temp_file_with(packages.as_bytes());
        let mirror = Mirror::new(
            WireHost::new("deb.debian.org").expect("valid host"),
            NonZero::new(8080),
            "debian".into(),
            MirrorKind::Structured,
        );
        let kind = IngestKind::Packages {
            compression: Some(PackagesCompression::Raw),
        };

        let result = ingest_once(&reg, &kind, &mirror, f.path(), 64 * 1024, None).await;
        result.expect("ingest ok");
        assert_eq!(
            reg.lookup("deb.debian.org:8080", "debian", "a_1_amd64.deb"),
            Some(sha)
        );
        assert_eq!(
            reg.lookup("deb.debian.org", "debian", "a_1_amd64.deb"),
            None,
            "the default port's downloads are not checked against another port's index"
        );
    }

    #[tokio::test]
    async fn ingest_packages_skips_filenames_no_cache_file_can_have() {
        let reg = ChecksumRegistry::new(NonZero::new(100).unwrap(), Vec::new());
        let digest = index_parser::hex_encode(&[0xaau8; 32]);
        // A basename up to the 8 KiB line cap.
        let long = "a".repeat(8000);
        let packages = format!(
            "Package: a\nFilename: pool/main/a/a/a_1_amd64.deb\nSHA256: {digest}\n\n\
             Package: long\nFilename: pool/main/l/l/{long}.deb\nSHA256: {digest}\n"
        );
        let f = temp_file_with(packages.as_bytes());

        ingest_packages_file(
            &reg,
            "deb.debian.org",
            "debian",
            f.path(),
            Some(PackagesCompression::Raw),
            64 * 1024,
            None,
        )
        .await
        .expect("ingest ok");

        assert_eq!(reg.len(), 1, "only the cacheable name is registered");
        assert!(
            reg.lookup("deb.debian.org", "debian", "a_1_amd64.deb")
                .is_some()
        );
    }

    #[tokio::test]
    async fn ingest_packages_refuses_an_oversized_compressed_index_unread() {
        // A sparse file one byte past the compressed cap: refused on its
        // size, so nothing (not even the xz header) is decoded.
        let f = tempfile::NamedTempFile::new().expect("temp file");
        f.as_file()
            .set_len(limits::MAX_COMPRESSED_PACKAGES_SIZE.get() + 1)
            .expect("extend sparse");
        let reg = ChecksumRegistry::new(NonZero::new(100).unwrap(), Vec::new());
        let err = ingest_packages_file(
            &reg,
            "deb.debian.org",
            "debian",
            f.path(),
            Some(PackagesCompression::Xz),
            64 * 1024,
            None,
        )
        .await
        .expect_err("an index past the compressed cap must be refused");
        assert_invalid_data(&err);
        assert!(err.to_string().contains("exceeds the"), "{err}");
    }

    #[tokio::test]
    async fn ingest_packages_rejects_decompression_bomb() {
        let reg = ChecksumRegistry::new(NonZero::new(100).unwrap(), Vec::new());

        // Highly-compressible payload: ~4 MiB of zero bytes gzips to a few KiB,
        // far past the 100x ratio cap.
        let compressed = gzip(&vec![0u8; 4 * 1024 * 1024]);

        let f = temp_file_with(&compressed);

        let err = ingest_packages_file(
            &reg,
            "deb.debian.org",
            "debian",
            f.path(),
            Some(PackagesCompression::Gz),
            64 * 1024,
            None,
        )
        .await
        .expect_err("a decompression bomb must abort Packages ingestion");
        assert_invalid_data(&err);
        // Pin it to the ratio guard rather than any incidental InvalidData.
        assert!(
            err.to_string().contains("decompressed size exceeds limit"),
            "unexpected error: {err}"
        );
    }

    /// The magic bytes read for the sniff must not be lost to the decoder.
    #[tokio::test]
    async fn ingest_packages_sniffs_the_compression_it_parses() {
        let reg = ChecksumRegistry::new(NonZero::new(100).expect("non-zero"), Vec::new());
        let sha = [0x5au8; 32];
        let packages = format!(
            "Package: a\nFilename: pool/main/a/a/a_1_amd64.deb\nSHA256: {}\n",
            index_parser::hex_encode(&sha),
        );
        let f = temp_file_with(&gzip(packages.as_bytes()));

        ingest_packages_file(
            &reg,
            "deb.debian.org",
            "debian",
            f.path(),
            None,
            64 * 1024,
            None,
        )
        .await
        .expect("ingest ok");
        assert_eq!(
            reg.lookup("deb.debian.org", "debian", "a_1_amd64.deb"),
            Some(sha)
        );
    }

    #[test]
    fn ingest_filesystem_errors_retry_but_decode_errors_remain_failed() {
        let os = std::io::Error::from_raw_os_error(nix::libc::EIO);
        let gone = std::io::Error::from_raw_os_error(nix::libc::ENOENT);
        let cap = limits::check_packages_file_size(PackagesCompression::Xz, u64::MAX)
            .expect_err("over the cap");
        let corrupt = std::io::Error::new(std::io::ErrorKind::InvalidData, "corrupt xz");
        let nonregular = std::io::Error::new(std::io::ErrorKind::InvalidInput, NonRegularIndex);
        let unsupported = std::io::Error::new(std::io::ErrorKind::Unsupported, "compression");
        let invalid = std::io::Error::new(std::io::ErrorKind::InvalidInput, "decoder input");
        let mirror = structured_mirror("h", "debian");
        let outcome = |result| report_ingest(&result, &mirror, Path::new("index"));
        let io_failure = metrics::CACHE_IO_FAILURE.get();
        assert_eq!(outcome(Ok(())), Outcome::Ingested);
        for err in [nonregular, os, gone] {
            assert_eq!(outcome(Err(err.into())), Outcome::Retry);
        }
        for err in [unsupported, invalid, cap, corrupt] {
            assert_eq!(outcome(Err(err.into())), Outcome::Failed);
        }
        assert_eq!(
            metrics::CACHE_IO_FAILURE.get(),
            io_failure + 1,
            "only `os` is a failed file operation"
        );
    }

    #[test]
    fn admission_is_bounded_by_the_slots_and_refusal_is_retryable() {
        let ledger = IngestLedger::new(1024);
        let slots = Semaphore::new(2);
        let path = |i: usize| PathBuf::from(format!("/cache/idx{i}"));
        let admitted: Vec<_> = (0..100)
            .filter_map(|i| match admit(&ledger, &slots, &path(i), 0) {
                IngestAdmission::Admitted(claim, slot) => Some((claim, slot)),
                IngestAdmission::Refused | IngestAdmission::Nothing => None,
            })
            .collect();
        assert_eq!(admitted.len(), 2, "no more jobs than slots");
        assert!(matches!(
            admit(&ledger, &slots, &path(50), 0),
            IngestAdmission::Refused
        ));
        let mut done = admitted;
        let (mut claim, slot) = done.pop().expect("two admitted");
        assert!(!claim.finish(Outcome::Ingested, 0));
        drop((claim, slot));
        let again = admit(&ledger, &slots, &path(50), 0);
        assert!(
            matches!(again, IngestAdmission::Admitted(..)),
            "a refused path is admitted once a slot frees"
        );
        assert!(
            matches!(
                admit(&ledger, &slots, &path(99), 0),
                IngestAdmission::Refused
            ),
            "slots are full again"
        );
        drop(again);
    }

    #[test]
    fn index_kinds_are_classified_once_for_commit_and_touch() {
        assert!(matches!(
            ingest_kind(
                ResourceKind::Packages,
                "sid_main_binary-amd64_Packages.xz",
                "/debian/dists/sid/main/binary-amd64/Packages.xz"
            ),
            Some(IngestKind::Packages {
                compression: Some(PackagesCompression::Xz),
            })
        ));
        assert!(matches!(
            ingest_kind(
                ResourceKind::ByHash(HashAlgo::Sha256, ByHashContent::MaybePackages),
                "abcd",
                "/debian/dists/sid/main/binary-amd64/by-hash/SHA256/abcd"
            ),
            Some(IngestKind::Packages { compression: None })
        ));
        // A flat repository's indexes feed no registry.
        assert!(ingest_kind(ResourceKind::FlatIndex, "Packages.xz", "/apt/Packages.xz").is_none());
        assert!(
            ingest_kind(
                ResourceKind::FlatByHash(HashAlgo::Sha256, ByHashContent::MaybePackages),
                "abcd",
                "/apt/binary-amd64/by-hash/SHA256/abcd"
            )
            .is_none()
        );
        assert!(
            ingest_kind(
                ResourceKind::ByHash(HashAlgo::Sha256, ByHashContent::Other),
                "abcd",
                "/debian/dists/sid/main/i18n/by-hash/SHA256/abcd"
            )
            .is_none()
        );
        assert!(matches!(
            ingest_kind(
                ResourceKind::Release,
                "sid_InRelease",
                "/debian/dists/sid/InRelease"
            ),
            Some(IngestKind::Release { .. })
        ));
        assert!(
            ingest_kind(
                ResourceKind::Pool,
                "foo_1.0_amd64.deb",
                "/debian/pool/main/f/foo/foo_1.0_amd64.deb"
            )
            .is_none()
        );
    }
}
