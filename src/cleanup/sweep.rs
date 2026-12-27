use std::ffi::OsString;
use std::path::Path;
use std::time::{Duration, SystemTime, SystemTimeError};

use tokio::task::JoinError;
use tracing::{debug, error, warn};

use crate::cache_layout::{CacheEntryKeyRef, CacheLayout, is_cached_pdiff_patch};
use crate::cache_walk::{AnomalyLevel, DirFailure, EntryKind, WalkContext, Walker};
use crate::deb_mirror::{Mirror, is_deb_package};
use crate::error::ErrorReport;
use crate::humanfmt::HumanFmt;
use crate::statx::birth_time_at;
use crate::{cache_metadata, cache_paths::CachePath, info_once, metrics, warn_once_or_info};

use super::engine::UnitStats;
use super::model::{INDEX_KEEP_SPAN, IndexUnit, UNREFERENCED_KEEP_SPAN};
use super::partials::mtime_of;
use super::scan::remove_non_regular;

/// Drop the in-memory `cache_metadata` entry keyed by `(mirror, basename, layout)`.
/// Non-UTF-8 filenames are skipped: cache names are URL-decoded ASCII, so such a
/// path cannot be in the metadata store.
///
/// The basename is the exact key only while the file's directory equals the
/// cleanup mirror's registered path. A deb nested *below* that path whose own
/// mirror row is missing is keyed under the wrong `Mirror.path` and the
/// invalidation misses; that only leaks an in-memory entry until restart.
pub(super) fn invalidate_metadata_for(path: &CachePath, mirror: &Mirror, layout: CacheLayout) {
    if let Some(cache_name) = path.file_name().and_then(|n| n.to_str()) {
        cache_metadata::store().invalidate(&CacheEntryKeyRef::new(mirror, cache_name, layout));
    }
}

/// Only by-hash entries known to be unreferenced count towards the
/// dedicated metric. All other candidates use their given age.
#[derive(Clone, Copy, Debug)]
pub(super) enum Retention {
    Age(Duration),
    UnreferencedByHash,
}

/// The reference time for the age-based sweep of a cached file: birthtime,
/// falling back to mtime where no birthtime can be read. `None` if the file is
/// seen to be gone or replaced since `meta` was read.
fn age_reference_time(meta: &std::fs::Metadata, path: &CachePath) -> Option<SystemTime> {
    match birth_time_at(path, meta) {
        Ok(created) => Some(created),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
        Err(err) => {
            info_once!(
                "Failed to get create timestamp for file {path}; falling back to the modify timestamp:  {}",
                ErrorReport(&err)
            );
            Some(mtime_of(meta))
        }
    }
}

/// Which age-based sweep a file is aged out by: each keeps its own log
/// wording and its own once-gate for the future-timestamp warn.
#[derive(Clone, Copy)]
enum AgeSweep {
    /// Cached debs and by-hash files.
    Candidates,
    /// Top-level index files (and cached pdiff patches).
    Index,
}

impl AgeSweep {
    /// The time the file's age counts from: [`age_reference_time`], and for
    /// indexes the modification time when that is later. A volatile
    /// index that revalidates with a 304 keeps its inode, and with it its
    /// birthtime; only its mtime is touched (`fs_open::touch_volatile_mtime`).
    /// Aged by birthtime alone, an index whose content has not changed for
    /// `keep_span` would be removed while it is still requested every day.
    ///
    /// Only where the birthtime can be read: without it the touch is
    /// skipped (`Renewal::NoBirthTime`), both times are the unchanged mtime,
    /// and a revalidated index still ages from its last content change.
    fn reference_time(self, meta: &std::fs::Metadata, path: &CachePath) -> Option<SystemTime> {
        let created = age_reference_time(meta, path)?;
        Some(match self {
            Self::Candidates => created,
            Self::Index => created.max(mtime_of(meta)),
        })
    }

    /// Whether the regular file at `path` is at least `keep_span` old at
    /// `now`, by [`Self::reference_time`]. A file with a future timestamp, or
    /// seen to be gone or replaced since `meta` was read, is kept.
    fn is_due(
        self,
        path: &CachePath,
        meta: &std::fs::Metadata,
        keep_span: Duration,
        now: SystemTime,
    ) -> bool {
        let Some(created) = self.reference_time(meta, path) else {
            debug!("Cache entry {path} vanished or was replaced during the sweep; skipping it");
            return false;
        };

        match now.duration_since(created) {
            Ok(existing_for) if existing_for < keep_span => {
                match self {
                    Self::Candidates => debug!(
                        "Keeping cached file {path} since it is too new ({}, threshold={})",
                        HumanFmt::Time(existing_for),
                        HumanFmt::Time(keep_span)
                    ),
                    Self::Index => {}
                }
                false
            }
            Ok(_) => true,
            // Cleanup may itself have refreshed this index since the
            // mirror's sweep began. Keep the original cutoff for the sweep.
            Err(_err @ SystemTimeError { .. }) if created <= SystemTime::now() => false,
            Err(err) => {
                match self {
                    Self::Candidates => warn_once_or_info!(
                        "Cache file {path} has a future timestamp; skipping its removal:  {}",
                        ErrorReport(&err)
                    ),
                    Self::Index => warn_once_or_info!(
                        "Index file {path} has a future timestamp; skipping its removal:  {}",
                        ErrorReport(&err)
                    ),
                }
                false
            }
        }
    }

    /// Settle the unlink of an aged-out file that was `size` bytes long.
    /// Returns whether the file was removed.
    fn settle_unlink(
        self,
        path: &CachePath,
        unlinked: std::io::Result<()>,
        size: u64,
        mirror: &Mirror,
        layout: CacheLayout,
        stats: &mut UnitStats,
    ) -> bool {
        let noun = match self {
            Self::Candidates => "cached file",
            Self::Index => "stale index file",
        };

        match unlinked {
            Ok(()) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                debug!("Cache entry {path} vanished before it could be removed; skipping it");
                return false;
            }
            Err(err) => {
                stats.failed = true;
                metrics::CACHE_IO_FAILURE.increment();
                error!(
                    "Failed to remove {noun} {path}; retaining it:  {}",
                    ErrorReport(&err)
                );
                return false;
            }
        }

        invalidate_metadata_for(path, mirror, layout);

        debug!("Removed {noun} {path}");

        stats.record_removal(size);
        true
    }
}

/// Candidates [`sweep_candidates`] hands to one blocking job: one
/// blocking-pool hop per batch instead of two per removed candidate.
const SWEEP_BATCH: usize = 256;

/// Remove cached files older than their retention period, dropping any matching
/// `cache_metadata` entries on success.
///
/// The returned stats leave `scanned` to the caller, which knows what its
/// unit considered.
///
/// Each candidate's name is the entry's path *relative to `root`*. The full
/// path is rebuilt here rather than carried on the candidate: the set holds
/// every scanned entry (~100k, ten mirrors at once) until it is reduced
/// against the index, so a `PathBuf` apiece would be megabytes held for the
/// whole unit.
///
/// `now` is injected because birthtime is not backdatable on Linux, so tests
/// could not otherwise exercise removal.
pub(super) async fn sweep_candidates(
    root: &CachePath,
    mut candidates: impl Iterator<Item = (OsString, Retention)> + Send,
    now: SystemTime,
    mirror: &Mirror,
    layout: CacheLayout,
) -> UnitStats {
    let mut stats = UnitStats::default();

    loop {
        let batch: Vec<_> = candidates
            .by_ref()
            .take(SWEEP_BATCH)
            .map(|(name, retention)| (root.join(name), retention))
            .collect();
        if batch.is_empty() {
            break;
        }

        let mirror = mirror.clone();
        let job = move || {
            let mut stats = UnitStats::default();
            for (path, retention) in batch {
                sweep_candidate(&path, retention, now, &mirror, layout, &mut stats);
            }
            stats
        };
        match tokio::task::spawn_blocking(job).await {
            Ok(batch_stats) => stats.accumulate(batch_stats),
            Err(join_err) => match join_err.try_into_panic() {
                Ok(payload) => std::panic::resume_unwind(payload),
                // Runtime shutdown cancels a job before it runs, so this
                // batch removed nothing.
                Err(_cancelled @ JoinError { .. }) => {
                    stats.failed = true;
                    debug!("Cleanup sweep of {root} cancelled by shutdown; retaining the rest");
                    break;
                }
            },
        }
    }

    stats
}

/// Inspect and age out one [`sweep_candidates`] candidate. Blocking. The
/// lstat runs right before the unlink, never earlier: a stale stat would turn
/// a concurrent removal into a reported unlink failure.
fn sweep_candidate(
    path: &CachePath,
    retention: Retention,
    now: SystemTime,
    mirror: &Mirror,
    layout: CacheLayout,
    stats: &mut UnitStats,
) {
    let keep_span = match retention {
        Retention::Age(span) => span,
        Retention::UnreferencedByHash => UNREFERENCED_KEEP_SPAN,
    };

    let data = match std::fs::symlink_metadata(path) {
        Ok(d) if d.file_type().is_file() => d,
        Ok(_) => {
            metrics::CACHE_NON_REGULAR.increment();
            warn!("Cache file {path} is not a regular file; retaining");
            return;
        }
        // Listed by the scan, removed since (a download replacing it,
        // another cleanup unit): not an I/O failure.
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            debug!("Cache entry {path} vanished before it could be inspected; skipping it");
            return;
        }
        Err(err) => {
            stats.failed = true;
            metrics::CACHE_IO_FAILURE.increment();
            error!(
                "Failed to inspect cached file {path}; retaining it:  {}",
                ErrorReport(&err)
            );
            return;
        }
    };

    if !AgeSweep::Candidates.is_due(path, &data, keep_span, now) {
        return;
    }

    let unlinked = std::fs::remove_file(path);
    if AgeSweep::Candidates.settle_unlink(path, unlinked, data.len(), mirror, layout, stats)
        && matches!(retention, Retention::UnreferencedByHash)
    {
        stats.removed_unreferenced += 1;
    }
}

static INDEX_WALK: WalkContext = WalkContext {
    what: "an index directory",
    dir_failure: DirFailure::Continue("leaving its unread entries unswept this cycle"),
    entry_failure: "retaining it",
    non_regular: "removing it",
    anomalies: AnomalyLevel::Warn,
};

/// Age out stale top-level index files in an index directory, dropping any
/// matching `cache_metadata` entries on success.
///
/// Removes regular files neither replaced nor revalidated for `keep_span`
/// (`AgeSweep::reference_time`); a cached pdiff patch is removed after the
/// shorter `pdiff_span` instead, when the caller's tree can hold patches
/// (`Some`). Only the direct children are scanned:
/// sub-directories (`by-hash/`, `tmp/`, nested mirrors) have their own
/// cleanup. A flat `layout` leaves any deb-named entry to the
/// reference-based flat-deb cleanup.
///
/// Like [`sweep_candidates`], `now` is injected and the result leaves
/// `scanned` to the caller.
pub(super) async fn sweep_aged_indexes(
    cache_dir: &Path,
    unit: &IndexUnit,
    now: SystemTime,
    mirror: &Mirror,
) -> UnitStats {
    let skip_debs = unit.layout.is_flat();

    let mut result = UnitStats::default();

    let mut walker = Walker::below(cache_dir, &unit.root, &INDEX_WALK, ());

    while let Some(mut entry) = walker.next().await {
        match entry.kind() {
            EntryKind::Dir => continue,
            EntryKind::NonRegular => {
                if remove_non_regular(&entry.path()).await.failed() {
                    result.failed = true;
                }
                continue;
            }
            EntryKind::File => {}
        }

        // Filtered by name before the stat, so the whole deb population costs
        // no syscalls.
        if skip_debs && entry.name().to_str().is_some_and(is_deb_package) {
            continue;
        }

        let Some(data) = entry.metadata().await else {
            continue;
        };

        let path = entry.path();

        let span = unit
            .pdiff_span
            .filter(|_| entry.name().to_str().is_some_and(is_cached_pdiff_patch))
            .unwrap_or(INDEX_KEEP_SPAN);

        if !AgeSweep::Index.is_due(&path, &data, span, now) {
            continue;
        }

        let unlinked = tokio::fs::remove_file(&path).await;
        AgeSweep::Index.settle_unlink(
            &path,
            unlinked,
            data.len(),
            mirror,
            unit.layout,
            &mut result,
        );
    }

    result.failed |= walker.io_failures() != 0;
    result
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;
    use std::time::{Duration, SystemTime};

    use super::{AgeSweep, IndexUnit, Retention, UnitStats, sweep_aged_indexes, sweep_candidates};
    use crate::cache_layout::CacheLayout;
    use crate::config::WireHost;
    use crate::deb_mirror::{Mirror, MirrorKind};
    use crate::metrics;
    use crate::statx::birth_time;
    use crate::test_support::{events_during, structured_mirror};

    fn test_mirror() -> Mirror {
        structured_mirror("deb.example.org", "debian")
    }

    #[tokio::test]
    async fn sweep_candidates_selects_span_by_class_and_counts_unreferenced() {
        let dir = tempfile::tempdir().expect("tempdir");
        let deb = dir.path().join("pkg_1.0_amd64.deb");
        let covered = dir.path().join("covered");
        let uncovered = dir.path().join("uncovered");
        for p in [&deb, &covered, &uncovered] {
            std::fs::write(p, b"x").expect("write");
        }

        let age = Retention::Age(Duration::from_hours(200 * 24));
        let candidates = [
            (OsString::from("pkg_1.0_amd64.deb"), age),
            (OsString::from("covered"), Retention::UnreferencedByHash),
            (OsString::from("uncovered"), age),
        ];

        // Birthtime is not backdatable on Linux, so inject `now` ~100 days
        // ahead: every file's age is ~100 days.
        let now = SystemTime::now() + Duration::from_hours(100 * 24);
        let res = sweep_candidates(
            &dir.path().into(),
            candidates.into_iter(),
            now,
            &test_mirror(),
            CacheLayout::DistsByHash,
        )
        .await;

        assert_eq!(
            res.removed, 1,
            "only the covered by-hash file is past its span"
        );
        assert_eq!(
            res.removed_unreferenced, 1,
            "only covered by-hash files count as unreferenced"
        );
        assert!(deb.exists(), "deb kept: 100d age < 200d deb span");
        assert!(!covered.exists(), "covered removed: 100d age exceeds grace");
        assert!(
            uncovered.exists(),
            "uncovered kept: 100d age < 200d uncovered span"
        );
    }

    #[tokio::test]
    async fn sweep_candidates_skips_a_vanished_candidate_uncounted() {
        let dir = tempfile::tempdir().expect("tempdir");
        let candidates = [(
            OsString::from("gone_1.0_amd64.deb"),
            Retention::Age(Duration::ZERO),
        )];
        let io_failure = metrics::CACHE_IO_FAILURE.get();
        let res = sweep_candidates(
            &dir.path().into(),
            candidates.into_iter(),
            SystemTime::now(),
            &test_mirror(),
            CacheLayout::StructuredPool,
        )
        .await;
        assert_eq!(res.removed, 0);
        assert_eq!(metrics::CACHE_IO_FAILURE.get(), io_failure);
    }

    /// Runtime shutdown cancels a batch job spawned meanwhile: the sweep ends
    /// instead of panicking (a release build aborts on a panic).
    #[test]
    fn a_sweep_cancelled_by_shutdown_ends_without_removing() {
        use futures_util::FutureExt as _;

        let dir = tempfile::tempdir().expect("tempdir");
        let deb = dir.path().join("pkg_1.0_amd64.deb");
        std::fs::write(&deb, b"x").expect("write");
        let candidates = [(
            OsString::from("pkg_1.0_amd64.deb"),
            Retention::Age(Duration::ZERO),
        )];
        let handle = crate::test_support::shut_down_runtime();
        let _context = handle.enter();

        let res = sweep_candidates(
            &dir.path().into(),
            candidates.into_iter(),
            SystemTime::now() + Duration::from_hours(24),
            &test_mirror(),
            CacheLayout::StructuredPool,
        )
        .now_or_never()
        .expect("the cancelled job resolves at once");
        assert!(res.failed);
        assert_eq!(res.removed, 0);
        assert!(deb.exists());
    }

    #[test]
    fn a_refresh_during_cleanup_is_not_a_future_timestamp() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("Packages");
        let file = std::fs::File::create(&path).expect("create");
        let now = SystemTime::now();
        let sweep_start = now - Duration::from_hours(1);
        let reported = || {
            let meta = file.metadata().expect("stat");
            events_during(|| {
                assert!(!AgeSweep::Index.is_due(
                    &path.as_path().into(),
                    &meta,
                    Duration::from_secs(1),
                    sweep_start,
                ));
            })
            .iter()
            .any(|(_, message)| message.contains("future timestamp"))
        };
        assert!(!reported());
        file.set_modified(now + Duration::from_hours(1))
            .expect("set mtime");
        assert!(reported());
    }

    /// Fails on musl if the birthtime is read through `Metadata::created`.
    #[test]
    fn a_candidate_is_aged_by_birthtime_not_mtime() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("hello_1.0_amd64.deb");
        let file = std::fs::File::create(&path).expect("create");
        let now = SystemTime::now();
        file.set_modified(now - Duration::from_hours(24))
            .expect("backdate mtime");
        let meta = std::fs::symlink_metadata(&path).expect("stat");
        if birth_time(&file, &meta).is_err() {
            return; // no birthtime on this filesystem
        }
        assert!(!AgeSweep::Candidates.is_due(
            &path.as_path().into(),
            &meta,
            Duration::from_hours(1),
            now,
        ));
    }

    /// On glibc the lstat carries the birthtime, so nothing looks again.
    #[cfg(not(target_env = "gnu"))]
    #[test]
    fn a_candidate_replaced_since_its_stat_is_kept() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("hello_1.0_amd64.deb");
        std::fs::write(&path, b"old").expect("write");
        let meta = std::fs::symlink_metadata(&path).expect("stat");
        let is_due = || {
            let later = SystemTime::now() + Duration::from_hours(24);
            AgeSweep::Candidates.is_due(
                &path.as_path().into(),
                &meta,
                Duration::from_hours(1),
                later,
            )
        };
        assert!(is_due());
        let other = dir.path().join("other");
        std::fs::write(&other, b"new").expect("write");
        std::fs::rename(&other, &path).expect("replace");
        assert!(!is_due());
    }

    /// The unlink racing a concurrent removal, after the lstat.
    #[test]
    fn a_file_vanishing_before_its_unlink_is_no_failure() {
        let io_failure = metrics::CACHE_IO_FAILURE.get();
        let mut stats = UnitStats::default();
        let removed = AgeSweep::Index.settle_unlink(
            &std::path::Path::new("/cache/gone").into(),
            Err(std::io::ErrorKind::NotFound.into()),
            1,
            &test_mirror(),
            CacheLayout::Dists,
            &mut stats,
        );
        assert!(!removed);
        assert!(!stats.failed);
        assert_eq!(stats.removed, 0);
        assert_eq!(metrics::CACHE_IO_FAILURE.get(), io_failure);
    }

    #[tokio::test]
    async fn sweep_aged_indexes_removes_old_keeps_young_and_skips_subdirs() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(dir.path().join("sid_Release"), b"r").expect("write release");
        std::fs::write(dir.path().join("sid_main_binary-amd64_Packages.xz"), b"p")
            .expect("write packages");
        std::fs::create_dir(dir.path().join("by-hash")).expect("mkdir by-hash");
        std::fs::write(dir.path().join("by-hash/deadbeef"), b"x").expect("write byhash file");

        let mirror = test_mirror();

        let now = SystemTime::now() + Duration::from_hours(91 * 24);
        let res = sweep_aged_indexes(
            dir.path(),
            &IndexUnit::new(CacheLayout::Dists, dir.path().into()),
            now,
            &mirror,
        )
        .await;
        assert_eq!(res.removed, 2);
        assert!(res.bytes_removed >= 2);
        assert!(!dir.path().join("sid_Release").exists());
        assert!(
            !dir.path()
                .join("sid_main_binary-amd64_Packages.xz")
                .exists()
        );
        assert!(
            dir.path().join("by-hash/deadbeef").exists(),
            "the by-hash subtree must be left to the by-hash walk"
        );

        std::fs::write(dir.path().join("trixie_Release"), b"r").expect("write release");
        let now = SystemTime::now() + Duration::from_hours(24);
        let res = sweep_aged_indexes(
            dir.path(),
            &IndexUnit::new(CacheLayout::Dists, dir.path().into()),
            now,
            &mirror,
        )
        .await;
        assert_eq!(res.removed, 0);
        assert!(dir.path().join("trixie_Release").exists());
    }

    /// A cached pdiff patch is dead upstream within hours, so a unit with a
    /// `pdiff_span` (the `dists/` one) ages it out after that span while its
    /// 90-day neighbours stay; without one (the flat unit) a file of the same
    /// name is an ordinary index and keeps the index span.
    #[tokio::test]
    async fn sweep_aged_indexes_ages_pdiff_patches_out_after_2_days() {
        const PATCH: &str =
            "sid_main_binary-amd64_Packages.diff_T-2024-09-24-2005.48-F-2024-09-23-2021.00.gz";
        let mirror = test_mirror();

        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(dir.path().join(PATCH), b"p").expect("write patch");
        std::fs::write(dir.path().join("sid_Release"), b"r").expect("write release");

        let unit = IndexUnit::new(CacheLayout::Dists, dir.path().into());
        let sweep = |now| sweep_aged_indexes(dir.path(), &unit, now, &mirror);
        let res = sweep(SystemTime::now() + Duration::from_hours(24)).await;
        assert_eq!(res.removed, 0);
        assert!(dir.path().join(PATCH).exists());

        let res = sweep(SystemTime::now() + Duration::from_hours(3 * 24)).await;
        assert_eq!(res.removed, 1);
        assert!(!dir.path().join(PATCH).exists());
        assert!(dir.path().join("sid_Release").exists());

        let flat = tempfile::tempdir().expect("tempdir");
        let flat_name = "Translation-en.diff_T-2024-09-24-2005.48-F-2024-09-23-2021.00.gz";
        std::fs::write(flat.path().join(flat_name), b"t").expect("write flat file");
        let res = sweep_aged_indexes(
            flat.path(),
            &IndexUnit::new(CacheLayout::Flat, flat.path().into()),
            SystemTime::now() + Duration::from_hours(3 * 24),
            &mirror,
        )
        .await;
        assert_eq!(res.removed, 0);
        assert!(flat.path().join(flat_name).exists());
    }

    /// A 304 revalidation touches only the mtime; the birthtime stays that
    /// of the last content change. An index old by birthtime but revalidated
    /// within the span is still in use and must be kept.
    #[tokio::test]
    async fn sweep_aged_indexes_keeps_an_index_revalidated_within_the_span() {
        let dir = tempfile::tempdir().expect("tempdir");
        let revalidated = dir.path().join("sid_InRelease");
        let retired = dir.path().join("buster_InRelease");
        std::fs::write(&revalidated, b"r").expect("write revalidated");
        std::fs::write(&retired, b"r").expect("write retired");

        // Both files are 91 days old by birthtime at the injected `now`.
        let now = SystemTime::now() + Duration::from_hours(91 * 24);
        std::fs::set_times(
            &revalidated,
            std::fs::FileTimes::new().set_modified(now - Duration::from_hours(1)),
        )
        .expect("touch mtime");

        let res = sweep_aged_indexes(
            dir.path(),
            &IndexUnit::new(CacheLayout::Dists, dir.path().into()),
            now,
            &test_mirror(),
        )
        .await;
        assert_eq!(res.removed, 1, "only the index nobody revalidated is swept");
        assert!(revalidated.exists());
        assert!(!retired.exists());
    }

    #[tokio::test]
    async fn sweep_aged_indexes_skip_debs_spares_aged_debs() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(dir.path().join("Release"), b"r").expect("write release");
        std::fs::write(dir.path().join("Packages"), b"p").expect("write packages");
        std::fs::write(dir.path().join("hello_1.0_amd64.deb"), b"d").expect("write deb");

        let mirror = Mirror::new(
            WireHost::new("deb.example.org").expect("valid host"),
            None,
            "apt".into(),
            MirrorKind::Flat,
        );
        let now = SystemTime::now() + Duration::from_hours(91 * 24);

        let res = sweep_aged_indexes(
            dir.path(),
            &IndexUnit::new(CacheLayout::Flat, dir.path().into()),
            now,
            &mirror,
        )
        .await;
        assert_eq!(res.removed, 2, "only the two index files are swept");
        assert!(!dir.path().join("Release").exists());
        assert!(!dir.path().join("Packages").exists());
        assert!(
            dir.path().join("hello_1.0_amd64.deb").exists(),
            "the aged .deb must be left to the flat-deb cleanup"
        );
    }

    #[tokio::test]
    async fn sweep_aged_indexes_absent_dir_is_noop() {
        let dir = tempfile::tempdir().expect("tempdir");
        let res = sweep_aged_indexes(
            dir.path(),
            &IndexUnit::new(CacheLayout::Dists, dir.path().join("does-not-exist").into()),
            SystemTime::now() + Duration::from_hours(91 * 24),
            &test_mirror(),
        )
        .await;
        assert_eq!(res.removed, 0);
        assert_eq!(res.bytes_removed, 0);
    }
}
