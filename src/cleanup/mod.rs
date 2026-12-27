mod engine;
mod fetch;
mod model;
mod packages;
mod partials;
mod refs;
mod scan;
mod sweep;
mod verify;

use engine::{UnitStats, run_mirror_units};
// The hyper-less bridge (`splice/cleanup_bridge.rs`) answers in these.
#[cfg(not(feature = "hyper"))]
pub(crate) use fetch::{FetchFailure, IndexAnswer, release_requests};
use model::classify_mirror;
// The registry's startup ingest trusts a cached index on the same check.
pub(crate) use verify::{Verdict, verify_cache_file};

use std::{
    num::NonZero,
    sync::atomic::{AtomicI64, Ordering},
    time::Duration,
};

use coarsetime::Instant;
use futures_util::StreamExt as _;
use tracing::{debug, error, info, trace, warn};

use crate::{
    AppState,
    cache_paths::{CachePath, CachePaths},
    config::Config,
    database::Database,
    database_task,
    deb_mirror::{Mirror, nested_paths_per_row},
    error::ErrorReport,
    global_cache_quota, global_config,
    humanfmt::HumanFmt,
    limits::RETENTION_TIME,
    metrics,
    permitted_host_cache::mirror_permitted,
    sqlite_error::SqlxErrorReport,
    task_cache_scan::task_cache_scan,
    warn_once_or_debug, xattr_helpers,
};

/// Whether one cache tree of an origin-less mirror row still exists.
///
/// An I/O failure other than "absent" answers `true`: the row is the only
/// record of where those files live, so dropping it would orphan the tree.
fn cache_tree_exists(path: &CachePath) -> bool {
    match path.try_exists() {
        Ok(exists) => exists,
        Err(err) => {
            metrics::CACHE_IO_FAILURE.increment();
            // Once-gated: one unreadable cache directory would otherwise emit two
            // lines per origin-less mirror row per cleanup run.
            warn_once_or_debug!(
                "Failed to check whether the cache directory {path} exists; retaining its mirror row:  {}",
                ErrorReport(&err)
            );
            true
        }
    }
}

/// Drop `origins` rows unseen for [`RETENTION_TIME`] and mirror rows that
/// have neither an origin left nor a cache tree on disk.  Both are minted by
/// client demand; without this every probed index would cost a unit walk and
/// an upstream fetch cascade per cleanup run forever.
/// A DB failure is logged and skipped -- the per-mirror work must still run.
async fn purge_stale_rows(database: &Database, config: &Config) {
    let now_secs = coarsetime::Clock::now_since_epoch().as_secs();
    let cutoff = Duration::from_secs(now_secs.saturating_sub(RETENTION_TIME.as_secs()));
    match database.delete_stale_origins(cutoff).await {
        Ok(0) => {}
        Ok(removed) => info!(
            "Removed {removed} origin rows not requested within {}",
            HumanFmt::Time(RETENTION_TIME)
        ),
        Err(err) => {
            metrics::DB_OPERATION_FAILED.increment();
            error!(
                "Failed to remove stale origin rows; retaining them until the next cleanup run:  {}",
                SqlxErrorReport(&err)
            );
        }
    }

    let orphans = match database.get_mirrors_without_origins().await {
        Ok(orphans) => orphans,
        Err(err) => {
            metrics::DB_OPERATION_FAILED.increment();
            error!(
                "Failed to look up mirror rows without origins; retaining them until the next cleanup run:  {}",
                SqlxErrorReport(&err)
            );
            return;
        }
    };
    let paths = CachePaths::new(&config.cache_directory);
    let mut gone = Vec::new();
    for orphan in orphans {
        let site = orphan.entry.site();
        let has_tree = cache_tree_exists(&paths.mirror_dir(site))
            || cache_tree_exists(&paths.flat_root(site.host, site.port));
        if !has_tree {
            gone.push((orphan.id, Mirror::from(orphan.entry)));
        }
    }
    if gone.is_empty() {
        return;
    }
    let count = gone.len();
    let mut kept = match database_task::delete_mirrors(gone.iter().map(|&(id, _)| id).collect())
        .await
    {
        Ok(kept) => kept,
        Err(err) => {
            metrics::DB_OPERATION_FAILED.increment();
            error!(
                "Failed to remove {count} mirror rows without origins or cached files; retaining them until the next cleanup run:  {}",
                SqlxErrorReport(&err)
            );
            return;
        }
    };
    kept.sort_unstable();
    for (id, mirror) in gone {
        if kept.binary_search(&id).is_ok() {
            info!(
                "Keeping mirror row {mirror} without origins or cached files; it was used during this cleanup run"
            );
        } else {
            info!("Removed mirror row {mirror} without origins or cached files");
        }
    }
}

pub(crate) const FIRST_CLEANUP_DELAY: Duration = Duration::from_hours(1);

pub(crate) const CLEANUP_INTERVAL: Duration = Duration::from_hours(24);

/// Unix timestamp of the next scheduled cleanup; `0` means "not yet
/// initialized".
static NEXT_CLEANUP_EPOCH: AtomicI64 = AtomicI64::new(0);

// A late tick keeps the original schedule, while SIGUSR2 resets it.
// In both cases the interval already knows the next deadline.
fn cleanup_epoch(interval: &tokio::time::Interval, now: time::OffsetDateTime) -> i64 {
    let remaining = interval
        .deadline()
        .saturating_duration_since(tokio::time::Instant::now());
    (now + remaining).unix_timestamp()
}

pub(crate) fn set_next_cleanup(interval: &tokio::time::Interval) {
    let epoch = cleanup_epoch(interval, time::OffsetDateTime::now_utc());
    NEXT_CLEANUP_EPOCH.store(epoch, Ordering::Relaxed);
}

#[must_use]
pub(crate) fn next_cleanup_epoch() -> i64 {
    NEXT_CLEANUP_EPOCH.load(Ordering::Relaxed)
}

/// Publish one run's `LAST_CLEANUP_*` figures for the dashboard, the finish
/// timestamp last.
fn publish_last_run(
    elapsed: coarsetime::Duration,
    files_removed: u64,
    bytes_removed: u64,
    failures: u64,
) {
    metrics::LAST_CLEANUP_DURATION_SECS.set(elapsed.as_secs());
    metrics::LAST_CLEANUP_FILES_REMOVED.set(files_removed);
    metrics::LAST_CLEANUP_BYTES_RECLAIMED.set(bytes_removed);
    metrics::LAST_CLEANUP_FAILURES.set(failures);
    metrics::LAST_CLEANUP_FINISHED_AT.set(coarsetime::Clock::now_since_epoch().as_secs());
}

/// Each mirror fetches its indexes in sequence. Leave room for client
/// downloads under a small cap, but always let one mirror make progress.
fn cleanup_concurrency(max_upstream_downloads: Option<NonZero<usize>>) -> usize {
    const MAX_MIRRORS: usize = 10;
    max_upstream_downloads.map_or(MAX_MIRRORS, |cap| (cap.get() / 2).clamp(1, MAX_MIRRORS))
}

pub(crate) async fn task_cleanup(appstate: &AppState) {
    static CLEANUP_SLOT: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);

    // Skip a second scheduled or signal-triggered request during a run.
    let Ok(_permit) = CLEANUP_SLOT.try_acquire() else {
        info!("Skipping cleanup task since already in progress");
        return;
    };

    let config = global_config();

    let start = Instant::now();

    if !xattr_helpers::xattr_supported() {
        info!(
            "No extended attribute support on the cache filesystem; digest verification cannot be memoized, so every cycle re-hashes all files"
        );
    }

    if let Err(err) = appstate.database.cleanup_invalid_rows().await {
        metrics::DB_OPERATION_FAILED.increment();
        error!(
            "Failed to clean up invalid database rows; continuing with the cleanup run:  {}",
            SqlxErrorReport(&err)
        );
    }

    if let Some(usage_retention_days) = config.usage_retention_days {
        let retention_secs = usage_retention_days
            .get()
            .checked_mul(24 * 60 * 60)
            .expect("overflow check during config parsing");
        let now_secs = coarsetime::Clock::now_since_epoch().as_secs();
        let keep_date = Duration::from_secs(now_secs.saturating_sub(retention_secs));
        if let Err(err) = appstate.database.delete_usage_logs(keep_date).await {
            metrics::DB_OPERATION_FAILED.increment();
            error!(
                "Failed to delete old usage logs; retaining them until the next cleanup run:  {}",
                SqlxErrorReport(&err)
            );
        }
    }

    purge_stale_rows(&appstate.database, config).await;

    // Invalidate here as well as at the tail: the mirror lookup below can
    // abort the run after the deletions above have landed.
    crate::web::invalidate_dashboard_aggregates().await;

    let mirrors = match appstate.database.get_mirrors().await {
        Ok(m) => m,
        Err(err) => {
            metrics::DB_OPERATION_FAILED.increment();
            error!(
                "Failed to look up the mirrors to clean up; aborting this cleanup run:  {}",
                SqlxErrorReport(&err)
            );
            // So the dashboard does not display stale prior-run values.
            publish_last_run(start.elapsed(), 0, 0, metrics::CLEANUP_ABORTED);
            return;
        }
    };

    trace!("Mirrors ({}): {mirrors:?}", mirrors.len());
    info!("Found {} mirrors for cleanup", mirrors.len());

    // For each mirror, the paths of the other mirrors on the same
    // alias-resolved (cache_host, port) that live inside its path.  They bound
    // the recursive flat walk so a parent mirror's cleanup does not age-sweep
    // files of a nested mirror, which has its own indexes and cleanup run.
    let nested_per_mirror = nested_paths_per_row(&mirrors);

    let cleanup_tasks = mirrors
        .into_iter()
        .zip(nested_per_mirror)
        .map(|(mirror, nested)| {
            let permitted = mirror_permitted(config, &mirror.host, mirror.port());
            if !permitted {
                info!(
                    "Mirror {} is no longer permitted by `allowed_mirrors`/`allowed_mirror_ports`; not fetching its indexes and keeping its package files",
                    mirror.site()
                );
            }
            let units = classify_mirror(&mirror, nested, config, permitted);
            tokio::task::spawn(run_mirror_units(mirror, units, appstate.clone(), config))
        });

    let results = futures_util::stream::iter(cleanup_tasks)
        .buffer_unordered(cleanup_concurrency(config.max_upstream_downloads))
        .collect::<Vec<_>>()
        .await;

    let mut totals = UnitStats::default();
    // Steps that failed (`LAST_CLEANUP_FAILURES`), each logged where it failed.
    let mut failures = 0;

    for res in results {
        // A unit's hard error is logged and swallowed inside `run_mirror_units`,
        // so the only failure that can surface here is a panicked task.
        let cleanup_result = match res {
            Ok(cr) => cr,
            Err(join_err) => {
                failures += 1;
                error!(
                    "Failed to join a mirror cleanup task; skipping that mirror's tally and cleanup timestamp:  {}",
                    ErrorReport(&join_err)
                );
                continue;
            }
        };

        if let Err(err) = appstate
            .database
            .mirror_cleanup(&cleanup_result.mirror)
            .await
        {
            metrics::DB_OPERATION_FAILED.increment();
            error!(
                "Failed to record the cleanup timestamp for mirror {}; its last-cleanup time stays stale:  {}",
                cleanup_result.mirror,
                SqlxErrorReport(&err)
            );
        }

        totals.accumulate(cleanup_result.stats);
        failures += cleanup_result.failed_units;
    }

    let UnitStats {
        removed: files_removed,
        bytes_removed,
        removed_unreferenced,
        tmp_bytes_removed,
        ..
    } = totals;

    // The window snapshot must precede the scan: commits landing while the
    // scan walks are ambiguous to it, and the reconcile tolerates exactly
    // those (`CacheQuota::subtract_and_reconcile`).
    let quota = global_cache_quota();
    let window = quota.begin_reconcile_window();
    // Reaped `tmp/` files were accounted like cached ones.
    let removed = bytes_removed.saturating_add(tmp_bytes_removed);
    match task_cache_scan(&appstate.database).await {
        Ok(scanned) => {
            let actual_cache_size = scanned.bytes;
            let reconciled = quota.subtract_and_reconcile(removed, actual_cache_size, window);

            if reconciled.difference != 0 {
                warn!(
                    "Repaired cache size discrepancy of {}: actual={} ({} files) stored={} expected={} corrected={} committed during scan=+{}/-{} unwritten in-flight partials={}",
                    HumanFmt::Size(reconciled.difference),
                    HumanFmt::Size(actual_cache_size),
                    scanned.files,
                    HumanFmt::Size(reconciled.stored),
                    HumanFmt::Size(reconciled.expected),
                    HumanFmt::Size(reconciled.corrected),
                    HumanFmt::Size(reconciled.grown_during_scan),
                    HumanFmt::Size(reconciled.shrunk_during_scan),
                    HumanFmt::Size(reconciled.inflight_unwritten)
                );
            } else {
                debug!(
                    "actual cache size: {actual_cache_size} in {} files; stored cache size: {}; expected: {}; committed during scan: +{}/-{}; unwritten in-flight partials: {}",
                    scanned.files,
                    reconciled.stored,
                    reconciled.expected,
                    reconciled.grown_during_scan,
                    reconciled.shrunk_during_scan,
                    reconciled.inflight_unwritten
                );
            }
        }
        Err(err) => {
            failures += 1;
            quota.subtract_unreconciled(removed);
            error!(
                "Failed to rescan the cache directory after cleanup; only subtracting the removed files from the cache size, without reconciling it:  {}",
                ErrorReport(&err)
            );
        }
    }

    let elapsed = start.elapsed();
    metrics::CLEANUP_SWEPT.increment_by(files_removed);
    metrics::CLEANUP_BYTES_RECLAIMED.increment_by(bytes_removed);
    metrics::CLEANUP_BYHASH_UNREFERENCED.increment_by(removed_unreferenced);
    publish_last_run(elapsed, files_removed, bytes_removed, failures);

    // The per-mirror units removed rows of their own since the pre-pass
    // invalidation.
    crate::web::invalidate_dashboard_aggregates().await;

    info!(
        "Finished cleanup task in {}: retained {} files, removed {} files of size {}",
        HumanFmt::Time(elapsed.into()),
        totals.retained(),
        files_removed,
        HumanFmt::Size(bytes_removed)
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn next_cleanup_follows_late_ticks_and_manual_resets() {
        let now = time::OffsetDateTime::UNIX_EPOCH;
        let mut interval = tokio::time::interval_at(
            tokio::time::Instant::now() + Duration::from_secs(10),
            Duration::from_secs(60),
        );
        assert_eq!(cleanup_epoch(&interval, now), 10);

        let elapsed = Duration::from_millis(12_500);
        tokio::time::advance(elapsed).await;
        interval.tick().await;
        assert_eq!(cleanup_epoch(&interval, now + elapsed), 70);

        interval.reset();
        assert_eq!(cleanup_epoch(&interval, now + elapsed), 72);
    }

    #[test]
    fn cleanup_uses_half_the_download_cap_within_one_to_ten_mirrors() {
        for (cap, mirrors) in [
            (0, 10), // unlimited
            (1, 1),
            (2, 1),
            (5, 2),
            (10, 5),
            (19, 9),
            (20, 10),
            (100, 10),
        ] {
            assert_eq!(cleanup_concurrency(NonZero::new(cap)), mirrors, "cap {cap}");
        }
    }
}
