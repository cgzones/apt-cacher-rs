use std::ffi::OsString;
use std::path::Path;
use std::time::{Duration, SystemTime};

use coarsetime::Clock;
use hashbrown::{HashMap, HashSet};
use tracing::{debug, error, info, trace};

use crate::{
    AppState,
    cache_paths::CachePaths,
    cache_quota::accounted_size,
    cache_walk::{AnomalyLevel, DirFailure, EntryKind, WalkContext, WalkOutcome, Walker},
    config::Config,
    database::{MirrorEntry, OriginEntry},
    deb_mirror::{Mirror, MirrorKind, UriFormat as _, flat_pool_archive_root},
    error::ErrorReport,
    humanfmt::HumanFmt,
    limits::RETENTION_TIME,
    log_at,
    log_once::Logged,
    metrics,
    sqlite_error::SqlxErrorReport,
};

use crate::cleanup::fetch::{DebnameKind, FetchFailure, fetch_packages};
use crate::cleanup::model::{
    ByHashUnit, CleanupUnit, MetadataUnit, PackageTree, PartialsUnit, UNREFERENCED_KEEP_SPAN,
};
use crate::cleanup::packages::{KeyMapper, ReduceContext, ReduceError, reduce_file_list};
use crate::cleanup::partials::cleanup_tmp_dir;
use crate::cleanup::refs::{
    ByHashReferenceSet, active_origin_distributions, build_byhash_reference_set, byhash_dir_present,
};
use crate::cleanup::scan::{ScannedTree, remove_non_regular, scan_candidates};
use crate::cleanup::sweep::{Retention, sweep_aged_metadata, sweep_candidates};

/// One mirror's cleanup result.
pub(super) struct CleanupDone {
    pub(super) mirror: Mirror,
    pub(super) stats: UnitStats,
    /// Units of this mirror that did not do their whole job, each already
    /// logged.  A unit counts once however many of its entries failed.
    pub(super) failed_units: u64,
}

/// Cleanup counters, per sweep, unit, mirror or run.
///
/// Checksum evictions are recorded as they happen, even if a later
/// index fails and the rest of the sweep is skipped.
#[derive(Clone, Copy, Default)]
pub(super) struct UnitStats {
    /// Entries considered.
    pub(super) scanned: u64,
    pub(super) removed: u64,
    pub(super) bytes_removed: u64,
    /// Subset of `removed` deleted as unreferenced-but-covered by-hash files.
    pub(super) removed_unreferenced: u64,
    /// Bytes of the regular files a `tmp/` reap unlinked (kept partials and
    /// foreign files). The quota counts them like cached files, so the
    /// reconcile subtracts them, but they are not cache evictions: kept out
    /// of `removed`/`bytes_removed` and the metrics fed from those.
    pub(super) tmp_bytes_removed: u64,
    /// An incomplete sweep or any cache I/O failure marks the unit as one
    /// failed step. Individual I/O errors are counted where they occur.
    pub(super) failed: bool,
}

impl UnitStats {
    pub(super) const fn retained(&self) -> u64 {
        self.scanned.saturating_sub(self.removed)
    }

    /// Destructure so adding a counter requires updating the totals.
    pub(super) fn accumulate(&mut self, unit: Self) {
        let Self {
            scanned,
            removed,
            bytes_removed,
            removed_unreferenced,
            tmp_bytes_removed,
            failed,
        } = unit;
        self.scanned += scanned;
        self.removed += removed;
        self.bytes_removed += bytes_removed;
        self.removed_unreferenced += removed_unreferenced;
        self.tmp_bytes_removed += tmp_bytes_removed;
        self.failed |= failed;
    }

    pub(super) fn record_removal(&mut self, bytes: u64) {
        self.removed += 1;
        self.bytes_removed += accounted_size(bytes);
    }
}

/// Run the units in order, continuing after a failure in any one tree.
pub(super) async fn run_mirror_units(
    entry: MirrorEntry,
    units: Vec<CleanupUnit>,
    appstate: AppState,
    config: &'static Config,
) -> CleanupDone {
    let mirror: Mirror = entry.into();
    let now = SystemTime::now();

    // Read once for the structured-pool reconcile and the structured by-hash
    // completeness gate. A `MirrorKind::Flat` row emits neither unit, so it
    // never observes this `None`.
    let self_origins = if mirror.kind() == MirrorKind::Flat {
        None
    } else {
        read_origins(&appstate, &mirror).await
    };

    let mut totals = UnitStats::default();
    let mut failed_units = 0;

    // A structured row also has flat units. Build their shared key once
    // and keep the original mirror for the database and structured units.
    let flat = mirror.as_flat();
    for unit in &units {
        let ctx = MirrorCtx {
            mirror: match unit.mirror_kind() {
                Some(MirrorKind::Flat) => &flat,
                Some(MirrorKind::Structured) | None => &mirror,
            },
            appstate: &appstate,
            config,
            self_origins: self_origins.as_deref(),
            now,
        };
        match run_unit(unit, &ctx).await {
            Ok(unit_stats) => {
                failed_units += u64::from(unit_stats.failed);
                totals.accumulate(unit_stats);
            }
            Err(_logged @ Logged { .. }) => {
                failed_units += 1;
                debug!(
                    "Abandoned a cleanup unit for mirror {mirror}; continuing with the mirror's remaining units"
                );
            }
        }
    }

    CleanupDone {
        mirror,
        stats: totals,
        failed_units,
    }
}

/// Everything a unit needs besides its payload; only `mirror` differs
/// between the units of one row.
struct MirrorCtx<'a> {
    /// Of the kind the serve path keys the unit's entries with
    /// ([`CleanupUnit::mirror_kind`]).
    mirror: &'a Mirror,
    appstate: &'a AppState,
    config: &'a Config,
    /// This mirror's own `origins` rows; `None` = unread (see
    /// [`read_origins`]).
    self_origins: Option<&'a [OriginEntry]>,
    /// One instant per mirror, so a single cycle ages every tree against the
    /// same `now`.
    now: SystemTime,
}

/// Read the mirror's `origins` rows. `None` means the lookup failed
/// (logged here), and every consumer must treat it as *unknown*, never as
/// "this mirror has no origins": grace-sweeping on an unread origin set would
/// delete still-referenced debs.
async fn read_origins(appstate: &AppState, mirror: &Mirror) -> Option<Vec<OriginEntry>> {
    match appstate
        .database
        .get_origins_by_mirror(mirror.host(), mirror.port(), mirror.path())
        .await
    {
        Ok(origins) => Some(origins),
        Err(err) => {
            metrics::DB_OPERATION_FAILED.increment();
            error!(
                "Failed to look up origins for mirror {mirror}; treating its origin set as unknown for this cycle:  {}",
                SqlxErrorReport(&err)
            );
            None
        }
    }
}

async fn run_unit(unit: &CleanupUnit, ctx: &MirrorCtx<'_>) -> Result<UnitStats, Logged> {
    match unit {
        CleanupUnit::Packages(tree) => run_packages(tree, ctx).await,
        CleanupUnit::ByHash(unit) => run_byhash_unit(unit, ctx).await,
        CleanupUnit::Metadata(unit) => Ok(run_metadata_unit(unit, ctx).await),
        CleanupUnit::Partials(unit) => Ok(run_partials_unit(unit, ctx).await),
    }
}

async fn run_partials_unit(unit: &PartialsUnit, ctx: &MirrorCtx<'_>) -> UnitStats {
    let mirror = ctx.mirror;

    let reaped = cleanup_tmp_dir(&ctx.config.cache_directory, &unit.root, ctx.now, unit.span).await;

    if reaped.entries > 0 {
        info!(
            "Removed {} stale tmp entries ({}) for mirror {mirror} in {}",
            reaped.entries,
            HumanFmt::Size(reaped.bytes),
            unit.root
        );
    }

    UnitStats {
        tmp_bytes_removed: reaped.bytes,
        failed: reaped.io_failures != 0,
        ..UnitStats::default()
    }
}

/// Age out stale index metadata. Runs before this mirror's by-hash units, so
/// a stale `Release` freed now unpins its digests this cycle.
async fn run_metadata_unit(unit: &MetadataUnit, ctx: &MirrorCtx<'_>) -> UnitStats {
    let mirror = ctx.mirror;

    debug!(
        "Sweeping aged index metadata for mirror {mirror} in {}",
        unit.root
    );

    let swept = sweep_aged_metadata(&ctx.config.cache_directory, unit, ctx.now, mirror).await;

    if swept.removed > 0 {
        info!(
            "Removed {} stale index metadata files for mirror {mirror} ({})",
            swept.removed,
            HumanFmt::Size(swept.bytes_removed),
        );
    }

    // Only the removed files count as scanned: the unit retains nothing.
    UnitStats {
        scanned: swept.removed,
        ..swept
    }
}

/// Execute a [`ByHashUnit`]: probe the by-hash tree, build its `Release`
/// reference set, and sweep the leftovers.
async fn run_byhash_unit(unit: &ByHashUnit, ctx: &MirrorCtx<'_>) -> Result<UnitStats, Logged> {
    let mirror = ctx.mirror;
    let layout = unit.layout;
    let cache_root = &ctx.config.cache_directory;

    // Skip the Release reads for a mirror without a by-hash tree (the common
    // case).
    if !byhash_dir_present(&unit.root).await? {
        return Ok(UnitStats::default());
    }

    // The on-disk `Release` set that defines "referenced" is the metadata
    // tree the by-hash directory sits in. Structured trees gate reference mode
    // on the complete active-origin distribution set (an unread origin set
    // forces age mode); flat trees have a single root Release.
    let release_layout = unit.release_layout();
    let expected_dists = if layout.is_flat() {
        Some(Vec::new())
    } else {
        active_origin_distributions(ctx.self_origins)
    };
    let mut reference_failed = false;
    // `None` means age mode for the whole tree.
    let reference = match expected_dists {
        Some(expected_dists) => {
            let release_dir = CachePaths::new(cache_root).entry_dir(release_layout, mirror.site());
            build_byhash_reference_set(
                cache_root,
                &release_dir,
                layout,
                &expected_dists,
                &mut reference_failed,
            )
            .await
        }
        None => None,
    };

    let mut stats = sweep_byhash_dir(cache_root, unit, reference.as_ref(), ctx.now, mirror).await?;
    stats.failed |= reference_failed;

    info!(
        "Removed {} files acquired by-hash for mirror {mirror} ({}; {} unreferenced, {} retained)",
        stats.removed,
        HumanFmt::Size(stats.bytes_removed),
        stats.removed_unreferenced,
        stats.retained(),
    );

    Ok(stats)
}

static BYHASH_WALK: WalkContext = WalkContext {
    what: "a by-hash directory",
    dir_failure: DirFailure::Abort("abandoning its cleanup this cycle"),
    entry_failure: "retaining it",
    non_regular: "removing it",
    anomalies: AnomalyLevel::Warn,
};

/// Keep referenced digests. A covered algorithm allows the short grace
/// period for unreferenced digests. Use the backstop for everything else,
/// including unclassifiable names and incomplete Release sets.
async fn sweep_byhash_dir(
    cache_root: &Path,
    unit: &ByHashUnit,
    reference: Option<&ByHashReferenceSet>,
    now: SystemTime,
    mirror: &Mirror,
) -> Result<UnitStats, Logged> {
    let mut candidates = HashMap::new();
    let mut referenced_kept = 0u64;
    let mut failed = false;

    let mut walker = Walker::below(cache_root, &unit.root, &BYHASH_WALK, ());

    while let Some(entry) = walker.next().await {
        match entry.kind() {
            EntryKind::NonRegular => {
                if remove_non_regular(&entry.path()).await.failed() {
                    failed = true;
                }
                continue;
            }
            EntryKind::Dir => {
                entry.report_unexpected("retaining it and excluding its contents from cleanup");
                continue;
            }
            EntryKind::File => {}
        }

        // A referenced digest never enters the candidate map: in a healthy
        // tree that is the bulk of the directory.
        let name = entry.name();
        let retention = match reference.zip(name.to_str()) {
            Some((refset, digest)) => match refset.classify(digest) {
                Some((_algo, true)) => {
                    referenced_kept += 1;
                    continue;
                }
                Some((algo, false)) if refset.covers(algo) => Retention::UnreferencedByHash,
                Some(_) | None => Retention::Age(unit.backstop),
            },
            // Age mode, or a name no `Release` digest could ever equal.
            None => Retention::Age(unit.backstop),
        };

        candidates.insert(name.to_owned(), retention);
    }

    failed |= walker.io_failures() != 0;
    match walker.finish() {
        WalkOutcome::Complete | WalkOutcome::RootMissing => {}
        WalkOutcome::Aborted { logged, err: _ } => return Err(logged),
    }

    let scanned = referenced_kept + candidates.len() as u64;
    let mut swept =
        sweep_candidates(&unit.root, candidates.into_iter(), now, mirror, unit.layout).await;

    swept.scanned = scanned;
    swept.failed |= failed;
    Ok(swept)
}

/// Reconcile a single package tree. The owner stays fixed even when a
/// parent mirror supplies an index: checksum evictions must invalidate the
/// cached package under its own mirror and layout.
struct PackageCleanup<'a> {
    ctx: &'a MirrorCtx<'a>,
    tree: &'a PackageTree,
    candidates: HashSet<OsString>,
    stats: UnitStats,
}

enum IndexError {
    Fetch(FetchFailure),
    Parse(ReduceError),
}

#[derive(Debug, PartialEq, Eq)]
enum Sweep<'a> {
    Grace,
    ArchiveRoot(&'a str),
    AgeFallback,
}

async fn run_packages(tree: &PackageTree, ctx: &MirrorCtx<'_>) -> Result<UnitStats, Logged> {
    let mirror = ctx.mirror;
    let ScannedTree { candidates, failed } =
        scan_candidates(&ctx.config.cache_directory, tree, mirror.path()).await?;
    trace!("Cached files ({}): {candidates:?}", candidates.len());

    let stats = UnitStats {
        scanned: candidates.len() as u64,
        failed,
        ..UnitStats::default()
    };
    if candidates.is_empty() {
        return Ok(stats);
    }

    let mut packages = PackageCleanup {
        ctx,
        tree,
        candidates,
        stats,
    };
    let sweep = match mirror.kind() {
        MirrorKind::Structured => {
            if !packages.reconcile_structured().await {
                packages.stats.failed = true;
                return Ok(packages.stats);
            }
            Sweep::Grace
        }
        MirrorKind::Flat => packages.reconcile_flat().await,
    };
    if packages.candidates.is_empty() {
        debug!("Every cached deb file of mirror {mirror} is accounted for; skipping the sweep");
        return Ok(packages.stats);
    }

    let span = match sweep {
        Sweep::Grace | Sweep::ArchiveRoot(_) => UNREFERENCED_KEEP_SPAN,
        Sweep::AgeFallback => RETENTION_TIME,
    };
    let swept = sweep_candidates(
        &tree.root,
        packages
            .candidates
            .into_iter()
            .map(|name| (name, Retention::Age(span))),
        ctx.now,
        mirror,
        tree.layout(),
    )
    .await;

    let removed = swept.removed;
    let size = HumanFmt::Size(swept.bytes_removed);
    match sweep {
        Sweep::AgeFallback => {
            info!("Removed {removed} aged flat deb files for mirror {mirror} ({size})");
        }
        Sweep::ArchiveRoot(root) => info!(
            "Strict-reconciled flat-pool mirror {mirror} against archive root `{root}`: removed {removed} unreferenced deb files ({size})"
        ),
        Sweep::Grace => {
            let flat = if tree.layout().is_flat() { "flat " } else { "" };
            info!("Removed {removed} unreferenced {flat}deb files for mirror {mirror} ({size})");
        }
    }
    packages.stats.accumulate(swept);
    Ok(packages.stats)
}

impl<'a> PackageCleanup<'a> {
    /// Each successful index removes its references from the same candidate
    /// set, including when a later index forces a fallback.
    async fn reduce(
        &mut self,
        source: &Mirror,
        base_uri: &str,
        debname: DebnameKind<'_>,
        keymap: KeyMapper<'_>,
    ) -> Result<(), IndexError> {
        let index = fetch_packages(source, base_uri, &debname, self.ctx.appstate)
            .await
            .map_err(IndexError::Fetch)?;
        let mut ctx = ReduceContext {
            root: &self.tree.root,
            mirror: self.ctx.mirror,
            layout: self.tree.layout(),
            tally: &mut self.stats,
            keymap,
        };
        reduce_file_list(
            index,
            &mut self.candidates,
            &mut ctx,
            self.ctx.config.buffer_size,
        )
        .await
        .map_err(IndexError::Parse)
    }

    async fn reduce_origins(
        &mut self,
        source: &Mirror,
        active: &[&OriginEntry],
        keymap: KeyMapper<'_>,
    ) -> Result<(), IndexError> {
        for origin in active {
            let debname = DebnameKind::OriginScoped {
                distribution: &origin.distribution,
                component: &origin.component,
                architecture: &origin.architecture,
            };
            self.reduce(source, &origin.uri(), debname, keymap).await?;
            if self.candidates.is_empty() {
                break;
            }
        }
        Ok(())
    }

    /// Return whether the grace sweep is safe. Every active origin must
    /// be readable. An unknown set may still reference any of the leftovers.
    async fn reconcile_structured(&mut self) -> bool {
        let mirror = self.ctx.mirror;
        let Some(origins) = self.ctx.self_origins else {
            return false;
        };
        trace!("Origins ({}): {origins:?}", origins.len());

        let now: Duration = Clock::now_since_epoch().into();
        let active: Vec<_> = origins.iter().filter(|o| o.is_active(now)).collect();
        info!(
            "Found {} active origins and {} cached deb files for mirror {mirror} (`{}`)",
            active.len(),
            self.candidates.len(),
            mirror.site(),
        );
        if active.is_empty() {
            log_inactive_origins(mirror, origins, now);
        }

        match self
            .reduce_origins(mirror, &active, KeyMapper::Basename)
            .await
        {
            Ok(()) => true,
            Err(IndexError::Fetch(failure)) => {
                log_at!(
                    failure.decision_severity(),
                    "Failed to fetch the Packages index for host {} path {} ({failure}); skipping cleanup for mirror {mirror}",
                    mirror.host(),
                    mirror.path()
                );
                false
            }
            Err(IndexError::Parse(err)) => {
                error!(
                    "Failed to reduce the Packages index for mirror {mirror}; skipping cleanup for this mirror:  {}",
                    ErrorReport(&err)
                );
                false
            }
        }
    }

    /// A complete structured archive index is authoritative for a hybrid
    /// pool. Otherwise check both the flat parent and the local index.
    async fn reconcile_flat(&mut self) -> Sweep<'a> {
        let mirror = self.ctx.mirror;
        if let Some((root, prefix)) = flat_pool_archive_root(mirror.path())
            && self.reconcile_archive_root(root, &prefix).await
        {
            return Sweep::ArchiveRoot(root);
        }

        let mut root_complete = false;
        if let Some((root, prefix)) = flat_root_split(mirror.path())
            && let Some(parent) = self.registered_flat_parent(root).await
        {
            let keymap = KeyMapper::RelpathUnderPrefix { prefix: &prefix };
            match self.reduce_flat(&parent, keymap).await {
                Ok(()) if self.candidates.is_empty() => return Sweep::Grace,
                Ok(()) => root_complete = true,
                Err(IndexError::Fetch(_)) => {}
                Err(IndexError::Parse(err)) => error!(
                    "Failed to reduce the flat-root Packages index `{root}` for mirror {mirror}; continuing with the mirror's remaining index sources:  {}",
                    ErrorReport(&err)
                ),
            }
        }

        let local = self.reduce_flat(mirror, KeyMapper::Relpath).await;
        flat_sweep(mirror, root_complete, local)
    }

    async fn reduce_flat(
        &mut self,
        source: &Mirror,
        keymap: KeyMapper<'_>,
    ) -> Result<(), IndexError> {
        let uri = format!(
            "http://{}/{}/Packages",
            source.format_authority(),
            source.path()
        );
        self.reduce(source, &uri, DebnameKind::Flat, keymap).await
    }

    /// Gitea/Forgejo pools such as `.../pool/<dist>/<comp>` reference flat
    /// packages from the archive root's structured `dists/` indexes.
    async fn reconcile_archive_root(&mut self, root: &str, prefix: &str) -> bool {
        // The origins query joins mirrors_v2. An unregistered archive
        // root has no active origins, so it needs no separate lookup.
        let mirror = self.ctx.mirror;
        let archive = Mirror::new(
            mirror.host().clone(),
            mirror.port(),
            root.into(),
            MirrorKind::Structured,
        );
        let Some(origins) = read_origins(self.ctx.appstate, &archive).await else {
            return false;
        };
        let now: Duration = Clock::now_since_epoch().into();
        let active: Vec<_> = origins.iter().filter(|o| o.is_active(now)).collect();
        if active.is_empty() {
            return false;
        }

        let keymap = KeyMapper::RelpathUnderPrefix { prefix };
        match self.reduce_origins(&archive, &active, keymap).await {
            Ok(()) => return true,
            Err(IndexError::Fetch(failure)) => debug!(
                "Failed to fetch the archive-root Packages index for `{root}` ({failure}); continuing with fallback index sources for mirror {mirror}"
            ),
            Err(IndexError::Parse(err)) => error!(
                "Failed to reduce the archive-root Packages index `{root}` for mirror {mirror}; continuing with the mirror's remaining index sources:  {}",
                ErrorReport(&err)
            ),
        }
        false
    }

    /// A flat parent has no origins query to confirm its registration.
    /// Cleanup must never create a mirror row.
    async fn registered_flat_parent(&self, path: &str) -> Option<Mirror> {
        let mirror = self.ctx.mirror;
        match self
            .ctx
            .appstate
            .database
            .mirror_exists(mirror.host(), mirror.port(), path)
            .await
        {
            Ok(true) => Some(Mirror::new(
                mirror.host().clone(),
                mirror.port(),
                path.into(),
                MirrorKind::Flat,
            )),
            Ok(false) => None,
            Err(err) => {
                metrics::DB_OPERATION_FAILED.increment();
                error!(
                    "Failed to check the parent mirror row `{path}` of {mirror}; continuing with the mirror's remaining index sources:  {}",
                    SqlxErrorReport(&err)
                );
                None
            }
        }
    }
}

/// A complete parent index stands alone only if the local index is absent.
/// A forbidden, unavailable or malformed local index may list more packages.
fn flat_sweep(
    mirror: &Mirror,
    root_complete: bool,
    local: Result<(), IndexError>,
) -> Sweep<'static> {
    match local {
        Ok(()) => return Sweep::Grace,
        Err(IndexError::Fetch(failure)) if root_complete && failure.index_missing() => {
            return Sweep::Grace;
        }
        Err(IndexError::Fetch(failure)) => log_at!(
            failure.decision_severity(),
            "Failed to fetch the flat Packages index for mirror {mirror} ({failure}); falling back to time-based retention over {}",
            HumanFmt::Time(RETENTION_TIME)
        ),
        Err(IndexError::Parse(err)) => error!(
            "Failed to reduce the co-located flat Packages index for mirror {mirror}; falling back to time-based retention:  {}",
            ErrorReport(&err)
        ),
    }
    Sweep::AgeFallback
}

fn log_inactive_origins(mirror: &Mirror, origins: &[OriginEntry], now: Duration) {
    let grace = HumanFmt::Time(UNREFERENCED_KEEP_SPAN);
    if let Some(last_seen) = origins.iter().map(|o| o.last_seen).max() {
        let now_secs = i64::try_from(now.as_secs()).unwrap_or(i64::MAX);
        let age_secs = u64::try_from(now_secs.saturating_sub(last_seen)).unwrap_or(0);
        info!(
            "Mirror {mirror}: all {} origin records stale (most recent seen {} ago, retention window {}); cached debs will age out via the {grace} grace window",
            origins.len(),
            HumanFmt::Time(Duration::from_secs(age_secs)),
            HumanFmt::Time(RETENTION_TIME),
        );
    } else {
        info!(
            "Mirror {mirror}: no origin records, so cached debs cannot be reconciled against any Packages index; aging them out via the {grace} grace window"
        );
    }
}

/// Split a flat mirror path into its flat-repo root segment and the in-mirror
/// sub-path prefix (with a trailing `/`) that must be stripped from a root
/// `Packages` index's `Filename:` values before matching cached debs.
///
/// Returns `None` when the path has no ancestor segment distinct from itself
/// (single-segment, or trailing-slash-only like `"apt/"`) or starts with `/`,
/// so no flat-root fallback applies.
fn flat_root_split(mirror_path: &str) -> Option<(&str, String)> {
    let trimmed = mirror_path.trim_end_matches('/');
    let (head, rest) = trimmed.split_once('/')?;
    if head.is_empty() {
        return None;
    }
    // `trimmed` cannot end in `/`, so `rest` holds at least one non-slash
    // character and the trimmed prefix is never empty.
    let mut prefix = rest.trim_matches('/').to_owned();
    prefix.push('/');
    Some((head, prefix))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cache_layout::CacheLayout;
    use crate::test_support::structured_mirror;

    #[test]
    fn flat_root_split_computes_segment_and_prefix() {
        assert_eq!(
            flat_root_split("apt/amd64"),
            Some(("apt", "amd64/".to_owned()))
        );
        assert_eq!(flat_root_split("apt/"), None); // single segment after trim, no ancestor
        assert_eq!(flat_root_split("apt"), None); // single segment, no ancestor
        assert_eq!(flat_root_split(""), None);
        assert_eq!(
            flat_root_split("repo/dists/amd64/sub"),
            Some(("repo", "dists/amd64/sub/".to_owned()))
        );
    }

    #[test]
    fn flat_root_split_normalises_stray_slashes_and_rejects_a_leading_one() {
        // Repeated separators collapse into the same segment/prefix pair, and
        // the prefix always ends in exactly one `/` (it is stripped from
        // `Filename:` values, so a doubled or missing slash would match nothing).
        assert_eq!(
            flat_root_split("apt//amd64//"),
            Some(("apt", "amd64/".to_owned()))
        );
        // A leading `/` would make the flat-repo root segment empty.
        assert_eq!(flat_root_split("/apt/amd64"), None);
    }

    #[test]
    fn parent_index_only_replaces_an_absent_local_index() {
        use crate::log_value::Quoted;
        use http::StatusCode;

        let mirror = structured_mirror("example.org", "apt/amd64").as_flat();
        for root_complete in [true, false] {
            assert_eq!(flat_sweep(&mirror, root_complete, Ok(())), Sweep::Grace);
            for code in [404, 410, 403, 503] {
                let failure = FetchFailure::Status(StatusCode::from_u16(code).expect("status"));
                let expected = if root_complete && matches!(code, 404 | 410) {
                    Sweep::Grace
                } else {
                    Sweep::AgeFallback
                };
                assert_eq!(
                    flat_sweep(&mirror, root_complete, Err(IndexError::Fetch(failure))),
                    expected,
                    "root_complete={root_complete}, status={code}"
                );
            }
            let err = ReduceError::ZeroSizeCompressed {
                filename: Quoted("Packages.gz".to_owned()),
            };
            assert_eq!(
                flat_sweep(&mirror, root_complete, Err(IndexError::Parse(err))),
                Sweep::AgeFallback
            );
        }
    }

    /// The splice-only `AppState` needs no HTTP client. An invalid index
    /// URI fails locally, before any network request.
    #[cfg(not(feature = "hyper"))]
    #[tokio::test]
    async fn structured_sweep_distinguishes_empty_origins_from_failed_lookups() {
        use crate::active_downloads::ActiveDownloads;
        use crate::cleanup::model::Walk;
        use crate::database::Database;

        let (dir, database) = Database::temp().await;
        let appstate = AppState {
            database,
            active_downloads: ActiveDownloads::new(),
        };
        let mut config = Config::default();
        config.cache_directory = dir.path().to_owned();
        let mirror = structured_mirror("example.org", "debian");
        let tree = PackageTree {
            root: dir.path().join("debian").into(),
            walk: Walk::Shallow,
        };
        std::fs::create_dir(&tree.root).expect("pool");
        let file = tree.root.join("old_1_all.deb");
        std::fs::write(&file, b"deb").expect("deb");
        let invalid = [OriginEntry::new_for_test(
            mirror.host().clone(),
            mirror.path().to_owned(),
            "bad dist".to_owned(),
            i64::MAX,
        )];
        for (origins, failed) in [
            (None, true),
            (Some(invalid.as_slice()), true),
            (Some(&[][..]), false),
        ] {
            let ctx = MirrorCtx {
                mirror: &mirror,
                appstate: &appstate,
                config: &config,
                self_origins: origins,
                now: SystemTime::now() + Duration::from_hours(4 * 24),
            };
            let stats = run_packages(&tree, &ctx).await.expect("scan");
            assert_eq!(stats.failed, failed, "{origins:?}");
            assert_eq!(stats.removed, u64::from(!failed), "{origins:?}");
            assert_eq!(file.exists(), failed, "{origins:?}");
        }
    }

    /// Only the uncompressed format is available. The response script
    /// lists one final status per index in the expected request order.
    #[cfg(not(feature = "hyper"))]
    async fn serve_indexes(
        listener: &tokio::net::TcpListener,
        answers: &[(&str, u16)],
        index: &str,
    ) {
        use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};

        for &(path, status) in answers {
            for ext in [".xz", ".gz", ""] {
                let (mut client, _) = listener.accept().await.unwrap();
                let mut lines = BufReader::new(&mut client).lines();
                assert_eq!(
                    lines.next_line().await.unwrap().unwrap(),
                    format!("GET {path}{ext} HTTP/1.1")
                );
                while !lines.next_line().await.unwrap().unwrap().is_empty() {}
                let code = if status == 200 && !ext.is_empty() {
                    404
                } else {
                    status
                };
                let body = if code == 200 { index } else { "" };
                let response = format!(
                    "HTTP/1.1 {code} Test\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                );
                client.write_all(response.as_bytes()).await.unwrap();
                if code != 404 {
                    break;
                }
            }
        }
    }

    #[cfg(not(feature = "hyper"))]
    #[tokio::test]
    async fn flat_pool_checks_archive_then_parent_then_local_index() {
        use crate::{
            active_downloads::ActiveDownloads,
            cache_layout::CacheEntryKeyRef,
            cache_metadata::{self, UpstreamMetadata},
            cleanup::model::Walk,
            config::{ClientHost, HttpsUpgradeMode},
            database::{Database, OriginRow},
            deb_mirror::OriginFields,
            global_config, test_support,
        };
        use std::{num::NonZero, sync::Arc};
        use tokio::net::TcpListener;

        const ARCHIVE: &str = "/apt/dists/stable/main/binary-amd64/Packages";
        const PARENT: &str = "/apt/Packages";
        const LOCAL: &str = "/apt/pool/stable/main/Packages";

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = NonZero::new(listener.local_addr().unwrap().port());
        let host = ClientHost::new("127.0.0.1").unwrap();
        let (dir, database) = Database::temp().await;
        let mut config = Config::default();
        config.cache_directory = dir.path().to_owned();
        config.https_upgrade_mode = HttpsUpgradeMode::Never;
        test_support::install_config(config);
        let archive = Mirror::new(host.clone(), port, "apt".into(), MirrorKind::Structured);
        let (mirror_id, _) = database.upsert_mirror_id(&archive).await.unwrap();
        database
            .batch_upsert_origins(&[OriginRow {
                mirror_id,
                fields: OriginFields {
                    distribution: "stable".to_owned(),
                    component: "main".to_owned(),
                    architecture: "binary-amd64".to_owned(),
                },
                create: true,
            }])
            .await
            .unwrap();
        let appstate = AppState {
            database,
            active_downloads: ActiveDownloads::new(),
        };
        let owner = Mirror::new(host, port, "apt/pool/stable/main".into(), MirrorKind::Flat);
        let tree = PackageTree {
            root: CachePaths::global().entry_dir(CacheLayout::Flat, owner.site()),
            walk: Walk::Recursive {
                boundaries: Vec::new(),
            },
        };
        std::fs::create_dir_all(&tree.root).unwrap();
        let key = CacheEntryKeyRef::new(&owner, "bad.deb", CacheLayout::Flat);
        let index = format!(
            "Filename: pool/stable/main/bad.deb\nSHA256: {}\n\n",
            "0".repeat(64)
        );
        for (answers, keep_other) in [
            ([(ARCHIVE, 200)].as_slice(), false),
            (&[(ARCHIVE, 503), (PARENT, 200), (LOCAL, 404)], false),
            (&[(ARCHIVE, 503), (PARENT, 200), (LOCAL, 503)], true),
        ] {
            let metadata = Arc::new(UpstreamMetadata::default());
            cache_metadata::store().set(&key, Arc::clone(&metadata));
            std::fs::write(tree.root.join("bad.deb"), b"bad").unwrap();
            std::fs::write(tree.root.join("other.deb"), b"other").unwrap();
            let serve = serve_indexes(&listener, answers, &index);
            let ctx = MirrorCtx {
                mirror: &owner,
                appstate: &appstate,
                config: global_config(),
                self_origins: None,
                // Past the grace period but short of the age fallback.
                now: SystemTime::now() + Duration::from_hours(4 * 24),
            };
            let (result, ()) = tokio::time::timeout(Duration::from_secs(5), async {
                tokio::join!(run_packages(&tree, &ctx), serve)
            })
            .await
            .expect("expected index requests completed");
            let stats = result.unwrap();
            assert!(!stats.failed);
            assert!(!tree.root.join("bad.deb").exists());
            assert_eq!(
                Arc::strong_count(&metadata),
                1,
                "evicted the owner's metadata"
            );
            assert_eq!(tree.root.join("other.deb").exists(), keep_other);
            assert_eq!(stats.retained(), u64::from(keep_other));
        }
    }

    // --- by-hash sweep, with an injected `now` (birthtime is not backdatable
    //     on Linux) and an explicitly-built reference set.

    use crate::index_parser::hex_encode;

    const DAY: u64 = 24 * 60 * 60;

    /// Sweep the by-hash directory `dir` with a 3-day grace and a 90-day
    /// backstop.
    async fn sweep(
        dir: &Path,
        reference: Option<&ByHashReferenceSet>,
        now: SystemTime,
    ) -> UnitStats {
        sweep_byhash_dir(
            dir,
            &ByHashUnit {
                layout: CacheLayout::DistsByHash,
                root: dir.into(),
                backstop: Duration::from_secs(90 * DAY),
            },
            reference,
            now,
            &structured_mirror("deb.example.org", "debian"),
        )
        .await
        .expect("sweep ok")
    }

    /// A reference set covering SHA256 only, referencing `digest`.
    fn sha256_only(digest: [u8; 32]) -> ByHashReferenceSet {
        ByHashReferenceSet {
            sha256: HashSet::from_iter([digest]),
            sha512: HashSet::new(),
            complete_sha256: true,
            complete_sha512: false,
        }
    }

    #[tokio::test]
    async fn cleanup_reference_mode_removes_unreferenced_after_grace() {
        let dir = tempfile::tempdir().expect("tempdir");
        let referenced = [0x01u8; 32];
        let unref_a = [0x02u8; 32];
        let unref_b = [0x03u8; 32];
        for d in [&referenced, &unref_a, &unref_b] {
            std::fs::write(dir.path().join(hex_encode(d)), b"index-bytes").expect("write");
        }
        let set = sha256_only(referenced);

        let now = SystemTime::now() + Duration::from_secs(10 * DAY);
        let outcome = sweep(dir.path(), Some(&set), now).await;

        assert_eq!(outcome.retained(), 1);
        assert_eq!(outcome.removed, 2);
        assert_eq!(outcome.removed_unreferenced, 2);
        assert!(dir.path().join(hex_encode(&referenced)).exists());
        assert!(!dir.path().join(hex_encode(&unref_a)).exists());
    }

    #[tokio::test]
    async fn malformed_release_section_uses_age_retention_for_omitted_digests() {
        let releases = tempfile::tempdir().expect("Release directory");
        let files = tempfile::tempdir().expect("by-hash directory");
        let first = hex_encode(&[0x11; 32]);
        let unindented = hex_encode(&[0x22; 32]);
        let following = hex_encode(&[0x33; 32]);
        std::fs::write(
            releases.path().join("stable_Release"),
            format!("SHA256:\n {first} 1 Packages\n"),
        )
        .expect("valid sibling Release");
        for boundary in [
            format!("{unindented} 1 second/Packages"),
            "-broken: value".to_owned(),
            "#broken: value".to_owned(),
        ] {
            std::fs::write(
                releases.path().join("sid_Release"),
                format!("SHA256:\n {first} 1 first/Packages\n{boundary}\n {following} 1 third/Packages\n"),
            )
            .expect("malformed Release");
            for digest in [&unindented, &following] {
                std::fs::write(files.path().join(digest), b"x").expect("cached index");
            }
            let references = build_byhash_reference_set(
                releases.path(),
                &releases.path().into(),
                CacheLayout::DistsByHash,
                &["stable", "sid"],
                &mut false,
            )
            .await;
            assert!(references.is_none(), "malformed references force age mode");

            let now = SystemTime::now();
            for (age_days, expected_removed) in [(10, 0), (91, 2)] {
                let outcome = sweep(
                    files.path(),
                    references.as_ref(),
                    now + Duration::from_secs(age_days * DAY),
                )
                .await;
                assert_eq!(outcome.removed, expected_removed);
                assert_eq!(outcome.removed_unreferenced, 0);
                for digest in [&unindented, &following] {
                    assert_eq!(files.path().join(digest).exists(), age_days < 90);
                }
            }
        }
    }

    #[tokio::test]
    async fn byhash_sweep_does_not_count_a_removed_symlink_as_eviction() {
        let dir = tempfile::tempdir().expect("tempdir");
        let link = dir.path().join(hex_encode(&[0x0au8; 32]));
        std::os::unix::fs::symlink("/nonexistent", &link).expect("symlink");

        let outcome = sweep(dir.path(), None, SystemTime::now()).await;

        assert!(link.symlink_metadata().is_err(), "the symlink is unlinked");
        assert_eq!(outcome.removed, 0);
        assert_eq!(outcome.retained(), 0);
    }

    #[tokio::test]
    async fn cleanup_reference_mode_grace_keeps_recent() {
        let dir = tempfile::tempdir().expect("tempdir");
        let unref = [0x07u8; 32];
        std::fs::write(dir.path().join(hex_encode(&unref)), b"x").expect("write");
        // An unrelated referenced digest: the grace path needs the algo
        // covered.
        let set = sha256_only([0x09u8; 32]);

        let now = SystemTime::now() + Duration::from_secs(DAY);
        let outcome = sweep(dir.path(), Some(&set), now).await;

        assert_eq!(outcome.retained(), 1);
        assert_eq!(outcome.removed, 0);
        assert!(dir.path().join(hex_encode(&unref)).exists());
    }

    #[tokio::test]
    async fn cleanup_fallback_age_mode() {
        let dir = tempfile::tempdir().expect("tempdir");
        for d in [[0x21u8; 32], [0x22u8; 32]] {
            std::fs::write(dir.path().join(hex_encode(&d)), b"x").expect("write");
        }
        let now = SystemTime::now();

        let young = now + Duration::from_secs(DAY);
        let outcome = sweep(dir.path(), None, young).await;
        assert_eq!(outcome.removed, 0);
        assert_eq!(outcome.retained(), 2);

        let old = now + Duration::from_secs(91 * DAY);
        let outcome = sweep(dir.path(), None, old).await;
        assert_eq!(outcome.removed, 2);
        assert_eq!(outcome.removed_unreferenced, 0);
    }
}
