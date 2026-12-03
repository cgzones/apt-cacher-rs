//! Repopulate checksums from the cached indexes of active distributions at startup.

use std::path::Path;

use coarsetime::Instant;
use hashbrown::HashMap;
use tracing::{debug, error, info, warn};

use super::{
    ChecksumRegistry, IngestKind, ReleaseStamp, Vouched, cached_release_header, ingest_awaited,
    read_release_to_string,
};
use crate::{
    cache_layout::{CacheLayout, dists_cache_name, dists_release_cache_name},
    cache_paths::{CachePath, CachePaths},
    cleanup::{Verdict, verify_cache_file},
    config::Config,
    database::{Database, OriginEntry},
    deb_mirror::{Mirror, MirrorKind},
    error::ErrorReport,
    fs_open::count_index_read_failure,
    global_checksum_registry, global_config,
    humanfmt::HumanFmt,
    index_parser::{self, Digest},
    limits::PackagesCompression,
    log_once::{KeyedGate, Logged},
    metrics,
    permitted_host_cache::cache_permitted,
    sqlite_error::SqlxErrorReport,
    verified_marker::FileIdentity,
};

/// Register the digests of the indexes already cached, which the registry
/// otherwise learns only when a client pulls them again: after a restart a
/// client whose lists are current revalidates `InRelease` and fetches
/// `.deb`s, so those would be cached unverified until the index changes
/// upstream (weeks, for a stable release).
///
/// Per active origin's distribution, its cached `InRelease`/`Release` is ingested
/// as a touch would, then each `(component, architecture)`'s first cached
/// `Packages` index whose content is one the cached `Release` lists and
/// that ingests (see [`ingest_cached_distribution`]). A distribution whose cached index is
/// stale or absent registers nothing, as on a cold cache.
///
/// An origin's mirror qualifies while a request may still reach its cache:
/// [`cache_permitted`], which also admits a main host only an alias of it
/// is permitted for. Nothing here contacts the mirror.
///
/// Runs in the background and nothing waits for it: a download committing
/// before its mirror's indexes are registered is cached unverified, as
/// before. The registry's cap and eviction apply as to any ingest.
pub(crate) async fn ingest_cached_indexes(database: &Database) {
    let started = Instant::now();
    let origins = match database.get_origins().await {
        Ok(origins) => origins,
        Err(err) => {
            metrics::DB_OPERATION_FAILED.increment();
            error!(
                "Failed to read the origins to register the digests of cached indexes; downloads are verified only once a client pulls their index again:  {}",
                SqlxErrorReport(&err)
            );
            return;
        }
    };
    let config = global_config();
    let distributions = restorable_distributions(
        &origins,
        config,
        coarsetime::Clock::now_since_epoch().into(),
    );
    // One distribution at a time, so a client's ingest still finds a decode permit.
    let registry = global_checksum_registry();
    let mut indexes = 0;
    for ((mirror, distribution), scopes) in &distributions {
        indexes += ingest_cached_distribution(
            registry,
            CachePaths::global(),
            mirror,
            distribution,
            scopes,
            config.buffer_size,
        )
        .await;
    }
    info!(
        "Registered the digests of {indexes} cached Packages indexes of {} distributions in {}",
        distributions.len(),
        HumanFmt::Time(started.elapsed().into())
    );
}

/// The distributions [`ingest_cached_indexes`] restores: per active origin whose
/// cache a request may still reach ([`cache_permitted`]), its mirror and
/// distribution, with the `(component, architecture)` scopes seen there.
fn restorable_distributions<'o>(
    origins: &'o [OriginEntry],
    config: &Config,
    now: std::time::Duration,
) -> HashMap<(Mirror, &'o str), Vec<(&'o str, &'o str)>> {
    let mut distributions: HashMap<(Mirror, &str), Vec<(&str, &str)>> = HashMap::new();
    for origin in origins.iter().filter(|origin| {
        origin.is_active(now) && cache_permitted(config, &origin.host, origin.port())
    }) {
        let mirror = Mirror::new(
            origin.host.clone(),
            origin.port(),
            origin.mirror_path.as_str().into(),
            MirrorKind::Structured,
        );
        distributions
            .entry((mirror, origin.distribution.as_str()))
            .or_default()
            .push((origin.component.as_str(), origin.architecture.as_str()));
    }
    distributions
}

/// One distribution of [`ingest_cached_indexes`]; how many `Packages` indexes it
/// ingested. A cached `Packages` file is ingested only if cleanup's
/// [`verify_cache_file`] matches it against a digest the freshest readable
/// cached `InRelease`/`Release` lists for it: the by-hash file of that
/// digest, or the by-name file. A dated source beats an undated one; the
/// later clamped `Date:` wins, with ties going to `InRelease` as apt
/// prefers it. Only that source is ingested, including for the dashboard.
/// The verified marker a commit stamps spares a file the re-read.
///
/// A matching file that does not ingest (a decode or size cap, an I/O
/// error) gives way to the scope's next candidate. The pass registers
/// `Packages` digests only while that source is still the newest
/// registered for its directory ([`ChecksumRegistry::insert_packages`]).
/// Once a client's update registered a newer one (or an eviction dropped
/// the dates that would tell), the pass starts over from the cached
/// `Release` files, at most [`DISTRIBUTION_RESTARTS`] times, skipping the scopes
/// already restored: the newer source is cached by then, and an index it
/// lists unchanged -- one apt does not fetch again -- matches it.
async fn ingest_cached_distribution(
    registry: &ChecksumRegistry,
    cache: CachePaths<'_>,
    mirror: &Mirror,
    distribution: &str,
    scopes: &[(&str, &str)],
    buffer_size: usize,
) -> usize {
    let authority = mirror.format_authority();
    let mirror_path = mirror.path();
    let release_dir = if mirror_path.is_empty() {
        format!("dists/{distribution}")
    } else {
        format!("{mirror_path}/dists/{distribution}")
    };
    let mut restored = vec![false; scopes.len()];
    for attempt in 0..=DISTRIBUTION_RESTARTS {
        // Count evictions from before the read, including the loss of a
        // newer Release registered while we were reading the cached one.
        let date_losses = registry.date_loss_count(authority, mirror_path);
        let Some((path, content, date)) = freshest_release(cache, mirror, distribution).await
        else {
            break;
        };
        let stamp = ReleaseStamp {
            dir: &release_dir,
            date,
            date_losses,
        };
        let kind = IngestKind::Release {
            release_dir: release_dir.clone(),
        };
        // The stamp decides whether the listed Packages may register, even
        // when the ledger already holds this Release.
        ingest_awaited(registry, &kind, mirror, &path, buffer_size, None).await;

        let pass = RestorePass {
            registry,
            cache,
            mirror,
            distribution,
            buffer_size,
            stamp,
        };
        // Read the listing once. Save candidates encountered ahead of their
        // scope so both the database order and each scope's file order survive.
        // Once every scope has a match, leave the rest of the Release unread.
        let mut listing = restore_candidates(&content, scopes);
        let mut pending = vec![Vec::new(); scopes.len()];
        for (i, (done, &(component, architecture))) in restored.iter_mut().zip(scopes).enumerate() {
            if *done {
                continue;
            }
            let saved = std::mem::take(&mut pending[i]);
            let remaining = listing.by_ref().filter_map(|((scope, leaf), digest)| {
                if scope == i {
                    return Some((leaf, digest));
                }
                if scope > i {
                    pending[scope].push((leaf, digest));
                }
                None
            });
            let candidates = saved.into_iter().chain(remaining);
            match pass
                .restore_scope(component, architecture, candidates)
                .await
            {
                ScopeResult::Restored => *done = true,
                ScopeResult::Unavailable => {}
                ScopeResult::Superseded => break,
            }
        }
        // The last candidate's ingest may itself have been cut short.
        if restored.iter().all(|&done| done) || pass.current() {
            break;
        }
        debug!(
            "{} the startup registration of `{release_dir}` for host {} mirror {mirror_path}; a newer Release/InRelease is registered, or an eviction dropped the distribution's registered dates",
            if attempt < DISTRIBUTION_RESTARTS {
                "Restarting"
            } else {
                "Stopping"
            },
            authority,
        );
    }
    restored.into_iter().filter(|&done| done).count()
}

/// The requested Packages files in Release order, each tagged with its
/// scope's position in the restore pass. Ignore unrelated paths before
/// allocating their digests.
fn restore_candidates<'a>(
    content: &'a str,
    scopes: &[(&str, &str)],
) -> impl Iterator<Item = ((usize, &'a str), Digest)> + 'a {
    let directories: HashMap<_, _> = scopes
        .iter()
        .enumerate()
        .map(|(i, &(component, arch))| (format!("{component}/{arch}"), i))
        .collect();
    index_parser::parse_release_digests(content, move |path| {
        let (dir, leaf) = path.rsplit_once('/')?;
        PackagesCompression::from_filename(leaf)?;
        Some((*directories.get(dir)?, leaf))
    })
}

/// One snapshot of the distribution's freshest cached Release. All of its
/// candidates must be checked against the same stamp, including retries
/// with a different compression or cache path.
struct RestorePass<'a> {
    registry: &'a ChecksumRegistry,
    cache: CachePaths<'a>,
    mirror: &'a Mirror,
    distribution: &'a str,
    buffer_size: usize,
    stamp: ReleaseStamp<'a>,
}

enum ScopeResult {
    Restored,
    Unavailable,
    Superseded,
}

impl RestorePass<'_> {
    fn current(&self) -> bool {
        self.registry.stamp_current(
            self.mirror.format_authority(),
            self.mirror.path(),
            self.stamp,
        )
    }

    async fn restore_scope<'a>(
        &self,
        component: &str,
        architecture: &str,
        candidates: impl Iterator<Item = (&'a str, Digest)>,
    ) -> ScopeResult {
        for (leaf, digest) in candidates {
            let kind = IngestKind::Packages {
                compression: PackagesCompression::from_filename(leaf),
            };
            let by_hash = self.cache.entry_file(
                CacheLayout::DistsByHash,
                self.mirror.site(),
                Path::new(&index_parser::hex_encode(&digest)),
            );
            let by_name = self.cache.entry_file(
                CacheLayout::Dists,
                self.mirror.site(),
                Path::new(&dists_cache_name(
                    self.distribution,
                    component,
                    architecture,
                    leaf,
                )),
            );
            for path in [by_hash, by_name] {
                if !self.current() {
                    return ScopeResult::Superseded;
                }
                let Some(identity) = verified_identity(&path, &digest).await else {
                    continue;
                };
                let vouched = Vouched {
                    stamp: self.stamp,
                    identity,
                };
                if ingest_awaited(
                    self.registry,
                    &kind,
                    self.mirror,
                    &path,
                    self.buffer_size,
                    Some(vouched),
                )
                .await
                {
                    return ScopeResult::Restored;
                }
            }
        }
        ScopeResult::Unavailable
    }
}

/// Keyed by path: several digests, scopes, distributions and restarts can try one
/// file.
static NON_REGULAR_INDEX_GATE: KeyedGate = KeyedGate::new(1024);

/// How often [`ingest_cached_distribution`] starts a distribution over after its
/// `Release` was superseded; each restart re-reads the cached files.
const DISTRIBUTION_RESTARTS: usize = 2;

/// Prefer a dated Release, then the later date, then `InRelease` on a tie.
async fn freshest_release(
    cache: CachePaths<'_>,
    mirror: &Mirror,
    distribution: &str,
) -> Option<(CachePath, String, Option<i64>)> {
    let mut release: Option<(CachePath, String, Option<i64>)> = None;
    for leaf in ["InRelease", "Release"] {
        let path = cache.entry_file(
            CacheLayout::Dists,
            mirror.site(),
            Path::new(&dists_release_cache_name(distribution, leaf)),
        );
        // Most distributions cache only one of the two; a missing one is no failure,
        // an unreadable one is unusable.
        let content = match read_release_to_string(&path).await {
            Ok(content) => content,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => {
                count_index_read_failure(&err);
                warn!(
                    "Not using cached index {path} to register digests at startup:  {}",
                    ErrorReport(&err)
                );
                continue;
            }
        };
        let date = cached_release_header(&content).date;
        // Option ordering puts dated sources above undated ones. Keeping
        // the first on a tie gives InRelease apt's preference.
        if release
            .as_ref()
            .is_none_or(|(_, _, selected)| date > *selected)
        {
            release = Some((path, content, date));
        }
    }
    release
}

/// The ingest reopens the path and checks this identity again before
/// registering anything. A replacement belongs to its own commit's ingest.
async fn verified_identity(path: &CachePath, digest: &Digest) -> Option<FileIdentity> {
    match verify_cache_file(path.clone(), digest.clone()).await {
        Verdict::Match { identity } => return Some(identity),
        Verdict::IoError(err) => error!(
            "Failed to verify cached index {path} against its {} digest; not using it to register digests at startup:  {}",
            digest.algo().as_str(),
            ErrorReport(&err)
        ),
        Verdict::NonRegular => {
            let _logged = Logged::warn_once_or_info_keyed(
                &NON_REGULAR_INDEX_GATE,
                &path.to_string(),
                format_args!(
                    "Cached index {path} is not a regular file; not using it to register digests at startup"
                ),
            );
        }
        Verdict::Mismatch { .. } | Verdict::Raced | Verdict::Vanished => {}
    }
    None
}

#[cfg(test)]
mod tests {
    use super::super::{
        INGEST_LEDGER, RELEASE_INGEST_QUEUE, RELEASE_INGEST_SLOTS, registry::Slot,
        tests::hello_packages,
    };
    use super::*;
    use crate::{
        ingest_ledger::Unclaimed,
        mirror_indexes,
        test_support::{events_during, gzip, structured_mirror},
    };
    use std::{num::NonZero, sync::Arc};

    #[tokio::test]
    async fn restore_preserves_candidates_listed_before_their_scope() {
        use std::fmt::Write as _;

        use sha2::Digest as _;

        let root = tempfile::tempdir().unwrap();
        let cache = CachePaths::new(root.path());
        let mirror = structured_mirror("restore-order.test", "debian");
        let write = |name: &str, data: &str| {
            let path = cache.entry_file(CacheLayout::Dists, mirror.site(), Path::new(name));
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, data).unwrap();
        };
        let mut release = String::from("SHA256:\n");
        for (arch, byte) in [("arm64", 1u8), ("amd64", 2)] {
            let packages = format!(
                "Filename: pool/main/p/pkg/pkg_1_{arch}.deb\nSHA256: {}\n\n",
                index_parser::hex_encode(&[byte; 32])
            );
            write(&format!("sid_main_binary-{arch}_Packages"), &packages);
            let digest = index_parser::hex_encode(&sha2::Sha256::digest(&packages));
            writeln!(
                release,
                " {digest} {} main/binary-{arch}/Packages",
                packages.len()
            )
            .unwrap();
        }
        write("sid_InRelease", &release);
        let reg = ChecksumRegistry::new(NonZero::new(100).unwrap(), Vec::new());
        let scopes = [("main", "binary-amd64"), ("main", "binary-arm64")];
        assert_eq!(
            ingest_cached_distribution(&reg, cache, &mirror, "sid", &scopes, 64 * 1024).await,
            2
        );
        assert_eq!(
            reg.lookup("restore-order.test", "debian", "pkg_1_arm64.deb"),
            Some([1; 32])
        );
    }

    /// After a restart, a package verifies against the cached index the
    /// cached `Release` names, and only that one.
    #[tokio::test]
    async fn a_restart_registers_the_cached_index_the_cached_release_names() {
        use sha2::Digest as _;

        let deb_sha = [0x5au8; 32];
        let packages = format!(
            "Package: hello\nFilename: pool/main/h/hello/hello_1.0_amd64.deb\nSHA256: {}\n",
            index_parser::hex_encode(&deb_sha),
        );
        let sha256 = index_parser::hex_encode(&sha2::Sha256::digest(&packages));
        let sha512 = index_parser::hex_encode(&sha2::Sha512::digest(&packages));
        let stale = "00".repeat(32);
        let mirror = structured_mirror("deb.debian.org", "debian");
        let by_name = "sid_main_binary-amd64_Packages";
        let (by_hash, dists) = (CacheLayout::DistsByHash, CacheLayout::Dists);
        for (label, listed, index_at, registered) in [
            (
                "SHA256 by-hash",
                Some(("SHA256", &sha256)),
                Some((by_hash, &*sha256)),
                true,
            ),
            (
                "SHA512 by-hash",
                Some(("SHA512", &sha512)),
                Some((by_hash, &*sha512)),
                true,
            ),
            (
                "by-name",
                Some(("SHA256", &sha256)),
                Some((dists, by_name)),
                true,
            ),
            (
                "stale by-name",
                Some(("SHA256", &stale)),
                Some((dists, by_name)),
                false,
            ),
            ("no Release cached", None, Some((by_hash, &*sha256)), false),
            ("no index cached", Some(("SHA256", &sha256)), None, false),
        ] {
            let root = tempfile::tempdir().expect("tempdir");
            let cache = CachePaths::new(root.path());
            let write = |layout, leaf: &str, body: &[u8]| {
                let path = cache.entry_file(layout, mirror.site(), Path::new(leaf));
                std::fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
                std::fs::write(path, body).expect("write");
            };
            if let Some((section, hex)) = listed {
                let release = format!(
                    "Origin: Test\n{section}:\n {hex} {} main/binary-amd64/Packages\n",
                    packages.len(),
                );
                write(dists, "sid_InRelease", release.as_bytes());
            }
            if let Some((layout, leaf)) = index_at {
                write(layout, leaf, packages.as_bytes());
            }

            let reg = ChecksumRegistry::new(NonZero::new(100).expect("non-zero"), Vec::new());
            let ingested = ingest_cached_distribution(
                &reg,
                cache,
                &mirror,
                "sid",
                &[("main", "binary-amd64")],
                64 * 1024,
            )
            .await;
            let lookup = reg.lookup("deb.debian.org", "debian", "hello_1.0_amd64.deb");
            assert_eq!(lookup, registered.then_some(deb_sha), "{label}");
            assert_eq!(ingested, usize::from(registered), "{label}");
        }
    }

    /// Two scopes list one digest, so each by-hash problem is met twice.
    #[test]
    fn a_restart_reports_only_unreadable_and_non_regular_indexes() {
        use tracing::Level;

        type Seed = fn(&Path, &Path);
        let cases: [(&str, Seed, &[Level]); 4] = [
            (
                "non-regular",
                |by_hash, _| std::fs::create_dir_all(by_hash).expect("mkdir"),
                &[Level::WARN, Level::INFO],
            ),
            (
                // Its directory is a file: ENOTDIR, also for root.
                "unreadable",
                |by_hash, _| std::fs::write(by_hash.parent().expect("parent"), b"").expect("write"),
                &[Level::ERROR, Level::ERROR],
            ),
            (
                "stale",
                |_, by_name| std::fs::write(by_name, b"stale").expect("write"),
                &[],
            ),
            ("absent", |_, _| {}, &[]),
        ];
        let hex = "11".repeat(32);
        let mirror = structured_mirror("restart-report.test", "debian");
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("test runtime");
        for (label, seed, expected) in cases {
            let root = tempfile::tempdir().expect("tempdir");
            let cache = CachePaths::new(root.path());
            let entry =
                |layout, leaf: &str| cache.entry_file(layout, mirror.site(), Path::new(leaf));
            let release = entry(CacheLayout::Dists, "sid_InRelease");
            std::fs::create_dir_all(release.parent().expect("parent")).expect("mkdir");
            std::fs::write(
                &release,
                format!(
                    "Origin: Test\nSHA256:\n {hex} 1 main/binary-amd64/Packages\n {hex} 1 main/binary-arm64/Packages\n"
                ),
            )
            .expect("write");
            let by_hash = entry(CacheLayout::DistsByHash, &hex);
            seed(
                &by_hash,
                &entry(CacheLayout::Dists, "sid_main_binary-amd64_Packages"),
            );

            let reg = ChecksumRegistry::new(NonZero::new(100).expect("non-zero"), Vec::new());
            let mut events = events_during(|| {
                runtime.block_on(ingest_cached_distribution(
                    &reg,
                    cache,
                    &mirror,
                    "sid",
                    &[("main", "binary-amd64"), ("main", "binary-arm64")],
                    64 * 1024,
                ));
            });
            events.retain(|&(level, _)| level <= Level::INFO);
            let levels: Vec<_> = events.iter().map(|&(level, _)| level).collect();
            assert_eq!(levels, expected, "{label}");
            for (level, message) in events {
                assert!(message.contains(&by_hash.to_string()), "{message}");
                if level == Level::ERROR {
                    assert!(message.contains("Not a directory"), "{message}");
                }
            }
        }
    }

    #[tokio::test]
    async fn a_failed_release_read_raises_the_matching_counter() {
        let root = tempfile::tempdir().expect("tempdir");
        let cache = CachePaths::new(root.path());
        let mirror = structured_mirror("restart-unreadable.test", "debian");
        let inrelease = cache.entry_file(
            CacheLayout::Dists,
            mirror.site(),
            Path::new("sid_InRelease"),
        );
        let dists = inrelease.parent().expect("parent");
        let counters = || {
            (
                metrics::CACHE_NON_REGULAR.get(),
                metrics::CACHE_IO_FAILURE.get(),
            )
        };

        let (non_regular, io_failure) = counters();
        std::fs::create_dir_all(dists).expect("mkdir");
        std::os::unix::fs::symlink("elsewhere", &inrelease).expect("symlink");
        assert!(freshest_release(cache, &mirror, "sid").await.is_none());
        assert_eq!(counters(), (non_regular + 1, io_failure));

        // Their directory is a file: ENOTDIR for both, also for root.
        std::fs::remove_dir_all(dists).expect("rmdir");
        std::fs::write(dists, b"").expect("write");
        assert!(freshest_release(cache, &mirror, "sid").await.is_none());
        assert_eq!(counters(), (non_regular + 1, io_failure + 2));
    }

    #[tokio::test]
    async fn a_restart_uses_the_freshest_cached_release_for_packages_and_dashboard() {
        use sha2::Digest as _;

        let newer = "Sun, 20 Sep 2026 08:53:33 UTC";
        let older = "Sat, 19 Sep 2026 08:53:33 UTC";
        let deb_sha = [0x5au8; 32];
        let packages = format!(
            "Package: hello\nFilename: pool/main/h/hello/hello_1.0_amd64.deb\nSHA256: {}\n",
            index_parser::hex_encode(&deb_sha),
        );
        let packages_sha: [u8; 32] = sha2::Sha256::digest(&packages).into();
        let sha256 = index_parser::hex_encode(&packages_sha);
        let stale = "00".repeat(32);
        for (host, inrelease_date, release_date, chosen) in [
            ("restart-new-release.test", older, newer, "Release"),
            ("restart-new-inrelease.test", newer, older, "InRelease"),
            ("restart-tied-release.test", newer, newer, "InRelease"),
        ] {
            let root = tempfile::tempdir().expect("tempdir");
            let cache = CachePaths::new(root.path());
            let mirror = structured_mirror(host, "debian");
            let write = |leaf: &str, body: &[u8]| {
                let path = cache.entry_file(CacheLayout::Dists, mirror.site(), Path::new(leaf));
                std::fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
                std::fs::write(path, body).expect("write");
            };
            for (leaf, date) in [("InRelease", inrelease_date), ("Release", release_date)] {
                let hex = if leaf == chosen { &sha256 } else { &stale };
                let release = format!(
                    "Origin: Test\nDate: {date}\nSHA256:\n {hex} {} main/binary-amd64/Packages\n",
                    packages.len(),
                );
                write(&format!("sid_{leaf}"), release.as_bytes());
            }
            write("sid_main_binary-amd64_Packages", packages.as_bytes());

            let reg = ChecksumRegistry::new(NonZero::new(100).expect("non-zero"), Vec::new());
            let ingested = ingest_cached_distribution(
                &reg,
                cache,
                &mirror,
                "sid",
                &[("main", "binary-amd64")],
                64 * 1024,
            )
            .await;
            assert_eq!(ingested, 1, "{host}");
            assert_eq!(
                reg.lookup(
                    host,
                    "debian",
                    "debian/dists/sid/main/binary-amd64/Packages"
                ),
                Some(packages_sha),
                "{host}"
            );
            assert_eq!(
                reg.lookup(host, "debian", "hello_1.0_amd64.deb"),
                Some(deb_sha),
                "{host}"
            );
            let snapshot = mirror_indexes::snapshot();
            let distribution = snapshot[mirror.to_string().as_str()]
                .distribution("sid")
                .expect("chosen Release recorded for dashboard");
            assert_eq!(
                distribution.header.date,
                index_parser::parse_release_header(&format!("Date: {newer}\n")).date,
                "{host}"
            );
        }
    }

    /// A cached distribution whose `InRelease` lists `listed` (leaf, body) under
    /// `main/binary-amd64/`, each cached by name, with an optional `Date:`.
    fn cache_distribution(
        cache: CachePaths<'_>,
        mirror: &Mirror,
        date: Option<&str>,
        listed: &[(&str, &[u8])],
    ) {
        use sha2::Digest as _;
        use std::fmt::Write as _;

        let write = |leaf: &str, body: &[u8]| {
            let path = cache.entry_file(CacheLayout::Dists, mirror.site(), Path::new(leaf));
            std::fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
            std::fs::write(path, body).expect("write");
        };
        let date_line = date.map_or(String::new(), |date| format!("Date: {date}\n"));
        let mut release = format!("Origin: Test\n{date_line}SHA256:\n");
        for &(leaf, body) in listed {
            writeln!(
                release,
                " {} {} main/binary-amd64/{leaf}",
                index_parser::hex_encode(&sha2::Sha256::digest(body)),
                body.len(),
            )
            .expect("writing to a String");
            write(&format!("sid_main_binary-amd64_{leaf}"), body);
        }
        write("sid_InRelease", release.as_bytes());
    }

    #[tokio::test]
    async fn a_restart_falls_through_a_matching_index_that_does_not_decode() {
        let deb_sha = [0x5a; 32];
        let packages = hello_packages(deb_sha);
        let root = tempfile::tempdir().expect("tempdir");
        let cache = CachePaths::new(root.path());
        let mirror = structured_mirror("restart-undecodable.test", "debian");
        // Listed first, matches its digest, and is no gzip stream.
        cache_distribution(
            cache,
            &mirror,
            None,
            &[
                ("Packages.gz", b"not a gzip stream"),
                ("Packages", packages.as_bytes()),
            ],
        );

        let reg = ChecksumRegistry::new(NonZero::new(100).expect("non-zero"), Vec::new());
        let ingested = ingest_cached_distribution(
            &reg,
            cache,
            &mirror,
            "sid",
            &[("main", "binary-amd64")],
            64 * 1024,
        )
        .await;
        assert_eq!(ingested, 1);
        assert_eq!(
            reg.lookup("restart-undecodable.test", "debian", "hello_1.0_amd64.deb"),
            Some(deb_sha)
        );
    }

    #[tokio::test]
    async fn a_restart_does_not_count_an_index_another_task_is_ingesting() {
        let deb_sha = [0x5a; 32];
        let packages = hello_packages(deb_sha);
        let root = tempfile::tempdir().expect("tempdir");
        let cache = CachePaths::new(root.path());
        let mirror = structured_mirror("restart-running.test", "debian");
        cache_distribution(
            cache,
            &mirror,
            None,
            &[
                ("Packages.gz", b"not a gzip stream"),
                ("Packages", packages.as_bytes()),
            ],
        );
        // A client's touch owns the undecodable file, its ingest still
        // queued: whether it will register anything is unknown yet.
        let gz = cache.entry_file(
            CacheLayout::Dists,
            mirror.site(),
            Path::new("sid_main_binary-amd64_Packages.gz"),
        );
        let touch = INGEST_LEDGER.claim(&gz, 0).expect("the touch's claim");

        let reg = ChecksumRegistry::new(NonZero::new(100).expect("non-zero"), Vec::new());
        let ingested = ingest_cached_distribution(
            &reg,
            cache,
            &mirror,
            "sid",
            &[("main", "binary-amd64")],
            64 * 1024,
        )
        .await;
        drop(touch);
        assert_eq!(ingested, 1);
        assert_eq!(
            reg.lookup("restart-running.test", "debian", "hello_1.0_amd64.deb"),
            Some(deb_sha),
            "the usable sibling is ingested"
        );
    }

    #[tokio::test]
    async fn a_restart_never_overwrites_the_digests_of_a_newer_release() {
        let newer = "Sun, 20 Sep 2026 08:53:33 UTC";
        let older = "Sat, 19 Sep 2026 08:53:33 UTC";
        let newer_date = index_parser::parse_release_header(&format!("Date: {newer}\n")).date;
        let (old_sha, new_sha) = ([0x01; 32], [0x02; 32]);
        let host = "restart-superseded.test";
        let root = tempfile::tempdir().expect("tempdir");
        let cache = CachePaths::new(root.path());
        let mirror = structured_mirror(host, "debian");
        let packages = hello_packages(old_sha);
        cache_distribution(
            cache,
            &mirror,
            Some(older),
            &[("Packages", packages.as_bytes())],
        );

        // A client's update registered the newer source and its `Packages`
        // before the startup pass reached the distribution.
        let reg = ChecksumRegistry::new(NonZero::new(100).expect("non-zero"), Vec::new());
        reg.insert(host, "debian", "hello_1.0_amd64.deb", new_sha);
        assert!(reg.insert_release(host, "debian", "debian/dists/sid", newer_date, &[]));
        let ingested = ingest_cached_distribution(
            &reg,
            cache,
            &mirror,
            "sid",
            &[("main", "binary-amd64")],
            64 * 1024,
        )
        .await;
        assert_eq!(ingested, 0);
        assert_eq!(
            reg.lookup(host, "debian", "hello_1.0_amd64.deb"),
            Some(new_sha)
        );
    }

    #[tokio::test]
    async fn a_restart_cannot_rerecord_an_older_date_after_an_eviction_took_the_newer() {
        const HOST: &str = "restart-rerecord.test";
        const DIR: &str = "debian/dists/sid";
        const INDEX: &str = "debian/dists/sid/main/binary-amd64/Packages";
        let (old_sha, new_sha) = ([0x11; 32], [0x22; 32]);
        let root = tempfile::tempdir().expect("tempdir");
        let cache = CachePaths::new(root.path());
        let mirror = structured_mirror(HOST, "debian");
        cache_distribution(
            cache,
            &mirror,
            Some("Sat, 19 Sep 2026 08:53:33 UTC"),
            &[("Packages", hello_packages(old_sha).as_bytes())],
        );
        let newer =
            index_parser::parse_release_header("Date: Sun, 20 Sep 2026 08:53:33 UTC\n").date;
        let reg = Arc::new(ChecksumRegistry::new(
            NonZero::new(12).expect("non-zero"),
            Vec::new(),
        ));

        // Every `Release` slot held: the pass stops right before ingesting
        // the older cached `InRelease` it selected.
        let slots = RELEASE_INGEST_SLOTS
            .acquire_many(u32::try_from(RELEASE_INGEST_QUEUE).expect("small queue"))
            .await
            .expect("the ingest slots are never closed");
        let distribution = tokio::spawn({
            let (reg, root, mirror) = (Arc::clone(&reg), root.path().to_owned(), mirror.clone());
            async move {
                ingest_cached_distribution(
                    &reg,
                    CachePaths::new(&root),
                    &mirror,
                    "sid",
                    &[("main", "binary-amd64")],
                    64 * 1024,
                )
                .await
            }
        });
        let release = cache.entry_file(
            CacheLayout::Dists,
            mirror.site(),
            Path::new("sid_InRelease"),
        );
        tokio::time::timeout(std::time::Duration::from_secs(10), async {
            // A refused probe claim changes nothing; a granted one is
            // dropped at once, before the pass can run again.
            while INGEST_LEDGER.claim(&release, 0).err() != Some(Unclaimed::Running) {
                tokio::time::sleep(std::time::Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("the pass waits for a Release slot");

        // A client's update commits the newer `Release` (apt fetched it, not
        // `InRelease`), registers it and its `Packages`,
        {
            use sha2::Digest as _;
            let newer_packages = hello_packages(new_sha);
            let path =
                cache.entry_file(CacheLayout::Dists, mirror.site(), Path::new("sid_Release"));
            std::fs::write(
                path,
                format!(
                    "Origin: Test\nDate: Sun, 20 Sep 2026 08:53:33 UTC\nSHA256:\n {} {} main/binary-amd64/Packages\n",
                    index_parser::hex_encode(&sha2::Sha256::digest(&newer_packages)),
                    newer_packages.len(),
                ),
            )
            .expect("write");
        }
        assert!(reg.insert_release(HOST, "debian", DIR, newer, &[Slot::for_key(INDEX, [2; 32])]));
        reg.insert(HOST, "debian", "hello_1.0_amd64.deb", new_sha);
        reg.insert(HOST, "debian", "world_1.0_amd64.deb", [0x33; 32]);
        // other mirrors' digests evict the scope whole, dates included,
        for n in 0..10 {
            reg.insert(
                &format!("a{n}.test"),
                "debian",
                "other_1.0_amd64.deb",
                [3; 32],
            );
        }
        assert!(!reg.has_scope(HOST, "debian"));
        // and a later ingest of the newer `Packages` registers it again.
        reg.insert(HOST, "debian", "hello_1.0_amd64.deb", new_sha);

        // The pass's own `Release` ingest now records the older date again;
        // its restart then selects the newer cached `Release`, whose
        // `Packages` is not cached.
        drop(slots);
        let restored = distribution.await.expect("the pass");
        assert_eq!(restored, 0);
        assert_eq!(
            reg.lookup(HOST, "debian", "hello_1.0_amd64.deb"),
            Some(new_sha)
        );
    }

    #[tokio::test]
    async fn a_restart_restores_an_index_a_newer_release_lists_unchanged() {
        const HOST: &str = "restart-unchanged.test";
        let deb_sha = [0x5a; 32];
        let packages = hello_packages(deb_sha);
        let root = tempfile::tempdir().expect("tempdir");
        let cache = CachePaths::new(root.path());
        let mirror = structured_mirror(HOST, "debian");
        cache_distribution(
            cache,
            &mirror,
            Some("Sat, 19 Sep 2026 08:53:33 UTC"),
            &[("Packages", packages.as_bytes())],
        );
        let reg = Arc::new(ChecksumRegistry::new(
            NonZero::new(100).expect("non-zero"),
            Vec::new(),
        ));
        let slots = RELEASE_INGEST_SLOTS
            .acquire_many(u32::try_from(RELEASE_INGEST_QUEUE).expect("small queue"))
            .await
            .expect("the ingest slots are never closed");
        let distribution = tokio::spawn({
            let (reg, root, mirror) = (Arc::clone(&reg), root.path().to_owned(), mirror.clone());
            async move {
                ingest_cached_distribution(
                    &reg,
                    CachePaths::new(&root),
                    &mirror,
                    "sid",
                    &[("main", "binary-amd64")],
                    64 * 1024,
                )
                .await
            }
        });
        let release = cache.entry_file(
            CacheLayout::Dists,
            mirror.site(),
            Path::new("sid_InRelease"),
        );
        tokio::time::timeout(std::time::Duration::from_secs(10), async {
            while INGEST_LEDGER.claim(&release, 0).err() != Some(Unclaimed::Running) {
                tokio::time::sleep(std::time::Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("the pass waits for a Release slot");

        // A client's update commits a newer `InRelease` listing the same
        // `Packages`, which apt therefore does not fetch again.
        cache_distribution(
            cache,
            &mirror,
            Some("Sun, 20 Sep 2026 08:53:33 UTC"),
            &[("Packages", packages.as_bytes())],
        );
        INGEST_LEDGER.invalidate(&release);
        drop(slots);

        let restored = distribution.await.expect("the pass");
        assert_eq!(restored, 1);
        assert_eq!(
            reg.lookup(HOST, "debian", "hello_1.0_amd64.deb"),
            Some(deb_sha)
        );
    }

    #[tokio::test]
    async fn a_restart_restores_a_cache_only_a_permitted_alias_reaches() {
        use crate::config::{Alias, ConfigDomainName, WireHost};
        use crate::database::OriginRow;
        use crate::deb_mirror::OriginFields;

        let (_dir, database) = Database::temp().await;
        let mirror_id = database.insert_mirror_host("common.test", "debian").await;
        database
            .batch_upsert_origins(&[OriginRow {
                mirror_id,
                fields: OriginFields {
                    distribution: "sid".to_owned(),
                    component: "main".to_owned(),
                    architecture: "binary-amd64".to_owned(),
                },
                create: true,
            }])
            .await
            .expect("origin row");
        let origins = database.get_origins().await.expect("origins");
        let now = coarsetime::Clock::now_since_epoch().into();

        let client = |name: &str| WireHost::new(name).expect("valid host");
        let mut config = Config::default();
        config.allowed_mirrors = vec![ConfigDomainName::new("member.test").expect("valid host")];
        assert!(restorable_distributions(&origins, &config, now).is_empty());
        config.aliases = vec![Alias {
            main: client("common.test").into_cache_host(),
            aliases: vec![client("member.test")],
            remap: false,
        }];
        let distributions = restorable_distributions(&origins, &config, now);
        let mirror = structured_mirror("common.test", "debian");
        assert_eq!(
            distributions.get(&(mirror, "sid")).map(Vec::as_slice),
            Some(&[("main", "binary-amd64")][..])
        );
    }

    #[tokio::test]
    async fn a_restart_tries_a_sibling_when_eviction_drops_the_restored_digests() {
        let host = "restart-evicted.test";
        let root = tempfile::tempdir().expect("tempdir");
        let cache = CachePaths::new(root.path());
        let mirror = structured_mirror(host, "debian");
        let packages = format!(
            "{}\n{}",
            hello_packages([0x5a; 32]),
            hello_packages([0x6b; 32]).replace("hello", "world"),
        );
        let gz = gzip(packages.as_bytes());
        cache_distribution(
            cache,
            &mirror,
            None,
            &[("Packages", packages.as_bytes()), ("Packages.gz", &gz)],
        );
        // Six other mirrors' digests: the Release's two `Packages` keys fit
        // the cap of 8, its first `Packages` file's two do not, and the
        // eviction takes three of the largest scope's oldest entries -- its
        // `Release` keys and `hello` -- leaving `world` and the dates.
        let reg = ChecksumRegistry::new(NonZero::new(8).expect("non-zero"), Vec::new());
        for n in 0..6 {
            reg.insert(
                &format!("o{n}.test"),
                "debian",
                "other_1.0_amd64.deb",
                [3; 32],
            );
        }
        let ingested = ingest_cached_distribution(
            &reg,
            cache,
            &mirror,
            "sid",
            &[("main", "binary-amd64")],
            64 * 1024,
        )
        .await;
        assert_eq!(ingested, 1);
        assert_eq!(
            reg.lookup(host, "debian", "hello_1.0_amd64.deb"),
            Some([0x5a; 32]),
            "the gzip sibling re-registers what the eviction dropped"
        );
    }
}
