//! Cleanup order and retention periods for a single mirror.

use std::time::Duration;

use crate::cache_layout::CacheLayout;
use crate::cache_paths::{CachePath, CachePaths};
use crate::config::Config;
use crate::database::MirrorEntry;
use crate::deb_mirror::MirrorKind;

/// Grace period for unreferenced cached deb files. Apt updates that bypass
/// the proxy register their origin lazily; this delay prevents a freshly
/// cached file from being wiped before its origin row is observed.
pub(super) const UNREFERENCED_KEEP_SPAN: Duration = Duration::from_hours(3 * 24);

/// Retention span for volatile index metadata (`Release`/`InRelease`/`Packages*`
/// /...). These are refreshed while a distribution is in use (replaced on an
/// upstream change, mtime-touched on an unchanged revalidation), so aging
/// past this span marks the distribution as retired. While a retired dist's
/// `Release` lingers, by-hash cleanup keeps every digest it lists pinned.
/// Cached pdiff patches in `dists/` age out after [`PDIFF_KEEP_SPAN`] instead.
const METADATA_KEEP_SPAN: Duration = Duration::from_hours(90 * 24);

/// Retention span for a cached pdiff patch in a structured `dists/`
/// directory. A patch never changes under its name and is never
/// mtime-touched, so the span counts from its download. dak re-mints patch
/// names every run (~6 h) and deletes them after ~18 h, so two days keep
/// every patch through its upstream lifetime with margin while bounding the
/// disk the dead ones take. Carried as the structured `dists/`
/// [`MetadataUnit`]'s `pdiff_span`; the flat unit carries none.
const PDIFF_KEEP_SPAN: Duration = Duration::from_hours(2 * 24);

/// Age threshold for a `.partial` scratch file.
///
/// One day: a kept partial only pays off for a client retrying soon, while
/// every failed download leaves one behind that an unreliable (or hostile)
/// upstream can make as large as `max_object_size` -- disk usage that also
/// counts against the quota until it is reaped.
const PARTIALS_KEEP_SPAN: Duration = Duration::from_hours(24);

/// One tree to clean. Failure of one unit leaves the others independent.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum CleanupUnit {
    Partials(PartialsUnit),
    Packages(PackageTree),
    Metadata(MetadataUnit),
    ByHash(ByHashUnit),
}

impl CleanupUnit {
    /// A structured row can also own flat files. Use the same keys as the
    /// serve path for each tree. Scratch files have no metadata keys.
    pub(super) const fn mirror_kind(&self) -> Option<MirrorKind> {
        let layout = match self {
            Self::Partials(_) => return None,
            Self::Packages(tree) => tree.layout(),
            Self::Metadata(unit) => unit.layout,
            Self::ByHash(unit) => unit.layout,
        };
        Some(layout.mirror_kind())
    }
}

/// A structured pool holds packages by basename. A flat tree holds them
/// by relative path, excluding subtrees owned by nested mirrors.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct PackageTree {
    pub root: CachePath,
    pub walk: Walk,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Walk {
    Shallow,
    Recursive { boundaries: Vec<String> },
}

impl PackageTree {
    pub(super) const fn layout(&self) -> CacheLayout {
        match self.walk {
            Walk::Shallow => CacheLayout::StructuredPool,
            Walk::Recursive { .. } => CacheLayout::Flat,
        }
    }
}

/// Use the on-disk `Release` files for this layout. A covered algorithm
/// lets cleanup remove unreferenced files after [`UNREFERENCED_KEEP_SPAN`].
/// Files without coverage age out at `backstop`.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct ByHashUnit {
    pub layout: CacheLayout,
    pub root: CachePath,
    pub backstop: Duration,
}

impl ByHashUnit {
    /// The layout whose entry directory holds the `Release` files that
    /// reference this tree: the root of the same site's `Metadata` unit.
    pub(super) fn release_layout(&self) -> CacheLayout {
        if self.layout.is_flat() {
            CacheLayout::Flat
        } else {
            CacheLayout::Dists
        }
    }
}

/// A pure age sweep of `root`.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct MetadataUnit {
    pub layout: CacheLayout,
    pub root: CachePath,
    pub span: Duration,
    /// The shorter span for a cached pdiff patch, if this tree can hold
    /// one: the structured `dists/` tree does, the flat tree does not (no
    /// flat patch is cached, and a flat file may carry such a name).
    pub pdiff_span: Option<Duration>,
}

impl MetadataUnit {
    pub(super) fn new(layout: CacheLayout, root: CachePath) -> Self {
        Self {
            layout,
            root,
            span: METADATA_KEEP_SPAN,
            pdiff_span: (layout == CacheLayout::Dists).then_some(PDIFF_KEEP_SPAN),
        }
    }
}

/// A pure age reap of one `tmp/` directory. Carries no [`CacheLayout`]:
/// `tmp/` scratch files never enter the metadata store.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct PartialsUnit {
    pub root: CachePath,
    pub span: Duration,
}

/// Run metadata before by-hash so a retired Release unpins its digests
/// this cycle. Only structured rows have a structured pool and dists tree.
/// Both kinds can have flat files and both scratch directories.
///
/// Only package cleanup fetches indexes. Leave those trees untouched when
/// the mirror is no longer permitted.
pub(super) fn classify_mirror(
    entry: &MirrorEntry,
    nested: Vec<String>,
    config: &Config,
    permitted: bool,
) -> Vec<CleanupUnit> {
    let paths = CachePaths::new(&config.cache_directory);
    let site = entry.site();
    let structured = entry.kind() == MirrorKind::Structured;
    let mut units = Vec::with_capacity(8);

    for layout in [CacheLayout::StructuredPool, CacheLayout::Flat] {
        units.push(CleanupUnit::Partials(PartialsUnit {
            root: paths.tmp_dir(layout, site),
            span: PARTIALS_KEEP_SPAN,
        }));
    }

    if permitted {
        if structured {
            units.push(CleanupUnit::Packages(PackageTree {
                root: paths.entry_dir(CacheLayout::StructuredPool, site),
                walk: Walk::Shallow,
            }));
        }
        units.push(CleanupUnit::Packages(PackageTree {
            root: paths.entry_dir(CacheLayout::Flat, site),
            walk: Walk::Recursive { boundaries: nested },
        }));
    }

    for layout in [CacheLayout::Dists, CacheLayout::Flat] {
        if structured || layout.is_flat() {
            units.push(CleanupUnit::Metadata(MetadataUnit::new(
                layout,
                paths.entry_dir(layout, site),
            )));
        }
    }

    let backstop = Duration::from_secs(24 * 60 * 60 * config.byhash_retention_days.get());
    for layout in [CacheLayout::DistsByHash, CacheLayout::FlatByHash] {
        if structured || layout.is_flat() {
            units.push(CleanupUnit::ByHash(ByHashUnit {
                layout,
                root: paths.entry_dir(layout, site),
                backstop,
            }));
        }
    }

    units
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ClientHost;

    fn units(kind: MirrorKind, permitted: bool) -> Vec<CleanupUnit> {
        let entry = MirrorEntry::new_for_test(
            ClientHost::new("deb.debian.org").expect("valid host"),
            None,
            "debian".to_owned(),
            kind,
        );
        let mut config = Config::default();
        config.cache_directory = "/cache".into();
        classify_mirror(
            &entry,
            vec!["debian/security".to_owned()],
            &config,
            permitted,
        )
    }

    #[test]
    fn structured_row_cleans_both_layouts_in_order() {
        let backstop =
            Duration::from_secs(24 * 60 * 60 * Config::default().byhash_retention_days.get());
        let units = units(MirrorKind::Structured, true);
        for unit in &units {
            let CleanupUnit::ByHash(by_hash) = unit else {
                continue;
            };
            let has_metadata = units.iter().any(|entry| {
                matches!(entry, CleanupUnit::Metadata(metadata)
                    if metadata.layout == by_hash.release_layout()
                        && metadata.root.join("by-hash") == by_hash.root)
            });
            assert!(
                has_metadata,
                "missing Release directory for {}",
                by_hash.root
            );
        }

        let (structured, flat) = (Some(MirrorKind::Structured), Some(MirrorKind::Flat));
        assert_eq!(
            units
                .iter()
                .map(CleanupUnit::mirror_kind)
                .collect::<Vec<_>>(),
            [
                None, None, structured, flat, structured, flat, structured, flat
            ]
        );

        // The roots are spelled out rather than derived so this test pins the
        // on-disk positions themselves.
        assert_eq!(
            units,
            vec![
                CleanupUnit::Partials(PartialsUnit {
                    root: CachePath::from("/cache/deb.debian.org/debian/tmp"),
                    span: PARTIALS_KEEP_SPAN,
                }),
                CleanupUnit::Partials(PartialsUnit {
                    root: CachePath::from("/cache/deb.debian.org/flat/debian/tmp"),
                    span: PARTIALS_KEEP_SPAN,
                }),
                CleanupUnit::Packages(PackageTree {
                    root: CachePath::from("/cache/deb.debian.org/debian"),
                    walk: Walk::Shallow,
                }),
                CleanupUnit::Packages(PackageTree {
                    root: CachePath::from("/cache/deb.debian.org/flat/debian"),
                    walk: Walk::Recursive {
                        boundaries: vec!["debian/security".to_owned()],
                    },
                }),
                CleanupUnit::Metadata(MetadataUnit {
                    layout: CacheLayout::Dists,
                    root: CachePath::from("/cache/deb.debian.org/debian/dists"),
                    span: METADATA_KEEP_SPAN,
                    pdiff_span: Some(Duration::from_hours(48)),
                }),
                CleanupUnit::Metadata(MetadataUnit {
                    layout: CacheLayout::Flat,
                    root: CachePath::from("/cache/deb.debian.org/flat/debian"),
                    span: METADATA_KEEP_SPAN,
                    pdiff_span: None,
                }),
                CleanupUnit::ByHash(ByHashUnit {
                    layout: CacheLayout::DistsByHash,
                    root: CachePath::from("/cache/deb.debian.org/debian/dists/by-hash"),
                    backstop,
                }),
                CleanupUnit::ByHash(ByHashUnit {
                    layout: CacheLayout::FlatByHash,
                    root: CachePath::from("/cache/deb.debian.org/flat/debian/by-hash"),
                    backstop,
                }),
            ]
        );
    }

    #[test]
    fn flat_row_only_skips_the_structured_cache_trees() {
        let mut expected = units(MirrorKind::Structured, true);
        expected.retain(|unit| unit.mirror_kind() != Some(MirrorKind::Structured));
        assert_eq!(units(MirrorKind::Flat, true), expected);
    }

    #[test]
    fn disallowed_mirrors_still_get_local_cleanup() {
        for kind in [MirrorKind::Structured, MirrorKind::Flat] {
            let mut expected = units(kind, true);
            expected.retain(|unit| !matches!(unit, CleanupUnit::Packages(_)));
            assert_eq!(units(kind, false), expected);
        }
    }
}
