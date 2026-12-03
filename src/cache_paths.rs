//! Every on-disk path below the cache directory.
//!
//! [`CachePaths`] is the only code that joins the layout directory names
//! (`flat/`, `dists/`, `by-hash/`, `tmp/`) onto a cache directory.
//!
//! # Layout
//!
//! ```text
//! {root}/.apt-cacher-rs.tmp/                         scratch_dir / scratch_file
//! {root}/{host[:port]}/                              host_dir
//! {root}/{host[:port]}/{mirror_path}/                mirror_dir  = entry_dir(StructuredPool)
//! {root}/{host[:port]}/{mirror_path}/dists/          entry_dir(Dists)
//! {root}/{host[:port]}/{mirror_path}/dists/by-hash/  entry_dir(DistsByHash)
//! {root}/{host[:port]}/{mirror_path}/tmp/            tmp_dir(structured layouts)
//! {root}/{host[:port]}/flat/                         flat_root
//! {root}/{host[:port]}/flat/{mirror_path}/           entry_dir(Flat)
//! {root}/{host[:port]}/flat/{mirror_path}/by-hash/   entry_dir(FlatByHash)
//! {root}/{host[:port]}/flat/{mirror_path}/tmp/       tmp_dir(flat layouts)
//! {root}/{host[:port]}/{mirror_path}/flat/           legacy_flat_dir (pre-fix layout, probed only)
//! ```
//!
//! `{host}` is the alias-resolved cache host ([`MirrorSite`]) in its URI
//! authority form (`DomainName::format_authority`): an IPv6 host is
//! bracketed (`[2001:db8::1]:8080`), which keeps it apart from the portless
//! address ending in the same digits.  The `{mirror_path}` and leaf strings
//! are validated relative before they get here (`valid_mirrorname` /
//! `valid_filename`), which every join re-asserts.

use std::{
    num::NonZero,
    path::{Path, PathBuf},
};

use crate::{
    cache_layout::CacheLayout, config::CacheHost, global_config, log_value::LogPathExt as _,
};

// TODO: convert these to `&'static Path` constants once `Path::new` is
// stable as a `const fn` in static context (tracking issue
// https://github.com/rust-lang/rust/issues/143874).  Call sites then drop
// their `Path::new(...)` wrappers.

pub(crate) const SUBDIR_DISTS: &str = "dists";

const SUBDIR_DISTS_BYHASH: &str = "dists/by-hash";

pub(crate) const SUBDIR_FLAT: &str = "flat";

/// A mirror path starting with this collides with the host-level flat
/// layout.
pub(crate) const SUBDIR_FLAT_PREFIX: &str = "flat/";

pub(crate) const SUBDIR_FLAT_BYHASH: &str = "by-hash";

/// Per-mirror partial-download directory.  Kept partials count towards
/// quota and are reaped by `cleanup_tmp_dir`.
pub(crate) const SUBDIR_TMP: &str = "tmp";

/// Root-only volatile scratch space, disjoint from valid hostnames.
pub(crate) const SUBDIR_SCRATCH: &str = ".apt-cacher-rs.tmp";

/// Layout subdirectory names that may appear under a
/// `{cache_directory}/{host}/{mirror_path}/` directory; the startup cache
/// scan warns about anything else.  `tmp/` is not listed: `task_cache_scan`
/// handles it separately.
pub(crate) const KNOWN_MIRROR_SUBDIRS: &[&str] = &[SUBDIR_DISTS];

/// The host-level anchor a path hangs off: the mirror directory itself, or
/// the host's `flat/` sibling.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum Anchor {
    /// `{root}/{host}/{mirror_path}/`
    Structured,
    /// `{root}/{host}/flat/{mirror_path}/`
    Flat,
}

impl Anchor {
    const fn for_layout(layout: CacheLayout) -> Self {
        if layout.is_flat() {
            Self::Flat
        } else {
            Self::Structured
        }
    }

    /// The host-level segment this anchor inserts before the mirror path.
    const fn subdir(self) -> Option<&'static str> {
        match self {
            Self::Structured => None,
            Self::Flat => Some(SUBDIR_FLAT),
        }
    }
}

/// The subdirectory below the layout's anchor, `None` when the file lives
/// directly under it.
const fn layout_subdir(layout: CacheLayout) -> Option<&'static str> {
    match layout {
        CacheLayout::StructuredPool | CacheLayout::Flat => None,
        CacheLayout::Dists => Some(SUBDIR_DISTS),
        CacheLayout::DistsByHash => Some(SUBDIR_DISTS_BYHASH),
        CacheLayout::FlatByHash => Some(SUBDIR_FLAT_BYHASH),
    }
}

/// The alias-resolved identity that places a mirror on disk: the cache host
/// (an alias' `main` host when the request arrived via an alias), its port
/// and the mirror path.  Every [`CachePaths`] helper takes one, so alias
/// resolution happens once, by whoever owns the mirror, never inside a
/// join.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct MirrorSite<'a> {
    pub(crate) host: &'a CacheHost,
    pub(crate) port: Option<NonZero<u16>>,
    pub(crate) path: &'a str,
}

impl std::fmt::Display for MirrorSite<'_> {
    /// `{host[:port]}/{mirror_path}`, for log lines naming a mirror by where
    /// it is cached.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let Self { host, port, path } = self;
        host.fmt(f)?;
        if let Some(port) = port {
            write!(f, ":{port}")?;
        }
        write!(f, "/{path}")
    }
}

/// An owned filesystem path in the cache. Display is for daemon diagnostics;
/// filesystem operations use the original native path through `AsRef` or `Deref`.
#[derive(Clone, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub(crate) struct CachePath(PathBuf);

impl<T: Into<PathBuf>> From<T> for CachePath {
    fn from(path: T) -> Self {
        Self(path.into())
    }
}

impl std::borrow::Borrow<Path> for CachePath {
    fn borrow(&self) -> &Path {
        self.as_ref()
    }
}

impl AsRef<Path> for CachePath {
    fn as_ref(&self) -> &Path {
        &self.0
    }
}

impl std::ops::Deref for CachePath {
    type Target = Path;

    fn deref(&self) -> &Path {
        self.as_ref()
    }
}

impl std::fmt::Display for CachePath {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.as_ref().log_path().fmt(f)
    }
}

impl CachePath {
    pub(crate) fn set_extension(&mut self, extension: &str) -> bool {
        self.0.set_extension(extension)
    }

    #[must_use]
    pub(crate) fn join(&self, path: impl AsRef<Path>) -> Self {
        Self(self.0.join(path))
    }
}

/// Path derivation below one cache directory.
#[derive(Clone, Copy, Debug)]
pub(crate) struct CachePaths<'a> {
    root: &'a Path,
}

impl<'a> CachePaths<'a> {
    #[must_use]
    pub(crate) const fn new(root: &'a Path) -> Self {
        Self { root }
    }

    /// Paths below the daemon's configured cache directory.
    #[must_use]
    pub(crate) fn global() -> CachePaths<'static> {
        CachePaths::new(&global_config().cache_directory)
    }

    #[must_use]
    pub(crate) const fn root(self) -> &'a Path {
        self.root
    }

    /// `{root}/.apt-cacher-rs.tmp/`: scratch space for volatile downloads, which are
    /// written to a scratch file rather than a per-mirror `.partial`.
    #[must_use]
    pub(crate) fn scratch_dir(self) -> CachePath {
        self.assemble([Some(Path::new(SUBDIR_SCRATCH))])
    }

    /// `{root}/.apt-cacher-rs.tmp/{leaf}`.
    #[must_use]
    pub(crate) fn scratch_file(self, leaf: &Path) -> CachePath {
        self.assemble([Some(Path::new(SUBDIR_SCRATCH)), Some(leaf)])
    }

    /// `{root}/{host[:port]}/`: the directory holding every structured
    /// mirror of one cache host plus its `flat/` sibling.
    #[must_use]
    pub(crate) fn host_dir(self, host: &CacheHost, port: Option<NonZero<u16>>) -> CachePath {
        let host_dir = host.format_authority(port);
        self.assemble([Some(Path::new(host_dir.as_ref()))])
    }

    /// `{root}/{host[:port]}/flat/`: the host-level anchor of every flat
    /// repository served from `host`, scanned once per host.
    #[must_use]
    pub(crate) fn flat_root(self, host: &CacheHost, port: Option<NonZero<u16>>) -> CachePath {
        let host_dir = host.format_authority(port);
        self.assemble([
            Some(Path::new(host_dir.as_ref())),
            Some(Path::new(SUBDIR_FLAT)),
        ])
    }

    /// `{root}/{host[:port]}/{mirror_path}/`: the structured anchor of a
    /// mirror - where its pool lives and what `dists/` and `tmp/` hang off.
    #[must_use]
    pub(crate) fn mirror_dir(self, site: MirrorSite<'_>) -> CachePath {
        self.below_anchor(Anchor::Structured, site, None, None)
    }

    /// `{root}/{host[:port]}/{mirror_path}/flat/`: where the pre-fix layout
    /// cached a mirror's flat-repository files.  Nothing reads or writes
    /// it any more; startup probes it to warn about reclaimable space.
    #[must_use]
    pub(crate) fn legacy_flat_dir(self, site: MirrorSite<'_>) -> CachePath {
        // The legacy `flat/` sits *below* the mirror path, not at the host
        // level, so the anchor stays structured.
        self.below_anchor(Anchor::Structured, site, Some(Path::new(SUBDIR_FLAT)), None)
    }

    /// The directory a `layout`'s cache entries live in directly (see the
    /// module-level table).
    #[must_use]
    pub(crate) fn entry_dir(self, layout: CacheLayout, site: MirrorSite<'_>) -> CachePath {
        self.below_anchor(
            Anchor::for_layout(layout),
            site,
            layout_subdir(layout).map(Path::new),
            None,
        )
    }

    /// [`Self::entry_dir`] plus the `leaf` file name.
    #[must_use]
    pub(crate) fn entry_file(
        self,
        layout: CacheLayout,
        site: MirrorSite<'_>,
        leaf: &Path,
    ) -> CachePath {
        self.below_anchor(
            Anchor::for_layout(layout),
            site,
            layout_subdir(layout).map(Path::new),
            Some(leaf),
        )
    }

    /// `{anchor}/tmp/`: the per-mirror partial-download directory for a
    /// `layout`, a sibling of the layout's entries so the final `rename(2)`
    /// stays on one filesystem.
    #[must_use]
    pub(crate) fn tmp_dir(self, layout: CacheLayout, site: MirrorSite<'_>) -> CachePath {
        self.below_anchor(
            Anchor::for_layout(layout),
            site,
            Some(Path::new(SUBDIR_TMP)),
            None,
        )
    }

    /// [`Self::tmp_dir`] plus the `leaf` file name (`{cache_name}.partial`).
    #[must_use]
    pub(crate) fn partial_file(
        self,
        layout: CacheLayout,
        site: MirrorSite<'_>,
        leaf: &Path,
    ) -> CachePath {
        self.below_anchor(
            Anchor::for_layout(layout),
            site,
            Some(Path::new(SUBDIR_TMP)),
            Some(leaf),
        )
    }

    /// `{root}/{host}/{flat/?}{mirror_path}/{tail?}/{leaf?}`.
    fn below_anchor(
        self,
        anchor: Anchor,
        site: MirrorSite<'_>,
        tail: Option<&Path>,
        leaf: Option<&Path>,
    ) -> CachePath {
        let MirrorSite { host, port, path } = site;
        let host_dir = host.format_authority(port);
        self.assemble([
            Some(Path::new(host_dir.as_ref())),
            anchor.subdir().map(Path::new),
            Some(Path::new(path)),
            tail,
            leaf,
        ])
    }

    /// Join the present `parts` below the root in one pre-sized allocation:
    /// this runs once per request and once per file in the size walks, and
    /// `PathBuf` growth showed up in profiles.
    ///
    /// Every part must be relative - an absolute one would make `push`
    /// discard everything before it - and non-empty, since pushing an empty
    /// path only appends a trailing separator.
    #[expect(
        clippy::pathbuf_init_then_push,
        reason = "the auto-suggestion `.join()` allocates a fresh PathBuf per part and \
                  throws away the with_capacity sizing we want here"
    )]
    fn assemble<const N: usize>(self, parts: [Option<&Path>; N]) -> CachePath {
        let mut capacity = self.root.as_os_str().len();
        for part in parts.iter().flatten() {
            assert!(
                part.is_relative(),
                "path construction must not contain absolute components"
            );
            assert!(
                !part.as_os_str().is_empty(),
                "path construction must not contain empty components"
            );
            capacity += part.as_os_str().len() + 1;
        }

        let mut path = PathBuf::with_capacity(capacity);
        path.push(self.root);
        for part in parts.into_iter().flatten() {
            path.push(part);
        }
        CachePath(path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::WireHost;

    fn cache_host(s: &str) -> CacheHost {
        WireHost::new(s).expect("valid host").into_cache_host()
    }

    #[expect(non_snake_case, reason = "reads as the constant it stands in for")]
    fn PATHS() -> CachePaths<'static> {
        CachePaths::new(Path::new("/cache"))
    }

    #[test]
    fn structured_layouts_hang_off_the_mirror_dir() {
        let host = cache_host("deb.debian.org");
        let site = MirrorSite {
            host: &host,
            port: None,
            path: "debian",
        };
        assert_eq!(
            PATHS().mirror_dir(site),
            CachePath::from("/cache/deb.debian.org/debian")
        );
        assert_eq!(
            PATHS().entry_dir(CacheLayout::StructuredPool, site),
            CachePath::from("/cache/deb.debian.org/debian")
        );
        assert_eq!(
            PATHS().entry_file(
                CacheLayout::StructuredPool,
                site,
                Path::new("foo_1.0_amd64.deb")
            ),
            CachePath::from("/cache/deb.debian.org/debian/foo_1.0_amd64.deb")
        );
        assert_eq!(
            PATHS().entry_file(CacheLayout::Dists, site, Path::new("sid_InRelease")),
            CachePath::from("/cache/deb.debian.org/debian/dists/sid_InRelease")
        );
        assert_eq!(
            PATHS().entry_file(CacheLayout::DistsByHash, site, Path::new("4f88")),
            CachePath::from("/cache/deb.debian.org/debian/dists/by-hash/4f88")
        );
        assert_eq!(
            PATHS().tmp_dir(CacheLayout::Dists, site),
            CachePath::from("/cache/deb.debian.org/debian/tmp")
        );
        assert_eq!(
            PATHS().partial_file(
                CacheLayout::StructuredPool,
                site,
                Path::new("foo_1.0_amd64.deb.partial")
            ),
            CachePath::from("/cache/deb.debian.org/debian/tmp/foo_1.0_amd64.deb.partial")
        );
        assert_eq!(
            PATHS().legacy_flat_dir(site),
            CachePath::from("/cache/deb.debian.org/debian/flat")
        );
    }

    #[test]
    fn flat_layouts_hang_off_the_host_flat_root_with_port() {
        let host = cache_host("apt.example.org");
        let port = NonZero::new(8080);
        let site = MirrorSite {
            host: &host,
            port,
            path: "apt/amd64",
        };
        assert_eq!(
            PATHS().host_dir(&host, port),
            CachePath::from("/cache/apt.example.org:8080")
        );
        assert_eq!(
            PATHS().flat_root(&host, port),
            CachePath::from("/cache/apt.example.org:8080/flat")
        );
        assert_eq!(
            PATHS().entry_dir(CacheLayout::Flat, site),
            CachePath::from("/cache/apt.example.org:8080/flat/apt/amd64")
        );
        assert_eq!(
            PATHS().entry_file(CacheLayout::Flat, site, Path::new("twilio_5.0.0_amd64.deb")),
            CachePath::from("/cache/apt.example.org:8080/flat/apt/amd64/twilio_5.0.0_amd64.deb")
        );
        assert_eq!(
            PATHS().entry_file(CacheLayout::FlatByHash, site, Path::new("4f88")),
            CachePath::from("/cache/apt.example.org:8080/flat/apt/amd64/by-hash/4f88")
        );
        assert_eq!(
            PATHS().tmp_dir(CacheLayout::FlatByHash, site),
            CachePath::from("/cache/apt.example.org:8080/flat/apt/amd64/tmp")
        );
        assert_eq!(
            PATHS().partial_file(CacheLayout::Flat, site, Path::new("x.deb.partial")),
            CachePath::from("/cache/apt.example.org:8080/flat/apt/amd64/tmp/x.deb.partial")
        );
        // The structured anchor of the same site ignores the flat root.
        assert_eq!(
            PATHS().mirror_dir(site),
            CachePath::from("/cache/apt.example.org:8080/apt/amd64")
        );
    }

    #[test]
    fn cache_paths_display_quoted_and_preserve_native_filename_bytes() {
        use std::{ffi::OsStr, os::unix::ffi::OsStrExt as _};
        let leaf = OsStr::from_bytes(b"a file-\xff");
        let path = PATHS().scratch_file(Path::new(leaf));
        assert_eq!(path.file_name(), Some(leaf));
        assert_eq!(
            format!("{path}"),
            "`/cache/.apt-cacher-rs.tmp/a file-\u{fffd}`"
        );
    }

    #[test]
    fn scratch_paths_live_directly_under_the_root() {
        assert!(
            WireHost::new(SUBDIR_SCRATCH).is_err(),
            "scratch must be disjoint from valid hosts and alias targets"
        );
        assert_eq!(
            PATHS().scratch_dir(),
            CachePath::from("/cache/.apt-cacher-rs.tmp")
        );
        assert_eq!(
            PATHS().scratch_file(Path::new("sid_InRelease")),
            CachePath::from("/cache/.apt-cacher-rs.tmp/sid_InRelease")
        );
        assert_eq!(PATHS().root(), Path::new("/cache"));
    }

    #[test]
    fn every_entry_dir_is_the_flat_root_or_mirror_dir_the_scan_walks() {
        // The startup scan walks `mirror_dir` (descending into `dists/`)
        // and `flat_root` (descending into every URL dir); each layout's
        // entry directory must be inside one of those two trees, or the scan
        // never counts what the serve path writes.
        let host = cache_host("deb.debian.org");
        let site = MirrorSite {
            host: &host,
            port: None,
            path: "debian/security",
        };
        let mirror_dir = PATHS().mirror_dir(site);
        let flat_root = PATHS().flat_root(&host, None);
        for layout in [
            CacheLayout::StructuredPool,
            CacheLayout::Dists,
            CacheLayout::DistsByHash,
        ] {
            assert!(
                PATHS().entry_dir(layout, site).starts_with(&mirror_dir),
                "{layout:?} is below the mirror dir"
            );
        }
        for layout in [CacheLayout::Flat, CacheLayout::FlatByHash] {
            assert!(
                PATHS().entry_dir(layout, site).starts_with(&flat_root),
                "{layout:?} is below the flat root"
            );
        }
        assert_eq!(
            PATHS().entry_dir(CacheLayout::Flat, site),
            flat_root.join("debian/security")
        );
    }

    #[test]
    fn root_with_trailing_separator_does_not_double_it() {
        let host = cache_host("deb.debian.org");
        let paths = CachePaths::new(Path::new("/cache/"));
        assert_eq!(
            paths.host_dir(&host, None),
            CachePath::from("/cache/deb.debian.org")
        );
    }

    #[test]
    fn mirror_site_displays_as_host_dir_and_path() {
        let host = cache_host("deb.debian.org");
        assert_eq!(
            MirrorSite {
                host: &host,
                port: NonZero::new(3142),
                path: "debian",
            }
            .to_string(),
            "deb.debian.org:3142/debian"
        );
        assert_eq!(
            MirrorSite {
                host: &host,
                port: None,
                path: "debian",
            }
            .to_string(),
            "deb.debian.org/debian"
        );
    }

    /// An IPv6 host directory is the URI authority form. The bare address
    /// followed by `:port` would name `(2001:db8::1, 8080)` and the portless
    /// `2001:db8::1:8080` alike, merging two mirrors' trees (and the scan's
    /// buckets, so cleanup would reconcile each against the other's index).
    #[test]
    fn an_ipv6_host_dir_is_bracketed_and_never_collides() {
        let host = cache_host("2001:db8::1");
        let site = MirrorSite {
            host: &host,
            port: NonZero::new(8080),
            path: "debian",
        };
        assert_eq!(
            PATHS().host_dir(&host, None),
            CachePath::from("/cache/[2001:db8::1]")
        );
        assert_eq!(
            PATHS().mirror_dir(site),
            CachePath::from("/cache/[2001:db8::1]:8080/debian")
        );
        assert_eq!(
            PATHS().flat_root(&host, NonZero::new(8080)),
            CachePath::from("/cache/[2001:db8::1]:8080/flat")
        );
        assert_eq!(site.to_string(), "[2001:db8::1]:8080/debian");

        let longer = cache_host("2001:db8::1:8080");
        assert_ne!(
            PATHS().host_dir(&host, NonZero::new(8080)),
            PATHS().host_dir(&longer, None),
            "a port and an address ending in the same digits share no directory"
        );
        assert_eq!(
            PATHS().host_dir(&longer, None),
            CachePath::from("/cache/[2001:db8::1:8080]")
        );
    }

    #[test]
    #[should_panic(expected = "absolute components")]
    fn absolute_leaf_is_refused() {
        let host = cache_host("deb.debian.org");
        let site = MirrorSite {
            host: &host,
            port: None,
            path: "debian",
        };
        drop(PATHS().entry_file(CacheLayout::StructuredPool, site, Path::new("/etc/passwd")));
    }
}
