//! One-time cache-directory preparation, run from `main` before the tokio
//! runtime starts.
//!
//! The returned lock must be held for the process lifetime; dropping it early
//! would admit a second instance onto the same cache.

use std::fs::TryLockError;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use tracing::{debug, error, info, warn};
use xattr::FileExt as _;

use crate::{
    cache_paths::CachePaths, error::ErrorReport, fs_open::nofollow_options, global_config,
    xattr_helpers::disable_xattr_support,
};

/// `Display` renders this error only; the underlying cause hangs off
/// [`std::error::Error::source`], so log it via [`crate::error::ErrorReport`].
#[derive(Debug, thiserror::Error)]
pub(crate) enum SetupError {
    #[error("Failed to {action} `{}`", path.display())]
    Io {
        action: &'static str,
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("Cache directory `{}` is not a directory", .0.display())]
    NotADirectory(PathBuf),
    #[error("No file modification timestamp (mtime) support")]
    NoMtimeSupport(#[source] std::io::Error),
    #[error(
        "Cache directory `{}` is already in use by another apt-cacher-rs instance{holder}",
        path.display()
    )]
    LockInUse { path: PathBuf, holder: String },
}

impl SetupError {
    fn io(action: &'static str, path: &Path) -> impl FnOnce(std::io::Error) -> Self {
        move |source| Self::Io {
            action,
            path: path.to_path_buf(),
            source,
        }
    }
}

/// Instance lock file at the cache-directory root. It persists for the
/// process lifetime, so the cache scan has to skip it.
pub(crate) const LOCK_FILENAME: &str = ".apt-cacher-rs.lock";

/// Exclusive `flock(2)` on the cache directory's [`LOCK_FILENAME`]. The lock
/// belongs to the open file and is released when it closes, so dropping
/// this value unlocks.
#[derive(Debug)]
#[must_use = "dropping the lock admits a second instance onto the cache"]
pub(crate) struct CacheDirLock {
    _file: std::fs::File,
}

/// A second instance sharing the cache would purge `.apt-cacher-rs.tmp/`
/// under live downloads, double-count the quota, and run cleanup against
/// files the other is serving.
fn lock_cache_dir(cache_path: &Path) -> Result<CacheDirLock, SetupError> {
    let lock_path = cache_path.join(LOCK_FILENAME);
    let mut file = nofollow_options()
        .read(true)
        .write(true)
        .create(true)
        .open(&lock_path)
        .map_err(SetupError::io("open lock file", &lock_path))?;
    match file.try_lock() {
        Ok(()) => {
            // Best-effort PID stamp for operator diagnostics.
            let stamp = file
                .set_len(0)
                .and_then(|()| writeln!(&file, "{}", std::process::id()));
            if let Err(err) = stamp {
                debug!(
                    "Failed to stamp the PID into lock file `{}`; continuing without it:  {}",
                    lock_path.display(),
                    ErrorReport(&err)
                );
            }
            Ok(CacheDirLock { _file: file })
        }
        Err(TryLockError::WouldBlock) => {
            use std::io::Read as _;
            let mut buf = [0u8; 32];
            let holder = file
                .read(&mut buf)
                .ok()
                .and_then(|n| std::str::from_utf8(&buf[..n]).ok())
                .and_then(|content| content.trim().parse::<u32>().ok())
                .map_or_else(String::new, |pid| format!(" (process {pid})"));
            Err(SetupError::LockInUse {
                path: cache_path.to_path_buf(),
                holder,
            })
        }
        Err(TryLockError::Error(err)) => Err(SetupError::io("lock", &lock_path)(err)),
    }
}

/// Returns the number of removed entries.
fn remove_dir_contents(path: &Path) -> Result<usize, SetupError> {
    let mut removed = 0usize;
    for entry in std::fs::read_dir(path).map_err(SetupError::io("read directory", path))? {
        let entry_path = entry
            .map_err(SetupError::io("read directory", path))?
            .path();
        let file_type = std::fs::symlink_metadata(&entry_path)
            .map_err(SetupError::io("stat entry", &entry_path))?
            .file_type();

        if file_type.is_dir() {
            debug!("Removing directory `{}`", entry_path.display());
            std::fs::remove_dir_all(&entry_path)
                .map_err(SetupError::io("remove directory", &entry_path))?;
        } else if file_type.is_symlink() {
            debug!("Removing symlink `{}`", entry_path.display());
            std::fs::remove_file(&entry_path)
                .map_err(SetupError::io("remove symlink", &entry_path))?;
        } else {
            debug!("Removing file `{}`", entry_path.display());
            std::fs::remove_file(&entry_path)
                .map_err(SetupError::io("remove file", &entry_path))?;
        }
        removed = removed.saturating_add(1);
    }
    Ok(removed)
}

pub(crate) fn task_setup() -> Result<CacheDirLock, SetupError> {
    prepare_cache_dir(&global_config().cache_directory)
}

fn prepare_cache_dir(cache_path: &Path) -> Result<CacheDirLock, SetupError> {
    std::fs::create_dir_all(cache_path).map_err(SetupError::io("create directory", cache_path))?;

    let mdata =
        std::fs::metadata(cache_path).map_err(SetupError::io("inspect directory", cache_path))?;
    if !mdata.file_type().is_dir() {
        return Err(SetupError::NotADirectory(cache_path.to_path_buf()));
    }

    // Locked before anything below mutates the cache (the xattr probe write,
    // the `.apt-cacher-rs.tmp/` purge — destructive to a live instance's partial downloads).
    let cache_lock = lock_cache_dir(cache_path)?;
    mdata.modified().map_err(SetupError::NoMtimeSupport)?;
    if let Err(err) = mdata.created() {
        warn!(
            "No file creation timestamp (btime) support on `{}`; volatile index files cannot have their freshness window refreshed and are revalidated upstream more often:  {}",
            cache_path.display(),
            ErrorReport(&err)
        );
    }

    {
        // Probe the namespace the runtime uses (`user.apt_cacher_rs.*`): a
        // filesystem or LSM policy may allow generic `user.*` but restrict
        // custom prefixes. Raw `xattr::FileExt` calls on purpose: the typed
        // `xattr_helpers` layer short-circuits on the very `XATTR_SUPPORTED`
        // flag this probe decides.
        const XATTR_PROBE: &str = "user.apt_cacher_rs.probe";
        const XATTR_PROBE_VALUE: &[u8] = b"probe";

        let xattr_probe_path = cache_path.join(".xattr_probe");

        let xattr_probe_file = nofollow_options()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&xattr_probe_path)
            .map_err(SetupError::io(
                "create extended attribute probe file",
                &xattr_probe_path,
            ))?;

        let xattr_result = xattr_probe_file
            .set_xattr(XATTR_PROBE, XATTR_PROBE_VALUE)
            .and_then(|()| xattr_probe_file.get_xattr(XATTR_PROBE))
            .and_then(|val| xattr_probe_file.remove_xattr(XATTR_PROBE).map(|()| val));
        drop(xattr_probe_file);
        if let Err(err) = std::fs::remove_file(&xattr_probe_path) {
            error!(
                "Failed to remove extended attribute probe file `{}`; leaving it in the cache directory:  {}",
                xattr_probe_path.display(),
                ErrorReport(&err)
            );
        }
        match xattr_result {
            Ok(val) if val.as_deref() == Some(XATTR_PROBE_VALUE) => {
                debug!("Extended attribute support verified, ETags available");
            }
            Ok(val) => {
                warn!(
                    "Failed to verify extended attribute support on `{}` (got {val:?}, expected `probe`); disabling ETag/Last-Modified revalidation and cleanup checksum memoization",
                    xattr_probe_path.display()
                );
                disable_xattr_support();
            }
            Err(err) => {
                warn!(
                    "No extended file attribute support on `{}`; disabling ETag/Last-Modified revalidation and cleanup checksum memoization (mount the cache filesystem with user_xattr support):  {}",
                    cache_path.display(),
                    ErrorReport(&err)
                );
                disable_xattr_support();
            }
        }
    }

    let cache_tmp_path = CachePaths::new(cache_path).scratch_dir();

    std::fs::create_dir_all(&cache_tmp_path)
        .map_err(SetupError::io("create directory", &cache_tmp_path))?;

    // Leftovers are partial downloads of a previous run that never committed.
    let purged = remove_dir_contents(&cache_tmp_path)?;
    if purged > 0 {
        info!(
            "Purged {purged} leftover entries from `{}`",
            cache_tmp_path.display()
        );
    }

    // Read after `main` exported its default, so this is the directory
    // SQLite will actually use.
    let sqlite_tmpdir = std::env::var_os("SQLITE_TMPDIR");
    remove_legacy_scratch_dir(cache_path, sqlite_tmpdir.as_deref().map(Path::new));

    Ok(cache_lock)
}

/// Root scratch directory name up to v0.8.0, since replaced by
/// `cache_paths::SUBDIR_SCRATCH`.  Equal to `SUBDIR_TMP` by coincidence
/// only: that one names the per-mirror partials directory.
///
/// TODO: drop the cleanup a few releases after v0.9.0.
const LEGACY_SCRATCH_DIR: &str = "tmp";

/// Remove the root scratch directory a v0.8.0 instance left behind, which the
/// cache scan would otherwise report as an unregistered host on every run.
///
/// Only an empty directory is removed: `tmp` is also a valid host name, so a
/// non-empty one may hold cached files.  Runs under the instance lock before
/// any download starts, so nothing races the removal.
///
/// An operator may have pointed `SQLITE_TMPDIR` (`sqlite_tmpdir`) at the old
/// directory; it is kept then, as SQLite would otherwise lose its only
/// writable temp location on a hardened host.
fn remove_legacy_scratch_dir(cache_path: &Path, sqlite_tmpdir: Option<&Path>) {
    let path = cache_path.join(LEGACY_SCRATCH_DIR);
    if sqlite_tmpdir.is_some_and(|tmpdir| same_dir(tmpdir, &path)) {
        info!(
            "Keeping former scratch directory `{}`: SQLITE_TMPDIR points at it",
            path.display()
        );
        return;
    }
    // `rmdir(2)` never follows a symlink, it fails with `ENOTDIR` instead.
    match std::fs::remove_dir(&path) {
        Ok(()) => info!(
            "Removed empty former scratch directory `{}`",
            path.display()
        ),
        Err(err)
            if matches!(
                err.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::DirectoryNotEmpty
            ) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotADirectory => warn!(
            "Former scratch directory `{}` is not a directory; leaving it in place for manual inspection",
            path.display()
        ),
        Err(err) => warn!(
            "Failed to remove former scratch directory `{}`; leaving it in place:  {}",
            path.display(),
            ErrorReport(&err)
        ),
    }
}

/// Whether `a` resolves to the same inode as `b`, which is not followed:
/// catches a relative, symlinked or trailing-slash spelling of the path.
fn same_dir(a: &Path, b: &Path) -> bool {
    use std::os::unix::fs::MetadataExt as _;

    match (std::fs::metadata(a), std::fs::symlink_metadata(b)) {
        (Ok(a), Ok(b)) => a.dev() == b.dev() && a.ino() == b.ino(),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cache_dir_lock_excludes_second_instance() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let first = lock_cache_dir(tmp.path()).expect("first lock");
        let err = lock_cache_dir(tmp.path()).expect_err("second lock must fail");
        assert!(
            err.to_string().contains("already in use"),
            "unexpected error: {err}"
        );
        drop(first);
        let _relock = lock_cache_dir(tmp.path()).expect("relock after release");
    }

    #[test]
    fn remove_dir_contents_clears_every_entry_kind() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let root = tmp.path();
        std::fs::write(root.join("file"), b"x").expect("write file");
        std::fs::create_dir_all(root.join("dir/nested")).expect("create nested dir");
        std::fs::write(root.join("dir/nested/file"), b"x").expect("write nested file");
        std::os::unix::fs::symlink(root.join("file"), root.join("link")).expect("symlink");
        // Unlinked, never followed - and it stays removable after the
        // target above is gone, whatever order `read_dir` yields.
        std::os::unix::fs::symlink(root.join("absent"), root.join("dangling")).expect("symlink");

        assert_eq!(remove_dir_contents(root).expect("purge"), 4);
        assert_eq!(
            std::fs::read_dir(root).expect("read dir").count(),
            0,
            "the scratch directory itself is kept, its contents are not"
        );
    }

    #[test]
    fn remove_dir_contents_reports_a_missing_directory() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let err = remove_dir_contents(&tmp.path().join("absent"))
            .expect_err("a missing directory must be reported, not silently skipped");
        assert!(
            err.to_string().contains("read directory"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn legacy_scratch_dir_is_removed_only_when_empty() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let legacy = tmp.path().join(LEGACY_SCRATCH_DIR);

        // Missing: must not panic.
        remove_legacy_scratch_dir(tmp.path(), None);

        std::fs::create_dir(&legacy).expect("create legacy dir");
        remove_legacy_scratch_dir(tmp.path(), None);
        assert!(!legacy.exists(), "an empty former scratch dir is removed");

        // Possibly a host named `tmp`: its contents are never touched.
        let cached = legacy.join("debian/pool/main/f/foo/foo_1_all.deb");
        std::fs::create_dir_all(cached.parent().expect("parent")).expect("create mirror dir");
        std::fs::write(&cached, b"x").expect("write cached file");
        remove_legacy_scratch_dir(tmp.path(), None);
        assert!(cached.exists(), "a non-empty former scratch dir is kept");
    }

    #[test]
    fn legacy_scratch_dir_is_kept_as_sqlite_tmpdir() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let legacy = tmp.path().join(LEGACY_SCRATCH_DIR);
        std::fs::create_dir(&legacy).expect("create legacy dir");
        let link = tmp.path().join("link");
        std::os::unix::fs::symlink(&legacy, &link).expect("symlink");

        for spelling in [legacy.clone(), legacy.join(""), link] {
            remove_legacy_scratch_dir(tmp.path(), Some(&spelling));
            assert!(legacy.is_dir(), "kept for SQLITE_TMPDIR={spelling:?}");
        }

        remove_legacy_scratch_dir(tmp.path(), Some(&tmp.path().join("elsewhere")));
        assert!(
            !legacy.exists(),
            "an unrelated SQLITE_TMPDIR does not keep it"
        );
    }

    #[test]
    fn legacy_scratch_dir_symlink_is_not_followed() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let target = tmp.path().join("elsewhere");
        std::fs::create_dir(&target).expect("create target");
        let legacy = tmp.path().join(LEGACY_SCRATCH_DIR);
        std::os::unix::fs::symlink(&target, &legacy).expect("symlink");

        remove_legacy_scratch_dir(tmp.path(), None);
        assert!(
            legacy.symlink_metadata().is_ok(),
            "the symlink is left in place"
        );
        assert!(target.is_dir(), "the symlink target is left in place");
    }

    #[test]
    fn cache_dir_lock_stamps_pid() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let _lock = lock_cache_dir(tmp.path()).expect("lock");
        let content = std::fs::read_to_string(tmp.path().join(LOCK_FILENAME)).expect("read");
        assert_eq!(content.trim().parse::<u32>().ok(), Some(std::process::id()));
    }
}
