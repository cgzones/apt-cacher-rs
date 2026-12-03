//! One-time cache-directory preparation, run from `main` before the tokio
//! runtime starts.
//!
//! The returned lock must be held for the process lifetime; dropping it early
//! would admit a second instance onto the same cache.

use std::fs::TryLockError;
use std::io::Write as _;
use std::path::{Component, Path, PathBuf};

use hashbrown::HashSet;
use nix::{NixPath as _, errno::Errno, libc};
use tracing::{debug, error, info, warn};
use xattr::FileExt as _;

use crate::{
    cache_layout::CacheLayout,
    cache_paths::{CachePath, CachePaths},
    database::MirrorEntry,
    deb_mirror::MirrorKind,
    error::ErrorReport,
    fs_open::{NoFollowOptions, is_non_regular_errno, nofollow_nonblock_options},
    global_config,
    log_value::LogPathExt as _,
    metrics,
    xattr_helpers::disable_xattr_support,
};

/// `Display` renders this error only; the underlying cause hangs off
/// [`std::error::Error::source`], so log it via [`crate::error::ErrorReport`].
#[derive(Debug, thiserror::Error)]
pub(crate) enum SetupError {
    #[error("Failed to {action} {path}")]
    Io {
        action: &'static str,
        path: CachePath,
        source: std::io::Error,
    },
    #[error("Cache directory {0} is not a directory")]
    NotADirectory(CachePath),
    #[error(
        "{option} {path} is inside cache scratch directory {scratch}, which is cleared at startup. Choose a path outside it"
    )]
    PersistentPathInScratch {
        option: &'static str,
        path: CachePath,
        scratch: CachePath,
    },
    #[error("{0} is not a regular file; remove it and start the daemon again")]
    NotARegularFile(CachePath),
    #[error(
        "Scratch directory {0} is not a directory (a symlink is not followed); remove it and start the daemon again"
    )]
    ScratchNotADirectory(CachePath),
    #[error("No file modification timestamp (mtime) support")]
    NoMtimeSupport(#[source] std::io::Error),
    #[error("Cache directory {path} is already in use by another apt-cacher-rs instance{holder}")]
    LockInUse { path: CachePath, holder: String },
}

impl SetupError {
    fn io(action: &'static str, path: &Path) -> impl FnOnce(std::io::Error) -> Self {
        move |source| Self::Io {
            action,
            path: path.into(),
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

/// Open one of the daemon's own files in the cache directory, refusing anything
/// but a regular file. `options` carry `O_NONBLOCK`: a FIFO at the path would
/// otherwise block startup in the open or a later read.
fn open_regular(
    options: &NoFollowOptions,
    action: &'static str,
    path: &Path,
) -> Result<std::fs::File, SetupError> {
    let file = options.open(path).map_err(|err| {
        if is_non_regular_errno(&err) {
            SetupError::NotARegularFile(path.into())
        } else {
            SetupError::io(action, path)(err)
        }
    })?;
    let mdata = file.metadata().map_err(SetupError::io("inspect", path))?;
    if !mdata.file_type().is_file() {
        return Err(SetupError::NotARegularFile(path.into()));
    }
    Ok(file)
}

/// A second instance sharing the cache would clear `.apt-cacher-rs.tmp/`
/// under live downloads, double-count the quota, and run cleanup against
/// files the other is serving.
fn lock_cache_dir(cache_dir: &Path) -> Result<CacheDirLock, SetupError> {
    let lock_path = cache_dir.join(LOCK_FILENAME);
    let mut file = open_regular(
        nofollow_nonblock_options()
            .read(true)
            .write(true)
            .create(true),
        "open lock file",
        &lock_path,
    )?;
    match file.try_lock() {
        Ok(()) => {
            // Best-effort PID stamp for operator diagnostics.
            let stamp = file
                .set_len(0)
                .and_then(|()| writeln!(&file, "{}", std::process::id()));
            if let Err(err) = stamp {
                debug!(
                    "Failed to stamp the PID into lock file {}; continuing without it:  {}",
                    lock_path.log_path(),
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
                path: cache_dir.into(),
                holder,
            })
        }
        Err(TryLockError::Error(err)) => Err(SetupError::io("lock", &lock_path)(err)),
    }
}

/// Create the scratch directory, or accept the one already there. Not
/// through a symlink: clearing it would empty the directory it points at.
fn create_scratch_dir(path: &Path) -> Result<(), SetupError> {
    match std::fs::create_dir(path) {
        Ok(()) => return Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(err) => return Err(SetupError::io("create directory", path)(err)),
    }
    let mdata =
        std::fs::symlink_metadata(path).map_err(SetupError::io("inspect directory", path))?;
    if mdata.file_type().is_dir() {
        Ok(())
    } else {
        Err(SetupError::ScratchNotADirectory(path.into()))
    }
}

/// Canonicalize as much of a path as exists, keeping the remaining names for
/// a database, log or cache directory that has yet to be created.
fn resolve_startup_path(path: &Path) -> std::io::Result<PathBuf> {
    let path = std::path::absolute(path)?;
    let mut existing = path.as_path();
    loop {
        match existing.canonicalize() {
            Ok(mut resolved) => {
                let mut remainder = path
                    .strip_prefix(existing)
                    .expect("ancestor of path")
                    .components();
                while let Some(component) = remainder.next() {
                    // create_dir_all may create a missing component before
                    // '..'. A later component may then resolve as a symlink.
                    if component == Component::ParentDir {
                        _ = resolved.pop();
                        return resolve_startup_path(&resolved.join(remainder.as_path()));
                    }
                    resolved.push(component.as_os_str());
                }
                return Ok(resolved);
            }
            Err(err)
                if matches!(
                    err.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                ) =>
            {
                let Some(parent) = existing.parent() else {
                    return Err(err);
                };
                existing = parent;
            }
            Err(err) => return Err(err),
        }
    }
}

/// Check the effective paths before opening the log or clearing the scratch
/// directory. A path through a symlink stored in scratch also stops working
/// once the clearing removes that link, even when the target lives elsewhere.
pub(crate) fn check_scratch_paths<'a>(
    cache_dir: &Path,
    paths: impl IntoIterator<Item = (&'static str, &'a Path)>,
) -> Result<(), SetupError> {
    let scratch = CachePaths::new(cache_dir).scratch_dir();
    let resolved_scratch = resolve_startup_path(scratch.as_ref()).map_err(SetupError::io(
        "resolve scratch directory",
        scratch.as_ref(),
    ))?;

    for (option, path) in paths {
        let resolved = resolve_startup_path(path).map_err(SetupError::io("resolve path", path))?;
        if resolved.starts_with(&resolved_scratch)
            || path.ancestors().any(|entry| {
                entry.file_name().is_some()
                    && entry.parent().is_some_and(|parent| {
                        parent
                            .canonicalize()
                            .is_ok_and(|parent| parent.starts_with(&resolved_scratch))
                    })
            })
        {
            return Err(SetupError::PersistentPathInScratch {
                option,
                path: path.into(),
                scratch,
            });
        }
    }
    Ok(())
}

/// Returns the number of removed entries.
fn remove_dir_contents(path: &Path) -> Result<usize, SetupError> {
    let mut removed = 0usize;
    for entry in std::fs::read_dir(path).map_err(SetupError::io("read directory", path))? {
        let entry = entry.map_err(SetupError::io("read directory", path))?;
        let entry_path = entry.path();
        let file_type = entry
            .file_type()
            .map_err(SetupError::io("stat entry", &entry_path))?;

        if file_type.is_dir() {
            debug!("Removing directory {}", entry_path.log_path());
            std::fs::remove_dir_all(&entry_path)
                .map_err(SetupError::io("remove directory", &entry_path))?;
        } else if file_type.is_symlink() {
            debug!("Removing symlink {}", entry_path.log_path());
            std::fs::remove_file(&entry_path)
                .map_err(SetupError::io("remove symlink", &entry_path))?;
        } else {
            debug!("Removing file {}", entry_path.log_path());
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

fn prepare_cache_dir(cache_dir: &Path) -> Result<CacheDirLock, SetupError> {
    std::fs::create_dir_all(cache_dir).map_err(SetupError::io("create directory", cache_dir))?;

    let mdata =
        std::fs::metadata(cache_dir).map_err(SetupError::io("inspect directory", cache_dir))?;
    if !mdata.file_type().is_dir() {
        return Err(SetupError::NotADirectory(cache_dir.into()));
    }

    // Locked before anything below mutates the cache (the xattr probe write,
    // the `.apt-cacher-rs.tmp/` clearing — destructive to a live instance's partial downloads).
    let cache_lock = lock_cache_dir(cache_dir)?;
    mdata.modified().map_err(SetupError::NoMtimeSupport)?;
    if let Err(err) = mdata.created() {
        warn!(
            "No file creation timestamp (btime) support on {}; volatile index files cannot have their freshness window refreshed and are revalidated upstream more often:  {}",
            cache_dir.log_path(),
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

        let xattr_probe_path = cache_dir.join(".xattr_probe");

        // Never truncated: a hard link planted at the name would empty the
        // cached file it shares an inode with. The probe writes no data.
        let xattr_probe_file = open_regular(
            nofollow_nonblock_options()
                .write(true)
                .create(true)
                .truncate(false),
            "create extended attribute probe file",
            &xattr_probe_path,
        )?;

        let xattr_result = xattr_probe_file
            .set_xattr(XATTR_PROBE, XATTR_PROBE_VALUE)
            .and_then(|()| xattr_probe_file.get_xattr(XATTR_PROBE))
            .and_then(|val| xattr_probe_file.remove_xattr(XATTR_PROBE).map(|()| val));
        drop(xattr_probe_file);
        if let Err(err) = std::fs::remove_file(&xattr_probe_path) {
            error!(
                "Failed to remove extended attribute probe file {}; leaving it in the cache directory:  {}",
                xattr_probe_path.log_path(),
                ErrorReport(&err)
            );
        }
        match xattr_result {
            Ok(val) if val.as_deref() == Some(XATTR_PROBE_VALUE) => {
                debug!("Extended attribute support verified, ETags available");
            }
            Ok(val) => {
                warn!(
                    "Failed to verify extended attribute support on {} (got {val:?}, expected `probe`); disabling ETag/Last-Modified revalidation and cleanup checksum memoization",
                    xattr_probe_path.log_path()
                );
                disable_xattr_support();
            }
            Err(err) => {
                warn!(
                    "No extended file attribute support on {}; disabling ETag/Last-Modified revalidation and cleanup checksum memoization (mount the cache filesystem with user_xattr support):  {}",
                    cache_dir.log_path(),
                    ErrorReport(&err)
                );
                disable_xattr_support();
            }
        }
    }

    let cache_tmp_path = CachePaths::new(cache_dir).scratch_dir();
    create_scratch_dir(&cache_tmp_path)?;

    // Leftovers are scratch files of a previous run's downloads that never
    // committed.
    let removed = remove_dir_contents(&cache_tmp_path)?;
    if removed > 0 {
        info!("Removed {removed} leftover scratch entries from {cache_tmp_path}");
    }

    // Read after `main` exported its default, so this is the directory
    // SQLite will actually use.
    let sqlite_tmpdir = std::env::var_os("SQLITE_TMPDIR");
    remove_legacy_scratch_dir(cache_dir, sqlite_tmpdir.as_deref().map(Path::new));

    Ok(cache_lock)
}

fn stat_mount_id(path: &Path) -> nix::Result<Option<u64>> {
    path.with_nix_path(|path| {
        let mut stat = std::mem::MaybeUninit::<libc::statx>::zeroed();
        // SAFETY: the C string lives through the call and stat points to a
        // writable statx-sized buffer. A successful call fills the result.
        let result = unsafe {
            libc::statx(
                libc::AT_FDCWD,
                path.as_ptr(),
                libc::AT_NO_AUTOMOUNT,
                libc::STATX_MNT_ID,
                stat.as_mut_ptr(),
            )
        };
        Errno::result(result)?;
        // SAFETY: the buffer was zero-initialized and statx succeeded.
        let stat = unsafe { stat.assume_init() };
        Ok((stat.stx_mask & libc::STATX_MNT_ID != 0).then_some(stat.stx_mnt_id))
    })?
}

/// Check the mount of the intended directory, or of its nearest existing
/// parent when a download will still have to create the directory.
fn cache_mount_id(path: &Path, root: &Path) -> Option<u64> {
    for candidate in path.ancestors().take_while(|path| path.starts_with(root)) {
        match stat_mount_id(candidate) {
            Ok(id) => return id,
            Err(Errno::ENOENT) if candidate != root => {}
            Err(err)
                if err == Errno::ENOSYS
                    || err == Errno::EINVAL
                    || err == Errno::EOPNOTSUPP
                    || err == Errno::EPERM =>
            {
                debug!(
                    "Could not check the mount ID of cache path {}:  {}",
                    candidate.log_path(),
                    ErrorReport(&err)
                );
                return None;
            }
            Err(err) => {
                metrics::CACHE_IO_FAILURE.increment();
                error!(
                    "Failed to get the mount ID of cache path {}. Cannot check whether staged downloads can be committed there:  {}",
                    candidate.log_path(),
                    ErrorReport(&err)
                );
                return None;
            }
        }
    }
    None
}

/// Volatile downloads stage in root scratch and commit via rename. Even
/// bind mounts of the same device cannot be crossed by that rename.
pub(crate) async fn warn_about_cache_mounts(paths: CachePaths<'_>, mirrors: &[MirrorEntry]) {
    let root = paths.root().to_path_buf();
    let scratch = paths.scratch_dir();
    let destinations = mirrors
        .iter()
        .flat_map(|mirror| {
            // A structured registration can also have flat indexes at
            // the same site, as reflected by the cleanup's layout choices.
            let site = mirror.site();
            let dists = (mirror.kind() == MirrorKind::Structured)
                .then(|| paths.entry_dir(CacheLayout::Dists, site));
            [Some(paths.entry_dir(CacheLayout::Flat, site)), dists]
                .into_iter()
                .flatten()
        })
        .collect::<Vec<_>>();

    let checked = tokio::task::spawn_blocking(move || {
        let Some(scratch_id) = cache_mount_id(scratch.as_ref(), scratch.as_ref()) else {
            return;
        };
        let mut seen = HashSet::<u64>::from([scratch_id]);
        for destination in std::iter::once(root.as_path()).chain(destinations.iter().map(AsRef::as_ref)) {
            if let Some(id) = cache_mount_id(destination, &root)
                && seen.insert(id)
            {
                warn!(
                    "Cache scratch directory {scratch} is on a different mount from {}. Volatile downloads targeting that mount cannot be committed. Keep scratch and the cache destination on the same mount",
                    destination.log_path()
                );
            }
        }
    })
    .await;
    if let Err(err) = checked {
        debug!(
            "Could not complete the cache mount check:  {}",
            ErrorReport(&err)
        );
    }
}

/// Check directory type and permissions with the same access test SQLite
/// uses when choosing a temporary directory.
pub(crate) fn check_directory_access(
    path: &Path,
    mode: nix::unistd::AccessFlags,
) -> std::io::Result<()> {
    if !path.metadata()?.is_dir() {
        return Err(std::io::ErrorKind::NotADirectory.into());
    }
    nix::unistd::access(path, mode).map_err(Into::into)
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
fn remove_legacy_scratch_dir(cache_dir: &Path, sqlite_tmpdir: Option<&Path>) {
    let path = cache_dir.join(LEGACY_SCRATCH_DIR);
    if sqlite_tmpdir.is_some_and(|tmpdir| same_dir(tmpdir, &path)) {
        info!(
            "Keeping former scratch directory {}: SQLITE_TMPDIR points at it",
            path.log_path()
        );
        return;
    }
    // `rmdir(2)` never follows a symlink, it fails with `ENOTDIR` instead.
    match std::fs::remove_dir(&path) {
        Ok(()) => info!("Removed empty former scratch directory {}", path.log_path()),
        Err(err)
            if matches!(
                err.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::DirectoryNotEmpty
            ) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotADirectory => warn!(
            "Former scratch directory {} is not a directory; leaving it in place for manual inspection",
            path.log_path()
        ),
        Err(err) => warn!(
            "Failed to remove former scratch directory {}; leaving it in place:  {}",
            path.log_path(),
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
    use std::os::fd::AsFd as _;

    use nix::fcntl::{FcntlArg, OFlag, fcntl};

    use super::*;

    #[test]
    fn cache_dir_lock_excludes_second_instance() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let first = lock_cache_dir(tmp.path()).expect("first lock");
        // The FIFO tests below cannot catch a lost `O_NONBLOCK`: Linux opens a
        // FIFO read-write without blocking either way.
        #[expect(
            clippy::used_underscore_binding,
            reason = "the lock is held, never read, outside tests"
        )]
        let flags = OFlag::from_bits_truncate(
            fcntl(first._file.as_fd(), FcntlArg::F_GETFL).expect("F_GETFL"),
        );
        assert!(flags.contains(OFlag::O_NONBLOCK), "got {flags:?}");
        let err = lock_cache_dir(tmp.path()).expect_err("second lock must fail");
        assert!(
            err.to_string().contains("already in use"),
            "unexpected error: {err}"
        );
        drop(first);
        let _relock = lock_cache_dir(tmp.path()).expect("relock after release");
    }

    /// Runs `setup` on its own thread, so a blocking open or read fails the
    /// test instead of hanging it, and returns its error.
    fn setup_error(
        setup: impl FnOnce() -> Result<CacheDirLock, SetupError> + Send + 'static,
    ) -> SetupError {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || tx.send(setup()));
        rx.recv_timeout(std::time::Duration::from_secs(10))
            .expect("setup must not block on a FIFO")
            .expect_err("a FIFO must be refused")
    }

    #[test]
    fn cache_dir_lock_refuses_a_fifo() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let path = tmp.path().join(LOCK_FILENAME);
        nix::unistd::mkfifo(&path, nix::sys::stat::Mode::S_IRWXU).expect("mkfifo");

        let root = tmp.path().to_path_buf();
        let err = setup_error(move || lock_cache_dir(&root));
        assert!(matches!(err, SetupError::NotARegularFile(_)), "{err}");

        // With the lock held, reading the holder's PID would block.
        let holder = nofollow_nonblock_options()
            .read(true)
            .write(true)
            .open(&path)
            .expect("open the FIFO");
        holder.try_lock().expect("lock the FIFO");
        let root = tmp.path().to_path_buf();
        let err = setup_error(move || lock_cache_dir(&root));
        assert!(matches!(err, SetupError::NotARegularFile(_)), "{err}");
    }

    #[test]
    fn xattr_probe_refuses_a_fifo() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let path = tmp.path().join(".xattr_probe");
        nix::unistd::mkfifo(&path, nix::sys::stat::Mode::S_IRWXU).expect("mkfifo");

        // Without a reader the open itself fails (`ENXIO`).
        let root = tmp.path().to_path_buf();
        let err = setup_error(move || prepare_cache_dir(&root));
        assert!(matches!(err, SetupError::NotARegularFile(_)), "{err}");

        // With one it succeeds, and the type check refuses the file.
        let _reader = nofollow_nonblock_options()
            .read(true)
            .open(&path)
            .expect("open the FIFO");
        let root = tmp.path().to_path_buf();
        let err = setup_error(move || prepare_cache_dir(&root));
        assert!(matches!(err, SetupError::NotARegularFile(_)), "{err}");
        assert!(path.exists(), "the FIFO is left for the operator");
    }

    #[test]
    fn persistent_paths_under_scratch_are_rejected() {
        let root = tempfile::tempdir().expect("tempdir");
        let cache = root.path().join("cache");
        let scratch = CachePaths::new(&cache).scratch_dir();
        let db_path = scratch.as_ref().join("db");
        let err = check_scratch_paths(&cache, [("database_path", db_path.as_path())])
            .expect_err("a database must never be created in scratch");
        assert!(matches!(err, SetupError::PersistentPathInScratch { .. }));

        std::fs::create_dir_all(scratch.as_ref()).expect("create scratch");
        let config_path = scratch.as_ref().join("config.toml");
        std::fs::write(&config_path, "# valuable configuration").expect("write config");
        let config_link = root.path().join("config.toml");
        std::os::unix::fs::symlink(&config_path, &config_link).expect("symlink");
        let err = check_scratch_paths(&cache, [("--config-file", config_link.as_path())])
            .expect_err("a symlink may resolve into scratch");
        assert!(matches!(err, SetupError::PersistentPathInScratch { .. }));
        assert!(config_path.exists(), "the startup check preserves the file");
        let detour = root.path().join("missing/../cache");
        let err = check_scratch_paths(&detour, [("--config-file", config_path.as_path())])
            .expect_err("creating a missing directory can make a parent traversal resolve");
        assert!(matches!(err, SetupError::PersistentPathInScratch { .. }));

        let log_dir_link = scratch.as_ref().join("logs");
        std::os::unix::fs::symlink(root.path(), &log_dir_link).expect("symlink");
        let log_path = log_dir_link.join("daemon.log");
        let err = check_scratch_paths(&cache, [("log_file", log_path.as_path())])
            .expect_err("the clearing would remove a link on the log path");
        assert!(matches!(err, SetupError::PersistentPathInScratch { .. }));

        let outside_scratch = scratch.as_ref().join("../daemon.log");
        check_scratch_paths(&cache, [("log_file", outside_scratch.as_path())])
            .expect("a path stepping back out of scratch is safe");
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

        assert_eq!(remove_dir_contents(root).expect("clear"), 4);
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
    fn a_symlinked_scratch_dir_is_refused_and_its_target_kept() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let cache = tmp.path().join("cache");
        let target = tmp.path().join("elsewhere");
        std::fs::create_dir_all(&cache).expect("create cache");
        std::fs::create_dir(&target).expect("create target");
        std::fs::write(target.join("keep"), b"not ours").expect("write");
        let scratch = CachePaths::new(&cache).scratch_dir();
        std::os::unix::fs::symlink(&target, &scratch).expect("symlink");

        let err = prepare_cache_dir(&cache).expect_err("a symlink must be refused");
        assert!(matches!(err, SetupError::ScratchNotADirectory(_)), "{err}");
        assert!(target.join("keep").exists(), "the target is not cleared");
    }

    #[test]
    fn a_scratch_dir_is_created_and_cleared() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let scratch = CachePaths::new(tmp.path()).scratch_dir();
        std::fs::create_dir(&scratch).expect("create scratch");
        std::fs::write(scratch.join("leftover"), b"x").expect("write");

        let _lock = prepare_cache_dir(tmp.path()).expect("setup");
        assert!(scratch.is_dir());
        assert!(!scratch.join("leftover").exists(), "leftovers are cleared");
    }

    /// An outside change (`docs/threat-model.md`): the probe must not empty
    /// the cached file a planted hard link shares an inode with.
    #[test]
    fn the_xattr_probe_leaves_a_linked_file_intact() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let cached = tmp.path().join("cached.deb");
        std::fs::write(&cached, b"payload").expect("write");
        std::fs::hard_link(&cached, tmp.path().join(".xattr_probe")).expect("hard link");

        let _lock = prepare_cache_dir(tmp.path()).expect("setup");
        assert_eq!(std::fs::read(&cached).expect("read"), b"payload");
    }

    #[test]
    fn cache_dir_lock_stamps_pid() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let _lock = lock_cache_dir(tmp.path()).expect("lock");
        let content = std::fs::read_to_string(tmp.path().join(LOCK_FILENAME)).expect("read");
        assert_eq!(content.trim().parse::<u32>().ok(), Some(std::process::id()));
    }
}
