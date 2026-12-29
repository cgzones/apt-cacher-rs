//! Ownership of the deterministic `.partial` paths, shared between the
//! downloads that write them and cleanup's `tmp/` reap.
//!
//! A kept partial is accounted in the disk quota and its bytes must be
//! released exactly once: by cleanup's reap when no download uses it, or by
//! the download that takes it over (its reservation adopts the bytes).
//! Cleanup used to decide from its walk and unlink by path, so it could reap
//! a partial a download had already opened: the download wrote into an
//! unlinked inode and failed its rename, its reservation found nothing left
//! to keep and released the adopted bytes, and the reap released them again.
//! Both sides therefore meet on one process-wide set of claimed paths:
//!
//! - A download claims its partial path ([`PartialClaim::for_entry`]) before it
//!   first opens, stats or creates it. The claim rides in both holders that
//!   may still touch the path -- the kept partial's `DownloadPath` guard and the
//!   quota reservation's `ReservedPartial`, whose drop measures the file --
//!   and the path is released when the later of the two is gone.
//! - Cleanup unlinks a stale partial only through [`reap_unclaimed`], which
//!   holds the set's lock across the claim check, a fresh `lstat(2)` (the
//!   inode the walk judged, still stale) and the `unlink(2)`, and counts the
//!   bytes of that `lstat`. A claim taken meanwhile waits for at most that
//!   unlink.
//!
//! The active-downloads registry serialises originators per cache entry.
//! A claim keeps the entry registered through any blocking job on that
//! path. Otherwise a retry could start while the old job still holds the
//! partial and fall back to a scratch file instead of resuming.

use std::{
    fs::Metadata,
    os::unix::fs::MetadataExt as _,
    path::Path,
    sync::{Arc, LazyLock},
};

use crate::{active_downloads::EntryGuard, cache_paths::CachePath};
use hashbrown::HashSet;

/// The partial paths some download currently owns. Held across cleanup's
/// whole check-and-unlink, so it is a sync mutex taken for syscall-short
/// sections only, never across an `.await`.
static CLAIMED: LazyLock<parking_lot::Mutex<HashSet<CachePath>>> =
    LazyLock::new(|| parking_lot::Mutex::new(HashSet::new()));

/// A download's ownership of its `.partial` path. Cloning shares the one
/// claim: the path is released when the last clone drops.
#[derive(Clone)]
pub(crate) struct PartialClaim(Arc<Claimed>);

struct Claimed {
    path: CachePath,
    // Dropped after Claimed::drop removes the path and releases the lock.
    // Only tests claim paths without a registered download.
    _entry: Option<Arc<EntryGuard>>,
}

impl PartialClaim {
    /// Returns the path on contention. Blocks for at most
    /// one of cleanup's unlinks ([`reap_unclaimed`]).
    pub(crate) fn for_entry(path: CachePath, entry: Arc<EntryGuard>) -> Result<Self, CachePath> {
        Self::try_claim(path, Some(entry))
    }

    #[cfg(test)]
    pub(crate) fn acquire(path: CachePath) -> Result<Self, CachePath> {
        Self::try_claim(path, None)
    }

    fn try_claim(path: CachePath, entry: Option<Arc<EntryGuard>>) -> Result<Self, CachePath> {
        if !CLAIMED.lock().insert(path.clone()) {
            return Err(path);
        }
        Ok(Self(Arc::new(Claimed {
            path,
            _entry: entry,
        })))
    }

    #[must_use]
    pub(crate) fn path(&self) -> &CachePath {
        &self.0.path
    }
}

impl std::fmt::Debug for PartialClaim {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let Self(claimed) = self;
        f.debug_tuple("PartialClaim").field(&claimed.path).finish()
    }
}

impl Drop for Claimed {
    fn drop(&mut self) {
        let released = CLAIMED.lock().remove(&self.path);
        debug_assert!(released, "a live claim is in the set");
    }
}

/// The answer can be stale by the time it is read: only for counting, never
/// for a decision to unlink.
#[must_use]
pub(crate) fn is_claimed(path: &Path) -> bool {
    CLAIMED.lock().contains(path)
}

/// Every path claimed right now.
#[cfg(test)]
pub(crate) fn claimed() -> HashSet<CachePath> {
    CLAIMED.lock().clone()
}

/// The identity of the file a walk judged: an unlink by path must hit that
/// inode, not one created at the same path since.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct FileId {
    dev: u64,
    ino: u64,
}

impl FileId {
    #[must_use]
    pub(crate) fn of(mdata: &Metadata) -> Self {
        Self {
            dev: mdata.dev(),
            ino: mdata.ino(),
        }
    }
}

/// What [`reap_unclaimed`] did with a partial the walk judged stale.
#[derive(Debug)]
pub(crate) enum Reap {
    /// `len` is its length as the final `lstat(2)` read it.
    Removed {
        len: u64,
    },
    /// A download owns it; left alone.
    Claimed,
    /// Gone, replaced by another file, or no longer stale since the walk;
    /// left alone.
    Changed,
    StatFailed(std::io::Error),
    RemoveFailed(std::io::Error),
}

/// Unlink the stale partial at `path` unless a download claims it: the one
/// way cleanup removes a partial.
///
/// Under the claim-set lock the path is `lstat`ed again and removed only if
/// it is still the regular file `walked` identified and `still_stale`
/// accepts its fresh metadata -- the walk's verdict may be stale by now.
///
/// Blocking: two short syscalls under a sync mutex. An async caller wraps it
/// in `block_in_place`.
pub(crate) fn reap_unclaimed(
    path: &Path,
    walked: FileId,
    still_stale: impl FnOnce(&Metadata) -> bool,
) -> Reap {
    let claimed = CLAIMED.lock();
    if claimed.contains(path) {
        return Reap::Claimed;
    }
    let mdata = match std::fs::symlink_metadata(path) {
        Ok(mdata) => mdata,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Reap::Changed,
        Err(err) => return Reap::StatFailed(err),
    };
    if !mdata.file_type().is_file() || FileId::of(&mdata) != walked || !still_stale(&mdata) {
        return Reap::Changed;
    }
    let reaped = match std::fs::remove_file(path) {
        Ok(()) => Reap::Removed { len: mdata.len() },
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Reap::Changed,
        Err(err) => Reap::RemoveFailed(err),
    };
    drop(claimed);
    reaped
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn plant(dir: &tempfile::TempDir, name: &str) -> (PathBuf, FileId) {
        let path = dir.path().join(name);
        std::fs::write(&path, b"resume state").expect("write partial");
        let id = FileId::of(&std::fs::symlink_metadata(&path).expect("stat"));
        (path, id)
    }

    #[test]
    fn a_claimed_path_is_not_reaped() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (path, id) = plant(&dir, "a.partial");
        let claim = PartialClaim::acquire(path.clone().into()).expect("unclaimed");

        assert!(matches!(reap_unclaimed(&path, id, |_| true), Reap::Claimed));
        assert!(path.exists(), "a download owns it");

        let clone = claim.clone();
        drop(claim);
        assert!(matches!(reap_unclaimed(&path, id, |_| true), Reap::Claimed));
        drop(clone);
        assert!(matches!(
            reap_unclaimed(&path, id, |_| true),
            Reap::Removed { len: 12 }
        ));
        assert!(!path.exists());
    }

    #[test]
    fn a_claim_is_visible_until_released() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("e.partial");
        assert!(!is_claimed(&path));
        let claim = PartialClaim::acquire(path.clone().into()).expect("unclaimed");
        assert!(is_claimed(&path));
        drop(claim);
        assert!(!is_claimed(&path));
    }

    #[test]
    fn a_path_is_claimed_once() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("b.partial");
        let claim = PartialClaim::acquire(path.clone().into()).expect("unclaimed");
        let contended = PartialClaim::acquire(path.as_path().into()).expect_err("already claimed");
        assert_eq!(contended.as_ref(), path);
        drop(claim);
        assert!(PartialClaim::acquire(contended).is_ok(), "released on drop");
    }

    /// Protection beyond `docs/threat-model.md`: the daemon never replaces
    /// an unclaimed partial itself, so only an outside change gets here.
    /// Pins the inode comparison while the code has it, and goes with it.
    #[test]
    fn a_replaced_file_is_not_reaped() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (path, walked) = plant(&dir, "c.partial");
        // Held open, so the new file cannot reuse the old inode number.
        let old = std::fs::File::open(&path).expect("open old");
        std::fs::remove_file(&path).expect("unlink old");
        std::fs::write(&path, b"new").expect("recreate");

        assert!(matches!(
            reap_unclaimed(&path, walked, |_| true),
            Reap::Changed
        ));
        assert!(path.exists(), "the new file is kept");
        drop(old);
    }

    #[test]
    fn a_file_no_longer_stale_or_gone_is_not_reaped() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (path, id) = plant(&dir, "d.partial");
        assert!(matches!(
            reap_unclaimed(&path, id, |_| false),
            Reap::Changed
        ));
        assert!(path.exists());

        std::fs::remove_file(&path).expect("unlink");
        assert!(matches!(reap_unclaimed(&path, id, |_| true), Reap::Changed));
    }
}
