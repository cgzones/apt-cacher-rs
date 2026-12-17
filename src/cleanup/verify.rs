use crate::cache_paths::CachePath;
use std::path::Path;
use std::sync::Arc;

use crate::fs_open::{
    hint_sequential_read, is_non_regular_errno, nofollow_nonblock_options, release_page_cache,
};
use crate::index_parser::{Digest, hash_open_file};
use crate::metrics;
use crate::verified_marker::{FileIdentity, has_valid_marker, stamp};

/// Outcome of verifying a cache file against an expected digest.
#[derive(Debug)]
pub(crate) enum Verdict {
    /// `identity`: the checked descriptor's, for a caller that reopens the
    /// path and must tell whether it still names the verified file.
    Match { identity: FileIdentity },
    /// The digest differs and the file kept its [`FileIdentity`] during
    /// hashing. `size` is the on-disk size observed before hashing, which the
    /// caller bills to the eviction.
    Mismatch { computed: Digest, size: u64 },
    /// The file's [`FileIdentity`] (inode, size, mtime) changed between hash
    /// start and finish, so a concurrent writer raced us; the cleanup leaves
    /// the file alone.
    Raced,
    /// The path is no longer a regular file — a type swap since the scan
    /// classified it. Already counted as `CACHE_NON_REGULAR`.
    NonRegular,
    /// Removed since the scan listed it; not an I/O failure.
    Vanished,
    /// Open/read failed; cleanup leaves the file alone.
    IoError(std::io::Error),
}

enum Opened {
    Decided(Verdict),
    NeedsHash {
        file: std::fs::File,
        pre_identity: FileIdentity,
    },
}

/// Exercise the same open, marker and hash checks without the async admission gate.
#[cfg(test)]
fn verify_file_sync(path: &Path, expected: &Digest) -> Verdict {
    match open_and_check_marker(path, expected) {
        Opened::Decided(verdict) => verdict,
        Opened::NeedsHash { file, pre_identity } => {
            hash_and_compare(file, path, pre_identity, expected)
        }
    }
}

/// Open the cache file and take the memoized fast path if its marker still
/// vouches for it. Blocking, but reads nothing of the file's contents: one
/// open, one fstat and one xattr read.
fn open_and_check_marker(path: &Path, expected: &Digest) -> Opened {
    let file = match nofollow_nonblock_options().read(true).open(path) {
        Ok(f) => f,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Opened::Decided(Verdict::Vanished);
        }
        // A symlink swapped in since the scan: `O_NOFOLLOW` refuses it.
        Err(err) if is_non_regular_errno(&err) => {
            metrics::CACHE_NON_REGULAR.increment();
            return Opened::Decided(Verdict::NonRegular);
        }
        Err(err) => {
            metrics::CACHE_IO_FAILURE.increment();
            return Opened::Decided(Verdict::IoError(err));
        }
    };
    let pre_meta = match file.metadata() {
        Ok(m) if m.file_type().is_file() => m,
        Ok(_) => {
            metrics::CACHE_NON_REGULAR.increment();
            return Opened::Decided(Verdict::NonRegular);
        }
        Err(err) => {
            metrics::CACHE_IO_FAILURE.increment();
            return Opened::Decided(Verdict::IoError(err));
        }
    };
    let pre_identity = FileIdentity::of(&pre_meta);

    // Memoized fast path: verified in an earlier cycle and unchanged since
    // (same inode/size/mtime, same expected digest).
    if has_valid_marker(&file, path, pre_identity, expected) {
        metrics::CLEANUP_CHECKSUM_SKIPS.increment();
        return Opened::Decided(Verdict::Match {
            identity: pre_identity,
        });
    }

    Opened::NeedsHash { file, pre_identity }
}

/// Hash the file [`open_and_check_marker`] opened and compare the digest,
/// checking afterwards that `path` still names the file hashed. Blocking:
/// reads the whole file.
fn hash_and_compare(
    mut file: std::fs::File,
    path: &Path,
    pre_identity: FileIdentity,
    expected: &Digest,
) -> Verdict {
    let pre_size = pre_identity.size();
    hint_sequential_read(&file, pre_size, path);

    let computed = match hash_open_file(expected.algo(), &mut file, pre_size) {
        Ok(hash) => hash,
        Err(err) => {
            metrics::CACHE_IO_FAILURE.increment();
            return Verdict::IoError(err);
        }
    };

    // The pages were read for a scheduled integrity pass, not for a client.
    // Without this a full cleanup streams the entire cache through the page
    // cache and evicts the hot serving set.
    release_page_cache(&file, path);

    if &computed == expected {
        // Only stamp when the file is still the one we hashed — a swap or
        // an in-place rewrite mid-hash must not mark the *new* content as
        // verified.
        match std::fs::symlink_metadata(path) {
            Ok(post_meta) if FileIdentity::of(&post_meta) == pre_identity => {
                stamp(&file, path, pre_identity, expected);
            }
            Ok(_) | Err(_) => {}
        }
        return Verdict::Match {
            identity: pre_identity,
        };
    }

    // Race check: a fresh download finishing mid-hash replaces the file via
    // rename (different inode), and an in-place rewrite moves its size or
    // mtime. Either way our digest is for content no longer at `path`.
    // lstat, so a symlink planted at `path` after the open cannot point at a
    // file whose identity happens to match.
    //
    // An unlinked file (e.g. by another cleanup task) or a failed stat must
    // not fall through to `Mismatch`: that would emit a false
    // checksum-corruption warn and attempt a doomed `remove_file`.
    match std::fs::symlink_metadata(path) {
        Ok(post_meta) if FileIdentity::of(&post_meta) != pre_identity => Verdict::Raced,
        Ok(_) => Verdict::Mismatch {
            computed,
            size: pre_size,
        },
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Verdict::Vanished,
        Err(err) => {
            metrics::CACHE_IO_FAILURE.increment();
            Verdict::IoError(err)
        }
    }
}

/// Bound on concurrent whole-file hashes. Cleanup runs up to ten mirror
/// tasks, each of which would otherwise hash independently: ten concurrent
/// cold reads saturate the disk queue the serve path shares. Three keeps the
/// device busy without owning it.
const VERIFY_CONCURRENCY: usize = 3;

static VERIFY_SLOTS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(VERIFY_CONCURRENCY);

impl Opened {
    /// Hash on the worker that opened the file when possible. A busy
    /// semaphore leaves the descriptor with the caller to await a slot.
    fn try_hash(self, path: &Path, expected: &Digest) -> Self {
        match self {
            Self::NeedsHash { file, pre_identity } => {
                if let Ok(_permit) = VERIFY_SLOTS.try_acquire() {
                    Self::Decided(hash_and_compare(file, path, pre_identity, expected))
                } else {
                    Self::NeedsHash { file, pre_identity }
                }
            }
            decided @ Self::Decided(_) => decided,
        }
    }
}

/// Verify the cache file at `path` against `expected`.
///
/// Marker checks run without a hash permit. On a miss the opening worker
/// hashes immediately if a slot is free. Otherwise the caller waits for a
/// permit asynchronously and hands the same descriptor to a second worker.
pub(crate) async fn verify_cache_file(path: CachePath, expected: Digest) -> Verdict {
    let (opened, path, expected) = match tokio::task::spawn_blocking(move || {
        let opened = open_and_check_marker(&path, &expected).try_hash(&path, &expected);
        (opened, path, expected)
    })
    .await
    {
        Ok(checked) => checked,
        Err(join_err) => return Verdict::IoError(std::io::Error::other(join_err)),
    };
    let (file, pre_identity) = match opened {
        Opened::Decided(verdict) => return verdict,
        Opened::NeedsHash { file, pre_identity } => (file, pre_identity),
    };
    hash_when_ready(file, path, pre_identity, expected).await
}

/// Cache files of one index awaiting verification, in stanza order.
pub(super) struct VerificationBatch {
    checks: Arc<[(CachePath, Digest)]>,
    start: usize,
}

impl VerificationBatch {
    pub(super) fn new(checks: Vec<(CachePath, Digest)>) -> Self {
        Self {
            checks: checks.into(),
            start: 0,
        }
    }

    /// Skip consecutive marker hits in one job. Yield after a hash or other
    /// non-hit so the caller can settle that file before starting another hash.
    pub(super) async fn next(&mut self) -> Option<(&CachePath, &Digest, Verdict)> {
        let start = self.start;
        if start == self.checks.len() {
            return None;
        }
        let batch = Arc::clone(&self.checks);
        let next = tokio::task::spawn_blocking(move || {
            for (i, (path, expected)) in batch.iter().enumerate().skip(start) {
                let opened = open_and_check_marker(path, expected);
                if matches!(opened, Opened::Decided(Verdict::Match { .. })) {
                    continue;
                }
                return Some((i, opened.try_hash(path, expected)));
            }
            None
        })
        .await;
        let (i, opened) = match next {
            Ok(Some(next)) => next,
            Ok(None) => {
                self.start = self.checks.len();
                return None;
            }
            Err(err) => (
                start,
                Opened::Decided(Verdict::IoError(std::io::Error::other(err))),
            ),
        };
        let (path, expected) = &self.checks[i];
        let verdict = match opened {
            Opened::Decided(verdict) => verdict,
            Opened::NeedsHash { file, pre_identity } => {
                hash_when_ready(file, path.clone(), pre_identity, expected.clone()).await
            }
        };
        self.start = i + 1;
        Some((path, expected, verdict))
    }
}

/// Wait off the blocking pool while keeping the descriptor the marker check opened.
async fn hash_when_ready(
    file: std::fs::File,
    path: CachePath,
    pre_identity: FileIdentity,
    expected: Digest,
) -> Verdict {
    let permit = match VERIFY_SLOTS.acquire().await {
        Ok(permit) => permit,
        // `AcquireError` is a tuple struct with a private field, so the
        // usual explicit destructure is not available here. It can only be
        // returned by a closed semaphore, and this one is a private static
        // that nothing closes.
        Err(err) => return Verdict::IoError(std::io::Error::other(err)),
    };

    // The permit moves into the blocking job, which runs on even if this
    // future is dropped mid-hash: held here, a cancellation would free the
    // slot early and let one more hash run than `VERIFY_CONCURRENCY` allows.
    match tokio::task::spawn_blocking(move || {
        let _permit = permit;
        hash_and_compare(file, &path, pre_identity, &expected)
    })
    .await
    {
        Ok(v) => v,
        Err(join_err) => Verdict::IoError(std::io::Error::other(join_err)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::index_parser::HashAlgo;

    fn sha256(digest: &[u8]) -> Digest {
        Digest::from_bytes(HashAlgo::Sha256, digest).expect("matching digest length")
    }

    #[test]
    fn verification_waits_off_worker_when_hash_slots_are_full() {
        use std::task::{Context, Waker};

        let dir = tempfile::tempdir().unwrap();
        let path = CachePath::from(dir.path().join("cache.deb"));
        std::fs::write(&path, b"payload").unwrap();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .max_blocking_threads(1)
            .build()
            .unwrap();
        runtime.block_on(async {
            let slots = VERIFY_SLOTS
                .acquire_many(VERIFY_CONCURRENCY.try_into().unwrap())
                .await
                .unwrap();
            let mut batch = VerificationBatch::new(vec![(path, sha256(&[0; 32]))]);
            let mut verify = Box::pin(batch.next());
            let mut cx = Context::from_waker(Waker::noop());
            assert!(verify.as_mut().poll(&mut cx).is_pending());
            // The sole worker must be available even while all permits are held.
            tokio::task::spawn_blocking(|| ()).await.unwrap();
            assert!(verify.as_mut().poll(&mut cx).is_pending());
            drop(slots);
            assert!(matches!(
                verify.await,
                Some((_, _, Verdict::Mismatch { .. }))
            ));
        });
    }

    #[test]
    fn verify_file_sync_match_and_mismatch() {
        use sha2::Digest as _;
        use std::io::Write as _;

        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("cache.deb");
        let payload = b"hello apt-cacher-rs world";
        {
            let mut f = std::fs::File::create(&path).expect("create");
            f.write_all(payload).expect("write");
        }

        let expected_sha256 = sha2::Sha256::digest(payload).to_vec();
        assert!(matches!(
            verify_file_sync(&path, &sha256(&expected_sha256)),
            Verdict::Match { .. }
        ));

        let v = verify_file_sync(&path, &sha256(&[0u8; 32]));
        let Verdict::Mismatch { computed, size } = &v else {
            unreachable!("expected Mismatch verdict, got {v:?}");
        };
        assert_eq!(computed.as_slice(), expected_sha256);
        assert_eq!(
            *size,
            payload.len() as u64,
            "size is billed to the eviction"
        );

        let expected_sha512 = sha2::Sha512::digest(payload).to_vec();
        assert!(matches!(
            verify_file_sync(
                &path,
                &Digest::from_bytes(HashAlgo::Sha512, &expected_sha512)
                    .expect("matching digest length")
            ),
            Verdict::Match { .. }
        ));
    }

    #[test]
    fn verify_file_sync_reports_a_missing_path_as_vanished() {
        let dir = tempfile::tempdir().expect("tempdir");
        let missing = dir.path().join("does_not_exist");
        let io_failure = metrics::CACHE_IO_FAILURE.get();
        assert!(matches!(
            verify_file_sync(&missing, &sha256(&[0u8; 32])),
            Verdict::Vanished
        ));
        assert_eq!(metrics::CACHE_IO_FAILURE.get(), io_failure);
    }

    #[test]
    fn a_mismatching_file_unlinked_after_its_open_vanished() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("Packages");
        std::fs::write(&path, b"stale").expect("write");
        let file = std::fs::File::open(&path).expect("open");
        let identity = FileIdentity::of(&file.metadata().expect("stat"));
        std::fs::remove_file(&path).expect("unlink");

        let io_failure = metrics::CACHE_IO_FAILURE.get();
        let verdict = hash_and_compare(file, &path, identity, &sha256(&[0u8; 32]));
        assert!(matches!(verdict, Verdict::Vanished), "{verdict:?}");
        assert_eq!(metrics::CACHE_IO_FAILURE.get(), io_failure);
    }

    #[test]
    fn verify_file_sync_reports_a_symlink_as_non_regular() {
        let dir = tempfile::tempdir().expect("tempdir");
        let target = dir.path().join("target");
        std::fs::write(&target, b"x").expect("write target");
        let link = dir.path().join("cache.deb");
        std::os::unix::fs::symlink(&target, &link).expect("symlink");

        let non_regular = metrics::CACHE_NON_REGULAR.get();
        let io_failure = metrics::CACHE_IO_FAILURE.get();
        let verdict = verify_file_sync(&link, &sha256(&[0u8; 32]));
        assert!(matches!(verdict, Verdict::NonRegular), "{verdict:?}");
        assert_eq!(metrics::CACHE_NON_REGULAR.get(), non_regular + 1);
        assert_eq!(metrics::CACHE_IO_FAILURE.get(), io_failure);
    }

    #[test]
    fn verified_marker_memoizes_and_binds_expected_digest() {
        use std::io::Write as _;

        use crate::xattr_helpers::tests::supports_user_xattrs;
        use sha2::Digest as _;

        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("cache.deb");
        let payload = b"marker memoization payload";
        {
            let mut f = std::fs::File::create(&path).expect("create");
            f.write_all(payload).expect("write");
        }
        let expected = sha2::Sha256::digest(payload).to_vec();

        assert!(matches!(
            verify_file_sync(&path, &sha256(&expected)),
            Verdict::Match { .. }
        ));

        if supports_user_xattrs(&path) {
            let file = std::fs::File::open(&path).expect("open");
            let meta = file.metadata().expect("metadata");
            assert!(has_valid_marker(
                &file,
                &path,
                FileIdentity::of(&meta),
                &sha256(&expected)
            ));
            // The counter is process-global and other unit tests in this
            // binary bump it concurrently, so assert the delta as a lower
            // bound.
            let before = metrics::CLEANUP_CHECKSUM_SKIPS.get();
            assert!(matches!(
                verify_file_sync(&path, &sha256(&expected)),
                Verdict::Match { .. }
            ));
            assert!(
                metrics::CLEANUP_CHECKSUM_SKIPS.get() > before,
                "second verification should take the memoized fast path"
            );
        }

        // A different expected digest invalidates the marker: the file is
        // re-hashed and mismatches for real.
        assert!(matches!(
            verify_file_sync(&path, &sha256(&[0u8; 32])),
            Verdict::Mismatch { .. }
        ));
    }

    /// A verified file rewritten in place with different bytes of the same
    /// length keeps its inode and size; the mtime it gains must void the
    /// marker, so the next cycle re-hashes it and finds the mismatch.
    #[test]
    fn verified_marker_does_not_cover_a_same_size_rewrite_in_place() {
        use std::io::{Seek as _, Write as _};
        use std::os::unix::fs::MetadataExt as _;

        use crate::fs_open::nofollow_options;
        use crate::xattr_helpers::tests::supports_user_xattrs;
        use sha2::Digest as _;

        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("cache.deb");
        let payload = b"original package payload";
        std::fs::write(&path, payload).expect("write");
        if !supports_user_xattrs(&path) {
            return;
        }
        let expected = sha2::Sha256::digest(payload).to_vec();
        assert!(matches!(
            verify_file_sync(&path, &sha256(&expected)),
            Verdict::Match { .. }
        ));
        let stamped = std::fs::metadata(&path).expect("stat");
        {
            let file = std::fs::File::open(&path).expect("open");
            assert!(
                has_valid_marker(&file, &path, FileIdentity::of(&stamped), &sha256(&expected)),
                "the first verification must stamp the marker"
            );
        }

        // Rewrite in place: same inode, same length, different bytes. Pin a
        // later mtime explicitly so a coarse timestamp tick cannot hide it.
        {
            let mut file = nofollow_options()
                .write(true)
                .open(&path)
                .expect("open for rewrite");
            file.rewind().expect("rewind");
            file.write_all(&payload.map(|_| b'X')).expect("rewrite");
        }
        std::fs::set_times(
            &path,
            std::fs::FileTimes::new().set_modified(
                stamped.modified().expect("mtime") + std::time::Duration::from_secs(60),
            ),
        )
        .expect("set mtime");
        let rewritten = std::fs::metadata(&path).expect("stat");
        assert_eq!(rewritten.ino(), stamped.ino(), "rewritten in place");
        assert_eq!(rewritten.len(), stamped.len(), "same length");

        let verdict = verify_file_sync(&path, &sha256(&expected));
        assert!(
            matches!(verdict, Verdict::Mismatch { .. }),
            "the stale marker must not vouch for rewritten content, got {verdict:?}"
        );
    }

    #[test]
    fn match_reports_the_identity_on_both_paths() {
        use crate::xattr_helpers::tests::supports_user_xattrs;
        use sha2::Digest as _;

        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("Packages");
        let payload = b"identity payload";
        std::fs::write(&path, payload).expect("write");
        let expected = sha256(&sha2::Sha256::digest(payload));
        let on_disk = FileIdentity::of(&std::fs::metadata(&path).expect("stat"));

        // The first verification hashes (and stamps the marker).
        let verdict = verify_file_sync(&path, &expected);
        let Verdict::Match { identity } = verdict else {
            unreachable!("expected Match on the hash path, got {verdict:?}");
        };
        assert_eq!(identity, on_disk);

        if supports_user_xattrs(&path) {
            let before = metrics::CLEANUP_CHECKSUM_SKIPS.get();
            let verdict = verify_file_sync(&path, &expected);
            let Verdict::Match { identity } = verdict else {
                unreachable!("expected Match on the marker path, got {verdict:?}");
            };
            assert!(
                metrics::CLEANUP_CHECKSUM_SKIPS.get() > before,
                "the second verification takes the marker path"
            );
            assert_eq!(identity, on_disk);
        }
    }
}
