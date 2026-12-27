use std::ffi::{OsStr, OsString};
use std::io;
use std::num::NonZero;

use hashbrown::HashSet;
use tracing::{debug, error, warn};

use crate::{
    cache_layout::CacheLayout,
    cache_paths::CachePath,
    deb_mirror::Mirror,
    error::ErrorReport,
    index_parser::{Digest, Stanza, StanzaStream, structured_lookup_key},
    limits::{PackagesCompression, check_packages_file_size, decompressed_limit, packages_reader},
    log_value::Quoted,
    metrics,
    mirror_health::{self, MirrorFault},
};

use super::engine::UnitStats;
use super::fetch::FetchedPackages;
use super::sweep::invalidate_metadata_for;
use super::verify::{Verdict, VerificationBatch};

/// How a `Filename:` value from a Packages stanza maps to a key in the
/// scanned candidate set.
#[derive(Clone, Copy)]
pub(super) enum KeyMapper<'a> {
    /// Structured pool: the cache flattens to basename.
    Basename,
    /// Flat repo, Packages co-located with the mirror root: key = relpath.
    Relpath,
    /// Flat repo, Packages fetched from an ancestor: `Filename:` values are
    /// relative to that ancestor. Keep only entries under `prefix` (which
    /// carries a trailing `/`); strip it. Entries outside the subtree map to
    /// `None` (they belong to a sibling).
    RelpathUnderPrefix { prefix: &'a str },
}

impl KeyMapper<'_> {
    pub(super) fn map<'a>(&self, filename: &'a str) -> Option<&'a str> {
        match self {
            Self::Basename => Some(structured_lookup_key(filename)),
            Self::Relpath => Some(filename),
            Self::RelpathUnderPrefix { prefix } => filename.strip_prefix(prefix),
        }
    }
}

pub(super) struct ReduceContext<'a> {
    /// Tree root the candidate keys are relative to.
    pub(super) root: &'a CachePath,
    pub(super) mirror: &'a Mirror,
    pub(super) layout: CacheLayout,
    /// Record checksum removals even if a later stanza fails to parse.
    pub(super) tally: &'a mut UnitStats,
    pub(super) keymap: KeyMapper<'a>,
}

/// Retain a referenced candidate and queue it for verification if its stanza
/// advertises a digest. Only the first matching stanza claims a candidate.
fn process_stanza(
    stanza: &Stanza,
    file_list: &mut HashSet<OsString>,
    ctx: &ReduceContext<'_>,
) -> Option<(CachePath, Digest)> {
    let lookup_key = ctx.keymap.map(stanza.filename()?)?;
    if !file_list.remove(OsStr::new(lookup_key)) {
        return None;
    }
    let expected = stanza.chosen_digest()?;
    Some((ctx.root.join(lookup_key), expected))
}

async fn apply_verdict(
    path: &CachePath,
    expected: &Digest,
    verdict: Verdict,
    ctx: &mut ReduceContext<'_>,
) {
    match verdict {
        Verdict::Match { identity: _ } => {}
        Verdict::NonRegular => {
            warn!(
                "Cache file {path} changed to non-regular between cleanup-collect and verify (concurrent swap); retaining without verification"
            );
        }
        Verdict::Mismatch {
            computed,
            size: pre_size,
        } => {
            warn!(
                "Cache file {path} failed {} verification (expected {}, computed {}); removing it",
                expected.algo().as_str(),
                const_hex::display(expected.as_slice()),
                const_hex::display(&*computed),
            );
            match tokio::fs::remove_file(path).await {
                Ok(()) => {
                    invalidate_metadata_for(path, ctx.mirror, ctx.layout);
                    metrics::CLEANUP_CHECKSUM_MISMATCHES.increment();
                    mirror_health::record(ctx.mirror, MirrorFault::Checksum);
                    ctx.tally.record_removal(pre_size);
                }
                Err(err) if err.kind() == io::ErrorKind::NotFound => {
                    debug!("Cache entry {path} vanished before it could be removed; skipping it");
                }
                Err(err) => {
                    ctx.tally.failed = true;
                    metrics::CACHE_IO_FAILURE.increment();
                    error!(
                        "Failed to remove checksum-mismatched cache file {path}; retaining it:  {}",
                        ErrorReport(&err)
                    );
                }
            }
        }
        Verdict::Vanished => {
            debug!("Cache entry {path} vanished before it could be verified; skipping it");
        }
        Verdict::Raced => {
            warn!(
                "Cache file {path} changed during {} verification; retaining (concurrent re-cache)",
                expected.algo().as_str(),
            );
        }
        Verdict::IoError(err) => {
            ctx.tally.failed = true;
            error!(
                "Failed to verify cache file {path} against its {} digest; retaining it:  {}",
                expected.algo().as_str(),
                ErrorReport(&err),
            );
        }
    }
}

/// Why a fetched `Packages` index could not be reduced against the candidate
/// set. The caller reports the failure and its effect on retention.
#[derive(Debug, thiserror::Error)]
pub(super) enum ReduceError {
    /// A gzip/xz index of zero bytes is malformed (both formats need at least
    /// a header), never "no stanzas" - only a raw index may be empty.
    #[error("compressed Packages index {filename} is zero bytes")]
    ZeroSizeCompressed { filename: Quoted<String> },
    /// Larger than `limits::packages_file_cap` allows; refused undecoded.
    #[error("Packages index {filename} is too large to decode")]
    TooLarge {
        filename: Quoted<String>,
        #[source]
        source: io::Error,
    },
    /// Decode/read failure, including the decompressed-size and line caps
    /// and a decompression bomb.
    #[error("failed to read Packages index {filename} (may exceed the size or line limit)")]
    Read {
        filename: Quoted<String>,
        #[source]
        source: io::Error,
    },
}

/// Cap on queued paths per mirror and on marker reads per blocking job.
const VERIFY_BATCH_SIZE: usize = 32;

/// Stream a (possibly compressed) Debian `Packages` file stanza by stanza,
/// reducing the candidate `file_list` and verifying matched cache files
/// against the stanza's `SHA256:`/`SHA512:` digest.
///
/// An unreadable or malformed index is an `Err` rather than a partial
/// reduction: reconciling against a partial reference set would grace-sweep
/// still-referenced debs. (`integrity::ingest_packages_file` deliberately
/// degrades instead.)
pub(super) async fn reduce_file_list(
    index: FetchedPackages,
    file_list: &mut HashSet<OsString>,
    ctx: &mut ReduceContext<'_>,
    buffer_size: usize,
) -> Result<(), ReduceError> {
    debug_assert!(!file_list.is_empty(), "avoid unnecessary work");

    let FetchedPackages {
        compression,
        name: filename,
        input,
        len,
    } = index;

    if let Err(source) = check_packages_file_size(compression, len) {
        return Err(ReduceError::TooLarge { filename, source });
    }

    let Some(compressed_size) = NonZero::new(len) else {
        return match compression {
            // A raw Packages file with zero stanzas is legal (e.g. a
            // freshly-created component with no published debs).
            PackagesCompression::Raw => Ok(()),
            PackagesCompression::Gz | PackagesCompression::Xz => {
                Err(ReduceError::ZeroSizeCompressed { filename })
            }
        };
    };

    let reader = packages_reader(
        input,
        compression,
        decompressed_limit(Some(compressed_size)),
        buffer_size,
    );

    // `filename` is the synthetic index name, so name the mirror as well.
    let mut stanzas = StanzaStream::new(
        reader,
        Stanza::new().with_source(format!("mirror {} index {filename}", ctx.mirror)),
    );
    let mut checks = Vec::new();
    let result = loop {
        let stanza = match stanzas.next().await {
            Ok(Some(stanza)) => stanza,
            Ok(None) => break Ok(()),
            Err(source) => break Err(ReduceError::Read { filename, source }),
        };
        if let Some(check) = process_stanza(stanza, file_list, ctx) {
            checks.push(check);
        }
        if file_list.is_empty() {
            break Ok(());
        }
        if checks.len() == VERIFY_BATCH_SIZE {
            verify_batch(std::mem::take(&mut checks), ctx).await;
        }
    };
    // A later decode error must not discard checks from valid stanzas.
    verify_batch(checks, ctx).await;
    result
}

async fn verify_batch(checks: Vec<(CachePath, Digest)>, ctx: &mut ReduceContext<'_>) {
    if checks.is_empty() {
        return;
    }
    let mut batch = VerificationBatch::new(checks);
    while let Some((path, expected, verdict)) = batch.next().await {
        apply_verdict(path, expected, verdict, ctx).await;
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    const BUFFER_SIZE: usize = 32 * 1024;

    use super::*;

    use crate::{
        limits::{MAX_COMPRESSED_PACKAGES_SIZE, MAX_INDEX_LINE_LEN, PackagesInput},
        test_support::{gzip, structured_mirror},
    };

    fn fetched(
        compression: PackagesCompression,
        file: std::fs::File,
        name: &str,
    ) -> FetchedPackages {
        let len = file.metadata().expect("stat fixture").len();
        FetchedPackages {
            compression,
            name: Quoted(name.to_owned()),
            input: PackagesInput::File(file),
            len,
        }
    }

    fn cands(keys: &[&str]) -> HashSet<OsString> {
        keys.iter().map(OsString::from).collect()
    }

    #[test]
    fn key_mapper_maps_each_layout() {
        assert_eq!(
            KeyMapper::Basename.map("pool/main/a/abc/abc_1.0_amd64.deb"),
            Some("abc_1.0_amd64.deb"),
        );
        assert_eq!(
            KeyMapper::Relpath.map("amd64/twilio-cli_5.0.0_amd64.deb"),
            Some("amd64/twilio-cli_5.0.0_amd64.deb"),
        );
        let km = KeyMapper::RelpathUnderPrefix { prefix: "amd64/" };
        assert_eq!(km.map("amd64/pkg.deb"), Some("pkg.deb"));
        assert_eq!(km.map("arm64/sibling.deb"), None);
    }

    #[test]
    fn process_stanza_flat_prefix_strips_in_subtree_and_drops_siblings() {
        // A flat mirror at `apt/amd64` reusing a Packages index fetched at
        // the ancestor `apt/`: `Filename:` values are relative to `apt/`.
        let mut file_list = cands(&["pkg.deb", "other.deb"]);
        let mirror = structured_mirror("example.com", "apt/amd64").as_flat();
        let mut tally = UnitStats::default();
        let ctx = ReduceContext {
            root: &CachePath::from("/tmp/cache"),
            mirror: &mirror,
            layout: CacheLayout::Flat,
            tally: &mut tally,
            keymap: KeyMapper::RelpathUnderPrefix { prefix: "amd64/" },
        };
        let mut sibling = Stanza::new();
        sibling.ingest_text("Filename: arm64/sibling.deb\n");
        assert!(process_stanza(&sibling, &mut file_list, &ctx).is_none());
        assert_eq!(file_list, cands(&["pkg.deb", "other.deb"]));

        // With no SHA advertised, the stanza retains the file unverified.
        let mut matched = Stanza::new();
        matched.ingest_text("Filename: amd64/pkg.deb\n");
        assert!(process_stanza(&matched, &mut file_list, &ctx).is_none());
        assert_eq!(file_list, cands(&["other.deb"]));
    }

    #[tokio::test]
    async fn reduce_file_list_skips_overlong_line_and_keeps_parsing() {
        use sha2::{Digest as _, Sha256};

        use crate::index_parser::hex_encode;

        let deb_body: &[u8] = b"payload";
        let deb_hash: [u8; 32] = Sha256::digest(deb_body).into();

        // A `Provides:` field far longer than the per-line cap (real
        // `experimental_main` packages like `librust-ruma` carry ~19 KiB
        // Provides lists).
        let mut raw = Vec::new();
        raw.extend_from_slice(b"Package: dummy\n");
        raw.extend_from_slice(b"Filename: pool/d/dummy/dummy_1.0_amd64.deb\n");
        raw.extend_from_slice(b"Provides: ");
        raw.resize(raw.len() + MAX_INDEX_LINE_LEN + 1024, b'a');
        raw.push(b'\n');
        let sha_line = format!("SHA256: {}\n", hex_encode(&deb_hash));
        raw.extend_from_slice(sha_line.as_bytes());
        raw.extend_from_slice(b"\n");

        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("Packages");
        tokio::fs::write(&path, &raw).await.expect("write fixture");
        let file = std::fs::File::open(&path).expect("open fixture");

        tokio::fs::write(dir.path().join("dummy_1.0_amd64.deb"), deb_body)
            .await
            .expect("write deb");
        let (result, file_list) = reduce_keys(
            fetched(PackagesCompression::Raw, file, "Packages"),
            dir.path(),
            &["dummy_1.0_amd64.deb", "keep-me.deb"],
        )
        .await;
        result.expect("oversize lines must be skipped, not aborted");

        assert!(
            !file_list.contains(OsStr::new("dummy_1.0_amd64.deb")),
            "matching stanza after a skipped line must still remove the file"
        );
        assert!(
            file_list.contains(OsStr::new("keep-me.deb")),
            "unrelated entries must be left in place"
        );
    }

    /// Contents of the one cached deb [`INDEX_RAW`] vouches for.
    const KEPT_DEB: &[u8] = b"deb";

    /// A small index: `kept` with the SHA256 of [`KEPT_DEB`], and a
    /// digest-less `nodigest` (retained without verification).
    const INDEX_RAW: &[u8] = b"Package: kept\n\
        Filename: pool/main/k/kept/kept_1_amd64.deb\n\
        SHA256: 9cfa1468c93fc18652e34a000f0c6614b0fa18f6f4887477ad9b0d36ca6a7eaa\n\
        \n\
        Package: nodigest\n\
        Filename: pool/main/n/nodigest/nodigest_1_amd64.deb\n\
        \n";

    /// [`INDEX_RAW`] through `xz -c --check=crc32` (the crate depends on no
    /// xz encoder).
    const INDEX_XZ: &[u8] = &[
        0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00, 0x00, 0x01, 0x69, 0x22, 0xde, 0x36, 0x04, 0xc0, 0x96,
        0x01, 0xcb, 0x01, 0x21, 0x01, 0x16, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x76, 0x2a,
        0xeb, 0x91, 0xe0, 0x00, 0xca, 0x00, 0x8e, 0x5d, 0x00, 0x28, 0x18, 0x48, 0x66, 0xdb, 0xda,
        0x30, 0x85, 0xfe, 0x16, 0xe8, 0x23, 0xf8, 0x32, 0xd4, 0x22, 0xe4, 0x41, 0x49, 0xd9, 0x0e,
        0xff, 0x19, 0xb9, 0xa6, 0x03, 0xb2, 0x04, 0x9c, 0x35, 0x24, 0x78, 0x7e, 0x4b, 0xc5, 0x8e,
        0xb3, 0x46, 0x54, 0x3a, 0xc7, 0x6b, 0x82, 0xd8, 0xda, 0x1e, 0xe9, 0xf6, 0x75, 0x0a, 0x6e,
        0x94, 0x89, 0xeb, 0xa4, 0x28, 0xbf, 0x63, 0xd3, 0x08, 0x7e, 0x93, 0x47, 0x0f, 0xc9, 0xc0,
        0x3c, 0x04, 0xf3, 0xbf, 0x97, 0x2a, 0x3d, 0x77, 0x9c, 0xdf, 0x51, 0x6c, 0x4d, 0xee, 0x1b,
        0xc3, 0x39, 0xca, 0x12, 0x20, 0x11, 0x55, 0x97, 0x1b, 0x1e, 0xff, 0x38, 0x25, 0xc7, 0x57,
        0xd9, 0xbb, 0x64, 0x5d, 0x50, 0x6c, 0xba, 0x3a, 0xc7, 0x64, 0xae, 0x83, 0xa3, 0x91, 0x6d,
        0xc2, 0x2d, 0x48, 0xfe, 0xc2, 0xb9, 0x03, 0xc7, 0x8e, 0x87, 0x79, 0x4f, 0x02, 0x7c, 0xb7,
        0x4d, 0xe6, 0x2a, 0x4d, 0x21, 0x92, 0xea, 0x24, 0x25, 0xd2, 0xc4, 0x0d, 0xde, 0xd3, 0xa2,
        0x40, 0x00, 0x00, 0x00, 0x49, 0xf4, 0x12, 0xec, 0x00, 0x01, 0xae, 0x01, 0xcb, 0x01, 0x00,
        0x00, 0xc3, 0x8e, 0xad, 0x7d, 0x3e, 0x30, 0x0d, 0x8b, 0x02, 0x00, 0x00, 0x00, 0x00, 0x01,
        0x59, 0x5a,
    ];

    fn encoded_index(compression: PackagesCompression) -> Vec<u8> {
        match compression {
            PackagesCompression::Raw => INDEX_RAW.to_vec(),
            PackagesCompression::Gz => gzip(INDEX_RAW),
            PackagesCompression::Xz => INDEX_XZ.to_vec(),
        }
    }

    /// Hyper's buffered file, or the bridge's bytes.
    #[derive(Debug, Clone, Copy)]
    enum Via {
        File,
        Bytes,
    }

    fn index_via(via: Via, compression: PackagesCompression, bytes: Vec<u8>) -> FetchedPackages {
        match via {
            Via::File => {
                use std::io::{Seek as _, Write as _};
                let mut file = tempfile::tempfile().expect("tempfile");
                file.write_all(&bytes).expect("write index");
                file.rewind().expect("rewind index");
                fetched(compression, file, "packages")
            }
            Via::Bytes => FetchedPackages {
                compression,
                name: Quoted("packages".to_owned()),
                len: bytes.len() as u64,
                input: PackagesInput::Bytes(bytes.into()),
            },
        }
    }

    /// Reduce `keys`, structured-pool candidates below `root`, against
    /// `index`; returns the outcome and the candidates left.
    async fn reduce_keys(
        index: FetchedPackages,
        root: &Path,
        keys: &[&str],
    ) -> (Result<(), ReduceError>, HashSet<OsString>) {
        let mirror = structured_mirror("example.com", "debian");
        let mut file_list = cands(keys);
        let mut tally = UnitStats::default();
        let mut ctx = ReduceContext {
            root: &CachePath::from(root),
            mirror: &mirror,
            layout: CacheLayout::StructuredPool,
            tally: &mut tally,
            keymap: KeyMapper::Basename,
        };
        let result = reduce_file_list(index, &mut file_list, &mut ctx, BUFFER_SIZE).await;
        (result, file_list)
    }

    #[tokio::test]
    async fn reduce_file_list_decodes_files_and_bytes_alike() {
        let dir = tempfile::tempdir().expect("tempdir");
        let kept = dir.path().join("kept_1_amd64.deb");
        tokio::fs::write(&kept, KEPT_DEB).await.expect("write deb");

        for compression in [
            PackagesCompression::Raw,
            PackagesCompression::Gz,
            PackagesCompression::Xz,
        ] {
            for via in [Via::File, Via::Bytes] {
                let index = index_via(via, compression, encoded_index(compression));
                let (result, left) = reduce_keys(
                    index,
                    dir.path(),
                    &[
                        "kept_1_amd64.deb",
                        "nodigest_1_amd64.deb",
                        "unreferenced.deb",
                    ],
                )
                .await;
                assert!(result.is_ok(), "{compression:?} via {via:?}: {result:?}");
                assert_eq!(
                    left,
                    cands(&["unreferenced.deb"]),
                    "{compression:?} via {via:?}"
                );
                assert!(kept.exists(), "a verified deb stays cached");
            }
        }
    }

    #[tokio::test]
    async fn parent_index_mismatch_is_accounted_even_if_parsing_later_fails() {
        use crate::{
            cache_layout::CacheEntryKeyRef,
            cache_metadata::{self, UpstreamMetadata},
            cache_quota::accounted_size,
        };
        use std::sync::Arc;

        let dir = tempfile::tempdir().expect("flat pool");
        let owner = structured_mirror("example.org", "debian/pool/main/k/kept").as_flat();
        let name = "kept_1_amd64.deb";
        let file = dir.path().join(name);
        std::fs::write(&file, b"bad").expect("mismatched deb");
        let metadata = Arc::new(UpstreamMetadata::default());
        let key = CacheEntryKeyRef::new(&owner, name, CacheLayout::Flat);
        cache_metadata::store().set(&key, Arc::clone(&metadata));

        let mut raw = INDEX_RAW.to_vec();
        raw.extend_from_slice(b"Package: bad\nFilename: pool/\xff.deb\n\n");
        let index = index_via(Via::Bytes, PackagesCompression::Raw, raw);
        let mut files = cands(&[name, "other.deb"]);
        let mut tally = UnitStats::default();
        let mut ctx = ReduceContext {
            root: &dir.path().into(),
            mirror: &owner,
            layout: CacheLayout::Flat,
            tally: &mut tally,
            keymap: KeyMapper::RelpathUnderPrefix {
                prefix: "pool/main/k/kept/",
            },
        };
        let result = reduce_file_list(index, &mut files, &mut ctx, BUFFER_SIZE).await;
        assert!(matches!(result, Err(ReduceError::Read { .. })));
        assert_eq!(files, cands(&["other.deb"]));
        assert!(!file.exists());
        assert_eq!(tally.removed, 1);
        assert_eq!(tally.bytes_removed, accounted_size(3));
        assert_eq!(Arc::strong_count(&metadata), 1, "owner's metadata evicted");
    }

    /// The malformed tail (a `Filename:` that is not UTF-8) is never decoded
    /// once every candidate is referenced, while it still fails a reduce that
    /// has candidates left.
    #[tokio::test]
    async fn reduce_file_list_stops_reading_once_every_candidate_is_referenced() {
        let dir = tempfile::tempdir().expect("tempdir");
        tokio::fs::write(dir.path().join("kept_1_amd64.deb"), KEPT_DEB)
            .await
            .expect("write deb");
        let mut raw = INDEX_RAW.to_vec();
        raw.extend_from_slice(b"Package: tail\nFilename: pool/main/t/tail/\xff\xfe.deb\n\n");

        for via in [Via::File, Via::Bytes] {
            let index = index_via(via, PackagesCompression::Raw, raw.clone());
            let (result, left) = reduce_keys(index, dir.path(), &["kept_1_amd64.deb"]).await;
            assert!(result.is_ok(), "via {via:?}: {result:?}");
            assert!(left.is_empty());

            let index = index_via(via, PackagesCompression::Raw, raw.clone());
            let (result, left) =
                reduce_keys(index, dir.path(), &["kept_1_amd64.deb", "unreferenced.deb"]).await;
            assert!(
                matches!(result, Err(ReduceError::Read { .. })),
                "via {via:?}: {result:?}"
            );
            assert!(left.contains(OsStr::new("unreferenced.deb")));
        }
    }

    #[tokio::test]
    async fn verify_full_batch_and_pending_mismatches_before_index_error() {
        use sha2::Digest as _;
        use std::io::Write as _;

        use crate::index_parser::hex_encode;

        let dir = tempfile::tempdir().expect("tempdir");
        let names: Vec<_> = (0..=VERIFY_BATCH_SIZE)
            .map(|i| format!("pkg{i}.deb"))
            .collect();
        let keys: Vec<_> = names
            .iter()
            .map(String::as_str)
            .chain(["unreferenced.deb"])
            .collect();
        let digest = hex_encode(&sha2::Sha256::digest(KEPT_DEB));
        let changed = hex_encode(&sha2::Sha256::digest(b"rebuilt"));
        let mut original = Vec::new();
        let mut updated = Vec::new();
        for (i, name) in names.iter().enumerate() {
            std::fs::write(dir.path().join(name), KEPT_DEB).unwrap();
            writeln!(original, "Filename: {name}\nSHA256: {digest}\n").unwrap();
            // The new index changes one digest in the first batch and
            // another in the partial batch just before the malformed row.
            let expected = if i == 1 || i == VERIFY_BATCH_SIZE {
                &changed
            } else {
                &digest
            };
            writeln!(updated, "Filename: {name}\nSHA256: {expected}\n").unwrap();
        }
        let index = index_via(Via::Bytes, PackagesCompression::Raw, original);
        reduce_keys(index, dir.path(), &keys).await.0.unwrap();

        updated.extend_from_slice(b"Filename: bad\xff.deb\n\n");
        let index = index_via(Via::Bytes, PackagesCompression::Raw, updated);
        let (result, left) = reduce_keys(index, dir.path(), &keys).await;
        assert!(matches!(result, Err(ReduceError::Read { .. })));
        assert_eq!(left, cands(&["unreferenced.deb"]));
        for (i, name) in names.iter().enumerate() {
            assert_eq!(
                dir.path().join(name).exists(),
                i != 1 && i != VERIFY_BATCH_SIZE,
                "{name}"
            );
        }
    }

    /// A Latin-1 `Description:` in a third-party index reduces like any
    /// other, while a `Filename:` that is not UTF-8 still bails the mirror.
    #[tokio::test]
    async fn reduce_file_list_reads_only_tracked_fields_as_utf8() {
        let dir = tempfile::tempdir().expect("tempdir");
        tokio::fs::write(dir.path().join("kept_1_amd64.deb"), KEPT_DEB)
            .await
            .expect("write deb");
        let mut latin1 = b"Package: other\nDescription: \xe9t\xe9 cr\xe8me\n na\xefve\n\n".to_vec();
        latin1.extend_from_slice(INDEX_RAW);
        let mut bad_filename = INDEX_RAW.to_vec();
        bad_filename.extend_from_slice(b"Package: bad\nFilename: pool/main/b/bad/\xe9.deb\n\n");
        let keys = ["kept_1_amd64.deb", "unreferenced.deb"];

        for via in [Via::File, Via::Bytes] {
            let index = index_via(via, PackagesCompression::Raw, latin1.clone());
            let (result, left) = reduce_keys(index, dir.path(), &keys).await;
            assert!(result.is_ok(), "via {via:?}: {result:?}");
            assert_eq!(left, cands(&["unreferenced.deb"]), "via {via:?}");

            let index = index_via(via, PackagesCompression::Raw, bad_filename.clone());
            let (result, left) = reduce_keys(index, dir.path(), &keys).await;
            assert!(
                matches!(
                    &result,
                    Err(ReduceError::Read { source, .. })
                        if source.kind() == io::ErrorKind::InvalidData
                ),
                "via {via:?}: {result:?}"
            );
            assert!(left.contains(OsStr::new("unreferenced.deb")));
        }
    }

    #[tokio::test]
    async fn reduce_file_list_guards_files_and_bytes_alike() {
        let root = Path::new("/nonexistent");
        let keys = ["keep-me.deb"];
        // 4 MiB of newlines gzips to a few KiB, far past the ratio cap.
        let bomb = gzip(&vec![b'\n'; 4 * 1024 * 1024]);

        for via in [Via::File, Via::Bytes] {
            let (result, left) = reduce_keys(
                index_via(via, PackagesCompression::Raw, Vec::new()),
                root,
                &keys,
            )
            .await;
            assert!(result.is_ok(), "via {via:?}: {result:?}");
            assert_eq!(left.len(), 1);

            for compression in [PackagesCompression::Gz, PackagesCompression::Xz] {
                let (result, left) =
                    reduce_keys(index_via(via, compression, Vec::new()), root, &keys).await;
                assert!(
                    matches!(
                        &result,
                        Err(ReduceError::ZeroSizeCompressed { filename }) if filename.as_str() == "packages"
                    ),
                    "{compression:?} via {via:?}: {result:?}"
                );
                assert_eq!(left.len(), 1);

                let (result, left) = reduce_keys(
                    index_via(via, compression, b"not a compressed stream".to_vec()),
                    root,
                    &keys,
                )
                .await;
                assert!(
                    matches!(result, Err(ReduceError::Read { .. })),
                    "{compression:?} via {via:?}: {result:?}"
                );
                assert_eq!(left.len(), 1);
            }

            let (result, _) = reduce_keys(
                index_via(via, PackagesCompression::Gz, bomb.clone()),
                root,
                &keys,
            )
            .await;
            assert!(
                matches!(
                    &result,
                    Err(ReduceError::Read { filename, .. }) if filename.as_str() == "packages"
                ),
                "via {via:?}: {result:?}"
            );

            // All zeroes (no xz header), so a decode attempt would fail as a
            // read instead.
            let mut oversized = index_via(via, PackagesCompression::Xz, Vec::new());
            oversized.len = MAX_COMPRESSED_PACKAGES_SIZE.get() + 1;
            match &mut oversized.input {
                PackagesInput::File(file) => {
                    file.set_len(oversized.len).expect("extend sparse");
                }
                PackagesInput::Bytes(bytes) => {
                    *bytes = vec![0; usize::try_from(oversized.len).expect("fits")].into();
                }
            }
            let (result, left) = reduce_keys(oversized, root, &keys).await;
            assert!(
                matches!(
                    &result,
                    Err(ReduceError::TooLarge { filename, .. }) if filename.as_str() == "packages"
                ),
                "via {via:?}: {result:?}"
            );
            assert_eq!(left.len(), 1);
        }
    }
}
