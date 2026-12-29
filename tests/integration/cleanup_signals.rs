//! SIGUSR2-triggered cleanup cycles (reconciliation, checksums, partials) plus SIGUSR1 / SIGTERM handling.

use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;

use tempfile::TempDir;

use crate::mock_upstream::*;
use crate::testbed::*;

// ---------------------------------------------------------------------------
// Signal handling: SIGUSR1 (log reopen), SIGUSR2 (force cleanup)
// ---------------------------------------------------------------------------

#[test]
fn sigusr2_triggers_cleanup_task() {
    let server = TestServer::start();
    server.run_cleanup(0);

    // Server must still respond afterwards.
    assert_eq!(webif_get(&server, "/").status(), 200);
}

#[test]
fn sigusr2_cleanup_with_registered_mirror_skips_empty_dir() {
    // Seed a Packages.gz so a request to it registers the mirror in the
    // database. A cache hit only refreshes an *existing* origin row, never
    // creates one (`database_task.rs`, `a_cache_hit_sighting_never_creates_an_origin`),
    // so the mirror has no origins. With no .deb files in the mirror cache dir
    // either, the structured-pool reconcile unit returns right after its file
    // listing, before any index source runs — no upstream fetches for
    // Packages.xz/Packages (which would otherwise stall on connection retries).
    let extra = "allowed_mirrors = ['127.0.0.1']\n\
                 https_upgrade_mode = 'Never'";
    let server = TestServer::start_with_config(extra);

    server.seed_cache(
        "127.0.0.1/debian/dists/sid_main_binary-amd64_Packages.gz",
        b"Package: stub\nFilename: pool/main/s/stub/stub_1.0_amd64.deb\n",
    );

    // Hit Packages.gz so the mirror+origin is registered.
    assert_served(
        &server,
        "http://127.0.0.1/debian/dists/sid/main/binary-amd64/Packages.gz",
        b"Package: stub\nFilename: pool/main/s/stub/stub_1.0_amd64.deb\n",
    );
    server.wait_for_mirror_registered("127.0.0.1/debian");

    // `run_cleanup` asserts the one mirror was found and the cycle finished.
    server.run_cleanup(1);
    // An empty pool ends the unit before its index sources: the structured
    // resolver, which logs the origin enumeration, never runs.
    assert!(
        !server.log_has("cached deb files for mirror 127.0.0.1/debian"),
        "an empty pool must not reach the origin enumeration"
    );
    assert_eq!(webif_get(&server, "/").status(), 200);
}

/// With one upstream slot, the second mirror used to get a local 503
/// while the first was probing for its Packages index.
#[test]
fn cleanup_fetches_both_mirrors_with_one_upstream_slot() {
    let upstream = MockUpstream::routing(|req| {
        if req.is_get_of("/Packages") {
            ResponseSpec::new(200, b"Package: foo\nFilename: foo_1.0_amd64.deb\n\n")
        } else {
            ResponseSpec::new(404, b"")
        }
    });
    let server = TestServer::for_mock("max_upstream_downloads = 1");
    // Two flat cache hits register the mirrors without fetching either index.
    for mirror in ["alpha", "beta"] {
        let path = format!("/{mirror}/foo_1.0_amd64.deb");
        server.seed_cache(&upstream.cache_rel(&format!("flat{path}")), b"deb");
        assert_served(&server, upstream.url(&path), b"deb");
        server.wait_for_mirror_registered(&upstream.cache_rel(mirror));
    }

    server.run_cleanup(2);
    let paths = upstream.recorded_paths();
    for mirror in ["alpha", "beta"] {
        assert!(paths.contains(&format!("/{mirror}/Packages")), "{paths:?}");
    }
    assert!(!server.log_has("Max upstream downloads"));
}

/// Cleanup fetches a cacheable index. Its first redirect is followed, but a
/// second redirect ends this fetch even when the next mirror is permitted.
#[test]
fn cleanup_follows_only_one_redirect_for_an_index() {
    let last = MockUpstream::status(200, b"too far");
    let target = MockUpstream::fixed(
        ResponseSpec::new(307, b"moved").header(format!("Location: {}", last.url("/last"))),
    );
    let location = target.url("/index?version=1");
    let mirror = MockUpstream::routing(move |req| {
        if req.is_get_of("/Packages") {
            ResponseSpec::new(302, b"moved").header(format!("Location: {location}"))
        } else {
            ResponseSpec::new(404, b"")
        }
    });
    let server = TestServer::for_mock("");
    server.seed_cache(&mirror.cache_rel("flat/apt/foo_1.0_amd64.deb"), b"deb");
    assert_served(&server, mirror.url("/apt/foo_1.0_amd64.deb"), b"deb");
    server.wait_for_mirror_registered(&mirror.cache_rel("apt"));
    server.run_cleanup(1);

    assert_eq!(target.only_request().path(), "/index?version=1");
    assert_eq!(last.connection_count(), 0);
}

#[test]
fn cleanup_enumerates_udeb_in_structured_layout() {
    // Regression: an earlier `scan_cached_files` filter admitted only
    // `.deb` extensions, so `.udeb`/`.ddeb` packages cached in the structured
    // layout were never enumerated and persisted indefinitely. Verifies the
    // per-mirror "Found N active origins and M cached deb files" log line
    // counts both the .deb and the .udeb. With no active origins registered,
    // the cleanup skips the per-origin Packages-fetch loop and proceeds to
    // the deletion loop, where the KEEP_SPAN grace preserves freshly-seeded
    // files — sufficient to observe enumeration without backdating birth time.
    let extra = "allowed_mirrors = ['127.0.0.1']\n\
                 https_upgrade_mode = 'Never'";
    let server = TestServer::start_with_config(extra);

    server.seed_cache(
        "127.0.0.1/debian/dists/sid_main_binary-amd64_Packages.gz",
        b"Package: stub\nFilename: pool/main/s/stub/stub_1.0_amd64.deb\n",
    );
    server.seed_cache("127.0.0.1/debian/stub_1.0_amd64.deb", b"deb-content");
    server.seed_cache("127.0.0.1/debian/inst_1.0_amd64.udeb", b"udeb-content");

    assert_served(
        &server,
        "http://127.0.0.1/debian/dists/sid/main/binary-amd64/Packages.gz",
        b"Package: stub\nFilename: pool/main/s/stub/stub_1.0_amd64.deb\n",
    );
    server.wait_for_mirror_registered("127.0.0.1/debian");

    server.run_cleanup(1);
    // Pre-fix: only `.deb` would be enumerated, log would say "1 cached deb files".
    assert!(
        server.log_has("Found 0 active origins and 2 cached deb files"),
        "cleanup must enumerate both .deb and .udeb in the structured layout"
    );

    assert!(
        server
            .cache_dir()
            .join("127.0.0.1/debian/stub_1.0_amd64.deb")
            .exists(),
        ".deb must survive: KEEP_SPAN grace protects freshly-seeded files"
    );
    assert!(
        server
            .cache_dir()
            .join("127.0.0.1/debian/inst_1.0_amd64.udeb")
            .exists(),
        ".udeb must survive cleanup as well"
    );
}

#[test]
fn cleanup_verifies_checksums_and_removes_mismatched_deb() {
    let good_content: &[u8] = b"GOOD deb content -- the on-disk file matches this hash";
    let bad_on_disk: &[u8] = b"CORRUPT deb content currently on disk";
    let stale_expected: &[u8] = b"STALE deb content the Packages stanza claims";
    let nohash_content: &[u8] = b"NOHASH deb content with no stanza checksum";

    let good_sha256 = sha256_hex(good_content);
    // The Packages stanza for `bad` advertises the hash of *stale_expected*,
    // which differs from the corrupt content currently on disk, so cleanup
    // must remove the cache file.
    let bad_stanza_sha256 = sha256_hex(stale_expected);

    let packages_body = format!(
        "Package: goodpkg\n\
         Filename: pool/main/g/goodpkg/good_1.0_amd64.deb\n\
         SHA256: {good_sha256}\n\
         \n\
         Package: badpkg\n\
         Filename: pool/main/b/badpkg/bad_1.0_amd64.deb\n\
         SHA256: {bad_stanza_sha256}\n\
         \n\
         Package: nohashpkg\n\
         Filename: pool/main/n/nohash/nohash_1.0_amd64.deb\n\
         \n",
    );

    let packages_bytes = packages_body.into_bytes();
    let upstream = MockUpstream::routing(move |req| {
        // 404 for `Packages.xz` / `Packages.gz` so the cleanup's per-origin
        // fetch falls through to raw `Packages`, which gets the body.
        if req.is_get_of("/debian/dists/sid/main/binary-amd64/Packages") {
            ResponseSpec::new(200, &packages_bytes).header("Content-Type: application/octet-stream")
        } else {
            ResponseSpec::new(404, Vec::new())
        }
    });
    let server = TestServer::for_mock("db_batch_flush_interval_secs = 1");

    server.seed_cache(
        &upstream.cache_rel("debian/good_1.0_amd64.deb"),
        good_content,
    );
    server.seed_cache(&upstream.cache_rel("debian/bad_1.0_amd64.deb"), bad_on_disk);
    server.seed_cache(
        &upstream.cache_rel("debian/nohash_1.0_amd64.deb"),
        nohash_content,
    );

    // Register mirror + origin with a raw Packages request the mock answers
    // 200: an origin is only recorded for an answered request, so the 404'd
    // `.gz` form would mint nothing.  We only need the row to land in the DB
    // before SIGUSR2.
    let _registration_resp =
        server.get(upstream.url("/debian/dists/sid/main/binary-amd64/Packages"));

    // The origin row must be persisted before the cleanup task reads it back.
    server.run_cleanup_after_flush(1);
    assert!(
        server.log_has("failed SHA256 verification"),
        "cleanup must warn about the SHA256 mismatch"
    );
    assert!(
        server.log_has("no SHA256/SHA512"),
        "cleanup must warn about the missing-hash stanza"
    );

    let cache_dir = server.cache_dir();
    assert!(
        cache_dir
            .join(upstream.cache_rel("debian/good_1.0_amd64.deb"))
            .exists(),
        "good deb must remain: checksum matched"
    );
    assert!(
        !cache_dir
            .join(upstream.cache_rel("debian/bad_1.0_amd64.deb"))
            .exists(),
        "bad deb must be removed: checksum mismatched"
    );
    assert!(
        cache_dir
            .join(upstream.cache_rel("debian/nohash_1.0_amd64.deb"))
            .exists(),
        "no-hash deb must remain: stanza had no SHA256/SHA512 to verify against"
    );
}

/// A deb verified by one cleanup cycle carries the `cleanup_verified` memo.
/// Rewriting it in place with different bytes of the same length keeps its
/// inode and size, so only the mtime the write sets tells it apart: the next
/// cycle must re-hash and remove it, not take the memo's fast path and keep
/// serving the corrupted file.
///
/// Protection beyond `docs/threat-model.md`, which promises no detection of
/// an outside rewrite: this pins the memo's mtime binding while the code has
/// it, and goes when that does.
#[test]
fn cleanup_rehashes_a_verified_deb_rewritten_in_place() {
    use std::os::unix::fs::MetadataExt as _;

    let content: &[u8] = b"VERIFIED deb content the Packages stanza vouches for";
    let packages_bytes = format!(
        "Package: memopkg\n\
         Filename: pool/main/m/memopkg/memo_1.0_amd64.deb\n\
         SHA256: {}\n\
         \n",
        sha256_hex(content)
    )
    .into_bytes();
    let upstream = MockUpstream::routing(move |req| {
        // 404 for `Packages.xz` / `Packages.gz`: cleanup falls through to raw.
        if req.is_get_of("/debian/dists/sid/main/binary-amd64/Packages") {
            ResponseSpec::new(200, &packages_bytes).header("Content-Type: application/octet-stream")
        } else {
            ResponseSpec::new(404, Vec::new())
        }
    });
    let server = TestServer::for_mock("db_batch_flush_interval_secs = 1");
    let deb_rel = upstream.cache_rel("debian/memo_1.0_amd64.deb");
    server.seed_cache(&deb_rel, content);
    let deb_path = server.cache_dir().join(&deb_rel);

    // Register mirror + origin with an answered raw Packages request.
    let _registration_resp =
        server.get(upstream.url("/debian/dists/sid/main/binary-amd64/Packages"));

    // First cycle: the digest matches and the memo is stamped. Asserting the
    // marker keeps the test from passing vacuously where no memo is written.
    server.run_cleanup_after_flush(1);
    assert!(
        !server.log_has("failed SHA256 verification"),
        "the seeded deb matches its stanza"
    );
    let marker = xattr::get(&deb_path, "user.apt_cacher_rs.cleanup_verified")
        .expect("read the cleanup marker")
        .expect("the first cycle must stamp the cleanup marker");
    let marker = String::from_utf8(marker).expect("the marker is text");
    let stamped = std::fs::metadata(&deb_path).expect("stat the verified deb");
    assert!(
        marker.starts_with(&format!(
            "{}:{}:{}.",
            stamped.ino(),
            stamped.len(),
            stamped.mtime()
        )),
        "the marker must bind the verified file's identity: {marker}"
    );

    // Rewrite in place: same inode and length, different bytes. Pin the mtime
    // past the stamped one so a coarse timestamp tick cannot hide the write.
    std::fs::write(&deb_path, vec![b'X'; content.len()]).expect("rewrite in place");
    std::fs::set_times(
        &deb_path,
        std::fs::FileTimes::new()
            .set_modified(stamped.modified().expect("mtime") + Duration::from_secs(60)),
    )
    .expect("set mtime");
    let rewritten = std::fs::metadata(&deb_path).expect("stat the rewritten deb");
    assert_eq!(
        (rewritten.ino(), rewritten.len()),
        (stamped.ino(), stamped.len()),
        "the rewrite must keep inode and size"
    );

    server.run_cleanup(1);
    assert!(
        server.log_has("failed SHA256 verification"),
        "the second cycle must re-hash the rewritten deb"
    );
    assert!(!deb_path.exists(), "the corrupted deb must be removed");
}

/// A `Packages` index that comes back empty fails cleanup's reference fetch
/// in every build, so the mirror is skipped this cycle instead of reconciled
/// against an empty reference set (which would grace-sweep every cached deb
/// of the mirror). Hyper builds fetch through the planner and download path;
/// the hyper-less bridge (`splice/cleanup_bridge.rs`) rejects the empty body
/// itself.
#[test]
fn cleanup_skips_a_mirror_whose_packages_index_comes_back_empty() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    for (framing, empty) in [
        ("Content-Length: 0", ResponseSpec::new(200, Vec::new())),
        ("chunked", ResponseSpec::chunked(200, &[])),
    ] {
        let packages: &[u8] = b"Package: keep\nFilename: pool/main/k/keep/keep_1.0_amd64.deb\n\n";
        // The client's registration request gets the real index (an origin
        // row is only minted for an answered request); every later fetch of
        // it is empty.
        let index_served = Arc::new(AtomicBool::new(false));
        let upstream = MockUpstream::routing(move |req| {
            if !req.is_get_of("/debian/dists/sid/main/binary-amd64/Packages") {
                ResponseSpec::new(404, Vec::new())
            } else if index_served.swap(true, Ordering::SeqCst) {
                empty.clone()
            } else {
                ResponseSpec::new(200, packages)
            }
        });
        let server = TestServer::for_mock("db_batch_flush_interval_secs = 1");
        let deb_rel = upstream.cache_rel("debian/keep_1.0_amd64.deb");
        server.seed_cache(&deb_rel, b"cached deb content");

        assert_served(
            &server,
            upstream.url("/debian/dists/sid/main/binary-amd64/Packages"),
            packages,
        );
        // Past the 30 s freshness window, so cleanup fetches the index
        // upstream instead of reading the cached copy.
        let cached_index = server.wait_for_cached(
            &upstream.cache_rel("debian/dists/sid_main_binary-amd64_Packages"),
            packages.len(),
        );
        backdate(&cached_index, Duration::from_mins(2));

        server.run_cleanup_after_flush(1);
        assert!(
            server.log_has("Failed to fetch the Packages index for host"),
            "{framing}: an empty index must fail cleanup's reference fetch:\n{}",
            server.log_snapshot().join("\n")
        );
        assert!(
            !server.log_has("unreferenced deb files for mirror"),
            "{framing}: the mirror must not be reconciled"
        );
        assert!(
            server.cache_dir().join(&deb_rel).exists(),
            "{framing}: the cached deb must be kept"
        );
        assert!(
            upstream
                .recorded_paths()
                .iter()
                .filter(|path| path.ends_with("/binary-amd64/Packages"))
                .count()
                >= 2,
            "{framing}: cleanup must have fetched the index upstream: {:?}",
            upstream.recorded_paths()
        );
    }
}

/// `max_object_size` bounds cleanup's index downloads in every build: a
/// declared `Content-Length` above it is refused before the body is read,
/// and a body without one fails once it grows past it. Either way the fetch
/// fails, and this fixture's structured mirror is skipped (a flat one would
/// use another index source or age out). Hyper builds fetch through the planner;
/// the hyper-less bridge (`splice/cleanup_bridge.rs`) applies the cap itself.
#[test]
fn cleanup_skips_a_mirror_whose_packages_index_exceeds_max_object_size() {
    use std::fmt::Write as _;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    // `max_object_size = '1Mi'`, the smallest the daemon accepts.
    const MAX_OBJECT_SIZE: usize = 1024 * 1024;
    let packages: &[u8] = b"Package: keep\nFilename: pool/main/k/keep/keep_1.0_amd64.deb\n\n";
    // A well-formed index, so only the size cap can fail the fetch.
    let mut oversized = String::from_utf8(packages.to_vec()).expect("ASCII index");
    for i in 0.. {
        if oversized.len() > MAX_OBJECT_SIZE {
            break;
        }
        write!(
            oversized,
            "Package: pad{i}\nFilename: pool/main/p/pad{i}/pad{i}_1.0_amd64.deb\n\n"
        )
        .expect("String write");
    }

    for (framing, oversized) in [
        (
            "Content-Length",
            ResponseSpec::new(200, oversized.as_bytes()),
        ),
        (
            "chunked",
            ResponseSpec::chunked(200, &[oversized.as_bytes()]),
        ),
    ] {
        // The client's registration request gets a small index; every later
        // fetch of it is oversized.
        let index_served = Arc::new(AtomicBool::new(false));
        let upstream = MockUpstream::routing(move |req| {
            if !req.is_get_of("/debian/dists/sid/main/binary-amd64/Packages") {
                ResponseSpec::new(404, Vec::new())
            } else if index_served.swap(true, Ordering::SeqCst) {
                oversized.clone()
            } else {
                ResponseSpec::new(200, packages)
            }
        });
        let server =
            TestServer::for_mock("db_batch_flush_interval_secs = 1\nmax_object_size = '1Mi'");
        let deb_rel = upstream.cache_rel("debian/keep_1.0_amd64.deb");
        server.seed_cache(&deb_rel, b"cached deb content");

        assert_served(
            &server,
            upstream.url("/debian/dists/sid/main/binary-amd64/Packages"),
            packages,
        );
        // Past the 30 s freshness window, so cleanup fetches the index
        // upstream instead of reading the cached copy.
        let cached_index = server.wait_for_cached(
            &upstream.cache_rel("debian/dists/sid_main_binary-amd64_Packages"),
            packages.len(),
        );
        backdate(&cached_index, Duration::from_mins(2));

        server.run_cleanup_after_flush(1);
        assert!(
            server.log_has("Failed to fetch the Packages index for host"),
            "{framing}: an oversized index must fail cleanup's reference fetch:\n{}",
            server.log_snapshot().join("\n")
        );
        if framing == "Content-Length" {
            assert!(
                server.log_has("exceeds `max_object_size`"),
                "{framing}: the declared size must be refused as oversize:\n{}",
                server.log_snapshot().join("\n")
            );
        }
        assert!(
            !server.log_has("unreferenced deb files for mirror"),
            "{framing}: the mirror must not be reconciled"
        );
        assert!(
            server.cache_dir().join(&deb_rel).exists(),
            "{framing}: the cached deb must be kept"
        );
    }
}

/// A client refused for the disk quota does not take the index away from
/// cleanup, which had joined its request: cleanup is what frees the space.
/// Hyper-less builds fetch cleanup's indexes without joining anyone.
#[cfg(feature = "hyper")]
#[test]
fn cleanup_fetches_an_index_its_originator_was_refused() {
    use std::sync::atomic::{AtomicBool, Ordering};

    const INDEX: &str = "/debian/dists/sid/main/binary-amd64/Packages";
    const INDEX_XZ: &str = "/debian/dists/sid/main/binary-amd64/Packages.xz";
    let packages: &[u8] = b"Package: keep\nFilename: pool/main/k/keep/keep_1.0_amd64.deb\n\n";
    let gate = Gate::default();
    let held = gate.clone();
    let requested = AtomicBool::new(false);
    let upstream = MockUpstream::serve(move |req, _| {
        // Closing here would let cleanup's request die on a pooled connection.
        Reply::Linger(if req.is_get_of(INDEX) {
            ResponseSpec::new(200, packages)
        } else if req.is_get_of(INDEX_XZ) && !requested.swap(true, Ordering::Relaxed) {
            held.wait();
            // Over the quota on its own.
            ResponseSpec::new(200, vec![0; 2 * 1024 * 1024])
        } else {
            ResponseSpec::new(404, b"")
        })
    });
    let server = TestServer::for_mock("disk_quota = '1Mi'\ndb_batch_flush_interval_secs = 1");
    // Without a pool file to judge, cleanup fetches no index.
    server.seed_cache(
        &upstream.cache_rel("debian/keep_1.0_amd64.deb"),
        b"cached deb content",
    );
    assert_served(&server, upstream.url(INDEX), packages);
    server.expect_next_db_flush(Duration::from_secs(20) * timing_scale());

    let xz_requests = || {
        let paths = upstream.recorded_paths();
        paths.iter().filter(|path| *path == INDEX_XZ).count()
    };
    std::thread::scope(|scope| {
        let refused = scope.spawn(|| server.get(upstream.url(INDEX_XZ)).status());
        assert!(
            wait_until(Duration::from_secs(10), || xz_requests() == 1),
            "the client's index request did not reach the upstream"
        );
        let cleanup = scope.spawn(|| server.run_cleanup(1));
        let joined = server.wait_for_log("already in download", Duration::from_secs(10));
        gate.open();
        assert_eq!(refused.join().expect("client thread"), 503);
        cleanup.join().expect("cleanup thread");
        assert!(joined, "cleanup did not join the client's download");
    });

    assert_eq!(xz_requests(), 2, "cleanup asks the mirror itself");
    assert!(
        !server.log_has("Failed to fetch the Packages index"),
        "{}",
        server.log_snapshot().join("\n")
    );
}

/// A lone 1xx head is no answer: the hyper-less bridge must fail the fetch
/// and drop the connection, which still owes the final response. Pooled, it
/// would hand that response to the next request to the mirror.
#[cfg(all(feature = "splice", not(feature = "hyper")))]
#[test]
fn cleanup_drops_a_connection_after_an_interim_response() {
    let packages: &[u8] = b"Package: keep\nFilename: pool/main/k/keep/keep_1.0_amd64.deb\n\n";
    let deb: &[u8] = b"the requested deb";
    let deb_path = "/debian/pool/main/s/smug/smug_1.0_amd64.deb";
    // The final response the mirror sends after its 103, once the gate opens.
    let late_final: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\nSMUGGLED";
    let gate = Gate::default();
    let held = gate.clone();
    let upstream = MockUpstream::serve(move |req, _| {
        if req.is_get_of("/debian/dists/sid/main/binary-amd64/Packages.xz") {
            Reply::Held {
                spec: ResponseSpec::new(103, late_final).without_content_length(),
                send_bytes: 0,
                gate: held.clone(),
            }
        } else if req.is_get_of("/debian/dists/sid/main/binary-amd64/Packages") {
            Reply::Respond(ResponseSpec::new(200, packages))
        } else if req.is_get_of(deb_path) {
            Reply::Respond(ResponseSpec::deb(deb))
        } else {
            Reply::Respond(ResponseSpec::new(404, Vec::new()))
        }
    });
    let server = TestServer::for_mock("db_batch_flush_interval_secs = 1");
    server.seed_cache(
        &upstream.cache_rel("debian/keep_1.0_amd64.deb"),
        b"cached deb content",
    );
    assert_served(
        &server,
        upstream.url("/debian/dists/sid/main/binary-amd64/Packages"),
        packages,
    );

    server.run_cleanup_after_flush(1);
    assert!(
        server.log_has("interim response 103"),
        "the 103 must be refused as an interim response"
    );
    assert!(
        server.log_has("Failed to fetch the Packages index for host"),
        "the 103 must fail cleanup's reference fetch"
    );

    std::thread::scope(|scope| {
        let fetch = scope.spawn(|| server.get(upstream.url(deb_path)));
        // The held connection's mock thread reads no further request, so a
        // recorded request came on a new connection.
        let fresh_connection = wait_until(Duration::from_secs(10), || {
            upstream
                .recorded_paths()
                .iter()
                .any(|path| path == deb_path)
        });
        gate.open();
        let resp = fetch.join().expect("deb request thread");
        assert!(
            fresh_connection,
            "the deb request rode the connection that still owed the 103's final response"
        );
        assert_eq!(resp.status(), 200);
        assert_eq!(resp.bytes().expect("deb body").as_ref(), deb);
    });
}

/// In hyper-less builds the cleanup index fetch goes through
/// `splice/cleanup_bridge.rs::cleanup_index_fetch`, which serves a cached copy fresher than the
/// `VOLATILE_CACHE_MAX_AGE` (30 seconds) without
/// contacting upstream. The client's initial Packages fetch caches the file;
/// cleanup's raw-Packages probe must then be answered from cache — upstream
/// sees exactly one raw GET, while the `.xz`/`.gz` probes (never cached)
/// still reach it.
#[cfg(all(feature = "splice", not(feature = "hyper")))]
#[test]
fn cleanup_serves_fresh_packages_from_cache() {
    let deb_content: &[u8] = b"KEEP deb content";
    let deb_sha256 = sha256_hex(deb_content);
    let packages_body = format!(
        "Package: keepme\n\
         Filename: pool/main/k/keepme/keepme_1.0_amd64.deb\n\
         SHA256: {deb_sha256}\n\
         \n"
    )
    .into_bytes();

    let packages_bytes = packages_body.clone();
    let upstream = MockUpstream::routing(move |req| {
        // 404 for `Packages.xz` / `Packages.gz` so the cleanup's per-origin
        // fetch falls through to raw `Packages`, which gets the body.
        if req.is_get_of("/debian/dists/sid/main/binary-amd64/Packages") {
            ResponseSpec::new(200, &packages_bytes).header("Content-Type: application/octet-stream")
        } else {
            ResponseSpec::new(404, Vec::new())
        }
    });
    let server = TestServer::for_mock("db_batch_flush_interval_secs = 1");

    let raw_path = "/debian/dists/sid/main/binary-amd64/Packages";

    // A cached pool file gives the reconcile unit a candidate — without one it
    // skips resolving its index sources and never fetches Packages at all.
    server.seed_cache(
        &upstream.cache_rel("debian/keepme_1.0_amd64.deb"),
        deb_content,
    );

    // Fetch the raw Packages through the proxy: registers the origin row and
    // caches the index with a fresh mtime.
    assert_served(&server, upstream.url(raw_path), packages_body.as_slice());

    // The origin row must be persisted before the cleanup task reads it back.
    server.run_cleanup_after_flush(1);

    let log = upstream.recorded_paths();
    let raw_gets = log.iter().filter(|p| p.as_str() == raw_path).count();
    let compressed_probes = log
        .iter()
        .filter(|p| p.ends_with("/Packages.xz") || p.ends_with("/Packages.gz"))
        .count();
    assert_eq!(
        raw_gets, 1,
        "raw Packages must be served from cache during cleanup (log: {log:?})"
    );
    assert!(
        compressed_probes >= 2,
        "cleanup's .xz/.gz probes must reach upstream (log: {log:?})"
    );
}

/// Current by-hash traffic must not make a six-day-old named index safe.
#[test]
fn cleanup_refetches_old_named_packages_with_current_byhash_traffic() {
    for refresh_fails in [false, true] {
        let body = b"current package";
        let packages = format!(
            "Package: current\nFilename: pool/main/c/current/current_1_amd64.deb\nSHA256: {}\n\n",
            sha256_hex(body)
        );
        let byhash = format!(
            "/debian/dists/sid/main/binary-amd64/by-hash/SHA256/{}",
            sha256_hex(packages.as_bytes())
        );
        let raw = "/debian/dists/sid/main/binary-amd64/Packages";
        let byhash_route = byhash.clone();
        let upstream_packages = packages.clone();
        let upstream = MockUpstream::routing(move |req| {
            if req.is_get_of(&byhash_route) || (!refresh_fails && req.is_get_of(raw)) {
                ResponseSpec::new(200, upstream_packages.as_bytes())
            } else {
                ResponseSpec::new(if refresh_fails { 503 } else { 404 }, Vec::new())
            }
        });
        let server = TestServer::for_mock("db_batch_flush_interval_secs = 1");
        let deb = upstream.cache_rel("debian/current_1_amd64.deb");
        server.seed_cache(&deb, body);
        let named = upstream.cache_rel("debian/dists/sid_main_binary-amd64_Packages");
        server.seed_cache(
            &named,
            b"Package: obsolete\nFilename: pool/obsolete_1_amd64.deb\n\n",
        );
        std::fs::set_times(
            server.cache_dir().join(&named),
            std::fs::FileTimes::new()
                .set_modified(std::time::SystemTime::now() - Duration::from_hours(6 * 24)),
        )
        .expect("old named index");
        assert_served(&server, upstream.url(&byhash), packages.as_bytes());
        server.wait_for_cached(
            &upstream.cache_rel(&format!(
                "debian/dists/by-hash/{}",
                sha256_hex(packages.as_bytes())
            )),
            packages.len(),
        );
        server.run_cleanup_after_flush(1);
        let paths = upstream.recorded_paths();
        assert!(
            paths.iter().any(|path| path.ends_with("/Packages.xz")),
            "stale index must trigger upstream refresh: {paths:?}"
        );
        if !refresh_fails {
            assert!(
                paths.iter().any(|path| path == raw),
                "refresh must reach the current named index: {paths:?}"
            );
        }
        assert!(
            server.cache_dir().join(&deb).exists(),
            "current package must survive refresh and refresh failures"
        );
    }
}

/// No request registers an origin whose index URI cleanup refuses, so the
/// row is corrupted in the database: `s%41d` is a plain relative path the
/// repair pass keeps, but the router would name its index `sAd`.
#[test]
fn cleanup_logs_a_rejected_index_uri_once_at_error_level() {
    let index = b"Package: keepme\nFilename: pool/main/k/keepme/keepme_1_amd64.deb\n\n";
    let byhash = format!(
        "/debian/dists/sid/main/binary-amd64/by-hash/SHA256/{}",
        sha256_hex(index)
    );
    let upstream = MockUpstream::fixed(ResponseSpec::new(200, index));
    let server = TestServer::for_mock("db_batch_flush_interval_secs = 1");
    let deb = server.seed_cache(
        &upstream.cache_rel("debian/keepme_1_amd64.deb"),
        b"keepme payload",
    );
    assert_served(&server, upstream.url(&byhash), index);
    server.expect_next_db_flush(Duration::from_secs(10));
    assert_eq!(
        server.edit_database("UPDATE origins SET distribution = 's%41d'"),
        1,
        "the by-hash request must have registered its origin"
    );
    server.run_cleanup(1);

    let logs = server.log_snapshot();
    for (message, level) in [
        ("does not name the index of its database row", "ERROR"),
        ("Failed to fetch the Packages index for host", "INFO"),
    ] {
        let matches: Vec<_> = logs.iter().filter(|line| line.contains(message)).collect();
        assert_eq!(
            matches.len(),
            1,
            "expected exactly one log containing {message:?}, got {matches:?}"
        );
        let line = matches[0];
        assert!(
            line.contains(&format!(" {level} ")),
            "expected {level}: {line}"
        );
    }
    assert!(deb.is_file(), "cleanup must retain the mirror's packages");
    assert_eq!(upstream.recorded_paths(), [byhash]);
}

/// An upstream that returns a 200 + honest Content-Length but drops the body
/// mid-stream (bug.2.log) must be treated as a conservative fetch failure: the
/// mirror is skipped and retried next cycle, NOT aborted with a fatal "zero
/// size" / "Error in cleanup task". No cached deb may be deleted on such a cycle.
#[test]
fn cleanup_skips_mirror_on_truncated_packages_fetch() {
    // Announce a sizeable body but send only a short prefix and close, so the
    // buffered bytes fall short of the announced Content-Length.
    let sent_prefix = b"truncated-prefix".to_vec();
    let upstream = MockUpstream::routing(move |req| {
        // A 200 for `.../Packages.xz` with an honest Content-Length but only a
        // short prefix before the connection drops -- an upstream aborting
        // mid-body after the header (the `bug.2.log` scenario). Everything
        // else 404s; `cleanup::fetch` probes `.xz` first, so the
        // truncated 200 is what cleanup accepts.
        if req.is_get_of("/Packages.xz") {
            ResponseSpec::new(200, &sent_prefix)
                .header("Content-Type: application/octet-stream")
                .announced_len(8192)
        } else {
            ResponseSpec::new(404, Vec::new())
        }
    });
    let server = TestServer::for_mock("db_batch_flush_interval_secs = 1");

    // A deb under the structured pool that cleanup would scan; it must survive a
    // failed-fetch cycle.
    server.seed_cache(
        &upstream.cache_rel("debian/keep_1.0_amd64.deb"),
        b"keep me -- cleanup must not delete on a failed fetch",
    );

    // Register mirror + origin via a real-arch Packages request.  The origin
    // is recorded once the upstream head arrives (2xx), so use the `.xz` form
    // the mock answers 200 -- the truncated body does not matter here.
    let _registration_resp =
        server.get(upstream.url("/debian/dists/sid/main/binary-amd64/Packages.xz"));

    // The origin row must be persisted before cleanup reads it.
    server.run_cleanup_after_flush(1);
    assert!(
        server.log_has("skipping cleanup for mirror"),
        "a truncated Packages fetch must skip the mirror conservatively"
    );

    // The whole point of the fix: a truncated body is a fetch failure, not a
    // fatal "zero size" error that aborts the cleanup task.
    assert!(
        !server.log_has("Failed to run a cleanup unit for mirror"),
        "a truncated fetch must not abort the cleanup task"
    );
    assert!(
        !server.log_has("is zero bytes"),
        "a truncated fetch must not surface the misleading zero-size error"
    );

    assert!(
        server
            .cache_dir()
            .join(upstream.cache_rel("debian/keep_1.0_amd64.deb"))
            .exists(),
        "deb must survive a failed-fetch cleanup cycle"
    );
}

/// The cleanup bridge (hyper-less builds) fetches its Packages index without a
/// download runner, so nothing downstream owns the counting for its upstream
/// failure: a rate abort must be counted where it is observed, or the
/// dashboard's upstream rate-limit counter stays at zero for every cleanup
/// cycle that trips it.
#[test]
#[cfg(all(feature = "splice", not(feature = "hyper")))]
fn cleanup_index_fetch_rate_abort_is_counted() {
    let deb_content: &[u8] = b"KEEP deb content";
    let deb_sha256 = sha256_hex(deb_content);
    let packages_body = format!(
        "Package: keepme\n\
         Filename: pool/main/k/keepme/keepme_1.0_amd64.deb\n\
         SHA256: {deb_sha256}\n\
         \n"
    )
    .into_bytes();

    // Cleanup probes `Packages.xz` first: trickle it one byte per second, two
    // orders of magnitude below `min_download_rate`, so the bridge's body read
    // aborts on the rate check. The raw `Packages` answers in full and fast,
    // so registering the origin below does not trip the same check.
    let raw_body = packages_body.clone();
    let upstream = MockUpstream::serve(move |req, _| {
        if req.is_get_of("/debian/dists/sid/main/binary-amd64/Packages.xz") {
            Reply::Paced {
                spec: ResponseSpec::new(200, vec![b'x'; 64 * 1024])
                    .header("Content-Type: application/octet-stream"),
                chunk: 1,
                delay: Duration::from_secs(1),
                lead: false,
            }
        } else if req.is_get_of("/debian/dists/sid/main/binary-amd64/Packages") {
            Reply::Respond(
                ResponseSpec::new(200, &raw_body).header("Content-Type: application/octet-stream"),
            )
        } else {
            Reply::Respond(ResponseSpec::new(404, Vec::new()))
        }
    });

    let server = TestServer::for_mock(
        "db_batch_flush_interval_secs = 1\n\
         min_download_rate = '100'\n\
         rate_check_timeframe = 2",
    );

    // A cached pool file gives the reconcile unit a candidate; without one it
    // never resolves an index source and never fetches Packages at all.
    server.seed_cache(
        &upstream.cache_rel("debian/keepme_1.0_amd64.deb"),
        deb_content,
    );

    // Registers the origin row (and caches the raw index) via the fast path.
    assert_served(
        &server,
        upstream.url("/debian/dists/sid/main/binary-amd64/Packages"),
        packages_body.as_slice(),
    );

    let before = dashboard(&server);
    assert_eq!(
        metric_cell(&before, "Rate-Limit Cancellations (upstream)"),
        "0",
        "no upstream rate cancellation before the cleanup cycle"
    );
    // This process has not cleaned up yet, whatever the database says.
    assert_eq!(metric_cell(&before, "Last Run"), "none since start");

    server.run_cleanup_after_flush(1);
    assert!(
        server.log_has("skipping cleanup for mirror"),
        "a rate-aborted Packages fetch must skip the mirror conservatively"
    );

    let stats = dashboard(&server);
    assert_eq!(
        metric_cell(&stats, "Rate-Limit Cancellations (upstream)"),
        "<span class=\"warn\">1</span>",
        "the cleanup bridge must count its own upstream rate abort"
    );
    // The run is this process's own now, with its figures beside it, and
    // labelled: the skipped mirror is a failed step.
    let last_run = metric_cell(&stats, "Last Run");
    assert!(last_run.starts_with("<time datetime="), "{last_run}");
    assert!(
        last_run.ends_with(" <span class=\"warn\">1 step failed</span>"),
        "{last_run}"
    );
    assert!(stats.contains(">Last Run Duration</dt>"));
}

/// Invariant 12: within one cleanup cycle a mirror's index sweep runs
/// BEFORE its by-hash units, so a stale `Release` freed this cycle unpins its
/// digests this cycle.
///
/// The *deletion* the guarantee protects cannot be forced in an integration
/// test — birthtime is not backdatable on Linux (the `Release` index would
/// have to age past `INDEX_KEEP_SPAN`), so that behaviour is gated at the
/// unit level by the injected-`now` engine tests (`cleanup/engine.rs`:
/// `cleanup_reference_mode_*` / `cleanup_fallback_age_mode` and
/// `sweep_aged_indexes_*`). Here we assert only the ORDERING: the structured
/// index sweep's debug marker precedes the by-hash summary for the same
/// mirror in the single SIGUSR2-triggered cycle.
#[test]
fn cleanup_index_sweep_frees_byhash_same_cycle() {
    // A structured mirror with a `dists/` index tree, a by-hash file, and an
    // `InRelease` that references that by-hash digest (reference mode holds).
    let indexed_content: &[u8] = b"by-hash indexed Packages content";
    let byhash_digest = sha256_hex(indexed_content);

    // The raw `Packages` carries one stanza for a deb nobody cached (an empty
    // body would be a planner reject, and an origin is only recorded for an
    // answered request); the `.xz` / `.gz` probes 404 so cleanup's per-origin
    // fetch falls through to the raw form.
    let packages_bytes = format!(
        "Package: none\nFilename: pool/main/n/none/none_1_amd64.deb\nSHA256: {}\n\n",
        "0".repeat(64)
    )
    .into_bytes();
    let upstream = MockUpstream::routing(move |req| {
        if req.is_get_of("/debian/dists/sid/main/binary-amd64/Packages") {
            ResponseSpec::new(200, &packages_bytes).header("Content-Type: application/octet-stream")
        } else {
            ResponseSpec::new(404, Vec::new())
        }
    });
    let server = TestServer::for_mock("db_batch_flush_interval_secs = 1");

    // Structured `InRelease` (flattened to `dists/sid_InRelease`) listing the
    // by-hash digest under SHA256, plus the by-hash file itself.
    let inrelease = format!(
        "Origin: Test\nSHA256:\n {byhash_digest} {} main/binary-amd64/Packages\n",
        indexed_content.len(),
    );
    server.seed_cache(
        &upstream.cache_rel("debian/dists/sid_InRelease"),
        inrelease.as_bytes(),
    );
    server.seed_cache(
        &upstream.cache_rel(&format!("debian/dists/by-hash/{byhash_digest}")),
        indexed_content,
    );

    // Register mirror + origin (dist `sid`) via a real-arch Packages request so
    // cleanup finds the mirror and structured by-hash reference mode gates on the
    // active-origin dist set.  The raw form: an origin is only recorded for an
    // answered request, and the mock 404s the `.gz` probe.
    let _registration = server.get(upstream.url("/debian/dists/sid/main/binary-amd64/Packages"));

    // The origin row must be persisted before cleanup reads it.
    server.run_cleanup_after_flush(1);
    assert!(
        server.log_has("acquired by-hash for mirror"),
        "the by-hash unit must emit its summary (the by-hash tree is present)"
    );

    // Ordering assertion: the index sweep marker must appear before the
    // by-hash summary within this cycle. Both are per-mirror and there is a
    // single mirror + single cycle, so first-occurrence positions suffice; the
    // classifier emits the mirror's `Index` unit before its `ByHash`
    // unit and `run_mirror_units` runs a mirror's units sequentially.
    let lines = server.log_snapshot();
    let meta_idx = lines
        .iter()
        .position(|line| line.contains("Sweeping aged indexes for mirror"))
        .expect("index sweep marker must be logged");
    let byhash_idx = lines
        .iter()
        .position(|line| line.contains("acquired by-hash for mirror"))
        .expect("by-hash summary must be logged");
    assert!(
        meta_idx < byhash_idx,
        "index sweep (line {meta_idx}) must precede the by-hash summary (line {byhash_idx}) in the same cycle"
    );

    // The referenced by-hash file survives (referenced + far too young for any
    // span); this test asserts ordering, not deletion (see the doc comment).
    assert!(
        server
            .cache_dir()
            .join(upstream.cache_rel(&format!("debian/dists/by-hash/{byhash_digest}")))
            .exists(),
        "referenced by-hash file must remain"
    );
}

#[test]
fn sigusr1_with_console_log_is_ignored() {
    // Default config logs to console; SIGUSR1 should log "Ignoring" rather
    // than attempting to reopen.
    let server = TestServer::start();
    server.signal(nix::sys::signal::Signal::SIGUSR1);

    // console-mode SIGUSR1 should log the ignore message
    server.expect_log(
        "Ignoring SIGUSR1 because logging is set to console",
        Duration::from_secs(2),
    );

    // Server must still respond afterwards.
    assert_eq!(webif_get(&server, "/").status(), 200);
}

/// Spawn the binary directly (no [`TestServer`]) with `log_file` set, and
/// wait for its own readiness message.
///
/// Two tests need a daemon `TestServer` cannot give them: file logging
/// swallows the "Ready and listening" line the harness watches for, and
/// `TestServer::drop` panics on a daemon that exited on its own -- which is
/// exactly what the SIGTERM test makes it do.
fn spawn_file_logging_daemon(tmpdir: &TempDir) -> (Daemon, u16, PathBuf) {
    with_port_retry(|port| try_file_logging_daemon(tmpdir, port))
}

fn try_file_logging_daemon(tmpdir: &TempDir, port: u16) -> Option<(Daemon, u16, PathBuf)> {
    let log_path = tmpdir.path().join(format!("server-{port}.log"));
    let cache_dir = tmpdir.path().join("cache");
    std::fs::create_dir_all(&cache_dir).expect("cache dir");
    let config = format!(
        "bind_addr = '127.0.0.1'\n\
         bind_port = {port}\n\
         database_path = '{db}'\n\
         cache_directory = '{cache}'\n\
         log_file = '{log}'\n\
         allowed_mirrors = ['deb.debian.invalid']\n\
         allowed_proxy_clients = ['127.0.0.1']\n",
        db = tmpdir.path().join("test.db").to_string_lossy(),
        cache = cache_dir.to_string_lossy(),
        log = log_path.to_string_lossy(),
    );
    let conf_path = tmpdir.path().join("test.conf");
    std::fs::write(&conf_path, &config).expect("config write");

    let mut cmd = daemon_command();
    // Debug level: the per-connection open/close lines are a sync point.
    cmd.arg("-c").arg(&conf_path).arg("-l").arg("debug");
    let child = Daemon::spawn(cmd.stdout(Stdio::null()).stderr(Stdio::null()));

    let mut log = String::new();
    assert!(
        wait_until(Duration::from_secs(10), || {
            log = std::fs::read_to_string(&log_path).unwrap_or_default();
            log.contains("Ready and listening") || log.contains("Failed to bind the listener")
        }),
        "no daemon startup result in the log: {log}"
    );
    log.contains("Ready and listening")
        .then_some((child, port, log_path))
}

#[test]
fn sigterm_logs_shutdown_summary() {
    let tmpdir = TempDir::new().expect("tempdir");
    let (mut child, port, log_path) = spawn_file_logging_daemon(&tmpdir);

    // One completed request, so the summary reports a settled daemon rather
    // than one that never served anything.
    let resp = client()
        .get(format!("http://127.0.0.1:{port}/"))
        .send()
        .expect("request");
    assert_eq!(resp.status(), 200);
    drop(resp.bytes());

    // The summary counts every connection the daemon has not yet seen
    // closed. Wait for it to log the end of the request's connection.
    let count = |needle: &str| {
        let log = std::fs::read_to_string(&log_path).expect("read log");
        log.lines().filter(|line| line.contains(needle)).count()
    };
    assert!(
        wait_until(Duration::from_secs(10), || {
            let opened = count("New client connection from");
            opened >= 1 && count("Closed connection to client") == opened
        }),
        "the daemon never saw its connections close"
    );

    child
        .signal(nix::sys::signal::Signal::SIGTERM)
        .expect("SIGTERM");
    let exit = child
        .wait_for_exit(Duration::from_secs(10))
        .expect("daemon did not exit within 10s of SIGTERM");
    assert!(exit.success(), "clean SIGTERM exit: {exit}");

    let body = std::fs::read_to_string(&log_path).expect("read log");
    let summary = body
        .lines()
        .find(|line| line.contains("SIGTERM shutdown summary after "))
        .unwrap_or_else(|| panic!("no shutdown summary in the log; got: {body:?}"));
    // The lifetime totals and, crucially, what was still in flight when the
    // signal arrived: an operator reading only the log must be able to tell a
    // clean stop from one that cut downloads off.
    for needle in [
        " requests, ",
        " fully served, ",
        " cache hits, ",
        " misses, ",
        " served to clients, ",
        " fetched upstream; dropping ",
    ] {
        assert!(
            summary.contains(needle),
            "shutdown summary is missing `{needle}`: {summary:?}"
        );
    }
    assert!(
        summary.contains("dropping 0 client connections, 0 deliveries, 0 upstream downloads"),
        "an idle daemon must report nothing in flight: {summary:?}"
    );
    // The summary must precede the final line, or it would be reporting on a
    // process that had already torn its state down.
    let summary_at = body
        .find("SIGTERM shutdown summary after ")
        .expect("summary present");
    let stopped_at = body.find("Stopped").expect("final line present");
    assert!(
        summary_at < stopped_at,
        "summary must be logged before the final `Stopped` line: {body:?}"
    );
}

#[test]
fn sigusr1_with_file_log_reopens() {
    let tmpdir = TempDir::new().expect("tempdir");
    let (child, port, log_path) = spawn_file_logging_daemon(&tmpdir);

    // Make a request so the file logger has buffered output.
    let resp = client()
        .get(format!("http://127.0.0.1:{port}/"))
        .send()
        .expect("first request");
    assert_eq!(resp.status(), 200);

    // Rotate the log away, as logrotate would: a daemon that keeps writing
    // through its old descriptor keeps filling the rotated file, and only a
    // real reopen recreates one at the original path. Waiting on the
    // original path alone would accept the pre-reopen file.
    let rotated = log_path.with_extension("log.1");
    std::fs::rename(&log_path, &rotated).expect("rotate log file");

    // Send SIGUSR1 -> the binary calls reopen() on its log file.
    child
        .signal(nix::sys::signal::Signal::SIGUSR1)
        .expect("SIGUSR1");

    // The reopen is deferred to the logger's next write and the signal is
    // handled asynchronously, so a single post-signal request may still land
    // in the rotated file. Keep proxying requests for a unique, disallowed
    // mirror (every rejection logs an `Unauthorized host` line naming it)
    // until one shows up in a fresh file at the original path. Any of them
    // proves the reopen: a line can reach the file after its response.
    let proxy = reqwest::Proxy::http(format!("http://127.0.0.1:{port}")).expect("proxy");
    let client = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(10))
        .proxy(proxy)
        .build()
        .expect("proxy client");
    let mut attempt = 0_u32;
    assert!(
        wait_until(Duration::from_secs(5), || {
            attempt += 1;
            let host = format!("reopen-{attempt}.invalid");
            let resp = client
                .get(format!("http://{host}/debian/dists/sid/InRelease"))
                .send()
                .expect("post-USR1 request");
            assert_eq!(resp.status(), 403, "attempt {attempt}");
            std::fs::read_to_string(&log_path)
                .is_ok_and(|body| body.contains("Unauthorized host `reopen-"))
        }),
        "a fresh log file should appear at the original path with a post-reopen record; \
         original: {:?}, rotated: {:?}",
        std::fs::read_to_string(&log_path),
        std::fs::read_to_string(&rotated)
    );
    // The acknowledgement is written before the reopen is requested, but the
    // logger's writer thread may run either side of the swap, so it may sit
    // in either file; it must not be lost.
    let rotated_body = std::fs::read_to_string(&rotated).expect("rotated log file");
    let fresh_body = std::fs::read_to_string(&log_path).expect("fresh log file");
    assert!(
        rotated_body.contains("SIGUSR1 received") || fresh_body.contains("SIGUSR1 received"),
        "the signal acknowledgement should be logged; rotated: {rotated_body:?}, fresh: {fresh_body:?}"
    );
}

#[test]
fn cleanup_strict_reconciles_gitea_flat_pool_via_dists_index() {
    // A flat-pool deb whose on-disk content is corrupt relative to the SHA256
    // the archive-root dists Packages advertises. Strict reconciliation (issue
    // #162 Phase 2) must fetch that dists Packages, match the deb by stripping
    // the `pool/php-zts/main/` prefix from the `Filename:` value, and remove the
    // mismatched file. Without strict reconciliation the baseline flat cleanup
    // cannot find the index and would retain the fresh file for 8 weeks.
    let corrupt_on_disk: &[u8] = b"CORRUPT gitea flat-pool deb currently on disk";
    let expected_content: &[u8] = b"the deb content the Packages stanza claims";
    let expected_sha256 = sha256_hex(expected_content);

    let packages_body = format!(
        "Package: php-zts-cli\n\
         Filename: pool/php-zts/main/php-zts-cli_8.5.7-1_amd64.deb\n\
         SHA256: {expected_sha256}\n\
         \n",
    );
    let packages_bytes = packages_body.into_bytes();
    let upstream = MockUpstream::routing(move |req| {
        // Serve any raw `.../Packages` GET; 404 the `.xz`/`.gz` probes and all
        // else, driving `cleanup::fetch`'s fallback to the raw form.
        if req.is_get_of("/Packages") {
            ResponseSpec::new(200, &packages_bytes).header("Content-Type: application/octet-stream")
        } else {
            ResponseSpec::new(404, Vec::new())
        }
    });
    let server = TestServer::for_mock("db_batch_flush_interval_secs = 1");

    let deb_rel = upstream
        .cache_rel("flat/api/packages/85/debian/pool/php-zts/main/php-zts-cli_8.5.7-1_amd64.deb");
    server.seed_cache(&deb_rel, corrupt_on_disk);

    // Register the flat-pool mirror row by serving the seeded deb as a cache
    // hit (the serve path emits a Delivery, which upserts the mirror).
    let deb_resp = server.get(
        upstream.url("/api/packages/85/debian/pool/php-zts/main/php-zts-cli_8.5.7-1_amd64.deb"),
    );
    assert_eq!(deb_resp.status(), 200);
    assert_eq!(
        deb_resp.bytes().expect("deb body").as_ref(),
        corrupt_on_disk
    );

    // Register the archive-root mirror + origin with a raw dists Packages
    // request the mock answers 200 (an origin is only recorded for an answered
    // request; the `.gz` probe 404s).
    let _registration_resp = server
        .get(upstream.url("/api/packages/85/debian/dists/php-zts/main/binary-amd64/Packages"));

    // Both mirror rows (flat pool + archive root) and the origin row must be
    // persisted before cleanup reads them back.
    server.run_cleanup_after_flush(2);
    assert!(
        server.log_has("failed SHA256 verification"),
        "strict reconciliation must detect the flat-pool checksum mismatch via the dists index"
    );

    let cache_dir = server.cache_dir();
    assert!(
        !cache_dir.join(&deb_rel).exists(),
        "corrupt flat-pool deb must be removed via strict dists-index reconciliation"
    );
}

/// Regression for the strict flat-pool accounting bug (review of #162): when the
/// archive root has TWO active origins and a LATER origin's dists `Packages`
/// fetch fails AFTER an EARLIER origin already deleted a checksum-mismatched deb,
/// the deletion must still be accounted. The buggy version discarded strict's
/// private tally on the mid-loop bail, so the deleted bytes went uncounted and
/// the quota reconcile logged a spurious `Repaired cache size discrepancy`.
#[test]
fn cleanup_strict_partial_origin_failure_accounts_mismatch_deletion() {
    let corrupt_on_disk: &[u8] = b"CORRUPT gitea flat-pool deb currently on disk";
    let expected_content: &[u8] = b"the deb content the amd64 Packages stanza claims";
    let expected_sha256 = sha256_hex(expected_content);

    // amd64 Packages references (only) the corrupt deb. Served for any non-arm64
    // raw `.../Packages`; the arm64 origin's fetch 502s (see the mock).
    let packages_body = format!(
        "Package: php-zts-cli\n\
         Filename: pool/php-zts/main/php-zts-cli_8.5.7-1_amd64.deb\n\
         SHA256: {expected_sha256}\n\
         \n",
    );
    let packages_bytes = packages_body.into_bytes();
    // The first arm64 request (the test's registration below) is answered so
    // its origin row exists; from then on arm64 fails fatally (502 is not a
    // "try next" status, so `cleanup::fetch` bails on the first
    // `.xz` probe). Every other origin gets the raw `.../Packages` form
    // after 404'd probes.
    let arm64_registered = std::sync::atomic::AtomicBool::new(false);
    let upstream = MockUpstream::routing(move |req| {
        if req.path().contains("binary-arm64") {
            if !arm64_registered.swap(true, std::sync::atomic::Ordering::AcqRel) {
                return ResponseSpec::new(200, &packages_bytes)
                    .header("Content-Type: application/octet-stream");
            }
            ResponseSpec::new(502, Vec::new())
        } else if req.is_get_of("/Packages") {
            ResponseSpec::new(200, &packages_bytes).header("Content-Type: application/octet-stream")
        } else {
            ResponseSpec::new(404, Vec::new())
        }
    });
    let server = TestServer::for_mock("db_batch_flush_interval_secs = 1");

    let flat_dir = upstream.cache_rel("flat/api/packages/85/debian/pool/php-zts/main");
    let corrupt_rel = format!("{flat_dir}/php-zts-cli_8.5.7-1_amd64.deb");
    // A second, fresh, UNREFERENCED deb in the same dir. Mandatory: it keeps
    // `cached_files` non-empty after the corrupt deb is deleted, so strict
    // continues to the arm64 origin (instead of Exhausted-breaking and owning the
    // result) -- i.e. it forces the mid-loop bail that exercises the bug.
    let survivor_rel = format!("{flat_dir}/other-zts_1.0_amd64.deb");
    server.seed_cache(&corrupt_rel, corrupt_on_disk);
    server.seed_cache(&survivor_rel, b"fresh unreferenced survivor deb");

    // Register the flat-pool mirror row by serving the seeded corrupt deb as a
    // cache hit (the serve path emits a Delivery, which upserts the mirror).
    let deb_resp = server.get(
        upstream.url("/api/packages/85/debian/pool/php-zts/main/php-zts-cli_8.5.7-1_amd64.deb"),
    );
    assert_eq!(deb_resp.status(), 200);

    // Register TWO archive-root origins, amd64 FIRST then arm64, with a raw
    // dists `Packages` request per arch that the mock answers 200 (an origin is
    // only recorded for an answered request). amd64 must be inserted first so
    // cleanup -- which reads origins in insertion/rowid order (no ORDER BY) --
    // reduces amd64 (deleting the corrupt deb) before the arm64 fetch fails
    // fatally.
    for arch in ["amd64", "arm64"] {
        let _resp = server.get(upstream.url(&format!(
            "/api/packages/85/debian/dists/php-zts/main/binary-{arch}/Packages"
        )));
    }

    // Both mirror rows (flat pool + archive root) and both origin rows must be
    // persisted before cleanup reads them back.
    server.run_cleanup_after_flush(2);
    assert!(
        server.log_has("failed SHA256 verification"),
        "amd64 strict reduction must delete the corrupt deb before the arm64 fetch fails"
    );

    let cache_dir = server.cache_dir();
    assert!(
        !cache_dir.join(&corrupt_rel).exists(),
        "corrupt flat-pool deb must be removed by the amd64 strict reduction"
    );
    assert!(
        cache_dir.join(&survivor_rel).exists(),
        "fresh unreferenced survivor deb must be retained"
    );
    // The regression assertion: the corrupt deletion is accounted even though
    // strict bailed on the arm64 origin. With the bug, strict discarded its
    // private tally on the bail and the cleanup summary reported `removed 0
    // files`; sharing the caller's tally preserves the count (`removed 1 files`).
    // (A direct cache-size-discrepancy check is unusable here: `seed_cache`
    // writes fixtures straight to disk, bypassing the quota counter, so the
    // rescan-vs-stored reconcile diverges regardless of this fix.)
    assert!(
        server.log_has("removed 1 files of size"),
        "the corrupt deb's mismatch deletion must be counted in the cleanup tally, not dropped by the strict mid-loop bail"
    );
}

/// A flat-pool subdir mirror (`apt/amd64`) whose `Packages` index lives at the
/// parent flat-repo root (`apt/`) must reconcile via the root index WITHOUT
/// first probing its own (nonexistent) `apt/amd64/Packages*` -- the "root-first"
/// cleanup fast path (Option D). Also asserts no spurious "aborted relay"
/// for the cleanup-synthetic probes (Option B).
#[test]
fn cleanup_flat_pool_subdir_reconciles_via_root_without_colocated_probe() {
    let deb_content: &[u8] = b"the amd64 flat-pool deb content";
    let deb_sha256 = sha256_hex(deb_content);

    // The root index references the subdir deb via an `amd64/`-prefixed Filename.
    let packages_body = format!(
        "Package: foo\n\
         Filename: amd64/foo_1.0_amd64.deb\n\
         SHA256: {deb_sha256}\n\
         \n",
    );
    let packages_bytes = packages_body.clone().into_bytes();
    let upstream = MockUpstream::routing(move |req| {
        // Serve any raw `.../Packages` GET; 404 the `.xz`/`.gz` probes and all
        // else, driving `cleanup::fetch`'s fallback to the raw form.
        if req.is_get_of("/Packages") {
            ResponseSpec::new(200, &packages_bytes).header("Content-Type: application/octet-stream")
        } else {
            ResponseSpec::new(404, Vec::new())
        }
    });
    let server = TestServer::for_mock("db_batch_flush_interval_secs = 1");

    // Seed the subdir deb so its GET is a cache hit -- the serve path emits a
    // Delivery, registering the `apt/amd64` flat mirror row without upstream.
    let deb_rel = upstream.cache_rel("flat/apt/amd64/foo_1.0_amd64.deb");
    server.seed_cache(&deb_rel, deb_content);

    let deb_resp = server.get(upstream.url("/apt/amd64/foo_1.0_amd64.deb"));
    assert_eq!(deb_resp.status(), 200);
    assert_eq!(deb_resp.bytes().expect("deb body").as_ref(), deb_content);

    // Register the parent flat-repo root (`apt`) mirror row by fetching its root
    // Packages index (served by the mock). The fast path is gated on this row.
    let root_resp = server.get(upstream.url("/apt/Packages"));
    assert_eq!(root_resp.status(), 200);
    assert_eq!(
        root_resp.bytes().expect("root Packages body").as_ref(),
        packages_body.as_bytes()
    );

    // Both mirror rows (subdir + root) must be persisted before cleanup reads
    // them.
    server.run_cleanup_after_flush(2);

    // D: the subdir's own co-located `apt/amd64/Packages*` probe must never be
    // issued -- reconciliation went straight to the root index.
    let paths = upstream.recorded_paths();
    assert!(
        !paths.iter().any(|p| p.contains("/apt/amd64/Packages")),
        "co-located probe must be skipped; recorded upstream requests: {paths:?}"
    );
    // Sanity: the root index WAS consulted.
    assert!(
        paths.iter().any(|p| p == "/apt/Packages"),
        "root Packages index must be fetched; recorded upstream requests: {paths:?}"
    );
    drop(paths);

    // B: no spurious "aborted relay" for the cleanup-synthetic probes.
    assert!(
        !server.log_has("aborted relay"),
        "cleanup-synthetic probes must not log 'aborted relay'"
    );

    // The seeded deb is referenced by the root index and verifies OK -> retained.
    let cache_dir = server.cache_dir();
    assert!(
        cache_dir.join(&deb_rel).exists(),
        "deb referenced by the root index must be retained"
    );
}

// ---------------------------------------------------------------------------
// Coverage-gap tests: cleanup partials reaper, flat-collision blocklist,
// startup-scan anomalies, connect-retry loop, malformed cached xattrs,
// uncacheables on the dashboard
// ---------------------------------------------------------------------------

#[test]
fn cleanup_reaps_stale_tmp_partials() {
    // Drives cleanup's `Partials` unit (`cleanup/partials.rs::cleanup_tmp_dir`):
    // aged/zero-byte `.partial` files and aged foreign artifacts are reaped,
    // fresh entries survive. The unit is mtime-based, so `backdate`
    // works (unlike the birth-time-based content sweeps).
    let extra = "allowed_mirrors = ['127.0.0.1']\n\
                 https_upgrade_mode = 'Never'";
    let server = TestServer::start_with_config(extra);

    // Register the mirror so cleanup emits its Partials unit. With no cached
    // debs the reconcile unit early-returns without upstream fetches.
    server.seed_cache(
        "127.0.0.1/debian/dists/sid_main_binary-amd64_Packages.gz",
        b"Package: stub\nFilename: pool/main/s/stub/stub_1.0_amd64.deb\n",
    );
    let resp = server.get("http://127.0.0.1/debian/dists/sid/main/binary-amd64/Packages.gz");
    assert_eq!(resp.status(), 200);
    server.wait_for_mirror_registered("127.0.0.1/debian");

    // Written after the startup scan, so the reap below releases bytes the
    // accounting never held.
    server.expect_unaccounted_cache_files();
    let tmp = server.cache_dir().join("127.0.0.1/debian/tmp");
    std::fs::create_dir_all(&tmp).expect("create tmp dir");

    // Aged partial (> 1 day) -> reaped.
    let stale_partial = tmp.join("stale_1.0_amd64.deb.partial");
    std::fs::write(&stale_partial, b"resume state").expect("seed");
    backdate(&stale_partial, Duration::from_hours(48));
    // Zero-byte partial carries no resume state -> reaped once an hour old.
    let empty_partial = tmp.join("empty_1.0_amd64.deb.partial");
    std::fs::write(&empty_partial, b"").expect("seed");
    backdate(&empty_partial, Duration::from_hours(2));
    // A fresh zero-byte partial may be a download waiting for its first
    // byte -> kept.
    let starting_partial = tmp.join("starting_1.0_amd64.deb.partial");
    std::fs::write(&starting_partial, b"").expect("seed");
    // Fresh partial with resume state -> kept.
    let fresh_partial = tmp.join("fresh_1.0_amd64.deb.partial");
    std::fs::write(&fresh_partial, b"resume state").expect("seed");
    // Foreign artifact aged past the 7-day cutoff -> reaped.
    let old_foreign = tmp.join("editor-backup.tmp");
    std::fs::write(&old_foreign, b"junk").expect("seed");
    backdate(&old_foreign, Duration::from_hours(192));
    // Foreign artifact 4 days old -> kept (between partial and foreign cutoffs).
    let young_foreign = tmp.join("young-foreign.tmp");
    std::fs::write(&young_foreign, b"junk").expect("seed");
    backdate(&young_foreign, Duration::from_hours(96));
    // Stray directory aged past the foreign cutoff -> anomalous removal.
    let stray_dir = tmp.join("stray-dir.partial");
    std::fs::create_dir(&stray_dir).expect("seed dir");
    std::fs::write(stray_dir.join("nested"), b"x").expect("seed nested");
    backdate(&stray_dir, Duration::from_hours(192));

    // A zero-mirror cycle emits no Partials unit at all and would surface as
    // a misleading "aged partial must be reaped"; `run_cleanup` asserts the
    // mirror count first.
    server.run_cleanup(1);

    assert!(!stale_partial.exists(), "aged partial must be reaped");
    assert!(
        !empty_partial.exists(),
        "aged zero-byte partial must be reaped"
    );
    assert!(
        starting_partial.exists(),
        "fresh zero-byte partial must survive"
    );
    assert!(fresh_partial.exists(), "fresh partial must survive");
    assert!(
        !old_foreign.exists(),
        "aged foreign artifact must be reaped"
    );
    assert!(
        young_foreign.exists(),
        "young foreign artifact must survive the 7-day cutoff"
    );
    assert!(!stray_dir.exists(), "aged stray directory must be reaped");
}

/// A stale partial cleanup cannot unlink (its `tmp/` is read-only) stays,
/// and the run's "Last Run" names the failed step rather than reading as a
/// clean run: the unit logged the failure and skipped past it.
#[test]
fn cleanup_labels_an_unremovable_stale_partial_a_failed_step() {
    use std::os::unix::fs::PermissionsExt as _;

    if nix::unistd::geteuid().is_root() {
        eprintln!("Skipping: root can unlink the read-only directory entry");
        return;
    }
    let extra = "allowed_mirrors = ['127.0.0.1']\n\
                 https_upgrade_mode = 'Never'";
    let server = TestServer::start_with_config(extra);

    // Registers the mirror so cleanup emits its Partials unit; see
    // `cleanup_reaps_stale_tmp_partials`.
    server.seed_cache(
        "127.0.0.1/debian/dists/sid_main_binary-amd64_Packages.gz",
        b"Package: stub\nFilename: pool/main/s/stub/stub_1.0_amd64.deb\n",
    );
    let resp = server.get("http://127.0.0.1/debian/dists/sid/main/binary-amd64/Packages.gz");
    assert_eq!(resp.status(), 200);
    server.wait_for_mirror_registered("127.0.0.1/debian");

    let tmp = server.cache_dir().join("127.0.0.1/debian/tmp");
    std::fs::create_dir_all(&tmp).expect("create tmp dir");
    let stale_partial = tmp.join("stale_1.0_amd64.deb.partial");
    std::fs::write(&stale_partial, b"resume state").expect("seed");
    backdate(&stale_partial, Duration::from_hours(48));
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o500)).expect("chmod");

    server.run_cleanup(1);
    // Restored before asserting, so a failure still leaves a removable tree.
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o700)).expect("chmod");

    assert!(stale_partial.exists(), "the unlink must have failed");
    assert!(
        server.log_has("Failed to remove stale tmp entry"),
        "the failure is logged where it happened"
    );
    let last_run = metric_cell(&dashboard(&server), "Last Run").to_owned();
    assert!(
        last_run.ends_with(" <span class=\"warn\">1 step failed</span>"),
        "{last_run}"
    );
}

/// A download resuming an aged `.partial` owns it: a cleanup cycle running
/// while the resume is in flight leaves it alone. Reaping it made the
/// download write into an unlinked inode and fail its rename, and the
/// partial's bytes were released from the quota twice (by the reap and by
/// the reservation, which found nothing left to keep) -- the next reconcile
/// "repaired" that.
#[test]
fn cleanup_skips_a_partial_a_download_is_resuming() {
    const PREFIX: usize = 30_000;
    const ETAG: &str = "\"claimed\"";

    let body = resume_test_body(PREFIX + 20_000);
    let total = body.len();
    let suffix = body[PREFIX..].to_vec();
    // The mock holds the resume's response head until cleanup has run, so
    // the download has opened (and owns) the partial throughout the cycle.
    let head_gate = Gate::default();
    let mock_gate = head_gate.clone();
    let upstream = MockUpstream::serve(move |req, _| {
        if req.header("range").is_none() {
            // Nothing else is served; cleanup's index probes included.
            return Reply::Respond(ResponseSpec::new(404, b"not found"));
        }
        // A timeout answers anyway: the test's own assertions then report
        // what actually went wrong.
        mock_gate.wait();
        Reply::Respond(
            ResponseSpec::new(206, &suffix)
                .header("Content-Type: application/vnd.debian.binary-package")
                .header(format!(
                    "Content-Range: bytes {PREFIX}-{}/{total}",
                    total - 1
                ))
                .header(format!("ETag: {ETAG}")),
        )
    });

    let server = TestServer::for_mock("http_timeout = 60\nmin_download_rate = '0'");
    // Register the mirror from a cache hit, so cleanup emits its units
    // without any deb cached yet (the reconcile then fetches nothing).
    server.seed_fresh_volatile(
        &upstream.cache_rel("debian/dists/sid_main_binary-amd64_Packages.gz"),
        b"Package: stub\n",
    );
    let resp = server.get(upstream.url("/debian/dists/sid/main/binary-amd64/Packages.gz"));
    assert_eq!(resp.status(), 200);
    server.wait_for_mirror_registered(&upstream.cache_rel("debian"));

    let partial = seed_partial(
        &server,
        &upstream,
        "resume_1.0_amd64.deb",
        &body[..PREFIX],
        Some(ETAG),
    );
    // Past the partial span: a cleanup reaps it unless a download owns it.
    backdate(&partial, Duration::from_hours(48));

    let url = deb_url(&upstream);
    let client = proxy_client(&server);
    let handle = std::thread::spawn(move || {
        client
            .get(&url)
            .send()
            .and_then(reqwest::blocking::Response::bytes)
    });
    // The mock records a request before its responder runs: the resume's
    // Range request is out, so the download has opened the partial.
    assert!(
        wait_until(Duration::from_secs(10) * timing_scale(), || upstream
            .recorded_requests()
            .iter()
            .any(|request| request.header("range").is_some())),
        "proxy should have sent the resume Range request"
    );

    // The files seeded behind the daemon's back are adopted by this cycle's
    // reconcile (the startup scan saw no registered mirror); only a repair
    // by the next cycle is the race.
    server.run_cleanup(1);
    assert!(
        partial.exists(),
        "a partial a download is resuming must survive cleanup"
    );
    assert!(
        !server.log_has("stale tmp entries"),
        "{}",
        server.log_snapshot().join("\n")
    );

    head_gate.open();
    let received = handle
        .join()
        .expect("client thread")
        .expect("resumed download");
    assert_eq!(&received[..], &body[..]);
    server.wait_for_cached(&upstream.cache_rel("debian/resume_1.0_amd64.deb"), total);

    // The quota counted the partial once, so a reconcile finds nothing to
    // repair.
    let repairs = || {
        server
            .log_snapshot()
            .iter()
            .filter(|line| line.contains("Repaired cache size discrepancy"))
            .count()
    };
    let before = repairs();
    server.run_cleanup(1);
    assert_eq!(repairs(), before, "{}", server.log_snapshot().join("\n"));
}

/// A mirror row that has no origins left and whose cache directory is gone
/// is dropped by cleanup's pre-pass instead of costing a unit walk per run
/// and a dashboard row forever.
#[test]
fn cleanup_drops_mirror_rows_without_origins_or_cache_dir() {
    let body = b"deb payload for the orphan mirror row";
    let upstream = MockUpstream::fixed(ResponseSpec::deb(body));
    let server = TestServer::for_mock("db_batch_flush_interval_secs = 1");
    let mirror_uri = upstream.cache_rel("debian");

    assert_served(
        &server,
        upstream.url("/debian/pool/main/o/orphan/orphan_1.0_amd64.deb"),
        body,
    );
    server.wait_for_cached(
        &upstream.cache_rel("debian/orphan_1.0_amd64.deb"),
        body.len(),
    );
    server.wait_for_mirror_registered(&mirror_uri);
    server.expect_next_db_flush(Duration::from_secs(10));

    assert!(
        dashboard(&server).contains(&mirror_uri),
        "mirror row expected before cleanup"
    );

    // Remove the whole mirror tree behind the daemon's back, then run a
    // cleanup: the row has no origins (only a .deb was ever requested) and
    // no directory, so nothing keeps it.
    std::fs::remove_dir_all(
        server
            .cache_dir()
            .join(format!("127.0.0.1:{}", upstream.port())),
    )
    .expect("remove mirror tree");
    server.run_cleanup(0);

    assert!(
        !dashboard(&server).contains(&mirror_uri),
        "orphan mirror row must be gone after cleanup"
    );
}

/// A kept `.partial` no download holds is counted by the cache scan that
/// follows a cleanup (it is younger than the reap threshold, so it stays),
/// and warns once it takes more than a tenth of `disk_quota`.
#[test]
fn dashboard_counts_orphaned_partials_at_the_cache_scan() {
    let server = TestServer::start_with_config(
        "allowed_mirrors = ['127.0.0.1']\n\
         https_upgrade_mode = 'Never'\n\
         disk_quota = '1Mi'",
    );
    let cell = metric_cell(&dashboard(&server), "Orphaned Partials").to_owned();
    assert!(
        cell.starts_with("0 files, "),
        "the startup scan ran: {cell}"
    );

    let index = b"Package: stub\nFilename: pool/main/s/stub/stub_1.0_amd64.deb\n";
    server.seed_cache(
        "127.0.0.1/debian/dists/sid_main_binary-amd64_Packages.gz",
        index,
    );
    assert_served(
        &server,
        "http://127.0.0.1/debian/dists/sid/main/binary-amd64/Packages.gz",
        index,
    );
    server.wait_for_mirror_registered("127.0.0.1/debian");
    // A fifth of the quota, left behind by a download that died.
    server.seed_cache(
        "127.0.0.1/debian/tmp/left_1.0_amd64.deb.partial",
        &vec![0_u8; 200 * 1024],
    );
    server.run_cleanup(1);

    let page = dashboard(&server);
    let cell = metric_cell(&page, "Orphaned Partials");
    assert!(
        cell.starts_with("<span class=\"warn\">1 file, "),
        "over a tenth of disk_quota: {cell}"
    );
    let note = metric_note(&page, "Orphaned Partials").expect("the scan's age");
    assert!(note.starts_with("at the last cache scan, "), "{note}");
}
