//! Checksum verification of by-hash, `Packages` and `.deb` content against the registry, and the verify throttle.

use std::time::Duration;

use crate::mock_upstream::*;
use crate::testbed::*;

/// By-hash URL path for a structured Debian mirror request.
///
/// The proxy classifies `/debian/dists/sid/main/binary-amd64/by-hash/SHA256/{hex}`
/// as `ResourceFile::ByHash { mirror_path: "debian", filename: "{hex}" }`.
/// The on-disk path is:
///   `{cache}/{host}:{port}/debian/dists/by-hash/{hex}`
///
/// Spike result: `allowed_mirrors = ['127.0.0.1']` accepts bare IPv4 literals
/// (parsed by `ConfigDomainName::new`). The HTTP authority's `.host()`
/// strips the port before matching, so the IP matches regardless of the mock's
/// ephemeral port. The cache directory uses `{ip}:{port}` because the port is
/// non-standard (not 80).
#[test]
fn byhash_content_matching_digest_is_cached() {
    let mock = MockUpstream::routes();
    let body = b"this is a real packages file body";
    let hex = sha256_hex(body);
    let req_path = format!("/debian/dists/sid/main/binary-amd64/by-hash/SHA256/{hex}");
    mock.route(&req_path, body);

    let server = TestServer::for_mock("");

    assert_served(&server, mock.url(&req_path), body);

    // Layout: ByHash -> CacheLayout::DistsByHash -> subdir "dists/by-hash"
    // Full path: {cache}/{host}:{port}/{mirror_path}/dists/by-hash/{hex}
    server.assert_cached(
        &mock.cache_rel(&format!("debian/dists/by-hash/{hex}")),
        body,
    );
    assert_eq!(metric_cell(&dashboard(&server), "Verified"), "1");
}

#[test]
fn byhash_content_not_matching_digest_is_rejected() {
    let mock = MockUpstream::routes();
    let real = b"the real body";
    let hex = sha256_hex(real);
    let tampered = b"TAMPERED body of a different length";
    let req_path = format!("/debian/dists/sid/main/binary-amd64/by-hash/SHA256/{hex}");
    mock.route(&req_path, tampered);

    let server = TestServer::for_mock("");
    let client = proxy_client(&server);
    let url = mock.url(&req_path);

    let resp = client.get(&url).send().expect("request");
    // Drain the body so the proxy completes the body transfer and reaches the
    // rename/verify stage before the test checks the cache.
    let _body = resp.bytes().expect("drain response body");

    let cached = server
        .cache_dir()
        .join(mock.cache_rel(&format!("debian/dists/by-hash/{hex}")));
    // Wait for the mismatch log to confirm the proxy reached the verify stage.
    server.expect_log("Checksum mismatch", Duration::from_secs(5));
    assert!(
        !cached.exists(),
        "mismatched by-hash file must not be cached: {}",
        cached.to_string_lossy()
    );
}

#[test]
fn verify_checksums_disabled_caches_mismatched_content() {
    let mock = MockUpstream::routes();
    let real = b"the real body";
    let hex = sha256_hex(real);
    let tampered = b"TAMPERED";
    let req_path = format!("/debian/dists/sid/main/binary-amd64/by-hash/SHA256/{hex}");
    mock.route(&req_path, tampered);

    let server = TestServer::for_mock("verify_checksums = false");
    let client = proxy_client(&server);
    let url = mock.url(&req_path);
    let resp = client.get(&url).send().expect("request");
    // Drain the body so the proxy completes the body transfer and reaches the
    // rename stage before the test checks the cache.
    let _body = resp.bytes().expect("drain response body");

    // With verification disabled the content is cached regardless.
    server.assert_cached(
        &mock.cache_rel(&format!("debian/dists/by-hash/{hex}")),
        tampered,
    );
}

/// A resource that failed checksum verification is rejected with 503 on the
/// next request instead of being re-downloaded from upstream (default
/// throttle base of 30s comfortably covers the test window).
#[test]
fn verify_throttle_rejects_repeat_request_after_mismatch() {
    let mock = MockUpstream::routes();
    let real = b"the real body";
    let hex = sha256_hex(real);
    let tampered = b"TAMPERED body of a different length";
    let req_path = format!("/debian/dists/sid/main/binary-amd64/by-hash/SHA256/{hex}");
    mock.route(&req_path, tampered);

    let server = TestServer::for_mock("");
    let client = proxy_client(&server);
    let url = mock.url(&req_path);

    let resp = client.get(&url).send().expect("first request");
    // Drain the body so the proxy completes the transfer and reaches the
    // verify stage (defence in depth: the first client still gets the bytes).
    let _body = resp.bytes().expect("drain response body");
    server.expect_log("Checksum mismatch", Duration::from_secs(5));
    // The active-downloads entry is retired before this line is emitted,
    // so a request sent after it cannot join the dead download and must hit
    // the pre-upstream gate.
    server.expect_log("Throttling downloads of", Duration::from_secs(5));

    // The 503 itself proves upstream was not contacted (the mock would
    // answer 200 with the tampered body again).
    assert_served_status(&server, &url, 503, b"Recently failed checksum verification");

    // The mismatch is the mirror's: its row turns red and says why.
    let page = dashboard(&server);
    let row = mirror_row(&page, &mock.cache_rel("debian"));
    assert!(
        row.is_some_and(|row| row.contains(
            "<span class=\"dot alert\" title=\"Upstream failures since start: 1 checksum mismatch\">"
        )),
        "{row:?}"
    );
}

/// After the backoff window expires, the resource is fetched from upstream
/// again; a now-verifying download is cached (and clears the throttle entry).
#[test]
fn verify_throttle_window_expires_and_success_clears() {
    let mock = MockUpstream::routes();
    let real = b"the real body";
    let hex = sha256_hex(real);
    let tampered = b"TAMPERED body of a different length";
    let req_path = format!("/debian/dists/sid/main/binary-amd64/by-hash/SHA256/{hex}");
    mock.route(&req_path, tampered);

    let server = TestServer::for_mock("verify_checksums_throttle_base = 1");
    let client = proxy_client(&server);
    let url = mock.url(&req_path);

    let resp = client.get(&url).send().expect("first request");
    let _body = resp.bytes().expect("drain response body");
    server.expect_log("Throttling downloads of", Duration::from_secs(5));

    // The test above checks the 503 with a longer window. Here we only
    // need the throttle to expire before fetching the genuine content.
    std::thread::sleep(Duration::from_millis(1500));
    mock.route(&req_path, real);

    assert_served(&server, &url, real);

    // The commit succeeded (clearing the throttle entry); poll for the rename.
    server.assert_cached(
        &mock.cache_rel(&format!("debian/dists/by-hash/{hex}")),
        real,
    );
}

// ---------------------------------------------------------------------------
// Layer-B (.deb vs Packages) integration tests
// ---------------------------------------------------------------------------

/// A `.deb` whose SHA256 matches the `Packages` index that lists it is cached.
///
/// Layout confirmation (from `cache_layout.rs`):
///   `Pool` -> `CacheLayout::StructuredPool` -> `cache_subdir() = None`
///   `cache_dir_path()` -> `{cache}/{host}/{mirror_path}/`
///   Full path: `{cache}/{host}:{port}/debian/foo_1.0_amd64.deb`
#[test]
fn deb_matching_packages_digest_is_cached() {
    let mock = MockUpstream::routes();
    let deb_body = b"fake .deb package payload";
    let deb_sha = sha256_hex(deb_body);

    let deb_path = "/debian/pool/main/f/foo/foo_1.0_amd64.deb";
    let packages_path = "/debian/dists/sid/main/binary-amd64/Packages";
    let packages =
        format!("Package: foo\nFilename: pool/main/f/foo/foo_1.0_amd64.deb\nSHA256: {deb_sha}\n");
    mock.route(deb_path, deb_body);
    mock.route(packages_path, packages.as_bytes());

    let server = TestServer::for_mock("");
    let client = proxy_client(&server);

    // 1. Fetch Packages first -- populates the registry. Ingestion is a
    //    detached task, so give it a moment to finish.
    let r1 = client
        .get(mock.url(packages_path))
        .send()
        .expect("packages request");
    assert_eq!(r1.status(), 200);
    let _drained = r1.bytes().expect("drain packages body");
    server.expect_log("Index ingestion completed", Duration::from_secs(15));

    // 2. Fetch the .deb -- must verify against the registry and cache.
    assert_served(&server, mock.url(deb_path), deb_body);

    server.assert_cached(&mock.cache_rel("debian/foo_1.0_amd64.deb"), deb_body);
    assert_eq!(metric_cell(&dashboard(&server), "Verified"), "1");
}

/// A `Packages` stanza naming a file no cache entry can have (a basename past
/// `NAME_MAX`) registers nothing: the registry counts entries, not bytes, so
/// such keys would let one index park up to the 8 KiB line cap per entry.
#[test]
fn packages_stanza_with_overlong_filename_is_not_registered() {
    let mock = MockUpstream::routes();
    let packages_path = "/debian/dists/sid/main/binary-amd64/Packages";
    let digest = sha256_hex(b"any");
    let long_filename = format!("pool/main/a/a/{}_1.0_amd64.deb", "a".repeat(4000));
    let packages = format!(
        "Package: foo\nFilename: pool/main/f/foo/foo_1.0_amd64.deb\nSHA256: {digest}\n\n\
         Package: long\nFilename: {long_filename}\nSHA256: {digest}\n"
    );
    mock.route(packages_path, packages.as_bytes());

    let server = TestServer::for_mock("");
    assert_served(&server, mock.url(packages_path), packages.as_bytes());
    server.expect_log("Index ingestion completed", Duration::from_secs(15));

    assert!(
        server.log_has(&format!(
            "Not registering the digest of a {} byte Filename value",
            long_filename.len()
        )),
        "the skipped stanza must be reported"
    );
    // A gauge against verify_checksums_max_entries: "1 / <cap><meter ...>".
    let page = dashboard(&server);
    let cell = metric_cell(&page, "Registry Entries");
    assert!(
        cell.starts_with("1 / "),
        "only the stanza with a cacheable name may be registered: {cell}"
    );
}

/// A stanza repeating a tracked field is ignored and reported once at WARN;
/// the repeats in the same (or any later) index drop to DEBUG like the
/// digest-less-stanza warn, so a malformed index cannot write one line per
/// stanza at the default level.
#[test]
fn repeated_field_stanzas_warn_once() {
    let mock = MockUpstream::routes();
    let packages_path = "/debian/dists/sid/main/binary-amd64/Packages";
    let digest = sha256_hex(b"any");
    let packages = ["a", "b", "c"]
        .map(|name| {
            format!(
                "Package: {name}\nFilename: pool/main/{name}/{name}/{name}_1.0_amd64.deb\n\
                 SHA256: {digest}\nSHA256: {digest}\n"
            )
        })
        .join("\n");
    mock.route(packages_path, packages.as_bytes());

    let server = TestServer::for_mock("");
    assert_served(&server, mock.url(packages_path), packages.as_bytes());
    server.expect_log("Index ingestion completed", Duration::from_secs(15));

    let lines: Vec<_> = server
        .log_snapshot()
        .into_iter()
        .filter(|line| line.contains("repeats its SHA256 field"))
        .collect();
    let warns = lines.iter().filter(|line| line.contains(" WARN ")).count();
    let debugs = lines.iter().filter(|line| line.contains(" DEBUG ")).count();
    assert_eq!((warns, debugs), (1, 2), "{lines:?}");
    let page = dashboard(&server);
    let cell = metric_cell(&page, "Registry Entries");
    assert!(
        cell.starts_with("0 / "),
        "a stanza repeating a digest must not be registered: {cell}"
    );
}

/// A `.deb` whose content does NOT hash to the SHA256 listed in `Packages` is
/// rejected: the checksum-mismatch log fires and the file is not cached.
#[test]
fn deb_not_matching_packages_digest_is_rejected() {
    let mock = MockUpstream::routes();
    let deb_body = b"fake .deb package payload";
    let deb_sha = sha256_hex(deb_body);

    let deb_path = "/debian/pool/main/f/foo/foo_1.0_amd64.deb";
    let packages_path = "/debian/dists/sid/main/binary-amd64/Packages";
    // Packages lists the digest of the ORIGINAL body.
    let packages =
        format!("Package: foo\nFilename: pool/main/f/foo/foo_1.0_amd64.deb\nSHA256: {deb_sha}\n");
    // But the upstream serves TAMPERED content that will not match.
    mock.route(
        deb_path,
        b"TAMPERED payload not matching the Packages digest",
    );
    mock.route(packages_path, packages.as_bytes());

    let server = TestServer::for_mock("");
    let client = proxy_client(&server);

    // 1. Fetch Packages first -- populates the registry.
    let r1 = client
        .get(mock.url(packages_path))
        .send()
        .expect("packages request");
    assert_eq!(r1.status(), 200);
    let _drained = r1.bytes().expect("drain packages body");
    server.expect_log("Index ingestion completed", Duration::from_secs(15));

    // 2. Fetch the tampered .deb.
    let r2 = client.get(mock.url(deb_path)).send().expect("deb request");
    let _body = r2.bytes().expect("drain response body");

    let cached = server
        .cache_dir()
        .join(mock.cache_rel("debian/foo_1.0_amd64.deb"));
    // Wait for the mismatch log to confirm the proxy reached the verify stage.
    server.expect_log("Checksum mismatch", Duration::from_secs(5));
    assert!(
        !cached.exists(),
        "mismatched .deb must not be cached: {}",
        cached.to_string_lossy()
    );
}

/// A `.deb` fetched without any prior `Packages` fetch is cached unverified
/// (best-effort: unknown digest -> `Proceed`).
#[test]
fn deb_without_packages_is_cached_best_effort() {
    let mock = MockUpstream::routes();
    let deb_body = b"some deb payload without prior packages index";

    let deb_path = "/debian/pool/main/f/foo/foo_2.0_amd64.deb";
    mock.route(deb_path, deb_body);
    // No Packages file is registered or fetched.

    let server = TestServer::for_mock("");

    assert_served(&server, mock.url(deb_path), deb_body);

    // Best-effort: no digest known -> Proceed -> cache.
    server.assert_cached(&mock.cache_rel("debian/foo_2.0_amd64.deb"), deb_body);
    assert_eq!(metric_cell(&dashboard(&server), "Verified"), "0");
}

/// A `Packages` file whose SHA256 matches the digest listed in a previously
/// fetched `Release` file is verified against the Release digest and cached.
///
/// Layer-C chain: `Release` fetch -> wait for Release ingestion ->
/// `Packages` fetch -> verify via registry -> cache.
///
/// Layout confirmation (from `cache_layout.rs`):
///   `Packages` -> `CacheLayout::Dists` -> `cache_subdir() = Some("dists")`
///   `cache_name = "{distribution}_{component}_{architecture}_{filename}"`
///   For `/debian/dists/sid/main/binary-amd64/Packages`:
///     `mirror_path`=`debian`, distribution=`sid`, component=`main`,
///     architecture=`binary-amd64`, filename=`Packages`
///   Full path: `{cache}/{host}:{port}/debian/dists/sid_main_binary-amd64_Packages`
#[test]
fn packages_matching_release_digest_is_cached() {
    let mock = MockUpstream::routes();
    let packages_body = b"Package: foo\nFilename: pool/main/f/foo/foo_1_amd64.deb\nSHA256: 0000000000000000000000000000000000000000000000000000000000000000\n";
    let packages_sha = sha256_hex(packages_body);

    let release_path = "/debian/dists/sid/Release";
    let packages_path = "/debian/dists/sid/main/binary-amd64/Packages";
    let release_body = format!(
        "Origin: Test\nSHA256:\n {packages_sha} {} main/binary-amd64/Packages\n",
        packages_body.len(),
    );
    mock.route(release_path, release_body.as_bytes());
    mock.route(packages_path, packages_body);

    let server = TestServer::for_mock("");
    let client = proxy_client(&server);

    // 1. Release first -- populates the registry with the Packages digest.
    //    Ingestion is a detached task, so give it a moment to finish.
    let r1 = client
        .get(mock.url(release_path))
        .send()
        .expect("release request");
    assert_eq!(r1.status(), 200);
    let _drained = r1.bytes().expect("drain release body");
    server.expect_log("Index ingestion completed", Duration::from_secs(15));

    // 2. Packages -- verified against the Release digest, cached.
    let r2 = client
        .get(mock.url(packages_path))
        .send()
        .expect("packages request");
    assert_eq!(r2.status(), 200);
    let r2_body = r2.bytes().expect("drain packages body");
    assert_eq!(r2_body.as_ref(), packages_body);

    server.assert_cached(
        &mock.cache_rel("debian/dists/sid_main_binary-amd64_Packages"),
        packages_body,
    );
    assert_eq!(metric_cell(&dashboard(&server), "Verified"), "1");
}

/// A `Packages` index fetched via a `by-hash/SHA256/<hex>` URL is parsed and
/// ingested into the checksum registry, enabling layer-B verification of a
/// subsequently-fetched `.deb`.
///
/// The by-hash URL `binary-<arch>/by-hash/SHA256/<hex>` classifies as
/// `ByHashContent::MaybePackages`, which `ingest_kind` treats as a raw
/// `Packages` index to sniff and populate the registry from.
#[test]
fn packages_via_byhash_ingested_for_deb_verification() {
    let mock = MockUpstream::routes();
    let deb_body = b"fake .deb payload for byhash ingestion test";
    let deb_sha = sha256_hex(deb_body);

    // Build the Packages body and compute its SHA256 (used as the by-hash filename).
    let packages_body =
        format!("Package: bar\nFilename: pool/main/b/bar/bar_1.0_amd64.deb\nSHA256: {deb_sha}\n");
    let packages_hex = sha256_hex(packages_body.as_bytes());

    // The by-hash path: its `by-hash/` hangs in `binary-amd64`, which the
    // classifier recognises as a Packages directory.
    let byhash_path = format!("/debian/dists/sid/main/binary-amd64/by-hash/SHA256/{packages_hex}");
    let deb_path = "/debian/pool/main/b/bar/bar_1.0_amd64.deb";

    mock.route(&byhash_path, packages_body.as_bytes());
    mock.route(deb_path, deb_body);

    let server = TestServer::for_mock("");
    let client = proxy_client(&server);

    // 1. Fetch the Packages index via its by-hash URL. The proxy caches it
    //    (layer-A: the filename IS the SHA256, so it self-verifies) and spawns
    //    a detached ingestion task.
    let r1 = client
        .get(mock.url(&byhash_path))
        .send()
        .expect("by-hash packages request");
    assert_eq!(r1.status(), 200);
    let _drained = r1.bytes().expect("drain by-hash body");
    // Give the detached ingestion task time to parse and populate the registry.
    server.expect_log("Index ingestion completed", Duration::from_secs(15));

    // 2. Fetch the .deb -- must be verified against the registry (which was
    //    populated by the by-hash Packages fetch) and cached.
    assert_served(&server, mock.url(deb_path), deb_body);

    server.assert_cached(&mock.cache_rel("debian/bar_1.0_amd64.deb"), deb_body);
    assert_eq!(metric_cell(&dashboard(&server), "Verified"), "2");
}

/// A `Packages` file whose content does NOT match the SHA256 listed in the
/// previously fetched `Release` file is rejected: the checksum-mismatch log
/// fires and the file is not cached.
#[test]
fn packages_not_matching_release_digest_is_rejected() {
    let mock = MockUpstream::routes();
    let packages_body = b"Package: foo\nFilename: pool/main/f/foo/foo_1_amd64.deb\nSHA256: 0000000000000000000000000000000000000000000000000000000000000000\n";
    let packages_sha = sha256_hex(packages_body);

    let release_path = "/debian/dists/sid/Release";
    let packages_path = "/debian/dists/sid/main/binary-amd64/Packages";
    // Release lists the digest of the ORIGINAL packages_body.
    let release_body = format!(
        "Origin: Test\nSHA256:\n {packages_sha} {} main/binary-amd64/Packages\n",
        packages_body.len(),
    );
    mock.route(release_path, release_body.as_bytes());
    // But the upstream serves TAMPERED content that will not match.
    mock.route(
        packages_path,
        b"TAMPERED Packages content not matching the Release digest",
    );

    let server = TestServer::for_mock("");
    let client = proxy_client(&server);

    // 1. Release first -- populates the registry with the Packages digest.
    let r1 = client
        .get(mock.url(release_path))
        .send()
        .expect("release request");
    assert_eq!(r1.status(), 200);
    let _drained = r1.bytes().expect("drain release body");
    server.expect_log("Index ingestion completed", Duration::from_secs(15));

    // 2. Fetch the tampered Packages.
    let r2 = client
        .get(mock.url(packages_path))
        .send()
        .expect("packages request");
    let _body = r2.bytes().expect("drain response body");

    let cached = server
        .cache_dir()
        .join(mock.cache_rel("debian/dists/sid_main_binary-amd64_Packages"));
    // Wait for the mismatch log to confirm the proxy reached the verify stage.
    server.expect_log("Checksum mismatch", Duration::from_secs(5));
    assert!(
        !cached.exists(),
        "mismatched Packages must not be cached: {}",
        cached.to_string_lossy()
    );
}

#[test]
fn encoded_packages_cannot_bypass_release_verification() {
    for encoded_release in [false, true] {
        for encoded_packages in [false, true] {
            let mock = MockUpstream::routes();
            let packages_body = b"Package: foo\nFilename: pool/main/f/foo/foo_1_amd64.deb\nSHA256: 0000000000000000000000000000000000000000000000000000000000000000\n";
            let packages_sha = sha256_hex(packages_body);

            let release_path = if encoded_release {
                "/%64ebian/dists/%73id/Release"
            } else {
                "/debian/dists/sid/Release"
            };
            let packages_path = if encoded_packages {
                "/%64ebian/dists/%73id/%6dain/binary-%61md64/Packages"
            } else {
                "/debian/dists/sid/main/binary-amd64/Packages"
            };
            // Release lists the digest of the ORIGINAL packages_body.
            let release_body = format!(
                "Origin: Test\nSHA256:\n {packages_sha} {} main/binary-amd64/Packages\n",
                packages_body.len(),
            );
            mock.route(release_path, release_body.as_bytes());
            // But the upstream serves TAMPERED content that will not match.
            mock.route(
                packages_path,
                b"TAMPERED Packages content not matching the Release digest",
            );

            let server = TestServer::for_mock("");
            let client = proxy_client(&server);

            // 1. Release first -- populates the registry with the Packages digest.
            let r1 = client
                .get(mock.url(release_path))
                .send()
                .expect("release request");
            assert_eq!(r1.status(), 200);
            let _drained = r1.bytes().expect("drain release body");
            server.expect_log("Index ingestion completed", Duration::from_secs(15));

            // 2. Fetch the tampered Packages.
            let r2 = client
                .get(mock.url(packages_path))
                .send()
                .expect("packages request");
            let _body = r2.bytes().expect("drain response body");

            let cached = server
                .cache_dir()
                .join(mock.cache_rel("debian/dists/sid_main_binary-amd64_Packages"));
            // Not the mismatch line: the entry is retired only once this one
            // is out, and the retry below is meant to reach the gate.
            server.expect_log("Throttling downloads of", Duration::from_secs(5));
            assert!(
                !cached.exists(),
                "mismatched Packages must not be cached: {}",
                cached.to_string_lossy()
            );
            // A canonical retry must not serve a cache entry from the encoded request.
            let retry = client
                .get(mock.url("/debian/dists/sid/main/binary-amd64/Packages"))
                .send()
                .expect("canonical retry");
            assert_eq!(retry.status(), 503);
        }
    }
}

/// A daemon that starts with the index already cached (a restart) never
/// commits it again, so before touch re-ingest the registry stayed empty and
/// the tampered deb below was cached unverified. Answering the by-hash index
/// from cache must ingest it.
#[test]
fn cached_byhash_index_is_ingested_on_its_first_hit() {
    let mock = MockUpstream::routes();
    let deb_body = b"deb payload the index vouches for";
    let packages = format!(
        "Package: baz\nFilename: pool/main/b/baz/baz_1.0_amd64.deb\nSHA256: {}\n",
        sha256_hex(deb_body)
    );
    let hex = sha256_hex(packages.as_bytes());
    let byhash_path = format!("/debian/dists/sid/main/binary-amd64/by-hash/SHA256/{hex}");
    let deb_path = "/debian/pool/main/b/baz/baz_1.0_amd64.deb";
    mock.route(deb_path, b"TAMPERED payload");

    let server = TestServer::for_mock("");
    server.seed_cache(
        &mock.cache_rel(&format!("debian/dists/by-hash/{hex}")),
        packages.as_bytes(),
    );

    assert_served(&server, mock.url(&byhash_path), packages.as_bytes());
    // the cache hit must ingest the index
    server.expect_log("Index ingestion completed", Duration::from_secs(15));
    let _body = server
        .get(mock.url(deb_path))
        .bytes()
        .expect("drain deb body");
    // the tampered deb must be checked against the re-learned digest
    server.expect_log("Checksum mismatch", Duration::from_secs(5));
    assert!(
        !server
            .cache_dir()
            .join(mock.cache_rel("debian/baz_1.0_amd64.deb"))
            .exists()
    );
}

/// A client revalidating a fresh cached named `Packages` gets a 304 from
/// cache; the index is live and must still be ingested.
#[test]
fn fresh_named_packages_touched_by_client_304_is_reingested() {
    let mock = MockUpstream::routes();
    let packages = "Package: qux\nFilename: pool/main/q/qux/qux_1.0_amd64.deb\nSHA256: 00\n";
    let server = TestServer::for_mock("");
    server.seed_fresh_volatile(
        &mock.cache_rel("debian/dists/sid_main_binary-amd64_Packages"),
        packages.as_bytes(),
    );
    let resp = get_with_header(
        &server,
        &mock.url("/debian/dists/sid/main/binary-amd64/Packages"),
        "If-Modified-Since",
        "Sat, 01 Jan 2100 00:00:00 GMT",
    );
    assert_eq!(resp.status(), 304);
    // a 304 from cache must still ingest the index
    server.expect_log("Index ingestion completed", Duration::from_secs(15));
    assert_eq!(mock.connection_count(), 0, "answered from cache");
}

/// A stale cached named `Packages` revalidated upstream (304) is touched at
/// the `NotModified` arm of every backend.
#[test]
fn stale_named_packages_revalidated_by_upstream_304_is_reingested() {
    let upstream = MockUpstream::routing(|_| {
        ResponseSpec::new(304, Vec::new())
            .header("Connection: keep-alive")
            .without_content_length()
    });
    let packages = "Package: quux\nFilename: pool/main/q/quux/quux_1.0_amd64.deb\nSHA256: 00\n";
    let server = TestServer::for_mock("");
    server.seed_stale_volatile(
        &upstream.cache_rel("debian/dists/sid_main_binary-amd64_Packages"),
        packages.as_bytes(),
    );
    assert_served(
        &server,
        upstream.url("/debian/dists/sid/main/binary-amd64/Packages"),
        packages.as_bytes(),
    );
    assert!(
        upstream.connection_count() >= 1,
        "the stale copy must be revalidated upstream"
    );
    // an upstream 304 must ingest the cached index
    server.expect_log("Index ingestion completed", Duration::from_secs(15));
}

/// An index that can never ingest is marked failed; its next request must
/// not start another decode.
#[test]
fn failed_index_is_not_reingested_on_its_next_touch() {
    let mock = MockUpstream::routes();
    // xz magic followed by garbage: sniffed as xz, fails to decode.
    let corrupt: &[u8] = b"\xfd7zXZ\x00 definitely not an xz stream";
    let hex = sha256_hex(corrupt);
    let byhash_path = format!("/debian/dists/sid/main/binary-amd64/by-hash/SHA256/{hex}");
    let server = TestServer::for_mock("");
    server.seed_cache(
        &mock.cache_rel(&format!("debian/dists/by-hash/{hex}")),
        corrupt,
    );

    assert_served(&server, mock.url(&byhash_path), corrupt);
    // the corrupt index must be marked failed
    server.expect_log(
        "not retried until the file changes",
        Duration::from_secs(15),
    );
    assert_served(&server, mock.url(&byhash_path), corrupt);
    assert_eq!(
        metric_cell(&dashboard(&server), "Re-ingests (touch)"),
        "1",
        "the second hit must not re-ingest"
    );
}

/// The hyper-less bridge: cleanup's own index fetch, answered from cache
/// (hyper's volatile-fresh branch, or `cleanup_index_fetch` without
/// hyper), re-ingests an index the registry lacks. The origin row comes from
/// an unrelated answered by-hash fetch; the named `Packages` is seeded, so
/// it was never committed or ingested.
#[test]
fn cleanup_index_fetch_from_cache_reingests_the_index() {
    let deb_body = b"deb the seeded index vouches for";
    let packages = format!(
        "Package: cln\nFilename: pool/main/c/cln/cln_1.0_amd64.deb\nSHA256: {}\n\n",
        sha256_hex(deb_body)
    );
    let empty_index = b"\n";
    let empty_hex = sha256_hex(empty_index);
    let empty_byhash = format!("/debian/dists/sid/main/binary-amd64/by-hash/SHA256/{empty_hex}");
    let deb_path = "/debian/pool/main/c/cln/cln_1.0_amd64.deb";
    let byhash_for_mock = empty_byhash.clone();
    let upstream = MockUpstream::routing(move |req| {
        if req.is_get_of(&byhash_for_mock) {
            ResponseSpec::new(200, empty_index)
        } else if req.is_get_of(deb_path) {
            ResponseSpec::deb(b"TAMPERED cleanup deb")
        } else {
            ResponseSpec::new(404, Vec::new())
        }
    });
    let server = TestServer::for_mock("db_batch_flush_interval_secs = 1");

    // Answered by-hash fetch: mints the sid/main/amd64 origin row.
    assert_served(&server, upstream.url(&empty_byhash), empty_index);
    server.expect_log_count("Index ingestion completed", 1, Duration::from_secs(15));
    // The index cleanup will read, cached but never ingested, plus a pool
    // candidate so the reconcile resolves its index sources at all.
    server.seed_fresh_volatile(
        &upstream.cache_rel("debian/dists/sid_main_binary-amd64_Packages"),
        packages.as_bytes(),
    );
    server.seed_cache(&upstream.cache_rel("debian/keep_1.0_amd64.deb"), b"keep");

    server.run_cleanup_after_flush(1);
    // cleanup's cache-hit fetch must ingest the index
    server.expect_log_count("Index ingestion completed", 2, Duration::from_secs(15));

    let _body = server
        .get(upstream.url(deb_path))
        .bytes()
        .expect("drain deb body");
    // the deb must be checked against the digest cleanup's touch registered
    server.expect_log("Checksum mismatch", Duration::from_secs(5));
}

/// The `Packages` stanza of a deb with the content `deb`.
fn packages_stanza(deb_path: &str, deb: &[u8]) -> String {
    format!(
        "Package: p\nFilename: {deb_path}\nSHA256: {}\n\n",
        sha256_hex(deb)
    )
}

/// A `Release` of the one field `field`, listing `packages` as the amd64 index.
fn release_listing(field: &str, packages: &str) -> String {
    format!(
        "{field}\nSHA256:\n {} {} main/binary-amd64/Packages\n",
        sha256_hex(packages.as_bytes()),
        packages.len()
    )
}

/// A client updating by pdiff fetches `InRelease` and patches, never the whole
/// `Packages`: cleanup's fetch of it must register the digests in every
/// build, also hyper-less ones, which do not cache the index.
#[test]
fn cleanup_registers_the_digests_a_pdiff_client_never_fetches() {
    const PATCH: &[u8] = b"fake ed patch";
    let packages = packages_stanza(
        "pool/main/p/pdf/pdf_1.0_amd64.deb",
        b"deb the index vouches for",
    );
    let release = release_listing("Origin: Test", &packages);
    let release_path = "/debian/dists/sid/InRelease";
    let packages_path = "/debian/dists/sid/main/binary-amd64/Packages";
    let patch_path = "/debian/dists/sid/main/binary-amd64/Packages.diff/\
                      T-2024-09-24-2005.48-F-2024-09-23-2021.00.gz";
    let deb_path = "/debian/pool/main/p/pdf/pdf_1.0_amd64.deb";
    let mock = MockUpstream::routes();
    mock.route(release_path, release.as_bytes());
    mock.route(packages_path, packages.as_bytes());
    mock.route(patch_path, PATCH);
    mock.route(deb_path, b"TAMPERED deb");
    let server = TestServer::for_mock("db_batch_flush_interval_secs = 1");

    assert_served(&server, mock.url(release_path), release.as_bytes());
    assert_served(&server, mock.url(patch_path), PATCH);
    server.expect_log_count("Index ingestion completed", 1, Duration::from_secs(15));
    // Without a cached deb, cleanup fetches no index.
    server.seed_cache(&mock.cache_rel("debian/keep_1.0_amd64.deb"), b"keep");

    server.run_cleanup_after_flush(1);
    server.expect_log_count("Index ingestion completed", 2, Duration::from_secs(15));

    let _body = server
        .get(mock.url(deb_path))
        .bytes()
        .expect("drain deb body");
    server.expect_log("Checksum mismatch", Duration::from_secs(5));
}

/// The registry's `Release` is the one of the last client update. When the
/// mirror has published since, cleanup judges the index it fetches by the
/// current one.
#[test]
fn cleanup_registers_a_newer_index_the_current_release_lists() {
    const IN_RELEASE: &str = "/debian/dists/sid/InRelease";
    const RELEASE: &str = "/debian/dists/sid/Release";
    let verified = (true, None);

    let outcome = cleanup_after_republishing("", IN_RELEASE, |mock, _server, _old, new| {
        mock.route(IN_RELEASE, new.as_bytes());
    });
    assert_eq!(outcome, verified, "InRelease");

    let outcome = cleanup_after_republishing("", RELEASE, |mock, _server, _old, new| {
        mock.route(RELEASE, new.as_bytes());
    });
    assert_eq!(outcome, verified, "only a Release");

    let outcome = cleanup_after_republishing("", RELEASE, |mock, _server, _old, new| {
        mock.route(IN_RELEASE, b"<html>not found</html>");
        mock.route(RELEASE, new.as_bytes());
    });
    assert_eq!(outcome, verified, "error page for InRelease");

    // What cleanup asked with: only hyper builds revalidate a cached copy.
    let assert_asked_since = |mock: Option<MockUpstream>, date: &str| {
        let requests = mock.expect("republished").recorded_requests();
        let last = requests.iter().rfind(|req| req.is_get_of(IN_RELEASE));
        let since = last.expect("requested").header("if-modified-since");
        assert_eq!(since, cfg!(feature = "hyper").then_some(date));
    };

    // Cached but never registered, as when the ingest queue was full.
    let mut upstream = None;
    let outcome = cleanup_after_republishing("", RELEASE, |mock, server, _old, new| {
        let cached = mock.cache_rel("debian/dists/sid_InRelease");
        server.seed_stale_volatile(&cached, new.as_bytes());
        mock.route_unmodified(IN_RELEASE, new.as_bytes());
        upstream = Some(mock.clone());
    });
    assert_eq!(outcome, verified, "304 for an unregistered InRelease");
    assert_asked_since(upstream, MOCK_LAST_MODIFIED);

    // The date of the file at hand, not the one remembered for its name.
    let own_date = "Sat, 19 Sep 2026 08:00:00 GMT";
    let mut upstream = None;
    let outcome = cleanup_after_republishing("", IN_RELEASE, |mock, server, _old, new| {
        let cached = server
            .cache_dir()
            .join(mock.cache_rel("debian/dists/sid_InRelease"));
        let key = "user.apt_cacher_rs.last_modified";
        xattr::set(&cached, key, own_date.as_bytes()).expect("set Last-Modified xattr");
        mock.route(IN_RELEASE, new.as_bytes());
        upstream = Some(mock.clone());
    });
    assert_eq!(outcome, verified, "file with its own date");
    assert_asked_since(upstream, own_date);
}

/// An index the current `Release` does not vouch for either is not
/// registered, even once the registry no longer holds the contradicting digest.
#[test]
fn cleanup_does_not_register_an_index_its_release_contradicts() {
    const IN_RELEASE: &str = "/debian/dists/sid/InRelease";
    const RELEASE: &str = "/debian/dists/sid/Release";
    // A hyper build refuses at commit, with its own warning.
    let refused = |outcomes: &str| {
        let outcomes = (!cfg!(feature = "hyper")).then(|| outcomes.to_owned());
        (false, outcomes)
    };
    let contradicted = refused("InRelease: no usable match, Release: 404 Not Found");

    let outcome = cleanup_after_republishing("", IN_RELEASE, |_mock, _server, _old, _new| {});
    assert_eq!(outcome, contradicted, "unchanged Release");

    let mut upstream = None;
    let outcome = cleanup_after_republishing("", IN_RELEASE, |mock, _server, _old, _new| {
        mock.route(IN_RELEASE, b"");
        upstream = Some(mock.clone());
    });
    assert_eq!(
        outcome,
        refused("InRelease: upstream protocol failure: empty body"),
        "failed refetch"
    );
    let mut asked = upstream.expect("republished").recorded_paths();
    asked.retain(|path| path == IN_RELEASE || path == RELEASE);
    // By the client, then once by cleanup, whatever the index's format.
    assert_eq!(asked, [IN_RELEASE, IN_RELEASE], "failed refetch");

    // Nothing was asked that a 304 could confirm.
    let outcome = cleanup_after_republishing("", RELEASE, |mock, server, _old, new| {
        let cached = server.seed_cache(
            &mock.cache_rel("debian/dists/sid_InRelease"),
            new.as_bytes(),
        );
        xattr::remove(&cached, "user.apt_cacher_rs.last_modified").expect("remove xattr");
        mock.route_always_304(IN_RELEASE);
    });
    assert_eq!(
        outcome,
        refused("InRelease: 304 Not Modified, Release: no usable match"),
        "unsolicited 304"
    );

    let one_slot = "max_upstream_downloads = 1";
    let outcome = cleanup_after_republishing(one_slot, IN_RELEASE, |mock, _server, _old, _new| {
        mock.route(IN_RELEASE, &vec![b'x'; 9 * 1024 * 1024]);
    });
    let oversized = "InRelease: upstream body limit: content-length exceeds the body buffering cap";
    assert_eq!(outcome, refused(oversized), "oversized refetch");

    // The second entry evicts the first, the one contradicting the index. (A
    // hyper build's commit knows no digest then, as for any download.)
    if cfg!(not(feature = "hyper")) {
        let small = "verify_checksums_max_entries = 1";
        let outcome = cleanup_after_republishing(small, IN_RELEASE, |mock, _server, old, _new| {
            let other = format!("{old} {} 1 main/binary-arm64/Packages\n", "11".repeat(32));
            mock.route(IN_RELEASE, other.as_bytes());
        });
        assert_eq!(outcome, contradicted, "evicted digest");
    }
}

/// Fetch `client_release` as a client, publish a new `Packages`, let `republish`
/// (given the old `Release` text and one listing the new index) update the
/// rest, and run a cleanup. Returns whether a `.deb` only the new index lists
/// was then verified, and the refetch outcomes a refusal logged (hyper-less
/// builds).
fn cleanup_after_republishing(
    config: &str,
    client_release: &str,
    republish: impl FnOnce(&MockUpstream, &TestServer, &str, &str),
) -> (bool, Option<String>) {
    let packages_path = "/debian/dists/sid/main/binary-amd64/Packages";
    let deb_path = "/debian/pool/main/n/new/new_1_amd64.deb";
    let kept: &[u8] = b"cached before the cleanup";
    let deb: &[u8] = b"new deb";
    let empty: &[u8] = b"\n";
    let by_hash = format!(
        "/debian/dists/sid/main/binary-amd64/by-hash/SHA256/{}",
        sha256_hex(empty)
    );
    let old = packages_stanza("pool/main/p/p/kept_1_amd64.deb", kept);
    let new = format!(
        "{old}{}",
        packages_stanza("pool/main/p/p/new_1_amd64.deb", deb)
    );
    let old_release = release_listing("Date: Sun, 20 Sep 2026 08:00:00 UTC", &old);
    let new_release = release_listing("Date: Sun, 20 Sep 2026 14:00:00 UTC", &new);

    let mock = MockUpstream::routes();
    mock.route(client_release, old_release.as_bytes());
    mock.route(&by_hash, empty);
    mock.route(deb_path, deb);
    let server = TestServer::for_mock(&format!("db_batch_flush_interval_secs = 1\n{config}"));
    // Mints the origin row that makes cleanup fetch the index.
    assert_served(&server, mock.url(&by_hash), empty);
    assert_served(&server, mock.url(client_release), old_release.as_bytes());
    server.expect_log_count("Index ingestion completed", 2, Duration::from_secs(15));
    // An error page some client was served for the sibling file.
    let (leaf, sibling) = if client_release.ends_with("/InRelease") {
        ("InRelease", "Release")
    } else {
        ("Release", "InRelease")
    };
    let sibling_rel = mock.cache_rel(&format!("debian/dists/sid_{sibling}"));
    server.seed_stale_volatile(&sibling_rel, b"<html>not found</html>");
    let kept_rel = mock.cache_rel("debian/kept_1_amd64.deb");
    server.seed_cache(&kept_rel, kept);
    // Something for the reconcile to report on.
    server.seed_cache(&mock.cache_rel("debian/unlisted_1_amd64.deb"), b"unlisted");

    mock.route(packages_path, new.as_bytes());
    republish(&mock, &server, &old_release, &new_release);
    server.run_cleanup_after_flush(1);
    // Besides the two before: the index was registered or refused.
    server.expect_log_any_count(
        &[
            "Index ingestion completed",
            "Checksum mismatch for sid_main",
            "Not registering the digests of index",
        ],
        3,
        Duration::from_secs(15),
    );
    server.assert_cached(&kept_rel, kept);
    let release_rel = mock.cache_rel(&format!("debian/dists/sid_{leaf}"));
    server.assert_cached(&release_rel, old_release.as_bytes());
    // A refusal must not stop the reconcile.
    server.expect_log("unreferenced deb files for mirror", Duration::from_secs(5));
    let refusal = server.log_snapshot().iter().find_map(|line| {
        let (_, rest) = line.split_once("refetching that did not help (")?;
        let (outcomes, _) = rest.split_once("). Downloads")?;
        Some(outcomes.to_owned())
    });

    assert_served(&server, mock.url(deb_path), deb);
    server.assert_cached(&mock.cache_rel("debian/new_1_amd64.deb"), deb);
    let unverified = metric_cell(&dashboard(&server), "Unverified (no known digest)").to_owned();
    (unverified == "0", refusal)
}
