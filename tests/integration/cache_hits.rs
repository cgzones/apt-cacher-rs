//! Serving files already in the cache: structured and flat layouts, aliases, by-hash, large and empty files.

use std::io::{Read as _, Write as _};
use std::net::TcpStream;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use crate::mock_upstream::*;
use crate::range::{RANGE_CONTENT, RANGE_DEB_CACHE, RANGE_DEB_URL};
use crate::testbed::*;

// ---------------------------------------------------------------------------
// Double-slash tolerance + per-component Release files
// ---------------------------------------------------------------------------

#[test]
fn double_slash_release_cache_hit() {
    // Client `sources.list` with a trailing-slash mirror URI emits
    // `/debian//dists/...`.  After normalisation the parser finds the
    // existing cache entry under the un-doubled flat debname.
    let server = TestServer::start();
    let content = b"Codename: bookworm\nFakeRelease\n";
    server.seed_cache("deb.debian.invalid/debian/dists/bookworm_Release", content);

    let resp = parse_http_response(&raw_exchange(
        server.port,
        &request_payload(&[
            "GET http://deb.debian.invalid/debian//dists/bookworm/Release HTTP/1.1",
        ]),
        ReadMode::Drain,
    ));
    let body = String::from_utf8_lossy(&resp.body);
    assert_eq!(resp.status, 200);
    assert!(
        body.contains("Codename: bookworm"),
        "body should match seeded content; got: {body:?}"
    );
}

#[test]
fn double_slash_pool_cache_hit() {
    // `//` in a pool path normalises through the `/pool/` split too.
    let server = TestServer::start();
    let content = b"fake .deb bytes for double-slash test";
    server.seed_cache("deb.debian.invalid/debian/test_1.0_amd64.deb", content);

    let resp = parse_http_response(&raw_exchange(
        server.port,
        &request_payload(&[
            "GET http://deb.debian.invalid/debian//pool/main/t/test/test_1.0_amd64.deb HTTP/1.1",
        ]),
        ReadMode::Drain,
    ));
    let body = String::from_utf8_lossy(&resp.body);
    assert_eq!(resp.status, 200);
    assert!(
        body.contains("fake .deb bytes for double-slash test"),
        "body should match seeded content; got: {body:?}"
    );
}

#[test]
fn component_release_cache_hit() {
    // Per-component-architecture Release file — previously fell through
    // to the simple-proxy passthrough as `Unrecognized resource path`.
    let server = TestServer::start();
    let content = b"Component: main\nArchitecture: amd64\n";
    server.seed_cache(
        "deb.debian.invalid/debian/dists/bookworm_main_binary-amd64_Release",
        content,
    );

    assert_served(
        &server,
        "http://deb.debian.invalid/debian/dists/bookworm/main/binary-amd64/Release",
        content,
    );

    // The originating bug report logged "Unrecognized resource path" —
    // confirm it does not fire any more for this URL shape.
    assert!(
        !server.wait_for_log("Unrecognized resource path", Duration::from_millis(200)),
        "no Unrecognized resource path warning expected for per-component Release"
    );
}

/// Regression (cache-name collision): the `dists/` cache names join the
/// distribution, component and architecture with `_`, so
/// `dists/sid_main_binary-amd64/Release` and
/// `dists/sid/main/binary-amd64/Release` shared one cache file. A `_` in one
/// of those fields makes the request an uncached passthrough, which neither
/// serves nor overwrites the canonical entry. And `dists` is reserved in a
/// structured mirror path, so no mirror can nest into another's `dists/`
/// tree (a flat tree, under `flat/`, may: see
/// `docker_flat_pool_below_dists_downloads_and_caches`).
#[test]
fn underscore_in_a_dists_field_is_relayed_uncached() {
    let upstream = MockUpstream::fixed(ResponseSpec::new(200, b"upstream body"));
    let server = TestServer::for_mock("");
    let canonical = upstream.cache_rel("debian/dists/sid_main_binary-amd64_Release");
    let content = b"Component: main\nArchitecture: amd64\n";
    server.seed_fresh_volatile(&canonical, content);

    assert_served(
        &server,
        upstream.url("/debian/dists/sid/main/binary-amd64/Release"),
        content,
    );
    assert_served(
        &server,
        upstream.url("/debian/dists/sid_main_binary-amd64/Release"),
        b"upstream body",
    );
    assert_eq!(
        upstream.recorded_paths(),
        ["/debian/dists/sid_main_binary-amd64/Release"],
        "only the `_`-joined twin goes upstream"
    );
    server.expect_log("forwarding it upstream uncached", Duration::from_secs(5));
    assert_eq!(
        std::fs::read(server.cache_dir().join(&canonical)).expect("read canonical entry"),
        content
    );

    // A structured mirror path ending in `dists` (a canonical pool below it)
    // would cache into the `debian` mirror's `dists/` directory.
    assert_served_status(
        &server,
        upstream.url("/debian/dists/pool/main/f/foo/foo_1.0_amd64.deb"),
        400,
        "Unsupported request",
    );
    assert_eq!(upstream.recorded_paths().len(), 1);
}

/// Regression (cache-name collision): a `Packages` index joins its directory
/// into the cache name, so `dists/sid/main/Translation-en/Packages` was
/// cached as, and served from, the Translation file
/// `dists/sid/main/i18n/Translation-en_Packages`. A `Packages` index outside
/// `binary-<arch>` or a pseudo-architecture is relayed uncached instead,
/// neither served from nor written over the Translation entry.
#[test]
fn packages_outside_an_architecture_is_relayed_uncached() {
    let upstream = MockUpstream::fixed(ResponseSpec::new(200, b"upstream body"));
    let server = TestServer::for_mock("");
    let translation = upstream.cache_rel("debian/dists/sid_main_Translation-en_Packages");
    let content = b"Package: foo\nDescription-en: foo\n";
    server.seed_fresh_volatile(&translation, content);

    assert_served(
        &server,
        upstream.url("/debian/dists/sid/main/i18n/Translation-en_Packages"),
        content,
    );
    assert_served(
        &server,
        upstream.url("/debian/dists/sid/main/Translation-en/Packages"),
        b"upstream body",
    );
    assert_eq!(
        upstream.recorded_paths(),
        ["/debian/dists/sid/main/Translation-en/Packages"],
        "only the odd spelling goes upstream"
    );
    server.expect_log(
        "outside an architecture directory); forwarding it upstream uncached",
        Duration::from_secs(5),
    );
    assert_eq!(
        std::fs::read(server.cache_dir().join(&translation)).expect("read Translation entry"),
        content
    );
    // A second request is relayed again: nothing was cached under any name.
    assert_served(
        &server,
        upstream.url("/debian/dists/sid/main/Translation-en/Packages"),
        b"upstream body",
    );
    assert_eq!(upstream.recorded_paths().len(), 2);
}

#[test]
fn component_source_release_cache_hit() {
    let server = TestServer::start();
    let content = b"Component: main\nArchitecture: source\n";
    server.seed_cache(
        "deb.debian.invalid/debian/dists/bookworm_main_source_Release",
        content,
    );

    assert_served(
        &server,
        "http://deb.debian.invalid/debian/dists/bookworm/main/source/Release",
        content,
    );
}

#[test]
fn double_slash_component_release_cache_hit() {
    // End-to-end regression guard for the original log line:
    //   /debian//dists/trixie/main/binary-amd64/Release
    let server = TestServer::start();
    let content = b"Component: main\nArchitecture: amd64\nDist: trixie\n";
    server.seed_cache(
        "deb.debian.invalid/debian/dists/trixie_main_binary-amd64_Release",
        content,
    );

    let resp = parse_http_response(&raw_exchange(
        server.port,
        &request_payload(&[
            "GET http://deb.debian.invalid/debian//dists/trixie/main/binary-amd64/Release HTTP/1.1",
        ]),
        ReadMode::Drain,
    ));
    let body = String::from_utf8_lossy(&resp.body);
    assert_eq!(resp.status, 200);
    assert!(
        body.contains("Dist: trixie"),
        "body should match seeded content; got: {body:?}"
    );
}

// ---------------------------------------------------------------------------
// Category 4 — Request routing / path parsing
// ---------------------------------------------------------------------------

#[test]
fn alias_request_serves_from_main_host_cache() {
    let server = TestServer::start_with_config(
        "allowed_mirrors = ['deb.debian.invalid', 'ftp.debian.invalid']\n\
         aliases = [['deb.debian.invalid', ['ftp.debian.invalid']]]",
    );
    // Alias resolves to main host's cache directory.
    server.seed_cache(
        "deb.debian.invalid/debian/alias_1.0_amd64.deb",
        b"alias deb content",
    );
    assert_served(
        &server,
        "http://ftp.debian.invalid/debian/pool/main/a/aliaspkg/alias_1.0_amd64.deb",
        b"alias deb content",
    );
}

/// Every volatile index flavour is served from its flattened cache entry.
/// Seeding happens per case so each file is fresh when its request goes out
/// (freshness is mtime-based, with a 30 s window).
#[test]
fn volatile_index_flavours_served_from_cache() {
    let server = TestServer::start();
    for (cache_rel, url, content) in [
        (
            "deb.debian.invalid/debian/dists/bookworm_InRelease",
            "http://deb.debian.invalid/debian/dists/bookworm/InRelease",
            &b"InRelease content"[..],
        ),
        (
            "deb.debian.invalid/debian/dists/bookworm_main_binary-amd64_Packages",
            "http://deb.debian.invalid/debian/dists/bookworm/main/binary-amd64/Packages",
            &b"uncompressed Packages"[..],
        ),
        (
            "deb.debian.invalid/debian/dists/bookworm_main_binary-amd64_Packages.xz",
            "http://deb.debian.invalid/debian/dists/bookworm/main/binary-amd64/Packages.xz",
            &b"Packages.xz content"[..],
        ),
        (
            "deb.debian.invalid/debian/dists/bookworm_main_binary-amd64_Packages.gz",
            "http://deb.debian.invalid/debian/dists/bookworm/main/binary-amd64/Packages.gz",
            &b"multi segment packages"[..],
        ),
        (
            "deb.debian.invalid/debian/dists/bookworm_contrib_binary-amd64_Packages.gz",
            "http://deb.debian.invalid/debian/dists/bookworm/contrib/binary-amd64/Packages.gz",
            &b"contrib packages"[..],
        ),
        (
            "deb.debian.invalid/debian/dists/bookworm_main_Sources",
            "http://deb.debian.invalid/debian/dists/bookworm/main/source/Sources",
            &b"Sources uncompressed content"[..],
        ),
        (
            "deb.debian.invalid/debian/dists/bookworm_main_Sources.gz",
            "http://deb.debian.invalid/debian/dists/bookworm/main/source/Sources.gz",
            &b"Sources.gz content"[..],
        ),
        (
            "deb.debian.invalid/debian/dists/bookworm_main_Sources.xz",
            "http://deb.debian.invalid/debian/dists/bookworm/main/source/Sources.xz",
            &b"Sources.xz content"[..],
        ),
        (
            "deb.debian.invalid/debian/dists/bookworm_main_Translation-en",
            "http://deb.debian.invalid/debian/dists/bookworm/main/i18n/Translation-en",
            &b"Translation uncompressed content"[..],
        ),
        (
            "deb.debian.invalid/debian/dists/bookworm_main_Translation-en.gz",
            "http://deb.debian.invalid/debian/dists/bookworm/main/i18n/Translation-en.gz",
            &b"Translation gz content"[..],
        ),
        (
            "deb.debian.invalid/debian/dists/bookworm_main_Translation-en.xz",
            "http://deb.debian.invalid/debian/dists/bookworm/main/i18n/Translation-en.xz",
            &b"Translation xz content"[..],
        ),
        (
            "deb.debian.invalid/debian/dists/bookworm_main_Translation-en.bz2",
            "http://deb.debian.invalid/debian/dists/bookworm/main/i18n/Translation-en.bz2",
            &b"Translation content"[..],
        ),
        (
            "deb.debian.invalid/debian/dists/bookworm_main_icons-64x64.tar.gz",
            "http://deb.debian.invalid/debian/dists/bookworm/main/dep11/icons-64x64.tar.gz",
            &b"icon tar content"[..],
        ),
        // No If-Modified-Since: a file within the freshness window is served
        // from cache outright.
        (
            "deb.debian.invalid/debian/dists/fresh_Release",
            "http://deb.debian.invalid/debian/dists/fresh/Release",
            &b"fresh volatile content"[..],
        ),
    ] {
        server.seed_fresh_volatile(cache_rel, content);
        assert_served(&server, url, content);
    }
}

const BYHASH: &str = "0000000000000000000000000000000000000000000000000000000000000001";
const BYHASH_SHA512: &str = "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001";

/// Permanent (pool / by-hash) resources and the cache path each URL shape
/// flattens to.
#[test]
fn permanent_cache_paths_served_from_cache() {
    let server = TestServer::start();
    for (cache_rel, url, content) in [
        // Pool debs flatten the long /pool/main/t/testpkg/ path to the filename.
        (
            "deb.debian.invalid/debian/testflat_1.0_amd64.deb".to_owned(),
            "http://deb.debian.invalid/debian/pool/main/t/testpkg/testflat_1.0_amd64.deb"
                .to_owned(),
            &b"pool flat test"[..],
        ),
        // A .udeb is a pool resource too.
        (
            "deb.debian.invalid/debian/udeb_1.0_amd64.udeb".to_owned(),
            "http://deb.debian.invalid/debian/pool/main/u/udebpkg/udeb_1.0_amd64.udeb".to_owned(),
            &b"udeb content"[..],
        ),
        // A non-default port becomes part of the mirror directory name.
        (
            "deb.debian.invalid:8080/debian/porttest_1.0_amd64.deb".to_owned(),
            "http://deb.debian.invalid:8080/debian/pool/main/p/porttest/porttest_1.0_amd64.deb"
                .to_owned(),
            &b"porttest deb"[..],
        ),
        // by-hash entries are keyed by the digest alone, under dists/by-hash.
        (
            format!("deb.debian.invalid/debian/dists/by-hash/{BYHASH}"),
            format!(
                "http://deb.debian.invalid/debian/dists/bookworm/main/binary-amd64/by-hash/SHA256/{BYHASH}"
            ),
            &b"byhash content"[..],
        ),
        (
            format!("deb.debian.invalid/debian/dists/by-hash/{BYHASH_SHA512}"),
            format!(
                "http://deb.debian.invalid/debian/dists/bookworm/main/binary-amd64/by-hash/SHA512/{BYHASH_SHA512}"
            ),
            &b"sha512 byhash content"[..],
        ),
    ] {
        server.seed_cache(&cache_rel, content);
        assert_served(&server, &url, content);
    }
}

// ---------------------------------------------------------------------------
// Large seeded cache file
// ---------------------------------------------------------------------------

#[test]
fn large_cached_file_served_correctly() {
    let server = TestServer::start();
    let content: Vec<u8> = (0..100_000u32).map(|i| i.to_le_bytes()[0]).collect();
    server.seed_cache("deb.debian.invalid/debian/large_1.0_amd64.deb", &content);
    let resp =
        server.get("http://deb.debian.invalid/debian/pool/main/l/largepkg/large_1.0_amd64.deb");
    assert_eq!(resp.status(), 200);
    assert_eq!(header_of(&resp, "content-length"), "100000");
    let body = resp.bytes().expect("failed to read body");
    assert_eq!(body.len(), 100_000);
    assert_eq!(&body[..], &content[..]);
}

// ---------------------------------------------------------------------------
// 50 MiB cached file download
// ---------------------------------------------------------------------------

#[test]
fn fifty_mib_cached_file_served_correctly() {
    // Raise http_timeout: the serve path aborts when the client socket stays
    // unwritable for http_timeout straight, and on a CPU-starved runner the
    // blocking reqwest reader can stall past the 10s default mid-50-MiB,
    // failing the body read with IncompleteBody.
    let server = TestServer::start_with_config("http_timeout = 60");
    // Build a deterministic 50 MiB payload.
    let size = 50 * 1024 * 1024;
    #[expect(clippy::cast_possible_truncation, reason = "251 is less than u8::MAX")]
    let content: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
    server.seed_cache("deb.debian.invalid/debian/big_1.0_amd64.deb", &content);
    // Generous client timeout for the same starved-runner reason.
    let resp = proxy_client_with_timeout(&server, Duration::from_mins(2))
        .get("http://deb.debian.invalid/debian/pool/main/b/bigpkg/big_1.0_amd64.deb")
        .send()
        .expect("request failed");
    assert_eq!(resp.status(), 200);
    let content_length: usize = header_of(&resp, "content-length")
        .parse()
        .expect("Content-Length not a number");
    assert_eq!(content_length, size);
    let body = resp.bytes().expect("failed to read body");
    assert_eq!(body.len(), size);
    assert_eq!(&body[..], &content[..]);
}

// ---------------------------------------------------------------------------
// Concurrent cached file access
// ---------------------------------------------------------------------------

#[test]
fn concurrent_cached_file_requests() {
    let server = TestServer::start();
    server.seed_cache(RANGE_DEB_CACHE, RANGE_CONTENT);

    for (status, body) in concurrent_get(&server, RANGE_DEB_URL, 10) {
        assert_eq!(status, 200);
        assert_eq!(&body[..], RANGE_CONTENT);
    }
}

// ---------------------------------------------------------------------------
// Debian-security pool path with /updates/ component
// ---------------------------------------------------------------------------

#[test]
fn security_pool_updates_path() {
    let server = TestServer::start_with_config("allowed_mirrors = ['security.debian.invalid']");
    server.seed_cache(
        "security.debian.invalid/debian-security/secpkg_1.0_amd64.deb",
        b"security deb",
    );
    assert_served(
        &server,
        "http://security.debian.invalid/debian-security/pool/updates/main/s/secpkg/secpkg_1.0_amd64.deb",
        b"security deb",
    );
}

// ---------------------------------------------------------------------------
// Cached file with zero-byte content
// ---------------------------------------------------------------------------

#[test]
fn empty_cached_file_served_correctly() {
    let server = TestServer::start();
    server.seed_cache("deb.debian.invalid/debian/empty_1.0_amd64.deb", b"");
    let resp = server.get("http://deb.debian.invalid/debian/pool/main/e/empty/empty_1.0_amd64.deb");
    assert_eq!(resp.status(), 200);
    assert_eq!(header_of(&resp, "content-length"), "0");
    let body = resp.bytes().expect("failed to read body");
    assert!(body.is_empty());
}

// ---------------------------------------------------------------------------
// Multiple aliases to the same main host
// ---------------------------------------------------------------------------

#[test]
fn multiple_aliases_resolve_to_same_cache() {
    let server = TestServer::start_with_config(
        "allowed_mirrors = ['deb.debian.invalid', 'ftp.debian.invalid', 'ftp2.debian.invalid']\n\
         aliases = [['deb.debian.invalid', ['ftp.debian.invalid', 'ftp2.debian.invalid']]]",
    );
    server.seed_cache(
        "deb.debian.invalid/debian/multi_alias_1.0_amd64.deb",
        b"multi alias content",
    );
    // Both aliases resolve to the main host's cache.
    for host in ["ftp.debian.invalid", "ftp2.debian.invalid"] {
        assert_served(
            &server,
            format!("http://{host}/debian/pool/main/m/multialias/multi_alias_1.0_amd64.deb"),
            b"multi alias content",
        );
    }
}

// ---------------------------------------------------------------------------
// Flat (trivial) repository format
// ---------------------------------------------------------------------------
//
// Flat repos serve apt resources directly under a base directory, without the
// dists/<dist>/<comp>/binary-<arch>/ and pool/main/<l>/<pkg>/ hierarchies.
// Cache layout: {cache}/{host}/flat/{mirror_path}/{filename} for metadata and
// pool data, and {host}/flat/{mirror_path}/by-hash/{hex} for by-hash.  The
// URL path becomes the on-disk path verbatim under the host-level `flat/`
// anchor — no registry, no flat-base resolution.

/// The host-anchored flat layout: metadata, pool debs and by-hash entries all
/// land at `<host>/flat/<url path>` verbatim. The metadata cases assert the
/// 304 an `If-Modified-Since` in the future must produce for a fresh entry.
#[test]
fn flat_repository_cache_hits() {
    let server = TestServer::start_with_config("allowed_mirrors = ['flat.packages.invalid']");

    for (cache_rel, url, content) in [
        (
            "flat.packages.invalid/flat/apt/InRelease",
            "http://flat.packages.invalid/apt/InRelease",
            &b"Origin: Twilio CLI\nSuite: stable\n"[..],
        ),
        (
            "flat.packages.invalid/flat/apt/Release.gpg",
            "http://flat.packages.invalid/apt/Release.gpg",
            &b"-----BEGIN PGP SIGNATURE-----\n"[..],
        ),
        (
            "flat.packages.invalid/flat/apt/Packages.gz",
            "http://flat.packages.invalid/apt/Packages.gz",
            &b"fake compressed Packages content"[..],
        ),
    ] {
        server.seed_fresh_volatile(cache_rel, content);
        // Prove the flat lookup finds the seeded file *before* asking for the
        // 304: a regressed lookup proxies to the real host, which answers 304
        // to a year-2090 `If-Modified-Since` all by itself.
        assert_served(&server, url, content);
        let resp = get_with_header(
            &server,
            url,
            "If-Modified-Since",
            "Sun, 01 Jan 2090 00:00:00 GMT",
        );
        assert_eq!(resp.status(), 304, "{url}");
    }

    let byhash_hex = "4f8878062744fae5ff91f1ad0f3efecc760514381bf029d06bdf7023cfc379ba";
    for (cache_rel, url, content) in [
        (
            "flat.packages.invalid/flat/apt/twilio-cli_5.0.0_amd64.deb".to_owned(),
            "http://flat.packages.invalid/apt/twilio-cli_5.0.0_amd64.deb".to_owned(),
            &b"fake deb content for flat pool test"[..],
        ),
        // A flat-pool URL with a subpath keeps that subpath on disk -- no
        // registry, no flat-base resolution.
        (
            "flat.packages.invalid/flat/apt/amd64/twilio_6.2.4-1_amd64.deb".to_owned(),
            "http://flat.packages.invalid/apt/amd64/twilio_6.2.4-1_amd64.deb".to_owned(),
            &b"fake deb content under flat subpath"[..],
        ),
        (
            format!("flat.packages.invalid/flat/apt/by-hash/{byhash_hex}"),
            format!("http://flat.packages.invalid/apt/by-hash/SHA256/{byhash_hex}"),
            &b"by-hash content"[..],
        ),
    ] {
        server.seed_cache(&cache_rel, content);
        assert_served(&server, &url, content);
    }
}

#[test]
fn flat_deeply_nested_base() {
    let server = TestServer::start_with_config("allowed_mirrors = ['example.com']");
    let content = b"fake deb in deep flat repo";
    server.seed_cache("example.com/flat/foo/bar/baz/mypkg_1.0_amd64.deb", content);
    assert_served(
        &server,
        "http://example.com/foo/bar/baz/mypkg_1.0_amd64.deb",
        content,
    );
}

#[test]
fn gitea_flat_pool_deb_cache_hit() {
    // issue #162: a Gitea/Forgejo Debian registry serves pool debs at
    // `…/pool/<dist>/<comp>/<file>`. They must cache under the host-anchored
    // flat layout and serve from cache verbatim.
    let server = TestServer::start_with_config("allowed_mirrors = ['pkg.gitea.invalid']");
    let content = b"fake gitea pool deb content";
    server.seed_cache(
        "pkg.gitea.invalid/flat/api/packages/85/debian/pool/php-zts/main/php-zts-cli_8.5.7-1_amd64.deb",
        content,
    );
    assert_served(
        &server,
        "http://pkg.gitea.invalid/api/packages/85/debian/pool/php-zts/main/php-zts-cli_8.5.7-1_amd64.deb",
        content,
    );
}

#[test]
fn gitea_flat_pool_deb_cache_miss_downloads_and_caches() {
    // issue #162, the reported sequence: the archive-root index is fetched
    // first (registering `api/packages/85/debian` as a structured mirror), then
    // the non-canonical `pool/<dist>/<comp>/<file>` deb. The original bug
    // logged "Unrecognized resource path" and passed the deb through uncached;
    // it must instead be downloaded, committed under the host flat layout and
    // served from cache on the next request.
    let deb_content: &[u8] = b"gitea pool deb fetched on a cache miss";
    let packages: &[u8] =
        b"Package: php-zts-cli\nFilename: pool/php-zts/main/php-zts-cli_8.5.7-1_amd64.deb\n\n";
    let deb_bytes = deb_content.to_vec();
    let packages_bytes = packages.to_vec();
    let upstream = MockUpstream::routing(move |req| {
        if req.is_get_of("/php-zts-cli_8.5.7-1_amd64.deb") {
            ResponseSpec::deb(&deb_bytes)
        } else if req.is_get_of("/Packages") {
            ResponseSpec::new(200, &packages_bytes).header("Content-Type: application/octet-stream")
        } else {
            ResponseSpec::new(404, Vec::new())
        }
    });
    let server = TestServer::for_mock("");

    let index_resp = server
        .get(upstream.url("/api/packages/85/debian/dists/php-zts/main/binary-amd64/Packages"));
    assert_eq!(index_resp.status(), 200);

    let deb_url =
        upstream.url("/api/packages/85/debian/pool/php-zts/main/php-zts-cli_8.5.7-1_amd64.deb");
    assert_served(&server, &deb_url, deb_content);
    server.wait_for_cached(
        &upstream.cache_rel(
            "flat/api/packages/85/debian/pool/php-zts/main/php-zts-cli_8.5.7-1_amd64.deb",
        ),
        deb_content.len(),
    );
    assert!(
        !server.log_has("Unrecognized resource path"),
        "non-canonical pool deb must be recognized"
    );
    assert!(
        !server.log_has("Proxying (without caching)"),
        "non-canonical pool deb must not be passed through uncached"
    );

    // The second request is a cache hit: no further upstream connection.
    let before = upstream.connection_count();
    assert_served(&server, &deb_url, deb_content);
    assert_eq!(
        upstream.connection_count(),
        before,
        "second fetch must be served from cache"
    );
}

/// Regression: Docker CE's repository lists its debs below `dists/`
/// (`Filename: dists/bookworm/pool/stable/amd64/...`), which caches as a flat
/// pool under the mirror path `linux/debian/dists/bookworm/pool/stable/amd64`.
/// Reserving `dists` in every mirror path refused each such request with
/// 400; the reservation belongs to structured mirror paths alone.
#[test]
fn docker_flat_pool_below_dists_downloads_and_caches() {
    let deb_content: &[u8] = b"docker pool deb fetched on a cache miss";
    let upstream = MockUpstream::fixed(ResponseSpec::deb(deb_content));
    let server = TestServer::for_mock("");

    let deb_url = upstream
        .url("/linux/debian/dists/bookworm/pool/stable/amd64/containerd.io_1.7.27-1_amd64.deb");
    assert_served(&server, &deb_url, deb_content);
    server.wait_for_cached(
        &upstream.cache_rel(
            "flat/linux/debian/dists/bookworm/pool/stable/amd64/containerd.io_1.7.27-1_amd64.deb",
        ),
        deb_content.len(),
    );

    let before = upstream.connection_count();
    assert_served(&server, &deb_url, deb_content);
    assert_eq!(
        upstream.connection_count(),
        before,
        "second fetch must be served from cache"
    );
}

/// A structured request under mirror path `flat` would land its files in
/// the host-anchored flat cache tree, so it is relayed uncached and mints no
/// colliding mirror row: flat caching for the host stays on.
#[test]
fn structured_mirror_path_under_flat_is_relayed_uncached() {
    let upstream = MockUpstream::status(200, b"payload");
    let server = TestServer::for_mock("db_batch_flush_interval_secs = 1");
    let proxy = proxy_client(&server);

    for _ in 0..2 {
        assert_served(
            &server,
            upstream.url("/flat/dists/sid/main/binary-amd64/Packages.gz"),
            b"payload",
        );
    }
    assert_eq!(upstream.connection_count(), 2, "relayed, never cached");
    server.expect_log(
        "a structured mirror path under `flat`",
        Duration::from_secs(5),
    );
    server.expect_next_db_flush(Duration::from_secs(5));
    assert!(
        !server.log_has("flat caching disabled"),
        "no colliding mirror row may be recorded"
    );

    // Flat caching for the host is unaffected: the second fetch is a hit.
    for _ in 0..2 {
        assert_served(
            &server,
            upstream.url("/myrepo/pkg_1.0_amd64.deb"),
            b"payload",
        );
    }
    server.wait_for_cached(
        &upstream.cache_rel("flat/myrepo/pkg_1.0_amd64.deb"),
        b"payload".len(),
    );
    let before = upstream.connection_count();
    let resp = proxy
        .get(upstream.url("/myrepo/pkg_1.0_amd64.deb"))
        .send()
        .expect("flat request");
    assert_eq!(&resp.bytes().expect("body")[..], b"payload");
    assert_eq!(upstream.connection_count(), before, "served from cache");
}

/// A symlink planted at a cache-file path is refused by the no-follow open
/// and counted as the non-regular entry it is, not as a cache I/O failure.
#[test]
fn symlink_at_cache_path_counts_as_non_regular() {
    let server = TestServer::start();
    let path = server
        .cache_dir()
        .join("deb.debian.invalid/debian/planted_1.0_amd64.deb");
    std::fs::create_dir_all(path.parent().expect("cache file parent")).expect("create mirror dir");
    std::os::unix::fs::symlink("/etc/hostname", &path).expect("plant symlink");

    assert_served_status(
        &server,
        "http://deb.debian.invalid/debian/pool/main/p/planted/planted_1.0_amd64.deb",
        500,
        "Cache Access Failure",
    );
    let page = dashboard(&server);
    assert_eq!(
        metric_cell(&page, "Non-Regular Files"),
        "<span class=\"alert\">1</span>"
    );
    assert_eq!(metric_cell(&page, "Cache I/O Failures"), "0");
}

/// A directory planted at a download's destination fails the commit's
/// `rename(2)` with `EISDIR`: the non-regular entry it is, counted like the
/// refused symlink above, not as a cache I/O failure.
#[test]
fn directory_at_the_commit_destination_counts_as_non_regular() {
    const PREFIX: usize = 1000;
    let gate = Gate::default();
    let reply_gate = gate.clone();
    let spec = ResponseSpec::deb(resume_test_body(20_000));
    let upstream = MockUpstream::serve(move |_, _| Reply::Held {
        spec: spec.clone(),
        send_bytes: PREFIX,
        gate: reply_gate.clone(),
    });
    let server = TestServer::for_mock("");

    let client = proxy_client(&server);
    let url = deb_url(&upstream);
    let download = std::thread::spawn(move || {
        client
            .get(&url)
            .send()
            .and_then(reqwest::blocking::Response::bytes)
    });
    let partial = test_partial_path(server.cache_dir(), &upstream, "resume_1.0_amd64.deb");
    assert!(
        wait_until(Duration::from_secs(10), || upstream.sent_bytes() >= PREFIX
            && partial.exists()),
        "the download did not start"
    );
    let dest = server
        .cache_dir()
        .join(upstream.cache_rel("debian/resume_1.0_amd64.deb"));
    std::fs::create_dir_all(&dest).expect("plant a directory at the destination");
    gate.open();
    // The body streams out whole either way; only the commit fails.
    drop(download.join().expect("client thread"));

    server.expect_log("Failed to rename temp file", Duration::from_secs(10));
    let page = dashboard(&server);
    assert_eq!(
        metric_cell(&page, "Non-Regular Files"),
        "<span class=\"alert\">1</span>"
    );
    assert_eq!(metric_cell(&page, "Cache I/O Failures"), "0");
}

// ---------------------------------------------------------------------------
// Finished files deleted while the daemon runs (docs/threat-model.md)
// ---------------------------------------------------------------------------

/// The rename precedes the download's retirement: until the completion
/// line, a request could still join the finished download.
fn expect_downloads_retired(server: &TestServer, count: usize) {
    server.expect_log_any_count(
        &["Finished download of", "via splice"],
        count,
        Duration::from_secs(10) * timing_scale(),
    );
}

/// A request after the deletion is a plain miss, and nothing the daemon
/// remembers of the deleted file describes the new one.
#[test]
fn a_deleted_cache_file_is_fetched_again() {
    for (path, rel) in [
        (
            "/debian/pool/main/g/gone/gone_1.0_amd64.deb",
            "debian/gone_1.0_amd64.deb",
        ),
        (
            "/debian/dists/sid/main/binary-amd64/Packages.diff/\
             T-2024-09-24-2005.48-F-2024-09-23-2021.00.gz",
            "debian/dists/sid_main_binary-amd64_Packages.diff_\
             T-2024-09-24-2005.48-F-2024-09-23-2021.00.gz",
        ),
        ("/debian/dists/sid/Release", "debian/dists/sid_Release"),
    ] {
        let version = Arc::new(AtomicUsize::new(1));
        let upstream_version = Arc::clone(&version);
        let body = |version: usize| format!("Codename: {}\n", "x".repeat(version));
        let upstream = MockUpstream::routing(move |_| {
            let version = upstream_version.load(Ordering::SeqCst);
            ResponseSpec::new(200, body(version)).header(format!("ETag: \"v{version}\""))
        });
        let server = TestServer::for_mock("");
        let url = upstream.url(path);
        let rel = upstream.cache_rel(rel);

        assert_served(&server, &url, body(1));
        let cached = server.assert_cached(&rel, body(1));
        expect_downloads_retired(&server, 1);
        assert_served(&server, &url, body(1));
        assert_eq!(upstream.recorded_paths().len(), 1, "{path}: a cache hit");

        std::fs::remove_file(&cached).expect("delete the cache file");
        version.store(2, Ordering::SeqCst);

        assert_served(&server, &url, body(2));
        server.assert_cached(&rel, body(2));
        expect_downloads_retired(&server, 2);

        let resp = get_with_header(&server, &url, "If-None-Match", "\"v1\"");
        assert_eq!(resp.status(), 200, "{path}: the old ETag is gone");
        assert_eq!(header_of(&resp, "etag"), "\"v2\"", "{path}");
        assert_eq!(resp.text().expect("body"), body(2), "{path}");
        let resp = get_with_header(&server, &url, "If-None-Match", "\"v2\"");
        assert_eq!(resp.status(), 304, "{path}: the new ETag is known");
        assert_eq!(
            upstream.recorded_paths().len(),
            2,
            "{path}: exactly one refetch"
        );
    }
}

/// More than the socket buffers between the daemon and a
/// [`throttled_stream`] hold, so its delivery is still reading the file.
const UNDELIVERED_BODY: usize = 16_000_000;

/// Send a GET and read only the start of the answer.
fn start_slow_get(server: &TestServer, url: &str) -> (TcpStream, Vec<u8>) {
    let mut stream = throttled_stream(server.port, Duration::from_secs(30) * timing_scale());
    stream
        .write_all(&request_payload(&[&format!("GET {url} HTTP/1.1")]))
        .expect("send request");
    let mut received = vec![0; 1];
    stream.read_exact(&mut received).expect("first byte");
    (stream, received)
}

/// Read the rest of a [`start_slow_get`] and check the whole answer.
fn finish_slow_get((mut stream, mut received): (TcpStream, Vec<u8>), body: &[u8]) {
    // Only the start had to be slow.
    socket2::SockRef::from(&stream)
        .set_recv_buffer_size(4 << 20)
        .expect("grow the receive buffer");
    stream.read_to_end(&mut received).expect("rest");
    let resp = parse_http_response(&received);
    assert_eq!(resp.status, 200);
    assert!(resp.body == body, "the delivered body is not the file's");
}

/// A delivery reads the file it opened, not the path.
#[test]
fn a_cached_delivery_outlives_the_deletion_of_its_file() {
    const REL: &str = "deb.debian.invalid/debian/gone_1.0_amd64.deb";
    let body = resume_test_body(UNDELIVERED_BODY);
    let seeded = body.clone();
    let server = TestServerBuilder::new()
        .prepare_cache(move |cache_dir| {
            let path = cache_dir.join(REL);
            std::fs::create_dir_all(path.parent().expect("parent")).expect("create mirror dir");
            std::fs::write(path, seeded).expect("seed the cache file");
        })
        .start();

    let delivery = start_slow_get(
        &server,
        "http://deb.debian.invalid/debian/pool/main/g/gone/gone_1.0_amd64.deb",
    );
    std::fs::remove_file(server.cache_dir().join(REL)).expect("delete the cache file");
    assert!(
        !server.log_has("Served cached file"),
        "the delivery must still be running"
    );
    finish_slow_get(delivery, &body);
}

/// A client that joined a download still gets all of it when the finished
/// file is deleted, and the next request fetches it again.
#[test]
fn a_joined_delivery_outlives_the_deletion_of_its_file() {
    const PREFIX: usize = 100_000;
    let body = resume_test_body(UNDELIVERED_BODY);
    let gate = Gate::default();
    let reply_gate = gate.clone();
    let spec = ResponseSpec::deb(&body);
    let upstream = MockUpstream::serve(move |_, _| Reply::Held {
        spec: spec.clone(),
        send_bytes: PREFIX,
        gate: reply_gate.clone(),
    });
    let server = TestServer::for_mock("");
    let url = deb_url(&upstream);

    let client = proxy_client_with_timeout(&server, Duration::from_secs(60) * timing_scale());
    let origin_url = url.clone();
    let origin = std::thread::spawn(move || {
        client
            .get(&origin_url)
            .send()
            .and_then(reqwest::blocking::Response::bytes)
    });
    assert!(
        wait_until(Duration::from_secs(10) * timing_scale(), || upstream
            .sent_bytes()
            >= PREFIX),
        "the download did not start"
    );
    let joined = start_slow_get(&server, &url);
    assert_eq!(
        metric_cell(&dashboard(&server), "Late Joiners (coalesced)"),
        "1"
    );
    gate.open();

    let origin = origin.join().expect("origin thread").expect("origin body");
    assert!(origin == body, "the originating client's body");
    let cached = server.wait_for_cached(
        &upstream.cache_rel("debian/resume_1.0_amd64.deb"),
        body.len(),
    );
    expect_downloads_retired(&server, 1);
    std::fs::remove_file(&cached).expect("delete the cache file");
    finish_slow_get(joined, &body);
    assert_eq!(upstream.connection_count(), 1, "one download for both");

    assert_served(&server, &url, &body);
    assert_eq!(upstream.connection_count(), 2, "a miss after the deletion");
    server.assert_cached(&upstream.cache_rel("debian/resume_1.0_amd64.deb"), &body);
}
