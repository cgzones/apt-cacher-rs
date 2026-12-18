//! Mirror aliases: one cache identity per alias group, whichever host name the client used.

use std::time::Duration;

use crate::mock_upstream::*;
use crate::testbed::*;

/// Config that names the mock both as `127.0.0.1` (the alias' main host)
/// and as `localhost` (the alias).
fn alias_config(extra: &str) -> String {
    format!(
        "allowed_mirrors = ['127.0.0.1', 'localhost']\n\
         http_only_mirrors = ['127.0.0.1', 'localhost']\n\
         https_upgrade_mode = 'Never'\n\
         aliases = [['127.0.0.1', ['localhost']]]\n\
         {extra}"
    )
}

/// The requested host cannot resolve. Only the main host can reach the mock.
fn remap_server() -> TestServer {
    TestServer::start_with_config(
        "allowed_mirrors = ['127.0.0.1', 'retired.invalid', 'localhost']\n\
         https_upgrade_mode = 'Never'\n\
         remaps = [['127.0.0.1', ['retired.invalid', 'localhost']]]",
    )
}

#[test]
fn remapped_download_uses_the_main_host_and_shares_its_cache() {
    let path = "/debian/pool/main/a/alias/alias_1.0_amd64.deb";
    let body = b"shared package";
    let upstream = MockUpstream::fixed(ResponseSpec::deb(body));
    let port = upstream.port();
    let server = remap_server();

    assert_served(
        &server,
        format!("http://retired.invalid:{port}{path}"),
        body,
    );
    server.assert_cached(&upstream.cache_rel("debian/alias_1.0_amd64.deb"), body);
    assert_served(&server, upstream.url(path), body);

    let request = upstream.only_request();
    assert_eq!(request.path(), path);
    assert_eq!(
        request.header("host"),
        Some(format!("127.0.0.1:{port}").as_str())
    );
}

#[test]
fn remapped_passthrough_keeps_the_query_and_bypasses_the_cache() {
    let path = "/debian/dists/sid/main/binary-amd64/Packages?x=1&y=2";
    let upstream = MockUpstream::fixed(ResponseSpec::new(200, b"index"));
    let port = upstream.port();
    let server = remap_server();
    let url = format!("http://retired.invalid:{port}{path}");
    for _ in 0..2 {
        assert_served(&server, &url, b"index");
    }

    let requests = upstream.recorded_requests();
    assert_eq!(requests.len(), 2);
    let host = format!("127.0.0.1:{port}");
    for request in requests {
        assert_eq!(request.path(), path);
        assert_eq!(request.header("host"), Some(host.as_str()));
    }
}

/// Even though localhost is itself a remapped name, a redirect names the
/// actual upstream to contact. Only client requests undergo remapping.
#[test]
fn remapped_download_follows_location_without_remapping_it_again() {
    let body = b"redirected package";
    let target = MockUpstream::fixed(ResponseSpec::deb(body));
    let host = format!("localhost:{}", target.port());
    let mirror = MockUpstream::fixed(ResponseSpec::new(302, Vec::new()).header(format!(
        "Location: http://{host}/objects/package.deb?version=1"
    )));
    let server = remap_server();
    let url = format!(
        "http://retired.invalid:{}/debian/pool/main/a/alias/alias_1.0_amd64.deb",
        mirror.port()
    );
    assert_served(&server, url, body);
    server.assert_cached(&mirror.cache_rel("debian/alias_1.0_amd64.deb"), body);
    let request = target.only_request();
    assert_eq!(request.path(), "/objects/package.deb?version=1");
    assert_eq!(request.header("host"), Some(host.as_str()));
}

#[test]
fn failed_alias_reports_dial_target_and_main_host_mirror() {
    let upstream = MockUpstream::serve(|_, _| Reply::Close);
    let server = TestServer::start_with_config(&alias_config(""));
    let url = format!(
        "http://localhost:{}/debian/pool/main/a/alias/alias_1.0_amd64.deb",
        upstream.port()
    );
    assert_served_status(&server, &url, 502, "Upstream Error");
    let report = server.wait_for_log_line("Aborted downloading file", Duration::from_secs(5));
    assert!(report.contains(&url), "{report}");
    assert!(
        report.contains(&format!("from mirror 127.0.0.1:{}", upstream.port())),
        "{report}"
    );
}

/// A cached route's relayed 404 names the endpoint dialled: the alias, not
/// the mirror's main host.
#[cfg(not(feature = "splice"))]
#[test]
fn a_relay_through_an_alias_names_the_dialled_endpoint() {
    const PATH: &str = "/debian/pool/main/a/alias/alias_1.0_amd64.deb";
    let upstream = MockUpstream::status(404, b"gone");
    let server = TestServer::start_with_config(&alias_config(""));
    let url = format!("http://localhost:{}{PATH}", upstream.port());
    assert_served_status(&server, &url, 404, b"gone");
    server.expect_log(
        &format!(
            "relay: relayed {PATH} from endpoint localhost:{} for client",
            upstream.port()
        ),
        Duration::from_secs(5),
    );
}

/// Two clients fetching the same uncached deb through the two host names
/// of one alias group share one upstream download: the request via the
/// alias joins the one via the main host instead of starting a second
/// originator that writes the same `.partial`.
#[test]
fn aliased_concurrent_downloads_share_one_upstream_fetch() {
    const PREFIX: usize = 4_000;
    let body = resume_test_body(400_000);
    let gate = Gate::default();
    let reply_gate = gate.clone();
    let spec = ResponseSpec::deb(&body);
    let upstream = MockUpstream::serve(move |_, _| Reply::Held {
        spec: spec.clone(),
        send_bytes: PREFIX,
        gate: reply_gate.clone(),
    });
    let port = upstream.port();
    let server = TestServer::start_with_config(&alias_config(""));

    let urls = [
        format!("http://127.0.0.1:{port}/debian/pool/main/a/alias/alias_1.0_amd64.deb"),
        format!("http://localhost:{port}/debian/pool/main/a/alias/alias_1.0_amd64.deb"),
    ];
    let fetch = |url: String| {
        let client = proxy_client_with_timeout(&server, Duration::from_secs(60));
        std::thread::spawn(move || {
            let resp = client.get(&url).send().expect("request failed");
            assert_eq!(resp.status(), 200, "{url}");
            resp.bytes().expect("body")
        })
    };
    let origin = fetch(urls[0].clone());
    assert!(wait_until(Duration::from_secs(10), || upstream
        .sent_bytes()
        >= PREFIX));
    let alias = fetch(urls[1].clone());
    assert!(
        wait_until(Duration::from_secs(10), || metric_cell(
            &dashboard(&server),
            "Joiners (coalesced)"
        ) == "1"),
        "the alias request did not join the active download"
    );
    gate.open();
    for received in [origin, alias] {
        assert_eq!(
            received.join().expect("client thread").as_ref(),
            body.as_slice()
        );
    }

    assert_eq!(
        upstream.connection_count(),
        1,
        "the aliased request must join the in-flight download"
    );
    server.assert_cached(&upstream.cache_rel("debian/alias_1.0_amd64.deb"), &body);
}

/// Requests through both host names of an alias group register one mirror
/// row (the main host) and pool their origins under it, so cleanup
/// reconciles the shared tree once, against the union of its indexes.
#[test]
fn aliased_requests_register_one_mirror_row() {
    let upstream = MockUpstream::fixed(
        ResponseSpec::new(
            200,
            b"Package: x\nFilename: pool/main/x/x/x_1_amd64.deb\n\n",
        )
        .header("Content-Type: application/octet-stream"),
    );
    let port = upstream.port();
    let server = TestServer::start_with_config(&alias_config("db_batch_flush_interval_secs = 1"));

    let proxy = proxy_client(&server);
    for (host, dist) in [("localhost", "aliasdist"), ("127.0.0.1", "maindist")] {
        let resp = proxy
            .get(format!(
                "http://{host}:{port}/debian/dists/{dist}/main/binary-amd64/Packages"
            ))
            .send()
            .expect("request failed");
        assert_eq!(resp.status(), 200);
    }
    server.wait_for_mirror_registered(&upstream.cache_rel("debian"));
    server.expect_next_db_flush(Duration::from_secs(10));

    let body = dashboard(&server);
    assert!(
        body.contains(&upstream.cache_rel("debian")),
        "main mirror row expected"
    );
    assert!(
        !body.contains(&format!("localhost:{port}/debian")),
        "the alias must not get a mirror row of its own"
    );
    assert!(
        body.contains("aliasdist") && body.contains("maindist"),
        "both origins under the main row"
    );

    // One mirror for cleanup, not two reconciling the same tree.
    server.run_cleanup(1);
}

/// A passthrough index answer through the alias host records its origin
/// under the alias' main host, like a cached index does: aliases resolve
/// once, in the dispatcher, and every mirror and origin row is alias-resolved.
/// A row under the alias host gave the alias a mirror row of its own until
/// the next restart's alias merge, reconciled as a second cleanup unit of
/// the shared tree.
#[test]
fn aliased_passthrough_mints_its_origin_under_the_main_host() {
    const INDEX: &[u8] = b"Package: x\nFilename: pool/main/x/x/x_1_amd64.deb\n\n";
    let upstream = MockUpstream::fixed(ResponseSpec::new(200, INDEX));
    let port = upstream.port();
    let server = TestServer::start_with_config(&alias_config("db_batch_flush_interval_secs = 1"));

    // A query string makes an otherwise cacheable index an uncached
    // passthrough, whose 2xx answer still mints the origin.
    assert_served(
        &server,
        format!("http://localhost:{port}/debian/dists/passdist/main/binary-amd64/Packages?x=1"),
        INDEX,
    );
    server.wait_for_mirror_registered(&upstream.cache_rel("debian"));
    server.expect_next_db_flush(Duration::from_secs(10));

    let body = dashboard(&server);
    assert!(body.contains("passdist"), "the origin must be recorded");
    assert!(
        !body.contains(&format!("localhost:{port}/debian")),
        "the alias must not get a mirror row of its own"
    );
    server.run_cleanup(1);
}

/// Splice's serve of a stale volatile file the upstream confirmed with a
/// 304 names the alias the client used, like every other serve line.
#[cfg(feature = "splice")]
#[test]
fn splice_post_304_serve_names_the_alias_host() {
    let stale_body = b"stale volatile index";
    let upstream = MockUpstream::fixed(
        ResponseSpec::new(304, Vec::new())
            .header("Connection: keep-alive")
            .without_content_length(),
    );
    let port = upstream.port();
    let server = TestServer::start_with_config(&alias_config(""));
    server.seed_stale_volatile(
        &upstream.cache_rel("debian/dists/bookworm_Release"),
        stale_body,
    );

    let resp = server.get(format!(
        "http://localhost:{port}/debian/dists/bookworm/Release"
    ));
    assert_eq!(resp.status(), 200);
    assert_eq!(&resp.bytes().expect("body")[..], stale_body);

    let line = server.wait_for_log_line("Serving cached file", Duration::from_secs(5));
    assert!(
        line.contains(&format!(
            "from mirror 127.0.0.1:{port}/debian via alias host localhost for client"
        )),
        "{line}"
    );
}
