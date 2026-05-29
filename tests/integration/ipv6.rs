//! IPv6: mirrors (a mock upstream on `[::1]` reached through the proxy),
//! the daemon listening on `::1` and on the dual-stack `::`, and IPv6
//! clients.
//!
//! A test that needs the IPv6 loopback skips (with a note on stderr) where
//! the host has none, unless `APT_CACHER_RS_REQUIRE_IPV6=1` makes that a
//! failure (`testbed::ipv6_loopback`); CI sets it.

use std::io::{Read as _, Write as _};
use std::net::{TcpStream, ToSocketAddrs as _};
use std::time::Duration;

use tempfile::TempDir;

use crate::mock_upstream::{MockUpstream, ResponseSpec, spawn_tunnel_upstream_on};
#[cfg(not(feature = "webpki-roots"))]
use crate::mock_upstream::{Reply, TlsOpts};
use crate::testbed::{
    ReadMode, TestServer, TestServerBuilder, assert_served, client_row_cells, dashboard,
    ipv6_loopback, metric_cell, mock_config, parse_http_response, raw_exchange, request_payload,
    run_binary, status_of, wait_until,
};

const DEB_PATH: &str = "/debian/pool/main/f/foo/foo_1.0_amd64.deb";
const DEB_BODY: &[u8] = b"an IPv6 mirror's package";

/// A mock on `[::1]` answering every request with [`DEB_BODY`], or `None`
/// without an IPv6 loopback.
fn ipv6_mock() -> Option<MockUpstream> {
    let listener = ipv6_loopback()?;
    Some(MockUpstream::fixed_on(
        listener,
        ResponseSpec::new(200, DEB_BODY),
    ))
}

/// A daemon admitting the IPv6 loopback, listed bracketed as a URI names
/// it, over plain HTTP so the mock's request count is exact.
fn ipv6_server(extra: &str) -> TestServer {
    TestServerBuilder::new()
        .config(
            "allowed_mirrors = ['[::1]']\n\
             http_only_mirrors = ['::1']\n\
             https_upgrade_mode = 'Never'\n",
        )
        .config(extra)
        .start()
}

/// The request edge accepts a bracketed IPv6 authority: the package is
/// fetched from the mirror (with a bracketed `Host`), cached below the
/// bracketed host directory, and a request spelling the same address
/// differently is a cache hit on the one entry.
#[test]
fn an_ipv6_mirror_is_cached_and_served_from_the_cache() {
    let Some(upstream) = ipv6_mock() else {
        return;
    };
    let server = ipv6_server("");
    let url = upstream.url(DEB_PATH);
    assert!(url.starts_with("http://[::1]:"), "{url}");

    assert_served(&server, &url, DEB_BODY);

    let cached = server.wait_for_cached(
        &upstream.cache_rel("debian/foo_1.0_amd64.deb"),
        DEB_BODY.len(),
    );
    assert!(
        cached
            .to_string_lossy()
            .contains(&format!("/[::1]:{}/debian/", upstream.port())),
        "{}",
        cached.to_string_lossy()
    );
    let request = upstream.only_request();
    assert_eq!(
        request.header("host"),
        Some(format!("[::1]:{}", upstream.port()).as_str()),
        "the upstream Host header names the IPv6 host bracketed"
    );

    // `[0:0::1]` is `[::1]`: one host, one cache entry, no second fetch.
    let raw = raw_exchange(
        server.port,
        &request_payload(&[&format!(
            "GET http://[0:0::1]:{}{DEB_PATH} HTTP/1.1",
            upstream.port()
        )]),
        ReadMode::Drain,
    );
    let resp = parse_http_response(&raw);
    assert_eq!(resp.status, 200);
    assert_eq!(resp.body, DEB_BODY);
    assert_eq!(
        upstream.recorded_paths().len(),
        1,
        "the second spelling must hit the cache"
    );
}

/// An uncached passthrough names the upstream in its `Host` header in the
/// canonical form it dials, whatever spelling the client used, in both
/// backends.
#[test]
fn a_passthrough_sends_the_canonical_host_header() {
    let Some(upstream) = ipv6_mock() else {
        return;
    };
    let server = ipv6_server("");
    let raw = raw_exchange(
        server.port,
        &request_payload(&[&format!(
            "GET http://[0:0::1]:{}/debian/README HTTP/1.1",
            upstream.port()
        )]),
        ReadMode::Drain,
    );
    assert_eq!(parse_http_response(&raw).status, 200);
    let request = upstream.only_request();
    assert_eq!(
        request.header("host"),
        Some(format!("[::1]:{}", upstream.port()).as_str())
    );
}

/// The mirror row, the cache scan's host bucket and the served tree agree
/// on the IPv6 host: cleanup finds the mirror, and the scan that follows it
/// matches the bracketed host directory to the registered mirror.
#[test]
fn cleanup_and_the_cache_scan_find_an_ipv6_mirror() {
    let Some(upstream) = ipv6_mock() else {
        return;
    };
    let server = ipv6_server("");

    let resp = server.get(upstream.url(DEB_PATH));
    assert_eq!(resp.status(), 200);
    server.wait_for_cached(
        &upstream.cache_rel("debian/foo_1.0_amd64.deb"),
        DEB_BODY.len(),
    );
    server.wait_for_mirror_registered(&upstream.cache_rel("debian"));

    server.run_cleanup(1);
    for stray in [
        "no registered mirror matches it",
        "Repaired cache size discrepancy",
    ] {
        assert!(
            !server.log_has(stray),
            "`{stray}` after cleanup:\n{}",
            server.log_snapshot().join("\n")
        );
    }
}

/// A redirect from an IPv4 mirror to one on `[::1]` is followed: the
/// `Location` host is judged as the IPv6 host it names (bracketed in the
/// URI, listed bare in `allowed_mirrors`), not refused as an unknown text.
#[test]
fn a_redirect_to_an_ipv6_mirror_is_followed() {
    let Some(target) = ipv6_mock() else {
        return;
    };
    let mirror = MockUpstream::fixed(
        ResponseSpec::new(302, Vec::new()).header(format!("Location: {}", target.url(DEB_PATH))),
    );
    let server = TestServerBuilder::new()
        .config(
            "allowed_mirrors = ['127.0.0.1', '::1']\n\
             http_only_mirrors = ['127.0.0.1', '::1']\n\
             https_upgrade_mode = 'Never'\n",
        )
        .start();

    assert_served(&server, mirror.url(DEB_PATH), DEB_BODY);
    assert_eq!(target.recorded_paths(), [DEB_PATH]);
}

/// A CONNECT to an IPv6 target (bracketed, as authority form requires) is
/// matched against the tunnel list as the address it names, in any
/// spelling, dialled at the bare address, and relays.
#[test]
fn a_connect_to_an_ipv6_target_is_tunneled() {
    let Some(listener) = ipv6_loopback() else {
        return;
    };
    let upstream = spawn_tunnel_upstream_on(listener);
    let server = TestServerBuilder::new()
        .config(&format!(
            "https_tunnel_allowed_mirrors = ['[::1]']\nhttps_tunnel_allowed_ports = [{}]",
            upstream.port()
        ))
        .start();

    for target in [
        upstream.addr().to_string(),
        format!("[0:0::1]:{}", upstream.port()),
    ] {
        let mut stream =
            TcpStream::connect(format!("127.0.0.1:{}", server.port)).expect("connect to proxy");
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("read timeout");
        stream
            .write_all(format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n").as_bytes())
            .expect("send CONNECT");
        let mut head = [0u8; 1024];
        let n = stream.read(&mut head).expect("read tunnel response");
        assert_eq!(status_of(&head[..n]), 200, "{target}");

        let before = upstream.bytes_received();
        let probe = b"ipv6-tunnel-probe";
        stream.write_all(probe).expect("send probe");
        assert!(
            wait_until(Duration::from_secs(5), || upstream.bytes_received()
                >= before + probe.len()),
            "{target}: the tunnel did not relay to the IPv6 upstream"
        );
    }
    // tunnel lines name the target in authority form
    server.expect_log(
        &format!(
            "Using uncached tunnel for client 127.0.0.1 to [::1]:{}",
            upstream.port()
        ),
        Duration::from_secs(5),
    );
}

/// An uncached passthrough from an IPv6 mirror is logged with the host in
/// authority form, port included, in both backends' completion line.
#[test]
fn a_passthrough_names_the_ipv6_host_as_an_authority() {
    let Some(upstream) = ipv6_mock() else {
        return;
    };
    let server = ipv6_server("");
    assert_served(&server, upstream.url("/debian/README"), DEB_BODY);
    server.expect_log(
        &format!(
            "simple proxy: passed through /debian/README from host [::1]:{} for client",
            upstream.port()
        ),
        Duration::from_secs(5),
    );
}

/// HTTPS to an IPv6 mirror verifies the certificate's `::1` IP SAN and
/// sends no SNI (an IP literal has no server name, RFC 6066 §3), in every
/// TLS backend.
#[cfg(not(feature = "webpki-roots"))]
#[test]
fn https_to_an_ipv6_mirror_verifies_its_ip_and_sends_no_sni() {
    let Some(listener) = ipv6_loopback() else {
        return;
    };
    let upstream = MockUpstream::tls_on(listener, TlsOpts::default(), |_, _| {
        Reply::Respond(ResponseSpec::deb(DEB_BODY))
    });
    let server = TestServerBuilder::new()
        .allowed_mirrors(&["[::1]"])
        .config("https_upgrade_mode = 'Always'")
        .trust_ca(upstream.ca_pem())
        .start();

    assert_served(&server, upstream.url(DEB_PATH), DEB_BODY);
    assert_eq!(upstream.recorded_paths(), [DEB_PATH], "fetched over TLS");
    assert_eq!(upstream.recorded_server_names(), [None::<String>]);
}

/// A zone identifier names an interface of the host reading it, so it
/// cannot name a shared mirror: the edge refuses it with a 400 that says
/// why. Needs no IPv6 loopback: nothing is dialled.
#[test]
fn a_zone_identifier_is_refused_with_its_own_reason() {
    let server = TestServer::start();
    let raw = raw_exchange(
        server.port,
        &request_payload(&[&format!(
            "GET http://[fe80::1%25eth0]:3142{DEB_PATH} HTTP/1.1"
        )]),
        ReadMode::Drain,
    );
    assert_eq!(parse_http_response(&raw).status, 400);
    server.expect_log(
        "(IPv6 zone identifiers are not supported); rejecting with 400",
        Duration::from_secs(5),
    );
}

// ---------------------------------------------------------------------------
// The daemon listening on IPv6, and IPv6 clients
// ---------------------------------------------------------------------------

/// A daemon bound to `::1` only serves an IPv6 client admitted by an IPv6
/// `allowed_proxy_clients` entry end to end: the proxied fetch, the
/// dashboard under a bracketed `Host`, its listen address, and the client's
/// database row, which round-trips the IPv6 address.
#[test]
fn a_daemon_on_the_ipv6_loopback_serves_an_ipv6_client() {
    let Some(upstream) = ipv6_mock() else {
        return;
    };
    let server = TestServerBuilder::new()
        .bind_addr("::1")
        .config(
            "allowed_mirrors = ['[::1]']\n\
             http_only_mirrors = ['::1']\n\
             https_upgrade_mode = 'Never'\n\
             allowed_proxy_clients = ['::1']\n\
             db_batch_flush_interval_secs = 1\n",
        )
        .start();
    assert!(server.url("/").starts_with("http://[::1]:"));

    assert_served(&server, upstream.url(DEB_PATH), DEB_BODY);
    server.wait_for_first_delivery_rows();

    let page = dashboard(&server);
    assert_eq!(
        metric_cell(&page, "Listening On"),
        format!("[::1]:{}", server.port)
    );
    let cells = client_row_cells(&page, "::1").expect("the IPv6 client has a row");
    assert_ne!(
        cells[1], "N/A",
        "the row must be the persisted one: {cells:?}"
    );
    assert!(
        !server.log_has("::ffff:"),
        "no line may name a client in its mapped form"
    );
}

/// The default `::` listener is dual-stack, whatever the host's
/// `net.ipv6.bindv6only` says: an IPv4 client arrives as an IPv4-mapped
/// peer and is matched, counted, logged and stored as its IPv4 address,
/// while an IPv6 client is judged against the IPv4-only client list as the
/// different address it is and closed at accept.
#[test]
fn the_dual_stack_listener_treats_an_ipv4_client_as_ipv4() {
    if ipv6_loopback().is_none() {
        return;
    }
    let upstream = MockUpstream::fixed(ResponseSpec::new(200, DEB_BODY));
    let server = TestServerBuilder::new()
        .bind_addr("::")
        .config(&mock_config("db_batch_flush_interval_secs = 1"))
        .start();

    // `allowed_proxy_clients = ['127.0.0.1']`, the harness default.
    assert_served(&server, upstream.url(DEB_PATH), DEB_BODY);
    server.wait_for_first_delivery_rows();
    let page = dashboard(&server);
    assert_eq!(
        metric_cell(&page, "Listening On"),
        format!("[::]:{}", server.port)
    );
    let cells = client_row_cells(&page, "127.0.0.1").expect("the IPv4 client has a row");
    assert_ne!(
        cells[1], "N/A",
        "the row must be the persisted one: {cells:?}"
    );
    assert!(
        client_row_cells(&page, "::ffff:127.0.0.1").is_none(),
        "the mapped form must not get a row of its own"
    );

    let mut refused = TcpStream::connect(("::1", server.port)).expect("connect over IPv6");
    refused
        .set_read_timeout(Some(Duration::from_secs(10)))
        .expect("read timeout");
    let mut response = Vec::new();
    // A reset instead of a clean close is just as much a refusal.
    let request = format!("GET {} HTTP/1.1\r\nHost: x\r\n\r\n", upstream.url(DEB_PATH));
    if refused.write_all(request.as_bytes()).is_ok() {
        drop(refused.read_to_end(&mut response));
    }
    assert!(response.is_empty(), "the IPv6 client must get no response");
    server.expect_log(
        "Unauthorized client ::1 (permitted by neither",
        Duration::from_secs(5),
    );
    assert!(
        !server.log_has("::ffff:"),
        "no line may name a client in its mapped form"
    );
}

/// Write a minimal config for `run_binary` listening on `bind_addr`:`port`
/// and return its path.
fn startup_config(tmp: &TempDir, bind_addr: &str, port: u16) -> String {
    let config = format!(
        "bind_addr = '{bind_addr}'\n\
         bind_port = {port}\n\
         database_path = '{}'\n\
         cache_directory = '{}'\n\
         allowed_mirrors = ['deb.debian.invalid']\n",
        tmp.path().join("test.db").to_string_lossy(),
        tmp.path().join("cache").to_string_lossy(),
    );
    let conf = tmp.path().join("startup.conf");
    std::fs::write(&conf, &config).expect("config write");
    conf.to_string_lossy().into_owned()
}

/// The `::` port taken on IPv6 alone (by an IPv6-only socket) aborts
/// startup with the IPv6 bind error: the IPv4 fallback is for hosts without
/// IPv6, and taking it here would leave the daemon unreachable over IPv6
/// with the cause unlogged.
#[test]
fn a_taken_ipv6_port_does_not_fall_back_to_ipv4() {
    if ipv6_loopback().is_none() {
        return;
    }
    let occupant = socket2::Socket::new(
        socket2::Domain::IPV6,
        socket2::Type::STREAM,
        Some(socket2::Protocol::TCP),
    )
    .expect("create socket");
    occupant.set_only_v6(true).expect("IPV6_V6ONLY");
    let any: std::net::SocketAddr = "[::]:0".parse().expect("parse addr");
    occupant.bind(&any.into()).expect("bind [::]:0");
    occupant.listen(1).expect("listen");
    let port = occupant
        .local_addr()
        .expect("local addr")
        .as_socket()
        .expect("inet addr")
        .port();

    let tmp = TempDir::new().expect("tmpdir");
    let conf = startup_config(&tmp, "::", port);
    let (status, _stdout, stderr) = run_binary(&["-c", &conf]);
    drop(occupant);
    assert!(!status.success(), "a taken port must abort startup");
    assert!(
        stderr.contains(&format!(
            "Failed to bind the listener to [::]:{port}; aborting startup:"
        )),
        "stderr should name the IPv6 bind failure: {stderr}"
    );
    assert!(!stderr.contains("IPv4 clients only"), "{stderr}");
}

/// `--bind=::1:3143` is the IPv6 address `::1:3143`, which this host does
/// not have: the bind failure says how to write an address with a port.
#[test]
fn an_unbracketed_ipv6_bind_with_a_port_gets_a_hint() {
    if ipv6_loopback().is_none() {
        return;
    }
    let tmp = TempDir::new().expect("tmpdir");
    let conf = startup_config(&tmp, "127.0.0.1", 3142);
    let (status, _stdout, stderr) = run_binary(&["-c", &conf, "--bind=::1:3143"]);
    assert!(!status.success(), "an absent address must abort startup");
    assert!(
        stderr.contains(
            "Failed to bind the listener to [::1:3143]:3142 (an IPv6 address with a port is written `[ADDR]:PORT`); aborting startup:"
        ),
        "{stderr}"
    );
}

/// An alias pointing at an IPv6-literal mirror: the request names the
/// alias `localhost`, the cache entry and its identity are the main host
/// `[::1]`'s, and the upstream dial of `localhost` reaches the IPv6 mock
/// whichever family the resolver lists first (its IPv4 twin port refuses).
#[test]
#[expect(clippy::print_stderr, reason = "tell the runner why a test skipped")]
fn an_alias_names_an_ipv6_mirror() {
    let Some(upstream) = ipv6_mock() else {
        return;
    };
    let resolves_to_ipv6 = ("localhost", upstream.port())
        .to_socket_addrs()
        .is_ok_and(|mut addrs| addrs.any(|addr| addr.is_ipv6()));
    if !resolves_to_ipv6 {
        eprintln!("SKIPPED: `localhost` does not resolve to ::1 on this host");
        return;
    }
    let server = TestServerBuilder::new()
        .config(
            "allowed_mirrors = ['[::1]', 'localhost']\n\
             http_only_mirrors = ['::1', 'localhost']\n\
             https_upgrade_mode = 'Never'\n\
             aliases = [['[::1]', ['localhost']]]\n",
        )
        .start();

    let url = format!("http://localhost:{}{DEB_PATH}", upstream.port());
    assert_served(&server, &url, DEB_BODY);
    server.wait_for_cached(
        &upstream.cache_rel("debian/foo_1.0_amd64.deb"),
        DEB_BODY.len(),
    );
    let request = upstream.only_request();
    assert_eq!(
        request.header("host"),
        Some(format!("localhost:{}", upstream.port()).as_str()),
        "the upstream is asked for the host the client named"
    );
}
