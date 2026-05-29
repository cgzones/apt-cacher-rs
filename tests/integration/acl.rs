//! Access control: `allowed_proxy_clients`, `allowed_mirrors` (aliases, wildcards, literal hosts) and the web-interface ACL.

use std::time::Duration;

use crate::headers::{HDR_DEB_CACHE, HDR_DEB_URL};
use crate::mock_upstream::*;
use crate::per_ip_limit::admitted_connection;
use crate::testbed::*;

// ---------------------------------------------------------------------------
// Client IP restrictions
// ---------------------------------------------------------------------------

#[test]
fn webif_client_unauthorized_returns_403() {
    let server = TestServer::start_with_config("allowed_webif_clients = ['192.168.99.99']");
    for path in ["/", "/healthcheck"] {
        let resp = webif_get(&server, path);
        assert_eq!(resp.status(), 403, "{path}");
        assert_eq!(
            resp.text().expect("failed to read body"),
            "Unauthorized client",
            "{path}"
        );
    }
}

#[test]
fn wildcard_allowed_mirrors_permits_subdomain() {
    let server = TestServer::start_with_config("allowed_mirrors = ['*.debian.invalid']");
    server.seed_cache(
        "security.debian.invalid/debian/wild_1.0_amd64.deb",
        b"wild deb content",
    );
    assert_served(
        &server,
        "http://security.debian.invalid/debian/pool/main/w/wildpkg/wild_1.0_amd64.deb",
        b"wild deb content",
    );
}

// ---------------------------------------------------------------------------
// Category 6 — Client IP ACL
// ---------------------------------------------------------------------------

#[test]
fn webif_inherits_proxy_client_restriction() {
    // No allowed_webif_clients set -> falls back to allowed_proxy_clients,
    // so 127.0.0.1 passes neither list and is refused at accept.
    let server = TestServer::start_with_config("allowed_proxy_clients = ['192.168.99.99']");
    assert!(
        admitted_connection(server.port).is_none(),
        "a client outside both lists must be closed without a response"
    );
}

/// A client that neither `allowed_proxy_clients` nor `allowed_webif_clients`
/// admits could never be served, so it is closed at accept, before it
/// takes a connection slot or sends a request head: it must not be able to
/// hold slots for a `client_idle_timeout` each.
#[test]
fn client_outside_every_acl_is_closed_at_accept() {
    for config in [
        "allowed_proxy_clients = ['192.168.99.99']",
        "allowed_proxy_clients = ['192.168.99.99']\nallowed_webif_clients = ['10.0.0.0/8']",
    ] {
        // One slot: a refused connection that still took it would lock out
        // every later one until the idle timeout.
        let server =
            TestServer::start_with_config(&format!("{config}\nmax_connections_per_client_ip = 1"));
        for _ in 0..3 {
            assert!(
                admitted_connection(server.port).is_none(),
                "{config}: a client outside both lists must be closed without a response"
            );
        }
        let needle = "Unauthorized client 127.0.0.1 (permitted by neither `allowed_proxy_clients` nor `allowed_webif_clients`)";
        assert!(
            server.wait_for_log_count(needle, 3, Duration::from_secs(5)),
            "{config}: every refusal must be logged"
        );
        // A connect flood must not write one info line per connection: the
        // first refusal warns, the repeats drop to debug
        // (`CONNECTION_REJECTED_ACL` counts them).
        let lines: Vec<_> = server
            .log_snapshot()
            .into_iter()
            .filter(|line| line.contains(needle))
            .collect();
        let warns = lines.iter().filter(|line| line.contains(" WARN ")).count();
        let debugs = lines.iter().filter(|line| line.contains(" DEBUG ")).count();
        assert_eq!(
            (warns, debugs),
            (1, 2),
            "{config}: only the first refusal may warn: {lines:?}"
        );
        assert!(
            !server.log_has("`max_connections_per_client_ip` (1) reached"),
            "{config}: a refused connection must not take a slot:\n{}",
            server.log_snapshot().join("\n")
        );
    }
}

/// Passing either list is enough to be admitted, and an empty list admits
/// everyone -- also as the web-interface list, which then no longer
/// inherits `allowed_proxy_clients`.
#[test]
fn client_in_one_acl_is_admitted() {
    for config in [
        "allowed_proxy_clients = ['192.168.99.99']\nallowed_webif_clients = ['127.0.0.1']",
        "allowed_proxy_clients = ['192.168.99.99']\nallowed_webif_clients = []",
        "allowed_proxy_clients = ['127.0.0.1']\nallowed_webif_clients = ['192.168.99.99']",
    ] {
        let server = TestServer::start_with_config(config);
        assert!(
            admitted_connection(server.port).is_some(),
            "{config}: a client in one list must be admitted"
        );
    }
}

/// An authorization refusal ends the connection: a client refused by one
/// list gets its 403 with `Connection: close`, and a request pipelined
/// behind it is never answered, on either backend.
#[test]
fn authorization_refusal_closes_the_connection() {
    for (config, first) in [
        (
            "allowed_webif_clients = ['192.168.99.99']",
            "GET /healthcheck HTTP/1.1\r\nHost: localhost\r\n\r\n",
        ),
        (
            "allowed_proxy_clients = ['192.168.99.99']\nallowed_webif_clients = ['127.0.0.1']",
            "GET http://deb.debian.invalid/debian/dists/bookworm/Release HTTP/1.1\r\nHost: deb.debian.invalid\r\n\r\n",
        ),
        (
            "allowed_proxy_clients = ['192.168.99.99']\nallowed_webif_clients = ['127.0.0.1']",
            "CONNECT deb.debian.invalid:443 HTTP/1.1\r\nHost: deb.debian.invalid:443\r\n\r\n",
        ),
    ] {
        let server = TestServer::start_with_config(config);
        let payload = format!(
            "{first}GET /healthcheck HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
        );
        let raw = raw_exchange(server.port, payload.as_bytes(), ReadMode::Eof);
        let (responses, leftover) = parse_http_responses(&raw);
        assert_eq!(
            responses.iter().map(|r| r.status).collect::<Vec<_>>(),
            [403],
            "{config}: only the refused request may be answered: {responses:?}"
        );
        assert_eq!(
            responses[0].header("connection"),
            Some("close"),
            "{config}: {responses:?}"
        );
        assert!(leftover.is_empty(), "{config}: {leftover:?}");
    }
}

#[test]
fn proxy_client_cidr_allows_loopback() {
    let server = TestServer::start_with_config("allowed_proxy_clients = ['127.0.0.0/8']");
    server.seed_cache(HDR_DEB_CACHE, b"cidr deb content");
    assert_served(&server, HDR_DEB_URL, b"cidr deb content");
}

#[test]
fn error_body_unauthorized_host() {
    let server = TestServer::start();
    assert_served_status(
        &server,
        "http://evil.example.com/debian/pool/main/e/evil/evil_1.0_amd64.deb",
        403,
        "Unauthorized host",
    );
    // The refusal names the client in the Clients table; never having
    // fetched anything, it has no persisted row, so its row is appended.
    let page = dashboard(&server);
    let cells = client_row_cells(&page, "127.0.0.1").expect("the refused client has a row");
    assert!(cells.len() > 9, "{cells:?}");
    assert_eq!(cells[1], "N/A", "no persisted row: {cells:?}");
    // A mirror refusal points at the client's sources: counted in its own
    // column, unhighlighted, and not as a client-ACL refusal.
    assert_eq!(cells[8], "0", "{cells:?}");
    assert_eq!(cells[9], "1", "{cells:?}");
}

#[test]
fn wildcard_mirror_rejects_bare_domain() {
    let server = TestServer::start_with_config("allowed_mirrors = ['*.debian.invalid']");
    assert_served_status(
        &server,
        "http://debian.invalid/debian/pool/main/t/test/test_1.0_amd64.deb",
        403,
        "Unauthorized host",
    );
}

// ---------------------------------------------------------------------------
// Mirror allowlist edge cases
// ---------------------------------------------------------------------------

#[test]
fn exact_mirror_rejects_subdomain() {
    let server = TestServer::start_with_config("allowed_mirrors = ['deb.debian.invalid']");
    assert_served_status(
        &server,
        "http://sub.deb.debian.invalid/debian/pool/main/t/test/test_1.0_amd64.deb",
        403,
        "Unauthorized host",
    );
}

#[test]
fn multiple_allowed_mirrors() {
    let server = TestServer::start_with_config(
        "allowed_mirrors = ['deb.debian.invalid', 'security.debian.invalid']",
    );
    // First mirror should work.
    server.seed_cache(
        "deb.debian.invalid/debian/multi_1.0_amd64.deb",
        b"deb content",
    );
    assert_served(
        &server,
        "http://deb.debian.invalid/debian/pool/main/m/multi/multi_1.0_amd64.deb",
        b"deb content",
    );

    // Second mirror should also work.
    server.seed_cache(
        "security.debian.invalid/debian/sec_1.0_amd64.deb",
        b"sec content",
    );
    assert_served(
        &server,
        "http://security.debian.invalid/debian/pool/main/s/secpkg/sec_1.0_amd64.deb",
        b"sec content",
    );
}

// ---------------------------------------------------------------------------
// Client ACL variations
// ---------------------------------------------------------------------------

#[test]
fn webif_specific_acl_overrides_proxy_client_restriction() {
    // allowed_proxy_clients blocks 127.0.0.1, but allowed_webif_clients allows it.
    let server = TestServer::start_with_config(
        "allowed_proxy_clients = ['192.168.99.99']\n\
         allowed_webif_clients = ['127.0.0.1']",
    );
    // Web interface should be accessible.
    assert_eq!(webif_get(&server, "/").status(), 200);

    // Proxy requests should be blocked.
    let resp = server.get("http://deb.debian.invalid/debian/dists/bookworm/Release");
    assert_eq!(resp.status(), 403);
}

#[test]
fn webif_cidr_allows_loopback() {
    let server = TestServer::start_with_config(
        "allowed_proxy_clients = ['192.168.99.99']\n\
         allowed_webif_clients = ['127.0.0.0/8']",
    );
    assert_eq!(webif_get(&server, "/").status(), 200);
}

// ---------------------------------------------------------------------------
// Alias edge cases
// ---------------------------------------------------------------------------

#[test]
fn alias_to_non_allowed_mirror_fails() {
    // The alias target (ftp.debian.invalid) is not in allowed_mirrors.
    let server = TestServer::start_with_config(
        "allowed_mirrors = ['deb.debian.invalid']\n\
         aliases = [['deb.debian.invalid', ['ftp.debian.invalid']]]",
    );
    // ftp.debian.invalid is not in allowed_mirrors, so it should be rejected.
    assert_served_status(
        &server,
        "http://ftp.debian.invalid/debian/pool/main/a/aliaspkg/alias_1.0_amd64.deb",
        403,
        "Unauthorized host",
    );
}

// ---------------------------------------------------------------------------
// allowed_mirror_ports
// ---------------------------------------------------------------------------

/// A permitted host is reachable only on the listed ports: another service
/// on it is refused before anything is dialed.
#[test]
fn a_port_outside_allowed_mirror_ports_is_refused() {
    let upstream = MockUpstream::fixed(ResponseSpec::deb(b"package"));
    let path = "/debian/pool/main/p/port/port_1.0_amd64.deb";
    let config = |ports: &str| {
        format!(
            "allowed_mirrors = ['127.0.0.1']\n\
             http_only_mirrors = ['127.0.0.1']\n\
             https_upgrade_mode = 'Never'\n\
             allowed_mirror_ports = {ports}\n"
        )
    };

    let server = TestServer::start_with_config(&config("[80, 443]"));
    assert_served_status(&server, upstream.url(path), 403, "Unauthorized port");
    assert!(upstream.recorded_paths().is_empty(), "nothing was dialed");
    server.expect_log(
        "not permitted by `allowed_mirror_ports`",
        Duration::from_secs(5),
    );

    let server = TestServer::start_with_config(&config(&format!("[{}]", upstream.port())));
    let resp = server.get(upstream.url(path));
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.bytes().expect("body").as_ref(), b"package");
}

// ---------------------------------------------------------------------------
// Empty allowed_mirrors
// ---------------------------------------------------------------------------

#[test]
fn empty_allowed_mirrors_rejects_all() {
    let server = TestServer::start_with_config("allowed_mirrors = []");
    assert_served_status(
        &server,
        "http://deb.debian.invalid/debian/dists/bookworm/Release",
        403,
        "Unauthorized host",
    );
}

// ---------------------------------------------------------------------------
// Invalid/unsupported hostname in proxy request
// ---------------------------------------------------------------------------

#[test]
fn unsupported_hostname_returns_400() {
    // A hostname with underscores is invalid per is_valid_domain().
    // Use raw request to bypass reqwest URL normalization, and use a
    // wildcard mirror config so the config itself doesn't reject the name.
    let server = TestServer::start_with_config("allowed_mirrors = ['*.example.com']");
    let status = send_raw_request(
        server.port,
        "GET http://bad_host.example.com/debian/dists/bookworm/Release HTTP/1.1",
    );
    assert_eq!(status, 400);
}

// ---------------------------------------------------------------------------
// Error body for unauthorized client (proxy and CONNECT)
// ---------------------------------------------------------------------------

#[test]
fn unauthorized_proxy_client_error_body() {
    // Admitted through the web-interface list, refused by the proxy list.
    let server = TestServer::start_with_config(
        "allowed_proxy_clients = ['192.168.99.99']\nallowed_webif_clients = ['127.0.0.1']",
    );
    assert_served_status(
        &server,
        "http://deb.debian.invalid/debian/dists/bookworm/Release",
        403,
        "Unauthorized client",
    );
    // The Clients table flags the client in its client-ACL column.
    let page = dashboard(&server);
    let cells = client_row_cells(&page, "127.0.0.1").expect("the refused client has a row");
    assert!(cells.len() > 9, "{cells:?}");
    assert_eq!(cells[8], "<span class=\"warn\">1</span>", "{cells:?}");
    assert_eq!(cells[9], "0", "{cells:?}");
}

/// The proxy-client ACL runs before the port check: a refused client gets
/// its 403 even for a target whose port would be a 400, and a refused `GET`
/// logs the line a refused `CONNECT` does.
#[test]
fn unauthorized_proxy_client_is_refused_before_the_port_check() {
    let server = TestServer::start_with_config(
        "allowed_proxy_clients = ['192.168.99.99']\nallowed_webif_clients = ['127.0.0.1']",
    );
    let response = parse_http_response(&raw_exchange(
        server.port,
        &request_payload(&[
            "GET http://deb.debian.invalid:0/debian/dists/bookworm/Release HTTP/1.1",
        ]),
        ReadMode::Drain,
    ));
    assert_eq!(response.status, 403, "{response:?}");
    assert_eq!(response.body, b"Unauthorized client", "{response:?}");
    server.expect_log(
        "Unauthorized proxy client 127.0.0.1; returning 403",
        Duration::from_secs(5),
    );
}

// ---------------------------------------------------------------------------
// IPv4 address as allowed mirror
// ---------------------------------------------------------------------------

#[test]
fn ipv4_address_as_mirror() {
    let server = TestServer::start_with_config("allowed_mirrors = ['127.0.0.1']");
    server.seed_cache(
        "127.0.0.1/debian/iptest_1.0_amd64.deb",
        b"ip mirror content",
    );
    assert_served(
        &server,
        "http://127.0.0.1/debian/pool/main/i/iptest/iptest_1.0_amd64.deb",
        b"ip mirror content",
    );
}
