//! `CONNECT` tunnels: port and mirror allow-lists, per-client limits, relay behaviour.

use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

use crate::mock_upstream::*;
use crate::testbed::*;

/// Open a CONNECT tunnel to `target` through the proxy; returns the live
/// stream and the raw bytes of the tunnel response.
///
/// The stream is handed back rather than dropped on purpose: the proxy holds
/// the tunnel (and the per-client slot the limit tests count) only for as
/// long as the client socket lives.
fn open_tunnel(
    server: &TestServer,
    target: SocketAddr,
    read_timeout: Duration,
) -> (TcpStream, Vec<u8>) {
    let mut stream = TcpStream::connect(format!("127.0.0.1:{}", server.port))
        .expect("failed to connect to server");
    stream
        .set_read_timeout(Some(read_timeout))
        .expect("failed to set read timeout");
    stream
        .write_all(format!("CONNECT {target} HTTP/1.1\r\nHost: localhost\r\n\r\n").as_bytes())
        .expect("failed to send CONNECT");
    let mut buf = [0u8; 1024];
    let n = stream.read(&mut buf).expect("failed to read response");
    (stream, buf[..n].to_vec())
}

// ---------------------------------------------------------------------------
// CONNECT method handling
// ---------------------------------------------------------------------------

#[test]
fn connect_tunnel_disabled_returns_403() {
    let server = TestServer::start_with_config("https_tunnel_enabled = false");
    let status = send_raw_request(server.port, "CONNECT deb.debian.invalid:443 HTTP/1.1");
    assert_eq!(status, 403);
}

/// A CONNECT target the proxy cannot parse as `host:port` is a 400, whatever
/// the shape of the mistake.
#[test]
fn connect_invalid_addresses_return_400() {
    let server = TestServer::start();
    for target in [
        "deb.debian.invalid",     // no port at all
        "deb.debian.invalid443",  // no colon separator
        "deb.debian.invalid:abc", // non-numeric port
        "deb.debian.invalid:0",   // port zero
    ] {
        assert_eq!(
            send_raw_request(server.port, &format!("CONNECT {target} HTTP/1.1")),
            400,
            "{target}"
        );
    }
}

/// The default config permits tunnels to port 443 only; any other port is
/// refused before the proxy dials anything.
#[test]
fn connect_disallowed_ports_return_403() {
    let server = TestServer::start();
    for target in ["deb.debian.invalid:8080", "deb.debian.invalid:65535"] {
        assert_eq!(
            send_raw_request(server.port, &format!("CONNECT {target} HTTP/1.1")),
            403,
            "{target}"
        );
    }
}

// ---------------------------------------------------------------------------
// Category 5 — CONNECT tunneling edge cases
// ---------------------------------------------------------------------------

#[test]
fn connect_to_unlisted_mirror_returns_403() {
    // https_tunnel_allowed_mirrors matches host names exactly (DomainName, not
    // ConfigDomainName): naming one host must not permit another.
    let server =
        TestServer::start_with_config("https_tunnel_allowed_mirrors = ['other.example.com']");
    let status = send_raw_request(server.port, "CONNECT deb.debian.invalid:443 HTTP/1.1");
    assert_eq!(status, 403);
}

#[test]
fn connect_to_allowed_mirror_and_port_returns_200() {
    // The sendfile backend connects upstream before replying 200, so success
    // paths dial a hermetic raw-TCP mock rather than a real host.
    let upstream = spawn_tunnel_upstream();
    let server = TestServer::start_with_config(&format!(
        "https_tunnel_allowed_mirrors = ['127.0.0.1']\nhttps_tunnel_allowed_ports = [{}]",
        upstream.port()
    ));
    let status = send_raw_request(
        server.port,
        &format!("CONNECT {} HTTP/1.1", upstream.addr()),
    );
    assert_eq!(status, 200);
}

/// A tunnel to the daemon's own listener would reach the web interface as a
/// loopback client, so it is refused after the dial even where the lists
/// permit it, and counts as refused, not accepted. Another port on the same
/// host stays reachable.
#[test]
fn connect_to_own_listener_returns_403() {
    let upstream = spawn_tunnel_upstream();
    let server = TestServer::start_with_config(
        "https_tunnel_allowed_mirrors = ['127.0.0.1']\nhttps_tunnel_allowed_ports = []",
    );
    let status = send_raw_request(
        server.port,
        &format!("CONNECT 127.0.0.1:{} HTTP/1.1", server.port),
    );
    assert_eq!(status, 403);
    server.expect_log("this proxy's own listener", Duration::from_secs(5));
    let page = dashboard(&server);
    assert_eq!(metric_cell(&page, "Connects (total)"), "0");
    assert_eq!(metric_cell(&page, "Rejected (policy)"), "1");
    assert_eq!(metric_cell(&page, "Transfer Failures"), "0");

    let status = send_raw_request(
        server.port,
        &format!("CONNECT {} HTTP/1.1", upstream.addr()),
    );
    assert_eq!(status, 200);
    assert_eq!(metric_cell(&dashboard(&server), "Connects (total)"), "1");
}

/// A daemon bound to one address owns the port there only: another loopback
/// address on the same port is a different service and stays reachable.
#[test]
fn connect_to_another_address_on_the_listening_port_returns_200() {
    let server = TestServer::start_with_config(
        "https_tunnel_allowed_mirrors = ['127.0.0.1', '127.0.0.2']\nhttps_tunnel_allowed_ports = []",
    );
    let other = std::net::TcpListener::bind(("127.0.0.2", server.port))
        .expect("bind the daemon's port on a second loopback address");
    let other = spawn_tunnel_upstream_on(other);
    let status = send_raw_request(server.port, &format!("CONNECT {} HTTP/1.1", other.addr()));
    assert_eq!(status, 200);

    let status = send_raw_request(
        server.port,
        &format!("CONNECT 127.0.0.1:{} HTTP/1.1", server.port),
    );
    assert_eq!(status, 403);
}

/// A wildcard listener owns its port on every local address.
#[test]
fn connect_to_a_wildcard_listener_returns_403() {
    if ipv6_loopback().is_none() {
        return;
    }
    let server = TestServerBuilder::new()
        .bind_addr("::")
        .config("https_tunnel_allowed_mirrors = ['127.0.0.1', '127.0.0.2']\nhttps_tunnel_allowed_ports = []")
        .start();
    for host in ["127.0.0.1", "127.0.0.2"] {
        let status = send_raw_request(
            server.port,
            &format!("CONNECT {host}:{} HTTP/1.1", server.port),
        );
        assert_eq!(status, 403, "{host}");
    }
}

/// The CONNECT host is parsed like any other: a DNS name in another case
/// is the listed host, not an unlisted text.
#[test]
fn connect_target_matches_the_list_in_any_case() {
    let upstream = spawn_tunnel_upstream();
    let server = TestServerBuilder::new()
        .config(&format!(
            "https_tunnel_allowed_mirrors = ['localhost']\nhttps_tunnel_allowed_ports = [{}]",
            upstream.port()
        ))
        .start();
    let status = send_raw_request(
        server.port,
        &format!("CONNECT LOCALHOST:{} HTTP/1.1", upstream.port()),
    );
    assert_eq!(status, 200);
}

#[test]
fn connect_blocked_by_proxy_client_acl() {
    // Admitted through the web-interface list, refused by the proxy list.
    let server = TestServer::start_with_config(
        "allowed_proxy_clients = ['192.168.99.99']\nallowed_webif_clients = ['127.0.0.1']",
    );
    let status = send_raw_request(server.port, "CONNECT deb.debian.invalid:443 HTTP/1.1");
    assert_eq!(status, 403);
}

#[test]
fn connect_permitted_target_returns_200_and_relays() {
    // The default-port-only assertion cannot be shown hermetically (a mock
    // cannot bind 443). Instead, prove the whole connect-first path end to end:
    // a permitted tunnel target returns 200 AND client bytes actually relay
    // through the established tunnel to the upstream.
    let upstream = spawn_tunnel_upstream();
    let server = TestServer::start_with_config(&format!(
        "https_tunnel_allowed_mirrors = ['127.0.0.1']\nhttps_tunnel_allowed_ports = [{}]",
        upstream.port()
    ));

    let (mut stream, head) = open_tunnel(&server, upstream.addr(), Duration::from_secs(5));
    let response = String::from_utf8_lossy(&head);
    assert_eq!(status_of(&head), 200, "expected 200 in: {response}");
    // RFC 9110 §7.6.3: proxy-generated responses carry `Via:`.
    // (hyper lowercases header names; the sendfile path writes them as-is.)
    assert!(
        response.contains("Via: 1.1 apt-cacher-rs") || response.contains("via: 1.1 apt-cacher-rs"),
        "expected Via header in tunnel 200: {response}"
    );

    // Relay a probe through the tunnel and confirm the upstream received it.
    let probe = b"tunnel-relay-probe";
    stream.write_all(probe).expect("failed to send probe");
    stream.flush().expect("failed to flush probe");
    assert!(
        wait_until(Duration::from_secs(5), || upstream.bytes_received()
            >= probe.len()),
        "tunnel did not relay client bytes to upstream"
    );
}

/// A tunnel client that keeps its connection open but stops reading is cut
/// off after `http_timeout`, in every backend: the relay's idle watchdog
/// never fires while the upstream keeps sending, so without the write-stall
/// bound the tunnel (and its per-client slot) would live on.
#[test]
fn a_tunnel_client_that_stops_reading_is_closed() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind upstream");
    let target = listener.local_addr().expect("upstream addr");
    std::thread::spawn(move || {
        if let Ok((mut conn, _)) = listener.accept() {
            let chunk = vec![b'x'; 64 * 1024];
            while conn.write_all(&chunk).is_ok() {}
        }
    });
    let server = TestServer::start_with_config(&format!(
        "https_tunnel_allowed_mirrors = ['127.0.0.1']\n\
         https_tunnel_allowed_ports = [{}]\n\
         http_timeout = 1",
        target.port()
    ));

    let mut stream = throttled_stream(server.port, Duration::from_secs(5));
    stream
        .write_all(format!("CONNECT {target} HTTP/1.1\r\nHost: localhost\r\n\r\n").as_bytes())
        .expect("send CONNECT");
    let mut head = [0u8; 256];
    let n = stream.read(&mut head).expect("read CONNECT response");
    assert_eq!(status_of(&head[..n]), 200);

    // Never read again, but keep the socket open.
    // the stalled tunnel client must be cut off
    server.expect_log(
        "stalled; closing the tunnel",
        Duration::from_secs(15) * timing_scale(),
    );
    assert_eq!(
        metric_cell(&dashboard(&server), "Timeouts (client body write)"),
        "<span class=\"warn\">1</span>"
    );
    drop(stream);
}

// ---------------------------------------------------------------------------
// CONNECT edge cases
// ---------------------------------------------------------------------------

#[test]
fn connect_unlisted_mirror_with_allowed_port_returns_403() {
    let server = TestServer::start_with_config(
        "https_tunnel_allowed_mirrors = ['other.example.com']\nhttps_tunnel_allowed_ports = [443]",
    );
    let status = send_raw_request(server.port, "CONNECT deb.debian.invalid:443 HTTP/1.1");
    assert_eq!(status, 403);
}

#[test]
fn connect_response_has_server_header() {
    let server = TestServer::start();
    let raw = raw_exchange(
        server.port,
        &request_payload(&["CONNECT deb.debian.invalid:8080 HTTP/1.1"]),
        ReadMode::Drain,
    );
    let response = String::from_utf8_lossy(&raw);
    assert!(
        response.contains("server: apt-cacher-rs") || response.contains("Server: apt-cacher-rs"),
        "CONNECT error response should have Server header: {response}"
    );
}

/// Both backends connect upstream before replying, so an unreachable tunnel
/// target surfaces as a real 502, counted as an accepted tunnel that failed.
#[test]
fn connect_unreachable_upstream_returns_502() {
    let refused = RefusedPort::reserve();
    let port = refused.port;
    let server = TestServer::start_with_config(&format!(
        "https_tunnel_allowed_mirrors = ['127.0.0.1']\nhttps_tunnel_allowed_ports = [{port}]"
    ));
    let resp = parse_http_response(&raw_exchange(
        server.port,
        &request_payload(&[&format!("CONNECT 127.0.0.1:{port} HTTP/1.1")]),
        ReadMode::Drain,
    ));
    let response = String::from_utf8_lossy(&resp.body);
    assert_eq!(resp.status, 502, "expected 502 in: {response}");
    assert!(
        response.contains("Upstream Error"),
        "expected Upstream Error body in: {response}"
    );
    let page = dashboard(&server);
    assert_eq!(metric_cell(&page, "Connects (total)"), "1");
    assert_eq!(
        metric_cell(&page, "Transfer Failures"),
        "<span class=\"warn\">1</span>"
    );
    assert_eq!(metric_cell(&page, "Rejected (policy)"), "0");
}

// ---------------------------------------------------------------------------
// CONNECT error bodies
// ---------------------------------------------------------------------------

#[test]
fn connect_disabled_error_body() {
    let server = TestServer::start_with_config("https_tunnel_enabled = false");
    let raw = raw_exchange(
        server.port,
        &request_payload(&["CONNECT deb.debian.invalid:443 HTTP/1.1"]),
        ReadMode::Drain,
    );
    let response = String::from_utf8_lossy(&raw);
    assert!(response.contains("403"), "expected 403 status");
    assert!(
        response.contains("HTTPS tunneling disabled"),
        "expected tunnel disabled message in: {response}"
    );
}

#[test]
fn connect_invalid_address_error_body() {
    let server = TestServer::start();
    let raw = raw_exchange(
        server.port,
        &request_payload(&["CONNECT deb.debian.invalid HTTP/1.1"]),
        ReadMode::Drain,
    );
    let response = String::from_utf8_lossy(&raw);
    assert!(response.contains("400"), "expected 400 status");
    assert!(
        response.contains("Invalid CONNECT address"),
        "expected invalid address message in: {response}"
    );
}

// ---------------------------------------------------------------------------
// CONNECT error body for disallowed port
// ---------------------------------------------------------------------------

#[test]
fn connect_disallowed_port_error_body() {
    let server = TestServer::start();
    let raw = raw_exchange(
        server.port,
        &request_payload(&["CONNECT deb.debian.invalid:8080 HTTP/1.1"]),
        ReadMode::Drain,
    );
    let response = String::from_utf8_lossy(&raw);
    assert!(response.contains("403"), "expected 403 status");
    assert!(
        response.contains("HTTPS tunnel port not permitted"),
        "expected tunnel port not permitted message in: {response}"
    );
}

// ---------------------------------------------------------------------------
// CONNECT tunnel allowed mirrors with empty list (defaults to allowed_mirrors)
// ---------------------------------------------------------------------------

#[test]
fn connect_empty_tunnel_mirrors_denies_all() {
    // An empty https_tunnel_allowed_mirrors (the default) permits no tunnel
    // target at all -- the same fail-closed rule as an empty allowed_mirrors.
    // Ports allowed-all keeps this test focused on the empty-mirror
    // behaviour, not the ephemeral mock port; the host being in
    // allowed_mirrors does not open the tunnel either.
    let upstream = spawn_tunnel_upstream();
    let server = TestServer::start_with_config(
        "allowed_mirrors = ['127.0.0.1']\nhttps_tunnel_allowed_ports = []",
    );
    let status = send_raw_request(
        server.port,
        &format!("CONNECT {} HTTP/1.1", upstream.addr()),
    );
    assert_eq!(status, 403);
}

#[test]
fn connect_idle_tunnel_is_closed_after_client_idle_timeout() {
    // An established tunnel with no bytes in either direction is torn down
    // after client_idle_timeout, so parked CONNECT sockets cannot pin fds
    // and upstream connections forever.
    let upstream = spawn_tunnel_upstream();
    let server = TestServer::start_with_config(&format!(
        "client_idle_timeout = 1\nhttps_tunnel_allowed_mirrors = ['127.0.0.1']\nhttps_tunnel_allowed_ports = [{}]",
        upstream.port()
    ));

    let (mut stream, head) = open_tunnel(&server, upstream.addr(), Duration::from_secs(10));
    assert_eq!(
        status_of(&head),
        200,
        "expected 200 in: {}",
        String::from_utf8_lossy(&head)
    );

    // Send nothing. The next read must observe the proxy closing the tunnel
    // (EOF), well before the 10 s read timeout.
    let started = std::time::Instant::now();
    let mut buf = [0u8; 1024];
    let n = stream
        .read(&mut buf)
        .expect("expected EOF from the idle-closed tunnel, not a read timeout");
    assert_eq!(n, 0, "expected EOF, got {n} bytes");
    assert!(
        started.elapsed() < Duration::from_secs(8),
        "tunnel closed only after {:?}",
        started.elapsed()
    );
}

/// The bytes an idle-closed tunnel moved count like a cleanly closed one's,
/// including a TLS `ClientHello`-style payload pipelined behind the
/// `CONNECT` head.
#[test]
fn idle_closed_tunnel_counts_its_bytes() {
    let upstream = spawn_tunnel_upstream();
    let server = TestServer::start_with_config(&format!(
        "client_idle_timeout = 1\nhttps_tunnel_allowed_mirrors = ['127.0.0.1']\nhttps_tunnel_allowed_ports = [{}]",
        upstream.port()
    ));

    let mut stream = TcpStream::connect(format!("127.0.0.1:{}", server.port))
        .expect("failed to connect to server");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .expect("failed to set read timeout");
    let pipelined = b"pipelined-hello";
    let mut request = format!(
        "CONNECT {} HTTP/1.1\r\nHost: localhost\r\n\r\n",
        upstream.addr()
    )
    .into_bytes();
    request.extend_from_slice(pipelined);
    stream.write_all(&request).expect("failed to send CONNECT");
    let mut buf = [0u8; 1024];
    let n = stream.read(&mut buf).expect("failed to read response");
    assert_eq!(status_of(&buf[..n]), 200);
    let later = b"later";
    stream.write_all(later).expect("failed to send probe");

    let total = pipelined.len() + later.len();
    assert!(
        wait_until(Duration::from_secs(5), || upstream.bytes_received()
            >= total),
        "tunnel did not relay client bytes to upstream"
    );
    // Idle close after `client_idle_timeout`; its report follows the close.
    assert!(
        wait_until(Duration::from_secs(10), || metric_cell(
            &dashboard(&server),
            "Closed (idle)"
        ) == "1"),
        "tunnel was not closed idle"
    );
    let page = dashboard(&server);
    assert_eq!(
        metric_cell(&page, "Bytes (client \u{2192} upstream)"),
        format!("{total}B")
    );
    assert_eq!(metric_cell(&page, "Transfer Failures"), "0");
}

// ---------------------------------------------------------------------------
// Multiple CONNECT tunnels on same server
// ---------------------------------------------------------------------------

#[test]
fn multiple_connect_tunnels_succeed() {
    let upstream = spawn_tunnel_upstream();
    let server = TestServer::start_with_config(&format!(
        "https_tunnel_allowed_mirrors = ['127.0.0.1']\nhttps_tunnel_allowed_ports = [{}]",
        upstream.port()
    ));
    // Open multiple CONNECT tunnels sequentially on the same server.
    for _ in 0..3 {
        let status = send_raw_request(
            server.port,
            &format!("CONNECT {} HTTP/1.1", upstream.addr()),
        );
        assert_eq!(status, 200);
    }
}

// ---------------------------------------------------------------------------
// CONNECT with multiple allowed ports
// ---------------------------------------------------------------------------

#[test]
fn connect_multiple_allowed_ports() {
    // Two hermetic mocks on distinct ephemeral ports; both permitted, both 200.
    let upstream1 = spawn_tunnel_upstream();
    let upstream2 = spawn_tunnel_upstream();
    let server = TestServer::start_with_config(&format!(
        "https_tunnel_allowed_mirrors = ['127.0.0.1']\nhttps_tunnel_allowed_ports = [{}, {}]",
        upstream1.port(),
        upstream2.port()
    ));
    let status1 = send_raw_request(
        server.port,
        &format!("CONNECT {} HTTP/1.1", upstream1.addr()),
    );
    assert_eq!(status1, 200);
    let status2 = send_raw_request(
        server.port,
        &format!("CONNECT {} HTTP/1.1", upstream2.addr()),
    );
    assert_eq!(status2, 200);
    // A port outside the allowlist is still rejected (pre-connect).
    let status3 = send_raw_request(server.port, "CONNECT 127.0.0.1:80 HTTP/1.1");
    assert_eq!(status3, 403);
}

// ---------------------------------------------------------------------------
// HTTPS tunnel per-client connection limit
// ---------------------------------------------------------------------------

#[test]
fn connect_per_client_limit_rejects_excess() {
    // Hermetic mock holds each accepted tunnel open, so a guard slot stays
    // occupied until the client stream is dropped.
    let upstream = spawn_tunnel_upstream();
    let server = TestServer::start_with_config(&format!(
        "https_tunnel_allowed_mirrors = ['127.0.0.1']\nhttps_tunnel_max_connections_per_client = 2\nhttps_tunnel_allowed_ports = [{}]",
        upstream.port()
    ));
    let connect_line = format!("CONNECT {} HTTP/1.1", upstream.addr());
    let tunnel = || open_tunnel(&server, upstream.addr(), Duration::from_secs(5));

    // Fill the limit (2 connections).
    let (s1, head) = tunnel();
    assert_eq!(status_of(&head), 200, "first tunnel should succeed");
    let (_s2, head) = tunnel();
    assert_eq!(status_of(&head), 200, "second tunnel should succeed");

    // Third connection should be rejected.
    let status3 = send_raw_request(server.port, &connect_line);
    assert_eq!(status3, 429, "third tunnel should be rejected (limit is 2)");

    // Drop one held connection, then a new one should succeed again.
    drop(s1);
    // Poll until the server processes the disconnect and frees the slot.
    // Under heavy parallel test load the async runtime and the tunnel
    // tear-down can take several seconds to observe, so give the slot a
    // generous budget before asserting.
    let (_s4, head) = (|| {
        for _ in 0..200 {
            std::thread::sleep(Duration::from_millis(50));
            let result = tunnel();
            if status_of(&result.1) == 200 {
                return result;
            }
            // 429 -> slot not freed yet; drop this stream and retry.
        }
        tunnel() // final attempt for assertion
    })();
    assert_eq!(
        status_of(&head),
        200,
        "tunnel should succeed after a slot freed up"
    );
}

#[test]
fn connect_per_client_limit_error_body() {
    let upstream = spawn_tunnel_upstream();
    let server = TestServer::start_with_config(&format!(
        "https_tunnel_allowed_mirrors = ['127.0.0.1']\nhttps_tunnel_max_connections_per_client = 1\nhttps_tunnel_allowed_ports = [{}]",
        upstream.port()
    ));
    let connect_line = format!("CONNECT {} HTTP/1.1", upstream.addr());

    // Hold one tunnel open.
    let (_held, head) = open_tunnel(&server, upstream.addr(), Duration::from_secs(5));
    assert_eq!(status_of(&head), 200, "first tunnel should succeed");

    // Second should fail with descriptive body.
    let raw = raw_exchange(
        server.port,
        &request_payload(&[&connect_line]),
        ReadMode::Drain,
    );
    let response = String::from_utf8_lossy(&raw);
    assert!(
        response.contains("429"),
        "expected 429 status in: {response}"
    );
    assert!(
        response.contains("Too many concurrent HTTPS tunnel connections"),
        "expected limit message in: {response}"
    );
}

/// Open a connection whose later requests hyper serves: a pass-through GET
/// of `upstream`'s `/debian/README` (body `readme`) that a sendfile build
/// hands to hyper for the rest of the connection. It goes out as HTTP/1.0
/// keep-alive because a bodiless HTTP/1.1 keep-alive request is handed over
/// alone and its connection comes back to the sendfile loop, whose own
/// `CONNECT` path would then answer the tunnel instead.
#[cfg(not(feature = "splice"))]
pub(crate) fn connection_served_by_hyper(
    server: &TestServer,
    upstream: &MockUpstream,
    read_timeout: Duration,
) -> TcpStream {
    let mut stream = TcpStream::connect(("127.0.0.1", server.port)).expect("connect");
    stream
        .set_read_timeout(Some(read_timeout))
        .expect("set_read_timeout");
    write!(
        stream,
        "GET {} HTTP/1.0\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n",
        upstream.url("/debian/README")
    )
    .expect("send GET");
    let mut response = Vec::new();
    while !response.ends_with(b"readme") {
        let mut buf = [0u8; 1024];
        let n = stream.read(&mut buf).expect("read GET response");
        assert!(n > 0, "connection closed before the GET response completed");
        response.extend_from_slice(&buf[..n]);
    }
    assert_eq!(status_of(&response), 200, "pass-through GET status");
    if cfg!(feature = "sendfile") {
        // the GET must hand the whole connection to hyper
        server.expect_log("Falling back to hyper", Duration::from_secs(5));
    }
    stream
}

/// A tunnel that hyper opens keeps holding its connection's slot under
/// `max_connections_per_client_ip` (and `max_connections`) for as long as it
/// runs. hyper finishes serving the connection once it gives up the socket;
/// releasing the slot then would let every tunnel escape both caps.
///
/// The CONNECT reaches hyper in every non-splice build: a hyper-only build
/// answers everything there, and a sendfile build hands the connection over
/// on its first request ([`connection_served_by_hyper`]).
#[cfg(not(feature = "splice"))]
#[test]
fn hyper_tunnel_keeps_its_connection_slot() {
    use crate::per_ip_limit::{admitted_connection, wait_for_admission};

    let upstream = MockUpstream::serve(|_, _| Reply::Linger(ResponseSpec::new(200, b"readme")));
    let tunnel_target = spawn_tunnel_upstream();
    let server = TestServer::for_mock(&format!(
        "max_connections_per_client_ip = 1\n\
         https_tunnel_allowed_mirrors = ['127.0.0.1']\n\
         https_tunnel_allowed_ports = [{}]",
        tunnel_target.port()
    ));

    let mut stream = connection_served_by_hyper(&server, &upstream, Duration::from_secs(10));

    write!(
        stream,
        "CONNECT {} HTTP/1.1\r\nHost: localhost\r\n\r\n",
        tunnel_target.addr()
    )
    .expect("send CONNECT");
    let mut buf = [0u8; 1024];
    let n = stream.read(&mut buf).expect("read CONNECT response");
    assert_eq!(status_of(&buf[..n]), 200, "the tunnel must be established");
    // A relayed byte proves hyper gave up the socket to the tunnel.
    stream.write_all(b"probe").expect("send probe");
    assert!(
        wait_until(Duration::from_secs(5), || tunnel_target.bytes_received()
            >= 5),
        "the tunnel did not relay the probe"
    );

    assert!(
        admitted_connection(server.port).is_none(),
        "the running tunnel still holds the only per-IP slot:\n{}",
        server.log_snapshot().join("\n")
    );

    // Ending the tunnel releases the slot.
    drop(stream);
    drop(wait_for_admission(server.port));
}

/// A `CONNECT` hyper refuses ends the connection, as it does on the sendfile
/// backend: a refused tunnel -- above all one to a mirror the client is not
/// authorized for -- must not leave the client a keep-alive connection to
/// probe further targets on.
///
/// Gated like [`hyper_tunnel_keeps_its_connection_slot`], and for the same
/// reason: the pass-through GET first hands a sendfile connection to hyper.
#[cfg(not(feature = "splice"))]
#[test]
fn hyper_connect_refusal_closes_the_connection() {
    let upstream = MockUpstream::serve(|_, _| Reply::Linger(ResponseSpec::new(200, b"readme")));
    let server = TestServer::for_mock("https_tunnel_allowed_mirrors = ['other.example.com']");

    // An unlisted mirror (the authorization refusal) and a listed mirror on
    // a port outside `https_tunnel_allowed_ports`.
    for target in ["deb.debian.invalid:443", "other.example.com:8443"] {
        let mut stream = connection_served_by_hyper(&server, &upstream, Duration::from_secs(5));

        write!(
            stream,
            "CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n"
        )
        .expect("send CONNECT");
        let mut raw = Vec::new();
        let read = stream.read_to_end(&mut raw);
        assert!(
            read.is_ok(),
            "the proxy must close the connection after refusing CONNECT {target} ({read:?}); \
             read so far: {:?}",
            String::from_utf8_lossy(&raw)
        );
        let refusal = parse_http_response(&raw);
        assert_eq!(refusal.status, 403, "CONNECT {target}: {refusal:?}");
        assert_eq!(
            refusal.header("connection"),
            Some("close"),
            "CONNECT {target}: {refusal:?}"
        );
    }
}

/// A refused `CONNECT` whose client already sent tunnel data is closed
/// without a reset, which could discard the refusal.
#[test]
fn connect_refusal_survives_early_tunnel_data() {
    let server = TestServer::for_mock("https_tunnel_allowed_mirrors = ['other.example.com']");
    let mut stream = TcpStream::connect(("127.0.0.1", server.port)).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .expect("set_read_timeout");
    let mut request =
        b"CONNECT deb.debian.invalid:443 HTTP/1.1\r\nHost: deb.debian.invalid:443\r\n\r\n".to_vec();
    // More than the read of the head takes in, less than the drain budget.
    request.resize(request.len() + 48 * 1024, 0);
    stream.write_all(&request).expect("send CONNECT");

    let mut raw = Vec::new();
    let read = stream.read_to_end(&mut raw);
    assert!(
        read.is_ok(),
        "the refusal must end with a FIN ({read:?}); read so far: {:?}",
        String::from_utf8_lossy(&raw)
    );
    assert_eq!(parse_http_response(&raw).status, 403);
}
