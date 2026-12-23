//! Userinfo in a URL (`http://user:password@host/`) must not reach the log, at any level.

use std::time::Duration;

use crate::mock_upstream::*;
use crate::testbed::*;

const USER: &str = "loguser";
const SECRET: &str = "hunter2";

/// Assert that nothing logged so far names the credentials.
#[track_caller]
fn assert_no_credentials_logged(server: &TestServer) {
    // Everything logged before this request's line is in the snapshot.
    assert_eq!(
        send_raw_request(server.port, "GET /log-marker HTTP/1.1"),
        404
    );
    server.expect_log("resource `/log-marker`", Duration::from_secs(5));
    // A byte slice in `Debug` form.
    let bytes = format!("{:?}", SECRET.as_bytes());
    let bytes = bytes.trim_matches(['[', ']']);
    let leaks: Vec<_> = server
        .log_snapshot()
        .into_iter()
        .filter(|line| [USER, SECRET, bytes].iter().any(|text| line.contains(text)))
        .collect();
    assert!(leaks.is_empty(), "{}", leaks.join("\n"));
}

/// Relay `location` once for a cacheable file and once for a passthrough.
fn relay_redirect(server: &TestServer, location: &str) {
    let mirror = MockUpstream::fixed(
        ResponseSpec::new(302, Vec::new()).header(format!("Location: {location}")),
    );
    for path in [
        "/debian/pool/main/r/redir/redir_1.0_amd64.deb",
        "/README.txt",
    ] {
        let raw = raw_exchange(
            server.port,
            &request_payload(&[&format!("GET {} HTTP/1.1", mirror.url(path))]),
            ReadMode::Drain,
        );
        let resp = parse_http_response(&raw);
        assert_eq!(resp.status, 302, "{location}");
        assert_eq!(resp.header("location"), Some(location), "relayed verbatim");
    }
}

#[test]
fn a_followed_redirect_logs_no_userinfo() {
    let path = "/debian/pool/main/f/followed/followed_1.0_amd64.deb";
    let target = MockUpstream::fixed(ResponseSpec::deb(b"package"));
    let mirror = MockUpstream::fixed(ResponseSpec::new(302, Vec::new()).header(format!(
        "Location: http://{USER}:{SECRET}@127.0.0.1:{}{path}",
        target.port()
    )));
    // `Auto` runs the HTTPS probe and its fallback, which log the most.
    let server = TestServerBuilder::new()
        .config("allowed_mirrors = ['127.0.0.1']\nhttps_upgrade_mode = 'Auto'")
        .start();
    assert_served(&server, mirror.url(path), b"package");
    let request = target
        .recorded_requests()
        .into_iter()
        .find(|request| request.path() == path)
        .expect("the redirect is followed");
    assert_eq!(request.header("authorization"), None);
    assert_no_credentials_logged(&server);
}

/// The completion line of a relay names the redirect target. Splice relays
/// the redirect of a passthrough instead of following it.
#[cfg(not(feature = "splice"))]
#[test]
fn a_followed_passthrough_redirect_logs_no_userinfo() {
    let target = MockUpstream::status(200, b"readme");
    let mirror = MockUpstream::fixed(ResponseSpec::new(302, Vec::new()).header(format!(
        "Location: http://{USER}:{SECRET}@127.0.0.1:{}/target.txt",
        target.port()
    )));
    let server = TestServer::for_mock("");
    assert_served(&server, mirror.url("/README.txt"), b"readme");
    server.expect_log(
        &format!("/target.txt from endpoint 127.0.0.1:{}", target.port()),
        Duration::from_secs(5),
    );
    assert_no_credentials_logged(&server);
}

#[test]
fn a_failed_redirect_target_logs_no_userinfo() {
    let refused = RefusedPort::reserve();
    let missing = MockUpstream::status(404, b"missing");
    let server = TestServer::for_mock("upstream_retry_budget = 1");
    for (port, status) in [(refused.port, 502), (missing.port(), 404)] {
        let mirror = MockUpstream::fixed(ResponseSpec::new(302, Vec::new()).header(format!(
            "Location: http://{USER}:{SECRET}@127.0.0.1:{port}/target.deb"
        )));
        let url = mirror.url("/debian/pool/main/f/failed/failed_1.0_amd64.deb");
        let raw = raw_exchange(
            server.port,
            &request_payload(&[&format!("GET {url} HTTP/1.1")]),
            ReadMode::Drain,
        );
        assert_eq!(parse_http_response(&raw).status, status);
    }
    assert_no_credentials_logged(&server);
}

#[test]
fn a_redirect_not_followed_logs_no_userinfo() {
    let server = TestServer::for_mock("");
    for location in [
        // Unparsable.
        format!("http://{USER}:{SECRET} x@127.0.0.1/a.deb"),
        format!("http://{USER}:x\\{SECRET}@127.0.0.1/a b.deb"),
        // An unescaped `/` ends the authority: the port is invalid.
        format!("http://{USER}:x/{SECRET}@127.0.0.1/a.deb"),
        format!("http://{USER}:{SECRET}@127.0.0.1:99999/a.deb"),
        // The parser drops a `#` and what follows, the `@` included.
        format!("http://{USER}:{SECRET}#x@127.0.0.1/a.deb"),
        format!("http://{USER}:{SECRET}?x@127.0.0.1/a.deb"),
        format!("ftp://{USER}:{SECRET}#x@127.0.0.1/a.deb"),
        format!("//{USER}:{SECRET}#x@127.0.0.1/a.deb"),
        format!("//{USER}:{SECRET}?x@127.0.0.1/a.deb"),
        // Relative, foreign scheme, foreign and invalid host.
        format!("//{USER}:{SECRET}@127.0.0.1/a.deb"),
        format!("ftp://{USER}:{SECRET}@127.0.0.1/a.deb"),
        format!("http://{USER}:{SECRET}@deb.example.invalid/a.deb"),
        format!("http://{USER}:{SECRET}@deb_ian.example/a.deb"),
        // The suffix alone is no authority.
        format!("http://[{USER}:{SECRET}@]127.0.0.1/a.deb"),
    ] {
        relay_redirect(&server, &location);
    }
    assert_no_credentials_logged(&server);
    let logs = webif_body(&server, "/logs");
    assert!(!logs.contains(SECRET), "{logs}");
}

#[test]
fn a_client_request_logs_no_userinfo() {
    let upstream = MockUpstream::status(200, b"body");
    let port = upstream.port();
    let server = TestServer::for_mock("");
    let credentials = format!("{USER}:{SECRET}@");
    for (request_line, status) in [
        (
            format!("GET http://{credentials}127.0.0.1:{port}/README.txt HTTP/1.1"),
            200,
        ),
        (
            format!(
                "GET http://{credentials}127.0.0.1:{port}/debian/pool/main/c/c/c_1_all.deb HTTP/1.1"
            ),
            200,
        ),
        (
            format!("GET http://{credentials}127.0.0.1:99999/README.txt HTTP/1.1"),
            400,
        ),
        (
            format!("GET http://{USER}:x/{SECRET}@127.0.0.1/README.txt HTTP/1.1"),
            400,
        ),
        (
            format!("GET http://[{credentials}]127.0.0.1/README.txt HTTP/1.1"),
            400,
        ),
        (format!("GET {credentials}127.0.0.1:{port} HTTP/1.1"), 400),
        (
            format!("GET http://{USER}:{SECRET}#x@127.0.0.1/README.txt HTTP/1.1"),
            400,
        ),
        (format!("GET //{credentials}127.0.0.1/ HTTP/1.1"), 400),
        (format!("GET //{USER}:{SECRET}#x@127.0.0.1/ HTTP/1.1"), 400),
        // The method is checked before the target.
        (format!("POST http://[{credentials}]host/ HTTP/1.1"), 405),
        (
            format!("CONNECT //{credentials}127.0.0.1:443 HTTP/1.1"),
            400,
        ),
        (
            format!("CONNECT http://{USER}:{SECRET}#x@127.0.0.1:443 HTTP/1.1"),
            400,
        ),
        (format!("CONNECT {credentials}127.0.0.1 HTTP/1.1"), 400),
        (format!("CONNECT {credentials}deb_ian:443 HTTP/1.1"), 400),
        (format!("CONNECT {credentials}127.0.0.1:443 HTTP/1.1"), 403),
    ] {
        let payload = format!(
            "{request_line}\r\n\
             Host: localhost\r\n\
             Referer: http://{credentials}127.0.0.1/\r\n\
             Content-Length: 1\r\n\
             Connection: close\r\n\r\nx"
        );
        let raw = raw_exchange(server.port, payload.as_bytes(), ReadMode::Single);
        assert_eq!(status_of(&raw), status, "{request_line}");
    }
    assert_no_credentials_logged(&server);
}

/// The loop check answers before the target is validated.
#[test]
fn a_looping_request_with_an_invalid_target_is_a_loop() {
    let server = TestServer::for_mock("");
    let payload = format!(
        "GET http://[{USER}:{SECRET}@]host/ HTTP/1.1\r\n\
         Host: localhost\r\n\
         Via: 1.1 apt-cacher-rs\r\n\r\n"
    );
    let raw = raw_exchange(server.port, payload.as_bytes(), ReadMode::Single);
    assert_eq!(status_of(&raw), 508);
    assert_no_credentials_logged(&server);
}

/// `1234` is a valid port, so this parses as host, port and more.
#[test]
fn an_ambiguous_referer_is_withheld() {
    let upstream = MockUpstream::status(200, b"body");
    let server = TestServer::for_mock("");
    for separator in ["#", "?", "/"] {
        for port in ["1234", ""] {
            // A path of its own: the header is reported on a cache miss.
            let name = format!("r{}{port}", separator.as_bytes()[0]);
            let url = upstream.url(&format!("/debian/pool/main/r/r/{name}_1_all.deb"));
            let payload = format!(
                "GET {url} HTTP/1.1\r\n\
                 Host: localhost\r\n\
                 Referer: http://{USER}:{port}{separator}{SECRET}@127.0.0.1/\r\n\
                 Connection: close\r\n\r\n"
            );
            let raw = raw_exchange(server.port, payload.as_bytes(), ReadMode::Drain);
            assert_eq!(parse_http_response(&raw).status, 200, "{url}");
        }
    }
    assert_no_credentials_logged(&server);
}

#[test]
fn a_disabled_tunnel_logs_no_userinfo() {
    let server = TestServer::start_with_config("https_tunnel_enabled = false");
    for target in [
        format!("{USER}:{SECRET}@127.0.0.1:443"),
        format!("//{USER}:{SECRET}@127.0.0.1:443"),
        format!("http://{USER}:{SECRET}#x@127.0.0.1:443"),
        format!("http://[{USER}:{SECRET}@]127.0.0.1:443"),
    ] {
        let line = format!("CONNECT {target} HTTP/1.1");
        assert_eq!(send_raw_request(server.port, &line), 403, "{target}");
    }
    assert_no_credentials_logged(&server);
}
