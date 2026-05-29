//! The dashboard, logs page, static assets, health check and their query parameters.

use std::time::Duration;

use crate::mock_upstream::*;
use crate::testbed::*;

/// Everything the freshly started dashboard must render: identity, the four
/// table sections, the daemon-status fields and the footer.
#[test]
fn dashboard_page_content() {
    let server = TestServer::start();
    let body = dashboard(&server);
    for needle in [
        "apt-cacher-rs",
        // Table sections.
        "id=\"mirrors-head\"",
        "id=\"origins-head\"",
        "id=\"clients-head\"",
        "id=\"uncacheables-head\"",
        "/logs",
        // Daemon status.
        "Daemon Status",
        "Version",
        "(up ", // the uptime in the Start Time field
        "Connected Clients",
        "Database Size",
        "id=\"memory-head\"",
        // A fresh daemon has nothing to flag behind the collapsed Metrics.
        "id=\"metrics-head\">Metrics</h2> <span class=\"count\">0 alerts / 0 warnings</span>",
        // Footer.
        "All dates are in UTC",
        "Generated in",
    ] {
        assert!(body.contains(needle), "dashboard is missing `{needle}`");
    }
}

/// The non-empty lines of the `/logs` page's `<pre>` block: one per stored
/// log entry.
fn logs_page_entries(server: &TestServer) -> Vec<String> {
    let body = webif_body(server, "/logs");
    let pre_content = body
        .split("<pre")
        .nth(1)
        .and_then(|s| s.split_once('>'))
        .and_then(|(_, rest)| rest.split("</pre>").next())
        .expect("logs page carries a <pre> block");
    pre_content
        .lines()
        .filter(|l| !l.is_empty())
        .map(str::to_owned)
        .collect()
}

/// The log ring holds warnings and errors: the rejected PUT's warn line
/// shows up on the page.
#[test]
fn logs_page_body_contains_log_content() {
    let server = TestServer::start();
    let resp = client()
        .put(server.url("/"))
        .send()
        .expect("request failed");
    assert_eq!(resp.status(), 405);
    // the rejected PUT must be warned about
    server.expect_log("Unsupported request method `PUT`", Duration::from_secs(2));
    let entries = logs_page_entries(&server);
    assert!(
        entries
            .iter()
            .any(|line| line.contains("Unsupported request method `PUT`")),
        "logs page should show the PUT rejection, got {entries:?}"
    );
}

/// A warning quoting a client-supplied value is cut to the ring's 4 KiB entry
/// cap on the logs page (the daemon log keeps the whole line): a 6000-byte
/// method name is warned about in full, but stored truncated and marked.
#[test]
fn logs_page_truncates_an_overlong_entry() {
    let server = TestServer::start();
    let method = "X".repeat(6000);
    let status = status_of(&raw_exchange(
        server.port,
        format!("{method} / HTTP/1.1\r\nHost: localhost\r\n\r\n").as_bytes(),
        ReadMode::Single,
    ));
    assert_eq!(status, 501);
    // the daemon log must carry the whole line
    server.expect_log(
        &format!("Unrecognized request method `{method}`"),
        Duration::from_secs(2),
    );
    let entries = logs_page_entries(&server);
    let entry = entries
        .iter()
        .find(|line| line.contains("Unrecognized request method `XXXX"));
    assert!(entry.is_some(), "no entry for the method, got {entries:?}");
    let entry = entry.expect("asserted above");
    assert!(entry.ends_with(" [truncated]"), "{entry}");
    assert!(
        entry.len() <= 4096 + " [truncated]".len(),
        "{} bytes",
        entry.len()
    );
}

/// Every path the web interface does not serve answers 404 with the same
/// body, whatever its shape.
#[test]
fn unknown_web_paths_return_404() {
    let server = TestServer::start();
    for path in ["/robots.txt", "/stats", "/a/b/c/d", "/no-such-resource"] {
        let resp = webif_get(&server, path);
        assert_eq!(resp.status(), 404, "{path}");
        assert_eq!(
            resp.text().expect("failed to read body"),
            "Local interface resource not available",
            "{path}"
        );
    }
}

// ---------------------------------------------------------------------------
// Host header gate (DNS rebinding)
// ---------------------------------------------------------------------------

/// One origin-form `GET` with the given `Host` value (or none), answered
/// over a fresh connection.
fn webif_exchange(
    server: &TestServer,
    version: &str,
    path: &str,
    host: Option<&str>,
) -> RawResponse {
    let host_line = host.map_or_else(String::new, |h| format!("Host: {h}\r\n"));
    let payload = format!("GET {path} {version}\r\n{host_line}Connection: close\r\n\r\n");
    parse_http_response(&raw_exchange(
        server.port,
        payload.as_bytes(),
        ReadMode::Drain,
    ))
}

/// A page that rebinds its own DNS name to the daemon's address reaches the
/// web interface same-origin from an admin's browser, with the browser's
/// `Host` still naming the attacker's domain.  Every web-interface path
/// refuses such a request with 421, warns about the refusal once and counts
/// every one on the dashboard.
#[test]
fn webif_refuses_a_rebound_host_with_421() {
    let server = TestServer::start();
    for path in ["/", "/logs", "/healthcheck", "/style.css", "/app.js"] {
        for host in [
            "attacker.example",
            "attacker.example:3142",
            "localhost.attacker.example",
            "127.0.0.1.attacker.example",
        ] {
            let response = webif_exchange(&server, "HTTP/1.1", path, Some(host));
            assert_eq!(response.status, 421, "{path} with Host {host}");
            assert_eq!(
                response.body, b"Misdirected request",
                "{path} with Host {host}"
            );
        }
    }
    // the refusal must be logged
    server.expect_log(
        "names the unrecognized host `attacker.example`; returning 421",
        Duration::from_secs(2),
    );
    // Only the first refusal warns; the counter keeps every one visible,
    // highlighted because a legitimate client never names a foreign host.
    assert_eq!(
        metric_cell(
            &dashboard(&server),
            "Authorization Rejected (web-interface host)"
        ),
        "<span class=\"warn\">20</span>"
    );
}

/// The names the web interface answers to: any IP literal, `localhost`, the
/// system hostname and the configured `webif_hostnames`, each with or
/// without a port and in any letter case.  A request without `Host` is
/// still served over HTTP/1.0, which does not require one.
#[test]
fn webif_serves_ip_localhost_hostname_and_configured_names() {
    let server = TestServer::start_with_config("webif_hostnames = ['apt.corp.example']");
    let port = server.port;
    let system_hostname = std::fs::read_to_string("/proc/sys/kernel/hostname")
        .expect("read the system hostname")
        .trim()
        .to_owned();
    let hosts = [
        format!("127.0.0.1:{port}"),
        "127.0.0.1".to_owned(),
        "192.0.2.7:8080".to_owned(),
        format!("[::1]:{port}"),
        "[::1]".to_owned(),
        "localhost".to_owned(),
        format!("LocalHost:{port}"),
        "localhost.".to_owned(),
        format!("LocalHost.:{port}"),
        system_hostname.clone(),
        format!("{}:{port}", system_hostname.to_ascii_uppercase()),
        "apt.corp.example".to_owned(),
        format!("APT.Corp.Example:{port}"),
        format!("APT.Corp.Example.:{port}"),
    ];
    for host in &hosts {
        let response = webif_exchange(&server, "HTTP/1.1", "/healthcheck", Some(host));
        assert_eq!(response.status, 200, "Host {host}");
    }
    let response = webif_exchange(&server, "HTTP/1.0", "/healthcheck", None);
    assert_eq!(response.status, 200, "HTTP/1.0 without Host");
}

// ---------------------------------------------------------------------------
// Web interface security headers
// ---------------------------------------------------------------------------

/// Both HTML pages carry the same content type and security headers.
#[test]
fn html_pages_have_security_headers() {
    let server = TestServer::start();
    for path in ["/", "/logs"] {
        let resp = webif_get(&server, path);
        assert_eq!(resp.status(), 200, "{path}");
        assert_eq!(
            header_of(&resp, "content-type"),
            "text/html; charset=utf-8",
            "{path}"
        );
        assert_eq!(
            header_of(&resp, "content-security-policy"),
            "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; \
             connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; \
             require-trusted-types-for 'script'; trusted-types 'none'",
            "{path}"
        );
        assert_eq!(
            header_of(&resp, "x-content-type-options"),
            "nosniff",
            "{path}"
        );
        assert_eq!(header_of(&resp, "x-frame-options"), "DENY", "{path}");
        assert_eq!(header_of(&resp, "cache-control"), "no-store", "{path}");
        assert_eq!(
            header_of(&resp, "cross-origin-opener-policy"),
            "same-origin",
            "{path}"
        );
        assert_eq!(
            header_of(&resp, "cross-origin-resource-policy"),
            "same-origin",
            "{path}"
        );
        // Both are keep-alive: the web interface never closes the connection.
        assert_eq!(header_of(&resp, "connection"), "keep-alive", "{path}");
    }
}

// ---------------------------------------------------------------------------
// Web interface additional paths
// ---------------------------------------------------------------------------

#[test]
fn favicon_returns_svg() {
    let server = TestServer::start();
    for path in ["/favicon.ico", "/favicon.svg"] {
        let resp = webif_get(&server, path);
        assert_eq!(resp.status(), 200, "{path}: expected 200");
        assert_eq!(
            header_of(&resp, "content-type"),
            "image/svg+xml",
            "{path}: wrong Content-Type"
        );
        let body = resp.text().expect("failed to read body");
        assert!(
            body.starts_with("<svg ") && body.ends_with("</svg>"),
            "{path}: body is not an SVG document: {body:?}"
        );
    }
}

#[test]
fn healthcheck_healthy() {
    let server = TestServer::start();
    let resp = webif_get(&server, "/healthcheck");
    assert_eq!(resp.status(), 200);
    assert_eq!(header_of(&resp, "content-type"), "application/json");
    assert_eq!(header_of(&resp, "cache-control"), "no-store");
    let body = resp.text().expect("failed to read body");
    assert!(
        body.contains("\"status\":\"healthy\""),
        "unexpected body: {body:?}"
    );
    assert!(body.contains("\"database\":{\"ok\":true}"), "{body:?}");
    assert!(body.contains("\"cache_write\":{\"ok\":true}"), "{body:?}");
    assert!(body.contains("\"quota\":{\"ok\":true}"), "{body:?}");
    assert!(body.contains("\"disk_free\":{\"ok\":true}"), "{body:?}");

    // Second request within the memoization window: must look identical
    // (an all-pass body is deterministic, so this is a smoke check, not proof of caching).
    assert_eq!(body, webif_body(&server, "/healthcheck"));
}

#[test]
fn healthcheck_reports_readonly_cache() {
    if nix::unistd::geteuid().is_root() {
        eprintln!(
            "skipping healthcheck_reports_readonly_cache: CAP_DAC_OVERRIDE defeats a read-only cache dir"
        );
        return;
    }

    let server = TestServer::start();
    let cache_dir = server.cache_dir();
    let orig = std::fs::metadata(&cache_dir)
        .expect("stat cache dir")
        .permissions();
    let mut readonly = orig.clone();
    readonly.set_readonly(true);
    std::fs::set_permissions(&cache_dir, readonly).expect("chmod cache dir");

    let resp = webif_get(&server, "/healthcheck");
    let status = resp.status();
    let body = resp.text().expect("failed to read body");

    // Restore before asserting so a failure does not leave a read-only
    // tempdir behind for TempDir::drop.
    std::fs::set_permissions(&cache_dir, orig).expect("restore cache dir mode");

    assert_eq!(status, 503);
    assert!(
        body.contains("\"status\":\"unhealthy\""),
        "unexpected body: {body:?}"
    );
    assert!(body.contains("\"cache_write\":{\"ok\":false"), "{body:?}");
    assert!(body.contains("\"database\":{\"ok\":true}"), "{body:?}");
    assert!(body.contains("\"quota\":{\"ok\":true}"), "{body:?}");
    assert!(body.contains("\"disk_free\":{\"ok\":true}"), "{body:?}");
}

#[test]
fn healthcheck_reports_low_disk_space() {
    // A minimum no real test filesystem satisfies (an exbibyte): the
    // disk_free check must fail while the other checks stay green.
    let server = TestServer::start_with_config("min_disk_free = '1000000000Gi'");
    let resp = webif_get(&server, "/healthcheck");
    assert_eq!(resp.status(), 503);
    let body = resp.text().expect("failed to read body");
    assert!(
        body.contains("\"status\":\"unhealthy\""),
        "unexpected body: {body:?}"
    );
    assert!(
        body.contains("\"disk_free\":{\"ok\":false,\"detail\":\"low disk space: "),
        "{body:?}"
    );
    assert!(body.contains("\"database\":{\"ok\":true}"), "{body:?}");
    assert!(body.contains("\"cache_write\":{\"ok\":true}"), "{body:?}");
    assert!(body.contains("\"quota\":{\"ok\":true}"), "{body:?}");
}

// ---------------------------------------------------------------------------
// Logstore capacity config
// ---------------------------------------------------------------------------

/// The ring evicts its oldest entries past `logstore_capacity`. Most
/// request-path warnings are once-gated per call site, so ten rejected PUTs
/// would produce one warn; a download the upstream truncates mid-body is
/// reported per download at WARN, so ten of them overflow a ring of five.
#[test]
fn custom_logstore_capacity() {
    const DOWNLOADS: usize = 10;
    let body = resume_test_body(8192);
    let send_bytes = body.len();
    let spec = ResponseSpec::deb(&body).announced_len(100_000);
    let upstream = MockUpstream::serve(move |_, _| Reply::Truncate {
        spec: spec.clone(),
        send_bytes,
    });
    let server = TestServer::for_mock("logstore_capacity = 5");
    let client = proxy_client(&server);
    for i in 0..DOWNLOADS {
        let url = upstream.url(&format!(
            "/debian/pool/main/t/trunc{i}/trunc{i}_1.0_amd64.deb"
        ));
        // The upstream dies mid-body, so the client's outcome carries no
        // information; draining it is the sync point for the proxy giving up.
        match client.get(&url).send() {
            Ok(resp) => drop(resp.bytes()),
            Err(_transport_error) => {}
        }
    }
    // every truncated download must be reported
    server.expect_log_count(
        "Aborted downloading file",
        DOWNLOADS,
        Duration::from_secs(10),
    );

    let entries = logs_page_entries(&server);
    assert_eq!(
        entries.len(),
        5,
        "log store should hold exactly its capacity, got {entries:?}"
    );
    assert!(
        webif_body(&server, "/logs").contains("<span class=\"count\">5 / 5</span>"),
        "the page header should show the ring full"
    );
}

#[test]
fn logs_page_has_server_header() {
    let server = TestServer::start();
    let resp = webif_get(&server, "/logs");
    assert_eq!(resp.status(), 200);
    assert_eq!(header_of(&resp, "server"), "apt-cacher-rs");
}

// ---------------------------------------------------------------------------
// Web interface: query parameters (theme, refresh)
// ---------------------------------------------------------------------------

/// The dashboard's query parameters: `theme`, `refresh`, their rejection
/// rules and the 256-byte query cap. One server, one GET per case.
#[test]
fn web_interface_query_parameters() {
    let server = TestServer::start();

    let light = webif_body(&server, "/?theme=light");
    assert!(
        light.contains("data-theme=\"light\""),
        "light theme should set data-theme attribute"
    );

    let dark = webif_body(&server, "/?theme=dark");
    assert!(
        dark.contains("data-theme=\"dark\""),
        "dark theme should set data-theme attribute"
    );

    // An explicit auto renders like no theme but rides along in the links,
    // so the script's remembered theme cannot override it.
    let auto = webif_body(&server, "/?theme=auto");
    assert!(!auto.contains("data-theme="));
    assert!(auto.contains("<a data-carry href=\"/logs?theme=auto\">"));
    assert!(dark.contains("href=\"/?theme=auto\">Theme: dark \u{2192} auto</a>"));

    let unknown_theme = webif_body(&server, "/?theme=neon");
    assert!(
        !unknown_theme.contains("data-theme="),
        "unknown theme should leave the html element unattributed"
    );

    let refresh = webif_body(&server, "/?refresh=10");
    assert!(
        refresh.contains("<noscript><meta http-equiv=\"refresh\" content=\"10\"></noscript>"),
        "refresh=10 should emit the refresh meta tag, for browsers without script"
    );

    let out_of_range = webif_body(&server, "/?refresh=99999");
    assert!(
        !out_of_range.contains("http-equiv=\"refresh\""),
        "refresh values outside [1,3600] should be dropped"
    );

    let combined = webif_body(&server, "/?theme=dark&refresh=5");
    assert!(combined.contains("data-theme=\"dark\""));
    assert!(combined.contains("http-equiv=\"refresh\""));
    // Navigation links must preserve both query params. Assert the rendered
    // anchor, not a page-wide substring: an earlier request in this test put
    // `theme=dark` into the daemon's history, so a bare `contains` could pass
    // on an echo rather than on a link.
    assert!(
        combined.contains("?refresh=5&theme=dark\">"),
        "navigation links must carry both query parameters"
    );

    // The query parser hard-caps query length at 256 bytes; anything longer
    // falls back to defaults. The valid theme/refresh params sit in front of
    // the padding, so both assertions would fail if the cap were removed.
    let mut huge = String::from("theme=dark&refresh=5&x=");
    huge.push_str(&"a".repeat(300));
    let oversized = webif_body(&server, &format!("/?{huge}"));
    assert!(!oversized.contains("data-theme="));
    assert!(!oversized.contains("http-equiv=\"refresh\""));
}

#[test]
fn web_interface_style_css_served() {
    let server = TestServer::start();
    let resp = webif_get(&server, "/style.css");
    assert_eq!(resp.status(), 200);
    let ct = header_of(&resp, "content-type");
    assert!(
        ct.starts_with("text/css"),
        "style.css must have text/css content-type, got `{ct}`"
    );
    // Without its content hash the stylesheet must not be kept: the bytes
    // could belong to another build than the page naming the URL.
    assert_eq!(header_of(&resp, "cache-control"), "no-cache");
    assert!(!resp.text().expect("body").is_empty(), "css body non-empty");
}

/// The `href`/`src` a page gives the asset at `path`: `{path}?v=<hash>`.
fn asset_url(page: &str, path: &str) -> String {
    let split = page.split_once(&format!("\"{path}?v="));
    assert!(split.is_some(), "the page links {path} with its version");
    let (_, rest) = split.expect("asserted above");
    let version = rest.split('"').next().expect("quoted");
    assert!(
        version.len() == 16 && version.bytes().all(|b| b.is_ascii_hexdigit()),
        "{path}: {version}"
    );
    format!("{path}?v={version}")
}

/// The pages link their stylesheet under a content hash, and that URL may be
/// cached for good; a stale hash is served but revalidated, and the favicon,
/// whose URL browsers probe bare, keeps its one-day lifetime.
#[test]
fn assets_are_cached_for_good_only_under_their_hash() {
    let server = TestServer::start();
    let page = dashboard(&server);
    let url = asset_url(&page, "/style.css");
    assert_eq!(url, asset_url(&webif_body(&server, "/logs"), "/style.css"));

    let resp = webif_get(&server, &url);
    assert_eq!(resp.status(), 200);
    assert_eq!(header_of(&resp, "content-type"), "text/css; charset=utf-8");
    assert_eq!(
        header_of(&resp, "cache-control"),
        "public, max-age=31536000, immutable"
    );
    assert_eq!(header_of(&resp, "x-content-type-options"), "nosniff");
    let versioned = resp.text().expect("body");
    assert_eq!(versioned, webif_body(&server, "/style.css"));

    let stale = webif_get(&server, "/style.css?v=0000000000000000");
    assert_eq!(stale.status(), 200);
    assert_eq!(header_of(&stale, "cache-control"), "no-cache");

    let favicon = webif_get(&server, "/favicon.svg");
    assert_eq!(
        header_of(&favicon, "cache-control"),
        "public, max-age=86400"
    );
}

/// The script bundle: served as JavaScript under its content hash, with the
/// same caching split as the stylesheet and a same-origin resource policy.
#[test]
fn the_script_bundle_is_served_under_its_hash() {
    let server = TestServer::start();
    let url = asset_url(&dashboard(&server), "/app.js");
    assert_eq!(url, asset_url(&webif_body(&server, "/logs"), "/app.js"));
    for (path, cache_control) in [
        (url.as_str(), "public, max-age=31536000, immutable"),
        ("/app.js", "no-cache"),
    ] {
        let resp = webif_get(&server, path);
        assert_eq!(resp.status(), 200, "{path}");
        assert_eq!(
            header_of(&resp, "content-type"),
            "text/javascript; charset=utf-8",
            "{path}"
        );
        assert_eq!(header_of(&resp, "cache-control"), cache_control, "{path}");
        assert_eq!(header_of(&resp, "x-content-type-options"), "nosniff");
        assert_eq!(
            header_of(&resp, "cross-origin-resource-policy"),
            "same-origin"
        );
        let body = resp.text().expect("body");
        assert!(body.contains("\"use strict\";"), "{path}");
    }
}

/// The `data-section` keys of `page`'s top-level blocks, in page order.
fn section_keys(page: &str) -> Vec<&str> {
    page.split("data-section=\"")
        .skip(1)
        .map(|rest| rest.split('"').next().expect("quoted"))
        .collect()
}

/// The blocks the optional scripts address are named in the markup: the
/// page kind on `<body>`, every top-level block by `data-section` (the
/// background refresh swaps them by key), the nav's state-carrying links and
/// toggles. A fresh daemon shows the setup hint between the nav and the hero.
#[test]
fn pages_name_their_blocks_for_the_scripts() {
    let server = TestServer::start();
    let page = dashboard(&server);
    assert!(page.contains("<body data-page=\"dashboard\">"));
    assert_eq!(
        section_keys(&page),
        [
            "nav",
            "setup",
            "hero",
            "mirrors",
            "origins",
            "clients",
            "packages",
            "uncacheables",
            "cache-statistics",
            "capacity",
            "memory",
            "daemon-status",
            "maintenance",
            "configuration",
            "metrics",
            "footer",
        ]
    );
    for key in section_keys(&page) {
        if !["nav", "setup", "hero", "footer"].contains(&key) {
            assert!(page.contains(&format!("id=\"{key}-head\"")), "{key}");
        }
    }
    assert!(page.contains("<a data-carry href=\"/logs\">Logs "));
    assert!(page.contains(
        "<a data-action=\"refresh-toggle\" data-secs=\"30\" href=\"/?refresh=30\">Auto-refresh (30s)</a>"
    ));
    assert!(page.contains("<a data-action=\"theme-cycle\" href=\"/?theme=light\">"));

    let logs = webif_body(&server, "/logs");
    assert!(logs.contains("<body data-page=\"logs\">"));
    assert_eq!(section_keys(&logs), ["nav", "logs", "footer"]);
    assert!(logs.contains("<a data-carry href=\"/\">Dashboard</a>"));
}

/// Every hook the optional scripts find the server's markup by (the list in
/// `src/web/mod.rs`) is rendered. No test runs the scripts, so this is what
/// fails when a renderer renames one. A fresh daemon shows the setup hint.
#[test]
fn the_markup_carries_every_script_hook() {
    let upstream = MockUpstream::status(200, b"opaque data");
    let server = TestServer::for_mock("");
    let page = dashboard(&server);
    for hook in [
        "<body data-page=\"dashboard\">",
        "<link rel=\"stylesheet\" href=\"/style.css?v=",
        "<script defer src=\"/app.js?v=",
        "<nav data-section=\"nav\">",
        "<span class=\"spacer\"></span>",
        "<a data-carry href=",
        "<a data-action=\"refresh-toggle\" data-secs=\"",
        "<a data-action=\"theme-cycle\" href=",
        "<a class=\"pin\" href=",
        "<div class=\"section setup\" data-section=\"setup\"><h2>Getting Started</h2>",
        "<code>Acquire::http::Proxy",
        "<div class=\"section\" data-section=\"metrics\"><details><summary><h2 id=\"metrics-head\">",
        "<dd class=\"help\"><details><summary",
        "<p class=\"scope-note\" data-started=\"",
        "<h3 class=\"group\">Requests</h3><dl class=\"details\">",
        "<div data-series=\"Upstream \u{203a} Connect Failures\" data-v=\"0\"><dt title=\"",
        " data-unit=\"B\"><dt",
        " data-polled><dt",
        "<time datetime=\"",
        "<footer data-section=\"footer\"><hr><p>All dates are in UTC. Page generated at <time datetime=\"",
    ] {
        assert!(page.contains(hook), "the dashboard lost the hook `{hook}`");
    }
    // A row table: the Uncacheables one after a passthrough (the `th.num`
    // figure columns are unit-tested in `table.rs`).
    assert_served(&server, upstream.url("/weird/nonsense.bin"), b"opaque data");
    let page = dashboard(&server);
    for hook in [
        "<div class=\"tablewrap\"><table data-table=\"uncacheables\"><thead><tr><th scope=\"col\">",
        "</tr></thead><tbody><tr><td",
    ] {
        assert!(page.contains(hook), "the dashboard lost the hook `{hook}`");
    }
    let logs = webif_body(&server, "/logs");
    for hook in [
        "<body data-page=\"logs\">",
        "<div class=\"section\" data-section=\"logs\">",
        "<pre class=\"log\">",
        "<footer data-section=\"footer\"><hr><p>All dates are in UTC. Page generated at <time datetime=\"",
    ] {
        assert!(logs.contains(hook), "/logs lost the hook `{hook}`");
    }
}

/// One start tag: its lower-case name and its attributes, values unescaped
/// only as far as the scan needs (entities stay as written).
struct Tag {
    name: String,
    attrs: Vec<(String, String)>,
}

/// Every start tag of `page`. The pages escape `<` in text and every
/// attribute value is quoted, so each `<` opens markup and a quoted value
/// ends at its closing quote.
fn start_tags(page: &str) -> Vec<Tag> {
    let mut tags = Vec::new();
    let mut rest = page;
    while let Some((_, after)) = rest.split_once('<') {
        rest = after;
        if rest.starts_with('/') || rest.starts_with('!') {
            continue;
        }
        let name_len = rest
            .find(|c: char| c.is_whitespace() || c == '>' || c == '/')
            .unwrap_or(rest.len());
        let (name, mut tail) = rest.split_at(name_len);
        let mut attrs = Vec::new();
        loop {
            tail = tail.trim_start_matches(|c: char| c.is_whitespace() || c == '/');
            if tail.is_empty() || tail.starts_with('>') {
                break;
            }
            let attr_len = tail
                .find(|c: char| c.is_whitespace() || c == '=' || c == '>')
                .unwrap_or(tail.len());
            let (attr, after_name) = tail.split_at(attr_len);
            let value = if let Some(quoted) = after_name.strip_prefix("=\"") {
                let (value, after_value) = quoted.split_once('"').expect("closing quote");
                tail = after_value;
                value
            } else {
                assert!(
                    !after_name.starts_with('='),
                    "unquoted value on <{name} {attr}>"
                );
                tail = after_name;
                ""
            };
            attrs.push((attr.to_ascii_lowercase(), value.to_owned()));
        }
        tags.push(Tag {
            name: name.to_ascii_lowercase(),
            attrs,
        });
        rest = tail;
    }
    tags
}

/// What the pages' Content-Security-Policy would refuse, and what would let
/// markup load from elsewhere, is absent from the rendered HTML: no inline
/// script or style, no event-handler attribute, no URL leaving the origin.
/// The one script is the hashed bundle, and it is empty-bodied.
#[test]
fn rendered_html_is_csp_clean() {
    let server = TestServer::start();
    for path in [
        "/",
        "/logs",
        "/?theme=dark&refresh=5&open=metrics,maintenance",
    ] {
        let page = webif_body(&server, path);
        let tags = start_tags(&page);
        assert!(tags.len() > 10, "{path}: the scan found the markup");
        let mut scripts = 0;
        for tag in &tags {
            let name = tag.name.as_str();
            assert!(
                ![
                    "style", "base", "iframe", "frame", "object", "embed", "form"
                ]
                .contains(&name),
                "{path}: <{name}>"
            );
            for (attr, value) in &tag.attrs {
                assert!(
                    attr != "style" && !attr.starts_with("on") && attr != "srcdoc",
                    "{path}: <{name} {attr}=\"{value}\">"
                );
                if ["href", "src", "action", "formaction", "xlink:href"].contains(&attr.as_str()) {
                    assert!(
                        (value.starts_with('/') && !value.starts_with("//"))
                            || value.starts_with('#')
                            || value.starts_with('?'),
                        "{path}: <{name} {attr}=\"{value}\"> leaves the origin"
                    );
                }
            }
            if name == "script" {
                scripts += 1;
                let src = tag.attrs.iter().find(|(attr, _)| attr == "src");
                assert!(
                    src.is_some_and(|(_, src)| src.starts_with("/app.js?v=")),
                    "{path}: a script other than the bundle"
                );
                assert!(tag.attrs.iter().any(|(attr, _)| attr == "defer"));
            }
        }
        assert_eq!(scripts, 1, "{path}: exactly the bundle");
        assert_eq!(
            page.matches("<script").count(),
            page.matches("\"></script>").count(),
            "{path}: every script is empty-bodied"
        );
    }
}

// ---------------------------------------------------------------------------
// Origin rows: recorded only for answered index requests
// ---------------------------------------------------------------------------

/// A `Packages` request the upstream answers 404 must not mint an `origins`
/// row: unbounded rows from probe URLs would each cost a daily cleanup pass
/// with upstream index fetches and an ever-growing dashboard.
#[test]
fn packages_404_probe_does_not_register_origin() {
    let upstream = MockUpstream::fixed(ResponseSpec::new(404, b"nope"));
    let server = TestServer::for_mock("db_batch_flush_interval_secs = 1");

    let resp = server.get(upstream.url("/debian/dists/origin404dist/main/binary-amd64/Packages"));
    assert_eq!(resp.status(), 404);
    server.expect_next_db_flush(Duration::from_secs(10));

    let body = dashboard(&server);
    assert!(
        !body.contains("origin404dist"),
        "a 404'd Packages probe must not appear as an origin"
    );
}

/// The same request answered 200 does register the origin.
#[test]
fn packages_200_registers_origin() {
    let upstream = MockUpstream::fixed(
        ResponseSpec::new(
            200,
            b"Package: x\nFilename: pool/main/x/x/x_1_amd64.deb\n\n",
        )
        .header("Content-Type: application/octet-stream"),
    );
    let server = TestServer::for_mock("db_batch_flush_interval_secs = 1");

    let resp = server.get(upstream.url("/debian/dists/origin200dist/main/binary-amd64/Packages"));
    assert_eq!(resp.status(), 200);
    server.expect_next_db_flush(Duration::from_secs(10));

    let body = dashboard(&server);
    assert!(
        body.contains("origin200dist"),
        "an answered Packages request must appear as an origin"
    );
}

// ---------------------------------------------------------------------------
// Top Packages: both rankings come from one aggregate pass
// ---------------------------------------------------------------------------

/// The two Top-Packages tables are ranked in a single query and split in
/// Rust. A delivered `.deb` must therefore reach *both* of them, and the
/// volatile index fetched alongside it must reach neither.
/// Regression (the `Acquire-By-Hash` origin gap): a mirror advertising
/// `Acquire-By-Hash: yes` -- deb.debian.invalid and every mirror of it -- fetches
/// its indices only as `.../binary-<arch>/by-hash/SHA256/<hex>` and never
/// sends a literal `Packages*` URL.  While that shape carried no origin, such
/// a mirror could neither mint nor refresh an `origins` row: the dashboard's
/// Origins table froze at whatever the last non-by-hash request had left, and
/// cleanup -- which reconciles cached debs against the indices of *active*
/// origins -- aged its whole reference set out.
#[test]
fn dashboard_origins_lists_a_byhash_index_fetch() {
    let body = b"Package: stub\nFilename: pool/main/s/stub/stub_1.0_amd64.deb\n";
    let hex = sha256_hex(body);
    // The digest has to match: a by-hash body that fails verification is
    // rejected before it can be an answer.
    let req_path = format!("/debian/dists/sid/main/binary-amd64/by-hash/SHA256/{hex}");
    let mock = MockUpstream::routes();
    mock.route(&req_path, body);

    let server = TestServer::for_mock("db_batch_flush_interval_secs = 1");
    assert_served(&server, mock.url(&req_path), body);

    // The `Origin` row is queued on the request path but the mirror row it
    // joins against is written by the DB task, so both only land together at
    // the end of a full flush tick.
    server.wait_for_first_delivery_rows();

    let page = dashboard(&server);
    let origins = page
        .split_once("id=\"origins-head\"")
        .and_then(|(_, rest)| rest.split_once("id=\"clients-head\""))
        .map(|(section, _)| section)
        .expect("the dashboard renders an Origins section ahead of Clients");
    for needle in ["sid", "main", "binary-amd64"] {
        assert!(
            origins.contains(needle),
            "the Origins table is missing `{needle}`:\n{origins}"
        );
    }
    // Its Last Seen is a relative time, the absolute instant in the title.
    assert!(
        origins.contains(" UTC\">just now</time>") || origins.contains(" ago</time>"),
        "{origins}"
    );
}

/// Regression (the pdiff origin gap): a client updating its lists by pdiff
/// fetches only `.../binary-<arch>/Packages.diff/T-...` patches, never the
/// full `Packages`.  While a patch carried no origin, such a client never
/// minted or refreshed its architecture's `origins` row, so cleanup aged out
/// the reference set of debs it still used.
#[test]
fn dashboard_origins_lists_a_packages_pdiff_fetch() {
    const PATCH: &[u8] = b"fake ed patch";
    let upstream = MockUpstream::fixed(ResponseSpec::new(200, PATCH));
    let server = TestServer::for_mock("db_batch_flush_interval_secs = 1");
    assert_served(
        &server,
        upstream.url(
            "/debian/dists/pdiffdist/main/binary-amd64/Packages.diff/\
             T-2024-09-24-2005.48-F-2024-09-23-2021.00.gz",
        ),
        PATCH,
    );
    server.wait_for_first_delivery_rows();

    let page = dashboard(&server);
    let origins = page
        .split_once("id=\"origins-head\"")
        .and_then(|(_, rest)| rest.split_once("id=\"clients-head\""))
        .map(|(section, _)| section)
        .expect("the dashboard renders an Origins section ahead of Clients");
    for needle in ["pdiffdist", "binary-amd64"] {
        assert!(
            origins.contains(needle),
            "the Origins table is missing `{needle}`:\n{origins}"
        );
    }
}

#[test]
fn dashboard_top_packages_lists_a_delivered_deb() {
    let body = resume_test_body(4096);
    let upstream = MockUpstream::fixed(
        ResponseSpec::new(200, &body).header("Content-Type: application/vnd.debian.binary-package"),
    );
    let server = TestServer::for_mock("db_batch_flush_interval_secs = 1");

    let resp = server.get(upstream.url("/debian/pool/main/t/toppkg/toppkg_1.0_amd64.deb"));
    assert_eq!(resp.status(), 200);
    // The `Delivery` row this test reads is queued by the commit task, which
    // runs independently of the splice client's delivery, so a
    // finished response does not mean the row is staged yet -- and neither
    // does the cached file: the row is queued after the rename. The
    // completion line is logged right before it, so that is the sync point;
    // only then does the flush wait cover the row. The hyper backend (the
    // non-splice builds of this suite) queues its row from the body's own
    // completion, behind the `delivery.rs` wording.
    server.wait_for_first_delivery_rows();

    // Once per table: the by-count ranking and the by-size ranking.
    let page = dashboard(&server);
    assert_eq!(
        page.matches("toppkg_1.0_amd64.deb").count(),
        2,
        "a delivered .deb belongs in both Top Packages tables"
    );
    // Sizes carry the byte count the optional sorting orders them by, the
    // name sorts as its text.
    let size = body.len();
    let (_, by_size) = page
        .split_once("<table data-table=\"packages-size\">")
        .expect("the by-size table");
    assert!(
        by_size.contains(&format!(
            "<td>toppkg_1.0_amd64.deb</td><td class=\"num\" data-sort=\"{size}\">"
        )),
        "{by_size}"
    );
}

/// The dashboard's size walk re-runs whenever a viewer refreshes past its
/// cache TTL, so it restates cache anomalies the startup scan and cleanup
/// already warned about: its "Unrecognized ... entry" lines are DEBUG, never
/// WARN (`docs/logging.md`, "Flood control").
#[test]
fn dashboard_walk_reports_cache_anomalies_at_debug() {
    let body = resume_test_body(1024);
    let upstream = MockUpstream::fixed(
        ResponseSpec::new(200, &body).header("Content-Type: application/vnd.debian.binary-package"),
    );
    let server = TestServer::for_mock("db_batch_flush_interval_secs = 1");

    assert_served(
        &server,
        upstream.url("/debian/pool/main/w/walkpkg/walkpkg_1.0_amd64.deb"),
        &body,
    );
    // A completed response does not prove the commit landed.
    let cached = server.wait_for_cached(
        &upstream.cache_rel("debian/walkpkg_1.0_amd64.deb"),
        body.len(),
    );
    // Planted after the startup scan, so only the dashboard walk can see it.
    std::os::unix::fs::symlink(
        "/nonexistent",
        cached
            .parent()
            .expect("cached file has a parent")
            .join("stray-link"),
    )
    .expect("plant symlink");
    // The Mirrors table lists the mirrors the database knows.
    server.expect_next_db_flush(Duration::from_secs(10));

    assert!(dashboard(&server).contains("id=\"mirrors-head\""));
    let needle = "in a mirror directory; excluding it from the reported cache size";
    // the dashboard walk must report the planted symlink
    server.expect_log(needle, Duration::from_secs(5));
    let lines: Vec<String> = server
        .log_snapshot()
        .into_iter()
        .filter(|line| line.contains(needle))
        .collect();
    assert!(
        lines.iter().all(|line| line.contains(" DEBUG ")),
        "the dashboard walk's anomaly lines must be DEBUG: {lines:?}"
    );
}

/// The Metrics section draws its breakdowns server-side, as inline SVG with
/// the shares in its label: no script is needed to see them.
#[test]
fn metrics_draw_their_breakdowns_without_script() {
    let server = TestServer::start();
    // One dashboard load is a web-interface request, so the next page has a
    // response to split.
    dashboard(&server);
    let page = dashboard(&server);
    assert!(
        page.contains(
            "<div class=\"whole chart\"><dt>Responses by Class</dt><dd><svg class=\"stack\" \
             viewBox=\"0 0 100 10\" preserveAspectRatio=\"none\" role=\"img\" \
             aria-label=\"Responses by Class: 2xx 100.0%, 3xx 0.0%, 4xx 0.0%, 5xx 0.0%, other 0.0%\">"
        ),
        "{page}"
    );
    // Nothing fetched, nothing looked up: no bar to draw.
    assert!(!page.contains("<dt>Package Lookups</dt>"));
}

/// Counter rows carry their figure on the row for the optional scripts,
/// keyed by their unique path (group, total, label), while the value cell stays the bare
/// figure; the Metrics section says when the daemon started, so a script can
/// tell a restart from a counter going backwards.
#[test]
fn counter_rows_carry_their_figure_for_the_scripts() {
    let server = TestServer::start();
    let page = dashboard(&server);
    let mut keys: Vec<&str> = page
        .split(" data-series=\"")
        .skip(1)
        .map(|rest| rest.split('"').next().expect("quoted"))
        .collect();
    assert!(keys.len() > 50, "{keys:?}");
    keys.sort_unstable();
    let total = keys.len();
    keys.dedup();
    assert_eq!(keys.len(), total, "a series key repeats");
    assert!(
        page.contains("<div data-series=\"Upstream \u{203a} Connect Failures\" data-v=\"0\"><dt")
    );
    assert!(page.contains(
        "<div data-series=\"Upstream \u{203a} Bytes Downloaded\" data-v=\"0\" data-unit=\"B\"><dt"
    ));
    // A part is keyed under its total: the two "200 OK" rows stay apart.
    assert!(page.contains("data-series=\"Upstream \u{203a} 2xx \u{203a} 200 OK\""));
    assert_eq!(metric_cell(&page, "Connect Failures"), "0");
    // The rows a web-interface request moves say so, for the script to
    // discount its own refreshes.
    let (_, polled) = page
        .split_once("data-series=\"Requests \u{203a} Web UI Requests \u{2192} Served\" data-v=\"")
        .expect("the web UI row carries its figure");
    let (_, after) = polled.split_once('"').expect("quoted");
    assert!(after.starts_with(" data-polled><dt"), "{after}");
    assert!(page.contains("<p class=\"scope-note\" data-started=\""));
}

/// A metric row that cannot move -- its backend compiled out, its feature
/// switched off -- is not shown; one that can, is.
#[test]
fn metrics_hide_rows_that_cannot_move() {
    let server =
        TestServer::start_with_config("https_upgrade_mode = 'Never'\nhttps_tunnel_enabled = false");
    let page = dashboard(&server);
    let shown = |label: &str| page.contains(&format!(">{label}</dt>"));

    // Configuration: no upgrades, no tunnels -- only the refusal of a
    // CONNECT still moves.
    assert!(!shown("HTTPS Upgrade Attempted"));
    assert!(!shown("Transfer Failures"));
    assert!(shown("CONNECT Refused (tunnels disabled)"));
    // Build: each backend's rows follow its feature.
    assert_eq!(
        shown("splice Requests \u{2192} Served"),
        cfg!(feature = "splice")
    );
    assert_eq!(shown("Pool Reused"), cfg!(feature = "splice"));
    assert_eq!(
        shown("copy Requests \u{2192} Served"),
        cfg!(feature = "hyper")
    );
    assert_eq!(shown("Unhandled Request Headers"), cfg!(feature = "hyper"));
    assert_eq!(
        shown("Read Failures (protocol error)"),
        cfg!(feature = "sendfile")
    );
    // Always there.
    assert!(shown("Connect Failures"));

    // The defaults the rest of the suite runs with show both groups.
    let page = dashboard(&TestServer::start());
    assert!(page.contains(">HTTPS Upgrade Attempted</dt>"));
    assert!(page.contains(">Transfer Failures</dt>"));
    assert!(!page.contains(">CONNECT Refused (tunnels disabled)</dt>"));
}

/// `open=` renders the named collapsed sections expanded and rides along in
/// every link, so a section the reader opened survives the auto-refresh.
#[test]
fn open_sections_survive_refreshes() {
    let server = TestServer::start();

    let page = dashboard(&server);
    assert!(
        page.contains("<details><summary><h2 id=\"metrics-head\">"),
        "collapsed by default"
    );
    assert!(
        page.contains("href=\"/?open=metrics#metrics-head\" title=\"Keep this section open across refreshes\">keep open</a>"),
        "the header offers to keep it open"
    );

    let page = webif_body(&server, "/?refresh=30&open=metrics,maintenance");
    assert!(page.contains("<details open><summary><h2 id=\"metrics-head\">"));
    assert!(page.contains("<details open><summary><h2 id=\"maintenance-head\">"));
    assert!(page.contains("<details><summary><h2 id=\"configuration-head\">"));
    // The refresh reloads this URL; the links keep the set too.
    assert!(page.contains("<noscript><meta http-equiv=\"refresh\" content=\"30\"></noscript>"));
    assert!(
        page.contains("href=\"/logs?refresh=30&open=maintenance,metrics\""),
        "the nav keeps the open sections"
    );
    assert!(
        page.contains("href=\"/?refresh=30&open=maintenance#metrics-head\" title=\"Stop keeping this section open across refreshes\">unpin</a>"),
        "a pinned section offers to unpin"
    );
}

/// The permanent hit/miss row splits by what was looked up: a package
/// fetched then served from cache is one miss and one hit under Packages, a
/// by-hash index one miss under By-Hash Indexes, and the total is their sum.
#[test]
fn hits_and_misses_split_by_resource_kind() {
    let deb: &[u8] = b"a package counted per kind";
    let index = b"Package: stub\nFilename: pool/main/s/stub/stub_1.0_amd64.deb\n";
    let byhash_path = format!(
        "/debian/dists/sid/main/binary-amd64/by-hash/SHA256/{}",
        sha256_hex(index)
    );
    let mock = MockUpstream::routes();
    mock.route("/debian/pool/main/k/kindpkg/kindpkg_1.0_all.deb", deb);
    mock.route(&byhash_path, index);
    let server = TestServer::for_mock("");

    let deb_url = mock.url("/debian/pool/main/k/kindpkg/kindpkg_1.0_all.deb");
    assert_served(&server, &deb_url, deb);
    server.wait_for_cached(&mock.cache_rel("debian/kindpkg_1.0_all.deb"), deb.len());
    assert_served(&server, &deb_url, deb);
    assert_served(&server, mock.url(&byhash_path), index);

    let page = dashboard(&server);
    assert_eq!(metric_cell(&page, "Packages (.deb)"), "1 / 1 (50.0%)");
    assert_eq!(metric_cell(&page, "By-Hash Indexes"), "0 / 1 (0.0%)");
    assert_eq!(metric_cell(&page, "Hits / Misses"), "1 / 2 (33.3%)");
}

/// The Capacity section's first gauge: the descriptors the daemon holds now
/// against its soft limit, with the peak since start and the hard limit.
#[test]
fn capacity_shows_open_descriptors_against_the_soft_limit() {
    let server = TestServer::start();
    let page = dashboard(&server);
    let cell = metric_cell(&page, "Open File Descriptors");
    let figure = |s: &str| -> u64 {
        s.trim()
            .replace('\u{202f}', "")
            .parse()
            .unwrap_or_else(|_| panic!("not a count: {s:?} in {cell}"))
    };
    let (current, rest) = cell.split_once(" / ").expect("current / limit");
    let (limit, rest) = rest
        .split_once("<meter")
        .expect("a gauge against the limit");
    let (_, peak) = rest.split_once("peak ").expect("the peak since start");
    let peak = peak.strip_suffix("</span>").expect("peak chip");
    let (current, limit, peak) = (figure(current), figure(limit), figure(peak));
    assert!(0 < current && current <= limit, "{cell}");
    assert!(current <= peak && peak <= limit, "{cell}");
    let note = metric_note(&page, "Open File Descriptors").expect("the row notes the hard limit");
    assert!(note.starts_with("hard limit "), "{note}");
}

/// The Memory section: the measured resident set with its split and its
/// peak, SQLite's heap, and each store's estimated heap with its entries
/// against the cap (marked as an estimate; a fresh daemon's registry is
/// empty).
#[test]
fn memory_section_accounts_for_the_process_and_its_stores() {
    let server = TestServer::start();
    let page = dashboard(&server);
    let resident = metric_cell(&page, "Resident");
    assert!(resident.ends_with('B'), "{resident}");
    let note = metric_note(&page, "Resident").expect("the row notes the peak and the virtual size");
    assert!(
        note.starts_with("peak ") && note.ends_with(" virtual"),
        "{note}"
    );
    for part in ["Anonymous", "File-backed", "Shared"] {
        assert!(metric_cell(&page, part).ends_with('B'), "{part}");
    }
    assert!(metric_cell(&page, "SQLite").ends_with('B'));
    let registry = metric_cell(&page, "Checksum Registry");
    assert!(
        registry.starts_with('~')
            && registry.ends_with("<span class=\"peak\">0 / 500\u{202f}000 entries</span>"),
        "{registry}"
    );
    let total = metric_cell(&page, "Stores Total");
    assert!(
        total.starts_with('~') && total.ends_with(" entries</span>"),
        "{total}"
    );
}

/// The chip before a mirror's name: plain HTTP the configuration asked for
/// is muted and names the option; a failed HTTPS probe under the default
/// `Auto` mode warns and names both remedies.
#[test]
fn mirrors_table_shows_the_upstream_scheme_and_why() {
    let deb: &[u8] = b"a package fetched over plain http";
    let upstream = MockUpstream::fixed(ResponseSpec::deb(deb));
    let mirror = upstream.cache_rel("debian");
    let url = upstream.url("/debian/pool/main/s/schemepkg/schemepkg_1.0_all.deb");

    let server = TestServer::for_mock("");
    assert_served(&server, &url, deb);
    // The row is the DB task's, written after the response.
    server.wait_for_mirror_registered(&mirror);
    let page = dashboard(&server);
    let row = mirror_row(&page, &mirror).expect("the mirror has a row");
    assert!(
        row.contains("<span class=\"scheme http\" title=\"Plain HTTP: the host is listed in http_only_mirrors.\">http</span>"),
        "{row}"
    );
    drop(server);

    // Auto: the TLS handshake against the plain mock fails and the request
    // falls back to HTTP, which is remembered for an hour.
    let server = TestServer::start_with_config("allowed_mirrors = ['127.0.0.1']");
    assert_served(&server, &url, deb);
    server.wait_for_mirror_registered(&mirror);
    let page = dashboard(&server);
    let row = mirror_row(&page, &mirror).expect("the mirror has a row");
    let (_, chip) = row
        .split_once("<span class=\"scheme http warn\" title=\"Plain HTTP: the HTTPS probe failed")
        .expect("a warning chip");
    assert!(
        chip.contains("http_only_mirrors") && chip.contains("HTTPS is probed again in "),
        "{row}"
    );
}

/// Each Mirrors-table row counts the files its own directories hold: a
/// flat repository its `<host>/flat/<path>/` tree (it used to show none),
/// a structured parent only its own pool, not its nested mirror's.
#[test]
fn mirrors_table_counts_each_mirror_s_own_files() {
    let upstream = MockUpstream::routing(|req| ResponseSpec::deb(req.path().as_bytes()));
    let server = TestServer::for_mock("");
    for (url_path, cache_rel, mirror) in [
        (
            "/apt/flatpkg_1.0_all.deb",
            "flat/apt/flatpkg_1.0_all.deb",
            "apt",
        ),
        (
            "/debian/pool/main/a/apkg/apkg_1.0_all.deb",
            "debian/apkg_1.0_all.deb",
            "debian",
        ),
        (
            "/debian/security/pool/main/b/bpkg/bpkg_1.0_all.deb",
            "debian/security/bpkg_1.0_all.deb",
            "debian/security",
        ),
    ] {
        assert_served(&server, upstream.url(url_path), url_path.as_bytes());
        server.wait_for_cached(&upstream.cache_rel(cache_rel), url_path.len());
        server.wait_for_mirror_registered(&upstream.cache_rel(mirror));
    }

    let page = dashboard(&server);
    for mirror in ["apt", "debian", "debian/security"] {
        let mirror = upstream.cache_rel(mirror);
        let cells = mirror_row_cells(&page, &mirror).expect("the mirror has a row");
        // Disk Space, Avg / Max Size, Debs / Metadata.
        assert_eq!(cells[9], "1 / 0", "{mirror}: {cells:?}");
    }
}

/// `12 ms`, `&lt;1 ms` or `1.5 s` as a duration.
fn latency_of(text: &str) -> Duration {
    if let Some(ms) = text.strip_suffix(" ms") {
        let ms = ms.strip_prefix("&lt;").unwrap_or(ms);
        Duration::from_millis(ms.parse().unwrap_or_else(|_| panic!("{text}")))
    } else {
        let secs = text.strip_suffix(" s").unwrap_or_else(|| panic!("{text}"));
        Duration::from_secs_f64(secs.parse().unwrap_or_else(|_| panic!("{text}")))
    }
}

/// The latency and throughput columns are fed by answered cached fetches
/// only: a small package sets the time to first byte but no throughput, a
/// passthrough (a query string) sets neither however slow it answers, and a
/// package of 1 MiB or more sets the throughput.
#[test]
fn mirror_latency_and_throughput_come_from_answered_fetches() {
    const SLOW_PASSTHROUGH: Duration = Duration::from_secs(3);
    let small = resume_test_body(10 * 1024);
    let large = resume_test_body(1536 * 1024);
    let (small_body, large_body) = (small.clone(), large.clone());
    let upstream = MockUpstream::routing(move |req| {
        if req.path().contains('?') {
            std::thread::sleep(SLOW_PASSTHROUGH);
            ResponseSpec::new(200, b"relayed")
        } else if req.is_get_of("/large_1.0_all.deb") {
            ResponseSpec::deb(&large_body)
        } else {
            ResponseSpec::deb(&small_body)
        }
    });
    let mirror = upstream.cache_rel("debian");
    let server = TestServer::for_mock("http_timeout = 30");
    let perf_cells = |server: &TestServer| -> (String, String) {
        let page = dashboard(server);
        let cells = mirror_row_cells(&page, &mirror).expect("the mirror has a row");
        // Followed by the Newest Index column.
        let [.., ttfb, throughput, _index] = cells.as_slice() else {
            panic!("too few cells: {cells:?}");
        };
        ((*ttfb).to_owned(), (*throughput).to_owned())
    };

    let small_url = upstream.url("/debian/pool/main/s/small/small_1.0_all.deb");
    assert_served(&server, &small_url, &small);
    server.wait_for_cached(&upstream.cache_rel("debian/small_1.0_all.deb"), small.len());
    server.wait_for_mirror_registered(&mirror);
    let (ttfb, throughput) = perf_cells(&server);
    assert!(ttfb.contains("<span class=\"peak\">peak "), "{ttfb}");
    assert_eq!(
        throughput, "N/A",
        "a 10 KiB download is no bandwidth sample"
    );

    assert_served(&server, format!("{small_url}?v=2"), b"relayed");
    let (ttfb, _) = perf_cells(&server);
    let (_, peak) = ttfb.split_once("peak ").expect("peak");
    let peak = latency_of(peak.strip_suffix("</span>").expect("peak chip"));
    assert!(
        peak < SLOW_PASSTHROUGH,
        "a passthrough was measured: {ttfb}"
    );

    let large_url = upstream.url("/debian/pool/main/l/large/large_1.0_all.deb");
    let resp = proxy_client_with_timeout(&server, Duration::from_secs(60))
        .get(&large_url)
        .send()
        .expect("request");
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.bytes().expect("body").len(), large.len());
    server.wait_for_cached(&upstream.cache_rel("debian/large_1.0_all.deb"), large.len());
    // Recorded after the commit, which the rename above does not prove done.
    assert!(
        wait_until(Duration::from_secs(10), || perf_cells(&server).1 != "N/A"),
        "a committed 1.5 MiB download records a throughput"
    );
    let (_, throughput) = perf_cells(&server);
    assert!(
        throughput.contains("/s <span class=\"peak\">peak "),
        "{throughput}"
    );
}
