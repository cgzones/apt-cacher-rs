//! `max_connections_per_client_ip`: the accept-time per-source-IP cap, its
//! rejection log line and the dashboard's rejection counter and peak gauge.

use std::io::{Read as _, Write as _};
use std::net::TcpStream;
use std::time::Duration;

use crate::testbed::*;

/// The cap under test. Small enough to fill with raw sockets, large enough
/// that the web-interface scrape at the end (itself a `127.0.0.1`
/// connection) still fits once the held sockets are released.
const CAP: usize = 2;

/// Open a connection, send one web-interface request and read the first
/// response bytes. `Some(stream)` proves the daemon admitted the connection
/// (it answered); `None` means the accept loop closed it without a response
/// (the peer-close arrives as a zero-length read or a reset).
pub(crate) fn admitted_connection(port: u16) -> Option<TcpStream> {
    let mut stream = TcpStream::connect(format!("127.0.0.1:{port}")).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .expect("set_read_timeout");
    // A rejected socket may already be closed here; the write error surfaces
    // on the read below either way.
    drop(stream.write_all(b"GET /healthcheck HTTP/1.1\r\nHost: localhost\r\n\r\n"));
    let mut buf = [0u8; 4096];
    match stream.read(&mut buf) {
        Ok(0) => None,
        Ok(n) => {
            assert!(
                buf[..n].starts_with(b"HTTP/1.1 "),
                "an admitted connection answers with HTTP: {:?}",
                String::from_utf8_lossy(&buf[..n])
            );
            Some(stream)
        }
        Err(err)
            if matches!(
                err.kind(),
                std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::BrokenPipe
            ) =>
        {
            None
        }
        Err(err) => panic!("read failed: {err}"),
    }
}

/// Retry [`admitted_connection`] until the daemon admits one: releasing a
/// held socket frees its slot only once the connection task observes the
/// close, which under load can lag the drop by a while.
pub(crate) fn wait_for_admission(port: u16) -> TcpStream {
    for _ in 0..200 {
        if let Some(stream) = admitted_connection(port) {
            return stream;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    admitted_connection(port).expect("a connection should be admitted once a slot is free")
}

/// Mirrors `connect::connect_per_client_limit_rejects_excess` for the plain
/// accept-time cap: `CAP` held connections fill the per-IP budget, the next
/// connect is closed without a response (logged, counted), and releasing one
/// held socket admits a new connection again.
#[test]
fn per_client_ip_cap_closes_excess_connections_and_releases_on_drop() {
    let server = TestServer::start_with_config(&format!("max_connections_per_client_ip = {CAP}"));

    // Each held socket is proven admitted (it got a response) before the next
    // one connects, so the daemon's count is exactly `CAP` when the excess
    // connection arrives -- a bare connect could still sit in the accept
    // backlog and lose the race to it.
    let mut held: Vec<TcpStream> = (0..CAP)
        .map(|i| {
            admitted_connection(server.port)
                .unwrap_or_else(|| panic!("connection {i} is within the cap and must be admitted"))
        })
        .collect();

    assert!(
        admitted_connection(server.port).is_none(),
        "the connection past the cap must be closed without a response"
    );
    // the rejection must be logged
    server.expect_log(
        &format!(
            "`max_connections_per_client_ip` ({CAP}) reached; closing the socket without a response"
        ),
        Duration::from_secs(5),
    );

    // Release one slot; a new connection is admitted again.
    drop(held.pop());
    let readmitted = wait_for_admission(server.port);

    // Release everything so the web-interface scrape below has a slot.
    drop(readmitted);
    drop(held);
    let mut page = None;
    for _ in 0..200 {
        if let Ok(resp) = client().get(server.url("/")).send() {
            assert_eq!(resp.status(), 200);
            page = Some(resp.text().expect("dashboard body"));
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let page = page.expect("the dashboard should be reachable once every held socket is released");

    // At least the one connection asserted above was rejected (the
    // re-admission poll may have added more); a non-zero count renders
    // inside the warn span.
    let rejected = metric_cell(&page, "Connections Rejected (per-IP cap)");
    let count: u64 = rejected
        .trim_start_matches("<span class=\"warn\">")
        .trim_end_matches("</span>")
        .parse()
        .unwrap_or_else(|err| panic!("rejection counter {rejected:?} should be a number: {err}"));
    assert!(
        count >= 1,
        "rejection counter should have been bumped: {rejected:?}"
    );
    // The Clients table names the refused client, in its Cap Refusals column.
    let cells = client_row_cells(&page, "127.0.0.1");
    assert!(
        cells
            .as_deref()
            .is_some_and(|cells| cells[7] == format!("<span class=\"warn\">{count}</span>")),
        "{cells:?}"
    );
    // The live figure is the dashboard's own connection by now; the peak
    // says the cap was reached.
    let gauge = metric_cell(&page, "Connections per Client IP");
    assert!(
        gauge.contains(&format!(" / {CAP}<meter "))
            && gauge.ends_with(&format!("<span class=\"peak\">peak {CAP}</span>")),
        "the peak gauge should have reached the cap: {gauge:?}"
    );
}

/// Without the key the cap is on at 128 (the dashboard only shows the gauge
/// while a cap is enforced), and `0` turns it off.
#[test]
fn per_ip_cap_defaults_to_128() {
    let server = TestServer::start();
    let cell = metric_cell(&dashboard(&server), "Connections per Client IP").to_owned();
    assert!(cell.contains(" / 128<meter "), "default cap, got {cell:?}");

    let server = TestServer::start_with_config("max_connections_per_client_ip = 0");
    assert!(
        !dashboard(&server).contains(">Connections per Client IP</dt>"),
        "0 disables the cap"
    );
}
