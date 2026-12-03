//! How fresh the index each mirror serves is: the Mirrors table's Newest
//! Index column and the Origins table's Index Date, fed by the Release
//! ingest and by upstream 304 revalidations.

use std::time::Duration;

use time::{OffsetDateTime, format_description::well_known::Rfc2822};

use crate::mock_upstream::*;
use crate::testbed::*;

/// An RFC 2822 date `offset` from now, as a `Release` carries it.
fn release_date(offset: time::Duration) -> String {
    (OffsetDateTime::now_utc() + offset)
        .format(&Rfc2822)
        .expect("formats")
}

fn in_release(date: &str, valid_until: &str) -> Vec<u8> {
    format!("Origin: Test\nSuite: sid\nDate: {date}\nValid-Until: {valid_until}\nSHA256:\n")
        .into_bytes()
}

/// The Newest Release cell of the mirror's row.
fn index_cell(server: &TestServer, mirror: &str) -> String {
    let page = dashboard(server);
    let cells = mirror_row_cells(&page, mirror).expect("the mirror has a row");
    (*cells.last().expect("cells")).to_owned()
}

/// A mirror whose freshest distribution was three weeks old when it served it has
/// likely stopped syncing: a notice, and the Origins row shows the date.
#[test]
fn a_mirror_serving_an_old_index_gets_a_notice() {
    let release = in_release(
        &release_date(-time::Duration::days(21)),
        &release_date(time::Duration::days(7)),
    );
    let packages = b"Package: stub\nFilename: pool/main/s/stub/stub_1.0_amd64.deb\n";
    let mock = MockUpstream::routes();
    mock.route("/debian/dists/sid/InRelease", &release);
    mock.route("/debian/dists/sid/main/binary-amd64/Packages", packages);
    let mirror = mock.cache_rel("debian");
    let server = TestServer::for_mock("db_batch_flush_interval_secs = 1");

    assert_served(&server, mock.url("/debian/dists/sid/InRelease"), &release);
    server.expect_log("Index ingestion completed for", Duration::from_secs(10));
    assert_served(
        &server,
        mock.url("/debian/dists/sid/main/binary-amd64/Packages"),
        packages,
    );
    server.wait_for_mirror_registered(&mirror);
    server.expect_next_db_flush(Duration::from_secs(10));

    let cell = index_cell(&server, &mirror);
    assert!(
        cell.starts_with("<span class=\"notice\" title=\"sid: dated "),
        "{cell}"
    );
    assert!(cell.ends_with(">21 d</span>"), "{cell}");

    let page = dashboard(&server);
    let origins = page
        .split_once("id=\"origins-head\"")
        .and_then(|(_, rest)| rest.split_once("id=\"clients-head\""))
        .map(|(section, _)| section)
        .expect("an Origins section");
    assert!(origins.contains(">21 d ago</time>"), "{origins}");
}

/// A distribution the mirror keeps confirming (304) after its Valid-Until has
/// passed is served expired: apt refuses it, and the cell warns. Until the
/// confirmation it was fine, so the warning comes from the 304 alone.
#[test]
fn a_mirror_confirming_an_expired_index_warns() {
    const VALID_FOR: Duration = Duration::from_secs(5);
    // Started first: the Valid-Until window must not be spent on startup.
    let server = TestServer::for_mock("");
    let release = in_release(
        &release_date(-time::Duration::hours(1)),
        &release_date(time::Duration::try_from(VALID_FOR).expect("fits")),
    );
    let mock = MockUpstream::conditional(&release, "text/plain");
    let mirror = mock.cache_rel("debian");
    let url = mock.url("/debian/dists/sid/InRelease");

    assert_served(&server, &url, &release);
    server.expect_log("Index ingestion completed for", Duration::from_secs(10));
    server.wait_for_mirror_registered(&mirror);
    let cell = index_cell(&server, &mirror);
    assert!(
        cell.starts_with("<span title=\"sid: dated ") && cell.ends_with(">1 h</span>"),
        "fresh and valid when first served: {cell}"
    );

    // Past its Valid-Until, and stale in the cache so the next request
    // revalidates it upstream.
    std::thread::sleep(VALID_FOR + Duration::from_secs(1));
    let cached = server
        .cache_dir()
        .join(mock.cache_rel("debian/dists/sid_InRelease"));
    backdate(&cached, Duration::from_hours(1));
    assert_served(&server, &url, &release);
    assert!(
        mock.recorded_requests()
            .last()
            .is_some_and(|req| req.header("if-modified-since").is_some()),
        "the second request was a revalidation"
    );

    let cell = index_cell(&server, &mirror);
    assert!(
        cell.starts_with("<span class=\"warn\" title=\"sid: "),
        "{cell}"
    );
    assert!(cell.contains("served expired: apt refuses it"), "{cell}");
    assert!(cell.ends_with(", expired</span>"), "{cell}");
}

/// The first revalidation of a `Release` this process never parsed (cached
/// before a restart) confirms it too: the 304 lands before the ingest that
/// records the distribution, and the ingest, dating the index by the file's old
/// mtime, must not hide that the mirror served it past its Valid-Until.
#[test]
fn a_304_before_the_first_ingest_still_confirms_the_index() {
    let release = in_release(
        &release_date(-time::Duration::hours(3)),
        &release_date(-time::Duration::hours(1)),
    );
    let mock = MockUpstream::conditional(&release, "text/plain");
    let mirror = mock.cache_rel("debian");
    let server = TestServer::for_mock("");
    let rel = mock.cache_rel("debian/dists/sid_InRelease");
    server.seed_stale_volatile(&rel, &release);
    // Cached while it was still valid: its mtime alone reads as fine.
    backdate(&server.cache_dir().join(&rel), Duration::from_hours(2));

    assert_served(&server, mock.url("/debian/dists/sid/InRelease"), &release);
    assert_eq!(mock.recorded_paths().len(), 1, "one revalidation upstream");
    server.expect_log("Index ingestion completed for", Duration::from_secs(10));
    server.wait_for_mirror_registered(&mirror);

    let cell = index_cell(&server, &mirror);
    assert!(
        cell.starts_with("<span class=\"warn\" title=\"sid: "),
        "{cell}"
    );
    assert!(cell.contains("served expired: apt refuses it"), "{cell}");
}

/// Without `verify_checksums` nothing reads the index, and the column says
/// why it is empty.
#[test]
fn the_index_age_needs_verify_checksums() {
    let release = in_release(
        &release_date(-time::Duration::hours(1)),
        &release_date(time::Duration::days(7)),
    );
    let mock = MockUpstream::routes();
    mock.route("/debian/dists/sid/InRelease", &release);
    let mirror = mock.cache_rel("debian");
    let server = TestServer::for_mock("verify_checksums = false");

    assert_served(&server, mock.url("/debian/dists/sid/InRelease"), &release);
    server.wait_for_mirror_registered(&mirror);
    assert_eq!(index_cell(&server, &mirror), "requires verify_checksums");
}
