//! Cleanup's index fetch for hyper-less builds: [`cleanup_index_fetch`]
//! answers one format attempt of cleanup's fetch cascade with the complete
//! index bytes (a fresh enough cached copy, or an uncached upstream fetch), or
//! with the status or failure that ended the attempt.
//!
//! An upstream fetch is a download like any other, so `max_object_size`
//! bounds it below the buffering cap (`packages_file_cap`); a cached copy is
//! bounded by the buffering cap alone. Neither path writes the cache, so an
//! upstream copy registers its digests here ([`register_digests`]).

use crate::cache_paths::CachePath;
use std::{num::NonZero, time::SystemTime};

use bytes::Bytes;
use http::{StatusCode, Uri, uri::PathAndQuery};
use tokio::io::AsyncReadExt as _;
use tracing::{debug, error};

use crate::cache_conditional::volatile_file_freshness;
use crate::cache_layout::{ConnectionDetails, ResourceKind, dists_release_cache_name};
use crate::cleanup::{FetchFailure, IndexAnswer};
use crate::deb_mirror::Origin;
use crate::error::{ErrorReport, UpstreamFetchError};
use crate::fs_open::{CacheAccessFailure, CacheFile, PositionalReader, hint_sequential_read};
use crate::humanfmt::HumanFmt;
use crate::integrity::{ingest_uncached_index, ingest_uncached_release, note_cached_index_touch};
use crate::limits::{MAX_RELEASE_SIZE, VOLATILE_CACHE_MAX_AGE, content_length_within_cap};
use crate::log_once::Logged;
use crate::transfer_error::UpstreamError;
use crate::upstream_head::{BodyFraming, RejectGates, ResponseRejection};
use crate::{global_config, metrics, warn_once_or_debug, warn_once_or_info};

use super::acquire::{UpstreamExchange, request_index};

/// A cache anomaly, answered like the hyper backend's `serve_volatile_file`
/// answers it: a 500, which ends cleanup's format cascade.
const CACHE_FAILURE: IndexAnswer<Bytes> = IndexAnswer::Status(StatusCode::INTERNAL_SERVER_ERROR);

/// Read cleanup's index from the already-open cache file, if fresh.
///
/// Returns `None` when the cached copy is stale (or has a future mtime) or
/// exceeds `max_bytes`, and the caller should fetch upstream; `Some` carries
/// either the cached bytes or a 500 on cache anomalies.
async fn read_cached_index(
    file: CacheFile,
    cache_path: &CachePath,
    max_bytes: NonZero<u64>,
    now: SystemTime,
) -> Option<IndexAnswer<Bytes>> {
    let file = match file.into_regular(cache_path) {
        Ok(file) => file,
        Err(CacheAccessFailure(_)) => return Some(CACHE_FAILURE),
    };
    let mdata = file.metadata();

    let Ok(elapsed) = volatile_file_freshness(cache_path, mdata, now) else {
        return None;
    };

    if mdata.len() > max_bytes.get() {
        warn_once_or_info!(
            "splice cleanup: cached file {cache_path} exceeds the {max_bytes} byte buffering cap; refetching from upstream"
        );
        return None;
    }
    let size = usize::try_from(mdata.len()).expect("size below buffering cap fits usize");

    hint_sequential_read(file.file(), mdata.len(), cache_path);
    // One extra byte lets cleanup's reducer reject a file that grew past
    // the cap after the stat without buffering the rest.
    let mut body = Vec::with_capacity(size);
    match PositionalReader::new(file, 0)
        .take(max_bytes.get().saturating_add(1))
        .read_to_end(&mut body)
        .await
    {
        Ok(_bytes) => {
            debug!(
                "splice cleanup: serving {cache_path} from cache (age {} within {})",
                HumanFmt::Time(elapsed),
                HumanFmt::Time(VOLATILE_CACHE_MAX_AGE)
            );
            Some(IndexAnswer::Complete(body.into()))
        }
        Err(err) => {
            metrics::CACHE_IO_FAILURE.increment();
            error!(
                "splice cleanup: failed to read cached file {cache_path}; returning 500:  {}",
                ErrorReport(&err)
            );
            Some(CACHE_FAILURE)
        }
    }
}

/// One format attempt of cleanup's index fetch, buffering at most `max_bytes`
/// plus one byte to detect a growing cached file.
///
/// Only copies younger than `VOLATILE_CACHE_MAX_AGE` may supply references:
/// older named indexes can omit packages introduced since their fetch, even
/// while clients keep current by-hash indexes cached. Anything older is
/// fetched upstream in full and not cached (hyper revalidates and caches).
pub(crate) async fn cleanup_index_fetch(
    conn_details: &ConnectionDetails,
    uri: &Uri,
    max_bytes: NonZero<u64>,
) -> Result<IndexAnswer<Bytes>, FetchFailure> {
    let cache_path = conn_details.cache_file_path();
    match CacheFile::open_read(&cache_path).await {
        Ok(Some(file)) => {
            if let Some(answer) =
                read_cached_index(file, &cache_path, max_bytes, SystemTime::now()).await
            {
                if matches!(answer, IndexAnswer::Complete(_)) {
                    note_cached_index_touch(conn_details, uri.path(), &cache_path);
                }
                return Ok(answer);
            }
        }
        Ok(None) => {}
        Err(err) => {
            error!(
                "splice cleanup: failed to open cached file {cache_path}; returning 500:  {}",
                ErrorReport(&err)
            );
            return Ok(CACHE_FAILURE);
        }
    }
    let upstream_path = uri
        .path_and_query()
        .map_or_else(|| uri.path(), PathAndQuery::as_str);
    let answer = cleanup_upstream_fetch(conn_details, upstream_path, max_bytes).await?;
    if let IndexAnswer::Complete(body) = &answer {
        register_digests(conn_details, uri.path(), body).await;
    }
    Ok(answer)
}

/// Register the digests of the `Packages` index `body` just fetched, unless
/// the mirror's `Release` contradicts it.
///
/// The registered `Release` is that of the last client update and may be
/// outdated, so an index contradicting it is judged by the current one,
/// fetched here. `Release` is tried even after a 200 for `InRelease`, which
/// may be an error page.
async fn register_digests(conn_details: &ConnectionDetails, uri_path: &str, body: &Bytes) {
    let Err(refused) = ingest_uncached_index(conn_details, uri_path, body, None).await else {
        return;
    };
    let mirror = &conn_details.mirror;
    // Cleanup's `ConnectionDetails` carry no origin fields.
    let origin = Origin::from_path(
        uri_path,
        mirror.host().clone(),
        mirror.port(),
        &conn_details.client,
    )
    .expect("cleanup routed the path of a structured index before fetching it");
    let distribution = &origin.fields.distribution;
    let mut outcomes = Vec::with_capacity(2);
    for leaf in ["InRelease", "Release"] {
        let release_path = format!("/{}/dists/{distribution}/{leaf}", mirror.path());
        let release_details = ConnectionDetails {
            cache_name: dists_release_cache_name(distribution, leaf),
            resource_kind: ResourceKind::Release,
            ..conn_details.clone()
        };
        match cleanup_upstream_fetch(&release_details, &release_path, MAX_RELEASE_SIZE).await {
            Ok(IndexAnswer::Complete(release)) => {
                ingest_uncached_release(mirror, &release_path, &release);
                if ingest_uncached_index(conn_details, uri_path, body, Some(refused))
                    .await
                    .is_ok()
                {
                    return;
                }
                outcomes.push(format!("{leaf}: no usable match"));
            }
            Ok(IndexAnswer::Status(status)) => outcomes.push(format!("{leaf}: {status}")),
            // Don't wait for a stalled mirror twice.
            Err(failure) => {
                outcomes.push(format!("{leaf}: {failure}"));
                break;
            }
        }
    }
    warn_once_or_debug!(
        "Not registering the digests of index {} fetched by cleanup from mirror {mirror}; it did not match the registered Release/InRelease, and refetching that did not help ({}). Downloads of packages only this index lists may stay unverified",
        conn_details.cache_name,
        outcomes.join(", ")
    );
}

/// Refuse an upstream response as the serving paths do: counted, logged, and
/// a 502 that ends cleanup's format cascade.
fn reject_upstream_response(
    reason: ResponseRejection,
    conn_details: &ConnectionDetails,
) -> IndexAnswer<Bytes> {
    /// One gate per reason, as in the serving paths.
    static GATES: RejectGates = RejectGates::new();

    GATES.report(reason, conn_details, "splice cleanup: upstream response");
    IndexAnswer::Status(StatusCode::BAD_GATEWAY)
}

/// The failure of an upstream fetch no download runner owns: concluded by the
/// caller, its report becomes the cause cleanup's decision log names.
fn upstream_failure(reported: &UpstreamError) -> FetchFailure {
    FetchFailure::Upstream(UpstreamFetchError {
        reason: ErrorReport(reported).to_string(),
    })
}

async fn cleanup_upstream_fetch(
    conn_details: &ConnectionDetails,
    upstream_path: &str,
    max_bytes: NonZero<u64>,
) -> Result<IndexAnswer<Bytes>, FetchFailure> {
    let mirror = &conn_details.mirror;
    let host_authority = mirror.format_authority();
    let exchange = match request_index(conn_details, upstream_path).await {
        Ok(v) => v,
        Err(err) => {
            let reported = err.conclude(Some(mirror), |_err| {
                Logged::debug(format_args!(
                    "splice cleanup request to {upstream_path} failed to connect/read headers"
                ))
            });
            return Err(upstream_failure(reported.get()));
        }
    };

    // A 1xx head is no answer: the final response is still on the socket,
    // so the exchange is dropped, which closes the connection.
    let prefix_len = (exchange.header_buf.len() - exchange.header_end) as u64;
    if let Err(reason) = exchange.response.check_relayable(prefix_len) {
        return Ok(reject_upstream_response(reason, conn_details));
    }

    let status = exchange.response.status_code;

    if status != StatusCode::OK {
        // Drain the (small) error body so the connection returns to the pool;
        // the `.xz` -> `.gz` -> raw probe cascade reuses it for the next
        // format.
        exchange.dispose("splice cleanup:").await;
        return Ok(IndexAnswer::Status(status));
    }

    let max_object_size = global_config().max_object_size;
    if let BodyFraming::ContentLength(declared) = exchange.response.framing
        && !content_length_within_cap(declared, max_object_size)
    {
        // Dropping the unread exchange closes its connection.
        return Ok(reject_upstream_response(
            ResponseRejection::Oversize { total: declared },
            conn_details,
        ));
    }
    // A body of unknown length fails once it grows past this.
    let max_bytes: usize = max_object_size
        .map_or(max_bytes, |cap| cap.min(max_bytes))
        .get()
        .try_into()
        .expect("at most the buffering cap, which fits usize");
    let UpstreamExchange {
        conn: upstream,
        response: resp,
        header_buf: hdr_buf,
        header_end: hdr_end,
        reused: _,
        // Cleanup's own fetches record no time to first byte (`mirror_perf`).
        attempt_started: _,
    } = exchange;
    // A redirect may have changed the endpoint. Keep a signed query
    // out of the body failure diagnostic.
    let endpoint = upstream.endpoint().format_authority().into_owned();
    let body = resp
        .framing
        .read_to_vec(upstream, &hdr_buf[hdr_end..], max_bytes)
        .await
        // An empty index is an upstream fault (see
        // `ResponseRejection::ZeroContentLength`), whatever the framing: fail the
        // fetch so cleanup skips the mirror instead of reconciling against an
        // empty reference set.
        .and_then(|body| {
            if body.is_empty() {
                Err(UpstreamError::protocol("empty body"))
            } else {
                Ok(body)
            }
        });

    match body {
        Ok(body) => Ok(IndexAnswer::Complete(body.into())),
        Err(err) => {
            let reported = err.conclude(Some(mirror), |err| {
                Logged::debug(format_args!(
                    "splice cleanup request to {host_authority}{upstream_path} failed to read the body from {endpoint}:  {}",
                    ErrorReport(err)
                ))
            });
            Err(upstream_failure(reported.get()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_open_cancelled_by_shutdown_is_no_disk_failure() {
        use crate::test_support::{
            connection_details, install_runtime_details, shut_down_runtime, structured_mirror,
        };
        use futures_util::FutureExt as _;

        install_runtime_details();
        let mut details = connection_details("Packages");
        details.mirror = structured_mirror("fixture.test", "debian");
        let uri = Uri::from_static("http://fixture.test/debian/Packages");
        let handle = shut_down_runtime();
        let _context = handle.enter();
        let before = metrics::CACHE_IO_FAILURE.get();

        let answer = cleanup_index_fetch(&details, &uri, crate::nonzero!(4)).now_or_never();

        assert!(matches!(
            answer.expect("cancelled"),
            Ok(IndexAnswer::Status(StatusCode::INTERNAL_SERVER_ERROR))
        ));
        assert_eq!(metrics::CACHE_IO_FAILURE.get(), before);
    }

    #[test]
    fn a_copy_growing_after_stat_is_bounded_and_still_detected_as_oversized() {
        use std::time::Duration;

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .max_blocking_threads(1)
            .build()
            .expect("runtime");
        for grown_size in [4, 5, 1024] {
            let dir = tempfile::tempdir().expect("tempdir");
            let path = CachePath::from(dir.path().join("Packages"));
            std::fs::write(&path, b"x").expect("initial index");
            let modified = std::fs::metadata(&path).unwrap().modified().unwrap();
            let file = CacheFile::from(std::fs::File::open(&path).unwrap());
            let resume = crate::test_support::pause_blocking_pool(&runtime);
            runtime.block_on(async {
                let mut read =
                    std::pin::pin!(read_cached_index(file, &path, crate::nonzero!(4), modified,));
                // Metadata is read inline; the first file read now waits
                // behind the paused worker, so growth occurs after the stat.
                assert!(
                    read.as_mut()
                        .poll(&mut std::task::Context::from_waker(std::task::Waker::noop()))
                        .is_pending()
                );
                std::fs::write(&path, vec![b'x'; grown_size]).expect("grow index");
                drop(resume);
                let answer = tokio::time::timeout(Duration::from_secs(5), read)
                    .await
                    .expect("read completes after releasing the worker");
                let Some(IndexAnswer::Complete(body)) = answer else {
                    unreachable!("the fresh file passed its original size check");
                };
                assert_eq!(body, vec![b'x'; grown_size.min(5)]);
                assert_eq!(
                    body.len() > 4,
                    grown_size > 4,
                    "oversize remains detectable"
                );
            });
        }
    }

    #[tokio::test]
    async fn freshness_uses_thirty_seconds_regardless_of_the_request() {
        use std::time::Duration;
        let dir = tempfile::tempdir().expect("tempdir");
        let path = CachePath::from(dir.path().join("Packages"));
        std::fs::write(&path, b"index").expect("index");
        let modified = std::fs::metadata(&path)
            .expect("metadata")
            .modified()
            .expect("mtime");
        let cap = crate::limits::MAX_DECOMPRESSED_PACKAGES_SIZE;
        for (age, fresh) in [
            (Duration::ZERO, true),
            (Duration::from_secs(29), true),
            (Duration::from_secs(30), false),
            (Duration::from_hours(6 * 24), false),
        ] {
            let file = CacheFile::from(std::fs::File::open(&path).expect("open"));
            assert_eq!(
                read_cached_index(file, &path, cap, modified + age)
                    .await
                    .is_some(),
                fresh
            );
        }
        let file = CacheFile::from(std::fs::File::open(&path).expect("open"));
        assert!(
            read_cached_index(file, &path, cap, modified - Duration::from_secs(1))
                .await
                .is_none(),
            "future mtimes are stale"
        );
    }

    #[tokio::test]
    async fn an_oversized_fresh_copy_is_refetched() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = CachePath::from(dir.path().join("Packages.xz"));
        std::fs::write(&path, b"12345").expect("index");
        let modified = std::fs::metadata(&path)
            .expect("metadata")
            .modified()
            .expect("mtime");
        let file = CacheFile::from(std::fs::File::open(&path).expect("open"));
        assert!(
            read_cached_index(file, &path, crate::nonzero!(4), modified)
                .await
                .is_none()
        );
        let file = CacheFile::from(std::fs::File::open(&path).expect("open"));
        assert!(matches!(
            read_cached_index(file, &path, crate::nonzero!(5), modified).await,
            Some(IndexAnswer::Complete(body)) if body == b"12345"[..]
        ));
    }
}
