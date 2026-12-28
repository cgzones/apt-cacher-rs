//! A splice download whose originating client is answered without its body.
//!
//! `splice_proxy` answers a client whose `Range` is unsatisfiable with a
//! `416`, and one it nudges with a `429` plus `Retry-After` (see
//! `crate::parallel_hack`). It hands everything the download still needs to a
//! [`DetachedDownload`], which finishes it on its own task for the joiners and
//! the cache. A nudged client's retry joins through `ActiveDownloads::join`
//! like any other concurrent request for an in-flight download.
//!
//! `DetachedDownload::run` mirrors the tail of `splice_proxy` from the
//! body-prefix step on, minus every client write: the body loops run in
//! `BodyClient::CacheOnly` (see `super::body`), and the commit and the
//! completion line are the same `super::commit::CommitTail`, awaited in
//! place since this task is already off the connection.

use bytes::Bytes;

use crate::cache_layout::ConnectionDetails;
use crate::guards::Consequence;
use crate::precise_instant::PreciseInstant;

use super::body::{BodyClient, ClientEnd, SpliceRangeFilter};
use super::commit::{CompletionBytes, CompletionClient};
use super::upstream::{ConnLabel, ResponseBody};
use super::{
    BodyTransferred, CacheTarget, RateTimestamps, cache_body_bytes, log_download_start,
    transfer_body,
};

/// Everything `splice_proxy` had in hand when it dismissed its client, owned
/// rather than borrowed, so it can outlive the connection task.
pub(super) struct DetachedDownload {
    pub(super) upstream: ResponseBody,
    pub(super) body_prefix: Bytes,
    pub(super) target: CacheTarget,
    pub(super) conn_details: ConnectionDetails,
    pub(super) conn_label: ConnLabel,
    pub(super) bytes: CompletionBytes,
    pub(super) splice_count: u64,
    /// Start of the upstream-rate window: when the upstream request went out.
    pub(super) request_sent_at: PreciseInstant,
    /// When its response head was parsed: the throughput window's start.
    pub(super) head_at: PreciseInstant,
}

impl DetachedDownload {
    /// Fire-and-forget: the connection task returns to its next request
    /// while this one finishes the download.
    pub(super) fn spawn(self) {
        tokio::task::spawn(self.run());
    }

    async fn run(self) {
        let Self {
            upstream,
            body_prefix,
            target,
            conn_details,
            conn_label,
            bytes,
            splice_count,
            request_sent_at,
            head_at,
        } = self;

        let start = PreciseInstant::now();
        let mut rates = RateTimestamps::new(request_sent_at, head_at);

        log_download_start(
            &conn_details,
            conn_label,
            bytes.resume_offset,
            bytes.total,
            true,
        );

        // A failed runner has already reported the failure to readers.
        let Ok(target) = cache_body_bytes(target, body_prefix, Consequence::Abandon).await else {
            return;
        };
        let Ok(BodyTransferred {
            target,
            upstream,
            client,
        }) = transfer_body(
            upstream,
            BodyClient::CacheOnly(ClientEnd::Absent),
            target,
            splice_count,
            SpliceRangeFilter::default(),
            None,
            &mut rates,
        )
        .await
        else {
            return;
        };
        debug_assert!(
            matches!(client, ClientEnd::Absent),
            "a detached download cannot acquire a client"
        );
        upstream.complete();

        // Upstream side only: no client was ever served, so there is no
        // `SERVED_*` / `BYTES_SERVED_SPLICE` bump and no `Delivery` row.
        if let Ok(tail) = target
            .begin_rename(conn_details, conn_label, bytes, start)
            .await
        {
            tail.finish(rates, CompletionClient::Absent).await;
        }
    }
}
