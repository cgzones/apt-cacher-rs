//! Conditional-request handling shared across delivery paths.
//!
//! [`CacheInfo::plan`] makes the whole 304 / 416 / 206 / 200 decision for a
//! fully-cached serve (RFC 9110 §13.1 preconditions, `Range` / `If-Range`).
//! It is pure: it neither touches I/O nor writes a response, so the backends
//! share one decision and only differ in how they emit it.

use std::{
    borrow::Cow,
    path::Path,
    time::{Duration, SystemTime},
};

#[cfg(feature = "hyper")]
use http::HeaderMap;
use tracing::debug;

use crate::cache_layout::{CacheEntryKeyRef, MissReason};
use crate::cache_metadata;
use crate::fs_open::RegularCacheFile;
#[cfg(feature = "sendfile")]
use crate::http_helpers::find_header;
use crate::{
    cache_metadata::UpstreamMetadata,
    cache_paths::CachePath,
    client_info::ClientInfo,
    http_etag::{ETag, if_none_match},
    http_last_modified::LastModified,
    http_range::{HttpDate, ParsedRange, cache_file_http_date, compute_age, http_parse_range},
    humanfmt::HumanFmt,
    limits::VOLATILE_CACHE_MAX_AGE,
    warn_once_or_debug, warn_once_or_info,
};

/// The age of a volatile cache file still fresh enough to serve at `now`.
pub(crate) fn volatile_file_freshness(
    path: &CachePath,
    metadata: &std::fs::Metadata,
    now: SystemTime,
) -> Result<Duration, MissReason> {
    let modified = metadata
        .modified()
        .expect("Platform should support modification timestamps via setup check");
    volatile_freshness(path, modified, now)
}

pub(crate) fn check_volatile_hit(
    path: &CachePath,
    metadata: &std::fs::Metadata,
) -> Result<(), MissReason> {
    let age = volatile_file_freshness(path, metadata, SystemTime::now())?;
    debug!(
        "Volatile file {path} age {} is within the {} freshness window, serving cached version...",
        HumanFmt::Time(age),
        HumanFmt::Time(VOLATILE_CACHE_MAX_AGE)
    );
    Ok(())
}

/// A volatile copy is fresh only within the fixed cache window. Compare raw
/// timestamps: HTTP-date rounding can turn subsecond mtimes into future dates.
/// Future timestamps are stale, so clock skew cannot freeze an index in cache.
fn volatile_freshness(
    path: &CachePath,
    modified: SystemTime,
    now: SystemTime,
) -> Result<Duration, MissReason> {
    let age = now.duration_since(modified).map_err(|_future| {
        warn_once_or_info!(
            "Volatile file {path} was modified in the future; treating it as stale and refetching from upstream");
        MissReason::FutureTimestamp
    })?;
    if age < VOLATILE_CACHE_MAX_AGE {
        Ok(age)
    } else {
        Err(MissReason::Expired)
    }
}

/// Header values that are not valid UTF-8 are treated as absent, except
/// `If-Range` and `If-None-Match`: unreadable values remain present as empty,
/// unmatchable validators. This preserves `If-None-Match` precedence over
/// `If-Modified-Since`, including when decoding fails.
#[derive(Clone, Debug, Default)]
pub(crate) struct RangeRequestHeaders<'a> {
    pub(crate) range: Option<&'a str>,
    pub(crate) if_range: Option<&'a str>,
    if_none_match: Option<Cow<'a, str>>,
    if_modified_since: Option<&'a str>,
}

impl<'a> RangeRequestHeaders<'a> {
    /// Extract from an httparse header list (sendfile / splice backends).
    /// Silent on non-UTF-8 values, like every other `find_header` lookup.
    #[cfg(feature = "sendfile")]
    #[must_use]
    pub(crate) fn extract(headers: &[httparse::Header<'a>]) -> Self {
        use http::header::{IF_MODIFIED_SINCE, IF_NONE_MATCH, IF_RANGE, RANGE};

        Self {
            range: find_header(headers, &RANGE),
            if_range: headers
                .iter()
                .find(|h| h.name.eq_ignore_ascii_case(IF_RANGE.as_str()))
                .map(|h| str::from_utf8(h.value).unwrap_or("")),
            if_none_match: combine_conditions(
                headers
                    .iter()
                    .filter(|h| h.name.eq_ignore_ascii_case(IF_NONE_MATCH.as_str()))
                    .map(|h| h.value),
            ),
            if_modified_since: find_header(headers, &IF_MODIFIED_SINCE),
        }
    }

    /// Extract from a hyper header map. `If-Range` is only read alongside a
    /// `Range` (it is meaningless without one), and a non-UTF-8 `Range` is
    /// ignored silently - RFC 9110 §14.2 says to serve the full entity for a
    /// malformed `Range` anyway.
    #[cfg(feature = "hyper")]
    #[must_use]
    pub(crate) fn from_http(headers: &'a HeaderMap, client: &ClientInfo) -> Self {
        use http::header::{IF_MODIFIED_SINCE, IF_NONE_MATCH, IF_RANGE, RANGE, ToStrError};

        use crate::warn_once;

        let if_none_match = combine_conditions(
            headers
                .get_all(IF_NONE_MATCH)
                .iter()
                .map(http::HeaderValue::as_bytes),
        );
        let if_modified_since = headers.get(IF_MODIFIED_SINCE).and_then(|v| match v.to_str() {
            Ok(s) => Some(s),
            Err(_err @ ToStrError { .. }) => {
                warn_once!(
                    "Client {client} sent an invalid If-Modified-Since header {v:?}; ignoring the precondition"
                );
                None
            }
        });
        let range = headers.get(RANGE).and_then(|v| v.to_str().ok());
        // A dropped If-Range is worse than a dropped Range: the parser
        // reads `None` as "no precondition sent" and answers an
        // unconditional 206, so a resuming client can staple bytes onto
        // a different revision.
        let if_range = range.and_then(|_| headers.get(IF_RANGE)).map(|v| match v.to_str() {
            Ok(s) => s,
            Err(_err @ ToStrError { .. }) => {
                warn_once!(
                    "Client {client} sent an invalid If-Range header {v:?}; serving the full representation"
                );
                ""
            }
        });

        Self {
            range,
            if_range,
            if_none_match,
            if_modified_since,
        }
    }
}

/// Combine repeated list fields before evaluating their grammar. An unreadable
/// line remains present (and unmatchable), preserving If-None-Match precedence.
fn combine_conditions<'a>(values: impl Iterator<Item = &'a [u8]>) -> Option<Cow<'a, str>> {
    let mut values = values;
    let first = str::from_utf8(values.next()?).unwrap_or("");
    let mut combined = Cow::Borrowed(first);
    for value in values {
        combined.to_mut().push(',');
        combined
            .to_mut()
            .push_str(str::from_utf8(value).unwrap_or(""));
    }
    Some(combined)
}

/// Byte-range parameters for serving a cached representation.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ServeParams {
    Full { length: u64 },
    Ranged(crate::http_range::ContentRange),
}

/// The client's `Range` is syntactically valid but no byte of the
/// representation satisfies it; answer 416.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct RangeNotSatisfiable;

impl ServeParams {
    #[must_use]
    pub(crate) const fn full(file_size: u64) -> Self {
        Self::Full { length: file_size }
    }

    /// Resolve an already-parsed `Range` (`None` when the request carried
    /// none). A malformed `Range` and a failed `If-Range` precondition both
    /// serve the whole representation (RFC 9110 sections 14.2 and 13.1.5).
    pub(crate) fn from_parsed(
        parsed: Option<ParsedRange>,
        file_size: u64,
    ) -> Result<Self, RangeNotSatisfiable> {
        match parsed {
            Some(ParsedRange::NotSatisfiable) => Err(RangeNotSatisfiable),
            Some(ParsedRange::Satisfiable(range)) => Ok(Self::Ranged(range)),
            Some(ParsedRange::Invalid | ParsedRange::IfRangeFailed) | None => {
                Ok(Self::full(file_size))
            }
        }
    }

    pub(crate) const fn content_start(&self) -> u64 {
        match self {
            Self::Full { .. } => 0,
            Self::Ranged(range) => range.start(),
        }
    }

    pub(crate) fn content_length(&self) -> u64 {
        match self {
            Self::Full { length } => *length,
            Self::Ranged(range) => range.span().get(),
        }
    }

    pub(crate) const fn content_range(&self) -> Option<crate::http_range::ContentRange> {
        match self {
            Self::Full { .. } => None,
            Self::Ranged(range) => Some(*range),
        }
    }

    #[must_use]
    pub(crate) fn is_ranged(&self) -> bool {
        matches!(self, Self::Ranged(_))
    }

    /// One past the last representation byte to send.
    #[cfg(feature = "splice")]
    #[must_use]
    pub(crate) fn content_end(&self) -> u64 {
        self.content_start() + self.content_length()
    }
}

/// Outcome of [`CacheInfo::plan`]; the caller emits the response.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ServePlan {
    /// Answer 304 Not Modified.
    NotModified,
    /// Answer 416 with `Content-Range: bytes */{file_size}`.
    NotSatisfiable,
    /// Serve the file (200) or the requested sub-range (206).
    Serve(ServeParams),
}

/// The cached representation's validators and `Age`, for evaluating
/// conditional request headers and populating response headers.
pub(crate) struct CacheInfo {
    pub(crate) file_etag: Option<ETag>,
    pub(crate) last_modified: LastModified,
    pub(crate) age: u32,
}

impl CacheInfo {
    /// A prefetched snapshot wins, even an empty one; otherwise consult the
    /// in-process [`cache_metadata`] cache, lazy-loading xattrs on miss.
    #[must_use]
    pub(crate) fn resolve(
        cached: &RegularCacheFile,
        file_path: &Path,
        key: &CacheEntryKeyRef<'_>,
        prefetched: Option<&UpstreamMetadata>,
    ) -> Self {
        let resolved;
        let meta = if let Some(meta) = prefetched {
            meta
        } else {
            resolved = cache_metadata::store().resolve(key, cached.file(), file_path);
            &resolved
        };
        Self::with_meta(cached, meta)
    }

    /// No xattr/cache lookup happens; a missing upstream `Last-Modified`
    /// falls back to the cache file's timestamp.
    #[must_use]
    pub(crate) fn with_meta(cached: &RegularCacheFile, meta: &UpstreamMetadata) -> Self {
        let cache_ts = cache_file_http_date(cached.metadata(), cached.birth_time());

        let last_modified = meta
            .last_modified
            .clone()
            .unwrap_or_else(|| LastModified::from_date(cache_ts));

        let age = compute_age(cache_ts);

        Self {
            file_etag: meta.etag.clone(),
            last_modified,
            age,
        }
    }

    /// RFC 9110 §13.1.2 precedence: a present `If-None-Match` decides alone,
    /// even when it does not match; only without one is `If-Modified-Since`
    /// compared against the stored `Last-Modified`.
    #[must_use]
    fn decide_serve_304(
        &self,
        if_none_match_header: Option<&str>,
        if_modified_since_header: Option<&str>,
    ) -> bool {
        if let Some(inm) = if_none_match_header {
            // An empty fallback cannot match a tag, but still lets the shared
            // parser recognize a lone wildcard for an untagged representation.
            return if_none_match(inm, self.file_etag.as_deref().unwrap_or(""));
        }

        if let Some(ims) = if_modified_since_header
            && let Some(ims_time) = HttpDate::parse(ims)
        {
            return self.last_modified.time() <= ims_time;
        }

        false
    }

    /// The 304 preconditions come first, then `Range` / `If-Range`. A
    /// malformed `Range` is ignored (full 200, RFC 9110 §14.2) and a failed
    /// `If-Range` serves the full entity.
    #[must_use]
    pub(crate) fn plan(
        &self,
        file_size: u64,
        headers: &RangeRequestHeaders<'_>,
        client: &ClientInfo,
    ) -> ServePlan {
        if self.decide_serve_304(headers.if_none_match.as_deref(), headers.if_modified_since) {
            return ServePlan::NotModified;
        }

        if let Some(range) = headers.range {
            let parsed = http_parse_range(
                range,
                headers.if_range,
                file_size,
                self.last_modified.time(),
                self.file_etag.as_deref(),
            );
            if matches!(parsed, ParsedRange::Invalid) {
                // A client that expected a resume silently receives the full
                // object, so say so. A failed `If-Range` is an ordinary
                // outcome and stays quiet.
                warn_once_or_debug!(
                    "Ignoring malformed Range header `{}` from client {client}; serving the full file",
                    range.escape_debug()
                );
            }
            return match ServeParams::from_parsed(Some(parsed), file_size) {
                Ok(params) => ServePlan::Serve(params),
                Err(RangeNotSatisfiable) => ServePlan::NotSatisfiable,
            };
        }

        ServePlan::Serve(ServeParams::full(file_size))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fs_open::CacheFile;
    use crate::test_support::local_client;
    use crate::xattr_helpers::XattrValue as _;

    const ETAG: &str = "\"abc123\"";
    const LAST_MODIFIED: &str = "Sun, 06 Nov 1994 08:49:37 GMT";
    const SIZE: u64 = 1000;

    fn info(etag: Option<&str>) -> CacheInfo {
        CacheInfo {
            file_etag: etag.and_then(ETag::parse),
            last_modified: LastModified::parse(LAST_MODIFIED).unwrap(),
            age: 7,
        }
    }

    fn full() -> ServePlan {
        ServePlan::Serve(ServeParams::full(SIZE))
    }

    #[test]
    fn volatile_freshness_preserves_subseconds_and_the_thirty_second_boundary() {
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(60);
        for age in [
            Duration::ZERO,
            Duration::from_secs(29),
            Duration::from_nanos(29_999_999_999),
        ] {
            assert_eq!(
                volatile_freshness(&CachePath::from("index"), now - age, now),
                Ok(age)
            );
        }
        assert_eq!(
            volatile_freshness(
                &CachePath::from("index"),
                now - Duration::from_secs(30),
                now
            ),
            Err(MissReason::Expired)
        );
        assert_eq!(
            volatile_freshness(
                &CachePath::from("index"),
                now - Duration::from_secs(31),
                now
            ),
            Err(MissReason::Expired)
        );
        assert_eq!(
            volatile_freshness(
                &CachePath::from("index"),
                now + Duration::from_nanos(1),
                now
            ),
            Err(MissReason::FutureTimestamp)
        );
    }

    #[test]
    fn plan_without_headers_serves_full_file() {
        let plan = info(Some(ETAG)).plan(SIZE, &RangeRequestHeaders::default(), &local_client());
        assert_eq!(plan, full());
    }

    #[test]
    fn plan_if_none_match_wins_over_range() {
        let headers = RangeRequestHeaders {
            range: Some("bytes=0-99"),
            if_none_match: Some(ETAG.into()),
            ..RangeRequestHeaders::default()
        };
        assert_eq!(
            info(Some(ETAG)).plan(SIZE, &headers, &local_client()),
            ServePlan::NotModified
        );
    }

    #[test]
    fn plan_if_none_match_mismatch_ignores_if_modified_since() {
        let headers = RangeRequestHeaders {
            if_none_match: Some("\"other\"".into()),
            if_modified_since: Some(LAST_MODIFIED),
            ..RangeRequestHeaders::default()
        };
        assert_eq!(
            info(Some(ETAG)).plan(SIZE, &headers, &local_client()),
            full()
        );
    }

    #[test]
    fn plan_if_modified_since_yields_not_modified() {
        let headers = RangeRequestHeaders {
            if_modified_since: Some(LAST_MODIFIED),
            ..RangeRequestHeaders::default()
        };
        assert_eq!(
            info(None).plan(SIZE, &headers, &local_client()),
            ServePlan::NotModified
        );
    }

    #[test]
    fn plan_satisfiable_range_serves_partial() {
        let headers = RangeRequestHeaders {
            range: Some("bytes=100-199"),
            ..RangeRequestHeaders::default()
        };
        let params = ServeParams::Ranged(
            crate::http_range::parse_content_range("bytes 100-199/1000").expect("valid range"),
        );
        assert!(params.is_ranged());
        assert_eq!(params.content_start(), 100);
        assert_eq!(params.content_length(), 100);
        assert_eq!(
            info(Some(ETAG)).plan(SIZE, &headers, &local_client()),
            ServePlan::Serve(params)
        );
    }

    #[test]
    fn plan_unsatisfiable_range_yields_416() {
        let headers = RangeRequestHeaders {
            range: Some("bytes=1000-"),
            ..RangeRequestHeaders::default()
        };
        assert_eq!(
            info(None).plan(SIZE, &headers, &local_client()),
            ServePlan::NotSatisfiable
        );
    }

    #[test]
    fn plan_malformed_range_serves_full_file() {
        let headers = RangeRequestHeaders {
            range: Some("items=0-9"),
            ..RangeRequestHeaders::default()
        };
        assert_eq!(info(None).plan(SIZE, &headers, &local_client()), full());
    }

    #[test]
    fn plan_if_range_matching_etag_serves_partial() {
        let headers = RangeRequestHeaders {
            range: Some("bytes=500-"),
            if_range: Some(ETAG),
            ..RangeRequestHeaders::default()
        };
        let plan = info(Some(ETAG)).plan(SIZE, &headers, &local_client());
        assert!(
            matches!(
                &plan,
                ServePlan::Serve(ServeParams::Ranged(range)) if range.start() == 500 && range.span().get() == 500
            ),
            "expected 206, got {plan:?}"
        );
    }

    #[test]
    fn plan_if_range_mismatch_serves_full_file() {
        let headers = RangeRequestHeaders {
            range: Some("bytes=500-"),
            if_range: Some("\"stale\""),
            ..RangeRequestHeaders::default()
        };
        assert_eq!(
            info(Some(ETAG)).plan(SIZE, &headers, &local_client()),
            full()
        );
        // Without a stored ETag no strong comparison can succeed either.
        assert_eq!(info(None).plan(SIZE, &headers, &local_client()), full());
    }

    #[test]
    fn decide_serve_304_precedence_and_parse_failures() {
        let tagged = info(Some(ETAG));

        // An unparsable If-Modified-Since is treated as absent.
        assert!(!tagged.decide_serve_304(None, Some("garbage")));
        // A client timestamp newer than the stored validator still yields 304.
        assert!(tagged.decide_serve_304(None, Some("Mon, 07 Nov 1994 08:49:37 GMT")));
        assert!(!tagged.decide_serve_304(None, Some("Sat, 05 Nov 1994 08:49:37 GMT")));
        assert!(!tagged.decide_serve_304(Some("\"other\""), Some(LAST_MODIFIED)));
        // The cached representation exists independently of its validators.
        assert!(tagged.decide_serve_304(Some("*"), None));
        assert!(info(None).decide_serve_304(Some("*"), None));
    }

    #[test]
    fn wildcard_must_be_the_entire_combined_field_value() {
        for (values, matches) in [
            (&["*"][..], true),
            (&[" \t*\t "][..], true),
            (&["\"other\"", "*"][..], false),
            (&["*", "\"other\""][..], false),
            (&["\"other,tag\"", " * "][..], false),
            (&[ETAG, "*"][..], false),
            (&["*", ETAG][..], false),
            (&["*", "*"][..], false),
            (&["", "*"][..], false),
            (&["*", ""][..], false),
        ] {
            let check = |mut extracted: RangeRequestHeaders<'_>| {
                // A malformed condition still takes precedence over the date.
                extracted.if_modified_since = Some(LAST_MODIFIED);
                for etag in [None, Some(ETAG)] {
                    assert_eq!(
                        info(etag).plan(SIZE, &extracted, &local_client()),
                        if matches {
                            ServePlan::NotModified
                        } else {
                            full()
                        },
                        "{values:?}, {etag:?}",
                    );
                }
            };
            #[cfg(feature = "sendfile")]
            {
                let headers: Vec<_> = values
                    .iter()
                    .map(|value| httparse::Header {
                        name: "If-None-Match",
                        value: value.as_bytes(),
                    })
                    .collect();
                check(RangeRequestHeaders::extract(&headers));
            }
            #[cfg(feature = "hyper")]
            {
                let mut headers = HeaderMap::new();
                for value in values {
                    headers.append(http::header::IF_NONE_MATCH, value.parse().unwrap());
                }
                check(RangeRequestHeaders::from_http(&headers, &local_client()));
            }
        }

        for value in ["", ",", "\"\"", "\"*\"", "\"other,*\""] {
            assert!(
                !info(None).decide_serve_304(Some(value), Some(LAST_MODIFIED)),
                "{value:?} must not match or fall back to the date",
            );
        }
    }

    #[cfg(feature = "sendfile")]
    #[test]
    fn extract_reads_all_four_headers_case_insensitively() {
        let headers = [
            httparse::Header {
                name: "range",
                value: b"bytes=0-9",
            },
            httparse::Header {
                name: "If-Range",
                value: ETAG.as_bytes(),
            },
            httparse::Header {
                name: "IF-NONE-MATCH",
                value: b"*",
            },
            httparse::Header {
                name: "if-modified-since",
                value: LAST_MODIFIED.as_bytes(),
            },
        ];
        let extracted = RangeRequestHeaders::extract(&headers);
        assert_eq!(extracted.range, Some("bytes=0-9"));
        assert_eq!(extracted.if_range, Some(ETAG));
        assert_eq!(extracted.if_none_match.as_deref(), Some("*"));
        assert_eq!(extracted.if_modified_since, Some(LAST_MODIFIED));
    }

    #[cfg(feature = "hyper")]
    #[test]
    fn from_http_drops_non_utf8_headers() {
        use http::HeaderValue;
        use http::header::{IF_MODIFIED_SINCE, IF_NONE_MATCH, IF_RANGE, RANGE};

        let invalid = HeaderValue::from_bytes(b"\xff").expect("obs-text is a valid header value");
        let mut headers = HeaderMap::new();
        headers.insert(IF_NONE_MATCH, invalid.clone());
        headers.insert(IF_MODIFIED_SINCE, invalid.clone());
        headers.insert(RANGE, HeaderValue::from_static("bytes=0-9"));
        headers.insert(IF_RANGE, invalid);

        let extracted = RangeRequestHeaders::from_http(&headers, &local_client());
        assert_eq!(extracted.range, Some("bytes=0-9"));
        assert_eq!(extracted.if_range, Some(""));
        assert_eq!(extracted.if_none_match.as_deref(), Some(""));
        assert_eq!(extracted.if_modified_since, None);
    }

    #[cfg(feature = "hyper")]
    #[test]
    fn from_http_ignores_if_range_without_range() {
        use http::HeaderValue;
        use http::header::IF_RANGE;

        let mut headers = HeaderMap::new();
        headers.insert(IF_RANGE, HeaderValue::from_static(ETAG));

        let extracted = RangeRequestHeaders::from_http(&headers, &local_client());
        assert_eq!(extracted.range, None);
        assert_eq!(extracted.if_range, None);
        assert_eq!(
            info(Some(ETAG)).plan(SIZE, &extracted, &local_client()),
            full()
        );
    }

    #[test]
    fn plan_if_range_date_must_match_exactly() {
        let exact = RangeRequestHeaders {
            range: Some("bytes=0-0"),
            if_range: Some(LAST_MODIFIED),
            ..RangeRequestHeaders::default()
        };
        assert!(matches!(
            info(None).plan(SIZE, &exact, &local_client()),
            ServePlan::Serve(ServeParams::Ranged(_))
        ));
        let later = RangeRequestHeaders {
            if_range: Some("Sun, 06 Nov 1994 08:49:38 GMT"),
            ..exact
        };
        assert_eq!(info(None).plan(SIZE, &later, &local_client()), full());
    }

    #[test]
    fn from_parsed_resolves_each_outcome() {
        assert_eq!(ServeParams::from_parsed(None, 7), Ok(ServeParams::full(7)));
        assert!(!ServeParams::full(7).is_ranged());
        assert_eq!(
            ServeParams::from_parsed(Some(ParsedRange::IfRangeFailed), 7),
            Ok(ServeParams::full(7))
        );
        assert_eq!(
            ServeParams::from_parsed(Some(ParsedRange::Invalid), 7),
            Ok(ServeParams::full(7))
        );
        assert_eq!(
            ServeParams::from_parsed(Some(ParsedRange::NotSatisfiable), 7),
            Err(RangeNotSatisfiable)
        );
        let ranged = ServeParams::from_parsed(
            Some(ParsedRange::Satisfiable(
                crate::http_range::parse_content_range("bytes 2-4/7").expect("valid range"),
            )),
            7,
        )
        .expect("satisfiable");
        assert_eq!(
            ranged,
            ServeParams::Ranged(
                crate::http_range::parse_content_range("bytes 2-4/7").expect("valid range")
            )
        );
        assert!(ranged.is_ranged());
    }

    #[test]
    fn an_empty_prefetched_snapshot_bypasses_the_metadata_store() {
        // The global metadata store is deliberately uninitialized in this test.
        let temp = tempfile::NamedTempFile::new().expect("create temp file");
        let file = CacheFile::open_read_inline(temp.path())
            .expect("reopen temp file")
            .into_regular(temp.path())
            .expect("regular file");
        let expected = cache_file_http_date(file.metadata(), file.birth_time());
        let details = crate::test_support::connection_details("cached.deb");
        let info = CacheInfo::resolve(
            &file,
            temp.path(),
            &details.key(),
            Some(&UpstreamMetadata::default()),
        );
        assert!(info.file_etag.is_none());
        assert_eq!(info.last_modified.time(), expected);
    }

    #[test]
    fn with_meta_falls_back_to_the_file_timestamp() {
        let temp = tempfile::NamedTempFile::new().expect("create temp file");
        let file = CacheFile::open_read_inline(temp.path())
            .expect("reopen temp file")
            .into_regular(temp.path())
            .expect("regular file");
        let expected = cache_file_http_date(file.metadata(), file.birth_time());

        let info = CacheInfo::with_meta(
            &file,
            &UpstreamMetadata {
                etag: None,
                last_modified: None,
            },
        );
        assert_eq!(info.file_etag, None);
        assert_eq!(info.last_modified.time(), expected);
        assert_eq!(info.last_modified.as_ref(), expected.format());

        let raw = "Sun, 06 Nov 1994 08:49:37 +0000";
        let upstream = HttpDate::parse(raw).unwrap();
        let info = CacheInfo::with_meta(
            &file,
            &UpstreamMetadata::from_upstream(Some(ETAG), Some(raw)),
        );
        assert_eq!(info.file_etag.as_deref(), Some(ETAG));
        assert_eq!(info.last_modified.time(), upstream);
        assert_eq!(info.last_modified.as_ref(), raw);
    }

    /// Renewing the freshness window must not change the dates clients see.
    #[test]
    fn the_content_date_ignores_a_moved_mtime() {
        let temp = tempfile::NamedTempFile::new().expect("create temp file");
        let open = || {
            CacheFile::open_read_inline(temp.path())
                .expect("reopen temp file")
                .into_regular(temp.path())
                .expect("regular file")
        };
        let day = Duration::from_hours(24);
        let mtime = SystemTime::now() - day;
        temp.as_file().set_modified(mtime).expect("backdate mtime");
        let cached = open();
        let Some(birth_time) = cached.birth_time() else {
            // The fallback on such a filesystem.
            let info = CacheInfo::with_meta(&cached, &UpstreamMetadata::default());
            assert_eq!(info.last_modified.time(), HttpDate::from(mtime));
            return;
        };

        for mtime in [mtime, SystemTime::now() + day] {
            temp.as_file().set_modified(mtime).expect("move mtime");
            let info = CacheInfo::with_meta(&open(), &UpstreamMetadata::default());
            assert_eq!(info.last_modified.time(), HttpDate::from(birth_time));
            assert!(info.age < 3600, "age {} follows the mtime", info.age);
        }
        assert_eq!(
            cache_file_http_date(cached.metadata(), None),
            HttpDate::from(mtime),
            "without a birth time the mtime dates the content"
        );
    }

    #[cfg(feature = "splice")]
    #[test]
    fn content_end_follows_the_range() {
        let whole = ServeParams::full(SIZE);
        assert_eq!(whole.content_end(), SIZE);

        let ranged = ServeParams::Ranged(
            crate::http_range::parse_content_range("bytes 100-199/1000").expect("valid range"),
        );
        assert_eq!(ranged.content_end(), 200);
    }
}
