use std::{
    borrow::Cow,
    sync::{Arc, atomic::AtomicBool},
};

use crate::{http_range::HttpDate, xattr_helpers::XattrValue};

/// A validated upstream `Last-Modified` value, persisted on a cached file as
/// `user.apt_cacher_rs.last_modified`. Keeps the origin's spelling for the
/// response header (RFC 9110 §10.2.2: forward the origin's value) next to
/// its parsed [`HttpDate`], so consumers never re-parse.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct LastModified {
    raw: Arc<str>,
    time: HttpDate,
}

impl LastModified {
    pub(crate) fn from_date(time: HttpDate) -> Self {
        Self {
            raw: Arc::from(&*time.format_inline()),
            time,
        }
    }

    pub(crate) const fn time(&self) -> HttpDate {
        self.time
    }

    /// The date of a value [`XattrValue::parse`] would accept. The RFC 2822
    /// grammar also admits folding, control bytes in comments and a
    /// quoted-pair LF; the kept text is sent as a header verbatim, so only
    /// visible ASCII and spaces pass.
    #[must_use]
    pub(crate) fn date_of(raw: &str) -> Option<HttpDate> {
        if !raw.bytes().all(|b| b == b' ' || b.is_ascii_graphic()) {
            return None;
        }
        HttpDate::parse(raw)
    }
}

impl AsRef<str> for LastModified {
    fn as_ref(&self) -> &str {
        &self.raw
    }
}

impl std::fmt::Display for LastModified {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.raw.fmt(f)
    }
}

impl XattrValue for LastModified {
    const KEY: &'static str = "user.apt_cacher_rs.last_modified";
    const LABEL: &'static str = "Last-Modified";
    const WRITE_FAILURE_CONSEQUENCE: &'static str =
        "the value will not survive a restart and this file cannot be revalidated by date";

    fn discard_gate() -> &'static AtomicBool {
        static GATE: AtomicBool = AtomicBool::new(false);
        &GATE
    }

    fn parse(raw: &str) -> Option<Self> {
        Self::date_of(raw).map(|time| Self {
            raw: Arc::from(raw),
            time,
        })
    }

    fn render(&self) -> Cow<'_, str> {
        let Self { raw, time: _ } = self;
        Cow::Borrowed(raw)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn last_modified_parse_and_render() {
        let value = "Tue, 21 Mar 2361 19:15:09 +0000";
        let parsed = LastModified::parse(value).expect("accepted HTTP-date");
        assert_eq!(parsed.render(), value);
        assert_eq!(parsed.as_ref(), value);
        assert_eq!(parsed.time(), HttpDate::from_secs(12_345_678_909));
        assert_eq!(parsed.time().format(), "Tue, 21 Mar 2361 19:15:09 GMT");
        assert!(LastModified::parse("garbage").is_none());
        assert!(LastModified::parse("").is_none());
    }

    #[test]
    fn last_modified_scrubs_malformed_and_round_trips() {
        use crate::xattr_helpers::tests::assert_scrubs_malformed_and_round_trips;

        let valid = LastModified::parse("Thu, 01 Jan 1970 00:00:00 GMT").expect("valid date");
        assert_scrubs_malformed_and_round_trips(b"garbage", &valid);
        assert_scrubs_malformed_and_round_trips(b"Thu, 32 Jan 1970 00:00:00 GMT", &valid);
        assert_scrubs_malformed_and_round_trips(b"Sun, 06 Nov 1994 08:49:37\r\n GMT", &valid);
    }

    /// RFC 2822 folding, a quoted-pair LF and control bytes in comments
    /// parse as dates, but the kept text becomes a response header.
    #[test]
    fn last_modified_rejects_what_no_header_line_can_carry() {
        for value in [
            "Sun, 06 Nov 1994 08:49:37\r\n GMT",
            "Sun, 06 Nov 1994 08:49:37 (\\\nX-Injected: 1\n) GMT",
            "Sun, 06 Nov 1994 08:49:37 (\u{1}) GMT",
            "Sun,\t06 Nov 1994 08:49:37 GMT",
        ] {
            assert!(HttpDate::parse(value).is_some(), "{value:?} is a date");
            assert!(LastModified::parse(value).is_none(), "{value:?} is kept");
        }
        assert!(LastModified::parse("Sun, 06 Nov 1994 08:49:37 GMT").is_some());
        assert!(LastModified::parse("Sun, 06 Nov 1994 08:49:37 (comment) GMT").is_some());
    }
}
