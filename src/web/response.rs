//! [`WebResponse`], the backend-neutral response the route handler returns,
//! its per-kind header table and the hyper-side body wrapper that credits
//! `SERVED_WEBUI` on full delivery. `WebResponse` deliberately stays outside
//! `response_head.rs`: the web interface is an origin server, not a proxy.

#[cfg(feature = "hyper")]
use std::{
    pin::Pin,
    task::{Context, Poll},
};

use http::StatusCode;
#[cfg(feature = "hyper")]
use http::{
    HeaderMap, HeaderName, HeaderValue, Response,
    header::{CONNECTION, CONTENT_TYPE, DATE, SERVER},
};
#[cfg(feature = "hyper")]
use http_body::{Body, Frame, SizeHint};
#[cfg(feature = "hyper")]
use http_body_util::{BodyExt as _, Full};

#[cfg(feature = "hyper")]
use crate::{
    build_info::APP_NAME, http_range::format_http_date, metrics, proxy_body::ProxyCacheBody, sticky,
};

/// Content-Security-Policy applied to every HTML page.
///
/// - `script-src 'self'` admits the linked `/app.js` and nothing else: no
///   inline `<script>`, no `on*=` attribute, no `eval`.
/// - `style-src 'self'` admits the linked `/style.css` but blocks any
///   `<style>` block or inline `style="..."` attribute. It does *not* cover
///   CSSOM writes (`el.style.x = ...`), which is why the scripts never make
///   them (`assets.rs` tests for it).
/// - `connect-src 'self'` lets the scripts re-fetch the page they are on.
/// - `require-trusted-types-for 'script'` with `trusted-types 'none'` makes
///   every HTML-parsing DOM sink throw and forbids creating a policy that
///   could reopen one; the scripts build DOM from text only.
/// - `frame-ancestors 'none'` is `X-Frame-Options: DENY` for CSP-aware
///   browsers.
///
/// If a future change wants inline styles or scripts, it has to move them
/// into the asset files or extend the CSP -- silent CSP rejections are easy
/// to miss when only some users have devtools open.
const HTML_CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; \
     img-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; \
     frame-ancestors 'none'; require-trusted-types-for 'script'; trusted-types 'none'";

/// A response from the local web interface. The hyper backend
/// (`into_hyper_response`) and the sendfile backend
/// (`sendfile_conn::write_webui_response`) both derive their headers from
/// it, so clients see the same response from either.
pub(crate) struct WebResponse {
    pub(crate) status: StatusCode,
    pub(crate) body: bytes::Bytes,
    kind: WebResponseKind,
}

enum WebResponseKind {
    /// Dashboard or logs page; served with `no-store` cache and full
    /// security headers.
    Html,
    /// Static asset (CSS/SVG), `nosniff`, cached as `caching` says.
    Static {
        content_type: &'static str,
        caching: Caching,
    },
    /// Machine-readable healthcheck payload; `no-store` like Html, none of
    /// the document-oriented security headers.
    Json,
    Error,
}

/// How long a browser may keep a static asset.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Caching {
    /// Requested under this build's content-hashed URL (`web::assets`):
    /// those bytes never change, so they are kept for good.
    Immutable,
    /// An asset requested without its current hash: served, but revalidated
    /// on every use, so it is never remembered under a URL naming other
    /// bytes.
    Revalidate,
    /// The favicon, whose URL browsers probe without a hash: a day.
    Day,
}

impl WebResponse {
    pub(super) fn html(html: String) -> Self {
        Self {
            status: StatusCode::OK,
            body: bytes::Bytes::from(html),
            kind: WebResponseKind::Html,
        }
    }

    pub(super) fn static_resource(
        content_type: &'static str,
        content: &'static str,
        caching: Caching,
    ) -> Self {
        Self {
            status: StatusCode::OK,
            body: bytes::Bytes::from_static(content.as_bytes()),
            kind: WebResponseKind::Static {
                content_type,
                caching,
            },
        }
    }

    pub(super) fn json(status: StatusCode, body: String) -> Self {
        Self {
            status,
            body: bytes::Bytes::from(body),
            kind: WebResponseKind::Json,
        }
    }

    pub(super) fn not_found(msg: &'static str) -> Self {
        Self {
            status: StatusCode::NOT_FOUND,
            body: bytes::Bytes::from_static(msg.as_bytes()),
            kind: WebResponseKind::Error,
        }
    }

    pub(crate) fn content_type(&self) -> &'static str {
        match self.kind {
            WebResponseKind::Html => "text/html; charset=utf-8",
            WebResponseKind::Static {
                content_type,
                caching: _,
            } => content_type,
            WebResponseKind::Json => "application/json",
            WebResponseKind::Error => "text/plain; charset=utf-8",
        }
    }

    /// Per-kind headers beyond the common Server/Date/Connection/Content-* set.
    pub(crate) fn extra_headers(&self) -> &'static [(&'static str, &'static str)] {
        match self.kind {
            WebResponseKind::Html => &[
                ("Cache-Control", "no-store"),
                ("Content-Security-Policy", HTML_CSP),
                ("X-Content-Type-Options", "nosniff"),
                ("X-Frame-Options", "DENY"),
                ("X-Robots-Tag", "noindex"),
                ("Referrer-Policy", "no-referrer"),
                ("Cross-Origin-Opener-Policy", "same-origin"),
                ("Cross-Origin-Resource-Policy", "same-origin"),
            ],
            WebResponseKind::Static {
                content_type: _,
                caching: Caching::Immutable,
            } => &[
                ("Cache-Control", "public, max-age=31536000, immutable"),
                ("X-Content-Type-Options", "nosniff"),
                ("Cross-Origin-Resource-Policy", "same-origin"),
            ],
            WebResponseKind::Static {
                content_type: _,
                caching: Caching::Revalidate,
            } => &[
                ("Cache-Control", "no-cache"),
                ("X-Content-Type-Options", "nosniff"),
                ("Cross-Origin-Resource-Policy", "same-origin"),
            ],
            WebResponseKind::Static {
                content_type: _,
                caching: Caching::Day,
            } => &[
                ("Cache-Control", "public, max-age=86400"),
                ("X-Content-Type-Options", "nosniff"),
                ("Cross-Origin-Resource-Policy", "same-origin"),
            ],
            WebResponseKind::Json => &[
                ("Cache-Control", "no-store"),
                ("X-Content-Type-Options", "nosniff"),
                ("Cross-Origin-Resource-Policy", "same-origin"),
            ],
            WebResponseKind::Error => &[
                ("X-Content-Type-Options", "nosniff"),
                ("Cross-Origin-Resource-Policy", "same-origin"),
            ],
        }
    }

    #[cfg(feature = "hyper")]
    pub(crate) fn into_hyper_response(self) -> Response<ProxyCacheBody> {
        let extra_headers = self.extra_headers();
        // Sized up front, like `ResponseHead::into_hyper`: an HTML page's 12
        // headers would outgrow an unsized map's 6 slots.
        let mut headers = HeaderMap::with_capacity(4 + extra_headers.len());
        headers.insert(SERVER, HeaderValue::from_static(APP_NAME));
        headers.insert(
            DATE,
            HeaderValue::try_from(&*format_http_date()).expect("HTTP date is valid"),
        );
        headers.insert(CONNECTION, HeaderValue::from_static("keep-alive"));
        headers.insert(CONTENT_TYPE, HeaderValue::from_static(self.content_type()));
        for &(name, value) in extra_headers {
            // The values borrow the static table instead of being copied.
            // The names stay text for the sendfile backend's title-case
            // wire form; a standard one parses to its interned constant,
            // only the three custom ones (`X-Robots-Tag`, `Cross-Origin-*`)
            // get an owned lowercase copy.
            headers.insert(
                HeaderName::from_bytes(name.as_bytes()).expect("header name is valid"),
                HeaderValue::from_static(value),
            );
        }
        let body = WebUiCountedBody {
            inner: Full::new(self.body),
            delivered: sticky::Bool::new(),
        };
        let mut response = Response::new(ProxyCacheBody::new(body.map_err(|never| match never {})));
        *response.status_mut() = self.status;
        *response.headers_mut() = headers;
        response
    }
}

/// `Full<Bytes>` wrapper for hyper-served web-interface responses: credits
/// `SERVED_WEBUI`/`SERVED_TOTAL` in `Drop` only once the body was polled to
/// completion, so a client aborting before the page was written out does not
/// count as served (`SERVED_*` means "fully delivered", see `metrics.rs`).
/// The sendfile path instead bumps after its synchronous write succeeds
/// (`sendfile_conn::serve_webui`).
#[cfg(feature = "hyper")]
struct WebUiCountedBody {
    inner: Full<bytes::Bytes>,
    delivered: sticky::Bool,
}

#[cfg(feature = "hyper")]
impl Drop for WebUiCountedBody {
    fn drop(&mut self) {
        if self.delivered.get() {
            metrics::SERVED_WEBUI.increment();
            metrics::SERVED_TOTAL.increment();
        }
    }
}

#[cfg(feature = "hyper")]
impl Body for WebUiCountedBody {
    type Data = bytes::Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let result = Pin::new(&mut self.inner).poll_frame(cx);
        match &result {
            // hyper stops polling once `is_end_stream()` turns true after the
            // final frame, so a `Ready(None)` poll cannot be relied upon.
            Poll::Ready(Some(Ok(_))) => {
                if self.inner.is_end_stream() {
                    self.delivered.set();
                }
            }
            Poll::Ready(None) => {
                self.delivered.set();
            }
            Poll::Ready(Some(Err(_))) | Poll::Pending => {}
        }
        result
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header<'a>(headers: &'a [(&str, &'a str)], name: &str) -> Option<&'a str> {
        headers.iter().find(|(n, _)| *n == name).map(|(_, v)| *v)
    }

    #[test]
    fn html_kind_headers() {
        let r = WebResponse::html("<p>hi</p>".to_owned());
        assert_eq!(r.status, StatusCode::OK);
        assert_eq!(&r.body[..], b"<p>hi</p>");
        assert_eq!(r.content_type(), "text/html; charset=utf-8");
        assert_eq!(
            r.extra_headers(),
            &[
                ("Cache-Control", "no-store"),
                ("Content-Security-Policy", HTML_CSP),
                ("X-Content-Type-Options", "nosniff"),
                ("X-Frame-Options", "DENY"),
                ("X-Robots-Tag", "noindex"),
                ("Referrer-Policy", "no-referrer"),
                ("Cross-Origin-Opener-Policy", "same-origin"),
                ("Cross-Origin-Resource-Policy", "same-origin"),
            ]
        );
    }

    /// The policy, spelled out: a change to it is a change to this test.
    #[test]
    fn html_csp_is_the_strict_policy() {
        assert_eq!(
            HTML_CSP,
            "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; \
             connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; \
             require-trusted-types-for 'script'; trusted-types 'none'"
        );
    }

    #[test]
    fn static_kind_headers() {
        for (caching, cache_control) in [
            (Caching::Immutable, "public, max-age=31536000, immutable"),
            (Caching::Revalidate, "no-cache"),
            (Caching::Day, "public, max-age=86400"),
        ] {
            let r = WebResponse::static_resource("text/css", "body{}", caching);
            assert_eq!(r.status, StatusCode::OK);
            assert_eq!(&r.body[..], b"body{}");
            assert_eq!(r.content_type(), "text/css");
            assert_eq!(
                r.extra_headers(),
                &[
                    ("Cache-Control", cache_control),
                    ("X-Content-Type-Options", "nosniff"),
                    ("Cross-Origin-Resource-Policy", "same-origin"),
                ]
            );
            assert!(
                header(r.extra_headers(), "Content-Security-Policy").is_none(),
                "assets carry no document CSP"
            );
        }
    }

    #[test]
    fn json_kind_headers() {
        let r = WebResponse::json(StatusCode::SERVICE_UNAVAILABLE, "{}".to_owned());
        assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(&r.body[..], b"{}");
        assert_eq!(r.content_type(), "application/json");
        assert_eq!(
            r.extra_headers(),
            &[
                ("Cache-Control", "no-store"),
                ("X-Content-Type-Options", "nosniff"),
                ("Cross-Origin-Resource-Policy", "same-origin"),
            ]
        );
        assert!(header(r.extra_headers(), "X-Frame-Options").is_none());
    }

    #[test]
    fn error_kind_headers() {
        let r = WebResponse::not_found("nope");
        assert_eq!(r.status, StatusCode::NOT_FOUND);
        assert_eq!(&r.body[..], b"nope");
        assert_eq!(r.content_type(), "text/plain; charset=utf-8");
        assert_eq!(
            r.extra_headers(),
            [
                ("X-Content-Type-Options", "nosniff"),
                ("Cross-Origin-Resource-Policy", "same-origin"),
            ]
        );
    }

    #[cfg(feature = "hyper")]
    mod counted_body {
        use std::task::{Context, Waker};

        use super::super::*;

        fn body(bytes: &'static [u8]) -> WebUiCountedBody {
            WebUiCountedBody {
                inner: Full::new(bytes::Bytes::from_static(bytes)),
                delivered: sticky::Bool::new(),
            }
        }

        fn served() -> (u64, u64) {
            (metrics::SERVED_WEBUI.get(), metrics::SERVED_TOTAL.get())
        }

        fn delta(before: (u64, u64)) -> (u64, u64) {
            let after = served();
            (after.0 - before.0, after.1 - before.1)
        }

        /// `Full` never returns `Pending`, so no runtime is needed.
        #[test]
        fn credits_once_polled_to_end() {
            let before = served();
            let mut body = body(b"page");
            let mut cx = Context::from_waker(Waker::noop());

            assert!(!body.is_end_stream());
            let polled = Pin::new(&mut body).poll_frame(&mut cx);
            assert!(
                matches!(polled, Poll::Ready(Some(Ok(_)))),
                "Full yields its one data frame on the first poll"
            );
            let Poll::Ready(Some(Ok(frame))) = polled else {
                return;
            };
            assert_eq!(&frame.into_data().expect("data frame")[..], b"page");
            assert!(body.is_end_stream());
            assert_eq!(delta(before), (0, 0), "credited in Drop, not on poll");

            drop(body);
            assert_eq!(delta(before), (1, 1));
        }

        #[test]
        fn empty_body_credits_on_the_terminal_poll() {
            let before = served();
            let mut body = body(b"");
            let mut cx = Context::from_waker(Waker::noop());

            assert!(matches!(
                Pin::new(&mut body).poll_frame(&mut cx),
                Poll::Ready(None)
            ));
            drop(body);
            assert_eq!(delta(before), (1, 1));
        }

        #[test]
        fn dropped_unpolled_is_not_credited() {
            let before = served();
            let body = body(b"page");
            assert_eq!(body.size_hint().exact(), Some(4));
            drop(body);
            assert_eq!(delta(before), (0, 0));
        }
    }
}
