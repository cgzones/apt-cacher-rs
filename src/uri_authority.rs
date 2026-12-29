//! Port and userinfo handling shared by request targets, CONNECT and redirects.

use std::num::NonZero;

use http::uri::{Authority, Uri};

use crate::decimal::parse_digits;

/// The default port of the `http` scheme, which names the same resource as
/// no port (RFC 3986 §6.2.3).
pub(crate) const HTTP_DEFAULT_PORT: u16 = 80;

/// The scheme's default when an upstream authority omits the port.
pub(crate) const fn default_port(https: bool) -> u16 {
    if https { 443 } else { HTTP_DEFAULT_PORT }
}

/// Canonical optional port for an upstream URI, before HTTPS upgrade policy.
/// Only HTTP's explicit default is erased; HTTPS and nondefault ports retain
/// their meaning in scheme-cache and connection-pool identities.
pub(crate) fn normalize_http_port(
    port: Option<NonZero<u16>>,
    scheme: Option<&http::uri::Scheme>,
) -> Option<NonZero<u16>> {
    port.filter(|port| scheme != Some(&http::uri::Scheme::HTTP) || port.get() != HTTP_DEFAULT_PORT)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("port must be a decimal number between 1 and 65535")]
pub(crate) struct InvalidPort;

/// Read an optional port without conflating an invalid explicit port with
/// an absent one, as `Authority::port_u16` does. RFC 3986 permits an empty
/// port, which uses the scheme's default just like an absent port. CONNECT
/// callers must additionally require `Some`.
pub(crate) fn port(authority: &Authority) -> Result<Option<NonZero<u16>>, InvalidPort> {
    let host_port = authority
        .as_str()
        .rsplit_once('@')
        .map_or(authority.as_str(), |(_, host_port)| host_port);
    // `host()` includes IPv6 brackets and excludes userinfo. Looking only
    // after that host avoids interpreting an address segment or password
    // as a port.
    let suffix = host_port
        .strip_prefix(authority.host())
        .ok_or(InvalidPort)?;
    if suffix.is_empty() || suffix == ":" {
        return Ok(None);
    }
    let port = suffix.strip_prefix(':').ok_or(InvalidPort)?;
    parse_digits(port).map(Some).ok_or(InvalidPort)
}

/// Drop the userinfo of a request or redirect target, so that it is safe to
/// log once its port is validated, hyper-util's connection pool keys included.
/// Nothing sends it. `None` if the rest is no authority (`[user@]host`), and
/// for `//user@host/`, which `http` parses as a path.
pub(crate) fn without_userinfo(uri: Uri) -> Option<Uri> {
    let Some(authority) = uri.authority() else {
        return (!uri.path().starts_with("//")).then_some(uri);
    };
    let Some((_, host_port)) = authority.as_str().rsplit_once('@') else {
        return Some(uri);
    };
    let authority = Authority::try_from(host_port).ok()?;
    let mut parts = uri.into_parts();
    parts.authority = Some(authority);
    Uri::from_parts(parts).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn userinfo_is_dropped() {
        for (text, expected) in [
            ("http://u:p@h:8080/a@b?c@d", Some("http://h:8080/a@b?c@d")),
            ("http://u@[::1]/", Some("http://[::1]/")),
            ("u:p@h:443", Some("h:443")),
            ("http://h/a@b", Some("http://h/a@b")),
            ("/a@b", Some("/a@b")),
            ("http://h//a", Some("http://h//a")),
            ("http://[u@]h/", None),
            ("//u:p@h/", None),
            ("//u:p#x@h/", None),
        ] {
            let uri = without_userinfo(text.parse().expect("URI syntax"));
            assert_eq!(
                uri.map(|uri| uri.to_string()).as_deref(),
                expected,
                "{text}"
            );
        }
    }

    #[test]
    fn default_port_normalization_preserves_https_and_nondefault_ports() {
        for scheme in [
            None,
            Some(&http::uri::Scheme::HTTP),
            Some(&http::uri::Scheme::HTTPS),
        ] {
            for number in [None, Some(80), Some(443), Some(8080)] {
                let port = number.and_then(NonZero::new);
                let normalized = normalize_http_port(port, scheme);
                let expected = if scheme == Some(&http::uri::Scheme::HTTP) && number == Some(80) {
                    None
                } else {
                    port
                };
                assert_eq!(normalized, expected);
            }
        }
    }

    #[test]
    fn ports_are_validated_after_the_whole_host() {
        for host in [
            "mirror.example",
            "192.0.2.1",
            "[2001:db8::80]",
            "[::ffff:192.0.2.1]",
        ] {
            for (suffix, expected) in [
                ("", Ok(None)),
                (":", Ok(None)),
                (":1", Ok(NonZero::new(1))),
                (":00080", Ok(NonZero::new(80))),
                (":65535", Ok(NonZero::new(u16::MAX))),
                (":0", Err(InvalidPort)),
                (":000", Err(InvalidPort)),
                (":65536", Err(InvalidPort)),
                (":99999999999999999999", Err(InvalidPort)),
                (":nonsense", Err(InvalidPort)),
                (":+80", Err(InvalidPort)),
                (":-1", Err(InvalidPort)),
            ] {
                for userinfo in ["", "user:password@"] {
                    let text = format!("{userinfo}{host}{suffix}");
                    let authority: Authority = text.parse().expect("authority syntax");
                    assert_eq!(port(&authority), expected, "{text}");
                }
            }
        }
    }
}
