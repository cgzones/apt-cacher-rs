//! Redirects for cached downloads and cleanup index fetches. Each GET,
//! including a fresh GET after a failed resume, may follow one hop with the
//! same request conditions. A passthrough always relays the first response.

use std::num::NonZero;

use http::{StatusCode, Uri, uri::PathAndQuery};
use tracing::debug;

use crate::{
    Scheme,
    cache_layout::ConnectionDetails,
    config::WireHost,
    global_config,
    permitted_host_cache::{HostReject, permitted_host, permitted_port},
    scheme_cache::{self, SchemeKeyRef},
    uri_authority, warn_once_or_info,
};

/// The Location and the request that elicited it. Use the actual connection
/// after scheme selection and any earlier redirect, even on a resume retry.
pub(crate) struct Redirect<'a> {
    pub(crate) location: Option<&'a str>,
    pub(crate) scheme: Scheme,
    pub(crate) endpoint: SchemeKeyRef<'a>,
    pub(crate) path: &'a str,
}

/// A permitted upstream destination. It never changes the cache key.
pub(crate) struct RedirectTarget {
    pub(crate) scheme: Scheme,
    pub(crate) host: WireHost,
    pub(crate) port: Option<NonZero<u16>>,
    pub(crate) path: PathAndQuery,
}

impl RedirectTarget {
    /// An HTTP Location can upgrade straight back to the HTTPS resource
    /// that answered. Compare ports using that connection's scheme, so an
    /// omitted port and an explicit default are equivalent.
    fn repeats(&self, from: &Redirect<'_>) -> bool {
        if self.host.as_str() != from.endpoint.host || self.path.as_str() != from.path {
            return false;
        }
        let endpoint = SchemeKeyRef {
            host: self.host.as_str(),
            port: self.port.map(NonZero::get),
        };
        let default = uri_authority::default_port(from.scheme == Scheme::Https);
        if endpoint.port.unwrap_or(default) != from.endpoint.port.unwrap_or(default) {
            return false;
        }
        match (from.scheme, self.scheme) {
            (Scheme::Http, Scheme::Https) => false,
            (Scheme::Https, Scheme::Http) => {
                // An undecided Auto probe also starts with HTTPS.
                scheme_cache::resolve(endpoint, global_config()).fixed_scheme()
                    != Some(Scheme::Http)
            }
            _ => true,
        }
    }

    #[cfg(feature = "hyper")]
    pub(crate) fn into_uri(self) -> Uri {
        Uri::builder()
            .scheme(http::uri::Scheme::from(self.scheme))
            .authority(self.host.format_authority(self.port).into_owned())
            .path_and_query(self.path)
            .build()
            .expect("validated redirect target")
    }
}

/// Consult only on the first response. Extracting the Location and endpoint
/// is unnecessary for the common case of a successful upstream response.
pub(crate) fn redirect_target<'a>(
    status: StatusCode,
    details: &ConnectionDetails,
    redirect: impl FnOnce() -> Redirect<'a>,
) -> Option<RedirectTarget> {
    if !matches!(
        status,
        StatusCode::MOVED_PERMANENTLY
            | StatusCode::FOUND
            | StatusCode::TEMPORARY_REDIRECT
            | StatusCode::PERMANENT_REDIRECT
    ) {
        return None;
    }

    let from = redirect();
    let mirror = &details.mirror;
    let file = &details.cache_name;
    // A malformed Location can contain credentials even outside the parsed
    // authority. Never log the raw header.
    let Some(uri) = from
        .location
        .and_then(|location| location.parse::<Uri>().ok())
        .and_then(uri_authority::without_userinfo)
    else {
        warn_once_or_info!(
            "Upstream {mirror} answered {status} for {file} without a usable Location header"
        );
        return None;
    };
    let Some(uri_scheme) = uri.scheme() else {
        warn_once_or_info!(
            "Upstream {mirror} sent {status} for {file} with a relative Location, skipping the redirect"
        );
        return None;
    };
    let Some(scheme) = Scheme::from_uri_scheme(uri_scheme) else {
        debug!("Ignoring {status} redirect to non-HTTP scheme `{uri_scheme}`");
        return None;
    };
    let authority = uri.authority()?;
    let port = match uri_authority::port(authority) {
        Ok(port) => port,
        Err(err) => {
            warn_once_or_info!(
                "Upstream {mirror} sent an invalid redirect port ({err}) on {status} for {file}"
            );
            return None;
        }
    };
    let host = match permitted_host(authority.host()) {
        Ok(host) => host,
        Err(HostReject::Forbidden) => {
            debug!("Ignoring {status} redirect to `{authority}` outside allowed_mirrors");
            return None;
        }
        Err(HostReject::Unsupported(err)) => {
            warn_once_or_info!(
                "Upstream {mirror} sent {status} for {file} with an invalid redirect host `{}` ({err})",
                authority.host().escape_debug()
            );
            return None;
        }
    };
    if !permitted_port(port, scheme == Scheme::Https) {
        debug!("Ignoring {status} redirect to `{authority}` outside allowed_mirror_ports");
        return None;
    }

    let target = RedirectTarget {
        scheme,
        host,
        port: uri_authority::normalize_http_port(port, uri.scheme()),
        path: redirect_path(uri)?,
    };
    if target.repeats(&from) {
        debug!("Ignoring {status} redirect from {mirror} to the same resource");
        return None;
    }

    debug!(
        "Following {status} redirect from {mirror} for {file} to {scheme}://{}",
        target.host.format_authority(target.port)
    );
    Some(target)
}

/// Origin form needs a leading slash even when the absolute URI specifies
/// only a query (RFC 9112 section 3.2.1).
fn redirect_path(uri: Uri) -> Option<PathAndQuery> {
    let path = uri.into_parts().path_and_query?;
    if path.as_str().starts_with('?') {
        format!("/{}", path.as_str()).parse().ok()
    } else {
        Some(path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        config::{Config, ConfigDomainName},
        test_support::{connection_details, install_config},
    };

    fn allow_mirrors() {
        let mut config = Config::default();
        config.allowed_mirrors = ["mirror.example", "192.0.2.1", "[::1]"]
            .map(|host| ConfigDomainName::new(host).unwrap())
            .into();
        install_config(config);
    }

    fn target(status: u16, location: Option<&str>, scheme: Scheme) -> Option<RedirectTarget> {
        redirect_target(
            StatusCode::from_u16(status).unwrap(),
            &connection_details("package.deb"),
            || Redirect {
                location,
                scheme,
                endpoint: SchemeKeyRef {
                    host: "mirror.example",
                    port: None,
                },
                path: "/package.deb?version=1",
            },
        )
    }

    #[test]
    fn only_selected_statuses_with_an_allowed_absolute_location_redirect() {
        allow_mirrors();
        for code in 300..400 {
            let location = Some("https://mirror.example/other");
            assert_eq!(
                target(code, location, Scheme::Http).is_some(),
                matches!(code, 301 | 302 | 307 | 308),
                "{code}"
            );
        }
        assert!(target(302, None, Scheme::Http).is_none());
        for location in [
            "/other",
            "//mirror.example/other",
            "ftp://mirror.example/other",
            "http://other.example/other",
            "http://mirror.example:8080/other",
            "http://mirror.example/a b",
        ] {
            assert!(
                target(302, Some(location), Scheme::Http).is_none(),
                "{location}"
            );
        }
    }

    #[test]
    fn explicit_ports_must_be_valid_and_canonicalized_before_dispatch() {
        allow_mirrors();
        for host in ["mirror.example", "192.0.2.1", "[::1]"] {
            for port in ["0", "65536", "nonsense", "+80"] {
                let location = format!("http://{host}:{port}/package.deb");
                assert!(
                    target(302, Some(&location), Scheme::Http).is_none(),
                    "{location}"
                );
            }
        }
        let location = "http://name:password@[0:0::1]:00080/package.deb";
        let target = target(302, Some(location), Scheme::Http).unwrap();
        assert_eq!(target.host.as_str(), "::1");
        assert_eq!(target.port, None);
        #[cfg(feature = "hyper")]
        assert_eq!(target.into_uri(), "http://[::1]/package.deb");
    }

    #[test]
    fn self_redirects_compare_effective_port_scheme_and_query() {
        allow_mirrors();
        for (scheme, port) in [(Scheme::Http, 80), (Scheme::Https, 443)] {
            let same = format!("{scheme}://MIRROR.EXAMPLE:{port}/package.deb?version=1");
            assert!(target(302, Some(&same), scheme).is_none());
            let other = format!("{scheme}://mirror.example/package.deb?version=2");
            assert!(target(302, Some(&other), scheme).is_some());
        }
        let https = Some("https://mirror.example:80/package.deb?version=1");
        for scheme in [Scheme::Http, Scheme::Https] {
            let target = target(302, https, scheme).unwrap();
            assert_eq!(target.scheme, Scheme::Https);
            assert_eq!(target.port, NonZero::new(80));
        }
    }

    #[test]
    fn a_redirect_to_http_depends_on_the_targets_upgrade_policy() {
        allow_mirrors();
        let http = Some("http://mirror.example:80/package.deb?version=1");
        // Auto upgrades this target to the answering endpoint on port 443.
        assert!(target(302, http, Scheme::Https).is_none());
        let key = SchemeKeyRef {
            host: "mirror.example",
            port: None,
        };
        assert!(scheme_cache::record_success(key, Scheme::Http));
        // The remembered fallback would really send the next GET to port 80.
        assert!(target(302, http, Scheme::Https).is_some());
    }

    #[test]
    fn redirect_target_has_a_path_and_preserves_the_query() {
        for (location, expected) in [
            ("http://mirror", "/"),
            ("http://mirror?file=a%2Fb&v=1", "/?file=a%2Fb&v=1"),
            ("https://mirror:8443/?", "/?"),
            ("https://mirror/apt/pkg.deb?sig=a+b", "/apt/pkg.deb?sig=a+b"),
        ] {
            let path = redirect_path(location.parse().unwrap()).unwrap();
            assert_eq!(path.as_str(), expected);
        }
    }
}
