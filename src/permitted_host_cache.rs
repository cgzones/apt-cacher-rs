use std::{num::NonZero, sync::LazyLock};

use hashbrown::HashMap;
use http::StatusCode;

use crate::{
    client_info::ClientInfo,
    client_trouble::{self, Trouble},
    config::{ClientHost, Config, ConfigDomainName, DomainName, HostError},
    global_config,
    mem_usage::Footprint,
    metrics,
    uri_authority::HTTP_DEFAULT_PORT,
    warn_once_or_info,
};

#[must_use]
fn host_allowed(config: &Config, host: &DomainName) -> bool {
    config
        .allowed_mirrors
        .iter()
        .any(|allowed| allowed.permits(host))
}

/// Whether the allow-lists in `config` still permit a mirror the daemon
/// contacts on its own -- the scheme-cache warm-up, cleanup's index fetches
/// -- whose `host` and `port` (`None`: the `http` default) come from the
/// database, not a request: a row outlives the operator's removal of its
/// host or port by up to its retention.
#[must_use]
pub(crate) fn mirror_permitted(
    config: &Config,
    host: &DomainName,
    port: Option<NonZero<u16>>,
) -> bool {
    host_allowed(config, host) && port_permitted(&config.allowed_mirror_ports, port, false)
}

/// Whether the allow-lists in `config` still let a request reach the cache
/// of the database mirror `host` (canonical, so an alias group's main host)
/// on `port`: [`mirror_permitted`] for `host` itself, or for an alias of a
/// plain group whose main `host` is. A client naming such an alias is
/// fetched from the alias but cached under `host`, which `allowed_mirrors`
/// need not list. A remap's aliases add nothing: their requests dial the
/// main host, which the configuration must permit.
///
/// For a pass over cached files that contacts no mirror (the startup
/// digest registration); one that dials `host` keeps [`mirror_permitted`].
#[must_use]
pub(crate) fn cache_permitted(
    config: &Config,
    host: &DomainName,
    port: Option<NonZero<u16>>,
) -> bool {
    mirror_permitted(config, host, port)
        || config
            .aliases
            .iter()
            .filter(|group| !group.remap && group.main.as_str() == host.as_str())
            .flat_map(|group| &group.aliases)
            .any(|alias| mirror_permitted(config, alias, port))
}

/// The canonical hosts whose data the operator vouched for by name: every
/// exact (non-wildcard) `allowed_mirrors` entry, and the main host of each
/// alias group one of whose aliases is such an entry, since requests naming
/// the alias are cached under the main host. Compared with a mirror's host
/// as [`ConfigDomainName::permits`] compares an exact entry.
#[must_use]
pub(crate) fn configured_mirror_hosts(config: &Config) -> Vec<DomainName> {
    let exact = || {
        config
            .allowed_mirrors
            .iter()
            .filter_map(ConfigDomainName::host)
    };
    let mut hosts: Vec<DomainName> = exact().cloned().collect();
    for group in &config.aliases {
        if !hosts.contains(&*group.main)
            && group
                .aliases
                .iter()
                .any(|alias| exact().any(|h| h == &**alias))
        {
            hosts.push((*group.main).clone());
        }
    }
    hosts
}

/// Soft cap on the [`PermittedHostCache`] entry count.  Realistic apt
/// traffic uses a handful of mirrors so this almost never trips; the
/// cap exists purely to bound memory under attacker-driven random
/// `Host:` spam.
pub(crate) const PERMITTED_HOST_CACHE_MAX_ENTRIES: usize = 256;

/// Reason [`permitted_host`] rejected a host; cached so repeat-spam of the
/// same bad host doesn't re-validate or re-scan `allowed_mirrors`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HostReject {
    /// Failed `ClientHost::new` — a malformed host, and why.
    Unsupported(HostError),
    /// Validated, but not permitted by `allowed_mirrors`.
    Forbidden,
}

/// Caches the validation + allow-list check result per raw host string.
#[derive(Default)]
struct PermittedHostCache {
    entries: parking_lot::RwLock<HashMap<Box<str>, Result<ClientHost, HostReject>>>,
}

impl PermittedHostCache {
    fn lookup(&self, host: &str) -> Option<Result<ClientHost, HostReject>> {
        self.entries.read().get(host).cloned()
    }

    fn insert(&self, host: Box<str>, result: Result<ClientHost, HostReject>) {
        let mut map = self.entries.write();
        if map.len() >= PERMITTED_HOST_CACHE_MAX_ENTRIES && !map.contains_key(host.as_ref()) {
            // Best-effort cap — clear and start over rather than implement
            // proper LRU.  Realistic workloads never hit this; under attack
            // the worst case is "we re-validate everything every N entries"
            // which still beats per-request validation.
            map.clear();
        }
        map.insert(host, result);
    }
}

static PERMITTED_HOST_CACHE: LazyLock<PermittedHostCache> =
    LazyLock::new(PermittedHostCache::default);

/// Hosts cached and the heap they take: the table, each raw host text and
/// each admitted host's canonical text.
pub(crate) fn footprint() -> Footprint {
    let entries = PERMITTED_HOST_CACHE.entries.read();
    let text: usize = entries
        .iter()
        .map(|(raw, result)| {
            raw.len()
                + match result {
                    Ok(host) => host.as_str().len(),
                    Err(HostReject::Unsupported(_) | HostReject::Forbidden) => 0,
                }
        })
        .sum();
    Footprint {
        entries: entries.len(),
        bytes: entries.allocation_size() + text,
    }
}

/// Validate a raw host (an authority's `host()`, brackets and all) and
/// check it against `allowed_mirrors`, through the cache: the raw spelling
/// is the key, `ClientHost::new` folds it to the canonical host (a
/// bracketed IPv6 authority to its bare address, a DNS name to lowercase).
///
/// The one gate for every host the proxy may fetch from: a request's own
/// ([`authorize_cache_access`]) and a redirect `Location`'s, so a redirect
/// to `[2001:db8::1]` or to `DEB.debian.org` is judged as the canonical
/// host it names. Nothing is logged or counted here: each caller words its
/// own refusal.
pub(crate) fn permitted_host(raw_host: &str) -> Result<ClientHost, HostReject> {
    if let Some(cached) = PERMITTED_HOST_CACHE.lookup(raw_host) {
        return cached;
    }

    // Every outcome is cached, rejections included.
    let result = match ClientHost::new(raw_host) {
        Ok(c) if host_allowed(global_config(), &c) => Ok(c),
        Ok(_) => Err(HostReject::Forbidden),
        Err(err) => Err(HostReject::Unsupported(err)),
    };
    PERMITTED_HOST_CACHE.insert(raw_host.into(), result.clone());
    result
}

/// Whether `allowed_mirror_ports` permits `port` (`None`: the scheme's
/// default, 443 for `https` and 80 otherwise). The gate for every port the
/// proxy fetches from, like [`permitted_host`] for hosts: a request's own
/// ([`authorize_cache_access`]), a redirect `Location`'s, and the mirrors
/// the daemon contacts on its own.
#[must_use]
pub(crate) fn permitted_port(port: Option<NonZero<u16>>, https: bool) -> bool {
    port_permitted(&global_config().allowed_mirror_ports, port, https)
}

/// [`permitted_port`] against an explicit (sorted) list.
#[must_use]
pub(crate) fn port_permitted(
    allowed: &[NonZero<u16>],
    port: Option<NonZero<u16>>,
    https: bool,
) -> bool {
    let port = port.map_or(if https { 443 } else { HTTP_DEFAULT_PORT }, NonZero::get);
    allowed.is_empty() || allowed.binary_search_by_key(&port, |p| p.get()).is_ok()
}

/// The mirror allowlists for an absolute-form `GET` whose client already
/// passed `allowed_proxy_clients` (`request_dispatch::preflight_target`).
/// `requested_port` is the request target's (`None` for the `http`
/// default), checked after the host.
pub(crate) fn authorize_cache_access(
    client: &ClientInfo,
    requested_host: &str,
    requested_port: Option<NonZero<u16>>,
) -> Result<ClientHost, (StatusCode, &'static str)> {
    let config = global_config();

    let host = finalize_host_result(permitted_host(requested_host), requested_host, client)?;

    if !port_permitted(&config.allowed_mirror_ports, requested_port, false) {
        let port = requested_port.map_or(HTTP_DEFAULT_PORT, NonZero::get);
        warn_once_or_info!(
            "Unauthorized port {port} of host `{}`: not permitted by `allowed_mirror_ports`; rejecting with 403",
            requested_host.escape_debug()
        );
        metrics::AUTHZ_REJECTED_MIRROR.increment();
        client_trouble::record(client, Trouble::MirrorRefused);
        return Err((StatusCode::FORBIDDEN, "Unauthorized port"));
    }

    Ok(host)
}

fn finalize_host_result(
    result: Result<ClientHost, HostReject>,
    raw_host: &str,
    client: &ClientInfo,
) -> Result<ClientHost, (StatusCode, &'static str)> {
    match result {
        Ok(d) => Ok(d),
        Err(HostReject::Unsupported(err)) => {
            warn_once_or_info!(
                "Unsupported host `{}` ({err}); rejecting with 400",
                raw_host.escape_debug()
            );
            Err((StatusCode::BAD_REQUEST, "Unsupported host"))
        }
        Err(HostReject::Forbidden) => {
            warn_once_or_info!(
                "Unauthorized host `{}`: not permitted by `allowed_mirrors`; rejecting with 403",
                raw_host.escape_debug()
            );
            metrics::AUTHZ_REJECTED_MIRROR.increment();
            client_trouble::record(client, Trouble::MirrorRefused);
            Err((StatusCode::FORBIDDEN, "Unauthorized host"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_database_mirror_needs_both_its_host_and_its_port_permitted() {
        let mut config = Config::default();
        config.allowed_mirrors = vec![ConfigDomainName::new("deb.debian.org").expect("valid host")];
        config.allowed_mirror_ports = vec![NonZero::new(80).unwrap(), NonZero::new(443).unwrap()];
        let host = |name: &str| DomainName::new(name).expect("valid host");
        assert!(mirror_permitted(&config, &host("deb.debian.org"), None));
        assert!(mirror_permitted(
            &config,
            &host("deb.debian.org"),
            NonZero::new(443)
        ));
        assert!(!mirror_permitted(
            &config,
            &host("deb.debian.org"),
            NonZero::new(8080)
        ));
        assert!(!mirror_permitted(&config, &host("evil.example"), None));
    }

    #[test]
    fn a_cache_is_reachable_through_a_permitted_plain_alias_only() {
        use crate::config::{Alias, ClientHost, ConfigDomainName};

        let client = |name: &str| ClientHost::new(name).expect("valid host");
        let group = |main: &str, alias: &str, remap: bool| Alias {
            main: client(main).into_cache_host(),
            aliases: vec![client(alias)],
            remap,
        };
        let mut config = Config::default();
        config.allowed_mirrors = ["member.test", "remapped.test", "direct.test"]
            .into_iter()
            .map(|name| ConfigDomainName::new(name).expect("valid host"))
            .collect();
        config.allowed_mirror_ports = vec![NonZero::new(80).unwrap()];
        config.aliases = vec![
            group("common.test", "member.test", false),
            group("direct.test", "other.test", false),
            // Validation refuses a remap whose main host is not permitted;
            // its aliases alone would not reach the cache anyway.
            group("remap-main.test", "remapped.test", true),
        ];
        let host = |name: &str| DomainName::new(name).expect("valid host");
        for (main, expected) in [
            ("common.test", true),
            ("direct.test", true),
            ("remap-main.test", false),
            ("unrelated.test", false),
        ] {
            assert_eq!(
                cache_permitted(&config, &host(main), None),
                expected,
                "{main}"
            );
            assert!(
                !cache_permitted(&config, &host(main), NonZero::new(8080)),
                "{main}: the port must be permitted too"
            );
        }
        assert!(!mirror_permitted(&config, &host("common.test"), None));
    }

    #[test]
    fn configured_hosts_are_exact_entries_and_the_groups_they_alias() {
        use crate::config::{Alias, ClientHost};

        let client = |name: &str| ClientHost::new(name).expect("valid host");
        let group = |main: &str, alias: &str, remap: bool| Alias {
            main: client(main).into_cache_host(),
            aliases: vec![client(alias)],
            remap,
        };
        let mut config = Config::default();
        config.allowed_mirrors = ["*.wild.test", "Exact.test", "2001:DB8::1", "member.test"]
            .into_iter()
            .map(|name| ConfigDomainName::new(name).expect("valid host"))
            .collect();
        config.aliases = vec![
            group("common.test", "member.test", false),
            group("remap-main.wild.test", "member.test", true),
            group("unlisted.wild.test", "other.wild.test", false),
        ];
        let configured = configured_mirror_hosts(&config);
        let hosts: Vec<&str> = configured.iter().map(DomainName::as_str).collect();
        assert_eq!(
            hosts,
            [
                "exact.test",
                "2001:db8::1",
                "member.test",
                "common.test",
                "remap-main.wild.test"
            ]
        );
    }

    #[test]
    fn a_port_is_judged_with_its_schemes_default() {
        let allowed = [NonZero::new(80).unwrap(), NonZero::new(443).unwrap()];
        for (port, https, expected) in [
            (None, false, true),
            (None, true, true),
            (NonZero::new(443), false, true),
            (NonZero::new(80), true, true),
            (NonZero::new(8080), false, false),
            (NonZero::new(9200), true, false),
        ] {
            assert_eq!(
                port_permitted(&allowed, port, https),
                expected,
                "{port:?} https={https}"
            );
        }
        assert!(!port_permitted(&[NonZero::new(8080).unwrap()], None, false));
        assert!(!port_permitted(&[NonZero::new(80).unwrap()], None, true));
        assert!(
            port_permitted(&[], NonZero::new(9200), false),
            "empty permits every port"
        );
    }

    #[test]
    fn entry_cap_clears_only_for_a_new_key() {
        let cache = PermittedHostCache::default();
        for i in 0..PERMITTED_HOST_CACHE_MAX_ENTRIES {
            cache.insert(format!("h{i}.invalid").into(), Err(HostReject::Forbidden));
        }
        assert_eq!(cache.entries.read().len(), PERMITTED_HOST_CACHE_MAX_ENTRIES);

        cache.insert(
            "h0.invalid".into(),
            Err(HostReject::Unsupported(HostError::Invalid)),
        );
        assert_eq!(cache.entries.read().len(), PERMITTED_HOST_CACHE_MAX_ENTRIES);
        assert_eq!(
            cache.lookup("h0.invalid"),
            Some(Err(HostReject::Unsupported(HostError::Invalid))),
            "an existing key is overwritten in place"
        );

        cache.insert("overflow.invalid".into(), Err(HostReject::Forbidden));
        assert_eq!(cache.entries.read().len(), 1, "cap clears and starts over");
        assert!(cache.lookup("h0.invalid").is_none());
        assert_eq!(
            cache.lookup("overflow.invalid"),
            Some(Err(HostReject::Forbidden))
        );
    }
}
