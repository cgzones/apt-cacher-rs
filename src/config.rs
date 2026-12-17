//! Daemon configuration: TOML parsing, defaults, CLI overrides and
//! `validate()`.
//!
//! Adding an option: the serde field (struct-level `#[serde(default)]`
//! supplies missing keys from `Config::default()`, so only a
//! `deserialize_with` is ever needed on the field) + its value in the
//! `impl Default for Config` block + a `validate()` warning when it has no
//! effect + a commented entry in `debian/apt-cacher-rs.conf`. The man page
//! and README document CLI flags only.
//!
//! "Set but has no effect" warnings must test `self.is_set("key")` (the
//! key's structural presence in the TOML document), never compare the value
//! against its default: an operator who writes the default value explicitly
//! still gets the warning.
//!
//! Removing an option: its key goes into [`REMOVED_OPTIONS`] instead of
//! vanishing, so `deny_unknown_fields` does not turn an old configuration
//! file into a startup failure; `validate()` warns that it is ignored.
//!
//! A CLI flag that *overrides* a config field instead: a `Cli` field in
//! `main.rs` + a `Config::load` parameter applied on top of the parsed TOML
//! **before** `validate()` + man page + README, and no
//! `debian/apt-cacher-rs.conf` entry. Fallible flag values parse via
//! `FromStr<Err = String>` on a type in this module (see `BindOverride`);
//! infallible ones via `From<String>` (see `LogDestination`).

use crate::log_value::LogPathExt as _;
use std::{
    borrow::Cow,
    cmp::Ordering,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    num::NonZero,
    path::{Path, PathBuf},
    str::FromStr,
    time::Duration,
};

use hashbrown::HashSet;
use http::StatusCode;
use ipnet::IpNet;
use ref_cast::{RefCastCustom, ref_cast_custom};
use serde::{Deserialize, Deserializer};
use tracing::level_filters::LevelFilter;

use crate::cache_quota::QUOTA_BLOCK_SIZE;
use crate::client_counter;
use crate::fd_usage;
use crate::humanfmt::HumanFmt;
use crate::limits::VOLATILE_UNKNOWN_CONTENT_LENGTH_UPPER;
use crate::nonzero;
use crate::permitted_host_cache::port_permitted;

/// `Display` renders this error only; the underlying cause hangs off
/// [`std::error::Error::source`], so log it via [`crate::error::ErrorReport`].
#[derive(Debug, thiserror::Error)]
pub(crate) enum ConfigError {
    #[error("Failed to read file {}", path.log_path())]
    Read {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("Failed to parse configuration")]
    Parse(#[source] toml::de::Error),
    /// A cross-field validation rule rejected the configuration.
    #[error("{0}")]
    Invalid(String),
}

macro_rules! invalid {
    ($($arg:tt)*) => {
        return Err(ConfigError::Invalid(format!($($arg)*)))
    };
}

pub(crate) const DEFAULT_CONFIGURATION_PATH: &str = "/etc/apt-cacher-rs/apt-cacher-rs.conf";

/// Top-level keys of options that no longer exist. [`Config::from_toml`]
/// drops them before deserializing (whatever their value), and `validate()`
/// warns about each one set.
///
/// - `mmap_threshold`: the memory-mapped serve path was removed, because a
///   mapped cache file truncated behind the daemon's back (or a media error)
///   raises `SIGBUS` and kills the whole process.
const REMOVED_OPTIONS: &[&str] = &["mmap_threshold"];

/// Default of [`Config::rate_check_timeframe`]; a named const (not a field of
/// `Config::default()`) because `ringbuffer.rs` pins its inline capacity to it
/// in a `static_assert!`.
pub(crate) const DEFAULT_RATE_CHECK_TIMEFRAME: NonZero<usize> = nonzero!(30);

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
pub(crate) enum HttpsUpgradeMode {
    /// Try HTTPS first, fall back to HTTP. A rejected certificate falls back
    /// too, unless HTTPS to the host verified before in this process (trust
    /// on first use, `scheme_cache::https_verified_before`): then it is
    /// terminal.
    Auto,
    /// HTTPS only; a rejected certificate is terminal.
    Always,
    /// Plain HTTP only.
    Never,
}

/// Why a host string is no [`DomainName`] (or no [`ConfigDomainName`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub(crate) enum HostError {
    /// Neither a DNS name nor an IP address (nor, in the configuration, a
    /// `*.` wildcard).
    #[error("not a valid DNS name or IP address")]
    Invalid,
    /// An IPv6 address with a zone identifier (`fe80::1%eth0`, in a URI
    /// `[fe80::1%25eth0]`). A zone names an interface of the host that
    /// reads it, so it cannot name a mirror every client shares.
    #[error("IPv6 zone identifiers are not supported")]
    ZoneId,
    /// A host followed by a port (`[2001:db8::1]:8080`, `example.org:80`),
    /// where only a host belongs.
    #[error("a host must not carry a port")]
    Port,
    /// A DNS name whose last label is numeric (`1.2.3`, `0x7f.1`,
    /// `2130706433`): resolvers read it as an IPv4 address, so it would be
    /// a second name for an address host.
    #[error("a DNS name must not end in a numeric label")]
    NumericName,
}

#[derive(Debug, PartialEq, Eq)]
enum ConfigDomainNameInner {
    Exact(DomainName),
    /// The suffix after `*`, including its leading dot, lowercase.
    Wildcard(String),
}

/// An allow-list *pattern*, which may be a wildcard and so has no useful
/// ordering: the lists it populates (`allowed_mirrors`, `http_only_mirrors`)
/// are always scanned with [`Self::permits`], never sorted or searched.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct ConfigDomainName(ConfigDomainNameInner);

impl ConfigDomainName {
    /// A `*.`-prefixed wildcard, or any host [`DomainName::new`] accepts.
    pub(crate) fn new(domain: impl AsRef<str>) -> Result<Self, HostError> {
        let domain = domain.as_ref();

        if let Some(suffix) = domain.strip_prefix('*') {
            if !is_valid_wildcard(domain) {
                return Err(HostError::Invalid);
            }
            return Ok(Self(ConfigDomainNameInner::Wildcard(
                suffix.to_ascii_lowercase(),
            )));
        }

        DomainName::new(domain).map(|host| Self(ConfigDomainNameInner::Exact(host)))
    }

    /// The one host an exact entry names; `None` for a wildcard.
    #[must_use]
    #[inline]
    pub(crate) const fn host(&self) -> Option<&DomainName> {
        match self {
            Self(ConfigDomainNameInner::Exact(host)) => Some(host),
            Self(ConfigDomainNameInner::Wildcard(_)) => None,
        }
    }

    /// A wildcard admits DNS names only.
    #[must_use]
    pub(crate) fn permits(&self, domain: &DomainName) -> bool {
        match self {
            Self(ConfigDomainNameInner::Wildcard(suffix)) => {
                domain.is_dns() && domain.as_str().ends_with(suffix.as_str())
            }
            Self(ConfigDomainNameInner::Exact(host)) => host == domain,
        }
    }
}

impl<'de> Deserialize<'de> for ConfigDomainName {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        use serde::de::Error as _;
        let s: String = Deserialize::deserialize(deserializer)?;

        Self::new(&s).map_err(|err| {
            D::Error::custom(format!(
                "Invalid configuration domain `{}`: {err}",
                s.escape_debug()
            ))
        })
    }
}

/// Inner strings are `Arc<str>`: `DomainName` rides inside
/// `ClientHost`/`CacheHost`/`Mirror`, which are cloned into map keys and DB
/// commands on hot paths.
#[derive(Clone, Debug, Hash, PartialEq, Eq)]
enum DomainNameInner {
    Dns(std::sync::Arc<str>),
    Ipv4(std::sync::Arc<str>),
    Ipv6(std::sync::Arc<str>, Ipv6Addr),
}

/// A validated mirror host: a DNS name, an IPv4 or an IPv6 address.
///
/// Each spelling of a host maps to one value. The text it keeps
/// ([`Self::as_str`]) is canonical and bare: a DNS name lowercased, an IPv6
/// address in its RFC 5952 form without brackets. That text keys every store
/// and table; [`Self::format_authority`] is its URI form, for URIs, the
/// `Host` header, cache directory names and log lines.
/// `DomainName::new(h.as_str()) == Ok(h)` for every value.
#[derive(Clone, Debug, Hash, PartialEq, Eq)]
pub(crate) struct DomainName(DomainNameInner);

impl DomainName {
    /// An IPv6 address may be bare (`2001:db8::1`, the configuration's form)
    /// or bracketed (`[2001:db8::1]`, the URI form).
    pub(crate) fn new(domain: impl AsRef<str>) -> Result<Self, HostError> {
        let domain = domain.as_ref();

        if let Some(rest) = domain.strip_prefix('[') {
            let Some((inner, suffix)) = rest.split_once(']') else {
                return Err(HostError::Invalid);
            };
            if !suffix.is_empty() {
                return Err(if suffix.strip_prefix(':').is_some_and(is_port) {
                    HostError::Port
                } else {
                    HostError::Invalid
                });
            }
            return Self::ipv6(inner);
        }

        if domain.contains(':') {
            return Self::ipv6(domain).map_err(|err| match domain.rsplit_once(':') {
                // `example.org:80`, `192.0.2.1:80`: one colon, digits after it.
                Some((host, port)) if !host.contains(':') && is_port(port) => HostError::Port,
                Some(_) | None => err,
            });
        }

        if let Ok(addr) = domain.parse::<Ipv4Addr>() {
            return Ok(Self(DomainNameInner::Ipv4(addr.to_string().into())));
        }

        if !is_valid_dns_label_string(domain) {
            return Err(HostError::Invalid);
        }
        if ends_in_a_number(domain) {
            return Err(HostError::NumericName);
        }
        // DNS names are case-insensitive: one cache tree, mirror row and
        // registry scope per host, whatever case the client typed.
        Ok(Self(DomainNameInner::Dns(
            domain.to_ascii_lowercase().into(),
        )))
    }

    /// An IPv6 address without brackets. An IPv4-mapped address
    /// (`::ffff:192.0.2.1`) is the IPv4 host it maps: the dial reaches the
    /// same peer, and client addresses are folded the same way
    /// (`to_canonical`), so it must not be a second mirror, cache tree and
    /// allow-list identity.
    fn ipv6(text: &str) -> Result<Self, HostError> {
        match text.parse::<Ipv6Addr>() {
            Ok(addr) => Ok(match addr.to_ipv4_mapped() {
                Some(v4) => Self(DomainNameInner::Ipv4(v4.to_string().into())),
                None => Self(DomainNameInner::Ipv6(addr.to_string().into(), addr)),
            }),
            Err(_err @ std::net::AddrParseError { .. }) => {
                // `%` never occurs in an address, so an address before it is
                // a zone (`fe80::1%eth0`, percent-encoded `fe80::1%25eth0`).
                if text
                    .split_once('%')
                    .is_some_and(|(addr, _zone)| addr.parse::<Ipv6Addr>().is_ok())
                {
                    Err(HostError::ZoneId)
                } else {
                    Err(HostError::Invalid)
                }
            }
        }
    }

    #[must_use]
    #[inline]
    const fn is_dns(&self) -> bool {
        match self {
            Self(DomainNameInner::Dns(_)) => true,
            Self(DomainNameInner::Ipv4(_) | DomainNameInner::Ipv6(..)) => false,
        }
    }

    /// A link-local IPv6 address (`fe80::/10`) is only reachable through a
    /// zone identifier naming the interface, and the parser refuses zones.
    #[must_use]
    const fn is_ipv6_link_local(&self) -> bool {
        match self {
            Self(DomainNameInner::Ipv6(_, addr)) => addr.is_unicast_link_local(),
            Self(DomainNameInner::Dns(_) | DomainNameInner::Ipv4(_)) => false,
        }
    }

    #[must_use]
    #[inline]
    pub(crate) const fn is_ipv6(&self) -> bool {
        match self {
            Self(DomainNameInner::Dns(_) | DomainNameInner::Ipv4(_)) => false,
            Self(DomainNameInner::Ipv6(..)) => true,
        }
    }

    #[must_use]
    #[inline]
    pub(crate) fn as_str(&self) -> &str {
        match self {
            Self(
                DomainNameInner::Dns(s) | DomainNameInner::Ipv4(s) | DomainNameInner::Ipv6(s, _),
            ) => s,
        }
    }

    /// Format as a URI authority component (RFC 3986 §3.2), IPv6 addresses
    /// bracketed.
    ///
    /// This is also the per-host cache directory name
    /// (`cache_paths::CachePaths::host_dir`): only the bracketed form keeps
    /// an IPv6 host with a port (`[2001:db8::1]:8080`) apart from the
    /// portless address that ends in the same digits (`[2001:db8::1:8080]`).
    #[must_use]
    pub(crate) fn format_authority(&self, port: Option<NonZero<u16>>) -> Cow<'_, str> {
        match (self.is_ipv6(), port) {
            (true, Some(port)) => Cow::Owned(format!("[{}]:{port}", self.as_str())),
            (true, None) => Cow::Owned(format!("[{}]", self.as_str())),
            (false, Some(port)) => Cow::Owned(format!("{}:{port}", self.as_str())),
            (false, None) => Cow::Borrowed(self.as_str()),
        }
    }
}

impl std::ops::Deref for DomainName {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        self.as_str()
    }
}

impl Ord for DomainName {
    fn cmp(&self, other: &Self) -> Ordering {
        self.as_str().cmp(other.as_str())
    }
}

impl PartialOrd for DomainName {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// The URI host form, `format_authority(None)`: an IPv6 address bracketed,
/// so a log line or page appending `:port` or `/path` stays unambiguous.
/// Keys, database rows and list matching use the bare [`DomainName::as_str`].
impl std::fmt::Display for DomainName {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.is_ipv6() {
            f.write_str("[")?;
            f.write_str(self.as_str())?;
            f.write_str("]")
        } else {
            self.as_str().fmt(f)
        }
    }
}

impl PartialEq<str> for DomainName {
    fn eq(&self, other: &str) -> bool {
        self.as_str() == other
    }
}

impl PartialEq<DomainName> for str {
    fn eq(&self, other: &DomainName) -> bool {
        self == other.as_str()
    }
}

impl<'de> Deserialize<'de> for DomainName {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        use serde::de::Error as _;
        let s: String = Deserialize::deserialize(deserializer)?;

        Self::new(&s).map_err(|err| {
            D::Error::custom(format!("Invalid domain `{}`: {err}", s.escape_debug()))
        })
    }
}

impl From<DomainName> for String {
    fn from(val: DomainName) -> Self {
        match val {
            DomainName(
                DomainNameInner::Dns(s) | DomainNameInner::Ipv4(s) | DomainNameInner::Ipv6(s, _),
            ) => Self::from(&*s),
        }
    }
}

impl sqlx::Type<sqlx::Sqlite> for DomainName {
    fn type_info() -> <sqlx::Sqlite as sqlx::Database>::TypeInfo {
        <String as sqlx::Type<sqlx::Sqlite>>::type_info()
    }

    fn compatible(ty: &<sqlx::Sqlite as sqlx::Database>::TypeInfo) -> bool {
        <String as sqlx::Type<sqlx::Sqlite>>::compatible(ty)
    }
}

impl<'q> sqlx::Encode<'q, sqlx::Sqlite> for DomainName {
    fn encode_by_ref(
        &self,
        buf: &mut <sqlx::Sqlite as sqlx::Database>::ArgumentBuffer,
    ) -> Result<sqlx::encode::IsNull, sqlx::error::BoxDynError> {
        // SQLx retains the cloned Arc in its argument buffer. The consuming
        // encoder preserves this storage; Arc's encode_by_ref copies the text.
        let text = match &self.0 {
            DomainNameInner::Dns(text)
            | DomainNameInner::Ipv4(text)
            | DomainNameInner::Ipv6(text, _) => std::sync::Arc::clone(text),
        };
        <std::sync::Arc<str> as sqlx::Encode<'q, sqlx::Sqlite>>::encode(text, buf)
    }
}

impl<'r> sqlx::Decode<'r, sqlx::Sqlite> for DomainName {
    fn decode(
        value: <sqlx::Sqlite as sqlx::Database>::ValueRef<'r>,
    ) -> Result<Self, sqlx::error::BoxDynError> {
        let s = <&str as sqlx::Decode<'r, sqlx::Sqlite>>::decode(value)?;
        Self::new(s).map_err(|err| {
            format!("Invalid domain in database `{}`: {err}", s.escape_debug()).into()
        })
    }
}

// ---------------------------------------------------------------------------
// Host-kind newtypes
// ---------------------------------------------------------------------------
//
// Two distinct flavours of host exist, both wrapping a validated
// [`DomainName`] and equal in content when no alias maps the client name:
//
// * [`ClientHost`] - a wire-side host name: what the client put on the wire
//   (used for the upstream TCP/TLS connect and the outgoing `Host:` header),
//   and the host of a canonical `Mirror` that keys the active-downloads
//   registry, the `mirrors_v2` rows and the origins.
// * [`CacheHost`] - the alias-resolved on-disk identity, for the per-host
//   cache directory, the flat-collision blocklist, and the cleanup/scan
//   filesystem traversal.
//
// Alias resolution happens exactly once, in `request_dispatch::decide_request`;
// every consumer downstream sees the canonical `Mirror`.

/// Host name as supplied by the client on the wire (post-validation).
#[derive(Clone, Debug, Hash, PartialEq, Eq, PartialOrd, Ord, sqlx::Type)]
#[sqlx(transparent)]
pub(crate) struct ClientHost(DomainName);

/// Alias-resolved on-disk identity: [`Alias::main`] when an alias mapping
/// fires for the originating client host, otherwise that client host.
#[derive(Clone, Debug, Hash, PartialEq, Eq, PartialOrd, Ord, RefCastCustom)]
#[repr(transparent)]
pub(crate) struct CacheHost(DomainName);

impl ClientHost {
    pub(crate) fn new(host: impl AsRef<str>) -> Result<Self, HostError> {
        DomainName::new(host).map(Self)
    }

    #[must_use]
    #[inline]
    pub(crate) fn as_str(&self) -> &str {
        self.0.as_str()
    }

    #[must_use]
    pub(crate) fn into_cache_host(self) -> CacheHost {
        CacheHost(self.0)
    }

    /// Borrow this client host as its on-disk cache identity, without
    /// allocating.  Only call this where the no-alias branch of
    /// `resolve_alias` has been observed; otherwise the borrow would
    /// mislabel a non-canonical name as canonical.
    #[must_use]
    pub(crate) fn as_cache_host(&self) -> &CacheHost {
        CacheHost::from_domain_ref(&self.0)
    }
}

impl CacheHost {
    #[ref_cast_custom]
    fn from_domain_ref(domain: &DomainName) -> &Self;

    /// The same name as a wire-side [`ClientHost`]: the identity a
    /// canonical `Mirror` carries after alias resolution.
    #[must_use]
    pub(crate) fn to_client_host(&self) -> ClientHost {
        ClientHost(self.0.clone())
    }
}

impl std::ops::Deref for ClientHost {
    type Target = DomainName;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl std::ops::Deref for CacheHost {
    type Target = DomainName;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl std::fmt::Display for ClientHost {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

impl std::fmt::Display for CacheHost {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

impl PartialEq<str> for ClientHost {
    fn eq(&self, other: &str) -> bool {
        self.0 == *other
    }
}

impl PartialEq<ClientHost> for str {
    fn eq(&self, other: &ClientHost) -> bool {
        *self == other.0
    }
}

impl From<DomainName> for ClientHost {
    fn from(value: DomainName) -> Self {
        Self(value)
    }
}

impl<'de> Deserialize<'de> for ClientHost {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        DomainName::deserialize(deserializer).map(Self)
    }
}

impl<'de> Deserialize<'de> for CacheHost {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        DomainName::deserialize(deserializer).map(Self)
    }
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Alias {
    pub(crate) main: CacheHost,
    pub(crate) aliases: Vec<ClientHost>,
    /// Whether the group came from `remaps`: a request naming one of its
    /// aliases is fetched from `main` instead of the host the client named.
    /// Never read from the configuration; set at config load, which folds
    /// the `remaps` groups into [`Config::aliases`].
    #[serde(skip)]
    pub(crate) remap: bool,
}

impl Alias {
    /// How a configuration error names the group: after the key it was
    /// configured under, so a conflict between the two keys says which
    /// group is a remap.
    #[must_use]
    const fn noun(&self) -> &'static str {
        if self.remap { "Remap" } else { "Alias" }
    }
}

/// Resolve a client-supplied host through `aliases` to the group listing
/// it; `None` when `host` is no alias of any configured group.
///
/// `aliases[].aliases` must be sorted (done at config load) for the binary
/// search.
#[must_use]
pub(crate) fn resolve_alias_group<'a>(
    aliases: &'a [Alias],
    host: &ClientHost,
) -> Option<&'a Alias> {
    aliases
        .iter()
        .find(|alias| alias.aliases.binary_search(host).is_ok())
}

/// Resolve a client-supplied host through `aliases` to its on-disk cache
/// identity; `None` when `host` is no alias of any configured group.
#[cfg(test)]
#[must_use]
pub(crate) fn resolve_alias<'a>(aliases: &'a [Alias], host: &ClientHost) -> Option<&'a CacheHost> {
    resolve_alias_group(aliases, host).map(|alias| &alias.main)
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum IpNetOrAddr {
    Net(IpNet),
    Addr(IpAddr),
}

impl IpNetOrAddr {
    /// Whether every address the entry covers is a loopback address.
    #[must_use]
    fn is_loopback(&self) -> bool {
        match self {
            Self::Addr(ip) => ip.is_loopback(),
            Self::Net(net) => net.network().is_loopback() && net.broadcast().is_loopback(),
        }
    }

    #[must_use]
    pub(crate) const fn is_ipv4(&self) -> bool {
        match self {
            Self::Addr(ip) => ip.is_ipv4(),
            Self::Net(net) => matches!(net, IpNet::V4(_)),
        }
    }

    #[must_use]
    pub(crate) fn contains(&self, ip: &IpAddr) -> bool {
        match self {
            Self::Addr(ipaddr) => ipaddr == ip,
            Self::Net(ipnet) => ipnet.contains(ip),
        }
    }
}

impl<'de> Deserialize<'de> for IpNetOrAddr {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        use serde::de::Error as _;
        let s: String = Deserialize::deserialize(deserializer)?;

        if let Ok(ip) = s.parse::<IpAddr>() {
            // ClientInfo::ip() folds mapped peers to IPv4, so their ACL
            // entries must use that same identity.
            return Ok(Self::Addr(ip.to_canonical()));
        }

        let net = s.parse::<IpNet>().map_err(D::Error::custom)?.trunc();
        // Only a subnet wholly inside ::ffff:0:0/96 is an IPv4 subnet.
        // Broader IPv6 networks retain their address-family semantics;
        // folding those would unexpectedly admit additional IPv4 clients.
        let net = if let IpNet::V6(v6) = net
            && v6.prefix_len() >= 96
            && let Some(v4) = v6.addr().to_ipv4_mapped()
        {
            IpNet::new(IpAddr::V4(v4), v6.prefix_len() - 96)
                .expect("mapped IPv6 prefix translates to an IPv4 prefix in 0..=32")
        } else {
            net
        };
        Ok(Self::Net(net))
    }
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(from = "String")]
pub(crate) enum LogDestination {
    Console,
    File(PathBuf),
}

impl From<String> for LogDestination {
    fn from(s: String) -> Self {
        if s.eq_ignore_ascii_case("console") {
            Self::Console
        } else {
            Self::File(PathBuf::from(s))
        }
    }
}

/// SQLite's native filename. Display adds the delimiters used in diagnostics.
#[derive(Deserialize, Eq, PartialEq)]
#[serde(transparent)]
pub(crate) struct DatabasePath(PathBuf);

impl<T: Into<PathBuf>> From<T> for DatabasePath {
    fn from(path: T) -> Self {
        Self(path.into())
    }
}

impl AsRef<Path> for DatabasePath {
    fn as_ref(&self) -> &Path {
        &self.0
    }
}

impl std::ops::Deref for DatabasePath {
    type Target = Path;

    fn deref(&self) -> &Path {
        self.as_ref()
    }
}

impl std::fmt::Display for DatabasePath {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.as_ref().log_path().fmt(f)
    }
}

// Keep the path in the startup configuration dump in its native debug format.
impl std::fmt::Debug for DatabasePath {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.as_ref().fmt(f)
    }
}

/// A `--bind` command line override of [`Config::bind_addr`] and/or
/// [`Config::bind_port`].
///
/// Accepted forms: `ADDR` (`1.2.3.4`, `::1`, `[::1]`), `ADDR:PORT`
/// (`1.2.3.4:3143`, `[::1]:3143`) and `:PORT` (`:3143`).  A bare number is
/// rejected: without a leading colon the value must start with an address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct BindOverride {
    addr: Option<IpAddr>,
    port: Option<NonZero<u16>>,
}

/// Parses a bracketed IPv6 address, e.g. `[::1]`.  Brackets enclose an IPv6
/// address only (RFC 3986 §3.2.2), so `[1.2.3.4]` stays rejected.
fn parse_bracketed_addr(s: &str) -> Option<IpAddr> {
    s.strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .and_then(|inner| inner.parse::<Ipv6Addr>().ok())
        .map(IpAddr::V6)
}

/// `input` is the whole `--bind` value, quoted in the error.
fn parse_bind_port(port: &str, input: &str) -> Result<NonZero<u16>, String> {
    let value = port
        .parse::<u16>()
        .map_err(|err| format!("invalid port `{port}` in `{input}`: {err}"))?;

    NonZero::new(value)
        .ok_or_else(|| format!("invalid port `{port}` in `{input}`: must not be zero"))
}

impl FromStr for BindOverride {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        const EXPECTED: &str = "expected `ADDR`, `ADDR:PORT` or `:PORT`";

        // An unbracketed IPv6 address is full of colons, so try the whole
        // value as a bare address before the `:PORT` and `ADDR:PORT` forms.
        // `::3143` is a valid IPv6 address and lands here; `:3143` is not
        // (RFC 4291 elision needs `::`) and falls through to the port form.
        if let Ok(addr) = s.parse::<IpAddr>() {
            return Ok(Self {
                addr: Some(addr),
                port: None,
            });
        }

        if let Some(addr) = parse_bracketed_addr(s) {
            return Ok(Self {
                addr: Some(addr),
                port: None,
            });
        }

        // Whatever is left must carry a port.  Split at the last colon rather
        // than parsing a `SocketAddr`, so an out-of-range or zero port is
        // reported as such instead of the whole value being rejected as
        // malformed.  The address half stays empty for the `:PORT` form.
        let Some((addr, port)) = s.rsplit_once(':') else {
            return Err(format!("invalid bind value `{s}`: {EXPECTED}"));
        };

        let addr = if addr.is_empty() {
            None
        } else if let Ok(addr) = addr.parse::<IpAddr>() {
            Some(addr)
        } else if let Some(addr) = parse_bracketed_addr(addr) {
            Some(addr)
        } else {
            return Err(format!("invalid bind value `{s}`: {EXPECTED}"));
        };

        Ok(Self {
            addr,
            port: Some(parse_bind_port(port, s)?),
        })
    }
}

#[expect(clippy::struct_excessive_bools, reason = "configuration")]
#[derive(Debug, Deserialize)]
#[cfg_attr(test, derive(PartialEq))]
#[serde(default, deny_unknown_fields)]
pub(crate) struct Config {
    /// Minimum log level severity to output.
    /// Can be overridden via program options.
    #[serde(deserialize_with = "from_level_name")]
    pub(crate) log_level: LevelFilter,

    /// Path to log file.
    /// The special value `console` will output to the console.
    /// Can be overridden via program options.
    pub(crate) log_file: LogDestination,

    /// Address to listen on; an IPv6 address may be bracketed (`[::1]`), as
    /// `--bind` accepts it.
    #[serde(deserialize_with = "from_bind_addr")]
    pub(crate) bind_addr: IpAddr,

    pub(crate) bind_port: NonZero<u16>,

    pub(crate) database_path: DatabasePath,

    pub(crate) cache_directory: PathBuf,

    /// Timeout (in seconds) of database operations after which a warning is generated.
    #[serde(deserialize_with = "from_secs_f64")]
    pub(crate) database_slow_timeout: Duration,

    /// Timeout (in seconds) for http operations.
    #[serde(deserialize_with = "from_secs_f64")]
    pub(crate) http_timeout: Duration,

    /// Timeout (in seconds) after which an inbound client connection is closed
    /// while waiting for a complete HTTP request -- covers idle keep-alive
    /// connections and slowloris-style partial header sends.
    ///
    /// Also bounds an established https tunnel (`CONNECT`): a tunnel that
    /// relays no byte in either direction for this long is torn down, so a
    /// parked tunnel cannot pin two file descriptors and an upstream
    /// connection indefinitely (see `connect_tunnel`).
    #[serde(deserialize_with = "from_secs_f64")]
    pub(crate) client_idle_timeout: Duration,

    /// Wall-clock budget (in seconds) for the whole upstream connect-retry
    /// envelope. Retries use a Fibonacci backoff capped at ten retries; a retry
    /// whose delay would finish past this budget is not started and the request
    /// fails terminally instead, so a dead mirror cannot pin an active-download
    /// slot for the full schedule.
    #[serde(deserialize_with = "from_secs_f64")]
    pub(crate) upstream_retry_budget: Duration,

    pub(crate) https_upgrade_mode: HttpsUpgradeMode,

    /// Size (in bytes) of buffer used for internal data transfer.
    #[serde(deserialize_with = "from_usize_with_magnitude")]
    pub(crate) buffer_size: usize,

    /// Number of stored error and warning log messages.
    pub(crate) logstore_capacity: NonZero<usize>,

    /// Disk quota (in bytes) for cache: the cached files plus the partial
    /// downloads kept for a later resume, each counted rounded up to whole
    /// 4 KiB blocks (`cache_quota::QUOTA_BLOCK_SIZE`) the way it occupies the
    /// disk.
    #[serde(deserialize_with = "from_nonzero_u64_with_magnitude")]
    pub(crate) disk_quota: Option<NonZero<u64>>,

    /// Minimum free disk space (in bytes) to keep on the cache filesystem:
    /// a download that would leave less, counting what the downloads in
    /// flight may still write, is refused with 503 "Disk quota reached"
    /// (like one over `disk_quota`, which it applies without), and
    /// the `/healthcheck` endpoint reports unhealthy below it. `None`
    /// (config value `0`) disables both checks.
    #[serde(deserialize_with = "from_nonzero_u64_with_magnitude")]
    pub(crate) min_disk_free: Option<NonZero<u64>>,

    /// Maximum size (in bytes) of a single upstream object that will be
    /// downloaded and cached. An upstream response declaring a larger
    /// Content-Length is rejected with 502 Bad Gateway before any bytes are
    /// stored. Set to `0` to disable the cap.
    #[serde(deserialize_with = "from_nonzero_u64_with_magnitude")]
    pub(crate) max_object_size: Option<NonZero<u64>>,

    /// Backstop retention time (in days) for files acquired "by-hash".
    ///
    /// By-hash cleanup is primarily *reference-based*: a by-hash file is
    /// reclaimed once its digest is absent from the mirror's current
    /// `Release`/`InRelease` set (after a short grace). This age cap only
    /// applies as a fallback - when no current Release can be read for a
    /// by-hash directory, or for an on-disk digest type the Release does not
    /// list - so it rarely governs disk usage on a healthy mirror.
    pub(crate) byhash_retention_days: NonZero<u64>,

    /// Retention time (in days) for usage logs.
    #[serde(deserialize_with = "from_nonzero_u64")]
    pub(crate) usage_retention_days: Option<NonZero<u64>>,

    /// The `aliases` groups and, once the configuration is validated, the
    /// `remaps` groups too (marked by [`Alias::remap`]): every consumer of
    /// the cache identity treats the two alike.
    pub(crate) aliases: Vec<Alias>,

    /// Alias groups whose downloads go to the common name.  Only holds the
    /// configured value until validation moves it into [`Self::aliases`].
    pub(crate) remaps: Vec<Alias>,

    pub(crate) allowed_mirrors: Vec<ConfigDomainName>,

    /// Ports a proxied request or a followed redirect may name on an
    /// allowed mirror; an absent port is its scheme's default. Like
    /// [`Self::https_tunnel_allowed_ports`] and for the same reason this
    /// list is **fail-open** (empty permits every port), which `validate`
    /// warns about. Without it, listing a host would expose every HTTP
    /// service on it (`http://localhost:9200/`) to the proxy's clients.
    pub(crate) allowed_mirror_ports: Vec<NonZero<u16>>,

    /// List of mirrors supporting only http.
    pub(crate) http_only_mirrors: Vec<ConfigDomainName>,

    /// List of clients permitted to use the proxy.
    /// Empty means all clients are allowed.
    pub(crate) allowed_proxy_clients: Vec<IpNetOrAddr>,

    /// List of clients permitted to use the web-interface.
    /// Empty means all clients are allowed.
    /// None means setting is inherited from `allowed_proxy_clients`.
    pub(crate) allowed_webif_clients: Option<Vec<IpNetOrAddr>>,

    /// Additional DNS names the web interface answers to.  Besides these it
    /// only accepts a `Host` naming an IP literal, `localhost` or the system
    /// hostname; any other name is refused with 421 Misdirected Request so a
    /// DNS-rebinding page cannot read the web interface through a browser
    /// (see `web::host_gate`).
    pub(crate) webif_hostnames: Vec<DomainName>,

    /// Whether https tunneling (`CONNECT`) is enabled.  Off by default: a
    /// tunnel is an open TCP relay to every host in
    /// [`Self::https_tunnel_allowed_mirrors`], so it is enabled together
    /// with that list.
    pub(crate) https_tunnel_enabled: bool,

    /// Allowed ports for https tunneling.  Unlike
    /// [`Self::https_tunnel_allowed_mirrors`] this list is **fail-open**: an
    /// empty list permits every port on an already-permitted host (a port
    /// list is a narrowing of the host list, not a second gate); `validate`
    /// warns about it.
    pub(crate) https_tunnel_allowed_ports: Vec<NonZero<u16>>,

    /// Allowed mirrors for https tunneling.  Fail-closed like
    /// [`Self::allowed_mirrors`]: an empty list permits no CONNECT target.
    pub(crate) https_tunnel_allowed_mirrors: Vec<DomainName>,

    /// Maximum number of concurrent HTTPS tunnel connections per client IP.
    /// `None` means unlimited.
    #[serde(deserialize_with = "from_nonzero_usize")]
    pub(crate) https_tunnel_max_connections_per_client: Option<NonZero<usize>>,

    /// Maximum number of concurrent plain-HTTP connections accepted per source
    /// IP address. `None` (configured as 0) means unlimited. Defaults to 128,
    /// which bounds what one source can hold against an idle- or half-open
    /// connection flood while leaving room for many pipelining APT clients
    /// behind one address. Note: clients behind a NAT share a single IP for
    /// this cap.
    #[serde(deserialize_with = "from_nonzero_usize")]
    pub(crate) max_connections_per_client_ip: Option<NonZero<usize>>,

    /// How many leading bits of a client's IPv6 address the per-IP caps
    /// (`max_connections_per_client_ip`,
    /// `https_tunnel_max_connections_per_client`) count it by, 1..=128.
    /// Defaults to 128, every address on its own, like an IPv4 client. A host
    /// picks its addresses from its /64 at will (temporary addresses, or on
    /// purpose), multiplying its cap; 64 closes that, at the price of one
    /// cap for every host of the network -- a LAN's IPv6 clients usually
    /// share one /64 -- which is why it is opt-in.
    pub(crate) client_ipv6_prefix_len: u8,

    /// Maximum number of concurrent accepted connections across all clients
    /// (plain HTTP and CONNECT tunnels alike); excess connections are closed
    /// at accept time.  `None` means unlimited.  Defaults to three quarters
    /// of the soft `RLIMIT_NOFILE` so an idle-connection flood cannot drive
    /// `accept(2)` into `EMFILE` and starve cache files and upstream sockets.
    #[serde(deserialize_with = "from_nonzero_usize")]
    pub(crate) max_connections: Option<NonZero<usize>>,

    /// Minimum transfer rate (in bytes per second) for downloads and uploads.
    /// Connections that fail to fulfill this limit are cancelled.
    #[serde(deserialize_with = "from_nonzero_usize_with_magnitude")]
    pub(crate) min_download_rate: Option<NonZero<usize>>,

    /// Sliding window (in seconds) over which the minimum transfer rate is measured.
    pub(crate) rate_check_timeframe: NonZero<usize>,

    /// Maximum number of concurrent upstream downloads.
    /// `None` means unlimited.
    #[serde(deserialize_with = "from_nonzero_usize")]
    pub(crate) max_upstream_downloads: Option<NonZero<usize>>,

    /// Maximum number of concurrent uncached passthrough relays (requests
    /// the cache declines and forwards as-is), across all clients; further
    /// ones are answered 503. Passthroughs do not count against
    /// `max_upstream_downloads`, except that a cache fetch whose upstream
    /// error answer is relayed holds an upstream-download slot until the
    /// answer arrives and a relay slot while it is relayed.
    /// `None` (configured as 0) means unlimited.
    #[serde(deserialize_with = "from_nonzero_usize")]
    pub(crate) max_passthrough_relays: Option<NonZero<usize>>,

    /// Capacity of the internal database command channel.
    pub(crate) db_channel_capacity: NonZero<usize>,

    /// Maximum number of pending database events buffered before a batch flush.
    pub(crate) db_batch_flush_max_count: NonZero<usize>,

    /// Interval (in seconds) between database batch flushes and mirror
    /// `last_seen` syncs.
    pub(crate) db_batch_flush_interval_secs: NonZero<u64>,

    /// Whether to set `TCP_NODELAY` on upstream sockets (hyper, splice, and
    /// CONNECT tunnels).  Mirror requests are typically a small header
    /// followed by a long body read; disabling Nagle's algorithm avoids the
    /// 40 ms ACK delay the kernel can otherwise add to every request.
    pub(crate) upstream_tcp_nodelay: bool,

    /// Whether to reject pdiff patch requests (`*.diff/T-*`) with 410 Gone
    /// instead of caching them.  Cached patches never change under their
    /// name, need a `Content-Length` from the mirror (without one, apt gets a
    /// 502 for that patch), and are deleted by the first cleanup run about 2
    /// days after download; a bad one is served until then.  With rejection,
    /// apt falls back to the full, cached index, but newer apt releases may
    /// drop that fallback; `Acquire::PDiffs "false";` on the clients avoids
    /// pdiffs altogether.
    pub(crate) reject_pdiff_requests: bool,

    /// Whether to verify the integrity of cached content against the
    /// repository's own metadata (by-hash digests, `Packages` checksums,
    /// `Release` checksums) before committing a download to the cache.
    /// Defence in depth: APT's client-side GPG check remains the root of
    /// trust. Verification reads each verifiable file back once before
    /// `rename`; the cost is one extra (page-cache-hot) full read.
    pub(crate) verify_checksums: bool,

    /// Upper bound on the in-memory checksum registry (entries). The registry
    /// maps `(host, mirror_path, resource key)` to an expected digest, populated
    /// by parsing index files as they flow through, and at startup from the
    /// cached ones. At the cap, the oldest
    /// entries are evicted in bulk. One full Debian `main`/amd64 `Packages` is
    /// ~64k entries.
    pub(crate) verify_checksums_max_entries: NonZero<usize>,

    /// Backoff window (in seconds) applied to a resource after its download
    /// failed checksum verification: subsequent requests for it are rejected
    /// with 503 without contacting upstream. The window doubles per
    /// consecutive failure up to `verify_checksums_throttle_cap`; a
    /// successfully verified download clears it. 0 disables the throttle.
    /// Only effective when `verify_checksums` is enabled.
    #[serde(deserialize_with = "from_secs_f64")]
    pub(crate) verify_checksums_throttle_base: Duration,

    /// Upper bound (in seconds) on the exponential verification-failure
    /// backoff window.
    #[serde(deserialize_with = "from_secs_f64")]
    pub(crate) verify_checksums_throttle_cap: Duration,

    /// Whether to answer a cache miss for a large permanent file with a
    /// short error response while the download keeps running, so apt moves
    /// on and late-joins it on its retry.  Undocumented in the shipped
    /// configuration file on purpose; see `parallel_hack` for the
    /// mechanism.  Every option below is inert while this is false.
    pub(crate) experimental_parallel_hack_enabled: bool,

    /// Above this many upstream downloads in flight proxy-wide, no client
    /// is nudged any more.  `None` means no ceiling.
    #[serde(deserialize_with = "from_nonzero_usize")]
    pub(crate) experimental_parallel_hack_maxparallel: Option<NonZero<usize>>,

    /// Status of the nudge response; must be a 4xx or 5xx.
    #[serde(deserialize_with = "statuscode_from_u16")]
    pub(crate) experimental_parallel_hack_statuscode: StatusCode,

    /// `Retry-After` (in seconds) of the nudge response, 1 to 300.
    pub(crate) experimental_parallel_hack_retryafter: u16,

    /// Per-in-flight-download decay of the nudge probability, in `(0, 1]`:
    /// the first download is nudged for certain, each further one less
    /// likely.
    pub(crate) experimental_parallel_hack_factor: f64,

    /// Responses at or below this size are served normally rather than
    /// nudged.  `None` (config value `0`) nudges any size.
    #[serde(deserialize_with = "from_nonzero_u64_with_magnitude")]
    pub(crate) experimental_parallel_hack_minsize: Option<NonZero<u64>>,

    /// Top-level keys the TOML document spelled out, recorded by
    /// [`Self::from_toml`] before deserialization. This is what
    /// [`Self::is_set`] answers from; a value equal to its default is
    /// indistinguishable from an absent key once deserialized.
    #[serde(skip)]
    present: HashSet<String>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            log_level: LevelFilter::INFO,
            log_file: LogDestination::Console,
            bind_addr: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            bind_port: nonzero!(3142),
            database_path: DatabasePath::from("/var/lib/apt-cacher-rs/apt-cacher-rs.db"),
            cache_directory: PathBuf::from("/var/cache/apt-cacher-rs"),
            database_slow_timeout: Duration::from_secs(2),
            http_timeout: Duration::from_secs(10),
            client_idle_timeout: Duration::from_mins(2),
            upstream_retry_budget: Duration::from_secs(30),
            https_upgrade_mode: HttpsUpgradeMode::Auto,
            buffer_size: 32 * 1024, // 32 KiB
            logstore_capacity: nonzero!(100),
            disk_quota: None,
            min_disk_free: Some(nonzero!(512 * 1024 * 1024)), // 512 MiB
            max_object_size: Some(nonzero!(2 * 1024 * 1024 * 1024)), // 2 GiB
            byhash_retention_days: nonzero!(90),
            usage_retention_days: Some(nonzero!(30)),
            aliases: Vec::new(),
            remaps: Vec::new(),
            allowed_mirrors: Vec::new(),
            allowed_mirror_ports: vec![nonzero!(80), nonzero!(443)],
            http_only_mirrors: Vec::new(),
            allowed_proxy_clients: Vec::new(),
            allowed_webif_clients: None,
            webif_hostnames: Vec::new(),
            https_tunnel_enabled: false,
            https_tunnel_allowed_ports: vec![nonzero!(443)],
            https_tunnel_allowed_mirrors: Vec::new(),
            https_tunnel_max_connections_per_client: Some(nonzero!(10)),
            max_connections_per_client_ip: Some(nonzero!(128)),
            client_ipv6_prefix_len: 128,
            max_connections: Some(client_counter::default_max_connections()),
            min_download_rate: Some(nonzero!(10000)), // 10 kB/s
            rate_check_timeframe: DEFAULT_RATE_CHECK_TIMEFRAME,
            max_upstream_downloads: Some(nonzero!(20)),
            max_passthrough_relays: Some(nonzero!(100)),
            db_channel_capacity: nonzero!(128),
            db_batch_flush_max_count: nonzero!(256),
            db_batch_flush_interval_secs: nonzero!(15),
            upstream_tcp_nodelay: true,
            reject_pdiff_requests: false,
            verify_checksums: true,
            verify_checksums_max_entries: nonzero!(500_000),
            verify_checksums_throttle_base: Duration::from_secs(30),
            verify_checksums_throttle_cap: Duration::from_hours(1),
            experimental_parallel_hack_enabled: false,
            experimental_parallel_hack_maxparallel: Some(nonzero!(3)),
            experimental_parallel_hack_statuscode: StatusCode::TOO_MANY_REQUESTS,
            experimental_parallel_hack_retryafter: 5,
            experimental_parallel_hack_factor: 0.2,
            experimental_parallel_hack_minsize: Some(nonzero!(10 * 1024 * 1024)), // 10 MiB
            present: HashSet::new(),
        }
    }
}

fn from_level_name<'de, D>(deserializer: D) -> Result<LevelFilter, D::Error>
where
    D: Deserializer<'de>,
{
    use serde::de::Error as _;
    let s: String = Deserialize::deserialize(deserializer)?;

    LevelFilter::from_str(&s).map_err(D::Error::custom)
}

fn from_bind_addr<'de, D>(deserializer: D) -> Result<IpAddr, D::Error>
where
    D: Deserializer<'de>,
{
    use serde::de::Error as _;
    let s: String = Deserialize::deserialize(deserializer)?;

    s.parse::<IpAddr>()
        .ok()
        .or_else(|| parse_bracketed_addr(&s))
        .ok_or_else(|| D::Error::custom(format!("invalid IP address `{s}`")))
}

fn from_secs_f64<'de, D>(deserializer: D) -> Result<Duration, D::Error>
where
    D: Deserializer<'de>,
{
    use serde::de::Error as _;
    let s: f64 = Deserialize::deserialize(deserializer)?;

    Duration::try_from_secs_f64(s).map_err(D::Error::custom)
}

fn from_usize_with_magnitude<'de, D>(deserializer: D) -> Result<usize, D::Error>
where
    D: Deserializer<'de>,
{
    use serde::de::Error as _;
    let s: String = Deserialize::deserialize(deserializer)?;

    parse_usize_with_magnitude(&s).map_err(D::Error::custom)
}

/// Failure while parsing a magnitude-suffixed size (`42 Gi`).
#[derive(Debug, thiserror::Error)]
enum MagnitudeError {
    #[error("Invalid number:  {0}")]
    Number(#[from] std::num::ParseIntError),
    #[error("Multiplication overflow")]
    Overflow,
    #[error("Invalid magnitude `{0}`, expected `k`, `Ki`, `M`, `Mi`, `G` or `Gi`")]
    InvalidMagnitude(Box<str>),
}

macro_rules! impl_parse_with_magnitude {
    ($name:ident, $T:ty) => {
        fn $name(s: &str) -> Result<$T, MagnitudeError> {
            let s = s.trim();

            let bare_err = match s.parse::<$T>() {
                Ok(val) => return Ok(val),
                Err(err) => err,
            };

            // Nothing to split on: the value is empty or overflows the
            // target type, so report why the plain number failed rather
            // than blaming a magnitude suffix that was never written.
            let Some(x) = s.find(|c| !char::is_ascii_digit(&c)) else {
                return Err(MagnitudeError::Number(bare_err));
            };

            let (val, mag) = s.split_at(x);

            let val = val.parse::<$T>()?;
            let mag = mag.trim();

            let factor: $T = match mag {
                "k" => 1000,
                "Ki" => 1024,
                "M" => 1000 * 1000,
                "Mi" => 1024 * 1024,
                "G" => 1000 * 1000 * 1000,
                "Gi" => 1024 * 1024 * 1024,
                _ => return Err(MagnitudeError::InvalidMagnitude(mag.into())),
            };

            val.checked_mul(factor).ok_or(MagnitudeError::Overflow)
        }
    };
}

impl_parse_with_magnitude!(parse_usize_with_magnitude, usize);
impl_parse_with_magnitude!(parse_u64_with_magnitude, u64);

fn from_nonzero_usize_with_magnitude<'de, D>(
    deserializer: D,
) -> Result<Option<NonZero<usize>>, D::Error>
where
    D: Deserializer<'de>,
{
    use serde::de::Error as _;
    let s: String = Deserialize::deserialize(deserializer)?;

    parse_usize_with_magnitude(&s)
        .map(NonZero::new)
        .map_err(D::Error::custom)
}

fn from_nonzero_u64_with_magnitude<'de, D>(
    deserializer: D,
) -> Result<Option<NonZero<u64>>, D::Error>
where
    D: Deserializer<'de>,
{
    use serde::de::Error as _;
    let s: String = Deserialize::deserialize(deserializer)?;

    parse_u64_with_magnitude(&s)
        .map(NonZero::new)
        .map_err(D::Error::custom)
}

fn statuscode_from_u16<'de, D>(deserializer: D) -> Result<StatusCode, D::Error>
where
    D: Deserializer<'de>,
{
    use serde::de::Error as _;
    let v: u16 = Deserialize::deserialize(deserializer)?;

    StatusCode::from_u16(v).map_err(D::Error::custom)
}

fn from_nonzero_usize<'de, D>(deserializer: D) -> Result<Option<NonZero<usize>>, D::Error>
where
    D: Deserializer<'de>,
{
    let u: usize = Deserialize::deserialize(deserializer)?;

    Ok(NonZero::new(u))
}

fn from_nonzero_u64<'de, D>(deserializer: D) -> Result<Option<NonZero<u64>>, D::Error>
where
    D: Deserializer<'de>,
{
    let u: u64 = Deserialize::deserialize(deserializer)?;

    Ok(NonZero::new(u))
}

/// DNS-only label-string validator: caller has already excluded any
/// IPv6/colon form.
#[must_use]
fn is_valid_dns_label_string(domain: &str) -> bool {
    /* No unicode characters allowed for now */

    let bytes = domain.as_bytes();
    let len = bytes.len();
    if len == 0 || len > 253 {
        return false;
    }

    for part in bytes.split(|&b| b == b'.') {
        let plen = part.len();
        if plen == 0 || plen > 63 {
            return false;
        }
        // RFC 1035: a label must not start or end with a hyphen.
        if part[0] == b'-' || part[plen - 1] == b'-' {
            return false;
        }
        for &b in part {
            if b != b'-' && !b.is_ascii_alphanumeric() {
                return false;
            }
        }
    }

    true
}

/// Validator for a `*.` wildcard allow-list entry (the whole entry, `*`
/// included).
///
/// A wildcard must cover at least two further labels - `*.org` would hand
/// a whole TLD to the proxy - and must not look like a partial IPv4
/// address (`*.1.1`), which no `Ipv4Addr`-normalised lookup could ever
/// match.
#[must_use]
fn is_valid_wildcard(domain: &str) -> bool {
    let Some(suffix) = domain.strip_prefix("*.") else {
        return false;
    };

    suffix.contains('.') && is_valid_dns_label_string(suffix) && !ends_in_a_number(suffix)
}

/// Whether a DNS label string's last label is numeric: all decimal digits,
/// or `0x`/`0X` and hex digits (the WHATWG URL "ends in a number" rule).
/// No top-level domain is numeric (RFC 3696 §2), and `inet_aton`-style
/// resolvers read such a name as an IPv4 address in another notation
/// (`2130706433`, `0x7f.1`, `127.1`, `01.2.3.4`): a second spelling of an
/// address host, with its own cache tree and allow-list identity.
#[must_use]
fn ends_in_a_number(domain: &str) -> bool {
    let last = domain.rsplit('.').next().unwrap_or(domain);
    if !last.is_empty() && last.bytes().all(|b| b.is_ascii_digit()) {
        return true;
    }
    last.strip_prefix("0x")
        .or_else(|| last.strip_prefix("0X"))
        .is_some_and(|hex| hex.bytes().all(|b| b.is_ascii_hexdigit()))
}

#[must_use]
fn is_port(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit())
}

fn warn_if_relative(warnings: &mut Vec<String>, key: &str, path: &Path) {
    if !path.is_absolute() {
        warnings.push(format!(
            "{key} {} is not an absolute path; it resolves against the daemon working directory (`/` under systemd) - use an absolute path",
            path.log_path()
        ));
    }
}

#[derive(Debug)]
pub(crate) struct LoadedConfig {
    pub(crate) config: Config,
    /// The default configuration file was absent and the built-in defaults
    /// were used instead.  Never set for an explicitly named file, whose
    /// absence is an error.
    pub(crate) defaults_used: bool,
    /// Non-fatal findings of [`Config::validate`], one log line each.
    pub(crate) warnings: Vec<String>,
}

impl Config {
    /// The overrides are applied on top of the values from the configuration
    /// file (or the built-in defaults when no file is loaded). A non-default
    /// `file` that does not exist is always an error, even when the
    /// overrides are supplied.
    pub(crate) fn load(
        file: &Path,
        cache_directory: Option<PathBuf>,
        database_path: Option<PathBuf>,
        bind: Option<BindOverride>,
    ) -> Result<LoadedConfig, ConfigError> {
        let (mut config, defaults_used) = match std::fs::read_to_string(file) {
            Ok(content) => (
                Self::from_toml(&content).map_err(ConfigError::Parse)?,
                false,
            ),
            Err(err)
                if err.kind() == std::io::ErrorKind::NotFound
                    && file == Path::new(DEFAULT_CONFIGURATION_PATH) =>
            {
                (Self::default(), true)
            }
            Err(err) => {
                return Err(ConfigError::Read {
                    path: file.to_path_buf(),
                    source: err,
                });
            }
        };

        if let Some(path) = cache_directory {
            config.cache_directory = path;
        }
        if let Some(path) = database_path {
            config.database_path = path.into();
        }
        if let Some(bind) = bind {
            config.apply_bind(bind);
        }

        let warnings = config.validate()?;

        Ok(LoadedConfig {
            config,
            defaults_used,
            warnings,
        })
    }

    /// Parse a TOML document, recording which top-level keys it spells out
    /// (see [`Self::is_set`]) before deserializing it without the
    /// [`REMOVED_OPTIONS`].
    ///
    /// Parses to a spanned table first so unknown-key and type errors keep
    /// their line/column information.
    fn from_toml(content: &str) -> Result<Self, toml::de::Error> {
        let mut table = toml::de::DeTable::parse(content)?;
        let present = table
            .get_ref()
            .keys()
            .map(|key| key.get_ref().to_string())
            .collect();
        for key in REMOVED_OPTIONS {
            table.get_mut().remove(*key);
        }
        let mut config = Self::deserialize(toml::de::Deserializer::from(table))?;
        config.present = present;
        Ok(config)
    }

    /// Whether the configuration file spelled out `key` as a top-level entry,
    /// regardless of the value it assigned. `false` for built-in defaults and
    /// CLI overrides.
    fn is_set(&self, key: &str) -> bool {
        self.present.contains(key)
    }

    fn apply_bind(&mut self, bind: BindOverride) {
        let BindOverride { addr, port } = bind;

        if let Some(addr) = addr {
            self.bind_addr = addr;
        }
        if let Some(port) = port {
            self.bind_port = port;
        }
    }

    fn validate(&mut self) -> Result<Vec<String>, ConfigError> {
        let mut warnings: Vec<String> = Vec::new();
        // TODO: check bind_addr.is_documentation() once stable: https://github.com/rust-lang/rust/issues/27709
        if let IpAddr::V6(addr) = self.bind_addr
            && addr.is_unicast_link_local()
        {
            invalid!(
                "Invalid bind_addr `{addr}`: a link-local IPv6 address is bound only together with a zone identifier, which is not supported; listen on `::` or on a global or unique-local address"
            );
        }

        if let LogDestination::File(ref path) = self.log_file {
            if path.as_os_str().is_empty() {
                invalid!("Invalid log_file value: must not be empty");
            }

            warn_if_relative(&mut warnings, "log_file", path);
        }

        {
            const MIN_TIMEOUT: Duration = Duration::from_secs(1);

            for (key, value, max) in [
                (
                    "database_slow_timeout",
                    self.database_slow_timeout,
                    Duration::from_mins(1),
                ),
                ("http_timeout", self.http_timeout, Duration::from_mins(6)),
                (
                    "client_idle_timeout",
                    self.client_idle_timeout,
                    Duration::from_hours(1),
                ),
                (
                    "upstream_retry_budget",
                    self.upstream_retry_budget,
                    Duration::from_mins(10),
                ),
            ] {
                if value < MIN_TIMEOUT || value > max {
                    invalid!(
                        "Invalid {key} value of {}s: must be between {}s and {}s",
                        value.as_secs_f32(),
                        MIN_TIMEOUT.as_secs_f32(),
                        max.as_secs_f32()
                    );
                }
            }
        }

        if self.client_idle_timeout < self.http_timeout {
            warnings.push(format!(
                "client_idle_timeout ({}s) is smaller than http_timeout ({}s); slow clients may be disconnected during request-header read while comparable upstream operations are still allowed to complete",
                self.client_idle_timeout.as_secs_f32(),
                self.http_timeout.as_secs_f32()
            ));
        }

        if self.database_slow_timeout > self.http_timeout {
            warnings.push(format!(
                "database_slow_timeout ({}s) is greater than http_timeout ({}s); HTTP requests will time out before slow-database warnings fire",
                self.database_slow_timeout.as_secs_f32(),
                self.http_timeout.as_secs_f32()
            ));
        }

        if self.upstream_retry_budget < self.http_timeout {
            warnings.push(format!(
                "upstream_retry_budget ({}s) is smaller than http_timeout ({}s); a single slow upstream connect can consume the whole envelope, leaving no room to retry",
                self.upstream_retry_budget.as_secs_f32(),
                self.http_timeout.as_secs_f32()
            ));
        }

        if !(1..=128).contains(&self.client_ipv6_prefix_len) {
            invalid!(
                "Invalid client_ipv6_prefix_len value of {}: must be between 1 and 128",
                self.client_ipv6_prefix_len
            );
        }

        if self.buffer_size < 1024 || self.buffer_size > 1024 * 1024 * 1024 {
            invalid!(
                "Invalid buffer_size value of {}: must be between 1KiB and 1GiB",
                self.buffer_size
            );
        }

        if self.buffer_size > 16 * 1024 * 1024 {
            warnings.push(format!(
                "buffer_size of {} is very large; consider a smaller value to avoid excessive memory usage",
                self.buffer_size
            ));
        }

        if let Some(quota) = self.disk_quota
            && quota < nonzero!(200 * 1024 * 1024)
        {
            warnings.push(format!(
                "disk_quota of {} is very small; consider a larger value to avoid requests being rejected",
                HumanFmt::Size(quota.get())
            ));
        }

        if let Some(max_object_size) = self.max_object_size {
            if max_object_size < VOLATILE_UNKNOWN_CONTENT_LENGTH_UPPER {
                invalid!(
                    "Invalid max_object_size value of {max_object_size}: must be at least the volatile unknown content length upper bound of {VOLATILE_UNKNOWN_CONTENT_LENGTH_UPPER}"
                )
            }

            if max_object_size < nonzero!(100 * 1024 * 1024) {
                warnings.push(format!(
                    "max_object_size of {} is very small; consider a larger value to avoid requests being rejected",
                    HumanFmt::Size(max_object_size.get())
                ));
            }
            if let Some(quota) = self.disk_quota
                && max_object_size > quota
            {
                warnings.push(format!(
                    "max_object_size of {} exceeds disk_quota ({}); the smaller bound (disk_quota) wins",
                    max_object_size.get(),
                    quota.get()
                ));
            }
        }

        if self
            .byhash_retention_days
            .checked_mul(nonzero!(24 * 60 * 60))
            .is_none()
        {
            invalid!(
                "Invalid byhash_retention_days value of {}: Overflow",
                self.byhash_retention_days
            );
        }

        if self.byhash_retention_days > nonzero!(365) {
            warnings.push(format!(
                "byhash_retention_days of {} is very large; consider a smaller value to avoid excessive disk usage",
                self.byhash_retention_days.get()
            ));
        }

        if let Some(days) = self.usage_retention_days
            && days.checked_mul(nonzero!(24 * 60 * 60)).is_none()
        {
            invalid!(
                "Invalid usage_retention_days value of {}: Overflow",
                days.get()
            );
        }

        if self.db_channel_capacity > nonzero!(4096) {
            invalid!(
                "Invalid db_channel_capacity value of {}: must be between 1 and 4096",
                self.db_channel_capacity
            );
        }

        if self.db_batch_flush_max_count > nonzero!(4096) {
            invalid!(
                "Invalid db_batch_flush_max_count value of {}: must be between 1 and 4096",
                self.db_batch_flush_max_count
            );
        }

        if self.db_batch_flush_interval_secs > nonzero!(300) {
            invalid!(
                "Invalid db_batch_flush_interval_secs value of {}: must be between 1 and 300",
                self.db_batch_flush_interval_secs
            );
        }

        // A remap is an alias whose downloads go to the common name as
        // well, so the two share one list, one set of conflict rules and
        // one `Database::merge_alias_rows` migration.
        for mut remap in std::mem::take(&mut self.remaps) {
            remap.remap = true;
            self.aliases.push(remap);
        }

        for alias in &mut self.aliases {
            alias.aliases.sort_unstable();
        }

        for (pos, alias) in self.aliases.iter().enumerate() {
            let lists = |group: &Alias, host: &CacheHost| {
                group
                    .aliases
                    .binary_search_by_key(&host.as_str(), |a| a.as_str())
                    .is_ok()
            };

            // A main listed as its own alias names one mirror row as both
            // the alias row and its main: `Database::merge_alias_rows`
            // would fold that row into itself and delete it, with its
            // origins, on every start.
            if lists(alias, &alias.main) {
                invalid!(
                    "{} {} lists itself as one of its aliases",
                    alias.noun(),
                    alias.main
                );
            }

            if let Some(falias) = self.aliases[pos + 1..].iter().find(|ialias| {
                ialias.main == alias.main
                    || lists(ialias, &alias.main)
                    || lists(alias, &ialias.main)
                    || ialias
                        .aliases
                        .iter()
                        .any(|a| alias.aliases.binary_search(a).is_ok())
            }) {
                invalid!(
                    "{} {} conflicts with {} {}",
                    alias.noun(),
                    alias.main,
                    falias.noun().to_ascii_lowercase(),
                    falias.main
                );
            }
        }

        self.allowed_mirror_ports.sort_unstable();
        self.https_tunnel_allowed_ports.sort_unstable();
        self.https_tunnel_allowed_mirrors.sort_unstable();

        for alias in self.aliases.iter().filter(|alias| alias.remap) {
            if !self.allowed_mirrors.iter().any(|a| a.permits(&alias.main)) {
                invalid!(
                    "remap target `{}` is not permitted by allowed_mirrors",
                    alias.main
                );
            }
        }

        if !self.allowed_mirrors.is_empty() {
            for mirror in &self.http_only_mirrors {
                let Some(mirror) = mirror.host() else {
                    continue;
                };

                if !self.allowed_mirrors.iter().any(|a| a.permits(mirror)) {
                    warnings.push(format!(
                        "http_only_mirrors entry `{mirror}` is not permitted by allowed_mirrors"
                    ));
                }
            }

            for alias in &self.aliases {
                if !alias.remap && !self.allowed_mirrors.iter().any(|a| a.permits(&alias.main)) {
                    warnings.push(format!(
                        "alias target `{}` is not permitted by allowed_mirrors",
                        alias.main
                    ));
                }

                // An alias of a plain group is a mirror of its own, which
                // may well be left out; a remapped name serves no purpose
                // but to be requested.
                for host in alias.aliases.iter().filter(|_| alias.remap) {
                    if !self.allowed_mirrors.iter().any(|a| a.permits(host)) {
                        warnings.push(format!(
                            "remaps entry `{host}` is not permitted by allowed_mirrors; requests naming it are refused"
                        ));
                    }
                }
            }
        }

        // A link-local address is only reachable through a zone identifier,
        // which the host parser refuses (a zone names an interface of this
        // machine, not a mirror). The entry parses, so say why every dial
        // of it will fail.
        let link_local = [
            (
                "allowed_mirrors",
                self.allowed_mirrors
                    .iter()
                    .filter_map(ConfigDomainName::host)
                    .collect::<Vec<_>>(),
            ),
            (
                "http_only_mirrors",
                self.http_only_mirrors
                    .iter()
                    .filter_map(ConfigDomainName::host)
                    .collect(),
            ),
            (
                "aliases",
                self.aliases
                    .iter()
                    .filter(|alias| !alias.remap)
                    .flat_map(|alias| {
                        std::iter::once::<&DomainName>(&alias.main)
                            .chain(alias.aliases.iter().map(|a| &**a))
                    })
                    .collect(),
            ),
            (
                "remaps",
                self.aliases
                    .iter()
                    .filter(|alias| alias.remap)
                    .flat_map(|alias| {
                        std::iter::once::<&DomainName>(&alias.main)
                            .chain(alias.aliases.iter().map(|a| &**a))
                    })
                    .collect(),
            ),
            (
                "https_tunnel_allowed_mirrors",
                self.https_tunnel_allowed_mirrors.iter().collect(),
            ),
        ];
        for (key, hosts) in link_local {
            for host in hosts.into_iter().filter(|h| h.is_ipv6_link_local()) {
                warnings.push(format!(
                    "{key} entry `{host}` is a link-local IPv6 address, reachable only through a zone identifier, which is not supported; every connection to it fails (list a global or unique-local address of the mirror)"
                ));
            }
        }

        if !self.https_tunnel_enabled {
            for key in [
                "https_tunnel_allowed_ports",
                "https_tunnel_allowed_mirrors",
                "https_tunnel_max_connections_per_client",
            ] {
                if self.is_set(key) {
                    warnings.push(format!(
                        "{key} is set but has no effect while https_tunnel_enabled is false"
                    ));
                }
            }
        }

        let http_default_permitted = port_permitted(&self.allowed_mirror_ports, None, false);
        if !http_default_permitted {
            warnings.push(
                "allowed_mirror_ports does not list 80, so HTTP proxy requests for mirrors on the default port are refused with 403 before HTTPS upgrade. List 80 to allow those requests"
                    .to_string(),
            );
        }

        if self.allowed_mirror_ports.is_empty() {
            warnings.push(
                "allowed_mirror_ports is empty, which permits requests to every port on an allowed mirror (unlike allowed_mirrors, where empty permits nothing); list the ports to restrict them"
                    .to_string(),
            );
        } else if !port_permitted(&self.allowed_mirror_ports, None, true) {
            // An https upgrade of a mirror named without a port dials 443.
            match self.https_upgrade_mode {
                HttpsUpgradeMode::Always => invalid!(
                    "Invalid allowed_mirror_ports: https_upgrade_mode is Always, which fetches a mirror named without a port over https on port 443, but 443 is not listed"
                ),
                HttpsUpgradeMode::Auto if http_default_permitted => warnings.push(
                    "allowed_mirror_ports does not list 443, so mirrors named without a port are fetched over plain http although https_upgrade_mode is Auto; list 443 or set https_upgrade_mode to Never"
                        .to_string(),
                ),
                HttpsUpgradeMode::Auto | HttpsUpgradeMode::Never => {}
            }
        }

        // Both GET and CONNECT use the proxy client list. The shipped
        // defaults allow no targets for either service.
        let tunnel_configured =
            self.https_tunnel_enabled && !self.https_tunnel_allowed_mirrors.is_empty();
        let proxy_configured = !self.allowed_mirrors.is_empty() || tunnel_configured;
        if proxy_configured && self.allowed_proxy_clients.is_empty() {
            let service = if self.allowed_mirrors.is_empty() {
                "open CONNECT tunnels to permitted mirrors"
            } else {
                "use the proxy"
            };
            warnings.push(format!(
                "allowed_proxy_clients is empty, so every host that can reach the listener may {service}. List the client networks it should serve"
            ));
        }

        // The web interface shows the logs, every client's address and
        // traffic, and the mirror URLs (a private repository's token
        // included); inheriting the proxy list hands that to every client.
        if self
            .allowed_webif_clients
            .as_ref()
            .is_some_and(Vec::is_empty)
            && !self.bind_addr.to_canonical().is_loopback()
        {
            warnings.push(
                "allowed_webif_clients is explicitly empty, so every host that can reach the listener may view the logs, client addresses and traffic, and mirror URLs. List the administrators' addresses"
                    .to_string(),
            );
        } else if proxy_configured
            && self.allowed_webif_clients.is_none()
            && (self.allowed_proxy_clients.is_empty()
                || !self
                    .allowed_proxy_clients
                    .iter()
                    .all(IpNetOrAddr::is_loopback))
        {
            warnings.push(
                "allowed_webif_clients is unset, so the web interface admits every proxy client, and shows each of them the logs, the other clients' addresses and traffic, and the mirror URLs; set allowed_webif_clients to the administrators' addresses (e.g. ['127.0.0.1', '::1'])"
                    .to_string(),
            );
        }

        // Tunneling is off by default, so reaching here means the operator
        // enabled it without listing a single permitted target.
        if self.https_tunnel_enabled && self.https_tunnel_allowed_mirrors.is_empty() {
            warnings.push(
                "https_tunnel_enabled is true but https_tunnel_allowed_mirrors is empty; every CONNECT request will be refused (list the tunnel targets, or disable https_tunnel_enabled)"
                    .to_string(),
            );
        }

        if self.https_upgrade_mode == HttpsUpgradeMode::Never && !self.https_tunnel_enabled {
            warnings.push(
                "https_upgrade_mode is Never and https_tunnel_enabled is false; clients have no encrypted path to mirrors"
                    .to_string(),
            );
        }

        // The sibling mirror list is fail-closed, so an operator who clears
        // this one is likely expecting "no ports" rather than "every port".
        if self.https_tunnel_enabled && self.https_tunnel_allowed_ports.is_empty() {
            warnings.push(
                "https_tunnel_allowed_ports is empty, which permits CONNECT to every port on a permitted mirror (unlike https_tunnel_allowed_mirrors, where empty permits nothing); list the ports to restrict them"
                    .to_string(),
            );
        }

        if self.https_tunnel_enabled {
            const TYPICAL_TLS_PORTS: &[u16] = &[443, 8443];

            let unusual = self
                .https_tunnel_allowed_ports
                .iter()
                .filter(|p| !TYPICAL_TLS_PORTS.contains(&p.get()))
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ");
            if !unusual.is_empty() {
                warnings.push(format!(
                    "https_tunnel_allowed_ports contains non-TLS-typical port(s): {unusual}"
                ));
            }
        }

        // Deliberately a value comparison, not `is_set`: this is a hard
        // error, and spelling out the default (`rate_check_timeframe = 30`)
        // next to a disabled `min_download_rate` must keep starting the daemon.
        if self.min_download_rate.is_none()
            && self.rate_check_timeframe != DEFAULT_RATE_CHECK_TIMEFRAME
        {
            invalid!(
                "rate_check_timeframe is set to {}s but min_download_rate is disabled",
                self.rate_check_timeframe
            );
        }

        let (soft_limit, _hard) = fd_usage::nofile_limit();
        warnings.extend(client_counter::fd_limit_warning(
            self.max_connections,
            soft_limit,
        ));

        if self.is_set("client_ipv6_prefix_len")
            && self.max_connections_per_client_ip.is_none()
            && (!self.https_tunnel_enabled
                || self.https_tunnel_max_connections_per_client.is_none())
        {
            warnings.push(
                "client_ipv6_prefix_len is set but has no effect while no per-client cap (max_connections_per_client_ip, https_tunnel_max_connections_per_client) is active"
                    .to_string(),
            );
        }

        if self.rate_check_timeframe > nonzero!(360) {
            invalid!(
                "Invalid rate_check_timeframe value of {}s: must be between 1s and 360s",
                self.rate_check_timeframe
            );
        }

        if self.min_download_rate.is_some() && self.rate_check_timeframe < nonzero!(5) {
            warnings.push(format!(
                "rate_check_timeframe of {}s is very short; consider at least 5s to avoid premature cancellations",
                self.rate_check_timeframe
            ));
        }

        for key in REMOVED_OPTIONS {
            if self.is_set(key) {
                warnings.push(format!(
                    "{key} is no longer supported and is ignored; remove it from the configuration"
                ));
            }
        }

        if !self.experimental_parallel_hack_enabled
            && [
                "experimental_parallel_hack_maxparallel",
                "experimental_parallel_hack_statuscode",
                "experimental_parallel_hack_retryafter",
                "experimental_parallel_hack_factor",
                "experimental_parallel_hack_minsize",
            ]
            .into_iter()
            .any(|key| self.is_set(key))
        {
            warnings.push(
                "experimental_parallel_hack options are set but experimental_parallel_hack_enabled is false".to_string(),
            );
        }

        if !self.experimental_parallel_hack_factor.is_normal()
            || self.experimental_parallel_hack_factor <= 0.0
            || self.experimental_parallel_hack_factor > 1.0
        {
            invalid!(
                "Invalid experimental_parallel_hack_factor of {}: must be between 0 and 1",
                self.experimental_parallel_hack_factor
            );
        }

        if self.experimental_parallel_hack_retryafter < 1
            || self.experimental_parallel_hack_retryafter > 300
        {
            invalid!(
                "Invalid experimental_parallel_hack_retryafter value of {}: must be between 1 and 300",
                self.experimental_parallel_hack_retryafter
            );
        }

        if !self.experimental_parallel_hack_statuscode.is_client_error()
            && !self.experimental_parallel_hack_statuscode.is_server_error()
        {
            invalid!(
                "Invalid experimental_parallel_hack_statuscode of {}: must be a 4xx or 5xx status",
                self.experimental_parallel_hack_statuscode
            );
        }

        if self.experimental_parallel_hack_enabled
            && let Some(minsize) = self.experimental_parallel_hack_minsize
        {
            // Quota admission rounds a size up to whole blocks, so the
            // largest object a quota admits is the quota rounded down.
            let tightest_bound = [
                ("max_object_size", self.max_object_size.map(NonZero::get)),
                (
                    "disk_quota",
                    self.disk_quota
                        .map(|quota| quota.get() / QUOTA_BLOCK_SIZE * QUOTA_BLOCK_SIZE),
                ),
            ]
            .into_iter()
            .filter_map(|(name, largest)| largest.map(|largest| (name, largest)))
            .min_by_key(|&(_, largest)| largest);
            if let Some((name, largest)) = tightest_bound
                && minsize.get() >= largest
            {
                warnings.push(format!(
                    "experimental_parallel_hack_minsize ({}) meets or exceeds the largest object {name} admits ({}), so no eligible object can trigger it. Lower experimental_parallel_hack_minsize to enable the nudge",
                    HumanFmt::Size(minsize.get()),
                    HumanFmt::Size(largest)
                ));
            }
        }

        if self.verify_checksums && self.verify_checksums_max_entries.get() < 10_000 {
            warnings.push(format!(
                "verify_checksums_max_entries ({}) is very low; checksum verification coverage of .deb files will be poor",
                self.verify_checksums_max_entries
            ));
        }

        if self.verify_checksums_throttle_cap < self.verify_checksums_throttle_base {
            warnings.push(format!(
                "verify_checksums_throttle_cap ({}s) is below verify_checksums_throttle_base ({}s); the cap will be raised to the base",
                self.verify_checksums_throttle_cap.as_secs_f64(),
                self.verify_checksums_throttle_base.as_secs_f64()
            ));
        }

        if !self.verify_checksums {
            // An explicit 0 means deliberately disabled -- no warning.
            for (name, value) in [
                (
                    "verify_checksums_throttle_base",
                    self.verify_checksums_throttle_base,
                ),
                (
                    "verify_checksums_throttle_cap",
                    self.verify_checksums_throttle_cap,
                ),
            ] {
                if self.is_set(name) && !value.is_zero() {
                    warnings.push(format!(
                        "{name} ({}s) has no effect while verify_checksums is disabled",
                        value.as_secs_f64()
                    ));
                }
            }
        }

        if self.cache_directory.as_os_str().is_empty() {
            invalid!("Invalid cache_directory value: must not be empty");
        }
        warn_if_relative(&mut warnings, "cache_directory", &self.cache_directory);

        if self.database_path.as_os_str().is_empty() {
            invalid!("Invalid database_path value: must not be empty");
        }
        warn_if_relative(&mut warnings, "database_path", &self.database_path);

        Ok(warnings)
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::error::ErrorReport;

    fn client_acls(entry: &str) -> Config {
        Config::from_toml(&format!(
            "allowed_proxy_clients = ['{entry}']\nallowed_webif_clients = ['{entry}']"
        ))
        .expect("valid client ACLs")
    }

    #[test]
    fn mapped_client_acls_match_their_ipv4_address_or_subnet() {
        use crate::{client_info::ClientInfo, request_dispatch::client_permitted};

        for (mapped, plain, inside, outside) in [
            ("::ffff:192.0.2.1", "192.0.2.1", "192.0.2.1", "192.0.2.2"),
            ("::FFFF:c000:201", "192.0.2.1", "192.0.2.1", "192.0.2.2"),
            (
                "::ffff:192.0.2.129/120",
                "192.0.2.0/24",
                "192.0.2.255",
                "192.0.3.1",
            ),
            (
                "::ffff:192.0.2.1/128",
                "192.0.2.1/32",
                "192.0.2.1",
                "192.0.2.2",
            ),
            ("::ffff:0:0/96", "0.0.0.0/0", "203.0.113.1", "::1"),
        ] {
            let config = client_acls(mapped);
            let canonical = client_acls(plain);
            assert_eq!(
                config.allowed_proxy_clients, canonical.allowed_proxy_clients,
                "{mapped}"
            );
            assert_eq!(
                config.allowed_webif_clients, canonical.allowed_webif_clients,
                "{mapped}"
            );
            let v4: Ipv4Addr = inside.parse().expect("IPv4 test client");
            for (ip, permitted) in [
                (IpAddr::V4(v4), true),
                (IpAddr::V6(v4.to_ipv6_mapped()), true),
                (outside.parse().expect("excluded test client"), false),
            ] {
                let client = ClientInfo::new(std::net::SocketAddr::new(ip, 1234));
                for acl in [
                    config.allowed_proxy_clients.as_slice(),
                    config.allowed_webif_clients.as_deref().expect("web ACL"),
                ] {
                    assert_eq!(client_permitted(acl, &client), permitted, "{mapped}, {ip}");
                }
            }
        }
    }

    #[test]
    fn native_and_broad_ipv6_client_acls_keep_their_address_family() {
        for (entry, inside) in [
            ("::192.0.2.1", "::192.0.2.1"),
            ("2001:db8::1234/64", "2001:db8::1"),
            ("::ffff:192.0.2.1/95", "::fffe:192.0.2.1"),
            ("::/0", "::1"),
        ] {
            let config = client_acls(entry);
            let acl = &config.allowed_proxy_clients[0];
            assert!(
                matches!(
                    acl,
                    IpNetOrAddr::Addr(IpAddr::V6(_)) | IpNetOrAddr::Net(IpNet::V6(_))
                ),
                "{entry}"
            );
            assert!(
                acl.contains(&inside.parse().expect("IPv6 client")),
                "{entry}"
            );
            assert!(
                !acl.contains(&IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
                "{entry}"
            );
        }
    }

    #[test]
    fn malformed_client_acl_subnets_are_rejected() {
        // ipnet accepted these before 2.12.3 (krisprice/ipnet#32, #77); other
        // parsers read a leading-zero octet as octal.
        for entry in ["010.0.0.0/8", "::ffff:010.0.0.1/128", "1:2:3:4:5:6:7::8/64"] {
            for key in ["allowed_proxy_clients", "allowed_webif_clients"] {
                assert!(
                    Config::from_toml(&format!("{key} = ['{entry}']")).is_err(),
                    "{key} accepted {entry}"
                );
            }
        }
    }

    fn bind(s: &str) -> BindOverride {
        let parsed = s.parse::<BindOverride>();
        assert!(parsed.is_ok(), "`{s}` should parse: {parsed:?}");
        parsed.expect("asserted above")
    }

    #[test]
    fn test_bind_override_forms() {
        let v4 = IpAddr::from(Ipv4Addr::new(1, 2, 3, 4));
        let localhost = IpAddr::from(Ipv6Addr::LOCALHOST);
        for (input, addr, port) in [
            ("1.2.3.4", Some(v4), None),
            ("0.0.0.0", Some(IpAddr::from(Ipv4Addr::UNSPECIFIED)), None),
            ("::1", Some(localhost), None),
            ("::", Some(IpAddr::from(Ipv6Addr::UNSPECIFIED)), None),
            ("[::1]", Some(localhost), None),
            // A valid IPv6 address, not port 3143 - RFC 4291 elision needs `::`.
            (
                "::3143",
                Some(IpAddr::from(Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 0x3143))),
                None,
            ),
            ("1.2.3.4:3143", Some(v4), Some(3143)),
            ("[::1]:3143", Some(localhost), Some(3143)),
            (":3143", None, Some(3143)),
            (":1", None, Some(1)),
        ] {
            assert_eq!(
                bind(input),
                BindOverride {
                    addr,
                    port: port.and_then(NonZero::new),
                },
                "input `{input}`"
            );
        }
    }

    #[test]
    fn test_bind_override_rejected() {
        for input in [
            "",                // empty
            "3143",            // bare port needs a leading colon
            ":",               // no port digits
            ":0",              // port zero
            ":65536",          // port out of range
            ":-1",             // negative port
            "0.0.0.0:0",       // port zero
            "1.2.3.4:",        // no port digits
            "1.2.3.4:70000",   // port out of range
            "1.2.3.256",       // not an address
            "localhost",       // no name resolution
            "localhost:3143",  // no name resolution
            "[::1",            // unbalanced bracket
            "::1]",            // unbalanced bracket
            "[1.2.3.4]",       // brackets are IPv6-only
            "1.2.3.4:3143:80", // trailing garbage
        ] {
            assert!(
                input.parse::<BindOverride>().is_err(),
                "`{input}` should be rejected"
            );
        }
    }

    #[test]
    fn test_bind_override_error_messages() {
        for (input, expected) in [
            (":0", "invalid port `0` in `:0`: must not be zero"),
            (
                "0.0.0.0:0",
                "invalid port `0` in `0.0.0.0:0`: must not be zero",
            ),
            (
                ":65536",
                "invalid port `65536` in `:65536`: number too large to fit in target type",
            ),
            (
                "1.2.3.4:70000",
                "invalid port `70000` in `1.2.3.4:70000`: number too large to fit in target type",
            ),
            (
                "localhost:3143",
                "invalid bind value `localhost:3143`: expected `ADDR`, `ADDR:PORT` or `:PORT`",
            ),
            (
                "3143",
                "invalid bind value `3143`: expected `ADDR`, `ADDR:PORT` or `:PORT`",
            ),
        ] {
            assert_eq!(
                input.parse::<BindOverride>().unwrap_err(),
                expected,
                "input `{input}`"
            );
        }
    }

    #[test]
    fn test_bind_override_applied() {
        let base = Config::default;

        let mut config = base();
        config.apply_bind(bind("127.0.0.1"));
        assert_eq!(config.bind_addr, IpAddr::from(Ipv4Addr::LOCALHOST));
        assert_eq!(config.bind_port, nonzero!(3142_u16));

        let mut config = base();
        config.apply_bind(bind(":3143"));
        assert_eq!(config.bind_addr, IpAddr::from(Ipv6Addr::UNSPECIFIED));
        assert_eq!(config.bind_port, nonzero!(3143_u16));

        let mut config = base();
        config.apply_bind(bind("127.0.0.1:3143"));
        assert_eq!(config.bind_addr, IpAddr::from(Ipv4Addr::LOCALHOST));
        assert_eq!(config.bind_port, nonzero!(3143_u16));
    }

    #[test]
    fn bind_addr_accepts_a_bracketed_ipv6_address() {
        for (input, expected) in [
            ("::1", IpAddr::from(Ipv6Addr::LOCALHOST)),
            ("[::1]", IpAddr::from(Ipv6Addr::LOCALHOST)),
            ("[::]", IpAddr::from(Ipv6Addr::UNSPECIFIED)),
            ("127.0.0.1", IpAddr::from(Ipv4Addr::LOCALHOST)),
        ] {
            let config = Config::from_toml(&format!("bind_addr = '{input}'\n")).unwrap();
            assert_eq!(config.bind_addr, expected, "input `{input}`");
        }
        for input in ["[127.0.0.1]", "[::1]:3142", "::1%eth0", "localhost", ""] {
            assert!(
                Config::from_toml(&format!("bind_addr = '{input}'\n")).is_err(),
                "input `{input}` parsed"
            );
        }
    }

    #[test]
    fn a_link_local_bind_addr_is_invalid() {
        let mut config = Config::from_toml("bind_addr = 'fe80::1'\n").expect("config parses");
        let err = config.validate().expect_err("link-local accepted");
        assert!(err.to_string().contains("link-local IPv6 address"), "{err}");

        let mut config = Config::default();
        config.apply_bind(bind("[fe80::1]:3143"));
        assert!(config.validate().is_err());

        let mut config = Config::default();
        config.apply_bind(bind("[fd00::1]:3143"));
        config.validate().expect("a unique-local address is fine");
    }

    #[test]
    fn test_parse_size_with_magnitude() {
        for (input, expected) in [
            ("0", Some(0)),
            ("1024", Some(1024)),
            ("1k", Some(1000)),
            ("1Ki", Some(1024)),
            ("1M", Some(1_000_000)),
            ("1Mi", Some(0x0010_0000)),
            ("42 G", Some(42_000_000_000)),
            ("42 Gi", Some(45_097_156_608)),
            ("0x1000", None),
            ("-9999", None),
            ("1K", None),
            ("987ki", None),
            ("-9M", None),
            ("-7 y", None),
        ] {
            assert_eq!(
                parse_usize_with_magnitude(input).ok(),
                expected,
                "input `{input}`"
            );
        }
    }

    #[test]
    fn test_magnitude_without_a_suffix_reports_the_number_error() {
        for input in ["", "   ", "99999999999999999999999999"] {
            let err = parse_u64_with_magnitude(input).expect_err("must not parse");
            assert!(
                err.to_string().starts_with("Invalid number:"),
                "input `{input}`: {err}"
            );
        }
    }

    #[tokio::test]
    async fn sqlite_hosts_keep_owned_arguments_and_decode_canonical_text() {
        use sqlx::Connection as _;

        let mut conn = sqlx::SqliteConnection::connect("sqlite::memory:")
            .await
            .expect("connect");
        for (input, expected) in [
            ("DEB.Debian.ORG", "deb.debian.org"),
            ("192.0.2.1", "192.0.2.1"),
            ("[2001:0DB8:0:0::1]", "2001:db8::1"),
        ] {
            let host = DomainName::new(input).expect("valid host");
            let query = sqlx::query_as::<_, (String, DomainName, ClientHost)>("SELECT ?1, ?1, ?2")
                .bind(host.clone())
                .bind(ClientHost(host.clone()));
            drop(host);

            let (stored, decoded, client) = query.fetch_one(&mut conn).await.expect("roundtrip");
            assert_eq!(stored, expected);
            assert_eq!(decoded.as_str(), expected);
            assert_eq!(client.as_str(), expected);
        }

        let error = sqlx::query_scalar::<_, DomainName>("SELECT 'invalid/host'")
            .fetch_one(&mut conn)
            .await
            .expect_err("invalid database host");
        assert!(
            error
                .to_string()
                .contains("Invalid domain in database `invalid/host`")
        );
    }

    #[test]
    fn exact_hosts_have_the_same_acceptance_in_domain_and_config() {
        for (input, expected) in [
            ("debian.org", true),
            ("salsa.debian.org", true),
            ("metadata.ftp-master.debian.org", true),
            ("", false),
            ("debian..org", false),
            ("debian.f.org", true),
            (
                "debian.abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789AAA.org",
                false,
            ),
            ("-debian.org", false),
            ("debian-.org", false),
            ("d-ebian.org", true),
            ("de-bian.org", true),
            ("deb-ian.org", true),
            ("debi-an.org", true),
            ("deb_ian.org", false),
            (".", false),
            ("..", false),
            ("foo/bar", false),
            ("192.168.1.1", true),
            ("10.0.0.1", true),
            ("127.0.0.1", true),
            ("255.255.255.255", true),
            ("::1", true),
            ("2001:db8::1", true),
            ("fe80::1", true),
            ("::ffff:192.168.1.1", true),
            ("2001:0db8:0000:0000:0000:0000:0000:0001", true),
            (":::1", false),
            ("2001:db8::xyz", false),
            ("2001:db8::1::2", false),
            ("[2001:db8::1]", true),
            ("[2001:db8::1]:8080", false),
        ] {
            assert_eq!(
                DomainName::new(input).is_ok(),
                expected,
                "DomainName: {input}"
            );
            assert_eq!(
                ConfigDomainName::new(input).is_ok(),
                expected,
                "ConfigDomainName: {input}",
            );
        }

        // Exact hosts never accept wildcard patterns.
        for input in [
            "*.debian.org",
            "*e.debian.org",
            "deb.*.debian.org",
            "debian.*",
        ] {
            assert!(DomainName::new(input).is_err(), "DomainName: {input}");
        }
    }

    #[test]
    fn an_ipv6_host_parses_bare_or_bracketed_to_one_canonical_value() {
        let canonical = dn("2001:db8::1");
        for spelling in [
            "2001:db8::1",
            "[2001:db8::1]",
            "[2001:DB8::1]",
            "2001:0db8:0:0:0:0:0:1",
            "[2001:0db8:0000:0000:0000:0000:0000:0001]",
        ] {
            assert_eq!(
                DomainName::new(spelling),
                Ok(canonical.clone()),
                "{spelling}"
            );
        }
        assert_eq!(canonical.as_str(), "2001:db8::1");
        assert_eq!(canonical.format_authority(None), "[2001:db8::1]");
        assert_eq!(canonical.to_string(), "[2001:db8::1]", "logs bracket it");
        assert_eq!(dn("DEB.debian.org").to_string(), "deb.debian.org");
        assert_eq!(dn("[0:0::1]").as_str(), "::1");

        for host in [
            "deb.debian.org",
            "DEB.debian.ORG",
            "192.0.2.1",
            "::1",
            "[::1]",
        ] {
            let parsed = dn(host);
            assert_eq!(DomainName::new(parsed.as_str()), Ok(parsed), "{host}");
        }
    }

    #[test]
    fn a_host_rejection_names_its_reason() {
        for (input, reason) in [
            ("fe80::1%eth0", HostError::ZoneId),
            ("[fe80::1%eth0]", HostError::ZoneId),
            ("[fe80::1%25eth0]", HostError::ZoneId),
            ("[2001:db8::1]:8080", HostError::Port),
            ("deb.debian.org:80", HostError::Port),
            ("192.0.2.1:80", HostError::Port),
            ("[2001:db8::1", HostError::Invalid),
            ("[2001:db8::1]x", HostError::Invalid),
            ("[2001:db8::1]:", HostError::Invalid),
            ("[deb.debian.org]", HostError::Invalid),
            ("[192.0.2.1]", HostError::Invalid),
            ("[]", HostError::Invalid),
            ("foo%bar", HostError::Invalid),
            ("deb.debian.org:http", HostError::Invalid),
        ] {
            assert_eq!(DomainName::new(input), Err(reason), "{input}");
        }
    }

    #[test]
    fn a_name_ending_in_a_number_is_refused() {
        for numeric in [
            "2130706433",
            "1.2.3",
            "127.1",
            "01.2.3.4",
            "0x7f.0.0.1",
            "deb.0x7F",
            "example.0x",
            "192.168.1.256",
        ] {
            assert_eq!(
                DomainName::new(numeric),
                Err(HostError::NumericName),
                "{numeric}"
            );
            assert!(ConfigDomainName::new(numeric).is_err(), "{numeric}");
        }
        assert!(ConfigDomainName::new("*.example.123").is_err());
        for name in [
            "1.example.org",
            "deb9.debian.org",
            "0xdeb.example",
            "example.0xg",
        ] {
            assert!(DomainName::new(name).is_ok(), "{name}");
        }
    }

    #[test]
    fn a_config_entry_takes_a_bracketed_ipv6_host() {
        let cfg = Config::from_toml(
            "allowed_mirrors = ['[2001:db8::1]', '2001:db8::2']\n\
             https_tunnel_allowed_mirrors = ['[2001:DB8::3]']\n\
             aliases = [ ['[2001:db8::1]', ['[2001:db8::4]']] ]\n",
        )
        .expect("bracketed IPv6 hosts are valid configuration");
        let allowed: Vec<_> = cfg
            .allowed_mirrors
            .iter()
            .map(ConfigDomainName::host)
            .collect();
        assert_eq!(
            allowed,
            [Some(&dn("2001:db8::1")), Some(&dn("2001:db8::2"))]
        );
        assert_eq!(cfg.https_tunnel_allowed_mirrors, [dn("2001:db8::3")]);
        assert!(
            resolve_alias(&cfg.aliases, &clh("2001:db8::4"))
                .is_some_and(|main| main.as_str() == "2001:db8::1")
        );

        for (entry, reason) in [
            ("[2001:db8::1]:8080", "a host must not carry a port"),
            ("[fe80::1%eth0]", "IPv6 zone identifiers are not supported"),
            ("deb_ian.org", "not a valid DNS name or IP address"),
        ] {
            let err = Config::from_toml(&format!("allowed_mirrors = ['{entry}']\n"))
                .expect_err("invalid entry");
            let rendered = format!("{}", ErrorReport(&err));
            assert!(
                rendered.contains(&format!("Invalid configuration domain `{entry}`: {reason}")),
                "{entry}: {rendered}"
            );
        }
    }

    #[test]
    fn config_wildcard_patterns_have_explicit_acceptance() {
        for (input, expected) in [
            ("*.debian.org", true),
            ("*e.debian.org", false),
            ("deb.*.debian.org", false),
            ("debian.*", false),
            ("*.org", false),
            ("*.com", false),
            ("*.ftp.debian.org", true),
            ("*", false),
            ("*.", false),
            ("**.debian.org", false),
            ("*-.debian.org", false),
            ("*.debian.org.", false),
            ("*.[2001:db8::1]", false),
            ("*.1.1", false),
            ("*.168.1.1", false),
            ("*.0.0.1", false),
        ] {
            assert_eq!(
                ConfigDomainName::new(input).is_ok(),
                expected,
                "ConfigDomainName: {input}",
            );
        }
    }

    // -----------------------------------------------------------------
    // Alias resolution + host-wrapper helpers
    // -----------------------------------------------------------------

    fn dn(s: &str) -> DomainName {
        DomainName::new(s).expect("test input must be a valid domain")
    }

    fn clh(s: &str) -> ClientHost {
        ClientHost::new(s).expect("test input must be a valid domain")
    }

    fn cah(s: &str) -> CacheHost {
        CacheHost(dn(s))
    }

    /// Build an `Alias` group with the alias list pre-sorted, matching
    /// the invariant `Config::validate` enforces at load time.
    fn alias_group(main: &str, aliases: &[&str]) -> Alias {
        let mut aliases: Vec<ClientHost> = aliases.iter().map(|s| clh(s)).collect();
        aliases.sort_unstable();
        Alias {
            main: cah(main),
            aliases,
            remap: false,
        }
    }

    #[test]
    fn domain_names_are_case_insensitive() {
        let host = DomainName::new("DEB.Debian.ORG").expect("valid");
        assert_eq!(host.as_str(), "deb.debian.org");
        let exact = ConfigDomainName::new("Deb.debian.org").expect("valid");
        assert!(exact.permits(&host));
        assert_eq!(exact.host(), Some(&host));
        let wildcard = ConfigDomainName::new("*.Debian.ORG").expect("valid");
        assert!(wildcard.permits(&host));
    }

    #[test]
    fn an_entry_permits_every_spelling_of_its_host() {
        let entry = ConfigDomainName::new("[2001:db8::1]").expect("valid");
        for spelling in ["2001:db8::1", "[2001:DB8::1]", "[2001:db8:0:0::1]"] {
            assert!(entry.permits(&dn(spelling)), "{spelling}");
        }
        assert!(!entry.permits(&dn("2001:db8::2")));

        let wildcard = ConfigDomainName::new("*.example.org").expect("valid");
        assert!(wildcard.permits(&dn("deb.example.org")));
        assert!(!wildcard.permits(&dn("example.org")));
        assert!(!wildcard.permits(&dn("192.0.2.1")));
    }

    #[test]
    fn resolve_alias_returns_the_main_of_the_owning_group() {
        let debian = || {
            alias_group(
                "deb.debian.org",
                &[
                    "ftp.de.debian.org",
                    "ftp.us.debian.org",
                    "ftp.fr.debian.org",
                ],
            )
        };
        let ubuntu = || alias_group("archive.ubuntu.com", &["de.archive.ubuntu.com"]);
        let solo = || alias_group("solo.example.com", &[]);
        for (groups, host, expected) in [
            (vec![], "deb.debian.org", None),
            (vec![debian()], "ftp.us.debian.org", Some("deb.debian.org")),
            // A main is not implicitly an alias of itself: the cache
            // identity falls back to the client host, which equals the main.
            (vec![debian()], "deb.debian.org", None),
            (vec![debian()], "apt.llvm.org", None),
            (
                vec![debian(), ubuntu()],
                "de.archive.ubuntu.com",
                Some("archive.ubuntu.com"),
            ),
            (vec![solo(), debian()], "solo.example.com", None),
            (
                vec![solo(), debian()],
                "ftp.de.debian.org",
                Some("deb.debian.org"),
            ),
        ] {
            assert_eq!(
                resolve_alias(&groups, &clh(host)).map(|main| main.as_str()),
                expected,
                "{host}"
            );
        }
    }

    #[test]
    fn client_host_as_cache_host_zero_alloc_view() {
        let client = clh("example.test");
        let cache_view = client.as_cache_host();
        assert_eq!(client.as_str(), cache_view.as_str());
        assert_eq!(
            std::ptr::from_ref(client.as_str()).addr(),
            std::ptr::from_ref(cache_view.as_str()).addr(),
        );
    }

    #[test]
    fn pdiff_patches_are_cached_by_default() {
        let cfg = Config::from_toml("").expect("empty config parses");
        assert!(!cfg.reject_pdiff_requests);
    }

    #[test]
    fn verify_checksums_defaults_on() {
        let cfg = Config::from_toml("").expect("empty config parses");
        assert!(cfg.verify_checksums);
        assert_eq!(cfg.verify_checksums_max_entries.get(), 500_000);
    }

    #[test]
    fn verify_throttle_defaults() {
        let cfg = Config::from_toml("").expect("empty config parses");
        assert_eq!(cfg.verify_checksums_throttle_base, Duration::from_secs(30));
        assert_eq!(cfg.verify_checksums_throttle_cap, Duration::from_hours(1));
    }

    #[test]
    fn verify_throttle_overrides_parse() {
        let cfg = Config::from_toml(
            "verify_checksums_throttle_base = 0.5\nverify_checksums_throttle_cap = 60",
        )
        .expect("config parses");
        assert_eq!(
            cfg.verify_checksums_throttle_base,
            Duration::from_millis(500)
        );
        assert_eq!(cfg.verify_checksums_throttle_cap, Duration::from_mins(1));
    }

    #[test]
    fn verify_throttle_cap_below_base_warns() {
        let mut cfg = Config::from_toml(
            "verify_checksums_throttle_base = 60\nverify_checksums_throttle_cap = 30",
        )
        .expect("config parses");
        let warnings = cfg.validate().expect("config validates");
        assert!(
            warnings
                .iter()
                .any(|w| w.contains("the cap will be raised to the base")),
            "expected cap-below-base warning, got: {warnings:?}"
        );
    }

    #[test]
    fn verify_throttle_set_while_verify_off_warns() {
        // Presence, not value, decides: spelling out the default values (the
        // second input) is still "set" and still has no effect.
        for throttle in [
            "verify_checksums_throttle_base = 60\nverify_checksums_throttle_cap = 120",
            "verify_checksums_throttle_base = 30\nverify_checksums_throttle_cap = 3600",
        ] {
            let warnings = warnings_for(&format!("verify_checksums = false\n{throttle}"));
            assert_eq!(
                warnings
                    .iter()
                    .filter(|w| w.contains("has no effect while verify_checksums is disabled"))
                    .count(),
                2,
                "expected warnings for both throttle options, got: {warnings:?}"
            );
        }
    }

    #[test]
    fn verify_throttle_unset_or_zero_while_verify_off_do_not_warn() {
        for toml_input in [
            "verify_checksums = false",
            "verify_checksums = false\nverify_checksums_throttle_base = 0\nverify_checksums_throttle_cap = 0",
        ] {
            let mut cfg = Config::from_toml(toml_input).expect("config parses");
            let warnings = cfg.validate().expect("config validates");
            assert!(
                !warnings
                    .iter()
                    .any(|w| w.contains("has no effect while verify_checksums is disabled")),
                "unexpected warning for `{toml_input}`: {warnings:?}"
            );
        }
    }

    // -----------------------------------------------------------------
    // Defaults and key presence
    // -----------------------------------------------------------------

    fn warnings_for(toml_input: &str) -> Vec<String> {
        let mut cfg = Config::from_toml(toml_input).expect("config parses");
        cfg.validate().expect("config validates")
    }

    #[test]
    fn a_link_local_entry_warns_in_every_host_list() {
        let warnings = warnings_for(
            "allowed_mirrors = ['fe80::1', '2001:db8::1', '[fe80::2]']\n\
             http_only_mirrors = ['fe80::1']\n\
             aliases = [ ['fe80::1', ['fe80::3', 'deb.example.org']] ]\n\
             https_tunnel_enabled = true\n\
             https_tunnel_allowed_mirrors = ['fe80::4']\n",
        );
        let link_local: Vec<_> = warnings
            .iter()
            .filter(|w| w.contains("is a link-local IPv6 address"))
            .collect();
        for expected in [
            "allowed_mirrors entry `[fe80::1]`",
            "allowed_mirrors entry `[fe80::2]`",
            "http_only_mirrors entry `[fe80::1]`",
            "aliases entry `[fe80::1]`",
            "aliases entry `[fe80::3]`",
            "https_tunnel_allowed_mirrors entry `[fe80::4]`",
        ] {
            assert!(
                link_local.iter().any(|w| w.starts_with(expected)),
                "{expected}: {link_local:?}"
            );
        }
        assert_eq!(link_local.len(), 6, "{link_local:?}");
    }

    #[test]
    fn an_ipv4_mapped_address_is_its_ipv4_host() {
        let v4 = dn("192.0.2.1");
        for spelling in [
            "::ffff:192.0.2.1",
            "[::ffff:192.0.2.1]",
            "[::FFFF:c000:201]",
        ] {
            assert_eq!(dn(spelling), v4, "{spelling}");
        }
        assert!(!dn("[::ffff:192.0.2.1]").is_ipv6());
        assert!(
            ConfigDomainName::new("192.0.2.1")
                .expect("valid")
                .permits(&dn("[::ffff:192.0.2.1]"))
        );
        // Only the mapped block folds: the deprecated IPv4-compatible form
        // stays an IPv6 address.
        assert!(dn("::192.0.2.1").is_ipv6());
    }

    #[test]
    fn an_open_client_list_warns() {
        let open = |w: &String| w.starts_with("allowed_proxy_clients is empty");
        let webif = |w: &String| w.starts_with("allowed_webif_clients is unset");

        // As shipped: no mirror, so the proxy serves nobody yet and the
        // `allowed_mirrors` warning is the one to act on.
        let warnings = warnings_for("");
        assert!(!warnings.iter().any(open), "{warnings:?}");
        assert!(!warnings.iter().any(webif), "{warnings:?}");

        let warnings = warnings_for("allowed_mirrors = ['deb.debian.org']\n");
        assert!(warnings.iter().any(open), "{warnings:?}");
        assert!(warnings.iter().any(webif), "{warnings:?}");

        let warnings = warnings_for(
            "allowed_mirrors = ['deb.debian.org']\nallowed_proxy_clients = ['192.168.0.0/16', '::1']\n",
        );
        assert!(!warnings.iter().any(open), "{warnings:?}");
        assert!(
            warnings.iter().any(webif),
            "a LAN list is inherited: {warnings:?}"
        );

        for quiet in [
            "allowed_proxy_clients = ['127.0.0.1', '::1', '127.0.0.0/8']\n",
            "allowed_proxy_clients = ['192.168.0.0/16']\nallowed_webif_clients = ['::1']\n",
            "allowed_proxy_clients = ['192.168.0.0/16']\nallowed_webif_clients = []\n",
        ] {
            let warnings = warnings_for(&format!("allowed_mirrors = ['deb.debian.org']\n{quiet}"));
            assert!(!warnings.iter().any(webif), "{quiet}: {warnings:?}");
        }
        let warnings = warnings_for(
            "allowed_mirrors = ['deb.debian.org']\nallowed_proxy_clients = ['127.0.0.0/7']\n",
        );
        assert!(
            warnings.iter().any(webif),
            "a net reaching past loopback: {warnings:?}"
        );
    }

    #[test]
    fn explicit_open_web_acl_warns_on_a_non_loopback_listener() {
        let open = |w: &String| w.starts_with("allowed_webif_clients is explicitly empty");
        let base = "allowed_proxy_clients = ['127.0.0.1']\nallowed_webif_clients = []";
        assert!(warnings_for(base).iter().any(open));
        let local = format!("{base}\nbind_addr = '::1'");
        assert!(!warnings_for(&local).iter().any(open));
    }

    #[test]
    fn a_tunnel_only_proxy_warns_about_an_open_client_list() {
        let warnings = warnings_for(
            "https_tunnel_enabled = true\nhttps_tunnel_allowed_mirrors = ['deb.debian.org']",
        );
        assert!(
            warnings
                .iter()
                .any(|w| w.starts_with("allowed_proxy_clients is empty")
                    && w.contains("open CONNECT tunnels")),
            "{warnings:?}"
        );
    }

    #[test]
    fn both_empty_tunnel_acls_warn() {
        let warnings = warnings_for(
            "https_tunnel_enabled = true\nhttps_tunnel_allowed_ports = []\nhttps_tunnel_allowed_mirrors = []\n",
        );
        assert!(
            warnings
                .iter()
                .any(|w| w.contains("https_tunnel_allowed_ports is empty")),
            "an empty port list is fail-open and must warn: {warnings:?}"
        );
        assert!(
            warnings
                .iter()
                .any(|w| w.contains("https_tunnel_allowed_mirrors is empty")),
            "an empty mirror list is fail-closed and must warn: {warnings:?}"
        );

        let restricted = warnings_for(
            "https_tunnel_enabled = true\nhttps_tunnel_allowed_ports = [443]\nhttps_tunnel_allowed_mirrors = ['deb.debian.org']\nallowed_mirrors = ['deb.debian.org']\n",
        );
        assert!(
            !restricted
                .iter()
                .any(|w| w.contains("https_tunnel_allowed")),
            "a fully specified tunnel config must not warn: {restricted:?}"
        );
    }

    #[test]
    fn client_ipv6_prefix_len_is_bounded_and_warns_without_a_cap() {
        for invalid in ["client_ipv6_prefix_len = 0", "client_ipv6_prefix_len = 129"] {
            let mut cfg = Config::from_toml(invalid).expect("parses");
            assert!(cfg.validate().is_err(), "{invalid}");
        }
        let no_effect =
            |w: &String| w.starts_with("client_ipv6_prefix_len is set but has no effect");
        assert!(
            !warnings_for("client_ipv6_prefix_len = 48")
                .iter()
                .any(no_effect)
        );
        assert!(
            warnings_for("client_ipv6_prefix_len = 48\nmax_connections_per_client_ip = 0")
                .iter()
                .any(no_effect)
        );
    }

    #[test]
    fn allowed_mirror_ports_without_443_conflicts_with_https_upgrade() {
        let mut always =
            Config::from_toml("allowed_mirror_ports = [80]\nhttps_upgrade_mode = 'Always'")
                .expect("parses");
        assert!(always.validate().is_err());
        let no_443 = |w: &String| w.starts_with("allowed_mirror_ports does not list 443");
        assert!(
            warnings_for("allowed_mirror_ports = [80]")
                .iter()
                .any(no_443)
        );
        assert!(
            !warnings_for("allowed_mirror_ports = [80]\nhttps_upgrade_mode = 'Never'")
                .iter()
                .any(no_443)
        );
        assert!(
            !warnings_for("allowed_mirror_ports = [80, 443]")
                .iter()
                .any(no_443)
        );
    }

    #[test]
    fn allowed_mirror_ports_without_80_warns_before_https_upgrade() {
        let warnings = warnings_for("allowed_mirror_ports = [443]\nhttps_upgrade_mode = 'Always'");
        let no_80 = |w: &String| w.starts_with("allowed_mirror_ports does not list 80");
        assert!(warnings.iter().any(no_80), "{warnings:?}");

        let warnings = warnings_for("allowed_mirror_ports = [8080]");
        assert!(warnings.iter().any(no_80), "{warnings:?}");
        assert!(
            !warnings
                .iter()
                .any(|w| w.contains("fetched over plain http")),
            "{warnings:?}"
        );
        assert!(
            !warnings_for("allowed_mirror_ports = [80, 443]")
                .iter()
                .any(no_80)
        );
    }

    #[test]
    fn default_equals_empty_document() {
        // Struct-level `#[serde(default)]` makes the empty document and
        // `Default` the same value; the built-in fallback in `Config::load`
        // relies on that.
        let parsed = Config::from_toml("").expect("empty config parses");
        assert_eq!(parsed, Config::default());
        assert!(parsed.present.is_empty());

        let mut defaults = Config::default();
        // Only a descriptor limit below the default cap may make them warn.
        let expected: Vec<String> =
            client_counter::fd_limit_warning(defaults.max_connections, fd_usage::nofile_limit().0)
                .into_iter()
                .collect();
        let warnings = defaults.validate().expect("defaults validate");
        assert_eq!(warnings, expected, "defaults must not warn otherwise");
    }

    #[test]
    fn passthrough_relay_cap_defaults_to_100_and_zero_disables_it() {
        let default = Config::from_toml("").expect("empty config parses");
        assert_eq!(default.max_passthrough_relays, Some(nonzero!(100)));
        let disabled = Config::from_toml("max_passthrough_relays = 0").expect("0 parses");
        assert_eq!(disabled.max_passthrough_relays, None);
    }

    #[test]
    fn per_client_ip_cap_defaults_to_128_and_zero_disables_it() {
        let default = Config::from_toml("").expect("empty config parses");
        assert_eq!(default.max_connections_per_client_ip, Some(nonzero!(128)));

        let disabled = Config::from_toml("max_connections_per_client_ip = 0").expect("0 parses");
        assert_eq!(disabled.max_connections_per_client_ip, None);

        let custom = Config::from_toml("max_connections_per_client_ip = 16").expect("16 parses");
        assert_eq!(custom.max_connections_per_client_ip, Some(nonzero!(16)));
    }

    #[test]
    fn is_set_records_top_level_keys_regardless_of_value() {
        let cfg = Config::from_toml(
            "bind_port = 3142\nhttps_tunnel_enabled = true\naliases = []\n[[unused_table]]",
        )
        .expect_err("unknown table is rejected");
        assert!(
            cfg.to_string().contains("unused_table"),
            "unknown-key error names the key: {cfg}"
        );

        let cfg = Config::from_toml("bind_port = 3142\nhttps_tunnel_enabled = true\naliases = []")
            .expect("config parses");
        assert!(cfg.is_set("bind_port"));
        assert!(cfg.is_set("https_tunnel_enabled"));
        assert!(cfg.is_set("aliases"));
        assert!(!cfg.is_set("bind_addr"));
        assert!(!cfg.is_set("log_file"));
        assert!(!Config::default().is_set("bind_port"));
    }

    #[test]
    fn https_tunnel_options_explicit_defaults_while_disabled_warn() {
        let warnings = warnings_for(
            "https_tunnel_enabled = false\n\
             https_tunnel_allowed_ports = [443]\n\
             https_tunnel_allowed_mirrors = []\n\
             https_tunnel_max_connections_per_client = 10",
        );
        for key in [
            "https_tunnel_allowed_ports",
            "https_tunnel_allowed_mirrors",
            "https_tunnel_max_connections_per_client",
        ] {
            assert!(
                warnings.iter().any(|w| w
                    == &format!(
                        "{key} is set but has no effect while https_tunnel_enabled is false"
                    )),
                "expected no-effect warning for {key}, got: {warnings:?}"
            );
        }
    }

    #[test]
    fn https_tunnel_options_unset_or_enabled_do_not_warn() {
        for toml_input in [
            "https_tunnel_enabled = false",
            "https_tunnel_enabled = true\nhttps_tunnel_allowed_ports = [443]\nhttps_tunnel_max_connections_per_client = 10",
        ] {
            let warnings = warnings_for(toml_input);
            assert!(
                !warnings
                    .iter()
                    .any(|w| w.contains("has no effect while https_tunnel_enabled is false")),
                "unexpected warning for `{toml_input}`: {warnings:?}"
            );
        }
    }

    #[test]
    fn parallel_hack_options_explicit_defaults_while_disabled_warn() {
        const NEEDLE: &str = "experimental_parallel_hack options are set but experimental_parallel_hack_enabled is false";
        for line in [
            "experimental_parallel_hack_maxparallel = 3",
            "experimental_parallel_hack_statuscode = 429",
            "experimental_parallel_hack_retryafter = 5",
            "experimental_parallel_hack_factor = 0.2",
            "experimental_parallel_hack_minsize = '10Mi'",
        ] {
            let warnings = warnings_for(line);
            assert!(
                warnings.iter().any(|w| w == NEEDLE),
                "expected no-effect warning for `{line}`, got: {warnings:?}"
            );
        }

        for toml_input in [
            "",
            "experimental_parallel_hack_enabled = false",
            "experimental_parallel_hack_enabled = true\nexperimental_parallel_hack_maxparallel = 3",
        ] {
            let warnings = warnings_for(toml_input);
            assert!(
                !warnings.iter().any(|w| w == NEEDLE),
                "unexpected warning for `{toml_input}`: {warnings:?}"
            );
        }
    }

    #[test]
    fn parallel_hack_warns_when_no_object_can_exceed_its_threshold() {
        let nudge = "experimental_parallel_hack_enabled = true\nexperimental_parallel_hack_minsize = '200Mi'";
        let warns = |w: &String| w.starts_with("experimental_parallel_hack_minsize");
        for (limit, expected) in [
            ("max_object_size = '199Mi'", Some("max_object_size")),
            ("max_object_size = '200Mi'", Some("max_object_size")),
            ("disk_quota = '200Mi'", Some("disk_quota")),
            // 200Mi plus 4095 bytes admits nothing above 200Mi.
            ("disk_quota = '209719295'", Some("disk_quota")),
            ("disk_quota = '209719296'", None),
            ("max_object_size = '201Mi'\ndisk_quota = '201Mi'", None),
            ("max_object_size = '0'\ndisk_quota = '0'", None),
        ] {
            let warnings = warnings_for(&format!("{nudge}\n{limit}"));
            let warning = warnings.iter().find(|line| warns(line));
            match expected {
                Some(name) => assert!(
                    warning.is_some_and(|line| line.contains(name)),
                    "{limit}: {warnings:?}"
                ),
                None => assert!(warning.is_none(), "{limit}: {warnings:?}"),
            }
        }
    }

    #[test]
    fn parallel_hack_statuscode_outside_4xx_5xx_is_invalid() {
        for statuscode in [100, 200, 301] {
            let mut cfg = Config::from_toml(&format!(
                "experimental_parallel_hack_statuscode = {statuscode}"
            ))
            .expect("config parses");
            let err = cfg.validate().expect_err(&format!(
                "statuscode {statuscode} is neither 4xx nor 5xx and must be rejected"
            ));
            assert!(
                err.to_string().contains(&format!(
                    "Invalid experimental_parallel_hack_statuscode of {statuscode}"
                )),
                "unexpected error for statuscode {statuscode}: {err}"
            );
        }

        for statuscode in [400, 429, 500, 599] {
            let mut cfg = Config::from_toml(&format!(
                "experimental_parallel_hack_statuscode = {statuscode}"
            ))
            .expect("config parses");
            let result = cfg.validate();
            assert!(
                result.is_ok(),
                "statuscode {statuscode} is a valid 4xx/5xx status: {result:?}"
            );
        }
    }

    #[test]
    fn removed_mmap_threshold_is_ignored_with_a_warning() {
        const WARNING: &str = "mmap_threshold is no longer supported and is ignored; remove it from the configuration";
        for value in ["1048576", "0", "'1M'"] {
            let warnings = warnings_for(&format!("mmap_threshold = {value}"));
            assert!(
                warnings.iter().any(|w| w == WARNING),
                "mmap_threshold = {value}: {warnings:?}"
            );
        }
        assert!(
            !warnings_for("")
                .iter()
                .any(|w| w.contains("mmap_threshold")),
            "unset mmap_threshold must not warn"
        );
    }

    // -----------------------------------------------------------------
    // Range and path validation
    // -----------------------------------------------------------------

    fn error_for(toml_input: &str) -> String {
        let mut cfg = Config::from_toml(toml_input).expect("config parses");
        cfg.validate()
            .expect_err("configuration must be rejected")
            .to_string()
    }

    #[test]
    fn timeouts_outside_their_range_are_rejected() {
        for (key, above) in [
            ("database_slow_timeout", "61"),
            ("http_timeout", "361"),
            ("client_idle_timeout", "3601"),
            ("upstream_retry_budget", "601"),
        ] {
            for value in ["0.5", above] {
                let err = error_for(&format!("{key} = {value}"));
                assert!(
                    err.starts_with(&format!("Invalid {key} value of")),
                    "unexpected error for `{key} = {value}`: {err}"
                );
            }
        }

        // Pin the exact wording once; the four checks share one message.
        assert_eq!(
            error_for("http_timeout = 361"),
            "Invalid http_timeout value of 361s: must be between 1s and 360s"
        );
    }

    #[test]
    fn numeric_options_just_past_their_range_are_rejected() {
        for (input, expected) in [
            (
                "buffer_size = '1023'",
                "Invalid buffer_size value of 1023: must be between 1KiB and 1GiB",
            ),
            (
                "buffer_size = '1073741825'",
                "Invalid buffer_size value of 1073741825: must be between 1KiB and 1GiB",
            ),
            (
                "max_object_size = '1048575'",
                "Invalid max_object_size value of 1048575: must be at least the volatile unknown content length upper bound of 1048576",
            ),
            (
                "byhash_retention_days = 213503982334602",
                "Invalid byhash_retention_days value of 213503982334602: Overflow",
            ),
            (
                "usage_retention_days = 213503982334602",
                "Invalid usage_retention_days value of 213503982334602: Overflow",
            ),
            (
                "db_channel_capacity = 4097",
                "Invalid db_channel_capacity value of 4097: must be between 1 and 4096",
            ),
            (
                "db_batch_flush_max_count = 4097",
                "Invalid db_batch_flush_max_count value of 4097: must be between 1 and 4096",
            ),
            (
                "db_batch_flush_interval_secs = 301",
                "Invalid db_batch_flush_interval_secs value of 301: must be between 1 and 300",
            ),
            (
                "min_download_rate = '0'\nrate_check_timeframe = 31",
                "rate_check_timeframe is set to 31s but min_download_rate is disabled",
            ),
            (
                "min_download_rate = '1000'\nrate_check_timeframe = 361",
                "Invalid rate_check_timeframe value of 361s: must be between 1s and 360s",
            ),
            (
                "experimental_parallel_hack_factor = 0.0",
                "Invalid experimental_parallel_hack_factor of 0: must be between 0 and 1",
            ),
            (
                "experimental_parallel_hack_factor = -0.5",
                "Invalid experimental_parallel_hack_factor of -0.5: must be between 0 and 1",
            ),
            (
                "experimental_parallel_hack_factor = 1.5",
                "Invalid experimental_parallel_hack_factor of 1.5: must be between 0 and 1",
            ),
            (
                "experimental_parallel_hack_factor = nan",
                "Invalid experimental_parallel_hack_factor of NaN: must be between 0 and 1",
            ),
            (
                "experimental_parallel_hack_retryafter = 0",
                "Invalid experimental_parallel_hack_retryafter value of 0: must be between 1 and 300",
            ),
            (
                "experimental_parallel_hack_retryafter = 301",
                "Invalid experimental_parallel_hack_retryafter value of 301: must be between 1 and 300",
            ),
        ] {
            assert_eq!(error_for(input), expected, "input `{input}`");
        }
    }

    #[test]
    fn numeric_options_at_their_bounds_are_accepted() {
        for input in [
            "buffer_size = '1024'",
            "buffer_size = '1073741824'",
            "max_object_size = '1048576'",
            "byhash_retention_days = 213503982334601",
            "usage_retention_days = 213503982334601",
            "db_channel_capacity = 4096",
            "db_batch_flush_max_count = 4096",
            "db_batch_flush_interval_secs = 300",
            // Spelling out the default next to a disabled min_download_rate
            // must keep starting the daemon.
            "min_download_rate = '0'\nrate_check_timeframe = 30",
            "min_download_rate = '1000'\nrate_check_timeframe = 1",
            "min_download_rate = '1000'\nrate_check_timeframe = 360",
            "experimental_parallel_hack_factor = 0.001",
            "experimental_parallel_hack_factor = 1.0",
            "experimental_parallel_hack_retryafter = 1",
            "experimental_parallel_hack_retryafter = 300",
        ] {
            let mut cfg = Config::from_toml(input).expect("config parses");
            let result = cfg.validate();
            assert!(result.is_ok(), "input `{input}` must validate: {result:?}");
        }
    }

    #[test]
    fn timeouts_at_their_bounds_are_accepted() {
        let mut cfg = Config::from_toml(
            "database_slow_timeout = 60\n\
             http_timeout = 360\n\
             client_idle_timeout = 3600\n\
             upstream_retry_budget = 600",
        )
        .expect("config parses");
        cfg.validate().expect("boundary values are valid");
    }

    #[test]
    fn empty_path_options_are_rejected() {
        for (input, expected) in [
            ("log_file = ''", "Invalid log_file value: must not be empty"),
            (
                "cache_directory = ''",
                "Invalid cache_directory value: must not be empty",
            ),
            (
                "database_path = ''",
                "Invalid database_path value: must not be empty",
            ),
        ] {
            assert_eq!(error_for(input), expected, "input `{input}`");
        }
    }

    #[test]
    fn relative_path_options_warn_but_load() {
        let warnings = warnings_for(
            "log_file = 'relative.log'\n\
             cache_directory = 'cache'\n\
             database_path = 'db.sqlite'",
        );
        for key in ["log_file", "cache_directory", "database_path"] {
            assert!(
                warnings
                    .iter()
                    .any(|w| w.starts_with(&format!("{key} `"))
                        && w.contains("is not an absolute path")),
                "expected relative-path warning for {key}, got: {warnings:?}"
            );
        }
    }

    // -----------------------------------------------------------------
    // Alias-group conflicts
    // -----------------------------------------------------------------

    #[test]
    fn overlapping_alias_groups_are_rejected() {
        // Two groups that share any host would give one cache identity two
        // owners, so `validate` refuses the whole configuration.
        for (case, input) in [
            (
                "the same main twice",
                "aliases = [ ['deb.debian.org', ['a.debian.org']], ['deb.debian.org', ['b.debian.org']] ]",
            ),
            (
                "a later group aliases an earlier main",
                "aliases = [ ['deb.debian.org', ['a.debian.org']], ['b.debian.org', ['deb.debian.org']] ]",
            ),
            (
                "an earlier group aliases a later main",
                "aliases = [ ['deb.debian.org', ['b.debian.org']], ['b.debian.org', ['c.debian.org']] ]",
            ),
            (
                "both groups claim the same alias",
                "aliases = [ ['deb.debian.org', ['x.debian.org']], ['other.debian.org', ['x.debian.org']] ]",
            ),
        ] {
            let err = error_for(input);
            assert!(
                err.contains("conflicts with alias"),
                "{case} must be rejected, got: {err}"
            );
        }
    }

    #[test]
    fn self_alias_is_rejected() {
        // Every spelling of the main's own host, including one `DomainName`
        // only folds to it (case, IPv6 notation).
        for (case, input) in [
            (
                "the main as its only alias",
                "aliases = [ ['deb.debian.org', ['deb.debian.org']] ]",
            ),
            (
                "the main among other aliases",
                "aliases = [ ['deb.debian.org', ['ftp.us.debian.org', 'deb.debian.org']] ]",
            ),
            (
                "the main in another letter case",
                "aliases = [ ['deb.debian.org', ['DEB.Debian.org']] ]",
            ),
            (
                "an IPv6 main in another notation",
                "aliases = [ ['[2001:db8::1]', ['[2001:db8:0::1]']] ]",
            ),
        ] {
            let err = error_for(input);
            assert!(
                err.contains("lists itself as one of its aliases"),
                "{case} must be rejected, got: {err}"
            );
        }
    }

    #[test]
    fn disjoint_alias_groups_are_accepted_and_sorted() {
        let mut cfg = Config::from_toml(
            "aliases = [ ['deb.debian.org', ['ftp.us.debian.org', 'ftp.de.debian.org']], \
             ['archive.ubuntu.com', ['de.archive.ubuntu.com']] ]",
        )
        .expect("config parses");
        cfg.validate().expect("disjoint groups are valid");
        // `resolve_alias` binary-searches this list, so validation must
        // leave it sorted whatever order the operator wrote.
        let first = cfg.aliases.first().expect("two groups were configured");
        assert!(first.aliases.is_sorted(), "{:?}", first.aliases);
        let resolved =
            resolve_alias(&cfg.aliases, &clh("ftp.us.debian.org")).expect("alias resolves");
        assert_eq!(resolved.as_str(), "deb.debian.org");
    }

    #[test]
    fn remaps_join_the_alias_groups_marked_as_remaps() {
        let mut cfg = Config::from_toml(
            "allowed_mirrors = [ 'archive.ubuntu.com' ]\n\
             aliases = [ ['deb.debian.org', ['ftp.us.debian.org']] ]\n\
             remaps = [ ['archive.ubuntu.com', ['ubuntu.internal', 'apt.internal']] ]",
        )
        .expect("config parses");
        cfg.validate().expect("disjoint groups are valid");
        assert_eq!(cfg.remaps, [], "validation moves the groups into `aliases`");
        for (host, main, remap) in [
            ("ftp.us.debian.org", "deb.debian.org", false),
            ("apt.internal", "archive.ubuntu.com", true),
            ("ubuntu.internal", "archive.ubuntu.com", true),
        ] {
            let group = resolve_alias_group(&cfg.aliases, &clh(host)).expect("alias resolves");
            assert_eq!(group.main.as_str(), main, "{host}");
            assert_eq!(group.remap, remap, "{host}");
        }
    }

    #[test]
    fn remaps_share_the_alias_conflict_rules() {
        // The `remaps` groups follow the `aliases` ones, and each message
        // names a group after the key it came from.
        for (case, input, message) in [
            (
                "a host aliased and remapped",
                "aliases = [ ['deb.debian.org', ['x.debian.org']] ]\n\
                 remaps = [ ['other.debian.org', ['x.debian.org']] ]",
                "Alias deb.debian.org conflicts with remap other.debian.org",
            ),
            (
                "a remap of an alias' main",
                "aliases = [ ['deb.debian.org', ['a.debian.org']] ]\n\
                 remaps = [ ['b.debian.org', ['deb.debian.org']] ]",
                "Alias deb.debian.org conflicts with remap b.debian.org",
            ),
            (
                "two remaps claiming one host",
                "remaps = [ ['a.debian.org', ['x.debian.org']], ['b.debian.org', ['x.debian.org']] ]",
                "Remap a.debian.org conflicts with remap b.debian.org",
            ),
            (
                "a remap listing itself",
                "remaps = [ ['a.debian.org', ['a.debian.org']] ]",
                "Remap a.debian.org lists itself as one of its aliases",
            ),
        ] {
            let mut cfg = Config::from_toml(input).expect("config parses");
            let err = cfg.validate().expect_err(case).to_string();
            assert!(err.contains(message), "{case}: {err}");
        }
    }

    #[test]
    fn remap_targets_must_be_permitted_by_allowed_mirrors() {
        for (allowed_mirrors, permitted) in [
            ("[ 'debian.internal' ]", false),
            ("[]", false),
            ("[ 'deb.debian.org' ]", true),
            ("[ '*.debian.org' ]", true),
        ] {
            let input = format!(
                "allowed_mirrors = {allowed_mirrors}\n\
                 remaps = [ ['deb.debian.org', ['debian.internal']] ]"
            );
            let mut cfg = Config::from_toml(&input).expect("config parses");
            let result = cfg.validate();
            if permitted {
                assert!(result.is_ok(), "input `{input}` must validate: {result:?}");
            } else {
                let err = result.expect_err("unpermitted remap target must be rejected");
                assert!(err.to_string().contains("deb.debian.org"), "{input}: {err}");
            }
        }
    }

    #[test]
    fn remapped_name_outside_allowed_mirrors_warns() {
        let warnings = warnings_for(
            "allowed_mirrors = [ 'deb.debian.org', 'ftp.us.debian.org' ]\n\
             allowed_proxy_clients = [ '127.0.0.1' ]\n\
             aliases = [ ['ftp.us.debian.org', ['ftp.de.debian.org']] ]\n\
             remaps = [ ['deb.debian.org', ['debian.internal']] ]",
        );
        let unpermitted: Vec<_> = warnings
            .iter()
            .filter(|w| w.contains("is not permitted by allowed_mirrors"))
            .collect();
        assert_eq!(unpermitted.len(), 1, "{warnings:?}");
        assert!(unpermitted[0].starts_with("remaps entry `debian.internal`"));
    }

    // -----------------------------------------------------------------
    // Loading and CLI overrides
    // -----------------------------------------------------------------

    #[test]
    fn new_rejects_a_named_file_that_is_missing() {
        let dir = tempfile::tempdir().expect("tempdir");
        let err = Config::load(&dir.path().join("absent.conf"), None, None, None)
            .expect_err("an explicitly named file must exist");
        assert!(
            matches!(err, ConfigError::Read { .. }),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn new_applies_cli_overrides_on_top_of_the_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let file = dir.path().join("apt-cacher-rs.conf");
        std::fs::write(
            &file,
            "bind_port = 3143\ncache_directory = '/srv/from-file'\n",
        )
        .expect("write config");

        let loaded = Config::load(&file, None, None, None).expect("config loads");
        assert!(
            !loaded.defaults_used,
            "a file that exists is not the built-in fallback"
        );
        assert_eq!(loaded.config.bind_port, nonzero!(3143_u16));
        assert_eq!(
            loaded.config.cache_directory,
            PathBuf::from("/srv/from-file")
        );

        let loaded = Config::load(
            &file,
            Some(PathBuf::from("/srv/from-cli")),
            Some(PathBuf::from("/srv/from-cli.db")),
            Some(bind("127.0.0.1:3199")),
        )
        .expect("config loads");
        assert_eq!(
            loaded.config.cache_directory,
            PathBuf::from("/srv/from-cli")
        );
        assert_eq!(
            loaded.config.database_path.as_ref(),
            Path::new("/srv/from-cli.db")
        );
        assert_eq!(loaded.config.bind_addr, IpAddr::from(Ipv4Addr::LOCALHOST));
        assert_eq!(loaded.config.bind_port, nonzero!(3199_u16));
    }
}
