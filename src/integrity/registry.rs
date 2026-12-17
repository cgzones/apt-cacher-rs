//! Bounded per-mirror store of expected checksums and Release dates.

use std::collections::{BinaryHeap, VecDeque};
use std::fmt;
use std::hash::BuildHasher as _;
use std::num::NonZero;
use std::sync::Arc;

use hashbrown::{DefaultHashBuilder, Equivalent, HashMap, HashTable, hash_map::EntryRef};
use parking_lot::Mutex;

use crate::{
    config::DomainName,
    info_once,
    mem_usage::{ARC_HEADER, Footprint, buffer_bytes},
    metrics,
};

/// Registry scope: the mirror's `host[:port]` and repo-prefix path. The
/// per-scope lookup key (`relpath`) is NOT uniformly "repo-relative": for a
/// pool `.deb` (layer B) it is the bare basename, for an index file (layer
/// C) the full host-relative URI path (e.g.
/// `debian/dists/sid/main/binary-amd64/Packages.xz`). The port is part of
/// the scope because `allowed_mirrors` permits a host on every port: without
/// it, a client fetching an index from `host:8080` would replace the digests
/// the default port's downloads are checked against.
#[derive(Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
struct RegistryScope {
    authority: String,
    mirror_path: String,
}

/// Borrowed form of `RegistryScope`, so `lookup` does not allocate.
#[derive(Hash)]
struct RegistryScopeRef<'a> {
    authority: &'a str,
    mirror_path: &'a str,
}

// Both maps key on `Arc<RegistryScope>` (the registry shares the allocation
// with the eviction epochs), and `lookup` stays allocation-free through the
// borrowed `RegistryScopeRef`. `Arc<T>: Hash` delegates to `T: Hash` in std,
// and both derives hash `authority` then `mirror_path`, so the hashes agree.
impl Equivalent<Arc<RegistryScope>> for RegistryScopeRef<'_> {
    fn equivalent(&self, key: &Arc<RegistryScope>) -> bool {
        let &Self {
            authority,
            mirror_path,
        } = self;
        let RegistryScope {
            authority: kauthority,
            mirror_path: kmpath,
        } = &**key;
        authority == kauthority && mirror_path == kmpath
    }
}

/// The cached `Release`/`InRelease` the startup pass matched a `Packages`
/// file against: its directory, as `IngestKind::Release` names it, its
/// clamped `Date:`, and its registry scope's date-loss count from before the
/// pass read it ([`ChecksumRegistry::stamp_current`]).
#[derive(Clone, Copy, Debug)]
pub(super) struct ReleaseStamp<'a> {
    pub(super) dir: &'a str,
    pub(super) date: Option<i64>,
    pub(super) date_losses: u64,
}

/// Bounded in-memory map from `(authority, mirror_path)` scope and per-scope
/// lookup key to an expected SHA256 digest, populated from `Packages` /
/// `Release` index files. Lost on restart, and rebuilt from the cached
/// indexes by [`super::ingest_cached_indexes`]. FIFO bulk eviction at the
/// configured cap, checked once per insert batch (so the count may pass the
/// cap by up to one batch).
///
/// An entry holds no key text: a 128-bit fingerprint of its relpath (the
/// first half of its SHA-256), the digest and its family, in an
/// insertion-ordered slot log ([`Slot`]); ~70 bytes per entry against ~200
/// when keyed on the relpath text. Nothing reads a key back, and an upstream
/// that could craft a colliding name controls the index, and with it the
/// digest, already. What that upstream must not be able to steer is where a
/// slot lands in the index: it is filed under a hash of the fingerprint from
/// a per-scope randomly seeded hasher, never under the fingerprint's own
/// (public) bits, or a crafted `Packages` could make every insert walk one
/// probe sequence under the lock each digest lookup takes.
///
/// Only the integrity module can register or look up expected digests.
#[derive(Debug)]
pub(crate) struct ChecksumRegistry {
    inner: Mutex<RegistryInner>,
    /// Behind a lock of its own: every index cache-hit touch reads an epoch
    /// ([`Self::scope_epoch`]), and must not wait out an eviction pass,
    /// which runs under `inner`. Lock order: `inner`, then `epochs`, then
    /// `date_losses`.
    epochs: Mutex<EvictionEpochs>,
    /// The same bookkeeping, bumped only when `evict_over_cap` removes a scope that
    /// held `Release` dates: what the startup pass's restore guard reads
    /// ([`Self::stamp_current`]), so an eviction that leaves a scope and its
    /// dates in place changes nothing for it. Lock order: `inner`, then
    /// `epochs`, then `date_losses` (only `footprint` holds all three).
    date_losses: Mutex<EvictionEpochs>,
    cap: usize,
}

/// The first half of the key's SHA-256, stored in place of the key text.
type Fingerprint = [u8; 16];

fn fingerprint(key: &str) -> Fingerprint {
    fingerprint_joined([key])
}

/// The [`fingerprint`] of `parts` concatenated, without building the
/// concatenation: a `Release` entry's key is `<release_dir>/<rel>`.
fn fingerprint_joined<'a>(parts: impl IntoIterator<Item = &'a str>) -> Fingerprint {
    use sha2::Digest as _;
    let mut hasher = sha2::Sha256::new();
    for part in parts {
        hasher.update(part.as_bytes());
    }
    let digest: [u8; 32] = hasher.finalize().into();
    *digest
        .first_chunk::<16>()
        .expect("a SHA-256 holds 16 bytes")
}

/// Seeded per scope rather than the fingerprint's own bits; see the
/// [`ChecksumRegistry`] doc.
fn fingerprint_hash(hasher: &DefaultHashBuilder, key: &Fingerprint) -> u64 {
    hasher.hash_one(key)
}

/// One registered digest. The family is stored so an eviction knows which
/// count it lowers without the key text. Built by the ingest, outside the
/// registry lock, so the fingerprint's SHA-256 does not run under it.
#[derive(Clone, Copy, Debug)]
pub(super) struct Slot {
    key: Fingerprint,
    digest: [u8; 32],
    kind: KeyKind,
}

impl Slot {
    pub(super) fn package(key: &str, digest: [u8; 32]) -> Self {
        Self {
            key: fingerprint(key),
            digest,
            kind: KeyKind::Package,
        }
    }

    /// The host-relative path used for the Packages lookup.
    pub(super) fn index(dir: &str, rel: &str, digest: [u8; 32]) -> Self {
        Self {
            key: fingerprint_joined([dir, "/", rel]),
            digest,
            kind: KeyKind::Index,
        }
    }

    #[cfg(test)]
    pub(super) fn for_key(key: &str, digest: [u8; 32]) -> Self {
        Self {
            key: fingerprint(key),
            digest,
            kind: KeyKind::of(key),
        }
    }
}

#[derive(Debug, Default)]
struct ScopeState {
    /// Every insert appends a slot; the slot at position `i` has sequence
    /// `base + i`. A slot is live while `index` maps its key to its
    /// sequence. A re-inserted key gets a new slot at the back (the FIFO
    /// refresh) and leaves its old one stale; eviction skips stale slots and
    /// `compact_slots` drops them.
    slots: VecDeque<Slot>,
    /// Sequence of the front slot; moves with every pop and compaction, so
    /// no sequence is ever handed out twice.
    base: u64,
    /// The sequence of each live key's slot, filed under `fingerprint_hash`
    /// of its key.
    index: HashTable<u64>,
    hasher: DefaultHashBuilder,
    /// Per `Release` directory, the `Date:` (unix seconds) of the newest
    /// dated `Release`/`InRelease` registered; an undated one holds off no
    /// source, so it records nothing. The two files of one directory write
    /// the same keys, so an older one ingested later must not overwrite the
    /// newer digests. Dropped with the scope when eviction drains it.
    release_dates: HashMap<Box<str>, i64>,
    /// How many live slots are [`KeyKind::Package`] keys; the rest are
    /// [`KeyKind::Index`] ones. Read only to explain a miss
    /// ([`RegistryMiss`]).
    packages: usize,
    /// Whether an exact `allowed_mirrors` entry names the scope's host
    /// (`ChecksumRegistry::new`); decided when the scope is created.
    configured: bool,
}

/// Free-standing (not a `ScopeState` method) so a closure over the slots
/// can run while the scope's `index` is borrowed mutably.
fn slot_in(slots: &VecDeque<Slot>, base: u64, seq: u64) -> Option<&Slot> {
    let position = usize::try_from(seq.checked_sub(base)?).ok()?;
    slots.get(position)
}

/// Which of the two digest families a registry key belongs to. The key
/// alone tells them apart: a package's key is its bare basename, an index's
/// the host-relative path `<release_dir>/<rel>`, which always holds a `/`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum KeyKind {
    /// A `.deb`, registered by a `Packages` index.
    Package,
    /// A `Packages` index, registered by a `Release`/`InRelease`.
    Index,
}

impl KeyKind {
    fn of(key: &str) -> Self {
        if key.contains('/') {
            Self::Index
        } else {
            Self::Package
        }
    }
}

/// Why a lookup came up empty: a cold registry and a populated one that
/// does not list the key call for different reactions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct RegistryMiss {
    kind: KeyKind,
    /// Digests of `kind` the scope holds.
    pub(super) held: usize,
    /// Whether an eviction took entries from the scope, so `held` is not
    /// everything its indexes registered.
    evicted: bool,
}

impl fmt::Display for RegistryMiss {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self {
            kind,
            held,
            evicted,
        } = *self;
        let source = match kind {
            KeyKind::Package => "Packages indexes",
            KeyKind::Index => "Release files",
        };
        if held == 0 {
            write!(f, "none held from this mirror's {source}")?;
        } else {
            write!(f, "not among the {held} held from this mirror's {source}")?;
        }
        if evicted {
            f.write_str(", after evictions")?;
        }
        Ok(())
    }
}

#[derive(Debug)]
struct RegistryInner {
    /// The scope `Arc` is shared with the eviction epochs.
    map: HashMap<Arc<RegistryScope>, ScopeState>,
    /// Live entries across all scopes.
    len: usize,
    /// `Release` directories with a recorded date, across all scopes; see
    /// [`RELEASE_DATE_LIMIT`].
    dated_dirs: usize,
    /// The hosts whose scopes are [`ScopeState::configured`].
    configured_hosts: Box<[DomainName]>,
}

/// Scopes [`EvictionEpochs`] remembers before it forgets them all at once.
/// `mirror_path` is free-form under an allowed host, so without a bound
/// every scope ever evicted from would stay mapped for the process lifetime.
const MAX_EPOCH_SCOPES: usize = 4096;

/// Scopes the registry may hold before a dated `Release` registering no entry
/// (a SHA512-only one) stops creating a scope for its date alone: such a scope
/// holds nothing the entry cap counts, and `mirror_path` is free-form under
/// an allowed host. Past it such a `Release` records no date, as before
/// date-only scopes existed.
const DATE_ONLY_SCOPE_LIMIT: usize = MAX_EPOCH_SCOPES;

/// `Release` directories the registry records a date for, across all
/// scopes. A date takes no entry the cap counts, and a permitted mirror may
/// answer any `dists/<name>/` with a `Release`, so past it a new directory
/// records none, as one did before the dates existed; a recorded directory
/// keeps updating, and an eviction removing its scope frees its room.
const RELEASE_DATE_LIMIT: usize = 16 * 1024;

/// Per-scope eviction epochs: a scope's epoch changes with every `evict_over_cap`
/// pass that removes at least one live entry of it, and an ingest ledger
/// mark taken under another epoch reads as stale. Kept apart from the
/// scope's entries, so a scope drained empty and removed keeps its epoch.
///
/// Epochs come from one counter, so a value is never handed out twice. At
/// [`MAX_EPOCH_SCOPES`] the map is cleared and `floor` (every unmapped
/// scope's epoch) is raised above every value handed out so far: every
/// existing mark then reads stale once -- its index re-ingests on its next
/// touch -- and none can match by accident.
#[derive(Debug)]
struct EvictionEpochs {
    by_scope: HashMap<Arc<RegistryScope>, u64>,
    /// The epoch of every scope not in `by_scope`.
    floor: u64,
    /// The last epoch handed out.
    last: u64,
    cap: usize,
}

impl EvictionEpochs {
    fn new(cap: usize) -> Self {
        Self {
            by_scope: HashMap::new(),
            floor: 0,
            last: 0,
            cap,
        }
    }

    fn get(&self, authority: &str, mirror_path: &str) -> u64 {
        self.by_scope
            .get(&RegistryScopeRef {
                authority,
                mirror_path,
            })
            .copied()
            .unwrap_or(self.floor)
    }

    /// Whether an eviction took entries from the scope since the map was
    /// last cleared (a cleared map under-reports, it never invents one).
    fn evicted(&self, authority: &str, mirror_path: &str) -> bool {
        self.by_scope.contains_key(&RegistryScopeRef {
            authority,
            mirror_path,
        })
    }

    fn bump(&mut self, scope: &Arc<RegistryScope>) {
        if self.by_scope.len() >= self.cap && !self.by_scope.contains_key(scope) {
            self.by_scope.clear();
            self.floor = self.last + 1;
            self.last = self.floor;
        }
        self.last += 1;
        self.by_scope.insert(Arc::clone(scope), self.last);
    }
}

impl ChecksumRegistry {
    /// `configured_hosts` are the canonical hosts the operator named exactly
    /// (`permitted_host_cache::configured_mirror_hosts`): their scopes are
    /// evicted only once every other scope is gone ([`Self::evict_over_cap`]).
    pub(crate) fn new(cap: NonZero<usize>, configured_hosts: Vec<DomainName>) -> Self {
        Self {
            inner: Mutex::new(RegistryInner {
                map: HashMap::new(),
                len: 0,
                dated_dirs: 0,
                configured_hosts: configured_hosts.into_boxed_slice(),
            }),
            epochs: Mutex::new(EvictionEpochs::new(MAX_EPOCH_SCOPES)),
            date_losses: Mutex::new(EvictionEpochs::new(MAX_EPOCH_SCOPES)),
            cap: cap.get(),
        }
    }

    #[cfg(test)]
    pub(super) fn insert(
        &self,
        authority: &str,
        mirror_path: &str,
        relpath: &str,
        digest: [u8; 32],
    ) {
        assert!(self.insert_packages(
            authority,
            mirror_path,
            None,
            &[Slot::for_key(relpath, digest)]
        ));
    }

    /// Register a `Release`/`InRelease`'s `Packages` entries unless a newer
    /// source for the same directory already did; `false` when superseded.
    /// Decided and written under one lock, so a concurrently ingested
    /// sibling cannot interleave its inserts. A dated source beats an
    /// undated one; between dated ones the later `Date:` wins; two undated
    /// ones keep last-writer-wins. An archive whose `Date:` legitimately
    /// goes backwards (restored from backup) is therefore pinned to the
    /// newer date already recorded until this process restarts or the scope
    /// drains from eviction. `date` is already clamped
    /// ([`super::cached_release_header`]).
    pub(super) fn insert_release(
        &self,
        authority: &str,
        mirror_path: &str,
        release_dir: &str,
        date: Option<i64>,
        slots: &[Slot],
    ) -> bool {
        let mut inner = self.inner.lock();
        let scope = inner.scope(authority, mirror_path);
        let previous = recorded_date(scope, release_dir);
        if date < previous {
            return false;
        }
        // A dated `Release` listing no `Packages` it registers (a SHA512-only
        // one) still creates the scope, up to [`DATE_ONLY_SCOPE_LIMIT`], so
        // its date holds off an older source. An undated one holds off
        // nothing: it records no date and creates no scope for one (a
        // soft-404 page answering for `InRelease` parses as just that).
        // Recorded before the eviction, which drops the dates with a scope
        // it drains and counts that in `date_losses`.
        let has_scope =
            !slots.is_empty() || scope.is_some() || inner.map.len() < DATE_ONLY_SCOPE_LIMIT;
        let has_room = inner.dated_dirs < RELEASE_DATE_LIMIT || previous.is_some();
        let recorded = date.filter(|_| has_scope && has_room);
        if date.is_some() && recorded.is_none() {
            info_once!(
                "Checksum registry holds the {RELEASE_DATE_LIMIT} Release dates it keeps at most, or the {DATE_ONLY_SCOPE_LIMIT} scopes from which it adds none only for a date; some newer Release/InRelease files are not recorded, so a restart's digest registration cannot tell them from older ones"
            );
        }
        if !slots.is_empty() || recorded.is_some() {
            let state = inner.insert(authority, mirror_path, slots);
            if let Some(date) = recorded
                && state
                    .release_dates
                    .insert(release_dir.into(), date)
                    .is_none()
            {
                inner.dated_dirs += 1;
            }
        }
        self.evict_over_cap(&mut inner);
        drop(inner);
        true
    }

    /// Insert a batch from one `Packages` file, refreshing existing keys in
    /// FIFO order. During startup, check the Release stamp under the same lock
    /// as the insert. A superseded batch must never overwrite newer digests.
    pub(super) fn insert_packages(
        &self,
        authority: &str,
        mirror_path: &str,
        release: Option<ReleaseStamp<'_>>,
        slots: &[Slot],
    ) -> bool {
        if slots.is_empty() {
            return true;
        }
        let mut inner = self.inner.lock();
        if let Some(stamp) = release
            && !self.stamp_current_in(&inner, authority, mirror_path, stamp)
        {
            return false;
        }
        let _scope = inner.insert(authority, mirror_path, slots);
        self.evict_over_cap(&mut inner);
        drop(inner);
        true
    }

    /// Whether `release` still vouches for the `Packages` matched against
    /// it; see [`Self::insert_packages`].
    pub(super) fn stamp_current(
        &self,
        authority: &str,
        mirror_path: &str,
        release: ReleaseStamp<'_>,
    ) -> bool {
        let inner = self.inner.lock();
        self.stamp_current_in(&inner, authority, mirror_path, release)
    }

    /// Whether no eviction removed the scope with its `Release` dates since
    /// the stamp was taken, and the stamp is not older than the date
    /// recorded for its directory, if any. A removed scope's dates are gone
    /// for good: a newer source registered before the removal can no longer
    /// be told apart, not even once the pass's own `Release` ingest records
    /// the older date again. Takes `date_losses` under `inner`, the order
    /// `evict_over_cap` takes them in.
    fn stamp_current_in(
        &self,
        inner: &RegistryInner,
        authority: &str,
        mirror_path: &str,
        release: ReleaseStamp<'_>,
    ) -> bool {
        self.date_loss_count(authority, mirror_path) == release.date_losses
            && release.date >= recorded_date(inner.scope(authority, mirror_path), release.dir)
    }

    /// The scope's count in [`Self::date_losses`], for a [`ReleaseStamp`].
    pub(super) fn date_loss_count(&self, authority: &str, mirror_path: &str) -> u64 {
        self.date_losses.lock().get(authority, mirror_path)
    }

    pub(super) fn lookup(
        &self,
        authority: &str,
        mirror_path: &str,
        relpath: &str,
    ) -> Option<[u8; 32]> {
        let key = fingerprint(relpath);
        let inner = self.inner.lock();
        inner
            .scope(authority, mirror_path)
            .and_then(|state| state.live(&key))
            .map(|slot| slot.digest)
    }

    /// A second lock round trip, taken on the miss path only; an ingest
    /// landing in between makes the figure newer than the miss, never wrong
    /// about the scope.
    pub(super) fn explain_miss(
        &self,
        authority: &str,
        mirror_path: &str,
        relpath: &str,
    ) -> RegistryMiss {
        let kind = KeyKind::of(relpath);
        let held = self
            .inner
            .lock()
            .scope(authority, mirror_path)
            .map_or(0, |state| match kind {
                KeyKind::Package => state.packages,
                KeyKind::Index => state.len() - state.packages,
            });
        let evicted = self.epochs.lock().evicted(authority, mirror_path);
        RegistryMiss {
            kind,
            held,
            evicted,
        }
    }

    pub(crate) fn len(&self) -> usize {
        self.inner.lock().len
    }

    /// Includes the eviction epochs, whose table keeps a scope's name alive
    /// after its last entry went. Reads only capacities, so a 500k-entry
    /// scope costs nothing to account for.
    pub(crate) fn footprint(&self) -> Footprint {
        let inner = self.inner.lock();
        let scopes: usize = inner
            .map
            .iter()
            .map(|(scope, state)| {
                let ScopeState {
                    slots,
                    base: _,
                    index,
                    hasher: _,
                    release_dates,
                    packages: _,
                    configured: _,
                } = state;
                ARC_HEADER
                    + scope_bytes(scope)
                    + buffer_bytes(slots.capacity(), size_of::<Slot>())
                    + index.allocation_size()
                    + release_dates.allocation_size()
                    + release_dates.keys().map(|dir| dir.len()).sum::<usize>()
            })
            .sum();
        // Taken after `inner`, the order `evict_over_cap` takes them in. A scope only
        // the epoch tables still name (its entries all evicted) is theirs to
        // account for, once; one the map holds too was counted above.
        let epochs = self.epochs.lock();
        let date_losses = self.date_losses.lock();
        let forgotten: usize = epochs
            .by_scope
            .keys()
            .chain(
                date_losses
                    .by_scope
                    .keys()
                    .filter(|scope| !epochs.by_scope.contains_key(*scope)),
            )
            .filter(|scope| !inner.map.contains_key(*scope))
            .map(|scope| ARC_HEADER + scope_bytes(scope))
            .sum();
        Footprint {
            entries: inner.len,
            bytes: inner.map.allocation_size()
                + scopes
                + epochs.by_scope.allocation_size()
                + date_losses.by_scope.allocation_size()
                + forgotten,
        }
    }

    /// `(live entries, index capacity, slot count, slot capacity)` of one
    /// scope.
    #[cfg(test)]
    fn scope_footprint(&self, authority: &str, mirror_path: &str) -> (usize, usize, usize, usize) {
        self.inner
            .lock()
            .scope(authority, mirror_path)
            .map(|state| {
                (
                    state.len(),
                    state.index.capacity(),
                    state.slots.len(),
                    state.slots.capacity(),
                )
            })
            .expect("scope present")
    }

    #[cfg(test)]
    pub(super) fn has_scope(&self, authority: &str, mirror_path: &str) -> bool {
        self.inner.lock().scope(authority, mirror_path).is_some()
    }

    #[cfg(test)]
    fn slot_len(&self) -> usize {
        self.inner.lock().map.values().map(|s| s.slots.len()).sum()
    }

    pub(super) fn scope_epoch(&self, authority: &str, mirror_path: &str) -> u64 {
        self.epochs.lock().get(authority, mirror_path)
    }

    /// On overflow, free a quarter of the cap plus any batch overshoot.
    /// Drain the largest scopes first so one oversized index cannot crowd
    /// out all other mirrors. Exact configured hosts come last, protecting
    /// them from many small scopes admitted by wildcards.
    fn evict_over_cap(&self, inner: &mut RegistryInner) {
        let cap = self.cap;
        if inner.len <= cap {
            return;
        }
        // The dashboard only shows the post-eviction count.
        info_once!(
            "Checksum registry reached its {} entry cap; evicting the oldest entries of the largest mirror scope, of mirrors no exact `allowed_mirrors` entry names first (verification coverage drops for evicted keys)",
            cap
        );
        let quota = (cap / 4).max(1) + (inner.len - cap - 1);
        // A selected scope is drained or finishes the pass, so the remaining
        // scopes' sizes never change. Heapify once instead of rescanning the
        // map after every drained scope (quadratic for many small scopes).
        let mut scopes: BinaryHeap<_> = inner
            .map
            .iter()
            // A scope without digests (a date-only one) frees nothing, and
            // draining it would only drop the Release dates it guards.
            .filter(|(_, state)| state.len() > 0)
            .map(|(scope, state)| (!state.configured, state.len(), Arc::clone(scope)))
            .collect();
        let mut remaining = quota;
        while remaining > 0 {
            let (_, len, scope) = scopes.pop().expect("live scopes cover the eviction quota");
            let lost_dates = if len <= remaining {
                // Draining a whole scope needs no per-slot bookkeeping.
                let removed = inner.map.remove(&scope).expect("scope from the heap");
                removed.release_dates.len()
            } else {
                let state = inner.map.get_mut(&scope).expect("scope from the heap");
                state.evict_oldest(remaining);
                0
            };
            self.epochs.lock().bump(&scope);
            if lost_dates > 0 {
                self.date_losses.lock().bump(&scope);
                inner.dated_dirs -= lost_dates;
            }
            remaining = remaining.saturating_sub(len);
        }
        inner.len -= quota;
        metrics::CHECKSUM_REGISTRY_EVICTED.increment_by(quota as u64);
    }
}

/// Option ordering lets any source replace an undated one, while a dated
/// Release can only be replaced by one with an equal or later date.
fn recorded_date(scope: Option<&ScopeState>, dir: &str) -> Option<i64> {
    scope?.release_dates.get(dir).copied()
}

impl RegistryInner {
    fn scope(&self, authority: &str, mirror_path: &str) -> Option<&ScopeState> {
        self.map.get(&RegistryScopeRef {
            authority,
            mirror_path,
        })
    }

    /// Insert (or refresh) one scope's slots, resolving the scope once for
    /// the batch, and return it; the scope is created if absent, even for an
    /// empty batch. Never evicts: the caller does, once the whole batch is in
    /// ([`ChecksumRegistry::evict_over_cap`]).
    fn insert(&mut self, authority: &str, mirror_path: &str, slots: &[Slot]) -> &mut ScopeState {
        let scope = RegistryScopeRef {
            authority,
            mirror_path,
        };
        let state = match self.map.entry_ref(&scope) {
            EntryRef::Occupied(entry) => entry.into_mut(),
            EntryRef::Vacant(entry) => entry.insert_with_key(
                Arc::new(RegistryScope {
                    authority: authority.to_owned(),
                    mirror_path: mirror_path.to_owned(),
                }),
                ScopeState {
                    configured: names_configured_host(&self.configured_hosts, authority),
                    ..ScopeState::default()
                },
            ),
        };
        for &slot in slots {
            if state.insert(slot) {
                self.len += 1;
            }
        }
        state
    }
}

/// Whether the host of `authority` (an alias-resolved `Mirror`'s
/// `format_authority()`, any port) is one of `configured_hosts`. Compared as
/// parsed [`DomainName`]s, as `ConfigDomainName::permits` compares an exact
/// entry.
fn names_configured_host(configured_hosts: &[DomainName], authority: &str) -> bool {
    !configured_hosts.is_empty()
        && http::uri::Authority::try_from(authority)
            .ok()
            .and_then(|authority| DomainName::new(authority.host()).ok())
            .is_some_and(|host| configured_hosts.contains(&host))
}

impl ScopeState {
    fn live(&self, key: &Fingerprint) -> Option<&Slot> {
        self.index
            .find(fingerprint_hash(&self.hasher, key), |&seq| {
                slot_in(&self.slots, self.base, seq).is_some_and(|slot| slot.key == *key)
            })
            .and_then(|&seq| slot_in(&self.slots, self.base, seq))
    }

    fn next_seq(&self) -> u64 {
        self.base + self.slots.len() as u64
    }

    fn len(&self) -> usize {
        self.index.len()
    }

    /// Whether the slot's key is new to the scope.
    fn insert(&mut self, slot: Slot) -> bool {
        let seq = self.next_seq();
        if self.slots.len() == self.slots.capacity() {
            // Grow in eighths, not by doubling: at 49 bytes a slot, a log
            // of half a million entries would otherwise reserve 25 MB it
            // never fills.
            self.slots.reserve_exact(self.slots.len() / 8 + 16);
        }
        self.slots.push_back(slot);
        let hash = fingerprint_hash(&self.hasher, &slot.key);
        // A live key moves to the new slot; its old one goes stale.
        let inserted = if let Some(live) = self.index.find_mut(hash, |&live| {
            slot_in(&self.slots, self.base, live).is_some_and(|old| old.key == slot.key)
        }) {
            *live = seq;
            false
        } else {
            self.index.insert_unique(hash, seq, |&live| {
                index_hash(&self.hasher, &self.slots, self.base, live)
            });
            if slot.kind == KeyKind::Package {
                self.packages += 1;
            }
            true
        };
        if self.slots.len() > self.len() + stale_allowance(self.len()) {
            self.compact_slots();
        }
        inserted
    }

    /// Keep the live slots in FIFO order. Each key's hash stays the same,
    /// so only its sequence in the index needs updating. New sequences start
    /// beyond the old log and cannot match an unvisited slot.
    fn compact_slots(&mut self) {
        let base = self.next_seq();
        let mut live = VecDeque::with_capacity(self.len() + self.len() / 8 + 16);
        for (position, slot) in self.slots.iter().enumerate() {
            let seq = self.base + position as u64;
            let hash = fingerprint_hash(&self.hasher, &slot.key);
            if let Some(entry) = self.index.find_mut(hash, |&s| s == seq) {
                *entry = base + live.len() as u64;
                live.push_back(*slot);
            }
        }
        debug_assert_eq!(
            live.len(),
            self.len(),
            "compaction must retain every live slot"
        );
        self.base = base;
        self.slots = live;
    }

    /// Remove exactly `count` live entries, skipping slots refreshed later.
    fn evict_oldest(&mut self, count: usize) {
        let keep = self.len() - count;
        while self.len() > keep {
            let front = self.slots.front().expect("every live key has a slot");
            let hash = fingerprint_hash(&self.hasher, &front.key);
            if let Ok(entry) = self.index.find_entry(hash, |&seq| seq == self.base) {
                entry.remove();
                if front.kind == KeyKind::Package {
                    self.packages -= 1;
                }
            }
            self.slots.pop_front();
            self.base += 1;
        }
        // Amortise shrinking over the evictions that caused it.
        if self.index.capacity() > 2 * self.len() + 16 {
            self.index
                .shrink_to_fit(|&live| index_hash(&self.hasher, &self.slots, self.base, live));
        }
        if self.slots.capacity() > self.slots.len() + stale_allowance(self.slots.len()) {
            self.slots.shrink_to_fit();
        }
    }
}

/// For the index's own rehashes. Every index entry points at a present
/// slot: a slot leaves `slots` only after its index entry is removed
/// (`evict_over_cap`) or its sequence is updated (`compact_slots`).
fn index_hash(hasher: &DefaultHashBuilder, slots: &VecDeque<Slot>, base: u64, seq: u64) -> u64 {
    let slot = slot_in(slots, base, seq).expect("every index entry points at a present slot");
    fingerprint_hash(hasher, &slot.key)
}

/// Stale slots a scope with `live` entries may carry before the log is
/// compacted, and spare capacity it may keep after an eviction: a quarter,
/// so the log costs at most ~1.25 slots per live entry while a compaction
/// still only runs once per quarter of the scope re-inserted (every arch's
/// `Packages` lists the `all` packages again, so re-inserts are the norm).
fn stale_allowance(live: usize) -> usize {
    live / 4 + 16
}

/// The heap a scope's name takes beyond its `Arc`.
fn scope_bytes(scope: &RegistryScope) -> usize {
    let RegistryScope {
        authority,
        mirror_path,
    } = scope;
    size_of::<RegistryScope>() + authority.capacity() + mirror_path.capacity()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_insert_and_lookup() {
        let reg = ChecksumRegistry::new(NonZero::new(100).unwrap(), Vec::new());
        reg.insert(
            "deb.debian.org",
            "debian",
            "pool/main/f/foo/foo_1_amd64.deb",
            [1u8; 32],
        );
        assert_eq!(
            reg.lookup(
                "deb.debian.org",
                "debian",
                "pool/main/f/foo/foo_1_amd64.deb"
            ),
            Some([1u8; 32])
        );
        assert_eq!(
            reg.lookup("deb.debian.org", "debian", "pool/main/f/foo/other.deb"),
            None
        );
        assert_eq!(
            reg.lookup("other.host", "debian", "pool/main/f/foo/foo_1_amd64.deb"),
            None
        );
        assert_eq!(reg.len(), 1);
    }

    #[test]
    fn registry_discriminates_mirrors_on_same_host() {
        let reg = ChecksumRegistry::new(NonZero::new(100).unwrap(), Vec::new());
        reg.insert("host", "m1", "foo_1_amd64.deb", [1u8; 32]);
        reg.insert("host", "m2", "foo_1_amd64.deb", [2u8; 32]);
        assert_eq!(reg.lookup("host", "m1", "foo_1_amd64.deb"), Some([1u8; 32]));
        assert_eq!(reg.lookup("host", "m2", "foo_1_amd64.deb"), Some([2u8; 32]));
        assert_eq!(reg.len(), 2);
    }

    #[test]
    fn registry_explains_a_miss_by_what_the_scope_holds() {
        const INDEX: &str = "dists/sid/main/binary-arm64/Packages.xz";
        let reg = ChecksumRegistry::new(NonZero::new(100).unwrap(), Vec::new());
        let miss = |kind, held| RegistryMiss {
            kind,
            held,
            evicted: false,
        };

        // Nothing ingested for the mirror at all.
        assert_eq!(
            reg.explain_miss("h", "debian", "a_1_arm64.deb"),
            miss(KeyKind::Package, 0)
        );

        // Only its `Release` so far (a restart, then an `InRelease` touch):
        // the scope exists, but a deb lookup is as cold as before.
        assert!(reg.insert_release(
            "h",
            "debian",
            "dists/sid",
            None,
            &[Slot::for_key(INDEX, [0; 32])]
        ));
        assert_eq!(
            reg.explain_miss("h", "debian", "a_1_arm64.deb"),
            miss(KeyKind::Package, 0)
        );
        assert_eq!(
            reg.explain_miss("h", "debian", "dists/sid/main/binary-amd64/Packages.xz"),
            miss(KeyKind::Index, 1)
        );

        // A `Packages` ingest; a refreshed key is not counted twice.
        reg.insert("h", "debian", "b_1_arm64.deb", [1; 32]);
        reg.insert("h", "debian", "c_1_arm64.deb", [2; 32]);
        reg.insert("h", "debian", "c_1_arm64.deb", [3; 32]);
        assert_eq!(
            reg.explain_miss("h", "debian", "a_1_arm64.deb"),
            miss(KeyKind::Package, 2)
        );
        // Another mirror of the same host stays cold.
        assert_eq!(
            reg.explain_miss("h", "debian-security", "a_1_arm64.deb"),
            miss(KeyKind::Package, 0)
        );
    }

    #[test]
    fn registry_miss_counts_survive_eviction() {
        let reg = ChecksumRegistry::new(NonZero::new(8).unwrap(), Vec::new());
        assert!(reg.insert_release(
            "h",
            "m",
            "dists/sid",
            None,
            &[Slot::for_key(
                "dists/sid/main/binary-arm64/Packages.xz",
                [0; 32]
            )]
        ));
        for i in 0..8u8 {
            reg.insert("h", "m", &format!("p{i}_1_arm64.deb"), [i; 32]);
        }
        // Nine entries at a cap of eight: the two oldest went, the index
        // digest and the first package.
        assert_eq!(reg.len(), 7);
        assert_eq!(
            reg.explain_miss("h", "m", "p0_1_arm64.deb"),
            RegistryMiss {
                kind: KeyKind::Package,
                held: 7,
                evicted: true,
            }
        );
        assert_eq!(
            reg.explain_miss("h", "m", "dists/sid/main/binary-arm64/Packages.xz"),
            RegistryMiss {
                kind: KeyKind::Index,
                held: 0,
                evicted: true,
            }
        );
    }

    #[test]
    fn registry_miss_display() {
        let miss = |kind, held, evicted| {
            RegistryMiss {
                kind,
                held,
                evicted,
            }
            .to_string()
        };
        assert_eq!(
            miss(KeyKind::Package, 0, false),
            "none held from this mirror's Packages indexes"
        );
        assert_eq!(
            miss(KeyKind::Package, 68_412, false),
            "not among the 68412 held from this mirror's Packages indexes"
        );
        assert_eq!(
            miss(KeyKind::Package, 68_412, true),
            "not among the 68412 held from this mirror's Packages indexes, after evictions"
        );
        assert_eq!(
            miss(KeyKind::Index, 0, true),
            "none held from this mirror's Release files, after evictions"
        );
    }

    #[test]
    fn registry_evicts_oldest_at_cap() {
        let reg = ChecksumRegistry::new(NonZero::new(4).unwrap(), Vec::new());
        for i in 0..4u8 {
            reg.insert("h", "m", &format!("p{i}"), [i; 32]);
        }
        assert_eq!(reg.len(), 4);
        reg.insert("h", "m", "p4", [4u8; 32]);
        assert!(reg.len() <= 4, "registry stayed within cap");
        assert_eq!(
            reg.lookup("h", "m", "p4"),
            Some([4u8; 32]),
            "newest entry present"
        );
        assert_eq!(reg.lookup("h", "m", "p0"), None, "oldest entry evicted");
    }

    #[test]
    fn registry_evicts_from_the_largest_scope_first() {
        // One hostile index (scope B) must not evict another mirror's
        // digests (scope A): at the cap, the largest scope pays.
        let reg = ChecksumRegistry::new(NonZero::new(8).unwrap(), Vec::new());
        for i in 0..4u8 {
            reg.insert("a", "m", &format!("a{i}"), [i; 32]);
        }
        for i in 0..8u8 {
            reg.insert("b", "m", &format!("b{i}"), [i; 32]);
        }
        assert!(reg.len() <= 8, "registry stayed within cap");
        for i in 0..4u8 {
            assert!(
                reg.lookup("a", "m", &format!("a{i}")).is_some(),
                "a{i} must survive eviction driven by scope b"
            );
        }
        assert!(reg.lookup("b", "m", "b0").is_none(), "b's oldest evicted");
        assert!(reg.lookup("b", "m", "b7").is_some(), "b's newest present");
    }

    /// With every scope configured, eviction is what it is without the
    /// classes: largest scope first, oldest entries first.
    #[test]
    fn configured_scopes_alone_evict_from_the_largest_first() {
        let reg = ChecksumRegistry::new(NonZero::new(8).unwrap(), configured(&["a", "b"]));
        for i in 0..4u8 {
            reg.insert("a", "m", &format!("a{i}"), [i; 32]);
        }
        for i in 0..8u8 {
            reg.insert("b", "m", &format!("b{i}"), [i; 32]);
        }
        assert!(reg.len() <= 8, "registry stayed within cap");
        for i in 0..4u8 {
            assert!(reg.lookup("a", "m", &format!("a{i}")).is_some(), "a{i}");
        }
        assert!(reg.lookup("b", "m", "b0").is_none(), "b's oldest evicted");
        assert!(reg.lookup("b", "m", "b7").is_some(), "b's newest present");
    }

    fn configured(hosts: &[&str]) -> Vec<DomainName> {
        hosts
            .iter()
            .map(|host| DomainName::new(host).expect("valid host"))
            .collect()
    }

    /// Many small scopes of mirrors no exact `allowed_mirrors` entry names
    /// (a wildcard mirror answering any path) must not drain a configured
    /// mirror, however large it is.
    #[test]
    fn configured_scopes_are_evicted_after_every_other_scope() {
        let reg = ChecksumRegistry::new(NonZero::new(8).unwrap(), configured(&["a.test"]));
        let evicted_before = metrics::CHECKSUM_REGISTRY_EVICTED.get();
        for i in 0..6u8 {
            reg.insert("a.test", "m", &format!("a{i}"), [i; 32]);
        }
        for i in 0..20u8 {
            reg.insert(&format!("w{i}.wild.test"), "m", "x", [i; 32]);
        }
        assert!(reg.len() <= 9, "registry stayed within cap");
        for i in 0..6u8 {
            assert!(
                reg.lookup("a.test", "m", &format!("a{i}")).is_some(),
                "a{i} must survive eviction driven by unconfigured scopes"
            );
        }
        assert_eq!(reg.scope_epoch("a.test", "m"), 0, "never evicted from");

        // Once only configured scopes are left, they pay too.
        for i in 0..4u8 {
            reg.insert("a.test", "m", &format!("b{i}"), [i; 32]);
        }
        assert!(reg.lookup("a.test", "m", "a0").is_none());
        assert!(reg.lookup("a.test", "m", "b3").is_some());
        assert_eq!(
            metrics::CHECKSUM_REGISTRY_EVICTED.get() - evicted_before,
            30 - reg.len() as u64,
            "every entry inserted and gone was counted"
        );
    }

    /// A configured mirror is one by its canonical host on any port, also
    /// for an IPv6 authority.
    #[test]
    fn a_scope_is_configured_by_its_host() {
        let reg = ChecksumRegistry::new(
            NonZero::new(100).unwrap(),
            configured(&["2001:db8::1", "deb.debian.org"]),
        );
        for (authority, expected) in [
            ("[2001:db8::1]:8080", true),
            ("[2001:db8::1]", true),
            ("deb.debian.org:8080", true),
            ("deb.debian.org", true),
            ("security.debian.org", false),
            ("[2001:db8::2]", false),
        ] {
            reg.insert(authority, "m", "p", [0; 32]);
            let configured = reg
                .inner
                .lock()
                .scope(authority, "m")
                .expect("scope created")
                .configured;
            assert_eq!(configured, expected, "{authority}");
        }
    }

    #[test]
    fn registry_evicts_once_per_batch_including_the_overshoot() {
        let reg = ChecksumRegistry::new(NonZero::new(8).unwrap(), Vec::new());
        for i in 0..4u8 {
            reg.insert("a", "m", &format!("a{i}"), [i; 32]);
        }
        let batch: Vec<Slot> = (0..12u8)
            .map(|i| Slot::for_key(&format!("b{i}"), [i; 32]))
            .collect();
        assert!(reg.insert_packages("b", "m", None, &batch));

        // 16 entries at a cap of 8: the pass frees 2 (a quarter of the cap)
        // plus the 7 past the ninth, all from the largest scope, oldest first.
        assert_eq!(reg.len(), 7);
        for i in 0..4u8 {
            assert!(reg.lookup("a", "m", &format!("a{i}")).is_some(), "a{i}");
        }
        for i in 0..12u8 {
            assert_eq!(
                reg.lookup("b", "m", &format!("b{i}")).is_some(),
                i >= 9,
                "b{i}"
            );
        }
        assert_eq!(reg.scope_epoch("b", "m"), 1, "one pass");
        assert_eq!(reg.scope_epoch("a", "m"), 0);
    }

    #[test]
    fn eviction_drains_scopes_in_size_order_and_stops_at_the_quota() {
        let reg = ChecksumRegistry::new(NonZero::new(2).unwrap(), Vec::new());
        {
            let mut inner = reg.inner.lock();
            for (host, count) in [("largest", 4), ("medium", 3), ("small", 2), ("tiny", 1)] {
                let slots: Vec<_> = (0..count)
                    .map(|i| Slot::for_key(&format!("p{i}"), [0; 32]))
                    .collect();
                let _scope = inner.insert(host, "m", &slots);
            }
            // Ten live entries at cap two: remove eight, draining the
            // largest two scopes and only the oldest of the third.
            reg.evict_over_cap(&mut inner);
            assert_eq!(inner.len, 2);
            assert_eq!(inner.map.len(), 2);
        }
        assert_eq!(reg.lookup("small", "m", "p0"), None);
        assert_eq!(reg.lookup("small", "m", "p1"), Some([0; 32]));
        assert_eq!(reg.lookup("tiny", "m", "p0"), Some([0; 32]));
        assert_eq!(reg.scope_epoch("largest", "m"), 1);
        assert_eq!(reg.scope_epoch("medium", "m"), 2);
        assert_eq!(reg.scope_epoch("small", "m"), 3);
        assert_eq!(reg.scope_epoch("tiny", "m"), 0);
    }

    #[test]
    fn eviction_shrinks_the_scope_it_drains() {
        // One scope fills the cap, then another mirror's inserts make it pay
        // for the evictions.
        let reg = ChecksumRegistry::new(NonZero::new(1000).unwrap(), Vec::new());
        for i in 0..1000u32 {
            reg.insert("big", "m", &format!("b{i}"), [0; 32]);
        }
        let (_, peak_capacity, _, _) = reg.scope_footprint("big", "m");
        for i in 0..600u32 {
            reg.insert("small", "m", &format!("s{i}"), [0; 32]);
        }
        let (len, capacity, slot_len, slot_capacity) = reg.scope_footprint("big", "m");
        assert!(len <= 500, "big paid for the evictions, {len} left");
        assert!(
            capacity <= 2 * len + 16 && capacity < peak_capacity,
            "entry capacity {capacity} for {len} entries (peak {peak_capacity})"
        );
        assert!(
            slot_capacity <= 2 * slot_len + 16,
            "slot capacity {slot_capacity} for {slot_len} slots"
        );
    }

    #[test]
    fn a_full_epoch_map_forgets_every_scope_and_stales_every_mark() {
        let scope = |host: &str| {
            Arc::new(RegistryScope {
                authority: host.to_owned(),
                mirror_path: "m".to_owned(),
            })
        };
        let mut epochs = EvictionEpochs::new(2);
        let untouched_mark = epochs.get("d", "m");
        epochs.bump(&scope("a"));
        epochs.bump(&scope("b"));
        let (mark_a, mark_b) = (epochs.get("a", "m"), epochs.get("b", "m"));
        assert_ne!(mark_a, untouched_mark);
        assert_ne!(mark_a, mark_b);
        epochs.bump(&scope("a"));
        assert_ne!(epochs.get("a", "m"), mark_a, "a re-bump changes the epoch");
        assert_eq!(
            epochs.by_scope.len(),
            2,
            "a mapped scope is not a new entry"
        );
        let mark_a = epochs.get("a", "m");

        epochs.bump(&scope("c"));
        assert_eq!(epochs.by_scope.len(), 1, "the full map was cleared");
        for (host, mark) in [("a", mark_a), ("b", mark_b), ("d", untouched_mark)] {
            assert_ne!(
                epochs.get(host, "m"),
                mark,
                "{host}'s old mark must read stale"
            );
        }
        assert_ne!(epochs.get("c", "m"), epochs.get("a", "m"));
    }

    #[test]
    fn eviction_bumps_the_epoch_of_each_drained_scope() {
        let reg = ChecksumRegistry::new(NonZero::new(8).unwrap(), Vec::new());
        for i in 0..8u32 {
            reg.insert("big", "m", &format!("b{i}"), [0; 32]);
        }
        reg.insert("small", "m", "s0", [0; 32]);
        assert_eq!(reg.scope_epoch("small", "m"), 0);
        assert_eq!(reg.scope_epoch("never", "m"), 0);
        // The ninth insert crossed the cap: `big` (the largest scope) paid.
        assert_eq!(reg.scope_epoch("big", "m"), 1);

        // Fully drain `big` (6 live entries left: b2..b7). Each retrigger
        // cycle needs `quota` (2) new entries; parking them in brand-new,
        // never-grown, one-entry scopes keeps every one of them below
        // `big`'s shrinking count (6, then 4, then 2), so `big` stays the
        // largest scope -- and so eviction's target -- through all three
        // passes, until it empties and is dropped from `map`.
        for i in 0..6u32 {
            reg.insert(&format!("p{i}"), "m", "x", [0; 32]);
        }
        for i in 0..8u32 {
            assert_eq!(
                reg.lookup("big", "m", &format!("b{i}")),
                None,
                "big must be fully drained, b{i} still present"
            );
        }
        // A scope drained empty and removed from `map` keeps its epoch.
        assert!(reg.scope_epoch("big", "m") > 0);
    }

    #[test]
    fn registry_reinsert_refreshes_value() {
        let reg = ChecksumRegistry::new(NonZero::new(100).unwrap(), Vec::new());
        reg.insert("h", "m", "p", [1u8; 32]);
        reg.insert("h", "m", "p", [2u8; 32]);
        assert_eq!(reg.lookup("h", "m", "p"), Some([2u8; 32]));
        assert_eq!(reg.len(), 1);
    }

    /// Eviction frees digests: a scope that only records a Release date
    /// keeps it, so an older Release of that directory stays refused.
    #[test]
    fn eviction_leaves_date_only_scopes_alone() {
        let reg = ChecksumRegistry::new(NonZero::new(4).unwrap(), configured(&["named.test"]));
        assert!(reg.insert_release("other.test", "debian", "debian/dists/sid", Some(200), &[]));
        for i in 0..8u8 {
            reg.insert("named.test", "debian", &format!("p{i}"), [i; 32]);
        }
        assert!(reg.len() <= 4, "the registry evicted");
        assert!(
            !reg.insert_release("other.test", "debian", "debian/dists/sid", Some(100), &[]),
            "the recorded date still holds off an older Release"
        );
    }

    #[test]
    fn date_only_scopes_are_bounded() {
        let reg = ChecksumRegistry::new(NonZero::new(4).unwrap(), Vec::new());
        for n in 0..MAX_EPOCH_SCOPES + 10 {
            let mirror_path = format!("m{n}");
            let dir = format!("{mirror_path}/dists/sid");
            assert!(reg.insert_release("h", &mirror_path, &dir, Some(200), &[]));
        }
        assert_eq!(reg.inner.lock().map.len(), MAX_EPOCH_SCOPES);
        assert_eq!(reg.len(), 0);
    }

    #[test]
    fn an_undated_release_listing_nothing_creates_no_scope() {
        // A soft-404 page answering for `InRelease` parses as just that; its
        // record would hold off no source, so it must not take a scope.
        let reg = ChecksumRegistry::new(NonZero::new(4).unwrap(), Vec::new());
        for n in 0..10 {
            let mirror_path = format!("m{n}");
            let dir = format!("{mirror_path}/dists/sid");
            assert!(reg.insert_release("h", &mirror_path, &dir, None, &[]));
        }
        assert_eq!(reg.inner.lock().map.len(), 0);
    }

    /// Nor may it, on a scope that exists, use up the dates' room or count
    /// as a lost date once evicted, which would stop an undated distribution's
    /// restore.
    #[test]
    fn an_undated_release_records_no_date() {
        const DIR: &str = "debian/dists/sid";
        let reg = ChecksumRegistry::new(NonZero::new(4).unwrap(), Vec::new());
        let slot = Slot::for_key("debian/dists/sid/main/binary-amd64/Packages", [1; 32]);
        assert!(reg.insert_release("z.test", "debian", DIR, None, &[slot]));
        assert!(reg.insert_release("z.test", "debian", "debian/dists/soft404", None, &[]));
        assert_eq!(reg.inner.lock().dated_dirs, 0);

        let undated = ReleaseStamp {
            dir: DIR,
            date: None,
            date_losses: reg.date_loss_count("z.test", "debian"),
        };
        for n in 0..4 {
            reg.insert(&format!("a{n}.test"), "debian", "o_1_amd64.deb", [3; 32]);
        }
        assert!(reg.inner.lock().scope("z.test", "debian").is_none());
        assert!(reg.stamp_current("z.test", "debian", undated));
    }

    #[test]
    fn release_dates_are_bounded_across_scopes() {
        let reg = ChecksumRegistry::new(NonZero::new(4).unwrap(), Vec::new());
        // One scope, any number of distributions (`dists/<name>/`) under it; the
        // name sorts last, so eviction drains it first among equals.
        reg.insert("z.test", "debian", "a_1_amd64.deb", [1; 32]);
        for n in 0..RELEASE_DATE_LIMIT + 10 {
            assert!(reg.insert_release(
                "z.test",
                "debian",
                &format!("debian/dists/s{n}"),
                Some(100),
                &[]
            ));
        }
        let dated = |reg: &ChecksumRegistry| {
            let inner = reg.inner.lock();
            let total: usize = inner
                .map
                .values()
                .map(|state| state.release_dates.len())
                .sum();
            assert_eq!(total, inner.dated_dirs);
            total
        };
        assert_eq!(dated(&reg), RELEASE_DATE_LIMIT);
        // A recorded directory still takes a newer date at the limit.
        assert!(reg.insert_release("z.test", "debian", "debian/dists/s0", Some(200), &[]));
        let stale = ReleaseStamp {
            dir: "debian/dists/s0",
            date: Some(100),
            date_losses: 0,
        };
        assert!(!reg.stamp_current("z.test", "debian", stale));
        // An eviction removing the scope frees its room.
        for n in 0..8 {
            reg.insert(
                &format!("o{n}.test"),
                "debian",
                "other_1.0_amd64.deb",
                [3; 32],
            );
        }
        assert!(reg.inner.lock().scope("z.test", "debian").is_none());
        assert_eq!(dated(&reg), 0);
    }

    #[test]
    fn a_release_listing_no_slots_still_records_its_date() {
        const INDEX: &str = "debian/dists/sid/main/binary-amd64/Packages.xz";
        const DIR: &str = "debian/dists/sid";
        // With the scope present (an earlier ingest) and on a cold registry
        // (a restart), which the source then creates.
        for warm in [true, false] {
            let reg = ChecksumRegistry::new(NonZero::new(100).unwrap(), Vec::new());
            if warm {
                reg.insert("h", "debian", "a_1_amd64.deb", [1; 32]);
            }
            // A newer source with no `Packages` slot it registers (say, a
            // SHA512-only `InRelease`) still pins the directory's date ...
            assert!(reg.insert_release("h", "debian", DIR, Some(200), &[]));
            // ... so an older one cannot register its stale digests after
            // it, nor the startup pass a `Packages` file matched against it.
            assert!(
                !reg.insert_release(
                    "h",
                    "debian",
                    DIR,
                    Some(100),
                    &[Slot::for_key(INDEX, [2; 32])]
                ),
                "warm={warm}"
            );
            assert_eq!(reg.lookup("h", "debian", INDEX), None, "warm={warm}");
            let stale = ReleaseStamp {
                dir: DIR,
                date: Some(100),
                date_losses: 0,
            };
            assert!(!reg.stamp_current("h", "debian", stale), "warm={warm}");
            assert_eq!(reg.len(), usize::from(warm), "warm={warm}");
        }
    }

    #[test]
    fn registry_reinsert_does_not_evict_live_under_stale_pressure() {
        let reg = ChecksumRegistry::new(NonZero::new(4).unwrap(), Vec::new());
        let d = [0u8; 32];
        reg.insert("h", "m", "a", d);
        reg.insert("h", "m", "b", d);
        reg.insert("h", "m", "c", d);
        reg.insert("h", "m", "d", d);
        // Refresh A 100 times. Each re-insert leaves a stale slot (until the
        // stale ones exceed a quarter of the live entries plus 16 and the
        // log is compacted) but moves A to the logical back of FIFO.
        for _ in 0..100 {
            reg.insert("h", "m", "a", d);
        }
        // After all refreshes, A is the most-recently-inserted live entry.
        // B is the FIFO oldest.
        reg.insert("h", "m", "e", d);
        assert!(
            reg.lookup("h", "m", "a").is_some(),
            "A: most-recently refreshed must survive"
        );
        assert!(
            reg.lookup("h", "m", "b").is_none(),
            "B: true FIFO oldest at eviction time"
        );
        assert!(reg.lookup("h", "m", "c").is_some());
        assert!(reg.lookup("h", "m", "d").is_some());
        assert!(reg.lookup("h", "m", "e").is_some());
    }

    #[test]
    fn compaction_after_eviction_keeps_latest_digests_in_fifo_order() {
        let reg = ChecksumRegistry::new(crate::nonzero!(8), Vec::new());
        // The first eviction advances the front of the slot log past p0 and p1.
        for n in 0..9u8 {
            reg.insert("h", "m", &format!("p{n}"), [n; 32]);
        }
        for n in 1..=50u8 {
            reg.insert("h", "m", "p3", [n; 32]);
            reg.insert("h", "m", "p6", [n + 1; 32]);
        }
        // Refreshes moved p3 and p6 to the back. The next eviction must
        // remove p2 and p4, retaining both refreshed and untouched slots.
        reg.insert("h", "m", "p9", [9; 32]);
        reg.insert("h", "m", "p10", [10; 32]);
        for n in 0..=10u8 {
            let expected = match n {
                0 | 1 | 2 | 4 => None,
                3 => Some([50; 32]),
                6 => Some([51; 32]),
                _ => Some([n; 32]),
            };
            assert_eq!(reg.lookup("h", "m", &format!("p{n}")), expected, "p{n}");
        }
    }

    #[test]
    fn registry_slot_compaction_bounds_memory() {
        let reg = ChecksumRegistry::new(NonZero::new(4).unwrap(), Vec::new());
        let d = [0u8; 32];
        reg.insert("h", "m", "a", d);
        // Every re-insert of a live key appends a stale slot. The compaction
        // trigger is `slots.len() > live + stale_allowance(live)` -- 17 for
        // this one-entry scope -- so 20 further inserts must cross it and
        // rebuild the log down to the single live slot.
        for _ in 0..20 {
            reg.insert("h", "m", "a", d);
        }
        assert!(
            reg.slot_len() <= reg.len() + stale_allowance(reg.len()),
            "slot_len={} must stay within the compaction trigger",
            reg.slot_len()
        );
        assert_eq!(reg.len(), 1, "map still holds exactly one live entry");
        assert!(reg.lookup("h", "m", "a").is_some());
    }
}
