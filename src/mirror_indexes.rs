//! How fresh the index each mirror serves is, for the dashboard's Mirrors
//! and Origins tables: a mirror that stopped syncing keeps answering, with
//! an index days or weeks old, and nothing else on the page shows it.
//!
//! Per alias-resolved mirror and distribution (`dists/<distribution>/`),
//! from the newest `Release`/`InRelease` this process parsed: its `Date:`
//! and `Valid-Until:` and when the mirror last served or confirmed it. The mirror's lag is
//! its latest confirmation across distributions minus its newest known `Date:`:
//! how long no newer index was seen. A distribution no longer requested cannot
//! freeze the reading at its old lag, and an idle proxy does not make a
//! healthy mirror read stale. Only a lag the newest index itself was
//! re-served at marks the mirror behind; one grown while its distribution sat idle
//! is unconfirmed, as that distribution may well have moved on. Expiry is still
//! judged at each distribution's own confirmation: it means served expired.
//!
//! Fed by the registry ingest of a structured `Release`/`InRelease` (last
//! parsed wins, with the file's mtime as the confirmation time) and by an
//! upstream 304 revalidating one. A 304 for a distribution not recorded yet (the
//! first revalidation after a restart, whose touch ingest is still running)
//! is held as a pending confirmation the ingest applies, so the revalidation
//! time wins over the file's mtime whichever lands first. After a restart
//! the distributions come back with the startup ingest of the cached indexes
//! (`integrity::ingest_cached_indexes`), and nothing is known at all
//! without `verify_checksums`, which gates the ingest. Not covered:
//! signatures, per-component `Release` files, flat repositories, cleanup's
//! own `Release` reads.

use hashbrown::HashMap;

use crate::{
    deb_mirror::Mirror,
    index_parser::ReleaseHeader,
    mem_usage::{Footprint, buffer_bytes},
    mirror_registry::{MAX_MIRRORS, MirrorRegistry, Twin},
};

/// Distributions tracked per mirror. A mirror carries a handful (a release and its
/// `-updates`, `-security`, `-backports` pockets, a few releases); the cap
/// only bounds a client probing made-up distributions.
const MAX_DISTRIBUTIONS: usize = 64;

/// A newest index re-served older than this marks the mirror as behind (at
/// only another distribution's later confirmation, as unconfirmed): two weeks is
/// long past any large repository's publishing cycle, yet short of a
/// rarely-publishing vendor repository's quiet spell being mistaken for a
/// sync failure every week.
const BEHIND_AFTER_SECS: u64 = 14 * 24 * 60 * 60;

/// One distribution's newest parsed `Release`/`InRelease` and its confirmation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct DistributionIndex {
    /// Its `Date:` (a far-future one already clamped to absent) and
    /// `Valid-Until:`.
    pub(crate) header: ReleaseHeader,
    /// When the mirror served or confirmed it, unix seconds.
    pub(crate) confirmed_at: i64,
}

/// How old an index dated `date` was at `confirmed_at`, in seconds; a date
/// after the confirmation (clock skew) reads as no lag.
fn lag_between(date: i64, confirmed_at: i64) -> u64 {
    u64::try_from(confirmed_at.saturating_sub(date)).unwrap_or(0)
}

impl DistributionIndex {
    /// How old the index was when the mirror last served it, in seconds;
    /// `None` without a `Date:`.
    #[must_use]
    pub(crate) fn lag(self) -> Option<u64> {
        self.header
            .date
            .map(|date| lag_between(date, self.confirmed_at))
    }

    /// Whether the mirror served the index past its `Valid-Until:`, which
    /// makes apt refuse it.
    #[must_use]
    pub(crate) fn expired(self) -> bool {
        self.header
            .valid_until
            .is_some_and(|valid_until| valid_until < self.confirmed_at)
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct MirrorIndexes {
    distributions: Vec<(Box<str>, DistributionIndex)>,
    /// Confirmations (unix seconds) of distributions not recorded yet, applied by
    /// the [`Self::record`] that records them; at most [`MAX_DISTRIBUTIONS`].
    pending: Vec<(Box<str>, i64)>,
}

impl MirrorIndexes {
    /// The distributions, in the order first seen.
    #[must_use]
    pub(crate) fn distributions(&self) -> &[(Box<str>, DistributionIndex)] {
        &self.distributions
    }

    #[must_use]
    pub(crate) fn distribution(&self, distribution: &str) -> Option<DistributionIndex> {
        self.distributions
            .iter()
            .find(|(name, _)| **name == *distribution)
            .map(|&(_, index)| index)
    }

    /// Replace (or add, below [`MAX_DISTRIBUTIONS`]) the distribution's entry. A re-read
    /// of the same index (same dates) never moves its confirmation back:
    /// a touch ingest can read the file's mtime before a 304 that already
    /// confirmed the distribution has touched it (or on a filesystem where the
    /// touch cannot land at all).
    ///
    /// A confirmation that arrived before the distribution was recorded (see
    /// [`Self::confirm`]) is applied here, the later of the two winning.
    fn record(&mut self, distribution: &str, mut index: DistributionIndex) {
        if let Some(pos) = self
            .pending
            .iter()
            .position(|(name, _)| **name == *distribution)
        {
            let (_, at) = self.pending.swap_remove(pos);
            index.confirmed_at = index.confirmed_at.max(at);
        }
        if let Some((_, slot)) = self
            .distributions
            .iter_mut()
            .find(|(name, _)| **name == *distribution)
        {
            let same_index = slot.header == index.header;
            let confirmed_at = if same_index {
                slot.confirmed_at.max(index.confirmed_at)
            } else {
                index.confirmed_at
            };
            *slot = DistributionIndex {
                confirmed_at,
                ..index
            };
        } else if self.distributions.len() < MAX_DISTRIBUTIONS {
            self.distributions.push((Box::from(distribution), index));
        }
    }

    /// Move a tracked distribution's confirmation to `at`, if later. An untracked
    /// distribution keeps `at` pending until [`Self::record`] records it: the 304
    /// that confirmed it can land before the ingest that parses it, and
    /// that ingest dates the index by the file's mtime, which a filesystem
    /// without birth time never moves (`fs_open::touch_volatile_mtime`).
    fn confirm(&mut self, distribution: &str, at: i64) {
        if let Some((_, slot)) = self
            .distributions
            .iter_mut()
            .find(|(name, _)| **name == *distribution)
        {
            slot.confirmed_at = slot.confirmed_at.max(at);
        } else if let Some((_, pending)) = self
            .pending
            .iter_mut()
            .find(|(name, _)| **name == *distribution)
        {
            *pending = (*pending).max(at);
        } else if self.pending.len() < MAX_DISTRIBUTIONS {
            self.pending.push((Box::from(distribution), at));
        }
    }
}

impl Twin for MirrorIndexes {
    /// Per distribution, the more recently confirmed entry; pending confirmations
    /// carry over.
    fn merge(&mut self, other: &Self) {
        let Self {
            distributions,
            pending,
        } = other;
        for (distribution, index) in distributions {
            match self.distribution(distribution) {
                Some(own) if own.confirmed_at >= index.confirmed_at => {}
                Some(_) | None => self.record(distribution, *index),
            }
        }
        for (distribution, at) in pending {
            self.confirm(distribution, *at);
        }
    }
}

/// How a mirror's indexes read, worst first.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum IndexState {
    /// A distribution was served past its `Valid-Until:`: apt refuses it. Report
    /// it to the mirror, or switch mirrors.
    Expired,
    /// Even the newest known index was more than [`BEHIND_AFTER_SECS`] old
    /// when the mirror last served it: it has likely stopped syncing.
    Behind,
    /// The newest known index is more than [`BEHIND_AFTER_SECS`] older than
    /// the mirror's latest confirmation, but its distribution was not requested
    /// since it was fresh: nothing shows whether the mirror still syncs.
    Unconfirmed,
    Fresh,
}

/// The dashboard's reading of one mirror's indexes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct IndexAge {
    /// The newest known `Date:` measured at the latest confirmation across
    /// distributions: how long no newer index was seen. A frozen release pocket
    /// does not hide syncing `-updates`, and an idle distribution does not hide a
    /// mirror that stopped syncing.
    pub(crate) freshest_lag: Option<u64>,
    pub(crate) state: IndexState,
}

/// Judge a mirror's indexes; `None` without any.
#[must_use]
pub(crate) fn assess(indexes: &MirrorIndexes) -> Option<IndexAge> {
    let distributions = || indexes.distributions.iter().map(|&(_, index)| index);
    let confirmed_at = distributions().map(|index| index.confirmed_at).max()?;
    // The newest `Date:`, with the latest confirmation of a distribution carrying it.
    let newest = distributions()
        .filter_map(|index| Some((index.header.date?, index.confirmed_at)))
        .max();
    let freshest_lag = newest.map(|(date, _)| lag_between(date, confirmed_at));
    let state = if distributions().any(DistributionIndex::expired) {
        IndexState::Expired
    } else if newest.is_some_and(|(date, served)| lag_between(date, served) > BEHIND_AFTER_SECS) {
        IndexState::Behind
    } else if freshest_lag.is_some_and(|lag| lag > BEHIND_AFTER_SECS) {
        IndexState::Unconfirmed
    } else {
        IndexState::Fresh
    };
    Some(IndexAge {
        freshest_lag,
        state,
    })
}

/// The distribution a `Release`'s directory names below `mirror_path`:
/// `debian/dists/bookworm-updates` is `bookworm-updates` for `debian`.
#[must_use]
fn distribution_of<'a>(mirror_path: &str, release_dir: &'a str) -> Option<&'a str> {
    let below = if mirror_path.is_empty() {
        release_dir
    } else {
        release_dir.strip_prefix(mirror_path)?.strip_prefix('/')?
    };
    below
        .strip_prefix("dists/")
        .filter(|distribution| !distribution.is_empty())
}

static INDEXES: MirrorRegistry<MirrorIndexes> = MirrorRegistry::new(MAX_MIRRORS);

/// Record what an ingested `Release` in `release_dir` (host-relative, as the
/// ingest derives it) of `mirror` (alias-resolved) said.
pub(crate) fn record(mirror: &Mirror, release_dir: &str, index: DistributionIndex) {
    let Some(distribution) = distribution_of(mirror.path(), release_dir) else {
        return;
    };
    INDEXES.update(mirror, |indexes| indexes.record(distribution, index));
}

/// The mirror confirmed the `Release` in `release_dir` unchanged (an
/// upstream 304) at `at`, unix seconds. A distribution not recorded yet gets the
/// confirmation once the touch ingest that follows records it.
pub(crate) fn confirm(mirror: &Mirror, release_dir: &str, at: u64) {
    let Some(distribution) = distribution_of(mirror.path(), release_dir) else {
        return;
    };
    let at = i64::try_from(at).unwrap_or(i64::MAX);
    INDEXES.update(mirror, |indexes| indexes.confirm(distribution, at));
}

/// Keyed by the mirror's `host[:port]/path`.
#[must_use]
pub(crate) fn snapshot() -> HashMap<Box<str>, MirrorIndexes> {
    INDEXES.snapshot()
}

/// Mirrors tracked and the heap they take: each mirror's distribution lists and
/// distribution names.
#[must_use]
pub(crate) fn footprint() -> Footprint {
    INDEXES.footprint(|indexes| {
        let MirrorIndexes {
            distributions,
            pending,
        } = indexes;
        buffer_bytes(
            distributions.capacity(),
            size_of::<(Box<str>, DistributionIndex)>(),
        ) + distributions
            .iter()
            .map(|(distribution, _)| distribution.len())
            .sum::<usize>()
            + buffer_bytes(pending.capacity(), size_of::<(Box<str>, i64)>())
            + pending
                .iter()
                .map(|(distribution, _)| distribution.len())
                .sum::<usize>()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const DAY: i64 = 24 * 60 * 60;
    const NOW: i64 = 1_790_000_000;

    fn index(date: Option<i64>, valid_until: Option<i64>, confirmed_at: i64) -> DistributionIndex {
        DistributionIndex {
            header: ReleaseHeader { date, valid_until },
            confirmed_at,
        }
    }

    fn indexes(distributions: &[(&str, DistributionIndex)]) -> MirrorIndexes {
        let mut indexes = MirrorIndexes::default();
        for &(distribution, index) in distributions {
            indexes.record(distribution, index);
        }
        indexes
    }

    #[test]
    fn the_distribution_is_the_directory_below_dists() {
        assert_eq!(distribution_of("debian", "debian/dists/sid"), Some("sid"));
        assert_eq!(
            distribution_of(
                "debian-security",
                "debian-security/dists/bookworm-security/updates"
            ),
            Some("bookworm-security/updates")
        );
        assert_eq!(distribution_of("", "dists/noble"), Some("noble"));
        assert_eq!(distribution_of("debian", "debianx/dists/sid"), None);
        assert_eq!(distribution_of("debian", "debian/pool/sid"), None);
        assert_eq!(distribution_of("debian", "debian/dists/"), None);
    }

    #[test]
    fn a_mirror_is_judged_by_its_freshest_distribution() {
        let frozen_and_fresh = indexes(&[
            ("noble", index(Some(NOW - 500 * DAY), None, NOW)),
            ("noble-updates", index(Some(NOW - DAY / 2), None, NOW)),
        ]);
        assert_eq!(
            assess(&frozen_and_fresh),
            Some(IndexAge {
                freshest_lag: Some((DAY / 2).unsigned_abs()),
                state: IndexState::Fresh,
            })
        );
        let stopped = indexes(&[
            ("sid", index(Some(NOW - 20 * DAY), None, NOW)),
            ("experimental", index(Some(NOW - 30 * DAY), None, NOW)),
        ]);
        assert_eq!(
            assess(&stopped).map(|age| age.state),
            Some(IndexState::Behind)
        );
        // Exactly the threshold is not behind yet.
        let edge = indexes(&[("sid", index(Some(NOW - 14 * DAY), None, NOW))]);
        assert_eq!(assess(&edge).map(|age| age.state), Some(IndexState::Fresh));
    }

    #[test]
    fn an_idle_distribution_does_not_hide_a_mirror_that_stopped_syncing() {
        let mut indexes = indexes(&[
            ("idle", index(Some(NOW), None, NOW)),
            ("active", index(Some(NOW), None, NOW)),
        ]);
        // No activity: the reading stays at the last observation, not today.
        assert_eq!(assess(&indexes).and_then(|age| age.freshest_lag), Some(0));
        indexes.confirm("active", NOW + 21 * DAY);
        assert_eq!(
            assess(&indexes),
            Some(IndexAge {
                freshest_lag: Some((21 * DAY).unsigned_abs()),
                state: IndexState::Behind,
            })
        );
        // A newly published index makes the mirror fresh again.
        indexes.record("active", index(Some(NOW + 21 * DAY), None, NOW + 21 * DAY));
        assert_eq!(
            assess(&indexes).map(|age| age.state),
            Some(IndexState::Fresh)
        );
    }

    /// A distribution carrying the newest index that is no longer requested does
    /// not make the mirror behind while an older distribution keeps being served:
    /// the lag still grows, but only unconfirmed. Re-serving the newest
    /// index that old is the evidence.
    #[test]
    fn a_lag_grown_while_the_newest_distribution_sat_idle_is_unconfirmed() {
        let mut indexes = indexes(&[
            ("sid", index(Some(NOW), None, NOW)),
            ("bookworm", index(Some(NOW - 40 * DAY), None, NOW)),
        ]);
        indexes.confirm("bookworm", NOW + 21 * DAY);
        assert_eq!(
            assess(&indexes),
            Some(IndexAge {
                freshest_lag: Some((21 * DAY).unsigned_abs()),
                state: IndexState::Unconfirmed,
            })
        );
        indexes.confirm("sid", NOW + 15 * DAY);
        assert_eq!(
            assess(&indexes).map(|age| age.state),
            Some(IndexState::Behind)
        );
    }

    #[test]
    fn another_distributions_confirmation_does_not_mean_an_idle_index_was_served_expired() {
        let indexes = indexes(&[
            ("idle", index(Some(NOW), Some(NOW + DAY), NOW)),
            ("active", index(Some(NOW + 21 * DAY), None, NOW + 21 * DAY)),
        ]);
        assert_eq!(
            assess(&indexes).map(|age| age.state),
            Some(IndexState::Fresh)
        );
    }

    #[test]
    fn an_undated_distribution_still_advances_the_mirrors_observation_time() {
        let indexes = indexes(&[
            ("dated", index(Some(NOW), None, NOW)),
            ("undated", index(None, None, NOW + 21 * DAY)),
        ]);
        assert_eq!(
            assess(&indexes),
            Some(IndexAge {
                freshest_lag: Some((21 * DAY).unsigned_abs()),
                state: IndexState::Unconfirmed,
            })
        );
    }

    #[test]
    fn an_index_served_past_its_valid_until_is_expired() {
        let expired = indexes(&[
            ("sid", index(Some(NOW - DAY), Some(NOW - 1), NOW)),
            ("experimental", index(Some(NOW - DAY), None, NOW)),
        ]);
        assert_eq!(
            assess(&expired).map(|age| age.state),
            Some(IndexState::Expired)
        );
        let valid = indexes(&[("sid", index(Some(NOW - DAY), Some(NOW + 1), NOW))]);
        assert_eq!(assess(&valid).map(|age| age.state), Some(IndexState::Fresh));
    }

    #[test]
    fn undated_and_future_dated_distributions() {
        assert_eq!(assess(&MirrorIndexes::default()), None);
        let undated = indexes(&[("sid", index(None, None, NOW))]);
        assert_eq!(
            assess(&undated),
            Some(IndexAge {
                freshest_lag: None,
                state: IndexState::Fresh,
            })
        );
        // Clock skew: a date after the confirmation is no lag, not a wrap.
        assert_eq!(index(Some(NOW + 60), None, NOW).lag(), Some(0));
        let future = indexes(&[("sid", index(Some(NOW + 60), None, NOW))]);
        assert_eq!(assess(&future).and_then(|age| age.freshest_lag), Some(0));
    }

    #[test]
    fn a_distribution_is_replaced_by_the_next_parse_and_confirmed_by_a_304() {
        let mut indexes = indexes(&[("sid", index(Some(NOW - DAY), None, NOW - 10))]);
        indexes.confirm("sid", NOW);
        indexes.confirm("sid", NOW - 100);
        indexes.confirm("experimental", NOW);
        assert_eq!(
            indexes.distribution("sid").map(|i| i.confirmed_at),
            Some(NOW)
        );
        assert_eq!(indexes.distribution("experimental"), None);
        indexes.record("sid", index(Some(NOW - 2 * DAY), None, NOW - 5));
        assert_eq!(
            indexes.distribution("sid"),
            Some(index(Some(NOW - 2 * DAY), None, NOW - 5))
        );
    }

    #[test]
    fn a_confirmation_before_the_first_record_is_applied_by_it() {
        let mut indexes = MirrorIndexes::default();
        indexes.confirm("sid", NOW);
        indexes.confirm("sid", NOW - 100);
        assert_eq!(
            indexes.distribution("sid"),
            None,
            "a 304 alone records nothing"
        );
        assert_eq!(assess(&indexes), None);
        // The ingest dates it by an mtime from before the Valid-Until.
        indexes.record("sid", index(Some(NOW - DAY), Some(NOW - 60), NOW - 3600));
        assert_eq!(
            indexes.distribution("sid").map(|i| i.confirmed_at),
            Some(NOW)
        );
        assert_eq!(
            assess(&indexes).map(|age| age.state),
            Some(IndexState::Expired)
        );
        // Applied once: the next parse stands on its own.
        indexes.record("sid", index(Some(NOW), None, NOW + 10));
        indexes.record("sid", index(Some(NOW + 20), None, NOW + 5));
        assert_eq!(
            indexes.distribution("sid").map(|i| i.confirmed_at),
            Some(NOW + 5)
        );
    }

    #[test]
    fn a_reread_of_the_same_index_keeps_its_later_confirmation() {
        let mut indexes = indexes(&[("sid", index(Some(NOW - DAY), Some(NOW + DAY), NOW - 100))]);
        indexes.confirm("sid", NOW);
        indexes.record("sid", index(Some(NOW - DAY), Some(NOW + DAY), NOW - 100));
        assert_eq!(
            indexes.distribution("sid").map(|i| i.confirmed_at),
            Some(NOW)
        );
    }

    #[test]
    fn distributions_are_capped_per_mirror() {
        let mut indexes = MirrorIndexes::default();
        for n in 0..=MAX_DISTRIBUTIONS {
            indexes.record(&format!("distribution{n}"), index(None, None, NOW));
        }
        assert_eq!(indexes.distributions().len(), MAX_DISTRIBUTIONS);
        assert_eq!(
            indexes.distribution(&format!("distribution{MAX_DISTRIBUTIONS}")),
            None
        );
    }

    #[test]
    fn twins_keep_the_more_recently_confirmed_distribution() {
        let mut structured = indexes(&[
            ("sid", index(Some(NOW - DAY), None, NOW)),
            ("stable", index(Some(NOW - 3 * DAY), None, NOW - 50)),
        ]);
        let flat = indexes(&[
            ("sid", index(Some(NOW - 9 * DAY), None, NOW - 10)),
            ("stable", index(Some(NOW - DAY), None, NOW)),
            ("testing", index(None, None, NOW)),
        ]);
        structured.merge(&flat);
        assert_eq!(
            structured.distribution("sid").and_then(|i| i.header.date),
            Some(NOW - DAY)
        );
        assert_eq!(
            structured
                .distribution("stable")
                .and_then(|i| i.header.date),
            Some(NOW - DAY)
        );
        assert!(structured.distribution("testing").is_some());
    }
}
