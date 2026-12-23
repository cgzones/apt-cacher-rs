use std::num::NonZero;

use coarsetime::{Duration, Instant};
use tracing::debug;

use crate::config::Config;
use crate::{humanfmt::HumanFmt, ringbuffer::SumRingBuffer};

/// Tracks download speed over a sliding window of one-second samples.
pub(crate) struct RateChecker {
    /// `u64`: a window can hold more than a 32-bit `usize` counts.
    buf: SumRingBuffer<u64>,
    last: Instant,
    min_download_rate: NonZero<usize>,
}

#[derive(Copy, Clone, Debug)]
pub(crate) struct InsufficientRate {
    /// Bytes transferred within the `timeframe` window.
    pub(crate) transferred: u64,
    /// In seconds.
    pub(crate) timeframe: NonZero<usize>,
    /// In bytes per second.
    pub(crate) min_rate: NonZero<usize>,
    _private: (),
}

impl InsufficientRate {
    /// Format the rate-timeout message with a required context fragment
    /// inserted after `"Timeout occurred"` (e.g. `" for client foo"`).
    pub(crate) fn fmt_with_context(
        &self,
        f: &mut std::fmt::Formatter<'_>,
        context: std::fmt::Arguments<'_>,
    ) -> std::fmt::Result {
        // Sync point: the prefix "Timeout occurred" plus `{context}` forms the
        // test needle "Timeout occurred for client"; keep that prefix (and the
        // `{context}` insertion point) stable.  The tail is free to change.
        let timeframe = std::time::Duration::from_secs(self.timeframe.get() as u64);
        write!(
            f,
            "Timeout occurred{context} after a download rate of {} (below {}) for the last {}",
            HumanFmt::Rate(self.transferred, timeframe),
            HumanFmt::RatePerSec(self.min_rate.get() as u64),
            HumanFmt::Time(timeframe),
        )
    }
}

impl RateChecker {
    /// `None` when `min_download_rate` is disabled.
    #[must_use]
    pub(crate) fn from_config(config: &Config) -> Option<Self> {
        config
            .min_download_rate
            .map(|rate| Self::with_timeframe(rate, config.rate_check_timeframe))
    }

    #[must_use]
    pub(crate) fn with_timeframe(
        min_download_rate: NonZero<usize>,
        timeframe: NonZero<usize>,
    ) -> Self {
        Self {
            buf: SumRingBuffer::new(timeframe),
            last: Instant::now(),
            min_download_rate,
        }
    }

    /// In seconds.
    #[cfg(feature = "sendfile")]
    #[must_use]
    pub(crate) fn timeframe(&self) -> NonZero<usize> {
        self.buf.capacity()
    }

    pub(crate) fn add(&mut self, bytes: usize) {
        self.add_at(bytes, Instant::now());
    }

    fn add_at(&mut self, bytes: usize, now: Instant) {
        let bytes = bytes as u64;
        let elapsed = now.duration_since(self.last);
        let elapsed_secs = elapsed.as_secs();
        if elapsed_secs >= 1 {
            if elapsed_secs > 1 {
                debug!(
                    "Rate sampling gap of {:.2}s receiving {} ({}); padding the missed seconds with zeros",
                    elapsed.as_f64(),
                    HumanFmt::Size(bytes),
                    HumanFmt::Rate(bytes, elapsed.into())
                );
                // The current sample replaces the final slot; older padding
                // cannot survive beyond the retained window.
                let padding = (elapsed_secs - 1).min((self.buf.capacity().get() - 1) as u64);
                for _ in 0..padding {
                    self.buf.push(0);
                }
            }
            self.buf.push(bytes);
            self.last = self
                .last
                .checked_add(Duration::from_secs(elapsed_secs))
                .expect("Instant should be representable");
        } else {
            self.buf.add_back(bytes);
        }
    }

    /// Never fails before the window has filled once.
    #[must_use]
    pub(crate) fn check_fail(&self) -> Option<InsufficientRate> {
        if !self.buf.is_full() {
            return None;
        }

        let transferred = self.buf.sum();
        let timeframe = self.buf.capacity();
        if transferred / timeframe.get() as u64 >= self.min_download_rate.get() as u64 {
            return None;
        }

        Some(InsufficientRate {
            transferred,
            timeframe,
            min_rate: self.min_download_rate,
            _private: (),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{Duration, RateChecker};
    use crate::nonzero;

    #[test]
    fn rate_checker_triggers_when_slow() {
        let mut rc = RateChecker::with_timeframe(nonzero!(100), nonzero!(3));

        for _ in 0..3 {
            rc.add_at(1, rc.last + Duration::from_secs(1));
        }

        let fail = rc.check_fail();
        assert!(fail.is_some(), "rate check should fail for slow transfer");
        let ir = fail.unwrap();
        assert_eq!(ir.transferred, 3);
        assert_eq!(ir.min_rate, nonzero!(100));
    }

    #[test]
    fn rate_checker_passes_when_fast() {
        let mut rc = RateChecker::with_timeframe(nonzero!(100), nonzero!(3));

        for _ in 0..3 {
            rc.add_at(500, rc.last + Duration::from_secs(1));
        }

        assert!(
            rc.check_fail().is_none(),
            "rate check should pass for fast transfer"
        );
    }

    #[test]
    fn rate_checker_not_full_yet() {
        let mut rc = RateChecker::with_timeframe(nonzero!(100), nonzero!(3));

        rc.add_at(1, rc.last + Duration::from_secs(1));

        assert!(
            rc.check_fail().is_none(),
            "should not fail before buffer is full"
        );
    }

    #[test]
    fn sampling_gaps_retain_only_the_window_and_advance_the_full_time() {
        for capacity in [1, 3, 31] {
            for gap in [1, capacity - 1, capacity, 1_000_000] {
                let mut rc = RateChecker::with_timeframe(
                    nonzero!(1000),
                    std::num::NonZero::new(capacity).expect("nonzero window"),
                );
                for _ in 0..capacity {
                    rc.add_at(10, rc.last + Duration::from_secs(1));
                }
                let now = rc.last + Duration::from_secs(gap as u64);
                rc.add_at(7, now);
                assert_eq!(rc.last, now, "full sampling gap must be consumed");
                let retained = if gap == 0 {
                    capacity as u64 * 10 + 7
                } else {
                    capacity.saturating_sub(gap) as u64 * 10 + 7
                };
                assert_eq!(
                    rc.check_fail().expect("below minimum").transferred,
                    retained
                );
                rc.add_at(2, now);
                assert_eq!(
                    rc.check_fail().expect("below minimum").transferred,
                    retained + 2
                );
                rc.add_at(3, now + Duration::from_secs(1));
                let evicted = if capacity == 1 {
                    retained + 2
                } else if gap < capacity {
                    10
                } else {
                    0
                };
                assert_eq!(
                    rc.check_fail().expect("below minimum").transferred,
                    retained + 2 + 3 - evicted
                );
            }
        }
    }

    /// Over a three-second window the average is an integer division of the
    /// window sum: 299 B over 3 s rounds down to 99 B/s and fails a 100 B/s
    /// minimum, one more byte reaches exactly 100 B/s and passes.
    #[test]
    fn multi_second_window_threshold_uses_integer_division() {
        let mut rc = RateChecker::with_timeframe(nonzero!(100), nonzero!(3));

        // One gap-filling add lands the window at [0, 0, 299]; the later
        // sub-second add folds into the newest sample.
        rc.add_at(299, rc.last + Duration::from_secs(3));
        let fail = rc.check_fail().expect("299 / 3 = 99 B/s is below 100 B/s");
        assert_eq!(fail.transferred, 299);
        assert_eq!(fail.timeframe, nonzero!(3));

        rc.add_at(1, rc.last);
        assert!(
            rc.check_fail().is_none(),
            "300 / 3 = 100 B/s meets the minimum exactly"
        );
    }

    #[test]
    fn a_window_sums_beyond_32_bits() {
        let mut rc = RateChecker::with_timeframe(nonzero!(usize::MAX), nonzero!(3));
        for _ in 0..3 {
            rc.add_at(u32::MAX as usize, rc.last + Duration::from_secs(1));
        }
        rc.add_at(1, rc.last);
        assert_eq!(rc.buf.sum(), 3 * u64::from(u32::MAX) + 1);
    }

    #[test]
    fn one_second_window_is_armed_by_the_first_sample() {
        let mut rc = RateChecker::with_timeframe(nonzero!(1000), nonzero!(1));
        assert!(
            rc.check_fail().is_none(),
            "an empty window cannot judge a rate"
        );

        rc.add_at(1, rc.last);
        let fail = rc
            .check_fail()
            .expect("1 B/s is below the 1000 B/s minimum");
        assert_eq!(fail.transferred, 1);
        assert_eq!(fail.timeframe, nonzero!(1));

        rc.add_at(5000, rc.last);
        assert!(
            rc.check_fail().is_none(),
            "the second sample folds into the same window and clears the breach"
        );
    }
}
