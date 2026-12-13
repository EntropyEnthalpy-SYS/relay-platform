//! Packet reservations for one direction of a chain. Use one clock per
//! path, shared across sessions, so opening more sessions grants no credit.
use std::num::NonZeroU64;
use std::time::{Duration, Instant};

pub(super) struct Lane {
    cap: Option<NonZeroU64>,
    estimate: NonZeroU64,
    next: Instant,
    rtt: Option<Duration>,
    recovery: u8,
    last_sent: u64,
}

impl Lane {
    pub(super) fn new(now: Instant, cap: Option<NonZeroU64>, estimate: NonZeroU64) -> Self {
        Self {
            cap,
            estimate,
            next: now,
            rtt: None,
            recovery: 0,
            last_sent: 0,
        }
    }

    pub(super) fn probe(&mut self, sample: Option<Duration>) -> Option<Duration> {
        if sample.is_none() {
            self.recovery = 3;
        } else {
            self.recovery = self.recovery.saturating_sub(1);
        }
        if self.recovery != 0 {
            self.rtt = None;
            return None;
        }
        self.rtt = match (self.rtt, sample) {
            (Some(old), Some(new)) => Some((old * 7 + new * 3) / 10),
            (_, new) => new,
        };
        self.rtt
    }

    pub(super) fn delivery(&mut self, sent: u64, rate: NonZeroU64) {
        let packets = sent.saturating_sub(self.last_sent);
        self.last_sent = sent;
        if packets < 32 {
            return;
        }
        let avg = (self.estimate.get() as u128 * 7 + rate.get() as u128 * 3) / 10;
        self.estimate = NonZeroU64::new(avg as u64).unwrap();
    }

    fn cost(&self, bytes: usize) -> Duration {
        let rate = self.estimate.min(self.cap.unwrap_or(NonZeroU64::MAX));
        Duration::from_nanos((bytes as u64 * 1_000_000_000).div_ceil(rate.get()))
    }
}

pub(super) fn reserve(
    lanes: &mut [Lane],
    now: Instant,
    bytes: usize,
    wait: Duration,
    ready: u8,
) -> Option<(usize, Instant)> {
    // Anchor the cutoff to an empty fast lane. A backlog must not make a
    // long propagation delay look eligible, even if every fast lane is full.
    let base = |l: &Lane| Some(l.rtt? / 2 + l.cost(bytes));
    let cutoff = lanes.iter().filter_map(base).min()? + wait;
    let (_, index, send_at) = lanes
        .iter()
        .enumerate()
        .filter_map(|(index, l)| {
            let latency = base(l)?;
            let send_at = now.max(l.next);
            (ready & (1 << index) != 0
                && latency <= cutoff
                && send_at - now <= Duration::from_millis(10))
            .then_some((send_at + latency, index, send_at))
        })
        .min()?;
    lanes[index].next = send_at + lanes[index].cost(bytes);
    Some((index, send_at))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn path(now: Instant, ms: u64, cap: Option<u64>) -> Lane {
        let mut lane = Lane::new(
            now,
            cap.and_then(NonZeroU64::new),
            NonZeroU64::new(12_500_000).unwrap(),
        );
        lane.probe(Some(Duration::from_millis(ms)));
        lane
    }

    #[test]
    fn excess_skew_is_excluded_even_under_load() {
        let start = Instant::now();
        for wait in [8, 25] {
            let mut lanes = [
                path(start, 10, None),
                path(start, 16, None),
                path(start, 50, None),
            ];
            let mut counts = [0; 3];
            for n in 0..20000 {
                let now = start + Duration::from_micros(n * 40);
                if let Some((i, _)) = reserve(&mut lanes, now, 1200, Duration::from_millis(wait), 7)
                {
                    counts[i] += 1;
                }
            }
            assert!(counts[0] > 8000 && counts[1] > 8000, "{counts:?}");
            assert_eq!(counts[2] == 0, wait == 8, "{counts:?}");
        }
    }

    #[test]
    fn cap_and_estimate_are_shared_and_failure_changes_the_reference() {
        let start = Instant::now();
        let mut lanes = [
            path(start, 10, Some(1_000_000)),
            path(start, 10, None),
            path(start, 60, None),
        ];
        lanes[1].delivery(100, NonZeroU64::new(7_500_000).unwrap());
        lanes[1].delivery(100, NonZeroU64::new(100).unwrap());
        let wait = Duration::from_millis(8);
        let mut counts = [0; 3];
        while let Some((i, _)) = reserve(&mut lanes, start, 1000, wait, 7) {
            counts[i] += 1;
        }
        assert_eq!(counts, [11, 110, 0]);
        lanes[0].probe(None);
        lanes[1].probe(None);
        assert_eq!(reserve(&mut lanes, start, 1000, wait, 7), Some((2, start)));
        lanes[2].probe(None);
        assert!(reserve(&mut lanes, start, 1000, wait, 7).is_none());
        for attempt in 1..=3 {
            lanes[2].probe(Some(Duration::from_millis(60)));
            assert_eq!(
                reserve(&mut lanes, start, 1000, wait, 7).is_some(),
                attempt == 3
            );
        }
    }
}
