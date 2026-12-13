//! Packet reservations for one direction of a chain. Use one clock per
//! path, shared across sessions, so opening more sessions grants no credit.
use std::num::NonZeroU64;
use std::time::{Duration, Instant};

const START: NonZeroU64 = NonZeroU64::new(12_500_000).unwrap();

pub(super) struct Lane {
    cap: Option<NonZeroU64>,
    estimate: NonZeroU64,
    next: Instant,
    rtt: Option<Duration>,
    recovery: u8,
    last: Option<(Instant, u64, u64)>,
}

impl Lane {
    pub(super) fn new(now: Instant, cap: Option<NonZeroU64>) -> Self {
        Self {
            cap,
            estimate: START,
            next: now,
            rtt: None,
            recovery: 0,
            last: None,
        }
    }

    pub(super) fn probe(&mut self, sample: Option<Duration>) -> Option<Duration> {
        if sample.is_none() {
            self.recovery = 3;
            self.last = None;
            self.estimate = START;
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

    pub(super) fn delivery(
        &mut self,
        now: Instant,
        sent: u64,
        bytes: u64,
        rate: NonZeroU64,
        queued: bool,
    ) {
        let Some((at, previous, total)) = self.last.replace((now, sent, bytes)) else {
            return;
        };
        if sent.saturating_sub(previous) < 32 || bytes <= total {
            return;
        }
        // A congestion window is not a delivery measurement. Allow growth
        // above the starting rate only as the transport actually sends more.
        let actual = (bytes - total) as u128 * 1_000_000_000 / (now - at).as_nanos().max(1);
        if queued {
            // Leave headroom to drain pending datagrams, including their
            // headers. Don't let one short stall more than halve the pace.
            let drain = (actual * 4 / 5)
                .clamp(self.estimate.get() as u128 / 2, self.estimate.get() as u128);
            self.estimate = NonZeroU64::new(drain as u64).unwrap_or(NonZeroU64::MIN);
            return;
        }
        let ceiling = (actual * 5 / 4).max(START.get() as u128);
        let measured = (rate.get() as u128)
            .min(ceiling)
            .min(self.estimate.get() as u128 * 5 / 4);
        let avg = (self.estimate.get() as u128 * 7 + measured * 3) / 10;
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
        let mut lane = Lane::new(now, cap.and_then(NonZeroU64::new));
        lane.probe(Some(Duration::from_millis(ms)));
        lane
    }

    #[test]
    fn an_inflated_window_cannot_skip_past_the_transmitted_rate() {
        let start = Instant::now();
        let mut lane = path(start, 100, None);
        let inflated = NonZeroU64::new(200_000_000).unwrap();
        lane.delivery(start, 0, 0, inflated, false);
        // 8 MB in half a second allows a 20 MB/s probe. The first
        // step is also limited to 125% of the previous estimate.
        lane.delivery(
            start + Duration::from_millis(500),
            7000,
            8_000_000,
            inflated,
            false,
        );
        assert_eq!(lane.estimate.get(), 13_437_500);
        lane.delivery(
            start + Duration::from_secs(1),
            11000,
            13_000_000,
            inflated,
            true,
        );
        assert_eq!(lane.estimate.get(), 8_000_000);
        lane.delivery(
            start + Duration::from_secs(2),
            15000,
            20_000_000,
            inflated,
            false,
        );
        assert_eq!(lane.estimate.get(), 8_600_000);
        lane.probe(None);
        lane.delivery(start + Duration::from_secs(3), 16000, 1000, inflated, true);
        assert_eq!(lane.estimate, START);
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
        let rate = NonZeroU64::new(7_500_000).unwrap();
        lanes[1].delivery(start, 0, 0, rate, false);
        lanes[1].delivery(start + Duration::from_secs(1), 100, 100000, rate, false);
        lanes[1].delivery(
            start + Duration::from_secs(2),
            100,
            100100,
            NonZeroU64::MIN,
            false,
        );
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
