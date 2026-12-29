//! One selector per entry, indexed by the immutable order of the path plan.
//! Compare complete rounds so a faster reply cannot win by arriving first.
use std::time::Duration;
use tokio::time::Instant;

const STALE: Duration = Duration::from_secs(3);
const HOLD: Duration = Duration::from_secs(30);

#[derive(Default)]
struct Score {
    latency: Option<Duration>,
    last_ok: Option<Instant>,
    failures: u8,
    successes: u8,
    down: bool,
}

impl Score {
    fn observe(&mut self, now: Instant, sample: Option<Duration>) {
        if self
            .last_ok
            .is_some_and(|last| now.duration_since(last) >= STALE)
        {
            self.down = true;
            self.successes = 0;
        }
        self.failures = ((self.failures << 1) | u8::from(sample.is_none())) & 0b11111;
        if let Some(total) = sample {
            self.latency = Some(self.latency.map_or(total, |old| (old * 7 + total * 3) / 10));
            self.last_ok = Some(now);
            self.successes = self.successes.saturating_add(1);
            if self.successes >= 3 {
                self.down = false;
            }
        } else {
            self.successes = 0;
            if self.failures & 3 == 3 {
                self.down = true;
            }
        }
    }

    fn better_than(&self, current: &Self) -> bool {
        let Some((new, old)) = self.latency.zip(current.latency) else {
            return false;
        };
        match self
            .failures
            .count_ones()
            .cmp(&current.failures.count_ones())
        {
            std::cmp::Ordering::Less => true,
            std::cmp::Ordering::Greater => false,
            std::cmp::Ordering::Equal => {
                new * 5 <= old * 4 && new + Duration::from_millis(15) <= old
            }
        }
    }
}

pub struct Selector {
    scores: Vec<Score>,
    active: Option<usize>,
    challenger: Option<(usize, u8)>,
    changed: Option<Instant>,
}

impl Selector {
    pub fn new(count: usize) -> Self {
        Self {
            scores: (0..count).map(|_| Score::default()).collect(),
            active: None,
            challenger: None,
            changed: None,
        }
    }

    /// Check freshness even when the probe loop has stopped making progress.
    pub fn selected(&self, now: Instant) -> Option<usize> {
        self.route(now, None)
    }

    pub fn route(&self, now: Instant, locked: Option<usize>) -> Option<usize> {
        locked.or(self.active).filter(|&i| {
            let score = &self.scores[i];
            !score.down
                && score
                    .last_ok
                    .is_some_and(|ok| now.duration_since(ok) < STALE)
        })
    }

    pub fn observe(&mut self, now: Instant, samples: &[Option<Duration>]) {
        assert_eq!(samples.len(), self.scores.len());
        for (score, sample) in self.scores.iter_mut().zip(samples) {
            score.observe(now, *sample);
        }
        let best = self
            .scores
            .iter()
            .enumerate()
            .filter(|(_, s)| !s.down && s.successes > 0)
            .min_by_key(|(i, s)| (s.failures.count_ones(), s.latency, *i))
            .map(|(i, _)| i);
        let previous = self.challenger.take();
        if let Some(current) = self.selected(now) {
            let Some(candidate) = best else { return };
            if candidate == current || !self.scores[candidate].better_than(&self.scores[current]) {
                return;
            }
            let wins = previous
                .filter(|(i, _)| *i == candidate)
                .map_or(1, |(_, n)| n.saturating_add(1));
            if wins < 3
                || self
                    .changed
                    .is_some_and(|last| now.duration_since(last) < HOLD)
            {
                self.challenger = Some((candidate, wins));
                return;
            }
        }
        if self.active != best {
            self.active = best;
            self.changed = Some(now);
        }
    }
}
