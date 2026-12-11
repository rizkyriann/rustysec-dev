//! In-memory token buckets (per-target + global). Deterministic with an
//! injectable clock for tests.

use std::collections::HashMap;
use std::time::{Duration, Instant};

#[derive(Debug, Clone)]
struct Bucket {
    tokens: f64,
    capacity: f64,
    refill_per_sec: f64,
    last: Instant,
}

impl Bucket {
    fn new(per_minute: u64, now: Instant) -> Self {
        let capacity = per_minute as f64;
        Self {
            tokens: capacity,
            capacity,
            refill_per_sec: capacity / 60.0,
            last: now,
        }
    }
    fn try_take(&mut self, now: Instant) -> bool {
        let elapsed = now.duration_since(self.last).as_secs_f64();
        self.tokens = (self.tokens + elapsed * self.refill_per_sec).min(self.capacity);
        self.last = now;
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

#[derive(Debug)]
pub struct RateLimiter {
    per_target_per_minute: u64,
    global: Bucket,
    targets: HashMap<String, Bucket>,
}

impl RateLimiter {
    pub fn new(per_target_per_minute: u64, global_per_minute: u64) -> Self {
        Self {
            per_target_per_minute,
            global: Bucket::new(global_per_minute, Instant::now()),
            targets: HashMap::new(),
        }
    }

    /// Zero limit means "no limit configured" for that dimension.
    pub fn check(&mut self, target: &str) -> bool {
        self.check_at(target, Instant::now())
    }

    pub fn check_at(&mut self, target: &str, now: Instant) -> bool {
        if self.global.capacity > 0.0 && !self.global.try_take(now) {
            return false;
        }
        if self.per_target_per_minute == 0 {
            return true;
        }
        let bucket = self
            .targets
            .entry(target.to_string())
            .or_insert_with(|| Bucket::new(self.per_target_per_minute, now));
        bucket.try_take(now)
    }

    pub fn retry_hint(&self) -> Duration {
        Duration::from_secs(60)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn buckets_limit_and_refill() {
        let t0 = Instant::now();
        let mut rl = RateLimiter::new(2, 100);
        assert!(rl.check_at("a.example.com", t0));
        assert!(rl.check_at("a.example.com", t0));
        assert!(!rl.check_at("a.example.com", t0), "per-target cap");
        assert!(rl.check_at("b.example.com", t0), "other target unaffected");
        assert!(
            rl.check_at("a.example.com", t0 + Duration::from_secs(31)),
            "refills over time"
        );
        let mut global = RateLimiter::new(0, 1);
        assert!(global.check_at("x", t0));
        assert!(!global.check_at("y", t0), "global cap");
    }
}
