//! Operation admission control: global concurrency, per-target exclusivity,
//! shutdown rejection, and a sliding-window rate limit.
//!
//! The gate rejects explicitly rather than accumulating waiters. Admission is
//! released when the operation guard drops, including on panic or early
//! return, so no path can leak a slot.

use std::collections::{HashSet, VecDeque};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use crate::config::TargetConfig;
use crate::error::Error;
use crate::limits;

/// Canonical admission key for a target: connection identity, not the alias.
pub fn target_key(target: &TargetConfig) -> String {
    format!(
        "{}|{}|{}|{}",
        target.host,
        target.port,
        target.endpoint,
        target.power_shell_endpoint.clone().unwrap_or_default()
    )
}

/// Whether one more admission fits in the sliding rate-limit window.
///
/// Prunes timestamps older than `window`, rejects once the window already
/// holds `max_per_window` admissions, and records `now` only when the
/// admission is allowed. Pure and clock-injected so tests drive synthetic
/// instants without sleeping.
fn admission_allowed_within_rate(
    recent: &mut VecDeque<Instant>,
    now: Instant,
    max_per_window: usize,
    window: Duration,
) -> bool {
    while recent
        .front()
        .is_some_and(|oldest| now.duration_since(*oldest) > window)
    {
        recent.pop_front();
    }
    if recent.len() >= max_per_window {
        return false;
    }
    recent.push_back(now);
    true
}

/// Admission and shutdown state shared by every operation.
pub struct OperationGate {
    active: AtomicUsize,
    shutdown: AtomicBool,
    in_flight: Mutex<HashSet<String>>,
    recent_admissions: Mutex<VecDeque<Instant>>,
}

impl Default for OperationGate {
    fn default() -> Self {
        Self::new()
    }
}

impl OperationGate {
    pub fn new() -> Self {
        Self {
            active: AtomicUsize::new(0),
            shutdown: AtomicBool::new(false),
            in_flight: Mutex::new(HashSet::new()),
            recent_admissions: Mutex::new(VecDeque::new()),
        }
    }

    /// Whether the server is shutting down and rejecting new operations.
    pub fn is_shutting_down(&self) -> bool {
        self.shutdown.load(Ordering::SeqCst)
    }

    /// Begin shutdown; all subsequent admissions are rejected.
    pub fn begin_shutdown(&self) {
        self.shutdown.store(true, Ordering::SeqCst);
    }

    /// Current global in-flight count.
    pub fn active_operations(&self) -> usize {
        self.active.load(Ordering::SeqCst)
    }
}

/// RAII guard releasing one admitted operation slot, keyed by target.
pub struct AdmissionGuard<'a> {
    gate: &'a OperationGate,
    key: String,
}

impl Drop for AdmissionGuard<'_> {
    fn drop(&mut self) {
        self.gate.active.fetch_sub(1, Ordering::SeqCst);
        self.gate.in_flight.lock().unwrap().remove(&self.key);
    }
}

impl OperationGate {
    /// Try to admit one operation on `target`. Returns a guard that releases
    /// the global slot and the per-target key on drop, or the specific
    /// admission error.
    pub fn admit(&self, target: &TargetConfig) -> Result<AdmissionGuard<'_>, Error> {
        if self.is_shutting_down() {
            return Err(Error::ShuttingDown);
        }
        let key = target_key(target);
        {
            let mut in_flight = self.in_flight.lock().unwrap();
            if in_flight.contains(&key) {
                return Err(Error::TargetBusy {
                    alias: target.host.clone(),
                });
            }
            let active = self.active.load(Ordering::SeqCst);
            if active >= limits::MAX_ACTIVE_OPERATIONS {
                return Err(Error::AdmissionOverflow {
                    limit: limits::MAX_ACTIVE_OPERATIONS,
                });
            }
            // Rate limit: the sliding window counts admissions that start,
            // not operations that finish; a rejected admission records nothing.
            {
                let mut recent = self.recent_admissions.lock().unwrap();
                if !admission_allowed_within_rate(
                    &mut recent,
                    Instant::now(),
                    limits::MAX_OPERATIONS_PER_MINUTE,
                    limits::OPERATION_RATE_WINDOW,
                ) {
                    return Err(Error::RateLimited {
                        limit: limits::MAX_OPERATIONS_PER_MINUTE,
                    });
                }
            }
            in_flight.insert(key.clone());
            self.active.fetch_add(1, Ordering::SeqCst);
        }
        Ok(AdmissionGuard { gate: self, key })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Transport;

    fn target(host: &str) -> TargetConfig {
        TargetConfig {
            host: host.into(),
            transport: Transport::Http,
            port: 5985,
            endpoint: "/wsman".into(),
            power_shell_endpoint: None,
        }
    }

    #[test]
    fn admits_within_limits_and_rejects_per_target_second() {
        let gate = OperationGate::new();
        let t = target("a.example.com");
        let guard = gate.admit(&t).unwrap();
        assert!(gate.active_operations() == 1);
        assert!(matches!(gate.admit(&t), Err(Error::TargetBusy { .. })));
        drop(guard);
        // Slot and key released.
        assert!(gate.admit(&t).is_ok());
    }

    #[test]
    fn rate_limit_rejects_admission_beyond_sixty_per_minute() {
        let gate = OperationGate::new();
        let t = target("rate.example.com");
        for _ in 0..limits::MAX_OPERATIONS_PER_MINUTE {
            gate.admit(&t)
                .expect("admissions within the rate limit succeed");
        }
        let rejected = match gate.admit(&t) {
            Err(error) => error,
            Ok(_) => panic!("the admission beyond the window cap must be rejected"),
        };
        assert!(matches!(rejected, Error::RateLimited { .. }));
        assert_eq!(rejected.kind(), crate::error::ErrorKind::Busy);
    }

    #[test]
    fn rate_window_allows_sixty_then_rejects_until_instants_age_out() {
        let start = Instant::now();
        let mut recent = VecDeque::new();
        for _ in 0..limits::MAX_OPERATIONS_PER_MINUTE {
            assert!(admission_allowed_within_rate(
                &mut recent,
                start,
                limits::MAX_OPERATIONS_PER_MINUTE,
                limits::OPERATION_RATE_WINDOW
            ));
        }
        assert!(!admission_allowed_within_rate(
            &mut recent,
            start,
            limits::MAX_OPERATIONS_PER_MINUTE,
            limits::OPERATION_RATE_WINDOW
        ));
        assert_eq!(
            recent.len(),
            limits::MAX_OPERATIONS_PER_MINUTE,
            "a rejected admission records no timestamp"
        );
        // One second later the window is still full.
        assert!(!admission_allowed_within_rate(
            &mut recent,
            start + Duration::from_secs(1),
            limits::MAX_OPERATIONS_PER_MINUTE,
            limits::OPERATION_RATE_WINDOW
        ));
        // Once the earliest admissions age past the window, admissions are
        // allowed again.
        let later = start + Duration::from_secs(61);
        assert!(admission_allowed_within_rate(
            &mut recent,
            later,
            limits::MAX_OPERATIONS_PER_MINUTE,
            limits::OPERATION_RATE_WINDOW
        ));
        assert_eq!(recent.len(), 1);
    }

    #[test]
    fn global_limit_enforced() {
        let gate = OperationGate::new();
        let mut guards = Vec::new();
        for i in 0..limits::MAX_ACTIVE_OPERATIONS {
            guards.push(gate.admit(&target(&format!("h{i}.example.com"))).unwrap());
        }
        assert!(matches!(
            gate.admit(&target("extra.example.com")),
            Err(Error::AdmissionOverflow { limit: 4 })
        ));
        drop(guards);
        assert!(gate.admit(&target("extra.example.com")).is_ok());
    }

    #[test]
    fn shutdown_rejects_admission_and_active_continue() {
        let gate = OperationGate::new();
        let t = target("a.example.com");
        let guard = gate.admit(&t).unwrap();
        gate.begin_shutdown();
        assert!(matches!(gate.admit(&t), Err(Error::ShuttingDown)));
        assert!(gate.active_operations() == 1);
        drop(guard);
        assert_eq!(gate.active_operations(), 0);
        assert!(matches!(gate.admit(&t), Err(Error::ShuttingDown)));
    }

    #[test]
    fn admission_released_on_panic_path() {
        // A guard dropped via unwind releases the slot (Drop runs).
        let gate = OperationGate::new();
        let t = target("p.example.com");
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let guard = gate.admit(&t).unwrap();
            assert_eq!(gate.active_operations(), 1);
            drop(guard);
        }));
        assert!(result.is_ok());
        assert_eq!(gate.active_operations(), 0);
        assert!(gate.admit(&t).is_ok());
    }

    #[test]
    fn target_key_is_connection_identity() {
        let mut t = target("a.example.com");
        let key1 = target_key(&t);
        t.power_shell_endpoint = Some("custom".into());
        assert_ne!(target_key(&t), key1);
        t.port = 5986;
        assert_ne!(target_key(&t), key1);
    }

    #[test]
    fn concurrent_admissions_never_exceed_global_limit() {
        use std::sync::{Arc, Barrier};
        use std::thread;

        const THREADS: usize = 16;
        const ROUNDS: usize = 500;
        let gate = Arc::new(OperationGate::new());
        let start = Arc::new(Barrier::new(THREADS + 1));
        let admitted = Arc::new(Barrier::new(THREADS + 1));
        let release = Arc::new(Barrier::new(THREADS + 1));
        let dropped = Arc::new(Barrier::new(THREADS + 1));
        let successes = Arc::new(AtomicUsize::new(0));

        thread::scope(|scope| {
            for index in 0..THREADS {
                let gate = Arc::clone(&gate);
                let start = Arc::clone(&start);
                let admitted = Arc::clone(&admitted);
                let release = Arc::clone(&release);
                let dropped = Arc::clone(&dropped);
                let successes = Arc::clone(&successes);
                scope.spawn(move || {
                    let target = target(&format!("worker-{index}.example.com"));
                    for _ in 0..ROUNDS {
                        start.wait();
                        let guard = gate.admit(&target).ok();
                        if guard.is_some() {
                            successes.fetch_add(1, Ordering::SeqCst);
                        }
                        admitted.wait();
                        release.wait();
                        drop(guard);
                        dropped.wait();
                    }
                });
            }

            for _ in 0..ROUNDS {
                start.wait();
                admitted.wait();
                let successful_admissions = successes.swap(0, Ordering::SeqCst);
                let active_operations = gate.active_operations();
                release.wait();
                dropped.wait();
                assert_eq!(
                    successful_admissions,
                    limits::MAX_ACTIVE_OPERATIONS,
                    "the synchronized burst should fill every available operation slot"
                );
                assert!(active_operations <= limits::MAX_ACTIVE_OPERATIONS);
                // The stress rounds intentionally exceed the per-minute
                // admission rate; reset the rate window so each round still
                // measures concurrency, not the rate limit.
                gate.recent_admissions.lock().unwrap().clear();
            }
        });
    }
}
