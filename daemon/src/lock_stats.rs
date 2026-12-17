// Copyright (C) 2026 The RustyBGP Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//    http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or
// implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! The RIB shard mutex type, with optional hold and wait statistics.
//!
//! By default `ShardMutex` is `std::sync::Mutex` and nothing else in this
//! file is compiled, so the shard lock is the same type and the same code
//! as without this module.
//!
//! With the cargo feature `shard-lock-stats` (lab builds only, never a
//! release image) every acquisition is timed per call site and shard: wait
//! is the time `lock()` blocked, hold is the time until the guard drops. A
//! reporter thread logs the cumulative counters once a second, one line per
//! (site, shard) whose acquisitions (`n`) or completed holds (`held`)
//! changed, so a hold that is still in progress at one report is logged at
//! the next one after it ends:
//!
//! ```text
//! shard-lock-stats {"site":"daemon/src/table_manager.rs:397:41","shard":3,"n":..,
//!   "held":..,"hold_sum_ns":..,"hold_max_ns":..,"hold_hist":[..],
//!   "wait_sum_ns":..,"wait_max_ns":..,"wait_hist":[..]}
//! ```
//!
//! `n - held` is the number of guards alive when the line was written.
//!
//! The lines carry source locations, shard indexes, counts and durations
//! only: no prefix, peer or hash key, so they do not show which prefix went
//! to which shard.
//!
//! Cost: three `Instant::now()` reads and about nine atomic updates per
//! acquisition (the two counters with Release, the rest relaxed). On the
//! lab target, aarch64-unknown-linux-musl, that is about 0.7 us per
//! acquisition against about 5 ns for a bare `std::sync::Mutex`: static
//! musl does not use the vDSO, so every clock read is a `clock_gettime`
//! syscall (about 170 ns). Inserts and withdraws take one shard lock per
//! prefix, so a lock-stats build spends about 50% more CPU on a load and
//! about twice as much on a withdraw. What to trust from such a build:
//! - whole-table holds (initial dump, route refresh, GetTable) and the hold
//!   maximum of a per-prefix site that a rehash causes: one ms-scale
//!   acquisition, biased by less than 1 us; waits of rehash size likewise;
//! - not per-prefix hold or wait distributions (mean, percentiles, wait
//!   maxima in the us range): the timer itself is 20-40% of each per-prefix
//!   hold, and the run behind them is about 50% slower per prefix.
//!
//! Holds are wall time, so they include time the holder was descheduled.

#[cfg(not(feature = "shard-lock-stats"))]
pub(crate) type ShardMutex<T> = std::sync::Mutex<T>;

#[cfg(feature = "shard-lock-stats")]
pub(crate) use timed::{TimedMutex as ShardMutex, start_reporter};

#[cfg(feature = "shard-lock-stats")]
mod timed {
    use std::fmt::Write as _;
    use std::ops::{Deref, DerefMut};
    use std::panic::Location;
    use std::sync::atomic::{
        AtomicU64,
        Ordering::{Acquire, Relaxed, Release},
    };
    use std::sync::{Arc, LockResult, Mutex, MutexGuard, OnceLock, PoisonError, Weak};
    use std::time::{Duration, Instant};

    /// Distinct lock call sites tracked; later ones share the "other" slot.
    /// The daemon has about 40, its tests more.
    pub(super) const MAX_SITES: usize = 128;
    /// Histogram buckets: bucket `i` counts durations whose floor(log2(ns))
    /// is `HIST_MIN_LOG2 + i`; the first also takes shorter ones and the last
    /// longer ones. 2^10 ns is about 1 us, 2^34 ns about 17 s.
    pub(super) const HIST_MIN_LOG2: u32 = 10;
    pub(super) const HIST_MAX_LOG2: u32 = 34;
    pub(super) const HIST_BUCKETS: usize = (HIST_MAX_LOG2 - HIST_MIN_LOG2 + 1) as usize;
    const REPORT_INTERVAL: Duration = Duration::from_secs(1);

    /// Where a lock is taken from, shared by all shards. Slot `MAX_SITES`
    /// is "other".
    static SITES: [OnceLock<&'static Location<'static>>; MAX_SITES] =
        [const { OnceLock::new() }; MAX_SITES];

    /// Every live shard's counters, for the reporter. Locked when a shard
    /// mutex is created and once per report, never by a shard lock holder.
    static REGISTRY: Mutex<Vec<Weak<ShardStats>>> = Mutex::new(Vec::new());

    /// The shard index of a value kept in a [`TimedMutex`].
    pub(crate) trait ShardIndex {
        fn shard_index(&self) -> u32;
    }

    impl ShardIndex for crate::table_manager::TableShard {
        fn shard_index(&self) -> u32 {
            self.rtable.shard_idx()
        }
    }

    pub(super) fn bucket(d: Duration) -> usize {
        let ns = nanos(d);
        let log2 = 63 - (ns | 1).leading_zeros();
        (log2.clamp(HIST_MIN_LOG2, HIST_MAX_LOG2) - HIST_MIN_LOG2) as usize
    }

    fn nanos(d: Duration) -> u64 {
        u64::try_from(d.as_nanos()).unwrap_or(u64::MAX)
    }

    /// The slot of call site `loc`, assigned on first use.
    pub(super) fn site_slot(loc: &'static Location<'static>) -> usize {
        let start = (loc.line() as usize)
            .wrapping_mul(31)
            .wrapping_add(loc.column() as usize);
        for k in 0..MAX_SITES {
            let i = start.wrapping_add(k) % MAX_SITES;
            let seen = SITES[i].get_or_init(|| loc);
            if std::ptr::eq(*seen, loc) || **seen == *loc {
                return i;
            }
        }
        MAX_SITES
    }

    #[derive(Default)]
    pub(super) struct Histogram([AtomicU64; HIST_BUCKETS]);

    impl Histogram {
        fn record(&self, d: Duration) {
            self.0[bucket(d)].fetch_add(1, Relaxed);
        }

        pub(super) fn load(&self) -> [u64; HIST_BUCKETS] {
            std::array::from_fn(|i| self.0[i].load(Relaxed))
        }
    }

    #[derive(Default)]
    pub(super) struct SiteStats {
        /// Acquisitions, counted when `lock()` returns.
        pub(super) n: AtomicU64,
        /// Completed holds, counted when the guard drops.
        pub(super) held: AtomicU64,
        hold_sum_ns: AtomicU64,
        pub(super) hold_max_ns: AtomicU64,
        pub(super) hold_hist: Histogram,
        wait_sum_ns: AtomicU64,
        wait_max_ns: AtomicU64,
        pub(super) wait_hist: Histogram,
        /// `n` and `held` at the last report; written by the reporter only.
        reported_n: AtomicU64,
        reported_held: AtomicU64,
    }

    impl SiteStats {
        // Each counter is bumped last, with Release, and the reporter loads
        // it with Acquire: once it sees a count it also sees the sums, maxima
        // and histogram buckets of that event, so no event is reported as
        // counted without its time.
        fn record_wait(&self, d: Duration) {
            let ns = nanos(d);
            self.wait_sum_ns.fetch_add(ns, Relaxed);
            self.wait_max_ns.fetch_max(ns, Relaxed);
            self.wait_hist.record(d);
            self.n.fetch_add(1, Release);
        }

        fn record_hold(&self, d: Duration) {
            let ns = nanos(d);
            self.hold_sum_ns.fetch_add(ns, Relaxed);
            self.hold_max_ns.fetch_max(ns, Relaxed);
            self.hold_hist.record(d);
            self.held.fetch_add(1, Release);
        }
    }

    pub(super) struct ShardStats {
        pub(super) shard: u32,
        /// `MAX_SITES` call sites plus "other".
        pub(super) sites: Box<[SiteStats]>,
        /// `lock()` calls that have started their wait timer. Tests only: it
        /// lets a test release a held lock only after the waiter is timing.
        #[cfg(test)]
        pub(super) wait_timers_started: AtomicU64,
    }

    /// `std::sync::Mutex` with the same `lock()` result shape, timing each
    /// acquisition. See the module documentation.
    pub(crate) struct TimedMutex<T> {
        inner: Mutex<T>,
        stats: Arc<ShardStats>,
    }

    impl<T: ShardIndex> TimedMutex<T> {
        pub(crate) fn new(value: T) -> Self {
            let stats = Arc::new(ShardStats {
                shard: value.shard_index(),
                sites: (0..=MAX_SITES).map(|_| SiteStats::default()).collect(),
                #[cfg(test)]
                wait_timers_started: AtomicU64::new(0),
            });
            let mut reg = REGISTRY.lock().unwrap_or_else(PoisonError::into_inner);
            // Tests build many tables; forget the dropped ones.
            reg.retain(|w| w.strong_count() > 0);
            reg.push(Arc::downgrade(&stats));
            drop(reg);
            TimedMutex {
                inner: Mutex::new(value),
                stats,
            }
        }
    }

    impl<T> TimedMutex<T> {
        #[cfg(test)]
        pub(super) fn stats(&self) -> &ShardStats {
            &self.stats
        }

        fn guard<'a>(&'a self, guard: MutexGuard<'a, T>, site: &'a SiteStats) -> TimedGuard<'a, T> {
            TimedGuard {
                guard,
                site,
                acquired: Instant::now(),
            }
        }

        #[track_caller]
        pub(crate) fn lock(&self) -> LockResult<TimedGuard<'_, T>> {
            let site = &self.stats.sites[site_slot(Location::caller())];
            let t0 = Instant::now();
            #[cfg(test)]
            self.stats.wait_timers_started.fetch_add(1, Release);
            let r = self.inner.lock();
            site.record_wait(t0.elapsed());
            match r {
                Ok(g) => Ok(self.guard(g, site)),
                Err(p) => Err(PoisonError::new(self.guard(p.into_inner(), site))),
            }
        }

        /// Only tests call it; a failed attempt is not counted.
        #[cfg(test)]
        #[track_caller]
        pub(crate) fn try_lock(&self) -> std::sync::TryLockResult<TimedGuard<'_, T>> {
            use std::sync::TryLockError;
            let site = &self.stats.sites[site_slot(Location::caller())];
            match self.inner.try_lock() {
                Ok(g) => {
                    site.record_wait(Duration::ZERO);
                    Ok(self.guard(g, site))
                }
                Err(TryLockError::Poisoned(p)) => {
                    site.record_wait(Duration::ZERO);
                    Err(TryLockError::Poisoned(PoisonError::new(
                        self.guard(p.into_inner(), site),
                    )))
                }
                Err(TryLockError::WouldBlock) => Err(TryLockError::WouldBlock),
            }
        }
    }

    /// Records the hold time when dropped. The inner guard is a later field,
    /// so the lock is released after the record (about 10 ns, counted).
    pub(crate) struct TimedGuard<'a, T> {
        site: &'a SiteStats,
        acquired: Instant,
        guard: MutexGuard<'a, T>,
    }

    impl<T> Drop for TimedGuard<'_, T> {
        fn drop(&mut self) {
            self.site.record_hold(self.acquired.elapsed());
        }
    }

    impl<T> Deref for TimedGuard<'_, T> {
        type Target = T;
        fn deref(&self) -> &T {
            &self.guard
        }
    }

    impl<T> DerefMut for TimedGuard<'_, T> {
        fn deref_mut(&mut self) -> &mut T {
            &mut self.guard
        }
    }

    fn json_str(out: &mut String, s: &str) {
        out.push('"');
        for c in s.chars() {
            match c {
                '"' => out.push_str("\\\""),
                '\\' => out.push_str("\\\\"),
                c if c.is_control() => {
                    let _ = write!(out, "\\u{:04x}", u32::from(c));
                }
                c => out.push(c),
            }
        }
        out.push('"');
    }

    fn json_list(out: &mut String, v: &[u64]) {
        out.push('[');
        for (i, x) in v.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            let _ = write!(out, "{x}");
        }
        out.push(']');
    }

    /// The JSON object for one (site, shard).
    pub(super) fn line(slot: usize, shard: u32, s: &SiteStats) -> String {
        let mut out = String::with_capacity(512);
        out.push_str("{\"site\":");
        match SITES.get(slot).and_then(OnceLock::get) {
            Some(loc) => json_str(
                &mut out,
                &format!("{}:{}:{}", loc.file(), loc.line(), loc.column()),
            ),
            None => out.push_str("\"other\""),
        }
        let _ = write!(
            out,
            ",\"shard\":{shard},\"n\":{},\"held\":{},\"hold_sum_ns\":{},\"hold_max_ns\":{},\"hold_hist\":",
            s.n.load(Relaxed),
            s.held.load(Relaxed),
            s.hold_sum_ns.load(Relaxed),
            s.hold_max_ns.load(Relaxed),
        );
        json_list(&mut out, &s.hold_hist.load());
        let _ = write!(
            out,
            ",\"wait_sum_ns\":{},\"wait_max_ns\":{},\"wait_hist\":",
            s.wait_sum_ns.load(Relaxed),
            s.wait_max_ns.load(Relaxed),
        );
        json_list(&mut out, &s.wait_hist.load());
        out.push('}');
        out
    }

    /// Appends the line of every site of `stats` that was acquired or
    /// released since the last call. Comparing `held` as well as `n` makes
    /// a hold that straddles a report show up at the next one, after its
    /// guard dropped; comparing `n` alone lost it whenever the site was not
    /// locked again.
    pub(super) fn changed_lines(stats: &ShardStats, out: &mut Vec<String>) {
        for (slot, s) in stats.sites.iter().enumerate() {
            let n = s.n.load(Acquire);
            let held = s.held.load(Acquire);
            let n_changed = n != s.reported_n.swap(n, Relaxed);
            let held_changed = held != s.reported_held.swap(held, Relaxed);
            if n_changed || held_changed {
                out.push(line(slot, stats.shard, s));
            }
        }
    }

    /// Logs every (site, shard) whose counts changed since the last call.
    fn report() {
        let live: Vec<Arc<ShardStats>> = REGISTRY
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .filter_map(Weak::upgrade)
            .collect();
        let mut lines = Vec::new();
        for stats in &live {
            changed_lines(stats, &mut lines);
        }
        for l in lines {
            log::info!("shard-lock-stats {l}");
        }
    }

    /// Starts the reporter thread once. The counters are cumulative; a
    /// reader takes differences between two lines.
    pub(crate) fn start_reporter() {
        static STARTED: std::sync::Once = std::sync::Once::new();
        STARTED.call_once(|| {
            log::info!(
                "shard-lock-stats enabled: per call site and shard, every {}s when acquired or released; \
                 hist bucket i counts durations with floor(log2(ns)) = {} + i (clamped to {}..={})",
                REPORT_INTERVAL.as_secs(),
                HIST_MIN_LOG2,
                HIST_MIN_LOG2,
                HIST_MAX_LOG2
            );
            let spawned = std::thread::Builder::new()
                .name("shard-lock-stats".into())
                .spawn(|| {
                    loop {
                        std::thread::sleep(REPORT_INTERVAL);
                        report();
                    }
                });
            if let Err(e) = spawned {
                log::error!("shard-lock-stats: reporter thread not started: {e}");
            }
        });
    }
}

#[cfg(all(test, feature = "shard-lock-stats"))]
mod tests {
    use super::ShardMutex;
    use super::timed::*;
    use std::panic::Location;
    use std::time::Duration;

    struct Shard(u32);

    impl ShardIndex for Shard {
        fn shard_index(&self) -> u32 {
            self.0
        }
    }

    #[test]
    fn histogram_buckets() {
        let ns = Duration::from_nanos;
        assert_eq!(bucket(ns(0)), 0);
        assert_eq!(bucket(ns(1)), 0);
        assert_eq!(bucket(ns(2047)), 0);
        assert_eq!(bucket(ns(2048)), 1);
        assert_eq!(bucket(ns(4095)), 1);
        assert_eq!(bucket(ns(4096)), 2);
        assert_eq!(bucket(ns(1 << 34)), HIST_BUCKETS - 1);
        assert_eq!(bucket(ns(u64::MAX)), HIST_BUCKETS - 1);
        assert_eq!(bucket(Duration::MAX), HIST_BUCKETS - 1);
        assert_eq!(HIST_BUCKETS, 25);
    }

    #[track_caller]
    fn caller() -> &'static Location<'static> {
        Location::caller()
    }

    #[test]
    fn site_slots() {
        let a = caller();
        let b = caller();
        let slot_a = site_slot(a);
        assert!(slot_a < MAX_SITES);
        assert_eq!(site_slot(a), slot_a, "the same site keeps its slot");
        assert_ne!(site_slot(b), slot_a, "another site gets another slot");
    }

    #[test]
    fn counts_per_site_and_shard() {
        let m = ShardMutex::new(Shard(7));
        for _ in 0..3 {
            let g = m.lock().unwrap();
            assert_eq!(g.0, 7);
        }
        let mut g = m.try_lock().unwrap();
        g.0 = 8;
        drop(g);
        assert_eq!(m.lock().unwrap().0, 8);

        let stats = m.stats();
        assert_eq!(stats.shard, 7);
        let mut total = 0;
        let mut sites = 0;
        for (slot, s) in stats.sites.iter().enumerate() {
            let n = s.n.load(std::sync::atomic::Ordering::Relaxed);
            if n > 0 {
                sites += 1;
                total += n;
                let hold: u64 = s.hold_hist.load().iter().sum();
                let wait: u64 = s.wait_hist.load().iter().sum();
                assert_eq!(hold, n);
                assert_eq!(wait, n);
                let text = super::timed::line(slot, 7, s);
                assert!(text.starts_with("{\"site\":\"daemon/src/lock_stats.rs:"));
                assert!(text.contains("\"shard\":7,"), "{text}");
                assert!(text.contains(&format!("\"n\":{n},")), "{text}");
            }
        }
        assert_eq!(total, 5);
        assert_eq!(sites, 3);
    }

    #[test]
    fn poison_is_passed_on() {
        let m = std::sync::Arc::new(ShardMutex::new(Shard(1)));
        let m2 = m.clone();
        let _ = std::thread::spawn(move || {
            let _g = m2.lock().unwrap();
            panic!("poison the lock");
        })
        .join();
        assert!(m.lock().is_err(), "the poison is reported");
        let g = m.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        assert_eq!(g.0, 1);
    }

    /// The number after `"key":` in a reporter line.
    fn field(text: &str, key: &str) -> u64 {
        let pat = format!("\"{key}\":");
        let at = text
            .find(&pat)
            .unwrap_or_else(|| panic!("{key} missing in {text}"))
            + pat.len();
        text[at..]
            .split(|c: char| !c.is_ascii_digit())
            .next()
            .and_then(|v| v.parse().ok())
            .unwrap_or_else(|| panic!("{key} is not a number in {text}"))
    }

    /// (slot, reporter line) of every call site of `m` that was used.
    fn used_sites(m: &ShardMutex<Shard>, shard: u32) -> Vec<(usize, String)> {
        m.stats()
            .sites
            .iter()
            .enumerate()
            .filter(|(_, s)| s.n.load(std::sync::atomic::Ordering::Relaxed) > 0)
            .map(|(slot, s)| (slot, super::timed::line(slot, shard, s)))
            .collect()
    }

    #[test]
    fn hold_time_is_measured() {
        let m = ShardMutex::new(Shard(2));
        {
            let _g = m.lock().unwrap();
            std::thread::sleep(Duration::from_millis(20));
        }
        let used = used_sites(&m, 2);
        assert_eq!(used.len(), 1, "{used:?}");
        let (slot, text) = &used[0];
        let hold_max = field(text, "hold_max_ns");
        assert!(
            hold_max >= 20_000_000,
            "hold of 20 ms recorded as {hold_max} ns: {text}"
        );
        assert_eq!(field(text, "hold_sum_ns"), hold_max, "{text}");
        // 20 ms >= 2^24 ns, so bucket 24 - HIST_MIN_LOG2 or above.
        let hist = m.stats().sites[*slot].hold_hist.load();
        let from = (24 - HIST_MIN_LOG2) as usize;
        assert_eq!(hist.iter().sum::<u64>(), 1, "{hist:?}");
        assert_eq!(hist[from..].iter().sum::<u64>(), 1, "{hist:?}");
    }

    /// Deterministic (REL-12): the lock is released only after the waiter
    /// has started its wait timer, and then only after a further `HOLD`.
    /// The waiter's timer started before that point and stops after the
    /// release, so its recorded wait is at least `HOLD` however the threads
    /// are scheduled. A wait recorded as zero fails.
    #[test]
    fn wait_time_is_measured_under_contention() {
        use std::sync::atomic::Ordering::Acquire;
        use std::time::Instant;
        const HOLD: Duration = Duration::from_millis(20);
        let m = std::sync::Arc::new(ShardMutex::new(Shard(4)));
        let m2 = m.clone();
        let g = m.lock().unwrap();
        let started = |m: &ShardMutex<Shard>| m.stats().wait_timers_started.load(Acquire);
        assert_eq!(started(&m), 1, "the holder's own lock() call");
        let waiter = std::thread::spawn(move || drop(m2.lock().unwrap()));
        let deadline = Instant::now() + Duration::from_secs(60);
        while started(&m) < 2 {
            assert!(Instant::now() < deadline, "the waiter never called lock()");
            std::thread::sleep(Duration::from_micros(100));
        }
        std::thread::sleep(HOLD);
        drop(g);
        waiter.join().unwrap();

        let used = used_sites(&m, 4);
        assert_eq!(used.len(), 2, "holder and waiter are two sites: {used:?}");
        let max_wait = used
            .iter()
            .map(|(_, t)| field(t, "wait_max_ns"))
            .max()
            .unwrap();
        let max_hold = used
            .iter()
            .map(|(_, t)| field(t, "hold_max_ns"))
            .max()
            .unwrap();
        let hold_ns = u64::try_from(HOLD.as_nanos()).unwrap();
        assert!(
            max_wait >= hold_ns,
            "wait recorded as {max_wait} ns, at least {hold_ns} ns guaranteed: {used:?}"
        );
        assert!(
            max_hold >= hold_ns,
            "hold recorded as {max_hold} ns: {used:?}"
        );
        for (_, t) in &used {
            assert_eq!(field(t, "n"), 1, "{t}");
            assert!(t.contains("\"shard\":4,"), "{t}");
        }
    }

    #[test]
    fn poisoned_guard_still_records_its_hold() {
        let m = std::sync::Arc::new(ShardMutex::new(Shard(5)));
        let m2 = m.clone();
        let _ = std::thread::spawn(move || {
            let _g = m2.lock().unwrap();
            panic!("poison the lock");
        })
        .join();
        drop(m.lock().unwrap_or_else(std::sync::PoisonError::into_inner));
        let mut n = 0;
        let mut held = 0;
        for s in m.stats().sites.iter() {
            n += s.n.load(std::sync::atomic::Ordering::Relaxed);
            held += s.hold_hist.load().iter().sum::<u64>();
        }
        assert_eq!(n, 2);
        assert_eq!(
            held, 2,
            "the guard dropped while unwinding records its hold"
        );
    }

    #[test]
    fn overflow_slot_is_reported_as_other() {
        let s = SiteStats::default();
        let text = super::timed::line(MAX_SITES, 9, &s);
        assert!(
            text.starts_with("{\"site\":\"other\",\"shard\":9,\"n\":0,"),
            "{text}"
        );
        assert!(text.ends_with("]}"), "{text}");
        assert_eq!(text.matches('[').count(), 2, "{text}");
        assert_eq!(
            text.matches(',').count(),
            9 + 2 * (HIST_BUCKETS - 1),
            "nine fields after site, two histograms: {text}"
        );
    }

    /// QA F-2: a hold in progress when the reporter runs must be reported
    /// once its guard drops, even if the site is never locked again.
    #[test]
    fn hold_straddling_a_report_is_reported_after_release() {
        let m = ShardMutex::new(Shard(3));
        let mut out = Vec::new();
        let g = m.lock().unwrap();
        std::thread::sleep(Duration::from_millis(30));
        changed_lines(m.stats(), &mut out);
        assert_eq!(out.len(), 1, "the acquisition is reported: {out:?}");
        assert_eq!(field(&out[0], "n"), 1, "{out:?}");
        assert_eq!(
            field(&out[0], "held"),
            0,
            "the hold is in progress: {out:?}"
        );
        assert_eq!(field(&out[0], "hold_max_ns"), 0, "{out:?}");
        drop(g);

        out.clear();
        changed_lines(m.stats(), &mut out);
        assert_eq!(out.len(), 1, "the completed hold is reported: {out:?}");
        assert_eq!(field(&out[0], "n"), 1, "{out:?}");
        assert_eq!(field(&out[0], "held"), 1, "{out:?}");
        let hold_max = field(&out[0], "hold_max_ns");
        assert!(hold_max >= 30_000_000, "30 ms hold logged as {hold_max} ns");

        out.clear();
        changed_lines(m.stats(), &mut out);
        assert!(out.is_empty(), "nothing changed, nothing logged: {out:?}");
    }
}
