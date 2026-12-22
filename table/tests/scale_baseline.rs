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

//! RIB footprint and table operation times at scale.
//!
//! The measurements are `#[ignore]`: `cargo test` builds them and runs only
//! the checks of the helpers. Run them in release mode:
//!
//! ```text
//! cargo test --release -p rustybgp-table --test scale_baseline -- --ignored --nocapture
//! SCALE_N=10000000 cargo test --release -p rustybgp-table --test scale_baseline -- --ignored --nocapture
//! ```
//!
//! Options (environment):
//! - `SCALE_N`: prefixes per shape, default 1,000,000, at most 2^24. The
//!   Case A shapes use a fraction of it, and `insert_times` uses it as the
//!   number of paths.
//! - `SCALE_SHARDS`: tables the prefixes are dealt over, default 6.
//! - `SCALE_SHAPES`: comma-separated shape names for `footprint`, default all.
//!
//! `footprint` prints one `FOOTPRINT` line per shape, `op_times` one `OPS`
//! line and `insert_times` one `INSERT` line per path count and order. Their
//! values are meant to move with later changes, so the tests assert only that
//! nothing leaks; the exact type sizes are pinned by the `type_sizes_64bit`
//! unit tests instead.
//!
//! The `FOOTPRINT` and `OPS` lines end with the index of the slowest insert
//! and the five slowest (`top5_insert`), each with the per-shard destination map resize it falls
//! at (`resize=2^k->2^(k+1)`, at 7/8 x 2^k keys, or `-`), so a maximum can be
//! told apart from preemption or a page-fault burst. `top5_at_resize`
//! counts those at a resize. The earlier fields are unchanged.
//!
//! Memory is counted by a wrapping global allocator: logical bytes as
//! requested, and the same rounded up to jemalloc's size classes ("je"),
//! which is what the daemon pays. Times include the counting overhead (three
//! relaxed atomic adds per allocation), so they are upper bounds for the
//! table alone and lower bounds for the daemon, which does more work under
//! the same shard lock.

use std::alloc::{GlobalAlloc, Layout, System};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicI64, Ordering::Relaxed};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use rustybgp_packet as packet;
use rustybgp_table as table;

use packet::bgp::Family;

struct Counting;

static LIVE: AtomicI64 = AtomicI64::new(0);
static LIVE_JE: AtomicI64 = AtomicI64::new(0);
static LIVE_ALLOCS: AtomicI64 = AtomicI64::new(0);

/// `size` rounded up to a jemalloc size class: 8, then multiples of 16 up
/// to 128, then four classes per doubling.
fn je_class(size: usize) -> usize {
    if size <= 8 {
        return 8;
    }
    if size <= 128 {
        return size.div_ceil(16) * 16;
    }
    let step = size.next_power_of_two() / 8;
    size.div_ceil(step) * step
}

fn count_alloc(size: usize) {
    LIVE.fetch_add(size as i64, Relaxed);
    LIVE_JE.fetch_add(je_class(size) as i64, Relaxed);
    LIVE_ALLOCS.fetch_add(1, Relaxed);
}

fn count_dealloc(size: usize) {
    LIVE.fetch_sub(size as i64, Relaxed);
    LIVE_JE.fetch_sub(je_class(size) as i64, Relaxed);
    LIVE_ALLOCS.fetch_sub(1, Relaxed);
}

// SAFETY: every call is forwarded unchanged to `System`; the wrapper only
// counts sizes.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: same contract as the caller's.
        let p = unsafe { System.alloc(layout) };
        if !p.is_null() {
            count_alloc(layout.size());
        }
        p
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: same contract as the caller's.
        let p = unsafe { System.alloc_zeroed(layout) };
        if !p.is_null() {
            count_alloc(layout.size());
        }
        p
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: same contract as the caller's.
        unsafe { System.dealloc(ptr, layout) };
        count_dealloc(layout.size());
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        // SAFETY: same contract as the caller's.
        let p = unsafe { System.realloc(ptr, layout, new_size) };
        if !p.is_null() {
            count_dealloc(layout.size());
            count_alloc(new_size);
        }
        p
    }
}

#[global_allocator]
static GLOBAL: Counting = Counting;

/// Live (bytes, je-rounded bytes, allocations).
#[derive(Clone, Copy)]
struct Snap {
    bytes: i64,
    je: i64,
    allocs: i64,
}

impl Snap {
    fn now() -> Self {
        Snap {
            bytes: LIVE.load(Relaxed),
            je: LIVE_JE.load(Relaxed),
            allocs: LIVE_ALLOCS.load(Relaxed),
        }
    }

    fn since(self, base: Snap) -> Snap {
        Snap {
            bytes: self.bytes - base.bytes,
            je: self.je - base.je,
            allocs: self.allocs - base.allocs,
        }
    }

    fn add(&mut self, d: Snap) {
        self.bytes += d.bytes;
        self.je += d.je;
        self.allocs += d.allocs;
    }

    const ZERO: Snap = Snap {
        bytes: 0,
        je: 0,
        allocs: 0,
    };
}

/// The counters are process-wide, so the tests measure one at a time.
fn measure_lock() -> MutexGuard<'static, ()> {
    static LOCK: Mutex<()> = Mutex::new(());
    LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

/// Live bytes allowed after everything is dropped: test-harness noise.
const LEAK_SLACK: i64 = 1 << 20;

fn env_u32(name: &str, default: u32) -> u32 {
    match std::env::var(name) {
        Ok(v) => v
            .trim()
            .replace('_', "")
            .parse()
            .unwrap_or_else(|e| panic!("{name}={v:?}: {e}")),
        Err(_) => default,
    }
}

/// Prefixes per shape. Every prefix is in 10.0.0.0/8, so at most 2^24.
fn scale_n() -> u32 {
    let n = env_u32("SCALE_N", 1_000_000);
    assert!(
        (1..=1 << 24).contains(&n),
        "SCALE_N={n}: must be 1..=2^24 (prefixes are taken from 10.0.0.0/8)"
    );
    n
}

fn scale_shards() -> u32 {
    let shards = env_u32("SCALE_SHARDS", 6);
    assert!(
        (1..=table::MAX_NUM_SHARDS as u32).contains(&shards),
        "SCALE_SHARDS={shards}: must be 1..={}",
        table::MAX_NUM_SHARDS
    );
    shards
}

/// Sender `p` (1-based): 10.0.0.p, private ASN 65000 + p.
fn source(p: u32) -> Arc<table::Source> {
    let o = p.to_be_bytes();
    Arc::new(table::Source::new(
        IpAddr::V4(Ipv4Addr::new(10, o[1], o[2], o[3])),
        IpAddr::V4(Ipv4Addr::new(10, 255, 255, 254)),
        65000 + p,
        65000,
        Ipv4Addr::new(192, 0, 2, o[3]),
        table::PeerRole::Ebgp,
    ))
}

/// ORIGIN + a two-ASN AS_PATH, as one UPDATE from sender `asn` carries.
/// `salt` makes UPDATEs differ, so they do not share an allocation.
///
/// The allocations have the capacities the UPDATE decoder gives them: the
/// AS_PATH bytes exactly, and room for 4 in the attribute list, which the
/// decoder grows by `push` from empty.
fn attrs(asn: u32, salt: u32) -> Arc<packet::PathAttributes> {
    attrs_with(asn, salt, None)
}

/// `attrs` plus a LOCAL_PREF, if given.
fn attrs_with(asn: u32, salt: u32, local_pref: Option<u32>) -> Arc<packet::PathAttributes> {
    let mut as_path = Vec::with_capacity(10);
    as_path.extend_from_slice(&[packet::Attribute::AS_PATH_TYPE_SEQ, 2]);
    as_path.extend_from_slice(&asn.to_be_bytes());
    as_path.extend_from_slice(&(64512 + salt % 1000).to_be_bytes());
    let mut list = Vec::with_capacity(4);
    list.push(
        packet::Attribute::new_with_value(packet::Attribute::ORIGIN, 0).expect("ORIGIN attribute"),
    );
    list.push(
        packet::Attribute::new_with_bin(packet::Attribute::AS_PATH, as_path)
            .expect("AS_PATH attribute"),
    );
    if let Some(v) = local_pref {
        list.push(
            packet::Attribute::new_with_value(packet::Attribute::LOCAL_PREF, v)
                .expect("LOCAL_PREF attribute"),
        );
    }
    Arc::new(packet::PathAttributes::new(list))
}

fn nexthop() -> Option<packet::bgp::Nexthop> {
    Some(packet::bgp::Nexthop::V4(Ipv4Addr::new(192, 0, 2, 1)))
}

/// Host route `i` in 10.0.0.0/8. The mask does not change the footprint.
fn v4(i: u32) -> packet::Nlri {
    packet::Nlri::V4(packet::bgp::Ipv4Net {
        addr: Ipv4Addr::from(0x0a00_0000 | (i & 0x00ff_ffff)),
        mask: 32,
    })
}

/// 65536 /24s of 10.0.0.0/8 per RD 65000:k. The label stack is a heap
/// allocation of its own, as for every VPN NLRI the daemon stores.
fn vpn4(i: u32) -> packet::Nlri {
    packet::Nlri::VpnV4(packet::vpn::VpnV4Nlri {
        labels: packet::mpls::MplsLabelStack::new(vec![packet::mpls::MplsLabel::new(100)]),
        rd: packet::rd::RouteDistinguisher::TwoOctetAs {
            admin: 65000,
            assigned: i >> 16,
        },
        prefix: packet::bgp::Ipv4Net {
            addr: Ipv4Addr::from(0x0a00_0000 | ((i & 0xffff) << 8)),
            mask: 24,
        },
    })
}

/// Prefixes that fit in one 4096-byte UPDATE: 5 B per IPv4 /32 and 15 B
/// per VPN-IPv4 /24 (length + label + RD + 3 bytes), after the header and
/// attributes. Prefixes in one UPDATE share one attribute allocation.
const V4_PER_UPDATE: u32 = 800;
const VPN4_PER_UPDATE: u32 = 265;

struct Shape {
    name: &'static str,
    family: Family,
    mk: fn(u32) -> packet::Nlri,
    /// Prefixes, as a divisor of `SCALE_N`.
    n_div: u32,
    paths: u32,
    per_update: u32,
}

const SHAPES: &[Shape] = &[
    Shape {
        name: "v4-1p",
        family: Family::IPV4,
        mk: v4,
        n_div: 1,
        paths: 1,
        per_update: V4_PER_UPDATE,
    },
    Shape {
        name: "v4-2p",
        family: Family::IPV4,
        mk: v4,
        n_div: 1,
        paths: 2,
        per_update: V4_PER_UPDATE,
    },
    Shape {
        name: "v4-1p-1pfx-per-update",
        family: Family::IPV4,
        mk: v4,
        n_div: 1,
        paths: 1,
        per_update: 1,
    },
    Shape {
        name: "vpnv4-1p",
        family: Family::IPV4_VPN,
        mk: vpn4,
        n_div: 1,
        paths: 1,
        per_update: VPN4_PER_UPDATE,
    },
    Shape {
        name: "vpnv4-2p",
        family: Family::IPV4_VPN,
        mk: vpn4,
        n_div: 1,
        paths: 2,
        per_update: VPN4_PER_UPDATE,
    },
    // Case A: many paths per prefix, at a tenth of the prefixes.
    Shape {
        name: "v4-caseA-5p",
        family: Family::IPV4,
        mk: v4,
        n_div: 10,
        paths: 5,
        per_update: V4_PER_UPDATE,
    },
    Shape {
        name: "v4-caseA-10p",
        family: Family::IPV4,
        mk: v4,
        n_div: 10,
        paths: 10,
        per_update: V4_PER_UPDATE,
    },
    Shape {
        name: "v4-caseA-16p",
        family: Family::IPV4,
        mk: v4,
        n_div: 10,
        paths: 16,
        per_update: V4_PER_UPDATE,
    },
    Shape {
        name: "v4-caseA-32p",
        family: Family::IPV4,
        mk: v4,
        n_div: 10,
        paths: 32,
        per_update: V4_PER_UPDATE,
    },
    // A hundredth of the prefixes, so as many paths as `v4-1p`.
    Shape {
        name: "v4-caseA-100p",
        family: Family::IPV4,
        mk: v4,
        n_div: 100,
        paths: 100,
        per_update: V4_PER_UPDATE,
    },
];

/// Runs `f` and adds what it left allocated to `cost`.
fn counted<T>(cost: &mut Snap, f: impl FnOnce() -> T) -> T {
    let s = Snap::now();
    let v = f();
    cost.add(Snap::now().since(s));
    v
}

fn mb(bytes: i64) -> f64 {
    bytes as f64 / 1e6
}

fn per(bytes: i64, count: u64) -> f64 {
    bytes as f64 / count.max(1) as f64
}

/// How many of the slowest inserts a run reports.
const TOP: usize = 5;

/// The `TOP` slowest operations of a run as (index, ns), slowest first, so
/// a maximum can be tied to the insert that caused it.
#[derive(Default)]
struct Slowest(Vec<(u64, u64)>);

impl Slowest {
    fn record(&mut self, idx: u64, ns: u64) {
        if self.0.len() == TOP && self.0.last().is_some_and(|&(_, m)| ns <= m) {
            return;
        }
        let pos = self.0.partition_point(|&(_, m)| m >= ns);
        self.0.insert(pos, (idx, ns));
        self.0.truncate(TOP);
    }

    fn max(&self) -> (u64, u64) {
        self.0.first().copied().unwrap_or((0, 0))
    }
}

/// The bucket growth of an empty std (hashbrown) map that inserting its
/// `key`-th new key (0-based) causes, or "-" for none. The map allocates 4
/// buckets for the first key, grows to 8 when it holds 3, and from then on
/// doubles when it is 7/8 full: at 7 * 2^(k-3) keys, 2^k -> 2^(k+1).
fn resize_at(key: u64) -> String {
    match key {
        0 => "0->2^2".to_string(),
        3 => "2^2->2^3".to_string(),
        _ if key.is_multiple_of(7) && (key / 7).is_power_of_two() => {
            let k = (key / 7).trailing_zeros() + 3;
            format!("2^{k}->2^{}", k + 1)
        }
        _ => "-".to_string(),
    }
}

/// `top5_insert=[..]` and `top5_at_resize=x/y` for a run's slowest inserts.
/// `place` maps an insert index to (description, new key of its shard).
fn slowest_fields(top: &Slowest, place: impl Fn(u64) -> (String, Option<u64>)) -> String {
    let mut at_resize = 0;
    let entries: Vec<String> = top
        .0
        .iter()
        .map(|&(idx, ns)| {
            let (desc, key) = place(idx);
            let resize = key.map_or_else(|| "-".to_string(), resize_at);
            if resize != "-" {
                at_resize += 1;
            }
            format!("{desc},ns={ns},resize={resize}")
        })
        .collect();
    format!(
        "top5_insert=[{}] top5_at_resize={at_resize}/{}",
        entries.join(";"),
        top.0.len()
    )
}

/// Loads one shape into `shards` tables, prints its `FOOTPRINT` line and
/// checks that dropping everything frees it.
///
/// The split comes from differential sub-runs:
/// - `attrs`: bytes allocated while building the attribute sets (every set
///   stays referenced by the table until the peers are dropped);
/// - `keys`: heap owned by the NLRI keys themselves (the VPN label stack),
///   from building every key once more and dropping it;
/// - `dest_slots`: bytes still live after every peer is dropped. The
///   destination maps never shrink, so this is their bucket storage plus
///   the destination ID allocators;
/// - `path_vec`: the rest, which is the per-destination `Vec` of RIB
///   entries. `path_vecs` counts those allocations the same way, so
///   `avg_path_vec_je_B` shows the capacity the `Vec` grew to.
fn footprint_shape(shape: &Shape, n: u32, shards: u32) {
    let base = Snap::now();
    let mut tables: Vec<table::Table> = (0..shards).map(table::Table::new).collect();
    let empty = Snap::now();

    let mut attr_cost = Snap::ZERO;
    let mut max_insert = Duration::ZERO;
    let mut slowest = Slowest::default();
    let start = Instant::now();
    for p in 1..=shape.paths {
        let src = source(p);
        let asn = 65000 + p;
        let mut attr = counted(&mut attr_cost, || attrs(asn, 0));
        for i in 0..n {
            if i > 0 && i % shape.per_update == 0 {
                attr = counted(&mut attr_cost, || attrs(asn, i / shape.per_update));
            }
            let t = &mut tables[(i % shards) as usize];
            // The daemon decodes the NLRI before it takes the shard lock.
            let (net, src) = ((shape.mk)(i), src.clone());
            let s = Instant::now();
            let r = t.insert(
                src,
                shape.family,
                net,
                0,
                nexthop(),
                attr.clone(),
                None,
                false,
                false,
                None,
                0,
            );
            let took = s.elapsed();
            max_insert = max_insert.max(took);
            slowest.record(
                u64::from(p - 1) * u64::from(n) + u64::from(i),
                u64::try_from(took.as_nanos()).unwrap_or(u64::MAX),
            );
            assert!(
                matches!(r, table::InsertResult::Changed(_)),
                "{}: insert {i} from sender {p} changed nothing",
                shape.name
            );
        }
    }
    let load = start.elapsed();
    let loaded = Snap::now().since(empty);

    let mut key_cost = Snap::ZERO;
    for i in 0..n {
        drop(counted(&mut key_cost, || (shape.mk)(i)));
    }

    let start = Instant::now();
    for p in 1..=shape.paths {
        let addr = source(p).remote_addr;
        for t in tables.iter_mut() {
            drop(t.drop(addr, shape.family));
        }
    }
    let drop_all = start.elapsed();
    for t in &tables {
        assert_eq!(t.state(shape.family).num_destination, 0, "{}", shape.name);
    }
    let slots = Snap::now().since(empty);

    let path_vec = Snap {
        bytes: loaded.bytes - slots.bytes - attr_cost.bytes - key_cost.bytes,
        je: loaded.je - slots.je - attr_cost.je - key_cost.je,
        allocs: loaded.allocs - slots.allocs - attr_cost.allocs - key_cost.allocs,
    };
    let prefixes = u64::from(n);
    let routes = prefixes * u64::from(shape.paths);
    println!(
        "FOOTPRINT shape={} n={n} paths={} per_update={} shards={shards} \
         total_MB={:.1} total_je_MB={:.1} je_B_per_prefix={:.0} je_B_per_route={:.0} \
         allocs_per_route={:.2} \
         split_je_B_per_prefix: dest_slots={:.0} (logical {:.0}) path_vec={:.0} attrs={:.1} \
         keys={:.1} \
         path_vecs={} avg_path_vec_je_B={:.0} \
         insert_ns_per_route={:.0} max_insert_us={} drop_all_peers_ms={} \
         max_insert_idx={} {}",
        shape.name,
        shape.paths,
        shape.per_update,
        mb(loaded.bytes),
        mb(loaded.je),
        per(loaded.je, prefixes),
        per(loaded.je, routes),
        loaded.allocs as f64 / routes as f64,
        per(slots.je, prefixes),
        per(slots.bytes, prefixes),
        per(path_vec.je, prefixes),
        per(attr_cost.je, prefixes),
        per(key_cost.je, prefixes),
        path_vec.allocs,
        per(path_vec.je, u64::try_from(path_vec.allocs).unwrap_or(0)),
        load.as_nanos() as f64 / routes as f64,
        max_insert.as_micros(),
        drop_all.as_millis(),
        slowest.max().0,
        slowest_fields(&slowest, |idx| {
            // Only the first sender adds keys; shard `i % shards` gets its
            // (i / shards)-th key from insert i.
            let (p, i) = (idx / u64::from(n) + 1, idx % u64::from(n));
            let shard = i % u64::from(shards);
            let key = (p == 1).then_some(i / u64::from(shards));
            (format!("i={idx},path={p},shard={shard}"), key)
        }),
    );

    drop(tables);
    let left = Snap::now().since(base);
    assert!(
        left.bytes < LEAK_SLACK,
        "{}: {} bytes still live after dropping every table",
        shape.name,
        left.bytes
    );
}

#[test]
#[ignore = "scale measurement; run with --release -- --ignored --nocapture"]
fn footprint() {
    let _guard = measure_lock();
    let n = scale_n();
    let shards = scale_shards();
    let wanted: Option<Vec<String>> = std::env::var("SCALE_SHAPES")
        .ok()
        .map(|v| v.split(',').map(|s| s.trim().to_string()).collect());
    if let Some(w) = &wanted {
        for name in w {
            assert!(
                SHAPES.iter().any(|s| s.name == name),
                "SCALE_SHAPES: unknown shape {name:?}"
            );
        }
    }
    for shape in SHAPES {
        if wanted
            .as_ref()
            .is_some_and(|w| !w.iter().any(|s| s == shape.name))
        {
            continue;
        }
        footprint_shape(shape, (n / shape.n_div).max(1), shards);
    }
}

/// Every "je" figure depends on this rounding, so it is pinned against
/// jemalloc's size classes (16-byte quantum: 8, 16, 32, 48, ... 128, then
/// four classes per doubling). Not ignored: it runs in `cargo test`.
#[test]
fn je_class_known_answers() {
    const MIB: usize = 1 << 20;
    for (size, class) in [
        (1, 8),
        (8, 8),
        (9, 16),
        (16, 16),
        (17, 32),
        (33, 48),
        (100, 112),
        (128, 128),
        (129, 160),
        (160, 160),
        (161, 192),
        (225, 256),
        (256, 256),
        (257, 320),
        (321, 384),
        (513, 640),
        (1000, 1024),
        (4097, 5120),
        (53 * MIB, 56 * MIB),
        (56 * MIB + 1, 64 * MIB),
    ] {
        assert_eq!(je_class(size), class, "je_class({size})");
    }
    for size in 1..=1 << 16 {
        let c = je_class(size);
        assert!(
            c >= size && c <= (size * 2).max(8),
            "je_class({size}) = {c}"
        );
        assert_eq!(
            je_class(c),
            c,
            "a class is its own class: je_class({size}) = {c}"
        );
    }
}

#[test]
fn quantile_nearest_rank() {
    let v: Vec<u32> = (1..=1000).collect();
    assert_eq!(quantile(&v, 0), 1);
    assert_eq!(quantile(&v, 500), 500);
    assert_eq!(quantile(&v, 990), 990);
    assert_eq!(quantile(&v, 1000), 1000);
    assert_eq!(quantile(&[], 990), 0);
}

#[test]
fn slowest_keeps_top_five_with_index() {
    let mut s = Slowest::default();
    for (i, ns) in [
        (0, 5),
        (1, 50),
        (2, 7),
        (3, 50),
        (4, 1),
        (5, 900),
        (6, 8),
        (7, 6),
    ] {
        s.record(i, ns);
    }
    assert_eq!(s.0, [(5, 900), (1, 50), (3, 50), (6, 8), (2, 7)]);
    assert_eq!(s.max(), (5, 900));
    assert_eq!(Slowest::default().max(), (0, 0));
}

/// The labels match the std map: its capacity changes exactly there.
#[test]
fn resize_points_of_an_empty_map() {
    assert_eq!(resize_at(0), "0->2^2");
    assert_eq!(resize_at(3), "2^2->2^3");
    assert_eq!(resize_at(7), "2^3->2^4");
    assert_eq!(resize_at(14), "2^4->2^5");
    assert_eq!(resize_at(7 << 14), "2^17->2^18");
    for key in [1, 2, 4, 6, 8, 13, 15, 21, (7 << 14) + 1] {
        assert_eq!(resize_at(key), "-", "key {key}");
    }
    let mut m: std::collections::HashMap<u64, ()> = std::collections::HashMap::new();
    for key in 0..20_000u64 {
        let before = m.capacity();
        m.insert(key, ());
        assert_eq!(
            m.capacity() != before,
            resize_at(key) != "-",
            "key {key}: capacity {before} -> {}",
            m.capacity()
        );
    }
}

/// The `per_mille`/1000 quantile of an ascending slice (nearest rank).
fn quantile(sorted_ns: &[u32], per_mille: usize) -> u32 {
    let i = sorted_ns.len().saturating_sub(1) * per_mille / 1000;
    sorted_ns.get(i).copied().unwrap_or(0)
}

fn nanos(d: Duration) -> u32 {
    u32::try_from(d.as_nanos()).unwrap_or(u32::MAX)
}

/// The table part of every whole-table operation the daemon runs while it
/// holds one shard lock, on one shard of `SCALE_N / SCALE_SHARDS` prefixes:
/// - the largest single insert, which is the destination map's rehash;
/// - `collect_loc_rib_paths` (initial dump to a new peer, route refresh);
/// - `state` (GetTable);
/// - `drop` of one of two peers (peer down);
/// - withdrawing every prefix of the other peer one by one.
#[test]
#[ignore = "scale measurement; run with --release -- --ignored --nocapture"]
fn op_times() {
    let _guard = measure_lock();
    let n = scale_n();
    let shards = scale_shards();
    let per_shard = (n / shards).max(1);
    let base = Snap::now();
    {
        let mut t = table::Table::new(0);
        let (src1, src2) = (source(1), source(2));
        let mut insert_ns: Vec<u32> = Vec::with_capacity(per_shard as usize);
        let mut slowest = Slowest::default();
        let mut a = attrs(65001, 0);
        let start = Instant::now();
        for i in 0..per_shard {
            if i % V4_PER_UPDATE == 0 {
                a = attrs(65001, i / V4_PER_UPDATE);
            }
            let s = Instant::now();
            let r = t.insert(
                src1.clone(),
                Family::IPV4,
                v4(i),
                0,
                nexthop(),
                a.clone(),
                None,
                false,
                false,
                None,
                0,
            );
            let took = nanos(s.elapsed());
            insert_ns.push(took);
            slowest.record(u64::from(i), u64::from(took));
            drop(r);
        }
        let load = start.elapsed();
        insert_ns.sort_unstable();

        let mut a = attrs(65002, 0);
        for i in 0..per_shard {
            if i % V4_PER_UPDATE == 0 {
                a = attrs(65002, i / V4_PER_UPDATE);
            }
            let r = t.insert(
                src2.clone(),
                Family::IPV4,
                v4(i),
                0,
                nexthop(),
                a.clone(),
                None,
                false,
                false,
                None,
                0,
            );
            drop(r);
        }

        let s = Instant::now();
        let dump = t.collect_loc_rib_paths(&Family::IPV4);
        let collect = s.elapsed();
        let dests = dump.len();
        drop(dump);

        let s = Instant::now();
        let state = t.state(Family::IPV4);
        let state_t = s.elapsed();
        assert_eq!(state.num_path, 2 * per_shard as usize);

        let s = Instant::now();
        let (changes, nexthops) = t.drop(src2.remote_addr, Family::IPV4);
        let drop_t = s.elapsed();
        let n_changes = changes.len();
        drop(changes);
        drop(nexthops);

        let mut max_remove = Duration::ZERO;
        let start = Instant::now();
        for i in 0..per_shard {
            let s = Instant::now();
            let r = t.remove(src1.clone(), Family::IPV4, v4(i), 0, None);
            max_remove = max_remove.max(s.elapsed());
            drop(r);
        }
        let remove_all = start.elapsed();
        assert_eq!(t.state(Family::IPV4).num_destination, 0);

        println!(
            "OPS per_shard={per_shard} shards={shards} n={n} \
             insert_ns_avg={:.0} insert_p50_ns={} insert_p99_ns={} insert_p999_ns={} \
             insert_max_us={} \
             collect_loc_rib_paths_ms={:.1} dests={dests} state_ms={:.1} \
             drop_peer_ms={:.1} drop_changes={n_changes} \
             remove_all_ms={:.1} remove_ns_avg={:.0} remove_max_us={} \
             insert_max_idx={} {}",
            load.as_nanos() as f64 / f64::from(per_shard),
            quantile(&insert_ns, 500),
            quantile(&insert_ns, 990),
            quantile(&insert_ns, 999),
            quantile(&insert_ns, 1000) / 1000,
            collect.as_secs_f64() * 1e3,
            state_t.as_secs_f64() * 1e3,
            drop_t.as_secs_f64() * 1e3,
            remove_all.as_secs_f64() * 1e3,
            remove_all.as_nanos() as f64 / f64::from(per_shard),
            max_remove.as_micros(),
            slowest.max().0,
            // One table: insert i adds its i-th key.
            slowest_fields(&slowest, |i| (format!("i={i}"), Some(i))),
        );
    }
    let left = Snap::now().since(base);
    assert!(
        left.bytes < LEAK_SLACK,
        "{} bytes still live after dropping the table",
        left.bytes
    );
}

/// Paths per prefix that `insert_times` loads.
const INSERT_PATHS: [u32; 5] = [5, 8, 16, 32, 100];

/// Where each new path lands in the order of its prefix. LOCAL_PREF decides
/// it, so the best path selection does the same comparison in both.
#[derive(Clone, Copy, Debug, PartialEq)]
enum NewPath {
    /// After all others, as in the `footprint` shapes.
    Last,
    /// Before all others: every insert changes the best path.
    Best,
}

/// Loads `paths` senders one after another into one table and returns the
/// wall time. It covers the insert and the drop of its result, which holds a
/// copy of the path list, and not the time to take down the table.
fn insert_run(n: u32, paths: u32, new_path: NewPath) -> Duration {
    let mut t = table::Table::new(0);
    let mut load = Duration::ZERO;
    for p in 1..=paths {
        let src = source(p);
        let asn = 65000 + p;
        let local_pref = match new_path {
            NewPath::Last => 1000 - p,
            NewPath::Best => 1000 + p,
        };
        let attr: Vec<_> = (0..n.div_ceil(V4_PER_UPDATE))
            .map(|u| attrs_with(asn, u, Some(local_pref)))
            .collect();
        let best_changes = p == 1 || new_path == NewPath::Best;
        let start = Instant::now();
        for i in 0..n {
            let r = t.insert(
                src.clone(),
                Family::IPV4,
                v4(i),
                0,
                nexthop(),
                attr[(i / V4_PER_UPDATE) as usize].clone(),
                None,
                false,
                false,
                None,
                0,
            );
            assert!(
                matches!(&r, table::InsertResult::Changed(c) if c.best_changed == best_changes),
                "paths={paths} {new_path:?}: insert {i} from sender {p}"
            );
        }
        load += start.elapsed();
    }
    assert_eq!(t.state(Family::IPV4).num_path, (n * paths) as usize);
    load
}

/// Insert time against the number of paths per prefix. Every line loads
/// about `SCALE_N` paths: `SCALE_N / paths` prefixes in one table. Compare a
/// line only with the same line of another build; the table size differs
/// between path counts.
#[test]
#[ignore = "scale measurement; run with --release -- --ignored --nocapture"]
fn insert_times() {
    let _guard = measure_lock();
    let n = scale_n();
    let base = Snap::now();
    // Not reported: the first load of a process also pays for fresh pages.
    insert_run((n / INSERT_PATHS[0]).max(1), INSERT_PATHS[0], NewPath::Last);
    for paths in INSERT_PATHS {
        let prefixes = (n / paths).max(1);
        for new_path in [NewPath::Last, NewPath::Best] {
            let load = insert_run(prefixes, paths, new_path);
            println!(
                "INSERT paths={paths} new_path={new_path:?} n={prefixes} \
                 insert_ns_per_route={:.1} load_ms={:.1}",
                load.as_nanos() as f64 / f64::from(prefixes * paths),
                load.as_secs_f64() * 1e3,
            );
        }
    }
    let left = Snap::now().since(base);
    assert!(
        left.bytes < LEAK_SLACK,
        "{} bytes still live after dropping the tables",
        left.bytes
    );
}
