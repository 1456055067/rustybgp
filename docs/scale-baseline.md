# RIB memory and CPU baseline

This page records what the routing table (RIB) costs in a running
`rustybgpd` today: memory per prefix and per path, the memory spikes
(transients) that some operations cause, CPU per prefix, and how long whole-table
operations hold a shard lock. Changes that claim to save memory or time
compare against these numbers.

- **Code measured:** `develop` at 9c2503d. Only tests and measurement
  tooling were added. The default `rustybgpd` binary has a byte-identical
  `.text` section to a clean 9c2503d build made with the same recipe.
- **Measured:** 2026-12-11 (UTC).
- **Nothing here changes behaviour.** Routes, best-path selection, the wire,
  the gRPC API and the configuration are unchanged.
- **Since changed by step 4:** boxing `Nlri::Ls` shrank `Nlri` from 168 to
  72 B and each destination hash-map slot from 200 + 1 to 104 + 1 B. The
  baseline sections below are not recomputed. For the measured effect, see
  the Step 4 "Result" row in [Later steps](#later-steps).
- **Since changed by step 5:** the path `Vec` of a destination now doubles from
  one slot (1, 2, 4, 8, ...) instead of from four. With 1 path it takes 80 B
  instead of 320 B, and with 2 paths 160 B. From 3 paths on, its capacity is the
  same as before. The baseline sections below are not recomputed. For the
  measured effect and its cost, see [Step 5 result](#step-5-result).

## Contents

- [How to use these numbers](#how-to-use-these-numbers)
- [Reproducing the baseline](#reproducing-the-baseline)
- [Environment](#environment)
- [Pinned type sizes](#pinned-type-sizes)
- [Case B: many unique prefixes](#case-b-many-unique-prefixes)
- [Transients next to steady state](#transients-next-to-steady-state)
- [Case A: many paths per prefix](#case-a-many-paths-per-prefix)
- [Per-component memory split](#per-component-memory-split)
- [Shard-lock holds](#shard-lock-holds)
- [In-process table measurements](#in-process-table-measurements)
- [10M prefixes: component estimate](#10m-prefixes-component-estimate)
- [Not measured on this host](#not-measured-on-this-host)
- [Later steps](#later-steps)
- [Known gaps found by this work](#known-gaps-found-by-this-work)

## How to use these numbers

- **Size memory from the default-decay figures**: the RSS after load and the
  load peak (VmHWM). The daemon ships with jemalloc's default decay and no
  background purge thread. An idle daemon keeps memory it has freed, so its
  RSS is about 1.7× its live footprint. For example, v4 1M with one path uses
  1158 MiB after load, but its live footprint is 681 MiB.
- **The decay-0 figures are the live footprint.** These runs set
  `dirty_decay_ms:0,muzzy_decay_ms:0`, so jemalloc keeps no freed pages.
  Use them to attribute memory to components and to compare changes. Do not
  use them to size a host.
- **Add the transients.** A route refresh or a new neighbor needs memory on
  top of the steady state. See
  [Transients next to steady state](#transients-next-to-steady-state).
- **Record N and the shard count.** Each shard's destination hash table
  doubles when it is 7/8 full. So the memory per prefix for destinations
  changes in steps at powers of two of N / shards, not linearly in N. All lab
  runs here use 6 shards. That is the default on the 6-vCPU lab VM. A run on
  another host should pass `--rib-shards 6` to be comparable.
- **Memory is comparable across sessions; CPU and wall time are not.**
  - Case B RSS after load varies by at most 1% between repeats at 1M (all
    shapes), at 2M with one path, and at 3M. The Case B load peak varies by
    at most 0.6% for every shape.
  - Case A memory varies by 4–10% between repeats. Compare it only against a
    control run in the same session.
  - Between repeats on this shared host, load CPU varied by 1–19% and load
    wall time by 0.3–23%. A change that claims a CPU or time saving needs its
    own control,
    built from its base commit and run in the same session. Interleave control
    and candidate runs, use at least 3 runs of each, and discard a warm-up
    run. Use the same driver version for both; its sha256 is in each bundle's
    `env.json`.

## Reproducing the baseline

There are three layers. Each one measures something the others cannot.

### 1. Type-size tests

These tests run in `cargo test --all`, so CI runs them. They pin exact sizes
on 64-bit targets. A change in either direction fails, and the message names
the planned step that should move the value (see
[Pinned type sizes](#pinned-type-sizes)).

```sh
cargo test -p rustybgp-packet --lib -- type_size_tests
cargo test -p rustybgp-table --lib -- type_sizes_64bit destination_vec_capacity
```

### 2. In-process table test

`table/tests/scale_baseline.rs` loads the table crate directly. It uses a
counting global allocator and needs no daemon or containers. Its memory
figures are exact and repeat to the byte. It also times the table part of
every operation that runs under one shard lock. The three measurement tests
(`footprint`, `op_times` and `insert_times`) are `#[ignore]`, so
`cargo test --all` compiles them but does not run them.

```sh
# 1M prefixes, all shapes, all three tests
cargo test --release -p rustybgp-table --test scale_baseline -- --ignored --nocapture --test-threads=1

# 10M prefixes
SCALE_N=10000000 cargo test --release -p rustybgp-table --test scale_baseline -- --ignored --nocapture --test-threads=1

# only one test, or only some footprint shapes
SCALE_N=10000000 cargo test --release -p rustybgp-table --test scale_baseline -- --ignored --nocapture --exact op_times
cargo test --release -p rustybgp-table --test scale_baseline -- --ignored --nocapture --exact insert_times
SCALE_SHAPES=v4-1p,vpnv4-2p cargo test --release -p rustybgp-table --test scale_baseline -- --ignored --nocapture --exact footprint
```

| Variable | Default | Meaning |
| --- | --- | --- |
| `SCALE_N` | 1,000,000 | Prefixes per shape, at most 2^24. The Case A shapes use N / 10, and `v4-caseA-100p` uses N / 100. `insert_times` uses N as the number of paths. |
| `SCALE_SHARDS` | 6 | The number of tables the prefixes are dealt over (the shard count). |
| `SCALE_SHAPES` | all | Comma-separated `footprint` shapes: `v4-1p`, `v4-2p`, `v4-1p-1pfx-per-update`, `vpnv4-1p`, `vpnv4-2p`, `v4-caseA-5p`, `v4-caseA-10p`, `v4-caseA-16p`, `v4-caseA-32p`, `v4-caseA-100p`. |

- `footprint` prints one `FOOTPRINT` line per shape. Each line gives bytes per
  prefix and per route, and splits them into destination slots, path `Vec`s,
  attributes and keys. Both the requested ("logical") size and the size after
  rounding to jemalloc size classes ("je") are given.
- `op_times` prints one `OPS` line for one shard of N / shards prefixes. It
  gives insert statistics, `collect_loc_rib_paths` (the table work for an
  initial dump or a route refresh), `state()` (GetTable), `drop(peer)` and
  remove-all.
- `insert_times` prints one `INSERT` line per path count and order. It loads
  5, 8, 16, 32 and 100 paths per prefix into one table, about N paths per
  line. Each new path lands either after all others (`Last`) or before all
  others (`Best`, so every insert changes the best path). Compare a line only
  with the same line of another build, because the table size differs between
  path counts.
- **Rehash pause:** use the `OPS` line's `insert_max_us`, not the `FOOTPRINT`
  line's `max_insert_us`. The first shape a process runs includes warm-up.
  Both lines list the five slowest inserts and the resize each one falls at
  (`top5_at_resize`). In every run that records it, all five were at a resize.
- **Memory needed:** about 1.1 GB at 1M, 4.2 GB at 4M, and 7.6–7.9 GB for
  `footprint` and `op_times` at 10M. `op_times` alone at 10M needs about
  2.0 GB. These figures are from before `insert_times`, the 32- and 100-path
  shapes and steps 4 and 5.
- **Run it on Linux for timings.** Inside a Linux container the test uses
  musl's allocator and 4 KiB pages, which is closer to the lab DUT than macOS.
  The memory figures are the same on every platform. Timings are not: a
  Linux rehash at 1M took about 2× as long as on macOS.

### 3. Lab driver (`tests/scale`)

`tests/scale/scale.py` runs the daemon in podman with fast generators and
receivers. It records process RSS and peak, DUT CPU, and the time of each
phase. Read `tests/scale/README.md` for the topology, the phases (P0–P7), the
bundle format and the safety checks on a shared VM.

```sh
python3 -I -B tests/scale/scale.py selftest                               # no containers
python3 -I -B tests/scale/scale.py build                                  # default binary
python3 -I -B tests/scale/scale.py run --binary BIN --prefixes 1000000 \
    --dut-mem 3g --gen-mem 128m --sink-mem 128m --ctl-mem 256m --listpath off
python3 -I -B tests/scale/scale.py aggregate BUNDLE...                    # medians over repeats
```

`BIN` is the `rustybgpd` that `build` wrote under `target/scale-build/`. The
shapes in this baseline, with the limits they ran with:

| Shape | Arguments after `--binary BIN` | DUT / gen / sink / ctl limit |
| --- | --- | --- |
| Case B v4, 1 path | `--prefixes 1000000` | 3g / 128m / 128m / 256m |
| Case B v4, 2 paths | `--prefixes 1000000 --senders 2` | 3584m / 128m / 128m / 256m |
| Case B VPNv4, 2 paths | `--prefixes 1000000 --senders 2 --family vpnv4` | 3584m / 128m / 128m / 256m |
| Attributes (1 prefix per UPDATE) | `--prefixes 1000000 --per-update 1` | 3g / 192m / 128m / 256m |
| Export state | `--prefixes 1000000 --sinks 2` (and `--sinks 4`) | 3g / 128m / 128m / 256m |
| Live footprint | add `--malloc-conf dirty_decay_ms:0,muzzy_decay_ms:0` to the shape | as the shape |
| Case B 2M | `--prefixes 2000000 [--senders 2] [--family vpnv4] --no-p4` | 4300m / 96m (VPNv4: 128m) / 96m / 96m |
| Case B 3M | `--prefixes 3000000 --no-p3 --no-p4` | 4300m / 96m / 96m / 96m |
| Case B 4M | `--prefixes 4000000 --no-p3 --no-p4` | 4600m / 96m / 96m / 96m |
| Case A, senders one at a time | `--prefixes 1000000 --senders 8 --mode casea-seq --no-p3` | 3900m / 80m / 64m / 64m |
| Case A, senders all at once | `--prefixes 1000000 --senders 4 --mode casea-par` | 3900m / 80m / 64m / 64m |
| Slow receiver | `--prefixes 1000000 --read-bps 200000 --no-p3 --no-p4 --no-p5` | 3g / 128m / 128m / 256m |
| Shard count | add `--rib-shards 24` | as the shape |

Every run also had `--listpath off`, except the one ListPath run. Every
VPNv4 run withdrew with the announced label (`--vpn-withdraw-label
announced`, the default). See
[Known gaps](#rfc-8277-24-vpn-withdraws-with-the-compatibility-label).

The baseline bundles were made with driver revision `scale.py` `a7ebd0b6…`
and `scalegen.py` `3784f051…`. Later revisions of `scale.py` stagger the
container starts, run the DUT as an unprivileged user and add failure flags.
A later step must run its control and its candidate with the same driver.

**Known tooling issue, fixed in the driver: a build could reuse crates from
another source tree.** `scale.py build` builds every source, a
`--from-commit` export or the work tree, in one shared cargo target volume,
and cargo decides whether a workspace crate is fresh from file modification
times. Earlier driver revisions, including those that built the binaries for
this baseline, could therefore reuse workspace crates compiled from a
different source tree, while the build record named the requested source.

The driver now cleans every workspace crate before each build, fails if cargo
still reuses one, and lists the crates it compiled in the build record
(`compiled_workspace_crates`). A build record without that field comes from
an earlier revision: confirm that its binary contains the intended change.

The default baseline binary and both step 4 binaries were checked against
clean rebuilds with the fixed driver, and none had reused crates from another
tree. The step 4 control is byte-identical. The baseline binary (against
9c2503d) and the step 4 candidate have an identical `.text` section. The
lock-stats binary was not rebuilt.

### Lock-hold statistics (measurement aid only)

The `rustybgpd` cargo feature `shard-lock-stats` times every RIB shard-lock
acquisition, per call site and shard. It logs the statistics once a second.

- **It is off by default and must never be in a release build.** Without the
  feature, the shard lock is a plain `std::sync::Mutex` (a type alias), and
  the binary contains none of the feature's code or symbols. The release
  workflows build with default features.
- **It is not light.** In the static `aarch64-unknown-linux-musl` binary,
  `clock_gettime` does not use the vDSO, so each clock read is a system call
  of about 170 ns. Each acquisition reads the clock three times, so the
  feature costs about 0.7 µs per lock, against about 5 ns for a bare mutex.
  Inserts and withdraws take one shard lock per prefix. In the lab, load CPU
  rose by 37–54% and withdraw CPU by 69–126% against the default binary.
- **Only these numbers from it are baseline numbers:** whole-table holds
  (initial dump, route refresh, GetTable), the maximum insert hold when it is
  a rehash pause, and waits of rehash size (milliseconds). Each is one long
  acquisition, so the timer adds less than 1 µs to it.
- **Not baseline numbers:** the CPU and RSS of a lock-stats run, and its
  per-prefix hold and wait distributions (mean, percentiles, waits in the µs
  range). The timer is 20–40% of each per-prefix hold, and the run is about
  50% slower per prefix, which changes how the threads interleave.
- Holds are wall time and include time the holding thread was descheduled.

Build it with `python3 -I -B tests/scale/scale.py build --features
shard-lock-stats` and pass that binary to `run --binary`.

## Environment

| Item | Value |
| --- | --- |
| Lab VM | podman machine (applehv), 6 vCPUs, `MemTotal` 7905 MiB, no swap, Linux 7.2.7 (aarch64) |
| Memory available to the lab | `MemAvailable` 5.87–6.07 GiB between runs. Other long-lived services on the VM used about 0.9 GB and ran throughout. The driver's memory pre-check therefore capped the DUT at about 4.6 GiB. |
| DUT binary | release, thin LTO, `--locked`, static `aarch64-unknown-linux-musl`, rustc 1.95.0; sha256 `6868722c516ba860eacf5cd2992a1f75b2e6caa3d2f10557e3c64ddb962b8470` |
| Lock-stats binary | the same tree with `--features shard-lock-stats`; sha256 `772898530a26d9b6e5ce2edeeeb9a4d52386d1129365488ca9bdb7682697afcd` |
| RIB shards | 6 (the default: one per CPU) |
| Topology | Senders are iBGP non-clients. Receivers ("sinks") are iBGP route-reflector clients. One sink is present from the start (2 or 4 in the export-state runs). Another sink joins only for the initial-dump phase. |
| Prefixes | v4: `/32`s from 10.0.0.0. VPNv4: RD 65000:n, 10,000 `/24`s per RD, one route target. UPDATEs are packed to 4096 B (810 v4 or 268 VPNv4 prefixes) unless `--per-update` is set. |
| Paths | With P senders, every sender announces every prefix, with LOCAL_PREF 100 + i, so the best path is deterministic. |
| Phase settings | 5 s idle before load, 15 s settle after load and after withdraw, GetTable 3 times |
| In-process (host) | macOS, Apple M-series, release profile |
| In-process (Linux) | the same test in a static `aarch64-unknown-linux-musl` builder container on the lab VM, release profile |

Units: MiB = 2^20 bytes, used for process memory. MB and GB are 10^6 and
10^9 bytes, used for in-process totals. "B/prefix" is bytes per prefix.

## Pinned type sizes

These are 64-bit values. They were checked on aarch64 and x86_64 Linux and
on aarch64 macOS. The tests compare with `==`. The four values step 4
changed (`Nlri`, `PathNlri`, `NlriChange` and the hash-map slot) were run
on aarch64 Linux and macOS. For x86_64 they were checked with compile-time
asserts in a cross-compile to an x86_64 target with the same alignments,
and CI (`build.yml`) runs the size tests on x86_64 Linux. The `Vec` capacity
that step 5 changed was run on aarch64 macOS.

| Type | Size | Test | Planned step expected to change it | Expected after |
| --- | --- | --- | --- | --- |
| `packet::Nlri` | 72 B (largest inline variant `Nlri::Mup`, `MupNlri` 68 B, plus the tag; `Nlri::Ls` is boxed) | `type_size_tests::type_sizes_64bit` (packet) | 4 (done): was 168 B | – |
| `packet::bgp::PathNlri` | 80 B | same | 4 (done): was 176 B | – |
| `packet::Attribute` | 40 B | same | none planned | – |
| `packet::PathAttributes` | 24 B | same | none planned | – |
| `bgp::Nexthop` | 33 B | same | none planned (step 11 moves where it is stored, not its size) | – |
| `Option<Nexthop>` | 33 B | same | none planned (uses the enum niche) | – |
| `table::NlriChange` | 104 B | `tests::type_sizes_64bit` (table) | 4 (done): was 200 B | – |
| `RibEntry` (one per path) | 80 B | same | 11: move the next hop into the shared attribute allocation; also lower the build-time ceiling of 80 B | about 40 B |
| `Destination` | 32 B | same | none planned (step 5 changed the `Vec` capacity, not this header) | – |
| `table::Path` | 56 B | same | 11 | about 24 B |
| `(Nlri, Destination)`, one destination hash-map slot (plus 1 control byte) | 104 B | same | 4 (done): was 200 B | – |
| `Vec<RibEntry>` capacity after the first path | 1 entry (80 B) | `tests::destination_vec_capacity_after_one_path` | 5 (done): was 4 entries (320 B) | – |

## Case B: many unique prefixes

One family, 1–2 paths per prefix, one RR-client sink. Each row gives the
median of n runs. B/prefix = (RSS after load − idle RSS) / N.

### Memory

| Shape | n | Idle RSS (MiB) | **RSS after load (MiB)** | B/prefix | **Load peak, VmHWM (MiB)** | Spread of RSS after load |
| --- | --- | --- | --- | --- | --- | --- |
| v4 1M, 1 path | 3 | 9.1 | **1158** | 1205 | **1167** | 0.2% (1157.8–1159.8) |
| v4 1M, 2 paths | 3 | 9.1 | **1738** | 1813 (906 per path) | **1747** | 0.1% |
| VPNv4 1M, 2 paths | 3 | 9.1 | **1730** | 1804 (902 per path) | **1753** | 0.7% |
| v4 2M, 1 path | 2 | 9.1 | **2299** | 1201 | **2320** | 0.3% |
| v4 2M, 2 paths | 2 | 9.1 | **2999** | 1568 | **3461** | 6.1% (2908.6–3090.1) |
| VPNv4 2M, 2 paths | 2 | 9.1 | **3139** | 1641 | **3496** | 2.4% (3101.0–3176.9) |
| v4 3M, 1 path | 2 | 9.0 | **3531** | 1231 | **3750** | 0.3% |
| v4 4M, 1 path | 2 | 9.0 | **4050** | 1059 | **4576** | 4.5% (3959.0–4141.4) |

The load peak (VmHWM) varies by at most 0.6% between repeats for every shape
above.

**Live footprint (decay 0):**

| Shape | n | RSS after load (MiB) | B/prefix | Load peak (MiB) | Spread |
| --- | --- | --- | --- | --- | --- |
| v4 1M, 1 path | 2 | **681** | **705** | 1146 | 0.3% |
| v4 4M, 1 path | 1 | **2681** | **700** | 4555 | – |

- About 40% of the default-decay RSS after load is memory that jemalloc has
  freed but kept. How much of it is returned before the snapshot depends on
  allocator activity, so it varies from run to run. That is why 4M
  (1059 B/prefix) reads lower than 2M (1201 B/prefix): the longer load
  returned more.
- The live footprint is stable: 705 B/prefix at 1M and 700 B/prefix at 4M.
- At 4M the load peak came within 24 MiB of the 4600 MiB limit, but the cgroup
  never hit the limit (`memory.events` `max` stayed 0).

### Time and CPU

Load is the time from the first UPDATE sent to every sink holding every
prefix. CPU is the DUT process's user + system time.

| Shape | Load (s) | DUT CPU (s) | **µs per prefix** | **µs per path** | Withdraw (s) | Withdraw CPU (s) | **Withdraw µs per path** | GetTable (ms) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| v4 1M, 1 path | 1.26 | 1.46 | **1.46** | 1.46 | 0.63 | 1.41 | **1.41** | **21.4** |
| v4 1M, 2 paths | 2.27 | 3.81 | 3.81 | **1.91** | 2.72 | 4.79 | **2.40** | **28.2** |
| VPNv4 1M, 2 paths | 2.51 | 4.21 | 4.21 | **2.10** | 3.04 | 5.30 | **2.65** | **29.5** |
| v4 2M, 1 path | 2.59 | 3.00 | **1.50** | 1.50 | 1.36 | 3.06 | **1.53** | **38.9** |
| v4 2M, 2 paths | 5.32 | 8.62 | 4.31 | **2.15** | 3.52 | 8.05 | **2.01** | **53.2** |
| VPNv4 2M, 2 paths | 5.30 | 8.72 | 4.36 | **2.18** | 3.97 | 8.62 | **2.15** | **54.3** |
| v4 3M, 1 path | 4.34 | 4.96 | **1.65** | 1.65 | 3.13 | 3.04 | **1.01** | **67.7** |
| v4 4M, 1 path | 5.62 | 6.46 | **1.61** | 1.61 | 4.25 | 4.34 | **1.08** | **76.9** |
| v4 4M, 1 path, decay 0 | 8.50 | 9.43 | 2.36 | 2.36 | 4.63 | 4.95 | 1.24 | 80.4 |

Spread between repeats:

- **Load CPU:** 19% for v4 1M with 1 path (the session's first run was the
  highest), 2% for v4 1M with 2 paths, 1% for VPNv4 1M, 0.3–19% at 2M, 8% at
  3M and 4% at 4M.
- **Load wall time:** 0.3–23%.
- **Withdraw CPU:** 0.2–6.3%. One VPNv4 1M outlier (7.33 s) makes that shape
  41%.
- **GetTable:** 0.1–8.8%.

Decay 0 costs CPU (+46% load CPU at 4M). Use it for memory attribution only.
No phase at 1M or above was limited by the receiver's speed.

## Transients next to steady state

A transient is the VmHWM during a phase minus the RSS at the phase's start.
VmHWM is reset before each phase.

With default decay, jemalloc can serve a phase entirely from pages it kept
earlier. The phase then reads about 0 (−0.1 to −0.4 MiB), which says nothing
about the transient. This happens all or nothing per run. The table below
lists only the runs where it did not happen, with each run's value, and says
how many were left out. No decay-0 run and no route-refresh run was affected.

| Shape | Steady: RSS after load / load peak (MiB) | **Initial dump to a new receiver (P3), default decay** (MiB, per run) | P3, decay 0 (MiB) | P3 wall / CPU (s) | **Route refresh (P4)**, default / decay 0 (MiB) | P4 wall / CPU (s) | VmHWM after P4 (MiB) |
| --- | --- | --- | --- | --- | --- | --- | --- |
| v4 1M, 1 path | 1158 / 1167 | **277** (268.2, 284.4, 277.1) | **235** | 1.07 / 0.65 | **1351 / 1402** | 2.06 / 1.59 | 2571 |
| v4 1M, 2 paths | 1738 / 1747 | **275** (274.5, 274.8, both at a 3 GiB limit; 4 other runs read ≈ 0) | 233 | 1.09 / 0.69 | 1344 / 1353 | 2.11 / 1.61 | 2607 |
| VPNv4 1M, 2 paths | 1730 / 1753 | **294** (294.2, 294.4, 294.1) | 244 | 1.35 / 0.74 | 1423 / **1477** | 2.30 / 1.65 | 3213 |
| v4 1M, 1 prefix per UPDATE | – | 281 (286.3, 276.2) | 234 | 1.30 / 0.87 | 1347 / 1402 | 2.22 / 1.74 | 2764 |
| v4 2M, 1 path | 2299 / 2320 | **551** (n = 1; 2 runs read ≈ 0) | not run | 2.39 / 1.58 | **2709** (one calibration run) / not run | 5.20 / 4.23 | 4217 |
| v4 2M, 2 paths | 2999 / 3461 | **550** (n = 1; 1 run read ≈ 0) | not run | 2.39 / 1.58 | not run | – | – |
| VPNv4 2M, 2 paths | 3139 / 3496 | **554** (n = 1; 1 run read ≈ 0) | not run | 2.95 / 1.79 | not run | – | – |

- **Route refresh is the largest transient in the daemon:** 1307–1477 MiB
  per 1M prefixes (1.37–1.55 GB) across every default-binary run at 1M, Case
  B and Case A, and 2709 MiB at 2M (one calibration run). That is 1.37–1.55 KB per prefix on
  top of the loaded RSS for each refresh, whatever the family and the path
  count. The spread between repeats is 0–3%.
- **The initial dump is about 1/5 of that** and doubles from 1M to 2M
  (277.1 → 551.1 MiB, 1.99×).
- **A 1M two-path reflector that answers one route refresh needs a cgroup
  of about 3213 MiB.** Three 1M two-path runs at a 3 GiB limit were OOM-killed
  during the refresh. They had entered P4 with 1782–1801 MiB of RSS, where
  runs that passed had 820–1304 MiB.
- **Loading from several senders at once** peaks higher above the settled
  footprint. With decay 0 the load transient (load peak − RSS after load) is
  +465 MiB with one sender and +992 MiB with two senders loading at the
  same time.
- **ListPath** (`gobgp global rib -j`) of 1M paths: the DUT's transient was
  +802 MiB, with 1.82 s of DUT CPU (n = 1). The client itself could not finish
  (see [Not measured](#not-measured-on-this-host)).
- **Slow receiver** (v4 1M, one sink reading 200 kB/s, n = 1): load took
  26.97 s (paced by the sink) and 1.61 s of DUT CPU. The load peak was
  1158 MiB, no higher than with a fast sink (1167 MiB). At this size, one slow
  client built no visible backlog.

For the Case A concurrent load and withdraw, see the next section.

## Case A: many paths per prefix

1M v4 prefixes. With `casea-seq`, the senders announce one at a time. With
`casea-par`, they all announce at once (the restart shape). Each new sender's
path becomes the best path (LOCAL_PREF 100 + i), so every step re-exports all
1M prefixes.

| Shape | n | RSS after load (MiB) | Load peak (MiB) | Load (s) | DUT CPU (s) | **µs per path** | Route refresh (s) / transient | GetTable (ms) | Withdraw |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 8 senders, one at a time | 2 | 2147 | 2370 | 11.5 (sum of 8 steps) | 36.5 | **4.56** | 2.14 / +1403 MiB | **73.3** | **OOM-killed** in 2/2 runs (3900m) |
| 8 senders, one at a time, decay 0 | 1 | 1230 | 1896 | 13.7 | 44.4 | 5.55 | 2.14 / +1355 MiB | 70.6 | OOM-killed |
| 4 senders at once | 2 | 2596 | 3059 | 4.68 | 11.27 | **2.82** | 2.14 / +1329 MiB | **44.1** | 8.45 s, 16.6 s CPU, **4.16 µs per path** |
| 8 senders at once | 3 | – | – | – | – | – | – | – | **OOM-killed during load** in 3/3 runs (3300m ×2, 3900m ×1) |
| 16 senders, one at a time | 1 | – | – | – | – | 6.0–7.9 s per 1M-path step | – | – | **OOM-killed at sender 10** (3300m) |

RSS after each sender, in MiB (the step's change in MB):

| Sender | 8 senders, decay 0 | 8 senders, default decay, run 1 | 8 senders, default decay, run 2 | 16 senders, default decay |
| --- | --- | --- | --- | --- |
| 1 | 679 (+702) | 1143 (+1188) | 1143 (+1189) | 1142 (+1187) |
| 2 | 728 (+51) | 1533 (+409) | 1539 (+415) | 1587 (+466) |
| 3 | 775 (+49) | 1748 (+225) | 1649 (+115) | 1635 (+51) |
| 4 | 824 (+51) | 1737 (−12) | 1834 (+194) | 1659 (+25) |
| **5** | **1133 (+324)** | 2201 (+486) | 2459 (+655) | **2414 (+792)** |
| 6 | 1135 (+2) | 2009 (−201) | 2328 (−138) | 2361 (−55) |
| 7 | 1181 (+49) | 2101 (+96) | 2161 (−174) | 2221 (−147) |
| 8 | 1230 (+51) | 2058 (−45) | 2236 (+78) | 2120 (−105) |
| **9** | | | | **3268 (+1204)** |
| 10 | | | | OOM-killed |

- **The `Vec<RibEntry>` capacity steps are visible.** With decay 0, paths 2–4
  and 7–8 each add about 50 B per prefix. The 5th path adds 324 B per prefix
  (capacity 4 → 8), and the 6th only 2 MB in total, because the growth at the
  5th already made room. The 9th path (8 → 16) added 1204 MB with default
  decay, including the reallocation transient.
- **CPU per path is 3× Case B** (4.56 against 1.46 µs), because each step
  re-exports every prefix. The per-step CPU also rises with the number of
  configured peers: 4.2–5.1 s per 1M paths with 8 peers, 6.0–7.9 s with 16,
  already from the first step.
- **Spread:** RSS after load 8.3% and load peak 9.9% (8 senders, one at a
  time); RSS after load 4.0% and load peak 0.0% (4 at once). Compare Case A
  memory only within one session.
- **Concurrent load:** 8 senders × 1M paths at once could not be held in
  3900 MiB (3.8 GiB). The DUT was killed with an anonymous RSS of
  3,981,660 kB (3.8 GiB) after
  exporting only 0–182 prefixes, so the memory went to ingest-side buffering.
- **Concurrent withdraw:** all 8 senders withdrawing at once was OOM-killed at
  3300–3900 MiB (3.2–3.8 GiB), from an RSS of 1.6–3.0 GiB before the
  withdraw.

## Per-component memory split

v4, 1M prefixes, 6 shards. The lab figures are decay-0 differences after load
and settle. The in-process figures come from the table test. "Logical" is the
bytes requested; "je" is that rounded up to jemalloc size classes. The
destination-slot figures are from before step 4, which has since made the
slot smaller; see the Step 4 "Result" row in [Later steps](#later-steps). The
path `Vec` figures are from before [step 5](#step-5-result).

| Component | How it was measured | Lab, decay 0 | In-process (logical / je) |
| --- | --- | --- | --- |
| Idle daemon | idle RSS | 9.1 MiB | – |
| **Destination slot + path `Vec` (1 path) + daemon per-prefix state** | (681.4 − 9.1) MiB / 1M | **705 B/prefix** | **637 / 673 B** (destination slot 316 / 353, path `Vec` 320, attributes 0.3) |
| Attributes, 1 prefix per UPDATE | difference to packed UPDATEs, 199.7 MiB | **+209 B/prefix** | +224 B |
| Attributes, packed UPDATEs | – | about 0 | 0.3 B |
| Export state per extra RR client | (4 clients − 1 client) / 3 = 10.9 MiB | **+11.4 B/prefix per client** | about 10.5 B (arithmetic: 2^21 × 5 B hash set per client) |
| 2nd path, Case B | 2 paths − 1 path = 54.5 MiB | **+57 B/prefix** | about 0 (`Vec` capacity 4) |
| Paths 2–4 and 7–8, Case A | per-sender steps | **+49–51 B per path** | about 0 |
| 5th path (capacity 4 → 8) | per-sender step 5 | **+324 B/prefix** | +320 B |
| 9th path (capacity 8 → 16) | step 9, default decay | +1204 MB (including the transient) | +640 B |
| VPNv4 against v4, 2 paths | 26.7 MiB | **+28 B/prefix** | +8 B (label `Vec`) + about 1 B attributes |
| **Daemon state + allocator overhead (residual)** | 705 − (637 to 673) − 10.5 | **21–57 B/prefix** | – |
| jemalloc retention, 1 path | default − decay 0 = 1158 − 681 MiB | **+477 MiB, about 500 B/prefix** | – |
| jemalloc retention, 2 paths, v4 / VPNv4 | default − decay 0 | **+1002 / +967 MiB** | – |
| Load transient, decay 0 | load peak − RSS after load | +465 MiB (1 path), +992 MiB (2 paths) | – |

- **The table crate is 90–95% of the live footprint**: 637–673 of 705 B per
  prefix. Export state is about 11 B per client per prefix. The rest,
  21–57 B, is daemon state outside the table crate plus allocator metadata
  and fragmentation.
- **What default decay keeps after load is load garbage, not old tables.**
  The kept amount equals the decay-0 load transient (477 against 465 MiB,
  1002 against 992 MiB, 967 against 990 MiB for VPNv4). Destination tables
  freed by a resize are 8 MiB or more and are returned at once (see
  [10M prefixes](#10m-prefixes-component-estimate)). A change that turns on
  jemalloc's background thread would give that memory a 10 s decay instead,
  so freed tables (up to 6 × 211 MB at 10M) would stay resident for up to
  about 10 s after each resize. Such a change must report VmHWM, not only the
  RSS after load.
- **The je rounding is resident only for small allocations.** The six
  destination tables (52.7 MB each at 1M) are large allocations, and their
  untouched tail is not resident. So the decay-0 RSS follows the logical
  destination size (316 B), not the je size (353 B).
- **Not yet explained:** the +57 B for the 2nd path in Case B, the
  +50 B per extra path in Case A and the 21–57 B residual are outside the
  table crate. They are probably per-peer state in the daemon, but this has
  not been checked. Step 5 was compared with its own control, which carries
  the same cost. It should be identified before step 11 claims savings against
  lab RSS.

## Shard-lock holds

From the `shard-lock-stats` binary, whole-table holds and rehash pauses only.
Each cell is the largest single hold in the phase over all shards, from one
run (n = 1). The hold sum over all shards is in parentheses.

| Hold (`daemon/src/table_manager.rs` site) | v4 1M, 6 shards | v4 1M, 24 shards | v4 2M, 6 shards | v4 2M, 24 shards | VPNv4 1M, 2 paths, 6 shards | Case A, 8 senders, 6 shards |
| --- | --- | --- | --- | --- | --- | --- |
| Rehash pause (`insert_route`, largest insert hold) | **13.8 ms** | **3.4 ms** | **21.3 ms** | **5.8 ms** | 18.2 ms | 12.7 ms (first sender) |
| Initial dump to a new receiver (`register_peer`) | **108 ms** (606 ms) | **27 ms** (527 ms) | **249 ms** (1412 ms) | **71 ms** (1328 ms) | **195 ms** (834 ms) | not run |
| Route refresh (`collect_loc_rib_paths_limited`) | **75 ms** (326 ms) | **33 ms** (290 ms) | not run | not run | **101 ms** | **97 ms** |
| GetTable (`table_state`) | **3.1 ms** | **0.94 ms** | **6.7 ms** | **1.9 ms** | – | **12.2 ms** |

- **Whole-table holds grow with the shard's size and shrink with the shard
  count.** With 24 shards instead of 6 at 1M, the rehash pause fell from 13.8
  to 3.4 ms, the initial dump from 108 to 27 ms per shard and GetTable from
  3.1 to 0.94 ms. The total work (hold sum) stayed about the same.
- **The initial dump holds each shard about 1.4× as long as a route refresh**
  (108 against 75 ms at 1M), because `register_peer` encodes the UPDATEs while
  it holds the lock.
- **Contention:** with two senders loading at once (VPNv4, 2 paths), an
  insert waited up to 18.2 ms (19.9 ms in a second run), one rehash of the
  other sender. Withdraws waited up to 22.7 ms (VPNv4, in the 3.5 GiB run
  below, whose withdraw phase showed no sign of disturbance) and 27.5 ms
  (Case A).
- **The VPNv4 column is the 3 GiB run.** A second VPNv4 lock-stats run at
  3.5 GiB read 325 ms (initial dump) and 152 ms (route refresh). That run was
  disturbed: its P3 used 1.51 s of DUT CPU, against 0.74–0.87 s in nine other
  runs of the shape. Its holds are not baseline numbers. The 3 GiB run was
  OOM-killed during the route refresh, after all six shards had logged their
  refresh holds, so it has no GetTable figure.

**Lab hold against the in-process table time** (Linux in-process, same
per-shard size):

| Hold | Lab / in-process |
| --- | --- |
| Rehash pause, same resize (4 lab sizes) | 0.53–1.14× |
| Route refresh, against `collect_loc_rib_paths` (1M) | 2.0–2.2× |
| Initial dump, against `collect_loc_rib_paths` | 3.0–3.2× at 1M; 3.1–3.7× at 2M (in-process value interpolated) |
| GetTable, against `state()` | 0.76–0.90× |

So the rehash pause is table work. The initial dump and route refresh hold
the lock 2–3.7× as long as the table walk alone takes, because the daemon
does more work under the same lock.

The rehash ratios use the one-shard `OPS` time. The lab figure is the
largest pause over 6 shards, and that spreads more: the largest of 6 shards
in the in-process `footprint` runs was 11.5–43.7 ms for 2^17 → 2^18 (1M) and
44.9–92.9 ms for 2^19 → 2^20 (4M). One more 4M value, 108.0 ms, was the
first shape of a process, the case the `OPS` advice above excludes; it is
kept only as an outlier. Against the 1M spread, the 1M lab rehash
(13.8 ms) is 0.32–1.20×. At 2M with 6 shards the lab rehash was shorter than
in-process (0.53–0.81×); that is not explained.

## In-process table measurements

### Footprint

Identical across runs (0% spread) and across macOS and Linux. 6 shards.

| Shape | Total je (MB) | **je B/prefix** | je B/route | Split per prefix: destination slot je (logical) / path `Vec` / attributes / VPN label |
| --- | --- | --- | --- | --- |
| v4 1M, 1 path | 672.8 | **673** | 673 | 353 (316) / 320 / 0.3 / 0 |
| v4 1M, 2 paths | 673.1 | 673 | **337** | 353 (316) / 320 / 0.6 / 0 |
| v4 1M, 1 prefix per UPDATE | 896.5 | **897** | 897 | 353 (316) / 320 / **224** / 0 |
| VPNv4 1M, 1 path | 681.4 | 681 | 681 | 353 (316) / 320 / 0.8 / 8 |
| VPNv4 1M, 2 paths | 682.2 | 682 | 341 | 353 (316) / 320 / 1.7 / 8 |
| Case A 100k × 5 paths | 108.2 | 1082 | 216 | 441 (395) / 640 / 1.4 / 0 |
| Case A 100k × 10 paths | 172.4 | 1724 | 172 | 441 (395) / 1280 / 2.8 / 0 |
| Case A 100k × 16 paths | 172.5 | 1725 | 108 | 441 (396) / 1280 / 4.5 / 0 |
| **v4 10M, 1 path** | 6023.0 | **602** | 602 | 282 (253) / 320 / 0.3 / 0 |
| v4 10M, 2 paths | 6025.8 | 603 | **301** | 282 (253) / 320 / 0.6 / 0 |
| v4 10M, 1 prefix per UPDATE | 8260.2 | **826** | 826 | 282 (253) / 320 / **224** / 0 |
| VPNv4 10M, 1 path | 6108.6 | 611 | 611 | 282 (253) / 320 / 0.8 / 8 |
| **VPNv4 10M, 2 paths** | 6117.1 | **612** | **306** | 282 (253) / 320 / 1.7 / 8 |
| Case A 1M × 5 paths | 993.9 | 994 | 199 | 353 (316) / 640 / 1.4 / 0 |
| Case A 1M × 10 paths | 1635.3 | 1635 | 164 | 353 (316) / 1280 / 2.8 / 0 |
| Case A 1M × 16 paths | 1637.0 | 1637 | 102 | 353 (316) / 1280 / 4.5 / 0 |

- **The destination slot is not linear in N.** At 1M each shard holds
  166,667 prefixes in 2^18 buckets (load factor 0.64): 316 B logical per
  prefix. At 10M each shard holds 1,666,667 in 2^21 buckets (0.79): 253 B.
  4M also sits at 0.64 and gives the same 673 B/prefix as 1M.
- **The path `Vec` is 320 B for 1–4 paths** (capacity 4 × 80 B), 640 B for
  5–8 and 1280 B for 9–16. At one path, 240 of the 320 B are unused.
- **Attributes are almost free with packed UPDATEs** (one shared allocation per
  UPDATE). With one prefix per UPDATE they cost 224 B per prefix, because
  there is no attribute interning.
- **VPNv4 adds 8 B per destination:** the label stack is its own heap
  allocation, and every clone of the NLRI allocates it again.

### Operation times (Linux)

One shard of N / 6 prefixes, two runs each. Each time is the table part of
one operation that the daemon runs under one shard lock, so it is a lower
bound on that hold.

| Operation | 1M (166,666 per shard) | 4M (666,666) | 10M (1,666,666) |
| --- | --- | --- | --- |
| Insert, mean | 1056 / 949 ns | 1239 / 1048 ns | 916 / 890 ns |
| **Rehash pause** (last resize) | **12.81 / 13.88 ms** (2^17 → 2^18) | **61.8 / 49.5 ms** (2^19 → 2^20) | **97.1 / 90.5 ms** (2^20 → 2^21) |
| `collect_loc_rib_paths` (initial dump, route refresh) | 33.6 / 36.6 ms | 162.1 / 142.3 ms | 341.9 / 310.1 ms |
| `state()` (GetTable) | 4.1 / 3.8 ms | 17.3 / 16.1 ms | 39.5 / 37.1 ms |
| `drop(peer)`, 2 paths (peer down) | 49.9 / 49.2 ms | 220.1 / 208.2 ms | 547.8 / 474.2 ms |
| Remove all | 138.8 / 121.1 ms | 561.5 / 493.0 ms | 1202.3 / 1199.0 ms |

- **Each doubling of a shard's table about doubles the rehash pause:**
  2^17 → 2^18 took 12.2–18.0 ms (6 measurements), 2^18 → 2^19 26.3–40.1 ms,
  2^19 → 2^20 49.5–62.9 ms and 2^20 → 2^21 90.5–97.1 ms.
- **Whole-table reads are linear in the shard's size:**
  `collect_loc_rib_paths` costs 186–243 ns per destination and `state()`
  22.3–26.0 ns per destination at every size.
- **Per-operation insert and remove times include a timer.** In the static
  musl binary each `Instant::now()` is a system call (about 170 ns), and each
  insert or remove reads it twice. Whole-table operations are timed once.
- **The macOS times are lower for per-route writes** (insert mean 290–444 ns,
  rehash 5.8–6.5 ms at 1M) and similar for whole-table reads (10M
  `collect_loc_rib_paths` 342.0–407.6 ms). Compare like with like.

## 10M prefixes: component estimate

10M Case B does not fit the lab VM. These are estimates, not measurements.
Each component was measured in the lab at 1M–4M and then scaled. Every
input is from before step 4, which has since made the destination slot
smaller, and from before step 5, which made the path `Vec` smaller at 1 and
2 paths. For what they changed, see [Later steps](#later-steps).

- **The load transient and the load peak are linear in the route count**, so
  they scale. The load peak per prefix is flat: 1.22 KB at 1M, 1.22 at 2M,
  1.31 at 3M and 1.20 at 4M.
- **The RSS after load does not scale on a straight line.** 4M's
  1059 B/prefix is below 2M's 1201, because how much of the load transient
  jemalloc has returned by the snapshot depends on timing.
- **Old destination tables are not kept.** jemalloc (5.3.1) sends every
  allocation of 8 MiB or more to a separate arena that returns memory as soon
  as it is freed when no background thread runs. A shard's table of 2^16
  buckets or more (about 13 MB and up) is such an allocation, so a resize
  frees the old table at once. During the copy the old and new tables coexist.
  What default decay keeps after load is the small-object garbage of the load:
  it equals the decay-0 load transient (477 against 465 MiB for v4 1M, 1002
  against 992 MiB for two paths).
- **Geometry:** with 6 shards, 10M is 1,666,667 prefixes per shard in 2^21
  buckets (load factor about 0.79). Each shard last grew from 2^20 to 2^21
  buckets at about 5.5M prefixes in total. No lab run was at load factor
  0.79: 1M, 2M and 4M sit at 0.64.

**Memory, v4, one path, one RR client:**

| Component | Estimate | Basis |
| --- | --- | --- |
| 1. Live footprint (decay 0) | **about 6.3–6.4 GB** | in-process 10M table 573 B logical / 602 B je per prefix, + 10.5 B export state, + the 1M residual (57 B against logical, 21 B against je) = 641 / 634 B per prefix |
| 2. Load transient (measured, linear) | **about 490 B per route, about 4.9 GB at 10M** | decay 0, load peak − RSS after load: 465 MiB at 1M, 992 MiB at 1M with 2 paths, 1874 MiB at 4M (4.03× 1M); 488–491 B per route with one path, 519–520 B with two |
| 3. Part of 2 kept after load (default decay) | **50–100% of 2, about 2.4–4.9 GB** | default − decay-0 RSS after load: 98–103% at 1M, 68–78% at 4M, about 15% in the slow-receiver run (27 s load). A 10M load would take about 14 s, so the 50% end is a judgement, not a measured floor. |
| **RSS after load, default decay** | **about 8.8–11.3 GB** | 1 + 3 |
| **Load peak (VmHWM), either decay setting** | **about 12.0–13.1 GB (11.2–12.2 GiB)** | 10M × 1.20–1.31 KB per prefix. The load peak was the same under both decay settings (1167 / 1146, 1747 / 1728, 4576 / 4555 MiB). The 4M runs were not cut off by their limit (`memory.events` `max` 0). |
| 4. Initial dump to one new receiver | **2.5–2.9 GB** (2350–2756 MiB) | 10 × 235 MiB (decay 0, 1M) to 10 × 551.1 / 2 MiB (default, 2M). Linear from 1M to 2M; not run above 2M. |
| 5. One route refresh | **13.7–15.5 GB** (13,070–14,770 MiB) | 10 × 1307–1477 MiB per 1M; linear from 1M to 2M (2709 MiB at 2M, one calibration run) |

**What fits in 16 GiB of DUT memory (17.2 GB):**

| Phase | Estimate | Fits? |
| --- | --- | --- |
| Load | peak 12.0–13.1 GB, either decay setting | yes |
| After load | 8.8–11.3 GB (default decay), 6.3–6.4 GB (decay 0) | yes |
| One new receiver (initial dump) | up to 11.3–14.2 GB with default decay if nothing was returned; 8.8–9.3 GB with decay 0 (the load peak stays the maximum) | yes |
| One route refresh | at least 20.0 GB (decay 0) and 22.5–26.8 GB (default decay) | **no** |
| Withdraw | adds about nothing (decay 0 at 1M: +0.1 MiB) | yes |

A 16 GiB VM is not a 16 GiB DUT. In the 8 GiB lab VM about 3.1 GiB went to
the kernel, other services, the driver's 1 GiB headroom and the other
containers. With the same overhead a 16 GiB VM allows a DUT of about
12.3 GiB (13.2 GB). That fits the load with little margin at the top of the
peak range. It fits an initial dump with decay 0, but not an unreturned
default-decay initial dump at the top of its range (14.2 GB).

**Shard-lock holds at 10M with 6 shards:** each Linux in-process 10M time
scaled by the lab / in-process ratio above.

| Hold | In-process input (Linux) | Ratio | **Estimate per shard** |
| --- | --- | --- | --- |
| Rehash pause | one shard, 2^20 → 2^21: 90.5–97.1 ms; largest of 6 shards at 4M, 2^19 → 2^20: 44.9–92.9 ms (108.0 ms first-shape outlier) | 0.53–1.14× (one-shard basis) | **about 50–190 ms** (up to about 220 ms with the outlier) |
| Initial dump | `collect_loc_rib_paths` 310.1–341.9 ms | 2.95–3.70× | **about 0.9–1.3 s** |
| Route refresh | `collect_loc_rib_paths` 310.1–341.9 ms | 2.05–2.23× | **about 0.6–0.8 s** |
| GetTable | `state()` 37.1–39.5 ms | 0.76–0.90× | **about 28–36 ms** |

- **How the rehash range is built.** The lab figure is the largest pause over
  6 shards, so the like-for-like in-process input is the largest of 6 shards
  from `footprint`, not the one-shard `OPS` sample. The one-shard sample times
  the lab ratio gives 48–111 ms. The largest of 6 shards at 4M is
  44.9–92.9 ms, and each doubling of the table about doubles the pause, so
  2^20 → 2^21 is about 90–190 ms on that basis. The first-shape 4M value
  (108.0 ms) would give about 220 ms; it is an outlier of the case the
  `OPS` advice excludes, and may be noise rather than warm-up.
- The lab ratios come from single lock-stats runs (n = 1 per size), and lab
  holds are wall time on a shared VM.
- With several senders, an insert can also wait for another sender's rehash.

## Not measured on this host

The VM has 8 GiB and no swap, and other services stayed up. So the driver's
pre-check allowed a DUT of at most about 4.6 GiB.

| Item | Status | Why |
| --- | --- | --- |
| Case B at 10M (both families) | not run | does not fit; see the estimate above |
| Case B VPNv4 at 4M, v4 4M with 2 paths | not run | extrapolated from 2M: about 6.1 GiB after load (VPNv4) and 6.8 GiB at peak (v4, 2 paths) |
| Route refresh at 2M and above | not run, except one calibration run at 2M | +1307–1477 MiB per 1M; 2M already peaked at 4217 MiB |
| Initial dump at 3M and 4M | not run | the same memory limit |
| Decay-0 initial dump and route refresh at 2M and above | not run | the same memory limit |
| Case A, 16 senders | partial: one run reached sender 9, then was OOM-killed at sender 10 | Each sender is started with a `podman exec`, which is an ssh connection on a podman machine. The VM's sshd dropped handshakes beyond about 10 concurrent starts, so the run failed to start 4 times out of 5. The driver now staggers the starts. |
| Case A, 8 senders at once | OOM-killed in 3/3 runs at 3300–3900 MiB (3.2–3.8 GiB) | needs a larger VM; 4 senders at once ran |
| Case A withdraw with 8 senders | OOM-killed in every run | all senders withdraw at once; no withdraw number for that shape |
| ListPath of 1M paths | not measurable | The GoBGP 4.3 CLI needs more than 2.25 GiB for 1M paths (it was killed at 1.5 GiB and at 2.25 GiB), and a larger client limit does not fit next to the DUT. GetTable is measured everywhere. |
| Default-binary CPU and RSS at 24 shards | not run | only the lock-stats binary ran at 24 shards |

**Other measurement (context only):** the older perf suite, in which an FRR
10.6 receiver with zebra paces the wall time, gave these figures for 1M
prefixes, 3 runs each, median (range).

| DUT | Announce (s) | Withdraw (s) | DUT CPU (s) |
| --- | --- | --- | --- |
| RustyBGP | 6.26 (6.26–6.35) | 1.82 (1.78–1.83) | 1.45 |
| GoBGP 4.6 | 6.09 (6.02–6.10) | 5.84 (5.73–5.91) | 13.0 |

## Later steps

Each planned change below claims a saving. The step numbers are the ones
the `type_sizes_64bit` test messages use. Steps 1 and 2 (the destination id
limit and the configurable shard count) are already in the measured code.
When a step's change is measured, its PR fills in the "Result" row with its
own same-session control and candidate.

| | Step 4 | Step 5 | Step 6 | Step 7 |
| --- | --- | --- | --- | --- |
| **Change** | Box `Nlri::Ls` | Double the path `Vec` from one slot (1, 2, 4, 8, ...) instead of from four, in `Destination::insert_ordered`. The first plan, growth by exactly one slot at a time, was tried and rejected. | Incremental `GetTable` counters | Per-peer coalescing of updates |
| **Baseline metric** | `Nlri` 168 B; hash slot 200 + 1 B; destination slot 316 B/prefix logical at 1M; decay-0 footprint 705 B/prefix; decay-0 initial dump 235 MiB per 1M | `Vec<RibEntry>` capacity 4 (320 B) after 1 path; decay-0 footprint 705 B/prefix (1 path), +57 B (2nd path); Case A steps +324 B/prefix (5th path) and +1204 MB (9th path) | GetTable 21.4 ms (v4 1M) to 76.9 ms (v4 4M); `table_state` hold 3.1 ms per shard (v4 1M, 6 shards) | Slow receiver: load peak 1158 MiB, the same as a fast receiver (1167 MiB); Case A per-step CPU 4.2–5.1 s (8 peers) and 6.0–7.9 s (16 peers) per 1M paths |
| **Expected (estimate)** | Slot about 105 B: about −150 B/prefix at 1M with 6 shards (−21% of 705); initial dump about −96 MB per 1M | −240 B/prefix at 1 path, −160 B/prefix at 2 paths | not estimated | not estimated |
| **Baseline adequate?** | Yes: in-process exact; decay-0 RSS 0.3% spread; one run per arm is enough | Case B: yes. Case A: the in-process test now goes to 100 paths; the lab stops at 8 | **CPU: only with ≥ 3 interleaved runs per arm** and a discarded warm-up | **No.** The slow-receiver run built no backlog, so it gives coalescing nothing to improve. Needs a churn shape (re-announce and withdraw the same prefixes while a receiver is slow). |
| **Result** | Measured against the base commit `1cb2041` in one session with the same driver (`scale.py` `90262804…`); control binary sha256 `8cb50a24…`, candidate `418b0fbf…`. `Nlri` 168 → 72 B, hash slot 200 + 1 → 104 + 1 B. In-process, 1M, 6 shards: v4 1 path 673 → 497 je B/prefix (destination slot je 353 → 176, logical 316 → 165; total 636.6 → 485.6 MB logical, −151 B/prefix); VPNv4 1 path 681 → 505 je B/prefix; Case A 100k −189 B/prefix logical; v4 10M 602 → 461 je B/prefix (−121 logical). Lab, decay 0, v4 1M, 1 path (2 interleaved runs per arm; spread ≤ 0.2% (P3 ≤ 0.7%)): RSS after load 681.6 → 538.7 MiB, 705 → 555 B/prefix (−150, −21%); initial dump 236 → 127 MiB, −109 MiB (−115 MB; estimate −96 MB), the larger saving consistent with both the buffered initial UPDATEs and each shard's change list holding `Nlri` (by code reading, not measured); load peak 1146 → 912 MiB, route refresh 1402 → 1022 MiB, run cgroup peak 2093 → 1568 MiB. Default decay (3 runs per arm, interleaved after a discarded warm-up): RSS after load 1159 → 920 MiB, load peak 1167 → 929 MiB. Default-decay DUT CPU and GetTable, medians of 3 interleaved runs per arm, control first in each pair, 10 ms CPU tick: load 1.44 → 1.34 s, initial dump 0.72 → 0.50 s, route refresh 1.77 → 1.29 s, withdraw unchanged (1.38 → 1.37 s); GetTable 22.0 → 16.0 ms. BGP-LS: NLRIs are now boxed: one extra allocation per LS NLRI decode and clone; LS memory and CPU not measured (no lab or scale case sends BGP-LS); an LS prefix limit can be set only through gRPC `AddPeer`/`UpdatePeer`, and neighbors from the configuration file have none; the e2e `link-state` scenario passed on the candidate source (same diff). | Decay-0 RSS after load, v4 1M: 1 path 539 → 309 MiB (−43%); 2 paths 601 → 443 MiB (−26%); **8 paths 1046 → 1199 MiB (+15%)**. No clear CPU change at 1 and 2 paths. Details and trade-off: [Step 5 result](#step-5-result). | | |

| | Step 8 | Step 9 | Step 10 | Step 11 | Shard count |
| --- | --- | --- | --- | --- | --- |
| **Change** | Chunked initial send and route refresh | Streaming whole-table copies | Pre-sizing the shard tables | `RibEntry` 80 → about 40 B | More shards (for example 24 instead of 6) |
| **Baseline metric** | Holds per shard: initial dump 108 ms, route refresh 75 ms (v4 1M, 6 shards); 249 ms initial dump at 2M. Transients: initial dump 277 MiB (default) / 235 MiB (decay 0) per 1M; route refresh 1351 / 1402 MiB per 1M (v4) | Route-refresh transient 1307–1477 MiB per 1M; ListPath transient +802 MiB at 1M (n = 1) | Rehash pause 13.8 ms (v4 1M, 6 shards) and 21.3 ms (2M); in-process one shard 12.8–13.9 ms at 1M and 90.5–97.1 ms at 10M; in-process largest of 6 shards 11.5–43.7 ms (1M) and 44.9–92.9 ms (4M; 108.0 ms first-shape outlier); decay-0 load transient +465 MiB (1 path) | `RibEntry` 80 B; with 1 path, path `Vec` 80 B at capacity 1 (320 B at capacity 4 before step 5); decay-0 footprint 314 B/prefix after steps 4 and 5 (705 B in this baseline) | Holds at 6 / 24 shards (v4 1M): rehash 13.8 / 3.4 ms, initial dump 108 / 27 ms, route refresh 75 / 33 ms, GetTable 3.1 / 0.94 ms |
| **Expected (estimate)** | Holds an order of magnitude shorter; transients smaller | not estimated | not estimated | −40 B/prefix at 1 path, now that step 5 is done (about −13% of 314 B); it would have been −160 B/prefix before step 5 | Holds shrink with the per-shard size; CPU not estimated |
| **Baseline adequate?** | 1M with decay 0: yes. **At 2M and above: no decay-0 initial dump or route refresh.** Lock holds are n = 1 | Not reviewed for this step. The route-refresh transient repeats within 0–3% at 1M; at 2M there is one route-refresh run. CPU claims need ≥ 3 interleaved runs per arm | Not reviewed for this step. The lab rehash pauses are single lock-stats runs (n = 1 per size) | Yes: decay-0 0.3% spread; Case B default 1M ≤ 1% | **CPU: no.** No default-binary CPU or RSS at 24 shards. Needs the default binary at 6 and 24 shards, 3 interleaved runs each. |
| **Result** | | | | | |

### Step 5 result

**What changed:** a full path `Vec` now doubles from one slot: 1, 2, 4, 8 and so
on. Before, it started at four. Paths, their order and best-path selection do
not change.

**In short:** prefixes with 1 or 2 paths need much less memory. Prefixes that
grow past 2 paths can need more, because freed small buffers stay resident.

**How it was measured:**

- Control: base commit `4cf4561`, binary sha256 `188e975f…`. Step 5: binary
  `5dc8af2d…`. A later edit changed only a source comment; that build
  (`8cfb17dd…`) has an identical `.text` section.
- Every lab run used the same driver (`scale.py` `f63a4506…`, `scalegen.py`
  `3784f051…`), 1M prefixes and 6 shards, in one session.
- n is the number of runs per arm. Values are medians, with the range in
  parentheses where n is above 1. Warm-up runs are left out.
- The decay-0 step 5 runs with 1 and 2 paths came after their control runs,
  not interleaved with them. One of the three decay-0 control runs with
  8 senders also ran earlier, without a step 5 partner. All other lab
  comparisons were interleaved.

**Memory in the lab** (MiB, control → step 5):

| Shape | Decay | n (control / step 5) | RSS after load | Change | Load peak |
| --- | --- | --- | --- | --- | --- |
| v4, 1 path | 0 | 2 / 2 | 538.8 (538.3–539.4) → 308.8 (308.6–309.1) | **−43%** (555 → 314 B/prefix) | 912 → 682 |
| v4, 2 paths | 0 | 1 / 1 | 600.8 → 443.5 | **−26%** (620 → 455 B/prefix) | 1404 → 1252 |
| VPNv4, 2 paths | 0 | 1 / 1 | 622.1 → 472.2 | **−24%** (643 → 485 B/prefix) | 1428 → 1274 |
| **v4, 8 senders, one at a time** | 0 | 3 / 2 | 1046.4 (1045.7–1052.8) → 1198.9 (1198.1–1199.6) | **+15%** (1087 → 1247 B/prefix) | 1622 → 1773 (+9%) |
| v4, 1 path | default | 3 / 3 | 920 (900–923) → 689 (688–696) | −25% | 931 → 698 |
| v4, 2 paths | default | 3 / 3 | 1375 (1211–1400) → 1206 (1022–1235) | −12%, ranges overlap | 1406 → 1256 |
| v4, 8 senders, one at a time | default | 3 / 3 | 2012 (1848–2155) → 2128 (2079–2248) | +6%, ranges overlap | 2141 → 2253 |

With 1 path and decay 0, the transients did not change: initial dump 127 MiB
and route refresh 1022 MiB in both arms. With 8 senders, the DUT was OOM-killed
in the withdraw phase in both arms (3 GiB limit), after the load figures were
taken.

**Memory in-process** (1 run per arm, je B/prefix): v4 1 path 497 → 257, v4
2 paths 497 → 337, VPNv4 1 path 505 → 265, VPNv4 2 paths 506 → 346. At 5, 10,
16, 32 and 100 paths nothing changes.

**The trade-off: more resident memory past 2 paths.**

- **How much:** with 8 paths, live RSS after load is about 15% higher. That is
  about 160 B per prefix.
- **When:** the extra memory appears at the 3rd path. From the 3rd to the 8th
  path it stays between 102 and 156 MiB per 1M prefixes. So it is a one-off
  cost and does not grow with more paths.
- **Why:** a prefix that reaches 3 paths has freed a 1-slot (80 B) and a 2-slot
  (160 B) buffer. jemalloc can return a slab only when every slot in it is
  free. A few long-lived allocations of the same size keep whole slabs
  resident.
- **Evidence:** one run with 3 senders and jemalloc statistics (binary
  `925e16b5…`). At the first dump after the load, early in the withdraw phase,
  the 160 B class held 495 slabs of 320 KiB, about 155 MiB, with only 3628 live
  allocations in them. The 80 B class had only 2 slabs left. By size and count,
  the live allocations are probably the attribute lists kept per UPDATE (up to
  4 attributes of 40 B); this was not traced. The
  control was not run with jemalloc statistics.
- **Bound:** 240 B per prefix (80 + 160 B) for one load, by arithmetic. Later allocations of
  the same sizes in the same jemalloc arena can reuse the free slots (from
  reading the code).
- **Where:** measured only on aarch64, where jemalloc uses 64 KiB pages.
  **x86_64 was not measured.** Its smaller pages give smaller slabs, so the
  effect may differ.

**Rejected: growing by one slot at a time.** This was the first version (binary
`f0a55944…`). With 1 or 2 paths it saved the same. In-process it also saved
memory at 5, 10 and 100 paths. But with 8 senders and decay 0 (n = 3), RSS after
load was 1258 MiB (1161–1261) and the load peak 2037 MiB (2035–2088). The control
had 1046 and 1622 MiB, and doubling has 1199 and 1773 MiB.

**CPU, default decay** (DUT CPU in seconds, median and range):

| Phase and shape | n per arm | Control | Step 5 |
| --- | --- | --- | --- |
| Load, v4, 1 path | 3 | 1.33 (1.30–3.60) | 1.43 (1.34–1.75) |
| Load, v4, 2 paths | 3 | 4.93 (3.86–8.45) | 4.82 (3.53–8.74) |
| Load, v4, 2 paths, repeats | 4 | 4.36 (3.87–7.51) | 4.01 (3.93–4.43) |
| Load, v4, 8 senders, one at a time | 3 | 36.3 (36.1–56.0) | 38.5 (36.5–62.6) |
| Withdraw, v4, 1 path | 3 | 1.78 (1.46–1.83) | 1.42 (1.36–1.58) |
| Withdraw, v4, 2 paths | 3 | 5.27 (4.08–6.95) | 11.82 (5.23–13.46) |
| Withdraw, v4, 2 paths, repeats | 4 | 7.70 (3.65–11.00) | 5.84 (5.06–6.14) |
| Withdraw, v4, 2 paths, short runs with 2 sinks | 5 | 4.13 (3.78–9.57) | 4.54 (3.83–5.48) |

- **These runs are noisy.** Host load was high in some of them: around one 2-path
  pair the VM's load average reached 12–13, against at most 3.8 in the other
  runs. Differences of a few percent cannot be read from this table.
- **Load:** no clear change at 1 and 2 paths. With 8 senders, step 5 was slower
  in all 3 default-decay pairs, by 1–12%. In the two decay-0 pairs it was 4%
  slower and 5% faster. A small cost is possible but not shown.
- **Withdraw with 2 paths varies a lot in both arms.** In the first 3 pairs, and
  in the single decay-0 pair (4.95 against 15.0 s), step 5 used more CPU. In
  the 9 later pairs it used less in 5 and more in 4. Over all 13 v4
  pairs the medians are 4.95 and 5.48 s (+11%), and step 5 was higher in 8. The
  single VPNv4 pair was 5.54 against 6.62 s. The spread is too large to show a
  regression or to rule one out. The cause of the variation is not known.
- **In-process insert time** (`insert_times`, 5 interleaved runs per arm, macOS
  system allocator): with 5 paths and the new path last, step 5 was slower in
  all 5 pairs (median 232 → 273 ns per path, +18%). For the other nine lines the
  medians differ by −6 to +10%, and the pairs disagree.

### What this baseline is not adequate for

| Gap | Affects | What is missing |
| --- | --- | --- |
| Case A beyond 8 paths in the lab | any per-path claim | The lab stops at 8 senders. In-process, `footprint` now covers 32 and 100 paths, and `insert_times` covers 5 to 100 paths with the new path last or best. The in-process test does not measure RSS, or CPU with the daemon's allocator. |
| No slow-receiver churn shape | step 7 | The slow-receiver run built no backlog. A shape that re-announces and withdraws the same prefixes while a receiver is slow is needed. |
| No decay-0 initial dump or route refresh at 2M | step 8 | At 2M the initial dump has one unaffected default-decay run per shape and no decay-0 control; the route refresh has one calibration run. |
| No default-binary CPU or RSS at 24 shards | shard count | Only the lock-stats binary ran at 24 shards (n = 1). Needs the default binary at 6 and 24 shards, 3 interleaved runs each. |
| CPU and time claims | steps 6, 7, 9 and any CPU claim | Needs at least 3 interleaved runs per arm plus a discarded warm-up, in one session. |
| Case A memory | any Case A memory claim | Repeats vary by 4–10%. Needs a control run in the same session. |

### Unexplained: the load transient (step 7)

During load the DUT holds memory that is gone after settle: the load peak
minus the RSS after load, with decay 0. It grows linearly with the number of
routes loaded: +465 MiB at 1M with one path, +992 MiB at 1M with two paths,
and +1874 MiB at 4M with one path, about 490–520 B per route. It is the same
size as what default decay keeps after load (477 MiB and 1002 MiB at 1M).

- The slow receiver did not change the peak (1158 against 1167 MiB), so it is
  not a backlog of bytes toward a slow socket.
- Routes enter the table by a direct call from the peer task. The channels
  from the table to the peer tasks are unbounded: each registered peer gets
  one unbounded channel, and every accepted route queues one change to every
  registered peer.
- These runs do not show whether the transient sits in those channels, in the
  receiving peer task's pending state, or elsewhere. Each of these is bounded
  by the route count, which fits a peak that does not depend on the
  receiver's speed. Step 7 should identify it before claiming a backlog
  saving.

**Rules for a lock-hold comparison:** at least 3 interleaved runs per arm;
report the median of the per-shard holds (6 or 24 per run), not the single
largest; and reject a run whose phase CPU is more than 20% off the
default-binary control.

**Rules for a CPU or time claim:** at least 3 interleaved runs per arm plus a
discarded warm-up, against a control from the step's base commit in the same
session. Many of these claims are under 5%, and single runs vary more than
that on a shared host.

## Known gaps found by this work

Neither gap was introduced or fixed by this baseline. Both are open.

### RFC 8277 §2.4: VPN withdraws with the compatibility label

- **What the RFC says:** without the Multiple Labels capability, the label
  field of a VPN NLRI in MP_UNREACH_NLRI is a compatibility field. The sender
  SHOULD set it to 0x800000, and the receiver MUST ignore it.
- **What rustybgpd does:** it decodes the field as a label stack. It rejects
  0x800000 (bottom-of-stack bit clear) as a malformed attribute list, sends
  NOTIFICATION 3/1 (UPDATE Message Error, Malformed Attribute List) and resets
  the session. Labels are also part of the RIB key, so only a withdraw that
  repeats the announced label removes the route.
- **Reproduced:** a 10k VPNv4 run with `--vpn-withdraw-label compat` (both
  senders received NOTIFICATION 3/1 in the withdraw phase), and an earlier
  10k VPNv4 run with three senders (all three were reset). With the announced
  label, the same 10k run withdrew cleanly.
- **Effect on this baseline:** every VPNv4 number here used the announced label
  in withdraws. No NOTIFICATION was sent in any VPNv4 baseline run.
- **Effect on a reflector:** any VPNv4 peer that follows the RFC's SHOULD
  resets its session on its first withdraw. The reflector then flushes and
  re-reflects that peer's routes, on every withdraw. VPNv6 uses the same
  decoding (from reading the code; not tested here).
- **Audit:** recorded in the RFC compliance audit
  (`docs/rfc-compliance-audit.md`, L3VPN and labeled unicast: "A VPN withdraw
  with the compatibility label 0x800000 is rejected, which resets the
  session"). Its status there is unchanged.

### Memory transients a peer can cause

- **Route refresh:** each ROUTE-REFRESH copies the whole family into one list
  before sending it. That costs 1.37–1.55 GB per 1M prefixes on top of the
  loaded RSS, and 1.6–1.7 s of DUT CPU per 1M prefixes. The daemon accepts any
  number of ROUTE-REFRESH messages in Established, without coalescing or a rate
  limit (from reading the code). Several peers refreshing at once would need
  more, probably about once per peer, but that was not measured.
- **Initial dump:** 268–294 MiB per 1M prefixes per joining receiver
  (unaffected runs at 1M), and 550–554 MiB at 2M.
- **Concurrent load and withdraw:** 8 senders loading 1M paths each at once,
  or withdrawing them at once, were OOM-killed at 3300–3900 MiB
  (3.2–3.8 GiB).
- **What to do today:** size the host for the RSS after load **plus** the
  largest transient you allow, not for the steady state alone. An OOM kill
  drops every session. Per-neighbor `max-prefixes` bounds what a neighbor can
  send only for `ipv4-unicast` and `ipv6-unicast` (see
  [Choosing a shard count](configuration.md#choosing-a-shard-count)).
- The planned steps 8 and 9 target these transients. Coalescing and a limit on
  concurrent whole-table walks would bound them.
