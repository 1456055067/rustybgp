# RIB scale baseline driver

`tests/scale` measures what the RIB costs in a running `rustybgpd`: process
RSS and peak, DUT CPU per prefix and per path, load, initial-dump,
route-refresh, GetTable and withdraw times, and (in a feature build) shard
lock hold times. It is self-contained: Python 3.11 or later (standard library
only) on the host,
podman for the containers, nothing from other test harnesses.

| File | What it is |
| --- | --- |
| `scale.py` | Driver: builds the DUT, runs the phases, writes the bundle |
| `scalegen.py` | Generator, sink, ctl timing helper and self-test (runs in the containers) |
| `Dockerfile.dut` | `builder` stage (static musl toolchain) and `dut` stage (alpine + `rustybgpd` + GoBGP 4.3 CLI) |
| `Dockerfile.gen` | python:3.13-alpine + `scalegen.py` + GoBGP 4.3 CLI, for generators, sinks and ctl |

Base images are pinned by manifest-list digest; the GoBGP CLI tarball is
pinned by sha256.

## Quick start

```sh
python3 tests/scale/scale.py selftest                       # no containers
python3 tests/scale/scale.py run --prefixes 10000 --settle 3 --idle 2   # smoke run
python3 tests/scale/scale.py run --prefixes 1000000 --senders 2 --family vpnv4
python3 tests/scale/scale.py down                           # list labelled objects by run id
python3 tests/scale/scale.py down --run-id RUN_ID           # remove one finished run's objects
python3 tests/scale/scale.py aggregate BUNDLE...            # medians over repeat runs of one shape
```

`run` refuses to start while any container it did not create is running
(see "Safety on a shared VM"). On a host with long-lived services, name them:
`run --allow-running 'NAME-GLOB' ...` (repeatable).

`run` builds the DUT first unless `--binary` is given. The bundle goes to
`target/scale-runs/<stamp>-<shape>/` or `--out`.

## Building the DUT

```sh
python3 tests/scale/scale.py build                                   # this work tree, as is
python3 tests/scale/scale.py build --features shard-lock-stats       # lock-stats binary
python3 tests/scale/scale.py build --from-commit 9c2503d             # clean `git archive` export
```

- Thin LTO, release, `--locked`, static `aarch64-unknown-linux-musl` (or
  x86_64 with a pinned `--builder-image`). The source is mounted read-only;
  the cargo target dir and registry are podman volumes
  (`rustybgp-scale-target-<triple>`, `rustybgp-scale-cargo-registry`).
- Every source is built as `/src` in the same target volume, and cargo judges
  freshness by file times, so it could reuse a workspace crate compiled from
  another tree. The driver therefore runs `cargo clean` for every workspace
  member before each build; third-party crates stay cached. If cargo still
  reports a reused workspace crate, the build fails and the previous binary
  and record stay. The build record lists `compiled_workspace_crates` and
  `workspace_crates_not_built` (members the binary does not need, normally
  none).
- An edit to the source or its `Cargo.lock` during a build fails it in the same
  way (for `--from-commit`, only `Cargo.lock` is checked).
- `cargo-messages.jsonl` (cargo's messages) and `toolchain.txt`, next to the
  binary, describe the latest attempt, also a failed one.
- Builds on one target volume take turns (a lock file in the volume), but
  earlier driver revisions take no lock: do not run one at the same time.
  `build_seconds` includes waiting for the lock.
- `Cargo.lock` is gitignored. `--from-commit` copies the work tree's
  `Cargo.lock` into the export (or `--cargo-lock PATH`) and records its sha256.
  The export is cached in `target/scale-src/<commit>/` and reused, with the
  `Cargo.lock` it got when it was made: the build record's
  `cargo_lock_source` then says "from the cached export …, reused" and
  where that lock came from, and notes if it differs from the work tree's
  `Cargo.lock` now. Pass `--cargo-lock` to replace it.
- The binary lands in `target/scale-build/<source id>-<features>/rustybgpd`
  next to `rustybgpd.build.json`: binary sha256, features, toolchain, builder
  image, and the source it was built from:
  - `--from-commit`: the commit and its git tree id;
  - work tree: HEAD, HEAD's tree, the dirty file list, the sha256 of
    `git diff HEAD`, and `content_sha256` over every tracked and untracked,
    non-ignored file as built.
- `run --binary PATH` picks up `PATH.build.json` if its sha256 matches, and
  warns if an earlier driver wrote it (no `compiled_workspace_crates`).
- `toolchain.txt` (in the build record as `toolchain`) holds `rustc -V`,
  `cargo -V` and `protoc --version`.
- The build container runs with `--cap-drop ALL` and `no-new-privileges`.
- The build container gets `--memory 4g` (`--build-mem`) and the same
  memory pre-check as `run`.

### Network access

Building needs the network; measuring does not.

| Step | Fetches from |
| --- | --- |
| builder image (first `build`, or a changed `Dockerfile.dut`) | ghcr.io (`rust-musl-cross` base, by digest), the base image's Debian mirror (apt: `protobuf-compiler`, `libprotobuf-dev`) |
| `build` (cargo) | crates.io (index and crates, `--locked`; cached in the `rustybgp-scale-cargo-registry` volume) |
| DUT image (first one) | docker.io (`alpine` base, by digest), github.com (GoBGP CLI release tarball, by sha256). Later DUT images reuse the cached base and GoBGP layers and only add the binary |
| gen image (first `run`, or a changed `scalegen.py` / `Dockerfile.gen`) | docker.io (`alpine`, `python` bases, by digest), github.com (GoBGP tarball) |

A `run` with both images already built (`--binary` with a DUT image for
that binary) fetches nothing: the run network is `--internal`, nothing is
published, and the containers make no outside connection. `selftest`,
`down` and `aggregate` need no network either.

## Topology

Network `rustybgp-scale-net`, 172.31.97.0/24, `--internal`, nothing
published. Every container has a `--memory` limit (equal `--memory-swap`),
`no-new-privileges` and a pids limit.

| Node | Address | Role |
| --- | --- | --- |
| DUT | .10 | `rustybgpd` as PID 1 (`/proc/1` is the daemon), AS 65000, route reflector; `--user 65534:65534 --cap-drop ALL --read-only`, with `net.ipv4.ip_unprivileged_port_start=179` in its own network namespace so it can listen on 179 without a capability |
| ctl | .5 | gen image; times `gobgp global rib summary` (GetTable) and `gobgp global rib -j` (ListPath) |
| gen-i | .100+i | iBGP non-client sender, LOCAL_PREF 100+i (deterministic best path) |
| sink-i | .200+i | iBGP RR client (RFC 4456), counts what the DUT reflects |
| sink-join | .200+sinks | RR client that connects only in P3 |

Generators, sinks and ctl run as `nobody` with `--cap-drop ALL --read-only`.
The DUT's config is generated into the bundle (`config/rustybgp.yaml`) and
passed in an environment variable, so the bundle can live anywhere. All
neighbors are `passive-mode`, so the DUT never dials a sink that is not up yet.

### Prefix layout

Both families stay in private space (RFC 1918) and are shared by generator
and sink, which index a bytearray by prefix number:

- `v4`: `/32` host routes from 10.0.0.0 (`--v4-plen 9..32`; at most 2^(plen-8)
  prefixes, 16.7M at /32).
- `vpnv4`: RD 65000:n (type 0), 10,000 `/24`s per RD from 10.0.0.0, label
  16 + n − 1, one route target 65000:1, 12-byte next hop (RFC 4364 §4.3.4,
  RFC 4760). Withdraws repeat the announced label by default; see "VPNv4
  withdraws".

The generator builds all of its UPDATEs into one `bytearray` before it
connects (about 5 B per v4 prefix, 15 B per VPNv4 prefix; 1M builds in
under 0.2 s), so the build is never timed. UPDATEs are packed up to 4096 B
(810 v4 or 268 VPNv4 prefixes) unless `--per-update K`.

### VPNv4 withdraws

RFC 8277 §2.4: without the Multiple Labels capability, the label field of a
VPN NLRI in MP_UNREACH_NLRI is a "Compatibility" field. The sender SHOULD
set it to 0x800000 and the receiver MUST ignore it.

`rustybgpd` does not ignore it yet. It decodes the field as a label stack
and rejects 0x800000 (bottom-of-stack bit clear) as a malformed attribute
list, so it sends NOTIFICATION 3/1 and resets the session. Labels are also
part of its RIB key, so only a withdraw with the announced label finds the
route. This is a known RustyBGP gap, tracked separately from this tool.

So that VPNv4 runs measure a real withdraw:

- `--vpn-withdraw-label announced` (the default) repeats the announced
  label in every withdraw. An RFC 8277 receiver must ignore the field, so
  this is still valid on the wire.
- `--vpn-withdraw-label compat` sends 0x800000, as RFC 8277 recommends.
  Use it to reproduce the gap. Against current `rustybgpd` the generators
  get NOTIFICATION 3/1 in P6, and the run is "not ok".
- `--teardown close` avoids withdraws altogether. It measures session
  teardown (`Table::drop`) instead.

The choice is recorded in `manifest.json` (`vpn_withdraw_label`), in the
shape in `results.json` and `env.json`, and in `summary.md`. It is `null`
when the run sends no VPN withdraws. The sink ignores the field, as the
RFC says, so it counts both forms.

## Phases

Each boundary takes a DUT snapshot with one `podman exec dut cat`:
`/proc/1/stat` (utime + stime), `/proc/1/status` (VmRSS, VmHWM, RssAnon,
RssFile, Threads), `/proc/1/smaps_rollup` (Pss, Anonymous), and the cgroup's
`memory.current`, `memory.peak`, `memory.max`, `memory.events` (OOM),
`memory.stat` (anon, file, kernel, sock) and `cpu.stat`. Not `podman stats`.

| Phase | What happens | Ends when |
| --- | --- | --- |
| P0 | every session Established, then `--idle` s | snapshot |
| P1 | load. `caseb`/`casea-par`: all senders at once. `casea-seq`: one sender at a time, snapshot after each (`P1.s<i>`) | every sink has every prefix with the best LOCAL_PREF (`converged`), and the DUT is quiet |
| P2 | `--settle` s (generators build their withdraws meanwhile) | snapshot: steady RSS |
| P3 | the joining sink connects (initial dump) | it has every prefix |
| P4 | sink-0 sends ROUTE-REFRESH (RFC 2918) | every prefix re-advertised (`covered`) |
| P5 | GetTable × 3 (`--gettable-repeat`), ListPath once if ≤ 500K paths (`--listpath`) | ctl done |
| P6 | withdraw (`--teardown withdraw`) or close the sender sessions (`--teardown close`, exercises `Table::drop`) | every sink is empty |
| P7 | `--settle` s | snapshot: post-withdraw RSS (hashbrown does not shrink) |

- "DUT quiet" = PID 1 used ≤ 5 ticks in one second (`dut_quiet_at`). The
  phase CPU covers all the DUT's work, including paths that never change the
  best path and so never reach a sink.
- Before P3, P4, P5 and P6, VmHWM is reset (`echo 5 > /proc/1/clear_refs`),
  so `VmHWM_after` is that phase's peak and `hwm_over_start` its transient.
  If the reset is refused, the notes say so and peaks are monotonic.
  `memory.peak` is always monotonic for the run.
- Wall times use CLOCK_BOOTTIME from the generator and sink events, which
  all containers share.
- Every sink reports its own CPU. If a sink used ≥ 80% of the wall time of
  a phase, the phase is marked `receiver_bound` and its wall time should not
  be used. CPU and memory numbers stay valid.
- `--poll-dut` polls `gobgp neighbor -j` at 2 Hz during P1 and reports
  `dut_ingest_s` (sender-side accepted count reached N × paths). Off by
  default: each poll costs DUT CPU and takes every shard lock.
- `--no-p3`, `--no-p4`, `--no-p5` skip phases (for example at 4M, where the
  initial dump transient may not fit).
- **Absorbed transients.** With jemalloc's default decay, a phase can reuse
  pages jemalloc retained earlier, so `hwm_over_start` reads about 0 or
  slightly negative (−0.1 to −0.4 MiB) instead of the phase's transient. It
  is all or nothing per run. Such a phase is marked `transient_absorbed`
  (and `derived.<phase>_transient_absorbed`), with a note. `aggregate`
  leaves values ≤ 0 out of the median and counts them under "absorbed".
  It checks each `results.json` first and stops with exit 2 if one is not
  strict JSON (NaN or Infinity included), `derived` is not an object, a
  `derived` number is not finite, or `flags` is not a list. Text in its
  Markdown output has `|` escaped and line breaks removed.
  Take transients from decay-0 runs (`--malloc-conf
  dirty_decay_ms:0,muzzy_decay_ms:0`) or from unabsorbed runs only.
- **GetTable and ListPath failures.** A ctl call that does not exit 0 is
  flagged (the run is "not ok") and its wall time is `null` in
  `gettable_s` / `listpath_s`. The usual cause is the ctl memory limit: the
  GoBGP CLI needs more than 2.4 KB per path for `global rib -j` (rc −9,
  SIGKILL). `--listpath auto` runs ListPath only up to 500K paths and sizes
  ctl at 3 KB per path; above that use `--listpath on --ctl-mem SIZE` if the
  VM has the memory.
- **DUT exit.** When the DUT stops, `results.json` `dut_exit` says why, with
  the evidence: podman's `OOMKilled`, exit code 137 (SIGKILL), the cgroup's
  `oom_kill` counter, and memcg `oom-kill:` lines for the DUT's container in
  the kernel log (`journalctl -k`, read-only; on a podman machine through
  `podman machine ssh`). podman has reported `OOMKilled=False` with exit 137
  for real memcg OOM kills, so any one of these counts as an OOM kill.
  The stored kernel-log lines keep the timestamp and the `oom-kill:`
  message only: the host name is dropped, and uids in it
  (`user-<uid>.slice`, `user@<uid>.service`, `uid=`) read `N`.

## Shapes (measurement matrix)

| Shape | Command |
| --- | --- |
| Case B v4, 1 path | `run --prefixes 1000000` |
| Case B v4, 2 paths | `run --prefixes 1000000 --senders 2` |
| Case B VPNv4, 2 paths | `run --prefixes 1000000 --senders 2 --family vpnv4` |
| Attribute cost | `run --prefixes 1000000 --per-update 1` |
| Export state | `run --prefixes 1000000 --sinks 2` (and `--sinks 4`) |
| Case A sequential (see below for P6) | `run --prefixes 1000000 --senders 16 --mode casea-seq --no-p3` |
| Case A parallel (restart) | `run --prefixes 1000000 --senders 8 --mode casea-par` |
| Every client also receives | add `--senders-are-clients` |
| Many unique prefixes from several senders | `run --prefixes 500000 --senders 4 --disjoint` |
| Lock-hold stats | `run --binary <shard-lock-stats build> ...` (about 0.7 µs per lock on aarch64 musl; CPU, RSS and per-prefix hold/wait figures of these runs are not baseline numbers, see [Lock statistics](#lock-statistics)) |
| jemalloc retention | `run --prefixes 1000000 --malloc-conf dirty_decay_ms:0,muzzy_decay_ms:0` |
| Slow receiver backlog | `run --prefixes 1000000 --read-bps 200000 --no-p3 --no-p4 --no-p5` |
| Shard count | `run ... --rib-shards 24` |
| 2M / 4M | `run --prefixes 4000000 --dut-mem 5g --no-p3` |

`casea-seq` announces one sender at a time, but P6 withdraws (or, with
`--teardown close`, closes) all K senders at once, as `caseb` does. With
K = 8 senders of 1M paths each, that P6 was OOM-killed at a 3.9 GiB DUT
limit, so `casea-seq` gives no withdraw number at that size. The P1 steps
(`P1.s<i>`) and P2 to P5 are still recorded. For a withdraw number, use a
smaller K or N, or `casea-par` with K = 4.

Memory limits are estimated from the shape (`--dut-mem`, `--gen-mem`,
`--sink-mem`, `--ctl-mem` override them). Set them explicitly for runs that
are compared with each other.

## Safety on a shared VM

- **Memory pre-check.** `run` (and `build`) reads the VM's `MemAvailable`
  (`podman machine ssh cat /proc/meminfo`, read-only; the local `/proc` on a
  Linux host) and refuses to start (exit 3, `refused.json` in the bundle)
  unless the sum of every container limit plus 1 GiB fits. The VM has no
  swap, so an over-commit could make the kernel OOM-kill someone else's
  container.
- **No overlap.** `run` refuses (exit 3) while any running container was
  not created by this run, or the scale network exists. Builders, e2e
  projects, lab runs and other scale runs all add CPU noise, so all count.
  `--allow-running GLOB` (repeatable, matched against the container name)
  lets long-lived services of the host pass. There is no built-in list.
  The checks run before the DUT build. After a build they run again.
  Containers that are not allowed and run during the run are counted
  under `not_quiet` in `results.json` and `summary.md`, and named on
  stderr.
- **Exec starts.** Generators and sinks are started 0.25 s apart. On a
  podman machine every `podman exec` is an ssh connection, and the VM's
  sshd drops handshakes beyond `MaxStartups` (10:30): starting 16 at once
  failed with `ssh: handshake failed: EOF`. If a start still fails that way
  (other podman commands at the same time), the error says so.
- **Only our containers.** Everything the run creates carries the label
  `io.rustybgp.scale.run=<run id>`, including its build container.
  Teardown (on exit, error, Ctrl-C or SIGTERM) removes only this run's
  objects. Signal handlers are installed before anything is created, and a
  second signal during teardown is ignored.
- **`down`.** With no option it lists labelled objects by run id and
  removes nothing. Another session's scale run or build may be in progress,
  so these objects are not necessarily leftovers. `down --run-id ID`
  (repeatable) removes the objects of runs you know are over, such as a run
  kept with `--keep`. An id must have the form the tool makes
  (`YYYYMMDDTHHMMSSZ-PID`, or `build-` and that); an empty or other value
  is refused and nothing is removed. `down --all` removes every labelled
  object, including runs in progress, and needs to be asked for. No form of
  `down` touches a container without the label, a volume or an image: the
  network is removed without `-f`, so if a container without the label is
  attached to it, the network is left in place and the containers using it
  are logged.
- **Other containers.** For host-load context, `env.json` `others_start`
  and `others_end` count them (not ours; running; running and allowed by
  `--allow-running`; running and from another scale run) and sum their
  `podman stats` usage (memory, CPU %, CPU time). The tool never stops or
  removes them.
- **Host data in the bundle.** A bundle may be shared, so by default it
  holds no names of other containers: not in `env.json`, not in
  `results.json` `not_quiet` (a count), and not in `refused.json`. A busy
  refusal and a not-quiet run name the containers on stderr only. `run
  --record-host-names` also stores the names and per-container usage
  (`others_*.names`, `running_names`, `running_usage`,
  `results.json` `not_quiet_names`), for a private diagnosis; do not
  publish such a bundle. The kernel-log lines in `dut_exit` never keep the
  host name or uids. Still in every bundle: the `run` arguments, including
  `--allow-running` globs and `--out`, and the host platform and podman
  version.
- **Hostile input.** The sink and generator parse everything the DUT sends
  with bounds checks: lengths are checked against the bytes present, unknown
  attributes are skipped by length, a malformed UPDATE is counted and never
  half-applied, and an NLRI outside the layout is counted as `unknown_nlri`.
  Any parse error or unknown NLRI makes the run "not ok".

## Bundle

| File | Contents |
| --- | --- |
| `results.json` | `ok`, `error` (and `traceback` for an unexpected exception), flags, notes, `not_quiet` (a count), `dut_exit` (why the DUT stopped, if it did), shape, limits, per-phase numbers, `derived`. Written for every run that is not refused, also after an error or a signal |
| `summary.md` | one table per run |
| `snapshots.json`, `snapshots/NN-<tag>.txt` | parsed and raw DUT snapshots |
| `events/<proc>.jsonl` | every generator/sink/poll event (with `boot` and own `cpu`) |
| `config/rustybgp.yaml` | the DUT config |
| `dut.log` | the DUT's log, including the `RIB shards:` line |
| `lock-stats.json` | feature build only: per phase, per call site, Δcount, Δhold sum, hold max, histogram |
| `env.json` | binary sha256 and build record, image ids and pinned bases, sha256 in the image, VM memory and load at start and end, other containers (counts and total usage), podman version, driver file hashes |
| `manifest.json` | binary sha256, source commit / tree / content hash, driver hashes, shape, `vpn_withdraw_label`, sha256 of every file |

`derived` holds: `rss_bytes_per_prefix` and `rss_bytes_per_path`
((P2 − P0) VmRSS), `cgroup_anon_bytes_per_prefix`, idle, loaded and
post-withdraw RSS, the load peak (VmHWM at P2), the run's cgroup peak, and
for load, initial dump, route refresh and withdraw: wall time, DUT CPU,
CPU µs per prefix and per path, `receiver_bound`, and the phase transient.

## Lock statistics

A `--features shard-lock-stats` binary logs `shard-lock-stats enabled` once.
After that it logs cumulative per-(call site, shard) lines once a second,
for every series with a new acquisition (`n`) or a newly completed hold
(`held`). A hold that is still in progress at one report is logged at the
next report after its guard drops. With such a binary, the driver counts DUT
log lines at every snapshot, after waiting 1.5 s so the reporter has
flushed. It writes per-phase differences to `lock-stats.json`.

- A hold that started in an earlier phase shows up as `held` with `n` 0.
- A hold max that grew inside a phase is exact. Otherwise it is bounded by
  the highest histogram bucket that grew.
- **Cost.** Each acquisition reads the clock three times. In the static
  `aarch64-unknown-linux-musl` binary `Instant::now()` is a
  `clock_gettime` syscall (about 170 ns; static musl does not use the
  vDSO), so the feature adds about 0.7 µs per acquisition, against about
  5 ns for a bare mutex. Inserts and withdraws take one shard lock per
  prefix: measured on the lab VM, load CPU rises by about 35–55% and
  withdraw CPU by about 70–125%. CPU and RSS from these runs are not
  baseline numbers.
- **Trustworthy:** whole-table holds (initial dump, route refresh,
  GetTable), the hold max of a per-prefix site when it is a rehash pause,
  and waits of rehash size (ms). Each is one long acquisition, biased by
  less than 1 µs.
- **Not trustworthy as numbers:** per-prefix hold and wait distributions
  (mean, percentiles, µs-range wait maxima). The timer is 20–40% of each
  per-prefix hold, and the run is about 50% slower per prefix, which
  changes the interleaving.
- Holds are wall time and include time the holder was descheduled; on a
  shared VM, check the phase CPU against a default-binary control before
  trusting a hold max.

## Comparing runs

Memory (RSS, cgroup peak) is deterministic to about ±1–2% and can be
compared across sessions. CPU per prefix (±5–10%) and wall time (±4% or
worse on a shared host) cannot: compare a candidate against a control built
and run in the same session, interleaved (control, candidate, control,
candidate), with the same driver (its sha256 is in `env.json`).
