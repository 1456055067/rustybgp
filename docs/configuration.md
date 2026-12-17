# Configuration

## TCP source address

Set the source address for a neighbor's outgoing BGP connection using the
GoBGP-compatible transport setting:

```toml
[neighbors.transport.config]
  local-address = "11.22.33.44"
```

The address must be available locally. A bind failure keeps the peer retrying;
it does not fall back to another source. Incoming connections must target this
address, except when `bind-interface` is configured, matching GoBGP's behavior.
This setting does not change the global listener addresses.

IPv4, IPv6, and scoped IPv6 addresses such as `fe80::1%eth0` are supported.
Omitting the setting, using an empty string, or using a wildcard address
(`0.0.0.0` or `::`) allows automatic source selection. Peer groups can provide
the setting; an explicit neighbor setting takes precedence. The gRPC
`Transport.local_address` field has the same behavior, and changing it through
`UpdatePeer` restarts the session.

## Per-neighbor prefix limits

A prefix limit caps the number of prefixes of one address family that
rustybgpd accepts from one neighbor. When a neighbor that is at its limit
sends a new prefix, rustybgpd refuses it and closes the session with a Cease
NOTIFICATION, subcode 1 (Maximum Number of Prefixes Reached, RFC 4486).
Each prefix counts once. A prefix the neighbor sends again, or replaces, is
not counted again.

When Graceful Restart with the Notification (N) bit (RFC 8538) is
negotiated with the neighbor, this Cease is graceful: rustybgpd keeps the
neighbor's routes as stale until the restart time runs out or End-of-RIB
arrives. After a graceful restart the prefix count is not exact. This is a
known issue: a later withdraw can make rustybgpd refuse new prefixes and
close the session again, or a neighbor can get past its limit over
repeated reconnects.

The configuration file and the gRPC API set the limit in different ways:

- **Configuration file.** rustybgpd reads `max-prefixes` only for
  `ipv4-unicast` and `ipv6-unicast`, in the family's own section:

  ```toml
  [[neighbors.afi-safis]]
    [neighbors.afi-safis.config]
      afi-safi-name = "ipv4-unicast"
    [neighbors.afi-safis.ipv4-unicast.prefix-limit.config]
      max-prefixes = 1000
  ```

  Other families get no limit from the file. `neighbors.afi-safis.prefix-limit`
  (directly under the afi-safi, not under the family) is not read, nor is
  `shutdown-threshold-pct`. `max-prefixes = 0` is a limit of zero: every new
  prefix is refused, so the first prefix the neighbor sends closes the
  session. GoBGP treats 0 as no limit.
- **gRPC `AddPeer` and `UpdatePeer`.** Set `AfiSafi.prefix_limits.max_prefixes`
  for any family. The limit applies to the family in the AfiSafi's
  `config.family`. `PrefixLimit.family` is not read, and a warning is logged
  when it names another family. A limit in an AfiSafi without
  `config.family` is ignored, with a warning. `max_prefixes = 0`, or no
  `prefix_limits`, means no limit, as in GoBGP. `shutdown_threshold_pct` is
  accepted and ignored.

When you change a limit over gRPC:

- **`UpdatePeer` replaces all of a neighbor's limits**, as in GoBGP. A
  family whose limit is left out of the request loses its limit, including a
  limit read from the configuration file. Send the limits in every
  `UpdatePeer`. `ListPeer` does not report limits, so a client that reads a
  neighbor with `ListPeer`, changes it and sends it back with `UpdatePeer`
  clears them.
- **A changed limit takes effect from the next session.** A limit change
  alone does not reset the session, and a session that is up keeps the limit
  it started with. A hard reset (`ResetPeer` with `soft` false, or
  `gobgp neighbor <address> reset`) applies the new limit now. rustybgpd logs
  a warning for each family whose limit `UpdatePeer` changes. GoBGP applies a
  changed limit to the session that is up.

Some neighbors and paths are not limited:

- Dynamic neighbors (`dynamic-neighbors`) get no limit. A neighbor in a peer
  group does not get a limit from the group; set it on the neighbor.
- With Add-Path, a prefix counts once however many paths the neighbor sends
  for it. The limit does not bound the number of paths per prefix.

## RIB shards

rustybgpd splits its routing table (RIB) into shards. Each shard holds at
most 16,777,216 (2^24) destinations per address family. A destination is
one NLRI (for unicast, one prefix), however many neighbors or paths carry
it. The shard count is read once at startup and stays fixed until
rustybgpd is restarted.

### Setting the shard count

On the command line:

```bash
rustybgpd -f /etc/rustybgp/rustybgpd.toml --rib-shards 16
```

In the configuration file (TOML):

```toml
[global.config]
  as = 65001
  router-id = "192.0.2.1"
  rib-shards = 16
```

In the configuration file (YAML):

```yaml
global:
  config:
    as: 65001
    router-id: 192.0.2.1
    rib-shards: 16
```

rustybgpd takes the first of these that is set:

1. `--rib-shards <N>`
2. `global.config.rib-shards`
3. The default: one shard per CPU, at most 255. This is the CPU count in
   the `Hello, RustyBGPd (N cpus)!` startup line. A container CPU quota
   lowers it; for example, a container started with `--cpus=2` gets 2
   shards.

### Valid values and errors

The value must be from 1 to 255. `0` is not valid and does not mean
"automatic"; leave the key out to get the default. rustybgpd refuses to
start with an out-of-range value:

- **Flag.** The command-line parser prints this error and rustybgpd exits
  with status 2:

  ```text
  error: invalid value '0' for '--rib-shards <N>': 0 is not in 1..=255
  ```

- **Configuration file.** rustybgpd stops with a panic and exits with
  status 101, as it does for any other invalid configuration. The message
  is:

  ```text
  invalid configuration: InvalidConfiguration("global.config.rib-shards must be in 1..=255, got 256")
  ```

  A service manager that restarts rustybgpd on failure keeps restarting it
  until the file is fixed.

A valid `--rib-shards` does not rescue an invalid value in the file; the
file is still rejected. Whole numbers from 0 to 65535 get the message
above. Any other value, such as a negative number, 65536 or more, a string
or a fraction, fails earlier, when the file is parsed, with the parser's
own error.

### Startup log

After the `Hello` line, rustybgpd logs one info line with the shard count,
where it came from, and the resulting per-family limit:

```text
RIB shards: 16 (from --rib-shards, overrides config rib-shards 12), 4 cpus; per-family destination limit up to 268435456 (16 x 16777216 per shard)
```

The part in parentheses after the count is one of:

- `from --rib-shards`
- `from --rib-shards, overrides config rib-shards M`
- `from config rib-shards`
- `default: one per cpu, at most 255`

When `--rib-shards` or `rib-shards` sets fewer shards than the default
would, a warning follows. For `rib-shards = 1` on a 4-CPU host:

```text
RIB shards: explicit 1 from config rib-shards is below the default 4 (one per cpu, at most 255); per-family destination limit lowered to 16777216 (1 x 16777216) from the default 67108864 (4 x 16777216); whole-shard walks (ROUTE-REFRESH, initial dump to a new peer) hold a single lock for 1/1 of the table, which can delay keepalives; recommend rib-shards >= 4 for large tables
```

The warning names `--rib-shards` when the value came from the flag. It is
not logged for the default, or for an explicit value at or above the
default.

### On reload

The shard count is never changed by SIGHUP. If `rib-shards` in the file
changed, rustybgpd keeps the running count, applies the rest of the file as
usual (see [Reloading the configuration file](#reloading-the-configuration-file)),
and logs:

```text
global.config.rib-shards is changed (8 -> 12); it is not applied until restart; running with 8 RIB shards (from config rib-shards)
```

- A missing key is shown as `unset`, for example `(unset -> 12)`.
- When the running count came from the flag, the line ends with
  `(from --rib-shards, which overrides the config file)`. When it is the
  default, it ends with `(default: one per cpu, at most 255)`.
- The warning is logged again at every SIGHUP until the file matches the
  running value. A reload back to the running value logs nothing.
- The generic `global is changed; it is not applied until restart` line
  is logged only if another `global` setting changed as well.
- A file with an out-of-range value is not reloaded at all, and nothing
  changes:

  ```text
  failed to read config file /etc/rustybgp/rustybgpd.toml: invalid configuration: global.config.rib-shards must be in 1..=255, got 0
  ```

### Per-family limit

Each address family can hold **up to** N × 16,777,216 destinations, where N
is the shard count. The limit applies to each shard separately. rustybgpd
spreads a family's destinations evenly over the shards (see
[Shard placement](#shard-placement)), so the first shard fills when the
family holds about 99.9% of N × 16,777,216. For example, 4 shards give up
to 67,108,864 destinations per family. 120 million destinations in one
family need at least 8 shards (up to 134,217,728). For reasons to use more
shards than the limit needs, see
[Choosing a shard count](#choosing-a-shard-count).

When a shard is full for a family, a route for a **new** prefix that maps to
that shard is refused. Routes for prefixes that are already in the RIB are
still accepted. For a refused route:

- Nothing is stored or advertised to neighbors. The session stays up and
  no NOTIFICATION is sent. BMP stations connected at that moment still see
  the route in pre- and post-policy Adj-RIB-In.
- An error starting with `RIB full: shard` is logged, at the 1st, 2nd, 4th,
  8th and later powers of two of the refusals in that shard and family.
- The route is not retried when space frees up. It comes back only when the
  neighbor sends it again, for example after a hard reset of that neighbor
  (`gobgp neighbor <address> reset`).

### Choosing a shard count

- **More shards than CPUs** is allowed, and is how a small host gets a
  higher limit. A shard is a lock, not a thread: more shards add no threads
  and no best-path parallelism. Empty shards cost little memory (about
  0.1 MB for 255). Each neighbor costs about 0.3 KB per shard (about 75 MB
  at 255 shards and 1000 neighbors).
- **For large tables, use at least as many shards as CPUs.** Shard locks are
  taken by the worker threads that run BGP sessions. A walk over a whole
  shard, such as answering a ROUTE-REFRESH or sending the initial table to a
  new neighbor, holds one lock for 1/N of the table. With few shards, that
  blocks every session that needs the same shard, and the worker thread it
  runs on. KEEPALIVEs can then be late enough for neighbors' hold timers to
  expire. A small N also lengthens the pause while a shard's hash table
  grows, and each doubling of the table about doubles the pause. A shard's
  table doubles from 2^19 to 2^20 buckets when it grows past 458,752
  destinations. In a table benchmark on Linux that resize took about
  50–63 ms for one shard, and about 45–93 ms for the slowest of 6 shards
  (up to about 108 ms in a cold first run); no daemon measurement has
  reached that shard size yet (see
  [RIB memory and CPU baseline](scale-baseline.md)). rustybgpd logs the
  warning above when an explicit value is below the default.
- **A higher limit is not a memory guard.** The shard limit was never meant
  to bound memory. Above it, memory is bounded only by per-neighbor prefix
  limits and the host's RAM. Not every neighbor and family can have one: the
  configuration file sets limits only for `ipv4-unicast` and `ipv6-unicast`,
  the gRPC API for any family, and dynamic neighbors get none. See
  [Per-neighbor prefix limits](#per-neighbor-prefix-limits). Set a limit on
  every external session where you can. For measured memory per prefix and
  per path, and the extra memory that a route refresh or a new neighbor
  needs, see [RIB memory and CPU baseline](scale-baseline.md).
- **Do not choose N to save memory.** The memory for the destination index
  depends on the number of prefixes per shard. Each shard's hash table
  doubles in size when it is 7/8 full, so for a given table size some
  values of N use up to about twice the index memory of others. With 1
  million IPv4 prefixes in a benchmark, N = 2, 4 or 8 used about 420 MB and
  N = 3, 6 or 12 about 315 MB. At 1.5 million prefixes the order was the
  other way round. When the number of destinations per shard is close to
  a doubling point, some shards may have doubled and others not, and which
  ones can differ between restarts.
- **Any N spreads prefixes evenly.** No shard count is better than another
  for spread, and N does not need to be a power of two. See
  [Shard placement](#shard-placement).

### Shard placement

rustybgpd chooses the shard of a destination with a keyed hash of its NLRI
(SipHash-1-3, from the Rust standard library). The key is a random value
that rustybgpd takes from the operating system once at startup. It is not
logged, not shown over gRPC, BMP or MRT, and cannot be configured. A
destination stays in the same shard until rustybgpd is restarted.

- **Destinations spread evenly for any shard count**, including sets of
  similar prefixes: consecutive IPv4 and IPv6 prefixes, IPv4 /32s that
  differ only in the last octet, VPN routes whose route distinguishers
  differ in one byte, and runs of EVPN MAC routes. Older rustybgpd builds
  used an unkeyed hash, which spread some of these sets over only a few
  shards at some values of N (for example 3, 5, 15, 51, 85 and 255). The
  advice to prefer a power of two for N no longer applies.
- **A neighbor cannot choose prefixes in advance that land in one shard.**
  Without the key, which prefixes share a shard cannot be worked out
  offline. It can be learned afterwards, until the next restart: MRT table
  dumps, BMP initial dumps and gRPC `ListPath` output list destinations
  shard by shard, so a reader of that output can tell which prefixes share
  a shard. Even then, to make a shard refuse new prefixes, a neighbor has
  to keep enough destinations of one family in that shard to fill it: up to
  16,777,216, less what the shard already holds. The bound that matters is
  still the per-neighbor prefix limit. A neighbor or family without one has
  no per-neighbor bound; see
  [Per-neighbor prefix limits](#per-neighbor-prefix-limits).
- **The hash tables inside each shard, and the others that neighbors can
  fill, are keyed too.** Each shard's destination table is a hash table
  with its own random key (SipHash-1-3), which rustybgpd derives from the
  operating system's random number generator when it creates the table.
  So is every other hash table keyed by prefixes, path attributes or next
  hops that neighbors or gRPC clients send, or by the addresses of dynamic
  neighbors. These include the tables
  that group each neighbor's outgoing routes by attributes and next hop,
  the BMP initial-dump table, the adj-out listing index, the set of
  unreachable next hops, and the tables keyed by peer address (the
  neighbor list, per-peer route counts and BMP Peer Up tracking). Each
  table has a different key from the others and from the shard-placement
  key. A neighbor or gRPC client therefore cannot pick prefixes, attributes
  or addresses that collide in these tables, even after reading `ListPath`,
  MRT or BMP output. Older builds used an unkeyed hash (FNV) for these
  tables. In a benchmark of the destination table, 65,536 crafted IPv6
  prefixes made each insert about 40 times slower than random prefixes,
  and the slowest single insert took about 140 ms, time that rustybgpd
  spends holding the shard lock. With keyed tables, the same prefixes cost
  about the same as random ones.
- **Keying does not limit volume.** It makes each insert cost about the
  same whatever prefixes a neighbor sends; it does not limit how many it
  can send. The per-neighbor prefix limit is still that bound. It can be
  set in the configuration file (IPv4 and IPv6 unicast) and over gRPC
  `AddPeer` and `UpdatePeer` (any family). Dynamic neighbors get no limit,
  and an `UpdatePeer` that leaves out a family's limit removes it; see
  [Per-neighbor prefix limits](#per-neighbor-prefix-limits). gRPC
  `AddPath` has no limit either.
- **Output order can differ between restarts, sessions and sends.**
  Because shard placement and the table keys change at each restart, the
  order can differ from one restart to the next in:
  - `ListPath` output, such as `gobgp global rib` (rustybgpd does not sort
    it; the `sort_type` field of the request is ignored);
  - MRT table dumps: the order of the RIB entries, and so which sequence
    number each prefix gets, and the order of the peers in the
    `PEER_INDEX_TABLE`, and so the peer index numbers in the RIB entries;
  - BMP: the order of the Peer Up messages for different neighbors when a
    BMP session starts, and of the per-neighbor initial dumps that follow
    them, and the order of the Loc-RIB Route Monitoring messages;
  - the prefixes within and across the UPDATE messages sent to neighbors.

  Some orders can also differ without a restart:
  - the order of a neighbor's Route Monitoring messages in a BMP initial
    dump can differ from one BMP session to the next;
  - the order of the UPDATE messages for different attribute sets, and of
    the withdrawn prefixes in an UPDATE, can differ each time rustybgpd
    sends a batch of updates to a neighbor. A batch carries the same routes
    and withdrawals as before, and End-of-RIB, when it is due, still comes
    last. Because large UPDATE messages are split to fit the maximum
    message size, which prefixes share an UPDATE on the wire, and how many
    UPDATE messages a batch needs, can also change from one batch to the
    next.

  The shard number in a `RIB full: shard` log line for a given prefix, and
  which prefixes a full shard refuses, can also differ. The routes, their
  attributes and the best paths do not change. Sort the output before you
  compare it, and match MRT RIB entries to peers by the peer's address,
  not by its peer index number.
- **`ListPeer` output is sorted by neighbor address.** rustybgpd lists
  neighbors (for example in `gobgp neighbor -j`) in ascending address
  order: every IPv4 neighbor before every IPv6 neighbor, each in numeric
  order. An IPv4-mapped IPv6 address such as `::ffff:192.0.2.1` sorts as an
  IPv6 address, by its numeric value (for example, before `2001:db8::1`).
  The order is the same on every call and after a restart. Older builds
  listed neighbors in hash-table order.

### GoBGP compatibility

`rib-shards` is a RustyBGP extension. A GoBGP configuration file, which does
not have the key, is read exactly as before.

A file that sets `rib-shards` cannot be loaded by other daemons:

- **gobgpd** rejects it. gobgpd 4.6.0 exits with status 1 and an error that
  ends with `'global.config' has invalid keys: rib-shards`, for both TOML
  and YAML.
- **An older rustybgpd** rejects it as an unknown field and does not start.
  An older rustybgpd does not know the `--rib-shards` flag either.

If you share one file between gobgpd and rustybgpd, use `--rib-shards`
instead of the key. Before you roll back to an older rustybgpd, remove the
key from the file and the flag from the command line.

## Reloading the configuration file

Send SIGHUP to rustybgpd to reload the file given with `-f`. As in GoBGP,
rustybgpd compares the new file with the configuration that runs now, and
applies only the changes.

These changes are applied:

- `defined-sets`, `policy-definitions` and `global.apply-policy`
- added and removed `neighbors`. A removed neighbor gets a Cease
  NOTIFICATION (Peer De-configured).
- added and removed `peer-groups`
- added and removed `dynamic-neighbors`. Sessions of dynamic peers that are
  already up are not affected.

These changes are not applied until rustybgpd is restarted, and a warning
is logged for each of them:

- a changed neighbor or peer group (the same address or name with
  different settings)
- any change to unnumbered neighbors (`neighbor-interface`)
- `global.config.rib-shards`. It has its own warning, which names the
  running shard count; see [RIB shards: on reload](#on-reload).
- changes to the other sections, such as `global`, `bmp-servers` and
  `rpki-servers`

A per-neighbor export policy keeps its policy names and uses the new
definitions of those policies.

Routes already in the tables are not evaluated again with the new policies.
Run a soft reset to apply the new policies to them. GoBGP v4 runs a soft
reset in for every peer after a policy change. rustybgpd does not, as
proposed for GoBGP v5 (osrg/gobgp#3851).

If the file cannot be read, nothing is changed and a warning is logged. If
one change fails, for example a neighbor that cannot be added or policies
that are not valid, a warning is logged and the other changes are still
applied. A neighbor, peer group or dynamic neighbor that could not be added
is tried again at the next reload. When the policies are not valid, the
old policies stay.

When rustybgpd is started without `-f`, SIGHUP is not handled and stops the
process.
