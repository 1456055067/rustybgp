// Copyright (C) 2019-2021 The RustyBGP Authors.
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
// implied. See the License for the specific language governing
// permissions and limitations under the License.

use arc_swap::{ArcSwap, ArcSwapOption};
use fnv::{FnvHashMap, FnvHashSet};
use std::hash::{BuildHasher, RandomState};
use std::net::IpAddr;
use std::sync::Arc;
use tokio::sync::mpsc;

use rustybgp_kernel as kernel;
use rustybgp_packet::{self as packet, Family, bgp};
use rustybgp_table as table;

use crate::event::ToPeerEvent;
use crate::lock_stats::ShardMutex;

/// A session's per-family prefix counters: `(max_prefixes, current_count)`
/// (RFC 4486 §4). The count is shared by every shard.
pub(crate) type PrefixCounters = FnvHashMap<Family, (u32, Arc<std::sync::atomic::AtomicU64>)>;

/// Opaque subscription handle returned by [`TableManager::subscribe`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct SubscriptionId(u64);

/// A pre-import-policy Adj-RIB-In update from one peer.
/// `attrs` is `None` for withdrawals.
pub(crate) struct AdjRibInChange {
    pub(crate) source: Arc<table::Source>,
    pub(crate) family: Family,
    pub(crate) addpath: bool,
    pub(crate) nlris: Vec<packet::PathNlri>,
    pub(crate) attrs: Option<Arc<packet::PathAttributes>>,
    pub(crate) nexthop: Option<bgp::Nexthop>,
    pub(crate) timestamp: u32,
}

#[derive(Clone)]
pub(crate) struct PeerUpData {
    pub(crate) peer_addr: IpAddr,
    pub(crate) peer_asn: u32,
    pub(crate) peer_id: u32,
    pub(crate) uptime: u64,
    pub(crate) local_addr: IpAddr,
    pub(crate) local_port: u16,
    pub(crate) remote_port: u16,
    pub(crate) sent_open: bgp::Message,
    pub(crate) received_open: bgp::Message,
}

#[derive(Clone)]
pub(crate) struct PeerDownData {
    pub(crate) peer_addr: IpAddr,
    pub(crate) peer_asn: u32,
    pub(crate) peer_id: u32,
    pub(crate) uptime: u64,
    pub(crate) reason: rustybgp_packet::bmp::PeerDownReason,
}

/// A Loc-RIB best-path change for BMP LOCAL monitoring (RFC 9069).
/// `attr` is `None` for withdrawals (best path removed).
#[derive(Clone)]
pub(crate) struct LocRibChange {
    pub(crate) family: Family,
    pub(crate) net: packet::Nlri,
    pub(crate) attr: Option<Arc<packet::PathAttributes>>,
    pub(crate) nexthop: Option<bgp::Nexthop>,
    pub(crate) timestamp: u32,
}

/// An Adj-RIB-Out update for one neighbor (RFC 8671).
/// `attrs` is `None` for withdrawals; `Some` for route announcements.
#[derive(Clone)]
pub(crate) struct AdjRibOutChange {
    /// The neighbor this Adj-RIB-Out entry belongs to.
    pub(crate) peer_addr: IpAddr,
    pub(crate) peer_asn: u32,
    pub(crate) peer_id: u32,
    pub(crate) family: Family,
    pub(crate) addpath: bool,
    pub(crate) nlri: packet::PathNlri,
    pub(crate) attrs: Option<Arc<packet::PathAttributes>>,
    pub(crate) nexthop: Option<bgp::Nexthop>,
    pub(crate) timestamp: u32,
}

/// EOR (End-of-RIB) marker received from a peer (RFC 4724 §2).
#[derive(Clone)]
pub(crate) struct EndOfRibData {
    pub(crate) source: Arc<table::Source>,
    pub(crate) family: Family,
}

pub(crate) enum BgpEvent {
    AdjRibIn(AdjRibInChange),
    AdjRibInPost(AdjRibInChange),
    AdjRibOutPre(AdjRibOutChange),
    AdjRibOutPost(AdjRibOutChange),
    PeerUp(PeerUpData),
    PeerDown(PeerDownData),
    /// Loc-RIB best-path change for BMP LOCAL monitoring (RFC 9069).
    LocRib(LocRibChange),
    /// EOR marker received from a peer.
    EndOfRib(EndOfRibData),
    /// Sentinel sent by `subscribe(true)` after all snapshot events have been queued.
    EndOfSnapshot,
}

pub(crate) struct Subscription {
    pub(crate) rx: mpsc::UnboundedReceiver<BgpEvent>,
    pub(crate) id: SubscriptionId,
}

pub(crate) type TableHandle = Arc<TableManager>;

type SharedVrfs = Arc<ArcSwap<FnvHashMap<String, table::Vrf>>>;

pub(crate) struct TableManager {
    pub(crate) shards: Vec<ShardMutex<TableShard>>,
    /// Lock order: a shard lock, then this one. Never take a shard lock
    /// while holding it: `insert_route` reads it under its shard lock, and a
    /// waiting writer blocks new readers, so the reverse order deadlocks.
    pub(crate) rpki: std::sync::RwLock<table::RpkiTable>,
    pub(crate) kernel_handle: ArcSwapOption<kernel::KernelHandle>,
    pub(crate) import_policy: ArcSwapOption<table::PolicyAssignment>,
    pub(crate) export_policy: ArcSwapOption<table::PolicyAssignment>,
    /// Set of nexthop addresses currently considered unreachable by NHT.
    /// Written only from the event loop (serialized); read lock-free from any shard.
    /// Keyed: neighbors choose the next hops, and `contains` runs under the
    /// shard lock on every insert. A clone keeps the original's key.
    nexthop_invalid: ArcSwap<table::KeyedHashSet<IpAddr>>,
    next_sub_id: std::sync::atomic::AtomicU64,
    subscribers: ArcSwap<Vec<(SubscriptionId, mpsc::UnboundedSender<BgpEvent>)>>,
    vrfs: SharedVrfs,
    next_label: std::sync::atomic::AtomicU32,
    /// Destinations each shard holds per family; kept here at build time so
    /// reading it takes no shard lock.
    max_destinations: u32,
    /// Key of the hash that `dealer` uses to pick a destination's shard.
    /// SipHash-1-3 keyed with 128 bits from the OS RNG, drawn once in
    /// `build` and never written again, so a destination stays in one shard
    /// for the life of this manager (one per process). A peer without the
    /// key cannot choose, offline, prefixes that all land in one shard
    /// (step 1 SEC-002). It can still learn placement online: MRT dumps,
    /// BMP initial dumps and gRPC ListPath list destinations grouped by
    /// shard, so a reader of that output can tell which prefixes share a
    /// shard. Filling one shard that way still means holding about 2^24
    /// destinations of one family in it; the bound on what one peer can
    /// hold is its `max-prefixes`.
    ///
    /// The in-shard destination maps are [`table::KeyedHashMap`]s with their
    /// own `RandomState` each, so each has a different key from this one and
    /// from each other, and the keys of one shard do not share low map-hash
    /// bits. The keys are distinct but related: std increments `k0` per
    /// instance from an OS-RNG draw per thread, which std accepts for HashDoS
    /// resistance. If true independence is ever needed, draw this key from
    /// its own OS-RNG read. Do not reuse this key for any map.
    /// Never log or expose this key, or `dealer` output paired with
    /// prefixes. The `RIB full: shard …` line of `note_table_full` is the
    /// exception: it names a shard only once that shard is already full.
    shard_key: RandomState,
}

/// Maps `hash` onto `0..n` with Lemire's multiply-shift: the high bits of
/// `hash` choose the shard, and the result is below `n` for any hash (for
/// `n >= 1`). The product of a `u64` and `n <= usize::MAX` fits in a `u128`.
fn shard_of(hash: u64, n: usize) -> usize {
    ((u128::from(hash) * n as u128) >> 64) as usize
}

impl TableManager {
    /// First available MPLS label (0-15 are reserved per RFC 3032).
    const LABEL_BASE: u32 = 16;

    pub(crate) fn new(num_shards: usize) -> Self {
        Self::build(num_shards, table::MAX_DESTINATIONS_PER_SHARD)
    }

    /// Like [`TableManager::new`], but each shard holds at most
    /// `max_destinations` destinations per family, so tests can reach
    /// [`table::InsertResult::TableFull`].
    #[cfg(test)]
    pub(crate) fn with_destination_limit(num_shards: usize, max_destinations: u32) -> Self {
        Self::build(num_shards, max_destinations)
    }

    fn build(num_shards: usize, max_destinations: u32) -> Self {
        let vrfs: SharedVrfs = Arc::new(ArcSwap::new(Arc::new(FnvHashMap::default())));
        TableManager {
            shards: (0..num_shards)
                .map(|i| {
                    ShardMutex::new(TableShard {
                        rtable: table::Table::with_destination_limit(i as u32, max_destinations),
                        peer_event_tx: table::KeyedHashMap::default(),
                        addpath: table::KeyedHashMap::default(),
                        vrfs: Arc::clone(&vrfs),
                        table_full_refused: FnvHashMap::default(),
                    })
                })
                .collect(),
            rpki: std::sync::RwLock::new(table::RpkiTable::new()),
            kernel_handle: ArcSwapOption::const_empty(),
            import_policy: ArcSwapOption::const_empty(),
            export_policy: ArcSwapOption::const_empty(),
            nexthop_invalid: ArcSwap::new(Arc::new(table::KeyedHashSet::default())),
            next_sub_id: std::sync::atomic::AtomicU64::new(0),
            subscribers: ArcSwap::new(Arc::new(Vec::new())),
            vrfs,
            next_label: std::sync::atomic::AtomicU32::new(Self::LABEL_BASE),
            max_destinations,
            // std draws the key from the OS RNG and panics if it cannot, before
            // any listener exists: it never falls back to a guessable key.
            shard_key: RandomState::new(),
        }
    }

    /// Number of RIB shards, fixed for the life of the process.
    pub(crate) fn num_shards(&self) -> usize {
        self.shards.len()
    }

    /// Destinations one shard holds per family before it refuses a new one
    /// with [`table::InsertResult::TableFull`].
    pub(crate) fn max_destinations_per_shard(&self) -> u32 {
        self.max_destinations
    }

    /// Upper bound on the destinations of one family across all shards:
    /// `num_shards() x max_destinations_per_shard()`. Each shard has its own
    /// limit, so the first shard refuses new destinations slightly before
    /// the total is reached: `dealer` spreads destinations evenly, and the
    /// first shard fills at about 99.9% of the total.
    pub(crate) fn destination_limit_per_family(&self) -> u64 {
        self.shards.len() as u64 * u64::from(self.max_destinations)
    }

    fn allocate_label(&self) -> packet::mpls::MplsLabel {
        packet::mpls::MplsLabel::new(
            self.next_label
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed),
        )
    }

    pub(crate) fn add_vrf(
        &self,
        name: String,
        rd: packet::rd::RouteDistinguisher,
        import_rt: std::collections::HashSet<[u8; 8]>,
        export_rt: Vec<[u8; 8]>,
        id: u32,
    ) -> Result<packet::mpls::MplsLabel, table::TableError> {
        let label = self.allocate_label();
        let mut already_exists = false;
        self.vrfs.rcu(|cur| {
            if cur.contains_key(&name) {
                already_exists = true;
                return Arc::clone(cur);
            }
            already_exists = false;
            let mut new_map = (**cur).clone();
            new_map.insert(
                name.clone(),
                table::Vrf {
                    name: name.clone(),
                    rd,
                    import_rt: import_rt.clone(),
                    export_rt: export_rt.clone(),
                    label,
                    id,
                },
            );
            Arc::new(new_map)
        });
        if already_exists {
            return Err(table::TableError::AlreadyExists(name));
        }
        if id > 0
            && let Some(handle) = self.kernel_handle.load_full().as_deref()
        {
            handle.create_vrf(&name, id);
        }
        Ok(label)
    }

    pub(crate) fn delete_vrf(&self, name: &str) -> Result<table::Vrf, table::TableError> {
        let mut removed: Option<table::Vrf> = None;
        self.vrfs.rcu(|cur| {
            let mut new_map = (**cur).clone();
            removed = new_map.remove(name);
            if removed.is_some() {
                Arc::new(new_map)
            } else {
                Arc::clone(cur)
            }
        });
        let vrf = removed.ok_or(table::TableError::NotFound)?;
        if vrf.id > 0
            && let Some(handle) = self.kernel_handle.load_full().as_deref()
        {
            handle.delete_vrf(name);
        }
        Ok(vrf)
    }

    pub(crate) fn list_vrfs(&self, name: Option<&str>) -> Vec<table::Vrf> {
        let vrfs = self.vrfs.load();
        match name {
            Some(n) => vrfs.get(n).cloned().into_iter().collect(),
            None => vrfs.values().cloned().collect(),
        }
    }

    /// Collect paths from the global VPN table that can be imported into `vrf`.
    /// Returns destinations with the VPN wrapper stripped (plain V4/V6 NLRI).
    pub(crate) fn collect_vrf_paths(
        &self,
        vrf_name: &str,
        family: Family,
        prefixes: Vec<table::PrefixFilter>,
        enable_filtered: bool,
    ) -> Option<Vec<table::DestinationEntry>> {
        let vpn_family = match family {
            Family::IPV4 => Family::IPV4_VPN,
            Family::IPV6 => Family::IPV6_VPN,
            _ => return None,
        };
        let vrf = self.vrfs.load().get(vrf_name)?.clone();
        let mut out = Vec::new();
        for shard in &self.shards {
            let t = shard.lock().unwrap();
            for mut dest in t.rtable.destinations(
                table::TableQuery::Global,
                vpn_family,
                prefixes.clone(),
                enable_filtered,
            ) {
                if dest.paths.iter().any(|p| vrf.can_import(&p.attr)) {
                    // ToLocal() equivalent: strip VPN envelope from NLRI,
                    // remove EXTENDED_COMMUNITY (export RTs) from each path.
                    let Some(local_nlri) = table::vpn_to_local_nlri(&dest.net) else {
                        continue;
                    };
                    dest.net = local_nlri;
                    for path in &mut dest.paths {
                        std::sync::Arc::make_mut(&mut path.attr)
                            .remove(packet::Attribute::EXTENDED_COMMUNITY);
                    }
                    out.push(dest);
                }
            }
        }
        Some(out)
    }

    /// The shard that holds the destination `nlri`. It takes the `Nlri`, not
    /// a `PathNlri`: hashing the path ID would split one destination over
    /// several shards.
    ///
    /// It must hash exactly what the shard's destination map treats as one
    /// destination (today the whole `Nlri`, labels and ESI included). If the
    /// RIB key ever drops labels or ESI (RFC 8277 §2.4, RFC 7432 §7), the
    /// hash here must drop them too, or a withdraw can go to another shard
    /// than its announce and leave the route in place.
    fn dealer(&self, nlri: &packet::Nlri) -> usize {
        shard_of(self.shard_key.hash_one(nlri), self.shards.len())
    }

    /// Insert a route into the appropriate shard and distribute changes to peers.
    /// Applies import policy and handles BMP/MRT notification internally.
    /// Returns `true` if the per-peer prefix limit (RFC 4486 §4) was exceeded.
    /// The caller must send a CEASE NOTIFICATION and close the session.
    ///
    /// A route refused because its shard is full for `family`
    /// ([`table::InsertResult::TableFull`]) is logged and dropped, and this
    /// returns `false`: the session stays up. The BMP Adj-RIB-In pre- and
    /// post-policy notifications above have already been sent for it; the
    /// matching withdraw is sent when the peer withdraws the route.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn insert_route(
        &self,
        source: Arc<table::Source>,
        family: Family,
        net: packet::PathNlri,
        nexthop: Option<bgp::Nexthop>,
        attr: Arc<packet::PathAttributes>,
        prefix_limit: Option<(u32, Arc<std::sync::atomic::AtomicU64>)>,
        timestamp: u32,
    ) -> bool {
        let import_policy = self.import_policy.load_full();
        let kernel_handle = self.kernel_handle.load_full();
        let nht_set = self.nexthop_invalid.load();
        let idx = self.dealer(&net.nlri);
        let mut t = self.shards[idx].lock().unwrap();
        // Load subscribers inside the shard lock (ArcSwap load is lock-free).
        // This guarantees that subscribe_with()'s rcu() is visible before any
        // notify call for routes inserted after the snapshot phase completes.
        let subs = self.subscribers.load();
        t.notify_adj_rib_in(
            &subs,
            source.clone(),
            family,
            std::slice::from_ref(&net),
            Some(&attr),
            nexthop,
            timestamp,
        );
        let old_nh = t
            .rtable
            .lookup_nexthop(source.remote_addr, family, &net.nlri, net.path_id);
        let mut nh = nexthop;
        let original_attr = Arc::clone(&attr);
        let (filtered, post_policy_attr) =
            self.apply_import(import_policy.as_deref(), &source, &net.nlri, &attr, &mut nh);
        if filtered {
            t.notify_adj_rib_in_post(
                &subs,
                source.clone(),
                family,
                std::slice::from_ref(&net),
                None,
                None,
                timestamp,
            );
        } else {
            t.notify_adj_rib_in_post(
                &subs,
                source.clone(),
                family,
                std::slice::from_ref(&net),
                Some(&post_policy_attr),
                nh,
                timestamp,
            );
        }
        let nexthop_invalid_flag = nh.is_some_and(|n| nht_set.contains(&n.addr()));
        let pl = prefix_limit.as_ref().map(|(max, counter)| (*max, counter));
        match t.rtable.insert(
            source.clone(),
            family,
            net.nlri,
            net.path_id,
            nh,
            post_policy_attr,
            Some(original_attr),
            filtered,
            nexthop_invalid_flag,
            pl,
            timestamp,
        ) {
            table::InsertResult::PrefixLimitExceeded => return true,
            table::InsertResult::Changed(update) => {
                nht_register(kernel_handle.as_deref(), &source, nh, old_nh);
                t.distribute_update(update, kernel_handle.as_deref(), &subs);
            }
            table::InsertResult::NoChange => {
                nht_register(kernel_handle.as_deref(), &source, nh, old_nh);
            }
            // Nothing was stored: no nexthop to track and nothing to
            // distribute. RFC 4486 Cease subcode 8 (Out of Resources) is not
            // sent: the limit is per shard, not caused by this peer, and a
            // reset would only make the peer resend the same table.
            // TODO(rfc): RFC 4271 §9 / RFC 7313: a refused route is not
            // retried once the shard has room; send ROUTE-REFRESH to peers
            // with refusals when space frees (RFC-001 follow-up).
            table::InsertResult::TableFull(net) => {
                t.note_table_full(family, &source, &net);
            }
        }
        false
    }

    /// Remove a route from the appropriate shard and distribute changes to peers.
    pub(crate) fn remove_route(
        &self,
        source: Arc<table::Source>,
        family: Family,
        net: packet::PathNlri,
        prefix_counter: Option<Arc<std::sync::atomic::AtomicU64>>,
        timestamp: u32,
    ) {
        let kernel_handle = self.kernel_handle.load_full();
        let idx = self.dealer(&net.nlri);
        let mut t = self.shards[idx].lock().unwrap();
        let subs = self.subscribers.load();
        t.notify_adj_rib_in(
            &subs,
            source.clone(),
            family,
            std::slice::from_ref(&net),
            None,
            None,
            timestamp,
        );
        t.notify_adj_rib_in_post(
            &subs,
            source.clone(),
            family,
            std::slice::from_ref(&net),
            None,
            None,
            timestamp,
        );
        let counter_ref = prefix_counter.as_ref();
        let (change, old_nh) =
            t.rtable
                .remove(source.clone(), family, net.nlri, net.path_id, counter_ref);
        if let Some(update) = change {
            t.distribute_update(update, kernel_handle.as_deref(), &subs);
        }
        if let Some(nh) = old_nh
            && !source.is_kernel()
            && !source.is_local()
            && let Some(handle) = kernel_handle.as_deref()
        {
            handle.unregister_nexthop(nh.addr());
        }
    }

    /// Re-applies the current import policy to all non-stale paths from `peer`
    /// across every shard and distributes any routing changes to peers.
    pub(crate) fn soft_reset_in(&self, peer: IpAddr) {
        let import_policy = self.import_policy.load_full();
        let kernel_handle = self.kernel_handle.load_full();
        let nht_set = self.nexthop_invalid.load_full();
        let subs = self.subscribers.load();
        for shard in &self.shards {
            let mut t = shard.lock().unwrap();
            // Under the shard lock (lock order: see `rpki`).
            let rpki = import_policy
                .as_deref()
                .filter(|p| p.needs_rpki)
                .map(|_| self.rpki.read().unwrap());
            t.soft_reset_in(
                &subs,
                peer,
                import_policy.as_deref(),
                rpki.as_deref(),
                kernel_handle.as_deref(),
                &nht_set,
            );
        }
    }

    /// Triggers a soft reset OUT for `peer`: re-advertises all current best
    /// paths to that peer.  Sends a [`ToPeerEvent::SoftResetOut`] on the
    /// peer's event channel; the peer session handles it by calling
    /// `do_route_refresh` for each negotiated family.
    ///
    /// If the peer's session is not Established (e.g., peer is in GR helper
    /// mode and the session is down), the peer session's `do_route_refresh`
    /// exits early, making this a safe no-op.
    pub(crate) fn soft_reset_out(&self, peer: IpAddr) {
        // All shards register the same sender for each peer; shard 0 suffices
        // for the lookup.
        let tx = self.shards[0]
            .lock()
            .unwrap()
            .peer_event_tx
            .get(&peer)
            .cloned();
        if let Some(tx) = tx {
            let _ = tx.send(ToPeerEvent::SoftResetOut);
        }
    }

    /// Notify `peer` to export all current best paths for the given families.
    /// Used by the RTC EOR timer to deliver VPN routes whose advertisement was
    /// suspended while waiting for the peer's RT interests (RFC 4684 s6).
    pub(crate) fn trigger_rtc_export(&self, peer: IpAddr, families: Vec<Family>) {
        let tx = self.shards[0]
            .lock()
            .unwrap()
            .peer_event_tx
            .get(&peer)
            .cloned();
        if let Some(tx) = tx {
            let _ = tx.send(ToPeerEvent::RouteRefreshFamilies(families));
        }
    }

    /// Removes every path of `addr` in `families`, stale or not. RFC 9494
    /// §4.2: a family whose LLGR stale timer expired while the peer was
    /// synchronizing, when the session resets before it completed. A
    /// session's own teardown uses `unregister_peer`, and the GR / LLGR
    /// removals the stale-only ones (RFC-006).
    pub(crate) fn drop_families(&self, addr: IpAddr, families: &[Family]) {
        let kernel_handle = self.kernel_handle.load_full();
        let subs = self.subscribers.load();
        for shard in &self.shards {
            let mut t = shard.lock().unwrap();
            for &family in families {
                t.disconnected(addr, family, kernel_handle.as_deref(), &subs);
            }
        }
    }

    /// Remove the GR stale paths of `addr` in `families` (RFC 4724 §4.2:
    /// End-of-RIB, or a family not renegotiated on reconnect).
    ///
    /// `counters` are the prefix counters of the session that triggered the
    /// removal; each freed prefix is decremented (RFC 4486 §4). `None` when
    /// no session holds a counter (timer tasks).
    pub(crate) fn drop_stale_families(
        &self,
        addr: IpAddr,
        families: &[Family],
        counters: Option<&PrefixCounters>,
    ) {
        let kernel_handle = self.kernel_handle.load_full();
        let subs = self.subscribers.load();
        for shard in &self.shards {
            let mut t = shard.lock().unwrap();
            for &family in families {
                let counter = counters.and_then(|c| c.get(&family)).map(|(_, c)| c);
                t.drop_stale(addr, family, counter, kernel_handle.as_deref(), &subs);
            }
        }
    }

    /// Removes the GR stale paths of `addr` in `families` that are not LLGR
    /// stale, except those of the Sources in `exclude` (RFC 4724 §4.2 /
    /// RFC 8538 §4.1: a consecutive restart without the N-bit, where
    /// `exclude` is the ending session's Sources, or the stale timer).
    /// `counters` as for [`Self::drop_stale_families`]. Returns the number
    /// of removed paths.
    pub(crate) fn drop_gr_only_stale_families(
        &self,
        addr: IpAddr,
        families: &[Family],
        exclude: &[Arc<table::Source>],
        counters: Option<&PrefixCounters>,
    ) -> usize {
        let kernel_handle = self.kernel_handle.load_full();
        let subs = self.subscribers.load();
        let mut removed = 0usize;
        for shard in &self.shards {
            let mut t = shard.lock().unwrap();
            for &family in families {
                let counter = counters.and_then(|c| c.get(&family)).map(|(_, c)| c);
                removed = removed.saturating_add(t.drop_gr_only_stale(
                    addr,
                    family,
                    exclude,
                    counter,
                    kernel_handle.as_deref(),
                    &subs,
                ));
            }
        }
        removed
    }

    /// Begin the LLGR stale period for `addr`.
    ///
    /// Marks the retained Sources as LLGR stale and removes their routes
    /// that carry the NO_LLGR community (RFC 9494 §4.2 MUST).  Remaining
    /// routes are kept; the LLGR_STALE community is added at export time.
    ///
    /// RFC 9494 §4.2 (SEC-C02): the retained Sources are those already GR
    /// stale and `ending`, the Sources of the session whose end starts the
    /// period (empty at a timer's expiry). A path of any other Source of
    /// the address, such as a live session's, is left as it is.
    ///
    /// Call this when `GrOutput::StartLlgrTimers` or `MarkLlgrStale` is
    /// received from the state machine, i.e. when the GR restart timer
    /// expires or on a session drop with LLGR.
    pub(crate) fn mark_llgr_stale(
        &self,
        addr: IpAddr,
        families: &[Family],
        ending: &[Arc<table::Source>],
    ) {
        let kernel_handle = self.kernel_handle.load_full();
        let subs = self.subscribers.load();
        for shard in &self.shards {
            let mut t = shard.lock().unwrap();
            for &family in families {
                t.mark_llgr_stale(addr, family, ending, kernel_handle.as_deref(), &subs);
            }
        }
    }

    /// Remove LLGR stale routes for `addr` in the given families.
    ///
    /// Called when the per-family LLGR stale timer expires
    /// (`GrOutput::DeleteLlgrStaleRoutes`) or when EOR is received after a
    /// reconnect from the LLGR stale period.
    ///
    /// `counters` as for [`Self::drop_stale_families`] (RFC 9494 §4.2).
    pub(crate) fn drop_llgr_stale_families(
        &self,
        addr: IpAddr,
        families: &[Family],
        counters: Option<&PrefixCounters>,
    ) {
        let kernel_handle = self.kernel_handle.load_full();
        let subs = self.subscribers.load();
        for shard in &self.shards {
            let mut t = shard.lock().unwrap();
            for &family in families {
                let counter = counters.and_then(|c| c.get(&family)).map(|(_, c)| c);
                t.drop_llgr_stale(addr, family, counter, kernel_handle.as_deref(), &subs);
            }
        }
    }

    pub(crate) fn end_deferral_families(&self, families: &[Family]) {
        let kernel_handle = self.kernel_handle.load_full();
        let subs = self.subscribers.load();
        for shard in &self.shards {
            let mut t = shard.lock().unwrap();
            for &family in families {
                t.end_deferral(family, kernel_handle.as_deref(), &subs);
            }
        }
    }

    pub(crate) fn start_deferral_families(&self, families: &[Family]) {
        for shard in &self.shards {
            let mut t = shard.lock().unwrap();
            for &family in families {
                t.rtable.start_deferral(family);
            }
        }
    }

    pub(crate) fn rpki_insert(&self, roas: Vec<(packet::IpNet, Arc<table::Roa>)>) {
        let mut rpki = self.rpki.write().unwrap();
        for (net, roa) in roas {
            rpki.insert(net, roa);
        }
    }

    pub(crate) fn rpki_withdraw(&self, roas: Vec<(packet::IpNet, Arc<table::Roa>)>) {
        let mut rpki = self.rpki.write().unwrap();
        for (net, roa) in roas {
            rpki.remove(net, &roa);
        }
    }

    pub(crate) fn rpki_reset(
        &self,
        addr: Arc<IpAddr>,
        roas: Vec<(packet::IpNet, Arc<table::Roa>)>,
    ) {
        let mut rpki = self.rpki.write().unwrap();
        rpki.drop_source(addr);
        for (net, roa) in roas {
            rpki.insert(net, roa);
        }
    }

    pub(crate) fn rpki_drop_all(&self, addr: Arc<IpAddr>) {
        self.rpki.write().unwrap().drop_source(addr);
    }

    pub(crate) fn set_selection_options(&self, opts: table::SelectionOptions) {
        for shard in &self.shards {
            shard.lock().unwrap().rtable.set_selection_options(opts);
        }
    }

    pub(crate) fn selection_options(&self) -> table::SelectionOptions {
        self.shards[0].lock().unwrap().rtable.selection_options()
    }

    pub(crate) fn table_state(&self, family: Family) -> table::TableState {
        let mut state = table::TableState::default();
        for shard in &self.shards {
            state += shard.lock().unwrap().rtable.state(family);
        }
        state
    }

    pub(crate) fn collect_loc_rib_paths(&self, family: Family) -> Vec<table::NlriChange> {
        let mut out = Vec::new();
        for shard in &self.shards {
            out.extend(shard.lock().unwrap().rtable.collect_loc_rib_paths(&family));
        }
        out
    }

    pub(crate) fn collect_loc_rib_paths_limited(
        &self,
        family: Family,
        max_paths: usize,
    ) -> Vec<table::NlriChange> {
        let mut out = Vec::new();
        for shard in &self.shards {
            out.extend(
                shard
                    .lock()
                    .unwrap()
                    .rtable
                    .collect_loc_rib_paths_limited(&family, max_paths),
            );
        }
        out
    }

    /// Enumerate all active RIB families across all shards (deduplicated).
    pub(crate) fn all_families(&self) -> Vec<Family> {
        let mut seen = FnvHashSet::default();
        for shard in &self.shards {
            for f in shard.lock().unwrap().rtable.families() {
                seen.insert(f);
            }
        }
        seen.into_iter().collect()
    }

    /// Collect all adj-in RTC paths for `peer` across all shards (stale and fresh).
    /// Always includes stale paths so that RtcFilter::from_paths can distinguish
    /// GR-reconnect state (stale present) from normal Active state (no stale).
    pub(crate) fn collect_rtc_paths(&self, peer: std::net::IpAddr) -> Vec<table::SoftResetPath> {
        let mut out = Vec::new();
        for shard in &self.shards {
            out.extend(shard.lock().unwrap().rtable.collect_adj_in_paths(
                peer,
                Some(Family::RTC),
                true,
            ));
        }
        out
    }

    pub(crate) fn collect_roa(&self, family: Family) -> Vec<(packet::IpNet, table::Roa)> {
        self.rpki
            .read()
            .unwrap()
            .iter(family)
            .map(|(net, roa)| (net, roa.clone()))
            .collect()
    }

    pub(crate) fn rpki_state(&self, addr: &IpAddr) -> table::RpkiTableState {
        self.rpki.read().unwrap().state(addr)
    }

    pub(crate) fn apply_import(
        &self,
        policy: Option<&table::PolicyAssignment>,
        source: &Arc<table::Source>,
        net: &packet::Nlri,
        attrs: &Arc<packet::PathAttributes>,
        nexthop: &mut Option<packet::bgp::Nexthop>,
    ) -> (bool, Arc<packet::PathAttributes>) {
        let Some(policy) = policy else {
            return (false, Arc::clone(attrs));
        };
        let rpki = policy.needs_rpki.then(|| self.rpki.read().unwrap());
        table::apply_import(policy, rpki.as_deref(), source, net, attrs, nexthop)
    }

    /// The distinct prefixes of `addr` in `family` held by the RIB, summed
    /// over the shards (`PrefixStats::received`). This includes GR / LLGR
    /// stale paths from an earlier session; it seeds a new session's prefix
    /// counter (RFC 4486 §4). One lock per shard, no allocation.
    pub(crate) fn prefix_count(&self, addr: IpAddr, family: Family) -> u64 {
        self.shards.iter().fold(0u64, |sum, shard| {
            let t = shard.lock().unwrap();
            let n = t
                .rtable
                .peer_stats(&addr)
                .and_then(|mut it| it.find(|(f, _)| *f == family))
                .map_or(0, |(_, s)| s.received);
            sum.saturating_add(n)
        })
    }

    /// Prefix counts per family for each of `addrs`, summed over the shards.
    /// Keyed: `addrs` comes from `Global.peers`, so a dynamic neighbor
    /// chooses the keys, and the map grows under each shard lock. The inner
    /// map is keyed by negotiated `Family` and stays FNV.
    pub(crate) fn collect_peer_stats(
        &self,
        addrs: &[IpAddr],
    ) -> table::KeyedHashMap<IpAddr, FnvHashMap<Family, table::PrefixStats>> {
        let mut map: table::KeyedHashMap<IpAddr, FnvHashMap<Family, table::PrefixStats>> =
            table::KeyedHashMap::default();
        for shard in &self.shards {
            let t = shard.lock().unwrap();
            for addr in addrs {
                if let Some(iter) = t.rtable.peer_stats(addr) {
                    let entry = map.entry(*addr).or_default();
                    for (f, s) in iter {
                        let stats = entry.entry(f).or_default();
                        stats.received += s.received;
                        stats.accepted += s.accepted;
                    }
                }
            }
        }
        map
    }

    pub(crate) fn collect_paths(
        &self,
        query: table::TableQuery,
        family: Family,
        prefixes: Vec<table::PrefixFilter>,
        enable_filtered: bool,
    ) -> Vec<table::DestinationEntry> {
        // Phase 1: collect from each shard (validation: None); shard lock released after each.
        let mut out = Vec::new();
        for shard in &self.shards {
            let t = shard.lock().unwrap();
            out.extend(
                t.rtable
                    .destinations(query, family, prefixes.clone(), enable_filtered),
            );
        }
        // Phase 2: apply RPKI validation without holding any shard lock.
        let rpki = self.rpki.read().unwrap();
        for dest in &mut out {
            for path in &mut dest.paths {
                path.validation = rpki.validate(&path.source, &dest.net, &path.attr);
            }
        }
        out
    }

    /// Subscribe to BGP events.
    ///
    /// When `want_snapshot` is `true`, snapshot events for all current Adj-RIB-In
    /// routes are queued into the channel before this function returns, followed by
    /// a `BgpEvent::EndOfSnapshot` sentinel.  Live events (and any concurrent
    /// inserts that race with the snapshot) are delivered after the sentinel.
    ///
    /// When `want_snapshot` is `false`, only live events are delivered.
    pub(crate) fn subscribe(&self, want_snapshot: bool) -> Subscription {
        let id = SubscriptionId(
            self.next_sub_id
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed),
        );
        let (tx, rx) = mpsc::unbounded_channel();
        // Register before snapshotting shards so that any insert_route() that takes
        // a shard lock after us will load the updated list and notify this subscriber.
        self.subscribers.rcu(|cur| {
            let mut v = (**cur).clone();
            v.push((id, tx.clone()));
            Arc::new(v)
        });
        if want_snapshot {
            // Snapshot each shard while holding the lock.  Any insert_route() on a
            // shard that has not yet been snapshotted either:
            //   (a) acquired the lock before us -> its route appears in the snapshot, or
            //   (b) acquires the lock after us  -> loads subscribers inside the lock and
            //       finds our tx (rcu already completed), so the live event is delivered.
            // Concurrent inserts in case (b) may arrive in the channel interleaved with
            // snapshot events; callers must drain until EndOfSnapshot and accumulate all
            // AdjRibIn events to obtain the net state at subscription time.
            for shard in &self.shards {
                let t = shard.lock().unwrap();
                for f in t.rtable.families().collect::<Vec<_>>() {
                    for reach in t.rtable.iter_reach(f) {
                        let addpath = t.has_addpath(&reach.source.remote_addr, &f);
                        let _ = tx.send(BgpEvent::AdjRibIn(AdjRibInChange {
                            source: reach.source,
                            family: f,
                            addpath,
                            nlris: vec![reach.net],
                            attrs: Some(reach.attr),
                            nexthop: reach.nexthop,
                            timestamp: reach.timestamp,
                        }));
                    }
                    for reach in t.rtable.iter_reach_post(f) {
                        let addpath = t.has_addpath(&reach.source.remote_addr, &f);
                        let _ = tx.send(BgpEvent::AdjRibInPost(AdjRibInChange {
                            source: reach.source,
                            family: f,
                            addpath,
                            nlris: vec![reach.net],
                            attrs: Some(reach.attr),
                            nexthop: reach.nexthop,
                            timestamp: reach.timestamp,
                        }));
                    }
                }
            }
            let _ = tx.send(BgpEvent::EndOfSnapshot);
        }
        Subscription { rx, id }
    }

    pub(crate) fn unsubscribe(&self, id: SubscriptionId) {
        self.subscribers
            .rcu(|cur| Arc::new(cur.iter().filter(|(i, _)| *i != id).cloned().collect()));
    }

    pub(crate) fn peer_up(&self, data: PeerUpData) {
        for (_, tx) in self.subscribers.load().iter() {
            let _ = tx.send(BgpEvent::PeerUp(data.clone()));
        }
    }

    pub(crate) fn peer_down(&self, data: PeerDownData) {
        for (_, tx) in self.subscribers.load().iter() {
            let _ = tx.send(BgpEvent::PeerDown(data.clone()));
        }
    }

    pub(crate) fn notify_eor(&self, source: Arc<table::Source>, family: Family) {
        let data = EndOfRibData { source, family };
        for (_, tx) in self.subscribers.load().iter() {
            let _ = tx.send(BgpEvent::EndOfRib(data.clone()));
        }
    }

    /// Collect the current set of BMP/MRT subscriber senders.
    ///
    /// Returns an empty Vec when no subscribers are registered, letting callers
    /// skip Adj-RIB-Out notification cheaply in the common (no-BMP) case.
    pub(crate) fn bmp_senders(&self) -> Vec<mpsc::UnboundedSender<BgpEvent>> {
        self.subscribers
            .load()
            .iter()
            .map(|(_, tx)| tx.clone())
            .collect()
    }

    /// Register a peer's event channel with every shard atomically.
    ///
    /// For each shard, while the lock is held, `on_shard` is called with the
    /// shard's routing table so the caller can populate its initial routes.
    /// The returned receiver delivers `ToPeerEvent` messages from all shards.
    pub(crate) fn register_peer<F>(
        &self,
        addr: IpAddr,
        addpath: FnvHashSet<Family>,
        mut on_shard: F,
    ) -> mpsc::UnboundedReceiver<ToPeerEvent>
    where
        F: FnMut(&table::Table),
    {
        let (tx, rx) = mpsc::unbounded_channel();
        for shard in &self.shards {
            let mut t = shard.lock().unwrap();
            on_shard(&t.rtable);
            t.peer_event_tx.insert(addr, tx.clone());
            if !addpath.is_empty() {
                t.addpath.insert(addr, addpath.clone());
            }
        }
        rx
    }

    /// The number of shards whose `family` is still deferred (RFC 4724
    /// §4.1, `start_deferral_families`).
    #[cfg(test)]
    pub(crate) fn deferring_shards(&self, family: Family) -> usize {
        self.shards
            .iter()
            .filter(|s| s.lock().unwrap().rtable.is_deferring(family))
            .count()
    }

    /// True when every shard holds `addr`'s event channel (`register_peer`).
    #[cfg(test)]
    pub(crate) fn is_peer_registered(&self, addr: IpAddr) -> bool {
        self.shards
            .iter()
            .all(|s| s.lock().unwrap().peer_event_tx.contains_key(&addr))
    }

    /// `is_peer_registered` for one shard; it locks no other.
    #[cfg(test)]
    pub(crate) fn is_peer_registered_in(&self, shard: usize, addr: IpAddr) -> bool {
        self.shards[shard]
            .lock()
            .unwrap()
            .peer_event_tx
            .contains_key(&addr)
    }

    /// Removes `addr`'s event channel and Add-Path state, and every path of
    /// `addr` in `drop_families` (RFC 4271 §8.2.2), in one pass per shard.
    ///
    /// The routes of the families Graceful Restart applies to are not walked
    /// here: the ending session marks its own Sources stale
    /// (`table::Source::mark_stale`, RFC 4724 §4.2), which is O(families).
    pub(crate) fn unregister_peer(&self, addr: IpAddr, drop_families: &[Family]) {
        let kernel_handle = self.kernel_handle.load_full();
        let subs = self.subscribers.load();
        for shard in &self.shards {
            let mut t = shard.lock().unwrap();
            t.peer_event_tx.remove(&addr);
            t.addpath.remove(&addr);
            for &family in drop_families {
                t.disconnected(addr, family, kernel_handle.as_deref(), &subs);
            }
        }
    }

    /// SEC-C08: removes `addr`'s event channel and Add-Path state only in
    /// the shards where nobody reads that channel any more (its receiver
    /// was dropped). The late end of a deleted peer's session uses it: a
    /// session of a Peer added again for `addr` registered a channel of
    /// its own, which stays with its Add-Path state. No path is touched.
    pub(crate) fn unregister_closed_peer(&self, addr: IpAddr) {
        for shard in &self.shards {
            let mut t = shard.lock().unwrap();
            if t.peer_event_tx.get(&addr).is_some_and(|tx| tx.is_closed()) {
                t.peer_event_tx.remove(&addr);
                t.addpath.remove(&addr);
            }
        }
    }

    /// Marks every path of `addr` in `families` GR stale, whatever its
    /// Source: a walk of the peer's paths. Tests use it to set up routes of
    /// an earlier session; production code marks only the ending session's
    /// own Sources (`PeerSession::finish_session`).
    #[cfg(test)]
    pub(crate) fn restale_families(&self, addr: IpAddr, families: &[Family]) {
        for shard in &self.shards {
            let mut t = shard.lock().unwrap();
            for &family in families {
                t.mark_stale(addr, family);
            }
        }
    }

    /// Removes the paths each `(family, Source)` of `sources` still holds,
    /// and nothing of any other Source with the same address (RFC-006: the
    /// teardown of a session a newer session of the peer superseded).
    /// `counters` (the live session's) are decremented for each prefix the
    /// peer no longer holds (RFC 4486 §4). Returns the number of removed
    /// paths.
    pub(crate) fn drop_source_paths(
        &self,
        sources: &[(Family, Arc<table::Source>)],
        counters: Option<&PrefixCounters>,
    ) -> usize {
        let kernel_handle = self.kernel_handle.load_full();
        let subs = self.subscribers.load();
        let mut removed = 0usize;
        for shard in &self.shards {
            let mut t = shard.lock().unwrap();
            for (family, source) in sources {
                let counter = counters.and_then(|c| c.get(family)).map(|(_, c)| c);
                removed = removed.saturating_add(t.drop_source(
                    *family,
                    source,
                    counter,
                    kernel_handle.as_deref(),
                    &subs,
                ));
            }
        }
        removed
    }

    /// Update the reachability state of a nexthop address received from NHT.
    ///
    /// Updates the `nexthop_invalid` ArcSwap set so that newly inserted paths
    /// see the current reachability, then walks all shards to flip
    /// `FLAG_NEXTHOP_INVALID` on affected paths and distribute routing changes.
    pub(crate) fn update_nexthop_validity(&self, addr: IpAddr, reachable: bool) {
        // Update the ArcSwap set.  Loads/swaps are serialized through the event loop.
        let current = self.nexthop_invalid.load_full();
        let mut new_set = (*current).clone();
        if reachable {
            new_set.remove(&addr);
        } else {
            new_set.insert(addr);
        }
        self.nexthop_invalid.store(Arc::new(new_set));

        let kernel_handle = self.kernel_handle.load_full();
        let subs = self.subscribers.load();
        for shard in &self.shards {
            let mut t = shard.lock().unwrap();
            for change in t.rtable.update_nexthop_validity(addr, reachable) {
                t.distribute_update(change, kernel_handle.as_deref(), &subs);
            }
        }
    }

    /// Inject a kernel-redistributed route into the BGP RIB.
    pub(crate) fn inject_kernel_route(&self, kr: kernel::KernelRoute) {
        let Some((family, net, nexthop, attr)) = kernel_route_to_path(&kr) else {
            return;
        };
        self.insert_route(
            table::Source::kernel(),
            family,
            net,
            Some(nexthop),
            attr,
            None,
            crate::proto::unix_secs(),
        );
    }

    /// Withdraw a kernel-redistributed route from the BGP RIB.
    pub(crate) fn withdraw_kernel_route(&self, dst: std::net::IpAddr, prefix_len: u8) {
        let nlri = ip_to_nlri(dst, prefix_len);
        let family = nlri_family(&nlri);
        self.remove_route(
            table::Source::kernel(),
            family,
            packet::PathNlri { nlri, path_id: 0 },
            None,
            crate::proto::unix_secs(),
        );
    }

    /// Inject or withdraw a Connected route triggered by an interface address event.
    ///
    /// The route destination is the network prefix (interface address masked by
    /// prefix_len); the BGP nexthop is the interface address itself per RFC 4271 §5.1.3.
    pub(crate) fn handle_address_event(&self, event: kernel::KernelAddressEvent) {
        let (ka, is_add) = match event {
            kernel::KernelAddressEvent::Add(a) => (a, true),
            kernel::KernelAddressEvent::Delete(a) => (a, false),
        };
        let network = apply_prefix_mask(ka.addr, ka.prefix_len);
        if is_add {
            let kr = kernel::KernelRoute {
                dst: network,
                prefix_len: ka.prefix_len,
                nexthop: Some(ka.addr),
                metric: 0,
                protocol: kernel::Protocol::Kernel,
            };
            self.inject_kernel_route(kr);
        } else {
            self.withdraw_kernel_route(network, ka.prefix_len);
        }
    }
}

/// Convert a `KernelRoute` to the components needed by `insert_route`.
///
/// Returns `None` when the route has no usable nexthop or the family cannot
/// be determined (e.g. MUP/VPN NLRIs).
fn kernel_route_to_path(
    kr: &kernel::KernelRoute,
) -> Option<(
    Family,
    packet::PathNlri,
    bgp::Nexthop,
    Arc<packet::PathAttributes>,
)> {
    let nexthop_ip = kr.nexthop?;
    let nexthop = match nexthop_ip {
        std::net::IpAddr::V4(v4) => bgp::Nexthop::V4(v4),
        std::net::IpAddr::V6(v6) => bgp::Nexthop::V6(v6),
    };
    let (nlri, family) = match kr.dst {
        std::net::IpAddr::V4(addr) => {
            let nlri = packet::Nlri::V4(packet::bgp::Ipv4Net {
                addr,
                mask: kr.prefix_len,
            });
            (nlri, Family::IPV4)
        }
        std::net::IpAddr::V6(addr) => {
            let nlri = packet::Nlri::V6(packet::bgp::Ipv6Net {
                addr,
                mask: kr.prefix_len,
            });
            (nlri, Family::IPV6)
        }
    };
    let mut attrs = packet::PathAttributes::new(vec![
        packet::Attribute::new_with_value(packet::Attribute::ORIGIN, 0) // 0 = IGP
            .unwrap(),
        packet::Attribute::empty_as_path(),
    ]);
    if kr.metric > 0
        && let Some(med) =
            packet::Attribute::new_with_value(packet::Attribute::MULTI_EXIT_DESC, kr.metric)
    {
        attrs.insert(med);
    }
    Some((
        family,
        packet::PathNlri { nlri, path_id: 0 },
        nexthop,
        Arc::new(attrs),
    ))
}

fn ip_to_nlri(dst: std::net::IpAddr, prefix_len: u8) -> packet::Nlri {
    match dst {
        std::net::IpAddr::V4(addr) => packet::Nlri::V4(packet::bgp::Ipv4Net {
            addr,
            mask: prefix_len,
        }),
        std::net::IpAddr::V6(addr) => packet::Nlri::V6(packet::bgp::Ipv6Net {
            addr,
            mask: prefix_len,
        }),
    }
}

fn nlri_family(nlri: &packet::Nlri) -> Family {
    match nlri {
        packet::Nlri::V4(_) => Family::IPV4,
        packet::Nlri::V6(_) => Family::IPV6,
        _ => Family::IPV4,
    }
}

/// Apply a prefix mask to an IP address, returning the network address.
fn apply_prefix_mask(addr: std::net::IpAddr, prefix_len: u8) -> std::net::IpAddr {
    match addr {
        std::net::IpAddr::V4(v4) => {
            let bits = u32::from(v4);
            let mask = if prefix_len == 0 {
                0u32
            } else {
                u32::MAX << (32 - prefix_len)
            };
            std::net::IpAddr::V4(std::net::Ipv4Addr::from(bits & mask))
        }
        std::net::IpAddr::V6(v6) => {
            let bits = u128::from(v6);
            let mask = if prefix_len == 0 {
                0u128
            } else {
                u128::MAX << (128 - prefix_len)
            };
            std::net::IpAddr::V6(std::net::Ipv6Addr::from(bits & mask))
        }
    }
}

/// Register the new nexthop and unregister the old one for NHT tracking.
///
/// Called after every path insert (Changed or NoChange) for paths from
/// non-kernel, non-local sources.  When `new_nh == old_nh` the register and
/// unregister calls cancel out via the kernel service's reference counter.
fn nht_register(
    kernel_handle: Option<&kernel::KernelHandle>,
    source: &table::Source,
    new_nh: Option<bgp::Nexthop>,
    old_nh: Option<bgp::Nexthop>,
) {
    if source.is_kernel() || source.is_local() {
        return;
    }
    let Some(handle) = kernel_handle else {
        return;
    };
    if let Some(nh) = new_nh {
        handle.register_nexthop(nh.addr());
    }
    if let Some(nh) = old_nh {
        handle.unregister_nexthop(nh.addr());
    }
}

/// Whether a path may be installed into the kernel FIB by us.
///
/// Kernel-sourced paths (connected routes picked up by address monitoring)
/// and local-sourced paths (gRPC/CLI injection) are not installed:
///
/// - Kernel paths carry the local interface address as nexthop.
///   Re-installing such a route turns the kernel's
///   `dev ethX proto kernel scope link` connected entry into
///   `via <own address> ... proto bgp`, which
///   1. replaces the connected route that makes on-link nexthops resolvable,
///      so subsequent BGP-learned route installs fail with
///      "Network unreachable", and
///   2. makes NHT treat every nexthop inside that subnet as unreachable:
///      `Handle::lookup_route` rejects fib-match entries with
///      `protocol == Bgp`, and the poisoned entry is exactly that.  Peers
///      then withdraw the routes they announced through us.
/// - Local paths: previously a gRPC/CLI-injected best path was written to
///   the FIB (and to the VRF tables for VPN families).  With this change it
///   is no longer installed.  Like FRR, which does not announce network
///   routes (BGP_ROUTE_STATIC) to zebra in
///   `bgp_zebra_announce_eligible()`, local injection is RIB-only here.
fn fib_eligible(path: &table::Path) -> bool {
    !path.source.is_kernel() && !path.source.is_local()
}

/// Compute the ECMP nexthop set for the kernel FIB sync of a best-path
/// change.  An empty result means withdraw.
///
/// When the new best path is kernel- or local-sourced (see
/// [`fib_eligible`]), the result is empty so that `Handle::apply` sends a
/// withdraw instead of skipping the sync: a BGP route previously installed
/// for this prefix must be removed when such a path takes over.  That
/// withdraw deletes only `proto bgp` routes, so the kernel's own connected
/// entry is untouched, and a withdraw for a route that was never installed
/// is silently ignored (ESRCH).  Kernel/local paths are also filtered out
/// of the ECMP set: their role is Ibgp, so they can tie with an iBGP path
/// in decision steps 1-6 and would otherwise add our own interface address
/// to the multipath route.
fn fib_nexthops(update: &table::NlriChange, opts: table::SelectionOptions) -> Vec<bgp::Nexthop> {
    if update.new_best().is_some_and(fib_eligible) {
        update
            .ecmp_paths(opts)
            .into_iter()
            .filter(|p| fib_eligible(p))
            .filter_map(|p| p.nexthop)
            .collect()
    } else {
        vec![]
    }
}

pub(crate) struct TableShard {
    pub(crate) rtable: table::Table,
    /// Keyed by peer address, which a dynamic neighbor chooses within the
    /// configured range; looked up under the shard lock per route.
    peer_event_tx: table::KeyedHashMap<IpAddr, mpsc::UnboundedSender<ToPeerEvent>>,
    /// Keyed like `peer_event_tx`. `has_addpath` looks it up twice per
    /// insert and per withdraw, but only while a BMP/MRT/watch subscriber
    /// exists: `notify_adj_rib_in{,_post}` return before the lookup when
    /// there is none.
    pub(crate) addpath: table::KeyedHashMap<IpAddr, FnvHashSet<Family>>,
    vrfs: SharedVrfs,
    /// Routes refused with [`table::InsertResult::TableFull`], per family.
    /// Only touched under the shard mutex. Never reset.
    table_full_refused: FnvHashMap<Family, u64>,
}

/// Whether the `count`-th `TableFull` refusal in one shard and family is
/// logged: at 1, 2, 4, 8, ... so a flood of refusals logs at most 64 lines
/// per shard and family for the life of the process.
fn table_full_should_log(count: u64) -> bool {
    count.is_power_of_two()
}

impl TableShard {
    /// Counts a route refused because this shard's RIB for `family` is full
    /// and logs it at a logarithmic rate.
    fn note_table_full(&mut self, family: Family, source: &table::Source, net: &packet::Nlri) {
        let count = self.table_full_refused.entry(family).or_insert(0);
        *count = count.saturating_add(1);
        if table_full_should_log(*count) {
            log::error!(
                "RIB full: shard {} family {}/{} holds {} destinations; refused route {} from {}; it is not retried and returns only when the peer re-sends it (e.g. after a hard reset of that peer); {} refused in this shard and family so far (logged at powers of two)",
                self.rtable.shard_idx(),
                family.afi(),
                family.safi(),
                self.rtable.max_destinations(),
                net,
                source.remote_addr,
                *count
            );
        }
    }

    fn has_addpath(&self, addr: &IpAddr, family: &Family) -> bool {
        self.addpath.get(addr).is_some_and(|e| e.contains(family))
    }

    fn disconnected(
        &mut self,
        addr: IpAddr,
        family: Family,
        kernel_handle: Option<&kernel::KernelHandle>,
        subs: &[(SubscriptionId, mpsc::UnboundedSender<BgpEvent>)],
    ) {
        let (changes, nexthops) = self.rtable.drop(addr, family);
        for change in changes {
            self.distribute_update(change, kernel_handle, subs);
        }
        if let Some(handle) = kernel_handle {
            for nh in nexthops {
                handle.unregister_nexthop(nh);
            }
        }
    }

    /// Marks the paths from `addr` as GR stale. This does not change the best
    /// path, so there is nothing to distribute.
    #[cfg(test)]
    fn mark_stale(&mut self, addr: IpAddr, family: Family) {
        self.rtable.restale(addr, family);
    }

    #[allow(clippy::too_many_arguments)]
    fn notify_adj_rib_in(
        &self,
        subs: &[(SubscriptionId, mpsc::UnboundedSender<BgpEvent>)],
        source: Arc<table::Source>,
        family: Family,
        nets: &[packet::PathNlri],
        attrs: Option<&Arc<packet::PathAttributes>>,
        nexthop: Option<bgp::Nexthop>,
        timestamp: u32,
    ) {
        // No subscriber, nothing to send: skip the keyed `addpath` lookup,
        // which runs under the shard lock for every announce and withdraw.
        if subs.is_empty() {
            return;
        }
        let addpath = self.has_addpath(&source.remote_addr, &family);
        for (_, tx) in subs {
            let _ = tx.send(BgpEvent::AdjRibIn(AdjRibInChange {
                source: source.clone(),
                family,
                addpath,
                nlris: nets.to_owned(),
                attrs: attrs.cloned(),
                nexthop,
                timestamp,
            }));
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn notify_adj_rib_in_post(
        &self,
        subs: &[(SubscriptionId, mpsc::UnboundedSender<BgpEvent>)],
        source: Arc<table::Source>,
        family: Family,
        nets: &[packet::PathNlri],
        attrs: Option<&Arc<packet::PathAttributes>>,
        nexthop: Option<bgp::Nexthop>,
        timestamp: u32,
    ) {
        // No subscriber, nothing to send: skip the keyed `addpath` lookup,
        // which runs under the shard lock for every announce and withdraw.
        if subs.is_empty() {
            return;
        }
        let addpath = self.has_addpath(&source.remote_addr, &family);
        for (_, tx) in subs {
            let _ = tx.send(BgpEvent::AdjRibInPost(AdjRibInChange {
                source: source.clone(),
                family,
                addpath,
                nlris: nets.to_owned(),
                attrs: attrs.cloned(),
                nexthop,
                timestamp,
            }));
        }
    }

    fn distribute_update(
        &self,
        update: table::NlriChange,
        kernel_handle: Option<&kernel::KernelHandle>,
        subs: &[(SubscriptionId, mpsc::UnboundedSender<BgpEvent>)],
    ) {
        // Kernel route update for rank-1 best (raw, without export policy).
        // kernel_handle is rarely set, so check it first.  An empty nexthops
        // list (kernel/local-sourced best, or no best at all) withdraws the
        // proto bgp route instead of installing anything.
        if let Some(handle) = kernel_handle
            && update.best_changed
        {
            let nexthops = fib_nexthops(&update, self.rtable.selection_options());
            let metric = update
                .new_best()
                .and_then(|p| p.attr.get(packet::Attribute::MULTI_EXIT_DESC))
                .and_then(|a| a.value())
                .unwrap_or(0);
            handle.apply(kernel::KernelRouteChange {
                net: update.net.clone(),
                nexthops: nexthops.clone(),
                metric,
                table_id: None,
            });

            // VRF FIB distribution: for VPN NLRIs, install/withdraw from each
            // VRF whose import-RT matches the best-path extended communities.
            // Withdrawals are attempted for all VRFs that have a table_id;
            // the kernel ignores routes not present in the table.
            if matches!(update.net, packet::Nlri::VpnV4(_) | packet::Nlri::VpnV6(_)) {
                let vrfs = self.vrfs.load();
                for vrf in vrfs.values() {
                    if vrf.id == 0 {
                        continue;
                    }
                    let Some(local_nlri) = table::vpn_to_local_nlri(&update.net) else {
                        continue;
                    };
                    let distribute = nexthops.is_empty()
                        || update.new_best().is_some_and(|p| vrf.can_import(&p.attr));
                    if distribute {
                        handle.apply(kernel::KernelRouteChange {
                            net: local_nlri,
                            nexthops: nexthops.clone(),
                            metric,
                            table_id: Some(vrf.id),
                        });
                    }
                }
            }
        }

        // Emit Loc-RIB event to BMP subscribers when best-path changes.
        if update.best_changed && !subs.is_empty() {
            let best = update.new_best();
            let change = LocRibChange {
                family: update.family,
                net: update.net.clone(),
                attr: best.map(|p| p.attr.clone()),
                nexthop: best.and_then(|p| p.nexthop),
                timestamp: crate::proto::unix_secs(),
            };
            for (_, tx) in subs {
                let _ = tx.send(BgpEvent::LocRib(change.clone()));
            }
        }

        // Fan out raw NlriChange to all peer channels.
        // Each peer applies export policy per-peer in process_nlri_change.
        let update = Arc::new(update);
        for tx in self.peer_event_tx.values() {
            let _ = tx.send(ToPeerEvent::NlriChange(Arc::clone(&update)));
        }
    }

    /// Re-applies the current import policy to all non-stale paths from `peer`.
    ///
    /// Each path is re-inserted via [`table::Table::insert`] using its stored
    /// pre-policy attributes (`original_attr`), which replaces the existing RIB
    /// entry and triggers best-path recalculation and peer notification if the
    /// post-policy result changed.
    ///
    /// Stale paths (GR helper mode) are skipped; see
    /// [`table::Table::collect_adj_in_paths`] for the rationale.
    fn soft_reset_in(
        &mut self,
        subs: &[(SubscriptionId, mpsc::UnboundedSender<BgpEvent>)],
        peer: std::net::IpAddr,
        import_policy: Option<&table::PolicyAssignment>,
        rpki: Option<&table::RpkiTable>,
        kernel_handle: Option<&kernel::KernelHandle>,
        nexthop_invalid: &table::KeyedHashSet<IpAddr>,
    ) {
        let paths = self.rtable.collect_adj_in_paths(peer, None, false);
        for (family, net, remote_path_id, mut nh, source, original_attr, timestamp) in paths {
            let old_nh =
                self.rtable
                    .lookup_nexthop(source.remote_addr, family, &net, remote_path_id);
            let (filtered, post_policy_attr) = if let Some(policy) = import_policy {
                table::apply_import(policy, rpki, &source, &net, &original_attr, &mut nh)
            } else {
                (false, Arc::clone(&original_attr))
            };
            let path_nlri = packet::PathNlri {
                nlri: net.clone(),
                path_id: remote_path_id,
            };
            if filtered {
                self.notify_adj_rib_in_post(
                    subs,
                    source.clone(),
                    family,
                    &[path_nlri],
                    None,
                    None,
                    timestamp,
                );
            } else {
                self.notify_adj_rib_in_post(
                    subs,
                    source.clone(),
                    family,
                    &[path_nlri],
                    Some(&post_policy_attr),
                    nh,
                    timestamp,
                );
            }
            let nexthop_invalid_flag = nh.is_some_and(|n| nexthop_invalid.contains(&n.addr()));
            // Propagate policy-induced nexthop change into NHT tracking.
            if !source.is_kernel()
                && !source.is_local()
                && old_nh.map(|o| o.addr()) != nh.map(|n| n.addr())
                && let Some(handle) = kernel_handle
            {
                if let Some(new_nh) = nh {
                    handle.register_nexthop(new_nh.addr());
                }
                if let Some(old) = old_nh {
                    handle.unregister_nexthop(old.addr());
                }
            }
            match self.rtable.insert(
                source.clone(),
                family,
                net,
                remote_path_id,
                nh,
                post_policy_attr,
                Some(original_attr),
                filtered,
                nexthop_invalid_flag,
                None,
                timestamp,
            ) {
                table::InsertResult::Changed(update) => {
                    self.distribute_update(update, kernel_handle, subs);
                }
                table::InsertResult::NoChange | table::InsertResult::PrefixLimitExceeded => {}
                // Cannot happen: the path came from this shard's Adj-RIB-In
                // under the same lock, so its destination exists. Logged
                // rather than asserted, like the other call site.
                table::InsertResult::TableFull(net) => {
                    self.note_table_full(family, &source, &net);
                }
            }
        }
    }

    fn drop_source(
        &mut self,
        family: Family,
        source: &Arc<table::Source>,
        prefix_counter: Option<&Arc<std::sync::atomic::AtomicU64>>,
        kernel_handle: Option<&kernel::KernelHandle>,
        subs: &[(SubscriptionId, mpsc::UnboundedSender<BgpEvent>)],
    ) -> usize {
        let (changes, nexthops, removed) = self.rtable.drop_source(family, source, prefix_counter);
        for change in changes {
            self.distribute_update(change, kernel_handle, subs);
        }
        if let Some(handle) = kernel_handle {
            for nh in nexthops {
                handle.unregister_nexthop(nh);
            }
        }
        removed
    }

    fn drop_stale(
        &mut self,
        addr: IpAddr,
        family: Family,
        prefix_counter: Option<&Arc<std::sync::atomic::AtomicU64>>,
        kernel_handle: Option<&kernel::KernelHandle>,
        subs: &[(SubscriptionId, mpsc::UnboundedSender<BgpEvent>)],
    ) {
        let (changes, nexthops) = self.rtable.drop_stale(addr, family, prefix_counter);
        for change in changes {
            self.distribute_update(change, kernel_handle, subs);
        }
        if let Some(handle) = kernel_handle {
            for nh in nexthops {
                handle.unregister_nexthop(nh);
            }
        }
    }

    fn drop_gr_only_stale(
        &mut self,
        addr: IpAddr,
        family: Family,
        exclude: &[Arc<table::Source>],
        prefix_counter: Option<&Arc<std::sync::atomic::AtomicU64>>,
        kernel_handle: Option<&kernel::KernelHandle>,
        subs: &[(SubscriptionId, mpsc::UnboundedSender<BgpEvent>)],
    ) -> usize {
        let (changes, nexthops, removed) =
            self.rtable
                .drop_gr_only_stale(addr, family, exclude, prefix_counter);
        for change in changes {
            self.distribute_update(change, kernel_handle, subs);
        }
        if let Some(handle) = kernel_handle {
            for nh in nexthops {
                handle.unregister_nexthop(nh);
            }
        }
        removed
    }

    fn mark_llgr_stale(
        &mut self,
        addr: IpAddr,
        family: Family,
        ending: &[Arc<table::Source>],
        kernel_handle: Option<&kernel::KernelHandle>,
        subs: &[(SubscriptionId, mpsc::UnboundedSender<BgpEvent>)],
    ) {
        // 1. Set the retained Sources' LLGR stale flag and re-evaluate best
        //    paths (SEC-C02: not a live session's Source).
        for change in self.rtable.restale_llgr_retained(addr, family, ending) {
            self.distribute_update(change, kernel_handle, subs);
        }
        // 2. Delete their paths with NO_LLGR community (RFC 9494 §4.2 MUST).
        let (changes, nexthops) = self
            .rtable
            .drop_no_llgr_retained(addr, family, ending, None);
        for change in changes {
            self.distribute_update(change, kernel_handle, subs);
        }
        if let Some(handle) = kernel_handle {
            for nh in nexthops {
                handle.unregister_nexthop(nh);
            }
        }
    }

    fn drop_llgr_stale(
        &mut self,
        addr: IpAddr,
        family: Family,
        prefix_counter: Option<&Arc<std::sync::atomic::AtomicU64>>,
        kernel_handle: Option<&kernel::KernelHandle>,
        subs: &[(SubscriptionId, mpsc::UnboundedSender<BgpEvent>)],
    ) {
        let (changes, nexthops) = self.rtable.drop_llgr_stale(addr, family, prefix_counter);
        for change in changes {
            self.distribute_update(change, kernel_handle, subs);
        }
        if let Some(handle) = kernel_handle {
            for nh in nexthops {
                handle.unregister_nexthop(nh);
            }
        }
    }

    fn end_deferral(
        &mut self,
        family: Family,
        kernel_handle: Option<&kernel::KernelHandle>,
        subs: &[(SubscriptionId, mpsc::UnboundedSender<BgpEvent>)],
    ) {
        for change in self.rtable.end_deferral(family) {
            self.distribute_update(change, kernel_handle, subs);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use std::sync::Mutex;

    fn kr_v4(
        dst: &str,
        prefix_len: u8,
        nexthop: &str,
        metric: u32,
        protocol: kernel::Protocol,
    ) -> kernel::KernelRoute {
        kernel::KernelRoute {
            dst: dst.parse().unwrap(),
            prefix_len,
            nexthop: Some(nexthop.parse().unwrap()),
            metric,
            protocol,
        }
    }

    fn kr_v6(
        dst: &str,
        prefix_len: u8,
        nexthop: &str,
        metric: u32,
        protocol: kernel::Protocol,
    ) -> kernel::KernelRoute {
        kernel::KernelRoute {
            dst: dst.parse().unwrap(),
            prefix_len,
            nexthop: Some(nexthop.parse().unwrap()),
            metric,
            protocol,
        }
    }

    // --- kernel_route_to_path unit tests (no Netlink needed) ---

    #[test]
    fn kernel_route_to_path_v4_static() {
        let kr = kr_v4("10.0.0.0", 24, "192.168.1.1", 0, kernel::Protocol::Static);
        let (family, net, nexthop, attrs) = kernel_route_to_path(&kr).unwrap();
        assert_eq!(family, Family::IPV4);
        assert!(matches!(net.nlri, packet::Nlri::V4(_)));
        assert!(matches!(nexthop, packet::bgp::Nexthop::V4(a) if a == Ipv4Addr::new(192,168,1,1)));
        // Origin IGP (code=1, value=0) must be present.
        assert!(attrs.iter().any(|a| a.code() == packet::Attribute::ORIGIN));
        // AS_PATH must be present.
        assert!(attrs.iter().any(|a| a.code() == packet::Attribute::AS_PATH));
        // No MED when metric == 0.
        assert!(
            !attrs
                .iter()
                .any(|a| a.code() == packet::Attribute::MULTI_EXIT_DESC)
        );
    }

    #[test]
    fn kernel_route_to_path_v4_with_metric() {
        let kr = kr_v4("10.1.0.0", 24, "192.168.1.1", 100, kernel::Protocol::Ospf);
        let (_, _, _, attrs) = kernel_route_to_path(&kr).unwrap();
        assert!(
            attrs
                .iter()
                .any(|a| a.code() == packet::Attribute::MULTI_EXIT_DESC)
        );
    }

    #[test]
    fn kernel_route_to_path_v6() {
        let kr = kr_v6("2001:db8::", 32, "fe80::1", 0, kernel::Protocol::Static);
        let (family, net, nexthop, _) = kernel_route_to_path(&kr).unwrap();
        assert_eq!(family, Family::IPV6);
        assert!(matches!(net.nlri, packet::Nlri::V6(_)));
        assert!(matches!(nexthop, packet::bgp::Nexthop::V6(_)));
    }

    #[test]
    fn kernel_route_to_path_no_nexthop_returns_none() {
        let kr = kernel::KernelRoute {
            dst: "10.0.0.0".parse().unwrap(),
            prefix_len: 24,
            nexthop: None,
            metric: 0,
            protocol: kernel::Protocol::Static,
        };
        assert!(kernel_route_to_path(&kr).is_none());
    }

    // --- inject/withdraw kernel route tests (no Netlink needed) ---

    fn make_tables() -> Arc<TableManager> {
        Arc::new(TableManager::new(1))
    }

    #[tokio::test]
    async fn inject_kernel_route_adds_path() {
        let tables = make_tables();
        let kr = kr_v4("10.0.0.0", 24, "192.168.1.1", 0, kernel::Protocol::Static);
        tables.inject_kernel_route(kr);
        let paths = tables.collect_paths(
            rustybgp_table::TableQuery::Global,
            Family::IPV4,
            vec![],
            false,
        );
        assert_eq!(paths.len(), 1);
        assert!(paths[0].paths[0].source.is_kernel());
    }

    #[tokio::test]
    async fn withdraw_kernel_route_removes_path() {
        let tables = make_tables();
        let kr = kr_v4("10.0.0.0", 24, "192.168.1.1", 0, kernel::Protocol::Static);
        tables.inject_kernel_route(kr);
        tables.withdraw_kernel_route("10.0.0.0".parse().unwrap(), 24);
        let paths = tables.collect_paths(
            rustybgp_table::TableQuery::Global,
            Family::IPV4,
            vec![],
            false,
        );
        assert_eq!(paths.len(), 0);
    }

    // --- kernel FIB sync decision (via-self install loop guard) ---

    /// Build an `NlriChange` whose `current_paths` carry the given
    /// (source, nexthop) pairs.
    fn change_with_paths(
        prefix: &str,
        paths: Vec<(Arc<table::Source>, Option<std::net::Ipv4Addr>)>,
    ) -> table::NlriChange {
        let nlri: packet::Nlri = prefix.parse().unwrap();
        let paths: Vec<table::Path> = paths
            .into_iter()
            .enumerate()
            .map(|(i, (source, nexthop))| table::Path {
                local_path_id: i as u32,
                source,
                nexthop: nexthop.map(packet::bgp::Nexthop::V4),
                attr: Arc::new(packet::PathAttributes::default()),
            })
            .collect();
        table::NlriChange {
            family: Family::IPV4,
            net: nlri,
            dest_id: 0,
            best_changed: true,
            any_changed: true,
            replaced_path_id: None,
            current_paths: Arc::new(paths),
        }
    }

    #[test]
    fn fib_nexthops_installs_for_bgp_best() {
        let src = make_peer_source("10.0.0.2", "127.0.0.1", 65002);
        let update = change_with_paths(
            "192.168.2.0/24",
            vec![(src, Some("192.0.2.1".parse().unwrap()))],
        );
        let nhs = fib_nexthops(&update, table::SelectionOptions::default());
        assert_eq!(nhs.len(), 1);
        assert_eq!(
            nhs[0].addr(),
            "192.0.2.1".parse::<std::net::IpAddr>().unwrap()
        );
    }

    #[test]
    fn fib_nexthops_withdraws_when_best_gone() {
        // Prefix emptied: the possibly stale BGP-installed route must be
        // withdrawn from the kernel.
        let update = change_with_paths("192.168.2.0/24", vec![]);
        assert!(fib_nexthops(&update, table::SelectionOptions::default()).is_empty());
    }

    #[test]
    fn fib_nexthops_withdraws_for_kernel_sourced_best() {
        // Connected-injection case: a kernel-sourced best path must not be
        // re-installed (would poison the kernel table via-self), so the
        // result withdraws any stale proto bgp route instead.  The peer
        // 10.0.0.2 sits inside the connected 10.0.0.0/24.
        let update = change_with_paths(
            "10.0.0.0/24",
            vec![(table::Source::kernel(), Some("10.0.0.1".parse().unwrap()))],
        );
        assert!(fib_nexthops(&update, table::SelectionOptions::default()).is_empty());
    }

    #[test]
    fn fib_nexthops_withdraws_for_local_sourced_best() {
        // Local (gRPC/CLI) best path: RIB-only, must not be installed; the
        // result withdraws any stale proto bgp route.
        let update = change_with_paths(
            "192.168.2.0/24",
            vec![(table::Source::local(), Some("192.0.2.9".parse().unwrap()))],
        );
        assert!(fib_nexthops(&update, table::SelectionOptions::default()).is_empty());
    }

    #[test]
    fn fib_nexthops_filters_kernel_and_local_from_ecmp() {
        // Kernel and local paths have role Ibgp, so they tie with an iBGP
        // best path in decision steps 1-6 and ecmp_paths() includes them.
        // Their nexthops (e.g. our own interface address) must not end up
        // in the multipath route.
        let ibgp = Arc::new(table::Source::new(
            "10.0.0.2".parse().unwrap(),
            "127.0.0.1".parse().unwrap(),
            65001,
            65001,
            "10.0.0.2".parse().unwrap(),
            table::PeerRole::Ibgp,
        ));
        let update = change_with_paths(
            "192.168.2.0/24",
            vec![
                (ibgp, Some("192.0.2.1".parse().unwrap())),
                (table::Source::kernel(), Some("10.0.0.1".parse().unwrap())),
                (table::Source::local(), Some("192.0.2.9".parse().unwrap())),
            ],
        );
        let nhs = fib_nexthops(&update, table::SelectionOptions::default());
        assert_eq!(nhs.len(), 1);
        assert_eq!(
            nhs[0].addr(),
            "192.0.2.1".parse::<std::net::IpAddr>().unwrap()
        );
    }

    // --- NHT (Nexthop Tracking) tests ---

    fn make_peer_source(remote: &str, local: &str, remote_asn: u32) -> Arc<table::Source> {
        Arc::new(table::Source::new(
            remote.parse().unwrap(),
            local.parse().unwrap(),
            remote_asn,
            65001,
            remote.parse().unwrap(),
            table::PeerRole::Ebgp,
        ))
    }

    fn insert_v4_route(
        tables: &TableManager,
        source: Arc<table::Source>,
        prefix: &str,
        nexthop: &str,
    ) {
        let nlri: packet::Nlri = prefix.parse().unwrap();
        let net = packet::PathNlri::new(nlri);
        let nh: std::net::Ipv4Addr = nexthop.parse().unwrap();
        tables.insert_route(
            source,
            Family::IPV4,
            net,
            Some(packet::bgp::Nexthop::V4(nh)),
            Arc::new(packet::PathAttributes::default()),
            None,
            0u32,
        );
    }

    fn loc_rib_len(tables: &TableManager, shard: usize, family: Family) -> usize {
        // SAFETY: called in a synchronous context after all async inserts complete.
        // We use try_lock() to avoid blocking; the test controls concurrency.
        tables.shards[shard]
            .try_lock()
            .expect("shard locked unexpectedly")
            .rtable
            .collect_loc_rib_paths(&family)
            .len()
    }

    #[tokio::test]
    async fn nht_invalid_nexthop_excluded_from_best() {
        let tables = make_tables();
        let src = make_peer_source("10.0.0.2", "127.0.0.1", 65002);
        insert_v4_route(&tables, src, "192.168.1.0/24", "10.0.0.2");

        assert_eq!(loc_rib_len(&tables, 0, Family::IPV4), 1);

        tables.update_nexthop_validity("10.0.0.2".parse().unwrap(), false);

        // Nexthop is now invalid: path must be excluded from loc-RIB.
        assert_eq!(loc_rib_len(&tables, 0, Family::IPV4), 0);
    }

    #[tokio::test]
    async fn nht_valid_nexthop_restored() {
        let tables = make_tables();
        let src = make_peer_source("10.0.0.2", "127.0.0.1", 65002);
        insert_v4_route(&tables, src, "192.168.1.0/24", "10.0.0.2");

        tables.update_nexthop_validity("10.0.0.2".parse().unwrap(), false);
        assert_eq!(loc_rib_len(&tables, 0, Family::IPV4), 0);

        // Nexthop becomes reachable again: path must be restored to loc-RIB.
        tables.update_nexthop_validity("10.0.0.2".parse().unwrap(), true);
        assert_eq!(loc_rib_len(&tables, 0, Family::IPV4), 1);
    }

    #[tokio::test]
    async fn nht_new_path_with_already_invalid_nexthop() {
        let tables = make_tables();

        // Mark the nexthop unreachable BEFORE the path arrives.
        tables.update_nexthop_validity("10.0.0.2".parse().unwrap(), false);

        let src = make_peer_source("10.0.0.2", "127.0.0.1", 65002);
        insert_v4_route(&tables, src, "192.168.1.0/24", "10.0.0.2");

        // The path must not appear in loc-RIB: the ArcSwap set was checked
        // at insertion time and nexthop_invalid_flag was set.
        assert_eq!(loc_rib_len(&tables, 0, Family::IPV4), 0);
    }

    // --- apply_prefix_mask unit tests ---

    #[test]
    fn apply_prefix_mask_v4() {
        use std::net::IpAddr;
        let addr: IpAddr = "192.168.1.5".parse().unwrap();
        assert_eq!(
            apply_prefix_mask(addr, 24),
            "192.168.1.0".parse::<IpAddr>().unwrap()
        );
        assert_eq!(
            apply_prefix_mask(addr, 16),
            "192.168.0.0".parse::<IpAddr>().unwrap()
        );
        assert_eq!(
            apply_prefix_mask(addr, 0),
            "0.0.0.0".parse::<IpAddr>().unwrap()
        );
        assert_eq!(
            apply_prefix_mask(addr, 32),
            "192.168.1.5".parse::<IpAddr>().unwrap()
        );
    }

    #[test]
    fn apply_prefix_mask_v6() {
        use std::net::IpAddr;
        let addr: IpAddr = "2001:db8::1".parse().unwrap();
        assert_eq!(
            apply_prefix_mask(addr, 32),
            "2001:db8::".parse::<IpAddr>().unwrap()
        );
        assert_eq!(apply_prefix_mask(addr, 0), "::".parse::<IpAddr>().unwrap());
        assert_eq!(
            apply_prefix_mask(addr, 128),
            "2001:db8::1".parse::<IpAddr>().unwrap()
        );
    }

    #[test]
    fn dest_ids_are_globally_unique_across_shards() {
        // Each shard's IdAllocator starts local_id at 0, so without the
        // shard_idx encoding in bits [31:24] the first route in every shard
        // would collide on dest_id=0.  This test inserts routes into a
        // 2-shard TableManager, then checks per-shard that every dest_id
        // carries the correct shard_idx in bits [31:24] and that no two
        // dest_ids are equal across the whole table.
        use std::net::IpAddr;

        let tm = TableManager::new(2);
        let source = Arc::new(table::Source::new(
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
            65001,
            65000,
            Ipv4Addr::new(10, 0, 0, 1),
            table::PeerRole::Ebgp,
        ));
        let attr = Arc::new(packet::PathAttributes::new(vec![
            packet::Attribute::new_with_value(packet::Attribute::ORIGIN, 0u32).unwrap(),
        ]));

        // Insert 64 distinct /24 prefixes.  `dealer` spreads them with a
        // random key, so both shards get at least one route unless all 64
        // land in one shard (probability 2^-63).
        for i in 0..64u8 {
            let nlri = packet::Nlri::V4(packet::bgp::Ipv4Net {
                addr: Ipv4Addr::new(10, 0, i, 0),
                mask: 24,
            });
            tm.insert_route(
                source.clone(),
                Family::IPV4,
                packet::PathNlri::new(nlri),
                Some(bgp::Nexthop::V4(Ipv4Addr::new(1, 1, 1, 1))),
                attr.clone(),
                None,
                0u32,
            );
        }

        let mut all_dest_ids = FnvHashSet::default();
        let mut shard_counts = [0usize; 2];

        for (shard_idx, shard) in tm.shards.iter().enumerate() {
            let t = shard.lock().unwrap();
            let changes = t.rtable.collect_loc_rib_paths_limited(&Family::IPV4, 1);
            for change in &changes {
                assert_eq!(
                    (change.dest_id >> 24) as usize,
                    shard_idx,
                    "dest_id bits[31:24] must equal shard_idx for shard {}",
                    shard_idx
                );
                assert!(
                    all_dest_ids.insert(change.dest_id),
                    "dest_id {} is duplicated across shards",
                    change.dest_id
                );
                shard_counts[shard_idx] += 1;
            }
        }

        assert!(shard_counts[0] > 0, "shard 0 received no routes");
        assert!(shard_counts[1] > 0, "shard 1 received no routes");

        // The first dest_id in each shard has local_id=0.  Without the
        // shard_idx in bits[31:24] they would both be 0 and collide.
        assert!(
            all_dest_ids.contains(&0u32),
            "shard 0 local_id=0 route must exist"
        );
        assert!(
            all_dest_ids.contains(&(1u32 << 24)),
            "shard 1 local_id=0 route must exist"
        );
    }

    // --- TableFull handling ---

    fn insert_v4_route_ret(
        tables: &TableManager,
        source: Arc<table::Source>,
        prefix: &str,
    ) -> bool {
        let nlri: packet::Nlri = prefix.parse().unwrap();
        tables.insert_route(
            source,
            Family::IPV4,
            packet::PathNlri::new(nlri),
            Some(packet::bgp::Nexthop::V4(Ipv4Addr::new(192, 0, 2, 1))),
            Arc::new(packet::PathAttributes::default()),
            None,
            0u32,
        )
    }

    fn table_full_count(tables: &TableManager, shard: usize, family: Family) -> u64 {
        let t = tables.shards[shard].lock().unwrap();
        t.table_full_refused.get(&family).copied().unwrap_or(0)
    }

    #[test]
    fn insert_route_table_full_keeps_session_and_does_not_distribute() {
        let tables = TableManager::with_destination_limit(1, 1);
        let mut rx = tables.register_peer(
            "198.51.100.2".parse().unwrap(),
            FnvHashSet::default(),
            |_| {},
        );
        let src = make_peer_source("198.51.100.1", "198.51.100.254", 65002);

        assert!(!insert_v4_route_ret(&tables, src.clone(), "192.0.2.0/24"));
        // The shard is full: refused, but not a prefix-limit CEASE.
        assert!(!insert_v4_route_ret(&tables, src.clone(), "203.0.113.0/24"));

        let nets: Vec<_> = tables
            .collect_paths(table::TableQuery::Global, Family::IPV4, vec![], false)
            .into_iter()
            .map(|d| d.net.to_string())
            .collect();
        assert_eq!(nets, vec!["192.0.2.0/24".to_string()]);

        // Exactly one change reached the peer channel, for the stored route.
        match rx.try_recv() {
            Ok(ToPeerEvent::NlriChange(c)) => assert_eq!(c.net.to_string(), "192.0.2.0/24"),
            _ => panic!("expected one NlriChange for the stored route"),
        }
        assert!(rx.try_recv().is_err(), "refused route must not be sent");
        assert_eq!(table_full_count(&tables, 0, Family::IPV4), 1);

        // A path for the existing destination is still accepted at the limit.
        let src2 = make_peer_source("198.51.100.3", "198.51.100.254", 65003);
        assert!(!insert_v4_route_ret(&tables, src2, "192.0.2.0/24"));
        assert_eq!(table_full_count(&tables, 0, Family::IPV4), 1);
    }

    #[test]
    fn table_full_log_is_logarithmic() {
        let logged: Vec<u64> = (1..=1100).filter(|n| table_full_should_log(*n)).collect();
        assert_eq!(logged, vec![1, 2, 4, 8, 16, 32, 64, 128, 256, 512, 1024]);
        assert!(!table_full_should_log(0));

        // The counter counts every refusal, not only logged ones.
        let tables = TableManager::with_destination_limit(1, 1);
        let src = make_peer_source("198.51.100.1", "198.51.100.254", 65002);
        assert!(!insert_v4_route_ret(&tables, src.clone(), "192.0.2.0/24"));
        for i in 1..=5u8 {
            let prefix = format!("203.0.113.{i}/32");
            assert!(!insert_v4_route_ret(&tables, src.clone(), &prefix));
        }
        assert_eq!(table_full_count(&tables, 0, Family::IPV4), 5);
        assert_eq!(table_full_count(&tables, 0, Family::IPV6), 0);
    }

    #[test]
    fn soft_reset_in_at_table_full_keeps_routes() {
        // Soft reset in reinserts only stored paths, whose destinations
        // exist, so a full shard refuses nothing.
        let tables = TableManager::with_destination_limit(1, 1);
        let src = make_peer_source("198.51.100.1", "198.51.100.254", 65002);
        assert!(!insert_v4_route_ret(&tables, src.clone(), "192.0.2.0/24"));
        assert!(!insert_v4_route_ret(&tables, src.clone(), "203.0.113.0/24"));
        assert_eq!(table_full_count(&tables, 0, Family::IPV4), 1);
        tables.soft_reset_in(src.remote_addr);
        assert_eq!(table_full_count(&tables, 0, Family::IPV4), 1);
        let paths = tables.collect_paths(table::TableQuery::Global, Family::IPV4, vec![], false);
        assert_eq!(paths.len(), 1);
    }

    /// Two shards, one route of the returned Source in shard 0, and then an
    /// import policy that reads the RPKI table.
    fn rpki_lock_order_tables() -> (Arc<TableManager>, Arc<table::Source>) {
        let tables = Arc::new(TableManager::new(2));
        let src = make_peer_source("198.51.100.1", "198.51.100.254", 65002);
        let prefix = &prefixes_by_shard(&tables, 1)[0][0];
        insert_v4_route(&tables, src.clone(), prefix, "192.0.2.1");
        tables
            .import_policy
            .store(Some(Arc::new(table::PolicyAssignment {
                name: Arc::from("rpki"),
                disposition: table::Disposition::Accept,
                policies: vec![],
                needs_rpki: true,
            })));
        (tables, src)
    }

    /// Runs `soft_reset_in` in a thread while the caller keeps shard 1
    /// locked. Returns once it is done with shard 0, so all it has left is
    /// to wait for shard 1; the receiver hears when it has returned.
    fn soft_reset_in_up_to_shard_1(
        tables: &Arc<TableManager>,
        peer: IpAddr,
    ) -> std::sync::mpsc::Receiver<()> {
        let mut sub = tables.subscribe(false);
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let t = tables.clone();
        std::thread::spawn(move || {
            t.soft_reset_in(peer);
            let _ = done_tx.send(());
        });
        // The post-policy event of the route in shard 0 is sent under that
        // shard's lock; taking the lock waits for its release.
        let deadline = std::time::Instant::now() + LOCK_ORDER_TIMEOUT;
        while sub.rx.try_recv().is_err() {
            assert!(
                std::time::Instant::now() < deadline,
                "soft_reset_in did not reach shard 0"
            );
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        drop(tables.shards[0].lock().unwrap());
        done_rx
    }

    const LOCK_ORDER_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

    #[test]
    fn soft_reset_in_waits_for_a_shard_without_the_rpki_lock() {
        let (tables, src) = rpki_lock_order_tables();
        let shard1 = tables.shards[1].lock().unwrap();
        let done = soft_reset_in_up_to_shard_1(&tables, src.remote_addr);
        let rpki_free = tables.rpki.try_write().is_ok();
        drop(shard1);
        done.recv_timeout(LOCK_ORDER_TIMEOUT)
            .expect("soft_reset_in did not end");
        assert!(rpki_free, "RPKI lock held while waiting for a shard lock");
    }

    #[test]
    fn soft_reset_in_insert_and_rpki_writer_do_not_deadlock() {
        // An insert holds shard 1 and then reads the RPKI table, a soft
        // reset waits for shard 1, and an RTR update writes the RPKI table.
        // On a deadlock the threads are left behind and the test fails.
        let (tables, src) = rpki_lock_order_tables();
        let (locked_tx, locked_rx) = std::sync::mpsc::channel();
        let (go_tx, go_rx) = std::sync::mpsc::channel::<()>();
        let (insert_tx, insert_done) = std::sync::mpsc::channel();
        let (t, s) = (tables.clone(), src.clone());
        std::thread::spawn(move || {
            // The lock steps of `insert_route`, with a pause between them.
            let _shard1 = t.shards[1].lock().unwrap();
            locked_tx.send(()).unwrap();
            let _ = go_rx.recv();
            let policy = t.import_policy.load_full();
            let net: packet::Nlri = "203.0.113.0/24".parse().unwrap();
            let attr = Arc::new(packet::PathAttributes::default());
            t.apply_import(policy.as_deref(), &s, &net, &attr, &mut None);
            let _ = insert_tx.send(());
        });
        locked_rx.recv_timeout(LOCK_ORDER_TIMEOUT).unwrap();
        let reset_done = soft_reset_in_up_to_shard_1(&tables, src.remote_addr);

        let (writer_tx, writer_done) = std::sync::mpsc::channel();
        let t = tables.clone();
        std::thread::spawn(move || {
            t.rpki_drop_all(Arc::new("192.0.2.10".parse().unwrap()));
            let _ = writer_tx.send(());
        });
        // The writer is done, or it waits and so refuses new readers.
        let deadline = std::time::Instant::now() + LOCK_ORDER_TIMEOUT;
        let mut writer_ended = false;
        while !writer_ended && tables.rpki.try_read().is_ok() {
            assert!(
                std::time::Instant::now() < deadline,
                "the RPKI writer neither ended nor waited"
            );
            std::thread::sleep(std::time::Duration::from_millis(1));
            writer_ended = writer_done.try_recv().is_ok();
        }
        go_tx.send(()).unwrap();

        insert_done
            .recv_timeout(LOCK_ORDER_TIMEOUT)
            .expect("deadlock: the insert waits for the RPKI lock");
        reset_done
            .recv_timeout(LOCK_ORDER_TIMEOUT)
            .expect("soft_reset_in did not end");
        if !writer_ended {
            writer_done
                .recv_timeout(LOCK_ORDER_TIMEOUT)
                .expect("the RPKI writer did not end");
        }
    }

    fn insert_v4_route_limited(
        tables: &TableManager,
        source: Arc<table::Source>,
        prefix: &str,
        limit: (u32, Arc<std::sync::atomic::AtomicU64>),
    ) -> bool {
        let nlri: packet::Nlri = prefix.parse().unwrap();
        tables.insert_route(
            source,
            Family::IPV4,
            packet::PathNlri::new(nlri),
            Some(packet::bgp::Nexthop::V4(Ipv4Addr::new(192, 0, 2, 1))),
            Arc::new(packet::PathAttributes::default()),
            Some(limit),
            0u32,
        )
    }

    #[test]
    fn insert_route_table_full_prefix_limit_interaction() {
        use std::sync::atomic::{AtomicU64, Ordering};
        let tables = TableManager::with_destination_limit(1, 1);
        let s1 = make_peer_source("198.51.100.1", "198.51.100.254", 65002);
        let c1 = Arc::new(AtomicU64::new(0));
        assert!(!insert_v4_route_limited(
            &tables,
            s1.clone(),
            "192.0.2.0/24",
            (10, c1.clone())
        ));
        assert_eq!(c1.load(Ordering::Relaxed), 1);

        // TableFull under the peer's limit: session stays up (false) and
        // the prefix counter is not incremented.
        assert!(!insert_v4_route_limited(
            &tables,
            s1.clone(),
            "203.0.113.0/24",
            (10, c1.clone())
        ));
        assert_eq!(c1.load(Ordering::Relaxed), 1);
        assert_eq!(table_full_count(&tables, 0, Family::IPV4), 1);

        // A peer at its own limit gets the RFC 4486 CEASE path (true) even
        // though the shard is also full; that is not a TableFull refusal.
        let s2 = make_peer_source("198.51.100.2", "198.51.100.254", 65003);
        let c2 = Arc::new(AtomicU64::new(1));
        assert!(insert_v4_route_limited(
            &tables,
            s2,
            "203.0.113.0/24",
            (1, c2.clone())
        ));
        assert_eq!(c2.load(Ordering::Relaxed), 1);
        assert_eq!(table_full_count(&tables, 0, Family::IPV4), 1);
    }

    #[test]
    fn prefix_count_and_drop_stale_families_follow_the_rib() {
        // RFC 4486 §4 / RFC 4724 §4.2: prefix_count sums the peer's
        // prefixes over all shards, stale ones included; drop_stale_families
        // with the session's counters decrements once per freed prefix.
        use std::sync::atomic::{AtomicU64, Ordering};
        let tables = TableManager::new(4);
        let s1 = make_peer_source("198.51.100.1", "198.51.100.254", 65002);
        let addr = s1.remote_addr;
        let c1 = Arc::new(AtomicU64::new(0));
        let prefixes: Vec<String> = (0..8u8).map(|i| format!("203.0.113.{i}/32")).collect();
        for p in &prefixes {
            assert!(!insert_v4_route_limited(
                &tables,
                s1.clone(),
                p,
                (100, c1.clone())
            ));
        }
        assert_eq!(c1.load(Ordering::Relaxed), 8);
        tables.unregister_peer(addr, &[]);
        tables.restale_families(addr, &[Family::IPV4]);
        assert_eq!(tables.prefix_count(addr, Family::IPV4), 8);
        assert_eq!(tables.prefix_count(addr, Family::IPV6), 0);
        let other: IpAddr = "198.51.100.2".parse().unwrap();
        assert_eq!(tables.prefix_count(other, Family::IPV4), 0);

        // The next session, seeded with 8, re-sends three prefixes.
        let s2 = make_peer_source("198.51.100.1", "198.51.100.254", 65002);
        let c2 = Arc::new(AtomicU64::new(tables.prefix_count(addr, Family::IPV4)));
        for p in &prefixes[..3] {
            assert!(!insert_v4_route_limited(
                &tables,
                s2.clone(),
                p,
                (8, c2.clone())
            ));
        }
        assert_eq!(c2.load(Ordering::Relaxed), 8);
        let counters: PrefixCounters = [(Family::IPV4, (8, c2.clone()))].into_iter().collect();
        tables.drop_stale_families(addr, &[Family::IPV4], Some(&counters));
        assert_eq!(c2.load(Ordering::Relaxed), 3);
        assert_eq!(tables.prefix_count(addr, Family::IPV4), 3);
    }

    #[test]
    fn remove_route_of_table_full_refused_route_is_noop() {
        let tables = TableManager::with_destination_limit(1, 1);
        let mut rx = tables.register_peer(
            "198.51.100.2".parse().unwrap(),
            FnvHashSet::default(),
            |_| {},
        );
        let src = make_peer_source("198.51.100.1", "198.51.100.254", 65002);
        assert!(!insert_v4_route_ret(&tables, src.clone(), "192.0.2.0/24"));
        assert!(!insert_v4_route_ret(&tables, src.clone(), "203.0.113.0/24"));
        assert!(matches!(rx.try_recv(), Ok(ToPeerEvent::NlriChange(_))));
        assert!(rx.try_recv().is_err());

        // The peer withdraws the route that was refused: nothing to
        // withdraw from peers and the stored route is untouched.
        tables.remove_route(
            src.clone(),
            Family::IPV4,
            packet::PathNlri::new("203.0.113.0/24".parse().unwrap()),
            None,
            0u32,
        );
        assert!(rx.try_recv().is_err(), "no withdraw for a refused route");
        let nets: Vec<_> = tables
            .collect_paths(table::TableQuery::Global, Family::IPV4, vec![], false)
            .into_iter()
            .map(|d| d.net.to_string())
            .collect();
        assert_eq!(nets, vec!["192.0.2.0/24".to_string()]);

        // Once the stored route is withdrawn the shard has room again.
        tables.remove_route(
            src.clone(),
            Family::IPV4,
            packet::PathNlri::new("192.0.2.0/24".parse().unwrap()),
            None,
            0u32,
        );
        assert!(!insert_v4_route_ret(&tables, src, "203.0.113.0/24"));
        assert_eq!(table_full_count(&tables, 0, Family::IPV4), 1);
        let nets: Vec<_> = tables
            .collect_paths(table::TableQuery::Global, Family::IPV4, vec![], false)
            .into_iter()
            .map(|d| d.net.to_string())
            .collect();
        assert_eq!(nets, vec!["203.0.113.0/24".to_string()]);
    }

    /// Drains `rx` and describes each event as `kind net reach|withdraw`.
    fn drain_bmp_events(rx: &mut mpsc::UnboundedReceiver<BgpEvent>) -> Vec<String> {
        let mut out = Vec::new();
        while let Ok(ev) = rx.try_recv() {
            let kind = |a: bool| if a { "reach" } else { "withdraw" };
            match ev {
                BgpEvent::AdjRibIn(c) => {
                    for n in &c.nlris {
                        out.push(format!("pre {} {}", n.nlri, kind(c.attrs.is_some())));
                    }
                }
                BgpEvent::AdjRibInPost(c) => {
                    for n in &c.nlris {
                        out.push(format!("post {} {}", n.nlri, kind(c.attrs.is_some())));
                    }
                }
                BgpEvent::LocRib(c) => {
                    out.push(format!("locrib {} {}", c.net, kind(c.attr.is_some())));
                }
                BgpEvent::EndOfSnapshot => out.push("eos".to_string()),
                _ => out.push("other".to_string()),
            }
        }
        out
    }

    #[test]
    fn table_full_bmp_adj_rib_in_events() {
        // RFC 7854 §5 / RFC 9069: documents current behaviour (RFC-002). A
        // route refused with TableFull is still reported to BMP as pre- and
        // post-policy Adj-RIB-In (the notifications precede the insert), but
        // never reaches Loc-RIB and is absent from a later station's initial
        // dump. A withdraw of it reports pre- and post-policy withdraws.
        let tables = TableManager::with_destination_limit(1, 1);
        let mut sub = tables.subscribe(false);
        let src = make_peer_source("198.51.100.1", "198.51.100.254", 65002);

        assert!(!insert_v4_route_ret(&tables, src.clone(), "192.0.2.0/24"));
        assert_eq!(
            drain_bmp_events(&mut sub.rx),
            vec![
                "pre 192.0.2.0/24 reach",
                "post 192.0.2.0/24 reach",
                "locrib 192.0.2.0/24 reach",
            ]
        );

        // Refused: pre- and post-policy reach, no Loc-RIB event.
        assert!(!insert_v4_route_ret(&tables, src.clone(), "203.0.113.0/24"));
        assert_eq!(table_full_count(&tables, 0, Family::IPV4), 1);
        assert_eq!(
            drain_bmp_events(&mut sub.rx),
            vec!["pre 203.0.113.0/24 reach", "post 203.0.113.0/24 reach"]
        );

        // A station that connects now sees only the stored route.
        let mut late = tables.subscribe(true);
        assert_eq!(
            drain_bmp_events(&mut late.rx),
            vec!["pre 192.0.2.0/24 reach", "post 192.0.2.0/24 reach", "eos"]
        );

        // The peer withdraws the refused route: both stations get pre- and
        // post-policy withdraws, and no Loc-RIB event.
        tables.remove_route(
            src.clone(),
            Family::IPV4,
            packet::PathNlri::new("203.0.113.0/24".parse().unwrap()),
            None,
            0u32,
        );
        let expected = vec![
            "pre 203.0.113.0/24 withdraw",
            "post 203.0.113.0/24 withdraw",
        ];
        assert_eq!(drain_bmp_events(&mut sub.rx), expected);
        assert_eq!(drain_bmp_events(&mut late.rx), expected);
    }

    /// Captures `RIB full` error records so a test can count log lines. The
    /// daemon's tests install no other logger (env_logger is set up only in
    /// `main`).
    struct RibFullCapture;

    static RIB_FULL_LINES: Mutex<Vec<String>> = Mutex::new(Vec::new());

    impl log::Log for RibFullCapture {
        fn enabled(&self, metadata: &log::Metadata) -> bool {
            metadata.level() <= log::Level::Error
        }

        fn log(&self, record: &log::Record) {
            if record.level() == log::Level::Error {
                let line = record.args().to_string();
                if line.starts_with("RIB full") {
                    RIB_FULL_LINES.lock().unwrap().push(line);
                }
            }
        }

        fn flush(&self) {}
    }

    fn install_rib_full_capture() {
        static ONCE: std::sync::Once = std::sync::Once::new();
        static LOGGER: RibFullCapture = RibFullCapture;
        ONCE.call_once(|| {
            log::set_logger(&LOGGER).expect("no other logger in daemon tests");
            log::set_max_level(log::LevelFilter::Error);
        });
    }

    #[test]
    fn table_full_logs_only_at_powers_of_two() {
        install_rib_full_capture();
        // A peer address no other test uses, to pick out this test's lines.
        let peer = "198.51.100.77";
        let tables = TableManager::with_destination_limit(1, 1);
        let src = make_peer_source(peer, "198.51.100.254", 65077);
        assert!(!insert_v4_route_ret(&tables, src.clone(), "192.0.2.0/24"));
        for i in 0..1100u32 {
            let prefix = format!("198.18.{}.{}/32", i / 256, i % 256);
            assert!(!insert_v4_route_ret(&tables, src.clone(), &prefix));
        }
        assert_eq!(table_full_count(&tables, 0, Family::IPV4), 1100);

        let marker = format!(" from {peer};");
        let lines: Vec<String> = RIB_FULL_LINES
            .lock()
            .unwrap()
            .iter()
            .filter(|l| l.contains(&marker))
            .cloned()
            .collect();
        assert_eq!(lines.len(), 11, "{lines:#?}");
        let expected = [1u32, 2, 4, 8, 16, 32, 64, 128, 256, 512, 1024];
        for (line, n) in lines.iter().zip(expected) {
            // The n-th refusal is prefix index n - 1.
            let i = n - 1;
            let net = format!("198.18.{}.{}/32", i / 256, i % 256);
            assert!(line.starts_with("RIB full: shard 0 family "), "{line}");
            // RFC-004: the RIB's own limit, not the compile-time maximum.
            assert!(line.contains("holds 1 destinations;"), "{line}");
            // RFC-001: the operator is told the route is not retried.
            assert!(
                line.contains(
                    "it is not retried and returns only when the peer re-sends it (e.g. after a hard reset of that peer)"
                ),
                "{line}"
            );
            assert!(
                line.contains(&format!("refused route {net} from")),
                "{line}"
            );
            assert!(
                line.contains(&format!("; {n} refused in this shard")),
                "{line}"
            );
        }
    }

    // --- configurable shard count ---

    /// Drains `rx` and returns the dest_id of each changed destination.
    fn dest_ids_sent(
        rx: &mut mpsc::UnboundedReceiver<ToPeerEvent>,
    ) -> FnvHashMap<packet::Nlri, u32> {
        let mut ids = FnvHashMap::default();
        while let Ok(ev) = rx.try_recv() {
            if let ToPeerEvent::NlriChange(c) = ev {
                ids.insert(c.net.clone(), c.dest_id);
            }
        }
        ids
    }

    fn shard_nets(tables: &TableManager, shard: usize) -> Vec<packet::Nlri> {
        let t = tables.shards[shard].lock().unwrap();
        t.rtable
            .destinations(table::TableQuery::Global, Family::IPV4, vec![], false)
            .map(|d| d.net)
            .collect()
    }

    /// `per_shard` distinct IPv4 /24s for each shard of `tables`, picked
    /// with `dealer` from the 65,536 /24s of 10.0.0.0/8, in that order.
    ///
    /// `dealer` is keyed with a random value per `TableManager`, so which
    /// prefixes a shard gets differs per run; the tests pick prefixes per
    /// shard through `dealer` instead of relying on where a fixed set lands.
    /// The keyed spread is even (see `dealer_balances_realistic_sets`): at
    /// N = 255 each shard gets about 257 of the 65,536 candidates, far more
    /// than any test asks for. This fails only if some shard gets fewer
    /// than `per_shard` of them, i.e. `dealer` cannot reach it.
    fn prefixes_by_shard(tables: &TableManager, per_shard: usize) -> Vec<Vec<String>> {
        let n = tables.num_shards();
        let mut by_shard = vec![Vec::new(); n];
        let mut short = n;
        for i in 0..1u32 << 16 {
            let p = format!("10.{}.{}.0/24", i >> 8, i & 0xff);
            let shard = tables.dealer(&p.parse::<packet::Nlri>().unwrap());
            if by_shard[shard].len() < per_shard {
                by_shard[shard].push(p);
                if by_shard[shard].len() == per_shard {
                    short -= 1;
                    if short == 0 {
                        break;
                    }
                }
            }
        }
        let counts: Vec<usize> = by_shard.iter().map(Vec::len).collect();
        assert_eq!(
            short, 0,
            "n = {n}: dealer cannot reach some shards: {counts:?}"
        );
        by_shard
    }

    fn sorted_nets(prefixes: &[String]) -> Vec<packet::Nlri> {
        let mut v: Vec<packet::Nlri> = prefixes.iter().map(|p| p.parse().unwrap()).collect();
        v.sort_by_key(|n| n.to_string());
        v
    }

    #[test]
    fn routes_into_exactly_n_shards() {
        // Powers of two and counts that unkeyed FNV-1a modulo N spread
        // over few shards (3, 5, 255) included: none may leave a shard
        // unreachable.
        for n in [1usize, 2, 3, 5, 7, 16, 255] {
            let tables = TableManager::with_destination_limit(n, 1 << 20);
            assert_eq!(tables.num_shards(), n);
            assert_eq!(tables.shards.len(), n);
            let mut rx = tables.register_peer(
                "198.51.100.2".parse().unwrap(),
                FnvHashSet::default(),
                |_| {},
            );
            let src = make_peer_source("198.51.100.1", "198.51.100.254", 65002);
            let by_shard = prefixes_by_shard(&tables, 3);
            for p in by_shard.iter().flatten() {
                assert!(!insert_v4_route_ret(&tables, src.clone(), p));
            }
            let count = 3 * n;
            let ids = dest_ids_sent(&mut rx);
            assert_eq!(ids.len(), count, "n = {n}");

            let mut total = 0;
            for (shard, chosen) in by_shard.iter().enumerate() {
                let mut nets = shard_nets(&tables, shard);
                nets.sort_by_key(|n| n.to_string());
                // Exactly the prefixes dealt to this shard, and no others.
                assert_eq!(nets, sorted_nets(chosen), "n = {n}: shard {shard}");
                for net in &nets {
                    // The shard index is packed into bits [31:24].
                    assert_eq!(ids[net] >> 24, shard as u32, "n = {n}: {net}");
                }
                total += nets.len();
            }
            // Loc-RIB holds every inserted prefix, each in exactly one shard.
            assert_eq!(total, count, "n = {n}");
            let loc_rib =
                tables.collect_paths(table::TableQuery::Global, Family::IPV4, vec![], false);
            assert_eq!(loc_rib.len(), count, "n = {n}");
        }
    }

    #[test]
    fn max_shard_count_packs_shard_254() {
        let tables = TableManager::new(table::MAX_NUM_SHARDS);
        assert_eq!(tables.num_shards(), 255);
        let net = prefixes_by_shard(&tables, 1)[254][0].clone();
        let mut rx = tables.register_peer(
            "198.51.100.2".parse().unwrap(),
            FnvHashSet::default(),
            |_| {},
        );
        let src = make_peer_source("198.51.100.1", "198.51.100.254", 65002);
        assert!(!insert_v4_route_ret(&tables, src, &net));
        let ids = dest_ids_sent(&mut rx);
        let net: packet::Nlri = net.parse().unwrap();
        assert_eq!(ids[&net] >> 24, 254);
        assert_eq!(shard_nets(&tables, 254), vec![net]);
    }

    #[test]
    fn ceiling_is_n_times_max_destinations() {
        // (shards, per-shard limit). Each shard is offered its limit plus
        // shard + 1 more prefixes, so every shard overflows by a different
        // amount.
        for (i, (n, limit)) in [(1usize, 4u32), (3, 4), (5, 2), (16, 1)]
            .into_iter()
            .enumerate()
        {
            let tables = TableManager::with_destination_limit(n, limit);
            assert_eq!(tables.num_shards(), n);
            assert_eq!(tables.max_destinations_per_shard(), limit);
            assert_eq!(
                tables.destination_limit_per_family(),
                n as u64 * u64::from(limit)
            );

            // Peer addresses no other test uses (the RIB full log capture
            // filters by peer).
            let src = make_peer_source(
                &format!("198.51.100.{}", 80 + i),
                "198.51.100.254",
                65080 + i as u32,
            );
            let per_shard = limit as usize + n;
            let by_shard = prefixes_by_shard(&tables, per_shard);
            for (shard, prefixes) in by_shard.iter().enumerate() {
                let offered = &prefixes[..limit as usize + shard + 1];
                for p in offered {
                    // TableFull is not a session error.
                    assert!(!insert_v4_route_ret(&tables, src.clone(), p));
                }
            }
            let mut refused = 0;
            for (shard, prefixes) in by_shard.iter().enumerate() {
                let mut nets = shard_nets(&tables, shard);
                nets.sort_by_key(|n| n.to_string());
                // The first `limit` offered are kept; the rest are refused.
                assert_eq!(
                    nets,
                    sorted_nets(&prefixes[..limit as usize]),
                    "n = {n}: shard {shard}"
                );
                let r = table_full_count(&tables, shard, Family::IPV4);
                assert_eq!(r, shard as u64 + 1, "n = {n}: shard {shard}");
                refused += r;
            }
            let paths =
                tables.collect_paths(table::TableQuery::Global, Family::IPV4, vec![], false);
            assert_eq!(paths.len() as u64, tables.destination_limit_per_family());
            assert_eq!(refused, (n * (n + 1) / 2) as u64, "n = {n}");
        }
    }

    #[test]
    fn full_shard_does_not_refuse_other_shards() {
        // The ceiling is per shard: one full shard refuses only its own new
        // destinations, the others keep accepting up to their limit.
        let tables = TableManager::with_destination_limit(4, 2);
        let src = make_peer_source("198.51.100.90", "198.51.100.254", 65090);
        let by_shard = prefixes_by_shard(&tables, 3);
        for p in &by_shard[1] {
            assert!(!insert_v4_route_ret(&tables, src.clone(), p));
        }
        assert_eq!(table_full_count(&tables, 1, Family::IPV4), 1);
        for shard in [0, 2, 3] {
            for p in &by_shard[shard][..2] {
                assert!(!insert_v4_route_ret(&tables, src.clone(), p));
            }
            assert_eq!(shard_nets(&tables, shard).len(), 2, "shard {shard}");
            assert_eq!(table_full_count(&tables, shard, Family::IPV4), 0);
        }
        // An existing destination in the full shard still takes a new path.
        let src2 = make_peer_source("198.51.100.91", "198.51.100.254", 65091);
        assert!(!insert_v4_route_ret(&tables, src2, &by_shard[1][0]));
        assert_eq!(table_full_count(&tables, 1, Family::IPV4), 1);
        let dests = tables.collect_paths(table::TableQuery::Global, Family::IPV4, vec![], false);
        assert_eq!(dests.len(), 8);
        let full: packet::Nlri = by_shard[1][0].parse().unwrap();
        let d = dests.iter().find(|d| d.net == full).unwrap();
        assert_eq!(d.paths.len(), 2);
    }

    #[test]
    fn real_limit_is_shards_times_2_pow_24() {
        let tables = TableManager::new(12);
        assert_eq!(tables.max_destinations_per_shard(), 1 << 24);
        assert_eq!(tables.destination_limit_per_family(), 12 * (1 << 24));
        let tables = TableManager::new(table::MAX_NUM_SHARDS);
        assert_eq!(tables.destination_limit_per_family(), 255 * (1u64 << 24));
    }

    // --- keyed shard selection ---

    fn v4_net(addr: u32, mask: u8) -> packet::Nlri {
        packet::Nlri::V4(packet::bgp::Ipv4Net {
            addr: Ipv4Addr::from(addr),
            mask,
        })
    }

    /// Per-shard counts of `hashes` mapped onto `n` shards by `shard_of`.
    fn shard_counts(hashes: &[u64], n: usize) -> Vec<u64> {
        let mut counts = vec![0u64; n];
        for &h in hashes {
            counts[shard_of(h, n)] += 1;
        }
        counts
    }

    /// Six runs of 2^16 destinations that differ only in a few low bytes,
    /// the shape that unkeyed FNV-1a modulo N spread unevenly. Private and
    /// documentation addresses, a private ASN and locally administered MACs.
    fn realistic_sets() -> Vec<(&'static str, Vec<packet::Nlri>)> {
        use packet::bgp::Ipv6Net;
        use packet::evpn::{Esi, EvpnNlri, MacIpAdvertisement};
        use packet::mpls::{MplsLabel, MplsLabelStack};
        use packet::rd::RouteDistinguisher;
        use packet::vpn::VpnV4Nlri;
        use std::net::Ipv6Addr;

        const KEYS: u32 = 1 << 16;
        const TEN: u32 = 0x0a00_0000;
        const DOC_V6: u128 = 0x2001_0db8 << 96;
        let v6 = |addr: u128, mask: u8| {
            packet::Nlri::V6(Ipv6Net {
                addr: Ipv6Addr::from(addr),
                mask,
            })
        };
        let mut vpn = Vec::with_capacity(KEYS as usize);
        for j in 0..256u32 {
            for r in 0..256u32 {
                vpn.push(packet::Nlri::VpnV4(VpnV4Nlri {
                    labels: MplsLabelStack::new(vec![MplsLabel::new(100)]),
                    rd: RouteDistinguisher::TwoOctetAs {
                        admin: 65000,
                        assigned: 0x1000 + r,
                    },
                    prefix: packet::bgp::Ipv4Net {
                        addr: Ipv4Addr::from(TEN + (j << 8)),
                        mask: 24,
                    },
                }));
            }
        }
        let evpn = (0..KEYS)
            .map(|i| {
                let b = i.to_be_bytes();
                packet::Nlri::Evpn(EvpnNlri::MacIpAdvertisement(MacIpAdvertisement {
                    rd: RouteDistinguisher::TwoOctetAs {
                        admin: 65000,
                        assigned: 1,
                    },
                    esi: Esi::ZERO,
                    etag: 0,
                    mac: [2, 0, b[0], b[1], b[2], b[3]],
                    ip: None,
                    label1: 100,
                    label2: None,
                }))
            })
            .collect();
        vec![
            (
                "v4 /24 run from 10.0.0.0/24",
                (0..KEYS).map(|i| v4_net(TEN + (i << 8), 24)).collect(),
            ),
            (
                "v4 /32 run from 10.0.0.0",
                (0..KEYS).map(|i| v4_net(TEN + i, 32)).collect(),
            ),
            ("VPNv4 256 /24s x 256 RDs (one byte differs)", vpn),
            ("EVPN type-2 MAC run", evpn),
            (
                "v6 /48 run from 2001:db8::/48",
                (0..u128::from(KEYS))
                    .map(|i| v6(DOC_V6 | (i << 80), 48))
                    .collect(),
            ),
            (
                "v6 /64 run from 2001:db8::/64",
                (0..u128::from(KEYS))
                    .map(|i| v6(DOC_V6 | (i << 64), 64))
                    .collect(),
            ),
        ]
    }

    #[test]
    fn shard_of_covers_0_to_n() {
        for n in 1..=table::MAX_NUM_SHARDS {
            assert_eq!(shard_of(0, n), 0, "n = {n}");
            assert_eq!(shard_of(u64::MAX, n), n - 1, "n = {n}");
            // The top 16 bits pick the shard: i * 2^48 maps to
            // floor(i * n / 2^16), so the counts differ by at most one.
            let mut counts = vec![0u32; n];
            for i in 0..1usize << 16 {
                let k = shard_of((i as u64) << 48, n);
                assert_eq!(k, (i * n) >> 16, "n = {n}: i = {i}");
                counts[k] += 1;
            }
            let max = counts.iter().max().unwrap();
            let min = counts.iter().min().unwrap();
            assert!(max - min <= 1, "n = {n}: {counts:?}");
            // Any hash maps below n (64-bit LCG for random-looking input).
            let mut h = 0x0123_4567_89ab_cdefu64;
            for _ in 0..1000 {
                h = h
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1_442_695_040_888_963_407);
                assert!(shard_of(h, n) < n, "n = {n}: h = {h:#x}");
            }
        }
    }

    #[test]
    fn dealer_balances_realistic_sets() {
        // For 2^16 keys the fullest shard stays below mean + 8 sqrt(mean)
        // for every N (Poisson tail about 1e-12 per shard). Unkeyed FNV-1a
        // modulo N fails this for every set.
        let tables = TableManager::new(table::MAX_NUM_SHARDS);
        for (name, set) in realistic_sets() {
            let hashes: Vec<u64> = set.iter().map(|x| tables.shard_key.hash_one(x)).collect();
            for n in 1..=table::MAX_NUM_SHARDS {
                let counts = shard_counts(&hashes, n);
                let mean = hashes.len() as f64 / n as f64;
                let max = *counts.iter().max().unwrap() as f64;
                assert!(
                    max <= mean + 8.0 * mean.sqrt(),
                    "{name}: n = {n}: fullest shard {max}, mean {mean:.1}"
                );
            }
            // `dealer` is exactly this composition, so the bound holds for it.
            for x in set.iter().take(1000) {
                assert_eq!(
                    tables.dealer(x),
                    shard_of(tables.shard_key.hash_one(x), tables.num_shards()),
                    "{name}: {x}"
                );
            }
        }
    }

    #[test]
    fn dealer_balances_1m_last_octet() {
        // 1,048,576 consecutive /32s: the set unkeyed FNV-1a spread worst
        // (max/mean 2.08 at N = 145).
        let tables = TableManager::new(1);
        let hashes: Vec<u64> = (0..1u32 << 20)
            .map(|i| tables.shard_key.hash_one(v4_net(0x0a00_0000 + i, 32)))
            .collect();
        for n in [
            2usize, 3, 5, 6, 7, 8, 12, 15, 16, 17, 29, 32, 51, 58, 64, 85, 128, 145, 224, 232, 254,
            255,
        ] {
            let counts = shard_counts(&hashes, n);
            let mean = hashes.len() as f64 / n as f64;
            let max = *counts.iter().max().unwrap() as f64;
            assert!(
                max / mean <= 1.10,
                "n = {n}: max/mean {:.3}: {counts:?}",
                max / mean
            );
        }
    }

    #[test]
    fn last_octet_prefixes_reach_every_shard() {
        // The 256 /32s of 192.0.2.0/24 reach every shard for small N (miss
        // probability at most 8 (7/8)^256, about 1e-14). Unkeyed FNV-1a
        // reached 2 of 3, 2 of 5 and 4 of 6.
        for n in 1..=8 {
            let tables = TableManager::with_destination_limit(n, 1);
            let reached: FnvHashSet<usize> = (0..256u32)
                .map(|i| tables.dealer(&v4_net(0xc000_0200 + i, 32)))
                .collect();
            assert_eq!(reached.len(), n, "n = {n}: {reached:?}");
        }
    }

    #[test]
    fn dealer_is_stable_for_the_process() {
        // insert_route and remove_route pick the same shard as `dealer`, and
        // every thread sees the same key: one destination, one shard.
        let tables = TableManager::with_destination_limit(table::MAX_NUM_SHARDS, 1 << 20);
        let mut rx = tables.register_peer(
            "198.51.100.2".parse().unwrap(),
            FnvHashSet::default(),
            |_| {},
        );
        let src = make_peer_source("198.51.100.1", "198.51.100.254", 65002);
        let nets: Vec<packet::Nlri> = (0..4096u32)
            .map(|i| v4_net(0x0a00_0000 + (i << 8), 24))
            .collect();
        let dealt: Vec<usize> = nets.iter().map(|n| tables.dealer(n)).collect();

        for net in &nets {
            assert!(!insert_v4_route_ret(&tables, src.clone(), &net.to_string()));
        }
        let ids = dest_ids_sent(&mut rx);
        assert_eq!(ids.len(), nets.len());
        for (net, shard) in nets.iter().zip(&dealt) {
            // The shard index is packed into bits [31:24] of the dest_id.
            assert_eq!((ids[net] >> 24) as usize, *shard, "{net}");
        }

        std::thread::scope(|s| {
            let workers: Vec<_> = (0..4)
                .map(|_| s.spawn(|| nets.iter().map(|n| tables.dealer(n)).collect::<Vec<_>>()))
                .collect();
            for w in workers {
                assert_eq!(w.join().unwrap(), dealt);
            }
        });

        // A withdraw finds every destination, so it uses the same shard.
        for net in &nets {
            tables.remove_route(
                src.clone(),
                Family::IPV4,
                packet::PathNlri::new(net.clone()),
                None,
                0u32,
            );
        }
        for shard in 0..tables.num_shards() {
            assert!(shard_nets(&tables, shard).is_empty(), "shard {shard}");
        }
    }

    #[test]
    fn dealer_is_stable_for_vpn_and_evpn() {
        // The IPv4 round trip above, for the families whose NLRI carries
        // more than a prefix: VPNv4 (RD and label stack, RFC 4364 §4.3.4)
        // and EVPN type 2 (RD, ESI, MAC, IP and label, RFC 7432 §7.2). The
        // announce and the withdraw of each destination must use the shard
        // `dealer` picks, and the withdraw must find it there. The withdraw
        // repeats the announced NLRI with its labels: the RIB key includes
        // them, so `dealer` hashes them too (see its doc).
        use packet::evpn::{Esi, EvpnNlri, MacIpAdvertisement};
        use packet::mpls::{MplsLabel, MplsLabelStack};
        use packet::rd::RouteDistinguisher;
        use packet::vpn::VpnV4Nlri;

        const PER_FAMILY: u32 = 1024;
        let rd = |assigned| RouteDistinguisher::TwoOctetAs {
            admin: 65000,
            assigned,
        };
        let vpn: Vec<packet::Nlri> = (0..PER_FAMILY)
            .map(|i| {
                packet::Nlri::VpnV4(VpnV4Nlri {
                    labels: MplsLabelStack::new(vec![MplsLabel::new(100)]),
                    rd: rd(1 + i % 4),
                    prefix: packet::bgp::Ipv4Net {
                        addr: Ipv4Addr::from(0x0a00_0000 + (i << 8)),
                        mask: 24,
                    },
                })
            })
            .collect();
        let evpn: Vec<packet::Nlri> = (0..PER_FAMILY)
            .map(|i| {
                let b = i.to_be_bytes();
                packet::Nlri::Evpn(EvpnNlri::MacIpAdvertisement(MacIpAdvertisement {
                    rd: rd(1),
                    esi: Esi::ZERO,
                    etag: 0,
                    mac: [2, 0, b[0], b[1], b[2], b[3]],
                    ip: Some(IpAddr::V4(Ipv4Addr::from(0x0a01_0000 + i))),
                    label1: 100,
                    label2: None,
                }))
            })
            .collect();

        let tables = TableManager::with_destination_limit(table::MAX_NUM_SHARDS, 1 << 20);
        let mut rx = tables.register_peer(
            "198.51.100.6".parse().unwrap(),
            FnvHashSet::default(),
            |_| {},
        );
        let src = make_peer_source("198.51.100.5", "198.51.100.254", 65005);
        let family_nets = |shard: usize, family: Family| -> Vec<packet::Nlri> {
            let t = tables.shards[shard].lock().unwrap();
            t.rtable
                .destinations(table::TableQuery::Global, family, vec![], false)
                .map(|d| d.net)
                .collect()
        };

        for (family, nets) in [(Family::IPV4_VPN, &vpn), (Family::L2VPN_EVPN, &evpn)] {
            let dealt: Vec<usize> = nets.iter().map(|n| tables.dealer(n)).collect();
            for net in nets {
                assert!(!tables.insert_route(
                    src.clone(),
                    family,
                    packet::PathNlri::new(net.clone()),
                    Some(packet::bgp::Nexthop::V4(Ipv4Addr::new(192, 0, 2, 1))),
                    Arc::new(packet::PathAttributes::default()),
                    None,
                    0u32,
                ));
            }
            let ids = dest_ids_sent(&mut rx);
            assert_eq!(ids.len(), nets.len(), "{family:?}");
            let mut held = 0;
            for shard in 0..tables.num_shards() {
                for net in family_nets(shard, family) {
                    let i = nets.iter().position(|n| *n == net).unwrap();
                    assert_eq!(dealt[i], shard, "{family:?}: {net}");
                    // The shard index is packed into bits [31:24] of the dest_id.
                    assert_eq!((ids[&net] >> 24) as usize, shard, "{family:?}: {net}");
                    held += 1;
                }
            }
            assert_eq!(held, nets.len(), "{family:?}");

            for net in nets {
                tables.remove_route(
                    src.clone(),
                    family,
                    packet::PathNlri::new(net.clone()),
                    None,
                    0u32,
                );
            }
            // Each withdraw found its destination: it is reported with the
            // dest_id (and so the shard) of the announce.
            assert_eq!(dest_ids_sent(&mut rx), ids, "{family:?}");
            for shard in 0..tables.num_shards() {
                assert!(
                    family_nets(shard, family).is_empty(),
                    "{family:?}: shard {shard}"
                );
            }
        }
    }

    #[test]
    fn dealer_is_keyed() {
        // Two managers draw different keys, so the same prefixes land in
        // different shards (equal by chance with probability 255^-64).
        let nets: Vec<packet::Nlri> = (0..64u32)
            .map(|i| v4_net(0x0a00_0000 + (i << 8), 24))
            .collect();
        let deal = |t: &TableManager| nets.iter().map(|n| t.dealer(n)).collect::<Vec<_>>();
        let a = TableManager::new(table::MAX_NUM_SHARDS);
        let b = TableManager::new(table::MAX_NUM_SHARDS);
        assert_ne!(deal(&a), deal(&b));
    }

    #[test]
    fn shard_members_do_not_share_low_map_hash_bits() {
        // Each shard's destination map hashes `Nlri` with FNV and starts
        // probing at the low hash bits. With FNV modulo 64 all keys of one
        // shard had the same low 6 bits, so they clustered in the map. A
        // keyed dealer gives each shard a random subset: all 64 residues
        // occur (miss probability about 64 (63/64)^4096, 1e-26).
        use std::hash::{Hash, Hasher};

        const N: usize = 64;
        let tables = TableManager::with_destination_limit(N, 1);
        let mut residues = [0u32; N];
        let mut found = 0;
        for i in 0..1u32 << 24 {
            let net = v4_net(0x0a00_0000 + i, 32);
            if tables.dealer(&net) != 0 {
                continue;
            }
            let mut h = fnv::FnvHasher::default();
            net.hash(&mut h);
            residues[(h.finish() % N as u64) as usize] += 1;
            found += 1;
            if found == 4096 {
                break;
            }
        }
        assert_eq!(found, 4096);
        assert!(
            residues.iter().all(|&c| c > 0),
            "low map-hash bits of shard 0: {residues:?}"
        );
    }

    #[test]
    fn add_path_ids_share_one_shard() {
        // ADD-PATH: 64 path IDs of one prefix are one destination, so they
        // must all go to the shard `dealer` picks for the `Nlri`, and each
        // withdraw must find its path there. A dealer that hashed the path ID
        // would put them all in one shard with probability 255^-63.
        let tables = TableManager::with_destination_limit(table::MAX_NUM_SHARDS, 1 << 20);
        let src = make_peer_source("198.51.100.4", "198.51.100.254", 65004);
        let nlri = v4_net(0x0a63_0000, 24); // 10.99.0.0/24
        let shard = tables.dealer(&nlri);
        let path = |path_id| packet::PathNlri {
            path_id,
            nlri: nlri.clone(),
        };
        for id in 1..=64u32 {
            assert!(!tables.insert_route(
                src.clone(),
                Family::IPV4,
                path(id),
                Some(packet::bgp::Nexthop::V4(Ipv4Addr::new(192, 0, 2, 1))),
                Arc::new(packet::PathAttributes::default()),
                None,
                0u32,
            ));
        }
        for s in 0..tables.num_shards() {
            let expect: &[packet::Nlri] = if s == shard {
                std::slice::from_ref(&nlri)
            } else {
                &[]
            };
            assert_eq!(shard_nets(&tables, s), expect, "shard {s}");
        }
        let dests = tables.collect_paths(table::TableQuery::Global, Family::IPV4, vec![], false);
        assert_eq!(dests.len(), 1);
        assert_eq!(dests[0].paths.len(), 64);

        for id in 1..=64u32 {
            tables.remove_route(src.clone(), Family::IPV4, path(id), None, 0u32);
        }
        for s in 0..tables.num_shards() {
            assert!(shard_nets(&tables, s).is_empty(), "shard {s}");
        }
    }

    // --- Keyed maps (in-shard HashDoS) ---

    #[test]
    fn nexthop_and_peer_maps_are_keyed() {
        // Type checks: the unreachable-next-hop set (next hops chosen by
        // neighbors) and the per-shard peer maps (dynamic-neighbor
        // addresses) use the keyed aliases; a move back to FNV fails to
        // compile.
        fn keyed_set<T>(_: &table::KeyedHashSet<T>) {}
        fn keyed_map<K, V>(_: &table::KeyedHashMap<K, V>) {}
        let tables = TableManager::new(2);
        keyed_set(&tables.nexthop_invalid.load());
        let s0 = tables.shards[0].lock().unwrap();
        let s1 = tables.shards[1].lock().unwrap();
        keyed_map(&s0.peer_event_tx);
        keyed_map(&s0.addpath);

        // Every map has its own key, also across shards of one manager: an
        // unkeyed or shared-key hasher would make all 16 agree.
        let addrs: Vec<IpAddr> = (1..=16u16)
            .map(|i| IpAddr::V6(std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, i)))
            .collect();
        let differ = |h1: &RandomState, h2: &RandomState| {
            addrs
                .iter()
                .filter(|a| h1.hash_one(a) != h2.hash_one(a))
                .count()
        };
        assert!(differ(s0.peer_event_tx.hasher(), s1.peer_event_tx.hasher()) >= 15);
        assert!(differ(s0.addpath.hasher(), s1.addpath.hasher()) >= 15);
        assert!(differ(s0.peer_event_tx.hasher(), s0.addpath.hasher()) >= 15);
        let other = TableManager::new(1);
        assert!(
            differ(
                tables.nexthop_invalid.load().hasher(),
                other.nexthop_invalid.load().hasher()
            ) >= 15
        );
    }

    #[test]
    fn peer_stats_map_is_keyed_and_sums_shards() {
        // SEC-001: ListPeer passes every address in `Global.peers`, which a
        // dynamic neighbor chooses, so the result map is keyed; a move back
        // to FNV fails to compile, an unkeyed or shared key fails the count.
        fn keyed_map<K, V>(_: &table::KeyedHashMap<K, V>) {}
        let tables = TableManager::new(4);
        let a = make_peer_source("192.0.2.1", "192.0.2.254", 64513);
        let b = make_peer_source("192.0.2.2", "192.0.2.254", 64514);
        let idle: IpAddr = "192.0.2.3".parse().unwrap();
        for i in 0..40 {
            insert_v4_route(
                &tables,
                a.clone(),
                &format!("198.51.100.{i}/32"),
                "192.0.2.1",
            );
        }
        for i in 0..5 {
            insert_v4_route(
                &tables,
                b.clone(),
                &format!("203.0.113.{i}/32"),
                "192.0.2.2",
            );
        }
        let addrs = [a.remote_addr, b.remote_addr, idle];
        let s1 = tables.collect_peer_stats(&addrs);
        keyed_map(&s1);
        // Counts are summed over the 4 shards; a peer without routes is absent.
        let v4 = |addr: &IpAddr| {
            s1.get(addr)
                .and_then(|m| m.get(&Family::IPV4))
                .map(|s| (s.received, s.accepted))
        };
        assert_eq!(s1.len(), 2);
        assert_eq!(v4(&a.remote_addr), Some((40, 40)));
        assert_eq!(v4(&b.remote_addr), Some((5, 5)));
        assert_eq!(v4(&idle), None);

        let s2 = tables.collect_peer_stats(&addrs);
        let probes: Vec<IpAddr> = (1..=16u16)
            .map(|i| IpAddr::V6(std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, i)))
            .collect();
        let differ = probes
            .iter()
            .filter(|p| s1.hasher().hash_one(p) != s2.hasher().hash_one(p))
            .count();
        assert!(differ >= 15);
    }

    #[test]
    fn adj_rib_in_events_carry_addpath_per_peer_and_family() {
        // PERF-1: the notify helpers skip the `addpath` lookup when nobody
        // subscribes; a subscriber must still see each peer's negotiated
        // ADD-PATH state, pre- and post-policy, on announce and withdraw.
        let tables = TableManager::new(2);
        let ap = make_peer_source("192.0.2.1", "192.0.2.254", 64513);
        let plain = make_peer_source("192.0.2.2", "192.0.2.254", 64514);
        let _rx_ap =
            tables.register_peer(ap.remote_addr, [Family::IPV4].into_iter().collect(), |_| {});
        let _rx_plain = tables.register_peer(plain.remote_addr, FnvHashSet::default(), |_| {});

        // With no subscriber, routes are still stored.
        insert_v4_route(&tables, ap.clone(), "198.51.100.0/24", "192.0.2.1");
        assert_eq!(
            tables
                .collect_paths(table::TableQuery::Global, Family::IPV4, vec![], false)
                .len(),
            1
        );

        let mut sub = tables.subscribe(false);
        for src in [&ap, &plain] {
            insert_v4_route(&tables, src.clone(), "203.0.113.0/24", "192.0.2.1");
            tables.remove_route(
                src.clone(),
                Family::IPV4,
                packet::PathNlri::new("203.0.113.0/24".parse().unwrap()),
                None,
                0u32,
            );
        }
        let mut seen = Vec::new();
        while let Ok(ev) = sub.rx.try_recv() {
            match ev {
                BgpEvent::AdjRibIn(c) => {
                    seen.push(("pre", c.source.remote_addr, c.attrs.is_some(), c.addpath))
                }
                BgpEvent::AdjRibInPost(c) => {
                    seen.push(("post", c.source.remote_addr, c.attrs.is_some(), c.addpath))
                }
                _ => {}
            }
        }
        let (a, p) = (ap.remote_addr, plain.remote_addr);
        assert_eq!(
            seen,
            vec![
                ("pre", a, true, true),
                ("post", a, true, true),
                ("pre", a, false, true),
                ("post", a, false, true),
                ("pre", p, true, false),
                ("post", p, true, false),
                ("pre", p, false, false),
                ("post", p, false, false),
            ]
        );
    }

    #[test]
    fn list_paths_are_complete_for_many_keys() {
        // ListPath (global and adj-in) walks every shard's keyed destination
        // map, so its order differs per manager; the content must not.
        let a = make_peer_source("192.0.2.1", "192.0.2.254", 64513);
        let b = make_peer_source("192.0.2.2", "192.0.2.254", 64514);
        let summary = |tables: &TableManager, q: table::TableQuery| {
            let mut v: Vec<(String, Vec<IpAddr>)> = tables
                .collect_paths(q, Family::IPV4, vec![], false)
                .into_iter()
                .map(|d| {
                    let mut s: Vec<IpAddr> = d.paths.iter().map(|p| p.source.remote_addr).collect();
                    s.sort();
                    (d.net.to_string(), s)
                })
                .collect();
            let n = v.len();
            v.sort();
            v.dedup_by(|x, y| x.0 == y.0);
            assert_eq!(v.len(), n, "a net listed twice");
            v
        };
        let mut first = None;
        for _ in 0..16 {
            let tables = TableManager::new(4);
            for i in 0..64u8 {
                let net = format!("198.18.{i}.0/24");
                insert_v4_route(&tables, a.clone(), &net, "192.0.2.1");
                if i % 2 == 0 {
                    insert_v4_route(&tables, b.clone(), &net, "192.0.2.2");
                }
            }
            let got = (
                summary(&tables, table::TableQuery::Global),
                summary(&tables, table::TableQuery::AdjIn(b.remote_addr)),
            );
            assert_eq!(got.0.len(), 64);
            assert_eq!(got.1.len(), 32);
            assert!(got.1.iter().all(|(_, s)| *s == vec![b.remote_addr]));
            match &first {
                None => first = Some(got),
                Some(f) => assert_eq!(&got, f),
            }
        }
    }
}
