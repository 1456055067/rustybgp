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
// implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Outbound UPDATE batching for a BGP peer.
//!
//! Pure logic — no async, no I/O. Accumulates route changes and produces
//! BGP UPDATE messages ready for encoding.

use fnv::FnvHashMap;
use rustybgp_packet::bgp::{self, Family, Nexthop};
use rustybgp_packet::{self as packet};
use rustybgp_table::{KeyedHashMap, KeyedHashSet};
use std::collections::hash_map::Entry;
use std::sync::Arc;

type AttrKey = (Arc<packet::PathAttributes>, Option<Nexthop>);
/// Drain grouping by attribute content. Keyed: a neighbor chooses the
/// attribute bytes (communities, AS_PATH) of the routes it sends, so an
/// unkeyed hash would let it make every grouping insert probe a long run.
type AttrGroups = KeyedHashMap<AttrKey, Vec<packet::PathNlri>>;
/// (nlri, attr, nexthop, advertised).  `advertised` is true when the peer may
/// already hold a version of this (path_id, nlri) route from an earlier drain,
/// so cancelling this reach must still send a withdraw.
type ReachValue = (
    packet::Nlri,
    Arc<packet::PathAttributes>,
    Option<Nexthop>,
    bool,
);

pub(crate) struct PendingTx {
    // Key is (dest_id, path_id): integer keys hash much cheaper than PathNlri
    // (which embeds the full Nlri enum).  The Nlri is carried in the value and
    // reconstructed into PathNlri only when draining into UPDATE messages.
    reach: FnvHashMap<(u32, u32), ReachValue>,
    unreach: FnvHashMap<(u32, u32), packet::Nlri>,
    /// Withdrawals displaced from `unreach` because a *different* prefix reused
    /// the same (dest_id, path_id) key before the drain (dest_id reuse).
    /// Keyed by (path_id, nlri) so supersede/dedup are O(1).  Empty in the
    /// common case; drained together with `unreach`.  Bounded by the routes
    /// the peer holds: only withdrawals of routes the peer may have received
    /// are ever queued (see `reach()`'s `advertised`).  Keyed by NLRI, which
    /// a neighbor chooses, so the hasher is keyed too.
    unreach_displaced: KeyedHashSet<(u32, packet::Nlri)>,
    pending_eor: bool,
    addpath_tx: bool,
    /// Pre-built UPDATE messages from the initial dump.  Drained first by
    /// `drain_messages()` before incremental reach/unreach processing.
    buffered: Vec<bgp::Message>,
}

impl PendingTx {
    pub(crate) fn new(addpath_tx: bool) -> Self {
        PendingTx {
            reach: FnvHashMap::default(),
            unreach: FnvHashMap::default(),
            unreach_displaced: KeyedHashSet::default(),
            pending_eor: false,
            addpath_tx,
            buffered: Vec::new(),
        }
    }

    pub(crate) fn addpath_tx(&self) -> bool {
        self.addpath_tx
    }

    /// Enqueue pre-built UPDATE messages from the initial dump.
    /// These are emitted before any incremental reach/unreach in `drain_messages()`.
    pub(crate) fn buffer_messages(&mut self, msgs: Vec<bgp::Message>) {
        self.buffered.extend(msgs);
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.buffered.is_empty()
            && self.reach.is_empty()
            && self.unreach.is_empty()
            && self.unreach_displaced.is_empty()
    }

    pub(crate) fn schedule_eor(&mut self) {
        self.pending_eor = true;
    }

    /// Queue an advertisement of `nlri` at (dest_id, path_id).
    ///
    /// `advertised` tells whether the peer may already hold a version of this
    /// route from an earlier drain (the caller's export state before it marks
    /// the route as sent).  When unsure, pass `true`: an extra withdraw is
    /// harmless, a lost one leaves a stale route at the peer.
    pub(crate) fn reach(
        &mut self,
        dest_id: u32,
        nlri: packet::Nlri,
        path_id: u32,
        nexthop: Option<Nexthop>,
        attr: Arc<packet::PathAttributes>,
        advertised: bool,
    ) {
        let key = (dest_id, if self.addpath_tx { path_id } else { 0 });
        // Set when this reach replaces a withdraw that the peer has not seen
        // yet: the peer then still holds the old version of the route.
        let mut inherited = false;
        // RFC 4271 §9.2: a route withdrawn from the Loc-RIB must be withdrawn
        // from every peer it was advertised to.  dest_ids are reused as soon
        // as they are freed, so a pending withdraw at this key may belong to a
        // *different* prefix; only a withdraw of the same prefix is cancelled
        // by this reach, any other one is kept in `unreach_displaced`.
        if let Some(old) = self.unreach.remove(&key) {
            if old == nlri {
                inherited = true;
            } else {
                self.unreach_displaced.insert((key.1, old));
            }
        }
        let nlri = if self.unreach_displaced.is_empty() {
            nlri
        } else {
            // The prefix is re-advertised under a new dest_id: its displaced
            // withdraw is superseded (avoids withdraw + reach churn).
            let k = (key.1, nlri);
            if self.unreach_displaced.remove(&k) {
                inherited = true;
            }
            k.1
        };
        match self.reach.entry(key) {
            Entry::Occupied(mut e) => {
                let old = e.get_mut();
                if old.0 == nlri {
                    // Replacing a pending reach of the same route: no drain
                    // happened in between, so whether the peer holds it is
                    // already recorded in the pending entry.  The caller's
                    // export state counts the pending reach itself as sent,
                    // so it is not used here; otherwise announce/update/
                    // withdraw churn would queue withdrawals for routes the
                    // peer never received.
                    let held = old.3 || inherited;
                    *old = (nlri, attr, nexthop, held);
                } else {
                    // A pending reach of a different prefix at this key: that
                    // prefix's dest_id was freed, so it must not be sent.  If
                    // the peer may hold it, keep a withdraw for it.
                    let held = advertised || inherited;
                    let (old_nlri, _, _, old_held) =
                        std::mem::replace(old, (nlri, attr, nexthop, held));
                    if old_held {
                        self.unreach_displaced.insert((key.1, old_nlri));
                    }
                }
            }
            Entry::Vacant(e) => {
                e.insert((nlri, attr, nexthop, advertised || inherited));
            }
        }
    }

    pub(crate) fn unreach(&mut self, dest_id: u32, nlri: packet::Nlri, path_id: u32) {
        let key = (dest_id, if self.addpath_tx { path_id } else { 0 });
        // RFC 4271 §9.2: never cancel a pending reach of a different prefix
        // that reused this dest_id; only the same prefix's reach is dropped.
        if let Entry::Occupied(e) = self.reach.entry(key)
            && e.get().0 == nlri
        {
            let (_, _, _, held) = e.remove();
            if !held {
                // RFC 4271 §9.2 only requires withdrawing routes that were
                // advertised.  The peer never received this one: cancelling
                // the reach is enough, and a withdraw would let a churning
                // upstream grow the pending state without bound.
                // "Not sent in this session" is enough even when the peer
                // is a GR/LLGR helper that retained this prefix from the
                // previous session: EOR is scheduled at session setup, so
                // the first drain of a fresh session carries the initial
                // dump and ends with EOR, ahead of any later incremental
                // drain.  That EOR purges every retained (stale) route not
                // re-advertised in this session (RFC 4724 §4.2, RFC 9494
                // §4.2), this one included.
                return;
            }
        }
        let nlri = if self.unreach_displaced.is_empty() {
            nlri
        } else {
            // Avoid sending the same withdraw twice.
            let k = (key.1, nlri);
            self.unreach_displaced.remove(&k);
            k.1
        };
        match self.unreach.entry(key) {
            Entry::Occupied(mut e) => {
                if *e.get() != nlri {
                    // dest_id reuse: keep both withdrawals.
                    let old = e.insert(nlri);
                    self.unreach_displaced.insert((key.1, old));
                }
            }
            Entry::Vacant(e) => {
                e.insert(nlri);
            }
        }
    }

    /// Drain pending changes into BGP UPDATE messages.
    ///
    /// Returns a list of UPDATE messages ready for encoding. The caller is
    /// responsible for encoding and writing them to the wire.
    pub(crate) fn drain_messages(&mut self, family: Family) -> Vec<bgp::Message> {
        // Start with pre-built messages from the initial dump (GroupedSink).
        let mut messages = std::mem::take(&mut self.buffered);

        // 1. Withdrawals
        if !self.unreach.is_empty() || !self.unreach_displaced.is_empty() {
            // Take the displaced set rather than drain() it, so the capacity
            // it reached during a withdraw storm is freed (an empty default
            // set allocates nothing).
            let displaced = std::mem::take(&mut self.unreach_displaced);
            let mut entries: Vec<packet::PathNlri> =
                Vec::with_capacity(displaced.len() + self.unreach.len());
            entries.extend(
                displaced
                    .into_iter()
                    .map(|(path_id, nlri)| packet::PathNlri { path_id, nlri }),
            );
            entries.extend(
                self.unreach
                    .drain()
                    .map(|((_, path_id), nlri)| packet::PathNlri { path_id, nlri }),
            );
            messages.push(bgp::Message::Update(bgp::Update::Unreach {
                family,
                entries,
            }));
        }

        // 2. Reach updates: drain reach into a temporary (attr, nexthop) grouping,
        //    then emit one UPDATE per group.  Grouping by content maximises the
        //    number of NLRIs per UPDATE message.
        if !self.reach.is_empty() {
            let mut grouped = AttrGroups::default();
            for ((_, path_id), (nlri, attr, nexthop, _)) in self.reach.drain() {
                grouped
                    .entry((attr, nexthop))
                    .or_default()
                    .push(packet::PathNlri { path_id, nlri });
            }

            for ((attr, nexthop), entries) in grouped {
                messages.push(bgp::Message::Update(bgp::Update::Reach {
                    family,
                    entries,
                    nexthop,
                    attr,
                }));
            }
        }

        // EOR: reach and unreach are fully drained above, so emit EOR if scheduled.
        if self.pending_eor {
            self.pending_eor = false;
            messages.push(bgp::Message::eor(family));
        }

        messages
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fnv::FnvHashSet;
    use std::hash::BuildHasher;
    use std::net::Ipv4Addr;
    use std::str::FromStr;

    fn nlri(net: &str) -> packet::Nlri {
        packet::Nlri::from_str(net).unwrap()
    }

    fn attr(origin: u32) -> Arc<packet::PathAttributes> {
        Arc::new(packet::PathAttributes::new(vec![
            packet::Attribute::new_with_value(packet::Attribute::ORIGIN, origin).unwrap(),
        ]))
    }

    fn nh() -> Option<Nexthop> {
        Some(Nexthop::V4(Ipv4Addr::new(10, 0, 0, 1)))
    }

    #[test]
    fn insert_and_drain_reach() {
        let mut p = PendingTx::new(false);
        p.reach(1, nlri("10.0.0.0/24"), 0, nh(), attr(0), true);
        p.reach(2, nlri("20.0.0.0/24"), 0, nh(), attr(0), true);

        assert!(!p.is_empty());
        let msgs = p.drain_messages(Family::IPV4);
        // Same attributes → batched into 1 UPDATE
        assert_eq!(msgs.len(), 1);
        if let bgp::Message::Update(bgp::Update::Reach { entries, .. }) = &msgs[0] {
            assert_eq!(entries.len(), 2);
        } else {
            panic!("expected Update");
        }
        assert!(p.is_empty());
    }

    #[test]
    fn insert_and_drain_withdrawal() {
        let mut p = PendingTx::new(false);
        p.unreach(1, nlri("10.0.0.0/24"), 0);

        let msgs = p.drain_messages(Family::IPV4);
        // withdrawal
        assert_eq!(msgs.len(), 1);
        if let bgp::Message::Update(bgp::Update::Unreach { entries, .. }) = &msgs[0] {
            assert!(!entries.is_empty());
        } else {
            panic!("expected Update");
        }
        assert!(p.is_empty());
    }

    #[test]
    fn withdrawal_cancels_pending_reach() {
        let mut p = PendingTx::new(false);
        p.reach(1, nlri("10.0.0.0/24"), 0, nh(), attr(0), true);
        p.unreach(1, nlri("10.0.0.0/24"), 0);

        let msgs = p.drain_messages(Family::IPV4);
        // withdrawal
        assert_eq!(msgs.len(), 1);
        if let bgp::Message::Update(bgp::Update::Unreach { entries, .. }) = &msgs[0] {
            assert!(!entries.is_empty());
        } else {
            panic!("expected Update");
        }
    }

    #[test]
    fn different_attrs_separate_buckets() {
        let mut p = PendingTx::new(false);
        p.reach(1, nlri("10.0.0.0/24"), 0, nh(), attr(0), true); // origin=IGP
        p.reach(2, nlri("20.0.0.0/24"), 0, nh(), attr(1), true); // origin=EGP

        let msgs = p.drain_messages(Family::IPV4);
        // Different attributes → 2 UPDATEs
        assert_eq!(msgs.len(), 2);
    }

    #[test]
    fn same_attr_reinsert_is_noop() {
        let mut p = PendingTx::new(true);
        p.reach(1, nlri("10.0.0.0/24"), 1, nh(), attr(0), true);
        p.reach(2, nlri("20.0.0.0/24"), 1, nh(), attr(0), true);

        // Re-insert 20.0.0.0/24 with same attr → no duplicate in drain
        p.reach(2, nlri("20.0.0.0/24"), 1, nh(), attr(0), true);

        let msgs = p.drain_messages(Family::IPV4);
        // 1 UPDATE (both prefixes, same attr)
        assert_eq!(msgs.len(), 1);
        if let bgp::Message::Update(bgp::Update::Reach { entries, .. }) = &msgs[0] {
            assert_eq!(entries.len(), 2);
        } else {
            panic!("expected reach Update");
        }
    }

    #[test]
    fn attr_update_moves_between_buckets() {
        let mut p = PendingTx::new(true);
        p.reach(1, nlri("10.0.0.0/24"), 1, nh(), attr(0), true); // origin=IGP
        p.reach(2, nlri("20.0.0.0/24"), 1, nh(), attr(0), true); // origin=IGP

        // Change 20.0.0.0/24 to origin=EGP → separate UPDATE
        p.reach(2, nlri("20.0.0.0/24"), 1, nh(), attr(1), true);

        // Drain and verify: 2 UPDATEs with correct NLRIs
        let msgs = p.drain_messages(Family::IPV4);
        let mut origins: Vec<u32> = Vec::new();
        for msg in &msgs {
            if let bgp::Message::Update(bgp::Update::Reach { entries, attr, .. }) = msg
                && !entries.is_empty()
            {
                let origin = attr
                    .iter()
                    .find(|a| a.code() == packet::Attribute::ORIGIN)
                    .and_then(|a| a.value())
                    .unwrap();
                origins.push(origin);
            }
        }
        origins.sort();
        assert_eq!(origins, vec![0, 1]); // both IGP and EGP present
    }

    #[test]
    fn withdraw_then_readvertise() {
        let mut p = PendingTx::new(false);
        p.reach(1, nlri("10.0.0.0/24"), 0, nh(), attr(0), true);
        p.unreach(1, nlri("10.0.0.0/24"), 0);
        p.reach(1, nlri("10.0.0.0/24"), 0, nh(), attr(0), true);

        // The final state is a reach (withdrawal was cancelled by re-advertisement)
        let msgs = p.drain_messages(Family::IPV4);
        assert!(msgs
            .iter()
            .any(|m| matches!(m, bgp::Message::Update(bgp::Update::Reach { entries, .. }) if !entries.is_empty())));
        assert!(
            !msgs
                .iter()
                .any(|m| matches!(m, bgp::Message::Update(bgp::Update::Unreach { .. })))
        );
    }

    #[test]
    fn eor_generated_when_empty() {
        let mut p = PendingTx::new(false);
        // No auto-EOR: new() starts with pending_eor=false
        assert!(p.drain_messages(Family::IPV4).is_empty());
        // schedule_eor causes EOR to be emitted
        p.schedule_eor();
        let msgs = p.drain_messages(Family::IPV4);
        assert_eq!(msgs.len(), 1);
        assert!(
            matches!(
                &msgs[0],
                bgp::Message::Update(bgp::Update::EndOfRib(Family::IPV4))
            ),
            "expected EndOfRib(IPV4)"
        );
        // Not generated again
        let msgs = p.drain_messages(Family::IPV4);
        assert!(msgs.is_empty());
    }

    #[test]
    fn eor_follows_last_reach() {
        let mut p = PendingTx::new(false);
        p.reach(1, nlri("10.0.0.0/24"), 0, nh(), attr(0), true);
        p.schedule_eor();
        // Drain produces reach UPDATE + EOR
        let msgs = p.drain_messages(Family::IPV4);
        assert_eq!(msgs.len(), 2);
        // First: reach
        if let bgp::Message::Update(bgp::Update::Reach { entries, .. }) = &msgs[0] {
            assert!(!entries.is_empty());
        } else {
            panic!("expected reach Update");
        }
        // Second: EOR
        assert!(
            matches!(
                &msgs[1],
                bgp::Message::Update(bgp::Update::EndOfRib(Family::IPV4))
            ),
            "expected EndOfRib(IPV4)"
        );
    }

    #[test]
    fn same_attr_different_nexthop_separate_updates() {
        let mut p = PendingTx::new(false);
        let nh1 = Some(Nexthop::V4(Ipv4Addr::new(10, 0, 0, 1)));
        let nh2 = Some(Nexthop::V4(Ipv4Addr::new(10, 0, 0, 2)));
        // Two NLRIs, same attr, different nexthop (MP families: nexthop not in attr)
        p.reach(1, nlri("10.0.0.0/24"), 0, nh1, attr(0), true);
        p.reach(2, nlri("20.0.0.0/24"), 0, nh2, attr(0), true);

        let msgs = p.drain_messages(Family::IPV4);
        // Must produce 2 separate Reach UPDATEs + EOR
        let reach_msgs: Vec<_> = msgs
            .iter()
            .filter(|m| matches!(m, bgp::Message::Update(bgp::Update::Reach { .. })))
            .collect();
        assert_eq!(reach_msgs.len(), 2, "expected 2 separate Reach UPDATEs");
        // Each UPDATE carries exactly one NLRI with the correct nexthop
        for m in reach_msgs {
            if let bgp::Message::Update(bgp::Update::Reach {
                entries, nexthop, ..
            }) = m
            {
                assert_eq!(entries.len(), 1);
                let nlri_str = format!("{}", entries[0].nlri);
                if nlri_str.contains("10.0.0.0") {
                    assert_eq!(*nexthop, nh1);
                } else {
                    assert_eq!(*nexthop, nh2);
                }
            }
        }
    }

    #[test]
    fn nexthop_change_updates_pending() {
        let mut p = PendingTx::new(false);
        let nh1 = Some(Nexthop::V4(Ipv4Addr::new(10, 0, 0, 1)));
        let nh2 = Some(Nexthop::V4(Ipv4Addr::new(10, 0, 0, 2)));
        p.reach(1, nlri("10.0.0.0/24"), 0, nh1, attr(0), true);
        // Same attr, different nexthop — must not be a no-op
        p.reach(1, nlri("10.0.0.0/24"), 0, nh2, attr(0), true);

        let msgs = p.drain_messages(Family::IPV4);
        if let bgp::Message::Update(bgp::Update::Reach { nexthop, .. }) = &msgs[0] {
            assert_eq!(*nexthop, nh2);
        } else {
            panic!("expected reach Update");
        }
    }

    #[test]
    fn schedule_eor_triggers_again() {
        let mut p = PendingTx::new(false);
        // No auto-EOR: first drain returns empty
        assert!(p.drain_messages(Family::IPV4).is_empty());
        // schedule_eor causes EOR to be emitted
        p.schedule_eor();
        let msgs = p.drain_messages(Family::IPV4);
        assert_eq!(msgs.len(), 1);
        assert!(matches!(
            &msgs[0],
            bgp::Message::Update(bgp::Update::EndOfRib(Family::IPV4))
        ));
        // No EOR on subsequent drain
        assert!(p.drain_messages(Family::IPV4).is_empty());
        // schedule_eor causes EOR to be emitted again
        p.schedule_eor();
        let msgs = p.drain_messages(Family::IPV4);
        assert_eq!(msgs.len(), 1);
        assert!(matches!(
            &msgs[0],
            bgp::Message::Update(bgp::Update::EndOfRib(Family::IPV4))
        ));
    }

    #[test]
    fn addpath_false_normalizes_path_id_to_zero() {
        let mut p = PendingTx::new(false);
        // path_id=42 with addpath disabled → key is path_id=0
        p.reach(1, nlri("10.0.0.0/24"), 42, nh(), attr(0), true);
        // path_id=0 → same key, overwrites with attr(1)
        p.reach(1, nlri("10.0.0.0/24"), 0, nh(), attr(1), true);

        let msgs = p.drain_messages(Family::IPV4);
        let reach_msgs: Vec<_> = msgs
            .iter()
            .filter(|m| matches!(m, bgp::Message::Update(bgp::Update::Reach { .. })))
            .collect();
        // One entry, not two — both inserts hit the same key
        assert_eq!(reach_msgs.len(), 1);
        if let bgp::Message::Update(bgp::Update::Reach { entries, attr, .. }) = reach_msgs[0] {
            assert_eq!(entries.len(), 1);
            assert_eq!(entries[0].path_id, 0);
            // attr(1) (the second insert) wins
            let origin: u32 = attr
                .iter()
                .find(|a| a.code() == packet::Attribute::ORIGIN)
                .and_then(|a| a.value())
                .unwrap();
            assert_eq!(origin, 1);
        } else {
            panic!("expected reach Update");
        }
    }

    #[test]
    fn addpath_different_path_ids_are_separate_entries() {
        let mut p = PendingTx::new(true);
        // Same NLRI, different path_ids → separate keys under Add-Path
        p.reach(1, nlri("10.0.0.0/24"), 1, nh(), attr(0), true);
        p.reach(1, nlri("10.0.0.0/24"), 2, nh(), attr(0), true);

        let msgs = p.drain_messages(Family::IPV4);
        let reach_msgs: Vec<_> = msgs
            .iter()
            .filter(|m| matches!(m, bgp::Message::Update(bgp::Update::Reach { .. })))
            .collect();
        // Same attr+nexthop → batched into 1 UPDATE with 2 path entries
        assert_eq!(reach_msgs.len(), 1);
        if let bgp::Message::Update(bgp::Update::Reach { entries, .. }) = reach_msgs[0] {
            assert_eq!(entries.len(), 2);
            let mut ids: Vec<u32> = entries.iter().map(|e| e.path_id).collect();
            ids.sort();
            assert_eq!(ids, vec![1, 2]);
        } else {
            panic!("expected reach Update");
        }
    }

    #[test]
    fn buffered_messages_drained_before_reach() {
        let mut p = PendingTx::new(false);
        p.drain_messages(Family::IPV4); // no-op (pending_eor starts false)
        // Simulate pre-built messages from GroupedSink (initial dump).
        p.buffer_messages(vec![bgp::Message::Update(bgp::Update::Reach {
            family: Family::IPV4,
            entries: vec![packet::PathNlri::new(nlri("10.0.0.0/24"))],
            nexthop: nh(),
            attr: attr(0),
        })]);
        // An incremental reach that arrived after the initial dump.
        p.reach(1, nlri("20.0.0.0/24"), 0, nh(), attr(0), true);

        let msgs = p.drain_messages(Family::IPV4);
        // buffered (10.0.0.0/24) must come before incremental (20.0.0.0/24).
        assert_eq!(msgs.len(), 2);
        let first_nlri = if let bgp::Message::Update(bgp::Update::Reach { entries, .. }) = &msgs[0]
        {
            entries[0].nlri.to_string()
        } else {
            panic!("expected Reach");
        };
        assert!(first_nlri.contains("10.0.0.0"), "buffered must be first");
    }

    #[test]
    fn buffered_emptied_after_drain() {
        let mut p = PendingTx::new(false);
        p.drain_messages(Family::IPV4); // no-op (pending_eor starts false)
        p.buffer_messages(vec![bgp::Message::Update(bgp::Update::Reach {
            family: Family::IPV4,
            entries: vec![packet::PathNlri::new(nlri("10.0.0.0/24"))],
            nexthop: nh(),
            attr: attr(0),
        })]);

        assert!(!p.is_empty());
        p.drain_messages(Family::IPV4);
        assert!(p.is_empty());
    }

    #[test]
    fn addpath_includes_path_id() {
        let mut p = PendingTx::new(true);
        p.reach(1, nlri("10.0.0.0/24"), 42, nh(), attr(0), true);

        let msgs = p.drain_messages(Family::IPV4);
        if let bgp::Message::Update(bgp::Update::Reach { entries, .. }) = &msgs[0] {
            assert_eq!(entries[0].path_id, 42);
        } else {
            panic!("expected Update");
        }
    }

    /// (index of the message, NLRI string) for each entry in a drain.
    type Seen = Vec<(usize, String)>;

    /// Collect (withdrawn, reached) NLRI strings from a drain, with the index
    /// of the message each appeared in (to check ordering).
    fn collect(msgs: &[bgp::Message]) -> (Seen, Seen) {
        let mut withdrawn = Vec::new();
        let mut reached = Vec::new();
        for (i, m) in msgs.iter().enumerate() {
            match m {
                bgp::Message::Update(bgp::Update::Unreach { entries, .. }) => {
                    withdrawn.extend(entries.iter().map(|e| (i, e.nlri.to_string())));
                }
                bgp::Message::Update(bgp::Update::Reach { entries, .. }) => {
                    reached.extend(entries.iter().map(|e| (i, e.nlri.to_string())));
                }
                _ => {}
            }
        }
        (withdrawn, reached)
    }

    fn names(v: &[(usize, String)]) -> Vec<String> {
        let mut n: Vec<String> = v.iter().map(|(_, s)| s.clone()).collect();
        n.sort();
        n
    }

    #[test]
    fn reused_dest_id_reach_does_not_cancel_other_prefix_withdraw() {
        // A (dest_id 1) withdrawn, dest_id 1 freed and reused by B before drain.
        let mut p = PendingTx::new(false);
        p.unreach(1, nlri("192.0.2.0/24"), 0);
        p.reach(1, nlri("198.51.100.0/24"), 0, nh(), attr(0), true);

        let (w, r) = collect(&p.drain_messages(Family::IPV4));
        assert_eq!(names(&w), vec!["192.0.2.0/24".to_string()]);
        assert_eq!(names(&r), vec!["198.51.100.0/24".to_string()]);
        assert!(p.is_empty());
    }

    #[test]
    fn reused_dest_id_reach_does_not_cancel_other_prefix_withdraw_addpath() {
        let mut p = PendingTx::new(true);
        p.unreach(1, nlri("192.0.2.0/24"), 7);
        p.reach(1, nlri("198.51.100.0/24"), 7, nh(), attr(0), true);

        let msgs = p.drain_messages(Family::IPV4);
        let mut wd = Vec::new();
        for m in &msgs {
            if let bgp::Message::Update(bgp::Update::Unreach { entries, .. }) = m {
                wd.extend(entries.iter().cloned());
            }
        }
        assert_eq!(
            wd,
            vec![packet::PathNlri {
                path_id: 7,
                nlri: nlri("192.0.2.0/24")
            }]
        );
        let (_, r) = collect(&msgs);
        assert_eq!(names(&r), vec!["198.51.100.0/24".to_string()]);
    }

    #[test]
    fn reused_dest_id_withdraw_does_not_cancel_other_prefix_reach() {
        let mut p = PendingTx::new(false);
        p.reach(1, nlri("198.51.100.0/24"), 0, nh(), attr(0), true);
        p.unreach(1, nlri("192.0.2.0/24"), 0);

        let (w, r) = collect(&p.drain_messages(Family::IPV4));
        assert_eq!(names(&w), vec!["192.0.2.0/24".to_string()]);
        assert_eq!(names(&r), vec!["198.51.100.0/24".to_string()]);
    }

    #[test]
    fn reused_dest_id_two_withdrawals_both_sent() {
        let mut p = PendingTx::new(false);
        p.unreach(1, nlri("192.0.2.0/24"), 0);
        p.unreach(1, nlri("198.51.100.0/24"), 0);

        let (w, r) = collect(&p.drain_messages(Family::IPV4));
        assert_eq!(
            names(&w),
            vec!["192.0.2.0/24".to_string(), "198.51.100.0/24".to_string()]
        );
        assert!(r.is_empty());
    }

    #[test]
    fn displaced_withdraw_superseded_by_readvertise_under_new_dest_id() {
        let mut p = PendingTx::new(false);
        p.unreach(1, nlri("192.0.2.0/24"), 0);
        p.reach(1, nlri("198.51.100.0/24"), 0, nh(), attr(0), true);
        // A comes back under a fresh dest_id before the drain.
        p.reach(2, nlri("192.0.2.0/24"), 0, nh(), attr(0), true);

        let (w, r) = collect(&p.drain_messages(Family::IPV4));
        // Any withdraw of A that is kept must precede A's reach.
        for (wi, wn) in &w {
            assert_eq!(wn, "192.0.2.0/24");
            let ri = r.iter().find(|(_, n)| n == wn).map(|(i, _)| *i).unwrap();
            assert!(*wi < ri, "withdraw of A must precede its reach");
        }
        assert!(w.is_empty(), "displaced withdraw should be superseded");
        assert_eq!(
            names(&r),
            vec!["192.0.2.0/24".to_string(), "198.51.100.0/24".to_string()]
        );
    }

    #[test]
    fn displaced_withdraw_not_duplicated() {
        let mut p = PendingTx::new(false);
        p.unreach(1, nlri("192.0.2.0/24"), 0);
        p.reach(1, nlri("198.51.100.0/24"), 0, nh(), attr(0), true);
        p.reach(2, nlri("192.0.2.0/24"), 0, nh(), attr(0), true);
        p.unreach(2, nlri("192.0.2.0/24"), 0);

        let (w, r) = collect(&p.drain_messages(Family::IPV4));
        assert_eq!(names(&w), vec!["192.0.2.0/24".to_string()]);
        assert_eq!(names(&r), vec!["198.51.100.0/24".to_string()]);
    }

    #[test]
    fn displaced_withdraw_not_duplicated_on_repeat_unreach() {
        // Displaced A, then A withdrawn again at another key: one withdraw.
        let mut p = PendingTx::new(false);
        p.unreach(1, nlri("192.0.2.0/24"), 0);
        p.reach(1, nlri("198.51.100.0/24"), 0, nh(), attr(0), true);
        p.unreach(3, nlri("192.0.2.0/24"), 0);

        let (w, _) = collect(&p.drain_messages(Family::IPV4));
        assert_eq!(names(&w), vec!["192.0.2.0/24".to_string()]);
    }

    #[test]
    fn same_prefix_withdraw_cancelled_by_reach_at_same_key() {
        // Existing cancel semantics: withdraw + re-advertise of the same
        // prefix at the same key leaves only the reach.
        let mut p = PendingTx::new(false);
        p.unreach(1, nlri("192.0.2.0/24"), 0);
        p.reach(1, nlri("192.0.2.0/24"), 0, nh(), attr(0), true);

        let (w, r) = collect(&p.drain_messages(Family::IPV4));
        assert!(w.is_empty());
        assert_eq!(names(&r), vec!["192.0.2.0/24".to_string()]);
    }

    #[test]
    fn is_empty_accounts_for_displaced_withdrawals() {
        let mut p = PendingTx::new(false);
        p.unreach(1, nlri("192.0.2.0/24"), 0);
        p.reach(1, nlri("198.51.100.0/24"), 0, nh(), attr(0), true);
        // Drop the pending reach for B (same prefix) so only A's displaced
        // withdraw remains.
        p.unreach(1, nlri("198.51.100.0/24"), 0);
        p.drain_messages(Family::IPV4);
        assert!(p.is_empty());

        p.unreach(1, nlri("192.0.2.0/24"), 0);
        p.reach(1, nlri("198.51.100.0/24"), 0, nh(), attr(0), true);
        p.reach.clear();
        p.unreach.clear();
        assert!(
            !p.is_empty(),
            "displaced withdraw alone must keep it non-empty"
        );
        let (w, _) = collect(&p.drain_messages(Family::IPV4));
        assert_eq!(names(&w), vec!["192.0.2.0/24".to_string()]);
        assert!(p.is_empty());
    }

    /// Withdrawn PathNlri entries (in order) from a drain.
    fn withdrawn_entries(msgs: &[bgp::Message]) -> Vec<packet::PathNlri> {
        let mut wd = Vec::new();
        for m in msgs {
            if let bgp::Message::Update(bgp::Update::Unreach { entries, .. }) = m {
                wd.extend(entries.iter().cloned());
            }
        }
        wd
    }

    /// Reached PathNlri entries with their attribute Arc from a drain.
    fn reached_entries(
        msgs: &[bgp::Message],
    ) -> Vec<(packet::PathNlri, Arc<packet::PathAttributes>)> {
        let mut rc = Vec::new();
        for m in msgs {
            if let bgp::Message::Update(bgp::Update::Reach { entries, attr, .. }) = m {
                rc.extend(entries.iter().map(|e| (e.clone(), attr.clone())));
            }
        }
        rc
    }

    fn pn(path_id: u32, net: &str) -> packet::PathNlri {
        packet::PathNlri {
            path_id,
            nlri: nlri(net),
        }
    }

    #[test]
    fn reused_dest_id_addpath_per_path_id_collision() {
        // AddPath: A withdrawn on path_ids 1 and 2 at dest_id 1; B reuses
        // dest_id 1 only on path_id 1.  Both of A's withdrawals must survive.
        let mut p = PendingTx::new(true);
        p.unreach(1, nlri("192.0.2.0/24"), 1);
        p.unreach(1, nlri("192.0.2.0/24"), 2);
        p.reach(1, nlri("198.51.100.0/24"), 1, nh(), attr(0), true);

        let msgs = p.drain_messages(Family::IPV4);
        let mut wd = withdrawn_entries(&msgs);
        wd.sort_by_key(|e| e.path_id);
        assert_eq!(wd, vec![pn(1, "192.0.2.0/24"), pn(2, "192.0.2.0/24")]);
        let rc: Vec<_> = reached_entries(&msgs).into_iter().map(|e| e.0).collect();
        assert_eq!(rc, vec![pn(1, "198.51.100.0/24")]);
        assert!(p.is_empty());
    }

    #[test]
    fn displaced_withdraw_not_superseded_by_other_path_id() {
        // AddPath: A's displaced withdraw on path_id 1 is not superseded by A
        // being advertised on path_id 2 (a different path).
        let mut p = PendingTx::new(true);
        p.unreach(1, nlri("192.0.2.0/24"), 1);
        p.reach(1, nlri("198.51.100.0/24"), 1, nh(), attr(0), true);
        p.reach(2, nlri("192.0.2.0/24"), 2, nh(), attr(0), true);

        let msgs = p.drain_messages(Family::IPV4);
        assert_eq!(withdrawn_entries(&msgs), vec![pn(1, "192.0.2.0/24")]);
        let mut rc: Vec<_> = reached_entries(&msgs).into_iter().map(|e| e.0).collect();
        rc.sort_by_key(|e| e.path_id);
        assert_eq!(rc, vec![pn(1, "198.51.100.0/24"), pn(2, "192.0.2.0/24")]);
    }

    #[test]
    fn reused_dest_id_without_addpath_ignores_path_id() {
        // Without AddPath the key collapses path_id to 0, so a reach with a
        // different path_id still collides and the withdraw carries path_id 0.
        let mut p = PendingTx::new(false);
        p.unreach(1, nlri("192.0.2.0/24"), 5);
        p.reach(1, nlri("198.51.100.0/24"), 9, nh(), attr(0), true);

        let msgs = p.drain_messages(Family::IPV4);
        assert_eq!(withdrawn_entries(&msgs), vec![pn(0, "192.0.2.0/24")]);
        let rc: Vec<_> = reached_entries(&msgs).into_iter().map(|e| e.0).collect();
        assert_eq!(rc, vec![pn(0, "198.51.100.0/24")]);
    }

    #[test]
    fn reused_dest_id_chain_three_prefixes() {
        // dest_id 1 is reused A -> B -> C before one drain; A and B are
        // withdrawn, C is reached, and each appears once.
        let mut p = PendingTx::new(false);
        p.reach(1, nlri("192.0.2.0/24"), 0, nh(), attr(0), true);
        p.unreach(1, nlri("192.0.2.0/24"), 0);
        p.reach(1, nlri("198.51.100.0/24"), 0, nh(), attr(0), true);
        p.unreach(1, nlri("198.51.100.0/24"), 0);
        p.reach(1, nlri("203.0.113.0/24"), 0, nh(), attr(0), true);

        let (w, r) = collect(&p.drain_messages(Family::IPV4));
        assert_eq!(
            names(&w),
            vec!["192.0.2.0/24".to_string(), "198.51.100.0/24".to_string()]
        );
        assert_eq!(names(&r), vec!["203.0.113.0/24".to_string()]);
    }

    #[test]
    fn reused_dest_id_returns_to_original_prefix() {
        // dest_id 1: A withdrawn, B takes it and is withdrawn, then A takes it
        // back.  B is withdrawn, A is reached, no withdraw of A.
        let mut p = PendingTx::new(false);
        p.unreach(1, nlri("192.0.2.0/24"), 0);
        p.reach(1, nlri("198.51.100.0/24"), 0, nh(), attr(0), true);
        p.unreach(1, nlri("198.51.100.0/24"), 0);
        p.reach(1, nlri("192.0.2.0/24"), 0, nh(), attr(1), true);

        let msgs = p.drain_messages(Family::IPV4);
        assert_eq!(withdrawn_entries(&msgs), vec![pn(0, "198.51.100.0/24")]);
        let rc = reached_entries(&msgs);
        assert_eq!(rc.len(), 1);
        assert_eq!(rc[0].0, pn(0, "192.0.2.0/24"));
        assert_eq!(*rc[0].1, *attr(1));
    }

    #[test]
    fn displaced_withdraw_does_not_leak_into_next_drain() {
        let mut p = PendingTx::new(false);
        p.unreach(1, nlri("192.0.2.0/24"), 0);
        p.reach(1, nlri("198.51.100.0/24"), 0, nh(), attr(0), true);
        let first = p.drain_messages(Family::IPV4);
        assert_eq!(withdrawn_entries(&first), vec![pn(0, "192.0.2.0/24")]);
        assert!(p.is_empty());

        p.reach(1, nlri("198.51.100.0/24"), 0, nh(), attr(1), true);
        let second = p.drain_messages(Family::IPV4);
        assert!(withdrawn_entries(&second).is_empty());
        assert_eq!(reached_entries(&second).len(), 1);
    }

    #[test]
    fn displaced_withdraw_ordered_before_reach_with_eor() {
        // Withdrawals (including displaced ones) come first, EOR last.
        let mut p = PendingTx::new(false);
        p.unreach(1, nlri("192.0.2.0/24"), 0);
        p.reach(1, nlri("198.51.100.0/24"), 0, nh(), attr(0), true);
        p.schedule_eor();
        let msgs = p.drain_messages(Family::IPV4);
        assert_eq!(msgs.len(), 3);
        assert!(matches!(
            msgs[0],
            bgp::Message::Update(bgp::Update::Unreach { .. })
        ));
        assert!(matches!(
            msgs[1],
            bgp::Message::Update(bgp::Update::Reach { .. })
        ));
    }

    #[test]
    fn withdraw_under_two_dest_ids_sent_at_least_once() {
        // A is withdrawn at dest_id 3 (freed), then re-allocated the lower,
        // freed dest_id 1 and withdrawn again before the drain.  The pending
        // map holds A at keys 3 and 1, so the drain carries A twice.  This is
        // also the behaviour on develop (not a regression) and is harmless: a
        // repeated withdraw of the same NLRI is a no-op at the receiver.  The
        // property that matters is that A is withdrawn and not reached.
        let mut p = PendingTx::new(false);
        p.unreach(3, nlri("192.0.2.0/24"), 0);
        p.unreach(1, nlri("192.0.2.0/24"), 0);

        let (w, r) = collect(&p.drain_messages(Family::IPV4));
        assert!(!w.is_empty());
        assert!(w.iter().all(|(_, n)| n == "192.0.2.0/24"));
        assert!(r.is_empty());
    }

    /// Model-based check: random valid sequences of reach/unreach with a
    /// lowest-free dest_id allocator (like `table::IdAllocator`) and an export
    /// map that mirrors `ExportMap` + `process_nlri_change`: `advertised` is
    /// the sent state before the reach (`was_sent` without AddPath,
    /// `contains_path` with it), and unreach is only called for sent routes.
    /// The model also tracks what the peer holds after each drain.
    ///
    /// Required at every drain:
    /// - applying the drain (withdrawals first, then reaches) to the peer
    ///   state yields exactly the exported state, with the latest attribute;
    /// - every (prefix, path_id) whose last op in the window is reach is
    ///   reached exactly once with the last attribute, nothing else is reached;
    /// - no withdraw for a route the peer does not hold (SEC-001: pending
    ///   state stays bounded by what the peer holds).  Duplicate withdrawals
    ///   of a held route are tolerated (see
    ///   `withdraw_under_two_dest_ids_sent_at_least_once`).
    fn model_check(addpath: bool, seed: u64) {
        use std::collections::{BTreeMap, BTreeSet};

        const PREFIXES: [&str; 6] = [
            "192.0.2.0/25",
            "192.0.2.128/25",
            "198.51.100.0/25",
            "198.51.100.128/25",
            "203.0.113.0/25",
            "203.0.113.128/25",
        ];
        let path_ids: &[u32] = if addpath { &[1, 2] } else { &[0] };
        let attrs = [attr(0), attr(1), attr(2)];

        let mut state = seed | 1;
        let mut rnd = |n: u64| -> u64 {
            // xorshift64
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state % n
        };

        let mut p = PendingTx::new(addpath);
        let mut used_ids: BTreeSet<u32> = BTreeSet::new();
        let mut owner: BTreeMap<usize, u32> = BTreeMap::new();
        // (prefix index, path_id) -> attr index: what ExportMap marks as sent.
        let mut exported: BTreeMap<(usize, u32), usize> = BTreeMap::new();
        // (prefix index, path_id) -> attr index: what the peer holds.
        let mut peer: BTreeMap<(usize, u32), usize> = BTreeMap::new();
        // (prefix index, path_id) -> Some(attr index) for reach, None for
        // unreach, for the current drain window.
        let mut last: BTreeMap<(usize, u32), Option<usize>> = BTreeMap::new();

        for step in 0..400 {
            let pi = rnd(PREFIXES.len() as u64) as usize;
            let id = *owner.entry(pi).or_insert_with(|| {
                let id = (1..).find(|i| !used_ids.contains(i)).unwrap();
                used_ids.insert(id);
                id
            });
            let pid = path_ids[rnd(path_ids.len() as u64) as usize];
            match rnd(10) {
                0..=4 => {
                    let ai = rnd(attrs.len() as u64) as usize;
                    let advertised = if addpath {
                        exported.contains_key(&(pi, pid))
                    } else {
                        exported.keys().any(|(q, _)| *q == pi)
                    };
                    p.reach(
                        id,
                        nlri(PREFIXES[pi]),
                        pid,
                        nh(),
                        attrs[ai].clone(),
                        advertised,
                    );
                    exported.insert((pi, pid), ai);
                    last.insert((pi, pid), Some(ai));
                }
                5..=6 => {
                    if exported.remove(&(pi, pid)).is_some() {
                        p.unreach(id, nlri(PREFIXES[pi]), pid);
                        last.insert((pi, pid), None);
                    }
                }
                _ => {
                    // Destination removed: withdraw every sent path, free
                    // the dest_id.
                    for &q in path_ids {
                        if exported.remove(&(pi, q)).is_some() {
                            p.unreach(id, nlri(PREFIXES[pi]), q);
                            last.insert((pi, q), None);
                        }
                    }
                    owner.remove(&pi);
                    used_ids.remove(&id);
                }
            }

            if rnd(25) == 0 || step == 399 {
                let msgs = p.drain_messages(Family::IPV4);
                assert!(p.is_empty(), "seed {seed}: not empty after drain");
                let key = |e: &packet::PathNlri| {
                    let s = e.nlri.to_string();
                    let i = PREFIXES.iter().position(|x| *x == s).unwrap();
                    (i, e.path_id)
                };
                let wd: Vec<_> = withdrawn_entries(&msgs).iter().map(key).collect();
                let rc: Vec<_> = reached_entries(&msgs)
                    .iter()
                    .map(|(e, a)| {
                        let ai = attrs.iter().position(|x| Arc::ptr_eq(x, a)).unwrap();
                        (key(e), ai)
                    })
                    .collect();

                let rc_map: BTreeMap<_, _> = rc.iter().copied().collect();
                assert_eq!(
                    rc_map.len(),
                    rc.len(),
                    "seed {seed}: duplicate reach {rc:?}"
                );
                let want_rc: BTreeMap<_, _> = last
                    .iter()
                    .filter_map(|(k, v)| v.map(|a| (*k, a)))
                    .collect();
                assert_eq!(rc_map, want_rc, "seed {seed}: reached set differs");

                let held_before = peer.clone();
                for k in &wd {
                    assert!(
                        held_before.contains_key(k),
                        "seed {seed}: withdraw of {k:?} the peer does not hold"
                    );
                    peer.remove(k);
                }
                for (k, a) in &rc {
                    peer.insert(*k, *a);
                }
                assert_eq!(
                    peer, exported,
                    "seed {seed}: peer state differs from exported state"
                );
                last.clear();
            }
        }
    }

    #[test]
    fn model_based_dest_id_reuse_without_addpath() {
        for seed in 1..=200u64 {
            model_check(false, seed.wrapping_mul(0x9E37_79B9_7F4A_7C15));
        }
    }

    #[test]
    fn model_based_dest_id_reuse_with_addpath() {
        for seed in 1..=200u64 {
            model_check(true, seed.wrapping_mul(0x9E37_79B9_7F4A_7C15));
        }
    }

    /// Distinct documentation prefix (RFC 3849) for index `i` (< 65536).
    fn doc6(i: u32) -> packet::Nlri {
        nlri(&format!("2001:db8:{i:x}::/48"))
    }

    fn pending_len(p: &PendingTx) -> usize {
        p.reach.len() + p.unreach.len() + p.unreach_displaced.len()
    }

    #[test]
    fn churn_of_never_sent_prefixes_stays_bounded() {
        // SEC-001: an upstream announces new prefixes that reuse freed
        // dest_ids 1..=N, updates them, and withdraws them, over and over
        // while the downstream drain window stays open.  None of these was
        // ever sent to the peer, so no withdraw may be queued and the pending
        // state must stay bounded by the number of keys.
        const N: u32 = 16;
        let mut p = PendingTx::new(false);
        let mut next = 0u32;
        for _ in 0..10_000 / N {
            for k in 1..=N {
                let q = doc6(next % 0xffff);
                next += 1;
                // advertised mirrors ExportMap: false on the first reach,
                // true on the update (the pending reach marked it sent).
                p.reach(k, q.clone(), 0, nh(), attr(0), false);
                p.reach(k, q.clone(), 0, nh(), attr(1), true);
                p.unreach(k, q, 0);
                assert!(pending_len(&p) <= 2 * N as usize);
            }
        }
        assert!(p.is_empty(), "nothing the peer holds changed");
        assert!(p.drain_messages(Family::IPV4).is_empty());
    }

    #[test]
    fn churn_after_held_generation_withdraws_each_held_prefix_once() {
        // The peer holds P_1..P_N (drained earlier).  They are withdrawn, then
        // their dest_ids are reused by never-sent prefixes that churn.  Every
        // P_k is withdrawn exactly once and nothing else is sent.
        const N: u32 = 16;
        let mut p = PendingTx::new(false);
        for k in 1..=N {
            p.reach(k, doc6(k), 0, nh(), attr(0), false);
        }
        p.drain_messages(Family::IPV4);
        for k in 1..=N {
            p.unreach(k, doc6(k), 0);
        }
        let mut next = 0x1000u32;
        for _ in 0..10_000 / N {
            for k in 1..=N {
                let q = doc6(next);
                next = if next == 0xfffe { 0x1000 } else { next + 1 };
                p.reach(k, q.clone(), 0, nh(), attr(0), false);
                p.unreach(k, q, 0);
                assert!(pending_len(&p) <= 2 * N as usize);
            }
        }
        let msgs = p.drain_messages(Family::IPV4);
        let mut wd = withdrawn_entries(&msgs);
        wd.sort_by_key(|e| e.nlri.to_string());
        let mut want: Vec<_> = (1..=N)
            .map(|k| packet::PathNlri {
                path_id: 0,
                nlri: doc6(k),
            })
            .collect();
        want.sort_by_key(|e| e.nlri.to_string());
        assert_eq!(wd, want);
        assert!(reached_entries(&msgs).is_empty());
    }

    #[test]
    fn reach_cancelling_withdraw_inherits_advertised() {
        // The peer holds A.  A is withdrawn, re-advertised (the caller's
        // ExportMap says not sent, because mark_withdrawn ran), then withdrawn
        // again: the peer still holds A, so the withdraw must be sent.
        let mut p = PendingTx::new(false);
        p.unreach(1, nlri("192.0.2.0/24"), 0);
        p.reach(1, nlri("192.0.2.0/24"), 0, nh(), attr(0), false);
        p.unreach(1, nlri("192.0.2.0/24"), 0);

        let msgs = p.drain_messages(Family::IPV4);
        assert_eq!(withdrawn_entries(&msgs), vec![pn(0, "192.0.2.0/24")]);
        assert!(reached_entries(&msgs).is_empty());
    }

    #[test]
    fn reach_superseding_displaced_withdraw_inherits_advertised() {
        // The peer holds A.  A's withdraw is displaced by B at dest_id 1, A
        // comes back under dest_id 2 (not sent there) and is withdrawn again:
        // the peer still holds A, so A is withdrawn.
        let mut p = PendingTx::new(false);
        p.unreach(1, nlri("192.0.2.0/24"), 0);
        p.reach(1, nlri("198.51.100.0/24"), 0, nh(), attr(0), false);
        p.reach(2, nlri("192.0.2.0/24"), 0, nh(), attr(0), false);
        p.unreach(2, nlri("192.0.2.0/24"), 0);

        let msgs = p.drain_messages(Family::IPV4);
        assert_eq!(withdrawn_entries(&msgs), vec![pn(0, "192.0.2.0/24")]);
        let rc: Vec<_> = reached_entries(&msgs).into_iter().map(|e| e.0).collect();
        assert_eq!(rc, vec![pn(0, "198.51.100.0/24")]);
    }

    #[test]
    fn never_sent_reach_cancelled_without_withdraw() {
        let mut p = PendingTx::new(true);
        p.reach(1, nlri("192.0.2.0/24"), 3, nh(), attr(0), false);
        p.unreach(1, nlri("192.0.2.0/24"), 3);
        assert!(p.is_empty());
        assert!(p.drain_messages(Family::IPV4).is_empty());
    }

    #[test]
    fn cancelled_never_sent_reach_keeps_displaced_withdraw() {
        // The peer holds A (dest_id 1).  A is withdrawn and comes back under
        // dest_id 2 (never sent there); B then reuses dest_id 1 and displaces
        // A's withdraw.  Cancelling A's never-sent reach must not drop the
        // displaced withdraw: the peer still holds A.
        let mut p = PendingTx::new(false);
        p.unreach(1, nlri("192.0.2.0/24"), 0);
        p.reach(2, nlri("192.0.2.0/24"), 0, nh(), attr(0), false);
        p.reach(1, nlri("198.51.100.0/24"), 0, nh(), attr(0), false);
        p.unreach(2, nlri("192.0.2.0/24"), 0);

        let msgs = p.drain_messages(Family::IPV4);
        assert_eq!(withdrawn_entries(&msgs), vec![pn(0, "192.0.2.0/24")]);
        let rc: Vec<_> = reached_entries(&msgs).into_iter().map(|e| e.0).collect();
        assert_eq!(rc, vec![pn(0, "198.51.100.0/24")]);
    }

    #[test]
    fn overwritten_held_reach_of_other_prefix_is_withdrawn() {
        // Defensive: a pending reach of B (peer holds B) overwritten by C at
        // the same key without an unreach of B keeps a withdraw of B.
        let mut p = PendingTx::new(false);
        p.reach(1, nlri("198.51.100.0/24"), 0, nh(), attr(0), true);
        p.reach(1, nlri("203.0.113.0/24"), 0, nh(), attr(0), false);

        let msgs = p.drain_messages(Family::IPV4);
        assert_eq!(withdrawn_entries(&msgs), vec![pn(0, "198.51.100.0/24")]);
        let rc: Vec<_> = reached_entries(&msgs).into_iter().map(|e| e.0).collect();
        assert_eq!(rc, vec![pn(0, "203.0.113.0/24")]);
    }

    #[test]
    fn drain_releases_displaced_capacity() {
        // PERF-001: the displaced set must not keep its storm-time capacity
        // after the withdrawals were drained.
        const N: u32 = 1_000;
        let mut p = PendingTx::new(false);
        for k in 1..=N {
            p.unreach(k, doc6(k), 0);
        }
        for k in 1..=N {
            p.reach(k, doc6(k + 30_000), 0, nh(), attr(0), false);
        }
        assert_eq!(p.unreach_displaced.len(), N as usize);
        let msgs = p.drain_messages(Family::IPV4);
        assert_eq!(withdrawn_entries(&msgs).len(), N as usize);
        assert!(p.unreach_displaced.is_empty());
        assert_eq!(p.unreach_displaced.capacity(), 0);
    }

    #[test]
    fn many_colliding_withdrawals_in_one_window() {
        // RFC-001: >= 10^4 displaced withdrawals in one window.  The side set
        // makes each supersede/dedup O(1) (a Vec scan would be quadratic).
        const N: u32 = 20_000;
        let mut p = PendingTx::new(false);
        // The peer holds A_k at dest_id k; all are withdrawn.
        for k in 1..=N {
            p.unreach(k, doc6(k), 0);
        }
        // New prefixes B_k reuse every dest_id: N displaced withdrawals.
        for k in 1..=N {
            p.reach(k, doc6(k + 30_000), 0, nh(), attr(0), false);
        }
        assert_eq!(p.unreach_displaced.len(), N as usize);
        // Half of the A_k come back under fresh dest_ids (superseded), and
        // the other half is withdrawn again at another key (deduplicated).
        for k in 1..=N {
            if k % 2 == 0 {
                p.reach(N + k, doc6(k), 0, nh(), attr(1), false);
            } else {
                p.unreach(N + k, doc6(k), 0);
            }
        }
        let msgs = p.drain_messages(Family::IPV4);
        let wd = withdrawn_entries(&msgs);
        let wd_set: FnvHashSet<_> = wd.iter().cloned().collect();
        assert_eq!(wd.len(), wd_set.len(), "duplicate withdraw");
        let want_wd: FnvHashSet<_> = (1..=N)
            .filter(|k| k % 2 == 1)
            .map(|k| packet::PathNlri {
                path_id: 0,
                nlri: doc6(k),
            })
            .collect();
        assert_eq!(wd_set, want_wd);
        let rc: FnvHashSet<_> = reached_entries(&msgs).into_iter().map(|e| e.0).collect();
        let want_rc: FnvHashSet<_> = (1..=N)
            .map(|k| packet::PathNlri {
                path_id: 0,
                nlri: doc6(k + 30_000),
            })
            .chain((1..=N).filter(|k| k % 2 == 0).map(|k| packet::PathNlri {
                path_id: 0,
                nlri: doc6(k),
            }))
            .collect();
        assert_eq!(rc, want_rc);
        assert!(p.is_empty());
    }

    #[test]
    fn vpnv4_label_only_change_on_reused_dest_id() {
        // RFC-002 (pins current behaviour): labels are part of the NLRI and
        // of the RIB key (docs/rfc-compliance-audit.md, "Labels ... are part
        // of the RIB key").  A label-only change is a different Nlri, so if
        // the new-label route reuses the old one's dest_id before the drain,
        // the old-label NLRI is withdrawn and the new one reached.  The final
        // peer state is correct; the withdraw is a transient flap.
        // TODO(rfc): labels-in-RIB-key audit entry: compare by route identity
        // without labels to turn this into an implicit replace.
        use packet::mpls::{MplsLabel, MplsLabelStack};
        use packet::rd::RouteDistinguisher;
        let vpn = |label: u32| {
            packet::Nlri::VpnV4(packet::vpn::VpnV4Nlri {
                labels: MplsLabelStack::new(vec![MplsLabel::new(label)]),
                rd: RouteDistinguisher::TwoOctetAs {
                    admin: 64512,
                    assigned: 1,
                },
                prefix: match nlri("192.0.2.0/24") {
                    packet::Nlri::V4(n) => n,
                    _ => unreachable!(),
                },
            })
        };
        let mut p = PendingTx::new(false);
        p.unreach(1, vpn(100), 0);
        p.reach(1, vpn(200), 0, nh(), attr(0), false);

        let msgs = p.drain_messages(Family::IPV4_VPN);
        assert!(matches!(
            msgs[0],
            bgp::Message::Update(bgp::Update::Unreach { .. })
        ));
        assert_eq!(
            withdrawn_entries(&msgs),
            vec![packet::PathNlri {
                path_id: 0,
                nlri: vpn(100)
            }]
        );
        let rc: Vec<_> = reached_entries(&msgs).into_iter().map(|e| e.0).collect();
        assert_eq!(
            rc,
            vec![packet::PathNlri {
                path_id: 0,
                nlri: vpn(200)
            }]
        );
    }

    // --- Keyed maps (in-shard HashDoS) ---

    /// How many of `keys` hash differently under `a` and `b`.
    fn hashers_disagree<S: BuildHasher, K: std::hash::Hash>(a: &S, b: &S, keys: &[K]) -> usize {
        keys.iter()
            .filter(|k| a.hash_one(k) != b.hash_one(k))
            .count()
    }

    #[test]
    fn pending_tx_maps_are_keyed() {
        // Type checks: the maps whose keys a neighbor chooses use the keyed
        // aliases (these fail to compile if a field moves back to FNV).
        fn keyed_set<T>(_: &KeyedHashSet<T>) {}
        fn keyed_map<K, V>(_: &KeyedHashMap<K, V>) {}
        let a = PendingTx::new(false);
        let b = PendingTx::new(false);
        keyed_set(&a.unreach_displaced);
        let (g1, g2): (AttrGroups, AttrGroups) = (AttrGroups::default(), AttrGroups::default());
        keyed_map(&g1);

        // Each instance has its own key: an unkeyed or shared-key hasher
        // would make all 16 agree (false failure ~2^-60).
        let nlris: Vec<(u32, packet::Nlri)> = (0..16)
            .map(|i| (0, nlri(&format!("192.0.2.{i}/32"))))
            .collect();
        assert!(
            hashers_disagree(
                a.unreach_displaced.hasher(),
                b.unreach_displaced.hasher(),
                &nlris
            ) >= 15
        );
        let attr_keys: Vec<AttrKey> = (0..16)
            .map(|i| (attr(0), Some(Nexthop::V4(Ipv4Addr::new(198, 51, 100, i)))))
            .collect();
        assert!(hashers_disagree(g1.hasher(), g2.hasher(), &attr_keys) >= 15);
    }

    /// One drain, in an order-free form: the withdrawn set, the reached
    /// NLRIs per (attribute, next hop), and the count of EoR markers.
    #[derive(Debug, PartialEq)]
    struct DrainSummary {
        withdrawn: std::collections::BTreeSet<String>,
        reached: std::collections::BTreeMap<String, std::collections::BTreeSet<String>>,
        unreach_msgs: usize,
        reach_msgs: usize,
        eors: usize,
    }

    fn summarize(msgs: &[bgp::Message]) -> DrainSummary {
        let mut s = DrainSummary {
            withdrawn: Default::default(),
            reached: Default::default(),
            unreach_msgs: 0,
            reach_msgs: 0,
            eors: 0,
        };
        for m in msgs {
            match m {
                bgp::Message::Update(bgp::Update::Unreach { entries, .. }) => {
                    s.unreach_msgs += 1;
                    s.withdrawn
                        .extend(entries.iter().map(|e| e.nlri.to_string()));
                }
                bgp::Message::Update(bgp::Update::Reach {
                    entries,
                    attr,
                    nexthop,
                    ..
                }) => {
                    s.reach_msgs += 1;
                    let group = s
                        .reached
                        .entry(format!("{attr:?} {nexthop:?}"))
                        .or_default();
                    for e in entries {
                        assert!(group.insert(e.nlri.to_string()), "NLRI reached twice");
                    }
                }
                bgp::Message::Update(bgp::Update::EndOfRib(_)) => s.eors += 1,
                _ => panic!("unexpected message in a drain"),
            }
        }
        s
    }

    #[test]
    fn drain_result_is_order_insensitive() {
        // The attribute grouping and the displaced set are keyed per
        // instance, so the order of reach UPDATEs across groups and of the
        // displaced withdrawals varies per drain. RFC 4271 §4.3/§9.2 require
        // no order there; what must hold is the content and the structure:
        // withdrawals first, then reaches, EoR last.
        let attrs = [attr(0), attr(1), attr(2)];
        let ranges = ["192.0.2", "198.51.100", "203.0.113"];
        let build = || {
            let mut p = PendingTx::new(false);
            // Five pending withdrawals whose dest_ids are reused below.
            for i in 0..5u32 {
                p.unreach(1000 + i, nlri(&format!("192.0.2.{}/32", 200 + i)), 0);
            }
            for (a, range) in ranges.iter().enumerate() {
                for j in 0..50u32 {
                    let a32 = a as u32;
                    let dest_id = if a == 0 && j < 5 {
                        1000 + j
                    } else {
                        a32 * 50 + j + 1
                    };
                    p.reach(
                        dest_id,
                        nlri(&format!("{range}.{j}/32")),
                        0,
                        nh(),
                        attrs[a].clone(),
                        true,
                    );
                }
            }
            p.schedule_eor();
            assert_eq!(p.unreach_displaced.len(), 5);
            p
        };
        let (mut p1, mut p2) = (build(), build());
        let m1 = p1.drain_messages(Family::IPV4);
        let m2 = p2.drain_messages(Family::IPV4);

        for msgs in [&m1, &m2] {
            // Structure: one withdraw UPDATE, then one reach UPDATE per
            // attribute set, EoR last.
            assert_eq!(msgs.len(), 5);
            assert!(matches!(
                msgs[0],
                bgp::Message::Update(bgp::Update::Unreach { .. })
            ));
            for m in &msgs[1..4] {
                assert!(matches!(m, bgp::Message::Update(bgp::Update::Reach { .. })));
            }
            assert!(matches!(
                msgs[4],
                bgp::Message::Update(bgp::Update::EndOfRib(Family::IPV4))
            ));
        }

        let s1 = summarize(&m1);
        assert_eq!(s1, summarize(&m2));
        let want_wd: std::collections::BTreeSet<String> =
            (200..205).map(|i| format!("192.0.2.{i}/32")).collect();
        assert_eq!(s1.withdrawn, want_wd);
        assert_eq!((s1.unreach_msgs, s1.reach_msgs, s1.eors), (1, 3, 1));
        assert_eq!(s1.reached.len(), 3);
        for (a, range) in ranges.iter().enumerate() {
            let want: std::collections::BTreeSet<String> =
                (0..50).map(|j| format!("{range}.{j}/32")).collect();
            assert_eq!(s1.reached[&format!("{:?} {:?}", attrs[a], nh())], want);
        }
    }

    /// Withdrawn (path_id, nlri) of one drain.
    type WithdrawnSet = std::collections::BTreeSet<(u32, String)>;
    /// Reached (attr, path_id, nlri) of one drain.
    type ReachedSet = std::collections::BTreeSet<(String, u32, String)>;

    /// Checks one drain: withdrawals first, then one reach UPDATE per
    /// attribute group, EoR last; returns what was withdrawn and reached.
    fn check_drain_structure(
        msgs: &[bgp::Message],
        groups: usize,
        eor: bool,
    ) -> (WithdrawnSet, ReachedSet) {
        let mut withdrawn = std::collections::BTreeSet::new();
        let mut reached = std::collections::BTreeSet::new();
        let mut seen_reach = false;
        let mut group_keys = std::collections::BTreeSet::new();
        for (i, m) in msgs.iter().enumerate() {
            match m {
                bgp::Message::Update(bgp::Update::Unreach { entries, .. }) => {
                    assert!(!seen_reach, "withdraw UPDATE {i} after a reach");
                    for e in entries {
                        assert!(withdrawn.insert((e.path_id, e.nlri.to_string())));
                    }
                }
                bgp::Message::Update(bgp::Update::Reach {
                    entries,
                    attr,
                    nexthop,
                    ..
                }) => {
                    seen_reach = true;
                    assert!(
                        group_keys.insert(format!("{attr:?} {nexthop:?}")),
                        "attribute group split over two UPDATEs"
                    );
                    for e in entries {
                        assert!(reached.insert((
                            format!("{attr:?}"),
                            e.path_id,
                            e.nlri.to_string()
                        )));
                    }
                }
                bgp::Message::Update(bgp::Update::EndOfRib(_)) => {
                    assert!(eor && i == msgs.len() - 1, "EoR not last");
                }
                _ => panic!("unexpected message"),
            }
        }
        assert_eq!(group_keys.len(), groups);
        if eor {
            assert!(matches!(
                msgs.last(),
                Some(bgp::Message::Update(bgp::Update::EndOfRib(_)))
            ));
        }
        (withdrawn, reached)
    }

    #[test]
    fn drain_structure_holds_for_many_keys() {
        // Each PendingTx, each drain's attribute grouping and each taken
        // displaced set draws a fresh key, so iteration order differs on
        // every round here. Over 64 rounds (2 drains each, with and without
        // ADD-PATH) the structure and the content must never change.
        const GROUPS: u32 = 8;
        const PER_GROUP: u32 = 16;
        const DISPLACED: u32 = 12;
        let mut group_orders = std::collections::BTreeSet::new();
        for round in 0..64u32 {
            let addpath = round % 2 == 1;
            let pid = if addpath { 7 } else { 0 };
            let mut p = PendingTx::new(addpath);
            for cycle in 0..2u32 {
                // Withdrawals at dest_ids 1..=DISPLACED, then reaches that
                // reuse those dest_ids for other prefixes (displacing them),
                // plus plain withdrawals at high dest_ids.
                for i in 0..DISPLACED {
                    p.unreach(1 + i, nlri(&format!("192.0.2.{}/32", i + 20 * cycle)), pid);
                }
                for i in 0..4u32 {
                    p.unreach(5000 + i, nlri(&format!("192.0.2.{}/32", 200 + i)), pid);
                }
                for g in 0..GROUPS {
                    for j in 0..PER_GROUP {
                        p.reach(
                            1 + g * PER_GROUP + j,
                            nlri(&format!("198.51.{}.{}/32", g + 8 * cycle, j)),
                            pid,
                            nh(),
                            attr(g),
                            true,
                        );
                    }
                }
                let eor = cycle == 1;
                if eor {
                    p.schedule_eor();
                }
                assert_eq!(p.unreach_displaced.len(), DISPLACED as usize);
                let msgs = p.drain_messages(Family::IPV4);
                let (wd, rc) = check_drain_structure(&msgs, GROUPS as usize, eor);
                let want_wd: WithdrawnSet = (0..DISPLACED)
                    .map(|i| (pid, format!("192.0.2.{}/32", i + 20 * cycle)))
                    .chain((0..4).map(|i| (pid, format!("192.0.2.{}/32", 200 + i))))
                    .collect();
                assert_eq!(wd, want_wd, "round {round} cycle {cycle}");
                let want_rc: ReachedSet = (0..GROUPS)
                    .flat_map(|g| {
                        (0..PER_GROUP).map(move |j| {
                            (
                                format!("{:?}", attr(g)),
                                pid,
                                format!("198.51.{}.{}/32", g + 8 * cycle, j),
                            )
                        })
                    })
                    .collect();
                assert_eq!(rc, want_rc, "round {round} cycle {cycle}");
                assert!(p.is_empty());
                group_orders.insert(
                    msgs.iter()
                        .filter_map(|m| match m {
                            bgp::Message::Update(bgp::Update::Reach { attr, .. }) => {
                                Some(format!("{attr:?}"))
                            }
                            _ => None,
                        })
                        .collect::<Vec<_>>(),
                );
            }
        }
        // The drain's grouping map is keyed per drain, so the order of the
        // 8 reach UPDATEs is not the same in all 128 drains. With an unkeyed
        // (or shared-key) grouping map it is identical every time. 128
        // drains under independent keys all ordering 8 groups identically
        // has probability far below 2^-60.
        assert!(
            group_orders.len() > 1,
            "every drain ordered the attribute groups identically: grouping is not keyed per drain"
        );
    }
}
