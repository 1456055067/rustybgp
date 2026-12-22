// Copyright (C) 2024 The RustyBGP Authors.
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
// implied.  See the License for the specific language governing
// permissions and limitations under the License.

use fnv::FnvHashSet;
use futures::{SinkExt, StreamExt};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::SystemTime;
use tokio::net::TcpStream;
use tokio_stream::wrappers::UnboundedReceiverStream;
use tokio_util::codec::Framed;
use tokio_util::sync::CancellationToken;

use rustybgp_packet::{self as packet, Family, bgp, bmp};
use rustybgp_table::KeyedHashMap;

use crate::event::{
    AdjRibInChange, AdjRibOutChange, BgpEvent, GlobalHandle, LocRibChange, TableHandle,
};
use crate::table_manager::EndOfRibData;

/// BMP monitoring policy: controls which RIB directions are sent to the client.
#[derive(Clone, Copy, PartialEq)]
pub(crate) enum BmpPolicy {
    Pre,
    Post,
    Both,
    Local,
    All,
}

impl BmpPolicy {
    fn want_adj_rib_in(self) -> bool {
        matches!(self, Self::Pre | Self::Both | Self::All)
    }
    fn want_adj_rib_in_post(self) -> bool {
        matches!(self, Self::Post | Self::Both | Self::All)
    }
    fn want_adj_rib_out(self) -> bool {
        matches!(self, Self::All)
    }
    fn want_loc_rib(self) -> bool {
        matches!(self, Self::Local | Self::All)
    }
}

/// Net-state snapshot: (family, nlri) -> single-nlri AdjRibInChange per peer.
/// Both levels are keyed: neighbors choose the NLRIs, and a dynamic
/// neighbor chooses its address within the configured range. Each map gets
/// its own key, so the initial-dump order differs per BMP connection.
type SnapshotMap = KeyedHashMap<IpAddr, KeyedHashMap<(Family, packet::PathNlri), AdjRibInChange>>;

/// Peers a PeerUp was sent for on one BMP connection, each with the
/// Adj-RIB-In End-of-RIB markers already sent for its current session, as
/// (family, per-peer flags: 0 or `PEER_FLAG_POST_POLICY`). Keyed like the
/// snapshot's outer map: a dynamic neighbor chooses its address. The inner
/// set holds at most two entries per family the session negotiated (the
/// session task reports an EoR only for a family it has a source for) or
/// the initial dump had routes in.
type PeerUpMap = KeyedHashMap<IpAddr, FnvHashSet<(Family, u8)>>;

/// Apply one `AdjRibInChange` to the snapshot net-state.
/// Reach events insert; withdrawal events remove.
fn apply_snapshot(snapshot: &mut SnapshotMap, change: AdjRibInChange) {
    if change.attrs.is_some() {
        let peer_map = snapshot.entry(change.source.remote_addr).or_default();
        for nlri in &change.nlris {
            peer_map.insert(
                (change.family, nlri.clone()),
                AdjRibInChange {
                    source: change.source.clone(),
                    family: change.family,
                    addpath: change.addpath,
                    nlris: vec![nlri.clone()],
                    attrs: change.attrs.clone(),
                    nexthop: change.nexthop,
                    timestamp: change.timestamp,
                },
            );
        }
    } else if let Some(peer_map) = snapshot.get_mut(&change.source.remote_addr) {
        for nlri in &change.nlris {
            peer_map.remove(&(change.family, nlri.clone()));
        }
    }
}

/// Drain all routes for `addr` from the snapshot and return the BMP messages
/// to send: one RouteMonitoring per route, then one EoR RouteMonitoring per
/// family in `families` (the ones the peer's session negotiated) and per
/// other family that appeared.  `peer_header` is used for EoR messages (it
/// carries the session uptime).
///
/// RFC 7854 §3.3, §5: once the routes of a peer are sent, an End-of-RIB
/// MUST follow, per AFI/SAFI (RFC 4724 §2). A negotiated family with no
/// routes, or a peer with none at all, still gets its EoR: without it a
/// station waiting for an EoR per Peer Up never completes its dump.
fn flush_peer_snapshot(
    snapshot: &mut SnapshotMap,
    addr: IpAddr,
    peer_header: &bmp::PerPeerHeader,
    flags: u8,
    families: &[Family],
) -> Vec<bmp::Message> {
    let mut messages = Vec::new();
    let mut families_seen: FnvHashSet<Family> = FnvHashSet::default();

    if let Some(peer_routes) = snapshot.remove(&addr) {
        for ((family, _), change) in &peer_routes {
            // `apply_snapshot` stores only changes with attributes.
            let Some(attrs) = change.attrs.as_ref() else {
                continue;
            };
            families_seen.insert(*family);
            let update = bgp::Message::Update(bgp::Update::Reach {
                family: *family,
                entries: change.nlris.clone(),
                nexthop: change.nexthop,
                attr: attrs.clone(),
            });
            messages.push(bmp::Message::RouteMonitoring {
                header: bmp::PerPeerHeader::new(
                    flags,
                    change.source.remote_asn,
                    Ipv4Addr::from(change.source.router_id),
                    0,
                    change.source.remote_addr,
                    change.timestamp,
                ),
                update,
                addpath: change.addpath,
            });
        }
    }

    // The negotiated families in session order, then any other family the
    // snapshot had routes in (each closed by its own EoR).
    let mut eor_families: Vec<Family> = Vec::with_capacity(families.len());
    for family in families.iter().copied().chain(families_seen) {
        if !eor_families.contains(&family) {
            eor_families.push(family);
        }
    }
    for family in eor_families {
        messages.push(bmp::Message::RouteMonitoring {
            header: peer_header.clone(),
            update: bgp::Message::eor(family),
            addpath: false,
        });
    }

    messages
}

/// Convert a live `AdjRibInChange` to the BGP UPDATE used in RouteMonitoring.
fn adj_rib_in_to_bmp_update(change: &AdjRibInChange) -> bgp::Message {
    if let Some(ref attrs) = change.attrs {
        bgp::Message::Update(bgp::Update::Reach {
            family: change.family,
            entries: change.nlris.clone(),
            nexthop: change.nexthop,
            attr: attrs.clone(),
        })
    } else {
        bgp::Message::Update(bgp::Update::Unreach {
            family: change.family,
            entries: change.nlris.clone(),
        })
    }
}

/// Build the BMP RouteMonitoring message for one Loc-RIB best-path event (RFC 9069).
fn loc_rib_to_bmp(change: &LocRibChange, router_id: Ipv4Addr, local_asn: u32) -> bmp::Message {
    let update = if let Some(ref attr) = change.attr {
        bgp::Message::Update(bgp::Update::Reach {
            family: change.family,
            entries: vec![packet::PathNlri {
                nlri: change.net.clone(),
                path_id: 0,
            }],
            nexthop: change.nexthop,
            attr: attr.clone(),
        })
    } else {
        bgp::Message::Update(bgp::Update::Unreach {
            family: change.family,
            entries: vec![packet::PathNlri {
                nlri: change.net.clone(),
                path_id: 0,
            }],
        })
    };
    bmp::Message::RouteMonitoring {
        header: bmp::PerPeerHeader::new(
            0,
            local_asn,
            router_id,
            0,
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            change.timestamp,
        )
        .with_peer_type(bmp::Message::PEER_TYPE_LOC_RIB),
        update,
        addpath: false,
    }
}

/// Build the BMP PeerUp for the Loc-RIB virtual peer (RFC 9069 §3.2).
fn loc_rib_peer_up(router_id: Ipv4Addr, local_asn: u32) -> bmp::Message {
    let open = bgp::Message::Open(bgp::Open {
        as_number: local_asn,
        holdtime: bgp::HoldTime::DISABLED,
        router_id: u32::from(router_id),
        capability: vec![],
    });
    bmp::Message::PeerUp {
        header: bmp::PerPeerHeader::new(
            0,
            local_asn,
            router_id,
            0,
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            0,
        )
        .with_peer_type(bmp::Message::PEER_TYPE_LOC_RIB),
        local_addr: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        local_port: 0,
        remote_port: 0,
        local_open: open.clone(),
        remote_open: open,
    }
}

/// Convert a live `AdjRibOutChange` to the BGP UPDATE used in RouteMonitoring.
fn adj_rib_out_to_bmp_update(change: &AdjRibOutChange) -> bgp::Message {
    if let Some(ref attrs) = change.attrs {
        bgp::Message::Update(bgp::Update::Reach {
            family: change.family,
            entries: vec![change.nlri.clone()],
            nexthop: change.nexthop,
            attr: attrs.clone(),
        })
    } else {
        bgp::Message::Update(bgp::Update::Unreach {
            family: change.family,
            entries: vec![change.nlri.clone()],
        })
    }
}

/// Records that a PeerUp was sent for `addr`. A PeerUp starts a new
/// session, so the EoRs recorded for an earlier one are forgotten.
fn track_peer_up(sent: &mut PeerUpMap, addr: IpAddr) {
    sent.insert(addr, FnvHashSet::default());
}

/// Returns true if a PeerDown should be forwarded (a PeerUp was sent for `addr`).
/// Removes `addr` and its EoR record from the tracking map, so a second
/// PeerDown is suppressed and the next session's EoRs are reported again.
fn track_peer_down(sent: &mut PeerUpMap, addr: IpAddr) -> bool {
    sent.remove(&addr).is_some()
}

/// Returns true if an Adj-RIB-In EoR for (`family`, `flags`) should be sent
/// for `addr`, and records it.
///
/// RFC 7854 §3.3: Route Monitoring for a peer follows its Peer Up (the
/// station matches each End-of-RIB to a Peer Up), so an EoR for a peer with
/// no PeerUp sent on this connection is dropped. The EoR is sent once per peer session:
/// the initial dump may already have sent it for a peer that was up when
/// the station connected.
fn track_eor(sent: &mut PeerUpMap, addr: IpAddr, family: Family, flags: u8) -> bool {
    match sent.get_mut(&addr) {
        Some(eors) => eors.insert((family, flags)),
        None => false,
    }
}

/// Records the EoRs in a `flush_peer_snapshot` result for `addr` and drops
/// any already sent, so a live EoR for the same family is not repeated.
fn track_flushed_eors(
    sent: &mut PeerUpMap,
    addr: IpAddr,
    flags: u8,
    mut messages: Vec<bmp::Message>,
) -> Vec<bmp::Message> {
    messages.retain(|m| match m {
        bmp::Message::RouteMonitoring {
            update: bgp::Message::Update(bgp::Update::EndOfRib(family)),
            ..
        } => track_eor(sent, addr, *family, flags),
        _ => true,
    });
    messages
}

/// Builds the Route Monitoring messages for a live End-of-RIB received from
/// a peer (RFC 4724 §2): a pre-policy and/or a post-policy Adj-RIB-In EoR,
/// as `policy` asks. Loc-RIB and Adj-RIB-Out monitoring get none; the
/// marker belongs to the peer's Adj-RIB-In.
///
/// RFC 7854 §3.3, §5: when a peer's initial dump is complete, an End-of-RIB
/// marker MUST be sent for it, with the L flag clear for pre-policy and set
/// for post-policy. For a peer that comes up after the station connected,
/// the routes arrive live and the peer's own EoR marks that point: the
/// session task queues it on the same channel after the Adj-RIB-In events
/// of the UPDATEs before it, so it follows the peer's routes. `track_eor`
/// applies the Peer Up and the once-per-session rules.
fn live_eor_to_bmp(
    sent: &mut PeerUpMap,
    policy: BmpPolicy,
    data: &EndOfRibData,
    timestamp: u32,
) -> Vec<bmp::Message> {
    let mut messages = Vec::new();
    for (wanted, flags) in [
        (policy.want_adj_rib_in(), 0),
        (
            policy.want_adj_rib_in_post(),
            bmp::Message::PEER_FLAG_POST_POLICY,
        ),
    ] {
        if !wanted || !track_eor(sent, data.source.remote_addr, data.family, flags) {
            continue;
        }
        messages.push(bmp::Message::RouteMonitoring {
            header: bmp::PerPeerHeader::new(
                flags,
                data.source.remote_asn,
                Ipv4Addr::from(data.source.router_id),
                0,
                data.source.remote_addr,
                timestamp,
            ),
            update: bgp::Message::eor(data.family),
            addpath: false,
        });
    }
    messages
}

/// Sends a PeerUp message and records the peer in `sent`.
/// Returns false if the connection is broken.
async fn send_peer_up(
    sent: &mut PeerUpMap,
    lines: &mut Framed<TcpStream, bmp::BmpCodec>,
    addr: IpAddr,
    msg: &bmp::Message,
) -> bool {
    if lines.send(msg).await.is_err() {
        return false;
    }
    track_peer_up(sent, addr);
    true
}

/// Sends a PeerDown message only if a PeerUp was previously sent for `addr`.
/// Returns false if the connection is broken.
async fn send_peer_down(
    sent: &mut PeerUpMap,
    lines: &mut Framed<TcpStream, bmp::BmpCodec>,
    addr: IpAddr,
    msg: &bmp::Message,
) -> bool {
    if !track_peer_down(sent, addr) {
        return true;
    }
    lines.send(msg).await.is_ok()
}

/// Convert a `SessionDownReason` to the BMP `PeerDownReason` encoding.
pub(crate) fn session_down_to_bmp(
    reason: Option<crate::fsm::SessionDownReason>,
) -> bmp::PeerDownReason {
    match reason {
        None => bmp::PeerDownReason::RemoteUnexpected,
        Some(crate::fsm::SessionDownReason::HoldTimerExpired) => bmp::PeerDownReason::LocalFsm(0),
        Some(crate::fsm::SessionDownReason::RemoteNotification(msg)) => {
            bmp::PeerDownReason::RemoteNotification(msg)
        }
        Some(crate::fsm::SessionDownReason::LocalNotification(msg)) => {
            bmp::PeerDownReason::LocalNotification(msg)
        }
        Some(crate::fsm::SessionDownReason::FsmError) => bmp::PeerDownReason::LocalFsm(0),
        Some(crate::fsm::SessionDownReason::AdminShutdown) => bmp::PeerDownReason::LocalFsm(0),
        Some(crate::fsm::SessionDownReason::IoError) => bmp::PeerDownReason::RemoteUnexpected,
    }
}

pub(crate) struct BmpClientState {
    pub(crate) uptime: AtomicU64,
    pub(crate) downtime: AtomicU64,
}

impl BmpClientState {
    fn new() -> Arc<Self> {
        Arc::new(BmpClientState {
            uptime: AtomicU64::new(0),
            downtime: AtomicU64::new(0),
        })
    }
}

pub(crate) struct BmpClient {
    pub(crate) cancel: CancellationToken,
    pub(crate) state: Arc<BmpClientState>,
}

impl BmpClient {
    pub(crate) fn new() -> Self {
        BmpClient {
            cancel: CancellationToken::new(),
            state: BmpClientState::new(),
        }
    }

    async fn serve(
        stream: TcpStream,
        cancel: CancellationToken,
        global: GlobalHandle,
        tables: TableHandle,
        policy: BmpPolicy,
    ) {
        let mut lines = Framed::new(stream, bmp::BmpCodec::new());
        let sysname = hostname::get().unwrap_or_else(|_| std::ffi::OsString::from("unknown"));
        let _ = lines
            .send(&bmp::Message::Initiation(vec![
                (
                    bmp::Message::INFO_TYPE_SYSDESCR,
                    ascii::AsciiStr::from_ascii(
                        format!(
                            "RustyBGP v{}-{}",
                            env!("CARGO_PKG_VERSION"),
                            env!("GIT_HASH")
                        )
                        .as_str(),
                    )
                    .unwrap()
                    .as_bytes()
                    .to_vec(),
                ),
                (
                    bmp::Message::INFO_TYPE_SYSNAME,
                    ascii::AsciiStr::from_ascii(sysname.to_ascii_lowercase().to_str().unwrap())
                        .unwrap()
                        .as_bytes()
                        .to_vec(),
                ),
            ]))
            .await;

        let mut snapshot = SnapshotMap::default();
        let mut snapshot_post = SnapshotMap::default();
        let subscription = tables.subscribe(true);
        let sub_id = subscription.id;
        let mut rx = UnboundedReceiverStream::new(subscription.rx);

        // Drain snapshot phase until EndOfSnapshot sentinel.
        // Concurrent AdjRibIn/AdjRibInPost events that arrived during snapshotting
        // are also accumulated so each map reflects the net state at subscribe time.
        while let Some(event) = rx.next().await {
            match event {
                BgpEvent::AdjRibIn(change) => apply_snapshot(&mut snapshot, change),
                BgpEvent::AdjRibInPost(change) => apply_snapshot(&mut snapshot_post, change),
                BgpEvent::EndOfSnapshot => break,
                // PeerUp/Down reconstructed from global state below. A live
                // EoR queued before the sentinel is not lost: the initial
                // dump below ends with an EoR for every family each
                // established peer negotiated (RFC 7854 §3.3).
                _ => {}
            }
        }

        // Send PeerUp for all established peers.
        let local_id = global.read().await.router_id;
        let mut sent_peer_up = PeerUpMap::default();
        let mut established_peers: Vec<(IpAddr, bmp::PerPeerHeader, Vec<Family>)> = Vec::new();
        for peer in global.read().await.peers.values() {
            if let Some((addr, peer_header, msg, families)) = peer.bmp_peer_up(local_id) {
                if !send_peer_up(&mut sent_peer_up, &mut lines, addr, &msg).await {
                    tables.unsubscribe(sub_id);
                    return;
                }
                established_peers.push((addr, peer_header, families));
            }
        }

        // Send pre-policy RouteMonitoring for buffered snapshot routes, then
        // an EoR per negotiated family.
        if policy.want_adj_rib_in() {
            for (addr, peer_header, families) in &established_peers {
                let msgs = flush_peer_snapshot(&mut snapshot, *addr, peer_header, 0, families);
                for msg in track_flushed_eors(&mut sent_peer_up, *addr, 0, msgs) {
                    if lines.send(&msg).await.is_err() {
                        tables.unsubscribe(sub_id);
                        return;
                    }
                }
            }
        }

        // Send post-policy RouteMonitoring for buffered snapshot routes, then
        // an EoR per negotiated family.
        if policy.want_adj_rib_in_post() {
            for (addr, peer_header, families) in &established_peers {
                let msgs = flush_peer_snapshot(
                    &mut snapshot_post,
                    *addr,
                    &peer_header.clone().with_post_policy(),
                    bmp::Message::PEER_FLAG_POST_POLICY,
                    families,
                );
                for msg in track_flushed_eors(
                    &mut sent_peer_up,
                    *addr,
                    bmp::Message::PEER_FLAG_POST_POLICY,
                    msgs,
                ) {
                    if lines.send(&msg).await.is_err() {
                        tables.unsubscribe(sub_id);
                        return;
                    }
                }
            }
        }

        // Send Loc-RIB snapshot: PeerUp for the virtual peer, then one
        // RouteMonitoring per best-path prefix, then EoR per family.
        if policy.want_loc_rib() {
            let local_asn = global.read().await.asn;
            let peer_up = loc_rib_peer_up(local_id, local_asn);
            if lines.send(&peer_up).await.is_err() {
                tables.unsubscribe(sub_id);
                return;
            }
            let mut families_seen: FnvHashSet<Family> = FnvHashSet::default();
            for family in tables.all_families() {
                for change in tables.collect_loc_rib_paths(family) {
                    let best = change.new_best();
                    if best.is_none() {
                        continue;
                    }
                    let lrc = LocRibChange {
                        family: change.family,
                        net: change.net.clone(),
                        attr: best.map(|p| p.attr.clone()),
                        nexthop: best.and_then(|p| p.nexthop),
                        timestamp: crate::proto::unix_secs(),
                    };
                    let msg = loc_rib_to_bmp(&lrc, local_id, local_asn);
                    if lines.send(&msg).await.is_err() {
                        tables.unsubscribe(sub_id);
                        return;
                    }
                    families_seen.insert(family);
                }
            }
            // Send EoR per family seen in the Loc-RIB snapshot.
            let loc_rib_eor_header = bmp::PerPeerHeader::new(
                0,
                local_asn,
                local_id,
                0,
                IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                0,
            )
            .with_peer_type(bmp::Message::PEER_TYPE_LOC_RIB);
            for family in families_seen {
                let eor = bmp::Message::RouteMonitoring {
                    header: loc_rib_eor_header.clone(),
                    update: bgp::Message::eor(family),
                    addpath: false,
                };
                if lines.send(&eor).await.is_err() {
                    tables.unsubscribe(sub_id);
                    return;
                }
            }
        }

        // Live event loop.
        loop {
            tokio::select! {
                msg = lines.next() => {
                    match msg {
                        Some(Ok(_)) => {}
                        _ => break,
                    }
                }
                event = rx.next() => {
                    match event {
                        Some(BgpEvent::AdjRibIn(change)) => {
                            if !policy.want_adj_rib_in() {
                                continue;
                            }
                            let update = adj_rib_in_to_bmp_update(&change);
                            if lines
                                .send(&bmp::Message::RouteMonitoring {
                                    header: bmp::PerPeerHeader::new(
                                        0,
                                        change.source.remote_asn,
                                        Ipv4Addr::from(change.source.router_id),
                                        0,
                                        change.source.remote_addr,
                                        change.timestamp,
                                    ),
                                    update,
                                    addpath: change.addpath,
                                })
                                .await
                                .is_err()
                            {
                                break;
                            }
                        }
                        Some(BgpEvent::AdjRibInPost(change)) => {
                            if !policy.want_adj_rib_in_post() {
                                continue;
                            }
                            let update = adj_rib_in_to_bmp_update(&change);
                            if lines
                                .send(&bmp::Message::RouteMonitoring {
                                    header: bmp::PerPeerHeader::new(
                                        bmp::Message::PEER_FLAG_POST_POLICY,
                                        change.source.remote_asn,
                                        Ipv4Addr::from(change.source.router_id),
                                        0,
                                        change.source.remote_addr,
                                        change.timestamp,
                                    ),
                                    update,
                                    addpath: change.addpath,
                                })
                                .await
                                .is_err()
                            {
                                break;
                            }
                        }
                        Some(BgpEvent::AdjRibOutPre(change)) => {
                            if !policy.want_adj_rib_out() {
                                continue;
                            }
                            let update = adj_rib_out_to_bmp_update(&change);
                            if lines
                                .send(&bmp::Message::RouteMonitoring {
                                    header: bmp::PerPeerHeader::new(
                                        bmp::Message::PEER_FLAG_ADJ_RIB_OUT,
                                        change.peer_asn,
                                        Ipv4Addr::from(change.peer_id),
                                        0,
                                        change.peer_addr,
                                        change.timestamp,
                                    ),
                                    update,
                                    addpath: change.addpath,
                                })
                                .await
                                .is_err()
                            {
                                break;
                            }
                        }
                        Some(BgpEvent::AdjRibOutPost(change)) => {
                            if !policy.want_adj_rib_out() {
                                continue;
                            }
                            let update = adj_rib_out_to_bmp_update(&change);
                            if lines
                                .send(&bmp::Message::RouteMonitoring {
                                    header: bmp::PerPeerHeader::new(
                                        bmp::Message::PEER_FLAG_ADJ_RIB_OUT
                                            | bmp::Message::PEER_FLAG_POST_POLICY,
                                        change.peer_asn,
                                        Ipv4Addr::from(change.peer_id),
                                        0,
                                        change.peer_addr,
                                        change.timestamp,
                                    ),
                                    update,
                                    addpath: change.addpath,
                                })
                                .await
                                .is_err()
                            {
                                break;
                            }
                        }
                        Some(BgpEvent::LocRib(change)) => {
                            if !policy.want_loc_rib() {
                                continue;
                            }
                            let local_asn = global.read().await.asn;
                            let msg = loc_rib_to_bmp(&change, local_id, local_asn);
                            if lines.send(&msg).await.is_err() {
                                break;
                            }
                        }
                        Some(BgpEvent::PeerUp(data)) => {
                            let remote_id = Ipv4Addr::from(data.peer_id);
                            let m = bmp::Message::PeerUp {
                                header: bmp::PerPeerHeader::new(
                                    0,
                                    data.peer_asn,
                                    remote_id,
                                    0,
                                    data.peer_addr,
                                    data.uptime as u32,
                                ),
                                local_addr: data.local_addr,
                                local_port: data.local_port,
                                remote_port: data.remote_port,
                                remote_open: data.received_open,
                                local_open: data.sent_open,
                            };
                            if !send_peer_up(&mut sent_peer_up, &mut lines, data.peer_addr, &m)
                                .await
                            {
                                break;
                            }
                        }
                        Some(BgpEvent::PeerDown(data)) => {
                            let m = bmp::Message::PeerDown {
                                header: bmp::PerPeerHeader::new(
                                    0,
                                    data.peer_asn,
                                    Ipv4Addr::from(data.peer_id),
                                    0,
                                    data.peer_addr,
                                    data.uptime as u32,
                                ),
                                reason: data.reason,
                            };
                            if !send_peer_down(&mut sent_peer_up, &mut lines, data.peer_addr, &m)
                                .await
                            {
                                break;
                            }
                        }
                        Some(BgpEvent::EndOfRib(data)) => {
                            // RFC 4724 §2, RFC 7854 §3.3 / §5: forward the
                            // peer's End-of-RIB as Adj-RIB-In Route
                            // Monitoring, once per session, and only after
                            // its Peer Up (see `live_eor_to_bmp`).
                            let msgs = live_eor_to_bmp(
                                &mut sent_peer_up,
                                policy,
                                &data,
                                crate::proto::unix_secs(),
                            );
                            let mut broken = false;
                            for msg in &msgs {
                                if lines.send(msg).await.is_err() {
                                    broken = true;
                                    break;
                                }
                            }
                            if broken {
                                break;
                            }
                        }
                        Some(BgpEvent::EndOfSnapshot) | None => break,
                    }
                }
                _ = cancel.cancelled() => break,
            }
        }
        tables.unsubscribe(sub_id);
    }

    pub(crate) fn try_connect(
        sockaddr: SocketAddr,
        cancel: CancellationToken,
        state: Arc<BmpClientState>,
        global: GlobalHandle,
        tables: TableHandle,
        policy: BmpPolicy,
    ) {
        tokio::spawn(async move {
            loop {
                let stream = tokio::select! {
                    r = tokio::time::timeout(
                        tokio::time::Duration::from_secs(5),
                        TcpStream::connect(sockaddr),
                    ) => match r {
                        Ok(Ok(s)) => s,
                        _ => {
                            tokio::select! {
                                _ = tokio::time::sleep(tokio::time::Duration::from_secs(10)) => {}
                                _ = cancel.cancelled() => return,
                            }
                            continue;
                        }
                    },
                    _ = cancel.cancelled() => return,
                };

                state.uptime.store(
                    SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap()
                        .as_secs(),
                    Ordering::Relaxed,
                );

                tokio::select! {
                    _ = BmpClient::serve(stream, cancel.clone(), global.clone(), tables.clone(), policy) => {}
                    _ = cancel.cancelled() => return,
                }

                state.downtime.store(
                    SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap()
                        .as_secs(),
                    Ordering::Relaxed,
                );

                tokio::select! {
                    _ = tokio::time::sleep(tokio::time::Duration::from_secs(10)) => {}
                    _ = cancel.cancelled() => return,
                }
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustybgp_packet::{Family, bgp, bmp};
    use rustybgp_table as table;
    use std::net::IpAddr;
    use std::sync::Arc;

    fn make_source(addr: &str) -> Arc<table::Source> {
        Arc::new(table::Source::new(
            addr.parse().unwrap(),
            "192.0.2.1".parse().unwrap(),
            65000,
            65001,
            "192.0.2.1".parse().unwrap(),
            table::PeerRole::Ebgp,
        ))
    }

    fn make_nlri(prefix: &str) -> packet::PathNlri {
        let nlri: packet::Nlri = prefix.parse().unwrap();
        packet::PathNlri { path_id: 0, nlri }
    }

    fn reach_change(
        source: Arc<table::Source>,
        family: Family,
        nlris: Vec<packet::PathNlri>,
    ) -> AdjRibInChange {
        AdjRibInChange {
            source,
            family,
            addpath: false,
            nlris,
            attrs: Some(Arc::new(packet::PathAttributes::default())),
            nexthop: None,
            timestamp: 0u32,
        }
    }

    fn withdrawal_change(
        source: Arc<table::Source>,
        family: Family,
        nlris: Vec<packet::PathNlri>,
    ) -> AdjRibInChange {
        AdjRibInChange {
            source,
            family,
            addpath: false,
            nlris,
            attrs: None,
            nexthop: None,
            timestamp: 0u32,
        }
    }

    fn dummy_header(addr: &str) -> bmp::PerPeerHeader {
        bmp::PerPeerHeader::new(
            0,
            65000,
            "192.0.2.1".parse().unwrap(),
            0,
            addr.parse().unwrap(),
            0,
        )
    }

    // ---- apply_snapshot ----

    #[test]
    fn apply_snapshot_reach_inserts() {
        let source = make_source("10.0.0.1");
        let nlri = make_nlri("192.168.0.0/24");
        let mut snapshot = SnapshotMap::default();

        apply_snapshot(
            &mut snapshot,
            reach_change(source.clone(), Family::IPV4, vec![nlri.clone()]),
        );

        let peer_map = snapshot.get(&source.remote_addr).unwrap();
        assert_eq!(peer_map.len(), 1);
        assert!(peer_map.contains_key(&(Family::IPV4, nlri)));
    }

    #[test]
    fn apply_snapshot_withdrawal_removes() {
        let source = make_source("10.0.0.1");
        let nlri = make_nlri("192.168.0.0/24");
        let mut snapshot = SnapshotMap::default();

        apply_snapshot(
            &mut snapshot,
            reach_change(source.clone(), Family::IPV4, vec![nlri.clone()]),
        );
        apply_snapshot(
            &mut snapshot,
            withdrawal_change(source.clone(), Family::IPV4, vec![nlri]),
        );

        let peer_map = snapshot.get(&source.remote_addr).unwrap();
        assert!(peer_map.is_empty());
    }

    #[test]
    fn apply_snapshot_withdrawal_of_unknown_is_noop() {
        let source = make_source("10.0.0.1");
        let nlri = make_nlri("192.168.0.0/24");
        let mut snapshot = SnapshotMap::default();

        apply_snapshot(
            &mut snapshot,
            withdrawal_change(source.clone(), Family::IPV4, vec![nlri]),
        );

        assert!(snapshot.is_empty());
    }

    #[test]
    fn apply_snapshot_reach_then_withdrawal_net_state_empty() {
        let source = make_source("10.0.0.1");
        let n1 = make_nlri("10.0.0.0/8");
        let n2 = make_nlri("172.16.0.0/12");
        let mut snapshot = SnapshotMap::default();

        apply_snapshot(
            &mut snapshot,
            reach_change(source.clone(), Family::IPV4, vec![n1.clone(), n2.clone()]),
        );
        apply_snapshot(
            &mut snapshot,
            withdrawal_change(source.clone(), Family::IPV4, vec![n1, n2]),
        );

        let peer_map = snapshot.get(&source.remote_addr).unwrap();
        assert!(peer_map.is_empty());
    }

    // ---- flush_peer_snapshot ----

    #[test]
    fn flush_peer_snapshot_empty_peer_sends_eor_per_negotiated_family() {
        // RFC 7854 §3.3 (RFC-C17): a peer with no routes still ends its
        // initial dump with an EoR, one per negotiated family, pre-policy
        // and post-policy alike.
        let addr: IpAddr = "10.0.0.1".parse().unwrap();
        let header = dummy_header("10.0.0.1");
        let negotiated = [Family::IPV4, Family::IPV6];
        for (flags, header) in [(0, header.clone()), (POST, header.with_post_policy())] {
            let mut snapshot = SnapshotMap::default();
            let msgs = flush_peer_snapshot(&mut snapshot, addr, &header, flags, &negotiated);
            assert_eq!(msgs.len(), 2);
            assert_eq!(
                eors_of(&msgs),
                vec![(Family::IPV4, flags), (Family::IPV6, flags)]
            );
            for m in &msgs {
                let bmp::Message::RouteMonitoring {
                    header, addpath, ..
                } = m
                else {
                    panic!("expected Route Monitoring");
                };
                assert_eq!(header.remote_addr, addr);
                assert!(!addpath);
            }
        }
    }

    #[test]
    fn flush_peer_snapshot_eor_for_negotiated_family_without_routes() {
        // RFC 7854 §3.3, §5 (RFC-C17): routes only in IPv4 with IPv4 and
        // IPv6 negotiated give the route, then an EoR for both families.
        let source = make_source("192.0.2.2");
        let addr = source.remote_addr;
        let header = dummy_header("192.0.2.2");
        let negotiated = [Family::IPV4, Family::IPV6];
        for (flags, header) in [(0, header.clone()), (POST, header.with_post_policy())] {
            let mut snapshot = SnapshotMap::default();
            apply_snapshot(
                &mut snapshot,
                reach_change(
                    source.clone(),
                    Family::IPV4,
                    vec![make_nlri("198.51.100.0/24")],
                ),
            );
            let msgs = flush_peer_snapshot(&mut snapshot, addr, &header, flags, &negotiated);
            assert_eq!(msgs.len(), 3);
            assert!(matches!(
                &msgs[0],
                bmp::Message::RouteMonitoring {
                    update: bgp::Message::Update(bgp::Update::Reach { .. }),
                    ..
                }
            ));
            assert_eq!(wire_flags(&msgs[0]), flags);
            assert_eq!(
                eors_of(&msgs[1..]),
                vec![(Family::IPV4, flags), (Family::IPV6, flags)]
            );
        }
    }

    #[test]
    fn flush_peer_snapshot_no_eor_for_family_not_negotiated() {
        // Only IPv4 negotiated, no routes: one EoR, for IPv4 only.
        let mut snapshot = SnapshotMap::default();
        let msgs = flush_peer_snapshot(
            &mut snapshot,
            "192.0.2.2".parse().unwrap(),
            &dummy_header("192.0.2.2"),
            0,
            &[Family::IPV4],
        );
        assert_eq!(eors_of(&msgs), vec![(Family::IPV4, 0)]);
        assert_eq!(msgs.len(), 1);
    }

    #[test]
    fn flushed_eor_of_empty_family_is_not_repeated_live() {
        // The dump's synthetic EoR for an empty negotiated family is
        // recorded (pre and post), so the peer's own EoR for it, arriving
        // after the station connected, is not sent a second time.
        let addr: IpAddr = "192.0.2.2".parse().unwrap();
        let header = dummy_header("192.0.2.2");
        let negotiated = [Family::IPV4, Family::IPV6];
        let mut sent = PeerUpMap::default();
        track_peer_up(&mut sent, addr);
        let pre = track_flushed_eors(
            &mut sent,
            addr,
            0,
            flush_peer_snapshot(&mut SnapshotMap::default(), addr, &header, 0, &negotiated),
        );
        assert_eq!(eors_of(&pre), vec![(Family::IPV4, 0), (Family::IPV6, 0)]);
        let post = track_flushed_eors(
            &mut sent,
            addr,
            POST,
            flush_peer_snapshot(
                &mut SnapshotMap::default(),
                addr,
                &header.with_post_policy(),
                POST,
                &negotiated,
            ),
        );
        assert_eq!(
            eors_of(&post),
            vec![(Family::IPV4, POST), (Family::IPV6, POST)]
        );
        for family in negotiated {
            let data = eor_data("192.0.2.2", family);
            assert!(live_eor_to_bmp(&mut sent, BmpPolicy::Both, &data, 1).is_empty());
        }
    }

    #[test]
    fn flush_peer_snapshot_reach_produces_route_monitoring_and_eor() {
        let source = make_source("10.0.0.1");
        let nlri = make_nlri("192.168.0.0/24");
        let mut snapshot = SnapshotMap::default();
        apply_snapshot(
            &mut snapshot,
            reach_change(source.clone(), Family::IPV4, vec![nlri]),
        );

        let header = dummy_header("10.0.0.1");
        let msgs = flush_peer_snapshot(
            &mut snapshot,
            source.remote_addr,
            &header,
            0,
            &[Family::IPV4],
        );

        // 1 RouteMonitoring + 1 EoR for IPV4
        assert_eq!(msgs.len(), 2);
        assert!(matches!(msgs[0], bmp::Message::RouteMonitoring { .. }));
        assert!(matches!(msgs[1], bmp::Message::RouteMonitoring { .. }));
        // snapshot is consumed
        assert!(snapshot.is_empty());
    }

    #[test]
    fn flush_peer_snapshot_eor_per_family() {
        let source = make_source("10.0.0.1");
        let v4_nlri = make_nlri("192.168.0.0/24");
        let v6_nlri = make_nlri("2001:db8::/32");
        let mut snapshot = SnapshotMap::default();
        apply_snapshot(
            &mut snapshot,
            reach_change(source.clone(), Family::IPV4, vec![v4_nlri]),
        );
        apply_snapshot(
            &mut snapshot,
            reach_change(source.clone(), Family::IPV6, vec![v6_nlri]),
        );

        let header = dummy_header("10.0.0.1");
        let msgs = flush_peer_snapshot(
            &mut snapshot,
            source.remote_addr,
            &header,
            0,
            &[Family::IPV4, Family::IPV6],
        );

        // 2 RouteMonitoring + 2 EoR (one per family)
        assert_eq!(msgs.len(), 4);
    }

    // ---- track_peer_up / track_peer_down (Race 2 guard) ----

    #[test]
    fn peer_down_without_prior_peer_up_is_suppressed() {
        let mut sent = PeerUpMap::default();
        let addr: IpAddr = "10.0.0.1".parse().unwrap();
        assert!(!track_peer_down(&mut sent, addr));
        assert!(sent.is_empty());
    }

    #[test]
    fn peer_up_enables_peer_down() {
        let mut sent = PeerUpMap::default();
        let addr: IpAddr = "10.0.0.1".parse().unwrap();
        track_peer_up(&mut sent, addr);
        assert!(track_peer_down(&mut sent, addr));
        assert!(sent.is_empty());
    }

    #[test]
    fn second_peer_down_after_first_is_suppressed() {
        let mut sent = PeerUpMap::default();
        let addr: IpAddr = "10.0.0.1".parse().unwrap();
        track_peer_up(&mut sent, addr);
        assert!(track_peer_down(&mut sent, addr));
        assert!(!track_peer_down(&mut sent, addr));
    }

    #[test]
    fn peer_reconnect_restores_peer_down_forwarding() {
        let mut sent = PeerUpMap::default();
        let addr: IpAddr = "10.0.0.1".parse().unwrap();
        track_peer_up(&mut sent, addr);
        assert!(track_peer_down(&mut sent, addr));
        track_peer_up(&mut sent, addr);
        assert!(track_peer_down(&mut sent, addr));
    }

    #[test]
    fn peer_down_tracking_is_per_peer() {
        let mut sent = PeerUpMap::default();
        let a: IpAddr = "10.0.0.1".parse().unwrap();
        let b: IpAddr = "10.0.0.2".parse().unwrap();
        track_peer_up(&mut sent, a);
        assert!(!track_peer_down(&mut sent, b));
        assert!(track_peer_down(&mut sent, a));
    }

    // ---- session_down_to_bmp ----

    #[test]
    fn session_down_to_bmp_none_is_remote_unexpected() {
        assert!(matches!(
            session_down_to_bmp(None),
            bmp::PeerDownReason::RemoteUnexpected
        ));
    }

    #[test]
    fn session_down_to_bmp_io_error_is_remote_unexpected() {
        assert!(matches!(
            session_down_to_bmp(Some(crate::fsm::SessionDownReason::IoError)),
            bmp::PeerDownReason::RemoteUnexpected
        ));
    }

    #[test]
    fn session_down_to_bmp_hold_timer_is_local_fsm() {
        assert!(matches!(
            session_down_to_bmp(Some(crate::fsm::SessionDownReason::HoldTimerExpired)),
            bmp::PeerDownReason::LocalFsm(0)
        ));
    }

    #[test]
    fn session_down_to_bmp_admin_shutdown_is_local_fsm() {
        assert!(matches!(
            session_down_to_bmp(Some(crate::fsm::SessionDownReason::AdminShutdown)),
            bmp::PeerDownReason::LocalFsm(0)
        ));
    }

    #[test]
    fn session_down_to_bmp_remote_notification_preserved() {
        let msg = bgp::Message::Notification(rustybgp_packet::Notification::Other {
            code: 6,
            subcode: 0,
            data: vec![],
        });
        assert!(matches!(
            session_down_to_bmp(Some(crate::fsm::SessionDownReason::RemoteNotification(msg))),
            bmp::PeerDownReason::RemoteNotification(_)
        ));
    }

    #[test]
    fn session_down_to_bmp_local_notification_preserved() {
        let msg = bgp::Message::Notification(rustybgp_packet::Notification::Other {
            code: 6,
            subcode: 0,
            data: vec![],
        });
        assert!(matches!(
            session_down_to_bmp(Some(crate::fsm::SessionDownReason::LocalNotification(msg))),
            bmp::PeerDownReason::LocalNotification(_)
        ));
    }

    // ---- keyed maps (in-shard HashDoS) ----

    #[test]
    fn snapshot_maps_are_keyed() {
        use std::hash::BuildHasher;
        // Type checks: both snapshot levels and the PeerUp map use the keyed
        // aliases; a move back to FNV fails to compile.
        fn keyed_map<K, V>(_: &KeyedHashMap<K, V>) {}
        let source = make_source("192.0.2.2");
        let mut s1 = SnapshotMap::default();
        let mut s2 = SnapshotMap::default();
        for s in [&mut s1, &mut s2] {
            apply_snapshot(
                s,
                reach_change(
                    source.clone(),
                    Family::IPV4,
                    vec![make_nlri("198.51.100.0/24")],
                ),
            );
        }
        keyed_map(&s1);
        let (i1, i2) = (&s1[&source.remote_addr], &s2[&source.remote_addr]);
        keyed_map(i1);
        keyed_map(&PeerUpMap::default());

        // Each snapshot (one per BMP connection) has its own keys, at both
        // levels: an unkeyed or shared-key hasher would make all 16 agree.
        let keys: Vec<(Family, packet::PathNlri)> = (0..16)
            .map(|i| (Family::IPV4, make_nlri(&format!("203.0.113.{i}/32"))))
            .collect();
        let differ = keys
            .iter()
            .filter(|k| i1.hasher().hash_one(k) != i2.hasher().hash_one(k))
            .count();
        assert!(differ >= 15);
        let addrs: Vec<IpAddr> = (0..16)
            .map(|i| IpAddr::V4(Ipv4Addr::new(192, 0, 2, i)))
            .collect();
        let differ = addrs
            .iter()
            .filter(|a| s1.hasher().hash_one(a) != s2.hasher().hash_one(a))
            .count();
        assert!(differ >= 15);
    }

    #[test]
    fn flush_peer_snapshot_is_complete_for_many_keys() {
        // The initial dump's Route Monitoring order follows the snapshot's
        // per-connection keys. Over 64 snapshots the flushed set must be the
        // peer's net state exactly, every EoR after every route, one EoR per
        // family, and other peers left in the snapshot.
        let a = make_source("192.0.2.2");
        let b = make_source("192.0.2.3");
        let v4: Vec<packet::PathNlri> = (0..40)
            .map(|i| make_nlri(&format!("198.51.100.{i}/32")))
            .collect();
        let v6: Vec<packet::PathNlri> = (0..40)
            .map(|i| make_nlri(&format!("2001:db8::{i:x}/128")))
            .collect();
        let mut want: std::collections::BTreeSet<(String, String)> = v4[10..]
            .iter()
            .map(|n| (format!("{:?}", Family::IPV4), n.nlri.to_string()))
            .collect();
        want.extend(
            v6.iter()
                .map(|n| (format!("{:?}", Family::IPV6), n.nlri.to_string())),
        );
        for _ in 0..64 {
            let mut snap = SnapshotMap::default();
            apply_snapshot(&mut snap, reach_change(a.clone(), Family::IPV4, v4.clone()));
            apply_snapshot(&mut snap, reach_change(a.clone(), Family::IPV6, v6.clone()));
            apply_snapshot(
                &mut snap,
                withdrawal_change(a.clone(), Family::IPV4, v4[..10].to_vec()),
            );
            apply_snapshot(&mut snap, reach_change(b.clone(), Family::IPV4, v4.clone()));

            let msgs = flush_peer_snapshot(
                &mut snap,
                a.remote_addr,
                &dummy_header("192.0.2.2"),
                0,
                &[Family::IPV4, Family::IPV6],
            );
            let mut got = std::collections::BTreeSet::new();
            let mut eors = Vec::new();
            for m in &msgs {
                let bmp::Message::RouteMonitoring { update, .. } = m else {
                    panic!("expected Route Monitoring");
                };
                match update {
                    bgp::Message::Update(bgp::Update::Reach {
                        family, entries, ..
                    }) => {
                        assert!(eors.is_empty(), "route after an EoR");
                        assert_eq!(entries.len(), 1);
                        assert!(got.insert((format!("{family:?}"), entries[0].nlri.to_string())));
                    }
                    bgp::Message::Update(bgp::Update::EndOfRib(f)) => eors.push(*f),
                    _ => panic!("unexpected update"),
                }
            }
            assert_eq!(got, want);
            eors.sort_by_key(|f| format!("{f:?}"));
            let mut want_eors = vec![Family::IPV4, Family::IPV6];
            want_eors.sort_by_key(|f| format!("{f:?}"));
            assert_eq!(eors, want_eors);
            assert!(!snap.contains_key(&a.remote_addr));
            assert_eq!(snap[&b.remote_addr].len(), v4.len());
        }
    }

    // ---- live End-of-RIB (M1 / QA-C-F4 / VER-C03) ----

    fn eor_data(addr: &str, family: Family) -> EndOfRibData {
        EndOfRibData {
            source: make_source(addr),
            family,
        }
    }

    /// The wire per-peer flags (RFC 7854 §4.2) of an encoded BMP message:
    /// the common header is 6 octets, then Peer Type, then Peer Flags.
    fn wire_flags(msg: &bmp::Message) -> u8 {
        use tokio_util::codec::Encoder;
        let mut buf = bytes::BytesMut::new();
        bmp::BmpCodec::new().encode(msg, &mut buf).unwrap();
        buf[7]
    }

    /// (family, wire flags) of each EoR Route Monitoring in `msgs`.
    fn eors_of(msgs: &[bmp::Message]) -> Vec<(Family, u8)> {
        msgs.iter()
            .filter_map(|m| match m {
                bmp::Message::RouteMonitoring {
                    update: bgp::Message::Update(bgp::Update::EndOfRib(f)),
                    ..
                } => Some((*f, wire_flags(m))),
                _ => None,
            })
            .collect()
    }

    const POST: u8 = bmp::Message::PEER_FLAG_POST_POLICY;

    #[test]
    fn live_eor_pre_policy_after_peer_up() {
        // RFC 4724 §2, RFC 7854 §3.3: a live EoR from a peer whose Peer Up
        // was sent is one pre-policy Route Monitoring, with the peer's
        // per-peer header.
        let mut sent = PeerUpMap::default();
        let data = eor_data("192.0.2.2", Family::IPV4);
        track_peer_up(&mut sent, data.source.remote_addr);
        let msgs = live_eor_to_bmp(&mut sent, BmpPolicy::Pre, &data, 1);
        assert_eq!(eors_of(&msgs), vec![(Family::IPV4, 0)]);
        assert_eq!(msgs.len(), 1);
        let bmp::Message::RouteMonitoring {
            header, addpath, ..
        } = &msgs[0]
        else {
            panic!("expected Route Monitoring");
        };
        assert_eq!(header.asn, 65000);
        assert_eq!(header.remote_addr, data.source.remote_addr);
        assert!(!addpath);
        // The same EoR again in the same session is not repeated.
        assert!(live_eor_to_bmp(&mut sent, BmpPolicy::Pre, &data, 2).is_empty());
    }

    #[test]
    fn live_eor_follows_policy() {
        let data = eor_data("192.0.2.2", Family::IPV6);
        for (policy, want) in [
            (BmpPolicy::Pre, vec![(Family::IPV6, 0)]),
            (BmpPolicy::Post, vec![(Family::IPV6, POST)]),
            (
                BmpPolicy::Both,
                vec![(Family::IPV6, 0), (Family::IPV6, POST)],
            ),
            (
                BmpPolicy::All,
                vec![(Family::IPV6, 0), (Family::IPV6, POST)],
            ),
            (BmpPolicy::Local, vec![]),
        ] {
            let mut sent = PeerUpMap::default();
            track_peer_up(&mut sent, data.source.remote_addr);
            let msgs = live_eor_to_bmp(&mut sent, policy, &data, 1);
            assert_eq!(eors_of(&msgs), want);
            assert_eq!(msgs.len(), want.len());
        }
    }

    #[test]
    fn live_eor_without_peer_up_is_dropped() {
        // RFC 7854 §3.3: no Route Monitoring for a peer before its Peer Up.
        let mut sent = PeerUpMap::default();
        track_peer_up(&mut sent, "192.0.2.3".parse().unwrap());
        let data = eor_data("192.0.2.2", Family::IPV4);
        assert!(live_eor_to_bmp(&mut sent, BmpPolicy::Both, &data, 1).is_empty());
        // Nothing is recorded for the unknown peer either.
        assert!(!sent.contains_key(&data.source.remote_addr));
        // After a Peer Down the peer is unknown again.
        track_peer_up(&mut sent, data.source.remote_addr);
        assert!(track_peer_down(&mut sent, data.source.remote_addr));
        assert!(live_eor_to_bmp(&mut sent, BmpPolicy::Both, &data, 1).is_empty());
    }

    #[test]
    fn live_eor_not_repeated_after_snapshot_eor() {
        // The initial dump sent the EoR of a peer up at connect time; the
        // peer's own EoR arriving live is not sent again. After a Peer Down
        // and a new Peer Up, the new session's EoR is sent.
        let source = make_source("192.0.2.2");
        let addr = source.remote_addr;
        let mut snapshot = SnapshotMap::default();
        let mut snapshot_post = SnapshotMap::default();
        for s in [&mut snapshot, &mut snapshot_post] {
            apply_snapshot(
                s,
                reach_change(
                    source.clone(),
                    Family::IPV4,
                    vec![make_nlri("198.51.100.0/24")],
                ),
            );
        }
        let mut sent = PeerUpMap::default();
        track_peer_up(&mut sent, addr);
        let header = dummy_header("192.0.2.2");
        let pre = track_flushed_eors(
            &mut sent,
            addr,
            0,
            flush_peer_snapshot(&mut snapshot, addr, &header, 0, &[Family::IPV4]),
        );
        assert_eq!(eors_of(&pre), vec![(Family::IPV4, 0)]);
        assert_eq!(pre.len(), 2);
        let post = track_flushed_eors(
            &mut sent,
            addr,
            POST,
            flush_peer_snapshot(
                &mut snapshot_post,
                addr,
                &header.clone().with_post_policy(),
                POST,
                &[Family::IPV4],
            ),
        );
        assert_eq!(eors_of(&post), vec![(Family::IPV4, POST)]);

        let data = eor_data("192.0.2.2", Family::IPV4);
        assert!(live_eor_to_bmp(&mut sent, BmpPolicy::Both, &data, 1).is_empty());
        // A family the dump sent no EoR for is still reported.
        let v6 = eor_data("192.0.2.2", Family::IPV6);
        assert_eq!(
            eors_of(&live_eor_to_bmp(&mut sent, BmpPolicy::Both, &v6, 1)),
            vec![(Family::IPV6, 0), (Family::IPV6, POST)]
        );

        assert!(track_peer_down(&mut sent, addr));
        track_peer_up(&mut sent, addr);
        assert_eq!(
            eors_of(&live_eor_to_bmp(&mut sent, BmpPolicy::Both, &data, 2)),
            vec![(Family::IPV4, 0), (Family::IPV4, POST)]
        );
    }

    #[test]
    fn new_peer_up_resets_eor_record() {
        // A second Peer Up (a new session) without a Peer Down in between
        // also starts a new EoR record.
        let mut sent = PeerUpMap::default();
        let data = eor_data("192.0.2.2", Family::IPV4);
        track_peer_up(&mut sent, data.source.remote_addr);
        assert_eq!(
            live_eor_to_bmp(&mut sent, BmpPolicy::Pre, &data, 1).len(),
            1
        );
        track_peer_up(&mut sent, data.source.remote_addr);
        assert_eq!(
            live_eor_to_bmp(&mut sent, BmpPolicy::Pre, &data, 2).len(),
            1
        );
    }

    #[test]
    fn live_eor_record_is_per_peer() {
        let mut sent = PeerUpMap::default();
        let a = eor_data("192.0.2.2", Family::IPV4);
        let b = eor_data("192.0.2.3", Family::IPV4);
        track_peer_up(&mut sent, a.source.remote_addr);
        track_peer_up(&mut sent, b.source.remote_addr);
        assert_eq!(live_eor_to_bmp(&mut sent, BmpPolicy::Pre, &a, 1).len(), 1);
        assert_eq!(live_eor_to_bmp(&mut sent, BmpPolicy::Pre, &b, 1).len(), 1);
        // Peer Down of one peer leaves the other's record alone.
        assert!(track_peer_down(&mut sent, a.source.remote_addr));
        assert!(live_eor_to_bmp(&mut sent, BmpPolicy::Pre, &b, 2).is_empty());
    }

    #[test]
    fn live_eor_follows_the_peer_routes() {
        // End to end through the table manager: a station subscribed
        // before the peer is up (no snapshot routes) sees the peer's
        // routes, then exactly one pre-policy EoR for the family. The live
        // loop maps AdjRibIn with `adj_rib_in_to_bmp_update` and EndOfRib
        // with `live_eor_to_bmp`, as below.
        let tables = crate::table_manager::TableManager::new(4);
        let mut sub = tables.subscribe(false);
        let source = make_source("192.0.2.2");
        let mut sent = PeerUpMap::default();
        track_peer_up(&mut sent, source.remote_addr);
        for i in 0..8 {
            let nlri: packet::Nlri = format!("198.51.100.{i}/32").parse().unwrap();
            tables.insert_route(
                source.clone(),
                Family::IPV4,
                packet::PathNlri::new(nlri),
                Some(bgp::Nexthop::V4(Ipv4Addr::new(192, 0, 2, 2))),
                Arc::new(packet::PathAttributes::default()),
                None,
                0,
            );
        }
        tables.notify_eor(source.clone(), Family::IPV4);

        let mut out: Vec<bgp::Message> = Vec::new();
        let mut eor_flags = Vec::new();
        while let Ok(ev) = sub.rx.try_recv() {
            match ev {
                BgpEvent::AdjRibIn(c) => out.push(adj_rib_in_to_bmp_update(&c)),
                BgpEvent::EndOfRib(d) => {
                    for m in live_eor_to_bmp(&mut sent, BmpPolicy::Pre, &d, 1) {
                        eor_flags.push(wire_flags(&m));
                        if let bmp::Message::RouteMonitoring { update, .. } = m {
                            out.push(update);
                        }
                    }
                }
                _ => {}
            }
        }
        assert_eq!(eor_flags, vec![0]);
        assert_eq!(out.len(), 9);
        assert!(matches!(
            out.last(),
            Some(bgp::Message::Update(bgp::Update::EndOfRib(Family::IPV4)))
        ));
        assert!(
            out[..8]
                .iter()
                .all(|m| matches!(m, bgp::Message::Update(bgp::Update::Reach { .. })))
        );
    }
}
