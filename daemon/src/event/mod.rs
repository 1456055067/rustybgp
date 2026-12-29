// Copyright (C) 2019-2022 The RustyBGP Authors.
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

use arc_swap::{ArcSwap, ArcSwapOption};
use fnv::{FnvHashMap, FnvHashSet};
use futures::stream::FuturesUnordered;
use futures::{FutureExt, Stream, StreamExt};
use std::boxed::Box;
use std::collections::hash_map::Entry::{Occupied, Vacant};
use std::convert::{From, TryFrom};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::ops::Deref;
use std::os::fd::AsFd;
use std::os::unix::io::{AsRawFd, RawFd};
use std::pin::Pin;
use std::str::FromStr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU16, AtomicU32, AtomicU64, Ordering};
use std::time::SystemTime;
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, mpsc};
use tokio::time::Duration;
use tokio_stream::wrappers::UnboundedReceiverStream;
use tokio_util::sync::CancellationToken;

use crate::api::go_bgp_service_server::{GoBgpService, GoBgpServiceServer};

use rustybgp_packet::{self as packet, Family, HoldTime, bgp, bmp};

use crate::api;
use crate::auth;
use crate::bmp::BmpClient;
use crate::config;
use crate::convert;
use crate::error::Error;
use crate::rpki::{RpkiClient, RpkiState};
use rustybgp_kernel as kernel;
use rustybgp_table as table;
use table::PeerRole;

#[derive(Default)]
pub(super) struct MessageCounter {
    open: AtomicU64,
    update: AtomicU64,
    notification: AtomicU64,
    keepalive: AtomicU64,
    refresh: AtomicU64,
    discarded: AtomicU64,
    total: AtomicU64,
    withdraw_update: AtomicU64,
    withdraw_prefix: AtomicU64,
}

impl From<&MessageCounter> for api::Message {
    fn from(m: &MessageCounter) -> Self {
        api::Message {
            open: m.open.load(Ordering::Relaxed),
            update: m.update.load(Ordering::Relaxed),
            notification: m.notification.load(Ordering::Relaxed),
            keepalive: m.keepalive.load(Ordering::Relaxed),
            refresh: m.refresh.load(Ordering::Relaxed),
            discarded: m.discarded.load(Ordering::Relaxed),
            total: m.total.load(Ordering::Relaxed),
            withdraw_update: m.withdraw_update.load(Ordering::Relaxed),
            withdraw_prefix: m.withdraw_prefix.load(Ordering::Relaxed),
        }
    }
}

impl MessageCounter {
    // Count one received wire frame (called before validate_message splits it).
    fn sync_rx(&self, msg: &bgp::ParsedMessage) -> bool {
        let mut ret = false;
        match msg {
            bgp::ParsedMessage::Open(_) => {
                let _ = self.open.fetch_add(1, Ordering::Relaxed);
            }
            bgp::ParsedMessage::Update(bgp::ParsedUpdate::Routes {
                unreach,
                mp_unreach,
                ..
            }) => {
                self.update.fetch_add(1, Ordering::Relaxed);
                let unreach_count = unreach.as_ref().map_or(0, |s| s.entries.len())
                    + mp_unreach.as_ref().map_or(0, |s| s.entries.len());
                if unreach_count > 0 {
                    self.withdraw_update.fetch_add(1, Ordering::Relaxed);
                    self.withdraw_prefix
                        .fetch_add(unreach_count as u64, Ordering::Relaxed);
                }
            }
            bgp::ParsedMessage::Update(bgp::ParsedUpdate::EndOfRib(_)) => {
                self.update.fetch_add(1, Ordering::Relaxed);
            }
            bgp::ParsedMessage::Notification(_) => {
                ret = true;
                let _ = self.notification.fetch_add(1, Ordering::Relaxed);
            }
            bgp::ParsedMessage::Keepalive => {
                let _ = self.keepalive.fetch_add(1, Ordering::Relaxed);
            }
            bgp::ParsedMessage::RouteRefresh { .. } => {
                let _ = self.refresh.fetch_add(1, Ordering::Relaxed);
            }
        }
        self.total.fetch_add(1, Ordering::Relaxed);
        ret
    }

    // Count wire_count encoded wire frames for a transmitted message.
    fn sync_tx(&self, msg: &bgp::Message, wire_count: usize) {
        match msg {
            bgp::Message::Update(bgp::Update::Unreach { entries, .. }) => {
                self.update.fetch_add(wire_count as u64, Ordering::Relaxed);
                self.withdraw_update
                    .fetch_add(wire_count as u64, Ordering::Relaxed);
                self.withdraw_prefix
                    .fetch_add(entries.len() as u64, Ordering::Relaxed);
            }
            bgp::Message::Update(_) => {
                self.update.fetch_add(wire_count as u64, Ordering::Relaxed);
            }
            bgp::Message::Open(_) => {
                let _ = self.open.fetch_add(1, Ordering::Relaxed);
            }
            bgp::Message::Notification(_) => {
                let _ = self.notification.fetch_add(1, Ordering::Relaxed);
            }
            bgp::Message::Keepalive => {
                let _ = self.keepalive.fetch_add(1, Ordering::Relaxed);
            }
            bgp::Message::RouteRefresh { .. } => {
                let _ = self.refresh.fetch_add(1, Ordering::Relaxed);
            }
        }
        self.total.fetch_add(wire_count as u64, Ordering::Relaxed);
    }
}

mod config_file;

mod grpc;
use grpc::GrpcService;

mod peer;
pub(super) use peer::{
    DEFAULT_STALE_ROUTES_TIME, DynamicPeer, GrPeerConfig, LlgrPeerConfig, PeerConfig, PeerGroup,
    PeerParams, RouteReflectorConfig, gr_seconds,
};

mod export;
#[cfg(test)]
use export::with_llgr_stale_community;
use export::{AdjOutSink, BmpAdjOut, ExportMap, PeerExportContext};
use export::{inject_local_pref_if_absent, is_as_loop, process_nlri_change};

use crate::fsm::State as SessionState;

/// Session-scoped counters and FSM state shared between `Peer` and the active
/// `PeerSession` via `Arc`.  All fields are atomics so they can be updated by
/// the session task without taking the global lock.  Reset at the start of each
/// new BGP session; the `Arc` itself lives as long as either side holds a clone.
struct SessionAddrs {
    local: SocketAddr,
    remote_port: u16,
}

pub(super) struct PeerState {
    fsm: AtomicU8,
    peer_up_at: AtomicU64,
    peer_down_at: AtomicU64,
    remote_asn: AtomicU32,
    remote_id: AtomicU32,
    remote_holdtime: AtomicU16,
    remote_cap: ArcSwapOption<Vec<packet::Capability>>,
    /// The families the Established session negotiated (its codec's), the
    /// ones it reports a received End-of-RIB for. Stored with `remote_cap`,
    /// before `session_addrs`, so that a reader that sees the session's
    /// addresses (`Peer::bmp_peer_up`) sees its families too.
    negotiated_families: ArcSwapOption<Vec<Family>>,
    session_addrs: ArcSwapOption<SessionAddrs>,
    /// Per-peer export policy override; `None` means "inherit the global export
    /// policy". Written only by gRPC handlers holding the `Global` write lock
    /// (never by `PeerSession`); read lock-free from the export hot path via
    /// `.load_full().or_else(|| self.tables.export_policy.load_full())`.
    export_policy: ArcSwapOption<table::PolicyAssignment>,
    /// Mirror of `Peer::admin_down`, written by `Peer::set_admin_down`
    /// (Release) and read by the ending session (Acquire), so that the
    /// teardown takes no global lock (PERF-002).
    admin_down: AtomicBool,
}

/// Per-peer FSM coordinator.  Created once when `local_router_id` is known
/// (inside `Global::add_peer`) and lives for the entire peer lifetime.
///
/// Bundles `PeerFsm` with the one-shot CEASE channels for both roles under a
/// single `std::sync::Mutex` so that collision detection and CEASE delivery to
/// the losing connection are atomic without touching the global `RwLock`.
pub(super) struct ConnArbiter {
    fsm: crate::fsm::PeerFsm,
    active_close_tx: Option<tokio::sync::oneshot::Sender<CloseReason>>,
    passive_close_tx: Option<tokio::sync::oneshot::Sender<CloseReason>>,
    active_join_handle: Option<tokio::task::JoinHandle<()>>,
    passive_join_handle: Option<tokio::task::JoinHandle<()>>,
}

/// Signal sent to a running connection to request shutdown.
#[derive(Clone)]
pub(super) enum CloseReason {
    /// Admin shutdown (disable_peer / shutdown_peer): the FSM handles CEASE generation.
    AdminShutdown,
    /// Direct CEASE delivery (collision resolution / delete_peer): send the given message.
    SendMessage(bgp::Message),
    /// Close the TCP connection without sending any BGP message (used for
    /// Graceful Restart: the remote peer detects the silent close and enters
    /// helper mode).
    Silent,
}

impl ConnArbiter {
    fn new(fsm: crate::fsm::PeerFsm) -> Self {
        ConnArbiter {
            fsm,
            active_close_tx: None,
            passive_close_tx: None,
            active_join_handle: None,
            passive_join_handle: None,
        }
    }

    /// Process an FSM input for the given role.
    ///
    /// Collision CEASE outputs (SendMessage to the other role) are delivered
    /// directly via the stored close_tx and are not returned to the caller.
    /// CloseConnection outputs for the other role are also dropped; the losing
    /// connection handles its own shutdown when it receives the CEASE.
    fn process(
        &mut self,
        role: crate::fsm::Role,
        input: crate::fsm::Input,
    ) -> Vec<crate::fsm::PeerFsmOutput> {
        let outputs = self.fsm.process(role, input);
        let mut result = Vec::new();
        for output in outputs {
            match output {
                crate::fsm::PeerFsmOutput::Connection(
                    out_role,
                    crate::fsm::Output::SendMessage(msg),
                ) if out_role != role => {
                    let tx = match out_role {
                        crate::fsm::Role::Active => self.active_close_tx.take(),
                        crate::fsm::Role::Passive => self.passive_close_tx.take(),
                    };
                    if let Some(tx) = tx {
                        let _ = tx.send(CloseReason::SendMessage(msg));
                    }
                }
                other => result.push(other),
            }
        }
        result
    }

    fn state(&self, role: crate::fsm::Role) -> crate::fsm::State {
        self.fsm.state(role)
    }

    pub(crate) fn fsm(&self) -> &crate::fsm::PeerFsm {
        &self.fsm
    }
}

/// Cross-session mutable state for a peer.
///
/// Holds everything that must survive individual BGP session boundaries:
/// the FSM arbiter, GR state machine, stale-route source, timers, and the
/// route export tracking map.  Lifetime: peer lifetime (from `add_peer` to
/// peer deletion).
///
/// Currently embedded in `Peer` via `Arc<Mutex<>>` so that `PeerSession::run`
/// can operate on `PeerContext` without holding the global write lock.
struct PeerContext {
    /// Shared arbiter for this peer: holds PeerFsm and collision close-channels.
    conn_arbiter: Arc<std::sync::Mutex<ConnArbiter>>,
    /// Cancels the active-connect retry loop spawned by `enable_active_connect`.
    /// Dropping the sender signals the task to exit; replaced on each reconnect.
    active_connect_cancel_tx: Option<tokio::sync::oneshot::Sender<()>>,
    /// JoinHandle for the active-connect retry task.  Stored alongside
    /// active_connect_cancel_tx so stop_bgp can await task completion.
    active_connect_join_handle: Option<tokio::task::JoinHandle<()>>,
    /// GR helper state machine; persists across sessions.
    gr_state: crate::gr::GrState,
    /// Command channel for the GR restart timer task.
    /// Send `()` to fire the timer immediately (RunNow); drop the sender to cancel silently.
    gr_restart_timer: Option<tokio::sync::oneshot::Sender<()>>,
    /// Per-family LLGR stale timers.  Dropping a sender cancels the timer silently;
    /// sending `()` fires it immediately (used on force-down while LLGR is running).
    llgr_family_timers: FnvHashMap<Family, tokio::sync::oneshot::Sender<()>>,
    /// RTC per-peer state machine; persists across sessions when GR is active.
    rtc_state: crate::rtc::RtcState,
    /// Drop to cancel the 60-second RTC EOR timer task silently.
    rtc_eor_timer: Option<tokio::sync::oneshot::Sender<()>>,
    /// An Established session of this peer ended, so the peer's withdrawal
    /// from our Selection Deferral (RFC 4724 §4.1) is owed by the session
    /// end that finds no session left (`PeerSession::after_disconnect`,
    /// under the global lock). Cleared when it is sent and when a session
    /// reaches Established.
    deferral_withdraw_pending: bool,
    /// Serializes, per peer, a session's establishment, a session's
    /// teardown and the GR / LLGR / RTC timer actions (RFC-006). Taken
    /// before this context; never held across socket I/O, and its holder
    /// never takes the global lock.
    teardown_gate: Arc<tokio::sync::Mutex<()>>,
    /// Token of the armed `gr_restart_timer`; a fired task acts only while
    /// its token is still this one.
    gr_restart_token: Option<u64>,
    /// Tokens of the armed `llgr_family_timers`, as `gr_restart_token`.
    llgr_timer_tokens: FnvHashMap<Family, u64>,
    /// The RFC 8538 §4.1 stale timer: armed when a restarting peer
    /// re-establishes, it bounds how long its stale routes are kept, also
    /// across further restarts under the N-bit. Drop to cancel.
    stale_timer: Option<tokio::sync::oneshot::Sender<()>>,
    /// Token of the armed `stale_timer`, as `gr_restart_token`.
    stale_timer_token: Option<u64>,
    /// Token of the armed `rtc_eor_timer`, as `gr_restart_token`.
    rtc_eor_token: Option<u64>,
    /// Source of the timer tokens.
    next_token: u64,
    /// Generation of the last session that reached Established; bumped in
    /// its establishment (`PeerSession::enter_live_session`).
    generation: u64,
    /// The Established session this peer's address-keyed state (event
    /// channel, Add-Path state, GR / RTC state, timers) belongs to. Cleared
    /// by that session's teardown. A teardown whose generation is not this
    /// one was superseded by a later session (RFC-006).
    live: Option<LiveSession>,
    /// SEC-C02: set when the last session of a dynamic neighbor ended while
    /// its GR / LLGR helper state still runs, so the Peer (and this
    /// context) was kept for the peer to come back to. The timer that ends
    /// that state then removes the Peer (`reap_kept_dynamic_peer`). Weak:
    /// the context lives inside `Global`.
    reap_global: Option<std::sync::Weak<tokio::sync::RwLock<Global>>>,
    /// SEC-C07 / SEC-C08: the Peer was taken out of `Global::peers`
    /// (DeletePeer, a config reload, a removed dynamic range, StopBgp
    /// without GR; `Peer::retire`). Set under the global lock, then this
    /// context. A session of the peer that ends afterwards behaves as a
    /// superseded one (`PeerSession::finish_session`): it removes only its
    /// own Sources' paths and feeds no GR, LLGR or RTC state; and the GR /
    /// LLGR / RTC timers of the context do nothing.
    retired: bool,
    /// RFC 7854 §3.3, §4.10 (RFC-C10): the BMP Peer Up an Established
    /// session of this context sent that no Peer Down has answered yet. Set
    /// in region 1 in the PeerContext section that checks `retired` (so
    /// never on a retired context), and taken, in a PeerContext section
    /// too, by the first to report that session down: its own end
    /// (`finish_session`, or on a retired context `close_session`) or
    /// `RemovedPeer::finish`. A deleted peer thus gets exactly one Peer
    /// Down, and a late end of its session none.
    bmp_peer_up: Option<BmpPeerUp>,
}

/// What the BMP Peer Down of a session needs from its Peer Up
/// (`PeerContext::bmp_peer_up`).
struct BmpPeerUp {
    generation: u64,
    peer_asn: u32,
    peer_id: u32,
    uptime: u64,
    /// RFC 8538 §2: the session negotiated the N-bit, so its Cease goes out
    /// as a Hard Reset (`final_notification`).
    n_bit: bool,
}

impl BmpPeerUp {
    fn peer_down(&self, peer_addr: IpAddr, reason: bmp::PeerDownReason) -> PeerDownData {
        PeerDownData {
            peer_addr,
            peer_asn: self.peer_asn,
            peer_id: self.peer_id,
            uptime: self.uptime,
            reason,
        }
    }
}

/// The session `PeerContext::live` names.
struct LiveSession {
    generation: u64,
    /// The session's prefix counters (RFC 4486 §4), for the paths that a
    /// superseded teardown or a timer removes while it is live.
    counters: crate::table_manager::PrefixCounters,
    /// The session's Sources, recorded once `on_established` made them, so
    /// that DeletePeer removes the session's paths without waiting for its
    /// end (SEC-C08, `RemovedPeer::finish`).
    sources: Vec<(Family, Arc<table::Source>)>,
}

impl PeerContext {
    fn new(conn_arbiter: Arc<std::sync::Mutex<ConnArbiter>>) -> Self {
        PeerContext {
            conn_arbiter,
            active_connect_cancel_tx: None,
            active_connect_join_handle: None,
            gr_state: crate::gr::GrState::new(),
            gr_restart_timer: None,
            llgr_family_timers: FnvHashMap::default(),
            rtc_state: crate::rtc::RtcState::new(),
            rtc_eor_timer: None,
            deferral_withdraw_pending: false,
            teardown_gate: Arc::new(tokio::sync::Mutex::new(())),
            gr_restart_token: None,
            llgr_timer_tokens: FnvHashMap::default(),
            stale_timer: None,
            stale_timer_token: None,
            rtc_eor_token: None,
            next_token: 0,
            generation: 0,
            live: None,
            reap_global: None,
            retired: false,
            bmp_peer_up: None,
        }
    }

    /// No session of the peer holds an FSM slot (both close channels are
    /// clear). Only stable under the global lock: `accept_connection`
    /// installs a close channel under it.
    fn no_sessions(&self) -> bool {
        let arb = self.conn_arbiter.lock().unwrap();
        arb.active_close_tx.is_none() && arb.passive_close_tx.is_none()
    }

    /// The peer's GR / LLGR helper state still runs: it is restarting, or
    /// one of its GR timers is armed (RFC 4724 §4.2, RFC 8538 §4.1, RFC 9494
    /// §4.2).
    fn helper_pending(&self) -> bool {
        self.gr_state.is_peer_restarting()
            || self.gr_restart_timer.is_some()
            || self.stale_timer.is_some()
            || !self.llgr_family_timers.is_empty()
    }

    /// The live session's prefix counters, if a session is live.
    fn live_counters(&self) -> Option<crate::table_manager::PrefixCounters> {
        self.live.as_ref().map(|l| l.counters.clone())
    }

    /// A token no timer of this peer has held before.
    fn new_timer_token(&mut self) -> u64 {
        self.next_token = self.next_token.wrapping_add(1);
        self.next_token
    }

    /// Cancel the GR restart timer without running the expired handler.
    /// Used when a new session is established and GR recovery proceeds normally.
    fn cancel_gr_timer(&mut self) {
        self.gr_restart_timer.take(); // drop sender = cancel
        self.gr_restart_token = None;
    }

    /// Cancel the RTC EOR timer silently (e.g. when EOR arrives or session drops).
    fn cancel_rtc_timer(&mut self) {
        self.rtc_eor_timer.take();
        self.rtc_eor_token = None;
    }

    /// Cancel all per-family LLGR stale timers without running the expired handler.
    /// Used when the peer reconnects during the LLGR stale period.
    fn cancel_llgr_timers(&mut self) {
        self.llgr_family_timers.clear();
        self.llgr_timer_tokens.clear();
    }

    /// Cancel the LLGR stale timer of `family` (RFC 9494 §4.2: End-of-RIB
    /// for it, or the re-establishment drops its LLGR stale routes).
    fn cancel_llgr_timer(&mut self, family: Family) {
        self.llgr_family_timers.remove(&family);
        self.llgr_timer_tokens.remove(&family);
    }

    /// Cancel the RFC 8538 §4.1 stale timer without running its handler.
    fn cancel_stale_timer(&mut self) {
        self.stale_timer.take();
        self.stale_timer_token = None;
    }

    /// Fire the GR restart timer immediately, triggering stale route purge.
    /// Used when an API call forces the peer down while in GR helper mode.
    /// The token stays armed, so the task still acts.
    fn fire_gr_timer(&mut self) {
        if let Some(tx) = self.gr_restart_timer.take() {
            let _ = tx.send(());
        }
    }

    /// Fire all per-family LLGR timers immediately, triggering stale route deletion.
    /// Used when a peer is forced down while in the LLGR stale period.
    fn fire_llgr_timers(&mut self) {
        for (_, tx) in self.llgr_family_timers.drain() {
            let _ = tx.send(());
        }
    }

    /// Tear down the peer: fire GR/LLGR timers, optionally stop the active-connect loop,
    /// and send a close reason to any live session tasks.
    fn force_down(&mut self, reason: CloseReason, cancel_active_connect: bool) {
        self.fire_gr_timer();
        self.fire_llgr_timers();
        self.close_sessions(reason, cancel_active_connect);
    }

    /// Optionally stop the active-connect loop, and send a close reason to
    /// any live session tasks. Fires no timer: DisablePeer and DeletePeer
    /// purge the helper state first (`purge_helper_state`, SEC-C04).
    fn close_sessions(&mut self, reason: CloseReason, cancel_active_connect: bool) {
        if cancel_active_connect {
            self.active_connect_cancel_tx.take();
            self.active_connect_join_handle.take();
        }
        let mut arb = self.conn_arbiter.lock().unwrap();
        for tx in [arb.active_close_tx.take(), arb.passive_close_tx.take()]
            .into_iter()
            .flatten()
        {
            let _ = tx.send(reason.clone());
        }
    }
}

/// Administrative peer record stored in `Global::peers` under the global
/// `RwLock`.
///
/// Lifetime: from `add_peer` (config or gRPC) until the peer is deleted.
/// Not tied to any specific BGP session; a single `Peer` lives across
/// multiple connect/disconnect cycles.
///
/// Contains only the gRPC-visible snapshot (config, atomic state, message
/// counters) plus a handle to `PeerContext` for cross-session mutable state.
/// The split keeps the global lock section lean: gRPC reads never need to
/// acquire the per-peer `PeerContext` mutex.
pub(crate) struct Peer {
    config: PeerConfig,
    admin_down: bool,

    /// Shared with the active `PeerSession`; updated atomically during a session.
    state: Arc<PeerState>,

    counter_tx: Arc<MessageCounter>,
    counter_rx: Arc<MessageCounter>,

    /// Cross-session mutable state (FSM, GR, timers, export map).
    context: Arc<std::sync::Mutex<PeerContext>>,
}

/// A Peer taken out of `Global::peers`, with its context retired
/// (`Peer::retire`).
pub(super) struct RemovedPeer {
    addr: IpAddr,
    context: Arc<std::sync::Mutex<PeerContext>>,
    /// The Sources of the session that was live when the Peer was taken
    /// out (`LiveSession::sources`).
    live_sources: Vec<(Family, Arc<table::Source>)>,
}

impl RemovedPeer {
    /// SEC-C02 / SEC-C04 (RFC 4724 §4.2, RFC 9494 §4.2): ends the removed
    /// peer's GR / LLGR helper state (`purge_helper_state`). PERF-C05: the
    /// caller holds no lock; the purge waits for the peer's teardown gate.
    async fn purge(&self, tables: &TableHandle) {
        purge_helper_state(&self.context, tables, self.addr).await;
    }

    /// `purge`, then closes the peer's sessions with a Cease NOTIFICATION
    /// (Peer De-configured, RFC 4486 §4) and stops its dial loop. The
    /// caller holds no lock (PERF-C05).
    ///
    /// SEC-C08 (RFC 4271 §8.2.2): the paths of the session that was live go
    /// now, not at its end, which a peer that does not read can hold back:
    /// a session of a Peer added again for the address must not find them
    /// in the RIB (its prefix counters are seeded from it, RFC 4486 §4).
    /// Only that session's own Sources; its own end drops what it adds
    /// meanwhile (`finish_session`).
    ///
    /// RFC 7854 §4.9 (RFC-C10): the Established session is reported down
    /// here, once, unless its own end already did
    /// (`PeerContext::bmp_peer_up`): reason 1, the local system closed the
    /// session, with the Cease it is closed with (6/3; under the N-bit a
    /// Hard Reset carrying it, RFC 8538 §4). Sent before the close, so in
    /// the normal order before any Peer Up of a Peer added again for the
    /// address.
    pub(super) async fn finish(self, tables: &TableHandle) {
        self.purge(tables).await;
        if !self.live_sources.is_empty() {
            let gate = teardown_gate(&self.context);
            let _gate = lock_teardown_gate(&gate, self.addr, "purge").await;
            tables.drop_source_paths(&self.live_sources, None);
        }
        let cease =
            bgp::Message::Notification(rustybgp_packet::Notification::CeasePeerDeconfigured);
        // The context is retired, so nothing sets `bmp_peer_up` any more;
        // taking it under the PeerContext lock is what makes it one.
        let up = self.context.lock().unwrap().bmp_peer_up.take();
        if let Some(up) = up {
            let sent = final_notification(up.n_bit, true, false, cease.clone());
            tables.peer_down(up.peer_down(self.addr, bmp::PeerDownReason::LocalNotification(sent)));
        }
        self.context
            .lock()
            .unwrap()
            .close_sessions(CloseReason::SendMessage(cease), true);
    }
}

/// Ephemeral snapshot of a `Peer` for a single gRPC list/get response.
///
/// Lifetime: one gRPC handler invocation.  Cheap to construct: config is
/// cloned once, state and counters are `Arc` references into the live peer.
pub(super) struct PeerView {
    config: PeerConfig,
    admin_down: bool,
    state: Arc<PeerState>,
    counter_tx: Arc<MessageCounter>,
    counter_rx: Arc<MessageCounter>,
    route_stats: FnvHashMap<Family, table::PrefixStats>,
    /// True if the remote peer is currently restarting (we are acting as helper).
    gr_peer_restarting: bool,
    /// True if this router is the restarting speaker for this peer.
    gr_local_restarting: bool,
}

impl PeerView {
    fn update_stats(&mut self, rti: FnvHashMap<Family, table::PrefixStats>) {
        for (f, v) in rti {
            let stats = self.route_stats.entry(f).or_default();
            stats.received += v.received;
            stats.accepted += v.accepted;
        }
    }
}

impl Peer {
    /// Returns `(remote_addr, PerPeerHeader, PeerUp message, negotiated
    /// families)` if this peer is currently Established, or `None`
    /// otherwise.  Used by BMP to build the initial PeerUp burst, and the
    /// End-of-RIB per negotiated family that ends the peer's initial dump
    /// (RFC 7854 §3.3), without exposing private `Peer` fields.
    pub(crate) fn bmp_peer_up(
        &self,
        local_router_id: Ipv4Addr,
    ) -> Option<(IpAddr, bmp::PerPeerHeader, bmp::Message, Vec<Family>)> {
        let addrs_guard = self.state.session_addrs.load();
        let addrs = (*addrs_guard).as_ref()?;
        // Stored before `session_addrs` (region 1), so present here unless
        // the session is ending; an ending session's Peer Down follows.
        let families = self
            .state
            .negotiated_families
            .load()
            .as_deref()
            .cloned()
            .unwrap_or_default();
        let remote_asn = self.state.remote_asn.load(Ordering::Relaxed);
        let remote_id = Ipv4Addr::from(self.state.remote_id.load(Ordering::Relaxed));
        let peer_header = bmp::PerPeerHeader::new(
            0,
            remote_asn,
            remote_id,
            0,
            self.config.remote_addr,
            self.state.peer_up_at.load(Ordering::Relaxed) as u32,
        );
        let msg = bmp::Message::PeerUp {
            header: peer_header.clone(),
            local_addr: addrs.local.ip(),
            local_port: addrs.local.port(),
            remote_port: addrs.remote_port,
            remote_open: bgp::Message::Open(bgp::Open {
                as_number: remote_asn,
                holdtime: HoldTime::new(self.state.remote_holdtime.load(Ordering::Relaxed))
                    .unwrap_or(HoldTime::DISABLED),
                router_id: u32::from(remote_id),
                capability: self
                    .state
                    .remote_cap
                    .load()
                    .as_deref()
                    .cloned()
                    .unwrap_or_default(),
            }),
            local_open: bgp::Message::Open(bgp::Open {
                as_number: self.config.local_asn,
                holdtime: HoldTime::new(self.config.holdtime as u16).unwrap_or(HoldTime::DISABLED),
                router_id: u32::from(local_router_id),
                capability: self.config.local_cap.to_owned(),
            }),
        };
        Some((self.config.remote_addr, peer_header, msg, families))
    }

    /// Sets the administrative state. The session reads the atomic copy at
    /// its end (`PeerSession::close_session`) without the global lock; set
    /// it before `force_down`, so that the ending session sees it.
    pub(super) fn set_admin_down(&mut self, admin_down: bool) {
        self.admin_down = admin_down;
        self.state.admin_down.store(admin_down, Ordering::Release);
    }

    /// SEC-C07 / SEC-C08: the caller took this Peer (of `addr`) out of
    /// `Global::peers` and holds the global lock. The Peer is set admin
    /// down, so that its ending sessions retain nothing (RFC 4724 §4.2:
    /// the peer is not coming back), and its context is retired
    /// (`PeerContext::retired`): no longer live for any session, so that a
    /// late end of its session does no address-keyed work against a Peer
    /// added again for `addr`. The caller ends its helper state and its
    /// sessions with `RemovedPeer::finish` once it released the global
    /// lock (PERF-C05).
    fn retire(&mut self, addr: IpAddr) -> RemovedPeer {
        self.set_admin_down(true);
        let live_sources = {
            let mut ctx = self.context.lock().unwrap();
            ctx.retired = true;
            ctx.live.take().map(|l| l.sources).unwrap_or_default()
        };
        RemovedPeer {
            addr,
            context: Arc::clone(&self.context),
            live_sources,
        }
    }

    fn view(&self, is_restarting: bool) -> PeerView {
        let ctx = self.context.lock().unwrap();
        PeerView {
            config: self.config.clone(),
            admin_down: self.admin_down,
            state: Arc::clone(&self.state),
            counter_tx: Arc::clone(&self.counter_tx),
            counter_rx: Arc::clone(&self.counter_rx),
            route_stats: FnvHashMap::default(),
            gr_peer_restarting: ctx.gr_state.is_peer_restarting(),
            gr_local_restarting: is_restarting,
        }
    }

    /// True if this peer's export policy override currently references `name`.
    /// Used by `Global::delete_policy` to refuse deleting a policy still in use.
    fn references_policy(&self, name: &str) -> bool {
        self.state
            .export_policy
            .load_full()
            .is_some_and(|a| a.policies.iter().any(|p| p.name.as_ref() == name))
    }

    /// Clears session-negotiated state and connection handles so the peer is
    /// ready for the next connection attempt.  Config fields and
    /// `PeerContext::gr_state` are intentionally left untouched: config is
    /// operator-owned, and gr_state must survive across session boundaries
    /// while GR is active.
    fn clear_session_state(&mut self) {
        self.state.peer_down_at.store(
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap()
                .as_secs(),
            Ordering::Relaxed,
        );
        self.state.remote_asn.store(0, Ordering::Relaxed);
        self.state.remote_cap.store(None);
        self.state.negotiated_families.store(None);
        self.state.remote_id.store(0, Ordering::Relaxed);
        self.state.remote_holdtime.store(0, Ordering::Relaxed);

        self.state
            .fsm
            .store(SessionState::Idle as u8, Ordering::Relaxed);
        self.state.session_addrs.store(None);
        let mut ctx = self.context.lock().unwrap();
        ctx.active_connect_cancel_tx = None;
        ctx.active_connect_join_handle = None;
        {
            let mut arb = ctx.conn_arbiter.lock().unwrap();
            arb.active_close_tx = None;
            arb.passive_close_tx = None;
        }
    }

    fn peer_role(&self, global: &Global) -> PeerRole {
        let confederation = global.confederation.as_ref().map(|c| (c.id, &c.members));
        if self.config.route_server_client {
            PeerRole::RsClient
        } else if self.config.local_asn != 0
            && self.config.expected_remote_asn == self.config.local_asn
        {
            if self.config.route_reflector.route_reflector_client {
                PeerRole::IbgpRrClient
            } else {
                PeerRole::Ibgp
            }
        } else if confederation
            .as_ref()
            .is_some_and(|(_, members)| members.contains(&self.config.expected_remote_asn))
        {
            PeerRole::ConfedEbgp
        } else {
            PeerRole::Ebgp
        }
    }

    /// Build a `PeerExportContext` for adj-out display (no live session needed).
    ///
    /// Uses the router-id as `local_addr` fallback; `pre_policy_defaults` is
    /// not called for display so the exact local address does not matter.
    fn adj_out_export_ctx(&self, global: &Global) -> PeerExportContext {
        PeerExportContext {
            role: self.peer_role(global),
            local_asn: self.config.local_asn,
            local_addr: IpAddr::V4(self.config.local_router_id),
            link_addr: None,
            confederation_id: global.confederation.as_ref().map_or(0, |c| c.id),
        }
    }

    /// Return the cluster-id used for RR reflection, if applicable.
    fn adj_out_cluster_id(&self, global: &Global) -> Option<Ipv4Addr> {
        match self.peer_role(global) {
            PeerRole::Ibgp | PeerRole::IbgpRrClient => Some(
                self.config
                    .route_reflector
                    .route_reflector_cluster_id
                    .unwrap_or(self.config.local_router_id),
            ),
            _ => None,
        }
    }

    /// Effective send-max for `family` for adj-out display.
    ///
    /// Returns None if no session is currently Established (adj-out should
    /// show empty in that case).  Returns Some(n) when Established: n > 1
    /// if Add-Path TX was negotiated, 1 otherwise.
    fn adj_out_effective_max(&self, family: Family) -> Option<usize> {
        use crate::fsm::{Role, State};
        let ctx = self.context.lock().unwrap();
        let arb = ctx.conn_arbiter.lock().unwrap();
        // Confirm a session is Established; if not, return None.
        [Role::Active, Role::Passive]
            .into_iter()
            .find(|&r| arb.state(r) == State::Established)?;
        let fsm = arb.fsm();
        let send_max = fsm.configured_send_max();
        // Fast path: no Add-Path configured, result is always 1.
        if send_max.is_empty() {
            return Some(1);
        }
        let remote_cap_arc = self.state.remote_cap.load();
        // remote_cap may be None if apply_outputs() has not run yet (e.g. in
        // tests that drive the FSM directly).  Treat that as no Add-Path.
        let remote_cap_opt = remote_cap_arc;
        let remote_cap: &[packet::Capability] = remote_cap_opt
            .as_deref()
            .map(|v| v.as_slice())
            .unwrap_or(&[]);
        let local_cap = fsm.local_cap();
        let result = send_max
            .iter()
            .filter(|(fam, _)| {
                let local_tx = local_cap.iter().any(|c| {
                    if let packet::Capability::AddPath(entries) = c {
                        entries.iter().any(|(f, m)| f == *fam && m & 0x2 != 0)
                    } else {
                        false
                    }
                });
                let remote_rx = remote_cap.iter().any(|c| {
                    if let packet::Capability::AddPath(entries) = c {
                        entries.iter().any(|(f, m)| f == *fam && m & 0x1 != 0)
                    } else {
                        false
                    }
                });
                local_tx && remote_rx
            })
            .find(|(fam, _)| **fam == family)
            .map(|(_, v)| *v)
            .unwrap_or(1);
        Some(result)
    }
}

pub(crate) enum ToPeerEvent {
    NlriChange(Arc<table::NlriChange>),
    /// Trigger a soft reset OUT: re-advertise all current best paths.
    SoftResetOut,
    /// Re-advertise all current best paths for the specified families.
    /// Used by RTC to export VPN routes after the EOR marker (or timer) arrives.
    RouteRefreshFamilies(Vec<Family>),
}

pub(super) fn enable_active_connect(peer: &mut Peer, ch: mpsc::UnboundedSender<TcpStream>) {
    if peer.admin_down || peer.config.passive || peer.config.delete_on_disconnected {
        return;
    }
    let peer_addr = peer.config.remote_addr;
    // For link-local peers (unnumbered BGP), the socket must carry the
    // interface index as the IPv6 scope ID so the kernel knows which
    // interface to use for the link-local destination.
    let sockaddr: SocketAddr = match (peer_addr, peer.config.neighbor_interface.as_deref()) {
        (IpAddr::V6(v6), Some(ifname)) => {
            let scope_id = nix::net::if_::if_nametoindex(ifname).unwrap_or(0);
            SocketAddr::V6(SocketAddrV6::new(v6, peer.config.remote_port, 0, scope_id))
        }
        _ => SocketAddr::new(peer_addr, peer.config.remote_port),
    };
    let retry_time = peer.config.connect_retry_time;
    let password = peer.config.password.as_ref().map(|x| x.to_string());
    let bind_interface = peer.config.bind_interface.clone();
    let local_address = peer.config.local_address.clone();
    let peer_ifindex = bind_interface.as_deref().map(auth::ifindex_of).unwrap_or(0);
    let (cancel_tx, mut cancel_rx) = tokio::sync::oneshot::channel::<()>();
    let join_handle = tokio::spawn(async move {
        loop {
            let socket = (|| {
                let socket = match peer_addr {
                    IpAddr::V4(_) => tokio::net::TcpSocket::new_v4()?,
                    IpAddr::V6(_) => tokio::net::TcpSocket::new_v6()?,
                };
                if let Some(dev) = bind_interface.as_deref() {
                    socket.bind_device(Some(dev.as_bytes()))?;
                }
                if let Some(value) = local_address.as_deref() {
                    let mut local = peer::local_socket_address(value)?;
                    // Go's TCP dialer treats either unspecified address as a
                    // wildcard, even when it differs from the remote family.
                    if local.ip().is_unspecified() {
                        local = SocketAddr::new(
                            if peer_addr.is_ipv4() {
                                IpAddr::V4(Ipv4Addr::UNSPECIFIED)
                            } else {
                                IpAddr::V6(Ipv6Addr::UNSPECIFIED)
                            },
                            0,
                        );
                    }
                    socket.bind(local)?;
                }
                if let Some(key) = password.as_ref() {
                    auth::set_md5sig(socket.as_raw_fd(), &peer_addr, key, peer_ifindex);
                }
                Ok::<_, std::io::Error>(socket)
            })();
            match socket {
                Ok(socket) => tokio::select! {
                    result = tokio::time::timeout(
                        tokio::time::Duration::from_secs(5),
                        socket.connect(sockaddr),
                    ) => {
                        match result {
                            Ok(Ok(stream)) => {
                                let _ = ch.send(stream);
                                return;
                            }
                            Ok(Err(e)) => log::debug!("connect to {peer_addr} failed: {e}"),
                            Err(_) => log::debug!("connect to {peer_addr} timed out"),
                        }
                    }
                    _ = &mut cancel_rx => return,
                },
                Err(e) => log::warn!("socket setup for peer {peer_addr} failed: {e}"),
            }
            tokio::select! {
                _ = tokio::time::sleep(tokio::time::Duration::from_secs(retry_time)) => {}
                _ = &mut cancel_rx => return,
            }
        }
    });
    let mut ctx = peer.context.lock().unwrap();
    ctx.active_connect_cancel_tx = Some(cancel_tx);
    ctx.active_connect_join_handle = Some(join_handle);
}

fn create_listen_socket(
    addr: SocketAddr,
    device: Option<&str>,
) -> std::io::Result<std::net::TcpListener> {
    let sock = socket2::Socket::new(
        match addr {
            SocketAddr::V4(_) => socket2::Domain::IPV4,
            SocketAddr::V6(_) => socket2::Domain::IPV6,
        },
        socket2::Type::STREAM,
        None,
    )?;
    if addr.is_ipv6() {
        sock.set_only_v6(true)?;
    }

    sock.set_reuse_address(true)?;
    sock.set_reuse_port(true)?;
    sock.set_nonblocking(true)?;
    if let Some(dev) = device {
        sock.bind_device(Some(dev.as_bytes()))?;
    }
    sock.bind(&addr.into())?;
    sock.listen(4096)?;

    Ok(sock.into())
}

/// Addresses to listen on. An empty list means the default wildcard
/// addresses (0.0.0.0 and ::), same as GoBGP.
fn listen_addrs(addrs: &[IpAddr], port: u16) -> (Vec<SocketAddr>, bool) {
    if addrs.is_empty() {
        (
            vec![
                SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port),
                SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port),
            ],
            true,
        )
    } else {
        (
            addrs.iter().map(|a| SocketAddr::new(*a, port)).collect(),
            false,
        )
    }
}

/// A bind error that does not stop the start. Only the default wildcard
/// IPv6 address on a host without IPv6 support is skipped.
fn is_ignorable_listen_error(addr: &SocketAddr, is_default: bool, e: &std::io::Error) -> bool {
    is_default && addr.is_ipv6() && e.raw_os_error() == Some(libc::EAFNOSUPPORT)
}

/// Create all BGP listen sockets. If one of them fails, the sockets
/// already created are closed and an error is returned.
fn create_listen_sockets(
    addrs: Vec<SocketAddr>,
    is_default: bool,
    device: Option<&str>,
) -> Result<Vec<(std::net::TcpListener, u32)>, String> {
    let ifindex = device.map(auth::ifindex_of).unwrap_or(0);
    let mut listeners = Vec::with_capacity(addrs.len());
    for addr in addrs {
        match create_listen_socket(addr, device) {
            Ok(l) => listeners.push((l, ifindex)),
            Err(e) if is_ignorable_listen_error(&addr, is_default, &e) => {
                log::warn!("skip listening on {addr}: {e}");
            }
            Err(e) => return Err(format!("failed to listen on {addr}: {e}")),
        }
    }
    Ok(listeners)
}

pub(crate) type GlobalHandle = Arc<tokio::sync::RwLock<Global>>;

/// Active BGP confederation configuration (RFC 5065).
///
/// Present only when confederation is enabled.  Set once at StartBgp time;
/// no dynamic changes are supported (same as GoBGP).
pub(super) struct ConfederationConfig {
    /// Externally visible AS number (Confederation Identifier).
    id: u32,
    /// Member-AS numbers.  O(1) lookup for ConfedEbgp peer classification.
    members: FnvHashSet<u32>,
}

pub(crate) struct Global {
    pub(crate) asn: u32,
    pub(crate) router_id: Ipv4Addr,
    listen_port: Option<u16>,
    listen_sockets: Vec<(RawFd, u32)>,
    /// Listen sockets created at start, with their ifindex. The listener
    /// loop takes them when it starts.
    pending_listeners: Vec<(std::net::TcpListener, u32)>,
    /// Keyed: a dynamic neighbor chooses its address within the configured
    /// range, so a peer-chosen key reaches this map.
    pub(crate) peers: table::KeyedHashMap<IpAddr, Peer>,
    /// Effective local RR cluster IDs, shared with existing sessions so peer
    /// configuration changes take effect without locking Global on UPDATEs.
    local_cluster_ids: Arc<ArcSwap<FnvHashSet<Ipv4Addr>>>,
    peer_group: FnvHashMap<String, PeerGroup>,

    confederation: Option<ConfederationConfig>,

    ptable: table::PolicyTable,

    rpki_clients: FnvHashMap<SocketAddr, RpkiClient>,
    bmp_clients: FnvHashMap<SocketAddr, BmpClient>,
    mrt_dumpers: FnvHashMap<String, CancellationToken>,
    watch_event_cancels: FnvHashMap<SubscriptionId, CancellationToken>,

    /// Selection Deferral state machine for the Restarting Speaker (RFC 4724 §4.1).
    /// Present only when the daemon started with --graceful-restart.
    selection_deferral: Option<crate::gr::RestartingDeferral>,
    /// Abort handle for the global Selection_Deferral_Timer (RFC 4724 §4.1).
    selection_deferral_timer: Option<tokio::task::AbortHandle>,

    /// Kernel integration service. Drop aborts the background task.
    kernel_service: Option<kernel::KernelService>,
    /// Sender end of the kernel event channel; cloned into KernelService::start.
    kernel_event_tx: mpsc::UnboundedSender<kernel::KernelEvent>,

    /// BFD server handle.  None until at least one BFD-enabled peer exists.
    pub(crate) bfd_handle: Option<crate::bfd::BfdHandle>,
    /// Sender end of the BFD event channel; shared with bfd_handle.
    bfd_event_tx: mpsc::UnboundedSender<crate::bfd::BfdEvent>,

    /// Sending on this channel causes the BGP listener loop to stop, enabling
    /// a subsequent start_bgp call to restart it.  None when BGP is not running.
    stop_tx: Option<tokio::sync::oneshot::Sender<()>>,
}

impl Global {
    const BGP_PORT: u16 = 179;

    /// Matches GoBGP's `table.GLOBAL_RIB_NAME`: `PolicyAssignment.name` is
    /// treated as the global assignment when it is either empty or this
    /// literal; any other value must parse as a peer address.
    const GLOBAL_RIB_NAME: &'static str = "global";

    fn is_global_rib_name(name: &str) -> bool {
        name.is_empty() || name == Self::GLOBAL_RIB_NAME
    }

    fn new(
        kernel_event_tx: mpsc::UnboundedSender<kernel::KernelEvent>,
        bfd_event_tx: mpsc::UnboundedSender<crate::bfd::BfdEvent>,
    ) -> Global {
        Global {
            asn: 0,
            router_id: Ipv4Addr::new(0, 0, 0, 0),
            listen_port: None,
            listen_sockets: Vec::new(),
            pending_listeners: Vec::new(),
            peers: table::KeyedHashMap::default(),
            local_cluster_ids: Arc::new(ArcSwap::from_pointee(FnvHashSet::default())),
            peer_group: FnvHashMap::default(),

            confederation: None,

            ptable: table::PolicyTable::new(),

            rpki_clients: FnvHashMap::default(),
            bmp_clients: FnvHashMap::default(),
            mrt_dumpers: FnvHashMap::default(),
            watch_event_cancels: FnvHashMap::default(),

            selection_deferral: None,
            selection_deferral_timer: None,

            kernel_service: None,
            kernel_event_tx,

            bfd_handle: None,
            bfd_event_tx,

            stop_tx: None,
        }
    }

    fn apply_global_config(
        &mut self,
        tables: Arc<TableManager>,
        config: &rustybgp_config::BgpConfig,
    ) -> Result<bool, Error> {
        if let Some(global_config) = config.global.as_ref().and_then(|g| g.config.as_ref()) {
            if let Some(asn) = global_config.r#as {
                self.asn = asn;
            }
            if let Some(router_id) = global_config.router_id {
                self.router_id = router_id;
            }
            // When port is absent in the config file, default to BGP_PORT (179).
            // Explicit port: -1 disables listening; port: 0 is rejected because
            // it is ambiguous (the gRPC API uses 0 to mean "default", but the
            // config file should be unambiguous).
            self.listen_port = match global_config.port {
                None => Some(Global::BGP_PORT),
                Some(i32::MIN..=-1) => None,
                Some(0) => {
                    return Err(Error::InvalidArgument(
                        "port 0 is not valid in config; use port: -1 to disable listening"
                            .to_string(),
                    ));
                }
                Some(p @ 1..=65535) => Some(p as u16),
                Some(_) => return Err(Error::InvalidArgument("invalid listen port".to_string())),
            };
        }

        if let Some((id, c)) = config
            .global
            .as_ref()
            .and_then(|x| x.confederation.as_ref())
            .and_then(|x| x.config.as_ref())
            .filter(|c| c.enabled.unwrap_or(false))
            .and_then(|c| c.identifier.filter(|&id| id != 0).map(|id| (id, c)))
        {
            self.confederation = Some(ConfederationConfig {
                id,
                members: c
                    .member_as_list
                    .as_deref()
                    .unwrap_or(&[])
                    .iter()
                    .copied()
                    .collect(),
            });
        }

        let o = config
            .global
            .as_ref()
            .and_then(|g| g.route_selection_options.as_ref())
            .and_then(|o| o.config.as_ref());
        tables.set_selection_options(table::SelectionOptions {
            always_compare_med: o.and_then(|c| c.always_compare_med).unwrap_or(false),
            external_compare_router_id: o
                .and_then(|c| c.external_compare_router_id)
                .unwrap_or(false),
        });

        Ok(self.asn != 0)
    }

    fn add_bmp_client(
        &mut self,
        sockaddr: SocketAddr,
    ) -> Result<(CancellationToken, Arc<crate::bmp::BmpClientState>), ()> {
        use std::collections::hash_map::Entry;
        match self.bmp_clients.entry(sockaddr) {
            Entry::Occupied(_) => Err(()),
            Entry::Vacant(v) => {
                let client = BmpClient::new();
                let cancel = client.cancel.clone();
                let state = Arc::clone(&client.state);
                v.insert(client);
                Ok((cancel, state))
            }
        }
    }

    fn remove_bmp_client(&mut self, sockaddr: SocketAddr) -> bool {
        if let Some(client) = self.bmp_clients.remove(&sockaddr) {
            client.cancel.cancel();
            true
        } else {
            false
        }
    }

    fn iter_bmp_clients(&self) -> impl Iterator<Item = (&SocketAddr, &BmpClient)> {
        self.bmp_clients.iter()
    }

    fn add_rpki_client(
        &mut self,
        sockaddr: SocketAddr,
    ) -> Result<(CancellationToken, Arc<Notify>, Arc<RpkiState>), ()> {
        use std::collections::hash_map::Entry;
        match self.rpki_clients.entry(sockaddr) {
            Entry::Occupied(_) => Err(()),
            Entry::Vacant(v) => {
                let client = RpkiClient::new();
                let cancel = client.cancel.clone();
                let soft_reset = Arc::clone(&client.soft_reset);
                let state = Arc::clone(&client.state);
                v.insert(client);
                Ok((cancel, soft_reset, state))
            }
        }
    }

    fn remove_rpki_client(&mut self, sockaddr: SocketAddr) -> bool {
        if let Some(client) = self.rpki_clients.remove(&sockaddr) {
            client.cancel.cancel();
            true
        } else {
            false
        }
    }

    fn iter_rpki_clients(&self) -> impl Iterator<Item = (&SocketAddr, &RpkiClient)> {
        self.rpki_clients.iter()
    }

    /// RFC 4456 §§7–8: only a route reflector has a local cluster ID.
    /// Check all local clusters on receipt, including from non-client peers.
    fn rebuild_local_cluster_ids(&self) {
        let ids = self
            .peers
            .values()
            .filter(|p| p.peer_role(self) == PeerRole::IbgpRrClient)
            .map(|p| {
                p.config
                    .route_reflector
                    .route_reflector_cluster_id
                    .unwrap_or(p.config.local_router_id)
            })
            .collect();
        self.local_cluster_ids.store(Arc::new(ids));
    }

    /// Replaces the whole policy table and the global import and export
    /// assignments.
    ///
    /// Each per-peer export override is rebuilt against the new table with
    /// the same policy names and default action, as GoBGP's SetPolicies
    /// does. If a name is not in the new table, nothing is replaced and an
    /// error is returned.
    fn replace_policies(
        &mut self,
        tables: &TableManager,
        ptable: table::PolicyTable,
        import: Option<Arc<table::PolicyAssignment>>,
        export: Option<Arc<table::PolicyAssignment>>,
    ) -> Result<(), Error> {
        let mut rebuilt = Vec::new();
        for peer in self.peers.values() {
            if let Some(old) = peer.state.export_policy.load_full() {
                let names = old.policies.iter().map(|p| p.name.to_string()).collect();
                let new = ptable.build_assignment(
                    None,
                    &old.name,
                    table::PolicyDirection::Export,
                    old.disposition,
                    names,
                )?;
                rebuilt.push((peer, new));
            }
        }
        for (peer, new) in rebuilt {
            peer.state.export_policy.store(Some(new));
        }
        self.ptable = ptable;
        tables.import_policy.store(import);
        tables.export_policy.store(export);
        Ok(())
    }

    fn add_peer_group(&mut self, name: String, pg: PeerGroup) -> Result<(), Error> {
        match self.peer_group.entry(name) {
            Occupied(_) => Err(Error::AlreadyExists(
                "peer group name already exists".to_string(),
            )),
            Vacant(v) => {
                v.insert(pg);
                Ok(())
            }
        }
    }

    fn add_dynamic_neighbor(
        &mut self,
        peer_group: &str,
        prefix: packet::IpNet,
    ) -> Result<(), Error> {
        let pg = self
            .peer_group
            .get_mut(peer_group)
            .ok_or_else(|| Error::NotFound("peer group isn't found".to_string()))?;
        if pg.dynamic_peers.iter().any(|p| p.prefix == prefix) {
            return Err(Error::AlreadyExists("prefix already exists".to_string()));
        }
        pg.dynamic_peers.push(DynamicPeer { prefix });
        Ok(())
    }

    fn delete_peer_group(&mut self, name: &str) -> Result<(), Error> {
        match self.peer_group.get(name) {
            None => Err(Error::NotFound("peer group not found".to_string())),
            Some(pg) if !pg.dynamic_peers.is_empty() => Err(Error::FailedPrecondition(
                "peer group has dynamic neighbors; delete them first".to_string(),
            )),
            Some(_) => {
                self.peer_group.remove(name);
                Ok(())
            }
        }
    }

    /// Removes `prefix` from the dynamic neighbors of `peer_group`. Dynamic
    /// peers that are already up are not affected. SEC-C10: the dynamic
    /// neighbors kept for their graceful restart that no dynamic range
    /// covers any more are removed and returned, for the caller to finish
    /// (`RemovedPeer::finish`) once it released the global lock.
    fn delete_dynamic_neighbor(
        &mut self,
        peer_group: &str,
        prefix: packet::IpNet,
    ) -> Result<Vec<RemovedPeer>, Error> {
        let pg = self
            .peer_group
            .get_mut(peer_group)
            .ok_or_else(|| Error::NotFound("peer group not found".to_string()))?;
        let before = pg.dynamic_peers.len();
        pg.dynamic_peers.retain(|dp| dp.prefix != prefix);
        if pg.dynamic_peers.len() == before {
            return Err(Error::NotFound(
                "prefix not found in peer group".to_string(),
            ));
        }
        Ok(self.take_kept_dynamic_peers(|g, addr| !g.in_dynamic_range(addr)))
    }

    /// A dynamic range of a peer group covers `addr`.
    fn in_dynamic_range(&self, addr: IpAddr) -> bool {
        self.peer_group
            .values()
            .any(|pg| pg.dynamic_peers.iter().any(|d| d.prefix.contains(&addr)))
    }

    /// SEC-C10 (NIST 800-53 AC-3): removes the dynamic neighbors kept for
    /// their graceful restart (no session holds an FSM slot) that `stale`
    /// selects, after a change to the dynamic ranges or peer groups that
    /// admitted them: they must not come back with the configuration they
    /// were created with. Each is retired (`Peer::retire`) and returned for
    /// the caller to finish once it released the global lock. A dynamic
    /// neighbor that is up is left alone.
    fn take_kept_dynamic_peers(
        &mut self,
        stale: impl Fn(&Global, IpAddr) -> bool,
    ) -> Vec<RemovedPeer> {
        let g: &Global = self;
        let addrs: Vec<IpAddr> = g
            .peers
            .iter()
            .filter(|(addr, p)| {
                p.config.delete_on_disconnected
                    && stale(g, **addr)
                    && p.context.lock().unwrap().no_sessions()
            })
            .map(|(addr, _)| *addr)
            .collect();
        if addrs.is_empty() {
            return Vec::new();
        }
        let removed = addrs
            .into_iter()
            .filter_map(|addr| {
                let mut p = self.peers.remove(&addr)?;
                log::info!(
                    "dynamic neighbor {addr}: removed with its helper state: its dynamic range or peer group changed"
                );
                Some(p.retire(addr))
            })
            .collect();
        self.rebuild_local_cluster_ids();
        removed
    }

    /// Removes a peer. Under the global lock it only takes the Peer out and
    /// retires it (`Peer::retire`: admin down, context retired, SEC-C07 /
    /// SEC-C08); the caller then releases the lock and calls
    /// `RemovedPeer::finish` on the result, which purges the peer's GR /
    /// LLGR helper state under its teardown gate (SEC-C02 / SEC-C04, RFC
    /// 4724 §4.2, RFC 9494 §4.2) and closes its sessions with a Cease
    /// NOTIFICATION (Peer De-configured). PERF-C05: the gate wait and the
    /// purge's walks (O(family size) each) are not under the global lock.
    ///
    /// RFC 4724 §4.1 (E4): a deleted peer is no longer one whose End-of-RIB
    /// our Selection Deferral waits for. A session that reached Established
    /// withdraws its peer when it ends; a peer that never established has no
    /// such end, so the deletion withdraws it. Returns the deferral's
    /// outputs, for the caller to apply with `process_restarting_outputs`
    /// once it has released the global lock (that function takes it).
    fn delete_peer(
        &mut self,
        addr: IpAddr,
    ) -> Result<(RemovedPeer, Vec<crate::gr::RestartingOutput>), Error> {
        let mut p = self
            .peers
            .remove(&addr)
            .ok_or_else(|| Error::NotFound("peer not found".to_string()))?;
        self.rebuild_local_cluster_ids();
        let removed = p.retire(addr);
        if p.config.password.is_some() {
            for &(fd, ifindex) in &self.listen_sockets {
                auth::set_md5sig(fd, &addr, "", ifindex);
            }
        }
        if let Some(bfd) = &self.bfd_handle {
            bfd.remove_peer(addr);
        }
        let deferral = self
            .selection_deferral
            .as_mut()
            .map(|rd| rd.process(crate::gr::RestartingInput::PeerWithdrawn(addr)))
            .unwrap_or_default();
        Ok((removed, deferral))
    }

    /// Removes the dynamic neighbor `addr` if it is still the Peer of
    /// `context` and nothing of it remains: no session holds an FSM slot
    /// (checked under the global lock, which `accept_connection` holds to
    /// install one) and its GR / LLGR helper state has ended (SEC-C01,
    /// SEC-C02). Returns whether it was removed.
    fn remove_dynamic_peer_if_idle(
        &mut self,
        addr: IpAddr,
        context: &Arc<std::sync::Mutex<PeerContext>>,
    ) -> bool {
        let idle = match self.peers.get(&addr) {
            Some(peer)
                if peer.config.delete_on_disconnected && Arc::ptr_eq(&peer.context, context) =>
            {
                let ctx = context.lock().unwrap();
                ctx.no_sessions() && !ctx.helper_pending()
            }
            _ => false,
        };
        if idle {
            self.peers.remove(&addr);
            self.rebuild_local_cluster_ids();
        }
        idle
    }

    /// The configured GR peers with their GR families, for our Selection
    /// Deferral (RFC 4724 §4.1), and their `deferral-time` values (0: unset).
    fn selection_deferral_peers(&self) -> (FnvHashMap<IpAddr, Vec<Family>>, Vec<u16>) {
        let mut times = Vec::new();
        let peers = self
            .peers
            .iter()
            .filter_map(|(addr, peer)| {
                peer.config.graceful_restart.as_ref().map(|gr| {
                    times.push(gr.deferral_time);
                    (*addr, gr.families.clone())
                })
            })
            .collect();
        (peers, times)
    }

    /// Adds a statically configured peer, from the config file or from the
    /// AddPeer API. Applies the named peer group, if it exists, and installs
    /// the peer's TCP MD5 key on the listen sockets. Dynamic peers are created
    /// by `add_peer()` directly and do not go through this function.
    fn add_static_peer(
        &mut self,
        mut params: PeerParams,
        peer_group: Option<&str>,
        tx: Option<mpsc::UnboundedSender<TcpStream>>,
    ) -> std::result::Result<(), Error> {
        if let Some(pg) = peer_group
            .filter(|n| !n.is_empty())
            .and_then(|n| self.peer_group.get(n))
        {
            params.apply_peer_group(pg);
        }
        let addr = params.remote_addr;
        self.add_peer(params, tx)?;
        if let Some(password) = self
            .peers
            .get(&addr)
            .and_then(|p| p.config.password.as_ref())
        {
            for &(fd, ifindex) in &self.listen_sockets {
                auth::set_md5sig(fd, &addr, password, ifindex);
            }
        }
        Ok(())
    }

    fn add_peer(
        &mut self,
        mut params: PeerParams,
        tx: Option<mpsc::UnboundedSender<TcpStream>>,
    ) -> std::result::Result<(), Error> {
        peer::validate_local_address(params.local_address.as_deref(), params.remote_addr)
            .map_err(Error::InvalidArgument)?;
        if self.peers.contains_key(&params.remote_addr) {
            return Err(Error::AlreadyExists(
                "peer address already exists".to_string(),
            ));
        }
        // RFC 5065 §4: external peers see the confederation identifier as the
        // local AS number in OPEN messages, not the member-AS number.
        if let Some(conf) = &self.confederation
            && !conf.members.contains(&params.expected_remote_asn)
        {
            params.local_asn = conf.id;
        }
        // Extract bfd_config and export_policy before params.build() consumes params.
        let bfd_config = params.bfd_config.take();
        let export_policy = params
            .export_policy
            .take()
            .map(|(disposition, names)| {
                self.ptable.build_assignment(
                    None,
                    &params.remote_addr.to_string(),
                    table::PolicyDirection::Export,
                    disposition,
                    names,
                )
            })
            .transpose()?;
        let mut peer = params.build(u32::from(self.router_id), self.asn);
        if peer.admin_down {
            peer.state
                .fsm
                .store(SessionState::Connect as u8, Ordering::Relaxed);
        }
        if let Some(tx) = tx {
            enable_active_connect(&mut peer, tx);
        }
        if let Some(export_policy) = export_policy {
            peer.state.export_policy.store(Some(export_policy));
        }
        let addr = peer.config.remote_addr;
        self.peers.insert(addr, peer);
        self.rebuild_local_cluster_ids();

        // Register with BFD server if the peer has BFD enabled.
        if let Some(bfd_cfg) = bfd_config {
            let handle = self
                .bfd_handle
                .get_or_insert_with(|| crate::bfd::BfdHandle::start(self.bfd_event_tx.clone()));
            handle.add_peer(addr, bfd_cfg);
        }

        Ok(())
    }

    /// Deletes (`all=true`) or partially edits (`all=false`, removing the given
    /// statement names) a named policy. Refuses (`TableError::StillInUse`) if any
    /// assignment -- global (import or export) or any peer's per-peer export
    /// override -- still references it; see [[per-peer-policy]] design (a) and
    /// GoBGP's `DeletePolicy`/`inUse()` (which this mirrors, but checks both
    /// directions correctly rather than checking EXPORT twice, and -- unlike
    /// GoBGP -- also rejects the `all=false` partial edit when in use; see
    /// `delete_defined_set` in `table/src/policy.rs` for why).
    pub(super) fn delete_policy(
        &mut self,
        tables: Arc<TableManager>,
        name: &str,
        preserve_statements: bool,
        all: bool,
        statement_names: Vec<String>,
    ) -> Result<(), Error> {
        if self.peers.values().any(|p| p.references_policy(name)) {
            return Err(Error::Table(table::TableError::StillInUse(
                name.to_string(),
            )));
        }
        let (import, export) =
            self.ptable
                .delete_policy(name, preserve_statements, all, statement_names)?;
        tables.import_policy.store(import);
        tables.export_policy.store(export);
        Ok(())
    }

    /// Creates `name`, or (GoBGP `Policy.Add` semantics) appends `statement_names`
    /// to it if it already exists. Refuses to merge into an in-use policy for the
    /// same reason `delete_policy`'s `all=false` partial edit does; success
    /// therefore never touches an active assignment, so unlike `delete_policy`
    /// there is nothing to re-store into `TableManager`.
    pub(super) fn add_policy(
        &mut self,
        name: &str,
        statement_names: Vec<String>,
    ) -> Result<(), Error> {
        if self.peers.values().any(|p| p.references_policy(name)) {
            return Err(Error::Table(table::TableError::StillInUse(
                name.to_string(),
            )));
        }
        self.ptable.add_policy(name, statement_names)?;
        Ok(())
    }

    /// `req.name`: empty or `"global"` means the global assignment (see
    /// `is_global_rib_name`); otherwise it must parse as a peer address
    /// (IPv4/IPv6, matching GoBGP's convention), and the assignment applies
    /// only to that peer's export policy (per-peer import is not supported).
    pub(super) fn add_policy_assignment(
        &mut self,
        tables: Arc<TableManager>,
        req: api::PolicyAssignment,
    ) -> Result<(), Error> {
        let (name, direction, default_action, policy_names) =
            convert::policy_assignment_from_api(req)?;
        if Self::is_global_rib_name(&name) {
            let (dir, assignment) =
                self.ptable
                    .add_assignment(&name, direction, default_action, policy_names)?;
            if dir == table::PolicyDirection::Import {
                tables.import_policy.store(Some(Arc::clone(&assignment)));
            } else {
                tables.export_policy.store(Some(Arc::clone(&assignment)));
            }
            return Ok(());
        }
        if direction != table::PolicyDirection::Export {
            return Err(Error::InvalidArgument(
                "per-peer import policy is not supported".to_string(),
            ));
        }
        let addr: IpAddr = name
            .parse()
            .map_err(|_| Error::InvalidArgument(format!("{name} is not a valid peer address")))?;
        let peer = self
            .peers
            .get(&addr)
            .ok_or_else(|| Error::InvalidArgument(format!("peer {addr} isn't found")))?;
        let existing = peer.state.export_policy.load_full();
        let assignment = self.ptable.build_assignment(
            existing.as_deref(),
            &name,
            table::PolicyDirection::Export,
            default_action,
            policy_names,
        )?;
        peer.state.export_policy.store(Some(assignment));
        Ok(())
    }

    /// See `add_policy_assignment` for the `name` convention.
    pub(super) fn delete_policy_assignment(
        &mut self,
        tables: Arc<TableManager>,
        name: String,
        direction: table::PolicyDirection,
        policy_names: Vec<String>,
        all: bool,
    ) -> Result<(), Error> {
        if Self::is_global_rib_name(&name) {
            let updated = self
                .ptable
                .delete_policy_assignment(direction, &policy_names, all)?;
            if direction == table::PolicyDirection::Import {
                tables.import_policy.store(updated);
            } else {
                tables.export_policy.store(updated);
            }
            return Ok(());
        }
        if direction != table::PolicyDirection::Export {
            return Err(Error::InvalidArgument(
                "per-peer import policy is not supported".to_string(),
            ));
        }
        let addr: IpAddr = name
            .parse()
            .map_err(|_| Error::InvalidArgument(format!("{name} is not a valid peer address")))?;
        let peer = self
            .peers
            .get(&addr)
            .ok_or_else(|| Error::InvalidArgument(format!("peer {addr} isn't found")))?;
        if all {
            peer.state.export_policy.store(None);
            return Ok(());
        }
        let existing = peer.state.export_policy.load_full();
        let old = existing.as_deref().ok_or(table::TableError::NotFound)?;
        peer.state
            .export_policy
            .store(Some(old.without_policies(&policy_names)));
        Ok(())
    }

    async fn serve(
        bgp: Option<config::BgpConfig>,
        bgp_path: Option<std::path::PathBuf>,
        any_peer: bool,
        is_restarting: bool,
        api_sockaddr: SocketAddr,
        rib_shards: RibShards,
    ) {
        let (active_tx, mut active_rx) = mpsc::unbounded_channel::<TcpStream>();
        let (kernel_event_tx, mut kernel_event_rx) =
            mpsc::unbounded_channel::<kernel::KernelEvent>();
        let (bfd_event_tx, mut bfd_event_rx) = mpsc::unbounded_channel::<crate::bfd::BfdEvent>();
        let global: GlobalHandle = Arc::new(tokio::sync::RwLock::new(Global::new(
            kernel_event_tx,
            bfd_event_tx,
        )));
        // Startup-only: resolved in `main`, never resharded.
        let tables: TableHandle = Arc::new(TableManager::new(rib_shards.count));
        let cpus = num_cpus::get();
        log::info!("{}", rib_shards.startup_line(cpus, &tables));
        if let Some(warning) = rib_shards.below_default_warning(cpus, &tables) {
            log::warn!("{warning}");
        }

        let notify = Arc::new(tokio::sync::Notify::new());

        if let Some(bgp) = bgp.as_ref() {
            let mut server = global.write().await;
            match server.apply_global_config(tables.clone(), bgp) {
                Ok(ready) => {
                    if ready {
                        if let Some(listen_port) = server.listen_port {
                            let global_config = bgp.global.as_ref().and_then(|g| g.config.as_ref());
                            let (addrs, is_default) = listen_addrs(
                                global_config
                                    .and_then(|c| c.local_address_list.as_deref())
                                    .unwrap_or(&[]),
                                listen_port,
                            );
                            let device = global_config
                                .and_then(|c| c.bind_to_device.as_deref())
                                .filter(|s| !s.is_empty());
                            match create_listen_sockets(addrs, is_default, device) {
                                Ok(listeners) => server.pending_listeners = listeners,
                                Err(e) => {
                                    log::error!("{e}");
                                    std::process::exit(1);
                                }
                            }
                        }
                        notify.notify_one();
                    }
                }
                Err(e) => panic!("{:?}", e),
            }
        }

        if let Some(mrt) = bgp.as_ref().and_then(|x| x.mrt_dump.as_ref()) {
            for m in mrt {
                if let Some(config) = m.config.as_ref()
                    && let Some(dump_type) = config.dump_type.as_ref()
                {
                    let is_table_dump = match dump_type {
                        config::generate::MrtType::Updates => false,
                        config::generate::MrtType::Table => true,
                    };
                    if let Some(filename) = config.file_name.as_ref() {
                        let cancel = CancellationToken::new();
                        {
                            let mut g = global.write().await;
                            if g.mrt_dumpers.contains_key(filename) {
                                log::warn!("mrt dumper already enabled for {filename}, skipping");
                                continue;
                            }
                            g.mrt_dumpers.insert(filename.clone(), cancel.clone());
                        }
                        let interval = config.rotation_interval.as_ref().map_or(0, |x| *x);
                        let filename = filename.clone();
                        let mut d = crate::mrt::MrtDumper::new(&filename, interval);
                        match tokio::fs::File::create(std::path::Path::new(&d.pathname())).await {
                            Ok(file) => {
                                let tables2 = tables.clone();
                                if is_table_dump {
                                    let router_id = global.read().await.router_id;
                                    tokio::spawn(async move {
                                        if let Err(e) =
                                            d.serve_table(file, cancel, tables2, router_id).await
                                        {
                                            log::error!("mrt table dumper failed: {:?}", e);
                                        }
                                    });
                                } else {
                                    tokio::spawn(async move {
                                        if let Err(e) = d.serve(file, cancel, tables2).await {
                                            log::error!("mrt dumper failed: {:?}", e);
                                        }
                                    });
                                }
                            }
                            Err(e) => {
                                global.write().await.mrt_dumpers.remove(&filename);
                                log::error!("failed to create mrt dump file: {:?}", e);
                            }
                        }
                    } else {
                        log::warn!("mrt dump filename needs to be specified");
                    }
                }
            }
        }
        if let Some(zebra_cfg) = bgp
            .as_ref()
            .and_then(|x| x.zebra.as_ref())
            .and_then(|x| x.config.as_ref())
            .filter(|x| x.enabled == Some(true))
        {
            let redistribute: Vec<kernel::Protocol> = zebra_cfg
                .redistribute_route_type_list
                .iter()
                .flatten()
                .filter_map(|s| kernel::route_type_to_protocol(s))
                .collect();
            let event_tx = global.read().await.kernel_event_tx.clone();
            match kernel::KernelService::start(redistribute, event_tx) {
                Ok((service, handle)) => {
                    global.write().await.kernel_service = Some(service);
                    tables.kernel_handle.store(Some(Arc::new(handle)));
                    log::info!("kernel route integration enabled");
                }
                Err(e) => {
                    log::error!("failed to enable kernel route integration: {:?}", e);
                }
            }
        }
        if let Some(bmp_servers) = bgp.as_ref().and_then(|x| x.bmp_servers.as_ref()) {
            let mut server = global.write().await;
            for s in bmp_servers {
                let config = s.config.as_ref().unwrap();
                let sockaddr =
                    SocketAddr::new(config.address.unwrap(), config.port.unwrap() as u16);
                match server.add_bmp_client(sockaddr) {
                    Err(()) => panic!("duplicated bmp server {}", sockaddr),
                    Ok((cancel, state)) => {
                        BmpClient::try_connect(
                            sockaddr,
                            cancel,
                            state,
                            global.clone(),
                            tables.clone(),
                            crate::bmp::BmpPolicy::Pre,
                        );
                    }
                }
            }
        }
        if let Some(bgp) = bgp.as_ref()
            && let Err(e) =
                config_file::apply_peer_policy_config(&global, &tables, &active_tx, bgp).await
        {
            panic!("{:?}", e);
        }
        if let Some(rpki_servers) = bgp.as_ref().and_then(|x| x.rpki_servers.as_ref()) {
            for s in rpki_servers {
                let addr = s.config.as_ref().and_then(|c| c.address);
                let port = s
                    .config
                    .as_ref()
                    .and_then(|c| c.port)
                    .map(|p| p as u16)
                    .unwrap_or(323);
                if let Some(addr) = addr {
                    let sockaddr = SocketAddr::new(addr, port);
                    match global.write().await.add_rpki_client(sockaddr) {
                        Err(()) => {
                            log::warn!("rpki client {} already exists", sockaddr);
                        }
                        Ok((cancel, soft_reset, state)) => {
                            crate::rpki::RpkiClient::try_connect(
                                sockaddr,
                                cancel,
                                soft_reset,
                                state,
                                tables.clone(),
                            );
                        }
                    }
                }
            }
        }
        // Initialize Restarting Speaker deferral when started with --graceful-restart
        // and a config file (file-based startup only). The timer runs from
        // the deferral's creation (RFC 4724 §4.1); `selection_deferral_time`
        // has the precedence of the config keys (RFC-023).
        if is_restarting && let Some(bgp) = bgp.as_ref() {
            let (gr_peers, neighbor_deferral_times) =
                global.read().await.selection_deferral_peers();
            let global_gr = bgp
                .global
                .as_ref()
                .and_then(|g| g.graceful_restart.as_ref())
                .and_then(|gr| gr.config.as_ref());
            match selection_deferral_time(global_gr, &neighbor_deferral_times) {
                Ok((selection_deferral_time, warnings)) => {
                    for w in warnings {
                        log::warn!("{w}");
                    }
                    start_selection_deferral(&global, &tables, gr_peers, selection_deferral_time)
                        .await;
                }
                Err(e) => {
                    log::error!("{e}");
                    std::process::exit(1);
                }
            }
        }

        if let (Some(bgp), Some(path)) = (bgp, bgp_path) {
            config_file::spawn_reloader(
                global.clone(),
                tables.clone(),
                active_tx.clone(),
                path,
                bgp,
                rib_shards,
            );
        }

        if any_peer {
            let mut server = global.write().await;
            server.peer_group.insert(
                "any".to_string(),
                PeerGroup {
                    local_address: None,
                    as_number: 0,
                    dynamic_peers: vec![
                        DynamicPeer {
                            prefix: packet::IpNet::from_str("0.0.0.0/0").unwrap(),
                        },
                        DynamicPeer {
                            prefix: packet::IpNet::from_str("::/0").unwrap(),
                        },
                    ],
                    route_server_client: false,
                    holdtime: None,
                    local_asn: 0,
                    passive: false,
                    route_reflector: RouteReflectorConfig::default(),
                    multihop_ttl: None,
                    ttl_security: None,
                    auth_password: None,
                    connect_retry_time: None,
                    families: FnvHashMap::default(),
                    send_max: FnvHashMap::default(),
                    graceful_restart: None,
                    llgr: None,
                },
            );
        }

        start_grpc_server(
            global.clone(),
            tables.clone(),
            notify.clone(),
            active_tx.clone(),
            api_sockaddr,
        );

        loop {
            notify.notified().await;
            let listen_sockets = {
                let mut server = global.write().await;
                let listen_sockets = std::mem::take(&mut server.pending_listeners);
                server.listen_sockets.extend(
                    listen_sockets
                        .iter()
                        .map(|(l, ifindex)| (l.as_raw_fd(), *ifindex)),
                );
                listen_sockets
            };

            for (addr, peer) in &global.read().await.peers {
                if let Some(password) = &peer.config.password {
                    for (l, ifindex) in &listen_sockets {
                        auth::set_md5sig(l.as_raw_fd(), addr, password, *ifindex);
                    }
                }
            }

            let mut incomings = listen_sockets
                .into_iter()
                .map(|(x, _)| {
                    tokio_stream::wrappers::TcpListenerStream::new(
                        TcpListener::from_std(x).unwrap(),
                    )
                })
                .collect::<Vec<tokio_stream::wrappers::TcpListenerStream>>();

            let (stop_tx, mut stop_rx) = tokio::sync::oneshot::channel::<()>();
            global.write().await.stop_tx = Some(stop_tx);

            loop {
                let mut fu = FuturesUnordered::new();
                for incoming in &mut incomings {
                    fu.push(incoming.next());
                }
                let bgp_listen_futures = if fu.is_empty() {
                    futures::future::Either::Left(futures::future::pending())
                } else {
                    futures::future::Either::Right(fu.next())
                };

                futures::select_biased! {
                    event = kernel_event_rx.recv().fuse() => {
                        match event {
                            Some(kernel::KernelEvent::Route(kernel::KernelRouteEvent::Add(kr))) => {
                                tables.inject_kernel_route(kr);
                            }
                            Some(kernel::KernelEvent::Route(kernel::KernelRouteEvent::Delete(kr))) => {
                                tables.withdraw_kernel_route(kr.dst, kr.prefix_len);
                            }
                            Some(kernel::KernelEvent::NexthopUpdate { addr, reachable }) => {
                                tables.update_nexthop_validity(addr, reachable);
                            }
                            Some(kernel::KernelEvent::Address(addr_event)) => {
                                tables.handle_address_event(addr_event);
                            }
                            None => {}
                        }
                    }
                    event = bfd_event_rx.recv().fuse() => {
                        if let Some(crate::bfd::BfdEvent::SessionDown { peer_addr }) = event {
                            let mut g = global.write().await;
                            if let Some(peer) = g.peers.get_mut(&peer_addr) {
                                // RFC 5882 §4.2: tear down BGP without NOTIFICATION.
                                // CloseReason::Silent closes TCP silently and suppresses GR.
                                peer.context.lock().unwrap().force_down(
                                    CloseReason::Silent,
                                    false,
                                );
                                log::info!("BFD: session down for {peer_addr}, BGP peer reset");
                            }
                        }
                    }
                    stream = bgp_listen_futures.fuse() => {
                        if let Some(Some(Ok(stream))) = stream
                            && let Some(h) = accept_connection(&global, &tables, stream, crate::fsm::Role::Passive).await
                        {
                            let arb = h.conn_arbiter.clone();
                            let join_handle = tokio::spawn(h.run(global.clone(), active_tx.clone()));
                            arb.lock().unwrap().passive_join_handle = Some(join_handle);
                        }
                    }
                    stream = active_rx.recv().fuse() => {
                        if let Some(stream) = stream
                            && let Some(h) = accept_connection(&global, &tables, stream, crate::fsm::Role::Active).await
                        {
                            let arb = h.conn_arbiter.clone();
                            let join_handle = tokio::spawn(h.run(global.clone(), active_tx.clone()));
                            arb.lock().unwrap().active_join_handle = Some(join_handle);
                        }
                    }
                    _ = (&mut stop_rx).fuse() => { break }
                }
            }
            // Close listeners by dropping incomings; clear stored FDs.
            drop(incomings);
            global.write().await.listen_sockets.clear();
        }
    }
}

async fn accept_connection(
    global: &GlobalHandle,
    tables: &TableHandle,
    stream: TcpStream,
    role: crate::fsm::Role,
) -> Option<PeerSession> {
    let remote_sockaddr = stream.peer_addr().ok()?;
    let remote_addr = remote_sockaddr.ip();
    assert_no_teardown_gate_held("accept_connection");
    let mut g = global.write().await;
    let is_restarting = g.selection_deferral.is_some();
    let local_cluster_ids = Arc::clone(&g.local_cluster_ids);
    let confederation = g.confederation.as_ref().map(|c| (c.id, c.members.clone()));
    // SEC-C10 (NIST 800-53 AC-3): a dynamic neighbor kept for its graceful
    // restart is accepted only while a dynamic range still covers it; it
    // must not come back with the configuration it was created with once
    // its range is gone.
    if g.peers
        .get(&remote_addr)
        .is_some_and(|p| p.config.delete_on_disconnected)
        && !g.in_dynamic_range(remote_addr)
    {
        log::warn!(
            "dynamic neighbor {remote_addr}: no dynamic range covers it any more; connection refused"
        );
        return None;
    }
    let peer = match g.peers.get_mut(&remote_addr) {
        Some(peer) => {
            if !peer::accepts_local_address(
                peer.config.local_address.as_deref(),
                stream.local_addr().ok()?,
                peer.config.bind_interface.as_deref(),
            ) {
                log::warn!("mismatched local address for peer {remote_addr}");
                return None;
            }
            if peer.admin_down {
                log::warn!(
                    "admin down; ignore a new passive connection from {}",
                    remote_addr
                );
                return None;
            }
            let already_connected = {
                let arb = peer.context.lock().unwrap();
                let arb = arb.conn_arbiter.lock().unwrap();
                match role {
                    crate::fsm::Role::Active => arb.active_close_tx.is_some(),
                    crate::fsm::Role::Passive => arb.passive_close_tx.is_some(),
                }
            };
            if already_connected {
                log::warn!("already has {:?} connection {}", role, remote_addr);
                return None;
            }
            peer.state
                .fsm
                .store(SessionState::Active as u8, Ordering::Relaxed);
            peer
        }
        None => {
            let group = g.peer_group.values().find(|pg| {
                pg.dynamic_peers
                    .iter()
                    .any(|d| d.prefix.contains(&remote_addr))
            });
            let Some(group) = group else {
                log::warn!(
                    "can't find configuration a new passive connection {}",
                    remote_addr
                );
                return None;
            };
            if !peer::accepts_local_address(
                group.local_address.as_deref(),
                stream.local_addr().ok()?,
                None,
            ) {
                return None;
            }
            let params = PeerParams {
                local_address: group.local_address.clone(),
                remote_addr,
                remote_port: Global::BGP_PORT,
                expected_remote_asn: group.as_number,
                local_asn: group.local_asn,
                passive: group.passive,
                rs_client: group.route_server_client,
                route_reflector: group.route_reflector.clone(),
                delete_on_disconnected: true,
                admin_down: false,
                state: SessionState::Active,
                holdtime: group.holdtime.unwrap_or(PeerParams::DEFAULT_HOLD_TIME),
                connect_retry_time: group
                    .connect_retry_time
                    .unwrap_or(PeerParams::DEFAULT_CONNECT_RETRY_TIME),
                multihop_ttl: group.multihop_ttl,
                ttl_security: group.ttl_security,
                password: group.auth_password.clone(),
                families: group.families.clone(),
                send_max: group.send_max.clone(),
                prefix_limits: FnvHashMap::default(),
                graceful_restart: group.graceful_restart.clone(),
                llgr: group.llgr.clone(),
                bfd_config: None,
                neighbor_interface: None,
                bind_interface: None,
                // PeerGroup does not carry policy config; dynamic peers inherit
                // the global export policy (per-peer/peer-group policy inheritance
                // is not yet supported).
                export_policy: None,
            };
            g.add_peer(params, None).ok()?;
            g.peers.get_mut(&remote_addr).unwrap()
        }
    };
    // Without GTSM, preserve the socket TTL for same-AS internal peers
    // (RFC 4271, Section 1.1) so iBGP can traverse intermediate routers.
    if let Some(ttl_min) = peer.config.ttl_security {
        // GTSM (RFC 5082): send with TTL=255, drop incoming below ttl_min.
        let _ = stream.set_ttl(255);
        auth::set_min_ttl(stream.as_raw_fd(), &remote_addr, ttl_min);
    } else if peer.config.expected_remote_asn != peer.config.local_asn {
        let _ = stream.set_ttl(peer.config.multihop_ttl.unwrap_or(1).into());
    }
    let context = Arc::clone(&peer.context);
    let (close_tx, close_rx) = tokio::sync::oneshot::channel::<CloseReason>();
    {
        let ctx = context.lock().unwrap();
        let mut arb = ctx.conn_arbiter.lock().unwrap();
        match role {
            crate::fsm::Role::Active => arb.active_close_tx = Some(close_tx),
            crate::fsm::Role::Passive => arb.passive_close_tx = Some(close_tx),
        }
    }
    let peer_role = if peer.config.route_server_client {
        PeerRole::RsClient
    } else if peer.config.local_asn != 0 && peer.config.expected_remote_asn == peer.config.local_asn
    {
        if peer.config.route_reflector.route_reflector_client {
            PeerRole::IbgpRrClient
        } else {
            PeerRole::Ibgp
        }
    } else if confederation
        .as_ref()
        .is_some_and(|(_, members)| members.contains(&peer.config.expected_remote_asn))
    {
        PeerRole::ConfedEbgp
    } else {
        PeerRole::Ebgp
    };
    let cluster_id = match peer_role {
        PeerRole::Ibgp | PeerRole::IbgpRrClient => Some(
            peer.config
                .route_reflector
                .route_reflector_cluster_id
                .unwrap_or(peer.config.local_router_id),
        ),
        _ => None,
    };
    let res = PeerResources {
        local_asn: peer.config.local_asn,
        local_cap: peer.config.local_cap.to_owned(),
        is_restarting,
        role: peer_role,
        prefix_limits: peer.config.prefix_limits.clone(),
        state: peer.state.clone(),
        counter_tx: peer.counter_tx.clone(),
        counter_rx: peer.counter_rx.clone(),
        tables: tables.clone(),
        context,
        local_router_id: peer.config.local_router_id,
        cluster_id,
        local_cluster_ids,
        confederation_id: confederation.as_ref().map_or(0, |(id, _)| *id),
        stale_routes_time: peer
            .config
            .graceful_restart
            .as_ref()
            .map_or(DEFAULT_STALE_ROUTES_TIME, |gr| gr.stale_routes_time),
    };
    PeerSession::new(stream, remote_addr, role, Some(close_rx), res)
}

fn start_grpc_server(
    global: GlobalHandle,
    tables: TableHandle,
    notify: Arc<tokio::sync::Notify>,
    active_tx: mpsc::UnboundedSender<TcpStream>,
    addr: SocketAddr,
) {
    tokio::spawn(async move {
        if let Err(err) = tonic::transport::Server::builder()
            .add_service(GoBgpServiceServer::new(GrpcService::new(
                notify, active_tx, global, tables,
            )))
            .serve(addr)
            .await
        {
            panic!("failed to listen on grpc {}", err);
        }
    });
}

use crate::rib_shards::RibShards;
use crate::table_manager::{PeerDownData, PeerUpData, SubscriptionId, TableManager};
// Re-export for mrt.rs and bmp.rs which import from crate::event.
pub(crate) use crate::table_manager::{
    AdjRibInChange, AdjRibOutChange, BgpEvent, LocRibChange, TableHandle,
};

pub(crate) async fn main(
    bgp: Option<config::BgpConfig>,
    bgp_path: Option<std::path::PathBuf>,
    any_peer: bool,
    is_restarting: bool,
    api_sockaddr: SocketAddr,
    rib_shards: RibShards,
) {
    Global::serve(
        bgp,
        bgp_path,
        any_peer,
        is_restarting,
        api_sockaddr,
        rib_shards,
    )
    .await;
}

/// For an IPv6 socket, find the link-local address of the same interface.
/// Returns `None` for IPv4 sockets or if no link-local address is found.
/// For a directly-connected IPv6 peer, find the link-local address of the
/// local interface. Only looks up link-local when scope_id is non-zero
/// (indicating a directly-connected peer). Multihop peers have no
/// reachable link-local, so they get `None`.
fn find_link_local(local: &SocketAddr) -> Option<Ipv6Addr> {
    let scope_id = match local {
        SocketAddr::V6(v6) if v6.scope_id() != 0 => v6.scope_id(),
        _ => return None,
    };
    // If local address is itself link-local, use it directly.
    if let IpAddr::V6(v6) = local.ip()
        && v6.is_unicast_link_local()
    {
        return Some(v6);
    }
    // Look up the interface's link-local address.
    let name = nix::net::if_::if_indextoname(scope_id)
        .ok()
        .and_then(|c| c.into_string().ok())?;
    nix::ifaddrs::getifaddrs().ok()?.find_map(|ifa| {
        if ifa.interface_name != name {
            return None;
        }
        let addr = ifa.address?.as_sockaddr_in6()?.ip();
        if (addr.segments()[0] & 0xffc0) == 0xfe80 {
            Some(addr)
        } else {
            None
        }
    })
}

/// GR state negotiated during the last OPEN exchange.
/// Stored in DisconnectInfo so PeerSession::run can drive GrState on session drop.
#[derive(Clone)]
struct NegotiatedGr {
    /// Intersection of local and remote GR families.
    families: Vec<Family>,
    /// Restart Time from the peer's OPEN GR capability.
    restart_time: std::time::Duration,
    /// Both sides advertised the N-bit (RFC 8538): GR applies to NOTIFICATION
    /// and Hold Timer expiry in addition to unplanned TCP disconnects.
    notification_enabled: bool,
}

/// Stored in DisconnectInfo so PeerSession::run can drive GrState on session drop.
struct NegotiatedLlgr {
    /// Intersection of local and remote LLGR families, with peer-advertised stale times.
    families: Vec<(Family, std::time::Duration)>,
}

struct DisconnectInfo {
    role: crate::fsm::Role,
    remote_addr: IpAddr,
    export_map: ExportMap,
    /// Set when GR was successfully negotiated for at least one family.
    negotiated_gr: Option<NegotiatedGr>,
    /// Set when LLGR was successfully negotiated for at least one family.
    negotiated_llgr: Option<NegotiatedLlgr>,
    /// The session reached Established. A session that failed before it
    /// (OPEN error, collision loser, hold timer in OpenSent / OpenConfirm)
    /// must leave the peer's GR and RTC state alone (RFC 4724 §4.2), and its
    /// Selection Deferral entry too (§4.1), apart from sending a withdrawal
    /// that an earlier Established session left owed.
    established: bool,
    /// The session's prefix counters, for the stale paths `apply_disconnect`
    /// removes when the GR state is reset (RFC 4486 §4).
    prefix_counters: crate::table_manager::PrefixCounters,
    /// The families `finish_session` already removed whole with `Table::drop`
    /// (stale and LLGR-stale paths included), so `apply_disconnect` does not
    /// walk them again.
    dropped_families: Vec<Family>,
    /// The session reached Established, but a later session of the peer is
    /// live (RFC-006), or its Peer was deleted (`retired`):
    /// `finish_session` removed only its own Sources' paths, and
    /// `apply_disconnect` only clears its FSM slot.
    superseded: bool,
    /// SEC-C07 / SEC-C08: the session's context is retired
    /// (`PeerContext::retired`); `superseded` is set too.
    retired: bool,
    /// SEC-C11: the ConnArbiter the session ran on. UpdatePeer may have
    /// replaced the context's since; the session's FSM slot is cleared on
    /// its own arbiter, never on a newer session's.
    conn_arbiter: Arc<std::sync::Mutex<ConnArbiter>>,
    /// The session's own Sources, which `finish_session` just marked stale:
    /// a consecutive restart's removal of the earlier stale routes
    /// (RFC 4724 §4.2) leaves their paths alone.
    sources: Vec<Arc<table::Source>>,
    /// See `PeerSession::stale_routes_time` (RFC 8538 §4.1).
    stale_routes_time: Duration,
}

/// `gr_applies` for a session with the GR negotiation result `gr`: `gr`
/// when GR helper mode applies to its end.
#[cfg(test)]
fn gr_on_disconnect(
    shutdown: &Option<crate::fsm::SessionDownReason>,
    gr: NegotiatedGr,
) -> Option<NegotiatedGr> {
    if gr_applies(shutdown, gr.notification_enabled) {
        Some(gr)
    } else {
        None
    }
}

/// Decide whether GR helper mode applies for a session disconnect.
///
/// RFC 4724: GR applies to unexpected TCP/IO drops.
/// RFC 8538 §4: when the N-bit is negotiated, GR also applies to
/// NOTIFICATION (sent or received, unless Hard Reset) and Hold Timer expiry.
/// Only CEASE notifications are GR-eligible; OPEN/FSM/UPDATE errors are not.
/// A plain Cease 6/1 we sent stays GR-eligible under the N-bit (the sender
/// of a "Graceful" NOTIFICATION MUST keep the routes, RFC 8538 §4), which is
/// why our own max-prefix Cease is sent as a Hard Reset then (see
/// `PeerSession::max_prefix_cease`).
///
/// `n_bit` is the session's N-bit, whether or not it has a GR family: LLGR
/// follows the same rules (RFC 9494 §4.2), and the N-bit is negotiated by
/// the two GR capabilities whatever their families (RFC 8538 §2, RFC-012).
fn gr_applies(shutdown: &Option<crate::fsm::SessionDownReason>, n_bit: bool) -> bool {
    match shutdown {
        None | Some(crate::fsm::SessionDownReason::IoError) => true,
        Some(crate::fsm::SessionDownReason::RemoteNotification(bgp::Message::Notification(
            err,
        ))) => n_bit && !err.is_hard_reset(),
        Some(crate::fsm::SessionDownReason::LocalNotification(bgp::Message::Notification(err))) => {
            n_bit
                && matches!(
                    err,
                    rustybgp_packet::Notification::CeaseMaxPrefixReached { .. }
                        | rustybgp_packet::Notification::CeaseAdminShutdown
                        | rustybgp_packet::Notification::CeasePeerDeconfigured
                        | rustybgp_packet::Notification::CeaseAdministrativeReset
                        | rustybgp_packet::Notification::CeaseConnectionRejected
                        | rustybgp_packet::Notification::CeaseOtherConfigurationChange
                        | rustybgp_packet::Notification::CeaseConnectionCollision
                        | rustybgp_packet::Notification::CeaseOutOfResources
                        | rustybgp_packet::Notification::CeaseHardReset { .. }
                        | rustybgp_packet::Notification::Other { code: 6, .. }
                )
                && !err.is_hard_reset()
        }
        Some(crate::fsm::SessionDownReason::HoldTimerExpired) => n_bit,
        _ => false,
    }
}

/// The final NOTIFICATION `msg` of a session, as sent on the wire.
///
/// RFC 8538 §4 (RFC-008): with the N-bit negotiated, a Cease other than
/// Hard Reset is "Graceful": its receiver keeps our routes as stale. So
/// when the session was Established and we do not keep the peer's routes
/// (`retained`: GR / LLGR applies to its end), the Cease (6/2 shutdown or
/// disable, 6/3 deconfiguration, 6/4 reset, 6/6 configuration change, ...)
/// goes out as a Hard Reset carrying it (§3.1, §5.1); any data of the Cease
/// travels inside (§5.2). No RFC 8203 Shutdown Communication is sent today
/// (audit line 168), so none is carried. Anything else
/// is sent as it is: a NOTIFICATION other than Cease, one before
/// Established, one already a Hard Reset, or any without the N-bit (§4:
/// no Hard Reset then).
fn final_notification(
    n_bit: bool,
    established: bool,
    retained: bool,
    msg: bgp::Message,
) -> bgp::Message {
    match msg {
        bgp::Message::Notification(n)
            if n_bit
                && established
                && !retained
                && n.notification_code() == 6
                && !n.is_hard_reset() =>
        {
            bgp::Message::Notification(rustybgp_packet::Notification::hard_reset(&n))
        }
        msg => msg,
    }
}

/// Apply outputs from [`crate::gr::RestartingDeferral::process`].
///
/// Handles FamilyDeferralComplete and EndDeferral immediately. `process`
/// never emits `DeferFamilies` or `StartDeferralTimer`; those come from
/// `new()` and are handled by `start_selection_deferral`.
async fn process_restarting_outputs(
    outputs: Vec<crate::gr::RestartingOutput>,
    global: &GlobalHandle,
    tables: &TableHandle,
) {
    let mut complete_families: Vec<Family> = vec![];
    let mut end_remaining: Option<Vec<Family>> = None;

    for output in outputs {
        match output {
            crate::gr::RestartingOutput::FamilyDeferralComplete(family) => {
                complete_families.push(family);
            }
            crate::gr::RestartingOutput::EndDeferral(remaining) => {
                end_remaining = Some(remaining);
            }
            crate::gr::RestartingOutput::DeferFamilies(_)
            | crate::gr::RestartingOutput::StartDeferralTimer(_) => {}
        }
    }

    if !complete_families.is_empty() {
        tables.end_deferral_families(&complete_families);
    }

    if let Some(remaining) = end_remaining {
        // Non-empty only when the Selection_Deferral_Timer expired.
        let timed_out = !remaining.is_empty();
        if timed_out {
            tables.end_deferral_families(&remaining);
        }
        assert_no_teardown_gate_held("process_restarting_outputs");
        let mut server = global.write().await;
        if let Some(h) = server.selection_deferral_timer.take() {
            h.abort();
        }
        server.selection_deferral = None;
        // R-bit is no longer stored in peer config; it is derived from
        // selection_deferral.is_some() at connection time (PeerFsm::on_connected).
        // Setting selection_deferral = None is sufficient.
        if timed_out {
            log::info!(
                "graceful-restart: Selection_Deferral_Timer expired; cleared restarting state"
            );
        } else {
            log::info!("graceful-restart: all peers sent EOR; cleared restarting state");
        }
    }
}

/// Convert plain IPv4/IPv6 NLRIs to VPNv4/VPNv6 for VRF export.
///
/// Attaches the VRF's RD, label, and export RTs (as EXTENDED_COMMUNITY) to
/// each path, then returns the translated family and updated NLRI/attrs.
type ExportedPath = (
    Family,
    Vec<packet::PathNlri>,
    Option<Arc<packet::PathAttributes>>,
);

fn vrf_export_path(
    family: Family,
    nets: Vec<packet::PathNlri>,
    attrs: Option<Arc<packet::PathAttributes>>,
    vrf: &table::Vrf,
) -> Result<ExportedPath, tonic::Status> {
    let vpn_family = match family {
        Family::IPV4 => Family::IPV4_VPN,
        Family::IPV6 => Family::IPV6_VPN,
        _ => {
            return Err(tonic::Status::new(
                tonic::Code::InvalidArgument,
                "VRF add_path only supports IPv4/IPv6 families",
            ));
        }
    };

    let vpn_nets: Vec<packet::PathNlri> = nets
        .into_iter()
        .map(|pn| {
            let vpn_nlri = match pn.nlri {
                packet::Nlri::V4(prefix) => packet::Nlri::VpnV4(packet::vpn::VpnV4Nlri {
                    labels: packet::mpls::MplsLabelStack::new(vec![vrf.label]),
                    rd: vrf.rd,
                    prefix,
                }),
                packet::Nlri::V6(prefix) => packet::Nlri::VpnV6(packet::vpn::VpnV6Nlri {
                    labels: packet::mpls::MplsLabelStack::new(vec![vrf.label]),
                    rd: vrf.rd,
                    prefix,
                }),
                other => {
                    return Err(tonic::Status::new(
                        tonic::Code::InvalidArgument,
                        format!("unsupported NLRI type for VRF export: {:?}", other),
                    ));
                }
            };
            Ok(packet::PathNlri {
                path_id: pn.path_id,
                nlri: vpn_nlri,
            })
        })
        .collect::<Result<_, _>>()?;

    let vpn_attrs = if vrf.export_rt.is_empty() {
        attrs
    } else {
        let rt_bytes: Vec<u8> = vrf
            .export_rt
            .iter()
            .flat_map(|rt| rt.iter().copied())
            .collect();
        let mut new_attrs: packet::PathAttributes = attrs.as_deref().cloned().unwrap_or_default();
        let mut data = new_attrs
            .get(packet::bgp::Attribute::EXTENDED_COMMUNITY)
            .and_then(|ec| ec.binary().cloned())
            .unwrap_or_default();
        data.extend_from_slice(&rt_bytes);
        if let Some(ec) =
            packet::Attribute::new_with_bin(packet::bgp::Attribute::EXTENDED_COMMUNITY, data)
        {
            new_attrs.insert(ec);
        }
        Some(Arc::new(new_attrs))
    };

    Ok((vpn_family, vpn_nets, vpn_attrs))
}

/// Our Selection_Deferral_Timer when no `deferral-time` or legacy
/// `stale-routes-time` sets it (GoBGP's `deferral-time` default).
const DEFAULT_SELECTION_DEFERRAL_TIME: Duration = Duration::from_secs(360);

/// Our Selection_Deferral_Timer (RFC 4724 §4.1: it MUST be configurable),
/// with the warnings to log. `global_gr` is the global graceful-restart
/// config, `neighbor_deferral_times` the GR neighbors' `deferral-time`
/// values (0: unset). The first of (RFC-023):
/// 1. the global `deferral-time`, unless 0 (0 is "unset", as GoBGP fills
///    it in);
/// 2. the largest neighbor `deferral-time`: GoBGP has one timer per
///    neighbor, RustyBGP one deferral for all, so it waits for the slowest;
/// 3. the global `stale-routes-time`, its legacy meaning, with a
///    deprecation warning. 0 still means no bound (`None`): the deferral
///    then ends only when every GR peer has sent End-of-RIB or ended an
///    Established session;
/// 4. 360 s.
///
/// A global `stale-routes-time` that differs from the `deferral-time` used
/// is ignored, with a warning. E3: a global `stale-routes-time` that is
/// not a finite number of seconds in 0..=65535 is an `Err`, never a panic
/// (the config crate refuses it at load already).
fn selection_deferral_time(
    global_gr: Option<&config::GracefulRestartConfig>,
    neighbor_deferral_times: &[u16],
) -> Result<(Option<Duration>, Vec<String>), String> {
    let stale = global_gr
        .and_then(|c| c.stale_routes_time)
        .map(|v| gr_seconds("stale-routes-time", v))
        .transpose()?;
    let deferral = global_gr
        .and_then(|c| c.deferral_time)
        .filter(|&d| d != 0)
        .or_else(|| {
            neighbor_deferral_times
                .iter()
                .copied()
                .max()
                .filter(|&d| d != 0)
        });
    let mut warnings = Vec::new();
    let time = match (deferral, stale) {
        (Some(d), stale) => {
            let d = Duration::from_secs(u64::from(d));
            if let Some(s) = stale
                && s != d
            {
                warnings.push(format!(
                    "graceful-restart: deferral-time {}s and stale-routes-time {}s differ; using deferral-time",
                    d.as_secs(),
                    s.as_secs_f64()
                ));
            }
            Some(d)
        }
        (None, Some(s)) => {
            let mut warning = "graceful-restart: global stale-routes-time is deprecated as the selection deferral timer; use deferral-time".to_string();
            // SEC-C06: 0 keeps its legacy meaning (user decision), but the
            // operator is told what it does: RFC 4724 §4.1's
            // Selection_Deferral_Timer is then off.
            if s.is_zero() {
                warning.push_str(
                    "; its value 0 disables the Selection_Deferral_Timer (RFC 4724 §4.1): route selection waits, without a bound, for End-of-RIB from every GR peer",
                );
            }
            warnings.push(warning);
            (!s.is_zero()).then_some(s)
        }
        (None, None) => Some(DEFAULT_SELECTION_DEFERRAL_TIME),
    };
    Ok((time, warnings))
}

/// Creates the Restarting Speaker's Selection Deferral (RFC 4724 §4.1) for
/// the configured GR peers `gr_peers`, flags the deferred table families and
/// starts the Selection_Deferral_Timer (`duration`; `None` = disabled).
async fn start_selection_deferral(
    global: &GlobalHandle,
    tables: &TableHandle,
    gr_peers: FnvHashMap<IpAddr, Vec<Family>>,
    duration: Option<Duration>,
) {
    let (deferral, init_outputs) = crate::gr::RestartingDeferral::new(gr_peers, duration);
    if deferral.is_completed() {
        return;
    }
    let mut timer = None;
    for output in init_outputs {
        match output {
            crate::gr::RestartingOutput::DeferFamilies(families) => {
                tables.start_deferral_families(&families);
            }
            crate::gr::RestartingOutput::StartDeferralTimer(d) => timer = d,
            _ => {}
        }
    }
    let mut server = global.write().await;
    server.selection_deferral = Some(deferral);
    // RFC 4724 §4.1: the one Selection_Deferral_Timer runs from now, so it
    // also bounds a deferral in which no GR peer ever reaches Established.
    // Spawned under the write lock: its expiry handler takes that lock, so
    // it cannot run before the handle is stored.
    if let Some(dur) = timer {
        let global_c = global.clone();
        let tables_c = tables.clone();
        let handle = tokio::spawn(async move {
            tokio::time::sleep(dur).await;
            gr_selection_deferral_timer_expired(global_c, tables_c).await;
        })
        .abort_handle();
        server.selection_deferral_timer = Some(handle);
    }
}

async fn gr_selection_deferral_timer_expired(global: GlobalHandle, tables: TableHandle) {
    assert_no_teardown_gate_held("gr_selection_deferral_timer_expired");
    let outputs = {
        let mut server = global.write().await;
        if let Some(deferral) = &mut server.selection_deferral {
            deferral.process(crate::gr::RestartingInput::TimerExpired)
        } else {
            return;
        }
    };
    process_restarting_outputs(outputs, &global, &tables).await;
}

fn collect_delete_families(outputs: &[crate::gr::GrOutput]) -> Vec<Family> {
    outputs
        .iter()
        .filter_map(|o| {
            if let crate::gr::GrOutput::DeleteStaleRoutes(fs) = o {
                Some(fs.as_slice())
            } else {
                None
            }
        })
        .flatten()
        .copied()
        .collect()
}

fn collect_delete_llgr_families(outputs: &[crate::gr::GrOutput]) -> Vec<Family> {
    outputs
        .iter()
        .filter_map(|o| {
            if let crate::gr::GrOutput::DeleteLlgrStaleRoutes(fs) = o {
                Some(fs.as_slice())
            } else {
                None
            }
        })
        .flatten()
        .copied()
        .collect()
}

/// The (stale, LLGR-stale) families of `outputs` that still need a table
/// walk, given the families `finish_session` already removed whole with
/// `Table::drop` (`DisconnectInfo::dropped_families`).
fn stale_families_left_to_walk(
    outputs: &[crate::gr::GrOutput],
    dropped: &[Family],
) -> (Vec<Family>, Vec<Family>) {
    let left = |families: Vec<Family>| -> Vec<Family> {
        families
            .into_iter()
            .filter(|f| !dropped.contains(f))
            .collect()
    };
    (
        left(collect_delete_families(outputs)),
        left(collect_delete_llgr_families(outputs)),
    )
}

/// Removes the stale (`stale`) and LLGR-stale (`llgr_stale`) paths of `addr`
/// that an Established session's non-GR end leaves (RFC 4724 §4.2, RFC 9494
/// §4.2), decrementing `counters` (RFC 4486 §4).
///
/// PERF-004: this is a walk of the peer's paths, so it runs without the
/// PeerContext lock (under the teardown gate instead).
fn drop_stale_left(
    context: &Arc<std::sync::Mutex<PeerContext>>,
    tables: &TableHandle,
    addr: IpAddr,
    stale: &[Family],
    llgr_stale: &[Family],
    counters: &crate::table_manager::PrefixCounters,
) {
    #[cfg(test)]
    assert!(
        context.try_lock().is_ok(),
        "PERF-004: table walk under the PeerContext lock"
    );
    #[cfg(not(test))]
    let _ = context;
    if !stale.is_empty() {
        tables.drop_stale_families(addr, stale, Some(counters));
    }
    if !llgr_stale.is_empty() {
        tables.drop_llgr_stale_families(addr, llgr_stale, Some(counters));
    }
}

/// The table work of a batch of GrState outputs (RFC 4724 §4.2, RFC 8538
/// §4.1, RFC 9494 §4.2): decided under the PeerContext lock by
/// `take_gr_outputs`, done by `run_gr_table_work` after that lock is
/// released (PERF-004). The caller holds the teardown gate, except on
/// End-of-RIB, whose outputs never arm a timer.
#[derive(Default)]
struct GrTableWork {
    /// Every path of the peer in these families goes (`DropFamilies`).
    drop: Vec<Family>,
    /// The GR stale paths go (`DeleteStaleRoutes`).
    stale: Vec<Family>,
    /// The GR stale paths that are not LLGR stale go (`DeleteGrOnlyStale`).
    gr_only_stale: Vec<Family>,
    /// The LLGR stale paths go (`DeleteLlgrStaleRoutes`).
    llgr_stale: Vec<Family>,
    /// The paths become LLGR stale and the NO_LLGR ones go
    /// (`StartLlgrTimers`, `MarkLlgrStale`).
    llgr_mark: Vec<Family>,
}

/// Acts on the timer outputs of GrState (the caller holds the PeerContext
/// lock) and returns the table work of the others. The caller holds the
/// teardown gate, except on End-of-RIB, whose outputs never arm a timer; so
/// an armed timer cannot act before that work is done: its task takes the
/// gate first.
fn take_gr_outputs(
    ctx: &mut PeerContext,
    context: &Arc<std::sync::Mutex<PeerContext>>,
    tables: &TableHandle,
    addr: IpAddr,
    outputs: &[crate::gr::GrOutput],
) -> GrTableWork {
    use crate::gr::GrOutput as O;
    let mut work = GrTableWork::default();
    for output in outputs {
        match output {
            O::StartTimer(dur) => arm_gr_restart_timer(ctx, context, tables, addr, *dur),
            O::StopTimer => ctx.cancel_gr_timer(),
            O::StartLlgrTimers(families) => {
                arm_llgr_timers(ctx, context, tables, addr, families);
                work.llgr_mark.extend(families.iter().map(|(f, _)| *f));
            }
            O::StopLlgrTimers => ctx.cancel_llgr_timers(),
            O::StopLlgrTimer(family) => ctx.cancel_llgr_timer(*family),
            O::StartStaleTimer(dur) => arm_stale_timer(ctx, context, tables, addr, *dur),
            O::StopStaleTimer => ctx.cancel_stale_timer(),
            O::DeleteStaleRoutes(families) => work.stale.extend_from_slice(families),
            O::DeleteGrOnlyStale(families) => work.gr_only_stale.extend_from_slice(families),
            O::DropFamilies(families) => work.drop.extend_from_slice(families),
            O::DeleteLlgrStaleRoutes(families) => work.llgr_stale.extend_from_slice(families),
            O::MarkLlgrStale(families) => work.llgr_mark.extend_from_slice(families),
        }
    }
    // SEC-C02 / RFC 9494 §4.2: an LLGR stale period starts only at a drop
    // or a timer's expiry, while no session of the peer is live.
    debug_assert!(
        work.llgr_mark.is_empty() || ctx.live.is_none(),
        "LLGR stale marking while a session of {addr} is live"
    );
    work
}

/// Does the table `work` for `addr`. `ending` are the Sources of the
/// session that just ended (empty for a timer or End-of-RIB): a GR-only
/// removal leaves their paths (marked stale for this restart), and the LLGR
/// stale marking covers them and the Sources already GR stale, never
/// another Source of the address (SEC-C02). `counters` (the live session's,
/// if any) are decremented for each prefix the peer no longer holds (RFC
/// 4486 §4). Returns the number of paths the GR-only removal took.
///
/// PERF-004: these are walks of the peer's paths, so they run without the
/// PeerContext lock. The caller holds the teardown gate, except on
/// End-of-RIB, whose outputs never arm a timer.
fn run_gr_table_work(
    context: &Arc<std::sync::Mutex<PeerContext>>,
    tables: &TableHandle,
    addr: IpAddr,
    work: &GrTableWork,
    ending: &[Arc<table::Source>],
    counters: Option<&crate::table_manager::PrefixCounters>,
) -> usize {
    #[cfg(test)]
    assert!(
        context.try_lock().is_ok(),
        "PERF-004: table walk under the PeerContext lock"
    );
    #[cfg(not(test))]
    let _ = context;
    // RFC 9494 §4.2: the LLGR stale timer of the family expired during the
    // synchronization and the session reset before it completed.
    if !work.drop.is_empty() {
        tables.drop_families(addr, &work.drop);
    }
    if !work.stale.is_empty() {
        tables.drop_stale_families(addr, &work.stale, counters);
    }
    let removed = if work.gr_only_stale.is_empty() {
        0
    } else {
        tables.drop_gr_only_stale_families(addr, &work.gr_only_stale, ending, counters)
    };
    if !work.llgr_stale.is_empty() {
        tables.drop_llgr_stale_families(addr, &work.llgr_stale, counters);
    }
    // RFC 9494 §4.2: the LLGR families' retained paths become LLGR stale
    // and the NO_LLGR ones go (SEC-C02: scoped to the retained Sources).
    if !work.llgr_mark.is_empty() {
        tables.mark_llgr_stale(addr, &work.llgr_mark, ending);
    }
    removed
}

/// Arms the RFC 8538 §4.1 stale timer with a fresh token. On expiry the
/// task calls `stale_timer_expired`, which feeds `StaleTimerExpired` into
/// the GrState.
fn arm_stale_timer(
    ctx: &mut PeerContext,
    context: &Arc<std::sync::Mutex<PeerContext>>,
    tables: &TableHandle,
    addr: IpAddr,
    dur: Duration,
) {
    let token = ctx.new_timer_token();
    let (timer_tx, timer_rx) = tokio::sync::oneshot::channel::<()>();
    let context_c = Arc::clone(context);
    let tables_c = tables.clone();
    tokio::spawn(async move {
        let run = match tokio::time::timeout(dur, timer_rx).await {
            Err(_) | Ok(Ok(())) => true,
            Ok(Err(_)) => false,
        };
        if run {
            stale_timer_expired(context_c, tables_c, addr, token).await;
        }
    });
    ctx.stale_timer = Some(timer_tx);
    ctx.stale_timer_token = Some(token);
}

/// Arms one LLGR stale timer per family (RFC 9494 §4.2), each with a fresh
/// token. On expiry the task calls `llgr_timer_expired`, which feeds
/// `LlgrTimerExpired` into the GrState and removes the family's LLGR-stale
/// paths.
///
/// Runs under the PeerContext lock; the caller marks the routes LLGR stale
/// and drops the NO_LLGR ones (`TableManager::mark_llgr_stale`) after it
/// releases that lock. A task cannot act before then: it takes the
/// teardown gate first, which the caller holds.
fn arm_llgr_timers(
    ctx: &mut PeerContext,
    context: &Arc<std::sync::Mutex<PeerContext>>,
    tables: &TableHandle,
    addr: IpAddr,
    families: &[(Family, Duration)],
) {
    for &(family, dur) in families {
        let token = ctx.new_timer_token();
        let (timer_tx, timer_rx) = tokio::sync::oneshot::channel::<()>();
        let context_c = Arc::clone(context);
        let tables_c = tables.clone();
        tokio::spawn(async move {
            let run = match tokio::time::timeout(dur, timer_rx).await {
                Err(_) | Ok(Ok(())) => true,
                Ok(Err(_)) => false,
            };
            if run {
                llgr_timer_expired(context_c, tables_c, addr, family, token).await;
            }
        });
        ctx.llgr_family_timers.insert(family, timer_tx);
        ctx.llgr_timer_tokens.insert(family, token);
    }
}

/// Arms the GR restart timer (RFC 4724 §4.2) with a fresh token.
fn arm_gr_restart_timer(
    ctx: &mut PeerContext,
    context: &Arc<std::sync::Mutex<PeerContext>>,
    tables: &TableHandle,
    addr: IpAddr,
    dur: Duration,
) {
    let token = ctx.new_timer_token();
    let (timer_tx, timer_rx) = tokio::sync::oneshot::channel::<()>();
    let context_c = Arc::clone(context);
    let tables_c = tables.clone();
    tokio::spawn(async move {
        let run = match tokio::time::timeout(dur, timer_rx).await {
            Err(_) | Ok(Ok(())) => true,
            Ok(Err(_)) => false,
        };
        if run {
            gr_restart_timer_expired(context_c, tables_c, addr, token).await;
        }
    });
    ctx.gr_restart_timer = Some(timer_tx);
    ctx.gr_restart_token = Some(token);
}

/// Arms the 60-second RTC End-of-RIB timer (RFC 4684 §6) with a fresh token.
fn arm_rtc_eor_timer(
    ctx: &mut PeerContext,
    context: &Arc<std::sync::Mutex<PeerContext>>,
    tables: &TableHandle,
    addr: IpAddr,
    dur: Duration,
) {
    let token = ctx.new_timer_token();
    let (timer_tx, timer_rx) = tokio::sync::oneshot::channel::<()>();
    let context_c = Arc::clone(context);
    let tables_c = tables.clone();
    tokio::spawn(async move {
        // Err(_) = timeout elapsed -> fire; Ok(Err(_)) = sender dropped -> cancel.
        let fired = match tokio::time::timeout(dur, timer_rx).await {
            Err(_) | Ok(Ok(())) => true,
            Ok(Err(_)) => false,
        };
        if fired {
            rtc_eor_timer_expired(context_c, tables_c, addr, token).await;
        }
    });
    ctx.rtc_eor_timer = Some(timer_tx);
    ctx.rtc_eor_token = Some(token);
}

/// The peer's teardown gate (see `PeerContext::teardown_gate`).
fn teardown_gate(context: &Arc<std::sync::Mutex<PeerContext>>) -> Arc<tokio::sync::Mutex<()>> {
    Arc::clone(&context.lock().unwrap().teardown_gate)
}

/// A gate wait longer than this is logged (PERF-C01).
const GATE_WAIT_LOG_THRESHOLD: Duration = Duration::from_secs(1);

/// A held teardown gate (`lock_teardown_gate`).
///
/// PERF-C05: a gate holder never takes the global lock, and nothing that
/// holds the global lock waits for a gate (DeletePeer, DisablePeer, a
/// reload and StopBgp purge after releasing it). Test builds track the
/// tasks that hold a gate, and `assert_no_teardown_gate_held` checks the
/// first rule where session and timer code takes the global lock.
struct TeardownGateGuard<'a> {
    _guard: tokio::sync::MutexGuard<'a, ()>,
    #[cfg(test)]
    task: Option<tokio::task::Id>,
}

/// The tasks that hold a teardown gate (test builds; PERF-C05).
#[cfg(test)]
static TEARDOWN_GATE_HOLDERS: std::sync::Mutex<Vec<tokio::task::Id>> =
    std::sync::Mutex::new(Vec::new());

#[cfg(test)]
impl Drop for TeardownGateGuard<'_> {
    fn drop(&mut self) {
        if let Some(task) = self.task {
            let mut holders = TEARDOWN_GATE_HOLDERS
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some(i) = holders.iter().position(|t| *t == task) {
                holders.swap_remove(i);
            }
        }
    }
}

/// PERF-C05: panics when the current task holds a teardown gate; called
/// where session and timer code takes the global lock (`site`). Only a
/// spawned task is tracked: a test's own future has no task id.
#[cfg(test)]
fn assert_no_teardown_gate_held(site: &str) {
    let held = tokio::task::try_id().is_some_and(|task| {
        TEARDOWN_GATE_HOLDERS
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains(&task)
    });
    assert!(
        !held,
        "PERF-C05: {site} takes the global lock under a teardown gate"
    );
}

#[cfg(not(test))]
fn assert_no_teardown_gate_held(_site: &str) {}

/// Takes the teardown `gate` of peer `addr` for `what` (a session's
/// establishment or end, a GR timer, a purge). PERF-C01: the wait is
/// bounded by the table walks of this peer's earlier teardown, timers,
/// purge or other role's establishment queued before it, which are
/// O(family size) each; one longer than `GATE_WAIT_LOG_THRESHOLD` is
/// logged at info, so that it can be told apart from a slow peer. The
/// caller holds no global lock (PERF-C05).
async fn lock_teardown_gate<'a>(
    gate: &'a tokio::sync::Mutex<()>,
    addr: IpAddr,
    what: &str,
) -> TeardownGateGuard<'a> {
    let started = std::time::Instant::now();
    let guard = gate.lock().await;
    let waited = started.elapsed();
    if waited > GATE_WAIT_LOG_THRESHOLD {
        log::info!(
            "peer {addr}: {what} waited {:.1}s for the peer's teardown gate (route removal of an earlier session end, GR timer, purge or establishment of this peer)",
            waited.as_secs_f64()
        );
    }
    #[cfg(test)]
    let task = tokio::task::try_id();
    #[cfg(test)]
    if let Some(task) = task {
        TEARDOWN_GATE_HOLDERS
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(task);
    }
    TeardownGateGuard {
        _guard: guard,
        #[cfg(test)]
        task,
    }
}

/// SEC-C04 / SEC-C02 (RFC 4724 §4.2, RFC 9494 §4.2): DisablePeer and
/// DeletePeer end the peer's GR / LLGR helper state at once, under the
/// teardown gate: every GR timer stops, the stale and LLGR stale routes go,
/// and no LLGR stale period starts for a peer that is not coming back
/// (firing the restart timer, as `force_down` does, would start one). A
/// live session's own routes are left to its end, which follows.
///
/// Lock order: the caller holds no lock (PERF-C05: not the global lock
/// either, so that the gate wait and the walks, O(family size) each, do
/// not stall every other peer).
async fn purge_helper_state(
    context: &Arc<std::sync::Mutex<PeerContext>>,
    tables: &TableHandle,
    addr: IpAddr,
) {
    let gate = teardown_gate(context);
    let _gate = lock_teardown_gate(&gate, addr, "purge").await;
    let (work, counters) = {
        let mut ctx = context.lock().unwrap();
        let restarting = ctx.gr_state.is_peer_restarting();
        let outputs = ctx
            .gr_state
            .process(crate::gr::GrInput::SessionEndedWithoutGr);
        // Every GR timer, whatever the state said: a task that already
        // timed out finds its token gone and does nothing.
        ctx.cancel_gr_timer();
        ctx.cancel_stale_timer();
        ctx.cancel_llgr_timers();
        // RFC 4684 §6: as when the restart ends for good
        // (`gr_restart_timer_expired`); a live session's RTC state is its
        // own.
        if restarting && ctx.live.is_none() {
            ctx.rtc_state.process(crate::rtc::RtcInput::SessionDropped);
            ctx.cancel_rtc_timer();
        }
        let work = take_gr_outputs(&mut ctx, context, tables, addr, &outputs);
        (work, ctx.live_counters())
    };
    run_gr_table_work(context, tables, addr, &work, &[], counters.as_ref());
    if !work.stale.is_empty() || !work.llgr_stale.is_empty() {
        log::info!(
            "peer {addr}: disabled or deleted while restarting: deleted its stale routes in {:?} and LLGR stale routes in {:?}, stopped its GR timers (RFC 4724 §4.2, RFC 9494 §4.2)",
            work.stale,
            work.llgr_stale
        );
    }
}

/// SEC-C02: a dynamic neighbor kept for its graceful restart
/// (`PeerSession::after_disconnect`) is removed once a timer ended its
/// helper state without the peer coming back. Takes the global lock, so it
/// runs after the timer released the teardown gate.
async fn reap_kept_dynamic_peer(context: &Arc<std::sync::Mutex<PeerContext>>, addr: IpAddr) {
    assert_no_teardown_gate_held("reap_kept_dynamic_peer");
    let global = {
        let ctx = context.lock().unwrap();
        if ctx.helper_pending() {
            return;
        }
        match ctx.reap_global.as_ref().and_then(std::sync::Weak::upgrade) {
            Some(global) => global,
            None => return,
        }
    };
    if global
        .write()
        .await
        .remove_dynamic_peer_if_idle(addr, context)
    {
        log::info!("peer {addr}: dynamic neighbor removed: its graceful restart ended");
    }
}

async fn gr_restart_timer_expired(
    context: Arc<std::sync::Mutex<PeerContext>>,
    tables: TableHandle,
    addr: IpAddr,
    token: u64,
) {
    // SEC-013: under the gate, then ctx, the task acts only while its token
    // is still the armed one. An establishment (region 1) or a later drop
    // replaced it, so a task that timed out just before cannot act on the
    // live session.
    let gate = teardown_gate(&context);
    let gate_guard = lock_teardown_gate(&gate, addr, "GR restart timer").await;
    let (work, counters) = {
        let mut ctx = context.lock().unwrap();
        // SEC-C07: a retired context's timers do nothing.
        if ctx.retired || ctx.gr_restart_token != Some(token) {
            return;
        }
        ctx.gr_restart_token = None;
        ctx.gr_restart_timer = None;
        let outputs = ctx.gr_state.process(crate::gr::GrInput::TimerExpired);
        // RFC 4684 §6 (rtc.rs: SessionDropped on a complete drop): GR timed
        // out and no LLGR stale period follows, so the peer never came
        // back; reset its RTC state, unless a session is live: that state
        // is then its own. With LLGR, the RTC state is reset when the last
        // LLGR stale timer runs out.
        if ctx.live.is_none() && !outputs.is_empty() && !ctx.gr_state.is_peer_restarting() {
            ctx.rtc_state.process(crate::rtc::RtcInput::SessionDropped);
            ctx.cancel_rtc_timer();
        }
        let work = take_gr_outputs(&mut ctx, &context, &tables, addr, &outputs);
        (work, ctx.live_counters())
    };
    // RFC 4724 §4.2: the Restart Time ran out, so the stale routes go, or
    // enter the LLGR stale period (RFC 9494 §4.2); only those (RFC-006: not
    // `Table::drop`), so a path of the address that is not stale is never
    // taken with them.
    run_gr_table_work(&context, &tables, addr, &work, &[], counters.as_ref());
    drop(gate_guard);
    reap_kept_dynamic_peer(&context, addr).await;
}

/// The RFC 8538 §4.1 stale timer of `addr` fired: the routes still stale
/// go, also while the peer restarts again under the N-bit (§9: repeated
/// restarts cannot keep them for ever).
async fn stale_timer_expired(
    context: Arc<std::sync::Mutex<PeerContext>>,
    tables: TableHandle,
    addr: IpAddr,
    token: u64,
) {
    // SEC-013: as `gr_restart_timer_expired`.
    let gate = teardown_gate(&context);
    let gate_guard = lock_teardown_gate(&gate, addr, "stale timer").await;
    let (work, counters) = {
        let mut ctx = context.lock().unwrap();
        if ctx.retired || ctx.stale_timer_token != Some(token) {
            return;
        }
        ctx.stale_timer_token = None;
        ctx.stale_timer = None;
        let outputs = ctx.gr_state.process(crate::gr::GrInput::StaleTimerExpired);
        // As `gr_restart_timer_expired`: the restart ended for good.
        if ctx.live.is_none() && !outputs.is_empty() && !ctx.gr_state.is_peer_restarting() {
            ctx.rtc_state.process(crate::rtc::RtcInput::SessionDropped);
            ctx.cancel_rtc_timer();
        }
        let work = take_gr_outputs(&mut ctx, &context, &tables, addr, &outputs);
        (work, ctx.live_counters())
    };
    let removed = run_gr_table_work(&context, &tables, addr, &work, &[], counters.as_ref());
    let families: Vec<Family> = work
        .gr_only_stale
        .iter()
        .chain(&work.stale)
        .copied()
        .collect();
    if !families.is_empty() {
        log::info!(
            "peer {addr}: stale timer expired (RFC 8538 §4.1): deleted the routes still stale in {families:?} ({removed} after the re-establishment)"
        );
    }
    drop(gate_guard);
    reap_kept_dynamic_peer(&context, addr).await;
}

async fn llgr_timer_expired(
    context: Arc<std::sync::Mutex<PeerContext>>,
    tables: TableHandle,
    addr: IpAddr,
    family: Family,
    token: u64,
) {
    // SEC-013: as `gr_restart_timer_expired`, per family.
    let gate = teardown_gate(&context);
    let gate_guard = lock_teardown_gate(&gate, addr, "LLGR stale timer").await;
    let (work, counters) = {
        let mut ctx = context.lock().unwrap();
        if ctx.retired || ctx.llgr_timer_tokens.get(&family) != Some(&token) {
            return;
        }
        ctx.llgr_timer_tokens.remove(&family);
        ctx.llgr_family_timers.remove(&family);
        let outputs = ctx
            .gr_state
            .process(crate::gr::GrInput::LlgrTimerExpired(family));
        // RFC 9494 §4.2 / RFC 4684 §6 (rtc.rs: SessionDropped on a complete
        // drop): the last LLGR stale period ran out and the peer never came
        // back, so its RTC state is reset, as when GR times out without
        // LLGR. Not while a session is live: that state is its own.
        if !outputs.is_empty() && !ctx.gr_state.is_peer_restarting() && ctx.live.is_none() {
            ctx.rtc_state.process(crate::rtc::RtcInput::SessionDropped);
            ctx.cancel_rtc_timer();
        }
        let work = take_gr_outputs(&mut ctx, &context, &tables, addr, &outputs);
        (work, ctx.live_counters())
    };
    // RFC 9494 §4.2: the LLGR stale routes go. When the peer re-established
    // and is still synchronizing, those it has not refreshed yet go, and
    // the live session's counters follow.
    run_gr_table_work(&context, &tables, addr, &work, &[], counters.as_ref());
    drop(gate_guard);
    reap_kept_dynamic_peer(&context, addr).await;
}

async fn rtc_eor_timer_expired(
    context: Arc<std::sync::Mutex<PeerContext>>,
    tables: TableHandle,
    addr: IpAddr,
    token: u64,
) {
    // SEC-013: as `gr_restart_timer_expired`.
    let gate = teardown_gate(&context);
    let _gate = lock_teardown_gate(&gate, addr, "RTC End-of-RIB timer").await;
    let outputs = {
        let mut ctx = context.lock().unwrap();
        if ctx.retired || ctx.rtc_eor_token != Some(token) {
            return;
        }
        ctx.rtc_eor_token = None;
        ctx.rtc_eor_timer = None;
        ctx.rtc_state.process(crate::rtc::RtcInput::TimerExpired)
    };
    for output in outputs {
        if let crate::rtc::RtcOutput::ExportFamilies(families) = output {
            tables.trigger_rtc_export(addr, families);
        }
    }
}

/// Side effects from `apply_outputs` that require mutating global peer state.
/// Returned by `apply_outputs` and processed by `process_effects` so that
/// `apply_outputs` itself has no async global dependency and is unit-testable.
enum GlobalEffect {
    /// Cancel the active-connect retry loop for this peer.
    StopActiveConnect,
    /// Peer reconnected while GR was active; drive GrState::SessionEstablished.
    GrSessionEstablished { negotiated_gr: Option<NegotiatedGr> },
    /// EOR received for a family while GR deferral timer is running.
    GrEorReceived { family: Family },
    /// RTC and VPN families were negotiated; start the 60-second EOR timer.
    RtcSessionEstablished { duration: Duration },
}

/// Sleep future for a session timer armed with `secs` seconds. Zero means the
/// timer is disabled (RFC 4271 §4.4 hold time 0), so the future never fires.
fn timer_sleep(secs: u64) -> tokio::time::Sleep {
    if secs == 0 {
        tokio::time::sleep(Duration::new(u64::MAX, 0))
    } else {
        tokio::time::sleep(Duration::from_secs(secs))
    }
}

/// Returns the families whose routes must be dropped immediately on disconnect.
///
/// GR families are preserved (routes are kept GR-stale until the restart timer
/// fires or EOR is received).  LLGR families are also preserved (routes are kept
/// LLGR-stale until the per-family timer fires).  Every other session family is
/// dropped right away.
fn families_to_drop_on_disconnect<'a>(
    session_families: impl Iterator<Item = &'a Family>,
    negotiated_gr: Option<&NegotiatedGr>,
    negotiated_llgr: Option<&NegotiatedLlgr>,
) -> Vec<Family> {
    let gr_families: FnvHashSet<Family> = negotiated_gr
        .map(|g| g.families.iter().copied().collect())
        .unwrap_or_default();
    let llgr_families: FnvHashSet<Family> = negotiated_llgr
        .map(|l| l.families.iter().map(|(f, _)| *f).collect())
        .unwrap_or_default();
    session_families
        .filter(|f| !gr_families.contains(f) && !llgr_families.contains(f))
        .copied()
        .collect()
}

/// Shared resources passed to `PeerSession::new()`.
///
/// Bundles the peer-level objects that come from `Peer` and `Global` so that
/// the session constructor does not need a long argument list.  Constructed as
/// a struct literal in `accept_connection` where all fields are already at hand.
struct PeerResources {
    local_asn: u32,
    local_cap: Vec<packet::Capability>,
    /// See `PeerSession::is_restarting`.
    is_restarting: bool,
    role: PeerRole,
    /// Per-family prefix limits from `PeerConfig`; used to initialise
    /// `PeerSession::prefix_counters` inside `new()`.
    prefix_limits: FnvHashMap<Family, u32>,
    state: Arc<PeerState>,
    counter_tx: Arc<MessageCounter>,
    counter_rx: Arc<MessageCounter>,
    tables: TableHandle,
    context: Arc<std::sync::Mutex<PeerContext>>,
    /// Local router-id used for RR ORIGINATOR_ID loop detection.
    local_router_id: Ipv4Addr,
    /// RFC 4456 cluster-id for outbound RR attribute manipulation.
    /// None for eBGP/RS-client sessions where RR logic does not apply.
    cluster_id: Option<Ipv4Addr>,
    local_cluster_ids: Arc<ArcSwap<FnvHashSet<Ipv4Addr>>>,
    /// Confederation Identifier for AS_PATH loop detection (0 = not configured).
    confederation_id: u32,
    /// See `PeerSession::stale_routes_time`.
    stale_routes_time: Duration,
}

type CloseRxFuture = futures::future::OptionFuture<
    futures::future::Fuse<tokio::sync::oneshot::Receiver<CloseReason>>,
>;

enum Step {
    Continue,
    Terminate {
        reason: crate::fsm::SessionDownReason,
        notification: Option<bgp::Message>,
    },
}

/// Converts a looped announcement into a withdraw of the same NLRIs,
/// keeping each entry's Add-Path path ID.
fn reach_as_withdraw(reach: bgp::ReachNlri) -> packet::UnreachNlri {
    packet::UnreachNlri {
        family: reach.family,
        entries: reach.entries,
    }
}

/// I/O driver for one TCP connection (one BGP session).
///
/// Lifetime: a single BGP session — from `accept_connection` until the TCP
/// connection closes or a CEASE is received.  Runs as an independent tokio
/// task (`PeerSession::run`) and holds no reference back to the global `RwLock`
/// during normal operation; it accesses shared state only through
/// `Arc<PeerState>` (atomics), `Arc<MessageCounter>`, and
/// `Arc<Mutex<ConnArbiter>>`.
struct PeerSession {
    remote_addr: IpAddr,

    export_ctx: PeerExportContext,

    state: Arc<PeerState>,

    counter_tx: Arc<MessageCounter>,
    counter_rx: Arc<MessageCounter>,

    local_cap: Vec<packet::Capability>,
    /// True if the local router is the restarting speaker at session creation
    /// time (i.e., Global::selection_deferral was Some when the session was
    /// constructed).  Used to set the R-bit in the GR capability of the OPEN.
    is_restarting: bool,

    conn_arbiter: Arc<std::sync::Mutex<ConnArbiter>>,
    role: crate::fsm::Role,
    /// Receives a shutdown signal from an external source (collision winner or admin operation).
    close_rx: Option<tokio::sync::oneshot::Receiver<CloseReason>>,

    stream: Option<TcpStream>,
    source: FnvHashMap<Family, Arc<table::Source>>,
    peer_event_rx: Option<UnboundedReceiverStream<ToPeerEvent>>,
    tables: TableHandle,
    export_map: ExportMap,
    /// Per-family prefix counters: (max_prefixes, current_count).
    /// Created from PeerConfig::prefix_limits at session construction and
    /// seeded at establishment (`seed_prefix_counters`) with the peer's
    /// prefixes still in the RIB (GR / LLGR stale paths of an earlier
    /// session). Counts the distinct prefixes of this peer in the RIB: stale
    /// ones until they are removed, then this session's.
    prefix_counters: crate::table_manager::PrefixCounters,
    /// GR negotiation result from the most recent OPEN exchange.
    negotiated_gr: Option<NegotiatedGr>,
    /// LLGR negotiation result from the most recent OPEN exchange.
    negotiated_llgr: Option<NegotiatedLlgr>,
    /// RFC 8538 §2: both sides advertised the N-bit in their GR capability.
    /// Recorded whenever both sent one, also when they have no GR family in
    /// common (RFC-012), so that an LLGR-only peer is covered too.
    n_bit: bool,
    /// RFC 4724 §4.1: the peer set the Restart State (R) bit in its GR
    /// capability, so it is restarting itself. Our Selection Deferral does
    /// not wait for its End-of-RIB.
    peer_restart_state: bool,
    /// The peer's LLGR capability in its OPEN as `(family, F bit)`; empty
    /// when it sent none, or no GR capability (RFC 9494 §4.5). Decides which
    /// LLGR stale routes survive the re-establishment (RFC 9494 §4.2).
    peer_llgr_families: Vec<(Family, bool)>,
    /// The RFC 8538 §4.1 stale timer of this peer (neighbor
    /// `stale-routes-time`).
    stale_routes_time: Duration,
    /// The hold time negotiated at Established, in seconds (0: none, or
    /// not Established). Bounds the final NOTIFICATION write.
    negotiated_holdtime: u64,
    /// Set when this session reached Established; carried into
    /// `DisconnectInfo::established`.
    established: bool,
    /// The peer generation this session got when it reached Established
    /// (`enter_live_session`); compared with `PeerContext::live` at its
    /// teardown (RFC-006).
    generation: Option<u64>,
    /// Cached effective send-max per family, populated from SessionEstablished.
    /// Avoids locking conn_arbiter on every handle_prefix_update call.
    effective_max: FnvHashMap<Family, usize>,
    /// Shared cross-session state for this peer; cloned from `Peer::context`
    /// so that `PeerSession::run` can operate on `PeerContext` without taking
    /// the global write lock.
    context: Arc<std::sync::Mutex<PeerContext>>,

    /// Local router-id for RR ORIGINATOR_ID loop detection (RFC 4456 §8).
    local_router_id: Ipv4Addr,
    /// Cluster ID for outbound reflection to this peer.
    cluster_id: Option<Ipv4Addr>,
    /// Actual local RR clusters for inbound loop detection. Empty on a plain
    /// iBGP speaker; independent of the sending peer's client/non-client role.
    local_cluster_ids: Arc<ArcSwap<FnvHashSet<Ipv4Addr>>>,

    // --- session I/O state ---
    ctrl_msgs: Vec<bgp::Message>,
    codec: bgp::PeerCodec,
    keepalive_futures: FuturesUnordered<tokio::time::Sleep>,
    holdtime_futures: FuturesUnordered<tokio::time::Sleep>,
    pending: FnvHashMap<Family, crate::peer_tx::PendingTx>,
    txbuf_size: usize,
}

impl PeerSession {
    fn new(
        stream: TcpStream,
        remote_addr: IpAddr,
        role: crate::fsm::Role,
        close_rx: Option<tokio::sync::oneshot::Receiver<CloseReason>>,
        res: PeerResources,
    ) -> Option<Self> {
        let local_sockaddr = stream.local_addr().ok()?;
        let local_addr = local_sockaddr.ip();
        let link_addr = find_link_local(&local_sockaddr);

        let mut txbuf_size = 1usize << 16;
        if let Ok(r) =
            nix::sys::socket::getsockopt(&stream.as_fd(), nix::sys::socket::sockopt::SndBuf)
        {
            txbuf_size = std::cmp::min(txbuf_size, r / 2);
        }

        let export_ctx = PeerExportContext {
            role: res.role,
            local_asn: res.local_asn,
            local_addr,
            link_addr,
            confederation_id: res.confederation_id,
        };
        let codec = export_ctx.build_codec();

        let prefix_counters = res
            .prefix_limits
            .iter()
            .map(|(family, max)| {
                (
                    *family,
                    (*max, Arc::new(std::sync::atomic::AtomicU64::new(0))),
                )
            })
            .collect();

        let conn_arbiter = Arc::clone(&res.context.lock().unwrap().conn_arbiter);

        Some(PeerSession {
            remote_addr,
            export_ctx,
            state: res.state,
            counter_tx: res.counter_tx,
            counter_rx: res.counter_rx,
            local_cap: res.local_cap,
            is_restarting: res.is_restarting,
            conn_arbiter,
            role,
            close_rx,
            stream: Some(stream),
            source: FnvHashMap::default(),
            peer_event_rx: None,
            tables: res.tables,
            export_map: ExportMap::default(),
            prefix_counters,
            negotiated_gr: None,
            negotiated_llgr: None,
            n_bit: false,
            peer_restart_state: false,
            peer_llgr_families: Vec::new(),
            stale_routes_time: res.stale_routes_time,
            negotiated_holdtime: 0,
            established: false,
            generation: None,
            effective_max: FnvHashMap::default(),
            context: res.context,
            local_router_id: res.local_router_id,
            cluster_id: res.cluster_id,
            local_cluster_ids: res.local_cluster_ids,
            ctrl_msgs: Vec::new(),
            codec,
            keepalive_futures: vec![tokio::time::sleep(Duration::new(u64::MAX, 0))]
                .into_iter()
                .collect(),
            holdtime_futures: vec![tokio::time::sleep(Duration::new(u64::MAX, 0))]
                .into_iter()
                .collect(),
            pending: FnvHashMap::default(),
            txbuf_size,
        })
    }

    /// Construct a minimal PeerSession for unit tests that do not need a real
    /// TCP connection.  `stream` is set to `None`; all I/O fields are inert.
    #[cfg(test)]
    fn new_for_test(
        remote_addr: IpAddr,
        context: Arc<std::sync::Mutex<PeerContext>>,
        tables: TableHandle,
    ) -> Self {
        use std::net::Ipv4Addr;

        let local_asn = 65001u32;
        let local_router_id = u32::from(Ipv4Addr::new(1, 0, 0, 1));
        let fsm = crate::fsm::PeerFsm::new(
            local_router_id,
            local_asn,
            vec![],
            90,
            0,
            FnvHashMap::default(),
        );
        let conn_arbiter = Arc::new(std::sync::Mutex::new(ConnArbiter::new(fsm)));
        context.lock().unwrap().conn_arbiter = Arc::clone(&conn_arbiter);

        let codec = bgp::PeerCodec::new();

        PeerSession {
            remote_addr,
            export_ctx: PeerExportContext {
                role: PeerRole::Ebgp,
                local_asn,
                local_addr: IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
                link_addr: None,
                confederation_id: 0,
            },
            state: Arc::new(PeerState {
                fsm: AtomicU8::new(0),
                peer_up_at: AtomicU64::new(0),
                peer_down_at: AtomicU64::new(0),
                remote_asn: AtomicU32::new(0),
                remote_id: AtomicU32::new(0),
                remote_holdtime: AtomicU16::new(0),
                remote_cap: ArcSwapOption::empty(),
                negotiated_families: ArcSwapOption::empty(),
                session_addrs: ArcSwapOption::empty(),
                export_policy: ArcSwapOption::empty(),
                admin_down: AtomicBool::new(false),
            }),
            counter_tx: Default::default(),
            counter_rx: Default::default(),
            local_cap: vec![],
            is_restarting: false,
            conn_arbiter,
            role: crate::fsm::Role::Passive,
            close_rx: None,
            stream: None,
            source: FnvHashMap::default(),
            peer_event_rx: None,
            tables,
            export_map: ExportMap::default(),
            prefix_counters: FnvHashMap::default(),
            negotiated_gr: None,
            negotiated_llgr: None,
            n_bit: false,
            peer_restart_state: false,
            peer_llgr_families: Vec::new(),
            stale_routes_time: DEFAULT_STALE_ROUTES_TIME,
            negotiated_holdtime: 0,
            established: false,
            generation: None,
            effective_max: FnvHashMap::default(),
            context,
            local_router_id: Ipv4Addr::new(1, 0, 0, 1),
            cluster_id: None,
            local_cluster_ids: Arc::new(ArcSwap::from_pointee(FnvHashSet::default())),
            ctrl_msgs: Vec::new(),
            codec,
            keepalive_futures: vec![tokio::time::sleep(Duration::new(u64::MAX, 0))]
                .into_iter()
                .collect(),
            holdtime_futures: vec![tokio::time::sleep(Duration::new(u64::MAX, 0))]
                .into_iter()
                .collect(),
            pending: FnvHashMap::default(),
            txbuf_size: 1 << 16,
        }
    }

    /// Return the effective send-max for `family`, using the cached value from
    /// the most recent SessionEstablished output.  Returns 1 for families where
    /// Add-Path TX was not negotiated.
    fn effective_max(&self, family: Family) -> usize {
        self.effective_max.get(&family).copied().unwrap_or(1)
    }

    /// RFC 8538 §2: the session negotiated the N-bit (`n_bit`, or the GR
    /// negotiation result a test set directly).
    fn session_n_bit(&self) -> bool {
        self.n_bit
            || self
                .negotiated_gr
                .as_ref()
                .is_some_and(|gr| gr.notification_enabled)
    }

    /// RFC 8538 §2: both GR capabilities carry the N-bit, whatever their
    /// families (RFC-012: also when none is in common).
    fn negotiate_n_bit(&self, remote_capabilities: &[packet::Capability]) -> bool {
        let flags = |caps: &[packet::Capability]| {
            caps.iter().find_map(|c| match c {
                packet::Capability::GracefulRestart { flags, .. } => Some(*flags),
                _ => None,
            })
        };
        matches!(
            (flags(&self.local_cap), flags(remote_capabilities)),
            (Some(local), Some(peer)) if local & 0x4 != 0 && peer & 0x4 != 0
        )
    }

    /// RFC 4724 §3: the Restart State (R) bit, 0x8 of the flags of the
    /// peer's GR capability: the peer is restarting itself. Read whatever
    /// the GR families (RFC 4724 §4.1 excludes such a peer from our
    /// Selection Deferral).
    fn negotiate_restart_state(remote_capabilities: &[packet::Capability]) -> bool {
        remote_capabilities.iter().find_map(|c| match c {
            packet::Capability::GracefulRestart { flags, .. } => Some(flags & 0x8 != 0),
            _ => None,
        }) == Some(true)
    }

    /// The peer's LLGR capability as `(family, F bit)` (RFC 9494 §3), or
    /// nothing when it sent no GR capability with it (§4.5: ignored then).
    fn peer_llgr_families(remote_capabilities: &[packet::Capability]) -> Vec<(Family, bool)> {
        let has_gr = remote_capabilities
            .iter()
            .any(|c| matches!(c, packet::Capability::GracefulRestart { .. }));
        if !has_gr {
            return Vec::new();
        }
        remote_capabilities
            .iter()
            .find_map(|c| match c {
                packet::Capability::LongLivedGracefulRestart(v) => Some(
                    v.iter()
                        .map(|(f, flags, _)| (*f, flags & 0x80 != 0))
                        .collect(),
                ),
                _ => None,
            })
            .unwrap_or_default()
    }

    /// Compute the intersection of local and remote GR families.
    /// Returns None if local_cap has no GR capability, the peer sent none,
    /// or if no families overlap.
    fn negotiate_gr(&self, remote_capabilities: &[packet::Capability]) -> Option<NegotiatedGr> {
        let (local_flags, local_families): (u8, Vec<Family>) =
            self.local_cap.iter().find_map(|c| match c {
                packet::Capability::GracefulRestart {
                    flags, families, ..
                } => Some((*flags, families.iter().map(|(f, _)| *f).collect())),
                _ => None,
            })?;

        let (peer_flags, peer_restart_time, peer_families) =
            remote_capabilities.iter().find_map(|c| match c {
                packet::Capability::GracefulRestart {
                    flags,
                    restart_time,
                    families,
                } => Some((*flags, *restart_time, families.as_slice())),
                _ => None,
            })?;

        let negotiated: Vec<Family> = local_families
            .into_iter()
            .filter(|f| peer_families.iter().any(|(pf, _)| pf == f))
            .collect();

        if negotiated.is_empty() {
            return None;
        }

        // N-bit (0x4): both sides must advertise it for RFC 8538 behavior.
        let notification_enabled = (local_flags & 0x4 != 0) && (peer_flags & 0x4 != 0);

        Some(NegotiatedGr {
            families: negotiated,
            restart_time: std::time::Duration::from_secs(peer_restart_time as u64),
            notification_enabled,
        })
    }

    /// Negotiate LLGR (RFC 9494) using local and remote LongLivedGracefulRestart capabilities.
    ///
    /// Returns Some when both sides advertise the capability with at least one family in common
    /// and the negotiated stale time is non-zero, and the peer also sent a GR capability.
    ///
    /// Per RFC 9494 s3, the stale time comes from the peer's capability (how long they want us
    /// to preserve their stale routes).  When the peer sends 0 for a family, LLGR MUST NOT be
    /// activated for that family; we fall back to our locally configured time so that a peer
    /// that omits the field (effectively sending 0) does not silently disable LLGR helper mode.
    fn negotiate_llgr(&self, remote_capabilities: &[packet::Capability]) -> Option<NegotiatedLlgr> {
        // RFC 9494 §4.5: an LLGR capability received without a GR
        // capability MUST be ignored.
        if !remote_capabilities
            .iter()
            .any(|c| matches!(c, packet::Capability::GracefulRestart { .. }))
        {
            return None;
        }
        let local_families: Vec<(Family, u32)> = self.local_cap.iter().find_map(|c| match c {
            packet::Capability::LongLivedGracefulRestart(v) => {
                Some(v.iter().map(|(f, _, t)| (*f, *t)).collect())
            }
            _ => None,
        })?;

        let peer_families: &[(Family, u8, u32)] =
            remote_capabilities.iter().find_map(|c| match c {
                packet::Capability::LongLivedGracefulRestart(v) => Some(v.as_slice()),
                _ => None,
            })?;

        let families: Vec<(Family, std::time::Duration)> = local_families
            .iter()
            .filter_map(|(local_f, local_time)| {
                let (f, _, peer_time) = peer_families.iter().find(|(pf, _, _)| pf == local_f)?;
                let stale_secs = if *peer_time > 0 {
                    *peer_time
                } else {
                    *local_time
                };
                if stale_secs == 0 {
                    return None;
                }
                Some((*f, std::time::Duration::from_secs(stale_secs as u64)))
            })
            .collect();

        if families.is_empty() {
            return None;
        }
        Some(NegotiatedLlgr { families })
    }

    /// Sets up the Established session (Sources, export state, event
    /// channel, initial dump) and returns its BMP Peer Up, which region 1
    /// sends (RFC-C10: not for a session of a deleted peer).
    async fn on_established(
        &mut self,
        local_sockaddr: SocketAddr,
        remote_sockaddr: SocketAddr,
    ) -> PeerUpData {
        let uptime = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        self.state.peer_up_at.store(uptime, Ordering::Relaxed);
        let remote_asn = self.state.remote_asn.load(Ordering::Relaxed);
        let router_id = Ipv4Addr::from(self.state.remote_id.load(Ordering::Relaxed));

        // Collect families up front so we don't borrow self.codec across .await.
        let families: Vec<Family> = self.codec.families_iter().collect();

        // Create one Source per negotiated family so GR can stale individual families.
        for family in &families {
            self.source.insert(
                *family,
                Arc::new(table::Source::new(
                    self.remote_addr,
                    self.export_ctx.local_addr,
                    remote_asn,
                    self.export_ctx.local_asn,
                    router_id,
                    self.export_ctx.role,
                )),
            );
        }

        let mut addpath = FnvHashSet::default();
        for family in &families {
            if let Some(s) = self.codec.family_state(*family) {
                if s.addpath_rx {
                    addpath.insert(*family);
                }
                self.pending
                    .insert(*family, crate::peer_tx::PendingTx::new(s.addpath_tx));
            }
        }

        // Pre-compute effective_max per family to avoid borrowing self inside
        // the register_peer closure (which also borrows self.pending, etc.).
        let family_effective_max: FnvHashMap<Family, usize> = families
            .iter()
            .map(|f| (*f, self.effective_max(*f)))
            .collect();
        // Rebuild ExportMap with Add-Path families pre-configured.  effective_max
        // is fixed for the session lifetime; constructing once here is cleaner
        // than upgrading lazily inside process_nlri_change.
        self.export_map = ExportMap::new(
            family_effective_max
                .iter()
                .filter_map(|(f, max)| (*max > 1).then_some(*f)),
        );
        let export_policy = self
            .state
            .export_policy
            .load_full()
            .or_else(|| self.tables.export_policy.load_full());
        let (rtc_awaiting_eor, rtc_active) = if self.codec.has_family(Family::RTC) {
            let ctx = self.context.lock().unwrap();
            (ctx.rtc_state.is_awaiting_eor(), ctx.rtc_state.is_active())
        } else {
            (false, false)
        };
        // RtcState can only be Active at on_established time when the peer is
        // reconnecting under GR: a normal session drop sends SessionDropped which
        // resets the state to Inactive, so Active survives only when GrHelperStarted
        // was sent instead (RFC 4684 §6 -- stale RTC routes gate the initial dump).
        // An empty filter (paths=[]) would block all VPN routes, so we only build
        // when Active.  RtcFilter::from_paths detects GR reconnect by the presence
        // of stale paths and uses only those, excluding any fresh paths the peer
        // may have sent before the new RTC EOR.
        let rtc_filter = if rtc_active {
            let paths = self.tables.collect_rtc_paths(self.remote_addr);
            Some(crate::rtc::RtcFilter::from_paths(&paths))
        } else {
            None
        };
        let peer_event_rx = self
            .tables
            .register_peer(self.remote_addr, addpath, |rtable| {
                // Under the shard lock (lock order: see `TableManager::rpki`).
                let rpki = export_policy
                    .as_deref()
                    .filter(|p| p.needs_rpki)
                    .map(|_| self.tables.rpki.read().unwrap());
                for f in &families {
                    if rtc_awaiting_eor && crate::rtc::is_vpn_family(*f) {
                        continue;
                    }
                    let effective_max = family_effective_max.get(f).copied().unwrap_or(1);
                    let addpath_tx = self.pending.get(f).map(|p| p.addpath_tx()).unwrap_or(false);
                    let mut sink = crate::event::export::GroupedSink::new(addpath_tx);
                    // RFC 4684 §6: only VPN routes are subject to the RT
                    // filter, and each path is checked by its own RTs.
                    let family_rtc_filter = rtc_filter
                        .as_ref()
                        .filter(|_| crate::rtc::is_vpn_family(*f));
                    for change in rtable.collect_loc_rib_paths_limited(f, effective_max) {
                        process_nlri_change(
                            &change,
                            effective_max,
                            self.remote_addr,
                            &mut self.export_map,
                            &mut sink,
                            &self.export_ctx,
                            export_policy.as_deref(),
                            self.cluster_id,
                            rpki.as_deref(),
                            None,
                            family_rtc_filter,
                        );
                    }
                    if let Some(pending) = self.pending.get_mut(f) {
                        pending.buffer_messages(sink.into_messages(*f));
                    }
                }
            });
        self.peer_event_rx = Some(UnboundedReceiverStream::new(peer_event_rx));
        // Schedule EOR for each family included in the initial dump (RFC 4724 §2).
        // VPN families suppressed during RTC AwaitingEor get their EOR later from
        // do_route_refresh when the peer's RTC EOR arrives.
        for f in &families {
            if rtc_awaiting_eor && crate::rtc::is_vpn_family(*f) {
                continue;
            }
            self.pending
                .get_mut(f)
                .unwrap()
                .buffer_messages(vec![bgp::Message::eor(*f)]);
        }
        let remote_holdtime = HoldTime::new(self.state.remote_holdtime.load(Ordering::Relaxed))
            .unwrap_or(HoldTime::DISABLED);
        PeerUpData {
            peer_addr: remote_sockaddr.ip(),
            peer_asn: remote_asn,
            peer_id: self.state.remote_id.load(Ordering::Relaxed),
            uptime,
            local_addr: self.export_ctx.local_addr,
            local_port: local_sockaddr.port(),
            remote_port: remote_sockaddr.port(),
            sent_open: bgp::Message::Open(bgp::Open {
                as_number: remote_asn,
                holdtime: remote_holdtime,
                router_id: self.state.remote_id.load(Ordering::Relaxed),
                capability: self.local_cap.to_owned(),
            }),
            received_open: bgp::Message::Open(bgp::Open {
                as_number: remote_asn,
                holdtime: remote_holdtime,
                router_id: self.state.remote_id.load(Ordering::Relaxed),
                // Safe to unwrap: called from on_established() where
                // remote_cap has just been set by apply_outputs().
                capability: self.state.remote_cap.load().as_deref().cloned().unwrap(),
            }),
        }
    }

    async fn do_route_refresh(&mut self, family: Family) {
        if !self.pending.contains_key(&family) {
            return;
        }
        // For VPN families in Active state, build the RT filter from current adj-in RTC paths.
        // RtcFilter::from_paths uses stale-aware logic: if stale paths exist (GR reconnect
        // before new RTC EOR) it uses only those; after stale deletion it uses fresh paths.
        let rtc_filter = if crate::rtc::is_vpn_family(family) && self.codec.has_family(Family::RTC)
        {
            let is_active = {
                let ctx = self.context.lock().unwrap();
                ctx.rtc_state.is_active()
            };
            if is_active {
                let paths = self.tables.collect_rtc_paths(self.remote_addr);
                Some(crate::rtc::RtcFilter::from_paths(&paths))
            } else {
                None
            }
        } else {
            None
        };
        let export_policy = self
            .state
            .export_policy
            .load_full()
            .or_else(|| self.tables.export_policy.load_full());
        let effective_max = self.effective_max(family);
        let changes = self
            .tables
            .collect_loc_rib_paths_limited(family, effective_max);
        let rpki = self.tables.rpki.read().unwrap();
        // Re-walk the RIB under the current export policy and RTC filter.
        // process_nlri_change handles all WITHDRAW cases:
        //   - policy rejects a previously-sent route → WITHDRAW via policy_result=None
        //   - RTC filter rejects a previously-sent route → WITHDRAW via rtc_filter check
        //   - route removed from RIB (not returned here) → its ExportMap entry stays
        //     was_sent=true; the pending NlriChange withdrawal triggers WITHDRAW later
        for change in &changes {
            let Some(pending) = self.pending.get_mut(&change.family) else {
                continue;
            };
            process_nlri_change(
                change,
                effective_max,
                self.remote_addr,
                &mut self.export_map,
                pending,
                &self.export_ctx,
                export_policy.as_deref(),
                self.cluster_id,
                Some(&rpki),
                None,
                rtc_filter.as_ref(),
            );
        }
        self.pending.get_mut(&family).unwrap().schedule_eor();
    }

    async fn apply_outputs(
        &mut self,
        outputs: Vec<crate::fsm::PeerFsmOutput>,
        local_sockaddr: SocketAddr,
        remote_sockaddr: SocketAddr,
    ) -> (Step, Vec<GlobalEffect>) {
        let mut effects = Vec::new();
        let mut down_reason = None;
        let mut notification: Option<bgp::Message> = None;
        for output in outputs {
            match output {
                crate::fsm::PeerFsmOutput::Connection(_, crate::fsm::Output::SendMessage(m)) => {
                    self.ctrl_msgs.push(m);
                }
                crate::fsm::PeerFsmOutput::Connection(
                    _,
                    crate::fsm::Output::SetKeepaliveTimer(secs),
                ) => {
                    self.keepalive_futures = vec![timer_sleep(secs)].into_iter().collect();
                }
                crate::fsm::PeerFsmOutput::Connection(
                    _,
                    crate::fsm::Output::SetHoldTimer(secs),
                ) => {
                    self.holdtime_futures = vec![timer_sleep(secs)].into_iter().collect();
                }
                crate::fsm::PeerFsmOutput::Connection(
                    _,
                    crate::fsm::Output::SessionNegotiated(codec),
                ) => {
                    self.codec = codec;
                }
                crate::fsm::PeerFsmOutput::Connection(
                    _,
                    crate::fsm::Output::SessionEstablished {
                        remote_asn,
                        remote_id,
                        remote_holdtime,
                        remote_capabilities,
                        effective_max,
                    },
                ) => {
                    // RFC-006 / SEC-013, region 1: the establishment runs
                    // under the peer's teardown gate, so that it and an
                    // earlier session's teardown, or a GR / LLGR / RTC timer
                    // action, never interleave. Held through `on_established`
                    // (register_peer); never across socket I/O.
                    let gate = teardown_gate(&self.context);
                    let _gate = lock_teardown_gate(&gate, self.remote_addr, "establishment").await;
                    self.established = true;
                    self.effective_max = effective_max;
                    // RFC 4271 §4.2: the smaller of the two hold times
                    // (SEC-C03: it bounds the final NOTIFICATION write).
                    self.negotiated_holdtime = std::cmp::min(
                        self.conn_arbiter.lock().unwrap().fsm().local_holdtime(),
                        u64::from(remote_holdtime),
                    );
                    self.state.remote_asn.store(remote_asn, Ordering::Relaxed);
                    self.state.remote_id.store(remote_id, Ordering::Relaxed);
                    self.state
                        .remote_holdtime
                        .store(remote_holdtime, Ordering::Relaxed);

                    // Compute GR/LLGR negotiation result before remote_capabilities
                    // is consumed by Arc::new below.
                    self.negotiated_gr = self.negotiate_gr(&remote_capabilities);
                    self.negotiated_llgr = self.negotiate_llgr(&remote_capabilities);
                    self.n_bit = self.negotiate_n_bit(&remote_capabilities);
                    self.peer_restart_state = Self::negotiate_restart_state(&remote_capabilities);
                    self.peer_llgr_families = Self::peer_llgr_families(&remote_capabilities);
                    let gr_families = self
                        .negotiated_gr
                        .as_ref()
                        .map(|g| g.families.clone())
                        .unwrap_or_default();
                    let Some(rtc_outputs) = self.enter_live_session(gr_families) else {
                        // SEC-C15 (L3): the Peer was deleted.
                        (down_reason, notification) = self.refuse_on_retired_context();
                        continue;
                    };
                    // Our Selection Deferral (RFC 4724 §4.1) takes the global
                    // lock, so it runs in `process_effects`, after the gate.
                    effects.push(GlobalEffect::GrSessionEstablished {
                        negotiated_gr: self.negotiated_gr.clone(),
                    });
                    for output in rtc_outputs {
                        if let crate::rtc::RtcOutput::StartTimer(dur) = output {
                            effects.push(GlobalEffect::RtcSessionEstablished { duration: dur });
                        }
                    }

                    self.state
                        .remote_cap
                        .store(Some(Arc::new(remote_capabilities)));
                    self.state
                        .negotiated_families
                        .store(Some(Arc::new(self.codec.families_iter().collect())));
                    self.state.session_addrs.store(Some(Arc::new(SessionAddrs {
                        local: local_sockaddr,
                        remote_port: remote_sockaddr.port(),
                    })));
                    let peer_up = self.on_established(local_sockaddr, remote_sockaddr).await;
                    // Still under the gate, in one PeerContext section with
                    // the `retired` check (`Peer::retire` sets it under
                    // that lock):
                    // - SEC-C08: the live session's Sources, for a
                    //   DeletePeer that does not wait for its end;
                    // - RFC 7854 §3.3, §4.10 (RFC-C10): the BMP Peer Up,
                    //   recorded for the Peer Down that answers it. A
                    //   session of a deleted peer sends none (SEC-C15).
                    let n_bit = self.session_n_bit();
                    let retired = {
                        let mut ctx = self.context.lock().unwrap();
                        if ctx.retired {
                            true
                        } else {
                            if let Some(live) = ctx
                                .live
                                .as_mut()
                                .filter(|l| Some(l.generation) == self.generation)
                            {
                                live.sources = self
                                    .source
                                    .iter()
                                    .map(|(f, s)| (*f, Arc::clone(s)))
                                    .collect();
                            }
                            ctx.bmp_peer_up = self.generation.map(|generation| BmpPeerUp {
                                generation,
                                peer_asn: peer_up.peer_asn,
                                peer_id: peer_up.peer_id,
                                uptime: peer_up.uptime,
                                n_bit,
                            });
                            self.tables.peer_up(peer_up);
                            false
                        }
                    };
                    if retired {
                        // SEC-C15 (L3): retired since `enter_live_session`.
                        // Its GR / RTC input was already given; the purge
                        // that follows the retire ends it. Our Selection
                        // Deferral is not told of the peer (DeletePeer
                        // withdrew it, E4).
                        effects.retain(|e| {
                            !matches!(
                                e,
                                GlobalEffect::GrSessionEstablished { .. }
                                    | GlobalEffect::RtcSessionEstablished { .. }
                            )
                        });
                        (down_reason, notification) = self.refuse_on_retired_context();
                    }
                }
                crate::fsm::PeerFsmOutput::Connection(
                    _,
                    crate::fsm::Output::SessionDown(reason, notif),
                ) => {
                    self.state.session_addrs.store(None);
                    down_reason = Some(reason);
                    notification = notif;
                }
                crate::fsm::PeerFsmOutput::Connection(_, crate::fsm::Output::StateChanged(s)) => {
                    self.state.fsm.store(u8::from(s), Ordering::Relaxed);
                }
                crate::fsm::PeerFsmOutput::Connection(
                    _,
                    crate::fsm::Output::RouteRefresh(family),
                ) => {
                    self.do_route_refresh(family).await;
                }
                crate::fsm::PeerFsmOutput::CloseConnection => {
                    down_reason = Some(crate::fsm::SessionDownReason::FsmError);
                }
                crate::fsm::PeerFsmOutput::StopActiveConnect => {
                    effects.push(GlobalEffect::StopActiveConnect);
                }
            }
        }
        if let Some(reason) = down_reason {
            (
                Step::Terminate {
                    reason,
                    notification,
                },
                effects,
            )
        } else {
            (Step::Continue, effects)
        }
    }

    async fn process_effects(&mut self, effects: Vec<GlobalEffect>, global: &GlobalHandle) {
        for effect in effects {
            match effect {
                GlobalEffect::StopActiveConnect => {
                    let mut ctx = self.context.lock().unwrap();
                    ctx.active_connect_cancel_tx.take();
                    ctx.active_connect_join_handle.take();
                }
                GlobalEffect::GrSessionEstablished { negotiated_gr } => {
                    // The helper side (RFC 4724 §4.2: GrState, timers, stale
                    // drops, prefix counter seeding) already ran in
                    // `enter_live_session`, under the teardown gate. Only our
                    // own Selection Deferral is left; it takes the global
                    // lock, which a gate holder must not.
                    // RFC 4724 §4.1 (RFC-022): the deferral waits for the
                    // End-of-RIB of every GR peer, "excluding the ones with
                    // the Restart State bit set": such a peer is restarting
                    // too and waits for ours. Like a peer without GR, it
                    // leaves the deferral with no family.
                    let gr_families = if self.peer_restart_state {
                        Vec::new()
                    } else {
                        negotiated_gr
                            .as_ref()
                            .map(|g| g.families.clone())
                            .unwrap_or_default()
                    };

                    // Restarting Speaker side (RFC 4724 §4.1): if we restarted
                    // and our Selection Deferral still runs, this peer's
                    // End-of-RIB is now awaited.
                    let (is_restarting, rd_outputs) = {
                        assert_no_teardown_gate_held("process_effects: establishment");
                        let mut server = global.write().await;
                        if let Some(rd) = &mut server.selection_deferral {
                            let out = rd.process(crate::gr::RestartingInput::PeerEstablished(
                                self.remote_addr,
                                gr_families,
                            ));
                            (true, out)
                        } else {
                            (false, vec![])
                        }
                    };

                    if is_restarting && self.peer_restart_state {
                        log::info!(
                            "peer {}: peer is restarting (R bit): not waiting for its End-of-RIB",
                            self.remote_addr
                        );
                    }
                    if is_restarting {
                        // Restarting Speaker: delegate EOR tracking to
                        // RestartingDeferral. Its Selection_Deferral_Timer
                        // has run since the deferral was created; this
                        // establishment neither restarts nor moves it.
                        process_restarting_outputs(rd_outputs, global, &self.tables).await;
                    }
                }
                GlobalEffect::GrEorReceived { family } => {
                    // Restarting Speaker path: feed into RestartingDeferral if active.
                    let rd_outputs = {
                        assert_no_teardown_gate_held("process_effects: End-of-RIB");
                        let mut server = global.write().await;
                        if let Some(rd) = &mut server.selection_deferral {
                            rd.process(crate::gr::RestartingInput::EorReceived(
                                self.remote_addr,
                                family,
                            ))
                        } else {
                            vec![]
                        }
                    };
                    process_restarting_outputs(rd_outputs, global, &self.tables).await;

                    // Helper side: GrState EOR handling, whether or not the
                    // deferral above is active (RFC 4724 §4.2 is independent
                    // of §4.1); a no-op when GrState is Idle.
                    let work = {
                        let mut ctx = self.context.lock().unwrap();
                        let outputs = ctx
                            .gr_state
                            .process(crate::gr::GrInput::EorReceived(family));
                        take_gr_outputs(
                            &mut ctx,
                            &self.context,
                            &self.tables,
                            self.remote_addr,
                            &outputs,
                        )
                    };
                    // RFC 4724 §4.2 / RFC 9494 §4.2: EoR removes the stale
                    // paths (and stops the family's LLGR stale timer); each
                    // freed prefix leaves room under the limit.
                    run_gr_table_work(
                        &self.context,
                        &self.tables,
                        self.remote_addr,
                        &work,
                        &[],
                        Some(&self.prefix_counters),
                    );
                }
                GlobalEffect::RtcSessionEstablished { duration } => {
                    let mut ctx = self.context.lock().unwrap();
                    // Cancel any leftover timer from a previous session.
                    ctx.cancel_rtc_timer();
                    arm_rtc_eor_timer(
                        &mut ctx,
                        &self.context,
                        &self.tables,
                        self.remote_addr,
                        duration,
                    );
                }
            }
        }
    }

    // Returns false if a write error occurred; the caller must route
    // Input::Disconnected through the FSM in that case.
    async fn flush_tx(&mut self, stream: &mut TcpStream) -> bool {
        // 1. Flush control (open and keepalive) messages.
        let mut txbuf = bytes::BytesMut::with_capacity(self.txbuf_size);
        for _ in 0..self.ctrl_msgs.len() {
            let msg = self.ctrl_msgs.remove(0);
            let wire_count = match self.codec.encode_to(&msg, &mut txbuf) {
                Ok(n) => n,
                Err(e) => {
                    // e.g. an OPEN whose capabilities exceed 255 bytes: drop
                    // the connection rather than leave it stuck in OpenSent.
                    log::error!("{}: failed to encode message: {e}", self.remote_addr);
                    return false;
                }
            };
            (*self.counter_tx).sync_tx(&msg, wire_count);

            if txbuf.len() > self.txbuf_size {
                let buf = txbuf.freeze();
                txbuf = bytes::BytesMut::with_capacity(self.txbuf_size);
                if stream.write_all(&buf).await.is_err() {
                    return false;
                }
            }
        }
        if !txbuf.is_empty() && stream.write_all(&txbuf.freeze()).await.is_err() {
            return false;
        }

        // 2. Drain pending updates (withdrawals, reach, EOR) via peer_tx.
        txbuf = bytes::BytesMut::with_capacity(self.txbuf_size);
        let any_update_pending = self.pending.values().any(|p| !p.is_empty());
        for (family, p) in self.pending.iter_mut() {
            for msg in p.drain_messages(*family) {
                let wire_count = self.codec.encode_to(&msg, &mut txbuf).unwrap_or(1);
                self.counter_tx.sync_tx(&msg, wire_count);

                if txbuf.len() > self.txbuf_size {
                    let buf = txbuf.freeze();
                    txbuf = bytes::BytesMut::with_capacity(self.txbuf_size);
                    if stream.write_all(&buf).await.is_err() {
                        return false;
                    }
                }
            }
        }
        if !txbuf.is_empty() && stream.write_all(&txbuf.freeze()).await.is_err() {
            return false;
        }
        if any_update_pending {
            let outputs = self
                .conn_arbiter
                .lock()
                .unwrap()
                .process(self.role, crate::fsm::Input::UpdateSent);
            for output in outputs {
                if let crate::fsm::PeerFsmOutput::Connection(
                    _,
                    crate::fsm::Output::SetKeepaliveTimer(secs),
                ) = output
                {
                    self.keepalive_futures = vec![timer_sleep(secs)].into_iter().collect();
                }
            }
        }
        true
    }

    /// Region 1 of an establishment (RFC-006 / SEC-013); the caller holds
    /// the teardown gate. In one PeerContext section: a new generation
    /// becomes the live session, our withdrawal from the Selection Deferral
    /// an earlier session left owed is void (RFC 4724 §4.1), the restart
    /// timer stops and its token goes (a task that already timed out does
    /// nothing), and the GR (RFC 4724 §4.2) and RTC (RFC 4684 §6) state
    /// machines see the establishment. Then, outside that lock but still
    /// under the gate, the stale paths GrState gave up are removed and the
    /// prefix counters seeded. Returns the RTC outputs.
    ///
    /// SEC-C15 (L3): returns `None`, and does none of this, when the
    /// context is retired (its Peer was deleted while this session was in
    /// OpenConfirm): the caller closes the session
    /// (`refuse_on_retired_context`).
    fn enter_live_session(
        &mut self,
        gr_families: Vec<Family>,
    ) -> Option<Vec<crate::rtc::RtcOutput>> {
        // codec already reflects the negotiated families after
        // SessionNegotiated.
        let rtc_families: Vec<Family> = self.codec.families_iter().collect();
        let (rtc_outputs, work) = {
            let mut ctx = self.context.lock().unwrap();
            if ctx.retired {
                return None;
            }
            ctx.generation = ctx.generation.wrapping_add(1);
            let generation = ctx.generation;
            ctx.live = Some(LiveSession {
                generation,
                counters: self.prefix_counters.clone(),
                sources: Vec::new(),
            });
            self.generation = Some(generation);
            ctx.deferral_withdraw_pending = false;
            ctx.cancel_gr_timer();
            // From Idle this is a no-op. Otherwise End-of-RIB (or this
            // session's end) removes the stale paths, and the stale timer
            // armed here (RFC 8538 §4.1) bounds how long they stay; LLGR
            // stale paths the peer keeps keep their running timer (RFC 9494
            // §4.2).
            let outputs = ctx
                .gr_state
                .process(crate::gr::GrInput::SessionEstablished {
                    gr_families,
                    llgr_families: self.peer_llgr_families.clone(),
                });
            let work = take_gr_outputs(
                &mut ctx,
                &self.context,
                &self.tables,
                self.remote_addr,
                &outputs,
            );
            let rtc_outputs = ctx
                .rtc_state
                .process(crate::rtc::RtcInput::SessionEstablished {
                    negotiated_families: rtc_families,
                });
            // A new EoR wait starts: no earlier RTC EoR timer may act on it
            // (`process_effects` arms this session's).
            if rtc_outputs
                .iter()
                .any(|o| matches!(o, crate::rtc::RtcOutput::StartTimer(_)))
            {
                ctx.cancel_rtc_timer();
            }
            (rtc_outputs, work)
        };
        run_gr_table_work(
            &self.context,
            &self.tables,
            self.remote_addr,
            &work,
            &[],
            Some(&self.prefix_counters),
        );
        if !work.llgr_stale.is_empty() {
            // RFC 9494 §4.2 (RFC-009): GR for the family, or the F bit in
            // the new LLGR capability, is missing.
            log::info!(
                "peer {}: deleted the LLGR stale routes of {:?}: the new session does not keep them (RFC 9494 §4.2)",
                self.remote_addr,
                work.llgr_stale
            );
        }
        // RFC 4486 §4 / RFC 4724 §4.2: the RIB may still hold this peer's
        // stale paths from the previous session. They count against the
        // limit until EoR or a timer removes them, and a re-sent prefix
        // replaces its stale path without counting as new. Seeded before
        // `rx_msg` hands any UPDATE of this session to `rx_update`, after
        // GrState moved, and under the gate: an earlier session's teardown
        // or a timer either finished its removals before this, or removes
        // later with this session's counters (`PeerContext::live`).
        self.seed_prefix_counters();
        Some(rtc_outputs)
    }

    /// SEC-C15 (L3), RFC 4271 §8.2.2: the Peer of this session was deleted
    /// (its context retired, `Peer::retire`) while the session was in
    /// OpenConfirm, and the peer's KEEPALIVE then arrived. The session does
    /// not establish on the retired context: it is not the live session,
    /// gives no GR, LLGR or RTC input, sends no BMP Peer Up (RFC 7854 §4.10)
    /// and no route. Returns the end of a deleted peer's session: Cease 6/3
    /// (RFC 4486 §4), which `close_session` sends as a Hard Reset under the
    /// N-bit (RFC 8538 §4: on a retired context the session counts as
    /// Established and its routes are not kept).
    fn refuse_on_retired_context(
        &self,
    ) -> (Option<crate::fsm::SessionDownReason>, Option<bgp::Message>) {
        log::info!(
            "peer {}: deleted while its session was establishing; closing it with Cease 6/3",
            self.remote_addr
        );
        (
            Some(crate::fsm::SessionDownReason::AdminShutdown),
            Some(bgp::Message::Notification(
                rustybgp_packet::Notification::CeasePeerDeconfigured,
            )),
        )
    }

    /// RFC 4486 §4: sets each prefix counter to the peer's distinct
    /// prefixes already in the RIB for that family, i.e. the GR / LLGR stale
    /// paths kept from the previous session (RFC 4724 §4.2, RFC 9494 §4.2).
    /// Without this a re-sent prefix (a replacement, not counted) and its
    /// withdraw would take the counter below the real count.
    fn seed_prefix_counters(&self) {
        for (family, (_, counter)) in &self.prefix_counters {
            let held = self.tables.prefix_count(self.remote_addr, *family);
            counter.store(held, Ordering::Relaxed);
        }
    }

    /// Returns `true` when a received announcement with `attr` has looped
    /// back to this speaker (RFC 4271 §9.1.2, RFC 4456 §8).
    fn is_looped(&self, attr: &Arc<packet::PathAttributes>) -> bool {
        if is_as_loop(
            attr,
            self.export_ctx.local_asn,
            self.export_ctx.confederation_id,
        ) {
            return true;
        }
        let local_rid = u32::from(self.local_router_id);
        let originator_loop = attr
            .get(packet::Attribute::ORIGINATOR_ID)
            .is_some_and(|a| a.value().unwrap_or(0) == local_rid);
        let cluster_loop = matches!(
            self.export_ctx.role,
            PeerRole::Ibgp | PeerRole::IbgpRrClient
        ) && {
            let local_ids = self.local_cluster_ids.load();
            !local_ids.is_empty()
                && attr.get(packet::Attribute::CLUSTER_LIST).is_some_and(|a| {
                    a.binary().is_some_and(|b| {
                        b.as_chunks::<4>()
                            .0
                            .iter()
                            .any(|c| local_ids.contains(&Ipv4Addr::new(c[0], c[1], c[2], c[3])))
                    })
                })
        };
        originator_loop || cluster_loop
    }

    /// Returns the family whose per-peer prefix limit was exceeded (RFC 4486
    /// §4), if any. The caller must then send the Cease NOTIFICATION
    /// (`max_prefix_cease`) and close the session.
    async fn rx_update(
        &mut self,
        reach: Option<bgp::ReachNlri>,
        unreach: Option<packet::UnreachNlri>,
        attr: Arc<packet::PathAttributes>,
        timestamp: u32,
    ) -> Option<Family> {
        // Loop detection: the local AS (or confederation ID) in AS_PATH
        // (RFC 4271 §9.1.2), ORIGINATOR_ID equal to the local router-id, or a
        // local cluster-id in CLUSTER_LIST (RFC 4456 §8) makes the route
        // unusable. The UPDATE still replaces whatever this peer previously
        // advertised for those NLRIs, so treat it as a withdraw rather than
        // ignoring it (which would leave the stale path in the RIB).
        let (reach, looped) = match reach {
            Some(r) if self.is_looped(&attr) => (None, Some(reach_as_withdraw(r))),
            r => (r, None),
        };
        // Inject default LOCAL_PREF for iBGP announcements that omit it.
        let attr = if reach.is_some()
            && matches!(
                self.export_ctx.role,
                PeerRole::Ibgp | PeerRole::IbgpRrClient
            ) {
            inject_local_pref_if_absent(attr)
        } else {
            attr
        };
        if let Some(s) = reach {
            let family = s.family;
            let nexthop = s.nexthop;
            let source = self.source[&family].clone();
            let prefix_limit = self
                .prefix_counters
                .get(&family)
                .map(|(max, counter)| (*max, Arc::clone(counter)));
            for net in s.entries {
                if self.tables.insert_route(
                    source.clone(),
                    family,
                    net,
                    nexthop,
                    attr.clone(),
                    prefix_limit.clone(),
                    timestamp,
                ) {
                    return Some(family);
                }
            }
        }
        for s in unreach.into_iter().chain(looped) {
            let family = s.family;
            let source = self.source[&family].clone();
            let prefix_counter = self
                .prefix_counters
                .get(&family)
                .map(|(_, counter)| Arc::clone(counter));
            for net in s.entries {
                self.tables.remove_route(
                    source.clone(),
                    family,
                    net,
                    prefix_counter.clone(),
                    timestamp,
                );
            }
        }
        None
    }

    /// Returns VPN families that need a full re-export after an RTC NLRI change.
    /// Returns the VPN families that need a full re-export when an RTC NLRI
    /// changes. Empty when RTC is not negotiated or the state machine is not yet
    /// active (AwaitingEor: the EOR handler will trigger the export instead).
    fn rtc_vpn_refresh_families(&self) -> Vec<Family> {
        if !self.codec.has_family(Family::RTC) {
            return vec![];
        }
        if !self.context.lock().unwrap().rtc_state.is_active() {
            return vec![];
        }
        self.codec
            .families_iter()
            .filter(|f| crate::rtc::is_vpn_family(*f))
            .collect()
    }

    fn handle_prefix_update(&mut self, update: Arc<table::NlriChange>) {
        if !self.codec.has_family(update.family) {
            return;
        }
        let mut rtc_filter = None;
        if crate::rtc::is_vpn_family(update.family) && self.codec.has_family(Family::RTC) {
            let (awaiting_eor, is_active) = {
                let ctx = self.context.lock().unwrap();
                (ctx.rtc_state.is_awaiting_eor(), ctx.rtc_state.is_active())
            };
            if awaiting_eor {
                return;
            }
            // Build the RT filter dynamically.  RtcFilter::from_paths uses stale-aware
            // logic: during GR reconnect (stale paths present, new RTC EOR not yet received)
            // it uses only the pre-disconnect stale interests, excluding fresh paths that
            // arrived before EOR.  After stale deletion (post-EOR) it uses fresh paths.
            // RFC 4684 §6, RFC 4271 §9.2: a path the filter rejects is not skipped
            // here; process_nlri_change withdraws it if the peer already holds it.
            // Without any path there is nothing to filter: no need to build it.
            if is_active && update.new_best().is_some() {
                let paths = self.tables.collect_rtc_paths(self.remote_addr);
                rtc_filter = Some(crate::rtc::RtcFilter::from_paths(&paths));
            }
        }
        let effective_max = self.effective_max(update.family);
        let Some(pending) = self.pending.get_mut(&update.family) else {
            return;
        };
        let export_policy = self
            .state
            .export_policy
            .load_full()
            .or_else(|| self.tables.export_policy.load_full());
        let rpki = export_policy
            .as_deref()
            .filter(|p| p.needs_rpki)
            .map(|_| self.tables.rpki.read().unwrap());
        // Build BMP Adj-RIB-Out context only when subscribers are present.
        let bmp_senders = self.tables.bmp_senders();
        let bmp = (!bmp_senders.is_empty()).then(|| {
            BmpAdjOut::new(
                bmp_senders,
                self.remote_addr,
                self.state.remote_asn.load(Ordering::Relaxed),
                self.state.remote_id.load(Ordering::Relaxed),
                effective_max > 1,
            )
        });
        process_nlri_change(
            &update,
            effective_max,
            self.remote_addr,
            &mut self.export_map,
            pending,
            &self.export_ctx,
            export_policy.as_deref(),
            self.cluster_id,
            rpki.as_deref(),
            bmp.as_ref(),
            rtc_filter.as_ref(),
        );
    }

    async fn rx_msg(
        &mut self,
        global: &GlobalHandle,
        local_sockaddr: SocketAddr,
        remote_sockaddr: SocketAddr,
        msg: bgp::Message,
    ) -> Step {
        // Extract UPDATE fields before consuming msg into the FSM.
        let route_fields = match &msg {
            bgp::Message::Update(bgp::Update::Reach {
                family,
                entries,
                nexthop,
                attr,
            }) => Some((
                Some(packet::bgp::ReachNlri {
                    family: *family,
                    entries: entries.clone(),
                    nexthop: *nexthop,
                }),
                None,
                attr.clone(),
            )),
            bgp::Message::Update(bgp::Update::Unreach { family, entries }) => Some((
                None,
                Some(packet::UnreachNlri {
                    family: *family,
                    entries: entries.clone(),
                }),
                Arc::new(packet::PathAttributes::default()),
            )),
            _ => None,
        };
        let eor_family = if let bgp::Message::Update(bgp::Update::EndOfRib(f)) = &msg {
            Some(*f)
        } else {
            None
        };

        let outputs = self
            .conn_arbiter
            .lock()
            .unwrap()
            .process(self.role, crate::fsm::Input::MessageReceived(msg));
        let (step, effects) = self
            .apply_outputs(outputs, local_sockaddr, remote_sockaddr)
            .await;
        self.process_effects(effects, global).await;

        if matches!(step, Step::Terminate { .. }) {
            return step;
        }

        // For UPDATE Routes: if FSM didn't reject (no SessionDown), process routes.
        if let Some((reach, unreach, attr)) = route_fields {
            let rx_timestamp = crate::proto::unix_secs();
            if let Some(family) = self.rx_update(reach, unreach, attr, rx_timestamp).await {
                let cease = self.max_prefix_cease(family);
                return Step::Terminate {
                    reason: crate::fsm::SessionDownReason::LocalNotification(cease.clone()),
                    notification: Some(cease),
                };
            }
        }

        // For UPDATE EndOfRib: notify EOR watchers unconditionally; signal GR if negotiated.
        if let Some(family) = eor_family {
            if let Some(source) = self.source.get(&family) {
                self.tables.notify_eor(source.clone(), family);
            }
            if self.negotiated_gr.is_some() {
                self.process_effects(vec![GlobalEffect::GrEorReceived { family }], global)
                    .await;
            }
        }

        // For RTC EOR: advance state and export VPN routes if suspended.
        if eor_family == Some(Family::RTC) {
            let rtc_outputs = {
                let mut ctx = self.context.lock().unwrap();
                let outputs = ctx.rtc_state.process(crate::rtc::RtcInput::EorReceived);
                if outputs
                    .iter()
                    .any(|o| matches!(o, crate::rtc::RtcOutput::StopTimer))
                {
                    ctx.cancel_rtc_timer();
                }
                outputs
            };
            for output in rtc_outputs {
                if let crate::rtc::RtcOutput::ExportFamilies(families) = output {
                    self.tables.trigger_rtc_export(self.remote_addr, families);
                }
            }
        }

        Step::Continue
    }

    const RXBUF_SIZE: usize = 1 << 17;

    async fn run_select(
        &mut self,
        global: &GlobalHandle,
        stream: &mut TcpStream,
        rxbuf: &mut bytes::BytesMut,
        remote_sockaddr: SocketAddr,
        local_sockaddr: SocketAddr,
        mut close_rx: &mut CloseRxFuture,
    ) -> Step {
        let mut peer_event_next: futures::future::OptionFuture<_> = self
            .peer_event_rx
            .as_mut()
            .map(|rx| rx.next().fuse())
            .into();

        let interest = if self.ctrl_msgs.is_empty() {
            let mut interest = tokio::io::Interest::READABLE;
            for p in self.pending.values_mut() {
                if !p.is_empty() {
                    interest |= tokio::io::Interest::WRITABLE;
                    break;
                }
            }
            interest
        } else {
            tokio::io::Interest::READABLE | tokio::io::Interest::WRITABLE
        };

        futures::select_biased! {
            cease = close_rx => {
                match cease {
                    Some(Ok(CloseReason::AdminShutdown)) => {
                        let outputs = self.conn_arbiter.lock().unwrap().process(self.role, crate::fsm::Input::AdminShutdown);
                        let (step, effects) = self.apply_outputs(outputs, local_sockaddr, remote_sockaddr).await;
                        self.process_effects(effects, global).await;
                        if matches!(step, Step::Terminate { .. }) {
                            return step;
                        }
                    }
                    Some(Ok(CloseReason::SendMessage(msg))) => {
                        // Bypass FSM: NOTIFICATION content is pre-determined by
                        // the caller (collision subcode 7, peer delete subcode 3);
                        // Input::AdminShutdown would overwrite it with subcode 2.
                        return Step::Terminate { reason: crate::fsm::SessionDownReason::AdminShutdown, notification: Some(msg) };
                    }
                    Some(Ok(CloseReason::Silent)) => {
                        // Close TCP without sending a NOTIFICATION so the remote
                        // peer treats this as a GR restart event.
                        return Step::Terminate { reason: crate::fsm::SessionDownReason::AdminShutdown, notification: None };
                    }
                    _ => {}
                }
            }
            _ = self.holdtime_futures.next() => {
                log::warn!("{}: holdtime expired", self.remote_addr);
                let outputs = self.conn_arbiter.lock().unwrap().process(self.role, crate::fsm::Input::HoldTimerExpired);
                let (step, effects) = self.apply_outputs(outputs, local_sockaddr, remote_sockaddr).await;
                self.process_effects(effects, global).await;
                if matches!(step, Step::Terminate { .. }) {
                    return step;
                }
            }
            _ = self.keepalive_futures.next() => {
                let outputs = self.conn_arbiter.lock().unwrap().process(self.role, crate::fsm::Input::KeepaliveTimerExpired);
                let (step, effects) = self.apply_outputs(outputs, local_sockaddr, remote_sockaddr).await;
                self.process_effects(effects, global).await;
                if matches!(step, Step::Terminate { .. }) {
                    return step;
                }
            }
            msg = peer_event_next => {
                match msg {
                    Some(Some(ToPeerEvent::NlriChange(update))) => {
                        let is_rtc = update.family == Family::RTC;
                        self.handle_prefix_update(update);
                        if is_rtc {
                            for family in self.rtc_vpn_refresh_families() {
                                self.do_route_refresh(family).await;
                            }
                        }
                    }
                    Some(Some(ToPeerEvent::SoftResetOut)) => {
                        // Re-advertise all current best paths to this peer.
                        // do_route_refresh() checks SessionState::Established
                        // internally, so if the session is down (e.g. GR
                        // helper mode) this is a safe no-op.
                        for family in self.pending.keys().cloned().collect::<Vec<_>>() {
                            self.do_route_refresh(family).await;
                        }
                    }
                    Some(Some(ToPeerEvent::RouteRefreshFamilies(families))) => {
                        for family in families {
                            self.do_route_refresh(family).await;
                        }
                    }
                    Some(None) => {
                        self.peer_event_rx = None;
                    }
                    _ => {}
                }
            }
            ready = stream.ready(interest).fuse() => {
                let ready = match ready {
                    Ok(ready) => ready,
                    Err(_) => return Step::Continue,
                };

                if ready.is_readable() {
                    rxbuf.reserve(PeerSession::RXBUF_SIZE);
                    match stream.try_read_buf(rxbuf) {
                        Ok(0) => {
                            let outputs = self.conn_arbiter.lock().unwrap().process(
                                self.role,
                                crate::fsm::Input::Disconnected,
                            );
                            let (step, effects) = self.apply_outputs(outputs, local_sockaddr, remote_sockaddr).await;
                            self.process_effects(effects, global).await;
                            if matches!(step, Step::Terminate { .. }) {
                                return step;
                            }
                        }
                        Ok(_) => loop {
                                match self.codec.try_parse(rxbuf) {
                                Ok(msg) => match msg {
                                    Some(parsed) => {
                                        // Count one wire frame before validate_message moves `parsed`.
                                        (*self.counter_rx).sync_rx(&parsed);
                                        let is_ebgp = matches!(self.export_ctx.role, PeerRole::Ebgp);
                                        match bgp::validate_message(parsed, is_ebgp) {
                                            Err(notif) => {
                                                return Step::Terminate {
                                                    reason: crate::fsm::SessionDownReason::LocalNotification(bgp::Message::Notification(notif.clone())),
                                                    notification: Some(bgp::Message::Notification(notif)),
                                                };
                                            }
                                            Ok(iter) => {
                                                for msg in iter {
                                                    // Looped announcements still go through the FSM
                                                    // (hold timer); rx_update turns them into withdraws.
                                                    let step = self.rx_msg(global, local_sockaddr, remote_sockaddr, msg).await;
                                                    if matches!(step, Step::Terminate { .. }) {
                                                        return step;
                                                    }
                                                }
                                            }
                                        }
                                    }
                                    None => {
                                        // partial read
                                        break;
                                    },
                                }
                                Err(e) => {
                                    // Bypass FSM: Notification already encodes the
                                    // correct NOTIFICATION; the FSM has no
                                    // decision to make here.
                                    return Step::Terminate {
                                        reason: crate::fsm::SessionDownReason::LocalNotification(bgp::Message::Notification(e.clone())),
                                        notification: Some(bgp::Message::Notification(e)),
                                    };
                                },
                            }
                        }
                        Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {},
                        Err(_e) => {
                            let outputs = self.conn_arbiter.lock().unwrap().process(
                                self.role,
                                crate::fsm::Input::Disconnected,
                            );
                            let (step, effects) = self.apply_outputs(outputs, local_sockaddr, remote_sockaddr).await;
                            self.process_effects(effects, global).await;
                            if matches!(step, Step::Terminate { .. }) {
                                return step;
                            }
                        }
                    }
                }

                if ready.is_writable()
                    && !self.flush_tx(stream).await
                {
                    let outputs = self.conn_arbiter.lock().unwrap().process(
                        self.role,
                        crate::fsm::Input::Disconnected,
                    );
                    let (step, effects) = self.apply_outputs(outputs, local_sockaddr, remote_sockaddr).await;
                    self.process_effects(effects, global).await;
                    if matches!(step, Step::Terminate { .. }) {
                        return step;
                    }
                }

            }
        }

        Step::Continue
    }

    /// Runs the session until it ends. Returns why it ended, the final
    /// NOTIFICATION still to send and the connection to send it on; the
    /// caller (`close_session`) tears the session down first.
    async fn session_loop(&mut self, global: &GlobalHandle) -> SessionEnd {
        let never_started = SessionEnd {
            reason: None,
            notification: None,
            stream: None,
        };
        let Some(mut stream) = self.stream.take() else {
            return never_started;
        };
        let Ok(remote_sockaddr) = stream.peer_addr() else {
            return never_started;
        };
        let Ok(local_sockaddr) = stream.local_addr() else {
            return never_started;
        };

        // Kick off the OPEN exchange via the FSM.
        let outputs = self
            .conn_arbiter
            .lock()
            .unwrap()
            .process(self.role, crate::fsm::Input::Connected(self.is_restarting));
        let (_, effects) = self
            .apply_outputs(outputs, local_sockaddr, remote_sockaddr)
            .await;
        self.process_effects(effects, global).await;

        let mut rxbuf = bytes::BytesMut::with_capacity(PeerSession::RXBUF_SIZE);
        let mut close_rx: futures::future::OptionFuture<_> =
            self.close_rx.take().map(|rx| rx.fuse()).into();

        loop {
            match self
                .run_select(
                    global,
                    &mut stream,
                    &mut rxbuf,
                    remote_sockaddr,
                    local_sockaddr,
                    &mut close_rx,
                )
                .await
            {
                Step::Continue => {}
                Step::Terminate {
                    reason,
                    notification,
                } => {
                    return SessionEnd {
                        reason: Some(reason),
                        notification,
                        stream: Some(stream),
                    };
                }
            }
        }
    }

    /// Writes the final NOTIFICATION `msg` on `stream`.
    async fn send_final_notification(&mut self, stream: &mut TcpStream, msg: &bgp::Message) {
        let mut txbuf = bytes::BytesMut::with_capacity(self.txbuf_size);
        if self.codec.encode_to(msg, &mut txbuf).is_ok()
            && stream.write_all(&txbuf.freeze()).await.is_ok()
        {
            self.counter_tx.sync_tx(msg, 1);
        }
    }

    /// Everything after `session_loop`: the teardown, the final NOTIFICATION
    /// and the reconnect.
    async fn close_session(
        &mut self,
        end: SessionEnd,
        global: &GlobalHandle,
        active_conn_tx: mpsc::UnboundedSender<TcpStream>,
    ) {
        let SessionEnd {
            reason,
            notification,
            mut stream,
        } = end;
        // Suppress GR helper mode when the peer is admin-down: holding stale
        // routes for a peer that is intentionally disabled serves no purpose.
        // PERF-002: read from the atomic DisablePeer sets before it forces
        // the session down, not under the global lock, which the teardown
        // gate below must not be taken after.
        let admin_down = self.state.admin_down.load(Ordering::Acquire);
        // Read before `finish_session` takes the negotiation results.
        let n_bit = self.session_n_bit();
        // PERF-C03: nobody reads this session's event channel any more;
        // dropped before the gate wait, so that the table's sends to it
        // meanwhile (a timer walk of this peer) fail fast instead of
        // queueing. `finish_session` does it too; this receiver is this
        // session's alone, in the owner and the superseded case.
        self.peer_event_rx = None;
        // RFC-006: the teardown runs under the gate and before the final
        // NOTIFICATION is written, so a peer that stalls that write (zero
        // window) holds back neither the release of the routes nor the GR
        // decision, and a session of the other role that establishes
        // meanwhile finds this one torn down, or is found live by it.
        let notification = {
            let gate = teardown_gate(&self.context);
            let _gate = lock_teardown_gate(&gate, self.remote_addr, "session end").await;
            let info = self.finish_session(reason.clone(), admin_down);
            let remote_addr = info.remote_addr;
            // A superseded session's end is not the peer's (RFC-006): the
            // routes it held were the live session's to keep. RFC 8538 §4
            // (RFC-008): a retired one's is, as its Peer was deleted under
            // it: under the N-bit its Cease goes out as a Hard Reset.
            let established = info.established && (!info.superseded || info.retired);
            let retained = info.negotiated_gr.is_some() || info.negotiated_llgr.is_some();
            // RFC 8538 §4 / §5.1 (RFC-008): every administrative Cease of an
            // N-bit session whose routes we flush is a Hard Reset.
            let notification = notification.map(|msg| {
                let inner = match &msg {
                    bgp::Message::Notification(n) => Some((
                        n.notification_code(),
                        n.notification_subcode(),
                        n.is_hard_reset(),
                    )),
                    _ => None,
                };
                let sent = final_notification(n_bit, established, retained, msg);
                if let (Some((code, subcode, false)), bgp::Message::Notification(n)) =
                    (inner, &sent)
                    && n.is_hard_reset()
                {
                    log::info!(
                        "peer {}: sending Cease/Hard Reset (inner {code}/{subcode}): N-bit negotiated, routes not retained",
                        self.remote_addr
                    );
                }
                sent
            });
            if info.retired {
                self.report_retired_session_down(reason, notification.as_ref());
            }
            apply_disconnect(&self.context, remote_addr, &self.tables, info).await;
            notification
        };
        if let (Some(msg), Some(stream)) = (notification.as_ref(), stream.as_mut()) {
            // RFC 4271 §8 sets no bound on this write, and a peer that never
            // reads (zero window) would keep this task, its socket and
            // buffers, and its reconnect below waiting for as long as it
            // ACKs our window probes (SEC-C03 / E2). The session's state is
            // released already; the write gets
            // `final_notification_write_bound`, then the connection is
            // dropped.
            let bound = final_notification_write_bound(self.negotiated_holdtime);
            if tokio::time::timeout(bound, self.send_final_notification(stream, msg))
                .await
                .is_err()
            {
                log::info!(
                    "peer {}: final NOTIFICATION not written within {}s (the peer does not read); closing the connection",
                    self.remote_addr,
                    bound.as_secs()
                );
                // SEC-C13: abortive close (SO_LINGER 0, RST): the unsent
                // data is discarded at once, instead of the kernel keeping
                // it and probing the zero window after the close.
                if let Err(e) = stream.set_zero_linger() {
                    log::debug!("peer {}: SO_LINGER 0: {e}", self.remote_addr);
                }
            }
        }
        drop(stream);
        self.after_disconnect(global, active_conn_tx).await;
    }

    /// RFC 7854 §4.9 (RFC-C10): the end of a session of a retired context
    /// (its Peer deleted, or stopped by StopBgp) reports that session down
    /// if nothing did yet (`PeerContext::bmp_peer_up`): StopBgp, or a
    /// session that ended before `RemovedPeer::finish` reached it. Reason 1
    /// with the NOTIFICATION it sends (`sent`), otherwise the reason of its
    /// end. A late end after `finish` finds nothing to answer and reports
    /// nothing, so a Peer added again for the address is not reported down
    /// (SEC-C08).
    fn report_retired_session_down(
        &self,
        reason: Option<crate::fsm::SessionDownReason>,
        sent: Option<&bgp::Message>,
    ) {
        let Some(generation) = self.generation else {
            return;
        };
        let up = self
            .context
            .lock()
            .unwrap()
            .bmp_peer_up
            .take_if(|u| u.generation == generation);
        if let Some(up) = up {
            let reason = match sent {
                Some(msg) => bmp::PeerDownReason::LocalNotification(msg.clone()),
                None => crate::bmp::session_down_to_bmp(reason),
            };
            self.tables
                .peer_down(up.peer_down(self.remote_addr, reason));
        }
    }

    /// The NOTIFICATION sent when the peer exceeds the prefix limit of
    /// `family`: Cease 6/1 with the AFI, SAFI and limit as its Data (RFC 4486
    /// §4, RFC-013). With the N-bit negotiated it goes out as a Hard Reset
    /// carrying the 6/1 (RFC 8538 §3.1, §5.1 suggests Hard Reset for
    /// subcode 1). A "Graceful" 6/1 would oblige us to keep the peer's routes
    /// as stale (RFC 8538 §4); they would then count against the limit of
    /// the next session too, and a peer whose new set fits the limit but
    /// differs from the old one would be refused on every reconnect.
    /// Without the N-bit a plain 6/1 already ends GR (RFC 8538 §1: RFC 4724
    /// follows the normal RFC 4271 procedures for a NOTIFICATION) and a
    /// Hard Reset SHOULD NOT be sent (RFC 8538 §4).
    ///
    /// The N-bit counts also when no GR family is in common (RFC-012). The
    /// wrap is done here, not left to `final_notification`: whether GR
    /// applies to the session's end depends on the NOTIFICATION itself.
    fn max_prefix_cease(&self, family: Family) -> bgp::Message {
        // RFC 4486 §4: the Data names the family and the upper bound that
        // `family` exceeded. A family without a limit cannot exceed one; the
        // Cease then goes without Data rather than with a made-up limit.
        let cease = match self.prefix_counters.get(&family) {
            Some((max, _)) => rustybgp_packet::Notification::cease_max_prefix(family, *max),
            None => rustybgp_packet::Notification::CeaseMaxPrefixReached { data: vec![] },
        };
        if self.session_n_bit() {
            bgp::Message::Notification(rustybgp_packet::Notification::hard_reset(&cease))
        } else {
            bgp::Message::Notification(cease)
        }
    }

    /// Releases the session's routes after it ended and returns what
    /// `apply_disconnect` needs. `admin_down` suppresses GR / LLGR. The
    /// caller holds the teardown gate.
    ///
    /// RFC-006: when a later session of the peer is live, this one was
    /// superseded. Everything keyed by the peer address (the event channel,
    /// Add-Path state, GR state, BMP) is then the live session's and is left
    /// alone; only the paths this session's own Sources still hold go, and
    /// the live session's prefix counters with them (RFC 4486 §4).
    ///
    /// Otherwise GR / LLGR eligibility is decided first, so that the peer's
    /// families are marked stale only when GR (or LLGR) applies to this
    /// disconnect, and dropped otherwise (RFC 4271 §8.2.2; RFC 4724 §4.2;
    /// RFC 8538 §3.2: a Hard Reset, sent or received, flushes the routes).
    /// The drop is a single pass under the same shard locks as the
    /// `peer_event_tx` removal in `unregister_peer`.
    fn finish_session(
        &mut self,
        shutdown_reason: Option<crate::fsm::SessionDownReason>,
        admin_down: bool,
    ) -> DisconnectInfo {
        let (superseded, retired, live, live_counters) = {
            let mut ctx = self.context.lock().unwrap();
            let live = ctx.live.as_ref().map(|l| l.generation);
            // SEC-C07 / SEC-C08: the Peer of a retired context was deleted;
            // its session's late end is not the peer's either.
            let superseded = self.established && (ctx.retired || live != self.generation);
            // RFC 7854 §4.9 (RFC-C10): the owner's end reports its session
            // down below; its Peer Up is answered.
            if !superseded && let Some(generation) = self.generation {
                ctx.bmp_peer_up.take_if(|u| u.generation == generation);
            }
            (superseded, ctx.retired, live, ctx.live_counters())
        };
        if superseded {
            let sources: Vec<(Family, Arc<table::Source>)> = self
                .source
                .iter()
                .map(|(f, s)| (*f, Arc::clone(s)))
                .collect();
            self.peer_event_rx = None;
            self.negotiated_gr = None;
            self.negotiated_llgr = None;
            let dropped = self
                .tables
                .drop_source_paths(&sources, live_counters.as_ref());
            // SEC-C08 (RFC 4271 §8.2.2): the deleted peer's address-keyed
            // state (event channel, Add-Path state) goes only if no session
            // of a Peer added again for the address took it over: only the
            // entry whose receiver is gone (this session dropped its own
            // above).
            if retired {
                self.tables.unregister_closed_peer(self.remote_addr);
            }
            log::debug!(
                "peer {}: superseded session teardown (generation {}, live {}, retired {}): dropped {} own paths",
                self.remote_addr,
                self.generation
                    .map_or_else(|| "-".to_string(), |g| g.to_string()),
                live.map_or_else(|| "-".to_string(), |g| g.to_string()),
                retired,
                dropped
            );
            return DisconnectInfo {
                role: self.role,
                remote_addr: self.remote_addr,
                export_map: std::mem::take(&mut self.export_map),
                negotiated_gr: None,
                negotiated_llgr: None,
                established: self.established,
                prefix_counters: self.prefix_counters.clone(),
                dropped_families: Vec::new(),
                superseded: true,
                retired,
                conn_arbiter: Arc::clone(&self.conn_arbiter),
                sources: Vec::new(),
                stale_routes_time: self.stale_routes_time,
            };
        }

        // RFC 4724 §4.2 / RFC 8538 §4: GR applies to this end; LLGR follows
        // the same eligibility rules (RFC 9494 §4.2), with the N-bit also
        // when no GR family is in common (RFC-012).
        let applies = !admin_down && gr_applies(&shutdown_reason, self.session_n_bit());
        let negotiated_gr = self.negotiated_gr.take().filter(|_| applies);
        let negotiated_llgr = self.negotiated_llgr.take().filter(|_| applies);

        // All per-family Sources share the same peer-level fields; use any for BMP.
        let mut dropped_families = Vec::new();
        if let Some(any_source) = self.source.values().next().cloned() {
            let drop_families = families_to_drop_on_disconnect(
                self.source.keys(),
                negotiated_gr.as_ref(),
                negotiated_llgr.as_ref(),
            );
            let stale_families: Vec<Family> = negotiated_gr
                .as_ref()
                .map(|g| g.families.clone())
                .unwrap_or_default();
            // RFC 4724 §4.2 / PERF-001: the routes of the GR families are
            // kept as stale. This session's own Sources are marked, which is
            // O(families) and cannot touch a path of any other session.
            // Paths of an earlier session still pending keep their state:
            // GR stale ones are already marked, and LLGR stale ones stay
            // under their running LLGR stale timer (RFC 9494 §4.2), which
            // the GrState drives.
            for family in &stale_families {
                if let Some(source) = self.source.get(family) {
                    source.mark_stale();
                }
            }
            let bmp_reason = crate::bmp::session_down_to_bmp(shutdown_reason);
            self.peer_event_rx = None;
            self.tables
                .unregister_peer(self.remote_addr, &drop_families);
            self.tables.peer_down(PeerDownData {
                peer_addr: any_source.remote_addr,
                peer_asn: any_source.remote_asn,
                peer_id: any_source.router_id,
                uptime: self.state.peer_up_at.load(Ordering::Relaxed),
                reason: bmp_reason,
            });
            dropped_families = drop_families;
        }
        DisconnectInfo {
            role: self.role,
            remote_addr: self.remote_addr,
            export_map: std::mem::take(&mut self.export_map),
            negotiated_gr,
            negotiated_llgr,
            established: self.established,
            prefix_counters: self.prefix_counters.clone(),
            dropped_families,
            superseded: false,
            retired,
            conn_arbiter: Arc::clone(&self.conn_arbiter),
            sources: self.source.values().cloned().collect(),
            stale_routes_time: self.stale_routes_time,
        }
    }

    async fn run(mut self, global: GlobalHandle, active_conn_tx: mpsc::UnboundedSender<TcpStream>) {
        // GR / LLGR eligibility (admin-down included) is decided inside
        // session_loop, before the routes are released.
        let end = self.session_loop(&global).await;
        self.close_session(end, &global, active_conn_tx).await;
    }

    /// The peer's GR, RTC and FSM-slot cleanup, the Selection Deferral
    /// bookkeeping and the reconnect, for a session whose routes
    /// `finish_session` released. Lets tests drive a session's end without
    /// a live TCP connection; `close_session` runs the same two steps with
    /// the NOTIFICATION write in between.
    #[cfg(test)]
    async fn end_session(
        &mut self,
        info: DisconnectInfo,
        global: &GlobalHandle,
        active_conn_tx: mpsc::UnboundedSender<TcpStream>,
    ) {
        let remote_addr = info.remote_addr;
        apply_disconnect(&self.context, remote_addr, &self.tables, info).await;
        self.after_disconnect(global, active_conn_tx).await;
    }

    /// The part of a session's end that takes the global lock: the peer's
    /// reset (or the removal of a dynamic neighbor), the reconnect, and
    /// leaving our Selection Deferral. Runs without the teardown gate,
    /// after the final NOTIFICATION, however its write ended.
    ///
    /// SEC-C01 (RFC 4271 §8 / §6.8): whether a session of the peer remains
    /// is decided here, under the global write lock, which
    /// `accept_connection` holds while it installs a new session's close
    /// channel; not in the teardown, before the write. A session that took
    /// the freed slot meanwhile then keeps its close channel and gRPC state,
    /// and its Peer. Lock order: global → PeerContext → ConnArbiter, the
    /// same as `accept_connection`; no gate.
    async fn after_disconnect(
        &mut self,
        global: &GlobalHandle,
        active_conn_tx: mpsc::UnboundedSender<TcpStream>,
    ) {
        let remote_addr = self.remote_addr;
        let (rd_outputs, removed) = {
            assert_no_teardown_gate_held("after_disconnect");
            let mut server = global.write().await;
            // The Peer of this session, if it was not deleted (and maybe
            // added again with a new context) meanwhile: whether it is a
            // dynamic neighbor.
            let dynamic = server
                .peers
                .get(&remote_addr)
                .filter(|p| Arc::ptr_eq(&p.context, &self.context))
                .map(|p| p.config.delete_on_disconnected);
            // SEC-C14 (L2), NIST 800-53 AC-3: only a dynamic neighbor that
            // a dynamic range still admits is kept for its graceful restart.
            // One that was up when its range went (K4 leaves those alone)
            // would be refused at accept anyway; it is purged and removed
            // instead of retaining its routes for the Restart Time plus the
            // LLST.
            let in_range = dynamic == Some(true) && server.in_dynamic_range(remote_addr);
            let (no_sessions, leave_deferral, keep_for_gr, purge) = {
                let mut ctx = self.context.lock().unwrap();
                let no_sessions = ctx.no_sessions();
                // RFC 4724 §4.1 (Restarting Speaker, SEC-014): the peer
                // leaves our Selection Deferral when its last session has
                // ended and one of its sessions reached Established
                // (`apply_disconnect` recorded that as owed). A session that
                // reached Established since then cleared it.
                let leave_deferral =
                    no_sessions && std::mem::take(&mut ctx.deferral_withdraw_pending);
                // SEC-C02 (RFC 4724 §4.2, RFC 9494 §4.2): a dynamic neighbor
                // whose helper state still runs is kept, with this context,
                // for the peer to come back to; the timer that ends that
                // state removes it (`reap_kept_dynamic_peer`). Decided in
                // the same PeerContext section as the timer's check.
                let helper = no_sessions && dynamic == Some(true) && ctx.helper_pending();
                let keep_for_gr = helper && in_range;
                if keep_for_gr {
                    ctx.reap_global = Some(Arc::downgrade(global));
                }
                (
                    no_sessions,
                    leave_deferral,
                    keep_for_gr,
                    helper && !in_range,
                )
            };
            let mut removed = None;
            match dynamic {
                Some(false) if no_sessions => {
                    if let Some(peer) = server.peers.get_mut(&remote_addr) {
                        peer.clear_session_state();
                        enable_active_connect(peer, active_conn_tx);
                    }
                }
                Some(true) if keep_for_gr => {
                    if let Some(peer) = server.peers.get_mut(&remote_addr) {
                        peer.clear_session_state();
                    }
                }
                Some(true) if purge => {
                    if let Some(mut peer) = server.peers.remove(&remote_addr) {
                        log::info!(
                            "dynamic neighbor {remote_addr}: no dynamic range covers it any more; removed with its helper state"
                        );
                        removed = Some(peer.retire(remote_addr));
                    }
                    server.rebuild_local_cluster_ids();
                }
                Some(true) if no_sessions => {
                    server.peers.remove(&remote_addr);
                    server.rebuild_local_cluster_ids();
                }
                _ => {}
            }
            let rd_outputs = match &mut server.selection_deferral {
                Some(rd) if leave_deferral => {
                    rd.process(crate::gr::RestartingInput::PeerWithdrawn(remote_addr))
                }
                _ => vec![],
            };
            (rd_outputs, removed)
        };
        // SEC-C14 (L2), PERF-C05: the purge waits for the teardown gate,
        // after the global lock is released.
        if let Some(removed) = removed {
            removed.finish(&self.tables).await;
        }
        // RFC 4724 §4.1: after the global lock is released (this takes it).
        process_restarting_outputs(rd_outputs, global, &self.tables).await;
    }
}

/// The bound on the write of a session's final NOTIFICATION (SEC-C03): the
/// lower of the negotiated hold time, after which the peer would have
/// dropped the session anyway (RFC 4271 §4.2), and 10 s; 10 s when no hold
/// time was negotiated (0: disabled, or the session never reached
/// Established).
fn final_notification_write_bound(negotiated_holdtime: u64) -> Duration {
    const MAX: Duration = Duration::from_secs(10);
    match negotiated_holdtime {
        0 => MAX,
        secs => Duration::from_secs(secs).min(MAX),
    }
}

/// How `session_loop` ended.
struct SessionEnd {
    /// `None` when the session never ran (no usable socket).
    reason: Option<crate::fsm::SessionDownReason>,
    /// The final NOTIFICATION, sent after the teardown.
    notification: Option<bgp::Message>,
    stream: Option<TcpStream>,
}

/// Cleans up after a BGP session ends: updates the FSM slot, handles the GR
/// state machine, discards the session's export_map, and records that the
/// peer's withdrawal from our Selection Deferral is owed when the session
/// reached Established (`PeerSession::after_disconnect` sends it once no
/// session remains).
///
/// In `PeerSession::close_session` this runs under the teardown gate. The
/// PeerContext lock is held only to decide; the table walks run after it is
/// released (PERF-004).
///
/// Extracted from `PeerSession::run()` so that both GR and non-GR paths can
/// be tested without a live TCP connection.
async fn apply_disconnect(
    context: &Arc<std::sync::Mutex<PeerContext>>,
    remote_addr: IpAddr,
    tables: &TableHandle,
    mut info: DisconnectInfo,
) {
    // Table work decided under ctx, done after it is released.
    let mut gr_work: Option<GrTableWork> = None;
    let mut stale_walk: Option<(Vec<Family>, Vec<Family>)> = None;
    {
        let mut ctx = context.lock().unwrap();
        // RFC-006: a superseded session's end is not the peer's: the peer
        // is up on the live session.
        let established = info.established && !info.superseded;

        {
            // SEC-C11 (RFC 4271 §8, §6.8): the slot of the arbiter this
            // session ran on; after an UpdatePeer swap the context's is a
            // newer session's.
            let mut arb = info.conn_arbiter.lock().unwrap();
            match info.role {
                crate::fsm::Role::Active => {
                    arb.active_close_tx = None;
                    arb.active_join_handle = None;
                }
                crate::fsm::Role::Passive => {
                    arb.passive_close_tx = None;
                    arb.passive_join_handle = None;
                }
            }
            // Ensure the FSM slot is cleared regardless of how the session
            // ended.  Most paths (I/O errors, hold-timer, admin-shutdown) route
            // through the FSM and clear the slot via close_connection(); this
            // call is a fallback for paths that set self.shutdown directly
            // (LocalNotification, FsmError from parse, SendMessage cease).
            // If the slot is already None process() is a no-op.
            let _ = arb.process(info.role, crate::fsm::Input::Disconnected);
        }

        if info.superseded {
            // RFC-006 / RFC 4724 §4.2: a later session of the peer is live,
            // and the GR state, the timers and the RTC state are its own:
            // this end feeds none of them. `finish_session` removed the
            // paths this session still held.
            drop(info.export_map);
        } else if info.negotiated_gr.is_some() || info.negotiated_llgr.is_some() {
            // GR and/or LLGR active (we are the helper; the peer is the restarting speaker):
            // advance the GR state machine to arm the restart timer, then wait
            // for the peer to reconnect and re-send its routes.
            //
            // The peer crashed and its RIB is now empty.  When it reconnects it
            // must learn all routes from us again, so the next session must send
            // a full update -- exactly the same as a brand-new session.  Keeping
            // the old export_map would cause the new session to treat those routes
            // as "already sent" and skip re-advertising them to the peer, leaving
            // the peer with an incomplete RIB after recovery.  Drop it so that
            // the next session starts with a clean slate.
            //
            // The stale-route side (routes received FROM the peer) is handled
            // separately: finish_session() marked this session's Sources stale.
            ctx.live = None;
            ctx.cancel_gr_timer();
            // RTC: GrHelperStarted keeps Active state or resets AwaitingEor to Inactive.
            let rtc_outputs = ctx.rtc_state.process(crate::rtc::RtcInput::GrHelperStarted);
            if rtc_outputs
                .iter()
                .any(|o| matches!(o, crate::rtc::RtcOutput::StopTimer))
            {
                ctx.cancel_rtc_timer();
            }

            let llgr_params = info
                .negotiated_llgr
                .take()
                .map(|llgr| crate::gr::LlgrParams {
                    families: llgr.families,
                });
            let outputs = ctx.gr_state.process(crate::gr::GrInput::SessionDropped {
                gr: info.negotiated_gr.as_ref().map(|gr| crate::gr::GrParams {
                    families: gr.families.clone(),
                    restart_time: gr.restart_time,
                    stale_time: info.stale_routes_time,
                    n_bit: gr.notification_enabled,
                }),
                llgr: llgr_params,
            });
            gr_work = Some(take_gr_outputs(
                &mut ctx,
                context,
                tables,
                remote_addr,
                &outputs,
            ));
            drop(info.export_map);
        } else if !info.established {
            // RFC 4724 §4.2 (also RFC 8538 §4.1, RFC 9494 §4.2): a connection
            // that ended before Established (OPEN error, Cease, hold timer in
            // OpenSent / OpenConfirm, collision loser) did not re-establish the
            // session. It never fed the GR or RTC state, so it leaves them
            // alone: the restart timer must still remove the stale routes if
            // the peer stays down, and LLGR must still start or keep running.
            // It must not reset the RTC state either: when it lost a collision
            // to an Established session (RFC 4271 §6.8), that state is the live
            // session's RT filter or its pending VPN export (RFC 4684 §6).
            // It held no routes and its export_map is empty.
            drop(info.export_map);
        } else {
            // Normal disconnect (no GR): the peer's routes were already removed
            // from the RIB in finish_session().  The next session must also send a
            // full update, so the export_map is discarded here and the next
            // session starts with an empty one.
            //
            // RFC 4724 §4.2 / RFC 9494 §4.2: the session reached Established and
            // GR / LLGR does not apply to its end, so the peer is not restarting
            // any more: GrState goes Idle (gRPC `peer_restarting` reads it), its
            // timers stop, and the stale paths it still tracks for families this
            // session did not carry are removed too. RFC-006: this session is
            // the live one (`finish_session` sorted out a superseded end), so
            // the GR and RTC state reset here is its own.
            ctx.live = None;
            // Leftover restart timer from a cycle that never recovered (kept
            // from before; GrState Idle has none).
            ctx.cancel_gr_timer();
            let outputs = ctx
                .gr_state
                .process(crate::gr::GrInput::SessionEndedWithoutGr);
            // The timers only (RFC 9494 §4.2: the LLGR stale timers that ran
            // on after the re-establishment, RFC 8538 §4.1: the stale
            // timer); the table work is the walk below, which leaves out
            // the families `finish_session` already dropped.
            take_gr_outputs(&mut ctx, context, tables, remote_addr, &outputs);
            // `finish_session` already dropped every family the session carried
            // (stale paths included), so only the families the GR state tracks
            // but the session did not carry are walked; after a typical Hard
            // Reset before End-of-RIB that is none. PERF-004: the walk runs
            // below, after the PeerContext lock is released; the teardown gate
            // still keeps the next establishment (which seeds its prefix
            // counters from the RIB) and the timers out until it is done.
            stale_walk = Some(stale_families_left_to_walk(
                &outputs,
                &info.dropped_families,
            ));
            // RTC: complete drop -- reset state to Inactive and cancel timer.
            ctx.rtc_state.process(crate::rtc::RtcInput::SessionDropped);
            ctx.cancel_rtc_timer();
            drop(info.export_map);
        }

        // RFC 4724 §4.1 (Restarting Speaker): the peer leaves our Selection
        // Deferral only when its last session has ended and one of its
        // sessions ended after reaching Established. A connection that failed
        // before Established (a collision loser, an early attempt that failed
        // at OPEN) is not the peer going away: the peer may still come up, or
        // already be up on the other role, and send End-of-RIB. An
        // Established session's end makes the withdrawal owed, and whichever
        // end then finds no session left sends it (SEC-014). SEC-C01: that
        // check runs in `PeerSession::after_disconnect`, under the global
        // lock, after the final NOTIFICATION; a session that reaches
        // Established before then clears what is owed.
        if established {
            ctx.deferral_withdraw_pending = true;
        }
    }
    // RFC 9494 §4.2: the LLGR families' retained paths (this session's and
    // those already stale) become LLGR stale and the NO_LLGR ones go; RFC
    // 4724 §4.2: at a consecutive restart without the N-bit, the routes
    // still stale from the previous restart go in the families LLGR does
    // not cover, but not those of this session, which `finish_session` just
    // marked stale. The timers armed above cannot act before: they take the
    // teardown gate first.
    if let Some(work) = gr_work {
        let removed = run_gr_table_work(context, tables, remote_addr, &work, &info.sources, None);
        if !work.gr_only_stale.is_empty() {
            log::info!(
                "peer {remote_addr}: restarted again before End-of-RIB without the N-bit: deleted {removed} routes still stale from the previous restart (RFC 4724 §4.2)"
            );
        }
        if !work.drop.is_empty() {
            log::info!(
                "peer {remote_addr}: reset before End-of-RIB after the LLGR stale timer of {:?} expired: deleted its routes (RFC 9494 §4.2)",
                work.drop
            );
        }
    }
    if let Some((delete_families, delete_llgr_families)) = stale_walk {
        drop_stale_left(
            context,
            tables,
            remote_addr,
            &delete_families,
            &delete_llgr_families,
            &info.prefix_counters,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use tokio::io::AsyncReadExt;

    #[tokio::test]
    async fn timer_sleep_zero_never_fires() {
        // Hold time 0 (RFC 4271 §4.4) must disarm the timer, not fire at once.
        let r = tokio::time::timeout(Duration::from_millis(50), timer_sleep(0)).await;
        assert!(r.is_err(), "zero-second session timer must be disabled");
    }

    #[tokio::test]
    async fn active_connect_bind_device_failure_does_not_fall_back() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut params = default_peer_params("127.0.0.1".parse().unwrap());
        params.remote_port = listener.local_addr().unwrap().port();
        params.bind_interface = Some("rbgp-no-device".into());
        params.connect_retry_time = 0;
        let (tx, mut rx) = mpsc::unbounded_channel();
        let global = make_global();
        global.write().await.add_peer(params, Some(tx)).unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(150), listener.accept())
                .await
                .is_err(),
            "a failed device bind must not fall back to an unbound connection"
        );
        assert!(rx.try_recv().is_err());
        let join_handle = {
            let g = global.read().await;
            let mut ctx = g.peers[&"127.0.0.1".parse().unwrap()]
                .context
                .lock()
                .unwrap();
            let handle = ctx.active_connect_join_handle.take().unwrap();
            assert!(!handle.is_finished(), "socket setup errors must retry");
            ctx.active_connect_cancel_tx.take();
            handle
        };
        tokio::time::timeout(Duration::from_secs(2), join_handle)
            .await
            .expect("retry loop must remain cancellable")
            .unwrap();
    }

    #[test]
    fn local_address_config_api_validation_and_inheritance() {
        for (remote, local) in [
            ("192.0.2.1", "192.0.2.2"),
            ("2001:db8::1", "2001:db8::2"),
            ("fe80::1", "fe80::2%lo"),
            ("192.0.2.1", "0.0.0.0"),
            ("2001:db8::1", "::"),
            ("192.0.2.1", ""),
        ] {
            let text = format!(
                r#"
[config]
neighbor-address = "{remote}"
peer-as = 65001
[transport.config]
local-address = "{local}"
"#
            );
            let conf: config::Neighbor = toml::from_str(&text).unwrap();
            let params = PeerParams::try_from(&conf).unwrap();
            assert_eq!(
                params.local_address.as_deref(),
                if local.is_empty() { None } else { Some(local) }
            );
            let api = local_address_api_peer(remote, local, 179);
            let params = PeerParams::try_from(&api).unwrap();
            assert_eq!(
                params.local_address.as_deref(),
                if local.is_empty() { None } else { Some(local) }
            );
        }
        for value in [
            "garbage",
            "192.0.2.2/32",
            "2001:db8::1",
            "192.0.2.2%lo",
            "fe80::1%",
            "fe80::1%lo%extra",
        ] {
            assert!(
                PeerParams::try_from(&local_address_api_peer("192.0.2.1", value, 179)).is_err(),
                "{value}"
            );
            let mut conf = make_minimal_neighbor_config("192.0.2.1");
            conf.transport = Some(config::Transport {
                config: Some(config::TransportConfig {
                    local_address: Some(value.into()),
                    ..Default::default()
                }),
                ..Default::default()
            });
            assert!(PeerParams::try_from(&conf).is_err(), "{value}");
        }
        let mut group = make_pg_for_apply();
        group.local_address = Some("192.0.2.2".into());
        let mut params = default_peer_params("192.0.2.1".parse().unwrap());
        params.apply_peer_group(&group);
        assert_eq!(params.local_address.as_deref(), Some("192.0.2.2"));
        params.local_address = Some("0.0.0.0".into());
        params.apply_peer_group(&group);
        assert_eq!(params.local_address.as_deref(), Some("0.0.0.0"));
    }

    fn local_address_api_peer(remote: &str, local: &str, port: u16) -> api::Peer {
        api::Peer {
            conf: Some(api::PeerConf {
                neighbor_address: remote.into(),
                peer_asn: 65001,
                ..Default::default()
            }),
            transport: Some(api::Transport {
                local_address: local.into(),
                remote_port: port.into(),
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn local_address_active_socket_binding() {
        // 127.0.0.2 proves the configured address wins over OS source selection.
        for (remote, source) in [
            ("127.0.0.1", "127.0.0.2"),
            ("::1", "::1"),
            ("127.0.0.1", "0.0.0.0"),
            ("::1", "::"),
            ("::1", "0.0.0.0"),
            ("127.0.0.1", "::"),
            ("127.0.0.1", "::ffff:127.0.0.2"),
            ("127.0.0.1", ""),
        ] {
            let listener = TcpListener::bind(format!(
                "{}:0",
                if remote == "::1" { "[::1]" } else { remote }
            ))
            .await
            .unwrap();
            let addr = listener.local_addr().unwrap();
            let params =
                PeerParams::try_from(&local_address_api_peer(remote, source, addr.port())).unwrap();
            let (tx, mut rx) = mpsc::unbounded_channel();
            let global = make_global();
            global.write().await.add_peer(params, Some(tx)).unwrap();
            let (incoming, observed) =
                tokio::time::timeout(Duration::from_secs(2), listener.accept())
                    .await
                    .unwrap()
                    .unwrap();
            let outgoing = tokio::time::timeout(Duration::from_secs(2), rx.recv())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(observed.ip(), outgoing.local_addr().unwrap().ip());
            if source == "127.0.0.2" || source == "::1" {
                assert_eq!(observed.ip().to_string(), source);
            }
            drop((incoming, outgoing));
        }
    }

    #[tokio::test]
    async fn local_address_bind_failure_does_not_fall_back() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let params = PeerParams::try_from(&local_address_api_peer(
            "127.0.0.1",
            "192.0.2.254",
            listener.local_addr().unwrap().port(),
        ))
        .unwrap();
        let (tx, mut rx) = mpsc::unbounded_channel();
        let global = make_global();
        global.write().await.add_peer(params, Some(tx)).unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(150), listener.accept())
                .await
                .is_err()
        );
        assert!(rx.try_recv().is_err());
        let g = global.read().await;
        let p = g.peers.get(&"127.0.0.1".parse().unwrap()).unwrap();
        let mut ctx = p.context.lock().unwrap();
        assert!(
            !ctx.active_connect_join_handle
                .as_ref()
                .unwrap()
                .is_finished(),
            "retry loop must survive bind errors"
        );
        ctx.active_connect_cancel_tx.take();
    }

    #[tokio::test]
    async fn local_address_passive_checks_before_session_state_changes() {
        for (configured, bind_interface, accepted) in [
            (None, None, true),
            (Some("0.0.0.0"), None, true),
            (Some("127.0.0.1"), None, true),
            (Some("127.0.0.2"), None, false),
            (Some("127.0.0.2"), Some("vrf-test"), true),
        ] {
            let global = make_global();
            let tables = make_tables();
            let (client, server) = loopback_pair().await;
            let remote = client.local_addr().unwrap().ip();
            let mut params = default_peer_params(remote);
            params.local_address = configured.map(str::to_string);
            params.bind_interface = bind_interface.map(str::to_string);
            global.write().await.add_peer(params, None).unwrap();
            let session =
                accept_connection(&global, &tables, server, crate::fsm::Role::Passive).await;
            assert_eq!(
                session.is_some(),
                accepted,
                "{configured:?} {bind_interface:?}"
            );
            if !accepted {
                assert_eq!(
                    global.read().await.peers[&remote]
                        .state
                        .fsm
                        .load(Ordering::Relaxed),
                    SessionState::Idle as u8
                );
            }
        }
    }

    #[test]
    fn local_address_ipv6_scope_and_wildcard_matching() {
        let scope = nix::net::if_::if_nametoindex("lo").unwrap();
        let named = peer::local_socket_address("fe80::1%lo").unwrap();
        assert_eq!(
            named,
            peer::local_socket_address(&format!("fe80::1%{scope}")).unwrap()
        );
        assert!(peer::accepts_local_address(Some("fe80::1%lo"), named, None));
        assert!(!peer::accepts_local_address(
            Some("fe80::1%lo"),
            "[fe80::1]:179".parse().unwrap(),
            None
        ));
        assert!(peer::accepts_local_address(Some("::"), named, None));
        assert!(peer::local_socket_address("fe80::1%rustybgp-no-such-interface").is_err());
    }

    #[tokio::test]
    async fn local_address_update_restarts_idle_dial_and_reports_setting() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (tx, mut rx) = mpsc::unbounded_channel();
        let svc = GrpcService::new(
            Arc::new(tokio::sync::Notify::new()),
            tx,
            make_global(),
            make_tables(),
        );
        let remote = "127.0.0.1".parse().unwrap();
        let initial = local_address_api_peer("127.0.0.1", "192.0.2.254", port);
        svc.add_peer(tonic::Request::new(api::AddPeerRequest {
            peer: Some(initial),
        }))
        .await
        .unwrap();
        {
            let g = svc.global.read().await;
            let report = api::Peer::from(&g.peers[&remote].view(false));
            assert_eq!(report.transport.unwrap().local_address, "192.0.2.254");
        }
        // A source-only change on an idle active peer must restart its dial loop.
        svc.update_peer(tonic::Request::new(api::UpdatePeerRequest {
            peer: Some(local_address_api_peer("127.0.0.1", "127.0.0.2", port)),
            ..Default::default()
        }))
        .await
        .unwrap();
        let (_incoming, addr) = tokio::time::timeout(Duration::from_secs(2), listener.accept())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(addr.ip().to_string(), "127.0.0.2");
        let _outgoing = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .unwrap()
            .unwrap();
        let g = svc.global.read().await;
        assert_eq!(
            api::Peer::from(&g.peers[&remote].view(false))
                .transport
                .unwrap()
                .local_address,
            "127.0.0.2"
        );
    }

    #[tokio::test]
    async fn local_address_update_tears_down_existing_session() {
        let svc = make_grpc_service();
        let mut initial = local_address_api_peer("192.0.2.1", "192.0.2.2", 179);
        initial.transport.as_mut().unwrap().passive_mode = true;
        svc.add_peer(tonic::Request::new(api::AddPeerRequest {
            peer: Some(initial.clone()),
        }))
        .await
        .unwrap();
        let (tx, mut rx) = tokio::sync::oneshot::channel();
        let remote = "192.0.2.1".parse().unwrap();
        svc.global.read().await.peers[&remote]
            .context
            .lock()
            .unwrap()
            .conn_arbiter
            .lock()
            .unwrap()
            .passive_close_tx = Some(tx);
        // Unchanged config preserves the session.
        svc.update_peer(tonic::Request::new(api::UpdatePeerRequest {
            peer: Some(initial.clone()),
            ..Default::default()
        }))
        .await
        .unwrap();
        assert!(matches!(
            rx.try_recv(),
            Err(tokio::sync::oneshot::error::TryRecvError::Empty)
        ));
        initial.transport.as_mut().unwrap().local_address = "192.0.2.3".into();
        svc.update_peer(tonic::Request::new(api::UpdatePeerRequest {
            peer: Some(initial),
            ..Default::default()
        }))
        .await
        .unwrap();
        assert!(matches!(rx.try_recv(), Ok(CloseReason::SendMessage(_))));
    }

    #[tokio::test]
    async fn local_address_peer_group_api_and_dynamic_neighbor() {
        let svc = make_grpc_service();
        let mut group = api::PeerGroup {
            conf: Some(api::PeerGroupConf {
                peer_group_name: "source".into(),
                peer_asn: 65001,
                ..Default::default()
            }),
            transport: Some(api::Transport {
                local_address: "127.0.0.2".into(),
                passive_mode: true,
                ..Default::default()
            }),
            ..Default::default()
        };
        svc.add_peer_group(tonic::Request::new(api::AddPeerGroupRequest {
            peer_group: Some(group.clone()),
        }))
        .await
        .unwrap();
        let mut request = local_address_api_peer("127.0.0.1", "", 179);
        request.conf.as_mut().unwrap().peer_group = "source".into();
        request.transport.as_mut().unwrap().passive_mode = true;
        svc.add_peer(tonic::Request::new(api::AddPeerRequest {
            peer: Some(request),
        }))
        .await
        .unwrap();
        let remote = "127.0.0.1".parse().unwrap();
        assert_eq!(
            svc.global.read().await.peers[&remote]
                .config
                .local_address
                .as_deref(),
            Some("127.0.0.2")
        );
        {
            let mut global = svc.global.write().await;
            global.peers.remove(&remote);
            global
                .peer_group
                .get_mut("source")
                .unwrap()
                .dynamic_peers
                .push(DynamicPeer {
                    prefix: "127.0.0.0/8".parse().unwrap(),
                });
        }
        let (_client, server) = loopback_pair().await;
        assert!(
            accept_connection(&svc.global, &svc.tables, server, crate::fsm::Role::Passive)
                .await
                .is_none()
        );
        assert!(
            svc.global.read().await.peers.is_empty(),
            "wrong destination must not create a dynamic peer"
        );
        group.transport.as_mut().unwrap().local_address = "127.0.0.1".into();
        svc.update_peer_group(tonic::Request::new(api::UpdatePeerGroupRequest {
            peer_group: Some(group),
            ..Default::default()
        }))
        .await
        .unwrap();
        let (_client, server) = loopback_pair().await;
        assert!(
            accept_connection(&svc.global, &svc.tables, server, crate::fsm::Role::Passive)
                .await
                .is_some()
        );
        assert_eq!(
            svc.global.read().await.peers[&remote]
                .config
                .local_address
                .as_deref(),
            Some("127.0.0.1")
        );
    }

    /// AfiSafi for `(afi, safi)` carrying a gRPC `PrefixLimit` when `limit` is
    /// `Some`. `PrefixLimit.family` is set to an unrelated family on purpose:
    /// GoBGP keys the limit by `AfiSafi.config.family` and ignores it.
    fn prefix_limit_afi_safi(
        afi: api::family::Afi,
        safi: api::family::Safi,
        limit: Option<u32>,
    ) -> api::AfiSafi {
        api::AfiSafi {
            config: Some(api::AfiSafiConfig {
                family: Some(api::Family {
                    afi: afi as i32,
                    safi: safi as i32,
                }),
                ..Default::default()
            }),
            prefix_limits: limit.map(|max_prefixes| api::PrefixLimit {
                family: Some(api::Family {
                    afi: api::family::Afi::L2vpn as i32,
                    safi: api::family::Safi::Evpn as i32,
                }),
                max_prefixes,
                shutdown_threshold_pct: 80,
            }),
            ..Default::default()
        }
    }

    fn prefix_limit_api_peer(remote: &str, afi_safis: Vec<api::AfiSafi>) -> api::Peer {
        let mut p = local_address_api_peer(remote, "", 179);
        p.transport.as_mut().unwrap().passive_mode = true;
        p.afi_safis = afi_safis;
        p
    }

    #[tokio::test]
    async fn grpc_add_peer_sets_prefix_limits_per_afi_safi() {
        use api::family::{Afi, Safi};
        let svc = make_grpc_service();
        let request = prefix_limit_api_peer(
            "192.0.2.1",
            vec![
                prefix_limit_afi_safi(Afi::Ip, Safi::Unicast, Some(100)),
                prefix_limit_afi_safi(Afi::Ip6, Safi::Unicast, Some(200)),
                prefix_limit_afi_safi(Afi::Ip, Safi::MplsVpn, Some(300)),
            ],
        );
        svc.add_peer(tonic::Request::new(api::AddPeerRequest {
            peer: Some(request),
        }))
        .await
        .unwrap();
        let remote: IpAddr = "192.0.2.1".parse().unwrap();
        let g = svc.global.read().await;
        let limits = &g.peers[&remote].config.prefix_limits;
        assert_eq!(limits.get(&Family::IPV4).copied(), Some(100));
        assert_eq!(limits.get(&Family::IPV6).copied(), Some(200));
        assert_eq!(limits.get(&Family::IPV4_VPN).copied(), Some(300));
        assert_eq!(limits.len(), 3, "PrefixLimit.family must not add a key");
    }

    #[tokio::test]
    async fn grpc_add_peer_zero_max_prefixes_is_no_limit() {
        use api::family::{Afi, Safi};
        let svc = make_grpc_service();
        let request = prefix_limit_api_peer(
            "192.0.2.1",
            vec![
                // GoBGP isPrefixLimit: max_prefixes 0 means no limit.
                prefix_limit_afi_safi(Afi::Ip, Safi::Unicast, Some(0)),
                // A PrefixLimit message with every field at its default.
                api::AfiSafi {
                    prefix_limits: Some(api::PrefixLimit::default()),
                    ..prefix_limit_afi_safi(Afi::Ip6, Safi::Unicast, None)
                },
                prefix_limit_afi_safi(Afi::Ip, Safi::MplsVpn, None),
            ],
        );
        svc.add_peer(tonic::Request::new(api::AddPeerRequest {
            peer: Some(request),
        }))
        .await
        .unwrap();
        let remote: IpAddr = "192.0.2.1".parse().unwrap();
        let g = svc.global.read().await;
        assert!(g.peers[&remote].config.prefix_limits.is_empty());
    }

    #[tokio::test]
    async fn grpc_update_peer_replaces_config_file_prefix_limit() {
        use api::family::{Afi, Safi};
        let svc = make_grpc_service();
        let params = make_peer_params(
            r#"
[config]
neighbor-address = "192.0.2.1"
peer-as = 65001

[transport.config]
passive-mode = true

[[afi-safis]]
[afi-safis.config]
afi-safi-name = "ipv4-unicast"
[afi-safis.ipv4-unicast.prefix-limit.config]
max-prefixes = 1000
"#,
        );
        svc.global.write().await.add_peer(params, None).unwrap();
        async fn limit(svc: &GrpcService) -> Option<u32> {
            let remote: IpAddr = "192.0.2.1".parse().unwrap();
            svc.global.read().await.peers[&remote]
                .config
                .prefix_limits
                .get(&Family::IPV4)
                .copied()
        }
        assert_eq!(limit(&svc).await, Some(1000));

        let update = |max: Option<u32>| api::UpdatePeerRequest {
            peer: Some(prefix_limit_api_peer(
                "192.0.2.1",
                vec![prefix_limit_afi_safi(Afi::Ip, Safi::Unicast, max)],
            )),
            ..Default::default()
        };
        // Same limit in the request: kept.
        svc.update_peer(tonic::Request::new(update(Some(1000))))
            .await
            .unwrap();
        assert_eq!(limit(&svc).await, Some(1000));
        // Different limit: replaced.
        svc.update_peer(tonic::Request::new(update(Some(50))))
            .await
            .unwrap();
        assert_eq!(limit(&svc).await, Some(50));
        // No prefix_limits: cleared (GoBGP updatePrefixLimitConfig full replace).
        svc.update_peer(tonic::Request::new(update(None)))
            .await
            .unwrap();
        assert_eq!(limit(&svc).await, None);
    }

    #[tokio::test]
    async fn grpc_prefix_limit_change_alone_keeps_session_and_reaches_next_one() {
        use api::family::{Afi, Safi};
        let svc = make_grpc_service();
        let (client, server) = loopback_pair().await;
        let remote = client.local_addr().unwrap().ip();
        let request = |max: u32| {
            prefix_limit_api_peer(
                &remote.to_string(),
                vec![prefix_limit_afi_safi(Afi::Ip, Safi::Unicast, Some(max))],
            )
        };
        svc.add_peer(tonic::Request::new(api::AddPeerRequest {
            peer: Some(request(100)),
        }))
        .await
        .unwrap();
        // The session-construction path turns peer.config.prefix_limits into
        // the counters that enforce the limit.
        let session =
            accept_connection(&svc.global, &svc.tables, server, crate::fsm::Role::Passive)
                .await
                .expect("session for configured peer");
        assert_eq!(
            session
                .prefix_counters
                .get(&Family::IPV4)
                .map(|(max, _)| *max),
            Some(100)
        );
        assert_eq!(session.prefix_counters.len(), 1);

        // A limit change alone does not tear the live session down; it applies
        // from the next session.
        let (close_tx, mut close_rx) = tokio::sync::oneshot::channel();
        svc.global.read().await.peers[&remote]
            .context
            .lock()
            .unwrap()
            .conn_arbiter
            .lock()
            .unwrap()
            .passive_close_tx = Some(close_tx);
        svc.update_peer(tonic::Request::new(api::UpdatePeerRequest {
            peer: Some(request(7)),
            ..Default::default()
        }))
        .await
        .unwrap();
        assert!(matches!(
            close_rx.try_recv(),
            Err(tokio::sync::oneshot::error::TryRecvError::Empty)
        ));
        assert_eq!(
            session
                .prefix_counters
                .get(&Family::IPV4)
                .map(|(max, _)| *max),
            Some(100)
        );
        // Simulate the session ending so the peer accepts a new connection.
        drop(session);
        drop(client);
        svc.global.read().await.peers[&remote]
            .context
            .lock()
            .unwrap()
            .conn_arbiter
            .lock()
            .unwrap()
            .passive_close_tx = None;

        let (_client, server) = loopback_pair().await;
        let next = accept_connection(&svc.global, &svc.tables, server, crate::fsm::Role::Passive)
            .await
            .expect("next session for configured peer");
        assert_eq!(
            next.prefix_counters.get(&Family::IPV4).map(|(max, _)| *max),
            Some(7)
        );
    }

    /// Prefix limits of the gRPC peer at 192.0.2.1 after `afi_safis` is
    /// added on a fresh service.
    async fn added_prefix_limits(afi_safis: Vec<api::AfiSafi>) -> FnvHashMap<Family, u32> {
        let svc = make_grpc_service();
        svc.add_peer(tonic::Request::new(api::AddPeerRequest {
            peer: Some(prefix_limit_api_peer("192.0.2.1", afi_safis)),
        }))
        .await
        .unwrap();
        let remote: IpAddr = "192.0.2.1".parse().unwrap();
        svc.global.read().await.peers[&remote]
            .config
            .prefix_limits
            .clone()
    }

    #[tokio::test]
    async fn grpc_add_peer_prefix_limit_needs_afi_safi_family() {
        use api::family::{Afi, Safi};
        // A PrefixLimit on an AfiSafi without config, or with config but no
        // family, has no family to key it by: ignored, not an error, and the
        // PrefixLimit.family it carries is not used as a fallback key.
        let no_config = api::AfiSafi {
            config: None,
            ..prefix_limit_afi_safi(Afi::Ip, Safi::Unicast, Some(100))
        };
        let no_family = api::AfiSafi {
            config: Some(api::AfiSafiConfig::default()),
            ..prefix_limit_afi_safi(Afi::Ip, Safi::Unicast, Some(100))
        };
        let limits = added_prefix_limits(vec![
            no_config,
            no_family,
            prefix_limit_afi_safi(Afi::Ip6, Safi::Unicast, Some(5)),
        ])
        .await;
        assert_eq!(limits, FnvHashMap::from_iter([(Family::IPV6, 5)]));
    }

    #[tokio::test]
    async fn grpc_add_peer_duplicate_family_last_afi_safi_decides() {
        use api::family::{Afi, Safi};
        let v4 = |max| prefix_limit_afi_safi(Afi::Ip, Safi::Unicast, max);
        // Same rule as `families`: the last AfiSafi for a family wins, both
        // when it sets a limit and when it has none (or 0).
        for (first, last, want) in [
            (Some(100), Some(50), Some(50)),
            (Some(100), None, None),
            (Some(100), Some(0), None),
            (None, Some(100), Some(100)),
            (Some(0), Some(100), Some(100)),
        ] {
            let limits = added_prefix_limits(vec![v4(first), v4(last)]).await;
            assert_eq!(
                limits.get(&Family::IPV4).copied(),
                want,
                "first {first:?}, last {last:?}"
            );
            assert!(limits.len() <= 1);
        }
    }

    #[tokio::test]
    async fn grpc_update_peer_replaces_limits_per_family() {
        use api::family::{Afi, Safi};
        let svc = make_grpc_service();
        let request = |v4: Option<u32>, v6: Option<u32>| {
            prefix_limit_api_peer(
                "192.0.2.1",
                vec![
                    prefix_limit_afi_safi(Afi::Ip, Safi::Unicast, v4),
                    prefix_limit_afi_safi(Afi::Ip6, Safi::Unicast, v6),
                ],
            )
        };
        svc.add_peer(tonic::Request::new(api::AddPeerRequest {
            peer: Some(request(Some(100), Some(200))),
        }))
        .await
        .unwrap();
        let remote: IpAddr = "192.0.2.1".parse().unwrap();
        let limits = || async {
            svc.global.read().await.peers[&remote]
                .config
                .prefix_limits
                .clone()
        };
        assert_eq!(
            limits().await,
            FnvHashMap::from_iter([(Family::IPV4, 100), (Family::IPV6, 200)])
        );
        // Dropping the IPv6 limit keeps the IPv4 one.
        svc.update_peer(tonic::Request::new(api::UpdatePeerRequest {
            peer: Some(request(Some(100), None)),
            ..Default::default()
        }))
        .await
        .unwrap();
        assert_eq!(limits().await, FnvHashMap::from_iter([(Family::IPV4, 100)]));
        // Swap: IPv4 cleared, IPv6 set again with a new value.
        svc.update_peer(tonic::Request::new(api::UpdatePeerRequest {
            peer: Some(request(None, Some(300))),
            ..Default::default()
        }))
        .await
        .unwrap();
        assert_eq!(limits().await, FnvHashMap::from_iter([(Family::IPV6, 300)]));
    }

    /// A gRPC-set limit is enforced per family on the session built from it:
    /// the (max + 1)th new prefix of the limited family reports "exceeded"
    /// (the caller then sends Cease/Maximum Number of Prefixes Reached,
    /// RFC 4486 §4), a re-announcement at the limit does not, an unlimited
    /// family is not counted, and a limit on a family the peer never sends
    /// is harmless.
    #[tokio::test]
    async fn grpc_prefix_limit_enforced_per_family_on_session() {
        use api::family::{Afi, Safi};
        let svc = make_grpc_service();
        let (_client, server) = loopback_pair().await;
        let remote = server.peer_addr().unwrap().ip();
        svc.add_peer(tonic::Request::new(api::AddPeerRequest {
            peer: Some(prefix_limit_api_peer(
                &remote.to_string(),
                vec![
                    prefix_limit_afi_safi(Afi::Ip, Safi::Unicast, Some(2)),
                    prefix_limit_afi_safi(Afi::Ip6, Safi::Unicast, None),
                    prefix_limit_afi_safi(Afi::Ip, Safi::MplsVpn, Some(1)),
                ],
            )),
        }))
        .await
        .unwrap();
        let mut session =
            accept_connection(&svc.global, &svc.tables, server, crate::fsm::Role::Passive)
                .await
                .expect("session for configured peer");
        assert_eq!(session.prefix_counters.len(), 2);
        assert!(session.prefix_counters.contains_key(&Family::IPV4));
        assert!(session.prefix_counters.contains_key(&Family::IPV4_VPN));
        // Stand in for OPEN negotiation of IPv4 and IPv6 unicast only.
        for family in [Family::IPV4, Family::IPV6] {
            session.source.insert(
                family,
                Arc::new(table::Source::new(
                    remote,
                    "127.0.0.1".parse().unwrap(),
                    65001,
                    65001,
                    Ipv4Addr::new(192, 0, 2, 1),
                    PeerRole::Ibgp,
                )),
            );
        }
        let v6 = |prefix: &str| {
            Some(bgp::ReachNlri {
                family: Family::IPV6,
                entries: vec![packet::PathNlri {
                    path_id: 0,
                    nlri: prefix.parse().unwrap(),
                }],
                nexthop: None,
            })
        };

        for prefix in ["198.51.100.0/24", "198.51.100.0/24", "203.0.113.0/24"] {
            assert!(
                session
                    .rx_update(reach_set(prefix), None, origin_only(), 0)
                    .await
                    .is_none(),
                "{prefix} is within the IPv4 limit of 2"
            );
        }
        for prefix in ["2001:db8:1::/48", "2001:db8:2::/48", "2001:db8:3::/48"] {
            assert!(
                session
                    .rx_update(v6(prefix), None, origin_only(), 0)
                    .await
                    .is_none(),
                "IPv6 has no limit and is not counted against IPv4"
            );
        }
        // At the limit, re-announcing an installed prefix replaces its path.
        assert!(
            session
                .rx_update(reach_set("203.0.113.0/24"), None, origin_only(), 0)
                .await
                .is_none()
        );
        // A third distinct IPv4 prefix exceeds max_prefixes = 2.
        assert_eq!(
            session
                .rx_update(reach_set("192.0.2.0/24"), None, origin_only(), 0)
                .await,
            Some(Family::IPV4),
            "third IPv4 prefix must exceed the gRPC-set limit"
        );
        assert_eq!(svc.tables.table_state(Family::IPV4).num_destination, 2);
        assert_eq!(svc.tables.table_state(Family::IPV6).num_destination, 3);
        // rx_msg answers "exceeded" with this NOTIFICATION: on the wire it is
        // Cease (6) / Maximum Number of Prefixes Reached (1), RFC 4486 §3.
        let cease = rustybgp_packet::Notification::CeaseMaxPrefixReached { data: vec![] };
        assert_eq!(
            (cease.notification_code(), cease.notification_subcode()),
            (6, 1)
        );
    }

    /// RFC 4486 §4 limits are per AFI/SAFI, not unicast only: an L3VPN-IPv4
    /// limit set over gRPC counts VPNv4 NLRIs (RD + prefix) on the session
    /// built from it, and the second distinct one exceeds max_prefixes = 1.
    #[tokio::test]
    async fn grpc_prefix_limit_enforced_on_l3vpn_ipv4_session() {
        use api::family::{Afi, Safi};
        let svc = make_grpc_service();
        let (_client, server) = loopback_pair().await;
        let remote = server.peer_addr().unwrap().ip();
        svc.add_peer(tonic::Request::new(api::AddPeerRequest {
            peer: Some(prefix_limit_api_peer(
                &remote.to_string(),
                vec![prefix_limit_afi_safi(Afi::Ip, Safi::MplsVpn, Some(1))],
            )),
        }))
        .await
        .unwrap();
        let mut session =
            accept_connection(&svc.global, &svc.tables, server, crate::fsm::Role::Passive)
                .await
                .expect("session for configured peer");
        assert!(session.prefix_counters.contains_key(&Family::IPV4_VPN));
        // Stand in for OPEN negotiation of L3VPN-IPv4.
        session.source.insert(
            Family::IPV4_VPN,
            Arc::new(table::Source::new(
                remote,
                "127.0.0.1".parse().unwrap(),
                65001,
                65001,
                Ipv4Addr::new(192, 0, 2, 1),
                PeerRole::Ibgp,
            )),
        );
        let vpn = |assigned: u32, addr: Ipv4Addr| {
            Some(bgp::ReachNlri {
                family: Family::IPV4_VPN,
                entries: vec![packet::PathNlri::new(packet::Nlri::VpnV4(
                    packet::vpn::VpnV4Nlri {
                        labels: packet::mpls::MplsLabelStack::new(vec![
                            packet::mpls::MplsLabel::new(100),
                        ]),
                        rd: packet::rd::RouteDistinguisher::TwoOctetAs {
                            admin: 65001,
                            assigned,
                        },
                        prefix: bgp::Ipv4Net { addr, mask: 24 },
                    },
                ))],
                nexthop: Some(bgp::Nexthop::V4(Ipv4Addr::new(192, 0, 2, 1))),
            })
        };

        assert!(
            session
                .rx_update(
                    vpn(1, Ipv4Addr::new(198, 51, 100, 0)),
                    None,
                    origin_only(),
                    0
                )
                .await
                .is_none(),
            "first VPNv4 NLRI is within the L3VPN-IPv4 limit of 1"
        );
        // Same prefix under another RD is a distinct VPNv4 destination.
        assert_eq!(
            session
                .rx_update(
                    vpn(2, Ipv4Addr::new(198, 51, 100, 0)),
                    None,
                    origin_only(),
                    0
                )
                .await,
            Some(Family::IPV4_VPN),
            "second distinct VPNv4 NLRI must exceed the gRPC-set limit"
        );
        assert_eq!(svc.tables.table_state(Family::IPV4_VPN).num_destination, 1);
    }

    #[test]
    fn local_address_config_validation_and_group_conversion() {
        for local in ["192.0.2.2", "2001:db8::2", "fe80::1%lo", "", "bad-address"] {
            let text = format!(
                r#"
[global.config]
as = 65001
router-id = "192.0.2.1"
[[peer-groups]]
[peer-groups.config]
peer-group-name = "source"
[peer-groups.transport.config]
local-address = "{local}"
"#
            );
            let conf: config::BgpConfig = toml::from_str(&text).unwrap();
            assert_eq!(conf.validate().is_ok(), local != "bad-address");
            if conf.validate().is_ok() {
                let pg = PeerGroup::from(&conf.peer_groups.unwrap()[0]);
                assert_eq!(
                    pg.local_address.as_deref(),
                    if local.is_empty() { None } else { Some(local) }
                );
            }
        }
    }

    #[test]
    fn global_peers_map_is_keyed() {
        use std::hash::BuildHasher;
        // A dynamic neighbor chooses its address within the configured
        // range, so the peer table is keyed per instance; a move back to FNV
        // fails to compile, and an unkeyed or shared key fails the count.
        fn keyed_map<K, V>(_: &table::KeyedHashMap<K, V>) {}
        let new_global = || {
            let (tx, _rx) = mpsc::unbounded_channel();
            let (bfd_tx, _bfd_rx) = mpsc::unbounded_channel();
            Global::new(tx, bfd_tx)
        };
        let (g1, g2) = (new_global(), new_global());
        keyed_map(&g1.peers);
        let differ = (1..=16u16)
            .map(|i| IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, i)))
            .filter(|a| g1.peers.hasher().hash_one(a) != g2.peers.hasher().hash_one(a))
            .count();
        assert!(differ >= 15);
    }

    #[test]
    fn grpc_removed_paths_set_is_keyed() {
        use std::hash::BuildHasher;
        // A gRPC client chooses the NLRIs a withdraw removes; a move of the
        // alias back to FNV fails to compile, an unkeyed or shared key fails
        // the count.
        fn keyed_set<T>(_: &table::KeyedHashSet<T>) {}
        let nets: Vec<packet::PathNlri> = (1..=16u8)
            .map(|i| packet::PathNlri::new(format!("198.51.100.{i}/32").parse().unwrap()))
            .collect();
        let a: grpc::RemovedPaths<'_> = nets.iter().collect();
        let b: grpc::RemovedPaths<'_> = nets.iter().collect();
        keyed_set(&a);
        let differ = nets
            .iter()
            .filter(|n| a.hasher().hash_one(n) != b.hasher().hash_one(n))
            .count();
        assert!(differ >= 15);
    }

    async fn list_peers(svc: &GrpcService, address: &str) -> Vec<api::Peer> {
        svc.list_peer(tonic::Request::new(api::ListPeerRequest {
            address: address.to_string(),
            ..Default::default()
        }))
        .await
        .unwrap()
        .into_inner()
        .map(|r| r.unwrap().peer.unwrap())
        .collect()
        .await
    }

    #[tokio::test]
    async fn list_peer_is_sorted_by_address_and_complete() {
        // SEC-001: ListPeer lists from a sorted Vec, not a hash map keyed by
        // (dynamic-neighbor) addresses: IPv4 before IPv6, each ascending; an
        // IPv4-mapped IPv6 address sorts as IPv6. Every peer once, with its
        // prefix counts summed over all shards.
        let (active_conn_tx, _) = mpsc::unbounded_channel();
        let svc = GrpcService::new(
            Arc::new(tokio::sync::Notify::new()),
            active_conn_tx,
            make_global(),
            Arc::new(TableManager::new(4)),
        );
        let mut want: Vec<IpAddr> = vec![
            "2001:db8::2".parse().unwrap(),
            "198.51.100.9".parse().unwrap(),
            "::ffff:192.0.2.1".parse().unwrap(),
            "2001:db8::1".parse().unwrap(),
            "203.0.113.1".parse().unwrap(),
            "192.0.2.10".parse().unwrap(),
            "2001:db8::10".parse().unwrap(),
            "192.0.2.9".parse().unwrap(),
        ];
        // More peers so that an unsorted (hash) order matches by chance with
        // probability below 1/20!.
        want.extend((1..=12u8).map(|i| IpAddr::V4(Ipv4Addr::new(198, 51, 100, 200 - i))));
        {
            let mut g = svc.global.write().await;
            for a in &want {
                g.add_peer(default_peer_params(*a), None).unwrap();
            }
        }
        // Routes from one IPv4 and one IPv6 peer, spread over the 4 shards.
        let v4: IpAddr = "192.0.2.10".parse().unwrap();
        let v6: IpAddr = "2001:db8::1".parse().unwrap();
        for (peer, count) in [(v4, 40u8), (v6, 7)] {
            let src = Arc::new(table::Source::new(
                peer,
                IpAddr::V4(Ipv4Addr::new(192, 0, 2, 254)),
                64512,
                65001,
                Ipv4Addr::new(192, 0, 2, 200),
                PeerRole::Ebgp,
            ));
            for i in 0..count {
                svc.tables.insert_route(
                    src.clone(),
                    Family::IPV4,
                    packet::PathNlri::new(format!("203.0.113.{i}/32").parse().unwrap()),
                    Some(bgp::Nexthop::V4(Ipv4Addr::new(192, 0, 2, 1))),
                    Arc::new(packet::PathAttributes::new(vec![
                        packet::Attribute::empty_as_path(),
                    ])),
                    None,
                    0,
                );
            }
        }
        // The ordering rule, spelled out: 16 IPv4 peers first; the
        // IPv4-mapped address is the lowest IPv6 one (::ffff:0:0/96 is below
        // 2001:db8::/32), not among the IPv4 peers.
        want.sort();
        assert_eq!(want.len(), 20);
        assert_eq!(want[0], IpAddr::V4(Ipv4Addr::new(192, 0, 2, 9)));
        assert_eq!(want[15], IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1)));
        assert_eq!(want[16], "::ffff:192.0.2.1".parse::<IpAddr>().unwrap());
        assert_eq!(want[19], "2001:db8::10".parse::<IpAddr>().unwrap());
        let ipv4_received = |p: &api::Peer| -> Option<(u64, u64)> {
            p.afi_safis
                .iter()
                .filter_map(|a| a.state.as_ref())
                .find(|s| s.family == Some(convert::family_to_api(Family::IPV4)))
                .map(|s| (s.received, s.accepted))
        };

        // Every call lists the same complete, sorted sequence.
        for _ in 0..3 {
            let peers = list_peers(&svc, "").await;
            let got: Vec<IpAddr> = peers
                .iter()
                .map(|p| p.state.as_ref().unwrap().neighbor_address.parse().unwrap())
                .collect();
            assert_eq!(got, want);
            for p in &peers {
                let addr: IpAddr = p.state.as_ref().unwrap().neighbor_address.parse().unwrap();
                let expected = match addr {
                    a if a == v4 => Some((40, 40)),
                    a if a == v6 => Some((7, 7)),
                    _ => None,
                };
                assert_eq!(ipv4_received(p), expected, "{addr}");
            }
        }

        // A named address lists only that peer, with its stats; an unknown
        // one lists nothing.
        let one = list_peers(&svc, "2001:db8::1").await;
        assert_eq!(one.len(), 1);
        assert_eq!(
            one[0].state.as_ref().unwrap().neighbor_address,
            "2001:db8::1"
        );
        assert_eq!(ipv4_received(&one[0]), Some((7, 7)));
        assert!(list_peers(&svc, "198.51.100.1").await.is_empty());
    }

    #[test]
    fn add_and_delete_peer_group_and_dynamic_neighbor() {
        let (tx, _rx) = mpsc::unbounded_channel();
        let (bfd_tx, _bfd_rx) = mpsc::unbounded_channel();
        let mut g = Global::new(tx, bfd_tx);
        let pg = || PeerGroup::from(&config::generate::PeerGroup::default());
        let net = |s: &str| packet::IpNet::from_str(s).unwrap();

        g.add_peer_group("g".to_string(), pg()).unwrap();
        assert!(matches!(
            g.add_peer_group("g".to_string(), pg()),
            Err(Error::AlreadyExists(_))
        ));

        g.add_dynamic_neighbor("g", net("10.0.0.0/24")).unwrap();
        assert!(matches!(
            g.add_dynamic_neighbor("g", net("10.0.0.0/24")),
            Err(Error::AlreadyExists(_))
        ));
        assert!(matches!(
            g.add_dynamic_neighbor("missing", net("10.0.1.0/24")),
            Err(Error::NotFound(_))
        ));
        assert_eq!(g.peer_group["g"].dynamic_peers.len(), 1);

        assert!(matches!(
            g.delete_peer_group("g"),
            Err(Error::FailedPrecondition(_))
        ));
        assert!(matches!(
            g.delete_dynamic_neighbor("g", net("10.0.1.0/24")),
            Err(Error::NotFound(_))
        ));
        g.delete_dynamic_neighbor("g", net("10.0.0.0/24")).unwrap();
        g.delete_peer_group("g").unwrap();
        assert!(matches!(g.delete_peer_group("g"), Err(Error::NotFound(_))));
    }

    fn make_global() -> GlobalHandle {
        let (tx, _rx) = mpsc::unbounded_channel();
        let (bfd_tx, _bfd_rx) = mpsc::unbounded_channel();
        let mut g = Global::new(tx, bfd_tx);
        g.asn = 65001;
        g.router_id = Ipv4Addr::new(1, 0, 0, 1);
        Arc::new(tokio::sync::RwLock::new(g))
    }

    fn make_tables() -> TableHandle {
        Arc::new(TableManager::new(1))
    }

    fn default_peer_params(remote_addr: IpAddr) -> PeerParams {
        PeerParams {
            local_address: None,
            remote_addr,
            remote_port: Global::BGP_PORT,
            expected_remote_asn: 0,
            local_asn: 0,
            passive: false,
            rs_client: false,
            route_reflector: RouteReflectorConfig::default(),
            delete_on_disconnected: false,
            admin_down: false,
            state: SessionState::Idle,
            holdtime: PeerParams::DEFAULT_HOLD_TIME,
            connect_retry_time: PeerParams::DEFAULT_CONNECT_RETRY_TIME,
            multihop_ttl: None,
            ttl_security: None,
            password: None,
            families: FnvHashMap::default(),
            send_max: FnvHashMap::default(),
            prefix_limits: FnvHashMap::default(),
            graceful_restart: None,
            llgr: None,
            bfd_config: None,
            neighbor_interface: None,
            bind_interface: None,
            export_policy: None,
        }
    }

    /// Adds an unconditional (no-condition) statement/policy pair named `name`
    /// that always resolves to `disposition`.
    fn add_simple_policy(g: &mut Global, name: &str, disposition: table::Disposition) {
        let stmt_name = format!("{name}-stmt");
        g.ptable
            .add_statement(
                &stmt_name,
                Vec::new(),
                Some(disposition),
                table::Actions::default(),
            )
            .unwrap();
        g.ptable.add_policy(name, vec![stmt_name]).unwrap();
    }

    #[tokio::test]
    async fn add_peer_resolves_export_policy_from_params() {
        let global = make_global();
        let remote_addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let mut g = global.write().await;
        add_simple_policy(&mut g, "p1", table::Disposition::Reject);

        let mut params = default_peer_params(remote_addr);
        params.export_policy = Some((table::Disposition::Accept, vec!["p1".to_string()]));
        g.add_peer(params, None).unwrap();

        let peer = g.peers.get(&remote_addr).unwrap();
        let assignment = peer.state.export_policy.load_full().unwrap();
        assert_eq!(assignment.policies.len(), 1);
        assert_eq!(assignment.policies[0].name.as_ref(), "p1");
    }

    #[tokio::test]
    async fn unknown_peer_is_not_found() {
        let svc = make_grpc_service();
        let address = "10.0.0.1".to_string();
        let code = svc
            .delete_peer(tonic::Request::new(api::DeletePeerRequest {
                address: address.clone(),
                ..Default::default()
            }))
            .await
            .unwrap_err()
            .code();
        assert_eq!(code, tonic::Code::NotFound);
        let code = svc
            .enable_peer(tonic::Request::new(api::EnablePeerRequest {
                address: address.clone(),
            }))
            .await
            .unwrap_err()
            .code();
        assert_eq!(code, tonic::Code::NotFound);
        let code = svc
            .disable_peer(tonic::Request::new(api::DisablePeerRequest {
                address,
                ..Default::default()
            }))
            .await
            .unwrap_err()
            .code();
        assert_eq!(code, tonic::Code::NotFound);
    }

    #[tokio::test]
    async fn set_policies_rebuilds_per_peer_export_policy() {
        let svc = make_grpc_service();
        let remote_addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        {
            let mut g = svc.global.write().await;
            add_simple_policy(&mut g, "p1", table::Disposition::Reject);
            let mut params = default_peer_params(remote_addr);
            params.export_policy = Some((table::Disposition::Reject, vec!["p1".to_string()]));
            g.add_peer(params, None).unwrap();
        }
        let policy = |name: &str| api::Policy {
            name: name.to_string(),
            statements: vec![api::Statement {
                name: format!("{name}-new"),
                ..Default::default()
            }],
        };
        let export_policy = |svc: &GrpcService| {
            let g = svc.global.try_read().unwrap();
            g.peers[&remote_addr]
                .state
                .export_policy
                .load_full()
                .unwrap()
        };

        svc.set_policies(tonic::Request::new(api::SetPoliciesRequest {
            policies: vec![policy("p1")],
            ..Default::default()
        }))
        .await
        .unwrap();
        let a = export_policy(&svc);
        assert_eq!(a.disposition, table::Disposition::Reject);
        assert_eq!(a.policies.len(), 1);
        assert_eq!(a.policies[0].statements[0].name.as_ref(), "p1-new");

        // p1 is gone from the new table: nothing is replaced.
        assert!(
            svc.set_policies(tonic::Request::new(api::SetPoliciesRequest {
                policies: vec![policy("p2")],
                ..Default::default()
            }))
            .await
            .is_err()
        );
        assert_eq!(
            export_policy(&svc).policies[0].statements[0].name.as_ref(),
            "p1-new"
        );
        assert!(
            svc.global
                .read()
                .await
                .ptable
                .iter_policies("p2".to_string())
                .next()
                .is_none()
        );
    }

    #[tokio::test]
    async fn add_peer_without_export_policy_inherits_global() {
        let global = make_global();
        let remote_addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
        let mut g = global.write().await;
        g.add_peer(default_peer_params(remote_addr), None).unwrap();

        let peer = g.peers.get(&remote_addr).unwrap();
        assert!(peer.state.export_policy.load_full().is_none());
    }

    #[tokio::test]
    async fn add_peer_rejects_unknown_export_policy_name() {
        let global = make_global();
        let remote_addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3));
        let mut g = global.write().await;

        let mut params = default_peer_params(remote_addr);
        params.export_policy = Some((
            table::Disposition::Accept,
            vec!["no-such-policy".to_string()],
        ));
        assert!(g.add_peer(params, None).is_err());
        // The peer must not be left half-added when policy resolution fails.
        assert!(!g.peers.contains_key(&remote_addr));
    }

    #[tokio::test]
    async fn add_policy_assignment_per_peer_sets_peer_state() {
        let global = make_global();
        let tables = make_tables();
        let remote_addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 4));
        let mut g = global.write().await;
        add_simple_policy(&mut g, "p1", table::Disposition::Reject);
        g.add_peer(default_peer_params(remote_addr), None).unwrap();

        g.add_policy_assignment(
            tables.clone(),
            api::PolicyAssignment {
                name: remote_addr.to_string(),
                direction: api::PolicyDirection::Export as i32,
                policies: vec![api::Policy {
                    name: "p1".to_string(),
                    statements: Vec::new(),
                }],
                default_action: api::RouteAction::Accept as i32,
            },
        )
        .unwrap();

        let peer = g.peers.get(&remote_addr).unwrap();
        let assignment = peer.state.export_policy.load_full().unwrap();
        assert_eq!(assignment.policies[0].name.as_ref(), "p1");
        // The global slot must stay untouched by a per-peer assignment.
        assert!(tables.export_policy.load_full().is_none());
    }

    #[tokio::test]
    async fn add_policy_assignment_name_global_is_treated_as_global() {
        let global = make_global();
        let tables = make_tables();
        let mut g = global.write().await;
        add_simple_policy(&mut g, "p1", table::Disposition::Reject);

        // "global" must not be parsed as a peer address (GoBGP's GLOBAL_RIB_NAME).
        g.add_policy_assignment(
            tables.clone(),
            api::PolicyAssignment {
                name: "global".to_string(),
                direction: api::PolicyDirection::Export as i32,
                policies: vec![api::Policy {
                    name: "p1".to_string(),
                    statements: Vec::new(),
                }],
                default_action: api::RouteAction::Accept as i32,
            },
        )
        .unwrap();

        let assignment = tables.export_policy.load_full().unwrap();
        assert_eq!(assignment.policies[0].name.as_ref(), "p1");
    }

    #[tokio::test]
    async fn add_policy_assignment_rejects_per_peer_import() {
        let global = make_global();
        let tables = make_tables();
        let remote_addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5));
        let mut g = global.write().await;
        add_simple_policy(&mut g, "p1", table::Disposition::Reject);
        g.add_peer(default_peer_params(remote_addr), None).unwrap();

        let result = g.add_policy_assignment(
            tables,
            api::PolicyAssignment {
                name: remote_addr.to_string(),
                direction: api::PolicyDirection::Import as i32,
                policies: vec![api::Policy {
                    name: "p1".to_string(),
                    statements: Vec::new(),
                }],
                default_action: api::RouteAction::Accept as i32,
            },
        );
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn add_policy_assignment_rejects_unknown_peer_address() {
        let global = make_global();
        let tables = make_tables();
        let mut g = global.write().await;
        add_simple_policy(&mut g, "p1", table::Disposition::Reject);

        let result = g.add_policy_assignment(
            tables,
            api::PolicyAssignment {
                name: "10.0.0.9".to_string(),
                direction: api::PolicyDirection::Export as i32,
                policies: vec![api::Policy {
                    name: "p1".to_string(),
                    statements: Vec::new(),
                }],
                default_action: api::RouteAction::Accept as i32,
            },
        );
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn delete_policy_refuses_when_referenced_by_peer() {
        let global = make_global();
        let tables = make_tables();
        let remote_addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 6));
        let mut g = global.write().await;
        add_simple_policy(&mut g, "p1", table::Disposition::Reject);
        let mut params = default_peer_params(remote_addr);
        params.export_policy = Some((table::Disposition::Accept, vec!["p1".to_string()]));
        g.add_peer(params, None).unwrap();

        let result = g.delete_policy(tables, "p1", false, false, vec![]);
        assert!(matches!(
            result,
            Err(Error::Table(table::TableError::StillInUse(_)))
        ));
    }

    #[tokio::test]
    async fn delete_policy_succeeds_when_unreferenced() {
        let global = make_global();
        let tables = make_tables();
        let remote_addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 7));
        let mut g = global.write().await;
        add_simple_policy(&mut g, "p1", table::Disposition::Reject);
        g.add_peer(default_peer_params(remote_addr), None).unwrap();

        g.delete_policy(tables, "p1", false, false, vec![]).unwrap();
    }

    #[tokio::test]
    async fn delete_policy_all_refuses_when_referenced_by_peer() {
        let global = make_global();
        let tables = make_tables();
        let remote_addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 8));
        let mut g = global.write().await;
        add_simple_policy(&mut g, "p1", table::Disposition::Reject);
        let mut params = default_peer_params(remote_addr);
        params.export_policy = Some((table::Disposition::Accept, vec!["p1".to_string()]));
        g.add_peer(params, None).unwrap();

        let result = g.delete_policy(tables, "p1", false, true, vec![]);
        assert!(matches!(
            result,
            Err(Error::Table(table::TableError::StillInUse(_)))
        ));
        let peer = g.peers.get(&remote_addr).unwrap();
        assert!(
            peer.state.export_policy.load_full().is_some(),
            "rejected deletion must not clear the peer's override"
        );
    }

    #[tokio::test]
    async fn delete_policy_all_leaves_unrelated_peer_overrides_untouched() {
        let global = make_global();
        let tables = make_tables();
        let addr_a = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 9));
        let addr_b = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 10));
        let mut g = global.write().await;
        add_simple_policy(&mut g, "p1", table::Disposition::Reject);
        add_simple_policy(&mut g, "p2", table::Disposition::Accept);
        g.add_peer(default_peer_params(addr_a), None).unwrap();
        let mut params_b = default_peer_params(addr_b);
        params_b.export_policy = Some((table::Disposition::Accept, vec!["p2".to_string()]));
        g.add_peer(params_b, None).unwrap();

        g.delete_policy(tables, "p1", false, true, vec![]).unwrap();

        let peer_b = g.peers.get(&addr_b).unwrap();
        assert!(
            peer_b.state.export_policy.load_full().is_some(),
            "peer override for an unrelated policy must survive"
        );
    }

    #[tokio::test]
    async fn add_policy_refuses_to_merge_when_referenced_by_peer() {
        let global = make_global();
        let remote_addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 11));
        let mut g = global.write().await;
        add_simple_policy(&mut g, "p1", table::Disposition::Reject);
        g.ptable
            .add_statement(
                "extra-stmt",
                Vec::new(),
                Some(table::Disposition::Accept),
                table::Actions::default(),
            )
            .unwrap();
        let mut params = default_peer_params(remote_addr);
        params.export_policy = Some((table::Disposition::Accept, vec!["p1".to_string()]));
        g.add_peer(params, None).unwrap();

        let result = g.add_policy("p1", vec!["extra-stmt".to_string()]);
        assert!(matches!(
            result,
            Err(Error::Table(table::TableError::StillInUse(_)))
        ));
    }

    #[tokio::test]
    async fn list_defined_set_filters_by_name() {
        let svc = make_grpc_service();
        for (name, prefix) in [("ps1", "10.0.0.0/24"), ("ps2", "10.1.0.0/24")] {
            svc.add_defined_set(tonic::Request::new(api::AddDefinedSetRequest {
                defined_set: Some(api::DefinedSet {
                    defined_type: api::DefinedType::Prefix as i32,
                    name: name.to_string(),
                    list: Vec::new(),
                    prefixes: vec![api::Prefix {
                        ip_prefix: prefix.to_string(),
                        mask_length_min: 24,
                        mask_length_max: 24,
                    }],
                }),
                replace: false,
            }))
            .await
            .unwrap();
        }

        let req = tonic::Request::new(api::ListDefinedSetRequest {
            defined_type: api::DefinedType::Prefix as i32,
            name: "ps1".to_string(),
        });
        let stream = svc.list_defined_set(req).await.unwrap().into_inner();
        let names: Vec<String> = stream
            .collect::<Vec<_>>()
            .await
            .into_iter()
            .filter_map(|r| r.ok()?.defined_set)
            .map(|d| d.name)
            .collect();
        assert_eq!(names, vec!["ps1".to_string()]);
    }

    /// Unlike GoBGP, an unspecified `name` lists only the global assignment.
    /// GoBGP additionally lists every route-server-client peer's export
    /// override here, but not a regular peer's -- an inconsistency this
    /// project chose not to replicate.
    #[tokio::test]
    async fn list_policy_assignment_unspecified_name_excludes_peers() {
        let svc = make_grpc_service();
        let remote_addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 12));
        {
            let mut g = svc.global.write().await;
            add_simple_policy(&mut g, "p1", table::Disposition::Reject);
            let mut params = default_peer_params(remote_addr);
            params.rs_client = true;
            params.export_policy = Some((table::Disposition::Accept, vec!["p1".to_string()]));
            g.add_peer(params, None).unwrap();
        }

        let req = tonic::Request::new(api::ListPolicyAssignmentRequest {
            name: String::new(),
            direction: api::PolicyDirection::Unspecified as i32,
        });
        let stream = svc.list_policy_assignment(req).await.unwrap().into_inner();
        let names: Vec<String> = stream
            .collect::<Vec<_>>()
            .await
            .into_iter()
            .filter_map(|r| r.ok()?.assignment)
            .map(|a| a.name)
            .collect();
        assert!(
            !names.contains(&remote_addr.to_string()),
            "peer assignments must not leak into the unspecified-name query: {:?}",
            names
        );
    }

    #[test]
    fn peer_params_from_config_neighbor_extracts_export_policy() {
        let mut n = make_minimal_neighbor_config("10.0.0.1");
        n.apply_policy = Some(config::generate::ApplyPolicy {
            config: Some(config::generate::ApplyPolicyConfig {
                export_policy_list: Some(vec!["p1".to_string()]),
                default_export_policy: Some(config::DefaultPolicyType::RejectRoute),
                ..Default::default()
            }),
            ..Default::default()
        });
        let params = PeerParams::try_from(&n).unwrap();
        let (disposition, names) = params.export_policy.unwrap();
        assert_eq!(disposition, table::Disposition::Reject);
        assert_eq!(names, vec!["p1".to_string()]);
    }

    #[test]
    fn peer_params_from_config_neighbor_without_apply_policy_is_none() {
        let n = make_minimal_neighbor_config("10.0.0.1");
        let params = PeerParams::try_from(&n).unwrap();
        assert!(params.export_policy.is_none());
    }

    /// Returns (client_stream, server_stream) connected over loopback.
    /// Pass `server_stream` to `accept_connection`; `remote_addr` is
    /// `client_stream.local_addr().ip()`.
    async fn loopback_pair() -> (tokio::net::TcpStream, tokio::net::TcpStream) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (client, server) =
            tokio::join!(tokio::net::TcpStream::connect(addr), listener.accept(),);
        (client.unwrap(), server.unwrap().0)
    }

    #[tokio::test]
    async fn accept_connection_ttl_policy() {
        // Use a non-default initial TTL to verify iBGP preserves the socket
        // setting, including when the peer overrides the global local AS.
        let cases = [
            (0, 65001, None, None, 73),
            (0, 65001, Some(7), None, 73),
            (9002, 9002, None, None, 73),
            (9002, 65001, None, None, 1),
            (0, 65002, None, None, 1),
            (0, 65002, Some(7), None, 7),
            (0, 65001, None, Some(200), 255),
            (0, 65002, Some(7), Some(200), 255),
        ];
        for role in [crate::fsm::Role::Active, crate::fsm::Role::Passive] {
            for (local_asn, remote_asn, multihop_ttl, ttl_security, expected) in cases {
                let global = make_global();
                let tables = make_tables();
                let (client, server) = loopback_pair().await;
                server.set_ttl(73).unwrap();
                let mut params = default_peer_params(client.local_addr().unwrap().ip());
                params.local_asn = local_asn;
                params.expected_remote_asn = remote_asn;
                params.multihop_ttl = multihop_ttl;
                params.ttl_security = ttl_security;
                global.write().await.add_peer(params, None).unwrap();

                let session = accept_connection(&global, &tables, server, role)
                    .await
                    .unwrap();
                assert_eq!(
                    session.stream.as_ref().unwrap().ttl().unwrap(),
                    expected,
                    "{role:?}: local AS {local_asn}, remote AS {remote_asn}, multihop {multihop_ttl:?}, GTSM {ttl_security:?}"
                );
            }
        }
    }

    #[tokio::test]
    async fn accept_known_peer_passive() {
        let global = make_global();
        let tables = make_tables();
        let (client, server) = loopback_pair().await;
        let remote_addr = client.local_addr().unwrap().ip();

        {
            let mut g = global.write().await;
            g.add_peer(default_peer_params(remote_addr), None).unwrap();
        }

        let h = accept_connection(&global, &tables, server, crate::fsm::Role::Passive).await;
        assert!(h.is_some());

        let g = global.read().await;
        let peer = g.peers.get(&remote_addr).unwrap();
        assert_eq!(
            peer.state.fsm.load(Ordering::Relaxed),
            SessionState::Active as u8
        );
        assert!(
            peer.context
                .lock()
                .unwrap()
                .conn_arbiter
                .lock()
                .unwrap()
                .passive_close_tx
                .is_some()
        );
    }

    #[tokio::test]
    async fn accept_known_peer_active() {
        let global = make_global();
        let tables = make_tables();
        let (client, server) = loopback_pair().await;
        let remote_addr = client.local_addr().unwrap().ip();

        {
            let mut g = global.write().await;
            g.add_peer(default_peer_params(remote_addr), None).unwrap();
        }

        let h = accept_connection(&global, &tables, server, crate::fsm::Role::Active).await;
        assert!(h.is_some());

        let g = global.read().await;
        let peer = g.peers.get(&remote_addr).unwrap();
        assert!(
            peer.context
                .lock()
                .unwrap()
                .conn_arbiter
                .lock()
                .unwrap()
                .active_close_tx
                .is_some()
        );
    }

    #[tokio::test]
    async fn accept_admin_down_peer_rejected() {
        let global = make_global();
        let tables = make_tables();
        let (client, server) = loopback_pair().await;
        let remote_addr = client.local_addr().unwrap().ip();

        {
            let mut g = global.write().await;
            g.add_peer(
                PeerParams {
                    local_address: None,
                    admin_down: true,
                    ..default_peer_params(remote_addr)
                },
                None,
            )
            .unwrap();
        }

        let h = accept_connection(&global, &tables, server, crate::fsm::Role::Passive).await;
        assert!(h.is_none());
    }

    #[tokio::test]
    async fn accept_already_connected_peer_rejected() {
        let global = make_global();
        let tables = make_tables();
        let (client, server) = loopback_pair().await;
        let remote_addr = client.local_addr().unwrap().ip();

        {
            let mut g = global.write().await;
            g.add_peer(default_peer_params(remote_addr), None).unwrap();
            let (tx, _rx) = tokio::sync::oneshot::channel::<CloseReason>();
            g.peers
                .get_mut(&remote_addr)
                .unwrap()
                .context
                .lock()
                .unwrap()
                .conn_arbiter
                .lock()
                .unwrap()
                .passive_close_tx = Some(tx);
        }

        let h = accept_connection(&global, &tables, server, crate::fsm::Role::Passive).await;
        assert!(h.is_none());
    }

    #[tokio::test]
    async fn accept_unknown_peer_no_dynamic_config_rejected() {
        let global = make_global();
        let tables = make_tables();
        let (_client, server) = loopback_pair().await;

        let h = accept_connection(&global, &tables, server, crate::fsm::Role::Passive).await;
        assert!(h.is_none());
    }

    // --- Confederation tests ---

    #[test]
    fn confederation_api_parses_id_and_members() {
        let (tx, _rx) = mpsc::unbounded_channel();
        let (bfd_tx, _bfd_rx) = mpsc::unbounded_channel();
        let mut g = Global::new(tx, bfd_tx);
        g.asn = 65001;
        let conf = api::Confederation {
            enabled: true,
            identifier: 65000,
            member_as_list: vec![65001, 65002, 65003],
        };
        if let Some(c) = Some(conf).filter(|c| c.enabled && c.identifier != 0) {
            g.confederation = Some(ConfederationConfig {
                id: c.identifier,
                members: c.member_as_list.into_iter().collect(),
            });
        }
        let conf = g.confederation.as_ref().unwrap();
        assert_eq!(conf.id, 65000);
        assert!(conf.members.contains(&65001));
        assert!(conf.members.contains(&65002));
        assert!(conf.members.contains(&65003));
    }

    #[test]
    fn confederation_api_disabled_flag_ignored() {
        let (tx, _rx) = mpsc::unbounded_channel();
        let (bfd_tx, _bfd_rx) = mpsc::unbounded_channel();
        let mut g = Global::new(tx, bfd_tx);
        g.asn = 65001;
        let conf = api::Confederation {
            enabled: false,
            identifier: 65000,
            member_as_list: vec![65002],
        };
        if let Some(c) = Some(conf).filter(|c| c.enabled && c.identifier != 0) {
            g.confederation = Some(ConfederationConfig {
                id: c.identifier,
                members: c.member_as_list.into_iter().collect(),
            });
        }
        assert!(g.confederation.is_none());
    }

    #[test]
    fn confederation_config_parses_id_and_members() {
        let conf_config = config::generate::ConfederationConfig {
            enabled: Some(true),
            identifier: Some(65000),
            member_as_list: Some(vec![65001, 65002]),
        };
        let (tx, _rx) = mpsc::unbounded_channel();
        let (bfd_tx, _bfd_rx) = mpsc::unbounded_channel();
        let mut g = Global::new(tx, bfd_tx);
        g.asn = 65001;
        if let Some((id, c)) = conf_config
            .enabled
            .filter(|&e| e)
            .and(conf_config.identifier.filter(|&id| id != 0))
            .map(|id| (id, &conf_config))
        {
            g.confederation = Some(ConfederationConfig {
                id,
                members: c
                    .member_as_list
                    .as_deref()
                    .unwrap_or(&[])
                    .iter()
                    .copied()
                    .collect(),
            });
        }
        let conf = g.confederation.as_ref().unwrap();
        assert_eq!(conf.id, 65000);
        assert!(conf.members.contains(&65001));
        assert!(conf.members.contains(&65002));
    }

    #[tokio::test]
    async fn accept_confed_ebgp_peer_gets_confed_role() {
        let global = make_global();
        let tables = make_tables();
        let (client, server) = loopback_pair().await;
        let remote_addr = client.local_addr().unwrap().ip();

        {
            let mut g = global.write().await;
            g.confederation = Some(ConfederationConfig {
                id: 65000,
                members: [65002].into_iter().collect(),
            });
            g.add_peer(
                PeerParams {
                    local_address: None,
                    expected_remote_asn: 65002,
                    local_asn: 65001,
                    ..default_peer_params(remote_addr)
                },
                None,
            )
            .unwrap();
        }

        let session = accept_connection(&global, &tables, server, crate::fsm::Role::Passive).await;
        assert!(session.is_some());
        assert_eq!(
            session.unwrap().export_ctx.role,
            PeerRole::ConfedEbgp,
            "peer in confederation member AS must get ConfedEbgp role"
        );
    }

    #[tokio::test]
    async fn accept_non_member_peer_gets_ebgp_role() {
        let global = make_global();
        let tables = make_tables();
        let (client, server) = loopback_pair().await;
        let remote_addr = client.local_addr().unwrap().ip();

        {
            let mut g = global.write().await;
            g.confederation = Some(ConfederationConfig {
                id: 65000,
                members: [65002].into_iter().collect(),
            });
            g.add_peer(
                PeerParams {
                    local_address: None,
                    expected_remote_asn: 65099,
                    local_asn: 65001,
                    ..default_peer_params(remote_addr)
                },
                None,
            )
            .unwrap();
        }

        let session = accept_connection(&global, &tables, server, crate::fsm::Role::Passive).await;
        assert!(session.is_some());
        assert_eq!(
            session.unwrap().export_ctx.role,
            PeerRole::Ebgp,
            "peer outside confederation must remain Ebgp"
        );
    }

    #[test]
    fn external_peer_gets_confederation_id_as_local_asn() {
        // RFC 5065 §4: OPEN my_as for non-member peers must be confederation id.
        let (tx, _rx) = mpsc::unbounded_channel();
        let (bfd_tx, _bfd_rx) = mpsc::unbounded_channel();
        let mut g = Global::new(tx, bfd_tx);
        g.asn = 65001;
        g.router_id = Ipv4Addr::new(1, 0, 0, 1);
        g.confederation = Some(ConfederationConfig {
            id: 65000,
            members: [65001, 65002].into_iter().collect(),
        });
        let addr: IpAddr = "127.0.0.1".parse().unwrap();
        g.add_peer(
            PeerParams {
                local_address: None,
                expected_remote_asn: 65100,
                ..default_peer_params(addr)
            },
            None,
        )
        .unwrap();
        let peer = g.peers.get(&addr).unwrap();
        assert_eq!(
            peer.config.local_asn, 65000,
            "external peer must advertise confederation id in OPEN"
        );
    }

    #[tokio::test]
    async fn accept_dynamic_peer_added() {
        let global = make_global();
        let tables = make_tables();
        let (client, server) = loopback_pair().await;
        let remote_addr = client.local_addr().unwrap().ip();

        {
            let mut g = global.write().await;
            g.peer_group.insert(
                "test-group".to_string(),
                PeerGroup {
                    local_address: None,
                    as_number: 65002,
                    dynamic_peers: vec![DynamicPeer {
                        prefix: packet::IpNet::new(remote_addr, 32),
                    }],
                    route_server_client: false,
                    holdtime: None,
                    local_asn: 0,
                    passive: false,
                    route_reflector: RouteReflectorConfig::default(),
                    multihop_ttl: None,
                    ttl_security: None,
                    auth_password: None,
                    connect_retry_time: None,
                    families: FnvHashMap::default(),
                    send_max: FnvHashMap::default(),
                    graceful_restart: None,
                    llgr: None,
                },
            );
        }

        let h = accept_connection(&global, &tables, server, crate::fsm::Role::Passive).await;
        assert!(h.is_some());

        let g = global.read().await;
        assert!(g.peers.contains_key(&remote_addr));
        let peer = g.peers.get(&remote_addr).unwrap();
        assert!(peer.config.delete_on_disconnected);
    }

    #[tokio::test]
    async fn dynamic_peer_inherits_all_group_fields() {
        let global = make_global();
        let tables = make_tables();
        let (client, server) = loopback_pair().await;
        let remote_addr = client.local_addr().unwrap().ip();
        let cluster_id: Ipv4Addr = "1.2.3.4".parse().unwrap();

        {
            let mut g = global.write().await;
            g.peer_group.insert(
                "full-group".to_string(),
                PeerGroup {
                    local_address: None,
                    as_number: 65002,
                    dynamic_peers: vec![DynamicPeer {
                        prefix: packet::IpNet::new(remote_addr, 32),
                    }],
                    route_server_client: false,
                    holdtime: Some(90),
                    local_asn: 65001,
                    passive: true,
                    route_reflector: RouteReflectorConfig {
                        route_reflector_client: true,
                        route_reflector_cluster_id: Some(cluster_id),
                    },
                    multihop_ttl: Some(5),
                    ttl_security: None,
                    auth_password: Some("secret".to_string()),
                    connect_retry_time: Some(30),
                    families: FnvHashMap::default(),
                    send_max: FnvHashMap::default(),
                    graceful_restart: None,
                    llgr: None,
                },
            );
        }

        let h = accept_connection(&global, &tables, server, crate::fsm::Role::Passive).await;
        assert!(h.is_some());

        let g = global.read().await;
        let peer = g.peers.get(&remote_addr).unwrap();
        assert_eq!(peer.config.expected_remote_asn, 65002);
        assert_eq!(peer.config.local_asn, 65001);
        assert!(peer.config.passive);
        assert!(peer.config.route_reflector.route_reflector_client);
        assert_eq!(
            peer.config.route_reflector.route_reflector_cluster_id,
            Some(cluster_id)
        );
        assert_eq!(peer.config.multihop_ttl, Some(5));
        assert_eq!(peer.config.password, Some("secret".to_string()));
        assert_eq!(peer.config.holdtime, 90);
        assert_eq!(peer.config.connect_retry_time, 30);
        assert!(peer.config.delete_on_disconnected);
    }

    // --- PeerGroup gRPC round-trip tests ---

    fn make_full_api_peer_group(name: &str) -> api::PeerGroup {
        api::PeerGroup {
            conf: Some(api::PeerGroupConf {
                peer_group_name: name.to_string(),
                peer_asn: 65002,
                local_asn: 65001,
                auth_password: "secret".to_string(),
                ..Default::default()
            }),
            timers: Some(api::Timers {
                config: Some(api::TimersConfig {
                    hold_time: 90,
                    connect_retry: 30,
                    ..Default::default()
                }),
                ..Default::default()
            }),
            route_server: Some(api::RouteServer {
                route_server_client: false,
                ..Default::default()
            }),
            transport: Some(api::Transport {
                passive_mode: true,
                ..Default::default()
            }),
            route_reflector: Some(api::RouteReflector {
                route_reflector_client: true,
                route_reflector_cluster_id: "1.2.3.4".to_string(),
            }),
            ebgp_multihop: Some(api::EbgpMultihop {
                enabled: true,
                multihop_ttl: 5,
            }),
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn peer_group_grpc_roundtrip_all_fields() {
        let svc = make_grpc_service();
        let pg = make_full_api_peer_group("grp");
        svc.add_peer_group(tonic::Request::new(api::AddPeerGroupRequest {
            peer_group: Some(pg),
        }))
        .await
        .unwrap();

        let (tx, mut rx) = tokio::sync::mpsc::channel(8);
        svc.list_peer_group(tonic::Request::new(api::ListPeerGroupRequest {
            peer_group_name: "grp".to_string(),
        }))
        .await
        .unwrap()
        .into_inner()
        .for_each(|r| {
            let tx = tx.clone();
            async move {
                let _ = tx.send(r.unwrap().peer_group.unwrap()).await;
            }
        })
        .await;

        let got = rx.recv().await.unwrap();
        let conf = got.conf.as_ref().unwrap();
        assert_eq!(conf.peer_asn, 65002);
        assert_eq!(conf.local_asn, 65001);
        assert_eq!(conf.auth_password, "secret");
        let tc = got.timers.as_ref().unwrap().config.as_ref().unwrap();
        assert_eq!(tc.hold_time, 90);
        assert_eq!(tc.connect_retry, 30);
        assert!(got.transport.as_ref().unwrap().passive_mode);
        let rr = got.route_reflector.as_ref().unwrap();
        assert!(rr.route_reflector_client);
        assert_eq!(rr.route_reflector_cluster_id, "1.2.3.4");
        let mh = got.ebgp_multihop.as_ref().unwrap();
        assert!(mh.enabled);
        assert_eq!(mh.multihop_ttl, 5);
    }

    #[tokio::test]
    async fn peer_group_grpc_update_all_fields() {
        let svc = make_grpc_service();

        // Add with initial values.
        svc.add_peer_group(tonic::Request::new(api::AddPeerGroupRequest {
            peer_group: Some(make_full_api_peer_group("grp")),
        }))
        .await
        .unwrap();

        // Update with new values.
        let updated = api::PeerGroup {
            conf: Some(api::PeerGroupConf {
                peer_group_name: "grp".to_string(),
                peer_asn: 65003,
                local_asn: 65004,
                auth_password: "new-secret".to_string(),
                ..Default::default()
            }),
            timers: Some(api::Timers {
                config: Some(api::TimersConfig {
                    hold_time: 120,
                    connect_retry: 60,
                    ..Default::default()
                }),
                ..Default::default()
            }),
            transport: Some(api::Transport {
                passive_mode: false,
                ..Default::default()
            }),
            ebgp_multihop: Some(api::EbgpMultihop {
                enabled: true,
                multihop_ttl: 10,
            }),
            ..Default::default()
        };
        svc.update_peer_group(tonic::Request::new(api::UpdatePeerGroupRequest {
            peer_group: Some(updated),
            ..Default::default()
        }))
        .await
        .unwrap();

        let (tx, mut rx) = tokio::sync::mpsc::channel(8);
        svc.list_peer_group(tonic::Request::new(api::ListPeerGroupRequest {
            peer_group_name: "grp".to_string(),
        }))
        .await
        .unwrap()
        .into_inner()
        .for_each(|r| {
            let tx = tx.clone();
            async move {
                let _ = tx.send(r.unwrap().peer_group.unwrap()).await;
            }
        })
        .await;

        let got = rx.recv().await.unwrap();
        let conf = got.conf.as_ref().unwrap();
        assert_eq!(conf.peer_asn, 65003);
        assert_eq!(conf.local_asn, 65004);
        assert_eq!(conf.auth_password, "new-secret");
        let tc = got.timers.as_ref().unwrap().config.as_ref().unwrap();
        assert_eq!(tc.hold_time, 120);
        assert_eq!(tc.connect_retry, 60);
        assert!(
            !got.transport
                .as_ref()
                .map(|t| t.passive_mode)
                .unwrap_or(false)
        );
        let mh = got.ebgp_multihop.as_ref().unwrap();
        assert_eq!(mh.multihop_ttl, 10);
    }

    // --- PeerGroup config parsing tests ---

    fn make_config_peer_group() -> config::PeerGroup {
        config::PeerGroup {
            config: Some(config::PeerGroupConfig {
                peer_group_name: Some("test-grp".to_string()),
                peer_as: Some(65002),
                local_as: Some(65001),
                auth_password: Some("test-secret".to_string()),
                ..Default::default()
            }),
            timers: Some(config::Timers {
                config: Some(config::TimersConfig {
                    hold_time: Some(90.0),
                    connect_retry: Some(30.0),
                    ..Default::default()
                }),
                ..Default::default()
            }),
            transport: Some(config::Transport {
                config: Some(config::TransportConfig {
                    passive_mode: Some(true),
                    ..Default::default()
                }),
                ..Default::default()
            }),
            route_reflector: Some(config::RouteReflector {
                config: Some(config::RouteReflectorConfig {
                    route_reflector_client: Some(true),
                    route_reflector_cluster_id: Some("1.2.3.4".to_string()),
                }),
                ..Default::default()
            }),
            ebgp_multihop: Some(config::EbgpMultihop {
                config: Some(config::EbgpMultihopConfig {
                    enabled: Some(true),
                    multihop_ttl: Some(5),
                }),
                ..Default::default()
            }),
            route_server: Some(config::RouteServer {
                config: Some(config::RouteServerConfig {
                    route_server_client: Some(false),
                    ..Default::default()
                }),
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    #[test]
    fn peer_group_config_parses_all_fields() {
        let pg = PeerGroup::from(&make_config_peer_group());
        assert_eq!(pg.as_number, 65002);
        assert_eq!(pg.local_asn, 65001);
        assert_eq!(pg.auth_password, Some("test-secret".to_string()));
        assert_eq!(pg.holdtime, Some(90));
        assert_eq!(pg.connect_retry_time, Some(30));
        assert!(pg.passive);
        assert!(pg.route_reflector.route_reflector_client);
        assert_eq!(
            pg.route_reflector.route_reflector_cluster_id,
            Some("1.2.3.4".parse().unwrap())
        );
        assert_eq!(pg.multihop_ttl, Some(5));
    }

    #[test]
    fn peer_group_config_empty_password_becomes_none() {
        let cfg_pg = config::PeerGroup {
            config: Some(config::PeerGroupConfig {
                peer_group_name: Some("g".to_string()),
                auth_password: Some(String::new()),
                ..Default::default()
            }),
            ..Default::default()
        };
        let pg = PeerGroup::from(&cfg_pg);
        assert!(pg.auth_password.is_none());
    }

    #[test]
    fn peer_group_config_multihop_disabled_yields_none() {
        let cfg_pg = config::PeerGroup {
            config: Some(config::PeerGroupConfig {
                peer_group_name: Some("g".to_string()),
                ..Default::default()
            }),
            ebgp_multihop: Some(config::EbgpMultihop {
                config: Some(config::EbgpMultihopConfig {
                    enabled: Some(false),
                    multihop_ttl: Some(5),
                }),
                ..Default::default()
            }),
            ..Default::default()
        };
        let pg = PeerGroup::from(&cfg_pg);
        assert!(pg.multihop_ttl.is_none());
    }

    // --- PeerGroup families tests ---

    fn make_api_peer_group_with_families(name: &str) -> api::PeerGroup {
        api::PeerGroup {
            conf: Some(api::PeerGroupConf {
                peer_group_name: name.to_string(),
                peer_asn: 65002,
                ..Default::default()
            }),
            afi_safis: vec![
                api::AfiSafi {
                    config: Some(api::AfiSafiConfig {
                        family: Some(api::Family {
                            afi: api::family::Afi::Ip as i32,
                            safi: api::family::Safi::Unicast as i32,
                        }),
                        ..Default::default()
                    }),
                    ..Default::default()
                },
                api::AfiSafi {
                    config: Some(api::AfiSafiConfig {
                        family: Some(api::Family {
                            afi: api::family::Afi::Ip6 as i32,
                            safi: api::family::Safi::Unicast as i32,
                        }),
                        ..Default::default()
                    }),
                    ..Default::default()
                },
            ],
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn peer_group_grpc_families_roundtrip() {
        let svc = make_grpc_service();
        svc.add_peer_group(tonic::Request::new(api::AddPeerGroupRequest {
            peer_group: Some(make_api_peer_group_with_families("grp")),
        }))
        .await
        .unwrap();

        let (tx, mut rx) = tokio::sync::mpsc::channel(8);
        svc.list_peer_group(tonic::Request::new(api::ListPeerGroupRequest {
            peer_group_name: "grp".to_string(),
        }))
        .await
        .unwrap()
        .into_inner()
        .for_each(|r| {
            let tx = tx.clone();
            async move {
                let _ = tx.send(r.unwrap().peer_group.unwrap()).await;
            }
        })
        .await;

        let got = rx.recv().await.unwrap();
        assert_eq!(got.afi_safis.len(), 2);
        let afis: Vec<i32> = got
            .afi_safis
            .iter()
            .map(|a| a.config.as_ref().unwrap().family.as_ref().unwrap().afi)
            .collect();
        assert!(afis.contains(&(api::family::Afi::Ip as i32)));
        assert!(afis.contains(&(api::family::Afi::Ip6 as i32)));
    }

    #[test]
    fn peer_group_config_families_parsed() {
        let cfg_pg = config::PeerGroup {
            config: Some(config::PeerGroupConfig {
                peer_group_name: Some("g".to_string()),
                ..Default::default()
            }),
            afi_safis: Some(vec![
                config::AfiSafi {
                    config: Some(config::AfiSafiConfig {
                        afi_safi_name: Some(config::AfiSafiType::Ipv4Unicast),
                        ..Default::default()
                    }),
                    ..Default::default()
                },
                config::AfiSafi {
                    config: Some(config::AfiSafiConfig {
                        afi_safi_name: Some(config::AfiSafiType::Ipv6Unicast),
                        ..Default::default()
                    }),
                    ..Default::default()
                },
            ]),
            ..Default::default()
        };
        let pg = PeerGroup::from(&cfg_pg);
        assert_eq!(pg.families.len(), 2);
        assert!(pg.families.contains_key(&Family::IPV4));
        assert!(pg.families.contains_key(&Family::IPV6));
        assert!(pg.send_max.is_empty());
    }

    #[test]
    fn peer_group_config_addpath_send_max_parsed() {
        let cfg_pg = config::PeerGroup {
            config: Some(config::PeerGroupConfig {
                peer_group_name: Some("g".to_string()),
                ..Default::default()
            }),
            afi_safis: Some(vec![config::AfiSafi {
                config: Some(config::AfiSafiConfig {
                    afi_safi_name: Some(config::AfiSafiType::Ipv4Unicast),
                    ..Default::default()
                }),
                add_paths: Some(config::AddPaths {
                    config: Some(config::AddPathsConfig {
                        receive: Some(true),
                        send_max: Some(4),
                    }),
                    ..Default::default()
                }),
                ..Default::default()
            }]),
            ..Default::default()
        };
        let pg = PeerGroup::from(&cfg_pg);
        assert_eq!(pg.families.len(), 1);
        // mode: bit0=RX(1), bit1=TX(1) -> 3
        assert_eq!(*pg.families.get(&Family::IPV4).unwrap(), 3u8);
        assert_eq!(*pg.send_max.get(&Family::IPV4).unwrap(), 4);
    }

    // --- PeerGroup graceful_restart tests ---

    #[test]
    fn peer_group_config_gr_parsed() {
        let cfg_pg = config::PeerGroup {
            config: Some(config::PeerGroupConfig {
                peer_group_name: Some("g".to_string()),
                ..Default::default()
            }),
            afi_safis: Some(vec![config::AfiSafi {
                config: Some(config::AfiSafiConfig {
                    afi_safi_name: Some(config::AfiSafiType::Ipv4Unicast),
                    ..Default::default()
                }),
                mp_graceful_restart: Some(config::MpGracefulRestart {
                    config: Some(config::MpGracefulRestartConfig {
                        enabled: Some(true),
                    }),
                    ..Default::default()
                }),
                ..Default::default()
            }]),
            graceful_restart: Some(config::GracefulRestart {
                config: Some(config::GracefulRestartConfig {
                    enabled: Some(true),
                    restart_time: Some(90),
                    notification_enabled: Some(true),
                    ..Default::default()
                }),
                ..Default::default()
            }),
            ..Default::default()
        };
        let pg = PeerGroup::from(&cfg_pg);
        let gr = pg.graceful_restart.as_ref().expect("GR should be Some");
        assert_eq!(gr.restart_time, 90);
        assert!(gr.notification_enabled);
        assert_eq!(gr.families, vec![Family::IPV4]);
    }

    #[test]
    fn peer_group_config_gr_disabled_yields_none() {
        let cfg_pg = config::PeerGroup {
            config: Some(config::PeerGroupConfig {
                peer_group_name: Some("g".to_string()),
                ..Default::default()
            }),
            graceful_restart: Some(config::GracefulRestart {
                config: Some(config::GracefulRestartConfig {
                    enabled: Some(false),
                    ..Default::default()
                }),
                ..Default::default()
            }),
            ..Default::default()
        };
        let pg = PeerGroup::from(&cfg_pg);
        assert!(pg.graceful_restart.is_none());
    }

    #[test]
    fn peer_group_config_gr_no_families_yields_none() {
        // GR enabled but no afi-safi has mp-graceful-restart -> None
        let cfg_pg = config::PeerGroup {
            config: Some(config::PeerGroupConfig {
                peer_group_name: Some("g".to_string()),
                ..Default::default()
            }),
            afi_safis: Some(vec![config::AfiSafi {
                config: Some(config::AfiSafiConfig {
                    afi_safi_name: Some(config::AfiSafiType::Ipv4Unicast),
                    ..Default::default()
                }),
                ..Default::default()
            }]),
            graceful_restart: Some(config::GracefulRestart {
                config: Some(config::GracefulRestartConfig {
                    enabled: Some(true),
                    ..Default::default()
                }),
                ..Default::default()
            }),
            ..Default::default()
        };
        let pg = PeerGroup::from(&cfg_pg);
        assert!(pg.graceful_restart.is_none());
    }

    #[tokio::test]
    async fn peer_group_grpc_gr_roundtrip() {
        let svc = make_grpc_service();
        svc.add_peer_group(tonic::Request::new(api::AddPeerGroupRequest {
            peer_group: Some(api::PeerGroup {
                conf: Some(api::PeerGroupConf {
                    peer_group_name: "gr-grp".to_string(),
                    ..Default::default()
                }),
                graceful_restart: Some(api::GracefulRestart {
                    enabled: true,
                    restart_time: 150,
                    notification_enabled: true,
                    ..Default::default()
                }),
                afi_safis: vec![api::AfiSafi {
                    config: Some(api::AfiSafiConfig {
                        family: Some(api::Family {
                            afi: api::family::Afi::Ip as i32,
                            safi: api::family::Safi::Unicast as i32,
                        }),
                        ..Default::default()
                    }),
                    mp_graceful_restart: Some(api::MpGracefulRestart {
                        config: Some(api::MpGracefulRestartConfig { enabled: true }),
                        ..Default::default()
                    }),
                    ..Default::default()
                }],
                ..Default::default()
            }),
        }))
        .await
        .unwrap();

        let (tx, mut rx) = tokio::sync::mpsc::channel(8);
        svc.list_peer_group(tonic::Request::new(api::ListPeerGroupRequest {
            peer_group_name: "gr-grp".to_string(),
        }))
        .await
        .unwrap()
        .into_inner()
        .for_each(|r| {
            let tx = tx.clone();
            async move {
                let _ = tx.send(r.unwrap().peer_group.unwrap()).await;
            }
        })
        .await;

        let got = rx.recv().await.unwrap();
        let gr = got.graceful_restart.as_ref().expect("GR should be Some");
        assert!(gr.enabled);
        assert_eq!(gr.restart_time, 150);
        assert!(gr.notification_enabled);
        // mp_graceful_restart should be reflected in afi_safis
        assert_eq!(got.afi_safis.len(), 1);
        assert!(
            got.afi_safis[0]
                .mp_graceful_restart
                .as_ref()
                .and_then(|m| m.config.as_ref())
                .is_some_and(|c| c.enabled)
        );
    }

    #[tokio::test]
    async fn dynamic_peer_inherits_gr_from_group() {
        let global = make_global();
        let tables = make_tables();
        let (client, server) = loopback_pair().await;
        let remote_addr = client.local_addr().unwrap().ip();

        let mut families = FnvHashMap::default();
        families.insert(Family::IPV4, 0u8);

        {
            let mut g = global.write().await;
            g.peer_group.insert(
                "gr-group".to_string(),
                PeerGroup {
                    local_address: None,
                    as_number: 65002,
                    dynamic_peers: vec![DynamicPeer {
                        prefix: packet::IpNet::new(remote_addr, 32),
                    }],
                    route_server_client: false,
                    holdtime: None,
                    local_asn: 0,
                    passive: false,
                    route_reflector: RouteReflectorConfig::default(),
                    multihop_ttl: None,
                    ttl_security: None,
                    auth_password: None,
                    connect_retry_time: None,
                    families,
                    send_max: FnvHashMap::default(),
                    graceful_restart: Some(GrPeerConfig {
                        restart_time: 120,
                        notification_enabled: false,
                        families: vec![Family::IPV4],
                        stale_routes_time: DEFAULT_STALE_ROUTES_TIME,
                        deferral_time: 0,
                    }),
                    llgr: None,
                },
            );
        }

        let h = accept_connection(&global, &tables, server, crate::fsm::Role::Passive).await;
        assert!(h.is_some());

        let g = global.read().await;
        let peer = g.peers.get(&remote_addr).unwrap();
        let gr = peer
            .config
            .graceful_restart
            .as_ref()
            .expect("GR should be inherited");
        assert_eq!(gr.restart_time, 120);
        assert_eq!(gr.families, vec![Family::IPV4]);
        // GR capability should appear in local_cap
        let has_gr_cap = peer
            .config
            .local_cap
            .iter()
            .any(|c| matches!(c, packet::Capability::GracefulRestart { .. }));
        assert!(has_gr_cap);
    }

    // --- PeerGroup ttl_security tests ---

    #[tokio::test]
    async fn peer_group_grpc_ttl_security_roundtrip() {
        let svc = make_grpc_service();
        svc.add_peer_group(tonic::Request::new(api::AddPeerGroupRequest {
            peer_group: Some(api::PeerGroup {
                conf: Some(api::PeerGroupConf {
                    peer_group_name: "ts-grp".to_string(),
                    ..Default::default()
                }),
                ttl_security: Some(api::TtlSecurity {
                    enabled: true,
                    ttl_min: 200,
                }),
                ..Default::default()
            }),
        }))
        .await
        .unwrap();

        let (tx, mut rx) = tokio::sync::mpsc::channel(8);
        svc.list_peer_group(tonic::Request::new(api::ListPeerGroupRequest {
            peer_group_name: "ts-grp".to_string(),
        }))
        .await
        .unwrap()
        .into_inner()
        .for_each(|r| {
            let tx = tx.clone();
            async move {
                let _ = tx.send(r.unwrap().peer_group.unwrap()).await;
            }
        })
        .await;

        let got = rx.recv().await.unwrap();
        let ts = got
            .ttl_security
            .as_ref()
            .expect("ttl_security should be Some");
        assert!(ts.enabled);
        assert_eq!(ts.ttl_min, 200);
    }

    #[tokio::test]
    async fn peer_group_grpc_ttl_security_default_min() {
        // ttl_min == 0 with enabled=true should default to 255.
        let svc = make_grpc_service();
        svc.add_peer_group(tonic::Request::new(api::AddPeerGroupRequest {
            peer_group: Some(api::PeerGroup {
                conf: Some(api::PeerGroupConf {
                    peer_group_name: "ts-default".to_string(),
                    ..Default::default()
                }),
                ttl_security: Some(api::TtlSecurity {
                    enabled: true,
                    ttl_min: 0,
                }),
                ..Default::default()
            }),
        }))
        .await
        .unwrap();

        let (tx, mut rx) = tokio::sync::mpsc::channel(8);
        svc.list_peer_group(tonic::Request::new(api::ListPeerGroupRequest {
            peer_group_name: "ts-default".to_string(),
        }))
        .await
        .unwrap()
        .into_inner()
        .for_each(|r| {
            let tx = tx.clone();
            async move {
                let _ = tx.send(r.unwrap().peer_group.unwrap()).await;
            }
        })
        .await;

        let got = rx.recv().await.unwrap();
        let ts = got
            .ttl_security
            .as_ref()
            .expect("ttl_security should be Some");
        assert!(ts.enabled);
        assert_eq!(ts.ttl_min, 255);
    }

    #[test]
    fn peer_group_config_ttl_security_parsed() {
        let cfg_pg = config::PeerGroup {
            config: Some(config::PeerGroupConfig {
                peer_group_name: Some("g".to_string()),
                ..Default::default()
            }),
            ttl_security: Some(config::TtlSecurity {
                config: Some(config::TtlSecurityConfig {
                    enabled: Some(true),
                    ttl_min: Some(200),
                }),
                ..Default::default()
            }),
            ..Default::default()
        };
        let pg = PeerGroup::from(&cfg_pg);
        assert_eq!(pg.ttl_security, Some(200u8));
    }

    #[test]
    fn peer_group_config_ttl_security_default_min() {
        let cfg_pg = config::PeerGroup {
            config: Some(config::PeerGroupConfig {
                peer_group_name: Some("g".to_string()),
                ..Default::default()
            }),
            ttl_security: Some(config::TtlSecurity {
                config: Some(config::TtlSecurityConfig {
                    enabled: Some(true),
                    ttl_min: None,
                }),
                ..Default::default()
            }),
            ..Default::default()
        };
        let pg = PeerGroup::from(&cfg_pg);
        assert_eq!(pg.ttl_security, Some(255u8));
    }

    // --- PeerParams::apply_peer_group tests ---

    fn make_pg_for_apply() -> PeerGroup {
        PeerGroup::from(&make_config_peer_group())
    }

    fn make_minimal_neighbor_config(addr: &str) -> config::Neighbor {
        config::Neighbor {
            config: Some(config::NeighborConfig {
                neighbor_address: Some(addr.parse().unwrap()),
                peer_as: Some(0),
                peer_group: Some("test-grp".to_string()),
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    #[test]
    fn apply_peer_group_fills_password() {
        let n = make_minimal_neighbor_config("10.0.0.1");
        let mut params = PeerParams::try_from(&n).unwrap();
        assert!(params.password.is_none());
        params.apply_peer_group(&make_pg_for_apply());
        assert_eq!(params.password, Some("test-secret".to_string()));
    }

    #[test]
    fn apply_peer_group_does_not_override_existing_password() {
        let mut n = make_minimal_neighbor_config("10.0.0.1");
        n.config.as_mut().unwrap().auth_password = Some("peer-secret".to_string());
        let mut params = PeerParams::try_from(&n).unwrap();
        params.apply_peer_group(&make_pg_for_apply());
        assert_eq!(params.password, Some("peer-secret".to_string()));
    }

    #[test]
    fn apply_peer_group_fills_holdtime() {
        let n = make_minimal_neighbor_config("10.0.0.1");
        let mut params = PeerParams::try_from(&n).unwrap();
        assert_eq!(params.holdtime, PeerParams::DEFAULT_HOLD_TIME);
        params.apply_peer_group(&make_pg_for_apply());
        assert_eq!(params.holdtime, 90);
    }

    #[test]
    fn config_hold_time_zero_is_kept() {
        // RFC 4271 §4.4: an explicit hold-time 0 disables the timers; it must
        // not be silently replaced by the default (GoBGP keeps it too).
        let mut n = make_minimal_neighbor_config("10.0.0.1");
        n.timers = Some(config::generate::Timers {
            config: Some(config::generate::TimersConfig {
                hold_time: Some(0.0),
                ..Default::default()
            }),
            ..Default::default()
        });
        let mut params = PeerParams::try_from(&n).unwrap();
        assert_eq!(params.holdtime, 0);
        // Not treated as "unset" when a peer group is applied.
        params.apply_peer_group(&make_pg_for_apply());
        assert_eq!(params.holdtime, 0);
    }

    #[test]
    fn apply_peer_group_fills_as_number() {
        let n = make_minimal_neighbor_config("10.0.0.1");
        let mut params = PeerParams::try_from(&n).unwrap();
        assert_eq!(params.expected_remote_asn, 0);
        params.apply_peer_group(&make_pg_for_apply());
        assert_eq!(params.expected_remote_asn, 65002);
    }

    #[test]
    fn apply_peer_group_does_not_override_existing_as_number() {
        let mut n = make_minimal_neighbor_config("10.0.0.1");
        n.config.as_mut().unwrap().peer_as = Some(65100);
        let mut params = PeerParams::try_from(&n).unwrap();
        params.apply_peer_group(&make_pg_for_apply());
        assert_eq!(params.expected_remote_asn, 65100);
    }

    #[tokio::test]
    async fn dynamic_peer_inherits_ttl_security_from_group() {
        let global = make_global();
        let tables = make_tables();
        let (client, server) = loopback_pair().await;
        let remote_addr = client.local_addr().unwrap().ip();

        {
            let mut g = global.write().await;
            g.peer_group.insert(
                "ts-group".to_string(),
                PeerGroup {
                    local_address: None,
                    as_number: 65002,
                    dynamic_peers: vec![DynamicPeer {
                        prefix: packet::IpNet::new(remote_addr, 32),
                    }],
                    route_server_client: false,
                    holdtime: None,
                    local_asn: 0,
                    passive: false,
                    route_reflector: RouteReflectorConfig::default(),
                    multihop_ttl: None,
                    ttl_security: Some(200),
                    auth_password: None,
                    connect_retry_time: None,
                    families: FnvHashMap::default(),
                    send_max: FnvHashMap::default(),
                    graceful_restart: None,
                    llgr: None,
                },
            );
        }

        let h = accept_connection(&global, &tables, server, crate::fsm::Role::Passive).await;
        assert!(h.is_some());

        let g = global.read().await;
        let peer = g.peers.get(&remote_addr).unwrap();
        assert_eq!(peer.config.ttl_security, Some(200u8));
    }

    #[tokio::test]
    async fn dynamic_peer_inherits_families_from_group() {
        let global = make_global();
        let tables = make_tables();
        let (client, server) = loopback_pair().await;
        let remote_addr = client.local_addr().unwrap().ip();

        let mut families = FnvHashMap::default();
        families.insert(Family::IPV4, 0u8);
        families.insert(Family::IPV6, 0u8);

        {
            let mut g = global.write().await;
            g.peer_group.insert(
                "fam-group".to_string(),
                PeerGroup {
                    local_address: None,
                    as_number: 65002,
                    dynamic_peers: vec![DynamicPeer {
                        prefix: packet::IpNet::new(remote_addr, 32),
                    }],
                    route_server_client: false,
                    holdtime: None,
                    local_asn: 0,
                    passive: false,
                    route_reflector: RouteReflectorConfig::default(),
                    multihop_ttl: None,
                    ttl_security: None,
                    auth_password: None,
                    connect_retry_time: None,
                    families,
                    send_max: FnvHashMap::default(),
                    graceful_restart: None,
                    llgr: None,
                },
            );
        }

        let h = accept_connection(&global, &tables, server, crate::fsm::Role::Passive).await;
        assert!(h.is_some());

        let g = global.read().await;
        let peer = g.peers.get(&remote_addr).unwrap();
        // Inherited families should appear in local_cap as MultiProtocol capabilities.
        let mp_families: Vec<Family> = peer
            .config
            .local_cap
            .iter()
            .filter_map(|c| {
                if let packet::Capability::MultiProtocol(f) = c {
                    Some(*f)
                } else {
                    None
                }
            })
            .collect();
        assert!(mp_families.contains(&Family::IPV4));
        assert!(mp_families.contains(&Family::IPV6));
    }

    fn cease_notification() -> bgp::Message {
        bgp::Message::Notification(packet::Notification::CeaseConnectionCollision)
    }

    /// Helper: add a peer and return a passive PeerSession via accept_connection.
    async fn passive_connection(
        global: &GlobalHandle,
        tables: &TableHandle,
        remote_addr: IpAddr,
        server: TcpStream,
    ) -> PeerSession {
        {
            let mut g = global.write().await;
            g.add_peer(default_peer_params(remote_addr), None).unwrap();
        }
        accept_connection(global, tables, server, crate::fsm::Role::Passive)
            .await
            .unwrap()
    }

    /// Returns a PeerSession with the Passive FSM driven to Established and source set.
    async fn established_connection(
        global: &GlobalHandle,
        tables: &TableHandle,
        remote_addr: IpAddr,
        server: TcpStream,
    ) -> PeerSession {
        let mut conn = passive_connection(global, tables, remote_addr, server).await;
        {
            let open = bgp::Message::Open(bgp::Open {
                as_number: 65002,
                holdtime: HoldTime::new(90).unwrap(),
                router_id: u32::from(Ipv4Addr::new(10, 0, 0, 1)),
                capability: vec![bgp::Capability::FourOctetAsNumber(65002)],
            });
            let mut arb = conn.conn_arbiter.lock().unwrap();
            arb.process(
                crate::fsm::Role::Passive,
                crate::fsm::Input::Connected(false),
            );
            arb.process(
                crate::fsm::Role::Passive,
                crate::fsm::Input::MessageReceived(open),
            );
            arb.process(
                crate::fsm::Role::Passive,
                crate::fsm::Input::MessageReceived(bgp::Message::Keepalive),
            );
        }
        conn.source.insert(
            Family::IPV4,
            Arc::new(table::Source::new(
                remote_addr,
                IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
                65002,
                65001,
                Ipv4Addr::new(10, 0, 0, 1),
                PeerRole::Ebgp,
            )),
        );
        conn
    }

    /// Prepare a PeerSession for tests: open the IPv4 channel
    /// and insert an IPv4 pending bucket, matching what on_established would do.
    fn setup_ipv4_session(conn: &mut PeerSession) {
        conn.codec
            .set_family(Family::IPV4, bgp::FamilyState::default());
        conn.pending
            .insert(Family::IPV4, crate::peer_tx::PendingTx::new(false));
    }

    fn other_source() -> Arc<table::Source> {
        Arc::new(table::Source::new(
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
            65002,
            65001,
            Ipv4Addr::new(10, 0, 0, 2),
            PeerRole::Ebgp,
        ))
    }

    // ---- handle_prefix_update tests ----

    fn make_prefix_update_reach(
        nlri: &packet::Nlri,
        source: Arc<table::Source>,
    ) -> table::NlriChange {
        let best = table::Path {
            local_path_id: 1,
            source,
            nexthop: Some(bgp::Nexthop::V4(Ipv4Addr::new(1, 1, 1, 1))),
            attr: Arc::new(packet::PathAttributes::new(vec![
                packet::Attribute::new_with_value(packet::Attribute::ORIGIN, 0).unwrap(),
            ])),
        };
        table::NlriChange {
            family: Family::IPV4,
            net: nlri.clone(),
            dest_id: 1,
            best_changed: true,
            any_changed: true,
            replaced_path_id: None,
            current_paths: Arc::new(vec![best]),
        }
    }

    fn make_prefix_update_withdraw(nlri: &packet::Nlri) -> table::NlriChange {
        table::NlriChange {
            family: Family::IPV4,
            net: nlri.clone(),
            dest_id: 1,
            best_changed: true,
            any_changed: true,
            replaced_path_id: None,
            current_paths: Arc::new(vec![]),
        }
    }

    fn make_prefix_update_no_change(
        nlri: &packet::Nlri,
        source: Arc<table::Source>,
    ) -> table::NlriChange {
        let best = table::Path {
            local_path_id: 1,
            source,
            nexthop: Some(bgp::Nexthop::V4(Ipv4Addr::new(1, 1, 1, 1))),
            attr: Arc::new(packet::PathAttributes::default()),
        };
        table::NlriChange {
            family: Family::IPV4,
            net: nlri.clone(),
            dest_id: 1,
            best_changed: false,
            any_changed: false,
            replaced_path_id: None,
            current_paths: Arc::new(vec![best]),
        }
    }

    #[tokio::test]
    async fn handle_prefix_update_reach_tracked_in_export_map() {
        let global = make_global();
        let tables = make_tables();
        let (client, server) = loopback_pair().await;
        let remote_addr = client.local_addr().unwrap().ip();

        let mut conn = established_connection(&global, &tables, remote_addr, server).await;
        setup_ipv4_session(&mut conn);
        let nlri: packet::Nlri = "10.0.0.0/24".parse().unwrap();
        let update = make_prefix_update_reach(&nlri, other_source());

        conn.handle_prefix_update(Arc::new(update));

        // path_id=0 stored in export_map for non-Add-Path (dest_id=1 from make_prefix_update_reach)
        assert!(conn.export_map.was_sent(Family::IPV4, 1));
        assert!(conn.export_map.contains_path(Family::IPV4, 1, 0));
        assert!(!conn.pending[&Family::IPV4].is_empty());
    }

    #[tokio::test]
    async fn handle_prefix_update_noop_when_best_unchanged() {
        let global = make_global();
        let tables = make_tables();
        let (client, server) = loopback_pair().await;
        let remote_addr = client.local_addr().unwrap().ip();

        let mut conn = established_connection(&global, &tables, remote_addr, server).await;
        setup_ipv4_session(&mut conn);
        let nlri: packet::Nlri = "10.0.0.0/24".parse().unwrap();
        let update = make_prefix_update_no_change(&nlri, other_source());

        conn.handle_prefix_update(Arc::new(update));

        assert!(!conn.export_map.was_sent(Family::IPV4, 1));
        assert!(conn.pending[&Family::IPV4].is_empty());
    }

    #[tokio::test]
    async fn handle_prefix_update_withdraw_when_best_gone() {
        let global = make_global();
        let tables = make_tables();
        let (client, server) = loopback_pair().await;
        let remote_addr = client.local_addr().unwrap().ip();

        let mut conn = established_connection(&global, &tables, remote_addr, server).await;
        setup_ipv4_session(&mut conn);
        let nlri: packet::Nlri = "10.0.0.0/24".parse().unwrap();

        // Pre-mark as sent so the withdraw fires (dest_id=1 matches make_prefix_update_withdraw).
        conn.export_map.mark_sent(Family::IPV4, 1, 0);

        let update = make_prefix_update_withdraw(&nlri);
        conn.handle_prefix_update(Arc::new(update));

        assert!(!conn.export_map.was_sent(Family::IPV4, 1));
        assert!(!conn.pending[&Family::IPV4].is_empty());
    }

    #[tokio::test]
    async fn handle_prefix_update_spurious_withdraw_suppressed() {
        let global = make_global();
        let tables = make_tables();
        let (client, server) = loopback_pair().await;
        let remote_addr = client.local_addr().unwrap().ip();

        let mut conn = established_connection(&global, &tables, remote_addr, server).await;
        setup_ipv4_session(&mut conn);
        let nlri: packet::Nlri = "10.0.0.0/24".parse().unwrap();

        // Never advertised → spurious withdraw should be suppressed.
        let update = make_prefix_update_withdraw(&nlri);
        conn.handle_prefix_update(Arc::new(update));

        assert!(!conn.export_map.was_sent(Family::IPV4, 1));
        assert!(conn.pending[&Family::IPV4].is_empty());
    }

    // ---- do_route_refresh tests ----

    // Insert a route from other_source() into the IPv4 loc-RIB via the table.
    fn insert_ipv4_route(tables: &TableManager, nlri: &packet::Nlri) {
        let net = packet::PathNlri::new(nlri.clone());
        tables.insert_route(
            other_source(),
            Family::IPV4,
            net,
            Some(bgp::Nexthop::V4(Ipv4Addr::new(1, 1, 1, 1))),
            Arc::new(packet::PathAttributes::new(vec![
                packet::Attribute::new_with_value(packet::Attribute::ORIGIN, 0u32).unwrap(),
            ])),
            None,
            0u32,
        );
    }

    #[tokio::test]
    async fn do_route_refresh_preserves_was_sent_for_route_absent_from_rib() {
        // A route that was previously advertised but has since been removed from
        // the RIB is not returned by collect_loc_rib_paths_limited, so
        // process_nlri_change is never called for it during route_refresh.
        // Its ExportMap entry must remain intact (was_sent=true) so that the
        // pending NlriChange withdrawal queued when the route was deleted will
        // still generate a WITHDRAW when it is processed.
        let global = make_global();
        let tables = make_tables();
        let (client, server) = loopback_pair().await;
        let remote_addr = client.local_addr().unwrap().ip();

        let mut conn = established_connection(&global, &tables, remote_addr, server).await;
        setup_ipv4_session(&mut conn);

        // Simulate a route previously sent with a dest_id that has no RIB entry.
        // Any dest_id value works here since there is no real route in the table;
        // use u32::MAX to avoid colliding with real allocations (which start at 0).
        let phantom_dest_id: u32 = u32::MAX;
        conn.export_map.mark_sent(Family::IPV4, phantom_dest_id, 0);

        conn.do_route_refresh(Family::IPV4).await;

        // was_sent must still be true: the pending NlriChange withdrawal is
        // responsible for generating the WITHDRAW, not do_route_refresh itself.
        assert!(conn.export_map.was_sent(Family::IPV4, phantom_dest_id));
    }

    #[tokio::test]
    async fn do_route_refresh_does_not_withdraw_route_still_in_rib() {
        let global = make_global();
        let tables = make_tables();
        let (client, server) = loopback_pair().await;
        let remote_addr = client.local_addr().unwrap().ip();

        let mut conn = established_connection(&global, &tables, remote_addr, server).await;
        setup_ipv4_session(&mut conn);

        let nlri: packet::Nlri = "10.0.0.0/24".parse().unwrap();
        insert_ipv4_route(&tables, &nlri);
        // Get the real dest_id assigned by the RIB to pre-populate export_map correctly.
        let dest_id = tables
            .collect_loc_rib_paths_limited(Family::IPV4, 1)
            .into_iter()
            .next()
            .expect("route must exist in RIB after insert")
            .dest_id;
        conn.export_map.mark_sent(Family::IPV4, dest_id, 0);

        conn.do_route_refresh(Family::IPV4).await;

        // The route is still in the RIB: it must be re-advertised, not withdrawn.
        assert!(conn.export_map.was_sent(Family::IPV4, dest_id));
        assert!(!conn.pending[&Family::IPV4].is_empty());
    }

    fn reject_all_policy() -> Arc<table::PolicyAssignment> {
        Arc::new(table::PolicyAssignment {
            name: Arc::from("reject-all"),
            disposition: table::Disposition::Reject,
            policies: vec![],
            needs_rpki: false,
        })
    }

    #[tokio::test]
    async fn do_route_refresh_withdraws_filtered_route() {
        // A route that was previously sent but is now rejected by an updated
        // export policy must receive a WITHDRAW during do_route_refresh.
        // process_nlri_change sees was_sent=true and no valid path after policy
        // filter, so it calls sink.unreach() using update.net as the Nlri.
        let global = make_global();
        let tables = make_tables();
        let (client, server) = loopback_pair().await;
        let remote_addr = client.local_addr().unwrap().ip();

        let mut conn = established_connection(&global, &tables, remote_addr, server).await;
        setup_ipv4_session(&mut conn);

        let nlri: packet::Nlri = "10.0.0.0/24".parse().unwrap();
        insert_ipv4_route(&tables, &nlri);
        let dest_id = tables
            .collect_loc_rib_paths_limited(Family::IPV4, 1)
            .into_iter()
            .next()
            .expect("route must exist in RIB after insert")
            .dest_id;
        conn.export_map.mark_sent(Family::IPV4, dest_id, 0);

        // Simulate a policy change that now rejects all routes.
        tables.export_policy.store(Some(reject_all_policy()));

        conn.do_route_refresh(Family::IPV4).await;

        // Route was previously sent but is now filtered: must be withdrawn.
        assert!(!conn.export_map.was_sent(Family::IPV4, dest_id));
        assert!(!conn.pending[&Family::IPV4].is_empty());
    }

    #[tokio::test]
    async fn do_route_refresh_ignores_never_sent_filtered_route() {
        // A route in the RIB that was never sent (always filtered) must not
        // generate a WITHDRAW during do_route_refresh even when a reject policy
        // is active: process_nlri_change sees was_sent=false and takes no action.
        let global = make_global();
        let tables = make_tables();
        let (client, server) = loopback_pair().await;
        let remote_addr = client.local_addr().unwrap().ip();

        let mut conn = established_connection(&global, &tables, remote_addr, server).await;
        setup_ipv4_session(&mut conn);

        let nlri: packet::Nlri = "10.0.0.0/24".parse().unwrap();
        insert_ipv4_route(&tables, &nlri);
        // Do NOT call mark_sent: the route was always filtered, never advertised.

        tables.export_policy.store(Some(reject_all_policy()));

        conn.do_route_refresh(Family::IPV4).await;

        // Nothing was sent before, so nothing to withdraw.
        assert!(conn.pending[&Family::IPV4].is_empty());
    }

    #[tokio::test]
    async fn do_route_refresh_resend_then_withdraw_sends_withdraw() {
        // RFC 4271 §9.2: a route sent in an earlier drain is re-sent by a
        // route refresh and then removed from the Loc-RIB before the next
        // drain.  Cancelling the queued re-send is not enough: the peer still
        // holds the route, so the drain must carry a withdraw (and the EOR).
        let global = make_global();
        let tables = make_tables();
        let (client, server) = loopback_pair().await;
        let remote_addr = client.local_addr().unwrap().ip();

        let mut conn = established_connection(&global, &tables, remote_addr, server).await;
        setup_ipv4_session(&mut conn);

        let nlri: packet::Nlri = "10.0.0.0/24".parse().unwrap();
        insert_ipv4_route(&tables, &nlri);
        let dest_id = tables
            .collect_loc_rib_paths_limited(Family::IPV4, 1)
            .into_iter()
            .next()
            .expect("route must exist in RIB after insert")
            .dest_id;
        conn.export_map.mark_sent(Family::IPV4, dest_id, 0);

        conn.do_route_refresh(Family::IPV4).await;

        let mut withdraw = make_prefix_update_withdraw(&nlri);
        withdraw.dest_id = dest_id;
        conn.handle_prefix_update(Arc::new(withdraw));

        assert!(!conn.export_map.was_sent(Family::IPV4, dest_id));
        let msgs = conn
            .pending
            .get_mut(&Family::IPV4)
            .expect("IPv4 pending bucket")
            .drain_messages(Family::IPV4);
        let mut unreach = Vec::new();
        let mut reach = 0;
        let mut eor = 0;
        for msg in &msgs {
            match msg {
                bgp::Message::Update(bgp::Update::Unreach { entries, .. }) => {
                    unreach.extend(entries.iter().map(|e| e.nlri.clone()));
                }
                bgp::Message::Update(bgp::Update::Reach { entries, .. }) => {
                    reach += entries.len();
                }
                bgp::Message::Update(bgp::Update::EndOfRib(_)) => eor += 1,
                _ => {}
            }
        }
        assert_eq!(unreach, vec![nlri]);
        assert_eq!(reach, 0);
        assert_eq!(eor, 1);
    }

    #[tokio::test]
    async fn do_route_refresh_rtc_filter_withdraws_previously_sent_vpn_route() {
        // When a peer removes a VRF, the RTC filter is rebuilt with an empty RT
        // set that rejects all VPN routes.  A VPN route that was previously sent
        // must be explicitly withdrawn; without the fix, the RTC-filter continue
        // path would skip process_nlri_change and leave was_sent=true intact.
        let global = make_global();
        let tables = make_tables();
        let (client, server) = loopback_pair().await;
        let remote_addr = client.local_addr().unwrap().ip();

        let mut conn = established_connection(&global, &tables, remote_addr, server).await;

        // Set up VPN + RTC families, mirroring what on_established does for a
        // VPN peer that negotiated RTC.
        conn.codec
            .set_family(Family::IPV4_VPN, bgp::FamilyState::default());
        conn.codec
            .set_family(Family::RTC, bgp::FamilyState::default());
        conn.pending
            .insert(Family::IPV4_VPN, crate::peer_tx::PendingTx::new(false));

        // Drive rtc_state to Active (SessionEstablished then EorReceived).
        {
            let mut ctx = conn.context.lock().unwrap();
            ctx.rtc_state
                .process(crate::rtc::RtcInput::SessionEstablished {
                    negotiated_families: vec![Family::RTC, Family::IPV4_VPN],
                });
            ctx.rtc_state.process(crate::rtc::RtcInput::EorReceived);
        }

        // Insert a VPN route into the RIB.
        let vpn_nlri = packet::Nlri::VpnV4(packet::vpn::VpnV4Nlri {
            labels: packet::mpls::MplsLabelStack::new(vec![packet::mpls::MplsLabel::new(100)]),
            rd: packet::rd::RouteDistinguisher::TwoOctetAs {
                admin: 65001,
                assigned: 1,
            },
            prefix: bgp::Ipv4Net {
                addr: Ipv4Addr::new(10, 1, 0, 0),
                mask: 24,
            },
        });
        tables.insert_route(
            other_source(),
            Family::IPV4_VPN,
            packet::PathNlri::new(vpn_nlri),
            Some(bgp::Nexthop::V4(Ipv4Addr::new(1, 1, 1, 1))),
            Arc::new(packet::PathAttributes::new(vec![
                packet::Attribute::new_with_value(packet::Attribute::ORIGIN, 0u32).unwrap(),
            ])),
            None,
            0u32,
        );
        let dest_id = tables
            .collect_loc_rib_paths_limited(Family::IPV4_VPN, 1)
            .into_iter()
            .next()
            .expect("VPN route must exist in RIB after insert")
            .dest_id;

        // Mark the route as previously sent.
        conn.export_map.mark_sent(Family::IPV4_VPN, dest_id, 0);

        // No RTC paths in adj-in (peer removed all VRFs).  RtcFilter::from_paths(&[])
        // rejects every VPN route.  do_route_refresh must detect was_sent=true and
        // emit a WITHDRAW rather than silently leaving the stale route in the peer RIB.
        conn.do_route_refresh(Family::IPV4_VPN).await;

        assert!(
            !conn.export_map.was_sent(Family::IPV4_VPN, dest_id),
            "route must be marked withdrawn after RTC filter rejects it"
        );
        assert!(
            !conn.pending[&Family::IPV4_VPN].is_empty(),
            "pending must contain a WITHDRAW for the RTC-filtered VPN route"
        );
    }

    // ---- RTC filter on live updates and on the initial dump (RFC 4684 §6) ----

    /// Route targets 65001:100 and 65001:200 (RFC 4360 §4, two-octet AS).
    const RT_A: [u8; 8] = [0x00, 0x02, 0xfd, 0xe9, 0, 0, 0, 100];
    const RT_B: [u8; 8] = [0x00, 0x02, 0xfd, 0xe9, 0, 0, 0, 200];

    /// A session that negotiated RTC and IPv4-VPN, with its RT filter active
    /// and `interest` as its only RTC route. Add-Path send when `send_max` > 1.
    /// The caller runs `rtc_dump` to set up the export state.
    async fn rtc_vpn_session(
        global: &GlobalHandle,
        tables: &TableHandle,
        send_max: usize,
        interest: packet::rtc::MatchType,
    ) -> PeerSession {
        let (client, server) = loopback_pair().await;
        let remote_addr = client.local_addr().unwrap().ip();
        let mut conn = established_connection(global, tables, remote_addr, server).await;
        conn.codec
            .set_family(Family::RTC, bgp::FamilyState::default());
        conn.codec.set_family(
            Family::IPV4_VPN,
            bgp::FamilyState {
                addpath_rx: false,
                addpath_tx: send_max > 1,
            },
        );
        conn.effective_max.insert(Family::IPV4_VPN, send_max);
        conn.state.remote_cap.store(Some(Arc::new(vec![])));
        {
            let mut ctx = conn.context.lock().unwrap();
            ctx.rtc_state
                .process(crate::rtc::RtcInput::SessionEstablished {
                    negotiated_families: vec![Family::RTC, Family::IPV4_VPN],
                });
            ctx.rtc_state.process(crate::rtc::RtcInput::EorReceived);
        }
        tables.insert_route(
            conn.source[&Family::IPV4].clone(),
            Family::RTC,
            packet::PathNlri::new(packet::Nlri::Rtc(packet::rtc::RtcNlri {
                match_type: interest,
            })),
            None,
            Arc::new(packet::PathAttributes::default()),
            None,
            0,
        );
        conn
    }

    fn want_rt_a() -> packet::rtc::MatchType {
        packet::rtc::MatchType::ExactMatch {
            origin_as: 65002,
            route_target: RT_A,
        }
    }

    /// Announces the VPN test prefix with `rt` from 192.0.2.`host`; the path
    /// with the highest `local_pref` is the best.
    fn vpn_announce(tables: &TableManager, host: u8, local_pref: u32, rt: [u8; 8]) {
        let addr = Ipv4Addr::new(192, 0, 2, host);
        tables.insert_route(
            Arc::new(table::Source::new(
                IpAddr::V4(addr),
                IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
                65003,
                65001,
                addr,
                PeerRole::Ebgp,
            )),
            Family::IPV4_VPN,
            packet::PathNlri::new(packet::Nlri::VpnV4(packet::vpn::VpnV4Nlri {
                labels: packet::mpls::MplsLabelStack::new(vec![packet::mpls::MplsLabel::new(100)]),
                rd: packet::rd::RouteDistinguisher::TwoOctetAs {
                    admin: 65001,
                    assigned: 1,
                },
                prefix: bgp::Ipv4Net {
                    addr: Ipv4Addr::new(198, 51, 100, 0),
                    mask: 24,
                },
            })),
            Some(bgp::Nexthop::V4(addr)),
            Arc::new(packet::PathAttributes::new(vec![
                packet::Attribute::new_with_value(packet::Attribute::ORIGIN, 0).unwrap(),
                packet::Attribute::new_with_value(packet::Attribute::LOCAL_PREF, local_pref)
                    .unwrap(),
                packet::Attribute::new_with_bin(packet::Attribute::EXTENDED_COMMUNITY, rt.to_vec())
                    .unwrap(),
            ])),
            None,
            0,
        );
    }

    /// The UPDATEs queued for IPv4-VPN: the RT of each announced path, and
    /// the path ID of each announced and of each withdrawn path.
    #[derive(Debug, Default, PartialEq)]
    struct VpnSent {
        reach_rts: Vec<[u8; 8]>,
        reach_ids: Vec<u32>,
        unreach_ids: Vec<u32>,
    }

    fn drain_vpn(conn: &mut PeerSession) -> VpnSent {
        let mut out = VpnSent::default();
        let pending = conn.pending.get_mut(&Family::IPV4_VPN).unwrap();
        for msg in pending.drain_messages(Family::IPV4_VPN) {
            match msg {
                bgp::Message::Update(bgp::Update::Reach { entries, attr, .. }) => {
                    let rt: [u8; 8] = attr
                        .get(packet::Attribute::EXTENDED_COMMUNITY)
                        .and_then(|a| a.binary())
                        .unwrap()[..]
                        .try_into()
                        .unwrap();
                    for e in entries {
                        out.reach_rts.push(rt);
                        out.reach_ids.push(e.path_id);
                    }
                }
                bgp::Message::Update(bgp::Update::Unreach { entries, .. }) => {
                    out.unreach_ids.extend(entries.iter().map(|e| e.path_id));
                }
                _ => {}
            }
        }
        out
    }

    /// Runs `on_established` and returns what its initial dump sends.
    async fn rtc_dump(conn: &mut PeerSession) -> VpnSent {
        let addr = SocketAddr::new(conn.remote_addr, Global::BGP_PORT);
        conn.on_established(addr, addr).await;
        drain_vpn(conn)
    }

    /// Handles the queued RIB changes and returns what they send.
    fn rtc_live(conn: &mut PeerSession) -> VpnSent {
        let mut updates = Vec::new();
        let rx = conn.peer_event_rx.as_mut().unwrap().as_mut();
        while let Ok(event) = rx.try_recv() {
            if let ToPeerEvent::NlriChange(update) = event {
                updates.push(update);
            }
        }
        assert!(!updates.is_empty(), "the RIB reported no change");
        for update in updates {
            conn.handle_prefix_update(update);
        }
        drain_vpn(conn)
    }

    #[tokio::test]
    async fn rtc_best_path_rt_change_withdraws_and_reannounces() {
        // RFC 4684 §6, RFC 4271 §9.2: the peer wants RT-A only. When the
        // best path changes to one with RT-B only, the route it holds must
        // be withdrawn, once; when RT-A is back, it is announced again.
        let global = make_global();
        let tables = make_tables();
        let mut conn = rtc_vpn_session(&global, &tables, 1, want_rt_a()).await;
        assert_eq!(rtc_dump(&mut conn).await, VpnSent::default());

        let announced = VpnSent {
            reach_rts: vec![RT_A],
            reach_ids: vec![0],
            unreach_ids: vec![],
        };
        vpn_announce(&tables, 1, 100, RT_A);
        assert_eq!(rtc_live(&mut conn), announced);

        vpn_announce(&tables, 1, 100, RT_B);
        assert_eq!(
            rtc_live(&mut conn),
            VpnSent {
                unreach_ids: vec![0],
                ..Default::default()
            }
        );

        // Still rejected: nothing is left to withdraw.
        vpn_announce(&tables, 1, 200, RT_B);
        assert_eq!(rtc_live(&mut conn), VpnSent::default());

        vpn_announce(&tables, 1, 100, RT_A);
        assert_eq!(rtc_live(&mut conn), announced);
    }

    #[tokio::test]
    async fn rtc_never_sent_rejected_route_is_not_withdrawn() {
        for send_max in [1, 2] {
            let global = make_global();
            let tables = make_tables();
            let mut conn = rtc_vpn_session(&global, &tables, send_max, want_rt_a()).await;
            rtc_dump(&mut conn).await;
            vpn_announce(&tables, 1, 100, RT_B);
            assert_eq!(rtc_live(&mut conn), VpnSent::default(), "{send_max}");
        }
    }

    #[tokio::test]
    async fn rtc_wildcard_accepts_every_rt() {
        let global = make_global();
        let tables = make_tables();
        let mut conn = rtc_vpn_session(&global, &tables, 1, packet::rtc::MatchType::Wildcard).await;
        rtc_dump(&mut conn).await;
        for rt in [RT_A, RT_B] {
            vpn_announce(&tables, 1, 100, rt);
            let sent = rtc_live(&mut conn);
            assert_eq!(sent.reach_rts, vec![rt]);
            assert!(sent.unreach_ids.is_empty());
        }
    }

    #[tokio::test]
    async fn rtc_addpath_filters_each_path_by_its_own_rts() {
        // RFC 4684 §6 with RFC 7911: every path is checked by its own RTs,
        // whatever the RTs of the best path are.
        let global = make_global();
        let tables = make_tables();
        let mut conn = rtc_vpn_session(&global, &tables, 2, want_rt_a()).await;
        rtc_dump(&mut conn).await;

        vpn_announce(&tables, 1, 200, RT_A);
        let best = rtc_live(&mut conn);
        assert_eq!(best.reach_rts, vec![RT_A]);

        // A rejected non-best path is not sent although the best is allowed.
        vpn_announce(&tables, 2, 100, RT_B);
        assert_eq!(rtc_live(&mut conn), VpnSent::default());

        // It becomes allowed: sent under its own path ID.
        vpn_announce(&tables, 2, 100, RT_A);
        let other = rtc_live(&mut conn);
        assert_eq!(other.reach_rts, vec![RT_A]);
        assert!(other.unreach_ids.is_empty());
        assert_ne!(other.reach_ids, best.reach_ids);

        // The best path is now rejected: only that path is withdrawn.
        vpn_announce(&tables, 1, 200, RT_B);
        assert_eq!(
            rtc_live(&mut conn),
            VpnSent {
                unreach_ids: best.reach_ids.clone(),
                ..Default::default()
            }
        );

        // With the best still rejected, the other path is kept up to date:
        // withdrawn when it is rejected, announced when it is allowed.
        vpn_announce(&tables, 2, 100, RT_B);
        assert_eq!(
            rtc_live(&mut conn),
            VpnSent {
                unreach_ids: other.reach_ids.clone(),
                ..Default::default()
            }
        );
        vpn_announce(&tables, 2, 100, RT_A);
        assert_eq!(rtc_live(&mut conn), other);

        // The best path is allowed again.
        vpn_announce(&tables, 1, 200, RT_A);
        assert_eq!(rtc_live(&mut conn), best);
    }

    #[tokio::test]
    async fn rtc_addpath_initial_dump_filters_each_path_by_its_own_rts() {
        // RFC 4684 §6: the initial dump sends exactly the path with RT-A,
        // both when it is the best path and when it is not.
        for (first, second) in [(RT_A, RT_B), (RT_B, RT_A)] {
            let global = make_global();
            let tables = make_tables();
            let mut conn = rtc_vpn_session(&global, &tables, 2, want_rt_a()).await;
            vpn_announce(&tables, 1, 200, first);
            vpn_announce(&tables, 2, 100, second);

            let sent = rtc_dump(&mut conn).await;
            assert_eq!(sent.reach_rts, vec![RT_A], "best path RT {first:?}");
            assert!(sent.unreach_ids.is_empty());
        }
    }

    #[tokio::test]
    async fn rtc_filter_leaves_other_families_alone() {
        // RFC 4684 §6: the RT filter applies to VPN routes only. An IPv4
        // route has no RT and is sent, in the dump and on a live update.
        let global = make_global();
        let tables = make_tables();
        let mut conn = rtc_vpn_session(&global, &tables, 1, want_rt_a()).await;
        conn.codec
            .set_family(Family::IPV4, bgp::FamilyState::default());
        insert_ipv4_route(&tables, &"198.51.100.0/24".parse().unwrap());
        rtc_dump(&mut conn).await;
        let sent = |conn: &mut PeerSession| -> usize {
            let pending = conn.pending.get_mut(&Family::IPV4).unwrap();
            let msgs = pending.drain_messages(Family::IPV4);
            msgs.iter()
                .map(|m| match m {
                    bgp::Message::Update(bgp::Update::Reach { entries, .. }) => entries.len(),
                    _ => 0,
                })
                .sum()
        };
        assert_eq!(sent(&mut conn), 1, "initial dump");

        insert_ipv4_route(&tables, &"203.0.113.0/24".parse().unwrap());
        rtc_live(&mut conn);
        assert_eq!(sent(&mut conn), 1, "live update");
    }

    #[tokio::test]
    async fn rtc_rejected_route_is_a_bmp_post_policy_withdraw() {
        // RFC 8671 §5.1: the station's post-policy Adj-RIB-Out must lose the
        // route when the peer does. As for an export policy reject, the
        // pre-policy view still carries it.
        use crate::table_manager::BgpEvent;
        let global = make_global();
        let tables = make_tables();
        let mut conn = rtc_vpn_session(&global, &tables, 1, want_rt_a()).await;
        rtc_dump(&mut conn).await;
        let mut bmp = tables.subscribe(false);

        // (post-policy, reach) of each Adj-RIB-Out event.
        for (rt, expected) in [
            (RT_A, vec![(false, true), (true, true)]),
            (RT_B, vec![(false, true), (true, false)]),
        ] {
            vpn_announce(&tables, 1, 100, rt);
            rtc_live(&mut conn);
            let mut events = Vec::new();
            while let Ok(event) = bmp.rx.try_recv() {
                match event {
                    BgpEvent::AdjRibOutPre(c) => events.push((false, c.attrs.is_some())),
                    BgpEvent::AdjRibOutPost(c) => events.push((true, c.attrs.is_some())),
                    _ => {}
                }
            }
            assert_eq!(events, expected, "RT {rt:?}");
        }
    }

    /// `apply_outputs` with `SessionDown(reason, Some(notif))` returns `Step::Terminate`
    /// with the notification field set. `SendMessage` outputs (non-notification BGP messages
    /// such as OPEN or KEEPALIVE) are still queued into `ctrl_msgs`.
    #[tokio::test]
    async fn apply_outputs_session_down_carries_notification() {
        let global = make_global();
        let tables = make_tables();
        let (client, server) = loopback_pair().await;
        let remote_addr = client.local_addr().unwrap().ip();

        let mut conn = passive_connection(&global, &tables, remote_addr, server).await;
        let cease = cease_notification();

        let outputs = vec![crate::fsm::PeerFsmOutput::Connection(
            crate::fsm::Role::Passive,
            crate::fsm::Output::SessionDown(
                crate::fsm::SessionDownReason::LocalNotification(cease.clone()),
                Some(cease),
            ),
        )];
        let dummy: SocketAddr = "127.0.0.1:179".parse().unwrap();
        let (step, effects) = conn.apply_outputs(outputs, dummy, dummy).await;

        assert!(effects.is_empty());
        let Step::Terminate { notification, .. } = step else {
            panic!("expected Terminate");
        };
        assert!(matches!(
            notification,
            Some(bgp::Message::Notification(
                packet::Notification::CeaseConnectionCollision
            ))
        ));
        let _ = tables;
    }

    /// End-to-end collision test: the loser is determined by real router-ID comparison
    /// inside `PeerFsm::check_collision`, not by hand-crafted outputs.
    /// ConnArbiter::process delivers the CEASE directly to the losing connection's
    /// close channel; no GlobalEffect/process_effects call is needed.
    ///
    /// make_global() sets local router_id = 1.0.0.1.
    /// Remote router_id = 10.0.0.1 (higher) → passive wins → active is the loser.
    #[tokio::test]
    async fn collision_loser_determined_by_router_id() {
        let global = make_global(); // local router_id = 1.0.0.1
        let tables = make_tables();
        let (client, server) = loopback_pair().await;
        let remote_addr = client.local_addr().unwrap().ip();

        passive_connection(&global, &tables, remote_addr, server).await;

        // Pre-install active_close_tx inside the arbiter.
        let (active_close_tx, mut active_close_rx) = tokio::sync::oneshot::channel::<CloseReason>();
        let conn_arbiter = {
            let g = global.read().await;
            Arc::clone(&g.peers[&remote_addr].context.lock().unwrap().conn_arbiter)
        };
        conn_arbiter.lock().unwrap().active_close_tx = Some(active_close_tx);

        // remote router_id 10.0.0.1 > local 1.0.0.1 → passive wins → active is loser
        let open_msg = bgp::Message::Open(bgp::Open {
            as_number: 65001,
            holdtime: HoldTime::new(90).unwrap(),
            router_id: u32::from(Ipv4Addr::new(10, 0, 0, 1)),
            capability: vec![bgp::Capability::FourOctetAsNumber(65001)],
        });

        {
            let mut arb = conn_arbiter.lock().unwrap();
            // Active → OpenConfirm
            arb.process(
                crate::fsm::Role::Active,
                crate::fsm::Input::Connected(false),
            );
            arb.process(
                crate::fsm::Role::Active,
                crate::fsm::Input::MessageReceived(open_msg.clone()),
            );
            // Passive → OpenConfirm → collision detected → CEASE sent directly to active_close_tx
            arb.process(
                crate::fsm::Role::Passive,
                crate::fsm::Input::Connected(false),
            );
            arb.process(
                crate::fsm::Role::Passive,
                crate::fsm::Input::MessageReceived(open_msg),
            );
        }

        let received = active_close_rx
            .try_recv()
            .expect("CEASE not delivered to active (loser)");
        assert!(matches!(
            received,
            CloseReason::SendMessage(bgp::Message::Notification(_))
        ));
        let _ = tables; // suppress unused warning
    }

    /// When the calling task's own connection loses the collision (out_role == role),
    /// ConnArbiter::process must return SessionDown in the outputs so the driver
    /// can terminate via apply_outputs rather than being stuck with a dead FSM slot.
    ///
    /// make_global() sets local router_id = 1.0.0.1.
    /// Remote router_id = 10.0.0.1 (higher) → passive wins → active is the loser.
    /// Here Active enters OpenConfirm second, so Active is the calling task.
    #[tokio::test]
    async fn collision_calling_task_loses_returns_session_down() {
        let global = make_global(); // local router_id = 1.0.0.1
        let tables = make_tables();
        let (client, server) = loopback_pair().await;
        let remote_addr = client.local_addr().unwrap().ip();

        passive_connection(&global, &tables, remote_addr, server).await;

        let conn_arbiter = {
            let g = global.read().await;
            Arc::clone(&g.peers[&remote_addr].context.lock().unwrap().conn_arbiter)
        };

        // remote router_id 10.0.0.1 > local 1.0.0.1 → passive wins → active is loser
        let open_msg = bgp::Message::Open(bgp::Open {
            as_number: 65001,
            holdtime: HoldTime::new(90).unwrap(),
            router_id: u32::from(Ipv4Addr::new(10, 0, 0, 1)),
            capability: vec![bgp::Capability::FourOctetAsNumber(65001)],
        });

        // Passive → OpenConfirm first (no collision yet)
        {
            let mut arb = conn_arbiter.lock().unwrap();
            arb.process(
                crate::fsm::Role::Passive,
                crate::fsm::Input::Connected(false),
            );
            arb.process(
                crate::fsm::Role::Passive,
                crate::fsm::Input::MessageReceived(open_msg.clone()),
            );
        }

        // Active → OpenConfirm second → collision, Active is the caller and the loser
        // SessionDown must appear in outputs (not in close_tx)
        let outputs = {
            let mut arb = conn_arbiter.lock().unwrap();
            arb.process(
                crate::fsm::Role::Active,
                crate::fsm::Input::Connected(false),
            );
            arb.process(
                crate::fsm::Role::Active,
                crate::fsm::Input::MessageReceived(open_msg),
            )
        };

        assert!(
            outputs.iter().any(|o| matches!(
                o,
                crate::fsm::PeerFsmOutput::Connection(
                    crate::fsm::Role::Active,
                    crate::fsm::Output::SessionDown(..)
                )
            )),
            "expected SessionDown in Active outputs when Active is the collision loser"
        );
        let _ = tables;
    }

    /// When the calling task's connection wins the collision, the CEASE is delivered
    /// to the losing connection's close channel (not returned in outputs).
    ///
    /// make_global() sets local router_id = 1.0.0.1.
    /// Remote router_id = 0.0.0.1 (lower) → active wins → passive is the loser.
    /// Active enters OpenConfirm second, so Active is the calling task.
    #[tokio::test]
    async fn collision_calling_task_wins_delivers_cease_to_close_tx() {
        let global = make_global(); // local router_id = 1.0.0.1
        let tables = make_tables();
        let (client, server) = loopback_pair().await;
        let remote_addr = client.local_addr().unwrap().ip();

        passive_connection(&global, &tables, remote_addr, server).await;

        let (passive_close_tx, mut passive_close_rx) =
            tokio::sync::oneshot::channel::<CloseReason>();
        let conn_arbiter = {
            let g = global.read().await;
            Arc::clone(&g.peers[&remote_addr].context.lock().unwrap().conn_arbiter)
        };
        conn_arbiter.lock().unwrap().passive_close_tx = Some(passive_close_tx);

        // remote router_id 0.0.0.1 < local 1.0.0.1 → active wins → passive is loser
        let open_msg = bgp::Message::Open(bgp::Open {
            as_number: 65001,
            holdtime: HoldTime::new(90).unwrap(),
            router_id: u32::from(Ipv4Addr::new(0, 0, 0, 1)),
            capability: vec![bgp::Capability::FourOctetAsNumber(65001)],
        });

        // Passive → OpenConfirm first (no collision yet)
        {
            let mut arb = conn_arbiter.lock().unwrap();
            arb.process(
                crate::fsm::Role::Passive,
                crate::fsm::Input::Connected(false),
            );
            arb.process(
                crate::fsm::Role::Passive,
                crate::fsm::Input::MessageReceived(open_msg.clone()),
            );
        }

        // Active → OpenConfirm second → collision, Active wins → CEASE to passive_close_tx
        {
            let mut arb = conn_arbiter.lock().unwrap();
            arb.process(
                crate::fsm::Role::Active,
                crate::fsm::Input::Connected(false),
            );
            arb.process(
                crate::fsm::Role::Active,
                crate::fsm::Input::MessageReceived(open_msg),
            );
        }

        let received = passive_close_rx
            .try_recv()
            .expect("CEASE not delivered to passive (loser)");
        assert!(matches!(
            received,
            CloseReason::SendMessage(bgp::Message::Notification(_))
        ));
        let _ = tables;
    }

    #[test]
    fn export_map_mark_and_check() {
        let mut m = ExportMap::default();
        assert!(!m.was_sent(Family::IPV4, 1));
        m.mark_sent(Family::IPV4, 1, 0);
        assert!(m.was_sent(Family::IPV4, 1));
    }

    #[test]
    fn export_map_never_sent_returns_false() {
        let _nlri: packet::Nlri = "192.168.1.0/24".parse().unwrap();
        let m = ExportMap::default();
        assert!(!m.was_sent(Family::IPV4, 1));
    }

    #[test]
    fn export_map_mark_withdrawn_clears() {
        let mut m = ExportMap::default();
        m.mark_sent(Family::IPV4, 1, 0);
        assert!(m.was_sent(Family::IPV4, 1));
        m.mark_withdrawn(Family::IPV4, 1, 0);
        assert!(!m.was_sent(Family::IPV4, 1));
    }

    #[test]
    fn export_map_multiple_families_independent() {
        let mut m = ExportMap::default();
        m.mark_sent(Family::IPV4, 1, 0);
        assert!(m.was_sent(Family::IPV4, 1));
        assert!(!m.was_sent(Family::IPV6, 1));
        m.mark_sent(Family::IPV6, 2, 0);
        assert!(m.was_sent(Family::IPV6, 2));
        assert!(!m.was_sent(Family::IPV4, 2));
    }

    fn make_context() -> Arc<std::sync::Mutex<PeerContext>> {
        use std::net::Ipv4Addr;
        let fsm = crate::fsm::PeerFsm::new(
            u32::from(Ipv4Addr::new(1, 0, 0, 1)),
            65001,
            vec![],
            90,
            0,
            FnvHashMap::default(),
        );
        let conn_arbiter = Arc::new(std::sync::Mutex::new(ConnArbiter::new(fsm)));
        Arc::new(std::sync::Mutex::new(PeerContext::new(conn_arbiter)))
    }

    // ---- process_effects: StopActiveConnect ----

    #[tokio::test]
    async fn process_effects_stop_active_connect_clears_cancel_tx() {
        let global = make_global();
        let tables = make_tables();
        let remote_addr: IpAddr = "10.0.0.1".parse().unwrap();
        let context = make_context();

        let (tx, _rx) = tokio::sync::oneshot::channel::<()>();
        context.lock().unwrap().active_connect_cancel_tx = Some(tx);

        let mut session = PeerSession::new_for_test(remote_addr, context.clone(), tables);
        session
            .process_effects(vec![GlobalEffect::StopActiveConnect], &global)
            .await;

        assert!(context.lock().unwrap().active_connect_cancel_tx.is_none());
    }

    // ---- process_effects: GrSessionEstablished (helper side) ----

    #[tokio::test]
    async fn process_effects_gr_session_established_helper_enters_waiting_eor() {
        let global = make_global();
        let tables = make_tables();
        let remote_addr: IpAddr = "10.0.0.1".parse().unwrap();
        let context = make_context();

        // Drive GrState to Restarting (session drop with GR) so that the
        // subsequent SessionEstablished can transition it to WaitingEor.
        // SessionEstablished is a no-op from Idle.
        {
            let mut ctx = context.lock().unwrap();
            ctx.gr_state.process(crate::gr::GrInput::SessionDropped {
                gr: Some(crate::gr::GrParams {
                    families: vec![Family::IPV4],
                    restart_time: Duration::from_secs(90),
                    stale_time: Duration::from_secs(360),
                    n_bit: false,
                }),
                llgr: None,
            });
        }

        let negotiated_gr = Some(NegotiatedGr {
            families: vec![Family::IPV4],
            restart_time: Duration::from_secs(90),
            notification_enabled: false,
        });

        // The helper side runs in region 1 (`enter_live_session`), the
        // Selection Deferral part in `process_effects`.
        let mut session = PeerSession::new_for_test(remote_addr, context.clone(), tables);
        session.enter_live_session(vec![Family::IPV4]);
        session
            .process_effects(
                vec![GlobalEffect::GrSessionEstablished { negotiated_gr }],
                &global,
            )
            .await;

        let ctx = context.lock().unwrap();
        // GrState should now be in PeerReconnected (helper side, waiting for EOR).
        assert!(ctx.gr_state.is_peer_restarting());
    }

    // ---- process_effects: GrEorReceived (helper side) ----

    #[tokio::test]
    async fn process_effects_gr_eor_received_helper_clears_restarting() {
        let global = make_global();
        let tables = make_tables();
        let remote_addr: IpAddr = "10.0.0.1".parse().unwrap();
        let context = make_context();

        // Drive GrState through SessionDropped → SessionEstablished to reach PeerReconnected.
        {
            let mut ctx = context.lock().unwrap();
            ctx.gr_state.process(crate::gr::GrInput::SessionDropped {
                gr: Some(crate::gr::GrParams {
                    families: vec![Family::IPV4],
                    restart_time: Duration::from_secs(90),
                    stale_time: Duration::from_secs(360),
                    n_bit: false,
                }),
                llgr: None,
            });
            ctx.gr_state
                .process(crate::gr::GrInput::SessionEstablished {
                    gr_families: vec![Family::IPV4],
                    llgr_families: vec![],
                });
        }

        let mut session = PeerSession::new_for_test(remote_addr, context.clone(), tables);
        session
            .process_effects(
                vec![GlobalEffect::GrEorReceived {
                    family: Family::IPV4,
                }],
                &global,
            )
            .await;

        let ctx = context.lock().unwrap();
        // GrState is now Idle (EOR for only family received).
        assert!(!ctx.gr_state.is_peer_restarting());
    }

    // ---- prefix limit across a Graceful Restart reconnect (RFC 4486 §4) ----

    const GR_PEER: &str = "192.0.2.2";

    /// One session of `GR_PEER`: its own Source (a new Arc per session, as
    /// after a reconnect) and a fresh IPv4 prefix counter with limit `max`.
    fn gr_prefix_session(
        tables: &TableHandle,
        context: &Arc<std::sync::Mutex<PeerContext>>,
        max: u32,
    ) -> PeerSession {
        let remote_addr: IpAddr = GR_PEER.parse().unwrap();
        let mut session = PeerSession::new_for_test(remote_addr, context.clone(), tables.clone());
        session.source.insert(
            Family::IPV4,
            Arc::new(table::Source::new(
                remote_addr,
                "192.0.2.1".parse().unwrap(),
                65002,
                65001,
                Ipv4Addr::new(192, 0, 2, 2),
                PeerRole::Ebgp,
            )),
        );
        session.prefix_counters.insert(
            Family::IPV4,
            (max, Arc::new(std::sync::atomic::AtomicU64::new(0))),
        );
        // It holds a Source, so it reached Established (`on_established`).
        session.established = true;
        session
    }

    fn gr_counter(session: &PeerSession) -> u64 {
        session
            .prefix_counters
            .get(&Family::IPV4)
            .map(|(_, c)| c.load(Ordering::Relaxed))
            .unwrap_or_default()
    }

    /// The peer's IPv4 prefixes in the RIB (route_stats received).
    fn gr_rib_prefixes(tables: &TableHandle) -> u64 {
        let addr: IpAddr = GR_PEER.parse().unwrap();
        tables
            .collect_peer_stats(&[addr])
            .get(&addr)
            .and_then(|m| m.get(&Family::IPV4))
            .map(|s| s.received)
            .unwrap_or_default()
    }

    /// The session drops with GR (and optionally LLGR): the paths stay in
    /// the RIB as stale, as `PeerSession::run` does on session down.
    fn gr_session_drop(
        tables: &TableHandle,
        context: &Arc<std::sync::Mutex<PeerContext>>,
        llgr: bool,
    ) {
        let addr: IpAddr = GR_PEER.parse().unwrap();
        tables.unregister_peer(addr, &[]);
        tables.restale_families(addr, &[Family::IPV4]);
        let input = if llgr {
            // LLGR only: the stale period starts at once (RFC 9494 §4.2).
            tables.mark_llgr_stale(addr, &[Family::IPV4], &[]);
            crate::gr::GrInput::SessionDropped {
                gr: None,
                llgr: Some(crate::gr::LlgrParams {
                    families: vec![(Family::IPV4, Duration::from_secs(3600))],
                }),
            }
        } else {
            crate::gr::GrInput::SessionDropped {
                gr: Some(crate::gr::GrParams {
                    families: vec![Family::IPV4],
                    restart_time: Duration::from_secs(90),
                    stale_time: Duration::from_secs(360),
                    n_bit: false,
                }),
                llgr: None,
            }
        };
        context.lock().unwrap().gr_state.process(input);
    }

    async fn gr_establish(session: &mut PeerSession, global: &GlobalHandle) {
        let negotiated_gr = Some(NegotiatedGr {
            families: vec![Family::IPV4],
            restart_time: Duration::from_secs(90),
            notification_enabled: false,
        });
        gr_establish_with(session, global, negotiated_gr).await;
    }

    async fn gr_eor(session: &mut PeerSession, global: &GlobalHandle) {
        session
            .process_effects(
                vec![GlobalEffect::GrEorReceived {
                    family: Family::IPV4,
                }],
                global,
            )
            .await;
    }

    /// Announce `prefix`; true means the limit was exceeded (Cease 6/1).
    async fn gr_announce(session: &mut PeerSession, prefix: &str) -> bool {
        session
            .rx_update(reach_set(prefix), None, origin_only(), 0u32)
            .await
            .is_some()
    }

    async fn gr_withdraw(session: &mut PeerSession, prefix: &str) -> bool {
        let unreach = packet::UnreachNlri {
            family: Family::IPV4,
            entries: vec![packet::PathNlri {
                path_id: 0,
                nlri: prefix.parse().unwrap(),
            }],
        };
        session
            .rx_update(
                None,
                Some(unreach),
                Arc::new(packet::PathAttributes::default()),
                0u32,
            )
            .await
            .is_some()
    }

    #[tokio::test]
    async fn gr_reconnect_resend_withdraw_keeps_prefix_counter_exact() {
        // RFC 4724 §4.2: the stale paths stay until End-of-RIB. RFC 4486
        // §4: the new session's counter is seeded from them, so a re-sent
        // then withdrawn prefix neither wraps the counter nor causes a
        // spurious Cease, and the stale removal at EoR frees room.
        let global = make_global();
        let tables = make_tables();
        let context = make_context();
        let mut s1 = gr_prefix_session(&tables, &context, 2);
        assert!(!gr_announce(&mut s1, "198.51.100.0/24").await);
        assert!(!gr_announce(&mut s1, "198.51.100.1/32").await);
        assert_eq!(gr_counter(&s1), 2);
        gr_session_drop(&tables, &context, false);

        let mut s2 = gr_prefix_session(&tables, &context, 2);
        gr_establish(&mut s2, &global).await;
        assert!(!gr_announce(&mut s2, "198.51.100.0/24").await, "re-send");
        assert!(!gr_withdraw(&mut s2, "198.51.100.0/24").await);
        assert_eq!(gr_counter(&s2), 1, "withdraw after re-send");
        assert!(
            !gr_announce(&mut s2, "203.0.113.0/24").await,
            "new prefix within the limit refused"
        );
        assert_eq!(gr_counter(&s2), 2);

        // EoR drops the stale 198.51.100.1/32 and frees its slot.
        gr_eor(&mut s2, &global).await;
        assert_eq!(gr_counter(&s2), 1, "stale removal at EoR not counted");
        assert_eq!(gr_rib_prefixes(&tables), 1);
        assert!(!gr_announce(&mut s2, "203.0.113.1/32").await);
        assert!(
            gr_announce(&mut s2, "203.0.113.2/32").await,
            "third prefix must exceed the limit of 2"
        );
        assert_eq!(gr_rib_prefixes(&tables), 2);
    }

    fn gr_negotiated(n_bit: bool) -> NegotiatedGr {
        NegotiatedGr {
            families: vec![Family::IPV4],
            restart_time: Duration::from_secs(90),
            notification_enabled: n_bit,
        }
    }

    /// Ends `session` as `PeerSession::run` does: the GR decision and the
    /// route release in `finish_session`, then `apply_disconnect`.
    async fn gr_teardown(
        session: &mut PeerSession,
        tables: &TableHandle,
        context: &Arc<std::sync::Mutex<PeerContext>>,
        reason: crate::fsm::SessionDownReason,
        admin_down: bool,
    ) {
        let info = session.finish_session(Some(reason), admin_down);
        apply_disconnect(context, GR_PEER.parse().unwrap(), tables, info).await;
    }

    #[tokio::test]
    async fn gr_reconnect_stale_paths_count_against_limit() {
        // RFC 4486 §4 memory guard: the stale paths occupy the RIB until
        // they are removed, so a reconnected peer cannot go over its limit
        // with them. The Cease 6/1 that refuses the extra prefix then
        // clears what it was raised against, with and without the N-bit:
        //  - N-bit: sent as a Hard Reset carrying 6/1 (RFC 8538 §3.1,
        //    §5.1), so GR does not apply and the routes are flushed
        //    (§3.2) instead of kept stale (§4);
        //  - no N-bit: a NOTIFICATION ends GR (RFC 4724 §4.2), so the
        //    routes are dropped (RFC 4271 §8.2.2), not left stale.
        // The next session is seeded with 0 and accepts the peer's new set.
        for n_bit in [false, true] {
            let global = make_global();
            let tables = make_tables();
            let context = make_context();
            let mut s1 = gr_prefix_session(&tables, &context, 2);
            s1.negotiated_gr = Some(gr_negotiated(n_bit));
            assert!(!gr_announce(&mut s1, "198.51.100.0/24").await);
            assert!(!gr_announce(&mut s1, "198.51.100.1/32").await);
            gr_teardown(
                &mut s1,
                &tables,
                &context,
                crate::fsm::SessionDownReason::IoError,
                false,
            )
            .await;
            assert_eq!(gr_rib_stats(&tables), (2, 2), "N={n_bit}: GR drop");
            assert!(context.lock().unwrap().gr_state.is_peer_restarting());

            // The peer restarts with {198.51.100.0/24, 203.0.113.0/24}.
            let mut s2 = gr_prefix_session(&tables, &context, 2);
            s2.negotiated_gr = Some(gr_negotiated(n_bit));
            gr_establish_with(&mut s2, &global, Some(gr_negotiated(n_bit))).await;
            assert_eq!(gr_counter(&s2), 2, "N={n_bit}: stale paths seeded");
            assert!(!gr_announce(&mut s2, "198.51.100.0/24").await, "re-send");
            assert!(
                gr_announce(&mut s2, "203.0.113.0/24").await,
                "N={n_bit}: new prefix over the limit accepted"
            );
            assert_eq!(gr_rib_prefixes(&tables), 2, "N={n_bit}");

            let cease = s2.max_prefix_cease(Family::IPV4);
            let bgp::Message::Notification(err) = &cease else {
                panic!("N={n_bit}: not a NOTIFICATION");
            };
            // RFC 4486 §4 (RFC-013): IPv4 unicast, limit 2.
            let plain = rustybgp_packet::Notification::cease_max_prefix(Family::IPV4, 2);
            if n_bit {
                assert!(err.is_hard_reset(), "N=true: {err:?}");
                assert_eq!(err.notification_data(), &[6u8, 1, 0, 1, 1, 0, 0, 0, 2]);
                assert_eq!(err.hard_reset_cause(), Some(plain));
            } else {
                assert_eq!(err, &plain);
            }
            let reason = crate::fsm::SessionDownReason::LocalNotification(cease.clone());
            assert!(
                gr_on_disconnect(&Some(reason.clone()), gr_negotiated(n_bit)).is_none(),
                "N={n_bit}: GR kept after our own max-prefix Cease"
            );
            gr_teardown(&mut s2, &tables, &context, reason, false).await;
            assert_eq!(
                gr_rib_stats(&tables),
                (0, 0),
                "N={n_bit}: routes kept after the max-prefix Cease"
            );

            let mut s3 = gr_prefix_session(&tables, &context, 2);
            s3.negotiated_gr = Some(gr_negotiated(n_bit));
            gr_establish_with(&mut s3, &global, Some(gr_negotiated(n_bit))).await;
            assert_eq!(gr_counter(&s3), 0, "N={n_bit}: seed after the flush");
            assert!(!gr_announce(&mut s3, "198.51.100.0/24").await, "N={n_bit}");
            assert!(
                !gr_announce(&mut s3, "203.0.113.0/24").await,
                "N={n_bit}: new set within the limit refused"
            );
            gr_eor(&mut s3, &global).await;
            assert_eq!(gr_counter(&s3), 2, "N={n_bit}");
            assert_eq!(gr_rib_stats(&tables), (2, 2), "N={n_bit}");
            assert!(!context.lock().unwrap().gr_state.is_peer_restarting());
            assert!(
                gr_announce(&mut s3, "203.0.113.1/32").await,
                "N={n_bit}: limit 2"
            );
        }
    }

    #[tokio::test]
    async fn non_gr_disconnect_drops_routes_instead_of_marking_stale() {
        // RFC 4271 §8.2.2: when GR / LLGR does not apply to the disconnect
        // the peer's routes are removed at once. The decision is taken
        // before the routes are released, so nothing is left stale with no
        // GR state or timer to remove it.
        let llgr = |families: Vec<Family>| NegotiatedLlgr {
            families: families
                .into_iter()
                .map(|f| (f, Duration::from_secs(3600)))
                .collect(),
        };
        let cases: Vec<(&str, Option<NegotiatedGr>, Option<NegotiatedLlgr>, _, bool)> = vec![
            (
                "hold timer, no N-bit",
                Some(gr_negotiated(false)),
                None,
                crate::fsm::SessionDownReason::HoldTimerExpired,
                false,
            ),
            (
                "received Hard Reset, N-bit",
                Some(gr_negotiated(true)),
                None,
                crate::fsm::SessionDownReason::RemoteNotification(bgp::Message::Notification(
                    rustybgp_packet::Notification::hard_reset(
                        &rustybgp_packet::Notification::CeaseAdminShutdown,
                    ),
                )),
                false,
            ),
            (
                "LLGR only, hold timer",
                None,
                Some(llgr(vec![Family::IPV4])),
                crate::fsm::SessionDownReason::HoldTimerExpired,
                false,
            ),
            (
                "GR + LLGR, I/O error, peer admin-down",
                Some(gr_negotiated(true)),
                Some(llgr(vec![Family::IPV4])),
                crate::fsm::SessionDownReason::IoError,
                true,
            ),
            // QA: our own max-prefix Cease must not leave the routes LLGR
            // stale either (RFC 8538 §3.2: Hard Reset flushes; RFC 9494
            // §4.2: LLGR follows the GR eligibility rules).
            (
                "GR (N-bit) + LLGR, our max-prefix Hard Reset",
                Some(gr_negotiated(true)),
                Some(llgr(vec![Family::IPV4])),
                crate::fsm::SessionDownReason::LocalNotification(bgp::Message::Notification(
                    rustybgp_packet::Notification::hard_reset(
                        &rustybgp_packet::Notification::CeaseMaxPrefixReached { data: vec![] },
                    ),
                )),
                false,
            ),
            (
                "GR (no N-bit) + LLGR, our plain max-prefix Cease",
                Some(gr_negotiated(false)),
                Some(llgr(vec![Family::IPV4])),
                crate::fsm::SessionDownReason::LocalNotification(bgp::Message::Notification(
                    rustybgp_packet::Notification::CeaseMaxPrefixReached { data: vec![] },
                )),
                false,
            ),
            // QA (RFC-014): AdminShutdown is how BFD-down (CloseReason::Silent),
            // disable_peer 6/2, delete_peer 6/3 and the collision close end.
            // gr_on_disconnect never keeps GR for it, so the routes go
            // (RFC 4724 §4.2, RFC 4271 §8.2.2), with and without the N-bit.
            (
                "AdminShutdown, GR without N-bit",
                Some(gr_negotiated(false)),
                None,
                crate::fsm::SessionDownReason::AdminShutdown,
                false,
            ),
            (
                "AdminShutdown, GR with N-bit",
                Some(gr_negotiated(true)),
                None,
                crate::fsm::SessionDownReason::AdminShutdown,
                false,
            ),
        ];
        // QA: the peer's paths in its Adj-RIB-In, stale ones included.
        let adj_in_paths = |tables: &TableHandle| -> usize {
            tables
                .collect_paths(
                    table::TableQuery::AdjIn(GR_PEER.parse().unwrap()),
                    Family::IPV4,
                    vec![],
                    true,
                )
                .iter()
                .map(|d| d.paths.len())
                .sum()
        };
        for (label, gr, ll, reason, admin_down) in cases {
            let tables = make_tables();
            let context = make_context();
            let mut s1 = gr_prefix_session(&tables, &context, 2);
            s1.negotiated_gr = gr;
            s1.negotiated_llgr = ll;
            assert!(!gr_announce(&mut s1, "198.51.100.0/24").await);
            assert!(!gr_announce(&mut s1, "198.51.100.1/32").await);
            gr_teardown(&mut s1, &tables, &context, reason, admin_down).await;
            assert_eq!(gr_rib_stats(&tables), (0, 0), "{label}: routes kept");
            // No path left in the peer's Adj-RIB-In, stale or not (read
            // from the RIB itself, not from route_stats).
            assert_eq!(adj_in_paths(&tables), 0, "{label}: paths left");
            let ctx = context.lock().unwrap();
            assert!(!ctx.gr_state.is_peer_restarting(), "{label}");
            assert!(ctx.llgr_family_timers.is_empty(), "{label}");
        }

        // GR applies (I/O error): the routes are kept as stale.
        let tables = make_tables();
        let context = make_context();
        let mut s1 = gr_prefix_session(&tables, &context, 2);
        s1.negotiated_gr = Some(gr_negotiated(false));
        assert!(!gr_announce(&mut s1, "198.51.100.0/24").await);
        gr_teardown(
            &mut s1,
            &tables,
            &context,
            crate::fsm::SessionDownReason::IoError,
            false,
        )
        .await;
        assert_eq!(gr_rib_stats(&tables), (1, 1));
        assert_eq!(adj_in_paths(&tables), 1, "stale path visible");
        assert!(context.lock().unwrap().gr_state.is_peer_restarting());
    }

    #[tokio::test]
    async fn llgr_reconnect_partial_gr_drops_other_families_and_seeds_exact() {
        // RFC 4724 §4.2 / RFC 9494 §4.2: IPv4 and IPv6 are LLGR stale; the
        // peer reconnects with GR for IPv6 only. IPv4 gets no End-of-RIB and
        // its LLGR timer is stopped, so its stale routes go at establishment,
        // before the seed: the IPv4 counter starts at 0, IPv6 at its stale
        // count, and EoR frees IPv6.
        let global = make_global();
        let tables = make_tables();
        let context = make_context();
        let addr: IpAddr = GR_PEER.parse().unwrap();
        let add_ipv6 = |s: &mut PeerSession| {
            let v4 = s.source[&Family::IPV4].clone();
            s.source.insert(Family::IPV6, v4);
            s.prefix_counters.insert(
                Family::IPV6,
                (2, Arc::new(std::sync::atomic::AtomicU64::new(0))),
            );
        };
        let v6_counter =
            |s: &PeerSession| s.prefix_counters[&Family::IPV6].1.load(Ordering::Relaxed);
        let v6_received = |tables: &TableHandle| {
            tables
                .collect_peer_stats(&[addr])
                .get(&addr)
                .and_then(|m| m.get(&Family::IPV6))
                .map(|s| s.received)
                .unwrap_or_default()
        };
        let announce_v6 = |prefix: &str| packet::bgp::ReachNlri {
            family: Family::IPV6,
            entries: vec![packet::PathNlri {
                path_id: 0,
                nlri: prefix.parse().unwrap(),
            }],
            nexthop: None,
        };

        let mut s1 = gr_prefix_session(&tables, &context, 2);
        add_ipv6(&mut s1);
        s1.negotiated_llgr = Some(NegotiatedLlgr {
            families: vec![
                (Family::IPV4, Duration::from_secs(3600)),
                (Family::IPV6, Duration::from_secs(3600)),
            ],
        });
        assert!(!gr_announce(&mut s1, "198.51.100.0/24").await);
        assert!(!gr_announce(&mut s1, "198.51.100.1/32").await);
        assert!(
            s1.rx_update(Some(announce_v6("2001:db8::/48")), None, origin_only(), 0)
                .await
                .is_none()
        );
        gr_teardown(
            &mut s1,
            &tables,
            &context,
            crate::fsm::SessionDownReason::IoError,
            false,
        )
        .await;
        assert_eq!(gr_rib_stats(&tables), (2, 2), "LLGR stale kept");
        assert_eq!(v6_received(&tables), 1);

        let mut s2 = gr_prefix_session(&tables, &context, 2);
        add_ipv6(&mut s2);
        let ipv6_gr = NegotiatedGr {
            families: vec![Family::IPV6],
            restart_time: Duration::from_secs(90),
            notification_enabled: false,
        };
        // RFC 9494 §4.2: the F bit is set for both; IPv4 lacks GR.
        s2.peer_llgr_families = vec![(Family::IPV4, true), (Family::IPV6, true)];
        gr_establish_with(&mut s2, &global, Some(ipv6_gr)).await;
        // RFC 9494 §4.2: IPv6's LLST runs on until its End-of-RIB; IPv4's
        // stopped with its routes.
        assert_eq!(
            context
                .lock()
                .unwrap()
                .llgr_family_timers
                .keys()
                .copied()
                .collect::<Vec<_>>(),
            vec![Family::IPV6]
        );
        assert_eq!(gr_rib_stats(&tables), (0, 0), "IPv4 LLGR stale leaked");
        assert_eq!(gr_counter(&s2), 0, "IPv4 seed");
        assert_eq!(v6_counter(&s2), 1, "IPv6 seed");
        assert!(!gr_announce(&mut s2, "203.0.113.0/24").await);
        assert!(!gr_announce(&mut s2, "203.0.113.1/32").await);
        assert!(gr_announce(&mut s2, "203.0.113.2/32").await, "IPv4 limit 2");

        s2.process_effects(
            vec![GlobalEffect::GrEorReceived {
                family: Family::IPV6,
            }],
            &global,
        )
        .await;
        assert_eq!(v6_counter(&s2), 0, "IPv6 LLGR stale removal at EoR");
        assert_eq!(v6_received(&tables), 0);
        assert!(!context.lock().unwrap().gr_state.is_peer_restarting());
        assert!(context.lock().unwrap().llgr_family_timers.is_empty());
    }

    #[tokio::test]
    async fn llgr_reconnect_eor_frees_prefix_counter() {
        // RFC 9494 §4.2: after a reconnect in the LLGR stale period, EoR
        // removes the LLGR stale paths; the counter follows.
        let global = make_global();
        let tables = make_tables();
        let context = make_context();
        let mut s1 = gr_prefix_session(&tables, &context, 2);
        assert!(!gr_announce(&mut s1, "198.51.100.0/24").await);
        assert!(!gr_announce(&mut s1, "198.51.100.1/32").await);
        gr_session_drop(&tables, &context, true);

        let mut s2 = gr_prefix_session(&tables, &context, 2);
        // RFC 9494 §4.2: F set, so the LLGR stale paths wait for EoR.
        s2.peer_llgr_families = vec![(Family::IPV4, true)];
        gr_establish(&mut s2, &global).await;
        assert!(!gr_announce(&mut s2, "198.51.100.0/24").await, "re-send");
        assert!(!gr_withdraw(&mut s2, "198.51.100.0/24").await);
        assert_eq!(gr_counter(&s2), 1);
        gr_eor(&mut s2, &global).await;
        assert_eq!(gr_counter(&s2), 0, "LLGR stale removal at EoR not counted");
        assert_eq!(gr_rib_prefixes(&tables), 0);
        assert!(!gr_announce(&mut s2, "203.0.113.0/24").await);
        assert!(!gr_announce(&mut s2, "203.0.113.1/32").await);
        assert!(gr_announce(&mut s2, "203.0.113.2/32").await);
        assert_eq!(gr_rib_prefixes(&tables), 2);
    }

    // ---- a connection that ends before Established (RFC-010 / SEC-006) ----
    // ---- an Established session that ends without GR (RFC-011 / SEC-008) ----

    /// Restart Time short enough for the real restart timer task to fire
    /// within a test.
    const GR_SHORT_RESTART: Duration = Duration::from_millis(100);

    /// A connection of `GR_PEER` that ends before Established, torn down as
    /// `PeerSession::run` does: `finish_session`, then `apply_disconnect`.
    /// `apply_outputs` never saw `SessionEstablished`, so the session has no
    /// Source, no negotiated GR / LLGR and `established` is false; which
    /// FSM state it died in (OpenSent, OpenConfirm) changes none of that.
    async fn gr_fail_before_established(
        tables: &TableHandle,
        context: &Arc<std::sync::Mutex<PeerContext>>,
        role: crate::fsm::Role,
        reason: crate::fsm::SessionDownReason,
    ) {
        let addr: IpAddr = GR_PEER.parse().unwrap();
        let mut session = PeerSession::new_for_test(addr, context.clone(), tables.clone());
        session.role = role;
        let info = session.finish_session(Some(reason), false);
        assert!(!info.established);
        apply_disconnect(context, addr, tables, info).await;
    }

    /// Polls `cond` for up to 3 s, yielding so that timer tasks run.
    async fn gr_wait_until(mut cond: impl FnMut() -> bool) -> bool {
        for _ in 0..300 {
            if cond() {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        cond()
    }

    /// The peer's IPv4 paths in its Adj-RIB-In, stale ones included.
    fn gr_adj_in_paths(tables: &TableHandle) -> usize {
        tables
            .collect_paths(
                table::TableQuery::AdjIn(GR_PEER.parse().unwrap()),
                Family::IPV4,
                vec![],
                true,
            )
            .iter()
            .map(|d| d.paths.len())
            .sum()
    }

    /// Connections that end before Established, with the reason each ends
    /// with.
    fn gr_pre_established_failures() -> Vec<(
        &'static str,
        crate::fsm::Role,
        crate::fsm::SessionDownReason,
    )> {
        use crate::fsm::{Role, SessionDownReason as R};
        use rustybgp_packet::Notification as N;
        vec![
            (
                "hold timer in OpenSent / OpenConfirm",
                Role::Active,
                R::HoldTimerExpired,
            ),
            (
                "OPEN error sent (bad peer AS)",
                Role::Passive,
                R::LocalNotification(bgp::Message::Notification(N::OpenBadPeerAs)),
            ),
            (
                "Cease 6/5 received",
                Role::Active,
                R::RemoteNotification(bgp::Message::Notification(N::CeaseConnectionRejected)),
            ),
            (
                "Cease 6/2 received",
                Role::Active,
                R::RemoteNotification(bgp::Message::Notification(N::CeaseAdminShutdown)),
            ),
            (
                "collision loser (Cease 6/7 sent)",
                Role::Passive,
                R::AdminShutdown,
            ),
            ("TCP reset in OpenSent", Role::Active, R::IoError),
        ]
    }

    #[tokio::test]
    async fn gr_restart_timer_survives_connection_failed_before_established() {
        // RFC 4724 §4.2 (also RFC 8538 §4.1): the stale routes MUST be
        // deleted if the session is not re-established within the Restart
        // Time. A connection of the restarting peer that fails before
        // Established is no re-establishment: the restart timer keeps
        // running and still removes the stale paths.
        for (label, role, reason) in gr_pre_established_failures() {
            let tables = make_tables();
            let context = make_context();
            let mut s1 = gr_prefix_session(&tables, &context, 2);
            s1.negotiated_gr = Some(NegotiatedGr {
                restart_time: GR_SHORT_RESTART,
                ..gr_negotiated(false)
            });
            assert!(!gr_announce(&mut s1, "198.51.100.0/24").await);
            assert!(!gr_announce(&mut s1, "198.51.100.1/32").await);
            gr_teardown(
                &mut s1,
                &tables,
                &context,
                crate::fsm::SessionDownReason::IoError,
                false,
            )
            .await;
            assert_eq!(gr_rib_stats(&tables), (2, 2), "{label}: GR drop");

            // The peer comes back, but this connection dies before
            // Established. Nothing yields in between, so the timer task
            // has not run yet.
            gr_fail_before_established(&tables, &context, role, reason).await;
            {
                let ctx = context.lock().unwrap();
                assert!(
                    ctx.gr_restart_timer.is_some(),
                    "{label}: restart timer cancelled"
                );
                assert!(ctx.gr_state.is_peer_restarting(), "{label}");
            }
            assert_eq!(gr_rib_stats(&tables), (2, 2), "{label}: stale kept");

            // ... and the peer stays down: the Restart Time runs out.
            let gone = gr_wait_until(|| gr_rib_stats(&tables) == (0, 0)).await;
            assert!(
                gone,
                "{label}: stale paths kept past the Restart Time: {:?}",
                gr_rib_stats(&tables)
            );
            assert_eq!(gr_adj_in_paths(&tables), 0, "{label}: paths left");
            let ctx = context.lock().unwrap();
            assert!(!ctx.gr_state.is_peer_restarting(), "{label}");
        }
    }

    #[tokio::test]
    async fn llgr_survives_connection_failed_before_established() {
        // RFC 9494 §4.2: when the restart timer expires the LLGR stale
        // period starts; a connection that failed before Established in
        // between must not prevent that, nor cancel running LLGR timers.
        let llgr = || NegotiatedLlgr {
            families: vec![(Family::IPV4, Duration::from_secs(3600))],
        };
        // GR + LLGR: the restart timer still fires and hands over to LLGR.
        for (label, role, reason) in gr_pre_established_failures() {
            let tables = make_tables();
            let context = make_context();
            let mut s1 = gr_prefix_session(&tables, &context, 2);
            s1.negotiated_gr = Some(NegotiatedGr {
                restart_time: GR_SHORT_RESTART,
                ..gr_negotiated(false)
            });
            s1.negotiated_llgr = Some(llgr());
            assert!(!gr_announce(&mut s1, "198.51.100.0/24").await);
            gr_teardown(
                &mut s1,
                &tables,
                &context,
                crate::fsm::SessionDownReason::IoError,
                false,
            )
            .await;
            gr_fail_before_established(&tables, &context, role, reason).await;
            let llgr_started =
                gr_wait_until(|| !context.lock().unwrap().llgr_family_timers.is_empty()).await;
            assert!(llgr_started, "{label}: LLGR never started");
            assert_eq!(gr_rib_stats(&tables), (1, 1), "{label}: LLGR stale kept");
            assert!(context.lock().unwrap().gr_state.is_peer_restarting());
        }

        // LLGR only: the stale period is already running; its timers stay.
        for (label, role, reason) in gr_pre_established_failures() {
            let tables = make_tables();
            let context = make_context();
            let mut s1 = gr_prefix_session(&tables, &context, 2);
            s1.negotiated_llgr = Some(llgr());
            assert!(!gr_announce(&mut s1, "198.51.100.0/24").await);
            gr_teardown(
                &mut s1,
                &tables,
                &context,
                crate::fsm::SessionDownReason::IoError,
                false,
            )
            .await;
            assert!(!context.lock().unwrap().llgr_family_timers.is_empty());
            gr_fail_before_established(&tables, &context, role, reason).await;
            let ctx = context.lock().unwrap();
            assert!(
                !ctx.llgr_family_timers.is_empty(),
                "{label}: LLGR timers cancelled"
            );
            assert!(ctx.gr_state.is_peer_restarting(), "{label}");
            drop(ctx);
            assert_eq!(gr_rib_stats(&tables), (1, 1), "{label}");
        }
    }

    #[tokio::test]
    async fn connection_failed_before_established_keeps_live_session_state() {
        // RFC 4271 §6.8: a new connection that collides with an Established
        // session loses and is closed before Established (or it fails on
        // its own). Its teardown must not reset the live session's state:
        //  - RTC (RFC 4684 §6): the RT filter, or the VPN export held back
        //    until the RTC End-of-RIB, and its EoR timer;
        //  - GR (RFC 4724 §4.2): the live session still waits for EoR.
        for rtc_eor_seen in [false, true] {
            let global = make_global();
            let tables = make_tables();
            let context = make_context();
            let mut s1 = gr_prefix_session(&tables, &context, 2);
            s1.negotiated_gr = Some(gr_negotiated(false));
            assert!(!gr_announce(&mut s1, "198.51.100.0/24").await);
            gr_teardown(
                &mut s1,
                &tables,
                &context,
                crate::fsm::SessionDownReason::IoError,
                false,
            )
            .await;

            // The live session: Established with GR and RTC.
            let mut live = gr_prefix_session(&tables, &context, 2);
            live.role = crate::fsm::Role::Active;
            gr_establish_with(&mut live, &global, Some(gr_negotiated(false))).await;
            // The receiver of the live session's RTC EoR timer, which is
            // armed until the RTC End-of-RIB arrives.
            let mut rtc_timer_rx = {
                let mut ctx = context.lock().unwrap();
                ctx.rtc_state
                    .process(crate::rtc::RtcInput::SessionEstablished {
                        negotiated_families: vec![Family::RTC, Family::IPV4_VPN],
                    });
                if rtc_eor_seen {
                    ctx.rtc_state.process(crate::rtc::RtcInput::EorReceived);
                    None
                } else {
                    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
                    ctx.rtc_eor_timer = Some(tx);
                    Some(rx)
                }
            };

            gr_fail_before_established(
                &tables,
                &context,
                crate::fsm::Role::Passive,
                crate::fsm::SessionDownReason::AdminShutdown,
            )
            .await;

            let label = if rtc_eor_seen {
                "RTC active"
            } else {
                "RTC awaiting EoR"
            };
            let ctx = context.lock().unwrap();
            if rtc_eor_seen {
                assert!(ctx.rtc_state.is_active(), "{label}: RT filter reset");
            } else {
                assert!(ctx.rtc_state.is_awaiting_eor(), "{label}: reset");
                assert!(ctx.rtc_eor_timer.is_some(), "{label}: EoR timer cancelled");
                if let Some(rx) = rtc_timer_rx.as_mut() {
                    assert!(
                        matches!(
                            rx.try_recv(),
                            Err(tokio::sync::oneshot::error::TryRecvError::Empty)
                        ),
                        "{label}: EoR timer cancelled"
                    );
                }
            }
            assert!(ctx.gr_state.is_peer_restarting(), "{label}: GR reset");
            drop(ctx);
            assert_eq!(gr_rib_stats(&tables), (1, 1), "{label}: stale dropped");
        }
    }

    #[tokio::test]
    async fn established_session_ended_without_gr_resets_gr_state() {
        // RFC-011: GR drop -> reconnect -> our max-prefix Cease (a Hard
        // Reset under the N-bit) before End-of-RIB. GR does not apply to
        // this end (RFC 8538 §3.2, RFC 4724 §4.2), so the peer is no longer
        // restarting: GrState is Idle (gRPC `peer_restarting` reads
        // `is_peer_restarting`), no GR / LLGR timer and no stale path is
        // left.
        for n_bit in [false, true] {
            let global = make_global();
            let tables = make_tables();
            let context = make_context();
            let mut s1 = gr_prefix_session(&tables, &context, 2);
            s1.negotiated_gr = Some(gr_negotiated(n_bit));
            s1.negotiated_llgr = Some(NegotiatedLlgr {
                families: vec![(Family::IPV4, Duration::from_secs(3600))],
            });
            assert!(!gr_announce(&mut s1, "198.51.100.0/24").await);
            assert!(!gr_announce(&mut s1, "198.51.100.1/32").await);
            gr_teardown(
                &mut s1,
                &tables,
                &context,
                crate::fsm::SessionDownReason::IoError,
                false,
            )
            .await;
            assert!(context.lock().unwrap().gr_state.is_peer_restarting());

            let mut s2 = gr_prefix_session(&tables, &context, 2);
            s2.negotiated_gr = Some(gr_negotiated(n_bit));
            gr_establish_with(&mut s2, &global, Some(gr_negotiated(n_bit))).await;
            assert!(!gr_announce(&mut s2, "198.51.100.0/24").await, "re-send");
            assert!(gr_announce(&mut s2, "203.0.113.0/24").await, "over limit");
            let reason =
                crate::fsm::SessionDownReason::LocalNotification(s2.max_prefix_cease(Family::IPV4));
            gr_teardown(&mut s2, &tables, &context, reason, false).await;

            let ctx = context.lock().unwrap();
            assert!(
                !ctx.gr_state.is_peer_restarting(),
                "N={n_bit}: peer_restarting still true"
            );
            assert!(ctx.gr_restart_timer.is_none(), "N={n_bit}: GR timer");
            assert!(ctx.llgr_family_timers.is_empty(), "N={n_bit}: LLGR timers");
            drop(ctx);
            assert_eq!(gr_rib_stats(&tables), (0, 0), "N={n_bit}");
            assert_eq!(gr_adj_in_paths(&tables), 0, "N={n_bit}: paths left");
        }
    }

    #[tokio::test]
    async fn established_session_ended_without_gr_drops_stale_it_did_not_carry() {
        // The GR state still tracks IPv6 stale paths, but the ending
        // session holds no IPv6 Source, so `finish_session` does not drop
        // IPv6. Going Idle without removing them would leave them with no
        // state or timer at all; they are removed, and the session's IPv6
        // counter follows (RFC 4486 §4).
        let global = make_global();
        let tables = make_tables();
        let context = make_context();
        let addr: IpAddr = GR_PEER.parse().unwrap();
        let v6_counter =
            |s: &PeerSession| s.prefix_counters[&Family::IPV6].1.load(Ordering::Relaxed);
        let v6_received = |tables: &TableHandle| {
            tables
                .collect_peer_stats(&[addr])
                .get(&addr)
                .and_then(|m| m.get(&Family::IPV6))
                .map(|s| s.received)
                .unwrap_or_default()
        };
        let both_gr = || NegotiatedGr {
            families: vec![Family::IPV4, Family::IPV6],
            ..gr_negotiated(false)
        };

        let mut s1 = gr_prefix_session(&tables, &context, 2);
        let v4 = s1.source[&Family::IPV4].clone();
        s1.source.insert(Family::IPV6, v4);
        s1.negotiated_gr = Some(both_gr());
        assert!(!gr_announce(&mut s1, "198.51.100.0/24").await);
        let reach_v6 = packet::bgp::ReachNlri {
            family: Family::IPV6,
            entries: vec![packet::PathNlri {
                path_id: 0,
                nlri: "2001:db8::/48".parse().unwrap(),
            }],
            nexthop: None,
        };
        assert!(
            s1.rx_update(Some(reach_v6), None, origin_only(), 0)
                .await
                .is_none()
        );
        gr_teardown(
            &mut s1,
            &tables,
            &context,
            crate::fsm::SessionDownReason::IoError,
            false,
        )
        .await;
        assert_eq!(v6_received(&tables), 1, "IPv6 stale");

        // IPv4 Source only; an IPv6 prefix limit is configured.
        let mut s2 = gr_prefix_session(&tables, &context, 2);
        s2.prefix_counters.insert(
            Family::IPV6,
            (2, Arc::new(std::sync::atomic::AtomicU64::new(0))),
        );
        gr_establish_with(&mut s2, &global, Some(both_gr())).await;
        assert_eq!(v6_counter(&s2), 1, "IPv6 seed");
        gr_teardown(
            &mut s2,
            &tables,
            &context,
            crate::fsm::SessionDownReason::HoldTimerExpired,
            false,
        )
        .await;

        assert!(!context.lock().unwrap().gr_state.is_peer_restarting());
        assert_eq!(v6_received(&tables), 0, "IPv6 stale left with no state");
        assert_eq!(v6_counter(&s2), 0, "IPv6 counter");
        assert_eq!(gr_rib_stats(&tables), (0, 0));

        // QA (RFC 4486 §4): the counters stay exact after the reset. The
        // next session finds nothing of the peer's in the RIB, so it is
        // seeded with 0 for both families and gets its full limit of 2 in
        // each, no more.
        let mut s3 = gr_prefix_session(&tables, &context, 2);
        let v4 = s3.source[&Family::IPV4].clone();
        s3.source.insert(Family::IPV6, v4);
        s3.prefix_counters.insert(
            Family::IPV6,
            (2, Arc::new(std::sync::atomic::AtomicU64::new(0))),
        );
        gr_establish_with(&mut s3, &global, Some(both_gr())).await;
        assert_eq!(gr_counter(&s3), 0, "IPv4 seed after the reset");
        assert_eq!(v6_counter(&s3), 0, "IPv6 seed after the reset");
        assert!(!context.lock().unwrap().gr_state.is_peer_restarting());
        let v6 = |prefix: &str| packet::bgp::ReachNlri {
            family: Family::IPV6,
            entries: vec![packet::PathNlri {
                path_id: 0,
                nlri: prefix.parse().unwrap(),
            }],
            nexthop: None,
        };
        assert!(
            s3.rx_update(Some(v6("2001:db8::/48")), None, origin_only(), 0)
                .await
                .is_none()
        );
        assert!(
            s3.rx_update(Some(v6("2001:db8:1::/48")), None, origin_only(), 0)
                .await
                .is_none()
        );
        assert!(
            s3.rx_update(Some(v6("2001:db8:2::/48")), None, origin_only(), 0)
                .await
                .is_some(),
            "IPv6 limit 2"
        );
        assert!(!gr_announce(&mut s3, "203.0.113.0/24").await);
        assert!(!gr_announce(&mut s3, "203.0.113.1/32").await);
        assert!(gr_announce(&mut s3, "203.0.113.2/32").await, "IPv4 limit 2");
        assert_eq!(gr_counter(&s3), 2);
        assert_eq!(v6_counter(&s3), 2);
        assert_eq!(gr_rib_stats(&tables), (2, 2));
        assert_eq!(v6_received(&tables), 2);
    }

    // ---- QA: RFC-010 / RFC-011 follow-ups ----

    #[tokio::test]
    async fn gr_recovers_after_connection_failed_before_established() {
        // QA, RFC 4724 §4.2: a connection that failed before Established
        // leaves the GR wait as it was, so a later successful reconnect
        // still recovers normally: its establishment stops the restart
        // timer (which then never removes the re-sent paths), the counter
        // is seeded from the stale paths, End-of-RIB removes the stale
        // path that was not re-sent, the limit holds, and the next GR drop
        // starts a new cycle.
        //
        // The Restart Time is 1 s. All cases are set up first, then one
        // wait past the Restart Time checks that no cancelled timer fired.
        const RESTART: Duration = Duration::from_secs(1);
        let gr = || NegotiatedGr {
            restart_time: RESTART,
            ..gr_negotiated(false)
        };
        let mut live = Vec::new();
        for (label, role, reason) in gr_pre_established_failures() {
            let global = make_global();
            let tables = make_tables();
            let context = make_context();
            let mut s1 = gr_prefix_session(&tables, &context, 2);
            s1.negotiated_gr = Some(gr());
            assert!(!gr_announce(&mut s1, "198.51.100.0/24").await);
            assert!(!gr_announce(&mut s1, "198.51.100.1/32").await);
            gr_teardown(
                &mut s1,
                &tables,
                &context,
                crate::fsm::SessionDownReason::IoError,
                false,
            )
            .await;
            gr_fail_before_established(&tables, &context, role, reason).await;
            assert_eq!(gr_rib_stats(&tables), (2, 2), "{label}: stale kept");

            let mut s2 = gr_prefix_session(&tables, &context, 2);
            s2.negotiated_gr = Some(gr());
            gr_establish_with(&mut s2, &global, Some(gr())).await;
            {
                let ctx = context.lock().unwrap();
                assert!(
                    ctx.gr_restart_timer.is_none(),
                    "{label}: restart timer not stopped at establishment"
                );
                assert!(ctx.gr_state.is_peer_restarting(), "{label}: EoR wait");
            }
            assert_eq!(gr_counter(&s2), 2, "{label}: seeded from stale");
            assert!(!gr_announce(&mut s2, "198.51.100.0/24").await, "re-send");
            gr_eor(&mut s2, &global).await;
            assert!(
                !context.lock().unwrap().gr_state.is_peer_restarting(),
                "{label}"
            );
            assert_eq!(gr_counter(&s2), 1, "{label}: stale removal at EoR");
            assert_eq!(gr_rib_stats(&tables), (1, 1), "{label}");
            assert_eq!(gr_adj_in_paths(&tables), 1, "{label}");
            assert!(!gr_announce(&mut s2, "203.0.113.0/24").await, "{label}");
            assert!(
                gr_announce(&mut s2, "203.0.113.1/32").await,
                "{label}: limit 2"
            );
            live.push((label, tables, context, s2));
        }

        // Past the Restart Time: the stopped timer did not fire.
        tokio::time::sleep(RESTART + Duration::from_millis(500)).await;
        for (label, tables, context, mut s2) in live {
            assert_eq!(gr_rib_stats(&tables), (2, 2), "{label}: paths removed");
            assert_eq!(gr_adj_in_paths(&tables), 2, "{label}");
            assert!(
                !context.lock().unwrap().gr_state.is_peer_restarting(),
                "{label}"
            );

            // The next GR drop starts a new cycle.
            gr_teardown(
                &mut s2,
                &tables,
                &context,
                crate::fsm::SessionDownReason::IoError,
                false,
            )
            .await;
            let ctx = context.lock().unwrap();
            assert!(ctx.gr_state.is_peer_restarting(), "{label}: new cycle");
            assert!(ctx.gr_restart_timer.is_some(), "{label}: timer armed");
            drop(ctx);
            assert_eq!(gr_rib_stats(&tables), (2, 2), "{label}: stale kept");
        }
    }

    #[tokio::test]
    async fn llgr_stale_period_survives_connection_failed_before_established() {
        // QA, RFC 9494 §4.2: a connection that fails before Established
        // while the LLGR stale period runs (entered from GR or directly)
        // neither cancels the LLGR timers nor resets the state; the LLGR
        // stale time then runs out and removes the paths.
        const LLGR_STALE: Duration = Duration::from_millis(300);
        let llgr = || NegotiatedLlgr {
            families: vec![(Family::IPV4, LLGR_STALE)],
        };
        for via_gr in [true, false] {
            for (label, role, reason) in gr_pre_established_failures() {
                let tables = make_tables();
                let context = make_context();
                let mut s1 = gr_prefix_session(&tables, &context, 2);
                if via_gr {
                    s1.negotiated_gr = Some(NegotiatedGr {
                        restart_time: GR_SHORT_RESTART,
                        ..gr_negotiated(false)
                    });
                }
                s1.negotiated_llgr = Some(llgr());
                assert!(!gr_announce(&mut s1, "198.51.100.0/24").await);
                gr_teardown(
                    &mut s1,
                    &tables,
                    &context,
                    crate::fsm::SessionDownReason::IoError,
                    false,
                )
                .await;
                let in_llgr =
                    gr_wait_until(|| !context.lock().unwrap().llgr_family_timers.is_empty()).await;
                assert!(in_llgr, "via_gr={via_gr} {label}: LLGR never started");

                gr_fail_before_established(&tables, &context, role, reason).await;
                {
                    let ctx = context.lock().unwrap();
                    assert!(
                        !ctx.llgr_family_timers.is_empty(),
                        "via_gr={via_gr} {label}: LLGR timers cancelled"
                    );
                    assert!(ctx.gr_state.is_peer_restarting(), "via_gr={via_gr} {label}");
                }
                assert_eq!(gr_rib_stats(&tables), (1, 1), "via_gr={via_gr} {label}");

                let gone = gr_wait_until(|| gr_rib_stats(&tables) == (0, 0)).await;
                assert!(
                    gone,
                    "via_gr={via_gr} {label}: LLGR stale kept past its stale time"
                );
                assert_eq!(gr_adj_in_paths(&tables), 0, "via_gr={via_gr} {label}");
                assert!(
                    !context.lock().unwrap().gr_state.is_peer_restarting(),
                    "via_gr={via_gr} {label}"
                );
            }
        }
    }

    #[tokio::test]
    async fn established_session_ended_without_gr_after_llgr_started_resets_gr_state() {
        // QA, RFC-011 with LLGR negotiated on both sessions: the restart
        // timer ran out and the paths are LLGR stale; the peer reconnects
        // (GR + LLGR), so the wait is PeerReconnected from LLGR; our
        // max-prefix Cease before End-of-RIB ends it without GR or LLGR
        // (RFC 8538 §3.2, RFC 9494 §4.2). GrState goes Idle, no timer and
        // no LLGR stale path is left, and the next session's counter is
        // exact (RFC 4486 §4).
        let llgr = || NegotiatedLlgr {
            families: vec![(Family::IPV4, Duration::from_secs(3600))],
        };
        for n_bit in [false, true] {
            let global = make_global();
            let tables = make_tables();
            let context = make_context();
            let mut s1 = gr_prefix_session(&tables, &context, 2);
            s1.negotiated_gr = Some(NegotiatedGr {
                restart_time: GR_SHORT_RESTART,
                ..gr_negotiated(n_bit)
            });
            s1.negotiated_llgr = Some(llgr());
            assert!(!gr_announce(&mut s1, "198.51.100.0/24").await);
            assert!(!gr_announce(&mut s1, "198.51.100.1/32").await);
            gr_teardown(
                &mut s1,
                &tables,
                &context,
                crate::fsm::SessionDownReason::IoError,
                false,
            )
            .await;
            let in_llgr =
                gr_wait_until(|| !context.lock().unwrap().llgr_family_timers.is_empty()).await;
            assert!(in_llgr, "N={n_bit}: LLGR never started");
            assert_eq!(gr_rib_stats(&tables), (2, 2), "N={n_bit}: LLGR stale");

            let mut s2 = gr_prefix_session(&tables, &context, 2);
            s2.negotiated_gr = Some(gr_negotiated(n_bit));
            s2.negotiated_llgr = Some(llgr());
            s2.peer_llgr_families = vec![(Family::IPV4, true)];
            gr_establish_with(&mut s2, &global, Some(gr_negotiated(n_bit))).await;
            {
                // RFC 9494 §4.2: the LLST runs on until End-of-RIB.
                let ctx = context.lock().unwrap();
                assert!(!ctx.llgr_family_timers.is_empty(), "N={n_bit}");
                assert!(ctx.gr_state.is_peer_restarting(), "N={n_bit}: EoR wait");
            }
            assert_eq!(gr_counter(&s2), 2, "N={n_bit}: seeded from LLGR stale");
            assert!(!gr_announce(&mut s2, "198.51.100.0/24").await, "re-send");
            assert!(gr_announce(&mut s2, "203.0.113.0/24").await, "over limit");
            let reason =
                crate::fsm::SessionDownReason::LocalNotification(s2.max_prefix_cease(Family::IPV4));
            gr_teardown(&mut s2, &tables, &context, reason, false).await;

            {
                let ctx = context.lock().unwrap();
                assert!(
                    !ctx.gr_state.is_peer_restarting(),
                    "N={n_bit}: peer_restarting still true"
                );
                assert!(ctx.gr_restart_timer.is_none(), "N={n_bit}: GR timer");
                assert!(ctx.llgr_family_timers.is_empty(), "N={n_bit}: LLGR timers");
            }
            assert_eq!(gr_rib_stats(&tables), (0, 0), "N={n_bit}");
            assert_eq!(gr_adj_in_paths(&tables), 0, "N={n_bit}: paths left");

            // The next session starts at 0 and gets exactly its limit.
            let mut s3 = gr_prefix_session(&tables, &context, 2);
            s3.negotiated_gr = Some(gr_negotiated(n_bit));
            gr_establish_with(&mut s3, &global, Some(gr_negotiated(n_bit))).await;
            assert_eq!(gr_counter(&s3), 0, "N={n_bit}: seed after the reset");
            assert!(!context.lock().unwrap().gr_state.is_peer_restarting());
            assert!(!gr_announce(&mut s3, "203.0.113.0/24").await, "N={n_bit}");
            assert!(!gr_announce(&mut s3, "203.0.113.1/32").await, "N={n_bit}");
            assert!(
                gr_announce(&mut s3, "203.0.113.2/32").await,
                "N={n_bit}: limit 2"
            );
            assert_eq!(gr_counter(&s3), 2, "N={n_bit}");
            assert_eq!(gr_rib_stats(&tables), (2, 2), "N={n_bit}");
        }
    }

    // ---- Selection Deferral and the helper side together (RFC-015, RFC-016) ----
    // ---- RTC reset at the end of GR / LLGR (RFC-018) ----

    /// A second GR peer of the Selection Deferral that never comes up, so
    /// the deferral stays active for the whole test.
    const GR_OTHER_PEER: &str = "192.0.2.3";

    /// Ends `session` as `PeerSession::run` does once `session_loop` has
    /// returned: `finish_session`, then `end_session` (`apply_disconnect`,
    /// the Selection Deferral update and the peer-level cleanup).
    async fn gr_end_session(
        session: &mut PeerSession,
        global: &GlobalHandle,
        reason: crate::fsm::SessionDownReason,
    ) {
        let info = session.finish_session(Some(reason), false);
        let (active_conn_tx, _active_conn_rx) = mpsc::unbounded_channel();
        session.end_session(info, global, active_conn_tx).await;
    }

    /// The RTC state of a session that negotiated RTC and a VPN family, as
    /// `apply_outputs` sets it at Established; with `eor_seen` the RTC
    /// End-of-RIB has arrived and the RT filter is active. Returns the
    /// receiver of the RTC EoR timer while that timer is armed.
    fn gr_rtc_established(
        context: &Arc<std::sync::Mutex<PeerContext>>,
        eor_seen: bool,
    ) -> Option<tokio::sync::oneshot::Receiver<()>> {
        let mut ctx = context.lock().unwrap();
        ctx.rtc_state
            .process(crate::rtc::RtcInput::SessionEstablished {
                negotiated_families: vec![Family::RTC, Family::IPV4_VPN],
            });
        if eor_seen {
            ctx.rtc_state.process(crate::rtc::RtcInput::EorReceived);
            assert!(ctx.rtc_state.is_active());
            None
        } else {
            assert!(ctx.rtc_state.is_awaiting_eor());
            let (tx, rx) = tokio::sync::oneshot::channel::<()>();
            ctx.rtc_eor_timer = Some(tx);
            Some(rx)
        }
    }

    #[tokio::test]
    async fn gr_helper_advances_while_selection_deferral_active() {
        // RFC-016 / SEC-009: the helper procedures (RFC 4724 §4.2) and the
        // Restarting Speaker's (§4.1) are independent. While our own
        // Selection Deferral runs, a peer that drops with GR and reconnects
        // has its restart timer stopped and its GrState moved on, so its
        // End-of-RIB removes the stale paths it did not re-send.
        let global = make_global();
        let tables = make_tables();
        let context = make_context();
        let addr: IpAddr = GR_PEER.parse().unwrap();
        global.write().await.selection_deferral = Some(make_selection_deferral(&[
            (addr, vec![Family::IPV4]),
            (GR_OTHER_PEER.parse().unwrap(), vec![Family::IPV4]),
        ]));

        let mut s1 = gr_prefix_session(&tables, &context, 2);
        s1.negotiated_gr = Some(gr_negotiated(false));
        assert!(!gr_announce(&mut s1, "198.51.100.0/24").await);
        assert!(!gr_announce(&mut s1, "198.51.100.1/32").await);
        gr_teardown(
            &mut s1,
            &tables,
            &context,
            crate::fsm::SessionDownReason::IoError,
            false,
        )
        .await;
        assert!(context.lock().unwrap().gr_state.is_peer_restarting());
        assert_eq!(gr_rib_stats(&tables), (2, 2), "GR drop");

        // The peer reconnects with GR, re-sends nothing and sends EoR.
        let mut s2 = gr_prefix_session(&tables, &context, 2);
        s2.negotiated_gr = Some(gr_negotiated(false));
        gr_establish_with(&mut s2, &global, Some(gr_negotiated(false))).await;
        assert!(context.lock().unwrap().gr_restart_timer.is_none());
        assert_eq!(gr_counter(&s2), 2, "seeded from the stale paths");
        gr_eor(&mut s2, &global).await;

        assert!(
            global.read().await.selection_deferral.is_some(),
            "the other peer is still pending"
        );
        {
            let ctx = context.lock().unwrap();
            assert!(
                !ctx.gr_state.is_peer_restarting(),
                "peer_restarting still true after EoR"
            );
            assert!(ctx.gr_restart_timer.is_none(), "restart timer");
        }
        assert_eq!(gr_rib_stats(&tables), (0, 0), "stale paths kept after EoR");
        assert_eq!(gr_adj_in_paths(&tables), 0);
        assert_eq!(gr_counter(&s2), 0, "stale removal at EoR not counted");
    }

    #[tokio::test]
    async fn selection_deferral_keeps_peer_pending_unless_established_session_ended() {
        // RFC-015 / SEC-010, RFC 4724 §4.1: the Restarting Speaker defers
        // route selection until End-of-RIB from every peer (or the
        // Selection_Deferral_Timer). A connection that ends before
        // Established, or an Established session that ends while another
        // session of the peer remains, does not take the peer out of that
        // wait. Only the end of the peer's last session after Established
        // does.
        use crate::fsm::{Role, SessionDownReason as R};
        let addr: IpAddr = GR_PEER.parse().unwrap();
        async fn setup(
            addr: IpAddr,
        ) -> (
            GlobalHandle,
            TableHandle,
            Arc<std::sync::Mutex<PeerContext>>,
        ) {
            let global = make_global();
            global.write().await.selection_deferral =
                Some(make_selection_deferral(&[(addr, vec![Family::IPV4])]));
            (global, make_tables(), make_context())
        }
        async fn pending(global: &GlobalHandle) -> bool {
            global.read().await.selection_deferral.is_some()
        }
        /// Holds the FSM slot of a session of `role` in the peer's arbiter.
        fn hold_slot(context: &Arc<std::sync::Mutex<PeerContext>>, role: Role) {
            let ctx = context.lock().unwrap();
            let mut arb = ctx.conn_arbiter.lock().unwrap();
            let (tx, _) = tokio::sync::oneshot::channel::<CloseReason>();
            match role {
                Role::Active => arb.active_close_tx = Some(tx),
                Role::Passive => arb.passive_close_tx = Some(tx),
            }
        }
        let other = |role: Role| match role {
            Role::Active => Role::Passive,
            Role::Passive => Role::Active,
        };

        // 1. Collision loser (or any connection that fails before
        //    Established) while A is Established, its slot held and its
        //    End-of-RIB still due.
        for (label, role, reason) in gr_pre_established_failures() {
            let (global, tables, context) = setup(addr).await;
            let mut live = gr_prefix_session(&tables, &context, 2);
            live.role = other(role);
            let mut loser = PeerSession::new_for_test(addr, context.clone(), tables.clone());
            loser.role = role;
            // `new_for_test` installs a fresh arbiter: hold the live
            // session's slot in the one now in use.
            hold_slot(&context, live.role);
            gr_establish_with(&mut live, &global, Some(gr_negotiated(false))).await;
            assert!(pending(&global).await, "{label}");

            gr_end_session(&mut loser, &global, reason).await;
            assert!(
                pending(&global).await,
                "{label}: deferral ended by a connection that never established"
            );

            // A's End-of-RIB is what ends the deferral.
            gr_eor(&mut live, &global).await;
            assert!(!pending(&global).await, "{label}: EoR did not end it");
        }

        // 2. An early attempt of A fails before Established, with no other
        //    session; A then establishes and its End-of-RIB is awaited.
        {
            let (global, tables, context) = setup(addr).await;
            let mut early = PeerSession::new_for_test(addr, context.clone(), tables.clone());
            early.role = Role::Active;
            gr_end_session(&mut early, &global, R::HoldTimerExpired).await;
            assert!(
                pending(&global).await,
                "early failure took the peer out of the deferral"
            );
            let mut s = gr_prefix_session(&tables, &context, 2);
            gr_establish_with(&mut s, &global, Some(gr_negotiated(false))).await;
            assert!(pending(&global).await, "EoR not awaited");
            gr_eor(&mut s, &global).await;
            assert!(!pending(&global).await);
        }

        // 3. The peer's Established session ends, but its other-role
        //    connection is still up: the peer stays pending.
        {
            let (global, tables, context) = setup(addr).await;
            let mut s = gr_prefix_session(&tables, &context, 2);
            s.role = Role::Passive;
            gr_establish_with(&mut s, &global, Some(gr_negotiated(false))).await;
            hold_slot(&context, Role::Active);
            gr_end_session(&mut s, &global, R::HoldTimerExpired).await;
            assert!(pending(&global).await, "another session remains");
        }

        // 4. Unchanged: the peer's last session ends after Established, so
        //    the peer is withdrawn and the deferral (it was the only peer)
        //    ends.
        {
            let (global, tables, context) = setup(addr).await;
            let mut s = gr_prefix_session(&tables, &context, 2);
            gr_establish_with(&mut s, &global, Some(gr_negotiated(false))).await;
            assert!(pending(&global).await);
            gr_end_session(&mut s, &global, R::HoldTimerExpired).await;
            assert!(!pending(&global).await, "last session ended: withdrawn");
        }
    }

    /// Polls until our Selection Deferral has ended, for at most 3 s.
    async fn selection_deferral_wait_end(global: &GlobalHandle) -> bool {
        for _ in 0..300 {
            if global.read().await.selection_deferral.is_none() {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        global.read().await.selection_deferral.is_none()
    }

    /// RFC-024: a route of another peer arrives while IPv4 is deferred.
    /// Returns the event channel of a listening peer, which has seen
    /// nothing of it yet.
    fn deferral_probe(tables: &TableHandle) -> mpsc::UnboundedReceiver<ToPeerEvent> {
        let mut rx =
            tables.register_peer("192.0.2.60".parse().unwrap(), FnvHashSet::default(), |_| {});
        let source = Arc::new(table::Source::new(
            "192.0.2.50".parse().unwrap(),
            "192.0.2.1".parse().unwrap(),
            65003,
            65001,
            Ipv4Addr::new(192, 0, 2, 50),
            PeerRole::Ebgp,
        ));
        gr_insert(tables, &source, "203.0.113.0/24");
        assert_eq!(tables.deferring_shards(Family::IPV4), tables.shards.len());
        assert!(rx.try_recv().is_err(), "deferred route exported early");
        rx
    }

    /// RFC-024, RFC 4724 §4.1: the deferral is over in the tables, not only
    /// in `Global`: no shard defers IPv4 any more, and the route that
    /// arrived during the deferral went out with a best path.
    fn assert_deferral_ended_in_tables(
        tables: &TableHandle,
        rx: &mut mpsc::UnboundedReceiver<ToPeerEvent>,
    ) {
        assert_eq!(
            tables.deferring_shards(Family::IPV4),
            0,
            "a table shard still defers IPv4"
        );
        let mut exported = false;
        while let Ok(ev) = rx.try_recv() {
            if let ToPeerEvent::NlriChange(c) = ev {
                exported |= c.net.to_string() == "203.0.113.0/24" && c.new_best().is_some();
            }
        }
        assert!(exported, "deferred route never exported");
    }

    #[tokio::test(start_paused = true)]
    async fn selection_deferral_timer_bounds_gr_peer_that_never_establishes() {
        // RFC-021, RFC 4724 §4.1: the deferral MUST be bounded by the
        // Selection_Deferral_Timer. A configured GR peer whose connections
        // all fail before Established stays pending (RFC-015), so the timer
        // has to run from the deferral's creation, not from the first
        // establishment, or nothing ever ends the deferral.
        let global = make_global();
        let tables = make_tables();
        let context = make_context();
        let addr: IpAddr = GR_PEER.parse().unwrap();
        let bound = Duration::from_millis(300);
        let created = tokio::time::Instant::now();
        start_selection_deferral(
            &global,
            &tables,
            [(addr, vec![Family::IPV4])].into_iter().collect(),
            Some(bound),
        )
        .await;
        assert!(
            global.read().await.selection_deferral_timer.is_some(),
            "Selection_Deferral_Timer not armed at creation"
        );
        let mut probe = deferral_probe(&tables);

        for (label, role, reason) in gr_pre_established_failures() {
            let mut s = PeerSession::new_for_test(addr, context.clone(), tables.clone());
            s.role = role;
            gr_end_session(&mut s, &global, reason).await;
            assert!(
                global.read().await.selection_deferral.is_some(),
                "{label}: deferral ended by a connection that never established"
            );
        }

        assert!(
            selection_deferral_wait_end(&global).await,
            "deferral never ended: no Selection_Deferral_Timer"
        );
        assert!(created.elapsed() >= bound, "ended before the bound");
        assert!(global.read().await.selection_deferral_timer.is_none());
        assert_deferral_ended_in_tables(&tables, &mut probe);
    }

    #[tokio::test(start_paused = true)]
    async fn selection_deferral_bound_measured_from_creation() {
        // RFC-021: the bound is the configured value from the deferral's
        // creation. The first GR peer to establish does not start a second
        // timer and does not move the bound.
        let global = make_global();
        let tables = make_tables();
        let context = make_context();
        let addr: IpAddr = GR_PEER.parse().unwrap();
        let bound = Duration::from_millis(1000);
        let created = tokio::time::Instant::now();
        start_selection_deferral(
            &global,
            &tables,
            [(addr, vec![Family::IPV4])].into_iter().collect(),
            Some(bound),
        )
        .await;
        let timer_id = global
            .read()
            .await
            .selection_deferral_timer
            .as_ref()
            .map(|h| h.id());
        assert!(
            timer_id.is_some(),
            "Selection_Deferral_Timer not armed at creation"
        );
        let mut probe = deferral_probe(&tables);

        // Half-way through, the peer establishes with GR; its End-of-RIB is
        // awaited, and never comes.
        tokio::time::sleep(bound / 2).await;
        let mut s = gr_prefix_session(&tables, &context, 2);
        gr_establish_with(&mut s, &global, Some(gr_negotiated(false))).await;
        assert!(global.read().await.selection_deferral.is_some());
        assert_eq!(
            global
                .read()
                .await
                .selection_deferral_timer
                .as_ref()
                .map(|h| h.id()),
            timer_id,
            "first establishment started another timer"
        );

        assert!(
            selection_deferral_wait_end(&global).await,
            "deferral never ended"
        );
        let elapsed = created.elapsed();
        assert!(elapsed >= bound, "ended before the bound: {elapsed:?}");
        // Measured from the establishment it would end at 1.5 x bound.
        assert!(
            elapsed < bound + bound * 2 / 5,
            "bound moved: ended {elapsed:?} after creation"
        );
        assert_deferral_ended_in_tables(&tables, &mut probe);
    }

    #[tokio::test]
    async fn selection_deferral_withdrawal_owed_by_last_session_end() {
        // SEC-014, RFC 4724 §4.1: the peer's Established session ends while
        // a connection that never established holds the other role. That
        // end owes the peer's withdrawal from the deferral; when the other
        // connection then fails, no session is left, and the withdrawal is
        // sent once.
        use crate::fsm::{Role, SessionDownReason as R};
        let addr: IpAddr = GR_PEER.parse().unwrap();
        fn hold_slot(context: &Arc<std::sync::Mutex<PeerContext>>, role: Role) {
            let ctx = context.lock().unwrap();
            let mut arb = ctx.conn_arbiter.lock().unwrap();
            let (tx, _) = tokio::sync::oneshot::channel::<CloseReason>();
            match role {
                Role::Active => arb.active_close_tx = Some(tx),
                Role::Passive => arb.passive_close_tx = Some(tx),
            }
        }
        fn owed(context: &Arc<std::sync::Mutex<PeerContext>>) -> bool {
            context.lock().unwrap().deferral_withdraw_pending
        }
        let other = |role: Role| match role {
            Role::Active => Role::Passive,
            Role::Passive => Role::Active,
        };

        for (label, role, reason) in gr_pre_established_failures() {
            let global = make_global();
            let tables = make_tables();
            let context = make_context();
            global.write().await.selection_deferral =
                Some(make_selection_deferral(&[(addr, vec![Family::IPV4])]));
            let mut live = gr_prefix_session(&tables, &context, 2);
            live.role = other(role);
            let mut late = PeerSession::new_for_test(addr, context.clone(), tables.clone());
            late.role = role;
            // `new_for_test` installs a fresh arbiter: hold both slots in
            // the one now in use. Both sessions of a peer run on that one
            // (`accept_connection`), and a session clears its slot on its
            // own arbiter (SEC-C11), so `live` is moved onto it.
            live.conn_arbiter = Arc::clone(&late.conn_arbiter);
            hold_slot(&context, live.role);
            hold_slot(&context, late.role);
            gr_establish_with(&mut live, &global, Some(gr_negotiated(false))).await;

            gr_end_session(&mut live, &global, R::HoldTimerExpired).await;
            assert!(
                global.read().await.selection_deferral.is_some(),
                "{label}: another session remains"
            );
            assert!(owed(&context), "{label}: withdrawal not recorded");

            gr_end_session(&mut late, &global, reason).await;
            assert!(
                global.read().await.selection_deferral.is_none(),
                "{label}: last session ended, peer still pending"
            );
            assert!(
                !owed(&context),
                "{label}: withdrawal still owed after it was sent"
            );

            // Nothing is owed any more: a later failed attempt sends nothing.
            let mut again = PeerSession::new_for_test(addr, context.clone(), tables.clone());
            again.role = role;
            gr_end_session(&mut again, &global, R::HoldTimerExpired).await;
            assert!(!owed(&context), "{label}");
        }

        // A new Established session clears what is owed: the withdrawal is
        // then owed by that session's own end.
        {
            let global = make_global();
            let tables = make_tables();
            let context = make_context();
            global.write().await.selection_deferral =
                Some(make_selection_deferral(&[(addr, vec![Family::IPV4])]));
            let mut first = gr_prefix_session(&tables, &context, 2);
            first.role = Role::Passive;
            gr_establish_with(&mut first, &global, Some(gr_negotiated(false))).await;
            hold_slot(&context, Role::Active);
            gr_end_session(&mut first, &global, R::HoldTimerExpired).await;
            assert!(owed(&context));

            let mut second = gr_prefix_session(&tables, &context, 2);
            second.role = Role::Active;
            gr_establish_with(&mut second, &global, Some(gr_negotiated(false))).await;
            assert!(!owed(&context), "a new Established session clears it");
            assert!(global.read().await.selection_deferral.is_some());
            gr_end_session(&mut second, &global, R::HoldTimerExpired).await;
            assert!(global.read().await.selection_deferral.is_none());
            assert!(!owed(&context));
        }
    }

    #[tokio::test]
    async fn rtc_state_reset_when_llgr_stale_period_ends() {
        // RFC-018, RFC 4684 §6: the RT filter survives the GR / LLGR wait
        // (GrHelperStarted), but once the last LLGR stale timer runs out the
        // peer is gone (rtc.rs: SessionDropped on a complete drop). The
        // next session with RTC and VPN must then hold the VPN export back
        // until its RTC End-of-RIB again, with the 60 s timer.
        for via_gr in [false, true] {
            let tables = make_tables();
            let context = make_context();
            let mut s1 = gr_prefix_session(&tables, &context, 2);
            if via_gr {
                s1.negotiated_gr = Some(NegotiatedGr {
                    restart_time: GR_SHORT_RESTART,
                    ..gr_negotiated(false)
                });
            }
            s1.negotiated_llgr = Some(NegotiatedLlgr {
                families: vec![(Family::IPV4, Duration::from_millis(100))],
            });
            gr_rtc_established(&context, true);
            assert!(!gr_announce(&mut s1, "198.51.100.0/24").await);
            gr_teardown(
                &mut s1,
                &tables,
                &context,
                crate::fsm::SessionDownReason::IoError,
                false,
            )
            .await;
            assert!(
                context.lock().unwrap().rtc_state.is_active(),
                "via_gr={via_gr}: GR helper keeps the RT filter"
            );

            let gone = gr_wait_until(|| {
                gr_rib_stats(&tables) == (0, 0)
                    && !context.lock().unwrap().gr_state.is_peer_restarting()
            })
            .await;
            assert!(gone, "via_gr={via_gr}: LLGR stale period never ended");

            // The peer reconnects with RTC and VPN.
            let mut ctx = context.lock().unwrap();
            let outputs = ctx
                .rtc_state
                .process(crate::rtc::RtcInput::SessionEstablished {
                    negotiated_families: vec![Family::RTC, Family::IPV4_VPN],
                });
            assert!(
                ctx.rtc_state.is_awaiting_eor(),
                "via_gr={via_gr}: RTC state kept from the peer that went away"
            );
            assert!(
                outputs
                    .iter()
                    .any(|o| matches!(o, crate::rtc::RtcOutput::StartTimer(_))),
                "via_gr={via_gr}: no RTC EoR timer"
            );
        }
    }

    #[tokio::test]
    async fn late_gr_timers_leave_live_session_rtc_state() {
        // RFC-018 (secondary), RFC 4684 §6: a restart (or LLGR) timer task
        // that ran out just before the next session's establishment
        // cancelled it finds that session's GR wait, does nothing to the GR
        // state, and must leave the live session's RTC state alone as well.
        let addr: IpAddr = GR_PEER.parse().unwrap();
        for rtc_eor_seen in [false, true] {
            let global = make_global();
            let tables = make_tables();
            let context = make_context();
            let mut s1 = gr_prefix_session(&tables, &context, 2);
            s1.negotiated_gr = Some(gr_negotiated(false));
            assert!(!gr_announce(&mut s1, "198.51.100.0/24").await);
            gr_teardown(
                &mut s1,
                &tables,
                &context,
                crate::fsm::SessionDownReason::IoError,
                false,
            )
            .await;
            // The token the restart timer task was armed with.
            let token = context
                .lock()
                .unwrap()
                .gr_restart_token
                .expect("restart timer armed");

            let mut live = gr_prefix_session(&tables, &context, 2);
            gr_establish_with(&mut live, &global, Some(gr_negotiated(false))).await;
            let mut rtc_timer_rx = gr_rtc_established(&context, rtc_eor_seen);

            // The timer tasks already past their timeout now take ctx. No
            // LLGR timer was ever armed: any token is stale.
            gr_restart_timer_expired(context.clone(), tables.clone(), addr, token).await;
            llgr_timer_expired(context.clone(), tables.clone(), addr, Family::IPV4, token).await;

            let label = if rtc_eor_seen {
                "RTC active"
            } else {
                "RTC awaiting EoR"
            };
            let ctx = context.lock().unwrap();
            if rtc_eor_seen {
                assert!(ctx.rtc_state.is_active(), "{label}: RT filter reset");
            } else {
                assert!(ctx.rtc_state.is_awaiting_eor(), "{label}: reset");
                assert!(ctx.rtc_eor_timer.is_some(), "{label}: EoR timer cancelled");
                if let Some(rx) = rtc_timer_rx.as_mut() {
                    assert!(
                        matches!(
                            rx.try_recv(),
                            Err(tokio::sync::oneshot::error::TryRecvError::Empty)
                        ),
                        "{label}: EoR timer cancelled"
                    );
                }
            }
            assert!(ctx.gr_state.is_peer_restarting(), "{label}: EoR wait");
            drop(ctx);
            assert_eq!(gr_rib_stats(&tables), (1, 1), "{label}: stale dropped");
        }
    }

    #[tokio::test]
    async fn established_end_without_gr_walks_only_families_not_carried() {
        // PERF-003 / SEC-011: `finish_session` already dropped every family
        // the ending session carried (stale paths included), so the stale
        // walk under the PeerContext lock covers only the families the GR
        // state tracks but the session did not carry. A typical Hard Reset
        // before End-of-RIB (the session carried every GR family) walks
        // nothing; the stale paths still all go (RFC 4724 §4.2, RFC-011).
        let addr: IpAddr = GR_PEER.parse().unwrap();
        let both_gr = || NegotiatedGr {
            families: vec![Family::IPV4, Family::IPV6],
            ..gr_negotiated(true)
        };
        let v6_received = |tables: &TableHandle| {
            tables
                .collect_peer_stats(&[addr])
                .get(&addr)
                .and_then(|m| m.get(&Family::IPV6))
                .map(|s| s.received)
                .unwrap_or_default()
        };
        let with_v6 = |s: &mut PeerSession| {
            let v4 = s.source[&Family::IPV4].clone();
            s.source.insert(Family::IPV6, v4);
        };
        for carries_v6 in [true, false] {
            let global = make_global();
            let tables = make_tables();
            let context = make_context();
            let mut s1 = gr_prefix_session(&tables, &context, 2);
            with_v6(&mut s1);
            s1.negotiated_gr = Some(both_gr());
            assert!(!gr_announce(&mut s1, "198.51.100.0/24").await);
            let reach_v6 = packet::bgp::ReachNlri {
                family: Family::IPV6,
                entries: vec![packet::PathNlri {
                    path_id: 0,
                    nlri: "2001:db8::/48".parse().unwrap(),
                }],
                nexthop: None,
            };
            assert!(
                s1.rx_update(Some(reach_v6), None, origin_only(), 0)
                    .await
                    .is_none()
            );
            gr_teardown(
                &mut s1,
                &tables,
                &context,
                crate::fsm::SessionDownReason::IoError,
                false,
            )
            .await;

            let mut s2 = gr_prefix_session(&tables, &context, 2);
            if carries_v6 {
                with_v6(&mut s2);
            }
            s2.negotiated_gr = Some(both_gr());
            gr_establish_with(&mut s2, &global, Some(both_gr())).await;
            let reason =
                crate::fsm::SessionDownReason::LocalNotification(s2.max_prefix_cease(Family::IPV4));
            let info = s2.finish_session(Some(reason), false);
            assert!(info.negotiated_gr.is_none(), "Hard Reset: GR applies");

            // The GR outputs `apply_disconnect` gets: the same states, fed
            // to a model of the peer's GrState.
            let mut model = crate::gr::GrState::new();
            model.process(crate::gr::GrInput::SessionDropped {
                gr: Some(crate::gr::GrParams {
                    families: both_gr().families,
                    restart_time: both_gr().restart_time,
                    stale_time: Duration::from_secs(360),
                    n_bit: false,
                }),
                llgr: None,
            });
            model.process(crate::gr::GrInput::SessionEstablished {
                gr_families: both_gr().families,
                llgr_families: vec![],
            });
            let outputs = model.process(crate::gr::GrInput::SessionEndedWithoutGr);
            let (stale, llgr_stale) = stale_families_left_to_walk(&outputs, &info.dropped_families);
            if carries_v6 {
                assert!(stale.is_empty(), "typical Hard Reset walks {stale:?}");
            } else {
                assert_eq!(stale, vec![Family::IPV6], "only the family not carried");
            }
            assert!(llgr_stale.is_empty());

            apply_disconnect(&context, addr, &tables, info).await;
            assert!(!context.lock().unwrap().gr_state.is_peer_restarting());
            assert_eq!(gr_rib_stats(&tables), (0, 0), "carries_v6={carries_v6}");
            assert_eq!(v6_received(&tables), 0, "carries_v6={carries_v6}");
        }
    }

    // ---- RFC-006 / SEC-002 / PERF-001, SEC-013, PERF-004, PERF-002 ----

    /// Drives `session` (of `GR_PEER`) to Established as the FSM does:
    /// `apply_outputs` with `SessionEstablished` for `families`, GR for IPv4
    /// negotiated when `gr` is `Some(n_bit)`, then `process_effects` when
    /// `effects`. `on_established` gives the session one Source per family
    /// and registers it.
    async fn gr_fsm_establish(
        session: &mut PeerSession,
        global: &GlobalHandle,
        families: &[Family],
        gr: Option<bool>,
        effects: bool,
    ) {
        let mut remote_capabilities = vec![packet::Capability::FourOctetAsNumber(65002)];
        if let Some(n_bit) = gr {
            let cap = packet::Capability::GracefulRestart {
                flags: if n_bit { 0x4 } else { 0 },
                restart_time: 90,
                families: vec![(Family::IPV4, 0)],
            };
            session.local_cap = vec![cap.clone()];
            remote_capabilities.push(cap);
        }
        for f in families {
            session.codec.set_family(*f, bgp::FamilyState::default());
        }
        let outputs = vec![crate::fsm::PeerFsmOutput::Connection(
            session.role,
            crate::fsm::Output::SessionEstablished {
                remote_asn: 65002,
                remote_id: u32::from(Ipv4Addr::new(192, 0, 2, 2)),
                remote_holdtime: 90,
                remote_capabilities,
                effective_max: FnvHashMap::default(),
            },
        )];
        let local: SocketAddr = "192.0.2.1:179".parse().unwrap();
        let remote: SocketAddr = "192.0.2.2:40000".parse().unwrap();
        let (_, fx) = session.apply_outputs(outputs, local, remote).await;
        assert!(session.established);
        if effects {
            session.process_effects(fx, global).await;
        }
    }

    /// The peer's IPv4 Adj-RIB-In paths, stale ones included: (prefix, Source).
    fn gr_adj_in(tables: &TableHandle) -> Vec<(String, Arc<table::Source>)> {
        let addr: IpAddr = GR_PEER.parse().unwrap();
        tables
            .shards
            .iter()
            .flat_map(|s| {
                s.lock()
                    .unwrap()
                    .rtable
                    .collect_adj_in_paths(addr, Some(Family::IPV4), true)
            })
            .map(|(_, net, _, _, source, _, _)| (net.to_string(), source))
            .collect()
    }

    /// The prefixes `source` holds in the peer's IPv4 Adj-RIB-In, sorted.
    fn gr_held_by(tables: &TableHandle, source: &Arc<table::Source>) -> Vec<String> {
        let mut held: Vec<String> = gr_adj_in(tables)
            .into_iter()
            .filter(|(_, s)| Arc::ptr_eq(s, source))
            .map(|(n, _)| n)
            .collect();
        held.sort();
        held
    }

    /// A Source of `GR_PEER` that no session of these tests owns.
    fn gr_foreign_source() -> Arc<table::Source> {
        Arc::new(table::Source::new(
            GR_PEER.parse().unwrap(),
            "192.0.2.1".parse().unwrap(),
            65002,
            65001,
            Ipv4Addr::new(192, 0, 2, 2),
            PeerRole::Ebgp,
        ))
    }

    fn gr_insert(tables: &TableHandle, source: &Arc<table::Source>, prefix: &str) {
        tables.insert_route(
            source.clone(),
            Family::IPV4,
            packet::PathNlri::new(prefix.parse().unwrap()),
            Some(bgp::Nexthop::V4(Ipv4Addr::new(192, 0, 2, 2))),
            origin_only(),
            None,
            0u32,
        );
    }

    #[tokio::test]
    async fn superseded_teardown_keeps_live_session_paths() {
        // RFC-006 / SEC-002 / PERF-001, RFC 4724 §4.2: session A's FSM slot
        // is freed when A goes down, so a connection on the other role can
        // reach Established before A's task tears A down. That late teardown
        // must leave the live session B alone: B's paths (not stale), B's
        // event channel, the peer's GR state and timers.
        use crate::fsm::{Role, SessionDownReason as R};
        let addr: IpAddr = GR_PEER.parse().unwrap();
        for (label, reason) in [
            ("GR drop (I/O error)", R::IoError),
            ("non-GR end (hold timer, no N-bit)", R::HoldTimerExpired),
        ] {
            let global = make_global();
            let tables = make_tables();
            let context = make_context();
            let mut a = PeerSession::new_for_test(addr, context.clone(), tables.clone());
            a.role = Role::Passive;
            gr_fsm_establish(&mut a, &global, &[Family::IPV4], Some(false), true).await;
            assert!(!gr_announce(&mut a, "198.51.100.0/24").await);
            assert!(!gr_announce(&mut a, "198.51.100.1/32").await);

            // A is down in the FSM; B establishes before A's teardown runs.
            let mut b = PeerSession::new_for_test(addr, context.clone(), tables.clone());
            b.role = Role::Active;
            gr_fsm_establish(&mut b, &global, &[Family::IPV4], Some(false), true).await;
            assert!(!gr_announce(&mut b, "198.51.100.0/24").await, "re-send");
            assert!(!gr_announce(&mut b, "203.0.113.0/24").await);
            let b_source = b.source[&Family::IPV4].clone();

            let info = a.finish_session(Some(reason), false);
            apply_disconnect(&context, addr, &tables, info).await;

            assert_eq!(
                gr_held_by(&tables, &b_source),
                vec!["198.51.100.0/24", "203.0.113.0/24"],
                "{label}: live paths"
            );
            assert!(!b_source.is_stale(), "{label}: live Source marked stale");
            assert!(
                tables.is_peer_registered(addr),
                "{label}: live session unregistered"
            );
            let ctx = context.lock().unwrap();
            assert!(!ctx.gr_state.is_peer_restarting(), "{label}: GR state fed");
            assert!(ctx.gr_restart_timer.is_none(), "{label}: restart timer");
            assert!(ctx.gr_restart_token.is_none(), "{label}: restart token");
        }
    }

    #[tokio::test]
    async fn superseded_teardown_drops_only_own_source_paths() {
        // RFC-006, RFC 4486 §4: the superseded teardown removes the paths
        // of its own Source that the live session has not replaced, and
        // the live session's prefix counter (seeded with them) goes down by
        // exactly that count.
        use crate::fsm::{Role, SessionDownReason as R};
        let addr: IpAddr = GR_PEER.parse().unwrap();
        let global = make_global();
        let tables = make_tables();
        let context = make_context();
        let limit = |s: &mut PeerSession| {
            s.prefix_counters.insert(
                Family::IPV4,
                (10, Arc::new(std::sync::atomic::AtomicU64::new(0))),
            );
        };
        let mut a = PeerSession::new_for_test(addr, context.clone(), tables.clone());
        a.role = Role::Passive;
        limit(&mut a);
        gr_fsm_establish(&mut a, &global, &[Family::IPV4], Some(false), true).await;
        for p in ["198.51.100.0/24", "198.51.100.1/32", "198.51.100.2/32"] {
            assert!(!gr_announce(&mut a, p).await);
        }
        let a_source = a.source[&Family::IPV4].clone();

        let mut b = PeerSession::new_for_test(addr, context.clone(), tables.clone());
        b.role = Role::Active;
        limit(&mut b);
        gr_fsm_establish(&mut b, &global, &[Family::IPV4], Some(false), true).await;
        assert_eq!(gr_counter(&b), 3, "seeded with A's paths");
        assert!(!gr_announce(&mut b, "198.51.100.0/24").await, "re-send");
        assert_eq!(gr_counter(&b), 3);
        let b_source = b.source[&Family::IPV4].clone();

        let info = a.finish_session(Some(R::IoError), false);
        apply_disconnect(&context, addr, &tables, info).await;

        assert!(gr_held_by(&tables, &a_source).is_empty(), "A's paths left");
        assert_eq!(gr_held_by(&tables, &b_source), vec!["198.51.100.0/24"]);
        assert_eq!(gr_counter(&b), 1, "live counter");
        assert_eq!(gr_rib_stats(&tables), (1, 1));
        assert!(!b_source.is_stale());
    }

    #[tokio::test]
    async fn restart_timer_expiry_keeps_fresh_paths() {
        // RFC 4724 §4.2: when the Restart Time runs out the helper deletes
        // the stale routes. A path of the same address that is not stale
        // (another Source) is not one of them.
        let addr: IpAddr = GR_PEER.parse().unwrap();
        let tables = make_tables();
        let context = make_context();
        let mut s1 = gr_prefix_session(&tables, &context, 2);
        s1.negotiated_gr = Some(gr_negotiated(false));
        assert!(!gr_announce(&mut s1, "198.51.100.0/24").await);
        gr_teardown(
            &mut s1,
            &tables,
            &context,
            crate::fsm::SessionDownReason::IoError,
            false,
        )
        .await;
        let token = context
            .lock()
            .unwrap()
            .gr_restart_token
            .expect("restart timer armed");
        let fresh = gr_foreign_source();
        gr_insert(&tables, &fresh, "203.0.113.0/24");
        assert_eq!(gr_rib_stats(&tables), (2, 2));

        gr_restart_timer_expired(context.clone(), tables.clone(), addr, token).await;

        assert!(!context.lock().unwrap().gr_state.is_peer_restarting());
        let left: Vec<String> = gr_adj_in(&tables).into_iter().map(|(n, _)| n).collect();
        assert_eq!(left, vec!["203.0.113.0/24"], "fresh path removed");
        assert_eq!(gr_held_by(&tables, &fresh), vec!["203.0.113.0/24"]);
    }

    #[tokio::test]
    async fn teardown_completes_while_notification_write_stalls() {
        // RFC-006 (E2, partly): the teardown runs before the final
        // NOTIFICATION is written. A peer that never reads (zero window)
        // stalls that write, but no longer holds back the GR decision, the
        // stale marking and the removal of the event channel.
        let addr: IpAddr = GR_PEER.parse().unwrap();
        let global = make_global();
        let tables = make_tables();
        let context = make_context();
        let mut s = gr_prefix_session(&tables, &context, 2);
        // N-bit: GR applies to a hold timer expiry (RFC 8538 §4).
        s.negotiated_gr = Some(gr_negotiated(true));
        assert!(!gr_announce(&mut s, "198.51.100.0/24").await);
        s.peer_event_rx = Some(UnboundedReceiverStream::new(tables.register_peer(
            addr,
            FnvHashSet::default(),
            |_| {},
        )));
        assert!(tables.is_peer_registered(addr));

        // Fill both socket buffers; the peer side never reads. Fixed small
        // buffers, so that the kernel does not grow them after a full one.
        let (peer_side, ours) = loopback_pair().await;
        nix::sys::socket::setsockopt(&ours.as_fd(), nix::sys::socket::sockopt::SndBuf, &4096)
            .unwrap();
        nix::sys::socket::setsockopt(&peer_side.as_fd(), nix::sys::socket::sockopt::RcvBuf, &4096)
            .unwrap();
        let chunk = vec![0u8; 1 << 12];
        let mut blocked = 0;
        for _ in 0..100_000 {
            match ours.try_write(&chunk) {
                Ok(_) => blocked = 0,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    blocked += 1;
                    if blocked == 3 {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
                Err(e) => panic!("write: {e}"),
            }
        }
        assert_eq!(blocked, 3, "socket buffers never filled");

        let end = SessionEnd {
            reason: Some(crate::fsm::SessionDownReason::HoldTimerExpired),
            notification: Some(bgp::Message::Notification(
                rustybgp_packet::Notification::HoldTimerExpired,
            )),
            stream: Some(ours),
        };
        let (active_conn_tx, _active_conn_rx) = mpsc::unbounded_channel();
        let global_c = global.clone();
        let task = tokio::spawn(async move {
            s.close_session(end, &global_c, active_conn_tx).await;
        });
        let torn_down = gr_wait_until(|| {
            context.lock().unwrap().gr_state.is_peer_restarting()
                && !tables.is_peer_registered(addr)
        })
        .await;
        assert!(torn_down, "teardown waited for the NOTIFICATION write");
        assert!(!task.is_finished(), "the NOTIFICATION write did not stall");
        assert_eq!(gr_rib_stats(&tables), (1, 1), "GR stale path kept");

        // The peer goes away: the write fails and the task ends.
        drop(peer_side);
        tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .expect("session task stuck after the peer closed")
            .unwrap();
    }

    #[tokio::test]
    async fn gr_drop_marks_only_own_sources_stale() {
        // RFC 4724 §4.2 / PERF-001: a GR drop marks the ending session's
        // own Sources stale (O(families)), not every path of the address.
        let tables = make_tables();
        let context = make_context();
        let mut s1 = gr_prefix_session(&tables, &context, 2);
        s1.negotiated_gr = Some(gr_negotiated(false));
        assert!(!gr_announce(&mut s1, "198.51.100.0/24").await);
        let own = s1.source[&Family::IPV4].clone();
        let other = gr_foreign_source();
        gr_insert(&tables, &other, "203.0.113.0/24");
        gr_teardown(
            &mut s1,
            &tables,
            &context,
            crate::fsm::SessionDownReason::IoError,
            false,
        )
        .await;
        assert!(own.is_stale(), "the ending session's Source is not stale");
        assert!(
            !other.is_stale(),
            "another Source of the address marked stale"
        );
        assert!(context.lock().unwrap().gr_state.is_peer_restarting());
    }

    #[tokio::test]
    async fn timer_fired_between_established_and_gr_established_is_noop() {
        // SEC-013, RFC 4724 §4.2 / RFC 4684 §6: the next session reached
        // Established (`apply_outputs`), and a restart timer task fires
        // before that session's effects ran. The establishment cancelled
        // the timer, so the task must do nothing: no stale path dropped (the
        // session is re-sending them), the new session's RTC state kept.
        let addr: IpAddr = GR_PEER.parse().unwrap();
        let global = make_global();
        let tables = make_tables();
        let context = make_context();
        let mut s1 = gr_prefix_session(&tables, &context, 2);
        s1.negotiated_gr = Some(gr_negotiated(false));
        assert!(!gr_announce(&mut s1, "198.51.100.0/24").await);
        gr_teardown(
            &mut s1,
            &tables,
            &context,
            crate::fsm::SessionDownReason::IoError,
            false,
        )
        .await;
        let token = context
            .lock()
            .unwrap()
            .gr_restart_token
            .expect("restart timer armed");

        // RTC and a VPN family: the new session's RTC state awaits the
        // RTC End-of-RIB.
        let mut s2 = PeerSession::new_for_test(addr, context.clone(), tables.clone());
        s2.role = crate::fsm::Role::Active;
        gr_fsm_establish(
            &mut s2,
            &global,
            &[Family::IPV4, Family::RTC, Family::IPV4_VPN],
            Some(false),
            false,
        )
        .await;
        assert!(context.lock().unwrap().rtc_state.is_awaiting_eor());

        gr_restart_timer_expired(context.clone(), tables.clone(), addr, token).await;

        assert_eq!(gr_rib_stats(&tables), (1, 1), "stale path dropped");
        let ctx = context.lock().unwrap();
        assert!(ctx.rtc_state.is_awaiting_eor(), "RTC state reset");
        assert!(ctx.gr_state.is_peer_restarting(), "GR wait ended");
    }

    #[tokio::test]
    async fn stale_token_llgr_timer_is_noop() {
        // SEC-013, RFC 9494 §4.2: an LLGR stale timer that a later
        // establishment cancelled does not act, even after the peer entered
        // a new LLGR stale period with a new timer for the same family.
        let addr: IpAddr = GR_PEER.parse().unwrap();
        let global = make_global();
        let tables = make_tables();
        let context = make_context();
        let llgr = || NegotiatedLlgr {
            families: vec![(Family::IPV4, Duration::from_secs(3600))],
        };
        let mut s1 = gr_prefix_session(&tables, &context, 2);
        s1.negotiated_llgr = Some(llgr());
        assert!(!gr_announce(&mut s1, "198.51.100.0/24").await);
        gr_teardown(
            &mut s1,
            &tables,
            &context,
            crate::fsm::SessionDownReason::IoError,
            false,
        )
        .await;
        let first = context.lock().unwrap().llgr_timer_tokens[&Family::IPV4];

        // The peer reconnects with GR for IPv4 and no LLGR capability, so
        // the LLGR stale route goes and its timer stops (RFC 9494 §4.2); it
        // announces the route again, then drops before End-of-RIB with
        // LLGR only.
        let mut s2 = PeerSession::new_for_test(addr, context.clone(), tables.clone());
        gr_fsm_establish(&mut s2, &global, &[Family::IPV4], Some(false), true).await;
        assert!(context.lock().unwrap().llgr_family_timers.is_empty());
        assert_eq!(gr_rib_stats(&tables), (0, 0));
        assert!(!gr_announce(&mut s2, "198.51.100.0/24").await);
        s2.negotiated_gr = None;
        s2.negotiated_llgr = Some(llgr());
        gr_teardown(
            &mut s2,
            &tables,
            &context,
            crate::fsm::SessionDownReason::IoError,
            false,
        )
        .await;
        let second = context.lock().unwrap().llgr_timer_tokens[&Family::IPV4];
        assert_ne!(first, second);
        assert_eq!(gr_rib_stats(&tables), (1, 1));

        llgr_timer_expired(context.clone(), tables.clone(), addr, Family::IPV4, first).await;

        assert_eq!(gr_rib_stats(&tables), (1, 1), "LLGR stale path dropped");
        let ctx = context.lock().unwrap();
        assert!(ctx.gr_state.is_peer_restarting(), "LLGR period ended");
        assert_eq!(ctx.llgr_timer_tokens.get(&Family::IPV4), Some(&second));
    }

    #[tokio::test]
    async fn non_gr_teardown_walk_runs_without_peer_context_held() {
        // PERF-004: the stale walk of an Established session's non-GR end
        // (families the GR state tracks but the session did not carry)
        // runs without the PeerContext lock; `drop_stale_left` checks it
        // under cfg(test).
        let addr: IpAddr = GR_PEER.parse().unwrap();
        let global = make_global();
        let tables = make_tables();
        let context = make_context();
        let both_gr = || NegotiatedGr {
            families: vec![Family::IPV4, Family::IPV6],
            ..gr_negotiated(false)
        };
        let v6_received = |tables: &TableHandle| {
            tables
                .collect_peer_stats(&[addr])
                .get(&addr)
                .and_then(|m| m.get(&Family::IPV6))
                .map(|s| s.received)
                .unwrap_or_default()
        };
        let mut s1 = gr_prefix_session(&tables, &context, 2);
        let v4 = s1.source[&Family::IPV4].clone();
        s1.source.insert(Family::IPV6, v4);
        s1.negotiated_gr = Some(both_gr());
        let reach_v6 = packet::bgp::ReachNlri {
            family: Family::IPV6,
            entries: vec![packet::PathNlri {
                path_id: 0,
                nlri: "2001:db8::/48".parse().unwrap(),
            }],
            nexthop: None,
        };
        assert!(
            s1.rx_update(Some(reach_v6), None, origin_only(), 0)
                .await
                .is_none()
        );
        gr_teardown(
            &mut s1,
            &tables,
            &context,
            crate::fsm::SessionDownReason::IoError,
            false,
        )
        .await;
        assert_eq!(v6_received(&tables), 1);

        // IPv4 only, then a hold timer expiry without the N-bit: IPv6 is
        // walked.
        let mut s2 = gr_prefix_session(&tables, &context, 2);
        gr_establish_with(&mut s2, &global, Some(both_gr())).await;
        gr_teardown(
            &mut s2,
            &tables,
            &context,
            crate::fsm::SessionDownReason::HoldTimerExpired,
            false,
        )
        .await;
        assert_eq!(v6_received(&tables), 0, "IPv6 stale left");
        assert!(!context.lock().unwrap().gr_state.is_peer_restarting());
    }

    #[tokio::test]
    async fn session_end_does_not_wait_for_global_lock() {
        // PERF-002: the end of a session reads admin-down from an atomic,
        // so a long global write (config reload, AddPeer burst) does not
        // hold the teardown back.
        let addr: IpAddr = GR_PEER.parse().unwrap();
        let global = make_global();
        let tables = make_tables();
        let context = make_context();
        let mut s = gr_prefix_session(&tables, &context, 2);
        s.negotiated_gr = Some(gr_negotiated(false));
        assert!(!gr_announce(&mut s, "198.51.100.0/24").await);
        s.peer_event_rx = Some(UnboundedReceiverStream::new(tables.register_peer(
            addr,
            FnvHashSet::default(),
            |_| {},
        )));

        let guard = global.write().await;
        let end = SessionEnd {
            reason: Some(crate::fsm::SessionDownReason::IoError),
            notification: None,
            stream: None,
        };
        let (active_conn_tx, _active_conn_rx) = mpsc::unbounded_channel();
        let global_c = global.clone();
        let task = tokio::spawn(async move {
            s.close_session(end, &global_c, active_conn_tx).await;
        });
        let mut torn_down = false;
        for _ in 0..100 {
            if context.lock().unwrap().gr_state.is_peer_restarting()
                && !tables.is_peer_registered(addr)
            {
                torn_down = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(torn_down, "teardown waited for the global lock");
        assert_eq!(gr_rib_stats(&tables), (1, 1), "GR stale path kept");
        drop(guard);
        tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .expect("session task stuck after the global lock was released")
            .unwrap();
    }

    // ---- Fix round 2: SEC-C01..C04, RFC-C01 ----

    const LOOPBACK_PEER: &str = "127.0.0.1";

    /// Fills `ours`' send buffer and the receive buffer of `peer_side`,
    /// which never reads, so that our next write blocks (zero window).
    /// Fixed small buffers, so that the kernel does not grow them.
    async fn stall_writes(ours: &TcpStream, peer_side: &TcpStream) {
        nix::sys::socket::setsockopt(&ours.as_fd(), nix::sys::socket::sockopt::SndBuf, &4096)
            .unwrap();
        nix::sys::socket::setsockopt(&peer_side.as_fd(), nix::sys::socket::sockopt::RcvBuf, &4096)
            .unwrap();
        let chunk = vec![0u8; 1 << 12];
        let mut blocked = 0;
        for _ in 0..100_000 {
            match ours.try_write(&chunk) {
                Ok(_) => blocked = 0,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    blocked += 1;
                    if blocked == 3 {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
                Err(e) => panic!("write: {e}"),
            }
        }
        assert_eq!(blocked, 3, "socket buffers never filled");
    }

    /// Peer group "dyn" with the dynamic neighbor range 127.0.0.0/8
    /// (passive, IPv4, AS 65002), with GR for IPv4 when `gr`.
    async fn add_dynamic_group(global: &GlobalHandle, gr: bool) {
        let mut g = global.write().await;
        let mut pg = PeerGroup::from(&config::generate::PeerGroup::default());
        pg.as_number = 65002;
        pg.passive = true;
        pg.families.insert(Family::IPV4, 0);
        if gr {
            pg.graceful_restart = Some(GrPeerConfig {
                restart_time: 90,
                notification_enabled: false,
                families: vec![Family::IPV4],
                stale_routes_time: DEFAULT_STALE_ROUTES_TIME,
                deferral_time: 0,
            });
        }
        g.add_peer_group("dyn".to_string(), pg).unwrap();
        g.add_dynamic_neighbor("dyn", packet::IpNet::from_str("127.0.0.0/8").unwrap())
            .unwrap();
    }

    /// The IPv4 Adj-RIB-In paths of `addr`, stale ones included:
    /// (prefix, Source).
    fn adj_in_of(tables: &TableHandle, addr: IpAddr) -> Vec<(String, Arc<table::Source>)> {
        tables
            .shards
            .iter()
            .flat_map(|s| {
                s.lock()
                    .unwrap()
                    .rtable
                    .collect_adj_in_paths(addr, Some(Family::IPV4), true)
            })
            .map(|(_, net, _, _, source, _, _)| (net.to_string(), source))
            .collect()
    }

    /// The IPv4 prefixes `source` holds in the Adj-RIB-In of `addr`, sorted.
    fn held_by_at(tables: &TableHandle, addr: IpAddr, source: &Arc<table::Source>) -> Vec<String> {
        let mut held: Vec<String> = adj_in_of(tables, addr)
            .into_iter()
            .filter(|(_, s)| Arc::ptr_eq(s, source))
            .map(|(n, _)| n)
            .collect();
        held.sort();
        held
    }

    /// The distinct IPv4 prefixes of `addr` in the RIB (route_stats).
    fn rib_prefixes_at(tables: &TableHandle, addr: IpAddr) -> u64 {
        tables
            .collect_peer_stats(&[addr])
            .get(&addr)
            .and_then(|m| m.get(&Family::IPV4))
            .map(|s| s.received)
            .unwrap_or_default()
    }

    /// How the stalled final NOTIFICATION write of
    /// `check_late_end_keeps_newer_session` ends.
    #[derive(Clone, Copy, Debug)]
    enum StalledWriteEnd {
        /// The peer resets the connection: the write fails.
        PeerCloses,
        /// The peer neither reads nor closes: the write times out (SEC-C03).
        TimesOut,
    }

    /// SEC-C01 (J1), RFC 4271 §8 / §6.8: S1's teardown frees its FSM slot
    /// before its final NOTIFICATION, which the peer stalls (zero window).
    /// Meanwhile S2 of the same peer reaches Established on the freed role.
    /// When S1's write ends (`end`), S1's late cleanup must leave S2 alone:
    /// its close channel and gRPC state survive, the Peer (also a dynamic
    /// one) stays, and DisablePeer still ends S2.
    async fn check_late_end_keeps_newer_session(dynamic: bool, end: StalledWriteEnd) {
        let svc = make_grpc_service();
        let addr: IpAddr = LOOPBACK_PEER.parse().unwrap();
        if dynamic {
            add_dynamic_group(&svc.global, false).await;
        } else {
            let mut g = svc.global.write().await;
            let mut params = default_peer_params(addr);
            params.expected_remote_asn = 65002;
            params.passive = true;
            params.families.insert(Family::IPV4, 0);
            g.add_peer(params, None).unwrap();
        }

        // S1 on the passive role; it ends with a NOTIFICATION the peer
        // never reads.
        let (peer1, ours1) = loopback_pair().await;
        let mut s1 = accept_connection(&svc.global, &svc.tables, ours1, crate::fsm::Role::Passive)
            .await
            .unwrap();
        let context = s1.context.clone();
        let stream1 = s1.stream.take().unwrap();
        stall_writes(&stream1, &peer1).await;
        if let StalledWriteEnd::TimesOut = end {
            // SEC-C03: the write is bounded by the negotiated hold time.
            s1.negotiated_holdtime = 1;
        }
        let end1 = SessionEnd {
            reason: Some(crate::fsm::SessionDownReason::HoldTimerExpired),
            notification: Some(bgp::Message::Notification(
                rustybgp_packet::Notification::HoldTimerExpired,
            )),
            stream: Some(stream1),
        };
        let (active_conn_tx, _active_conn_rx) = mpsc::unbounded_channel();
        let global_c = svc.global.clone();
        let task1 = tokio::spawn(async move {
            s1.close_session(end1, &global_c, active_conn_tx).await;
        });
        let freed = gr_wait_until(|| {
            let ctx = context.lock().unwrap();
            let arb = ctx.conn_arbiter.lock().unwrap();
            arb.passive_close_tx.is_none()
        })
        .await;
        assert!(freed, "S1's slot not freed before its NOTIFICATION write");
        assert!(
            !task1.is_finished(),
            "S1's NOTIFICATION write did not stall"
        );

        // S2 reaches Established on the freed passive role.
        let (mut client2, server2) = loopback_pair().await;
        let task2 = passive_session_handshake(&svc, &mut client2, server2, vec![]).await;
        tokio::time::timeout(Duration::from_secs(5), async {
            while read_frame(&mut client2).await[18] != 2 {}
        })
        .await
        .expect("S2 not Established");

        // S1's write ends.
        let peer1 = match end {
            StalledWriteEnd::PeerCloses => {
                drop(peer1);
                None
            }
            StalledWriteEnd::TimesOut => Some(peer1),
        };
        tokio::time::timeout(Duration::from_secs(5), task1)
            .await
            .expect("S1's session task stuck in its NOTIFICATION write")
            .unwrap();

        {
            let g = svc.global.read().await;
            let peer = g
                .peers
                .get(&addr)
                .unwrap_or_else(|| panic!("{end:?}: the Peer of the live session S2 was removed"));
            assert!(Arc::ptr_eq(&peer.context, &context));
            let s2_close_tx = {
                let ctx = peer.context.lock().unwrap();
                let arb = ctx.conn_arbiter.lock().unwrap();
                arb.passive_close_tx.is_some()
            };
            assert!(s2_close_tx, "{end:?}: S2's close channel cleared");
            assert_eq!(
                peer.state.fsm.load(Ordering::Relaxed),
                u8::from(crate::fsm::State::Established),
                "{end:?}: the peer's state reset under S2"
            );
        }

        // DisablePeer still ends S2.
        svc.disable_peer(tonic::Request::new(api::DisablePeerRequest {
            address: LOOPBACK_PEER.to_string(),
            ..Default::default()
        }))
        .await
        .unwrap();
        let body = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let wire = read_frame(&mut client2).await;
                if wire[18] == 3 {
                    break wire[19..].to_vec();
                }
            }
        })
        .await
        .expect("DisablePeer did not end S2");
        assert_eq!(body, vec![6, 2]);
        drop(client2);
        tokio::time::timeout(Duration::from_secs(5), task2)
            .await
            .expect("S2's session task did not end")
            .unwrap();
        drop(peer1);
    }

    #[tokio::test]
    async fn late_session_end_keeps_newer_session_of_static_peer() {
        check_late_end_keeps_newer_session(false, StalledWriteEnd::PeerCloses).await;
    }

    #[tokio::test]
    async fn late_session_end_keeps_newer_session_of_dynamic_peer() {
        check_late_end_keeps_newer_session(true, StalledWriteEnd::PeerCloses).await;
    }

    #[tokio::test]
    async fn late_session_end_after_write_timeout_keeps_newer_session() {
        // SEC-C01 holds whichever way the write ends (SEC-C03 timeout).
        check_late_end_keeps_newer_session(false, StalledWriteEnd::TimesOut).await;
        check_late_end_keeps_newer_session(true, StalledWriteEnd::TimesOut).await;
    }

    #[tokio::test]
    async fn final_notification_write_is_bounded() {
        // SEC-C03 / E2 (J4), RFC 4271 §8: a peer that neither reads nor
        // closes the connection (zero window) no longer pins the session
        // task in its final NOTIFICATION write: the write is bounded by the
        // negotiated hold time (here 1 s; at most 10 s), then the
        // connection is dropped and the end of the session completes.
        let addr: IpAddr = GR_PEER.parse().unwrap();
        let global = make_global();
        let tables = make_tables();
        let context = make_context();
        let mut s = gr_prefix_session(&tables, &context, 2);
        s.negotiated_gr = Some(gr_negotiated(true));
        s.negotiated_holdtime = 1;
        assert!(!gr_announce(&mut s, "198.51.100.0/24").await);
        s.peer_event_rx = Some(UnboundedReceiverStream::new(tables.register_peer(
            addr,
            FnvHashSet::default(),
            |_| {},
        )));
        let (peer_side, ours) = loopback_pair().await;
        stall_writes(&ours, &peer_side).await;

        let end = SessionEnd {
            reason: Some(crate::fsm::SessionDownReason::HoldTimerExpired),
            notification: Some(bgp::Message::Notification(
                rustybgp_packet::Notification::HoldTimerExpired,
            )),
            stream: Some(ours),
        };
        let (active_conn_tx, _active_conn_rx) = mpsc::unbounded_channel();
        let global_c = global.clone();
        let started = std::time::Instant::now();
        let task = tokio::spawn(async move {
            s.close_session(end, &global_c, active_conn_tx).await;
        });
        tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .expect("session task stuck in a NOTIFICATION write the peer never reads")
            .unwrap();
        assert!(
            started.elapsed() >= Duration::from_millis(900),
            "the write was not given its bound"
        );
        assert!(context.lock().unwrap().gr_state.is_peer_restarting());
        assert_eq!(gr_rib_stats(&tables), (1, 1), "GR stale path kept");
        drop(peer_side);
    }

    #[tokio::test]
    async fn llgr_mark_leaves_paths_not_retained() {
        // SEC-C02 (J2), fixes-round-1 open risk 1, RFC 9494 §4.2: the LLGR
        // stale period covers the routes we retain for the peer, those of
        // the session that ended and those already GR stale. A path of the
        // same address under any other Source (a live session) is neither
        // marked LLGR stale nor removed with them.
        let addr: IpAddr = GR_PEER.parse().unwrap();
        let llgr = || NegotiatedLlgr {
            families: vec![(Family::IPV4, Duration::from_secs(3600))],
        };

        // At the restart timer's expiry (GR and LLGR).
        let tables = make_tables();
        let context = make_context();
        let mut s1 = gr_prefix_session(&tables, &context, 10);
        s1.negotiated_gr = Some(gr_negotiated(false));
        s1.negotiated_llgr = Some(llgr());
        assert!(!gr_announce(&mut s1, "198.51.100.0/24").await);
        let own = s1.source[&Family::IPV4].clone();
        gr_teardown(
            &mut s1,
            &tables,
            &context,
            crate::fsm::SessionDownReason::IoError,
            false,
        )
        .await;
        let fresh = gr_foreign_source();
        gr_insert(&tables, &fresh, "203.0.113.0/24");
        let token = context.lock().unwrap().gr_restart_token.unwrap();
        gr_restart_timer_expired(context.clone(), tables.clone(), addr, token).await;
        assert!(own.is_llgr_stale(), "the retained route is not LLGR stale");
        assert!(
            !fresh.is_llgr_stale(),
            "restart timer expiry: a path not retained marked LLGR stale"
        );
        let llst = context.lock().unwrap().llgr_timer_tokens[&Family::IPV4];
        llgr_timer_expired(context.clone(), tables.clone(), addr, Family::IPV4, llst).await;
        assert!(gr_held_by(&tables, &own).is_empty());
        assert_eq!(gr_held_by(&tables, &fresh), vec!["203.0.113.0/24"]);

        // At an LLGR-only drop.
        let tables = make_tables();
        let context = make_context();
        let mut s1 = gr_prefix_session(&tables, &context, 10);
        s1.negotiated_llgr = Some(llgr());
        assert!(!gr_announce(&mut s1, "198.51.100.0/24").await);
        let own = s1.source[&Family::IPV4].clone();
        let fresh = gr_foreign_source();
        gr_insert(&tables, &fresh, "203.0.113.0/24");
        gr_teardown(
            &mut s1,
            &tables,
            &context,
            crate::fsm::SessionDownReason::IoError,
            false,
        )
        .await;
        assert!(own.is_llgr_stale());
        assert!(
            !fresh.is_llgr_stale(),
            "LLGR-only drop: a path not retained marked LLGR stale"
        );
    }

    /// Accepts a connection from `LOOPBACK_PEER` on the passive role (a
    /// dynamic neighbor of `add_dynamic_group`) and drives it to
    /// Established with GR for IPv4 (`gr_fsm_establish`).
    async fn dynamic_gr_session(global: &GlobalHandle, tables: &TableHandle) -> PeerSession {
        let (_client, server) = loopback_pair().await;
        let mut s = accept_connection(global, tables, server, crate::fsm::Role::Passive)
            .await
            .expect("connection refused");
        s.prefix_counters.insert(
            Family::IPV4,
            (10, Arc::new(std::sync::atomic::AtomicU64::new(0))),
        );
        s.peer_llgr_families = vec![(Family::IPV4, true)];
        gr_fsm_establish(&mut s, global, &[Family::IPV4], Some(false), true).await;
        s.negotiated_llgr = Some(NegotiatedLlgr {
            families: vec![(Family::IPV4, Duration::from_secs(3600))],
        });
        s
    }

    /// Ends `session` with a GR-eligible I/O error through `close_session`.
    async fn gr_close(session: &mut PeerSession, global: &GlobalHandle) {
        let end = SessionEnd {
            reason: Some(crate::fsm::SessionDownReason::IoError),
            notification: None,
            stream: None,
        };
        let (active_conn_tx, _active_conn_rx) = mpsc::unbounded_channel();
        session.close_session(end, global, active_conn_tx).await;
    }

    #[tokio::test]
    async fn dynamic_peer_restart_keeps_its_context_for_the_new_session() {
        // SEC-C02 (J2), RFC 4724 §4.2 / RFC 9494 §4.2: a dynamic neighbor
        // that restarts with GR (and LLGR) is kept, with its PeerContext,
        // while its routes are stale, so the session that comes back is
        // the same Peer's. The restart timer armed for the old session (and
        // an LLGR stale timer it would start) cannot then act by address
        // on the new session: its paths are not marked LLGR stale nor
        // removed, and its prefix counter stays exact (RFC 4486 §4).
        let svc = make_grpc_service();
        let (global, tables) = (svc.global.clone(), svc.tables.clone());
        let addr: IpAddr = LOOPBACK_PEER.parse().unwrap();
        add_dynamic_group(&global, true).await;

        let mut s1 = dynamic_gr_session(&global, &tables).await;
        let ctx1 = s1.context.clone();
        assert!(!gr_announce(&mut s1, "198.51.100.0/24").await);
        assert!(!gr_announce(&mut s1, "198.51.100.1/32").await);
        gr_close(&mut s1, &global).await;
        let old_restart = ctx1
            .lock()
            .unwrap()
            .gr_restart_token
            .expect("restart timer armed");

        // The peer comes back before the Restart Time.
        let mut s2 = dynamic_gr_session(&global, &tables).await;
        assert!(!gr_announce(&mut s2, "198.51.100.0/24").await, "re-send");
        assert!(!gr_announce(&mut s2, "203.0.113.0/24").await);
        let s2_source = s2.source[&Family::IPV4].clone();
        assert_eq!(gr_counter(&s2), 3, "seeded with the stale prefixes");

        // The old session's timers fire.
        gr_restart_timer_expired(ctx1.clone(), tables.clone(), addr, old_restart).await;
        let old_llst: Vec<(Family, u64)> = ctx1
            .lock()
            .unwrap()
            .llgr_timer_tokens
            .iter()
            .map(|(f, t)| (*f, *t))
            .collect();
        for (family, token) in old_llst {
            llgr_timer_expired(ctx1.clone(), tables.clone(), addr, family, token).await;
        }

        assert!(
            !s2_source.is_llgr_stale(),
            "the new session's Source marked LLGR stale"
        );
        assert!(!s2_source.is_stale());
        assert_eq!(
            held_by_at(&tables, addr, &s2_source),
            vec!["198.51.100.0/24", "203.0.113.0/24"],
            "the new session's paths removed"
        );
        assert_eq!(
            gr_counter(&s2),
            rib_prefixes_at(&tables, addr),
            "prefix counter distorted"
        );
        assert!(
            Arc::ptr_eq(&ctx1, &s2.context),
            "the restarting dynamic peer was replaced"
        );
    }

    #[tokio::test]
    async fn dynamic_peer_removed_once_its_graceful_restart_ends() {
        // SEC-C02 (J2): the dynamic neighbor is kept while it restarts (GR,
        // then the LLGR stale period), and removed when the last of its
        // stale periods ends without it coming back.
        let svc = make_grpc_service();
        let (global, tables) = (svc.global.clone(), svc.tables.clone());
        let addr: IpAddr = LOOPBACK_PEER.parse().unwrap();
        add_dynamic_group(&global, true).await;
        let mut s1 = dynamic_gr_session(&global, &tables).await;
        let context = s1.context.clone();
        assert!(!gr_announce(&mut s1, "198.51.100.0/24").await);
        gr_close(&mut s1, &global).await;
        assert!(
            global.read().await.peers.contains_key(&addr),
            "dynamic peer removed while it restarts"
        );

        let token = context.lock().unwrap().gr_restart_token.unwrap();
        gr_restart_timer_expired(context.clone(), tables.clone(), addr, token).await;
        assert!(
            global.read().await.peers.contains_key(&addr),
            "dynamic peer removed in its LLGR stale period"
        );
        assert_eq!(rib_prefixes_at(&tables, addr), 1);

        let llst = context.lock().unwrap().llgr_timer_tokens[&Family::IPV4];
        llgr_timer_expired(context.clone(), tables.clone(), addr, Family::IPV4, llst).await;
        assert_eq!(rib_prefixes_at(&tables, addr), 0);
        assert!(
            !global.read().await.peers.contains_key(&addr),
            "dynamic peer kept after its graceful restart ended"
        );
    }

    #[tokio::test]
    async fn disable_or_delete_peer_purges_restarting_peer() {
        // SEC-C04 (J5), RFC 9494 §4.2 / RFC 4724 §4.2: DisablePeer or
        // DeletePeer of a GR + LLGR peer whose restart is in progress ends
        // the helper state at once, under the teardown gate: its stale
        // routes go, every GR / LLGR timer stops, and no LLGR stale period
        // starts for a peer that is not coming back.
        for delete in [false, true] {
            let svc = make_grpc_service();
            let addr: IpAddr = GR_PEER.parse().unwrap();
            let context = {
                let mut g = svc.global.write().await;
                let mut params = default_peer_params(addr);
                params.expected_remote_asn = 65002;
                params.passive = true;
                params.families.insert(Family::IPV4, 0);
                params.graceful_restart = Some(GrPeerConfig {
                    restart_time: 90,
                    notification_enabled: false,
                    families: vec![Family::IPV4],
                    stale_routes_time: DEFAULT_STALE_ROUTES_TIME,
                    deferral_time: 0,
                });
                g.add_peer(params, None).unwrap();
                g.peers[&addr].context.clone()
            };
            let mut s1 = gr_prefix_session(&svc.tables, &context, 10);
            s1.negotiated_gr = Some(gr_negotiated(false));
            s1.negotiated_llgr = Some(NegotiatedLlgr {
                families: vec![(Family::IPV4, Duration::from_secs(3600))],
            });
            assert!(!gr_announce(&mut s1, "198.51.100.0/24").await);
            assert!(!gr_announce(&mut s1, "198.51.100.1/32").await);
            gr_teardown(
                &mut s1,
                &svc.tables,
                &context,
                crate::fsm::SessionDownReason::IoError,
                false,
            )
            .await;
            assert!(context.lock().unwrap().gr_state.is_peer_restarting());
            assert_eq!(gr_rib_stats(&svc.tables), (2, 2));

            if delete {
                svc.delete_peer(tonic::Request::new(api::DeletePeerRequest {
                    address: GR_PEER.to_string(),
                    ..Default::default()
                }))
                .await
                .unwrap();
            } else {
                svc.disable_peer(tonic::Request::new(api::DisablePeerRequest {
                    address: GR_PEER.to_string(),
                    ..Default::default()
                }))
                .await
                .unwrap();
            }
            // A timer task the call may have fired runs now.
            gr_settle().await;

            let label = if delete { "DeletePeer" } else { "DisablePeer" };
            let ctx = context.lock().unwrap();
            assert!(
                ctx.llgr_family_timers.is_empty() && ctx.llgr_timer_tokens.is_empty(),
                "{label}: an LLGR stale period started"
            );
            assert!(!ctx.gr_state.is_peer_restarting(), "{label}: GR state");
            assert!(
                ctx.gr_restart_timer.is_none() && ctx.gr_restart_token.is_none(),
                "{label}: restart timer"
            );
            assert!(
                ctx.stale_timer.is_none() && ctx.stale_timer_token.is_none(),
                "{label}: stale timer"
            );
            drop(ctx);
            assert_eq!(gr_rib_stats(&svc.tables), (0, 0), "{label}: routes kept");
        }
    }

    #[tokio::test]
    async fn consecutive_restart_without_n_keeps_previous_stale_routes_of_llgr_family() {
        // RFC 9494 §4.2 (RFC-C01): GR and LLGR for IPv4, no N-bit. The peer
        // restarts, re-establishes, re-sends one of its two routes and
        // restarts again before End-of-RIB. The route still stale from the
        // first restart MUST NOT be deleted before its Long-Lived Stale
        // Time expires: it is kept, and enters the LLGR stale period with
        // the others when the restart timer expires.
        let addr: IpAddr = GR_PEER.parse().unwrap();
        let global = make_global();
        let tables = make_tables();
        let context = make_context();
        let llgr = || NegotiatedLlgr {
            families: vec![(Family::IPV4, Duration::from_secs(3600))],
        };
        let mut s1 = gr_prefix_session(&tables, &context, 10);
        s1.negotiated_gr = Some(gr_negotiated(false));
        s1.negotiated_llgr = Some(llgr());
        assert!(!gr_announce(&mut s1, "198.51.100.0/24").await);
        assert!(!gr_announce(&mut s1, "198.51.100.1/32").await);
        let s1_source = s1.source[&Family::IPV4].clone();
        gr_teardown(
            &mut s1,
            &tables,
            &context,
            crate::fsm::SessionDownReason::IoError,
            false,
        )
        .await;

        let mut s2 = gr_prefix_session(&tables, &context, 10);
        s2.negotiated_gr = Some(gr_negotiated(false));
        s2.peer_llgr_families = vec![(Family::IPV4, true)];
        gr_establish_with(&mut s2, &global, Some(gr_negotiated(false))).await;
        s2.negotiated_llgr = Some(llgr());
        assert!(!gr_announce(&mut s2, "198.51.100.0/24").await, "re-send");
        let s2_source = s2.source[&Family::IPV4].clone();
        gr_teardown(
            &mut s2,
            &tables,
            &context,
            crate::fsm::SessionDownReason::IoError,
            false,
        )
        .await;
        assert_eq!(
            gr_adj_in_prefixes(&tables),
            vec!["198.51.100.0/24", "198.51.100.1/32"],
            "a previously stale route of an LLGR family deleted before its LLST"
        );
        assert_eq!(gr_held_by(&tables, &s1_source), vec!["198.51.100.1/32"]);

        let token = context.lock().unwrap().gr_restart_token.unwrap();
        gr_restart_timer_expired(context.clone(), tables.clone(), addr, token).await;
        assert!(s1_source.is_llgr_stale() && s2_source.is_llgr_stale());
        assert_eq!(gr_rib_stats(&tables), (2, 2));
        assert!(
            context
                .lock()
                .unwrap()
                .llgr_family_timers
                .contains_key(&Family::IPV4)
        );
    }

    // ---- fix round 3: K1-K5 ----

    #[tokio::test(start_paused = true)]
    async fn consecutive_restarts_without_n_bounded_by_stale_timer_for_llgr_family() {
        // RFC 8538 §4.1 / §9 (RFC-C08, K1): GR and LLGR for IPv4, no
        // N-bit. The peer keeps flapping before End-of-RIB, each time back
        // within its Restart Time. The route of the first restart that it
        // never re-sends is kept across the consecutive restarts (RFC 9494
        // §4.2), but not past the stale timer armed at the first
        // re-establishment: by then it is gone or LLGR stale.
        let global = make_global();
        let tables = make_tables();
        let context = make_context();
        let llgr = || NegotiatedLlgr {
            families: vec![(Family::IPV4, Duration::from_secs(3600))],
        };
        let mut s1 = gr_prefix_session(&tables, &context, 10);
        s1.negotiated_gr = Some(gr_negotiated(false));
        s1.negotiated_llgr = Some(llgr());
        assert!(!gr_announce(&mut s1, "198.51.100.0/24").await);
        assert!(!gr_announce(&mut s1, "198.51.100.1/32").await);
        let s1_source = s1.source[&Family::IPV4].clone();
        gr_teardown(
            &mut s1,
            &tables,
            &context,
            crate::fsm::SessionDownReason::IoError,
            false,
        )
        .await;

        let reconnect = || async {
            let mut s = gr_prefix_session(&tables, &context, 10);
            s.negotiated_gr = Some(gr_negotiated(false));
            s.peer_llgr_families = vec![(Family::IPV4, true)];
            gr_establish_with(&mut s, &global, Some(gr_negotiated(false))).await;
            s.negotiated_llgr = Some(llgr());
            assert!(!gr_announce(&mut s, "198.51.100.0/24").await, "re-send");
            s
        };
        // The first re-establishment arms the stale timer.
        let start = tokio::time::Instant::now();
        let mut s = reconnect().await;
        for _ in 0..2 {
            tokio::time::sleep(Duration::from_secs(50)).await;
            gr_teardown(
                &mut s,
                &tables,
                &context,
                crate::fsm::SessionDownReason::IoError,
                false,
            )
            .await;
            tokio::time::sleep(Duration::from_secs(20)).await;
            s = reconnect().await;
        }
        let live = s.source[&Family::IPV4].clone();

        tokio::time::sleep_until(start + Duration::from_secs(359)).await;
        gr_settle().await;
        assert_eq!(
            gr_held_by(&tables, &s1_source),
            vec!["198.51.100.1/32"],
            "the first restart's route removed before the stale timer"
        );

        tokio::time::sleep_until(start + Duration::from_secs(361)).await;
        gr_settle().await;
        assert!(
            gr_held_by(&tables, &s1_source).is_empty() || s1_source.is_llgr_stale(),
            "the first restart's route outlived the stale timer as GR stale"
        );
        assert_eq!(gr_held_by(&tables, &live), vec!["198.51.100.0/24"]);
        assert!(!live.is_stale() && !live.is_llgr_stale());
    }

    /// Adds `GR_PEER` (passive, IPv4, AS 65002), with GR for IPv4 when
    /// `gr`, and returns its context and shared state.
    async fn add_gr_peer(
        global: &GlobalHandle,
        gr: bool,
    ) -> (Arc<std::sync::Mutex<PeerContext>>, Arc<PeerState>) {
        let addr: IpAddr = GR_PEER.parse().unwrap();
        let mut g = global.write().await;
        let mut params = default_peer_params(addr);
        params.expected_remote_asn = 65002;
        params.passive = true;
        params.families.insert(Family::IPV4, 0);
        if gr {
            params.graceful_restart = Some(GrPeerConfig {
                restart_time: 90,
                notification_enabled: false,
                families: vec![Family::IPV4],
                stale_routes_time: DEFAULT_STALE_ROUTES_TIME,
                deferral_time: 0,
            });
        }
        g.add_peer(params, None).unwrap();
        let peer = &g.peers[&addr];
        (peer.context.clone(), peer.state.clone())
    }

    /// A session of `GR_PEER` on `context` that reached Established and was
    /// registered (`gr_fsm_establish`), with GR for IPv4 when `gr`, and
    /// LLGR too then.
    async fn live_gr_session(
        svc: &GrpcService,
        context: &Arc<std::sync::Mutex<PeerContext>>,
        state: Arc<PeerState>,
        gr: bool,
    ) -> PeerSession {
        let addr: IpAddr = GR_PEER.parse().unwrap();
        let mut s = PeerSession::new_for_test(addr, context.clone(), svc.tables.clone());
        // The Peer's state, which DisablePeer / DeletePeer set admin down.
        s.state = state;
        s.prefix_counters.insert(
            Family::IPV4,
            (10, Arc::new(std::sync::atomic::AtomicU64::new(0))),
        );
        gr_fsm_establish(
            &mut s,
            &svc.global,
            &[Family::IPV4],
            gr.then_some(false),
            true,
        )
        .await;
        if gr {
            s.negotiated_llgr = Some(NegotiatedLlgr {
                families: vec![(Family::IPV4, Duration::from_secs(3600))],
            });
        }
        s
    }

    #[tokio::test]
    async fn delete_and_disable_peer_wait_for_the_gate_without_the_global_lock() {
        // PERF-C05 (K2): DeletePeer and DisablePeer purge the peer's helper
        // state under its teardown gate (held here, as by a long route
        // removal of the peer). They wait for it without the global lock,
        // so the accepts, establishments, End-of-RIBs and gRPC calls of
        // every other peer go on meanwhile.
        for delete in [true, false] {
            let label = if delete { "DeletePeer" } else { "DisablePeer" };
            let svc = make_grpc_service();
            let (context, _) = add_gr_peer(&svc.global, true).await;
            let gate = teardown_gate(&context);
            let held = gate.lock().await;
            let call = async {
                if delete {
                    svc.delete_peer(tonic::Request::new(api::DeletePeerRequest {
                        address: GR_PEER.to_string(),
                        ..Default::default()
                    }))
                    .await
                    .map(drop)
                } else {
                    svc.disable_peer(tonic::Request::new(api::DisablePeerRequest {
                        address: GR_PEER.to_string(),
                        ..Default::default()
                    }))
                    .await
                    .map(drop)
                }
            };
            tokio::pin!(call);
            assert!(
                tokio::time::timeout(Duration::from_millis(100), &mut call)
                    .await
                    .is_err(),
                "{label}: did not wait for the teardown gate"
            );
            assert!(
                svc.global.try_write().is_ok(),
                "{label}: the global lock is held while waiting for the peer's teardown gate"
            );
            drop(held);
            tokio::time::timeout(Duration::from_secs(5), call)
                .await
                .unwrap_or_else(|_| panic!("{label}: stuck after the gate was released"))
                .unwrap();
        }
    }

    #[tokio::test]
    async fn deleted_peer_session_ending_later_starts_no_graceful_restart() {
        // SEC-C07 (K3), RFC 4724 §4.2 / RFC 9494 §4.2: DeletePeer while the
        // peer's GR + LLGR session is still up; that session ends only
        // afterwards, with an I/O error that GR and LLGR would apply to. The
        // deleted peer is not coming back: no GR or LLGR state starts on its
        // context, and none of its routes is left.
        let svc = make_grpc_service();
        let addr: IpAddr = GR_PEER.parse().unwrap();
        let (context, state) = add_gr_peer(&svc.global, true).await;
        let mut s1 = live_gr_session(&svc, &context, state, true).await;
        assert!(!gr_announce(&mut s1, "198.51.100.0/24").await);
        assert!(!gr_announce(&mut s1, "198.51.100.1/32").await);
        assert_eq!(gr_rib_stats(&svc.tables), (2, 2));

        svc.delete_peer(tonic::Request::new(api::DeletePeerRequest {
            address: GR_PEER.to_string(),
            ..Default::default()
        }))
        .await
        .unwrap();
        gr_close(&mut s1, &svc.global).await;
        gr_settle().await;

        let ctx = context.lock().unwrap();
        assert!(
            !ctx.gr_state.is_peer_restarting(),
            "GR state started on the deleted peer's context"
        );
        assert!(ctx.gr_restart_timer.is_none() && ctx.gr_restart_token.is_none());
        assert!(ctx.llgr_family_timers.is_empty() && ctx.llgr_timer_tokens.is_empty());
        assert!(ctx.stale_timer.is_none() && ctx.stale_timer_token.is_none());
        drop(ctx);
        assert_eq!(
            gr_rib_stats(&svc.tables),
            (0, 0),
            "routes of the deleted peer left"
        );
        assert!(
            !svc.tables.is_peer_registered(addr),
            "the deleted peer's dead event channel left registered"
        );
    }

    #[tokio::test]
    async fn late_teardown_of_deleted_peer_leaves_readded_peer_alone() {
        // SEC-C08 (K3), RFC 4271 §8.2.2: S1 of a deleted peer ends only
        // after the peer was added again for the same address and its new
        // session S2 is up. S1's teardown is its own: S2's event channel
        // stays registered, S2's paths stay, and S2's prefix counter still
        // matches the RIB (RFC 4486 §4).
        let svc = make_grpc_service();
        let addr: IpAddr = GR_PEER.parse().unwrap();
        let (ctx1, state1) = add_gr_peer(&svc.global, false).await;
        let mut s1 = live_gr_session(&svc, &ctx1, state1, false).await;
        assert!(!gr_announce(&mut s1, "198.51.100.0/24").await);
        let s1_source = s1.source[&Family::IPV4].clone();

        svc.delete_peer(tonic::Request::new(api::DeletePeerRequest {
            address: GR_PEER.to_string(),
            ..Default::default()
        }))
        .await
        .unwrap();
        let (ctx2, state2) = add_gr_peer(&svc.global, false).await;
        assert!(!Arc::ptr_eq(&ctx1, &ctx2));
        let mut s2 = live_gr_session(&svc, &ctx2, state2, false).await;
        assert!(!gr_announce(&mut s2, "203.0.113.0/24").await);
        let s2_source = s2.source[&Family::IPV4].clone();

        // S1 ends late.
        gr_close(&mut s1, &svc.global).await;
        gr_settle().await;
        assert!(
            svc.tables.is_peer_registered(addr),
            "S2's event channel removed by S1's late teardown"
        );
        assert_eq!(
            gr_held_by(&svc.tables, &s2_source),
            vec!["203.0.113.0/24"],
            "S2's paths removed by S1's late teardown"
        );
        assert!(gr_held_by(&svc.tables, &s1_source).is_empty());
        assert_eq!(gr_counter(&s2), gr_rib_prefixes(&svc.tables));
        let g = svc.global.read().await;
        assert!(Arc::ptr_eq(&g.peers[&addr].context, &ctx2));
    }

    #[tokio::test]
    async fn kept_dynamic_peer_goes_with_its_dynamic_range() {
        // SEC-C10 (K4), NIST 800-53 AC-3: a dynamic neighbor kept for its
        // graceful restart does not outlive the removal of the dynamic
        // range that admitted it. DeleteDynamicNeighbor purges and removes
        // it, and its next connection is refused.
        let svc = make_grpc_service();
        let (global, tables) = (svc.global.clone(), svc.tables.clone());
        let addr: IpAddr = LOOPBACK_PEER.parse().unwrap();
        add_dynamic_group(&global, true).await;
        let mut s1 = dynamic_gr_session(&global, &tables).await;
        let context = s1.context.clone();
        assert!(!gr_announce(&mut s1, "198.51.100.0/24").await);
        gr_close(&mut s1, &global).await;
        assert!(global.read().await.peers.contains_key(&addr), "kept for GR");

        svc.delete_dynamic_neighbor(tonic::Request::new(api::DeleteDynamicNeighborRequest {
            prefix: "127.0.0.0/8".to_string(),
            peer_group: "dyn".to_string(),
        }))
        .await
        .unwrap();
        gr_settle().await;
        assert!(
            !global.read().await.peers.contains_key(&addr),
            "the kept dynamic neighbor outlived its dynamic range"
        );
        assert_eq!(rib_prefixes_at(&tables, addr), 0, "its routes kept");
        assert!(!context.lock().unwrap().helper_pending());
        let (_client, server) = loopback_pair().await;
        assert!(
            accept_connection(&global, &tables, server, crate::fsm::Role::Passive)
                .await
                .is_none(),
            "its reconnect accepted"
        );

        // `accept_connection` checks the range too: a kept dynamic neighbor
        // whose range is gone is refused, whatever removed the range.
        global
            .write()
            .await
            .add_dynamic_neighbor("dyn", packet::IpNet::from_str("127.0.0.0/8").unwrap())
            .unwrap();
        let mut s2 = dynamic_gr_session(&global, &tables).await;
        gr_close(&mut s2, &global).await;
        assert!(global.read().await.peers.contains_key(&addr), "kept for GR");
        global
            .write()
            .await
            .peer_group
            .get_mut("dyn")
            .unwrap()
            .dynamic_peers
            .clear();
        let (_client, server) = loopback_pair().await;
        assert!(
            accept_connection(&global, &tables, server, crate::fsm::Role::Passive)
                .await
                .is_none(),
            "a kept dynamic neighbor accepted without a dynamic range"
        );
    }

    // ---- fix round 4: L1 (BMP Peer Down), L2, L3, L4 ----

    /// The BMP Peer Up and Peer Down events of `addr` queued on `rx`, in
    /// order: "up", or "down" with the reason ("local 6/3" for a local
    /// NOTIFICATION, "local 6/9(6/3)" for a Hard Reset carrying 6/3).
    fn bmp_peer_events(
        rx: &mut mpsc::UnboundedReceiver<crate::table_manager::BgpEvent>,
        addr: IpAddr,
    ) -> Vec<String> {
        use crate::table_manager::BgpEvent;
        let notification = |m: &bgp::Message| match m {
            bgp::Message::Notification(n) => match n.hard_reset_cause() {
                Some(c) => format!(
                    "6/9({}/{})",
                    c.notification_code(),
                    c.notification_subcode()
                ),
                None => format!("{}/{}", n.notification_code(), n.notification_subcode()),
            },
            _ => "not a NOTIFICATION".to_string(),
        };
        let mut out = Vec::new();
        while let Ok(event) = rx.try_recv() {
            match event {
                BgpEvent::PeerUp(d) if d.peer_addr == addr => out.push("up".to_string()),
                BgpEvent::PeerDown(d) if d.peer_addr == addr => out.push(match &d.reason {
                    bmp::PeerDownReason::LocalNotification(m) => {
                        format!("down local {}", notification(m))
                    }
                    bmp::PeerDownReason::RemoteNotification(m) => {
                        format!("down remote {}", notification(m))
                    }
                    bmp::PeerDownReason::LocalFsm(c) => format!("down fsm {c}"),
                    bmp::PeerDownReason::RemoteUnexpected => "down remote unexpected".to_string(),
                    bmp::PeerDownReason::Deconfigured => "down deconfigured".to_string(),
                }),
                _ => {}
            }
        }
        out
    }

    /// Ends `session` through `close_session` as the close channel of a
    /// deleted or stopped peer does (`CloseReason::SendMessage` of 6/3).
    async fn close_as_deconfigured(session: &mut PeerSession, global: &GlobalHandle) {
        let end = SessionEnd {
            reason: Some(crate::fsm::SessionDownReason::AdminShutdown),
            notification: Some(bgp::Message::Notification(
                rustybgp_packet::Notification::CeasePeerDeconfigured,
            )),
            stream: None,
        };
        let (active_conn_tx, _active_conn_rx) = mpsc::unbounded_channel();
        session.close_session(end, global, active_conn_tx).await;
    }

    /// `GR_PEER` added with GR for IPv4 and a session of it Established,
    /// with the N-bit negotiated when `n_bit` (`gr_fsm_establish`).
    async fn established_gr_peer(
        svc: &GrpcService,
        n_bit: bool,
    ) -> (Arc<std::sync::Mutex<PeerContext>>, PeerSession) {
        let addr: IpAddr = GR_PEER.parse().unwrap();
        let (context, state) = add_gr_peer(&svc.global, true).await;
        let mut s = PeerSession::new_for_test(addr, context.clone(), svc.tables.clone());
        s.state = state;
        gr_fsm_establish(&mut s, &svc.global, &[Family::IPV4], Some(n_bit), true).await;
        (context, s)
    }

    #[tokio::test]
    async fn established_session_stores_negotiated_families_for_bmp() {
        // RFC-C21 (QA round 5c), RFC 7854 §3.3 / §5, RFC 4724 §2: region 1
        // stores the session codec's families before `session_addrs`, and
        // `Peer::bmp_peer_up` returns them (4th element), so the initial
        // dump ends with an End-of-RIB per negotiated family. The session's
        // end (`clear_session_state`) clears them with the addresses.
        let svc = make_grpc_service();
        let addr: IpAddr = GR_PEER.parse().unwrap();
        let local_id = Ipv4Addr::new(192, 0, 2, 1);
        let (context, state) = add_gr_peer(&svc.global, false).await;
        {
            let g = svc.global.read().await;
            assert!(g.peers[&addr].bmp_peer_up(local_id).is_none());
            assert!(state.negotiated_families.load().is_none());
        }

        let mut s = PeerSession::new_for_test(addr, context.clone(), svc.tables.clone());
        s.state = state.clone();
        gr_fsm_establish(
            &mut s,
            &svc.global,
            &[Family::IPV4, Family::IPV6],
            None,
            true,
        )
        .await;
        let codec_families: Vec<Family> = s.codec.families_iter().collect();
        assert_eq!(codec_families.len(), 2, "{codec_families:?}");
        assert!(codec_families.contains(&Family::IPV4));
        assert!(codec_families.contains(&Family::IPV6));
        {
            let g = svc.global.read().await;
            let (up_addr, _header, msg, families) = g.peers[&addr]
                .bmp_peer_up(local_id)
                .expect("an Established peer has a BMP Peer Up");
            assert_eq!(up_addr, addr);
            assert!(matches!(msg, bmp::Message::PeerUp { .. }));
            assert_eq!(
                families, codec_families,
                "bmp_peer_up must return the session's negotiated families"
            );
        }

        gr_close(&mut s, &svc.global).await;
        gr_settle().await;
        {
            let g = svc.global.read().await;
            assert!(
                g.peers[&addr].bmp_peer_up(local_id).is_none(),
                "a Peer Up for an ended session"
            );
        }
        assert!(
            state.negotiated_families.load().is_none(),
            "clear_session_state left the ended session's families"
        );
    }

    #[tokio::test]
    async fn deleted_established_peer_gets_one_bmp_peer_down() {
        // L1 (RFC-C10 / SEC-C16), RFC 7854 §4.9: DeletePeer of a peer whose
        // session is Established sends one BMP Peer Down, reason 1 (the
        // local system closed the session) with the Cease the session is
        // closed with: 6/3, or under the N-bit a Hard Reset carrying it
        // (RFC 8538 §4, RFC-008).
        let addr: IpAddr = GR_PEER.parse().unwrap();
        for n_bit in [false, true] {
            let svc = make_grpc_service();
            let mut sub = svc.tables.subscribe(false);
            let (_context, _s1) = established_gr_peer(&svc, n_bit).await;
            assert_eq!(bmp_peer_events(&mut sub.rx, addr), ["up"], "N={n_bit}");
            svc.delete_peer(tonic::Request::new(api::DeletePeerRequest {
                address: GR_PEER.to_string(),
                ..Default::default()
            }))
            .await
            .unwrap();
            let want = if n_bit {
                "down local 6/9(6/3)"
            } else {
                "down local 6/3"
            };
            assert_eq!(
                bmp_peer_events(&mut sub.rx, addr),
                [want],
                "N={n_bit}: the deleted Established peer's BMP Peer Down"
            );
        }
    }

    #[tokio::test]
    async fn deleted_peer_late_session_end_sends_no_second_bmp_peer_down() {
        // L1 (RFC-C10, K3), RFC 7854 §4.9: the deleted peer's session reads
        // its close only after DeletePeer sent the Peer Down. Its end sends
        // none: one Peer Down per Peer Up.
        let addr: IpAddr = GR_PEER.parse().unwrap();
        let svc = make_grpc_service();
        let mut sub = svc.tables.subscribe(false);
        let (_context, mut s1) = established_gr_peer(&svc, false).await;
        svc.delete_peer(tonic::Request::new(api::DeletePeerRequest {
            address: GR_PEER.to_string(),
            ..Default::default()
        }))
        .await
        .unwrap();
        assert_eq!(
            bmp_peer_events(&mut sub.rx, addr),
            ["up", "down local 6/3"],
            "the Peer Down at DeletePeer"
        );
        close_as_deconfigured(&mut s1, &svc.global).await;
        gr_settle().await;
        assert_eq!(
            bmp_peer_events(&mut sub.rx, addr),
            Vec::<String>::new(),
            "a second Peer Down at the deleted session's late end"
        );
    }

    #[tokio::test]
    async fn stopped_established_peer_gets_one_bmp_peer_down() {
        // L1 (SEC-C16), RFC 7854 §4.9: StopBgp without GR retires every
        // peer (K8); the session's end, on the close StopBgp sent, still
        // reports the peer down, once, with the Cease it sent.
        let addr: IpAddr = GR_PEER.parse().unwrap();
        for n_bit in [false, true] {
            let svc = make_grpc_service();
            let mut sub = svc.tables.subscribe(false);
            let (_context, mut s1) = established_gr_peer(&svc, n_bit).await;
            svc.stop_bgp(tonic::Request::new(api::StopBgpRequest {
                allow_graceful_restart: false,
            }))
            .await
            .unwrap();
            close_as_deconfigured(&mut s1, &svc.global).await;
            gr_settle().await;
            let want = if n_bit {
                "down local 6/9(6/3)"
            } else {
                "down local 6/3"
            };
            assert_eq!(
                bmp_peer_events(&mut sub.rx, addr),
                ["up", want],
                "N={n_bit}: the stopped Established peer's BMP Peer Down"
            );
        }
    }

    #[tokio::test]
    async fn readded_peer_bmp_peer_up_and_down_unaffected_by_deleted_session() {
        // L1 (RFC-C10, SEC-C08 / K3), RFC 7854 §4.9: delete, re-add, S2 up,
        // then S1's late end, then S2's end. The station sees each session
        // up and down once, in order; S1's late end does not report the
        // re-added peer down.
        let addr: IpAddr = GR_PEER.parse().unwrap();
        let svc = make_grpc_service();
        let mut sub = svc.tables.subscribe(false);
        let (ctx1, state1) = add_gr_peer(&svc.global, false).await;
        let mut s1 = live_gr_session(&svc, &ctx1, state1, false).await;
        svc.delete_peer(tonic::Request::new(api::DeletePeerRequest {
            address: GR_PEER.to_string(),
            ..Default::default()
        }))
        .await
        .unwrap();
        assert_eq!(
            bmp_peer_events(&mut sub.rx, addr),
            ["up", "down local 6/3"],
            "S1: no Peer Down at DeletePeer"
        );
        let (ctx2, state2) = add_gr_peer(&svc.global, false).await;
        let mut s2 = live_gr_session(&svc, &ctx2, state2, false).await;
        assert_eq!(bmp_peer_events(&mut sub.rx, addr), ["up"], "S2's Peer Up");

        close_as_deconfigured(&mut s1, &svc.global).await;
        gr_settle().await;
        assert_eq!(
            bmp_peer_events(&mut sub.rx, addr),
            Vec::<String>::new(),
            "S1's late end reported the re-added peer down"
        );
        gr_close(&mut s2, &svc.global).await;
        gr_settle().await;
        assert_eq!(
            bmp_peer_events(&mut sub.rx, addr),
            ["down remote unexpected"],
            "S2's own Peer Down"
        );
    }

    #[tokio::test]
    async fn session_established_after_delete_is_closed_without_peer_up() {
        // L3 (SEC-C15), RFC 4271 §8.2.2, RFC 7854 §4.10: a session of the
        // peer is in OpenConfirm when DeletePeer retires its context; the
        // peer's KEEPALIVE then arrives. The session must not establish on
        // the retired context: no BMP Peer Up, no event channel, no UPDATE
        // to the peer, and it is closed as the deleted peer's: Cease 6/3, a
        // Hard Reset carrying it under the N-bit (RFC 8538 §4).
        for n_bit in [false, true] {
            let svc = make_grpc_service();
            let mut sub = svc.tables.subscribe(false);
            let (mut client, server) = loopback_pair().await;
            let addr = client.local_addr().unwrap().ip();
            {
                let mut g = svc.global.write().await;
                let mut params = default_peer_params(addr);
                params.expected_remote_asn = 65002;
                params.passive = true;
                params.families.insert(Family::IPV4, 0);
                params.graceful_restart = Some(GrPeerConfig {
                    restart_time: 90,
                    notification_enabled: n_bit,
                    families: vec![Family::IPV4],
                    stale_routes_time: DEFAULT_STALE_ROUTES_TIME,
                    deferral_time: 0,
                });
                g.add_peer(params, None).unwrap();
            }
            let task = passive_session_open_confirm(
                &svc,
                &mut client,
                server,
                vec![gr_cap(if n_bit { 0x4 } else { 0 }, &[Family::IPV4])],
            )
            .await;
            let context = svc.global.read().await.peers[&addr].context.clone();

            // DeletePeer retires the context, then waits for the teardown
            // gate (its purge) behind the test.
            let gate = teardown_gate(&context);
            let held = gate.lock().await;
            let delete = svc.delete_peer(tonic::Request::new(api::DeletePeerRequest {
                address: addr.to_string(),
                ..Default::default()
            }));
            tokio::pin!(delete);
            assert!(
                tokio::time::timeout(Duration::from_millis(100), &mut delete)
                    .await
                    .is_err()
            );
            assert!(context.lock().unwrap().retired);

            // The peer's KEEPALIVE: the FSM is Established and region 1
            // waits for the gate (current-thread runtime: the session task
            // yielded there).
            client.write_all(&frame(4, &[])).await.unwrap();
            tokio::time::timeout(Duration::from_secs(5), async {
                loop {
                    let state = {
                        let ctx = context.lock().unwrap();
                        let arb = ctx.conn_arbiter.lock().unwrap();
                        arb.fsm().state(crate::fsm::Role::Passive)
                    };
                    if state == SessionState::Established {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .expect("the KEEPALIVE was not processed");
            drop(held);
            tokio::time::timeout(Duration::from_secs(5), delete)
                .await
                .expect("DeletePeer stuck")
                .unwrap();

            let (kinds, body) = tokio::time::timeout(Duration::from_secs(5), async {
                let mut kinds = Vec::new();
                loop {
                    let wire = read_frame(&mut client).await;
                    if wire[18] == 3 {
                        break (kinds, wire[19..].to_vec());
                    }
                    kinds.push(wire[18]);
                }
            })
            .await
            .expect("no NOTIFICATION");
            assert_eq!(
                bmp_peer_events(&mut sub.rx, addr),
                Vec::<String>::new(),
                "N={n_bit}: a BMP Peer Up for a session of the deleted peer"
            );
            assert!(
                !kinds.contains(&2),
                "N={n_bit}: UPDATE sent on the deleted peer's session"
            );
            let want = if n_bit { vec![6, 9, 6, 3] } else { vec![6, 3] };
            assert_eq!(body, want, "N={n_bit}");
            assert!(context.lock().unwrap().live.is_none(), "N={n_bit}");
            drop(client);
            tokio::time::timeout(Duration::from_secs(5), task)
                .await
                .expect("session task did not end")
                .unwrap();
            assert!(!svc.tables.is_peer_registered(addr), "N={n_bit}");
            assert_eq!(rib_prefixes_at(&svc.tables, addr), 0, "N={n_bit}");
        }
    }

    /// Accepts every route, and makes its users read the RPKI table.
    fn accept_rpki_policy() -> Arc<table::PolicyAssignment> {
        Arc::new(table::PolicyAssignment {
            name: Arc::from("accept-rpki"),
            disposition: table::Disposition::Accept,
            policies: vec![],
            needs_rpki: true,
        })
    }

    #[test]
    fn on_established_waits_for_a_shard_without_the_rpki_lock() {
        // Lock order of `TableManager::rpki`. The test keeps shard 1 locked;
        // once the peer is registered in shard 0, all `on_established` has
        // left to do is to wait for shard 1.
        let addr: IpAddr = GR_PEER.parse().unwrap();
        let tables: TableHandle = Arc::new(TableManager::new(2));
        tables.export_policy.store(Some(accept_rpki_policy()));
        let shard1 = tables.shards[1].lock().unwrap();
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let t = tables.clone();
        std::thread::spawn(move || {
            // The session's timers need a runtime.
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let _guard = rt.enter();
            let mut s = PeerSession::new_for_test(addr, make_context(), t);
            s.codec
                .set_family(Family::IPV4, bgp::FamilyState::default());
            s.state.remote_cap.store(Some(Arc::new(vec![])));
            let local: SocketAddr = "192.0.2.1:179".parse().unwrap();
            let remote: SocketAddr = "192.0.2.2:40000".parse().unwrap();
            rt.block_on(s.on_established(local, remote));
            let _ = done_tx.send(());
        });
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while !tables.is_peer_registered_in(0, addr) {
            assert!(
                std::time::Instant::now() < deadline,
                "on_established did not register the peer in shard 0"
            );
            std::thread::sleep(Duration::from_millis(1));
        }
        let rpki_free = tables.rpki.try_write().is_ok();
        drop(shard1);
        done_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("on_established did not end");
        assert!(rpki_free, "RPKI lock held while waiting for a shard lock");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn session_retired_after_enter_live_session_is_closed_without_peer_up() {
        // RFC-C15 (the L3 late window; SEC-C15), RFC 4271 §8.2.2, RFC 7854
        // §4.10, RFC 8538 §4: DeletePeer retires the context after the
        // session's `enter_live_session` succeeded (generation, `live`, GR
        // and RTC input given) but before region 1's recording section. The
        // `retired` re-check there must refuse the session: no BMP Peer Up,
        // no Loc-RIB dump and no End-of-RIB to the peer, the GR / RTC
        // effects dropped (no RTC End-of-RIB timer; no GR timer or helper
        // state), and Cease 6/3, a Hard Reset carrying it under the N-bit.
        //
        // The window is made deterministic with the RPKI table's std
        // RwLock, which `on_established` reads (no await) after
        // `enter_live_session`, under a shard lock, when the export policy
        // needs it: a thread of the test holds its write lock,
        // so the session task blocks there on its worker, holding the
        // teardown gate. The test waits until `live` is set, runs DeletePeer
        // up to its gate wait (the retire is done by then), then releases
        // the lock. Multi-threaded runtime, as in production (`main.rs`).
        // While the worker is blocked it may be the one that drove the I/O
        // and time driver, so nothing in the window uses tokio time: the
        // test thread (not a worker) polls with `std::thread::sleep`, and
        // DeletePeer is polled once by hand.
        for n_bit in [false, true] {
            let svc = make_grpc_service();
            // A Loc-RIB route, so that the initial dump is not empty.
            svc.add_path(tonic::Request::new(api::AddPathRequest {
                path: Some(ipv4_path("10.1.0.0", 24, "10.0.0.1")),
                ..Default::default()
            }))
            .await
            .unwrap();
            svc.tables.export_policy.store(Some(accept_rpki_policy()));
            let mut sub = svc.tables.subscribe(false);
            let (mut client, server) = loopback_pair().await;
            let addr = client.local_addr().unwrap().ip();
            {
                let mut g = svc.global.write().await;
                let mut params = default_peer_params(addr);
                params.expected_remote_asn = 65002;
                params.passive = true;
                // RTC with a VPN family: the establishment arms the RTC
                // End-of-RIB timer through `RtcSessionEstablished`.
                for family in [Family::IPV4, Family::RTC, Family::IPV4_VPN] {
                    params.families.insert(family, 0);
                }
                params.graceful_restart = Some(GrPeerConfig {
                    restart_time: 90,
                    notification_enabled: n_bit,
                    families: vec![Family::IPV4],
                    stale_routes_time: DEFAULT_STALE_ROUTES_TIME,
                    deferral_time: 0,
                });
                g.add_peer(params, None).unwrap();
            }
            let task = passive_session_open_confirm(
                &svc,
                &mut client,
                server,
                vec![
                    packet::Capability::MultiProtocol(Family::RTC),
                    packet::Capability::MultiProtocol(Family::IPV4_VPN),
                    gr_cap(if n_bit { 0x4 } else { 0 }, &[Family::IPV4]),
                ],
            )
            .await;
            let context = svc.global.read().await.peers[&addr].context.clone();

            // The RPKI write lock, held by a thread of the test.
            let (held_tx, held_rx) = std::sync::mpsc::channel::<()>();
            let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
            let tables = svc.tables.clone();
            let holder = std::thread::spawn(move || {
                let _rpki = tables.rpki.write().unwrap();
                held_tx.send(()).unwrap();
                let _ = release_rx.recv();
            });
            held_rx.recv().unwrap();

            // The peer's KEEPALIVE: region 1 runs `enter_live_session`
            // (`live` set), then blocks in `on_established`.
            client.write_all(&frame(4, &[])).await.unwrap();
            let deadline = std::time::Instant::now() + Duration::from_secs(5);
            loop {
                let live = context.lock().unwrap().live.is_some();
                if live {
                    break;
                }
                assert!(
                    std::time::Instant::now() < deadline,
                    "N={n_bit}: enter_live_session did not run"
                );
                std::thread::sleep(Duration::from_millis(10));
            }
            assert_eq!(
                bmp_peer_events(&mut sub.rx, addr),
                Vec::<String>::new(),
                "N={n_bit}: precondition, no Peer Up before the recording section"
            );
            {
                let ctx = context.lock().unwrap();
                assert!(!ctx.retired, "N={n_bit}: precondition");
                assert!(ctx.bmp_peer_up.is_none(), "N={n_bit}: precondition");
                assert!(
                    ctx.rtc_state.is_awaiting_eor(),
                    "N={n_bit}: precondition, the RTC input was given"
                );
            }

            // DeletePeer retires the context, then waits for the teardown
            // gate (its purge) that the session holds: one poll runs it to
            // that wait (the global lock is free).
            let delete = svc.delete_peer(tonic::Request::new(api::DeletePeerRequest {
                address: addr.to_string(),
                ..Default::default()
            }));
            tokio::pin!(delete);
            assert!(
                delete
                    .as_mut()
                    .poll(&mut std::task::Context::from_waker(std::task::Waker::noop()))
                    .is_pending(),
                "N={n_bit}: DeletePeer did not wait for the gate"
            );
            {
                let ctx = context.lock().unwrap();
                assert!(
                    ctx.retired,
                    "N={n_bit}: precondition, retired in the window"
                );
                assert!(ctx.live.is_none(), "N={n_bit}: precondition");
            }
            release_tx.send(()).unwrap();
            holder.join().unwrap();
            tokio::time::timeout(Duration::from_secs(5), delete)
                .await
                .expect("DeletePeer stuck")
                .unwrap();

            let (kinds, body) = tokio::time::timeout(Duration::from_secs(5), async {
                let mut kinds = Vec::new();
                loop {
                    let wire = read_frame(&mut client).await;
                    if wire[18] == 3 {
                        break (kinds, wire[19..].to_vec());
                    }
                    kinds.push(wire[18]);
                }
            })
            .await
            .expect("no NOTIFICATION");
            assert_eq!(
                bmp_peer_events(&mut sub.rx, addr),
                Vec::<String>::new(),
                "N={n_bit}: a BMP Peer Up for a session retired in the late window"
            );
            assert!(
                !kinds.contains(&2),
                "N={n_bit}: UPDATE (Loc-RIB dump or End-of-RIB) sent on the deleted peer's session: {kinds:?}"
            );
            let want = if n_bit { vec![6, 9, 6, 3] } else { vec![6, 3] };
            assert_eq!(body, want, "N={n_bit}");
            drop(client);
            tokio::time::timeout(Duration::from_secs(5), task)
                .await
                .expect("session task did not end")
                .unwrap();
            {
                let ctx = context.lock().unwrap();
                assert!(ctx.bmp_peer_up.is_none(), "N={n_bit}: Peer Up recorded");
                assert!(ctx.live.is_none(), "N={n_bit}");
                assert_eq!(
                    (ctx.rtc_eor_token, ctx.rtc_eor_timer.is_some()),
                    (None, false),
                    "N={n_bit}: RTC End-of-RIB timer armed for the deleted peer"
                );
                assert!(!ctx.helper_pending(), "N={n_bit}: GR helper state left");
                assert_eq!(
                    (
                        ctx.gr_restart_token,
                        ctx.stale_timer_token,
                        ctx.llgr_timer_tokens.len()
                    ),
                    (None, None, 0),
                    "N={n_bit}: GR timer left"
                );
            }
            assert!(!svc.tables.is_peer_registered(addr), "N={n_bit}");
            assert_eq!(rib_prefixes_at(&svc.tables, addr), 0, "N={n_bit}");
        }
    }

    #[tokio::test]
    async fn dynamic_peer_up_at_range_removal_is_not_kept_for_gr() {
        // L2 (SEC-C14), RFC 4724 §4.2 / RFC 9494 §4.2, NIST 800-53 AC-3: a
        // dynamic neighbor that is up when its range is removed is left
        // alone; when its session then drops with GR, no range covers it
        // any more, so it is not kept: its helper state is purged and the
        // Peer removed, instead of retaining its routes for the Restart
        // Time plus the LLST with its reconnect refused.
        let svc = make_grpc_service();
        let (global, tables) = (svc.global.clone(), svc.tables.clone());
        let addr: IpAddr = LOOPBACK_PEER.parse().unwrap();
        add_dynamic_group(&global, true).await;
        let mut s1 = dynamic_gr_session(&global, &tables).await;
        let context = s1.context.clone();
        assert!(!gr_announce(&mut s1, "198.51.100.0/24").await);
        svc.delete_dynamic_neighbor(tonic::Request::new(api::DeleteDynamicNeighborRequest {
            prefix: "127.0.0.0/8".to_string(),
            peer_group: "dyn".to_string(),
        }))
        .await
        .unwrap();
        assert!(
            global.read().await.peers.contains_key(&addr),
            "an up dynamic neighbor removed with its range"
        );

        gr_close(&mut s1, &global).await;
        gr_settle().await;
        assert!(
            !global.read().await.peers.contains_key(&addr),
            "kept for GR with no dynamic range covering it"
        );
        assert_eq!(rib_prefixes_at(&tables, addr), 0, "its routes kept");
        let ctx = context.lock().unwrap();
        assert!(!ctx.helper_pending());
        assert!(ctx.gr_restart_timer.is_none() && ctx.gr_restart_token.is_none());
        assert!(ctx.llgr_family_timers.is_empty() && ctx.llgr_timer_tokens.is_empty());
    }

    #[tokio::test]
    async fn update_peer_group_keeps_kept_dynamic_neighbor_routes() {
        // L4 (RFC-C11), RFC 4724 §4.2: an UpdatePeerGroup that leaves the
        // dynamic ranges as they are does not end the graceful restart of
        // the group's kept dynamic neighbor: its routes stay (the rule of
        // K4 and of a config reload: only a neighbor no range covers goes).
        let svc = make_grpc_service();
        let (global, tables) = (svc.global.clone(), svc.tables.clone());
        let addr: IpAddr = LOOPBACK_PEER.parse().unwrap();
        add_dynamic_group(&global, true).await;
        let mut s1 = dynamic_gr_session(&global, &tables).await;
        let context = s1.context.clone();
        assert!(!gr_announce(&mut s1, "198.51.100.0/24").await);
        gr_close(&mut s1, &global).await;
        assert!(global.read().await.peers.contains_key(&addr), "kept for GR");

        svc.update_peer_group(tonic::Request::new(api::UpdatePeerGroupRequest {
            peer_group: Some(api::PeerGroup {
                conf: Some(api::PeerGroupConf {
                    peer_group_name: "dyn".to_string(),
                    peer_asn: 65002,
                    ..Default::default()
                }),
                timers: Some(api::Timers {
                    config: Some(api::TimersConfig {
                        connect_retry: 30,
                        ..Default::default()
                    }),
                    ..Default::default()
                }),
                transport: Some(api::Transport {
                    passive_mode: true,
                    ..Default::default()
                }),
                ..Default::default()
            }),
            ..Default::default()
        }))
        .await
        .unwrap();
        gr_settle().await;
        assert!(
            global.read().await.peers.contains_key(&addr),
            "the kept dynamic neighbor removed by an UpdatePeerGroup that left its range"
        );
        assert_eq!(rib_prefixes_at(&tables, addr), 1, "its stale route flushed");
        assert!(context.lock().unwrap().helper_pending());
    }

    #[tokio::test]
    async fn late_teardown_after_arbiter_swap_keeps_the_new_arbiters_slot() {
        // SEC-C11 (K5), RFC 4271 §8 / §6.8: UpdatePeer swaps the peer's
        // ConnArbiter while S1 still runs, and S2 is accepted on the new
        // arbiter in the same role. S1's teardown clears its own slot, on
        // the arbiter it ran on, and leaves S2's close channel alone.
        let tables = make_tables();
        let context = make_context();
        let mut s1 = gr_prefix_session(&tables, &context, 10);
        let new_arbiter = Arc::new(std::sync::Mutex::new(ConnArbiter::new(
            crate::fsm::PeerFsm::new(
                u32::from(Ipv4Addr::new(1, 0, 0, 1)),
                65001,
                vec![],
                90,
                0,
                FnvHashMap::default(),
            ),
        )));
        let (s2_close_tx, _s2_close_rx) = tokio::sync::oneshot::channel();
        new_arbiter.lock().unwrap().passive_close_tx = Some(s2_close_tx);
        context.lock().unwrap().conn_arbiter = Arc::clone(&new_arbiter);

        gr_teardown(
            &mut s1,
            &tables,
            &context,
            crate::fsm::SessionDownReason::IoError,
            false,
        )
        .await;
        assert!(
            new_arbiter.lock().unwrap().passive_close_tx.is_some(),
            "S2's close channel cleared by S1's teardown"
        );
    }

    #[tokio::test]
    async fn global_lock_check_fires_only_under_a_teardown_gate() {
        // PERF-C05 (K2): the test-build check behind "a gate holder never
        // takes the global lock" panics in a task that holds a teardown
        // gate, and not once the gate is released.
        let addr: IpAddr = GR_PEER.parse().unwrap();
        let context = make_context();
        let c = context.clone();
        let held = tokio::spawn(async move {
            let gate = teardown_gate(&c);
            let _gate = lock_teardown_gate(&gate, addr, "test").await;
            assert_no_teardown_gate_held("test");
        })
        .await;
        assert!(held.is_err_and(|e| e.is_panic()), "the check did not fire");
        tokio::spawn(async move {
            let gate = teardown_gate(&context);
            drop(lock_teardown_gate(&gate, addr, "test").await);
            assert_no_teardown_gate_held("test");
        })
        .await
        .expect("the check fired after the gate was released");
    }

    // ---- RFC-008 / RFC-012: the final NOTIFICATION under the N-bit ----

    fn notification_of(msg: bgp::Message) -> rustybgp_packet::Notification {
        match msg {
            bgp::Message::Notification(n) => n,
            _ => panic!("not a NOTIFICATION"),
        }
    }

    #[test]
    fn final_notification_under_n_bit() {
        // RFC 8538 §4 / §5.1 (RFC-008): with the N-bit negotiated, a Cease
        // sent on an Established session whose routes we do not keep goes
        // out as a Hard Reset carrying it, so that the peer does not keep
        // ours as stale either. Everything else is sent as it is.
        use rustybgp_packet::Notification as N;
        let ceases = [
            N::CeaseMaxPrefixReached { data: vec![] },
            N::CeaseAdminShutdown,
            N::CeasePeerDeconfigured,
            N::CeaseAdministrativeReset,
            N::CeaseConnectionRejected,
            N::CeaseOtherConfigurationChange,
            N::CeaseConnectionCollision,
            N::CeaseOutOfResources,
            N::Other {
                code: 6,
                subcode: 10,
                data: vec![],
            },
        ];
        for inner in ceases {
            for n_bit in [false, true] {
                for established in [false, true] {
                    for retained in [false, true] {
                        let got = notification_of(final_notification(
                            n_bit,
                            established,
                            retained,
                            bgp::Message::Notification(inner.clone()),
                        ));
                        let want = if n_bit && established && !retained {
                            N::hard_reset(&inner)
                        } else {
                            inner.clone()
                        };
                        assert_eq!(
                            got, want,
                            "{inner:?} N={n_bit} established={established} retained={retained}"
                        );
                    }
                }
            }
        }
        // Not a Cease (N2 is not in scope), or already a Hard Reset: as is.
        for msg in [
            N::HoldTimerExpired,
            N::UpdateMalformedAttributeList,
            N::FsmUnexpectedState { subcode: 3 },
            N::hard_reset(&N::CeaseMaxPrefixReached { data: vec![] }),
        ] {
            let got = notification_of(final_notification(
                true,
                true,
                false,
                bgp::Message::Notification(msg.clone()),
            ));
            assert_eq!(got, msg);
        }
    }

    #[test]
    fn hard_reset_keeps_shutdown_communication() {
        // RFC 8538 §5.2: a Cease with an RFC 8203 Shutdown Communication is
        // sent as a Hard Reset whose data carries the whole Cease, text
        // included.
        let text = b"maintenance";
        let mut data = vec![text.len() as u8];
        data.extend_from_slice(text);
        let inner = rustybgp_packet::Notification::Other {
            code: 6,
            subcode: 2,
            data: data.clone(),
        };
        let got = notification_of(final_notification(
            true,
            true,
            false,
            bgp::Message::Notification(inner),
        ));
        let mut want = vec![6, 2];
        want.extend_from_slice(&data);
        assert_eq!(
            got,
            rustybgp_packet::Notification::CeaseHardReset { data: want }
        );
    }

    /// Drives `session` (of `GR_PEER`) to Established through
    /// `apply_outputs` with `local_cap` and the peer's `remote_capabilities`.
    async fn fsm_establish_caps(
        session: &mut PeerSession,
        families: &[Family],
        local_cap: Vec<packet::Capability>,
        mut remote_capabilities: Vec<packet::Capability>,
    ) {
        session.local_cap = local_cap;
        remote_capabilities.push(packet::Capability::FourOctetAsNumber(65002));
        for f in families {
            session.codec.set_family(*f, bgp::FamilyState::default());
        }
        let outputs = vec![crate::fsm::PeerFsmOutput::Connection(
            session.role,
            crate::fsm::Output::SessionEstablished {
                remote_asn: 65002,
                remote_id: u32::from(Ipv4Addr::new(192, 0, 2, 2)),
                remote_holdtime: 90,
                remote_capabilities,
                effective_max: FnvHashMap::default(),
            },
        )];
        let local: SocketAddr = "192.0.2.1:179".parse().unwrap();
        let remote: SocketAddr = "192.0.2.2:40000".parse().unwrap();
        let _ = session.apply_outputs(outputs, local, remote).await;
        assert!(session.established);
    }

    fn gr_cap(flags: u8, families: &[Family]) -> packet::Capability {
        packet::Capability::GracefulRestart {
            flags,
            restart_time: 90,
            families: families.iter().map(|f| (*f, 0)).collect(),
        }
    }

    fn llgr_cap(families: &[(Family, u8)]) -> packet::Capability {
        packet::Capability::LongLivedGracefulRestart(
            families
                .iter()
                .map(|(f, flags)| (*f, *flags, 3600))
                .collect(),
        )
    }

    /// A session of `GR_PEER` Established with the N-bit on both sides but
    /// no GR family in common (we: IPv4, the peer: IPv6), and LLGR for IPv4.
    async fn n_bit_session_without_common_gr_family() -> PeerSession {
        let mut s =
            PeerSession::new_for_test(GR_PEER.parse().unwrap(), make_context(), make_tables());
        fsm_establish_caps(
            &mut s,
            &[Family::IPV4],
            vec![gr_cap(0x4, &[Family::IPV4]), llgr_cap(&[(Family::IPV4, 0)])],
            vec![
                gr_cap(0x4, &[Family::IPV6]),
                llgr_cap(&[(Family::IPV4, 0x80)]),
            ],
        )
        .await;
        assert!(s.negotiated_gr.is_none(), "no GR family in common");
        s
    }

    #[tokio::test]
    async fn n_bit_recorded_without_common_gr_family() {
        // RFC 8538 §2 (RFC-012): the N-bit is negotiated by the two GR
        // capabilities, whatever their families.
        let s = n_bit_session_without_common_gr_family().await;
        assert!(s.n_bit, "N-bit lost without a common GR family");
    }

    #[tokio::test]
    async fn max_prefix_cease_is_hard_reset_with_n_and_no_gr_family() {
        // RFC 8538 §5.1 (RFC-012): the max-prefix Cease of an N-bit session
        // is a Hard Reset also when no GR family is in common.
        let s = n_bit_session_without_common_gr_family().await;
        let n = notification_of(s.max_prefix_cease(Family::IPV4));
        assert_eq!(
            n,
            rustybgp_packet::Notification::hard_reset(
                &rustybgp_packet::Notification::CeaseMaxPrefixReached { data: vec![] }
            )
        );
    }

    #[tokio::test]
    async fn llgr_follows_n_bit_without_common_gr_family() {
        // RFC 9494 §4.2 / RFC 8538 §4 (RFC-012): LLGR follows the GR
        // eligibility rules, which the N-bit extends to a received Cease
        // other than Hard Reset; that holds for a peer with LLGR families
        // and no GR family in common too.
        let mut s = n_bit_session_without_common_gr_family().await;
        assert!(s.negotiated_llgr.is_some());
        let info = s.finish_session(
            Some(crate::fsm::SessionDownReason::RemoteNotification(
                bgp::Message::Notification(rustybgp_packet::Notification::CeaseAdminShutdown),
            )),
            false,
        );
        assert!(
            info.negotiated_llgr.is_some(),
            "LLGR not kept under the N-bit"
        );
    }

    /// The administrative Cease paths (RFC-008).
    #[derive(Clone, Copy, Debug)]
    enum CeasePath {
        DisablePeer,
        ShutdownPeer,
        DeletePeer,
        UpdatePeerReset,
        ResetPeer,
        StopBgp,
    }

    /// A GR peer (N-bit on both sides when `n_bit`) Established over
    /// loopback through `accept_connection` and `PeerSession::run`. Returns
    /// the gRPC service, our end of the connection and the session task.
    async fn cease_session(n_bit: bool) -> (GrpcService, TcpStream, tokio::task::JoinHandle<()>) {
        let svc = make_grpc_service();
        let (mut client, task) =
            gr_open_session(&svc, n_bit, if n_bit { 0x4 } else { 0 }, None).await;
        tokio::time::timeout(Duration::from_secs(5), async {
            // Established: the initial dump ends with End-of-RIB.
            while read_frame(&mut client).await[18] != 2 {}
        })
        .await
        .expect("no initial End-of-RIB");
        (svc, client, task)
    }

    /// Adds a GR peer for IPv4 (N-bit configured when `n_bit`, an IPv4
    /// prefix limit when `prefix_limit`) to `svc` and opens a session with it
    /// over loopback through `accept_connection` and `PeerSession::run`. The
    /// peer's OPEN carries a GR capability with `peer_gr_flags`. Returns
    /// once the peer has sent its KEEPALIVE: our end of the connection and
    /// the session task.
    async fn gr_open_session(
        svc: &GrpcService,
        n_bit: bool,
        peer_gr_flags: u8,
        prefix_limit: Option<u32>,
    ) -> (TcpStream, tokio::task::JoinHandle<()>) {
        let (mut client, server) = loopback_pair().await;
        let peer_addr = client.local_addr().unwrap().ip();
        {
            let mut g = svc.global.write().await;
            let mut params = default_peer_params(peer_addr);
            params.expected_remote_asn = 65002;
            params.passive = true; // Do not dial after the session ends.
            params.families.insert(Family::IPV4, 0);
            if let Some(limit) = prefix_limit {
                params.prefix_limits.insert(Family::IPV4, limit);
            }
            params.graceful_restart = Some(GrPeerConfig {
                restart_time: 90,
                notification_enabled: n_bit,
                families: vec![Family::IPV4],
                stale_routes_time: DEFAULT_STALE_ROUTES_TIME,
                deferral_time: 0,
            });
            g.add_peer(params, None).unwrap();
        }
        let task = passive_session_handshake(
            svc,
            &mut client,
            server,
            vec![gr_cap(peer_gr_flags, &[Family::IPV4])],
        )
        .await;
        (client, task)
    }

    /// Accepts `server` (the peer is `client`'s address) on the passive
    /// role through `accept_connection`, runs it with `PeerSession::run`
    /// and plays the peer's side of the handshake on `client` with an OPEN
    /// carrying IPv4 and `capabilities`. Returns the session task once the
    /// peer has sent its KEEPALIVE.
    async fn passive_session_handshake(
        svc: &GrpcService,
        client: &mut TcpStream,
        server: TcpStream,
        capabilities: Vec<packet::Capability>,
    ) -> tokio::task::JoinHandle<()> {
        let task = passive_session_open_confirm(svc, client, server, capabilities).await;
        client.write_all(&frame(4, &[])).await.unwrap();
        task
    }

    /// `passive_session_handshake` up to OpenConfirm: returns once our
    /// KEEPALIVE was read, before the peer sends its own.
    async fn passive_session_open_confirm(
        svc: &GrpcService,
        client: &mut TcpStream,
        server: TcpStream,
        capabilities: Vec<packet::Capability>,
    ) -> tokio::task::JoinHandle<()> {
        let session =
            accept_connection(&svc.global, &svc.tables, server, crate::fsm::Role::Passive)
                .await
                .unwrap();
        let (active_tx, _active_rx) = mpsc::unbounded_channel();
        let task = tokio::spawn(session.run(svc.global.clone(), active_tx));
        tokio::time::timeout(Duration::from_secs(5), async {
            assert_eq!(read_frame(client).await[18], 1); // OPEN
            let mut capability = vec![
                packet::Capability::MultiProtocol(Family::IPV4),
                packet::Capability::FourOctetAsNumber(65002),
            ];
            capability.extend(capabilities);
            let remote_open = bgp::Message::Open(bgp::Open {
                as_number: 65002,
                holdtime: HoldTime::new(90).unwrap(),
                router_id: u32::from(Ipv4Addr::new(192, 0, 2, 2)),
                capability,
            });
            let mut wire = bytes::BytesMut::new();
            bgp::PeerCodec::new()
                .encode_to(&remote_open, &mut wire)
                .unwrap();
            client.write_all(&wire).await.unwrap();
            assert_eq!(read_frame(client).await[18], 4); // KEEPALIVE
        })
        .await
        .expect("BGP handshake timed out");
        task
    }

    async fn cease_trigger(svc: &GrpcService, path: CeasePath) {
        let address = "127.0.0.1".to_string();
        match path {
            CeasePath::DisablePeer => {
                svc.disable_peer(tonic::Request::new(api::DisablePeerRequest {
                    address,
                    ..Default::default()
                }))
                .await
                .unwrap();
            }
            CeasePath::ShutdownPeer => {
                svc.shutdown_peer(tonic::Request::new(api::ShutdownPeerRequest {
                    address,
                    ..Default::default()
                }))
                .await
                .unwrap();
            }
            CeasePath::DeletePeer => {
                svc.delete_peer(tonic::Request::new(api::DeletePeerRequest {
                    address,
                    ..Default::default()
                }))
                .await
                .unwrap();
            }
            CeasePath::UpdatePeerReset => {
                // Any change of the session parameters (here the GR
                // capability goes away) resets the session.
                svc.update_peer(tonic::Request::new(api::UpdatePeerRequest {
                    peer: Some(api::Peer {
                        conf: Some(api::PeerConf {
                            neighbor_address: address,
                            peer_asn: 65002,
                            ..Default::default()
                        }),
                        transport: Some(api::Transport {
                            passive_mode: true,
                            ..Default::default()
                        }),
                        ..Default::default()
                    }),
                    ..Default::default()
                }))
                .await
                .unwrap();
            }
            CeasePath::ResetPeer => {
                svc.reset_peer(tonic::Request::new(api::ResetPeerRequest {
                    address,
                    soft: false,
                    ..Default::default()
                }))
                .await
                .unwrap();
            }
            CeasePath::StopBgp => {
                svc.stop_bgp(tonic::Request::new(api::StopBgpRequest {
                    allow_graceful_restart: false,
                }))
                .await
                .unwrap();
            }
        }
    }

    /// RFC 8538 §4 / §5.1 (RFC-008), RFC 4486: `path` ends the session with
    /// Cease `subcode`. With the N-bit negotiated it is sent as a Hard
    /// Reset (6/9) carrying 6/`subcode`, since we flush the peer's routes;
    /// without it, as a plain Cease.
    async fn check_cease_path(path: CeasePath, subcode: u8) {
        for n_bit in [true, false] {
            let (svc, mut client, task) = cease_session(n_bit).await;
            cease_trigger(&svc, path).await;
            let body = tokio::time::timeout(Duration::from_secs(5), async {
                loop {
                    let wire = read_frame(&mut client).await;
                    if wire[18] == 3 {
                        break wire[19..].to_vec();
                    }
                }
            })
            .await
            .expect("no NOTIFICATION");
            let want = if n_bit {
                vec![6, 9, 6, subcode]
            } else {
                vec![6, subcode]
            };
            assert_eq!(body, want, "{path:?} N={n_bit}");
            drop(client);
            tokio::time::timeout(Duration::from_secs(5), task)
                .await
                .expect("session task did not end")
                .unwrap();
        }
    }

    #[tokio::test]
    async fn disable_peer_cease_is_hard_reset_only_under_n() {
        check_cease_path(CeasePath::DisablePeer, 2).await;
    }

    #[tokio::test]
    async fn shutdown_peer_cease_is_hard_reset_only_under_n() {
        check_cease_path(CeasePath::ShutdownPeer, 2).await;
    }

    #[tokio::test]
    async fn delete_peer_cease_is_hard_reset_only_under_n() {
        check_cease_path(CeasePath::DeletePeer, 3).await;
    }

    #[tokio::test]
    async fn update_peer_reset_cease_is_hard_reset_only_under_n() {
        // RFC 4486 §4 (RFC-C02, L6): a changed session parameter is an
        // Other Configuration Change (subcode 6), not a deconfiguration.
        check_cease_path(CeasePath::UpdatePeerReset, 6).await;
    }

    #[tokio::test]
    async fn reset_peer_cease_is_6_4_and_hard_reset_only_under_n() {
        // RFC 4486 §4: ResetPeer is an Administrative Reset (subcode 4).
        check_cease_path(CeasePath::ResetPeer, 4).await;
    }

    #[tokio::test]
    async fn stop_bgp_cease_is_hard_reset_only_under_n() {
        check_cease_path(CeasePath::StopBgp, 3).await;
    }

    #[tokio::test]
    async fn max_prefix_cease_carries_afi_safi_limit() {
        // RFC 4486 §4 (RFC-013): the max-prefix Cease carries the AFI, SAFI
        // and upper bound that was exceeded. With the N-bit it is wrapped in
        // a Hard Reset whole (RFC 8538 §3.1).
        for n_bit in [true, false] {
            let svc = make_grpc_service();
            let (mut client, task) =
                gr_open_session(&svc, n_bit, if n_bit { 0x4 } else { 0 }, Some(1)).await;
            // Two IPv4 prefixes against a limit of 1.
            let attrs = [
                0x40, 1, 1, 0, // ORIGIN: IGP
                0x40, 2, 6, 2, 1, 0, 0, 0xfd, 0xea, // AS_PATH: AS_SEQUENCE 65002
                0x40, 3, 4, 192, 0, 2, 2, // NEXT_HOP
            ];
            let mut body = vec![0, 0];
            body.extend_from_slice(&(attrs.len() as u16).to_be_bytes());
            body.extend(attrs);
            body.extend([24, 198, 51, 100, 24, 203, 0, 113]);
            client.write_all(&frame(2, &body)).await.unwrap();
            let got = tokio::time::timeout(Duration::from_secs(5), async {
                loop {
                    let wire = read_frame(&mut client).await;
                    if wire[18] == 3 {
                        break wire[19..].to_vec();
                    }
                }
            })
            .await
            .expect("no NOTIFICATION");
            // 6/1, AFI 1 (IPv4), SAFI 1 (unicast), upper bound 1.
            let cease = [6u8, 1, 0, 1, 1, 0, 0, 0, 1];
            let want = if n_bit {
                [&[6u8, 9][..], &cease[..]].concat()
            } else {
                cease.to_vec()
            };
            assert_eq!(got, want, "N={n_bit}");
            drop(client);
            tokio::time::timeout(Duration::from_secs(5), task)
                .await
                .expect("session task did not end")
                .unwrap();
        }
    }

    #[tokio::test]
    async fn deferral_ignores_peer_with_restart_state_bit() {
        // RFC 4724 §4.1 (RFC-022): our Selection Deferral waits for the
        // End-of-RIB of every GR peer "excluding the ones with the Restart
        // State bit set". Two GR peers: the loopback one establishes with R
        // set (else clear), the other one sends End-of-RIB.
        for r_bit in [true, false] {
            let svc = make_grpc_service();
            let other: IpAddr = "192.0.2.9".parse().unwrap();
            let peer: IpAddr = "127.0.0.1".parse().unwrap();
            start_selection_deferral(
                &svc.global,
                &svc.tables,
                [(peer, vec![Family::IPV4]), (other, vec![Family::IPV4])]
                    .into_iter()
                    .collect(),
                Some(Duration::from_secs(360)),
            )
            .await;
            let (client, task) =
                gr_open_session(&svc, false, if r_bit { 0x8 } else { 0 }, None).await;
            tokio::time::timeout(Duration::from_secs(5), async {
                loop {
                    let established = svc.global.read().await.peers.get(&peer).is_some_and(|p| {
                        p.state.fsm.load(Ordering::Relaxed) == SessionState::Established as u8
                    });
                    if established {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .expect("loopback peer did not establish");

            let mut s = PeerSession::new_for_test(other, make_context(), svc.tables.clone());
            s.process_effects(
                vec![
                    GlobalEffect::GrSessionEstablished {
                        negotiated_gr: Some(gr_negotiated(false)),
                    },
                    GlobalEffect::GrEorReceived {
                        family: Family::IPV4,
                    },
                ],
                &svc.global,
            )
            .await;

            if r_bit {
                assert!(
                    tokio::time::timeout(Duration::from_secs(5), async {
                        while svc.global.read().await.selection_deferral.is_some() {
                            tokio::time::sleep(Duration::from_millis(10)).await;
                        }
                    })
                    .await
                    .is_ok(),
                    "deferral still waits for the End-of-RIB of a restarting peer"
                );
                assert!(svc.global.read().await.selection_deferral_timer.is_none());
                assert_eq!(svc.tables.deferring_shards(Family::IPV4), 0);
            } else {
                tokio::time::sleep(Duration::from_millis(100)).await;
                assert!(
                    svc.global.read().await.selection_deferral.is_some(),
                    "R clear: the peer's End-of-RIB is awaited"
                );
                assert_eq!(svc.tables.deferring_shards(Family::IPV4), 1);
            }
            drop(client);
            tokio::time::timeout(Duration::from_secs(5), task)
                .await
                .expect("session task did not end")
                .unwrap();
            // Our own timer task; not left behind.
            if let Some(h) = svc.global.write().await.selection_deferral_timer.take() {
                h.abort();
            }
        }
    }

    // ---- RFC-002, SEC-007, RFC-009: consecutive restarts and LLGR ----

    /// Lets the timer tasks that a clock advance woke run to completion.
    async fn gr_settle() {
        for _ in 0..50 {
            tokio::task::yield_now().await;
        }
    }

    /// The prefixes of the peer's IPv4 Adj-RIB-In, stale ones included,
    /// sorted.
    fn gr_adj_in_prefixes(tables: &TableHandle) -> Vec<String> {
        let mut v: Vec<String> = gr_adj_in(tables).into_iter().map(|(n, _)| n).collect();
        v.sort();
        v
    }

    /// A session of `GR_PEER` with GR for IPv4 (N-bit `n_bit`) that
    /// reaches Established as `apply_outputs` runs it.
    async fn gr_reconnect(
        tables: &TableHandle,
        context: &Arc<std::sync::Mutex<PeerContext>>,
        global: &GlobalHandle,
        n_bit: bool,
    ) -> PeerSession {
        let mut s = gr_prefix_session(tables, context, 10);
        s.negotiated_gr = Some(gr_negotiated(n_bit));
        gr_establish_with(&mut s, global, Some(gr_negotiated(n_bit))).await;
        s
    }

    #[tokio::test]
    async fn consecutive_restarts_without_n_delete_previous_stale_routes() {
        // RFC 4724 §4.2 (RFC 8538 §4.1): without the N-bit, a peer that
        // restarts again before End-of-RIB has the routes still stale from
        // the previous restart deleted; what the reconnected session
        // re-sent is kept stale under GR.
        let global = make_global();
        let tables = make_tables();
        let context = make_context();
        let mut s1 = gr_prefix_session(&tables, &context, 10);
        s1.negotiated_gr = Some(gr_negotiated(false));
        assert!(!gr_announce(&mut s1, "198.51.100.0/24").await);
        assert!(!gr_announce(&mut s1, "198.51.100.1/32").await);
        gr_teardown(
            &mut s1,
            &tables,
            &context,
            crate::fsm::SessionDownReason::IoError,
            false,
        )
        .await;

        let mut s2 = gr_reconnect(&tables, &context, &global, false).await;
        assert!(!gr_announce(&mut s2, "198.51.100.0/24").await, "re-send");
        let s2_source = s2.source[&Family::IPV4].clone();
        gr_teardown(
            &mut s2,
            &tables,
            &context,
            crate::fsm::SessionDownReason::IoError,
            false,
        )
        .await;

        assert_eq!(
            gr_adj_in_prefixes(&tables),
            vec!["198.51.100.0/24"],
            "route stale from the previous restart kept"
        );
        assert_eq!(gr_held_by(&tables, &s2_source), vec!["198.51.100.0/24"]);
        assert!(s2_source.is_stale());
        assert_eq!(gr_rib_stats(&tables), (1, 1));
        assert!(context.lock().unwrap().gr_state.is_peer_restarting());
    }

    #[tokio::test(start_paused = true)]
    async fn consecutive_restarts_with_n_bounded_by_stale_timer() {
        // RFC 8538 §4.1 / §9: with the N-bit, consecutive restarts keep the
        // stale routes, but the stale timer (360 s by default) armed at the
        // first re-establishment is not restarted by them: three
        // drop / reconnect cycles without End-of-RIB do not keep the stale
        // routes past it.
        let global = make_global();
        let tables = make_tables();
        let context = make_context();
        let mut s1 = gr_prefix_session(&tables, &context, 10);
        s1.negotiated_gr = Some(gr_negotiated(true));
        for p in ["198.51.100.0/24", "198.51.100.1/32", "198.51.100.2/32"] {
            assert!(!gr_announce(&mut s1, p).await);
        }
        gr_teardown(
            &mut s1,
            &tables,
            &context,
            crate::fsm::SessionDownReason::IoError,
            false,
        )
        .await;

        // The first re-establishment arms the stale timer.
        let start = tokio::time::Instant::now();
        let mut s2 = gr_reconnect(&tables, &context, &global, true).await;
        assert!(!gr_announce(&mut s2, "198.51.100.0/24").await);
        gr_teardown(
            &mut s2,
            &tables,
            &context,
            crate::fsm::SessionDownReason::IoError,
            false,
        )
        .await;
        tokio::time::sleep(Duration::from_secs(60)).await;
        let mut s3 = gr_reconnect(&tables, &context, &global, true).await;
        gr_teardown(
            &mut s3,
            &tables,
            &context,
            crate::fsm::SessionDownReason::IoError,
            false,
        )
        .await;
        tokio::time::sleep(Duration::from_secs(60)).await;
        let mut s4 = gr_reconnect(&tables, &context, &global, true).await;
        assert!(!gr_announce(&mut s4, "198.51.100.0/24").await);
        let s4_source = s4.source[&Family::IPV4].clone();

        tokio::time::sleep_until(start + Duration::from_secs(359)).await;
        gr_settle().await;
        assert_eq!(
            gr_adj_in_prefixes(&tables),
            vec!["198.51.100.0/24", "198.51.100.1/32", "198.51.100.2/32"],
            "stale routes removed before the stale timer"
        );

        tokio::time::sleep_until(start + Duration::from_secs(361)).await;
        gr_settle().await;
        assert_eq!(
            gr_adj_in_prefixes(&tables),
            vec!["198.51.100.0/24"],
            "stale routes outlived the stale timer"
        );
        assert_eq!(gr_held_by(&tables, &s4_source), vec!["198.51.100.0/24"]);
        assert!(!s4_source.is_stale());
        assert!(!context.lock().unwrap().gr_state.is_peer_restarting());
    }

    #[tokio::test]
    async fn llgr_reconnect_keeps_llst_until_eor() {
        // RFC 9494 §4.2: after a re-establishment in the LLGR stale period
        // (F bit set), the LLST keeps running, is not updated, and the LLGR
        // stale routes stay until End-of-RIB.
        let global = make_global();
        let tables = make_tables();
        let context = make_context();
        let mut s1 = gr_prefix_session(&tables, &context, 10);
        s1.negotiated_llgr = Some(NegotiatedLlgr {
            families: vec![(Family::IPV4, Duration::from_secs(3600))],
        });
        assert!(!gr_announce(&mut s1, "198.51.100.0/24").await);
        assert!(!gr_announce(&mut s1, "198.51.100.1/32").await);
        gr_teardown(
            &mut s1,
            &tables,
            &context,
            crate::fsm::SessionDownReason::IoError,
            false,
        )
        .await;
        let token = context.lock().unwrap().llgr_timer_tokens[&Family::IPV4];

        let mut s2 = gr_prefix_session(&tables, &context, 10);
        s2.peer_llgr_families = vec![(Family::IPV4, true)];
        gr_establish(&mut s2, &global).await;
        {
            let ctx = context.lock().unwrap();
            assert_eq!(
                ctx.llgr_timer_tokens.get(&Family::IPV4),
                Some(&token),
                "LLST stopped or updated at the re-establishment"
            );
            assert!(ctx.llgr_family_timers.contains_key(&Family::IPV4));
        }
        assert_eq!(gr_rib_stats(&tables), (2, 2), "LLGR stale routes dropped");

        assert!(!gr_announce(&mut s2, "198.51.100.0/24").await, "re-send");
        let s2_source = s2.source[&Family::IPV4].clone();
        gr_eor(&mut s2, &global).await;
        let ctx = context.lock().unwrap();
        assert!(ctx.llgr_family_timers.is_empty(), "LLST left after EoR");
        assert!(ctx.llgr_timer_tokens.is_empty());
        assert!(!ctx.gr_state.is_peer_restarting());
        drop(ctx);
        assert_eq!(gr_held_by(&tables, &s2_source), vec!["198.51.100.0/24"]);
        assert_eq!(gr_adj_in_prefixes(&tables), vec!["198.51.100.0/24"]);
    }

    #[tokio::test]
    async fn llgr_only_family_deleted_when_reconnect_omits_it() {
        // RFC 9494 §4.2 (SEC-007): IPv6 is covered by LLGR but not by GR, so
        // it enters the LLGR stale period at the drop. When the peer comes
        // back without LLGR for it, its stale routes go.
        let addr: IpAddr = GR_PEER.parse().unwrap();
        let global = make_global();
        let tables = make_tables();
        let context = make_context();
        let v6_received = |tables: &TableHandle| {
            tables
                .collect_peer_stats(&[addr])
                .get(&addr)
                .and_then(|m| m.get(&Family::IPV6))
                .map(|s| s.received)
                .unwrap_or_default()
        };
        let mut s1 = gr_prefix_session(&tables, &context, 10);
        s1.source.insert(Family::IPV6, gr_foreign_source());
        s1.negotiated_gr = Some(gr_negotiated(false));
        s1.negotiated_llgr = Some(NegotiatedLlgr {
            families: vec![
                (Family::IPV4, Duration::from_secs(3600)),
                (Family::IPV6, Duration::from_secs(3600)),
            ],
        });
        assert!(!gr_announce(&mut s1, "198.51.100.0/24").await);
        let reach_v6 = packet::bgp::ReachNlri {
            family: Family::IPV6,
            entries: vec![packet::PathNlri {
                path_id: 0,
                nlri: "2001:db8::/48".parse().unwrap(),
            }],
            nexthop: None,
        };
        assert!(
            s1.rx_update(Some(reach_v6), None, origin_only(), 0)
                .await
                .is_none()
        );
        let v6_source = s1.source[&Family::IPV6].clone();
        gr_teardown(
            &mut s1,
            &tables,
            &context,
            crate::fsm::SessionDownReason::IoError,
            false,
        )
        .await;
        assert!(
            context
                .lock()
                .unwrap()
                .llgr_family_timers
                .contains_key(&Family::IPV6),
            "LLGR-only family not in the LLGR stale period"
        );
        assert!(v6_source.is_llgr_stale());

        // Back with GR for IPv4 only and no LLGR capability.
        let mut s2 = gr_prefix_session(&tables, &context, 10);
        gr_establish(&mut s2, &global).await;
        assert_eq!(v6_received(&tables), 0, "LLGR-only family leaked");
        assert!(
            !context
                .lock()
                .unwrap()
                .llgr_family_timers
                .contains_key(&Family::IPV6)
        );
    }

    #[tokio::test]
    async fn peer_llgr_f_bits_recorded_and_ignored_without_gr_cap() {
        // RFC 9494 §4.2 / §4.5 (RFC-009): the F bit of each family in the
        // peer's LLGR capability decides what survives the
        // re-establishment; an LLGR capability without a GR capability is
        // ignored.
        let mut s =
            PeerSession::new_for_test(GR_PEER.parse().unwrap(), make_context(), make_tables());
        fsm_establish_caps(
            &mut s,
            &[Family::IPV4, Family::IPV6],
            vec![
                gr_cap(0, &[Family::IPV4]),
                llgr_cap(&[(Family::IPV4, 0), (Family::IPV6, 0)]),
            ],
            vec![
                gr_cap(0, &[Family::IPV4]),
                llgr_cap(&[(Family::IPV4, 0x80), (Family::IPV6, 0)]),
            ],
        )
        .await;
        let mut got = s.peer_llgr_families.clone();
        got.sort_unstable_by_key(|(f, _)| (f.afi(), f.safi()));
        assert_eq!(got, vec![(Family::IPV4, true), (Family::IPV6, false)]);

        let mut s =
            PeerSession::new_for_test(GR_PEER.parse().unwrap(), make_context(), make_tables());
        fsm_establish_caps(
            &mut s,
            &[Family::IPV4],
            vec![gr_cap(0, &[Family::IPV4]), llgr_cap(&[(Family::IPV4, 0)])],
            vec![llgr_cap(&[(Family::IPV4, 0x80)])],
        )
        .await;
        assert!(s.peer_llgr_families.is_empty());
        assert!(s.negotiated_llgr.is_none());
    }

    #[tokio::test]
    async fn negotiate_llgr_ignored_without_gr_cap() {
        // RFC 9494 §4.5: an LLGR capability received without a GR
        // capability MUST be ignored.
        let session = make_session_with_llgr_cap(600);
        let llgr_only = vec![llgr_cap(&[(Family::IPV4, 0x80)])];
        assert!(session.negotiate_llgr(&llgr_only).is_none());
        let with_gr = vec![
            gr_cap(0, &[Family::IPV4]),
            llgr_cap(&[(Family::IPV4, 0x80)]),
        ];
        assert!(session.negotiate_llgr(&with_gr).is_some());
    }

    // ---- QA (run C): LLST across a consecutive restart, LLGR_STALE ----
    // ---- community paths, received max-prefix Cease data           ----

    #[tokio::test(start_paused = true)]
    async fn consecutive_llgr_restart_keeps_original_llst_deadline() {
        // RFC 9494 §4.2 (acceptance 3): the LLST of the first restart is
        // not stopped by the re-establishment, nor updated by a second drop
        // before End-of-RIB. The LLGR stale routes go at its first
        // deadline; the routes the reconnected session re-sent are GR
        // stale under the second restart and go when its restart timer
        // runs out, without a new LLGR stale period (the family's LLST
        // already ran out).
        let global = make_global();
        let tables = make_tables();
        let context = make_context();
        let llst = Duration::from_secs(100);
        let llgr = || NegotiatedLlgr {
            families: vec![(Family::IPV4, llst)],
        };
        let start = tokio::time::Instant::now();
        let mut s1 = gr_prefix_session(&tables, &context, 10);
        s1.negotiated_llgr = Some(llgr());
        assert!(!gr_announce(&mut s1, "198.51.100.0/24").await);
        assert!(!gr_announce(&mut s1, "198.51.100.1/32").await);
        gr_teardown(
            &mut s1,
            &tables,
            &context,
            crate::fsm::SessionDownReason::IoError,
            false,
        )
        .await;
        let token = context.lock().unwrap().llgr_timer_tokens[&Family::IPV4];

        // t30: the peer comes back with GR and F set for IPv4.
        tokio::time::sleep(Duration::from_secs(30)).await;
        let mut s2 = gr_prefix_session(&tables, &context, 10);
        s2.negotiated_gr = Some(gr_negotiated(false));
        s2.negotiated_llgr = Some(llgr());
        s2.peer_llgr_families = vec![(Family::IPV4, true)];
        gr_establish_with(&mut s2, &global, Some(gr_negotiated(false))).await;
        assert!(!gr_announce(&mut s2, "198.51.100.0/24").await, "re-send");
        let s2_source = s2.source[&Family::IPV4].clone();

        // t60: it drops again (GR + LLGR) before End-of-RIB.
        tokio::time::sleep(Duration::from_secs(30)).await;
        gr_teardown(
            &mut s2,
            &tables,
            &context,
            crate::fsm::SessionDownReason::IoError,
            false,
        )
        .await;
        {
            let ctx = context.lock().unwrap();
            assert_eq!(
                ctx.llgr_timer_tokens.get(&Family::IPV4),
                Some(&token),
                "LLST stopped or updated by the consecutive restart"
            );
            assert!(ctx.gr_restart_timer.is_some(), "restart timer not armed");
            assert!(ctx.gr_state.is_peer_restarting());
        }

        tokio::time::sleep_until(start + Duration::from_secs(99)).await;
        gr_settle().await;
        assert_eq!(
            gr_adj_in_prefixes(&tables),
            vec!["198.51.100.0/24", "198.51.100.1/32"],
            "routes removed before the first LLST deadline"
        );

        // t100: the first LLST runs out: the LLGR stale route of s1 goes;
        // s2's re-sent route is GR stale, under the restart timer.
        tokio::time::sleep_until(start + Duration::from_secs(101)).await;
        gr_settle().await;
        assert_eq!(
            gr_adj_in_prefixes(&tables),
            vec!["198.51.100.0/24"],
            "LLGR stale route outlived its LLST"
        );
        assert_eq!(gr_held_by(&tables, &s2_source), vec!["198.51.100.0/24"]);
        assert!(s2_source.is_stale());
        {
            let ctx = context.lock().unwrap();
            assert!(ctx.llgr_family_timers.is_empty());
            assert!(ctx.gr_state.is_peer_restarting());
        }

        // t150: the second restart timer (90 s) runs out: the GR stale
        // route goes, and no new LLST starts for the family.
        tokio::time::sleep_until(start + Duration::from_secs(149)).await;
        gr_settle().await;
        assert_eq!(gr_adj_in_prefixes(&tables), vec!["198.51.100.0/24"]);
        tokio::time::sleep_until(start + Duration::from_secs(151)).await;
        gr_settle().await;
        assert!(gr_adj_in_prefixes(&tables).is_empty());
        assert_eq!(gr_rib_stats(&tables), (0, 0));
        let ctx = context.lock().unwrap();
        assert!(ctx.llgr_family_timers.is_empty(), "LLST updated");
        assert!(ctx.llgr_timer_tokens.is_empty());
        assert!(!ctx.gr_state.is_peer_restarting());
    }

    /// ORIGIN and the LLGR_STALE community (RFC 9494 §4.3 / §4.4), as a
    /// peer that is itself an LLGR helper re-advertises a route it keeps
    /// stale.
    fn llgr_stale_community_attrs() -> Arc<packet::PathAttributes> {
        Arc::new(packet::PathAttributes::new(vec![
            packet::Attribute::new_with_value(packet::Attribute::ORIGIN, 0).unwrap(),
            packet::Attribute::new_with_bin(
                packet::Attribute::COMMUNITY,
                0xffff_0006u32.to_be_bytes().to_vec(),
            )
            .unwrap(),
        ]))
    }

    async fn gr_announce_llgr_stale_community(session: &mut PeerSession, prefix: &str) -> bool {
        session
            .rx_update(reach_set(prefix), None, llgr_stale_community_attrs(), 0u32)
            .await
            .is_some()
    }

    /// s1 (LLGR only for IPv4, LLST 100 s) held 198.51.100.0/24 and
    /// 198.51.100.1/32 and dropped at t0; s2 re-established at t10 with GR
    /// and F set, re-sent 198.51.100.0/24 and announced 203.0.113.0/24
    /// with the LLGR_STALE community. Returns s2.
    async fn llgr_resync_with_community_path(
        tables: &TableHandle,
        context: &Arc<std::sync::Mutex<PeerContext>>,
        global: &GlobalHandle,
    ) -> PeerSession {
        let mut s1 = gr_prefix_session(tables, context, 10);
        s1.negotiated_llgr = Some(NegotiatedLlgr {
            families: vec![(Family::IPV4, Duration::from_secs(100))],
        });
        assert!(!gr_announce(&mut s1, "198.51.100.0/24").await);
        assert!(!gr_announce(&mut s1, "198.51.100.1/32").await);
        gr_teardown(
            &mut s1,
            tables,
            context,
            crate::fsm::SessionDownReason::IoError,
            false,
        )
        .await;
        tokio::time::sleep(Duration::from_secs(10)).await;
        let mut s2 = gr_prefix_session(tables, context, 10);
        s2.peer_llgr_families = vec![(Family::IPV4, true)];
        gr_establish(&mut s2, global).await;
        assert!(!gr_announce(&mut s2, "198.51.100.0/24").await, "re-send");
        assert!(!gr_announce_llgr_stale_community(&mut s2, "203.0.113.0/24").await);
        let s2_source = s2.source[&Family::IPV4].clone();
        assert!(!s2_source.is_stale() && !s2_source.is_llgr_stale());
        assert_eq!(
            gr_held_by(tables, &s2_source),
            vec!["198.51.100.0/24", "203.0.113.0/24"]
        );
        assert_eq!(gr_rib_stats(tables), (3, 3));
        s2
    }

    #[tokio::test(start_paused = true)]
    async fn llst_expiry_during_resync_keeps_fresh_llgr_stale_community_path() {
        // RFC 9494 §4.2: when the LLST runs out before End-of-RIB, the
        // routes retained from the previous session that were not
        // refreshed go. A route the new session announced is not retained
        // stale, also when it carries LLGR_STALE (§4.3 / §4.4: the sender
        // keeps it stale for its own peer; it is withdrawn by the sender,
        // not by our timer). QA-C-F1: `drop_llgr_stale` keys on our Source flag only.
        let start = tokio::time::Instant::now();
        let global = make_global();
        let tables = make_tables();
        let context = make_context();
        let mut s2 = llgr_resync_with_community_path(&tables, &context, &global).await;

        tokio::time::sleep_until(start + Duration::from_secs(101)).await;
        gr_settle().await;
        let after_llst = gr_adj_in_prefixes(&tables);
        let stats_after_llst = gr_rib_stats(&tables);
        gr_eor(&mut s2, &global).await;
        let after_eor = gr_adj_in_prefixes(&tables);
        assert_eq!(
            (after_llst, stats_after_llst, after_eor),
            (
                vec!["198.51.100.0/24".to_string(), "203.0.113.0/24".to_string()],
                (2, 2),
                vec!["198.51.100.0/24".to_string(), "203.0.113.0/24".to_string()],
            ),
            "(prefixes after the LLST expiry, RIB stats, prefixes after EoR)"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn eor_after_llgr_resync_keeps_fresh_llgr_stale_community_path() {
        // RFC 9494 §4.2 / RFC 4724 §4.2: End-of-RIB removes the routes
        // still stale from the previous session; the new session's own
        // routes stay, with or without the LLGR_STALE community.
        let global = make_global();
        let tables = make_tables();
        let context = make_context();
        let mut s2 = llgr_resync_with_community_path(&tables, &context, &global).await;
        gr_eor(&mut s2, &global).await;
        assert_eq!(
            (gr_adj_in_prefixes(&tables), gr_rib_stats(&tables)),
            (
                vec!["198.51.100.0/24".to_string(), "203.0.113.0/24".to_string()],
                (2, 2)
            ),
            "(prefixes after EoR, RIB stats)"
        );
        assert!(!context.lock().unwrap().gr_state.is_peer_restarting());
    }

    #[tokio::test(start_paused = true)]
    async fn stale_timer_expiry_deletes_gr_stale_path_with_llgr_stale_community() {
        // RFC 8538 §4.1: when the stale timer runs out, the routes still
        // marked stale MUST be deleted. A GR stale route whose attributes
        // carry LLGR_STALE is still GR stale (its Source is), and no LLGR
        // stale period runs for it. QA-C-F2: `DeleteGrOnlyStale` used to
        // skip it (the community counted as LLGR stale), GrState then went
        // Idle, and nothing was left to remove it.
        let start = tokio::time::Instant::now();
        let global = make_global();
        let tables = make_tables();
        let context = make_context();
        let mut s1 = gr_prefix_session(&tables, &context, 10);
        s1.negotiated_gr = Some(gr_negotiated(true));
        assert!(!gr_announce(&mut s1, "198.51.100.0/24").await);
        assert!(!gr_announce_llgr_stale_community(&mut s1, "198.51.100.1/32").await);
        gr_teardown(
            &mut s1,
            &tables,
            &context,
            crate::fsm::SessionDownReason::IoError,
            false,
        )
        .await;
        // The peer is back at once (stale timer armed, 360 s), never sends
        // End-of-RIB in time and re-sends nothing.
        let mut s2 = gr_reconnect(&tables, &context, &global, true).await;
        assert!(context.lock().unwrap().stale_timer.is_some());

        tokio::time::sleep_until(start + Duration::from_secs(361)).await;
        gr_settle().await;
        let after_timer = gr_adj_in_prefixes(&tables);
        let restarting = context.lock().unwrap().gr_state.is_peer_restarting();
        gr_eor(&mut s2, &global).await;
        let after_eor = gr_adj_in_prefixes(&tables);
        assert_eq!(
            (after_timer, restarting, after_eor, gr_rib_stats(&tables)),
            (vec![], false, vec![], (0, 0)),
            "(prefixes after the stale timer, GrState restarting, prefixes \
             after EoR, RIB stats)"
        );
    }

    #[tokio::test]
    async fn received_max_prefix_cease_with_any_data_ends_session_cleanly() {
        // RFC 4486 §4 (QA, RFC-013): a peer's 6/1 (plain, or inside a Hard
        // Reset under the N-bit) with absent, short, 7-octet, long or
        // maximum-length data ends the session; the decode does not panic
        // the session task.
        const MAX_DATA: usize = 4096 - 19 - 2;
        let mut cases: Vec<(bool, Vec<u8>)> = vec![];
        for len in [0usize, 1, 6, 7, 8, MAX_DATA] {
            let mut body = vec![6u8, 1];
            body.extend((0..len).map(|i| i as u8));
            cases.push((false, body));
        }
        for len in [0usize, 3, 7, MAX_DATA - 2] {
            let mut body = vec![6u8, 9, 6, 1];
            body.extend((0..len).map(|i| i as u8));
            cases.push((true, body));
        }
        cases.push((true, vec![6, 9, 6]));
        for (n_bit, body) in cases {
            let label = format!("N={n_bit} len={}", body.len());
            let (svc, mut client, task) = cease_session(n_bit).await;
            client.write_all(&frame(3, &body)).await.unwrap();
            tokio::time::timeout(Duration::from_secs(5), task)
                .await
                .unwrap_or_else(|_| panic!("{label}: session task did not end"))
                .unwrap_or_else(|e| panic!("{label}: session task failed: {e}"));
            let peer: IpAddr = "127.0.0.1".parse().unwrap();
            let state = svc
                .global
                .read()
                .await
                .peers
                .get(&peer)
                .map(|p| p.state.fsm.load(Ordering::Relaxed));
            assert_ne!(
                state,
                Some(SessionState::Established as u8),
                "{label}: still Established"
            );
        }
    }

    // ---- E3: the neighbor stale-routes-time ----

    #[test]
    fn neighbor_stale_routes_time_sets_stale_timer() {
        // RFC 8538 §4.1: the stale timer is configurable per neighbor;
        // absent or 0 means the default (360 s).
        let conf = |stale: &str| {
            format!(
                r#"
[config]
neighbor-address = "192.0.2.2"
peer-as = 65002

[graceful-restart.config]
enabled = true
{stale}

[[afi-safis]]
[afi-safis.config]
afi-safi-name = "ipv4-unicast"
[afi-safis.mp-graceful-restart.config]
enabled = true
"#
            )
        };
        for (stale, want) in [
            ("stale-routes-time = 120.0", 120),
            ("stale-routes-time = 0.0", 360),
            ("", 360),
        ] {
            let p = make_peer_params(&conf(stale));
            let gr = p.graceful_restart.as_ref().expect("graceful_restart");
            assert_eq!(gr.stale_routes_time, Duration::from_secs(want), "{stale}");
        }
        // Never a panic (E3): an invalid value is an error.
        for bad in ["nan", "inf", "-1.0", "1e30", "65536.0"] {
            let neighbor: rustybgp_config::generate::Neighbor =
                toml::from_str(&conf(&format!("stale-routes-time = {bad}"))).unwrap();
            assert!(PeerParams::try_from(&neighbor).is_err(), "{bad} accepted");
        }
    }

    #[tokio::test]
    async fn add_peer_rejects_bad_stale_routes_time() {
        // E3 / RFC 8538 §4.1: GracefulRestart.stale_routes_time above 65535
        // is InvalidArgument; a valid one becomes the stale timer and is
        // reported back.
        let peer = |stale_routes_time: u32| api::AddPeerRequest {
            peer: Some(api::Peer {
                conf: Some(api::PeerConf {
                    neighbor_address: "192.0.2.2".to_string(),
                    peer_asn: 65002,
                    ..Default::default()
                }),
                graceful_restart: Some(api::GracefulRestart {
                    enabled: true,
                    stale_routes_time,
                    ..Default::default()
                }),
                afi_safis: vec![api::AfiSafi {
                    config: Some(api::AfiSafiConfig {
                        family: Some(api::Family {
                            afi: api::family::Afi::Ip as i32,
                            safi: api::family::Safi::Unicast as i32,
                        }),
                        enabled: true,
                    }),
                    mp_graceful_restart: Some(api::MpGracefulRestart {
                        config: Some(api::MpGracefulRestartConfig { enabled: true }),
                        ..Default::default()
                    }),
                    ..Default::default()
                }],
                transport: Some(api::Transport {
                    passive_mode: true,
                    ..Default::default()
                }),
                ..Default::default()
            }),
        };
        let svc = make_grpc_service();
        let err = svc
            .add_peer(tonic::Request::new(peer(65536)))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);

        let svc = make_grpc_service();
        svc.add_peer(tonic::Request::new(peer(120))).await.unwrap();
        let g = svc.global.read().await;
        let gr = g.peers[&"192.0.2.2".parse::<IpAddr>().unwrap()]
            .config
            .graceful_restart
            .clone()
            .expect("graceful_restart");
        assert_eq!(gr.stale_routes_time, Duration::from_secs(120));
    }

    // ---- QA: further prefix-limit cases across reconnects ----

    /// The peer's IPv4 (received, accepted) in the RIB.
    fn gr_rib_stats(tables: &TableHandle) -> (u64, u64) {
        let addr: IpAddr = GR_PEER.parse().unwrap();
        tables
            .collect_peer_stats(&[addr])
            .get(&addr)
            .and_then(|m| m.get(&Family::IPV4))
            .map(|s| (s.received, s.accepted))
            .unwrap_or_default()
    }

    /// The establishment as `apply_outputs` runs it: region 1
    /// (`enter_live_session`: GrState, timers, stale drops, seeding), then
    /// the Selection Deferral part in `process_effects`.
    async fn gr_establish_with(
        session: &mut PeerSession,
        global: &GlobalHandle,
        negotiated_gr: Option<NegotiatedGr>,
    ) {
        let gr_families = negotiated_gr
            .as_ref()
            .map(|g| g.families.clone())
            .unwrap_or_default();
        session.enter_live_session(gr_families);
        session
            .process_effects(
                vec![GlobalEffect::GrSessionEstablished { negotiated_gr }],
                global,
            )
            .await;
    }

    async fn gr_announce_id(session: &mut PeerSession, prefix: &str, path_id: u32) -> bool {
        session
            .rx_update(
                reach_set_with_id(prefix, path_id),
                None,
                origin_only(),
                0u32,
            )
            .await
            .is_some()
    }

    async fn gr_withdraw_id(session: &mut PeerSession, prefix: &str, path_id: u32) -> bool {
        let unreach = packet::UnreachNlri {
            family: Family::IPV4,
            entries: vec![packet::PathNlri {
                path_id,
                nlri: prefix.parse().unwrap(),
            }],
        };
        session
            .rx_update(
                None,
                Some(unreach),
                Arc::new(packet::PathAttributes::default()),
                0u32,
            )
            .await
            .is_some()
    }

    #[tokio::test]
    async fn non_gr_reconnect_seeds_prefix_counter_zero() {
        // RFC 4271 §8.2.2 / RFC 4486 §4: without GR the peer's routes are
        // removed at session down, so the next session is seeded with 0 and
        // gets its full limit.
        let global = make_global();
        let tables = make_tables();
        let context = make_context();
        let addr: IpAddr = GR_PEER.parse().unwrap();
        let mut s1 = gr_prefix_session(&tables, &context, 2);
        assert!(!gr_announce(&mut s1, "198.51.100.0/24").await);
        assert!(!gr_announce(&mut s1, "198.51.100.1/32").await);
        tables.unregister_peer(addr, &[Family::IPV4]);
        context
            .lock()
            .unwrap()
            .gr_state
            .process(crate::gr::GrInput::SessionDropped {
                gr: None,
                llgr: None,
            });
        assert_eq!(gr_rib_stats(&tables), (0, 0));

        let mut s2 = gr_prefix_session(&tables, &context, 2);
        gr_establish_with(&mut s2, &global, None).await;
        assert_eq!(gr_counter(&s2), 0);
        assert!(!gr_announce(&mut s2, "198.51.100.0/24").await);
        assert!(!gr_announce(&mut s2, "203.0.113.0/24").await);
        assert!(gr_announce(&mut s2, "203.0.113.1/32").await, "limit 2");
        assert_eq!(gr_rib_stats(&tables), (2, 2));
    }

    #[tokio::test]
    async fn gr_reconnect_family_not_renegotiated_drops_stale_and_seeds_zero() {
        // RFC 4724 §4.2: a family the reconnected peer no longer negotiates
        // GR for loses its stale paths at establishment. The seed runs after
        // that removal, so the session starts at 0 for that family.
        let ipv6_only = Some(NegotiatedGr {
            families: vec![Family::IPV6],
            restart_time: Duration::from_secs(90),
            notification_enabled: false,
        });
        for (label, negotiated_gr) in [("no GR", None), ("GR IPv6 only", ipv6_only)] {
            let global = make_global();
            let tables = make_tables();
            let context = make_context();
            let mut s1 = gr_prefix_session(&tables, &context, 2);
            assert!(!gr_announce(&mut s1, "198.51.100.0/24").await);
            assert!(!gr_announce(&mut s1, "198.51.100.1/32").await);
            gr_session_drop(&tables, &context, false);
            assert_eq!(gr_rib_stats(&tables), (2, 2), "{label}");

            let mut s2 = gr_prefix_session(&tables, &context, 2);
            gr_establish_with(&mut s2, &global, negotiated_gr).await;
            assert_eq!(gr_rib_stats(&tables), (0, 0), "{label}: stale kept");
            assert_eq!(gr_counter(&s2), 0, "{label}");
            assert!(!gr_announce(&mut s2, "203.0.113.0/24").await, "{label}");
            assert!(!gr_announce(&mut s2, "203.0.113.1/32").await, "{label}");
            assert!(gr_announce(&mut s2, "203.0.113.2/32").await, "{label}");
            assert_eq!(gr_counter(&s2), 2, "{label}");
        }
    }

    #[tokio::test]
    async fn gr_reconnect_filtered_stale_path_counts_and_is_freed_at_eor() {
        // RFC 4486 §4: an import-rejected path is kept in the RIB (received,
        // not accepted) and counts against the limit, stale or not. EoR
        // (RFC 4724 §4.2) removes it and the counter and stats follow.
        let global = make_global();
        let tables = make_tables();
        let context = make_context();
        let mut s1 = gr_prefix_session(&tables, &context, 3);
        assert!(!gr_announce(&mut s1, "198.51.100.0/24").await);
        tables.import_policy.store(Some(reject_all_policy()));
        assert!(!gr_announce(&mut s1, "198.51.100.1/32").await);
        tables.import_policy.store(None);
        assert_eq!(gr_counter(&s1), 2);
        assert_eq!(gr_rib_stats(&tables), (2, 1));
        gr_session_drop(&tables, &context, false);

        let mut s2 = gr_prefix_session(&tables, &context, 2);
        gr_establish(&mut s2, &global).await;
        assert_eq!(gr_counter(&s2), 2, "filtered stale path not seeded");
        assert!(
            gr_announce(&mut s2, "203.0.113.0/24").await,
            "new prefix accepted over the limit"
        );
        gr_eor(&mut s2, &global).await;
        assert_eq!(gr_counter(&s2), 0);
        assert_eq!(gr_rib_stats(&tables), (0, 0));
        assert!(!gr_announce(&mut s2, "203.0.113.0/24").await);
        assert!(!gr_announce(&mut s2, "203.0.113.1/32").await);
        assert!(gr_announce(&mut s2, "203.0.113.2/32").await);
    }

    #[tokio::test]
    async fn gr_reconnect_addpath_fresh_path_other_id_keeps_prefix_counted() {
        // RFC 7911 + RFC 4724 §4.2: the new session re-sends a prefix with a
        // path ID different from its stale path. That is not a new prefix
        // (no increment) and EoR, removing only the stale path, leaves the
        // prefix counted (no decrement).
        let global = make_global();
        let tables = make_tables();
        let context = make_context();
        let mut s1 = gr_prefix_session(&tables, &context, 2);
        assert!(!gr_announce_id(&mut s1, "198.51.100.0/24", 7).await);
        assert!(!gr_announce_id(&mut s1, "198.51.100.1/32", 0).await);
        gr_session_drop(&tables, &context, false);

        let mut s2 = gr_prefix_session(&tables, &context, 2);
        gr_establish(&mut s2, &global).await;
        assert_eq!(gr_counter(&s2), 2);
        assert!(!gr_announce_id(&mut s2, "198.51.100.0/24", 9).await);
        assert_eq!(gr_counter(&s2), 2, "extra Add-Path path counted as new");
        assert_eq!(gr_rib_stats(&tables), (2, 3));

        gr_eor(&mut s2, &global).await;
        assert_eq!(gr_counter(&s2), 1, "prefix with a fresh path decremented");
        assert_eq!(gr_rib_stats(&tables), (1, 1));
        assert!(!gr_withdraw_id(&mut s2, "198.51.100.0/24", 9).await);
        assert_eq!(gr_counter(&s2), 0);
        assert_eq!(gr_rib_stats(&tables), (0, 0));
    }

    #[tokio::test]
    async fn session_without_prefix_limit_takes_no_seeding() {
        // No max-prefixes configured: no counter exists, establishment
        // creates none, and no prefix is refused.
        let global = make_global();
        let tables = make_tables();
        let context = make_context();
        let mut s1 = gr_prefix_session(&tables, &context, 2);
        s1.prefix_counters.clear();
        for i in 0..3 {
            assert!(!gr_announce(&mut s1, &format!("198.51.100.{i}/32")).await);
        }
        gr_session_drop(&tables, &context, false);

        let mut s2 = gr_prefix_session(&tables, &context, 2);
        s2.prefix_counters.clear();
        gr_establish(&mut s2, &global).await;
        assert!(s2.prefix_counters.is_empty(), "seeding created a counter");
        for i in 0..5 {
            assert!(!gr_announce(&mut s2, &format!("203.0.113.{i}/32")).await);
        }
        assert_eq!(gr_rib_stats(&tables), (8, 8));
        gr_eor(&mut s2, &global).await;
        assert_eq!(gr_rib_stats(&tables), (5, 5));
    }

    #[tokio::test]
    async fn gr_reconnect_lowered_limit_refuses_new_accepts_replacements() {
        // RFC 4486 §4: the limit was lowered between sessions (4 -> 2) while
        // 4 stale prefixes remain. The seed is above the new max: new
        // prefixes are refused, replacements of held prefixes are accepted.
        // Withdraws (also of a stale prefix never re-sent) and EoR bring the
        // count down until new prefixes fit. Four shards: the seed is summed
        // over all of them.
        let global = make_global();
        let tables: TableHandle = Arc::new(TableManager::new(4));
        let context = make_context();
        let held = [
            "198.51.100.0/32",
            "198.51.100.1/32",
            "198.51.100.2/32",
            "198.51.100.3/32",
        ];
        let mut s1 = gr_prefix_session(&tables, &context, 4);
        for p in held {
            assert!(!gr_announce(&mut s1, p).await);
        }
        gr_session_drop(&tables, &context, false);

        let mut s2 = gr_prefix_session(&tables, &context, 2);
        gr_establish(&mut s2, &global).await;
        assert_eq!(gr_counter(&s2), 4, "seed not summed over shards");
        assert!(!gr_announce(&mut s2, held[0]).await, "replacement refused");
        assert!(gr_announce(&mut s2, "203.0.113.0/32").await, "new accepted");
        assert_eq!(gr_counter(&s2), 4);
        assert!(!gr_withdraw(&mut s2, held[0]).await);
        // Withdraw of a stale prefix the new session never re-sent.
        assert!(!gr_withdraw(&mut s2, held[1]).await);
        assert_eq!(gr_counter(&s2), 2);
        assert_eq!(gr_rib_stats(&tables), (2, 2));
        assert!(gr_announce(&mut s2, "203.0.113.0/32").await, "at the max");

        gr_eor(&mut s2, &global).await;
        assert_eq!(gr_counter(&s2), 0);
        assert_eq!(gr_rib_stats(&tables), (0, 0));
        assert!(!gr_announce(&mut s2, "203.0.113.0/32").await);
        assert!(!gr_announce(&mut s2, "203.0.113.1/32").await);
        assert!(gr_announce(&mut s2, "203.0.113.2/32").await);
    }

    // ---- families_to_drop_on_disconnect ----

    #[test]
    fn drop_on_disconnect_no_gr_drops_all_families() {
        let families = [Family::IPV4, Family::IPV6];
        let result = families_to_drop_on_disconnect(families.iter(), None, None);
        assert_eq!(result.len(), 2);
        assert!(result.contains(&Family::IPV4));
        assert!(result.contains(&Family::IPV6));
    }

    #[test]
    fn drop_on_disconnect_gr_for_all_drops_nothing() {
        let families = [Family::IPV4, Family::IPV6];
        let negotiated_gr = NegotiatedGr {
            families: vec![Family::IPV4, Family::IPV6],
            restart_time: Duration::from_secs(90),
            notification_enabled: false,
        };
        let result = families_to_drop_on_disconnect(families.iter(), Some(&negotiated_gr), None);
        assert!(result.is_empty());
    }

    #[test]
    fn drop_on_disconnect_gr_for_ipv4_only_drops_ipv6() {
        let families = [Family::IPV4, Family::IPV6];
        let negotiated_gr = NegotiatedGr {
            families: vec![Family::IPV4],
            restart_time: Duration::from_secs(90),
            notification_enabled: false,
        };
        let result = families_to_drop_on_disconnect(families.iter(), Some(&negotiated_gr), None);
        assert_eq!(result, vec![Family::IPV6]);
    }

    // ---- disconnect drops non-GR family routes in the routing table ----

    #[tokio::test]
    async fn disconnect_with_gr_drops_non_gr_family_routes() {
        use std::net::Ipv4Addr;
        let tables = make_tables();
        let remote_addr: IpAddr = "10.0.0.2".parse().unwrap();
        let local_addr: IpAddr = "127.0.0.1".parse().unwrap();

        let source = Arc::new(table::Source::new(
            remote_addr,
            local_addr,
            65002,
            65001,
            Ipv4Addr::new(10, 0, 0, 2),
            PeerRole::Ebgp,
        ));
        let ipv4_net: packet::Nlri = "10.1.0.0/24".parse().unwrap();
        let ipv6_net: packet::Nlri = "2001:db8::/32".parse().unwrap();
        let attrs = Arc::new(packet::PathAttributes::default());
        let nh4 = packet::bgp::Nexthop::V4(Ipv4Addr::new(10, 0, 0, 2));
        let nh6 =
            packet::bgp::Nexthop::V6(std::net::Ipv6Addr::new(0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 1));

        // Insert one IPv4 route and one IPv6 route for the peer.
        {
            let mut t = tables.shards[0].lock().unwrap();
            let _ = t.rtable.insert(
                source.clone(),
                Family::IPV4,
                ipv4_net,
                0,
                Some(nh4),
                attrs.clone(),
                None,
                false,
                false,
                None,
                0u32,
            );
            let _ = t.rtable.insert(
                source.clone(),
                Family::IPV6,
                ipv6_net,
                0,
                Some(nh6),
                attrs.clone(),
                None,
                false,
                false,
                None,
                0u32,
            );
        }

        // GR active for IPv4 only: IPv6 must be dropped immediately, IPv4 preserved.
        let negotiated_gr = NegotiatedGr {
            families: vec![Family::IPV4],
            restart_time: Duration::from_secs(90),
            notification_enabled: false,
        };
        let session_families = [Family::IPV4, Family::IPV6];
        let drop_families =
            families_to_drop_on_disconnect(session_families.iter(), Some(&negotiated_gr), None);
        tables.drop_families(remote_addr, &drop_families);

        let t = tables.shards[0].lock().unwrap();
        // IPv4 route (GR family) must still be in the table.
        assert_eq!(t.rtable.collect_loc_rib_paths(&Family::IPV4).len(), 1);
        // IPv6 route (non-GR family) must have been removed.
        assert!(t.rtable.collect_loc_rib_paths(&Family::IPV6).is_empty());
    }

    #[tokio::test]
    async fn disconnect_without_gr_drops_all_routes() {
        use std::net::Ipv4Addr;
        let tables = make_tables();
        let remote_addr: IpAddr = "10.0.0.3".parse().unwrap();
        let local_addr: IpAddr = "127.0.0.1".parse().unwrap();

        let source = Arc::new(table::Source::new(
            remote_addr,
            local_addr,
            65003,
            65001,
            Ipv4Addr::new(10, 0, 0, 3),
            PeerRole::Ebgp,
        ));
        let ipv4_net: packet::Nlri = "10.2.0.0/24".parse().unwrap();
        let attrs = Arc::new(packet::PathAttributes::default());
        let nh4 = packet::bgp::Nexthop::V4(Ipv4Addr::new(10, 0, 0, 3));

        {
            let mut t = tables.shards[0].lock().unwrap();
            t.rtable.insert(
                source,
                Family::IPV4,
                ipv4_net,
                0,
                Some(nh4),
                attrs,
                None,
                false,
                false,
                None,
                0u32,
            );
        }
        assert_eq!(
            tables.shards[0]
                .lock()
                .unwrap()
                .rtable
                .collect_loc_rib_paths(&Family::IPV4)
                .len(),
            1
        );

        // No GR: all families dropped.
        let session_families = [Family::IPV4];
        let drop_families = families_to_drop_on_disconnect(session_families.iter(), None, None);
        tables.drop_families(remote_addr, &drop_families);

        assert!(
            tables.shards[0]
                .lock()
                .unwrap()
                .rtable
                .collect_loc_rib_paths(&Family::IPV4)
                .is_empty()
        );
    }

    // ---- LLGR-only disconnect: routes preserved in RIB ----

    #[test]
    fn drop_on_disconnect_llgr_only_drops_nothing() {
        // LLGR-only (no GR): the LLGR family should be excluded from drop_families.
        let families = [Family::IPV4];
        let llgr = NegotiatedLlgr {
            families: vec![(Family::IPV4, Duration::from_secs(600))],
        };
        let result = families_to_drop_on_disconnect(families.iter(), None, Some(&llgr));
        assert!(result.is_empty());
    }

    #[test]
    fn drop_on_disconnect_llgr_for_ipv4_drops_ipv6() {
        // LLGR covers IPv4 but not IPv6: IPv6 must still be dropped immediately.
        let families = [Family::IPV4, Family::IPV6];
        let llgr = NegotiatedLlgr {
            families: vec![(Family::IPV4, Duration::from_secs(600))],
        };
        let result = families_to_drop_on_disconnect(families.iter(), None, Some(&llgr));
        assert_eq!(result, vec![Family::IPV6]);
    }

    #[test]
    fn drop_on_disconnect_gr_and_llgr_together_drops_nothing() {
        // GR covers IPv4, LLGR covers IPv6; nothing should be dropped immediately.
        let families = [Family::IPV4, Family::IPV6];
        let gr = NegotiatedGr {
            families: vec![Family::IPV4],
            restart_time: Duration::from_secs(90),
            notification_enabled: false,
        };
        let llgr = NegotiatedLlgr {
            families: vec![(Family::IPV6, Duration::from_secs(600))],
        };
        let result = families_to_drop_on_disconnect(families.iter(), Some(&gr), Some(&llgr));
        assert!(result.is_empty());
    }

    // After a session ends via EOF the FSM Connection slot must be cleared
    // so that the next connection is not rejected.
    #[tokio::test]
    async fn fsm_slot_cleared_after_eof() {
        let global = make_global();
        let tables = make_tables();
        let (client, server) = loopback_pair().await;
        let remote_addr = client.local_addr().unwrap().ip();

        {
            let mut g = global.write().await;
            g.add_peer(default_peer_params(remote_addr), None).unwrap();
        }

        let session = accept_connection(&global, &tables, server, crate::fsm::Role::Passive)
            .await
            .unwrap();

        // Spawn the session task.  The session sends BGP OPEN and waits for I/O.
        let (active_tx, _active_rx) = mpsc::unbounded_channel::<TcpStream>();
        let global_clone = Arc::clone(&global);
        let h = tokio::spawn(async move { session.run(global_clone, active_tx).await });

        // Drop the client-side socket → the server sees EOF → Input::Disconnected
        // is routed through the FSM, which clears the Connection slot.
        drop(client);
        h.await.unwrap();

        // After run() completes the passive FSM slot must be None.
        let g = global.read().await;
        let ctx = g.peers[&remote_addr].context.lock().unwrap();
        let arb = ctx.conn_arbiter.lock().unwrap();
        assert!(arb.fsm.connection(crate::fsm::Role::Passive).is_none());
    }

    // ---- Selection Deferral (Restarting Speaker, RFC 4724 section 4.1) ----

    fn make_selection_deferral(peers: &[(IpAddr, Vec<Family>)]) -> crate::gr::RestartingDeferral {
        let map: fnv::FnvHashMap<IpAddr, Vec<Family>> = peers.iter().cloned().collect();
        let (deferral, _) = crate::gr::RestartingDeferral::new(map, Some(Duration::from_secs(360)));
        deferral
    }

    #[tokio::test]
    async fn selection_deferral_peer_established_starts_no_timer() {
        let global = make_global();
        let tables = make_tables();
        let remote_addr: IpAddr = "10.0.0.1".parse().unwrap();
        let context = make_context();

        // Install a selection_deferral with this peer as the sole GR peer.
        global.write().await.selection_deferral = Some(make_selection_deferral(&[(
            remote_addr,
            vec![Family::IPV4],
        )]));

        let negotiated_gr = Some(NegotiatedGr {
            families: vec![Family::IPV4],
            restart_time: Duration::from_secs(90),
            notification_enabled: false,
        });
        let mut session = PeerSession::new_for_test(remote_addr, context, tables);
        session
            .process_effects(
                vec![GlobalEffect::GrSessionEstablished { negotiated_gr }],
                &global,
            )
            .await;

        let g = global.read().await;
        // RFC-021: the Selection_Deferral_Timer runs from the deferral's
        // creation (`start_selection_deferral`, not used here), so the
        // establishment starts none.
        assert!(g.selection_deferral_timer.is_none());
        // selection_deferral is still Some (waiting for EOR).
        assert!(g.selection_deferral.is_some());
    }

    #[tokio::test]
    async fn selection_deferral_eor_received_completes_deferral() {
        let global = make_global();
        let tables = make_tables();
        let remote_addr: IpAddr = "10.0.0.1".parse().unwrap();
        let context = make_context();

        // Install selection_deferral: one peer, one family.
        global.write().await.selection_deferral = Some(make_selection_deferral(&[(
            remote_addr,
            vec![Family::IPV4],
        )]));

        let negotiated_gr = Some(NegotiatedGr {
            families: vec![Family::IPV4],
            restart_time: Duration::from_secs(90),
            notification_enabled: false,
        });
        let mut session = PeerSession::new_for_test(remote_addr, context, tables);

        // Establish → moves to Deferring.
        session
            .process_effects(
                vec![GlobalEffect::GrSessionEstablished { negotiated_gr }],
                &global,
            )
            .await;

        // EOR received → deferral completes.
        session
            .process_effects(
                vec![GlobalEffect::GrEorReceived {
                    family: Family::IPV4,
                }],
                &global,
            )
            .await;

        let g = global.read().await;
        // Deferral must be cleared after all EOR received.
        assert!(g.selection_deferral.is_none());
        assert!(g.selection_deferral_timer.is_none());
    }

    #[tokio::test]
    async fn selection_deferral_timer_expired_clears_deferral() {
        let global = make_global();
        let tables = make_tables();
        let remote_addr: IpAddr = "10.0.0.1".parse().unwrap();

        // Install selection_deferral in Deferring state by processing PeerEstablished.
        {
            let mut g = global.write().await;
            let mut deferral = make_selection_deferral(&[(remote_addr, vec![Family::IPV4])]);
            // Advance to Deferring by feeding PeerEstablished.
            deferral.process(crate::gr::RestartingInput::PeerEstablished(
                remote_addr,
                vec![Family::IPV4],
            ));
            g.selection_deferral = Some(deferral);
        }

        // Fire the timer directly.
        gr_selection_deferral_timer_expired(global.clone(), tables).await;

        let g = global.read().await;
        // Deferral must be cleared after timer expiry.
        assert!(g.selection_deferral.is_none());
    }

    #[tokio::test]
    async fn selection_deferral_unknown_peer_established_is_noop() {
        let global = make_global();
        let tables = make_tables();
        let remote_addr: IpAddr = "10.0.0.1".parse().unwrap();
        let unknown_addr: IpAddr = "10.0.0.99".parse().unwrap();
        let context = make_context();

        // Install selection_deferral with remote_addr, but session is from unknown_addr.
        global.write().await.selection_deferral = Some(make_selection_deferral(&[(
            remote_addr,
            vec![Family::IPV4],
        )]));

        let negotiated_gr = Some(NegotiatedGr {
            families: vec![Family::IPV4],
            restart_time: Duration::from_secs(90),
            notification_enabled: false,
        });
        let mut session = PeerSession::new_for_test(unknown_addr, context, tables);
        session
            .process_effects(
                vec![GlobalEffect::GrSessionEstablished { negotiated_gr }],
                &global,
            )
            .await;

        let g = global.read().await;
        // Unknown peer: timer must NOT be started, deferral still in AwaitingStart.
        assert!(g.selection_deferral_timer.is_none());
        assert!(g.selection_deferral.is_some());
    }

    // ---- Selection_Deferral_Timer config (RFC-023, E3) and DeletePeer (E4) ----

    fn gr_global(deferral: Option<u16>, stale: Option<f64>) -> config::GracefulRestartConfig {
        config::GracefulRestartConfig {
            enabled: Some(true),
            deferral_time: deferral,
            stale_routes_time: stale,
            ..Default::default()
        }
    }

    fn gr_deferral_peer(addr: IpAddr, deferral_time: u16) -> PeerParams {
        let mut params = default_peer_params(addr);
        params.expected_remote_asn = 65002;
        params.passive = true;
        params.families.insert(Family::IPV4, 0);
        params.graceful_restart = Some(GrPeerConfig {
            restart_time: 90,
            notification_enabled: false,
            families: vec![Family::IPV4],
            stale_routes_time: DEFAULT_STALE_ROUTES_TIME,
            deferral_time,
        });
        params
    }

    #[test]
    fn selection_deferral_prefers_global_deferral_time() {
        // RFC 4724 §4.1 (RFC-023): the Selection_Deferral_Timer is the
        // global deferral-time first, over the neighbors' and over the
        // legacy global stale-routes-time (a warning when that differs).
        let (t, w) = selection_deferral_time(Some(&gr_global(Some(120), None)), &[200]).unwrap();
        assert_eq!(t, Some(Duration::from_secs(120)));
        assert!(w.is_empty(), "{w:?}");
        let (t, w) =
            selection_deferral_time(Some(&gr_global(Some(120), Some(300.0))), &[200]).unwrap();
        assert_eq!(t, Some(Duration::from_secs(120)));
        assert!(w.iter().any(|w| w.contains("differ")), "{w:?}");
        let (_, w) =
            selection_deferral_time(Some(&gr_global(Some(120), Some(120.0))), &[]).unwrap();
        assert!(w.is_empty(), "same value: {w:?}");
    }

    #[tokio::test]
    async fn selection_deferral_uses_max_neighbor_deferral_time() {
        // RFC 4724 §4.1 (RFC-023): without a global deferral-time, the one
        // Selection_Deferral_Timer is the largest neighbor deferral-time
        // (GoBGP's is per neighbor).
        let global = make_global();
        {
            let mut g = global.write().await;
            for (addr, d) in [("192.0.2.10", 90), ("192.0.2.11", 200), ("192.0.2.12", 0)] {
                g.add_peer(gr_deferral_peer(addr.parse().unwrap(), d), None)
                    .unwrap();
            }
            let mut no_gr = default_peer_params("192.0.2.13".parse().unwrap());
            no_gr.passive = true;
            g.add_peer(no_gr, None).unwrap();
        }
        let (peers, times) = global.read().await.selection_deferral_peers();
        assert_eq!(peers.len(), 3, "GR peers only");
        let (t, w) = selection_deferral_time(None, &times).unwrap();
        assert_eq!(t, Some(Duration::from_secs(200)));
        assert!(w.is_empty(), "{w:?}");
        let (t, w) =
            selection_deferral_time(Some(&gr_global(Some(0), Some(30.0))), &times).unwrap();
        assert_eq!(t, Some(Duration::from_secs(200)));
        assert!(w.iter().any(|w| w.contains("differ")), "{w:?}");
    }

    #[test]
    fn selection_deferral_legacy_stale_routes_time_still_works() {
        // RFC-023: with no deferral-time anywhere, the global
        // stale-routes-time still sets the timer (deprecated, with a
        // warning), and 0 still means no bound.
        let (t, w) = selection_deferral_time(Some(&gr_global(None, Some(300.0))), &[0, 0]).unwrap();
        assert_eq!(t, Some(Duration::from_secs(300)));
        assert!(w.iter().any(|w| w.contains("deprecated")), "{w:?}");
        let (t, _) = selection_deferral_time(Some(&gr_global(None, Some(1.5))), &[]).unwrap();
        assert_eq!(t, Some(Duration::from_millis(1500)));
        let (t, w) = selection_deferral_time(Some(&gr_global(Some(0), Some(0.0))), &[]).unwrap();
        assert_eq!(t, None, "0: wait for End-of-RIB without bound");
        assert!(w.iter().any(|w| w.contains("deprecated")), "{w:?}");
    }

    #[test]
    fn legacy_stale_routes_time_zero_warns_that_the_timer_is_off() {
        // SEC-C06 (J11), RFC 4724 §4.1: the legacy global stale-routes-time
        // 0 keeps meaning "no bound" (user decision); its deprecation
        // warning says that it disables the Selection_Deferral_Timer. A
        // non-zero value does not get that sentence.
        let (t, w) = selection_deferral_time(Some(&gr_global(None, Some(0.0))), &[]).unwrap();
        assert_eq!(t, None);
        assert_eq!(w.len(), 1, "{w:?}");
        assert!(w[0].contains("deprecated"), "{w:?}");
        assert!(
            w[0].contains("disables the Selection_Deferral_Timer"),
            "{w:?}"
        );
        let (_, w) = selection_deferral_time(Some(&gr_global(None, Some(300.0))), &[]).unwrap();
        assert!(!w[0].contains("disables"), "{w:?}");
    }

    #[test]
    fn final_notification_write_bound_follows_hold_time() {
        // SEC-C03 (J4), RFC 4271 §4.2: the lower of the negotiated hold
        // time and 10 s; 10 s without one (0: disabled or not negotiated).
        assert_eq!(final_notification_write_bound(0), Duration::from_secs(10));
        assert_eq!(final_notification_write_bound(3), Duration::from_secs(3));
        assert_eq!(final_notification_write_bound(9), Duration::from_secs(9));
        assert_eq!(final_notification_write_bound(10), Duration::from_secs(10));
        assert_eq!(final_notification_write_bound(90), Duration::from_secs(10));
        assert_eq!(
            final_notification_write_bound(u64::from(u16::MAX)),
            Duration::from_secs(10)
        );
    }

    #[test]
    fn selection_deferral_default_360() {
        for gr in [None, Some(gr_global(None, None))] {
            let (t, w) = selection_deferral_time(gr.as_ref(), &[]).unwrap();
            assert_eq!(t, Some(Duration::from_secs(360)));
            assert!(w.is_empty(), "{w:?}");
        }
    }

    #[test]
    fn deferral_time_zero_is_default() {
        // RFC-023: deferral-time 0 is "unset" (GoBGP fills in 360).
        let (t, w) = selection_deferral_time(Some(&gr_global(Some(0), None)), &[0, 0]).unwrap();
        assert_eq!(t, Some(Duration::from_secs(360)));
        assert!(w.is_empty(), "{w:?}");
        let (t, _) = selection_deferral_time(Some(&gr_global(Some(0), None)), &[45]).unwrap();
        assert_eq!(
            t,
            Some(Duration::from_secs(45)),
            "falls through to the neighbors"
        );
    }

    #[test]
    fn invalid_deferral_seconds_rejected_not_panic() {
        // E3: a global stale-routes-time that is not a finite number of
        // seconds in 0..=65535 is a config error, never a panic in the
        // Duration conversion; also when deferral-time takes precedence.
        for bad in [
            -1.0,
            f64::NAN,
            f64::INFINITY,
            f64::NEG_INFINITY,
            1e30,
            65535.5,
        ] {
            let e = selection_deferral_time(Some(&gr_global(None, Some(bad))), &[]).unwrap_err();
            assert!(e.contains("stale-routes-time"), "{bad}: {e}");
            assert!(
                selection_deferral_time(Some(&gr_global(Some(120), Some(bad))), &[200]).is_err(),
                "{bad}"
            );
        }
        for ok in [0.0, 0.5, 65535.0] {
            assert!(
                selection_deferral_time(Some(&gr_global(None, Some(ok))), &[]).is_ok(),
                "{ok}"
            );
        }
    }

    #[test]
    fn neighbor_deferral_time_parsed_from_config() {
        // RFC-023: the neighbor and peer-group deferral-time is kept for the
        // Selection_Deferral_Timer; absent means 0 (unset).
        let conf = |deferral: &str| {
            format!(
                r#"
[config]
neighbor-address = "192.0.2.2"
peer-as = 65002

[graceful-restart.config]
enabled = true
{deferral}

[[afi-safis]]
[afi-safis.config]
afi-safi-name = "ipv4-unicast"
[afi-safis.mp-graceful-restart.config]
enabled = true
"#
            )
        };
        for (deferral, want) in [("deferral-time = 200", 200), ("", 0)] {
            let p = make_peer_params(&conf(deferral));
            let gr = p.graceful_restart.as_ref().expect("graceful_restart");
            assert_eq!(gr.deferral_time, want, "{deferral}");
        }
        let pg: rustybgp_config::generate::PeerGroup = toml::from_str(
            r#"
[config]
peer-group-name = "pg"
peer-as = 65002

[graceful-restart.config]
enabled = true
deferral-time = 150

[[afi-safis]]
[afi-safis.config]
afi-safi-name = "ipv4-unicast"
[afi-safis.mp-graceful-restart.config]
enabled = true
"#,
        )
        .unwrap();
        let pg = PeerGroup::from(&pg);
        assert_eq!(
            pg.graceful_restart.as_ref().map(|g| g.deferral_time),
            Some(150)
        );
    }

    #[tokio::test]
    async fn delete_never_established_gr_peer_leaves_deferral() {
        // RFC 4724 §4.1 (E4): a deleted peer is no longer awaited. A GR peer
        // that never established has no session whose end withdraws it, so
        // DeletePeer does. Peers {A, B}: delete A, B sends End-of-RIB; the
        // deferral ends with no timer, and nothing deadlocks on the global
        // lock.
        let svc = make_grpc_service();
        let a: IpAddr = "192.0.2.10".parse().unwrap();
        let b: IpAddr = "192.0.2.11".parse().unwrap();
        {
            let mut g = svc.global.write().await;
            for addr in [a, b] {
                g.add_peer(gr_deferral_peer(addr, 0), None).unwrap();
            }
        }
        let (peers, _) = svc.global.read().await.selection_deferral_peers();
        start_selection_deferral(
            &svc.global,
            &svc.tables,
            peers,
            Some(Duration::from_secs(360)),
        )
        .await;
        tokio::time::timeout(Duration::from_secs(5), async {
            svc.delete_peer(tonic::Request::new(api::DeletePeerRequest {
                address: a.to_string(),
                ..Default::default()
            }))
            .await
            .unwrap();
            let mut s = PeerSession::new_for_test(b, make_context(), svc.tables.clone());
            s.process_effects(
                vec![
                    GlobalEffect::GrSessionEstablished {
                        negotiated_gr: Some(gr_negotiated(false)),
                    },
                    GlobalEffect::GrEorReceived {
                        family: Family::IPV4,
                    },
                ],
                &svc.global,
            )
            .await;
        })
        .await
        .expect("DeletePeer / End-of-RIB deadlocked");
        let g = svc.global.read().await;
        assert!(
            g.selection_deferral.is_none(),
            "deleted peer still pending in the deferral"
        );
        assert!(g.selection_deferral_timer.is_none());
        assert_eq!(svc.tables.deferring_shards(Family::IPV4), 0);
    }

    // ---- RFC 8538 N-bit: negotiate_gr N-bit extraction ----

    async fn make_gr_cap(local_flags: u8, peer_flags: u8) -> Option<NegotiatedGr> {
        let tables = make_tables();
        let context = make_context();
        let mut session = PeerSession::new_for_test("10.0.0.1".parse().unwrap(), context, tables);
        session.local_cap = vec![packet::Capability::GracefulRestart {
            flags: local_flags,
            restart_time: 120,
            families: vec![(Family::IPV4, 0)],
        }];
        let remote_caps = vec![packet::Capability::GracefulRestart {
            flags: peer_flags,
            restart_time: 90,
            families: vec![(Family::IPV4, 0)],
        }];
        session.negotiate_gr(&remote_caps)
    }

    #[tokio::test]
    async fn negotiate_gr_both_n_bit_sets_notification_enabled() {
        let gr = make_gr_cap(0x4, 0x4).await.unwrap();
        assert!(gr.notification_enabled);
    }

    #[tokio::test]
    async fn negotiate_gr_only_local_n_bit_not_enabled() {
        let gr = make_gr_cap(0x4, 0x0).await.unwrap();
        assert!(!gr.notification_enabled);
    }

    #[tokio::test]
    async fn negotiate_gr_only_peer_n_bit_not_enabled() {
        let gr = make_gr_cap(0x0, 0x4).await.unwrap();
        assert!(!gr.notification_enabled);
    }

    #[tokio::test]
    async fn negotiate_gr_neither_n_bit_not_enabled() {
        let gr = make_gr_cap(0x0, 0x0).await.unwrap();
        assert!(!gr.notification_enabled);
    }

    #[test]
    fn negotiate_gr_reports_restart_state() {
        // RFC 4724 §3 / §4.1: the Restart State (R) bit is 0x8 of the
        // peer's GR capability flags.
        for (flags, want) in [(0x8, true), (0xc, true), (0x4, false), (0, false)] {
            assert_eq!(
                PeerSession::negotiate_restart_state(&[gr_cap(flags, &[Family::IPV4])]),
                want,
                "{flags:#x}"
            );
        }
        // Also without a GR family in common; never without a GR capability.
        assert!(PeerSession::negotiate_restart_state(&[gr_cap(0x8, &[])]));
        assert!(!PeerSession::negotiate_restart_state(&[
            packet::Capability::FourOctetAsNumber(65002)
        ]));
    }

    // ---- negotiate_llgr ----

    fn make_session_with_llgr_cap(local_stale: u32) -> PeerSession {
        let tables = make_tables();
        let context = make_context();
        let mut session = PeerSession::new_for_test("10.0.0.1".parse().unwrap(), context, tables);
        session.local_cap = vec![packet::Capability::LongLivedGracefulRestart(vec![(
            Family::IPV4,
            0,
            local_stale,
        )])];
        session
    }

    #[tokio::test]
    async fn negotiate_llgr_succeeds_when_both_advertise() {
        let session = make_session_with_llgr_cap(600);
        // RFC 9494 §4.5: with the peer's GR capability (else LLGR is ignored).
        let remote_caps = vec![
            gr_cap(0, &[Family::IPV4]),
            packet::Capability::LongLivedGracefulRestart(vec![(Family::IPV4, 0, 300)]),
        ];
        let llgr = session.negotiate_llgr(&remote_caps).unwrap();
        assert_eq!(llgr.families.len(), 1);
        assert_eq!(llgr.families[0].0, Family::IPV4);
        // Stale time comes from the peer's capability.
        assert_eq!(llgr.families[0].1, Duration::from_secs(300));
    }

    #[tokio::test]
    async fn negotiate_llgr_none_when_peer_does_not_advertise() {
        let session = make_session_with_llgr_cap(600);
        // Peer sends no LLGR capability.
        let remote_caps = vec![packet::Capability::RouteRefresh];
        assert!(session.negotiate_llgr(&remote_caps).is_none());
    }

    #[tokio::test]
    async fn negotiate_llgr_none_when_local_does_not_advertise() {
        let tables = make_tables();
        let context = make_context();
        let mut session = PeerSession::new_for_test("10.0.0.1".parse().unwrap(), context, tables);
        // No LLGR in local_cap.
        session.local_cap = vec![packet::Capability::RouteRefresh];
        // RFC 9494 §4.5: with the peer's GR capability (else LLGR is ignored).
        let remote_caps = vec![
            gr_cap(0, &[Family::IPV4]),
            packet::Capability::LongLivedGracefulRestart(vec![(Family::IPV4, 0, 300)]),
        ];
        assert!(session.negotiate_llgr(&remote_caps).is_none());
    }

    #[tokio::test]
    async fn negotiate_llgr_empty_when_no_family_overlap() {
        let session = make_session_with_llgr_cap(600); // local: IPV4
        // RFC 9494 §4.5: with the peer's GR capability (else LLGR is ignored).
        let remote_caps = vec![
            gr_cap(0, &[Family::IPV4]),
            packet::Capability::LongLivedGracefulRestart(vec![(Family::IPV6, 0, 300)]),
        ]; // peer: IPV6 only
        assert!(session.negotiate_llgr(&remote_caps).is_none());
    }

    #[tokio::test]
    async fn negotiate_llgr_falls_back_to_local_time_when_peer_sends_zero() {
        // Peer sends stale-time=0 (some implementations omit the value or send 0).
        // RFC 9494 says LLGR MUST NOT activate for that family, but we fall back to
        // our locally configured time so that helper mode still engages.
        let session = make_session_with_llgr_cap(300); // local: 300s
        // RFC 9494 §4.5: with the peer's GR capability (else LLGR is ignored).
        let remote_caps = vec![
            gr_cap(0, &[Family::IPV4]),
            packet::Capability::LongLivedGracefulRestart(vec![(
                Family::IPV4,
                0,
                0, // peer sends 0
            )]),
        ];
        let llgr = session.negotiate_llgr(&remote_caps).unwrap();
        assert_eq!(llgr.families.len(), 1);
        assert_eq!(llgr.families[0].0, Family::IPV4);
        assert_eq!(llgr.families[0].1, Duration::from_secs(300)); // fallback to local
    }

    #[tokio::test]
    async fn negotiate_llgr_none_when_both_sides_send_zero() {
        // If both local and peer stale-times are 0, LLGR should not activate.
        let session = make_session_with_llgr_cap(0); // local: 0s
        // RFC 9494 §4.5: with the peer's GR capability (else LLGR is ignored).
        let remote_caps = vec![
            gr_cap(0, &[Family::IPV4]),
            packet::Capability::LongLivedGracefulRestart(vec![(Family::IPV4, 0, 0)]),
        ];
        assert!(session.negotiate_llgr(&remote_caps).is_none());
    }

    #[tokio::test]
    async fn build_local_cap_includes_llgr_when_configured() {
        let mut families = FnvHashMap::default();
        families.insert(Family::IPV4, 0u8);
        let llgr = LlgrPeerConfig {
            families: vec![(Family::IPV4, 600)],
        };
        let caps = PeerParams::build_local_cap(
            "10.0.0.1".parse().unwrap(),
            65001,
            &families,
            None,
            Some(&llgr),
        );
        let has_llgr = caps.iter().any(|c| {
            matches!(
                c,
                packet::Capability::LongLivedGracefulRestart(v)
                if v.iter().any(|(f, _, t)| *f == Family::IPV4 && *t == 600)
            )
        });
        assert!(has_llgr, "LLGR capability must be advertised");
    }

    #[tokio::test]
    async fn build_local_cap_no_llgr_when_not_configured() {
        let mut families = FnvHashMap::default();
        families.insert(Family::IPV4, 0u8);
        let caps =
            PeerParams::build_local_cap("10.0.0.1".parse().unwrap(), 65001, &families, None, None);
        let has_llgr = caps
            .iter()
            .any(|c| matches!(c, packet::Capability::LongLivedGracefulRestart(_)));
        assert!(!has_llgr, "no LLGR capability when llgr config is None");
    }

    // ---- RFC 8538 N-bit: gr_on_disconnect logic ----

    fn make_negotiated_gr(notification_enabled: bool) -> NegotiatedGr {
        NegotiatedGr {
            families: vec![Family::IPV4],
            restart_time: Duration::from_secs(90),
            notification_enabled,
        }
    }

    fn cease(subcode: u8) -> crate::fsm::SessionDownReason {
        crate::fsm::SessionDownReason::RemoteNotification(bgp::Message::Notification(
            rustybgp_packet::Notification::Other {
                code: 6,
                subcode,
                data: vec![],
            },
        ))
    }

    fn local_cease(subcode: u8) -> crate::fsm::SessionDownReason {
        crate::fsm::SessionDownReason::LocalNotification(bgp::Message::Notification(
            rustybgp_packet::Notification::Other {
                code: 6,
                subcode,
                data: vec![],
            },
        ))
    }

    #[test]
    fn gr_on_disconnect_tcp_drop_always_applies() {
        assert!(gr_on_disconnect(&None, make_negotiated_gr(false)).is_some());
        assert!(gr_on_disconnect(&None, make_negotiated_gr(true)).is_some());
    }

    #[test]
    fn gr_on_disconnect_io_error_always_applies() {
        let r = Some(crate::fsm::SessionDownReason::IoError);
        assert!(gr_on_disconnect(&r, make_negotiated_gr(false)).is_some());
        assert!(gr_on_disconnect(&r, make_negotiated_gr(true)).is_some());
    }

    #[test]
    fn gr_on_disconnect_remote_notification_requires_n_bit() {
        assert!(gr_on_disconnect(&Some(cease(0)), make_negotiated_gr(false)).is_none());
        assert!(gr_on_disconnect(&Some(cease(0)), make_negotiated_gr(true)).is_some());
    }

    #[test]
    fn gr_on_disconnect_hard_reset_never_applies() {
        let hard_reset =
            crate::fsm::SessionDownReason::RemoteNotification(bgp::Message::Notification(
                rustybgp_packet::Notification::CeaseHardReset { data: vec![] },
            ));
        assert!(gr_on_disconnect(&Some(hard_reset.clone()), make_negotiated_gr(false)).is_none());
        assert!(gr_on_disconnect(&Some(hard_reset), make_negotiated_gr(true)).is_none());
    }

    #[test]
    fn gr_on_disconnect_local_notification_requires_n_bit() {
        assert!(gr_on_disconnect(&Some(local_cease(0)), make_negotiated_gr(false)).is_none());
        assert!(gr_on_disconnect(&Some(local_cease(0)), make_negotiated_gr(true)).is_some());
        // Our own max-prefix Cease: a plain 6/1 is a "Graceful" NOTIFICATION
        // under the N-bit (RFC 8538 §4: the sender keeps the routes too), so
        // with the N-bit it is sent wrapped in a Hard Reset (§3.1, §5.1),
        // which ends GR. Without the N-bit no NOTIFICATION keeps GR.
        let plain = crate::fsm::SessionDownReason::LocalNotification(bgp::Message::Notification(
            rustybgp_packet::Notification::CeaseMaxPrefixReached { data: vec![] },
        ));
        assert!(gr_on_disconnect(&Some(plain.clone()), make_negotiated_gr(false)).is_none());
        assert!(gr_on_disconnect(&Some(plain), make_negotiated_gr(true)).is_some());
        let wrapped = crate::fsm::SessionDownReason::LocalNotification(bgp::Message::Notification(
            rustybgp_packet::Notification::hard_reset(
                &rustybgp_packet::Notification::CeaseMaxPrefixReached { data: vec![] },
            ),
        ));
        assert!(gr_on_disconnect(&Some(wrapped.clone()), make_negotiated_gr(false)).is_none());
        assert!(gr_on_disconnect(&Some(wrapped), make_negotiated_gr(true)).is_none());
    }

    #[tokio::test]
    async fn max_prefix_cease_is_hard_reset_only_with_n_bit() {
        // RFC 8538 §4: a Hard Reset SHOULD NOT go to a peer that did not
        // send the N-bit; §3.1 / §5.1: with it, 6/1 is wrapped.
        fn cease_of(session: &PeerSession) -> rustybgp_packet::Notification {
            match session.max_prefix_cease(Family::IPV4) {
                bgp::Message::Notification(err) => err,
                _ => panic!("not a NOTIFICATION"),
            }
        }
        let remote_addr: IpAddr = "192.0.2.2".parse().unwrap();
        let mut session = PeerSession::new_for_test(remote_addr, make_context(), make_tables());
        let plain = rustybgp_packet::Notification::CeaseMaxPrefixReached { data: vec![] };
        assert_eq!(cease_of(&session), plain, "no GR");
        session.negotiated_gr = Some(make_negotiated_gr(false));
        assert_eq!(cease_of(&session), plain, "GR without N-bit");
        session.negotiated_gr = Some(make_negotiated_gr(true));
        assert_eq!(
            cease_of(&session),
            rustybgp_packet::Notification::CeaseHardReset { data: vec![6, 1] },
            "GR with N-bit"
        );
    }

    #[test]
    fn gr_on_disconnect_local_hard_reset_never_applies() {
        let hard_reset =
            crate::fsm::SessionDownReason::LocalNotification(bgp::Message::Notification(
                rustybgp_packet::Notification::CeaseHardReset { data: vec![] },
            ));
        assert!(gr_on_disconnect(&Some(hard_reset), make_negotiated_gr(true)).is_none());
    }

    #[test]
    fn gr_on_disconnect_hold_timer_requires_n_bit() {
        let r = Some(crate::fsm::SessionDownReason::HoldTimerExpired);
        assert!(gr_on_disconnect(&r, make_negotiated_gr(false)).is_none());
        assert!(gr_on_disconnect(&r, make_negotiated_gr(true)).is_some());
    }

    #[test]
    fn gr_on_disconnect_admin_shutdown_never_applies() {
        let r = Some(crate::fsm::SessionDownReason::AdminShutdown);
        assert!(gr_on_disconnect(&r, make_negotiated_gr(false)).is_none());
        assert!(gr_on_disconnect(&r, make_negotiated_gr(true)).is_none());
    }

    #[test]
    fn gr_on_disconnect_fsm_error_never_applies() {
        let r = Some(crate::fsm::SessionDownReason::FsmError);
        assert!(gr_on_disconnect(&r, make_negotiated_gr(false)).is_none());
        assert!(gr_on_disconnect(&r, make_negotiated_gr(true)).is_none());
    }

    /// Tests for process_nlri_change() — the pure routing-update function.
    /// drain_messages() is used to inspect the actual BGP UPDATE/WITHDRAW content.
    mod process_nlri_change {
        use super::*;

        fn nlri(s: &str) -> packet::Nlri {
            s.parse().unwrap()
        }

        fn source(addr: &str) -> Arc<table::Source> {
            let ip: IpAddr = addr.parse().unwrap();
            Arc::new(table::Source::new(
                ip,
                IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
                65002,
                65001,
                Ipv4Addr::new(10, 0, 0, 1),
                PeerRole::Ebgp,
            ))
        }

        fn path(local_path_id: u32, source: Arc<table::Source>) -> table::Path {
            table::Path {
                local_path_id,
                source,
                nexthop: Some(bgp::Nexthop::V4(Ipv4Addr::new(1, 1, 1, 1))),
                attr: Arc::new(packet::PathAttributes::new(vec![
                    packet::Attribute::new_with_value(packet::Attribute::ORIGIN, 0).unwrap(),
                ])),
            }
        }

        fn ebgp_ctx() -> PeerExportContext {
            PeerExportContext {
                role: PeerRole::Ebgp,
                local_asn: 65001,
                local_addr: "127.0.0.1".parse().unwrap(),
                link_addr: None,
                confederation_id: 0,
            }
        }

        fn change(
            nlri: &packet::Nlri,
            best_changed: bool,
            any_changed: bool,
            replaced_path_id: Option<u32>,
            paths: Vec<table::Path>,
        ) -> table::NlriChange {
            table::NlriChange {
                family: Family::IPV4,
                net: nlri.clone(),
                dest_id: 1,
                best_changed,
                any_changed,
                replaced_path_id,
                current_paths: Arc::new(paths),
            }
        }

        /// Extract (nlri, path_id) pairs from reach entries in UPDATE messages.
        fn reach_entries(msgs: &[bgp::Message]) -> Vec<(packet::Nlri, u32)> {
            let mut out = Vec::new();
            for msg in msgs {
                if let bgp::Message::Update(bgp::Update::Reach { entries, .. }) = msg {
                    for e in entries {
                        out.push((e.nlri.clone(), e.path_id));
                    }
                }
            }
            out
        }

        /// Extract (nlri, path_id) pairs from unreach entries in UPDATE messages.
        fn unreach_entries(msgs: &[bgp::Message]) -> Vec<(packet::Nlri, u32)> {
            let mut out = Vec::new();
            for msg in msgs {
                if let bgp::Message::Update(bgp::Update::Unreach { entries, .. }) = msg {
                    for e in entries {
                        out.push((e.nlri.clone(), e.path_id));
                    }
                }
            }
            out
        }

        /// Extract the nexthop carried by each reach UPDATE message.
        fn reach_nexthops(msgs: &[bgp::Message]) -> Vec<Option<bgp::Nexthop>> {
            msgs.iter()
                .filter_map(|msg| match msg {
                    bgp::Message::Update(bgp::Update::Reach { nexthop, .. }) => Some(*nexthop),
                    _ => None,
                })
                .collect()
        }

        const SELF: &str = "10.0.0.1";
        const PEER: &str = "10.0.0.2";

        // ---- Non-Add-Path (effective_max=1) ----

        #[test]
        fn noop_when_best_unchanged() {
            let mut em = ExportMap::default();
            let mut pending = crate::peer_tx::PendingTx::new(false);
            let net = nlri("10.0.0.0/24");
            let update = change(&net, false, false, None, vec![]);

            process_nlri_change(
                &update,
                1,
                SELF.parse().unwrap(),
                &mut em,
                &mut pending,
                &ebgp_ctx(),
                None,
                None,
                None,
                None,
                None,
            );

            assert!(pending.is_empty());
            assert!(!em.was_sent(Family::IPV4, 1));
        }

        #[test]
        fn new_best_sends_update() {
            let mut em = ExportMap::default();
            let mut pending = crate::peer_tx::PendingTx::new(false);
            let net = nlri("10.0.0.0/24");
            let path = path(1, source(PEER));
            let update = change(&net, true, true, None, vec![path]);

            process_nlri_change(
                &update,
                1,
                SELF.parse().unwrap(),
                &mut em,
                &mut pending,
                &ebgp_ctx(),
                None,
                None,
                None,
                None,
                None,
            );

            assert!(em.was_sent(Family::IPV4, 1));
            assert!(em.contains_path(Family::IPV4, 1, 0)); // non-addpath uses path_id=0
            let msgs = pending.drain_messages(Family::IPV4);
            let reach = reach_entries(&msgs);
            assert_eq!(reach.len(), 1);
            assert_eq!(reach[0].0, net);
            assert_eq!(reach[0].1, 0); // path_id=0 on wire for non-addpath
        }

        #[test]
        fn withdraw_when_best_gone_and_was_sent() {
            let mut em = ExportMap::default();
            em.mark_sent(Family::IPV4, 1, 0);
            let mut pending = crate::peer_tx::PendingTx::new(false);
            let net = nlri("10.0.0.0/24");
            let update = change(&net, true, true, None, vec![]);

            process_nlri_change(
                &update,
                1,
                SELF.parse().unwrap(),
                &mut em,
                &mut pending,
                &ebgp_ctx(),
                None,
                None,
                None,
                None,
                None,
            );

            assert!(!em.was_sent(Family::IPV4, 1));
            let msgs = pending.drain_messages(Family::IPV4);
            let unreach = unreach_entries(&msgs);
            assert_eq!(unreach.len(), 1);
            assert_eq!(unreach[0].0, net);
        }

        #[test]
        fn spurious_withdraw_suppressed() {
            let mut em = ExportMap::default();
            let mut pending = crate::peer_tx::PendingTx::new(false);
            let net = nlri("10.0.0.0/24");
            let update = change(&net, true, true, None, vec![]);

            process_nlri_change(
                &update,
                1,
                SELF.parse().unwrap(),
                &mut em,
                &mut pending,
                &ebgp_ctx(),
                None,
                None,
                None,
                None,
                None,
            );

            assert!(pending.is_empty());
            assert!(!em.was_sent(Family::IPV4, 1));
        }

        // ---- export policy: NexthopAction::Unchanged vs pre-policy default ----

        fn nexthop_export_policy(action: table::NexthopAction) -> Arc<table::PolicyAssignment> {
            let mut ptable = table::PolicyTable::new();
            ptable
                .add_statement(
                    "st1",
                    vec![],
                    Some(table::Disposition::Accept),
                    table::Actions {
                        nexthop: Some(action),
                        ..Default::default()
                    },
                )
                .unwrap();
            ptable.add_policy("pol1", vec!["st1".to_string()]).unwrap();
            let (_, assignment) = ptable
                .add_assignment(
                    "peer",
                    table::PolicyDirection::Export,
                    table::Disposition::Accept,
                    vec!["pol1".to_string()],
                )
                .unwrap();
            assignment
        }

        #[test]
        fn ebgp_export_policy_nexthop_unchanged_preserves_third_party_nexthop() {
            let mut em = ExportMap::default();
            let mut pending = crate::peer_tx::PendingTx::new(false);
            let net = nlri("10.0.0.0/24");
            let mut p = path(1, source(PEER));
            // Third-party nexthop: neither this router's local_addr nor the peer's address.
            p.nexthop = Some(bgp::Nexthop::V4(Ipv4Addr::new(192, 168, 100, 1)));
            let update = change(&net, true, true, None, vec![p]);
            let policy = nexthop_export_policy(table::NexthopAction::Unchanged);

            process_nlri_change(
                &update,
                1,
                SELF.parse().unwrap(),
                &mut em,
                &mut pending,
                &ebgp_ctx(),
                Some(&policy),
                None,
                None,
                None,
                None,
            );

            let msgs = pending.drain_messages(Family::IPV4);
            assert_eq!(
                reach_nexthops(&msgs),
                vec![Some(bgp::Nexthop::V4(Ipv4Addr::new(192, 168, 100, 1)))],
                "NexthopAction::Unchanged must preserve the third-party nexthop, not force self"
            );
        }

        #[test]
        fn ebgp_export_without_policy_forces_self_nexthop() {
            let mut em = ExportMap::default();
            let mut pending = crate::peer_tx::PendingTx::new(false);
            let net = nlri("10.0.0.0/24");
            let mut p = path(1, source(PEER));
            p.nexthop = Some(bgp::Nexthop::V4(Ipv4Addr::new(192, 168, 100, 1)));
            let update = change(&net, true, true, None, vec![p]);

            process_nlri_change(
                &update,
                1,
                SELF.parse().unwrap(),
                &mut em,
                &mut pending,
                &ebgp_ctx(), // local_addr = 127.0.0.1
                None,
                None,
                None,
                None,
                None,
            );

            let msgs = pending.drain_messages(Family::IPV4);
            assert_eq!(
                reach_nexthops(&msgs),
                vec![Some(bgp::Nexthop::V4(Ipv4Addr::new(127, 0, 0, 1)))],
                "without a set-nexthop policy, eBGP export must force self-nexthop"
            );
        }

        #[test]
        fn ebgp_export_honors_addpath_explicit_nexthop() {
            // A route injected via the AddPath gRPC API (table::Source::local())
            // with an explicit nexthop must reach an eBGP peer unchanged, even
            // with no export policy configured (GoBGP parity).
            let mut em = ExportMap::default();
            let mut pending = crate::peer_tx::PendingTx::new(false);
            let net = nlri("10.0.0.0/24");
            let mut p = path(1, table::Source::local());
            p.nexthop = Some(bgp::Nexthop::V4(Ipv4Addr::new(192, 168, 100, 1)));
            let update = change(&net, true, true, None, vec![p]);

            process_nlri_change(
                &update,
                1,
                SELF.parse().unwrap(),
                &mut em,
                &mut pending,
                &ebgp_ctx(), // local_addr = 127.0.0.1
                None,
                None,
                None,
                None,
                None,
            );

            let msgs = pending.drain_messages(Family::IPV4);
            assert_eq!(
                reach_nexthops(&msgs),
                vec![Some(bgp::Nexthop::V4(Ipv4Addr::new(192, 168, 100, 1)))],
                "AddPath-injected explicit nexthop must be honored for eBGP export"
            );
        }

        #[test]
        fn ebgp_export_fills_self_for_addpath_unspecified_nexthop() {
            // A route injected via AddPath with nexthop=0.0.0.0 (the common
            // "let the router fill this in" convention) must still get
            // self-nexthop, matching GoBGP's IsUnspecified() check.
            let mut em = ExportMap::default();
            let mut pending = crate::peer_tx::PendingTx::new(false);
            let net = nlri("10.0.0.0/24");
            let mut p = path(1, table::Source::local());
            p.nexthop = Some(bgp::Nexthop::V4(Ipv4Addr::UNSPECIFIED));
            let update = change(&net, true, true, None, vec![p]);

            process_nlri_change(
                &update,
                1,
                SELF.parse().unwrap(),
                &mut em,
                &mut pending,
                &ebgp_ctx(), // local_addr = 127.0.0.1
                None,
                None,
                None,
                None,
                None,
            );

            let msgs = pending.drain_messages(Family::IPV4);
            assert_eq!(
                reach_nexthops(&msgs),
                vec![Some(bgp::Nexthop::V4(Ipv4Addr::new(127, 0, 0, 1)))],
                "AddPath nexthop=0.0.0.0 must still be filled with self-nexthop"
            );
        }

        // ---- export policy: as-prepend confed-awareness ----

        fn as_prepend_export_policy(asn: u32, repeat: u32) -> Arc<table::PolicyAssignment> {
            let mut ptable = table::PolicyTable::new();
            ptable
                .add_statement(
                    "st1",
                    vec![],
                    Some(table::Disposition::Accept),
                    table::Actions {
                        as_prepend: Some(table::AsPrependAction {
                            asn,
                            repeat,
                            use_left_most: false,
                        }),
                        ..Default::default()
                    },
                )
                .unwrap();
            ptable.add_policy("pol1", vec!["st1".to_string()]).unwrap();
            let (_, assignment) = ptable
                .add_assignment(
                    "peer",
                    table::PolicyDirection::Export,
                    table::Disposition::Accept,
                    vec!["pol1".to_string()],
                )
                .unwrap();
            assignment
        }

        #[test]
        fn confed_ebgp_export_policy_as_prepend_uses_confed_sequence() {
            let mut em = ExportMap::default();
            let mut pending = crate::peer_tx::PendingTx::new(false);
            let net = nlri("10.0.0.0/24");
            let p = path(1, source(PEER));
            let update = change(&net, true, true, None, vec![p]);
            let policy = as_prepend_export_policy(65100, 1);

            process_nlri_change(
                &update,
                1,
                SELF.parse().unwrap(),
                &mut em,
                &mut pending,
                &confed_ebgp_ctx(), // local_asn = 65001
                Some(&policy),
                None,
                None,
                None,
                None,
            );

            let msgs = pending.drain_messages(Family::IPV4);
            let attr = reach_attrs(&msgs).expect("reach message must be present");
            let aspath = attr
                .iter()
                .find(|a| a.code() == packet::Attribute::AS_PATH)
                .expect("AS_PATH must be present");
            let buf = aspath.binary().unwrap();
            assert_eq!(
                buf[0],
                packet::Attribute::AS_PATH_TYPE_CONFED_SEQ,
                "policy as-prepend for a ConfedEbgp peer must land in AS_CONFED_SEQUENCE"
            );
            assert_eq!(
                bgp::AsPathIter::new(aspath).flatten().collect::<Vec<u32>>(),
                vec![65001, 65100],
                "own Member-AS stays outermost; policy prepend follows inside the same segment"
            );
        }

        #[test]
        fn nonaddpath_echo_prevention() {
            let mut em = ExportMap::default();
            let mut pending = crate::peer_tx::PendingTx::new(false);
            let net = nlri("10.0.0.0/24");
            // Path from self — must not be echoed back
            let path = path(1, source(SELF));
            let update = change(&net, true, true, None, vec![path]);

            process_nlri_change(
                &update,
                1,
                SELF.parse().unwrap(),
                &mut em,
                &mut pending,
                &ebgp_ctx(),
                None,
                None,
                None,
                None,
                None,
            );

            assert!(pending.is_empty());
            assert!(!em.was_sent(Family::IPV4, 1));
        }

        #[test]
        fn advertise_then_withdraw_sequence() {
            let mut em = ExportMap::default();
            let mut pending = crate::peer_tx::PendingTx::new(false);
            let net = nlri("10.0.0.0/24");
            let remote = SELF.parse().unwrap();

            // 1. Advertise
            let path = path(1, source(PEER));
            process_nlri_change(
                &change(&net, true, true, None, vec![path]),
                1,
                remote,
                &mut em,
                &mut pending,
                &ebgp_ctx(),
                None,
                None,
                None,
                None,
                None,
            );
            assert!(em.was_sent(Family::IPV4, 1));
            pending.drain_messages(Family::IPV4); // flush

            // 2. Withdraw
            process_nlri_change(
                &change(&net, true, true, None, vec![]),
                1,
                remote,
                &mut em,
                &mut pending,
                &ebgp_ctx(),
                None,
                None,
                None,
                None,
                None,
            );
            assert!(!em.was_sent(Family::IPV4, 1));
            let msgs = pending.drain_messages(Family::IPV4);
            assert_eq!(unreach_entries(&msgs).len(), 1);
        }

        // ---- Add-Path (effective_max=2) ----

        #[test]
        fn noop_when_any_unchanged() {
            let mut em = ExportMap::new([Family::IPV4]);
            let mut pending = crate::peer_tx::PendingTx::new(true);
            let net = nlri("10.0.0.0/24");
            let path = path(1, source(PEER));
            let update = change(&net, false, false, None, vec![path]);

            process_nlri_change(
                &update,
                2,
                SELF.parse().unwrap(),
                &mut em,
                &mut pending,
                &ebgp_ctx(),
                None,
                None,
                None,
                None,
                None,
            );

            assert!(pending.is_empty());
        }

        #[test]
        fn new_paths_send_updates() {
            let mut em = ExportMap::new([Family::IPV4]);
            let mut pending = crate::peer_tx::PendingTx::new(true);
            let net = nlri("10.0.0.0/24");
            let src = source(PEER);
            let paths = vec![path(1, src.clone()), path(2, src.clone())];
            let update = change(&net, true, true, None, paths);

            process_nlri_change(
                &update,
                2,
                SELF.parse().unwrap(),
                &mut em,
                &mut pending,
                &ebgp_ctx(),
                None,
                None,
                None,
                None,
                None,
            );

            assert!(em.contains_path(Family::IPV4, 1, 1));
            assert!(em.contains_path(Family::IPV4, 1, 2));
            let msgs = pending.drain_messages(Family::IPV4);
            let reach = reach_entries(&msgs);
            let pids: std::collections::HashSet<u32> = reach.iter().map(|e| e.1).collect();
            assert!(pids.contains(&1));
            assert!(pids.contains(&2));
            assert!(reach.iter().all(|e| e.0 == net));
        }

        #[test]
        fn path_removed_sends_withdraw() {
            let mut em = ExportMap::new([Family::IPV4]);
            let net = nlri("10.0.0.0/24");
            em.mark_sent(Family::IPV4, 1, 1);
            em.mark_sent(Family::IPV4, 1, 2);
            let mut pending = crate::peer_tx::PendingTx::new(true);
            let src = source(PEER);
            // path_id=2 is removed; only path_id=1 remains
            let update = change(&net, true, true, None, vec![path(1, src)]);

            process_nlri_change(
                &update,
                2,
                SELF.parse().unwrap(),
                &mut em,
                &mut pending,
                &ebgp_ctx(),
                None,
                None,
                None,
                None,
                None,
            );

            assert!(em.contains_path(Family::IPV4, 1, 1));
            assert!(!em.contains_path(Family::IPV4, 1, 2));
            let msgs = pending.drain_messages(Family::IPV4);
            let unreach = unreach_entries(&msgs);
            assert_eq!(unreach.len(), 1);
            assert_eq!(unreach[0].1, 2);
        }

        #[test]
        fn replaced_path_readvertised() {
            let mut em = ExportMap::new([Family::IPV4]);
            let net = nlri("10.0.0.0/24");
            em.mark_sent(Family::IPV4, 1, 1);
            em.mark_sent(Family::IPV4, 1, 2);
            let mut pending = crate::peer_tx::PendingTx::new(true);
            let src = source(PEER);
            // path_id=1 was replaced (new attributes); path_id=2 unchanged
            let paths = vec![path(1, src.clone()), path(2, src)];
            let update = change(&net, false, true, Some(1), paths);

            process_nlri_change(
                &update,
                2,
                SELF.parse().unwrap(),
                &mut em,
                &mut pending,
                &ebgp_ctx(),
                None,
                None,
                None,
                None,
                None,
            );

            let msgs = pending.drain_messages(Family::IPV4);
            let reach = reach_entries(&msgs);
            // Only path_id=1 re-advertised; path_id=2 unchanged
            assert_eq!(reach.len(), 1);
            assert_eq!(reach[0].1, 1);
            assert!(unreach_entries(&msgs).is_empty());
        }

        #[test]
        fn new_path_pushes_existing_out_of_send_max() {
            // Before: export_map = {pid=1(rank1), pid=2(rank2)}, send_max=2
            // New path pid=3 arrives at rank1 → current_paths = [pid=3, pid=1, pid=2]
            // top-2 = [pid=3, pid=1]; pid=2 pushed out → WITHDRAW pid=2, UPDATE pid=3
            let mut em = ExportMap::new([Family::IPV4]);
            let net = nlri("10.0.0.0/24");
            em.mark_sent(Family::IPV4, 1, 1);
            em.mark_sent(Family::IPV4, 1, 2);
            let mut pending = crate::peer_tx::PendingTx::new(true);
            let src = source(PEER);
            let paths = vec![path(3, src.clone()), path(1, src.clone()), path(2, src)];
            let update = change(&net, true, true, None, paths);

            process_nlri_change(
                &update,
                2,
                SELF.parse().unwrap(),
                &mut em,
                &mut pending,
                &ebgp_ctx(),
                None,
                None,
                None,
                None,
                None,
            );

            assert!(em.contains_path(Family::IPV4, 1, 3));
            assert!(em.contains_path(Family::IPV4, 1, 1));
            assert!(!em.contains_path(Family::IPV4, 1, 2)); // pushed out
            let msgs = pending.drain_messages(Family::IPV4);
            let reach_pids: Vec<u32> = reach_entries(&msgs).into_iter().map(|e| e.1).collect();
            let unreach_pids: Vec<u32> = unreach_entries(&msgs).into_iter().map(|e| e.1).collect();
            assert!(reach_pids.contains(&3));
            assert!(!reach_pids.contains(&1)); // already sent, no re-advertise
            assert_eq!(unreach_pids, vec![2]);
        }

        #[test]
        fn path_deleted_pulls_outside_path_into_send_max() {
            // Before: export_map = {pid=1(rank1), pid=2(rank2)}, send_max=2
            // paths = [pid=1(rank1), pid=2(rank2), pid=3(rank3)] — pid=3 outside window
            // Delete pid=1 → current_paths = [pid=2(rank1), pid=3(rank2)]
            // top-2 = [pid=2, pid=3]: WITHDRAW pid=1, UPDATE pid=3 (enters window)
            let mut em = ExportMap::new([Family::IPV4]);
            let net = nlri("10.0.0.0/24");
            em.mark_sent(Family::IPV4, 1, 1);
            em.mark_sent(Family::IPV4, 1, 2);
            let mut pending = crate::peer_tx::PendingTx::new(true);
            let src = source(PEER);
            // pid=1 was removed; remaining: pid=2, pid=3
            let paths = vec![path(2, src.clone()), path(3, src)];
            let update = change(&net, true, true, None, paths);

            process_nlri_change(
                &update,
                2,
                SELF.parse().unwrap(),
                &mut em,
                &mut pending,
                &ebgp_ctx(),
                None,
                None,
                None,
                None,
                None,
            );

            assert!(!em.contains_path(Family::IPV4, 1, 1)); // withdrawn
            assert!(em.contains_path(Family::IPV4, 1, 2)); // kept
            assert!(em.contains_path(Family::IPV4, 1, 3)); // entered window
            let msgs = pending.drain_messages(Family::IPV4);
            let reach_pids: Vec<u32> = reach_entries(&msgs).into_iter().map(|e| e.1).collect();
            let unreach_pids: Vec<u32> = unreach_entries(&msgs).into_iter().map(|e| e.1).collect();
            assert!(reach_pids.contains(&3));
            assert!(!reach_pids.contains(&2)); // already sent
            assert_eq!(unreach_pids, vec![1]);
        }

        #[test]
        fn all_paths_removed_withdraws_all() {
            let mut em = ExportMap::new([Family::IPV4]);
            let net = nlri("10.0.0.0/24");
            em.mark_sent(Family::IPV4, 1, 1);
            em.mark_sent(Family::IPV4, 1, 2);
            let mut pending = crate::peer_tx::PendingTx::new(true);
            let update = change(&net, true, true, None, vec![]);

            process_nlri_change(
                &update,
                2,
                SELF.parse().unwrap(),
                &mut em,
                &mut pending,
                &ebgp_ctx(),
                None,
                None,
                None,
                None,
                None,
            );

            assert!(!em.was_sent(Family::IPV4, 1));
            let msgs = pending.drain_messages(Family::IPV4);
            let unreach_pids: std::collections::HashSet<u32> =
                unreach_entries(&msgs).into_iter().map(|e| e.1).collect();
            assert!(unreach_pids.contains(&1));
            assert!(unreach_pids.contains(&2));
        }

        #[test]
        fn addpath_echo_prevention() {
            let mut em = ExportMap::new([Family::IPV4]);
            let mut pending = crate::peer_tx::PendingTx::new(true);
            let net = nlri("10.0.0.0/24");
            // Both paths from self — neither should be sent
            let self_src = source(SELF);
            let paths = vec![path(1, self_src.clone()), path(2, self_src)];
            let update = change(&net, true, true, None, paths);

            process_nlri_change(
                &update,
                2,
                SELF.parse().unwrap(),
                &mut em,
                &mut pending,
                &ebgp_ctx(),
                None,
                None,
                None,
                None,
                None,
            );

            assert!(pending.is_empty());
            assert!(!em.was_sent(Family::IPV4, 1));
        }

        #[test]
        fn mixed_self_and_peer_paths() {
            // Only peer paths should be sent; self paths filtered out
            let mut em = ExportMap::new([Family::IPV4]);
            let mut pending = crate::peer_tx::PendingTx::new(true);
            let net = nlri("10.0.0.0/24");
            let self_src = source(SELF);
            let peer_src = source(PEER);
            let paths = vec![
                path(1, peer_src.clone()),
                path(2, self_src), // filtered
                path(3, peer_src),
            ];
            let update = change(&net, true, true, None, paths);

            // send_max=3 but only 2 peer paths after echo filter
            process_nlri_change(
                &update,
                3,
                SELF.parse().unwrap(),
                &mut em,
                &mut pending,
                &ebgp_ctx(),
                None,
                None,
                None,
                None,
                None,
            );

            assert!(em.contains_path(Family::IPV4, 1, 1));
            assert!(!em.contains_path(Family::IPV4, 1, 2)); // self path not sent
            assert!(em.contains_path(Family::IPV4, 1, 3));
            let msgs = pending.drain_messages(Family::IPV4);
            let reach_pids: Vec<u32> = reach_entries(&msgs).into_iter().map(|e| e.1).collect();
            assert_eq!(reach_pids.len(), 2);
            assert!(reach_pids.contains(&1));
            assert!(reach_pids.contains(&3));
        }
        // ---- iBGP split horizon ----

        fn ibgp_source(addr: &str) -> Arc<table::Source> {
            let ip: IpAddr = addr.parse().unwrap();
            Arc::new(table::Source::new(
                ip,
                IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
                65001,
                65001,
                Ipv4Addr::new(10, 0, 0, 1),
                PeerRole::Ibgp,
            ))
        }

        fn ibgp_ctx() -> PeerExportContext {
            PeerExportContext {
                role: PeerRole::Ibgp,
                local_asn: 65001,
                local_addr: "127.0.0.1".parse().unwrap(),
                link_addr: None,
                confederation_id: 0,
            }
        }

        #[test]
        fn ibgp_split_horizon_suppresses_ibgp_learned_route() {
            let mut em = ExportMap::default();
            let mut pending = crate::peer_tx::PendingTx::new(false);
            let net = nlri("10.0.0.0/24");
            // Route learned from an iBGP peer (remote_asn == local_asn)
            let path = path(1, ibgp_source(PEER));
            let update = change(&net, true, true, None, vec![path]);

            process_nlri_change(
                &update,
                1,
                SELF.parse().unwrap(),
                &mut em,
                &mut pending,
                &ibgp_ctx(),
                None,
                None,
                None,
                None,
                None,
            );

            // Split horizon: iBGP-learned route must not be forwarded to iBGP peer
            assert!(pending.is_empty());
            assert!(!em.was_sent(Family::IPV4, 1));
        }

        #[test]
        fn ibgp_split_horizon_withdraws_when_best_becomes_ibgp() {
            let mut em = ExportMap::default();
            let net = nlri("10.0.0.0/24");
            // Previously sent an eBGP-learned best
            em.mark_sent(Family::IPV4, 1, 0);
            let mut pending = crate::peer_tx::PendingTx::new(false);
            // New best is iBGP-learned
            let path = path(1, ibgp_source(PEER));
            let update = change(&net, true, true, None, vec![path]);

            process_nlri_change(
                &update,
                1,
                SELF.parse().unwrap(),
                &mut em,
                &mut pending,
                &ibgp_ctx(),
                None,
                None,
                None,
                None,
                None,
            );

            // Must send a withdrawal for the previously-sent route
            assert!(!em.was_sent(Family::IPV4, 1));
            let msgs = pending.drain_messages(Family::IPV4);
            assert_eq!(unreach_entries(&msgs).len(), 1);
        }

        #[test]
        fn ibgp_forwards_ebgp_learned_route() {
            let mut em = ExportMap::default();
            let mut pending = crate::peer_tx::PendingTx::new(false);
            let net = nlri("10.0.0.0/24");
            // Route learned from an eBGP peer (remote_asn != local_asn)
            let path = path(1, source(PEER)); // source() uses remote_asn=65002
            let update = change(&net, true, true, None, vec![path]);

            process_nlri_change(
                &update,
                1,
                SELF.parse().unwrap(),
                &mut em,
                &mut pending,
                &ibgp_ctx(),
                None,
                None,
                None,
                None,
                None,
            );

            // eBGP-learned route CAN be forwarded to iBGP peer
            assert!(em.was_sent(Family::IPV4, 1));
            let msgs = pending.drain_messages(Family::IPV4);
            assert_eq!(reach_entries(&msgs).len(), 1);
        }

        #[test]
        fn ibgp_split_horizon_addpath_filters_ibgp_paths() {
            let mut em = ExportMap::new([Family::IPV4]);
            let mut pending = crate::peer_tx::PendingTx::new(true);
            let net = nlri("10.0.0.0/24");
            let paths = vec![
                path(1, ibgp_source(PEER)), // iBGP-learned — must be filtered
                path(2, source(PEER)),      // eBGP-learned — may be forwarded
            ];
            let update = change(&net, true, true, None, paths);

            process_nlri_change(
                &update,
                2,
                SELF.parse().unwrap(),
                &mut em,
                &mut pending,
                &ibgp_ctx(),
                None,
                None,
                None,
                None,
                None,
            );

            // Only the eBGP-learned path (pid=2) should be advertised
            assert!(!em.contains_path(Family::IPV4, 1, 1));
            assert!(em.contains_path(Family::IPV4, 1, 2));
            let msgs = pending.drain_messages(Family::IPV4);
            let reach = reach_entries(&msgs);
            assert_eq!(reach.len(), 1);
            assert_eq!(reach[0].1, 2);
        }

        // ---- export_attrs / pre_policy_defaults per-role correctness ----

        fn attr_with_local_pref() -> Arc<packet::PathAttributes> {
            Arc::new(packet::PathAttributes::new(vec![
                packet::Attribute::new_with_value(packet::Attribute::ORIGIN, 0).unwrap(),
                packet::Attribute::new_with_value(packet::Attribute::LOCAL_PREF, 200).unwrap(),
            ]))
        }

        fn attr_with_aspath() -> Arc<packet::PathAttributes> {
            Arc::new(packet::PathAttributes::new(vec![
                packet::Attribute::new_with_value(packet::Attribute::ORIGIN, 0).unwrap(),
                packet::Attribute::empty_as_path(),
            ]))
        }

        fn attr_with_med() -> Arc<packet::PathAttributes> {
            Arc::new(packet::PathAttributes::new(vec![
                packet::Attribute::new_with_value(packet::Attribute::ORIGIN, 0).unwrap(),
                packet::Attribute::new_with_value(packet::Attribute::MULTI_EXIT_DESC, 50).unwrap(),
            ]))
        }

        #[test]
        fn ebgp_export_strips_local_pref() {
            let ctx = ebgp_ctx();
            let exported = ctx.export_attrs(&attr_with_local_pref());
            assert!(
                exported
                    .iter()
                    .all(|a| a.code() != packet::Attribute::LOCAL_PREF),
                "LOCAL_PREF must be stripped for eBGP"
            );
        }

        #[test]
        fn ibgp_export_keeps_local_pref() {
            let ctx = ibgp_ctx();
            let exported = ctx.export_attrs(&attr_with_local_pref());
            assert!(
                exported
                    .iter()
                    .any(|a| a.code() == packet::Attribute::LOCAL_PREF),
                "LOCAL_PREF must be preserved for iBGP"
            );
        }

        #[test]
        fn ebgp_export_prepends_aspath() {
            let ctx = ebgp_ctx();
            let exported = ctx.export_attrs(&attr_with_aspath());
            let aspath = exported
                .iter()
                .find(|a| a.code() == packet::Attribute::AS_PATH)
                .expect("AS_PATH must be present");
            // After prepend, AS_PATH origin should be local_asn (65001)
            assert_eq!(aspath.as_path_origin(), Some(65001));
        }

        #[test]
        fn ibgp_export_does_not_prepend_aspath() {
            let ctx = ibgp_ctx();
            let original = attr_with_aspath();
            let exported = ctx.export_attrs(&original);
            let aspath = exported
                .iter()
                .find(|a| a.code() == packet::Attribute::AS_PATH)
                .expect("AS_PATH must be present after iBGP export");
            assert_eq!(
                aspath.as_path_origin(),
                None,
                "iBGP export must not prepend local ASN to AS_PATH"
            );
        }

        #[test]
        fn ibgp_export_injects_local_pref_when_absent() {
            let ctx = ibgp_ctx();
            let exported = ctx.export_attrs(&attr_with_aspath());
            assert!(
                exported
                    .iter()
                    .any(|a| a.code() == packet::Attribute::LOCAL_PREF
                        && a.value() == Some(packet::Attribute::DEFAULT_LOCAL_PREF)),
                "iBGP export must inject LOCAL_PREF=100 when absent"
            );
        }

        #[test]
        fn ebgp_export_attrs_does_not_touch_med() {
            // MED stripping for eBGP happens in pre_policy_defaults(), called
            // *before* export policy runs, not in export_attrs() (which runs
            // after policy). See pre_policy_defaults_*_med_* tests below.
            let ctx = ebgp_ctx();
            let exported = ctx.export_attrs(&attr_with_med());
            assert!(
                exported.iter().any(
                    |a| a.code() == packet::Attribute::MULTI_EXIT_DESC && a.value() == Some(50)
                ),
                "export_attrs() must not strip MED -- that would undo a set-med export policy"
            );
        }

        #[test]
        fn pre_policy_defaults_strips_med_for_ebgp() {
            let ctx = ebgp_ctx();
            let mut attr = attr_with_med();
            let mut nexthop = Some(bgp::Nexthop::V4(Ipv4Addr::new(10, 0, 0, 1)));
            ctx.pre_policy_defaults(&mut attr, &mut nexthop, Family::IPV4, false);
            assert!(
                attr.iter()
                    .all(|a| a.code() != packet::Attribute::MULTI_EXIT_DESC),
                "a received MED must be cleared for eBGP before export policy runs"
            );
        }

        #[test]
        fn pre_policy_defaults_keeps_med_for_ibgp() {
            let ctx = ibgp_ctx();
            let mut attr = attr_with_med();
            let mut nexthop = Some(bgp::Nexthop::V4(Ipv4Addr::new(10, 0, 0, 1)));
            ctx.pre_policy_defaults(&mut attr, &mut nexthop, Family::IPV4, false);
            assert!(
                attr.iter().any(
                    |a| a.code() == packet::Attribute::MULTI_EXIT_DESC && a.value() == Some(50)
                ),
                "MED must be passed through for iBGP"
            );
        }

        #[test]
        fn pre_policy_defaults_keeps_med_for_confed_ebgp() {
            let ctx = confed_ebgp_ctx();
            let mut attr = attr_with_med();
            let mut nexthop = Some(bgp::Nexthop::V4(Ipv4Addr::new(10, 0, 0, 1)));
            ctx.pre_policy_defaults(&mut attr, &mut nexthop, Family::IPV4, false);
            assert!(
                attr.iter().any(
                    |a| a.code() == packet::Attribute::MULTI_EXIT_DESC && a.value() == Some(50)
                ),
                "confederation members are treated as internal (RFC 5065): MED must survive"
            );
        }

        #[test]
        fn ibgp_export_keeps_med() {
            let ctx = ibgp_ctx();
            let exported = ctx.export_attrs(&attr_with_med());
            assert!(
                exported.iter().any(
                    |a| a.code() == packet::Attribute::MULTI_EXIT_DESC && a.value() == Some(50)
                ),
                "MED must be passed through for iBGP"
            );
        }

        fn attr_with_originator_id() -> Arc<packet::PathAttributes> {
            Arc::new(packet::PathAttributes::new(vec![
                packet::Attribute::new_with_value(packet::Attribute::ORIGIN, 0).unwrap(),
                packet::Attribute::new_with_value(packet::Attribute::ORIGINATOR_ID, 0x0a000001)
                    .unwrap(),
            ]))
        }

        fn attr_with_cluster_list() -> Arc<packet::PathAttributes> {
            Arc::new(packet::PathAttributes::new(vec![
                packet::Attribute::new_with_value(packet::Attribute::ORIGIN, 0).unwrap(),
                packet::Attribute::new_with_bin(
                    packet::Attribute::CLUSTER_LIST,
                    vec![0x00, 0x00, 0xff, 0x01],
                )
                .unwrap(),
            ]))
        }

        #[test]
        fn ebgp_export_strips_originator_id() {
            let ctx = ebgp_ctx();
            let exported = ctx.export_attrs(&attr_with_originator_id());
            assert!(
                exported
                    .iter()
                    .all(|a| a.code() != packet::Attribute::ORIGINATOR_ID),
                "ORIGINATOR_ID must be stripped for eBGP"
            );
        }

        #[test]
        fn ebgp_export_strips_cluster_list() {
            let ctx = ebgp_ctx();
            let exported = ctx.export_attrs(&attr_with_cluster_list());
            assert!(
                exported
                    .iter()
                    .all(|a| a.code() != packet::Attribute::CLUSTER_LIST),
                "CLUSTER_LIST must be stripped for eBGP"
            );
        }

        #[test]
        fn ibgp_export_keeps_originator_id() {
            let ctx = ibgp_ctx();
            let exported = ctx.export_attrs(&attr_with_originator_id());
            assert!(
                exported
                    .iter()
                    .any(|a| a.code() == packet::Attribute::ORIGINATOR_ID),
                "ORIGINATOR_ID must be preserved for iBGP"
            );
        }

        #[test]
        fn ibgp_export_keeps_cluster_list() {
            let ctx = ibgp_ctx();
            let exported = ctx.export_attrs(&attr_with_cluster_list());
            assert!(
                exported
                    .iter()
                    .any(|a| a.code() == packet::Attribute::CLUSTER_LIST),
                "CLUSTER_LIST must be preserved for iBGP"
            );
        }

        #[test]
        fn rs_client_export_passes_attrs_unchanged() {
            let ctx = rs_client_ctx();
            // RS client must pass attrs as-is: no stripping, no LOCAL_PREF injection.
            let attrs = attr_with_originator_id();
            let exported = ctx.export_attrs(&attrs);
            assert_eq!(
                exported.len(),
                attrs.len(),
                "RS client must not add or remove any attributes"
            );
            assert!(
                exported
                    .iter()
                    .any(|a| a.code() == packet::Attribute::ORIGINATOR_ID),
                "RS client must preserve ORIGINATOR_ID"
            );
            assert!(
                exported
                    .iter()
                    .all(|a| a.code() != packet::Attribute::LOCAL_PREF),
                "RS client must not inject LOCAL_PREF"
            );
        }

        fn attr_with_opaque_transitive() -> Arc<packet::PathAttributes> {
            Arc::new(packet::PathAttributes::new(vec![
                packet::Attribute::new_with_value(packet::Attribute::ORIGIN, 0).unwrap(),
                // Unknown optional transitive (code=200, flags=optional|transitive)
                packet::Attribute::new_opaque(
                    200,
                    packet::Attribute::FLAG_PARTIAL
                        | 0x40 /* transitive */
                        | 0x80, /* optional */
                    vec![0x01, 0x02, 0x03],
                ),
            ]))
        }

        fn attr_with_opaque_non_transitive() -> Arc<packet::PathAttributes> {
            Arc::new(packet::PathAttributes::new(vec![
                packet::Attribute::new_with_value(packet::Attribute::ORIGIN, 0).unwrap(),
                // Unknown optional non-transitive (code=201, flags=optional only)
                packet::Attribute::new_opaque(
                    201,
                    0x80, /* optional */
                    vec![0x04, 0x05, 0x06],
                ),
            ]))
        }

        #[test]
        fn opaque_transitive_attr_forwarded_with_partial_bit() {
            // RFC 4271 §5.1.4: unknown optional transitive attrs are forwarded
            // with PARTIAL bit set, for every peer role.
            for ctx in [ebgp_ctx(), ibgp_ctx(), rs_client_ctx()] {
                let exported = ctx.export_attrs(&attr_with_opaque_transitive());
                let opaque = exported.iter().find(|a| a.code() == 200);
                assert!(
                    opaque.is_some(),
                    "unknown optional transitive attr must be forwarded (role: {:?})",
                    ctx.role
                );
                assert!(
                    opaque.unwrap().flags() & packet::Attribute::FLAG_PARTIAL != 0,
                    "PARTIAL bit must be set on forwarded unknown transitive attr (role: {:?})",
                    ctx.role
                );
            }
        }

        #[test]
        fn opaque_non_transitive_attr_discarded() {
            // RFC 4271 §5.1.4: unknown optional non-transitive attrs are discarded.
            for ctx in [ebgp_ctx(), ibgp_ctx(), rs_client_ctx()] {
                let exported = ctx.export_attrs(&attr_with_opaque_non_transitive());
                assert!(
                    exported.iter().all(|a| a.code() != 201),
                    "unknown optional non-transitive attr must be discarded (role: {:?})",
                    ctx.role
                );
            }
        }

        fn aigp_attr() -> Arc<bgp::PathAttributes> {
            // AIGP TLV: type=1, len=11, value=8-byte metric (all zeros)
            let aigp_tlv: Vec<u8> = vec![1, 0, 11, 0, 0, 0, 0, 0, 0, 0, 0];
            Arc::new(packet::PathAttributes::new(vec![
                bgp::Attribute::new_with_bin(bgp::Attribute::AIGP, aigp_tlv).unwrap(),
            ]))
        }

        #[test]
        fn ebgp_export_strips_aigp() {
            // AIGP is optional non-transitive (RFC 7311 §2.1); must not cross AS boundaries.
            let exported = ebgp_ctx().export_attrs(&aigp_attr());
            assert!(
                exported.iter().all(|a| a.code() != bgp::Attribute::AIGP),
                "eBGP export must strip AIGP"
            );
        }

        #[test]
        fn ibgp_export_keeps_aigp() {
            // AIGP is iBGP-safe: non-transitive attrs are forwarded within the AS.
            let exported = ibgp_ctx().export_attrs(&aigp_attr());
            assert!(
                exported.iter().any(|a| a.code() == bgp::Attribute::AIGP),
                "iBGP export must keep AIGP"
            );
        }

        #[test]
        fn pre_policy_defaults_rewrites_nexthop_for_ebgp() {
            let ctx = ebgp_ctx(); // local_addr = 127.0.0.1
            let mut attr = Arc::new(packet::PathAttributes::default());
            let original = bgp::Nexthop::V4(Ipv4Addr::new(10, 0, 0, 1));
            let mut nexthop = Some(original);
            ctx.pre_policy_defaults(&mut attr, &mut nexthop, Family::IPV4, false);
            assert_eq!(
                nexthop,
                Some(bgp::Nexthop::V4(Ipv4Addr::new(127, 0, 0, 1))),
                "eBGP nexthop must be rewritten to local_addr"
            );
        }

        #[test]
        fn pre_policy_defaults_keeps_nexthop_for_ibgp() {
            let ctx = ibgp_ctx();
            let mut attr = Arc::new(packet::PathAttributes::default());
            let original = bgp::Nexthop::V4(Ipv4Addr::new(10, 0, 0, 1));
            let mut nexthop = Some(original);
            ctx.pre_policy_defaults(&mut attr, &mut nexthop, Family::IPV4, false);
            assert_eq!(nexthop, Some(original), "iBGP nexthop must be unchanged");
        }

        // ---- pre_policy_defaults: locally-injected explicit nexthop (GoBGP parity) ----

        #[test]
        fn pre_policy_defaults_honors_explicit_local_nexthop_for_ebgp() {
            let ctx = ebgp_ctx(); // local_addr = 127.0.0.1
            let mut attr = Arc::new(packet::PathAttributes::default());
            let explicit = bgp::Nexthop::V4(Ipv4Addr::new(192, 168, 1, 1));
            let mut nexthop = Some(explicit);
            ctx.pre_policy_defaults(&mut attr, &mut nexthop, Family::IPV4, true);
            assert_eq!(
                nexthop,
                Some(explicit),
                "a locally-injected route's explicit nexthop must be honored for eBGP"
            );
        }

        #[test]
        fn pre_policy_defaults_fills_self_for_local_unspecified_nexthop_ebgp() {
            let ctx = ebgp_ctx(); // local_addr = 127.0.0.1
            let mut attr = Arc::new(packet::PathAttributes::default());
            let mut nexthop = Some(bgp::Nexthop::V4(Ipv4Addr::UNSPECIFIED));
            ctx.pre_policy_defaults(&mut attr, &mut nexthop, Family::IPV4, true);
            assert_eq!(
                nexthop,
                Some(bgp::Nexthop::V4(Ipv4Addr::new(127, 0, 0, 1))),
                "0.0.0.0 on a locally-injected route is a sentinel for self-nexthop"
            );
        }

        #[test]
        fn pre_policy_defaults_honors_explicit_local_nexthop_for_ibgp() {
            let ctx = ibgp_ctx();
            let mut attr = Arc::new(packet::PathAttributes::default());
            let explicit = bgp::Nexthop::V4(Ipv4Addr::new(192, 168, 1, 1));
            let mut nexthop = Some(explicit);
            ctx.pre_policy_defaults(&mut attr, &mut nexthop, Family::IPV4, true);
            assert_eq!(
                nexthop,
                Some(explicit),
                "a locally-injected route's explicit nexthop must be honored for iBGP too"
            );
        }

        #[test]
        fn pre_policy_defaults_fills_self_for_local_unspecified_nexthop_ibgp() {
            let ctx = ibgp_ctx(); // local_addr = 127.0.0.1
            let mut attr = Arc::new(packet::PathAttributes::default());
            let mut nexthop = Some(bgp::Nexthop::V4(Ipv4Addr::UNSPECIFIED));
            ctx.pre_policy_defaults(&mut attr, &mut nexthop, Family::IPV4, true);
            assert_eq!(
                nexthop,
                Some(bgp::Nexthop::V4(Ipv4Addr::new(127, 0, 0, 1))),
                "0.0.0.0 on a locally-injected route must be filled with self for iBGP too"
            );
        }

        #[test]
        fn pre_policy_defaults_ignores_is_local_for_peer_received_ebgp() {
            // A peer-received route (is_local=false) must still be forced to
            // self-nexthop for eBGP regardless of the nexthop value -- is_local
            // only changes behavior for locally-injected routes.
            let ctx = ebgp_ctx();
            let mut attr = Arc::new(packet::PathAttributes::default());
            let mut nexthop = Some(bgp::Nexthop::V4(Ipv4Addr::new(192, 168, 1, 1)));
            ctx.pre_policy_defaults(&mut attr, &mut nexthop, Family::IPV4, false);
            assert_eq!(
                nexthop,
                Some(bgp::Nexthop::V4(Ipv4Addr::new(127, 0, 0, 1))),
                "peer-received nexthop must still be forced to self for eBGP"
            );
        }

        // ---- Confederation: export_attrs / pre_policy_defaults ----

        fn confed_ebgp_ctx() -> PeerExportContext {
            PeerExportContext {
                role: PeerRole::ConfedEbgp,
                local_asn: 65001,
                local_addr: "127.0.0.1".parse().unwrap(),
                link_addr: None,
                confederation_id: 65000,
            }
        }

        fn ebgp_confed_ctx() -> PeerExportContext {
            PeerExportContext {
                role: PeerRole::Ebgp,
                local_asn: 65001,
                local_addr: "127.0.0.1".parse().unwrap(),
                link_addr: None,
                confederation_id: 65000,
            }
        }

        fn attr_with_confed_seq() -> Arc<packet::PathAttributes> {
            // AS_PATH: AS_CONFED_SEQ [65002] followed by AS_SEQ [65100]
            let mut data: Vec<u8> = vec![packet::Attribute::AS_PATH_TYPE_CONFED_SEQ, 1];
            data.extend_from_slice(&65002u32.to_be_bytes());
            data.extend_from_slice(&[packet::Attribute::AS_PATH_TYPE_SEQ, 1]);
            data.extend_from_slice(&65100u32.to_be_bytes());
            Arc::new(packet::PathAttributes::new(vec![
                packet::Attribute::new_with_value(packet::Attribute::ORIGIN, 0).unwrap(),
                packet::Attribute::new_with_value(packet::Attribute::LOCAL_PREF, 100).unwrap(),
                packet::Attribute::new_with_bin(packet::Attribute::AS_PATH, data).unwrap(),
            ]))
        }

        #[test]
        fn confed_ebgp_export_attrs_prepends_confed_seq() {
            let ctx = confed_ebgp_ctx();
            let exported = ctx.export_attrs(&attr_with_aspath());
            let aspath = exported
                .iter()
                .find(|a| a.code() == packet::Attribute::AS_PATH)
                .expect("AS_PATH must be present");
            let buf = aspath.binary().unwrap();
            assert_eq!(
                buf[0],
                packet::Attribute::AS_PATH_TYPE_CONFED_SEQ,
                "first segment must be AS_CONFED_SEQ"
            );
            assert_eq!(buf[1], 1, "segment must have one entry");
            let asn = u32::from_be_bytes([buf[2], buf[3], buf[4], buf[5]]);
            assert_eq!(asn, 65001, "prepended ASN must be local_asn");
        }

        #[test]
        fn confed_ebgp_export_attrs_retains_local_pref() {
            let ctx = confed_ebgp_ctx();
            let attrs = Arc::new(packet::PathAttributes::new(vec![
                packet::Attribute::new_with_value(packet::Attribute::ORIGIN, 0).unwrap(),
                packet::Attribute::new_with_value(packet::Attribute::LOCAL_PREF, 200).unwrap(),
            ]));
            let exported = ctx.export_attrs(&attrs);
            assert!(
                exported
                    .iter()
                    .any(|a| a.code() == packet::Attribute::LOCAL_PREF),
                "ConfedEbgp must retain LOCAL_PREF"
            );
        }

        #[test]
        fn ebgp_with_confederation_strips_confed_and_prepends_id() {
            let ctx = ebgp_confed_ctx();
            let exported = ctx.export_attrs(&attr_with_confed_seq());
            let aspath = exported
                .iter()
                .find(|a| a.code() == packet::Attribute::AS_PATH)
                .expect("AS_PATH must be present");
            let buf = aspath.binary().unwrap();
            // First segment must be AS_SEQUENCE with confederation_id (65000)
            assert_eq!(
                buf[0],
                packet::Attribute::AS_PATH_TYPE_SEQ,
                "first segment must be AS_SEQUENCE"
            );
            let prepended = u32::from_be_bytes([buf[2], buf[3], buf[4], buf[5]]);
            assert_eq!(prepended, 65000, "prepended ASN must be confederation_id");
            // No CONFED segments must remain
            assert!(
                !buf.iter().any(|&b| {
                    b == packet::Attribute::AS_PATH_TYPE_CONFED_SEQ
                        || b == packet::Attribute::AS_PATH_TYPE_CONFED_SET
                }),
                "CONFED segments must be stripped"
            );
            // LOCAL_PREF must be gone
            assert!(
                exported
                    .iter()
                    .all(|a| a.code() != packet::Attribute::LOCAL_PREF),
                "LOCAL_PREF must be stripped for Ebgp"
            );
        }

        #[test]
        fn confed_ebgp_pre_policy_defaults_rewrites_nexthop_to_local() {
            let ctx = confed_ebgp_ctx(); // local_addr = 127.0.0.1
            let mut attr = Arc::new(packet::PathAttributes::default());
            let original = bgp::Nexthop::V4(Ipv4Addr::new(10, 0, 0, 1));
            let mut nexthop = Some(original);
            ctx.pre_policy_defaults(&mut attr, &mut nexthop, Family::IPV4, false);
            assert_eq!(
                nexthop,
                Some(bgp::Nexthop::V4(Ipv4Addr::new(127, 0, 0, 1))),
                "ConfedEbgp nexthop must be rewritten to local_addr"
            );
        }

        // ---- Route Reflector: split horizon relaxation ----

        fn rr_client_source(addr: &str) -> Arc<table::Source> {
            let ip: IpAddr = addr.parse().unwrap();
            Arc::new(table::Source::new(
                ip,
                IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
                65001,
                65001,
                Ipv4Addr::new(10, 0, 0, 1),
                PeerRole::IbgpRrClient,
            ))
        }

        fn ibgp_rr_client_ctx() -> PeerExportContext {
            PeerExportContext {
                role: PeerRole::IbgpRrClient,
                local_asn: 65001,
                local_addr: "127.0.0.1".parse().unwrap(),
                link_addr: None,
                confederation_id: 0,
            }
        }

        const CLUSTER_ID: Ipv4Addr = Ipv4Addr::new(1, 0, 0, 1);

        // non-client source -> non-client dest: still suppressed in RR mode
        #[test]
        fn rr_non_client_to_non_client_suppressed() {
            let mut em = ExportMap::default();
            let mut pending = crate::peer_tx::PendingTx::new(false);
            let net = nlri("10.0.0.0/24");
            let p = path(1, ibgp_source(PEER));
            let update = change(&net, true, true, None, vec![p]);

            process_nlri_change(
                &update,
                1,
                SELF.parse().unwrap(),
                &mut em,
                &mut pending,
                &ibgp_ctx(),
                None,
                Some(CLUSTER_ID),
                None,
                None,
                None,
            );

            assert!(pending.is_empty());
            assert!(!em.was_sent(Family::IPV4, 1));
        }

        // rr-client source -> non-client dest: forwarded in RR mode
        #[test]
        fn rr_client_source_forwarded_to_non_client() {
            let mut em = ExportMap::default();
            let mut pending = crate::peer_tx::PendingTx::new(false);
            let net = nlri("10.0.0.0/24");
            let p = path(1, rr_client_source(PEER));
            let update = change(&net, true, true, None, vec![p]);

            process_nlri_change(
                &update,
                1,
                SELF.parse().unwrap(),
                &mut em,
                &mut pending,
                &ibgp_ctx(),
                None,
                Some(CLUSTER_ID),
                None,
                None,
                None,
            );

            assert!(em.was_sent(Family::IPV4, 1));
            assert_eq!(
                reach_entries(&pending.drain_messages(Family::IPV4)).len(),
                1
            );
        }

        // non-client source -> rr-client dest: forwarded in RR mode
        #[test]
        fn rr_non_client_forwarded_to_rr_client() {
            let mut em = ExportMap::default();
            let mut pending = crate::peer_tx::PendingTx::new(false);
            let net = nlri("10.0.0.0/24");
            let p = path(1, ibgp_source(PEER));
            let update = change(&net, true, true, None, vec![p]);

            process_nlri_change(
                &update,
                1,
                SELF.parse().unwrap(),
                &mut em,
                &mut pending,
                &ibgp_rr_client_ctx(),
                None,
                Some(CLUSTER_ID),
                None,
                None,
                None,
            );

            assert!(em.was_sent(Family::IPV4, 1));
            assert_eq!(
                reach_entries(&pending.drain_messages(Family::IPV4)).len(),
                1
            );
        }

        // ---- Route Reflector: rr_reflect_attrs via process_nlri_change ----

        fn path_with_attrs(
            pid: u32,
            src: Arc<table::Source>,
            attrs: Arc<packet::PathAttributes>,
        ) -> table::Path {
            table::Path {
                local_path_id: pid,
                source: src,
                nexthop: Some(bgp::Nexthop::V4(Ipv4Addr::new(1, 1, 1, 1))),
                attr: attrs,
            }
        }

        fn drain_first_reach_attrs(
            pending: &mut crate::peer_tx::PendingTx,
        ) -> Arc<packet::PathAttributes> {
            let msgs = pending.drain_messages(Family::IPV4);
            for msg in msgs {
                if let bgp::Message::Update(bgp::Update::Reach { entries, attr, .. }) = msg
                    && !entries.is_empty()
                {
                    return attr;
                }
            }
            panic!("no reach message found");
        }

        // ORIGINATOR_ID is set to source router_id when absent
        #[test]
        fn rr_reflect_sets_originator_id() {
            let mut em = ExportMap::default();
            let mut pending = crate::peer_tx::PendingTx::new(false);
            let net = nlri("10.0.0.0/24");
            // ibgp_source router_id = 10.0.0.1
            let p = path(1, ibgp_source(PEER));
            let update = change(&net, true, true, None, vec![p]);

            process_nlri_change(
                &update,
                1,
                SELF.parse().unwrap(),
                &mut em,
                &mut pending,
                &ibgp_rr_client_ctx(),
                None,
                Some(CLUSTER_ID),
                None,
                None,
                None,
            );

            let attrs = drain_first_reach_attrs(&mut pending);
            let orig = attrs
                .iter()
                .find(|a| a.code() == packet::Attribute::ORIGINATOR_ID)
                .expect("ORIGINATOR_ID must be present after reflection");
            assert_eq!(
                orig.value().unwrap(),
                u32::from(Ipv4Addr::new(10, 0, 0, 1)),
                "ORIGINATOR_ID must equal source router_id"
            );
        }

        // Existing ORIGINATOR_ID is preserved (not overwritten)
        #[test]
        fn rr_reflect_preserves_existing_originator_id() {
            let mut em = ExportMap::default();
            let mut pending = crate::peer_tx::PendingTx::new(false);
            let net = nlri("10.0.0.0/24");
            let orig_id = u32::from(Ipv4Addr::new(9, 9, 9, 9));
            let attrs = Arc::new(packet::PathAttributes::new(vec![
                packet::Attribute::new_with_value(packet::Attribute::ORIGIN, 0).unwrap(),
                packet::Attribute::new_with_value(packet::Attribute::ORIGINATOR_ID, orig_id)
                    .unwrap(),
            ]));
            let src = ibgp_source(PEER);
            let p = path_with_attrs(1, src, attrs);
            let update = change(&net, true, true, None, vec![p]);

            process_nlri_change(
                &update,
                1,
                SELF.parse().unwrap(),
                &mut em,
                &mut pending,
                &ibgp_rr_client_ctx(),
                None,
                Some(CLUSTER_ID),
                None,
                None,
                None,
            );

            let attrs = drain_first_reach_attrs(&mut pending);
            let origs: Vec<_> = attrs
                .iter()
                .filter(|a| a.code() == packet::Attribute::ORIGINATOR_ID)
                .collect();
            assert_eq!(origs.len(), 1, "must have exactly one ORIGINATOR_ID");
            assert_eq!(
                origs[0].value().unwrap(),
                orig_id,
                "existing ORIGINATOR_ID must not be overwritten"
            );
        }

        // Local cluster_id is prepended to CLUSTER_LIST
        #[test]
        fn rr_reflect_prepends_cluster_id_to_cluster_list() {
            let mut em = ExportMap::default();
            let mut pending = crate::peer_tx::PendingTx::new(false);
            let net = nlri("10.0.0.0/24");
            let existing_cid = Ipv4Addr::new(2, 0, 0, 2);
            let cluster_bytes: Vec<u8> = u32::from(existing_cid).to_be_bytes().to_vec();
            let attrs = Arc::new(packet::PathAttributes::new(vec![
                packet::Attribute::new_with_value(packet::Attribute::ORIGIN, 0).unwrap(),
                packet::Attribute::new_with_bin(packet::Attribute::CLUSTER_LIST, cluster_bytes)
                    .unwrap(),
            ]));
            let p = path_with_attrs(1, ibgp_source(PEER), attrs);
            let update = change(&net, true, true, None, vec![p]);

            process_nlri_change(
                &update,
                1,
                SELF.parse().unwrap(),
                &mut em,
                &mut pending,
                &ibgp_rr_client_ctx(),
                None,
                Some(CLUSTER_ID),
                None,
                None,
                None,
            );

            let attrs = drain_first_reach_attrs(&mut pending);
            let cl = attrs
                .iter()
                .find(|a| a.code() == packet::Attribute::CLUSTER_LIST)
                .expect("CLUSTER_LIST must be present");
            let bytes = cl.binary().expect("CLUSTER_LIST must have binary value");
            assert_eq!(bytes.len(), 8, "must contain two 4-byte cluster IDs");
            let first = Ipv4Addr::from(u32::from_be_bytes(bytes[0..4].try_into().unwrap()));
            let second = Ipv4Addr::from(u32::from_be_bytes(bytes[4..8].try_into().unwrap()));
            assert_eq!(first, CLUSTER_ID, "local cluster_id must be prepended");
            assert_eq!(second, existing_cid, "original cluster_id must follow");
        }

        // CLUSTER_LIST is created from scratch (not present in original attrs)
        #[test]
        fn rr_reflect_creates_cluster_list_when_absent() {
            let mut em = ExportMap::default();
            let mut pending = crate::peer_tx::PendingTx::new(false);
            let net = nlri("10.0.0.0/24");
            // path() uses plain attrs (ORIGIN only, no CLUSTER_LIST)
            let p = path(1, ibgp_source(PEER));
            let update = change(&net, true, true, None, vec![p]);

            process_nlri_change(
                &update,
                1,
                SELF.parse().unwrap(),
                &mut em,
                &mut pending,
                &ibgp_rr_client_ctx(),
                None,
                Some(CLUSTER_ID),
                None,
                None,
                None,
            );

            let attrs = drain_first_reach_attrs(&mut pending);
            let cl = attrs
                .iter()
                .find(|a| a.code() == packet::Attribute::CLUSTER_LIST)
                .expect("CLUSTER_LIST must be created when absent");
            let bytes = cl.binary().expect("CLUSTER_LIST must have binary value");
            assert_eq!(bytes.len(), 4, "must contain exactly one cluster ID");
            let cid = Ipv4Addr::from(u32::from_be_bytes(bytes[0..4].try_into().unwrap()));
            assert_eq!(cid, CLUSTER_ID, "sole entry must be local cluster_id");
        }

        // eBGP-learned route forwarded to RR client: no RR attributes added
        #[test]
        fn rr_no_reflection_for_ebgp_route() {
            let mut em = ExportMap::default();
            let mut pending = crate::peer_tx::PendingTx::new(false);
            let net = nlri("10.0.0.0/24");
            // source() has remote_asn=65002, local_asn=65001 → eBGP learned
            let p = path(1, source(PEER));
            let update = change(&net, true, true, None, vec![p]);

            process_nlri_change(
                &update,
                1,
                SELF.parse().unwrap(),
                &mut em,
                &mut pending,
                &ibgp_rr_client_ctx(),
                None,
                Some(CLUSTER_ID),
                None,
                None,
                None,
            );

            let attrs = drain_first_reach_attrs(&mut pending);
            assert!(
                attrs
                    .iter()
                    .all(|a| a.code() != packet::Attribute::ORIGINATOR_ID),
                "eBGP-learned route must not get ORIGINATOR_ID"
            );
            assert!(
                attrs
                    .iter()
                    .all(|a| a.code() != packet::Attribute::CLUSTER_LIST),
                "eBGP-learned route must not get CLUSTER_LIST"
            );
        }

        // RR client source -> RR client dest: forwarded (client-to-client)
        #[test]
        fn rr_client_to_client_forwarded() {
            let mut em = ExportMap::default();
            let mut pending = crate::peer_tx::PendingTx::new(false);
            let net = nlri("10.0.0.0/24");
            let p = path(1, rr_client_source(PEER));
            let update = change(&net, true, true, None, vec![p]);

            process_nlri_change(
                &update,
                1,
                SELF.parse().unwrap(),
                &mut em,
                &mut pending,
                &ibgp_rr_client_ctx(),
                None,
                Some(CLUSTER_ID),
                None,
                None,
                None,
            );

            assert!(em.was_sent(Family::IPV4, 1));
            assert_eq!(
                reach_entries(&pending.drain_messages(Family::IPV4)).len(),
                1
            );
        }

        // ---- RS isolation ----

        fn rs_client_source(addr: &str) -> Arc<table::Source> {
            let ip: IpAddr = addr.parse().unwrap();
            Arc::new(table::Source::new(
                ip,
                IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
                65002,
                65001,
                Ipv4Addr::new(10, 0, 0, 1),
                PeerRole::RsClient,
            ))
        }

        fn rs_client_ctx() -> PeerExportContext {
            PeerExportContext {
                role: PeerRole::RsClient,
                local_asn: 65001,
                local_addr: "127.0.0.1".parse().unwrap(),
                link_addr: None,
                confederation_id: 0,
            }
        }

        // RS-client source must not reach a non-RS-client (eBGP) peer.
        #[test]
        fn rs_isolation_suppresses_rs_client_route_to_ebgp_peer() {
            let mut em = ExportMap::default();
            let mut pending = crate::peer_tx::PendingTx::new(false);
            let net = nlri("10.0.0.0/24");
            let p = path(1, rs_client_source(PEER));
            let update = change(&net, true, true, None, vec![p]);

            process_nlri_change(
                &update,
                1,
                SELF.parse().unwrap(),
                &mut em,
                &mut pending,
                &ebgp_ctx(),
                None,
                None,
                None,
                None,
                None,
            );

            assert!(!em.was_sent(Family::IPV4, 1));
            assert_eq!(
                reach_entries(&pending.drain_messages(Family::IPV4)).len(),
                0
            );
        }

        // Non-RS-client (eBGP) source must not reach an RS-client peer.
        #[test]
        fn rs_isolation_suppresses_ebgp_route_to_rs_client_peer() {
            let mut em = ExportMap::default();
            let mut pending = crate::peer_tx::PendingTx::new(false);
            let net = nlri("10.0.0.0/24");
            let p = path(1, source(PEER));
            let update = change(&net, true, true, None, vec![p]);

            process_nlri_change(
                &update,
                1,
                SELF.parse().unwrap(),
                &mut em,
                &mut pending,
                &rs_client_ctx(),
                None,
                None,
                None,
                None,
                None,
            );

            assert!(!em.was_sent(Family::IPV4, 1));
            assert_eq!(
                reach_entries(&pending.drain_messages(Family::IPV4)).len(),
                0
            );
        }

        // RS-client source must be forwarded to another RS-client peer.
        #[test]
        fn rs_isolation_forwards_rs_client_route_to_rs_client_peer() {
            let mut em = ExportMap::default();
            let mut pending = crate::peer_tx::PendingTx::new(false);
            let net = nlri("10.0.0.0/24");
            let p = path(1, rs_client_source(PEER));
            let update = change(&net, true, true, None, vec![p]);

            process_nlri_change(
                &update,
                1,
                SELF.parse().unwrap(),
                &mut em,
                &mut pending,
                &rs_client_ctx(),
                None,
                None,
                None,
                None,
                None,
            );

            assert!(em.was_sent(Family::IPV4, 1));
            assert_eq!(
                reach_entries(&pending.drain_messages(Family::IPV4)).len(),
                1
            );
        }

        // ---- RFC 1997 well-known communities ----

        const NO_EXPORT: u32 = 0xffff_ff01;
        const NO_ADVERTISE: u32 = 0xffff_ff02;
        const NO_EXPORT_SUBCONFED: u32 = 0xffff_ff03;

        fn path_with_communities(
            pid: u32,
            src: Arc<table::Source>,
            communities: &[u32],
        ) -> table::Path {
            let bin: Vec<u8> = communities.iter().flat_map(|c| c.to_be_bytes()).collect();
            path_with_attrs(
                pid,
                src,
                Arc::new(packet::PathAttributes::new(vec![
                    packet::Attribute::new_with_value(packet::Attribute::ORIGIN, 0).unwrap(),
                    packet::Attribute::new_with_bin(packet::Attribute::COMMUNITY, bin).unwrap(),
                ])),
            )
        }

        /// Run process_nlri_change (non-Add-Path) for one path and return
        /// whether it was advertised.
        fn advertised(ctx: &PeerExportContext, p: table::Path) -> bool {
            let mut em = ExportMap::default();
            let mut pending = crate::peer_tx::PendingTx::new(false);
            let net = nlri("10.0.0.0/24");
            let update = change(&net, true, true, None, vec![p]);
            process_nlri_change(
                &update,
                1,
                SELF.parse().unwrap(),
                &mut em,
                &mut pending,
                ctx,
                None,
                None,
                None,
                None,
                None,
            );
            let sent = reach_entries(&pending.drain_messages(Family::IPV4)).len() == 1;
            assert_eq!(sent, em.was_sent(Family::IPV4, 1));
            sent
        }

        #[test]
        fn well_known_community_per_peer_role() {
            // (community, ctx, ctx name, advertised)
            let cases: Vec<(u32, PeerExportContext, &str, bool)> = vec![
                // A community other than the three does not filter anything.
                (0xfde8_0064, ebgp_ctx(), "ebgp", true),
                (0xfde8_0064, ibgp_ctx(), "ibgp", true),
                (0xfde8_0064, confed_ebgp_ctx(), "confed", true),
                // NO_ADVERTISE: no peer gets the route.
                (NO_ADVERTISE, ebgp_ctx(), "ebgp", false),
                (NO_ADVERTISE, ibgp_ctx(), "ibgp", false),
                (NO_ADVERTISE, confed_ebgp_ctx(), "confed", false),
                // NO_EXPORT: stays inside the confederation.
                (NO_EXPORT, ebgp_ctx(), "ebgp", false),
                (NO_EXPORT, ibgp_ctx(), "ibgp", true),
                (NO_EXPORT, confed_ebgp_ctx(), "confed", true),
                // NO_EXPORT_SUBCONFED: stays inside the member AS.
                (NO_EXPORT_SUBCONFED, ebgp_ctx(), "ebgp", false),
                (NO_EXPORT_SUBCONFED, ibgp_ctx(), "ibgp", true),
                (NO_EXPORT_SUBCONFED, confed_ebgp_ctx(), "confed", false),
            ];
            for (community, ctx, name, expected) in cases {
                let p = path_with_communities(1, source(PEER), &[community]);
                assert_eq!(
                    advertised(&ctx, p),
                    expected,
                    "community {community:#010x} to {name} peer"
                );
            }
        }

        #[test]
        fn well_known_community_found_among_others() {
            let p = path_with_communities(1, source(PEER), &[0xfde8_0064, NO_EXPORT]);
            assert!(!advertised(&ebgp_ctx(), p));
        }

        #[test]
        fn well_known_community_not_checked_for_rs_client() {
            // RFC 7947 2.2.4: a route server leaves the communities to its
            // clients.
            let p = path_with_communities(1, rs_client_source(PEER), &[NO_ADVERTISE]);
            assert!(advertised(&rs_client_ctx(), p));
        }

        #[test]
        fn well_known_community_not_checked_for_local_routes() {
            // RFC 1997 defines the communities for received routes.
            for src in [table::Source::local(), table::Source::kernel()] {
                let p = path_with_communities(1, src, &[NO_EXPORT, NO_ADVERTISE]);
                assert!(advertised(&ebgp_ctx(), p));
            }
        }

        #[test]
        fn well_known_community_withdraws_previously_sent_route() {
            // The best path changes to one carrying NO_EXPORT: the route
            // advertised before must be withdrawn.
            let mut em = ExportMap::default();
            em.mark_sent(Family::IPV4, 1, 0);
            let mut pending = crate::peer_tx::PendingTx::new(false);
            let net = nlri("10.0.0.0/24");
            let p = path_with_communities(1, source(PEER), &[NO_EXPORT]);
            let update = change(&net, true, true, None, vec![p]);

            process_nlri_change(
                &update,
                1,
                SELF.parse().unwrap(),
                &mut em,
                &mut pending,
                &ebgp_ctx(),
                None,
                None,
                None,
                None,
                None,
            );

            assert!(!em.was_sent(Family::IPV4, 1));
            let msgs = pending.drain_messages(Family::IPV4);
            assert!(reach_entries(&msgs).is_empty());
            assert_eq!(unreach_entries(&msgs), vec![(net, 0)]);
        }

        #[test]
        fn well_known_community_addpath_skips_suppressed_path() {
            // Add-Path with effective_max = 2 and three paths: the NO_EXPORT
            // path is dropped before the top-N cut, so it does not use a
            // slot. Paths 1 and 3 are sent, and path 2 (sent before) is
            // withdrawn.
            let mut em = ExportMap::new([Family::IPV4]);
            em.mark_sent(Family::IPV4, 1, 2);
            let mut pending = crate::peer_tx::PendingTx::new(true);
            let net = nlri("10.0.0.0/24");
            let src = source(PEER);
            let paths = vec![
                path(1, src.clone()),
                path_with_communities(2, src.clone(), &[NO_EXPORT]),
                path(3, src.clone()),
            ];
            let update = change(&net, true, true, None, paths);

            process_nlri_change(
                &update,
                2,
                SELF.parse().unwrap(),
                &mut em,
                &mut pending,
                &ebgp_ctx(),
                None,
                None,
                None,
                None,
                None,
            );

            assert!(em.contains_path(Family::IPV4, 1, 1));
            assert!(!em.contains_path(Family::IPV4, 1, 2));
            assert!(em.contains_path(Family::IPV4, 1, 3));
            let msgs = pending.drain_messages(Family::IPV4);
            let mut sent: Vec<u32> = reach_entries(&msgs).iter().map(|e| e.1).collect();
            sent.sort();
            assert_eq!(sent, vec![1, 3]);
            assert_eq!(unreach_entries(&msgs), vec![(net, 2)]);
        }

        // ---- LLGR_STALE community on export ----

        fn reach_attrs(msgs: &[bgp::Message]) -> Option<Arc<packet::PathAttributes>> {
            for msg in msgs {
                if let bgp::Message::Update(bgp::Update::Reach { attr, .. }) = msg {
                    return Some(Arc::clone(attr));
                }
            }
            None
        }

        fn has_community(attrs: &[packet::Attribute], val: u32) -> bool {
            attrs
                .iter()
                .find(|a| a.code() == packet::Attribute::COMMUNITY)
                .and_then(|a| a.binary())
                .is_some_and(|bin| {
                    bin.chunks(4)
                        .any(|c| c.try_into().ok().map(u32::from_be_bytes) == Some(val))
                })
        }

        #[test]
        fn llgr_stale_source_adds_llgr_stale_community() {
            const LLGR_STALE: u32 = 0xffff_0006;
            let mut em = ExportMap::default();
            let mut pending = crate::peer_tx::PendingTx::new(false);
            let net = nlri("10.0.0.0/24");
            let src = source(PEER);
            src.mark_llgr_stale();
            let p = path(0, src);
            let update = change(&net, true, false, None, vec![p]);

            process_nlri_change(
                &update,
                1,
                SELF.parse().unwrap(),
                &mut em,
                &mut pending,
                &ebgp_ctx(),
                None,
                None,
                None,
                None,
                None,
            );

            let attrs = reach_attrs(&pending.drain_messages(Family::IPV4)).unwrap();
            assert!(
                has_community(&attrs, LLGR_STALE),
                "LLGR_STALE community missing"
            );
        }

        #[test]
        fn non_llgr_stale_source_does_not_add_llgr_stale_community() {
            const LLGR_STALE: u32 = 0xffff_0006;
            let mut em = ExportMap::default();
            let mut pending = crate::peer_tx::PendingTx::new(false);
            let net = nlri("10.0.0.0/24");
            let p = path(0, source(PEER));
            let update = change(&net, true, false, None, vec![p]);

            process_nlri_change(
                &update,
                1,
                SELF.parse().unwrap(),
                &mut em,
                &mut pending,
                &ebgp_ctx(),
                None,
                None,
                None,
                None,
                None,
            );

            let attrs = reach_attrs(&pending.drain_messages(Family::IPV4)).unwrap();
            assert!(
                !has_community(&attrs, LLGR_STALE),
                "LLGR_STALE community must not appear"
            );
        }

        // ---- reach then withdraw within one drain window (real PendingTx) ----
        //
        // These pin the `advertised` bit that process_nlri_change passes to
        // PendingTx::reach: it decides whether cancelling a pending reach must
        // still withdraw a version the peer received in an earlier drain.

        fn run(
            update: &table::NlriChange,
            effective_max: usize,
            em: &mut ExportMap,
            pending: &mut crate::peer_tx::PendingTx,
        ) {
            process_nlri_change(
                update,
                effective_max,
                SELF.parse().unwrap(),
                em,
                pending,
                &ebgp_ctx(),
                None,
                None,
                None,
                None,
                None,
            );
        }

        fn is_eor(msg: &bgp::Message) -> bool {
            matches!(msg, bgp::Message::Update(bgp::Update::EndOfRib(_)))
        }

        #[test]
        fn plain_sent_route_updated_then_withdrawn_sends_withdraw() {
            // RFC 4271 §9.2: A was sent in an earlier drain, A' replaces it
            // and is then withdrawn before the next drain.  The peer still
            // holds A, so the drain must carry a withdraw and no reach.
            let mut em = ExportMap::default();
            em.mark_sent(Family::IPV4, 1, 0);
            let mut pending = crate::peer_tx::PendingTx::new(false);
            let net = nlri("10.0.0.0/24");

            run(
                &change(&net, true, true, None, vec![path(1, source(PEER))]),
                1,
                &mut em,
                &mut pending,
            );
            run(
                &change(&net, true, true, None, vec![]),
                1,
                &mut em,
                &mut pending,
            );

            assert!(!em.was_sent(Family::IPV4, 1));
            let msgs = pending.drain_messages(Family::IPV4);
            assert_eq!(unreach_entries(&msgs), vec![(net, 0)]);
            assert!(reach_entries(&msgs).is_empty());
        }

        #[test]
        fn addpath_replaced_path_then_withdrawn_sends_withdraw() {
            // Path 1 was sent in an earlier drain and is replaced (new
            // attributes), then removed before the next drain: the peer still
            // holds path 1, so it must be withdrawn.
            let mut em = ExportMap::new([Family::IPV4]);
            em.mark_sent(Family::IPV4, 1, 1);
            let mut pending = crate::peer_tx::PendingTx::new(true);
            let net = nlri("10.0.0.0/24");

            run(
                &change(&net, false, true, Some(1), vec![path(1, source(PEER))]),
                2,
                &mut em,
                &mut pending,
            );
            run(
                &change(&net, true, true, None, vec![]),
                2,
                &mut em,
                &mut pending,
            );

            assert!(!em.contains_path(Family::IPV4, 1, 1));
            let msgs = pending.drain_messages(Family::IPV4);
            assert_eq!(unreach_entries(&msgs), vec![(net, 1)]);
            assert!(reach_entries(&msgs).is_empty());
        }

        #[test]
        fn addpath_new_path_then_withdrawn_sends_nothing_for_it() {
            // Path 1 was sent earlier and stays.  Path 2 is new in this
            // window and is removed again before the drain: the peer never
            // received it, so no withdraw (and no reach) is sent for it.
            let mut em = ExportMap::new([Family::IPV4]);
            em.mark_sent(Family::IPV4, 1, 1);
            let mut pending = crate::peer_tx::PendingTx::new(true);
            let net = nlri("10.0.0.0/24");
            let src = source(PEER);

            run(
                &change(
                    &net,
                    false,
                    true,
                    None,
                    vec![path(1, src.clone()), path(2, src.clone())],
                ),
                2,
                &mut em,
                &mut pending,
            );
            run(
                &change(&net, false, true, None, vec![path(1, src)]),
                2,
                &mut em,
                &mut pending,
            );

            assert!(em.contains_path(Family::IPV4, 1, 1));
            assert!(!em.contains_path(Family::IPV4, 1, 2));
            assert!(pending.is_empty());
            assert!(pending.drain_messages(Family::IPV4).is_empty());
        }

        #[test]
        fn plain_never_sent_route_added_then_withdrawn_sends_nothing() {
            // RFC 4271 §9.2 only requires withdrawing advertised routes: a
            // route added and removed within one window was never sent.
            let mut em = ExportMap::default();
            let mut pending = crate::peer_tx::PendingTx::new(false);
            let net = nlri("10.0.0.0/24");

            run(
                &change(&net, true, true, None, vec![path(1, source(PEER))]),
                1,
                &mut em,
                &mut pending,
            );
            run(
                &change(&net, true, true, None, vec![]),
                1,
                &mut em,
                &mut pending,
            );

            assert!(!em.was_sent(Family::IPV4, 1));
            assert!(pending.is_empty());
            assert!(pending.drain_messages(Family::IPV4).is_empty());
        }

        #[test]
        fn fresh_session_first_drain_is_dump_then_eor_without_withdraw() {
            // Mirrors on_established: the initial dump is buffered and EOR is
            // scheduled; a new prefix is then added and removed before the
            // first drain.  The drain is [dump..., EOR] with no withdraw: a
            // GR/LLGR helper's retained copy of the prefix is purged by this
            // EOR (RFC 4724 §4.2, RFC 9494 §4.2), not by a withdraw.
            let mut em = ExportMap::default();
            let mut pending = crate::peer_tx::PendingTx::new(false);
            let dumped = nlri("10.0.1.0/24");
            let mut sink = crate::event::export::GroupedSink::new(false);
            let mut dump = change(&dumped, true, true, None, vec![path(1, source(PEER))]);
            dump.dest_id = 2;
            process_nlri_change(
                &dump,
                1,
                SELF.parse().unwrap(),
                &mut em,
                &mut sink,
                &ebgp_ctx(),
                None,
                None,
                None,
                None,
                None,
            );
            pending.buffer_messages(sink.into_messages(Family::IPV4));
            pending.schedule_eor();

            let net = nlri("10.0.0.0/24");
            run(
                &change(&net, true, true, None, vec![path(1, source(PEER))]),
                1,
                &mut em,
                &mut pending,
            );
            run(
                &change(&net, true, true, None, vec![]),
                1,
                &mut em,
                &mut pending,
            );

            let msgs = pending.drain_messages(Family::IPV4);
            assert_eq!(reach_entries(&msgs), vec![(dumped, 0)]);
            assert!(unreach_entries(&msgs).is_empty());
            assert!(msgs.last().is_some_and(is_eor));
            assert_eq!(msgs.iter().filter(|m| is_eor(m)).count(), 1);
        }
    } // mod process_nlri_change

    fn make_grpc_service() -> GrpcService {
        let (active_conn_tx, _) = mpsc::unbounded_channel();
        GrpcService::new(
            Arc::new(tokio::sync::Notify::new()),
            active_conn_tx,
            make_global(),
            make_tables(),
        )
    }

    fn transport_update_peer(port: u16, passive: bool) -> api::Peer {
        api::Peer {
            conf: Some(api::PeerConf {
                neighbor_address: "127.0.0.1".into(),
                peer_asn: 65001,
                ..Default::default()
            }),
            transport: Some(api::Transport {
                remote_port: port.into(),
                passive_mode: passive,
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn update_peer_restarts_idle_dial_after_port_change() {
        check_update_peer_restarts_idle_dial(false).await;
    }

    #[tokio::test]
    async fn update_peer_restarts_idle_dial_after_passive_to_active() {
        check_update_peer_restarts_idle_dial(true).await;
    }

    async fn check_update_peer_restarts_idle_dial(initially_passive: bool) {
        // Reserve the old TCP port without listening so the initial active
        // connection fails and remains in the retry loop.
        let old_socket = tokio::net::TcpSocket::new_v4().unwrap();
        old_socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let initial_port = if initially_passive {
            port
        } else {
            old_socket.local_addr().unwrap().port()
        };
        let (tx, mut rx) = mpsc::unbounded_channel();
        let svc = GrpcService::new(
            Arc::new(tokio::sync::Notify::new()),
            tx,
            make_global(),
            make_tables(),
        );
        svc.add_peer(tonic::Request::new(api::AddPeerRequest {
            peer: Some(transport_update_peer(initial_port, initially_passive)),
        }))
        .await
        .unwrap();
        tokio::task::yield_now().await;
        assert!(rx.try_recv().is_err());

        // Exercise a port-only change and a passive-to-active-only change.
        svc.update_peer(tonic::Request::new(api::UpdatePeerRequest {
            peer: Some(transport_update_peer(port, false)),
            ..Default::default()
        }))
        .await
        .unwrap();
        let (_incoming, _) = tokio::time::timeout(Duration::from_secs(2), listener.accept())
            .await
            .expect("updated idle peer must connect")
            .unwrap();
        let outgoing = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(outgoing.peer_addr().unwrap().port(), port);
    }

    #[tokio::test]
    async fn update_peer_respects_dial_suppression() {
        // An idle passive/admin-down peer must not start dialing. A peer with
        // either session role must wait for its disconnect event to reconnect.
        for (passive, admin_down, session_role) in [
            (true, false, None),
            (false, true, None),
            (false, false, Some(crate::fsm::Role::Active)),
            (false, false, Some(crate::fsm::Role::Passive)),
        ] {
            let svc = make_grpc_service();
            let initial = transport_update_peer(1179, passive);
            let mut params = PeerParams::try_from(&initial).unwrap();
            params.admin_down = admin_down;
            // Do not start an initial dialer; install the session close channel
            // directly when testing the session-disconnect path.
            svc.global.write().await.add_peer(params, None).unwrap();
            let (tx, mut rx) = tokio::sync::oneshot::channel();
            let remote: IpAddr = "127.0.0.1".parse().unwrap();
            {
                let g = svc.global.read().await;
                let ctx = g.peers[&remote].context.lock().unwrap();
                let mut arb = ctx.conn_arbiter.lock().unwrap();
                match session_role {
                    Some(crate::fsm::Role::Active) => arb.active_close_tx = Some(tx),
                    Some(crate::fsm::Role::Passive) => arb.passive_close_tx = Some(tx),
                    None => {}
                }
            }
            svc.update_peer(tonic::Request::new(api::UpdatePeerRequest {
                peer: Some(transport_update_peer(2179, passive)),
                ..Default::default()
            }))
            .await
            .unwrap();
            let g = svc.global.read().await;
            let ctx = g.peers[&remote].context.lock().unwrap();
            assert!(ctx.active_connect_join_handle.is_none());
            if session_role.is_some() {
                assert!(matches!(rx.try_recv(), Ok(CloseReason::SendMessage(_))));
            }
        }
    }

    fn ipv4_path(prefix: &str, prefix_len: u32, nexthop: &str) -> api::Path {
        api::Path {
            nlri: Some(api::Nlri {
                nlri: Some(api::nlri::Nlri::Prefix(api::IpAddressPrefix {
                    prefix_len,
                    prefix: prefix.to_string(),
                })),
            }),
            pattrs: vec![
                api::Attribute {
                    attr: Some(api::attribute::Attr::Origin(api::OriginAttribute {
                        origin: 0,
                    })),
                },
                api::Attribute {
                    attr: Some(api::attribute::Attr::NextHop(api::NextHopAttribute {
                        next_hop: nexthop.to_string(),
                    })),
                },
            ],
            ..Default::default()
        }
    }

    async fn delete_gobgp_path(svc: &GrpcService, uuid: Vec<u8>) -> Result<(), tonic::Status> {
        svc.delete_path(tonic::Request::new(api::DeletePathRequest {
            uuid,
            ..Default::default()
        }))
        .await
        .map(|_| ())
    }

    fn gobgp_binary_path(family: Family) -> api::Path {
        let ipv6 = family.afi() == 2;
        let flowspec = family.safi() == 133;
        let address = if ipv6 {
            "2001:db8::42"
                .parse::<Ipv6Addr>()
                .unwrap()
                .octets()
                .to_vec()
        } else {
            vec![198, 51, 100, 42]
        };
        let mut prefix = vec![if ipv6 { 128 } else { 32 }];
        if flowspec && ipv6 {
            prefix.push(0); // IPv6 FlowSpec prefix offset
        }
        prefix.extend(address);
        let nlri = if flowspec {
            let mut body = vec![1]; // destination prefix
            body.extend(prefix);
            body.extend([3, 0x81, 17, 5, 0x81, 53]); // UDP, destination port 53
            let mut nlri = vec![body.len() as u8];
            nlri.extend(body);
            nlri
        } else {
            prefix
        };
        let mut attrs = vec![vec![0x40, 1, 1, 0]]; // ORIGIN IGP
        if family == Family::IPV4 {
            attrs.push(vec![0x40, 3, 4, 192, 0, 2, 1]);
        } else {
            let nh = if flowspec {
                vec![]
            } else {
                "2001:db8::1".parse::<Ipv6Addr>().unwrap().octets().to_vec()
            };
            let mut mp = vec![0, family.afi() as u8, family.safi(), nh.len() as u8];
            mp.extend(nh);
            mp.push(0); // reserved
            mp.extend(&nlri);
            let mut attr = vec![0x80, 14, mp.len() as u8];
            attr.extend(mp);
            attrs.push(attr);
        }
        if flowspec {
            attrs.push(vec![0xc0, 16, 8, 0x80, 6, 0, 0, 0, 0, 0, 0]); // discard
        }
        attrs.push(vec![0xc0, 8, 4, 0xfd, 0xe8, 0x03, 0x85]); // 65000:901
        api::Path {
            family: Some(convert::family_to_api(family)),
            nlri_binary: nlri,
            pattrs_binary: attrs,
            ..Default::default()
        }
    }

    async fn add_gobgp_path(
        svc: &GrpcService,
        path: api::Path,
    ) -> Result<api::AddPathResponse, tonic::Status> {
        svc.add_path(tonic::Request::new(api::AddPathRequest {
            path: Some(path),
            ..Default::default()
        }))
        .await
        .map(tonic::Response::into_inner)
    }

    #[tokio::test]
    async fn gobgp_compat_binary_announcements_preserve_nlri_attributes_and_nexthop() {
        for family in [
            Family::IPV4,
            Family::IPV6,
            Family::IPV4_FLOWSPEC,
            Family::IPV6_FLOWSPEC,
        ] {
            let svc = make_grpc_service();
            let path = gobgp_binary_path(family);
            let expected_nlri = path.nlri_binary.clone();
            let uuid = add_gobgp_path(&svc, path).await.unwrap().uuid;
            assert_eq!(uuid.len(), 16);
            let paths = svc.tables.collect_loc_rib_paths(family);
            assert_eq!(paths.len(), 1);
            assert_eq!(paths[0].net.encode_to_bytes(), expected_nlri);
            let attrs = &paths[0].new_best().unwrap().attr;
            assert!(attrs.iter().any(|a| a.code() == bgp::Attribute::COMMUNITY
                && a.binary().unwrap() == &[0xfd, 0xe8, 0x03, 0x85]));
            if family.safi() == 133 {
                assert!(paths[0].new_best().unwrap().nexthop.is_none());
                assert!(
                    attrs
                        .iter()
                        .any(|a| a.code() == bgp::Attribute::EXTENDED_COMMUNITY
                            && a.binary().unwrap() == &[0x80, 6, 0, 0, 0, 0, 0, 0])
                );
            } else {
                let expected = if family == Family::IPV4 {
                    "192.0.2.1"
                } else {
                    "2001:db8::1"
                };
                assert_eq!(
                    paths[0]
                        .new_best()
                        .unwrap()
                        .nexthop
                        .unwrap()
                        .addr()
                        .to_string(),
                    expected
                );
            }
        }
    }

    #[tokio::test]
    async fn gobgp_compat_mp_reach_family_must_match_path() {
        for (family, mp_family) in [
            (Family::IPV6, Family::IPV4),
            (Family::IPV6, Family::IPV6_MC),
            (Family::IPV6_FLOWSPEC, Family::IPV4_FLOWSPEC),
        ] {
            for binary in [false, true] {
                // A matching attribute must still be accepted, including a
                // FlowSpec MP_REACH with no next hop.
                for matches in [true, false] {
                    let svc = make_grpc_service();
                    let mut path = gobgp_binary_path(family);
                    let attr_family = if matches { family } else { mp_family };
                    if binary {
                        let mp = &mut path.pattrs_binary[1];
                        mp[3..5].copy_from_slice(&attr_family.afi().to_be_bytes());
                        mp[5] = attr_family.safi();
                    } else {
                        path.nlri = Some(convert::nlri_to_api(
                            &packet::Nlri::decode_from_bytes(family, &path.nlri_binary).unwrap(),
                        ));
                        path.nlri_binary.clear();
                        path.pattrs_binary.clear();
                        path.pattrs = vec![api::Attribute {
                            attr: Some(api::attribute::Attr::MpReach(api::MpReachNlriAttribute {
                                family: Some(convert::family_to_api(attr_family)),
                                next_hops: if family == Family::IPV6_FLOWSPEC {
                                    vec![]
                                } else {
                                    vec!["2001:db8::1".into()]
                                },
                                nlris: vec![],
                            })),
                        }];
                    }
                    let result = add_gobgp_path(&svc, path).await;
                    let paths = svc.tables.collect_loc_rib_paths(family);
                    if matches {
                        result.unwrap();
                        assert_eq!(paths.len(), 1);
                    } else {
                        let status = result.unwrap_err();
                        assert_eq!(
                            status.code(),
                            tonic::Code::InvalidArgument,
                            "path {family:?}, MP_REACH {mp_family:?}, binary {binary}",
                        );
                        assert!(
                            status.message().contains("does not match path family"),
                            "{}",
                            status.message()
                        );
                        assert!(paths.is_empty());
                    }
                }
            }
        }
    }

    #[tokio::test]
    async fn gobgp_compat_flowspec_mp_reach_nexthop_is_ignored() {
        // RFC 8955 Section 4: the FlowSpec next hop "MUST be ignored", for
        // any length, as the wire decoder does.
        let family = Family::IPV6_FLOWSPEC;
        for nh_len in [4, 7, 16, 24] {
            let svc = make_grpc_service();
            let mut path = gobgp_binary_path(family);
            let old = &path.pattrs_binary[1];
            // [flags, type, len] [AFI:2][SAFI:1][NH_LEN:1=0][reserved:1][NLRI]
            let nlri = old[8..].to_vec();
            let mut mp = vec![0, family.afi() as u8, family.safi(), nh_len as u8];
            mp.extend(vec![1; nh_len]);
            mp.push(0);
            mp.extend(nlri);
            let mut attr = vec![0x80, 14, mp.len() as u8];
            attr.extend(mp);
            path.pattrs_binary[1] = attr;
            add_gobgp_path(&svc, path).await.unwrap();
            let paths = svc.tables.collect_loc_rib_paths(family);
            assert_eq!(paths.len(), 1, "next-hop length {nh_len}");
            assert_eq!(paths[0].new_best().unwrap().nexthop, None);
        }
    }

    #[tokio::test]
    async fn gobgp_compat_mp_reach_truncated_header_is_rejected() {
        // Even FlowSpec's zero-length next hop needs the reserved byte.
        for body in [
            vec![],
            vec![0],
            vec![0, 2],
            vec![0, 2, 133],
            vec![0, 2, 133, 0],
            vec![0, 2, 133, 16, 0],
        ] {
            let svc = make_grpc_service();
            let mut path = gobgp_binary_path(Family::IPV6_FLOWSPEC);
            let mut attr = vec![0x80, 14, body.len() as u8];
            attr.extend(body);
            path.pattrs_binary[1] = attr;
            assert_eq!(
                add_gobgp_path(&svc, path).await.unwrap_err().code(),
                tonic::Code::InvalidArgument,
            );
            assert!(
                svc.tables
                    .collect_loc_rib_paths(Family::IPV6_FLOWSPEC)
                    .is_empty()
            );
        }
    }

    fn vpn_mp_reach_path(family: Family, next_hop: &str) -> api::Path {
        let nlri = api::Nlri {
            nlri: Some(api::nlri::Nlri::LabeledVpnIpPrefix(
                api::LabeledVpnipAddressPrefix {
                    labels: vec![100],
                    rd: make_vrf_req("blue", 65000, 1, 65000, 1).vrf.unwrap().rd,
                    prefix_len: if family == Family::IPV4_VPN { 24 } else { 48 },
                    prefix: if family == Family::IPV4_VPN {
                        "198.51.100.0"
                    } else {
                        "2001:db8::"
                    }
                    .into(),
                },
            )),
        };
        api::Path {
            family: Some(convert::family_to_api(family)),
            nlri: Some(nlri.clone()),
            identifier: 7,
            pattrs: vec![api::Attribute {
                attr: Some(api::attribute::Attr::MpReach(api::MpReachNlriAttribute {
                    family: Some(convert::family_to_api(family)),
                    next_hops: vec![next_hop.into()],
                    nlris: vec![nlri],
                })),
            }],
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn gobgp_compat_vpn_mp_reach_preserves_nexthop() {
        for family in [Family::IPV4_VPN, Family::IPV6_VPN] {
            for (next_hop, expected) in [
                ("192.0.2.1", bgp::Nexthop::V4("192.0.2.1".parse().unwrap())),
                (
                    "2001:db8::1",
                    bgp::Nexthop::V6("2001:db8::1".parse().unwrap()),
                ),
                (
                    "::ffff:192.0.2.1",
                    bgp::Nexthop::V4("192.0.2.1".parse().unwrap()),
                ),
            ] {
                for binary in [true, false] {
                    let svc = make_grpc_service();
                    let mut path = vpn_mp_reach_path(family, next_hop);
                    let net = convert::net_from_api(path.nlri.clone().unwrap(), family).unwrap();
                    let address: IpAddr = next_hop.parse().unwrap();
                    let nh = match address {
                        IpAddr::V4(v4) if family == Family::IPV6_VPN => {
                            v4.to_ipv6_mapped().octets().to_vec()
                        }
                        IpAddr::V4(v4) => v4.octets().to_vec(),
                        IpAddr::V6(v6) => v6.octets().to_vec(),
                    };
                    if binary {
                        // GoBGP's wire format: one zero RD before the IP next hop.
                        let mut body = family.afi().to_be_bytes().to_vec();
                        body.extend([family.safi(), (8 + nh.len()) as u8]);
                        body.extend([0; 8]);
                        body.extend(nh);
                        body.push(0);
                        body.extend(net.encode_to_bytes());
                        let mut attr = vec![0x80, 14, body.len() as u8];
                        attr.extend(body);
                        path.nlri = None;
                        path.nlri_binary = net.encode_to_bytes();
                        path.pattrs.clear();
                        path.pattrs_binary = vec![attr];
                    }
                    add_gobgp_path(&svc, path).await.unwrap();
                    let paths = svc.tables.collect_loc_rib_paths(family);
                    assert_eq!(paths.len(), 1);
                    assert_eq!(paths[0].net, net);
                    assert_eq!(paths[0].new_best().unwrap().nexthop, Some(expected));

                    // Both ListPath representations must be usable as AddPath input.
                    for only_binary in [false, true] {
                        let mut stream = svc
                            .list_path(tonic::Request::new(api::ListPathRequest {
                                table_type: api::TableType::Global as i32,
                                family: Some(convert::family_to_api(family)),
                                enable_only_binary: only_binary,
                                ..Default::default()
                            }))
                            .await
                            .unwrap()
                            .into_inner();
                        let listed = stream.next().await.unwrap().unwrap().destination.unwrap();
                        assert_eq!(listed.paths.len(), 1);
                        assert_eq!(listed.paths[0].identifier, 7);
                        let copy = make_grpc_service();
                        add_gobgp_path(&copy, listed.paths[0].clone())
                            .await
                            .unwrap();
                        let copied = copy.tables.collect_loc_rib_paths(family);
                        assert_eq!(copied[0].net, net);
                        assert_eq!(copied[0].new_best().unwrap().nexthop, Some(expected));
                    }
                }
            }
        }
    }

    #[tokio::test]
    async fn gobgp_compat_vpn_mp_reach_rejects_missing_rd_or_address() {
        for family in [Family::IPV4_VPN, Family::IPV6_VPN] {
            // Raw IP lengths (4/16/32) must not be accepted without the RD;
            // zero bytes or an RD alone are not a next-hop address either.
            // 40 bytes (one RD before global + link-local) is not the RFC 4659
            // Section 3.2.1.1 form, which puts an RD before each address.
            for nh_len in [0, 4, 8, 16, 32, 40] {
                let svc = make_grpc_service();
                let mut path = vpn_mp_reach_path(family, "2001:db8::1");
                let mut body = family.afi().to_be_bytes().to_vec();
                body.extend([family.safi(), nh_len]);
                body.extend(vec![0; nh_len as usize]);
                body.push(0);
                let mut attr = vec![0x80, 14, body.len() as u8];
                attr.extend(body);
                path.pattrs_binary = vec![attr];
                assert_eq!(
                    add_gobgp_path(&svc, path).await.unwrap_err().code(),
                    tonic::Code::InvalidArgument,
                    "family {family:?}, next-hop length {nh_len}",
                );
                assert!(svc.tables.collect_loc_rib_paths(family).is_empty());
            }
        }
    }

    #[tokio::test]
    async fn gobgp_compat_vpnv6_link_local_mp_reach_round_trips() {
        // RFC 4659 Section 3.2.1.1: RD + global, then RD + link-local.
        let global: Ipv6Addr = "2001:db8::1".parse().unwrap();
        let ll: Ipv6Addr = "fe80::1".parse().unwrap();
        let expected = bgp::Nexthop::V6LinkLocal(global, ll);
        let family = Family::IPV6_VPN;
        let svc = make_grpc_service();
        let mut path = vpn_mp_reach_path(family, "2001:db8::1");
        let mut body = family.afi().to_be_bytes().to_vec();
        body.extend([family.safi(), 48]);
        body.extend([0; 8]);
        body.extend(global.octets());
        body.extend([0; 8]);
        body.extend(ll.octets());
        body.push(0);
        let mut attr = vec![0x80, 14, body.len() as u8];
        attr.extend(body);
        path.pattrs.clear();
        path.pattrs_binary = vec![attr];
        add_gobgp_path(&svc, path).await.unwrap();
        let paths = svc.tables.collect_loc_rib_paths(family);
        assert_eq!(paths[0].new_best().unwrap().nexthop, Some(expected));

        // ListPath binary output uses the same form and can be added again.
        let mut stream = svc
            .list_path(tonic::Request::new(api::ListPathRequest {
                table_type: api::TableType::Global as i32,
                family: Some(convert::family_to_api(family)),
                enable_only_binary: true,
                ..Default::default()
            }))
            .await
            .unwrap()
            .into_inner();
        let listed = stream.next().await.unwrap().unwrap().destination.unwrap();
        let mp_reach = listed.paths[0]
            .pattrs_binary
            .iter()
            .find(|a| a[1] == bgp::Attribute::MP_REACH)
            .unwrap();
        assert_eq!(mp_reach[6], 48);
        let copy = make_grpc_service();
        add_gobgp_path(&copy, listed.paths[0].clone())
            .await
            .unwrap();
        let copied = copy.tables.collect_loc_rib_paths(family);
        assert_eq!(copied[0].new_best().unwrap().nexthop, Some(expected));
    }

    #[tokio::test]
    async fn gobgp_compat_binary_fields_take_precedence_over_structured_fields() {
        let svc = make_grpc_service();
        let mut path = gobgp_binary_path(Family::IPV4);
        let structured = ipv4_path("10.0.0.0", 24, "10.0.0.1");
        path.nlri = structured.nlri;
        path.pattrs = structured.pattrs;
        add_gobgp_path(&svc, path).await.unwrap();
        let paths = svc.tables.collect_loc_rib_paths(Family::IPV4);
        assert_eq!(paths[0].net.to_string(), "198.51.100.42/32");
        assert_eq!(
            paths[0]
                .new_best()
                .unwrap()
                .nexthop
                .unwrap()
                .addr()
                .to_string(),
            "192.0.2.1"
        );
    }

    #[tokio::test]
    async fn gobgp_compat_binary_extended_length_attributes_are_accepted() {
        let svc = make_grpc_service();
        let mut path = gobgp_binary_path(Family::IPV4);
        let communities = [0xfd, 0xe8, 0x03, 0x85].repeat(70);
        let mut attr = vec![0xd0, 8, 1, 24]; // extended length: 280 bytes
        attr.extend(&communities);
        *path.pattrs_binary.last_mut().unwrap() = attr;
        add_gobgp_path(&svc, path).await.unwrap();
        let paths = svc.tables.collect_loc_rib_paths(Family::IPV4);
        let attrs = &paths[0].new_best().unwrap().attr;
        assert_eq!(
            attrs
                .iter()
                .find(|a| a.code() == 8)
                .unwrap()
                .binary()
                .unwrap(),
            &communities
        );
    }

    #[tokio::test]
    async fn gobgp_compat_invalid_binary_attribute_flags_do_not_install_routes() {
        for (family, index, flags) in [
            (Family::IPV4, 0, 0xe0), // ORIGIN: Optional must be clear
            (Family::IPV4, 0, 0x00), // ORIGIN: Transitive must be set
            (Family::IPV6, 1, 0xc0), // MP_REACH: Transitive must be clear
            (Family::IPV6, 1, 0x00), // MP_REACH: Optional must be set
            (Family::IPV4, 2, 0x80), // COMMUNITY: Transitive must be set
            (Family::IPV4, 2, 0x40), // COMMUNITY: Optional must be set
            (Family::IPV4, 0, 0x60), // ORIGIN: Partial must be clear
            (Family::IPV6, 1, 0xa0), // MP_REACH: Partial must be clear
        ] {
            let svc = make_grpc_service();
            let mut path = gobgp_binary_path(family);
            path.pattrs_binary[index][0] = flags;
            assert_eq!(
                add_gobgp_path(&svc, path).await.unwrap_err().code(),
                tonic::Code::InvalidArgument,
                "family {family:?}, attribute {index}, flags {flags:#x}"
            );
            assert!(svc.tables.collect_loc_rib_paths(family).is_empty());
        }
    }

    #[tokio::test]
    async fn gobgp_compat_binary_unknown_attribute_flags() {
        for (flags, accepted) in [
            (0x40, false), // well-known
            (0x50, false), // well-known, Extended Length
            (0x80, true),  // optional non-transitive
            (0xa0, false), // optional non-transitive, Partial
            (0xc0, true),  // optional transitive
            (0xe0, true),  // optional transitive, Partial
        ] {
            let svc = make_grpc_service();
            let mut path = gobgp_binary_path(Family::IPV4);
            let attr = if flags & 0x10 != 0 {
                vec![flags, 99, 0, 1, 0]
            } else {
                vec![flags, 99, 1, 0]
            };
            path.pattrs_binary.push(attr);
            let result = add_gobgp_path(&svc, path).await;
            let paths = svc.tables.collect_loc_rib_paths(Family::IPV4);
            if accepted {
                result.unwrap();
                let unknown = paths[0]
                    .new_best()
                    .unwrap()
                    .attr
                    .iter()
                    .find(|a| a.code() == 99)
                    .unwrap();
                assert_eq!(unknown.flags(), flags, "flags {flags:#x}");
            } else {
                assert_eq!(
                    result.unwrap_err().code(),
                    tonic::Code::InvalidArgument,
                    "flags {flags:#x}"
                );
                assert!(paths.is_empty(), "flags {flags:#x}");
            }
        }
    }

    #[tokio::test]
    async fn gobgp_compat_binary_partial_community_is_accepted() {
        let svc = make_grpc_service();
        let mut path = gobgp_binary_path(Family::IPV4);
        path.pattrs_binary[2][0] = 0xe0; // Optional, Transitive, Partial
        add_gobgp_path(&svc, path).await.unwrap();
        let paths = svc.tables.collect_loc_rib_paths(Family::IPV4);
        let community = paths[0]
            .new_best()
            .unwrap()
            .attr
            .iter()
            .find(|a| a.code() == bgp::Attribute::COMMUNITY)
            .unwrap();
        assert_eq!(community.flags(), 0xe0);
    }

    #[tokio::test]
    async fn gobgp_compat_malformed_binary_requests_do_not_install_routes() {
        let valid = gobgp_binary_path(Family::IPV4);
        let mut bad_paths = vec![];
        for nlri in [vec![33, 1, 2, 3, 4, 5], vec![32, 1], vec![0, 0]] {
            bad_paths.push(api::Path {
                nlri_binary: nlri,
                ..valid.clone()
            });
        }
        for attr in [
            vec![0x40],
            vec![0x40, 1, 2, 0],
            vec![0x40, 1, 1, 3],
            vec![0xc0, 8, 3, 1, 2, 3],
            vec![0x40, 3, 1, 1],
            vec![0x80, 14, 1, 0],
        ] {
            bad_paths.push(api::Path {
                pattrs_binary: vec![attr],
                ..valid.clone()
            });
        }
        let mut duplicate = valid.clone();
        duplicate
            .pattrs_binary
            .push(duplicate.pattrs_binary[0].clone());
        bad_paths.push(duplicate);
        for path in bad_paths {
            let svc = make_grpc_service();
            assert_eq!(
                add_gobgp_path(&svc, path).await.unwrap_err().code(),
                tonic::Code::InvalidArgument
            );
            assert!(svc.tables.collect_loc_rib_paths(Family::IPV4).is_empty());
        }
    }

    #[tokio::test]
    async fn gobgp_compat_legacy_withdraw_and_uuid_delete_work_for_unicast_and_flowspec() {
        for family in [
            Family::IPV4,
            Family::IPV6,
            Family::IPV4_FLOWSPEC,
            Family::IPV6_FLOWSPEC,
        ] {
            let svc = make_grpc_service();
            let path = gobgp_binary_path(family);
            let old_uuid = add_gobgp_path(&svc, path.clone()).await.unwrap().uuid;
            let withdrawal = api::Path {
                is_withdraw: true,
                ..path.clone()
            };
            assert!(
                add_gobgp_path(&svc, withdrawal.clone())
                    .await
                    .unwrap()
                    .uuid
                    .is_empty()
            );
            assert!(svc.tables.collect_loc_rib_paths(family).is_empty());
            // Withdrawing an absent path is idempotent.
            assert!(
                add_gobgp_path(&svc, withdrawal)
                    .await
                    .unwrap()
                    .uuid
                    .is_empty()
            );
            let new_uuid = add_gobgp_path(&svc, path).await.unwrap().uuid;
            assert_eq!(
                delete_gobgp_path(&svc, old_uuid).await.unwrap_err().code(),
                tonic::Code::NotFound
            );
            assert_eq!(svc.tables.collect_loc_rib_paths(family).len(), 1);
            delete_gobgp_path(&svc, new_uuid).await.unwrap();
            assert!(svc.tables.collect_loc_rib_paths(family).is_empty());
        }
    }

    #[tokio::test]
    async fn gobgp_compat_legacy_withdraw_is_scoped_to_local_source_prefix_and_path_id() {
        let svc = make_grpc_service();
        let path = gobgp_binary_path(Family::IPV4);
        let nlri = packet::Nlri::decode_from_bytes(Family::IPV4, &path.nlri_binary).unwrap();
        let peer = Arc::new(table::Source::new(
            "192.0.2.2".parse().unwrap(),
            "192.0.2.1".parse().unwrap(),
            65002,
            65001,
            "192.0.2.2".parse().unwrap(),
            table::PeerRole::Ebgp,
        ));
        svc.tables.insert_route(
            peer.clone(),
            Family::IPV4,
            packet::PathNlri::new(nlri),
            Some(bgp::Nexthop::V4("192.0.2.2".parse().unwrap())),
            Arc::new(packet::PathAttributes::new(vec![
                packet::Attribute::empty_as_path(),
            ])),
            None,
            0,
        );
        add_gobgp_path(&svc, path.clone()).await.unwrap();
        let other_id_uuid = add_gobgp_path(
            &svc,
            api::Path {
                identifier: 7,
                ..path.clone()
            },
        )
        .await
        .unwrap()
        .uuid;
        let other_prefix_uuid = add_gobgp_path(&svc, ipv4_path("10.0.0.0", 24, "192.0.2.1"))
            .await
            .unwrap()
            .uuid;
        add_gobgp_path(
            &svc,
            api::Path {
                is_withdraw: true,
                ..path
            },
        )
        .await
        .unwrap();
        let paths = svc.tables.collect_loc_rib_paths(Family::IPV4);
        assert_eq!(paths.len(), 2);
        let target = paths
            .iter()
            .find(|p| p.net.to_string() == "198.51.100.42/32")
            .unwrap();
        assert_eq!(target.current_paths.len(), 2); // remote + local path ID 7
        assert!(
            target
                .current_paths
                .iter()
                .any(|p| Arc::ptr_eq(&p.source, &peer))
        );
        delete_gobgp_path(&svc, other_id_uuid).await.unwrap();
        delete_gobgp_path(&svc, other_prefix_uuid).await.unwrap();
        let remaining = svc.tables.collect_loc_rib_paths(Family::IPV4);
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].current_paths.len(), 1);
        assert!(Arc::ptr_eq(&remaining[0].current_paths[0].source, &peer));
    }

    #[tokio::test]
    async fn gobgp_compat_structured_legacy_withdraw_needs_only_nlri() {
        let svc = make_grpc_service();
        let mut path = ipv4_path("10.0.0.0", 24, "192.0.2.1");
        add_gobgp_path(&svc, path.clone()).await.unwrap();
        path.is_withdraw = true;
        path.pattrs.clear();
        add_gobgp_path(&svc, path).await.unwrap();
        assert!(svc.tables.collect_loc_rib_paths(Family::IPV4).is_empty());
    }

    async fn assert_list_path_backpressure(
        svc: &GrpcService,
        request: api::ListPathRequest,
        source: &Arc<table::Source>,
        destinations: usize,
    ) {
        let baseline = Arc::strong_count(source);
        let stream = svc
            .list_path(tonic::Request::new(request))
            .await
            .unwrap()
            .into_inner();
        // Each unconverted snapshot path holds one source reference. Count
        // those references to detect eager conversion without allocator tests.
        assert_eq!(Arc::strong_count(source), baseline + destinations);
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let remaining = Arc::strong_count(source) - baseline;
                if remaining <= destinations - 1024 {
                    // The queue holds 1024 responses, with at most one more
                    // converted response waiting for the consumer.
                    assert!(remaining >= destinations - 1025);
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        drop(stream);
        tokio::time::timeout(Duration::from_secs(2), async {
            while Arc::strong_count(source) != baseline {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
    }

    fn insert_list_path_test_routes(
        svc: &GrpcService,
        destinations: u32,
        paths_per_destination: u32,
    ) -> Arc<table::Source> {
        let source = Arc::new(table::Source::new(
            "10.0.0.2".parse().unwrap(),
            "10.0.0.1".parse().unwrap(),
            65002,
            65001,
            Ipv4Addr::new(10, 0, 0, 2),
            PeerRole::Ebgp,
        ));
        let attr = Arc::new(packet::PathAttributes::new(vec![
            packet::Attribute::new_with_value(packet::Attribute::ORIGIN, 0).unwrap(),
        ]));
        for i in 0..destinations {
            for path_id in 0..paths_per_destination {
                svc.tables.insert_route(
                    source.clone(),
                    Family::IPV4,
                    packet::PathNlri {
                        nlri: format!("{}/32", Ipv4Addr::from(0xc6120000 + i))
                            .parse()
                            .unwrap(),
                        path_id,
                    },
                    Some(bgp::Nexthop::V4("192.0.2.1".parse().unwrap())),
                    attr.clone(),
                    None,
                    0,
                );
            }
        }
        source
    }

    #[tokio::test]
    async fn list_path_conversion_obeys_backpressure_and_cancellation() {
        let svc = make_grpc_service();
        let source = insert_list_path_test_routes(&svc, 2048, 1);
        for table_type in [
            api::TableType::Global,
            api::TableType::Local,
            api::TableType::AdjIn,
        ] {
            for (only_binary, attribute_binary) in [(false, false), (false, true), (true, true)] {
                assert_list_path_backpressure(
                    &svc,
                    api::ListPathRequest {
                        table_type: table_type as i32,
                        name: if table_type == api::TableType::AdjIn {
                            source.remote_addr.to_string()
                        } else {
                            String::new()
                        },
                        enable_only_binary: only_binary,
                        enable_attribute_binary: attribute_binary,
                        ..Default::default()
                    },
                    &source,
                    2048,
                )
                .await;
            }
        }
    }

    #[tokio::test]
    async fn list_path_stream_preserves_whole_destination_batch_limits() {
        let svc = make_grpc_service();
        let source = insert_list_path_test_routes(&svc, 3, 2);
        for (batch_size, expected_paths) in [(0, 6), (1, 0), (2, 2), (3, 2), (4, 4), (7, 6)] {
            let mut stream = svc
                .list_path(tonic::Request::new(api::ListPathRequest {
                    table_type: api::TableType::AdjIn as i32,
                    name: source.remote_addr.to_string(),
                    batch_size,
                    ..Default::default()
                }))
                .await
                .unwrap()
                .into_inner();
            let mut paths = 0;
            while let Some(response) = stream.next().await {
                let destination = response.unwrap().destination.unwrap();
                assert_eq!(destination.paths.len(), 2);
                paths += destination.paths.len();
            }
            assert_eq!(paths, expected_paths);
        }
    }

    #[tokio::test]
    async fn list_path_adj_in_restores_structured_and_binary_nexthops() {
        let svc = make_grpc_service();
        let peer: IpAddr = "10.0.0.2".parse().unwrap();
        let source = Arc::new(table::Source::new(
            peer,
            "10.0.0.1".parse().unwrap(),
            65002,
            65001,
            Ipv4Addr::new(10, 0, 0, 2),
            PeerRole::Ebgp,
        ));
        let cases = [
            (Family::IPV4, "198.51.100.0/24", "192.0.2.1"),
            (Family::IPV6, "2001:db8:1::/48", "2001:db8::1"),
        ];
        for (family, prefix, nexthop) in cases {
            let net: packet::Nlri = prefix.parse().unwrap();
            let nh = if family == Family::IPV4 {
                bgp::Nexthop::V4(nexthop.parse().unwrap())
            } else {
                bgp::Nexthop::V6(nexthop.parse().unwrap())
            };
            assert!(!svc.tables.insert_route(
                source.clone(),
                family,
                packet::PathNlri {
                    nlri: net.clone(),
                    path_id: 0,
                },
                Some(nh),
                Arc::new(packet::PathAttributes::new(vec![
                    packet::Attribute::new_with_value(packet::Attribute::ORIGIN, 0).unwrap(),
                ])),
                None,
                0,
            ));

            let request = api::ListPathRequest {
                table_type: api::TableType::AdjIn as i32,
                name: peer.to_string(),
                family: Some(convert::family_to_api(family)),
                enable_nlri_binary: true,
                enable_attribute_binary: true,
                ..Default::default()
            };
            let mut stream = svc
                .list_path(tonic::Request::new(request.clone()))
                .await
                .unwrap()
                .into_inner();
            let destination = stream.next().await.unwrap().unwrap().destination.unwrap();
            assert!(stream.next().await.is_none());
            let path = &destination.paths[0];
            assert_eq!(path.nlri_binary, net.encode_to_bytes());
            assert!(path.nlri.is_some());
            if family == Family::IPV4 {
                assert!(path.pattrs.iter().any(|a| matches!(
                    &a.attr,
                    Some(api::attribute::Attr::NextHop(nh)) if nh.next_hop == nexthop
                )));
                let mut expected = vec![0x40, packet::Attribute::NEXTHOP, 4];
                expected.extend(nexthop.parse::<Ipv4Addr>().unwrap().octets());
                assert!(path.pattrs_binary.contains(&expected));
            } else {
                assert!(path.pattrs.iter().any(|a| matches!(
                    &a.attr,
                    Some(api::attribute::Attr::MpReach(mp))
                        if mp.next_hops == [nexthop] && mp.nlris.len() == 1
                )));
                assert!(path.pattrs_binary.iter().any(|bytes| {
                    bytes.starts_with(&[0x80, packet::Attribute::MP_REACH])
                        && bytes.get(3..7) == Some(&[0, 2, 1, 16][..])
                        && bytes.get(7..23)
                            == Some(&nexthop.parse::<Ipv6Addr>().unwrap().octets()[..])
                }));
            }

            let mut only_binary = request;
            only_binary.enable_nlri_binary = false;
            only_binary.enable_attribute_binary = false;
            only_binary.enable_only_binary = true;
            let mut stream = svc
                .list_path(tonic::Request::new(only_binary))
                .await
                .unwrap()
                .into_inner();
            let path = &stream
                .next()
                .await
                .unwrap()
                .unwrap()
                .destination
                .unwrap()
                .paths[0];
            assert!(path.nlri.is_none());
            assert!(path.pattrs.is_empty());
            assert_eq!(path.nlri_binary, net.encode_to_bytes());
            assert!(!path.pattrs_binary.is_empty());
        }
    }

    #[tokio::test]
    async fn add_path_inserts_route() {
        let svc = make_grpc_service();
        let req = tonic::Request::new(api::AddPathRequest {
            path: Some(ipv4_path("10.1.0.0", 24, "10.0.0.1")),
            ..Default::default()
        });
        svc.add_path(req).await.unwrap();
        let t = svc.tables.shards[0].lock().unwrap();
        assert_eq!(t.rtable.collect_loc_rib_paths(&Family::IPV4).len(), 1);
    }

    #[tokio::test]
    async fn delete_path_removes_route() {
        let svc = make_grpc_service();

        let add_req = tonic::Request::new(api::AddPathRequest {
            path: Some(ipv4_path("10.2.0.0", 24, "10.0.0.1")),
            ..Default::default()
        });
        let uuid = svc.add_path(add_req).await.unwrap().into_inner().uuid;
        {
            let t = svc.tables.shards[0].lock().unwrap();
            assert_eq!(t.rtable.collect_loc_rib_paths(&Family::IPV4).len(), 1);
        }

        let del_req = tonic::Request::new(api::DeletePathRequest {
            uuid,
            ..Default::default()
        });
        svc.delete_path(del_req).await.unwrap();
        let t = svc.tables.shards[0].lock().unwrap();
        assert!(t.rtable.collect_loc_rib_paths(&Family::IPV4).is_empty());
    }

    fn loc_rib_len(svc: &GrpcService, family: Family) -> usize {
        svc.tables
            .shards
            .iter()
            .map(|t| {
                t.lock()
                    .unwrap()
                    .rtable
                    .collect_loc_rib_paths(&family)
                    .len()
            })
            .sum()
    }

    fn add_path_stream_req(paths: Vec<api::Path>) -> api::AddPathStreamRequest {
        api::AddPathStreamRequest {
            table_type: api::TableType::Global as i32,
            paths,
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn add_path_stream_honors_withdraw() {
        let svc = make_grpc_service();
        let path = ipv4_path("10.1.0.0", 24, "10.0.0.1");
        svc.add_path_stream_request(add_path_stream_req(vec![path.clone()]))
            .await
            .unwrap();
        assert_eq!(loc_rib_len(&svc, Family::IPV4), 1);

        let withdraw = api::Path {
            is_withdraw: true,
            ..path
        };
        svc.add_path_stream_request(add_path_stream_req(vec![withdraw]))
            .await
            .unwrap();
        assert_eq!(loc_rib_len(&svc, Family::IPV4), 0);
    }

    #[tokio::test]
    async fn add_path_stream_withdraw_invalidates_uuid() {
        let svc = make_grpc_service();
        let path = ipv4_path("10.1.0.0", 24, "10.0.0.1");
        let uuid = svc
            .add_path(tonic::Request::new(api::AddPathRequest {
                path: Some(path.clone()),
                ..Default::default()
            }))
            .await
            .unwrap()
            .into_inner()
            .uuid;
        let withdraw = api::Path {
            is_withdraw: true,
            ..path
        };
        svc.add_path_stream_request(add_path_stream_req(vec![withdraw]))
            .await
            .unwrap();
        let err = delete_gobgp_path(&svc, uuid).await.unwrap_err();
        assert_eq!(err.code(), tonic::Code::NotFound);
    }

    #[tokio::test]
    async fn add_path_stream_vrf() {
        let svc = make_grpc_service();
        svc.add_vrf(tonic::Request::new(make_vrf_req(
            "vrf1", 65000, 100, 65000, 100,
        )))
        .await
        .unwrap();
        let req = api::AddPathStreamRequest {
            table_type: api::TableType::Vrf as i32,
            vrf_id: "vrf1".to_string(),
            paths: vec![ipv4_path("10.1.0.0", 24, "10.0.0.1")],
        };
        svc.add_path_stream_request(req.clone()).await.unwrap();
        assert_eq!(loc_rib_len(&svc, Family::IPV4_VPN), 1);
        assert_eq!(loc_rib_len(&svc, Family::IPV4), 0);

        let err = svc
            .add_path_stream_request(api::AddPathStreamRequest {
                vrf_id: "nonexistent".to_string(),
                ..req
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::NotFound);
    }

    #[tokio::test]
    async fn add_path_stream_rejects_request_with_invalid_path() {
        let svc = make_grpc_service();
        let req = add_path_stream_req(vec![
            ipv4_path("10.1.0.0", 24, "10.0.0.1"),
            ipv4_path("not-a-prefix", 24, "10.0.0.1"),
        ]);
        let err = svc.add_path_stream_request(req).await.unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        assert_eq!(loc_rib_len(&svc, Family::IPV4), 0);
    }

    #[tokio::test]
    async fn add_path_stream_rejects_unsupported_table_type() {
        let svc = make_grpc_service();
        for table_type in [
            api::TableType::Unspecified,
            api::TableType::AdjIn,
            api::TableType::AdjOut,
        ] {
            let req = api::AddPathStreamRequest {
                table_type: table_type as i32,
                ..add_path_stream_req(vec![ipv4_path("10.1.0.0", 24, "10.0.0.1")])
            };
            let err = svc.add_path_stream_request(req).await.unwrap_err();
            assert_eq!(err.code(), tonic::Code::InvalidArgument);
        }
        assert_eq!(loc_rib_len(&svc, Family::IPV4), 0);
    }

    #[tokio::test]
    async fn add_path_rejects_unsupported_table_type() {
        let svc = make_grpc_service();
        for table_type in [api::TableType::AdjIn, api::TableType::AdjOut] {
            let err = svc
                .add_path(tonic::Request::new(api::AddPathRequest {
                    table_type: table_type as i32,
                    path: Some(ipv4_path("10.1.0.0", 24, "10.0.0.1")),
                    ..Default::default()
                }))
                .await
                .unwrap_err();
            assert_eq!(err.code(), tonic::Code::InvalidArgument);
        }
        let err = svc
            .add_path(tonic::Request::new(api::AddPathRequest {
                table_type: 100,
                path: Some(ipv4_path("10.1.0.0", 24, "10.0.0.1")),
                ..Default::default()
            }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        assert_eq!(loc_rib_len(&svc, Family::IPV4), 0);
    }

    #[tokio::test]
    async fn add_path_returns_valid_uuid() {
        let svc = make_grpc_service();
        let req = tonic::Request::new(api::AddPathRequest {
            path: Some(ipv4_path("10.3.0.0", 24, "10.0.0.1")),
            ..Default::default()
        });
        let uuid = svc.add_path(req).await.unwrap().into_inner().uuid;
        assert_eq!(uuid.len(), 16);
        assert!(uuid::Uuid::from_slice(&uuid).is_ok());
    }

    #[tokio::test]
    async fn add_path_returns_unique_uuids() {
        let svc = make_grpc_service();
        let req1 = tonic::Request::new(api::AddPathRequest {
            path: Some(ipv4_path("10.4.0.0", 24, "10.0.0.1")),
            ..Default::default()
        });
        let req2 = tonic::Request::new(api::AddPathRequest {
            path: Some(ipv4_path("10.5.0.0", 24, "10.0.0.1")),
            ..Default::default()
        });
        let uuid1 = svc.add_path(req1).await.unwrap().into_inner().uuid;
        let uuid2 = svc.add_path(req2).await.unwrap().into_inner().uuid;
        assert_ne!(uuid1, uuid2);
    }

    #[tokio::test]
    async fn delete_path_without_selectors_is_idempotent() {
        let svc = make_grpc_service();
        let req = tonic::Request::new(api::DeletePathRequest {
            uuid: vec![],
            ..Default::default()
        });
        svc.delete_path(req).await.unwrap();
        assert!(svc.tables.collect_loc_rib_paths(Family::IPV4).is_empty());
    }

    #[tokio::test]
    async fn delete_path_by_nlri_is_idempotent_and_invalidates_uuids() {
        for family in [
            Family::IPV4,
            Family::IPV6,
            Family::IPV4_FLOWSPEC,
            Family::IPV6_FLOWSPEC,
        ] {
            let svc = make_grpc_service();
            let path = gobgp_binary_path(family);
            let first = add_gobgp_path(&svc, path.clone()).await.unwrap().uuid;
            let second = add_gobgp_path(&svc, path.clone()).await.unwrap().uuid;
            let request = api::DeletePathRequest {
                path: Some(path.clone()),
                ..Default::default()
            };
            svc.delete_path(tonic::Request::new(request.clone()))
                .await
                .unwrap();
            assert!(svc.tables.collect_loc_rib_paths(family).is_empty());
            svc.delete_path(tonic::Request::new(request)).await.unwrap();
            let current = add_gobgp_path(&svc, path).await.unwrap().uuid;
            for stale in [first, second] {
                assert_eq!(
                    delete_gobgp_path(&svc, stale).await.unwrap_err().code(),
                    tonic::Code::NotFound
                );
            }
            assert_eq!(svc.tables.collect_loc_rib_paths(family).len(), 1);
            delete_gobgp_path(&svc, current).await.unwrap();
        }
    }

    #[tokio::test]
    async fn delete_path_by_structured_nlri_needs_no_attributes() {
        let svc = make_grpc_service();
        let mut path = ipv4_path("10.2.0.0", 24, "10.0.0.1");
        add_gobgp_path(&svc, path.clone()).await.unwrap();
        path.pattrs.clear();
        svc.delete_path(tonic::Request::new(api::DeletePathRequest {
            path: Some(path),
            ..Default::default()
        }))
        .await
        .unwrap();
        assert!(svc.tables.collect_loc_rib_paths(Family::IPV4).is_empty());
    }

    #[tokio::test]
    async fn delete_path_by_nlri_preserves_other_identifiers_and_prefixes() {
        let svc = make_grpc_service();
        let path = ipv4_path_with_id("10.2.0.0", 24, "10.0.0.1", 1);
        let removed = add_gobgp_path(&svc, path.clone()).await.unwrap().uuid;
        let other_id = add_gobgp_path(&svc, ipv4_path_with_id("10.2.0.0", 24, "10.0.0.2", 2))
            .await
            .unwrap()
            .uuid;
        let other_prefix = add_gobgp_path(&svc, ipv4_path("10.3.0.0", 24, "10.0.0.3"))
            .await
            .unwrap()
            .uuid;
        svc.delete_path(tonic::Request::new(api::DeletePathRequest {
            path: Some(path),
            ..Default::default()
        }))
        .await
        .unwrap();
        let paths = svc.tables.collect_loc_rib_paths(Family::IPV4);
        assert_eq!(paths.len(), 2);
        assert!(paths.iter().all(|p| p.current_paths.len() == 1));
        assert_eq!(
            delete_gobgp_path(&svc, removed).await.unwrap_err().code(),
            tonic::Code::NotFound
        );
        delete_gobgp_path(&svc, other_id).await.unwrap();
        delete_gobgp_path(&svc, other_prefix).await.unwrap();
    }

    #[tokio::test]
    async fn delete_path_by_nlri_preserves_peer_routes() {
        let svc = make_grpc_service();
        let path = ipv4_path("10.2.0.0", 24, "10.0.0.1");
        add_gobgp_path(&svc, path.clone()).await.unwrap();
        let family = Family::IPV4;
        let installed = svc.tables.collect_loc_rib_paths(family);
        let local = installed[0].new_best().unwrap();
        let peer = Arc::new(table::Source::new(
            "192.0.2.1".parse().unwrap(),
            "192.0.2.2".parse().unwrap(),
            65002,
            65001,
            Ipv4Addr::new(192, 0, 2, 1),
            PeerRole::Ebgp,
        ));
        svc.tables.insert_route(
            peer.clone(),
            family,
            packet::PathNlri {
                path_id: 0,
                nlri: installed[0].net.clone(),
            },
            local.nexthop,
            local.attr.clone(),
            None,
            0,
        );
        svc.delete_path(tonic::Request::new(api::DeletePathRequest {
            path: Some(path),
            ..Default::default()
        }))
        .await
        .unwrap();
        let paths = svc.tables.collect_loc_rib_paths(family);
        assert_eq!(paths.len(), 1);
        assert_eq!(paths[0].current_paths.len(), 1);
        assert!(Arc::ptr_eq(&paths[0].current_paths[0].source, &peer));
    }

    #[tokio::test]
    async fn delete_path_by_nlri_preserves_other_vrfs() {
        for family in [Family::IPV4, Family::IPV6] {
            let svc = make_grpc_service();
            for (name, rd) in [("blue", 1), ("red", 2)] {
                svc.add_vrf(tonic::Request::new(make_vrf_req(
                    name, 65000, rd, 65000, rd,
                )))
                .await
                .unwrap();
            }
            let path = gobgp_binary_path(family);
            let global = add_gobgp_path(&svc, path.clone()).await.unwrap().uuid;
            let mut handles = vec![];
            for name in ["blue", "red"] {
                handles.push(
                    svc.add_path(tonic::Request::new(api::AddPathRequest {
                        table_type: api::TableType::Vrf as i32,
                        vrf_id: name.into(),
                        path: Some(path.clone()),
                    }))
                    .await
                    .unwrap()
                    .into_inner()
                    .uuid,
                );
            }
            svc.delete_path(tonic::Request::new(api::DeletePathRequest {
                table_type: api::TableType::Vrf as i32,
                vrf_id: "blue".into(),
                path: Some(path),
                ..Default::default()
            }))
            .await
            .unwrap();
            let vpn = if family == Family::IPV4 {
                Family::IPV4_VPN
            } else {
                Family::IPV6_VPN
            };
            assert_eq!(svc.tables.collect_loc_rib_paths(vpn).len(), 1);
            assert_eq!(svc.tables.collect_loc_rib_paths(family).len(), 1);
            assert_eq!(
                delete_gobgp_path(&svc, handles.remove(0))
                    .await
                    .unwrap_err()
                    .code(),
                tonic::Code::NotFound
            );
            delete_gobgp_path(&svc, handles.remove(0)).await.unwrap();
            delete_gobgp_path(&svc, global).await.unwrap();
        }
    }

    #[tokio::test]
    async fn delete_path_rejects_invalid_selectors_without_removing_routes() {
        let svc = make_grpc_service();
        let path = gobgp_binary_path(Family::IPV4);
        let uuid = add_gobgp_path(&svc, path.clone()).await.unwrap().uuid;
        let mut bad_path = path.clone();
        bad_path.nlri_binary = vec![32, 1];
        let mut requests = vec![api::DeletePathRequest {
            path: Some(bad_path),
            ..Default::default()
        }];
        for table_type in [
            api::TableType::Local as i32,
            api::TableType::AdjIn as i32,
            api::TableType::AdjOut as i32,
            99,
        ] {
            requests.push(api::DeletePathRequest {
                table_type,
                path: Some(path.clone()),
                ..Default::default()
            });
        }
        requests.push(api::DeletePathRequest {
            table_type: api::TableType::Vrf as i32,
            path: Some(path.clone()),
            ..Default::default()
        });
        for req in requests {
            assert_eq!(
                svc.delete_path(tonic::Request::new(req))
                    .await
                    .unwrap_err()
                    .code(),
                tonic::Code::InvalidArgument
            );
        }
        assert_eq!(
            svc.delete_path(tonic::Request::new(api::DeletePathRequest {
                table_type: api::TableType::Vrf as i32,
                vrf_id: "missing".into(),
                path: Some(path),
                ..Default::default()
            }))
            .await
            .unwrap_err()
            .code(),
            tonic::Code::NotFound
        );
        assert_eq!(svc.tables.collect_loc_rib_paths(Family::IPV4).len(), 1);
        delete_gobgp_path(&svc, uuid).await.unwrap();
    }

    #[tokio::test]
    async fn delete_path_uuid_takes_precedence_over_path() {
        let svc = make_grpc_service();
        let uuid = add_gobgp_path(&svc, ipv4_path("10.2.0.0", 24, "10.0.0.1"))
            .await
            .unwrap()
            .uuid;
        svc.delete_path(tonic::Request::new(api::DeletePathRequest {
            uuid,
            path: Some(api::Path::default()),
            ..Default::default()
        }))
        .await
        .unwrap();
        assert!(svc.tables.collect_loc_rib_paths(Family::IPV4).is_empty());
        assert_eq!(
            delete_gobgp_path(&svc, vec![1, 2])
                .await
                .unwrap_err()
                .code(),
            tonic::Code::InvalidArgument
        );
    }

    #[tokio::test]
    async fn delete_path_with_unknown_uuid_returns_not_found() {
        let svc = make_grpc_service();
        let unknown_uuid = uuid::Uuid::new_v4().as_bytes().to_vec();
        let req = tonic::Request::new(api::DeletePathRequest {
            uuid: unknown_uuid,
            ..Default::default()
        });
        let err = svc.delete_path(req).await.unwrap_err();
        assert_eq!(err.code(), tonic::Code::NotFound);
    }

    #[tokio::test]
    async fn delete_path_all_respects_family_and_preserves_nonlocal_routes() {
        let svc = make_grpc_service();
        let path = ipv4_path("10.2.0.0", 24, "10.0.0.1");
        let mut handles = vec![add_gobgp_path(&svc, path.clone()).await.unwrap().uuid];
        handles.push(
            add_gobgp_path(
                &svc,
                api::Path {
                    identifier: 2,
                    ..path
                },
            )
            .await
            .unwrap()
            .uuid,
        );
        let ipv6 = add_gobgp_path(&svc, gobgp_binary_path(Family::IPV6))
            .await
            .unwrap()
            .uuid;
        let installed = svc.tables.collect_loc_rib_paths(Family::IPV4);
        let local = installed[0].new_best().unwrap();
        let peer = Arc::new(table::Source::new(
            "192.0.2.1".parse().unwrap(),
            "192.0.2.2".parse().unwrap(),
            65002,
            65001,
            Ipv4Addr::new(192, 0, 2, 1),
            PeerRole::Ebgp,
        ));
        for source in [peer, table::Source::kernel()] {
            svc.tables.insert_route(
                source,
                Family::IPV4,
                packet::PathNlri {
                    path_id: 0,
                    nlri: installed[0].net.clone(),
                },
                local.nexthop,
                local.attr.clone(),
                None,
                0,
            );
        }
        // This policy-filtered local path has no UUID and is absent from Loc-RIB.
        svc.tables.shards[0].lock().unwrap().rtable.insert(
            table::Source::local(),
            Family::IPV4,
            packet::Nlri::from_str("10.3.0.0/24").unwrap(),
            7,
            local.nexthop,
            local.attr.clone(),
            None,
            true,
            false,
            None,
            0,
        );
        let request = api::DeletePathRequest {
            family: Some(convert::family_to_api(Family::IPV4)),
            ..Default::default()
        };
        svc.delete_path(tonic::Request::new(request.clone()))
            .await
            .unwrap();
        assert!(
            svc.tables.shards[0]
                .lock()
                .unwrap()
                .rtable
                .iter_reach(Family::IPV4)
                .all(|r| !r.source.is_local())
        );
        assert_eq!(
            svc.tables.collect_loc_rib_paths(Family::IPV4)[0]
                .current_paths
                .len(),
            2
        );
        assert_eq!(svc.tables.collect_loc_rib_paths(Family::IPV6).len(), 1);
        for uuid in handles {
            assert_eq!(
                delete_gobgp_path(&svc, uuid).await.unwrap_err().code(),
                tonic::Code::NotFound
            );
        }
        svc.delete_path(tonic::Request::new(request)).await.unwrap();
        svc.delete_path(tonic::Request::new(api::DeletePathRequest::default()))
            .await
            .unwrap();
        assert!(svc.tables.collect_loc_rib_paths(Family::IPV6).is_empty());
        assert_eq!(
            delete_gobgp_path(&svc, ipv6).await.unwrap_err().code(),
            tonic::Code::NotFound
        );
        assert_eq!(
            svc.tables.collect_loc_rib_paths(Family::IPV4)[0]
                .current_paths
                .len(),
            2
        );
    }

    #[tokio::test]
    async fn delete_path_all_vrf_respects_family_and_label_scope() {
        let svc = make_grpc_service();
        // Even with the same RD, each VRF's distinct export label scopes deletion.
        for name in ["blue", "red"] {
            svc.add_vrf(tonic::Request::new(make_vrf_req(name, 65000, 1, 65000, 1)))
                .await
                .unwrap();
            for family in [Family::IPV4, Family::IPV6] {
                svc.add_path(tonic::Request::new(api::AddPathRequest {
                    table_type: api::TableType::Vrf as i32,
                    vrf_id: name.into(),
                    path: Some(gobgp_binary_path(family)),
                }))
                .await
                .unwrap();
            }
        }
        let global = add_gobgp_path(&svc, gobgp_binary_path(Family::IPV4))
            .await
            .unwrap()
            .uuid;
        let request = api::DeletePathRequest {
            table_type: api::TableType::Vrf as i32,
            vrf_id: "blue".into(),
            family: Some(convert::family_to_api(Family::IPV4)),
            ..Default::default()
        };
        svc.delete_path(tonic::Request::new(request.clone()))
            .await
            .unwrap();
        assert_eq!(svc.tables.collect_loc_rib_paths(Family::IPV4_VPN).len(), 1);
        assert_eq!(svc.tables.collect_loc_rib_paths(Family::IPV6_VPN).len(), 2);
        let mut invalid = request.clone();
        invalid.family = Some(convert::family_to_api(Family::IPV4_FLOWSPEC));
        assert_eq!(
            svc.delete_path(tonic::Request::new(invalid))
                .await
                .unwrap_err()
                .code(),
            tonic::Code::InvalidArgument
        );
        svc.delete_path(tonic::Request::new(api::DeletePathRequest {
            family: None,
            ..request
        }))
        .await
        .unwrap();
        assert_eq!(svc.tables.collect_loc_rib_paths(Family::IPV4_VPN).len(), 1);
        assert_eq!(svc.tables.collect_loc_rib_paths(Family::IPV6_VPN).len(), 1);
        assert_eq!(svc.tables.collect_loc_rib_paths(Family::IPV4).len(), 1);
        delete_gobgp_path(&svc, global).await.unwrap();
    }

    fn ipv4_path_with_id(prefix: &str, prefix_len: u32, nexthop: &str, path_id: u32) -> api::Path {
        api::Path {
            identifier: path_id,
            ..ipv4_path(prefix, prefix_len, nexthop)
        }
    }

    #[tokio::test]
    async fn add_path_with_path_id_inserts_route() {
        let svc = make_grpc_service();
        let req = tonic::Request::new(api::AddPathRequest {
            path: Some(ipv4_path_with_id("10.6.0.0", 24, "10.0.0.1", 1)),
            ..Default::default()
        });
        svc.add_path(req).await.unwrap();
        let t = svc.tables.shards[0].lock().unwrap();
        assert_eq!(t.rtable.collect_loc_rib_paths(&Family::IPV4).len(), 1);
    }

    #[tokio::test]
    async fn add_path_with_different_path_ids_coexist() {
        let svc = make_grpc_service();
        let prefix = "10.7.0.0";

        let req1 = tonic::Request::new(api::AddPathRequest {
            path: Some(ipv4_path_with_id(prefix, 24, "10.0.0.1", 1)),
            ..Default::default()
        });
        let req2 = tonic::Request::new(api::AddPathRequest {
            path: Some(ipv4_path_with_id(prefix, 24, "10.0.0.2", 2)),
            ..Default::default()
        });
        let uuid1 = svc.add_path(req1).await.unwrap().into_inner().uuid;
        let uuid2 = svc.add_path(req2).await.unwrap().into_inner().uuid;

        {
            let t = svc.tables.shards[0].lock().unwrap();
            let entries = t.rtable.collect_loc_rib_paths(&Family::IPV4);
            assert_eq!(entries.len(), 1);
            assert_eq!(
                entries[0].current_paths.len(),
                2,
                "both path_id=1 and path_id=2 should coexist"
            );
        }

        svc.delete_path(tonic::Request::new(api::DeletePathRequest {
            uuid: uuid1,
            ..Default::default()
        }))
        .await
        .unwrap();
        {
            let t = svc.tables.shards[0].lock().unwrap();
            let entries = t.rtable.collect_loc_rib_paths(&Family::IPV4);
            assert_eq!(
                entries[0].current_paths.len(),
                1,
                "one path should remain after first delete"
            );
        }

        svc.delete_path(tonic::Request::new(api::DeletePathRequest {
            uuid: uuid2,
            ..Default::default()
        }))
        .await
        .unwrap();
        let t = svc.tables.shards[0].lock().unwrap();
        assert!(t.rtable.collect_loc_rib_paths(&Family::IPV4).is_empty());
    }

    // ---- apply_disconnect: export_map lifetime ----

    fn make_disconnect_info(negotiated_gr: Option<NegotiatedGr>) -> DisconnectInfo {
        let mut em = ExportMap::default();
        em.mark_sent(Family::IPV4, 1, 0);
        DisconnectInfo {
            role: crate::fsm::Role::Active,
            remote_addr: "10.0.0.1".parse().unwrap(),
            export_map: em,
            negotiated_gr,
            negotiated_llgr: None,
            established: true,
            prefix_counters: FnvHashMap::default(),
            dropped_families: vec![],
            superseded: false,
            retired: false,
            conn_arbiter: Arc::clone(&make_context().lock().unwrap().conn_arbiter),
            sources: vec![],
            stale_routes_time: DEFAULT_STALE_ROUTES_TIME,
        }
    }

    #[tokio::test]
    async fn gr_disconnect_runs_without_panic() {
        let tables = make_tables();
        let context = make_context();
        let remote_addr: IpAddr = "10.0.0.1".parse().unwrap();
        let info = make_disconnect_info(Some(NegotiatedGr {
            families: vec![Family::IPV4],
            restart_time: std::time::Duration::from_secs(90),
            notification_enabled: false,
        }));
        apply_disconnect(&context, remote_addr, &tables, info).await;
    }

    #[tokio::test]
    async fn non_gr_disconnect_runs_without_panic() {
        let tables = make_tables();
        let context = make_context();
        let remote_addr: IpAddr = "10.0.0.1".parse().unwrap();
        let info = make_disconnect_info(None);
        apply_disconnect(&context, remote_addr, &tables, info).await;
    }

    // --- build_local_cap tests ---

    fn cap_code(c: &packet::Capability) -> u8 {
        c.into()
    }

    fn has_cap(caps: &[packet::Capability], code: u8) -> bool {
        caps.iter().any(|c| cap_code(c) == code)
    }

    const CAP_FOUR_OCTET_ASN: u8 = 65;
    const CAP_ADDPATH: u8 = 69;
    const CAP_EXTENDED_NEXTHOP: u8 = 5;
    const CAP_GRACEFUL_RESTART: u8 = 64;
    const CAP_ROUTE_REFRESH: u8 = 2;

    #[test]
    fn build_local_cap_always_advertises_route_refresh() {
        for remote_addr in ["10.0.0.1", "2001:db8::1"] {
            let caps = PeerParams::build_local_cap(
                remote_addr.parse().unwrap(),
                65001,
                &FnvHashMap::default(),
                None,
                None,
            );
            assert!(has_cap(&caps, CAP_ROUTE_REFRESH), "{remote_addr}");
            assert_eq!(
                caps.iter()
                    .filter(|c| cap_code(c) == CAP_ROUTE_REFRESH)
                    .count(),
                1
            );
        }
    }

    #[test]
    fn build_local_cap_ipv4_peer_no_families_defaults_to_ipv4() {
        let remote_addr: IpAddr = "10.0.0.1".parse().unwrap();
        let caps =
            PeerParams::build_local_cap(remote_addr, 65001, &FnvHashMap::default(), None, None);
        assert!(caps.iter().any(|c| matches!(
            c,
            packet::Capability::MultiProtocol(f) if *f == Family::IPV4
        )));
        assert!(has_cap(&caps, CAP_FOUR_OCTET_ASN));
        assert!(!has_cap(&caps, CAP_ADDPATH));
        assert!(has_cap(&caps, CAP_EXTENDED_NEXTHOP));
    }

    #[test]
    fn build_local_cap_ipv6_peer_no_families_defaults_to_ipv6() {
        let remote_addr: IpAddr = "2001:db8::1".parse().unwrap();
        let caps =
            PeerParams::build_local_cap(remote_addr, 65001, &FnvHashMap::default(), None, None);
        assert!(caps.iter().any(|c| matches!(
            c,
            packet::Capability::MultiProtocol(f) if *f == Family::IPV6
        )));
        assert!(!has_cap(&caps, CAP_EXTENDED_NEXTHOP));
    }

    #[test]
    fn build_local_cap_ipv6_peer_with_ipv4_family_includes_extended_nexthop() {
        let remote_addr: IpAddr = "2001:db8::1".parse().unwrap();
        let mut families = FnvHashMap::default();
        families.insert(Family::IPV4, 0u8);
        let caps = PeerParams::build_local_cap(remote_addr, 65001, &families, None, None);
        assert!(has_cap(&caps, CAP_EXTENDED_NEXTHOP));
        assert!(caps.iter().any(|c| matches!(
            c,
            packet::Capability::ExtendedNexthop(fams)
                if fams.iter().any(|(f, nh)| *f == Family::IPV4 && *nh == Family::AFI_IP6)
        )));
    }

    #[test]
    fn build_local_cap_ipv6_peer_ipv6_only_family_no_extended_nexthop() {
        let remote_addr: IpAddr = "2001:db8::1".parse().unwrap();
        let mut families = FnvHashMap::default();
        families.insert(Family::IPV6, 0u8);
        let caps = PeerParams::build_local_cap(remote_addr, 65001, &families, None, None);
        assert!(!has_cap(&caps, CAP_EXTENDED_NEXTHOP));
    }

    #[test]
    fn build_local_cap_ipv4_peer_with_ipv4_family_includes_extended_nexthop() {
        let remote_addr: IpAddr = "10.0.0.1".parse().unwrap();
        let mut families = FnvHashMap::default();
        families.insert(Family::IPV4, 0u8);
        let caps = PeerParams::build_local_cap(remote_addr, 65001, &families, None, None);
        assert!(caps.iter().any(|c| matches!(
            c,
            packet::Capability::ExtendedNexthop(fams)
                if fams == &vec![(Family::IPV4, Family::AFI_IP6)]
        )));
    }

    #[test]
    fn build_local_cap_extended_nexthop_only_rfc8950_families() {
        let supported = [
            Family::IPV4,
            Family::IPV4_MC,
            Family::IPV4_MPLS,
            Family::IPV4_VPN,
        ];
        let excluded = [
            Family::IPV6,
            Family::IPV4_SRPOLICY,
            Family::RTC,
            Family::IPV4_FLOWSPEC,
            Family::IPV4_MUP,
        ];
        let families = supported
            .into_iter()
            .chain(excluded)
            .map(|f| (f, 0))
            .collect();
        for remote_addr in ["10.0.0.1", "2001:db8::1"] {
            let caps = PeerParams::build_local_cap(
                remote_addr.parse().unwrap(),
                65001,
                &families,
                None,
                None,
            );
            let tuples = caps
                .iter()
                .find_map(|cap| match cap {
                    packet::Capability::ExtendedNexthop(tuples) => Some(tuples),
                    _ => None,
                })
                .unwrap();
            assert_eq!(tuples.len(), supported.len());
            for f in supported {
                assert!(tuples.contains(&(f, Family::AFI_IP6)));
            }
        }
    }

    #[test]
    fn build_local_cap_addpath_only_for_nonzero_modes() {
        let remote_addr: IpAddr = "10.0.0.1".parse().unwrap();
        let mut families = FnvHashMap::default();
        families.insert(Family::IPV4, 3u8); // mode > 0: include in AddPath
        families.insert(Family::IPV6, 0u8); // mode == 0: exclude from AddPath
        let caps = PeerParams::build_local_cap(remote_addr, 65001, &families, None, None);
        assert!(has_cap(&caps, CAP_ADDPATH));
        let addpath_families: Vec<Family> = caps
            .iter()
            .find_map(|c| {
                if let packet::Capability::AddPath(fams) = c {
                    Some(fams.iter().map(|(f, _)| *f).collect())
                } else {
                    None
                }
            })
            .unwrap_or_default();
        assert!(addpath_families.contains(&Family::IPV4));
        assert!(!addpath_families.contains(&Family::IPV6));
    }

    #[test]
    fn build_local_cap_no_addpath_when_all_modes_zero() {
        let remote_addr: IpAddr = "10.0.0.1".parse().unwrap();
        let mut families = FnvHashMap::default();
        families.insert(Family::IPV4, 0u8);
        families.insert(Family::IPV6, 0u8);
        let caps = PeerParams::build_local_cap(remote_addr, 65001, &families, None, None);
        assert!(!has_cap(&caps, CAP_ADDPATH));
    }

    #[test]
    fn build_local_cap_gr_notification_enabled_sets_n_bit() {
        let remote_addr: IpAddr = "10.0.0.1".parse().unwrap();
        let gr = GrPeerConfig {
            restart_time: 120,
            notification_enabled: true,
            families: vec![Family::IPV4],
            stale_routes_time: DEFAULT_STALE_ROUTES_TIME,
            deferral_time: 0,
        };
        let caps = PeerParams::build_local_cap(
            remote_addr,
            65001,
            &FnvHashMap::default(),
            Some(&gr),
            None,
        );
        let gr_cap = caps.iter().find_map(|c| {
            if let packet::Capability::GracefulRestart { flags, .. } = c {
                Some(*flags)
            } else {
                None
            }
        });
        assert!(has_cap(&caps, CAP_GRACEFUL_RESTART));
        assert_eq!(gr_cap.unwrap() & 0x4, 0x4, "N-bit must be set");
    }

    #[test]
    fn build_local_cap_gr_notification_disabled_clears_n_bit() {
        let remote_addr: IpAddr = "10.0.0.1".parse().unwrap();
        let gr = GrPeerConfig {
            restart_time: 120,
            notification_enabled: false,
            families: vec![Family::IPV4],
            stale_routes_time: DEFAULT_STALE_ROUTES_TIME,
            deferral_time: 0,
        };
        let caps = PeerParams::build_local_cap(
            remote_addr,
            65001,
            &FnvHashMap::default(),
            Some(&gr),
            None,
        );
        let gr_cap = caps.iter().find_map(|c| {
            if let packet::Capability::GracefulRestart { flags, .. } = c {
                Some(*flags)
            } else {
                None
            }
        });
        assert_eq!(gr_cap.unwrap() & 0x4, 0, "N-bit must not be set");
    }

    fn make_peer_params(toml: &str) -> PeerParams {
        let neighbor: rustybgp_config::generate::Neighbor =
            toml::from_str(toml).expect("invalid TOML");
        PeerParams::try_from(&neighbor).expect("PeerParams::try_from failed")
    }

    #[test]
    fn peer_config_basic() {
        let p = make_peer_params(
            r#"
[config]
neighbor-address = "10.0.0.1"
peer-as = 65002
"#,
        );
        assert_eq!(p.remote_addr, "10.0.0.1".parse::<IpAddr>().unwrap());
        assert_eq!(p.expected_remote_asn, 65002);
    }

    #[test]
    fn peer_config_local_as() {
        let p = make_peer_params(
            r#"
[config]
neighbor-address = "10.0.0.1"
peer-as = 65002
local-as = 65001
"#,
        );
        assert_eq!(p.local_asn, 65001);
    }

    #[test]
    fn peer_config_admin_down() {
        let p = make_peer_params(
            r#"
[config]
neighbor-address = "10.0.0.1"
peer-as = 65002
admin-down = true
"#,
        );
        assert!(p.admin_down);
    }

    #[test]
    fn peer_config_auth_password() {
        let p = make_peer_params(
            r#"
[config]
neighbor-address = "10.0.0.1"
peer-as = 65002
auth-password = "secret"
"#,
        );
        assert_eq!(p.password.as_deref(), Some("secret"));
    }

    #[test]
    fn peer_config_hold_time() {
        let p = make_peer_params(
            r#"
[config]
neighbor-address = "10.0.0.1"
peer-as = 65002

[timers.config]
hold-time = 90.0
"#,
        );
        assert_eq!(p.holdtime, 90);
    }

    #[test]
    fn peer_config_connect_retry() {
        let p = make_peer_params(
            r#"
[config]
neighbor-address = "10.0.0.1"
peer-as = 65002

[timers.config]
connect-retry = 10.0
"#,
        );
        assert_eq!(p.connect_retry_time, 10);
    }

    #[test]
    fn peer_config_passive_mode() {
        let p = make_peer_params(
            r#"
[config]
neighbor-address = "10.0.0.1"
peer-as = 65002

[transport.config]
passive-mode = true
"#,
        );
        assert!(p.passive);
    }

    #[test]
    fn peer_config_remote_port() {
        let p = make_peer_params(
            r#"
[config]
neighbor-address = "10.0.0.1"
peer-as = 65002

[transport.config]
remote-port = 1179
"#,
        );
        assert_eq!(p.remote_port, 1179);
    }

    #[test]
    fn peer_config_multihop_ttl() {
        let p = make_peer_params(
            r#"
[config]
neighbor-address = "10.0.0.1"
peer-as = 65002

[ebgp-multihop.config]
enabled = true
multihop-ttl = 3
"#,
        );
        assert_eq!(p.multihop_ttl, Some(3));
    }

    #[test]
    fn peer_config_multihop_disabled() {
        let p = make_peer_params(
            r#"
[config]
neighbor-address = "10.0.0.1"
peer-as = 65002

[ebgp-multihop.config]
enabled = false
multihop-ttl = 3
"#,
        );
        assert_eq!(p.multihop_ttl, None);
    }

    #[test]
    fn peer_config_route_server_client() {
        let p = make_peer_params(
            r#"
[config]
neighbor-address = "10.0.0.1"
peer-as = 65002

[route-server.config]
route-server-client = true
"#,
        );
        assert!(p.rs_client);
    }

    #[test]
    fn peer_config_afi_safis_ipv4_ipv6() {
        let p = make_peer_params(
            r#"
[config]
neighbor-address = "10.0.0.1"
peer-as = 65002

[[afi-safis]]
[afi-safis.config]
afi-safi-name = "ipv4-unicast"

[[afi-safis]]
[afi-safis.config]
afi-safi-name = "ipv6-unicast"
"#,
        );
        assert!(p.families.contains_key(&packet::Family::IPV4));
        assert!(p.families.contains_key(&packet::Family::IPV6));
        assert_eq!(p.families.len(), 2);
    }

    #[test]
    fn peer_config_addpath_receive_only() {
        let p = make_peer_params(
            r#"
[config]
neighbor-address = "10.0.0.1"
peer-as = 65002

[[afi-safis]]
[afi-safis.config]
afi-safi-name = "ipv4-unicast"
[afi-safis.add-paths.config]
receive = true
"#,
        );
        // mode bit 0 = receive
        assert_eq!(p.families.get(&packet::Family::IPV4).copied(), Some(1));
    }

    #[test]
    fn peer_config_addpath_send_only() {
        let p = make_peer_params(
            r#"
[config]
neighbor-address = "10.0.0.1"
peer-as = 65002

[[afi-safis]]
[afi-safis.config]
afi-safi-name = "ipv4-unicast"
[afi-safis.add-paths.config]
send-max = 2
"#,
        );
        // mode bit 1 = send
        assert_eq!(p.families.get(&packet::Family::IPV4).copied(), Some(2));
        assert_eq!(p.send_max.get(&packet::Family::IPV4).copied(), Some(2));
    }

    #[test]
    fn peer_config_addpath_both() {
        let p = make_peer_params(
            r#"
[config]
neighbor-address = "10.0.0.1"
peer-as = 65002

[[afi-safis]]
[afi-safis.config]
afi-safi-name = "ipv4-unicast"
[afi-safis.add-paths.config]
receive = true
send-max = 3
"#,
        );
        // mode bits 0+1 = 3
        assert_eq!(p.families.get(&packet::Family::IPV4).copied(), Some(3));
        assert_eq!(p.send_max.get(&packet::Family::IPV4).copied(), Some(3));
    }

    #[test]
    fn peer_config_prefix_limit_ipv4() {
        let p = make_peer_params(
            r#"
[config]
neighbor-address = "10.0.0.1"
peer-as = 65002

[[afi-safis]]
[afi-safis.config]
afi-safi-name = "ipv4-unicast"
[afi-safis.ipv4-unicast.prefix-limit.config]
max-prefixes = 1000
"#,
        );
        assert_eq!(
            p.prefix_limits.get(&packet::Family::IPV4).copied(),
            Some(1000)
        );
    }

    #[test]
    fn peer_config_prefix_limit_ipv6() {
        let p = make_peer_params(
            r#"
[config]
neighbor-address = "::1"
peer-as = 65002

[[afi-safis]]
[afi-safis.config]
afi-safi-name = "ipv6-unicast"
[afi-safis.ipv6-unicast.prefix-limit.config]
max-prefixes = 500
"#,
        );
        assert_eq!(
            p.prefix_limits.get(&packet::Family::IPV6).copied(),
            Some(500)
        );
    }

    #[test]
    fn peer_config_graceful_restart() {
        let p = make_peer_params(
            r#"
[config]
neighbor-address = "10.0.0.1"
peer-as = 65002

[graceful-restart.config]
enabled = true
restart-time = 30

[[afi-safis]]
[afi-safis.config]
afi-safi-name = "ipv4-unicast"
[afi-safis.mp-graceful-restart.config]
enabled = true
"#,
        );
        let gr = p
            .graceful_restart
            .as_ref()
            .expect("graceful_restart is None");
        assert_eq!(gr.restart_time, 30);
        assert!(gr.families.contains(&packet::Family::IPV4));
    }

    #[test]
    fn peer_config_graceful_restart_notification_enabled() {
        let p = make_peer_params(
            r#"
[config]
neighbor-address = "10.0.0.1"
peer-as = 65002

[graceful-restart.config]
enabled = true
notification-enabled = true

[[afi-safis]]
[afi-safis.config]
afi-safi-name = "ipv4-unicast"
[afi-safis.mp-graceful-restart.config]
enabled = true
"#,
        );
        let gr = p
            .graceful_restart
            .as_ref()
            .expect("graceful_restart is None");
        assert!(gr.notification_enabled);
    }

    #[test]
    fn peer_config_graceful_restart_no_families_yields_none() {
        // GR enabled but no afi-safi has mp-graceful-restart enabled -> no GR config
        let p = make_peer_params(
            r#"
[config]
neighbor-address = "10.0.0.1"
peer-as = 65002

[graceful-restart.config]
enabled = true

[[afi-safis]]
[afi-safis.config]
afi-safi-name = "ipv4-unicast"
"#,
        );
        assert!(p.graceful_restart.is_none());
    }

    #[test]
    fn peer_config_defaults() {
        let p = make_peer_params(
            r#"
[config]
neighbor-address = "10.0.0.1"
peer-as = 65002
"#,
        );
        assert_eq!(p.holdtime, PeerParams::DEFAULT_HOLD_TIME);
        assert_eq!(p.connect_retry_time, PeerParams::DEFAULT_CONNECT_RETRY_TIME);
        assert_eq!(p.remote_port, Global::BGP_PORT);
        assert!(!p.passive);
        assert!(!p.rs_client);
        assert!(!p.admin_down);
        assert_eq!(p.local_asn, 0);
        assert!(p.multihop_ttl.is_none());
        assert!(p.password.is_none());
        assert!(p.graceful_restart.is_none());
    }

    #[test]
    fn peer_config_missing_neighbor_address() {
        let neighbor: rustybgp_config::generate::Neighbor = toml::from_str(
            r#"
[config]
peer-as = 65002
"#,
        )
        .expect("invalid TOML");
        assert!(PeerParams::try_from(&neighbor).is_err());
    }

    #[test]
    fn peer_config_missing_peer_as() {
        let neighbor: rustybgp_config::generate::Neighbor = toml::from_str(
            r#"
[config]
neighbor-address = "10.0.0.1"
"#,
        )
        .expect("invalid TOML");
        assert!(PeerParams::try_from(&neighbor).is_err());
    }

    // ---- rpki server config ----

    fn rpki_sockaddr_from_config(s: &rustybgp_config::generate::RpkiServer) -> Option<SocketAddr> {
        let addr = s.config.as_ref().and_then(|c| c.address);
        let port = s
            .config
            .as_ref()
            .and_then(|c| c.port)
            .map(|p| p as u16)
            .unwrap_or(323);
        addr.map(|a| SocketAddr::new(a, port))
    }

    #[test]
    fn rpki_server_config_address_and_explicit_port() {
        let s: rustybgp_config::generate::RpkiServer = toml::from_str(
            r#"
[config]
address = "192.0.2.1"
port = 3323
"#,
        )
        .expect("invalid TOML");
        assert_eq!(
            rpki_sockaddr_from_config(&s),
            Some("192.0.2.1:3323".parse().unwrap())
        );
    }

    #[test]
    fn rpki_server_config_default_port_is_323() {
        let s: rustybgp_config::generate::RpkiServer = toml::from_str(
            r#"
[config]
address = "192.0.2.1"
"#,
        )
        .expect("invalid TOML");
        assert_eq!(
            rpki_sockaddr_from_config(&s),
            Some("192.0.2.1:323".parse().unwrap())
        );
    }

    #[test]
    fn rpki_server_config_missing_address_yields_none() {
        let s: rustybgp_config::generate::RpkiServer = toml::from_str(
            r#"
[config]
port = 3323
"#,
        )
        .expect("invalid TOML");
        assert!(rpki_sockaddr_from_config(&s).is_none());
    }

    // ---- rx_update: loop detection (RFC 4271 §9.1.2, RFC 4456 §8) ----
    //
    // new_for_test sets local_router_id = 1.0.0.1 and local_asn = 65001.  Each
    // test first installs a valid path from the peer, then sends a looped
    // UPDATE for the same prefix: the looped UPDATE must act as an implicit
    // withdraw of the earlier path, not be ignored.

    fn reach_set(prefix: &str) -> Option<bgp::ReachNlri> {
        reach_set_with_id(prefix, 0)
    }

    fn reach_set_with_id(prefix: &str, path_id: u32) -> Option<bgp::ReachNlri> {
        Some(bgp::ReachNlri {
            family: Family::IPV4,
            entries: vec![packet::PathNlri {
                path_id,
                nlri: prefix.parse().unwrap(),
            }],
            nexthop: None,
        })
    }

    fn loop_test_session(tables: &TableHandle, role: PeerRole) -> PeerSession {
        let remote_addr: IpAddr = "10.0.0.2".parse().unwrap();
        let mut session = PeerSession::new_for_test(remote_addr, make_context(), tables.clone());
        session.export_ctx.role = role;
        let remote_asn = if role == PeerRole::Ebgp { 65002 } else { 65001 };
        session.source.insert(
            Family::IPV4,
            Arc::new(table::Source::new(
                remote_addr,
                "127.0.0.1".parse().unwrap(),
                remote_asn,
                65001,
                Ipv4Addr::new(10, 0, 0, 2),
                role,
            )),
        );
        session
    }

    fn origin_only() -> Arc<packet::PathAttributes> {
        Arc::new(packet::PathAttributes::new(vec![
            packet::Attribute::new_with_value(packet::Attribute::ORIGIN, 0).unwrap(),
        ]))
    }

    /// Install a valid path, send `looped` for the same prefix, and assert the
    /// looped UPDATE withdrew the earlier path.
    async fn assert_loop_withdraws(
        session: &mut PeerSession,
        tables: &TableHandle,
        looped: Arc<packet::PathAttributes>,
    ) {
        assert!(
            session
                .rx_update(reach_set("10.0.0.0/24"), None, origin_only(), 0u32)
                .await
                .is_none()
        );
        assert_eq!(tables.table_state(Family::IPV4).num_destination, 1);

        let exceeded = session
            .rx_update(reach_set("10.0.0.0/24"), None, looped, 0u32)
            .await;

        assert!(exceeded.is_none(), "loop detection must not trigger CEASE");
        let state = tables.table_state(Family::IPV4);
        assert_eq!(
            state.num_destination, 0,
            "looped UPDATE must withdraw the peer's previous path"
        );
    }

    #[tokio::test]
    async fn rx_update_originator_id_loop_withdraws_route() {
        let tables = make_tables();
        let mut session = loop_test_session(&tables, PeerRole::Ibgp);
        // local_router_id is 1.0.0.1 in new_for_test
        let attrs = Arc::new(packet::PathAttributes::new(vec![
            packet::Attribute::new_with_value(
                packet::Attribute::ORIGINATOR_ID,
                u32::from(Ipv4Addr::new(1, 0, 0, 1)),
            )
            .unwrap(),
        ]));
        assert_loop_withdraws(&mut session, &tables, attrs).await;
    }

    #[tokio::test]
    async fn rx_update_cluster_list_loop_withdraws_route() {
        let tables = make_tables();
        let mut session = loop_test_session(&tables, PeerRole::IbgpRrClient);
        let local_cid = Ipv4Addr::new(1, 2, 3, 4);
        session
            .local_cluster_ids
            .store(Arc::new([local_cid].into_iter().collect()));
        let cid_bytes = u32::from(local_cid).to_be_bytes().to_vec();
        let attrs = Arc::new(packet::PathAttributes::new(vec![
            packet::Attribute::new_with_bin(packet::Attribute::CLUSTER_LIST, cid_bytes).unwrap(),
        ]));
        assert_loop_withdraws(&mut session, &tables, attrs).await;
    }

    // local cluster_id appears in the middle of a multi-entry CLUSTER_LIST
    #[tokio::test]
    async fn rx_update_cluster_list_loop_detects_middle_entry() {
        let tables = make_tables();
        let mut session = loop_test_session(&tables, PeerRole::Ibgp);
        let local_cid = Ipv4Addr::new(1, 2, 3, 4);
        session
            .local_cluster_ids
            .store(Arc::new([local_cid].into_iter().collect()));
        // CLUSTER_LIST: [2.0.0.2, 1.2.3.4 (local), 3.0.0.3]
        let mut cid_bytes = Vec::new();
        cid_bytes.extend_from_slice(&u32::from(Ipv4Addr::new(2, 0, 0, 2)).to_be_bytes());
        cid_bytes.extend_from_slice(&u32::from(local_cid).to_be_bytes());
        cid_bytes.extend_from_slice(&u32::from(Ipv4Addr::new(3, 0, 0, 3)).to_be_bytes());
        let attrs = Arc::new(packet::PathAttributes::new(vec![
            packet::Attribute::new_with_bin(packet::Attribute::CLUSTER_LIST, cid_bytes).unwrap(),
        ]));
        assert_loop_withdraws(&mut session, &tables, attrs).await;
    }

    fn as_path_attr(asns: &[u32]) -> Arc<packet::PathAttributes> {
        let mut bin = vec![packet::Attribute::AS_PATH_TYPE_SEQ, asns.len() as u8];
        for asn in asns {
            bin.extend_from_slice(&asn.to_be_bytes());
        }
        Arc::new(packet::PathAttributes::new(vec![
            packet::Attribute::new_with_value(packet::Attribute::ORIGIN, 0).unwrap(),
            packet::Attribute::new_with_bin(packet::Attribute::AS_PATH, bin).unwrap(),
        ]))
    }

    #[tokio::test]
    async fn rx_update_as_path_loop_withdraws_route() {
        let tables = make_tables();
        let mut session = loop_test_session(&tables, PeerRole::Ebgp);
        // local_asn is 65001 in new_for_test
        assert_loop_withdraws(&mut session, &tables, as_path_attr(&[65002, 65001])).await;
    }

    // Add-Path: the looped UPDATE withdraws only the path with the same path ID.
    #[tokio::test]
    async fn rx_update_as_path_loop_withdraws_matching_path_id_only() {
        let tables = make_tables();
        let mut session = loop_test_session(&tables, PeerRole::Ebgp);
        for id in [1, 2] {
            session
                .rx_update(reach_set_with_id("10.0.0.0/24", id), None, origin_only(), 0)
                .await;
        }
        assert_eq!(tables.table_state(Family::IPV4).num_path, 2);

        session
            .rx_update(
                reach_set_with_id("10.0.0.0/24", 2),
                None,
                as_path_attr(&[65002, 65001]),
                0,
            )
            .await;

        let state = tables.table_state(Family::IPV4);
        assert_eq!(state.num_destination, 1);
        assert_eq!(state.num_path, 1);
    }

    #[test]
    fn reach_as_withdraw_keeps_nlris_and_path_ids() {
        let reach = reach_set_with_id("10.0.0.0/24", 7).unwrap();
        let u = reach_as_withdraw(reach);
        assert_eq!(u.family, Family::IPV4);
        assert_eq!(u.entries.len(), 1);
        assert_eq!(u.entries[0].path_id, 7);
        assert_eq!(u.entries[0].nlri, "10.0.0.0/24".parse().unwrap());
    }

    fn frame(kind: u8, body: &[u8]) -> Vec<u8> {
        let mut wire = vec![0xff; 16];
        wire.extend_from_slice(&((19 + body.len()) as u16).to_be_bytes());
        wire.push(kind);
        wire.extend_from_slice(body);
        wire
    }

    async fn read_frame(stream: &mut TcpStream) -> Vec<u8> {
        let mut header = [0; 19];
        stream.read_exact(&mut header).await.unwrap();
        let mut wire = header.to_vec();
        wire.resize(u16::from_be_bytes([header[16], header[17]]) as usize, 0);
        stream.read_exact(&mut wire[19..]).await.unwrap();
        wire
    }

    async fn wait_prefixes(tables: &TableHandle, peer: IpAddr, expected: u64) {
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if tables
                    .collect_peer_stats(&[peer])
                    .get(&peer)
                    .and_then(|s| s.get(&Family::IPV4))
                    .is_some_and(|s| s.received == expected && s.accepted == expected)
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("peer route counters did not converge");
    }

    #[tokio::test]
    async fn plain_ibgp_accepts_cluster_list_containing_router_id() {
        for role in [crate::fsm::Role::Active, crate::fsm::Role::Passive] {
            let global = make_global();
            let tables = make_tables();
            let (mut client, server) = loopback_pair().await;
            let peer_addr = client.local_addr().unwrap().ip();
            {
                let mut g = global.write().await;
                g.asn = 65001;
                g.router_id = "192.0.2.1".parse().unwrap();
                let mut params = default_peer_params(peer_addr);
                params.local_asn = 65001;
                params.expected_remote_asn = 65001;
                params.passive = true; // Do not retry after test teardown.
                params.families.insert(Family::IPV4, 0);
                g.add_peer(params, None).unwrap();
            }
            let session = accept_connection(&global, &tables, server, role)
                .await
                .unwrap();
            let (active_tx, _active_rx) = mpsc::unbounded_channel();
            let task = tokio::spawn(session.run(global.clone(), active_tx));
            tokio::time::timeout(Duration::from_secs(5), async {
                assert_eq!(read_frame(&mut client).await[18], 1); // OPEN
                let remote_open = bgp::Message::Open(bgp::Open {
                    as_number: 65001,
                    holdtime: HoldTime::new(90).unwrap(),
                    router_id: u32::from(Ipv4Addr::new(192, 0, 2, 2)),
                    capability: vec![
                        packet::Capability::MultiProtocol(Family::IPV4),
                        packet::Capability::FourOctetAsNumber(65001),
                    ],
                });
                let mut wire = bytes::BytesMut::new();
                bgp::PeerCodec::new()
                    .encode_to(&remote_open, &mut wire)
                    .unwrap();
                client.write_all(&wire).await.unwrap();
                assert_eq!(read_frame(&mut client).await[18], 4); // KEEPALIVE
                client.write_all(&frame(4, &[])).await.unwrap();
            })
            .await
            .expect("BGP handshake timed out");

            // Independently encoded UPDATE: a remote cluster happens to equal our
            // router ID, but this plain iBGP speaker has no local RR cluster.
            let attrs = [
                0x40, 1, 1, 0, // ORIGIN: IGP
                0x40, 2, 0, // empty AS_PATH (iBGP)
                0x40, 3, 4, 192, 0, 2, 2, // NEXT_HOP
                0x40, 5, 4, 0, 0, 0, 100, // LOCAL_PREF
                0x80, 9, 4, 192, 0, 2, 3, // different ORIGINATOR_ID
                0x80, 10, 4, 192, 0, 2, 1, // CLUSTER_LIST matches local router ID
            ];
            let prefix = [24, 198, 51, 100];
            let mut body = vec![0, 0];
            body.extend_from_slice(&(attrs.len() as u16).to_be_bytes());
            body.extend(attrs);
            body.extend(prefix);
            client.write_all(&frame(2, &body)).await.unwrap();
            wait_prefixes(&tables, peer_addr, 1).await;

            let mut withdrawal = (prefix.len() as u16).to_be_bytes().to_vec();
            withdrawal.extend(prefix);
            withdrawal.extend([0, 0]);
            client.write_all(&frame(2, &withdrawal)).await.unwrap();
            wait_prefixes(&tables, peer_addr, 0).await;
            drop(client);
            tokio::time::timeout(Duration::from_secs(5), task)
                .await
                .unwrap()
                .unwrap();
        }
    }

    fn attrs(cluster: Ipv4Addr) -> Arc<packet::PathAttributes> {
        Arc::new(packet::PathAttributes::new(vec![
            packet::Attribute::new_with_value(packet::Attribute::ORIGIN, 0).unwrap(),
            packet::Attribute::new_with_bin(
                packet::Attribute::CLUSTER_LIST,
                cluster.octets().to_vec(),
            )
            .unwrap(),
        ]))
    }

    fn rr_params(addr: &str, cluster: Option<Ipv4Addr>) -> PeerParams {
        let mut params = default_peer_params(addr.parse().unwrap());
        params.local_asn = 65001;
        params.expected_remote_asn = 65001;
        params.route_reflector = RouteReflectorConfig {
            route_reflector_client: true,
            route_reflector_cluster_id: cluster,
        };
        params
    }

    #[tokio::test]
    async fn cluster_loop_checks_all_local_clusters_from_clients_and_non_clients() {
        let global = make_global();
        let cid = Ipv4Addr::new(192, 0, 2, 10);
        let default_cid = global.read().await.router_id;
        {
            let mut g = global.write().await;
            g.add_peer(rr_params("10.0.0.3", Some(cid)), None).unwrap();
            g.add_peer(rr_params("10.0.0.4", None), None).unwrap();
        }
        for role in [PeerRole::Ibgp, PeerRole::IbgpRrClient] {
            let tables = make_tables();
            let peer = "10.0.0.2".parse().unwrap();
            let mut session = PeerSession::new_for_test(peer, make_context(), tables.clone());
            session.export_ctx.role = role;
            session.local_cluster_ids = global.read().await.local_cluster_ids.clone();
            session.source.insert(
                Family::IPV4,
                Arc::new(table::Source::new(
                    peer,
                    "10.0.0.1".parse().unwrap(),
                    65001,
                    65001,
                    "192.0.2.2".parse().unwrap(),
                    role,
                )),
            );
            for cluster in [cid, default_cid] {
                assert!(
                    session
                        .rx_update(reach_set("198.51.100.0/24"), None, attrs(cluster), 0)
                        .await
                        .is_none()
                );
                assert_eq!(tables.table_state(Family::IPV4).num_destination, 0);
            }
            // A reflection path through a different cluster is valid.
            session
                .rx_update(
                    reach_set("198.51.100.0/24"),
                    None,
                    attrs(Ipv4Addr::new(192, 0, 2, 30)),
                    0,
                )
                .await;
            assert_eq!(tables.table_state(Family::IPV4).num_destination, 1);
            // ORIGINATOR_ID protection still applies to ordinary iBGP speakers.
            let originator = Arc::new(packet::PathAttributes::new(vec![
                packet::Attribute::new_with_value(
                    packet::Attribute::ORIGINATOR_ID,
                    u32::from(session.local_router_id),
                )
                .unwrap(),
            ]));
            session
                .rx_update(reach_set("203.0.113.0/24"), None, originator, 0)
                .await;
            assert_eq!(tables.table_state(Family::IPV4).num_destination, 1);
        }
    }

    #[tokio::test]
    async fn cluster_loop_configuration_updates_existing_sessions() {
        let svc = make_unstarted_grpc_service();
        let cid = Ipv4Addr::new(192, 0, 2, 10);
        let new_cid = Ipv4Addr::new(192, 0, 2, 20);
        // Hold the same shared reference that an already-established session uses.
        let ids = svc.global.read().await.local_cluster_ids.clone();
        assert!(ids.load().is_empty());
        {
            let mut g = svc.global.write().await;
            g.asn = 65001;
            g.router_id = Ipv4Addr::new(192, 0, 2, 1);
            // A cluster-id alone does not enable route reflection.
            let mut plain = rr_params("10.0.0.2", Some(cid));
            plain.route_reflector.route_reflector_client = false;
            g.add_peer(plain, None).unwrap();
            assert!(ids.load().is_empty());
            g.add_peer(rr_params("10.0.0.3", Some(cid)), None).unwrap();
            g.add_peer(rr_params("10.0.0.4", Some(cid)), None).unwrap();
        }
        assert_eq!(ids.load().len(), 1);
        assert!(ids.load().contains(&cid));
        let mut api_peer: api::Peer = {
            let g = svc.global.read().await;
            (&g.peers[&"10.0.0.3".parse::<IpAddr>().unwrap()].view(false)).into()
        };
        api_peer.conf = Some(api::PeerConf {
            neighbor_address: "10.0.0.3".to_string(),
            local_asn: 65001,
            peer_asn: 65001,
            ..Default::default()
        });
        api_peer
            .route_reflector
            .as_mut()
            .unwrap()
            .route_reflector_cluster_id = new_cid.to_string();
        svc.update_peer(tonic::Request::new(api::UpdatePeerRequest {
            peer: Some(api_peer),
            ..Default::default()
        }))
        .await
        .unwrap();
        assert!(ids.load().contains(&cid));
        assert!(ids.load().contains(&new_cid));
        for (addr, removed) in [("10.0.0.3", new_cid), ("10.0.0.4", cid)] {
            svc.delete_peer(tonic::Request::new(api::DeletePeerRequest {
                address: addr.to_string(),
                ..Default::default()
            }))
            .await
            .unwrap();
            assert!(!ids.load().contains(&removed));
        }
        assert!(ids.load().is_empty());
    }

    // --- VRF gRPC end-to-end ---

    fn two_octet_rt(asn: u32, local_admin: u32) -> api::RouteTarget {
        api::RouteTarget {
            rt: Some(api::route_target::Rt::TwoOctetAsSpecific(
                api::TwoOctetAsSpecificExtended {
                    is_transitive: true,
                    sub_type: 2,
                    asn,
                    local_admin,
                },
            )),
        }
    }

    fn make_vrf_req(
        name: &str,
        rd_asn: u32,
        rd_admin: u32,
        rt_asn: u32,
        rt_local: u32,
    ) -> api::AddVrfRequest {
        api::AddVrfRequest {
            vrf: Some(api::Vrf {
                name: name.to_string(),
                rd: Some(api::RouteDistinguisher {
                    rd: Some(api::route_distinguisher::Rd::TwoOctetAsn(
                        api::RouteDistinguisherTwoOctetAsn {
                            admin: rd_asn,
                            assigned: rd_admin,
                        },
                    )),
                }),
                import_rt: vec![two_octet_rt(rt_asn, rt_local)],
                export_rt: vec![two_octet_rt(rt_asn, rt_local)],
                ..Default::default()
            }),
        }
    }

    async fn collect_list_vrf(svc: &GrpcService, name: &str) -> Vec<api::Vrf> {
        let req = tonic::Request::new(api::ListVrfRequest {
            name: name.to_string(),
        });
        let stream = svc.list_vrf(req).await.unwrap().into_inner();
        stream
            .collect::<Vec<_>>()
            .await
            .into_iter()
            .filter_map(|r| r.ok()?.vrf)
            .collect()
    }

    async fn collect_list_path_vrf(
        svc: &GrpcService,
        vrf_name: &str,
        afi: i32,
        safi: i32,
    ) -> Vec<api::Destination> {
        let req = tonic::Request::new(api::ListPathRequest {
            table_type: api::TableType::Vrf as i32,
            name: vrf_name.to_string(),
            family: Some(api::Family { afi, safi }),
            ..Default::default()
        });
        let stream = svc.list_path(req).await.unwrap().into_inner();
        stream
            .collect::<Vec<_>>()
            .await
            .into_iter()
            .filter_map(|r| r.ok()?.destination)
            .collect()
    }

    #[tokio::test]
    async fn add_vrf_and_list_vrf() {
        let svc = make_grpc_service();
        svc.add_vrf(tonic::Request::new(make_vrf_req(
            "vrf1", 65000, 1, 65000, 1,
        )))
        .await
        .unwrap();
        let vrfs = collect_list_vrf(&svc, "vrf1").await;
        assert_eq!(vrfs.len(), 1);
        assert_eq!(vrfs[0].name, "vrf1");
    }

    #[tokio::test]
    async fn add_vrf_duplicate_returns_error() {
        let svc = make_grpc_service();
        svc.add_vrf(tonic::Request::new(make_vrf_req(
            "vrf1", 65000, 1, 65000, 1,
        )))
        .await
        .unwrap();
        let err = svc
            .add_vrf(tonic::Request::new(make_vrf_req(
                "vrf1", 65000, 2, 65000, 2,
            )))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::AlreadyExists);
    }

    #[tokio::test]
    async fn delete_vrf_removes_it() {
        let svc = make_grpc_service();
        svc.add_vrf(tonic::Request::new(make_vrf_req(
            "vrf1", 65000, 1, 65000, 1,
        )))
        .await
        .unwrap();
        svc.delete_vrf(tonic::Request::new(api::DeleteVrfRequest {
            name: "vrf1".to_string(),
        }))
        .await
        .unwrap();
        let vrfs = collect_list_vrf(&svc, "vrf1").await;
        assert!(vrfs.is_empty());
    }

    #[tokio::test]
    async fn delete_vrf_not_found_returns_error() {
        let svc = make_grpc_service();
        let err = svc
            .delete_vrf(tonic::Request::new(api::DeleteVrfRequest {
                name: "noexist".to_string(),
            }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::NotFound);
    }

    #[tokio::test]
    async fn consecutive_vrfs_get_different_labels() {
        let svc = make_grpc_service();
        // Both VRFs use the same RT so both import the other's routes; they differ only by RD.
        // Injecting the same prefix into each VRF produces two distinct VPN NLRI (different labels),
        // which means the global IPV4_VPN table has two destinations.
        svc.add_vrf(tonic::Request::new(make_vrf_req(
            "vrf1", 65000, 1, 65000, 100,
        )))
        .await
        .unwrap();
        svc.add_vrf(tonic::Request::new(make_vrf_req(
            "vrf2", 65000, 2, 65000, 100,
        )))
        .await
        .unwrap();

        for vrf in ["vrf1", "vrf2"] {
            let req = tonic::Request::new(api::AddPathRequest {
                table_type: api::TableType::Vrf as i32,
                vrf_id: vrf.to_string(),
                path: Some(ipv4_path("10.1.0.0", 24, "10.0.0.1")),
            });
            svc.add_path(req).await.unwrap();
        }

        let req = tonic::Request::new(api::ListPathRequest {
            table_type: api::TableType::Global as i32,
            family: Some(api::Family { afi: 1, safi: 128 }),
            ..Default::default()
        });
        let stream = svc.list_path(req).await.unwrap().into_inner();
        let dests: Vec<_> = stream
            .collect::<Vec<_>>()
            .await
            .into_iter()
            .filter_map(|r| r.ok()?.destination)
            .collect();
        // Each VRF gets a unique label so they produce distinct VPN NLRI (two separate destinations)
        assert_eq!(
            dests.len(),
            2,
            "each VRF label yields a distinct VPN destination"
        );
    }

    #[tokio::test]
    async fn add_path_vrf_appears_in_global_vpn_table() {
        let svc = make_grpc_service();
        // Create VRF with RT 65000:100
        svc.add_vrf(tonic::Request::new(make_vrf_req(
            "vrf1", 65000, 100, 65000, 100,
        )))
        .await
        .unwrap();

        // Inject a plain IPv4 route via the VRF table type
        let req = tonic::Request::new(api::AddPathRequest {
            table_type: api::TableType::Vrf as i32,
            vrf_id: "vrf1".to_string(),
            path: Some(ipv4_path("10.1.0.0", 24, "10.0.0.1")),
        });
        svc.add_path(req).await.unwrap();

        // The route must appear in the global IPV4_VPN table (AFI=1, SAFI=128)
        let req = tonic::Request::new(api::ListPathRequest {
            table_type: api::TableType::Global as i32,
            family: Some(api::Family { afi: 1, safi: 128 }),
            ..Default::default()
        });
        let stream = svc.list_path(req).await.unwrap().into_inner();
        let dests: Vec<_> = stream
            .collect::<Vec<_>>()
            .await
            .into_iter()
            .filter_map(|r| r.ok()?.destination)
            .collect();
        assert_eq!(dests.len(), 1, "VPN route must be in global VPN table");
    }

    #[tokio::test]
    async fn list_path_vrf_shows_plain_prefix() {
        let svc = make_grpc_service();
        svc.add_vrf(tonic::Request::new(make_vrf_req(
            "vrf1", 65000, 100, 65000, 100,
        )))
        .await
        .unwrap();

        let req = tonic::Request::new(api::AddPathRequest {
            table_type: api::TableType::Vrf as i32,
            vrf_id: "vrf1".to_string(),
            path: Some(ipv4_path("192.0.2.0", 24, "10.0.0.1")),
        });
        svc.add_path(req).await.unwrap();

        // list_path with TABLE_TYPE_VRF applies ToLocal(): the destination prefix
        // and the path NLRI are plain unicast (IPv4/IPv6), matching GoBGP behavior.
        let dests = collect_list_path_vrf(&svc, "vrf1", 1, 1).await;
        assert_eq!(dests.len(), 1);
        // destination.prefix is a plain CIDR string ("192.0.2.0/24"), not VPN format.
        assert_eq!(
            dests[0].prefix, "192.0.2.0/24",
            "expected plain CIDR, got: {}",
            dests[0].prefix
        );
        // path.nlri must be IpAddressPrefix (plain), not LabeledVpnIpPrefix.
        let path_nlri = dests[0].paths[0].nlri.as_ref().unwrap();
        assert!(
            matches!(path_nlri.nlri, Some(api::nlri::Nlri::Prefix(_))),
            "expected plain IpAddressPrefix NLRI"
        );
    }

    #[tokio::test]
    async fn list_path_vrf_to_local_family_and_no_ext_community() {
        // ToLocal() must:
        //   1. return paths with unicast family (afi=1/safi=1 for IPv4), not VPN family
        //   2. remove EXTENDED_COMMUNITY attribute (export RTs) from each path
        let svc = make_grpc_service();
        svc.add_vrf(tonic::Request::new(make_vrf_req(
            "vrf1", 65000, 100, 65000, 100,
        )))
        .await
        .unwrap();

        let req = tonic::Request::new(api::AddPathRequest {
            table_type: api::TableType::Vrf as i32,
            vrf_id: "vrf1".to_string(),
            path: Some(ipv4_path("10.0.1.0", 24, "10.0.0.1")),
        });
        svc.add_path(req).await.unwrap();

        let dests = collect_list_path_vrf(&svc, "vrf1", 1, 1).await;
        assert_eq!(dests.len(), 1);

        let path = &dests[0].paths[0];

        // family must be IPv4 unicast (afi=1, safi=1), not IPv4 VPN (afi=1, safi=128)
        let fam = path.family.as_ref().expect("family must be set");
        assert_eq!(fam.afi, 1, "expected AFI_IP (1), got {}", fam.afi);
        assert_eq!(fam.safi, 1, "expected SAFI_UNICAST (1), got {}", fam.safi);

        // EXTENDED_COMMUNITY must not appear in the path attributes
        let has_ext_comm = path
            .pattrs
            .iter()
            .any(|a| matches!(a.attr, Some(api::attribute::Attr::ExtendedCommunities(_))));
        assert!(
            !has_ext_comm,
            "EXTENDED_COMMUNITY must be stripped from VRF list_path response"
        );
    }

    #[tokio::test]
    async fn list_path_vrf_ipv6_to_local() {
        // Verify ToLocal() works correctly for IPv6 VRF paths:
        //   destination.prefix must be plain IPv6 CIDR parseable by net.ParseCIDR,
        //   path NLRI must be IpAddressPrefix (not LabeledVpnIpPrefix),
        //   path family must be IPv6 unicast (afi=2, safi=1).
        let svc = make_grpc_service();
        svc.add_vrf(tonic::Request::new(make_vrf_req(
            "vrf1", 65000, 100, 65000, 100,
        )))
        .await
        .unwrap();

        let ipv6_path = api::Path {
            family: Some(api::Family { afi: 2, safi: 1 }),
            nlri: Some(api::Nlri {
                nlri: Some(api::nlri::Nlri::Prefix(api::IpAddressPrefix {
                    prefix: "2001:db8::".to_string(),
                    prefix_len: 32,
                })),
            }),
            pattrs: vec![
                api::Attribute {
                    attr: Some(api::attribute::Attr::Origin(api::OriginAttribute {
                        origin: 0,
                    })),
                },
                api::Attribute {
                    attr: Some(api::attribute::Attr::MpReach(api::MpReachNlriAttribute {
                        family: Some(api::Family { afi: 2, safi: 1 }),
                        next_hops: vec!["::1".to_string()],
                        nlris: vec![],
                    })),
                },
            ],
            ..Default::default()
        };

        let req = tonic::Request::new(api::AddPathRequest {
            table_type: api::TableType::Vrf as i32,
            vrf_id: "vrf1".to_string(),
            path: Some(ipv6_path),
        });
        svc.add_path(req).await.unwrap();

        // AFI=2 (IPv6), SAFI=1 (unicast) — VRF view
        let dests = collect_list_path_vrf(&svc, "vrf1", 2, 1).await;
        assert_eq!(dests.len(), 1, "IPv6 VRF path must appear");

        // destination.prefix must be a plain IPv6 CIDR
        assert_eq!(
            dests[0].prefix, "2001:db8::/32",
            "expected plain IPv6 CIDR, got: {}",
            dests[0].prefix
        );

        let path = &dests[0].paths[0];

        // path NLRI must be plain IpAddressPrefix
        let nlri = path.nlri.as_ref().unwrap();
        assert!(
            matches!(nlri.nlri, Some(api::nlri::Nlri::Prefix(_))),
            "expected IpAddressPrefix NLRI for IPv6 VRF path"
        );

        // family must be IPv6 unicast (afi=2, safi=1)
        let fam = path.family.as_ref().unwrap();
        assert_eq!(fam.afi, 2, "expected AFI_IP6 (2), got {}", fam.afi);
        assert_eq!(fam.safi, 1, "expected SAFI_UNICAST (1), got {}", fam.safi);

        // EXTENDED_COMMUNITY must be absent
        assert!(
            !path
                .pattrs
                .iter()
                .any(|a| matches!(a.attr, Some(api::attribute::Attr::ExtendedCommunities(_)))),
            "EXTENDED_COMMUNITY must be stripped"
        );
    }

    #[tokio::test]
    async fn list_path_vrf_rt_isolation() {
        let svc = make_grpc_service();
        // vrf1 uses RT 65000:1; vrf2 uses RT 65000:2 — routes must not leak
        svc.add_vrf(tonic::Request::new(make_vrf_req(
            "vrf1", 65000, 1, 65000, 1,
        )))
        .await
        .unwrap();
        svc.add_vrf(tonic::Request::new(make_vrf_req(
            "vrf2", 65000, 2, 65000, 2,
        )))
        .await
        .unwrap();

        let req = tonic::Request::new(api::AddPathRequest {
            table_type: api::TableType::Vrf as i32,
            vrf_id: "vrf1".to_string(),
            path: Some(ipv4_path("10.1.0.0", 24, "10.0.0.1")),
        });
        svc.add_path(req).await.unwrap();

        let dests_vrf1 = collect_list_path_vrf(&svc, "vrf1", 1, 1).await;
        let dests_vrf2 = collect_list_path_vrf(&svc, "vrf2", 1, 1).await;

        assert_eq!(dests_vrf1.len(), 1, "vrf1 must see its own route");
        assert_eq!(dests_vrf2.len(), 0, "vrf2 must not see vrf1's route");
    }

    #[tokio::test]
    async fn adj_out_non_established_returns_empty() {
        let svc = make_grpc_service();
        let peer_addr: IpAddr = "10.0.0.2".parse().unwrap();

        svc.add_peer(tonic::Request::new(api::AddPeerRequest {
            peer: Some(api::Peer {
                conf: Some(api::PeerConf {
                    neighbor_address: peer_addr.to_string(),
                    peer_asn: 65002,
                    ..Default::default()
                }),
                ..Default::default()
            }),
        }))
        .await
        .unwrap();

        svc.add_path(tonic::Request::new(api::AddPathRequest {
            path: Some(ipv4_path("10.1.0.0", 24, "10.0.0.1")),
            ..Default::default()
        }))
        .await
        .unwrap();

        // Peer is Idle (never connected): adj-out must be empty.
        let req = tonic::Request::new(api::ListPathRequest {
            table_type: api::TableType::AdjOut as i32,
            name: peer_addr.to_string(),
            family: Some(api::Family { afi: 1, safi: 1 }),
            ..Default::default()
        });
        let dests: Vec<_> = svc
            .list_path(req)
            .await
            .unwrap()
            .into_inner()
            .collect::<Vec<_>>()
            .await
            .into_iter()
            .filter_map(|r| r.ok()?.destination)
            .collect();
        assert!(
            dests.is_empty(),
            "adj-out must be empty for a non-Established peer"
        );
    }

    #[tokio::test]
    async fn adj_out_established_returns_paths() {
        let svc = make_grpc_service();
        let peer_addr: IpAddr = "10.0.0.3".parse().unwrap();

        svc.add_peer(tonic::Request::new(api::AddPeerRequest {
            peer: Some(api::Peer {
                conf: Some(api::PeerConf {
                    neighbor_address: peer_addr.to_string(),
                    peer_asn: 65002,
                    ..Default::default()
                }),
                ..Default::default()
            }),
        }))
        .await
        .unwrap();

        svc.add_path(tonic::Request::new(api::AddPathRequest {
            path: Some(ipv4_path("10.1.0.0", 24, "10.0.0.1")),
            ..Default::default()
        }))
        .await
        .unwrap();

        // Drive the peer FSM to Established without a real TCP connection.
        {
            let global = svc.global.read().await;
            let peer = global.peers.get(&peer_addr).unwrap();
            let ctx = peer.context.lock().unwrap();
            let mut arb = ctx.conn_arbiter.lock().unwrap();
            let open = bgp::Message::Open(bgp::Open {
                as_number: 65002,
                holdtime: HoldTime::new(90).unwrap(),
                router_id: u32::from(Ipv4Addr::new(10, 0, 0, 1)),
                capability: vec![bgp::Capability::FourOctetAsNumber(65002)],
            });
            arb.process(
                crate::fsm::Role::Active,
                crate::fsm::Input::Connected(false),
            );
            arb.process(
                crate::fsm::Role::Active,
                crate::fsm::Input::MessageReceived(open),
            );
            arb.process(
                crate::fsm::Role::Active,
                crate::fsm::Input::MessageReceived(bgp::Message::Keepalive),
            );
        }

        let req = tonic::Request::new(api::ListPathRequest {
            table_type: api::TableType::AdjOut as i32,
            name: peer_addr.to_string(),
            family: Some(api::Family { afi: 1, safi: 1 }),
            ..Default::default()
        });
        let dests: Vec<_> = svc
            .list_path(req)
            .await
            .unwrap()
            .into_inner()
            .collect::<Vec<_>>()
            .await
            .into_iter()
            .filter_map(|r| r.ok()?.destination)
            .collect();
        assert_eq!(
            dests.len(),
            1,
            "adj-out must show the injected route for an Established peer"
        );

        let source = insert_list_path_test_routes(&svc, 2048, 1);
        for (only_binary, attribute_binary) in [(false, false), (false, true), (true, true)] {
            assert_list_path_backpressure(
                &svc,
                api::ListPathRequest {
                    table_type: api::TableType::AdjOut as i32,
                    name: peer_addr.to_string(),
                    enable_only_binary: only_binary,
                    enable_attribute_binary: attribute_binary,
                    ..Default::default()
                },
                &source,
                2048,
            )
            .await;
        }
    }

    // --- apply_config listen-port tests ---

    fn bare_global() -> Global {
        let (tx, _rx) = mpsc::unbounded_channel();
        let (bfd_tx, _bfd_rx) = mpsc::unbounded_channel();
        Global::new(tx, bfd_tx)
    }

    fn port_config(port: Option<i32>) -> config::BgpConfig {
        config::BgpConfig {
            global: Some(config::generate::Global {
                config: Some(config::generate::GlobalConfig {
                    r#as: Some(65001),
                    router_id: Some(std::net::Ipv4Addr::new(10, 0, 0, 1)),
                    port,
                    ..Default::default()
                }),
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    #[test]
    fn apply_config_port_absent_defaults_to_179() {
        let mut g = bare_global();
        g.apply_global_config(make_tables(), &port_config(None))
            .unwrap();
        assert_eq!(g.listen_port, Some(Global::BGP_PORT));
    }

    #[test]
    fn apply_config_port_minus_one_disables_listen() {
        let mut g = bare_global();
        g.apply_global_config(make_tables(), &port_config(Some(-1)))
            .unwrap();
        assert_eq!(g.listen_port, None);
    }

    #[test]
    fn apply_config_port_valid_sets_port() {
        let mut g = bare_global();
        g.apply_global_config(make_tables(), &port_config(Some(1179)))
            .unwrap();
        assert_eq!(g.listen_port, Some(1179));
    }

    #[test]
    fn apply_config_port_zero_is_error() {
        let mut g = bare_global();
        assert!(
            g.apply_global_config(make_tables(), &port_config(Some(0)))
                .is_err()
        );
    }

    #[test]
    fn apply_config_port_out_of_range_is_error() {
        let mut g = bare_global();
        assert!(
            g.apply_global_config(make_tables(), &port_config(Some(65536)))
                .is_err()
        );
    }

    #[test]
    fn apply_config_sets_selection_options() {
        let mut g = bare_global();
        let tables = make_tables();
        let mut c = port_config(Some(-1));
        c.global.as_mut().unwrap().route_selection_options =
            Some(config::generate::RouteSelectionOptions {
                config: Some(config::generate::RouteSelectionOptionsConfig {
                    always_compare_med: Some(true),
                    external_compare_router_id: Some(true),
                    ..Default::default()
                }),
                ..Default::default()
            });
        g.apply_global_config(tables.clone(), &c).unwrap();
        let opts = tables.selection_options();
        assert!(opts.always_compare_med);
        assert!(opts.external_compare_router_id);
    }

    #[tokio::test]
    async fn start_bgp_sets_selection_options() {
        let svc = make_unstarted_grpc_service();
        let mut req = start_bgp_req(-1);
        req.get_mut()
            .global
            .as_mut()
            .unwrap()
            .route_selection_options = Some(api::RouteSelectionOptionsConfig {
            always_compare_med: true,
            external_compare_router_id: true,
            ..Default::default()
        });
        svc.start_bgp(req).await.unwrap();
        let rsp = svc
            .get_bgp(tonic::Request::new(api::GetBgpRequest {}))
            .await
            .unwrap();
        let o = rsp
            .into_inner()
            .global
            .unwrap()
            .route_selection_options
            .unwrap();
        assert!(o.always_compare_med);
        assert!(o.external_compare_router_id);
    }

    // --- start_bgp (gRPC) listen-port tests ---

    fn make_unstarted_grpc_service() -> GrpcService {
        let (active_conn_tx, _) = mpsc::unbounded_channel();
        let (bfd_tx, _bfd_rx) = mpsc::unbounded_channel();
        let (tx, _rx) = mpsc::unbounded_channel();
        let global = Arc::new(tokio::sync::RwLock::new(Global::new(tx, bfd_tx)));
        GrpcService::new(
            Arc::new(tokio::sync::Notify::new()),
            active_conn_tx,
            global,
            make_tables(),
        )
    }

    fn start_bgp_req(listen_port: i32) -> tonic::Request<api::StartBgpRequest> {
        start_bgp_req_with_addrs(listen_port, vec![])
    }

    fn start_bgp_req_with_addrs(
        listen_port: i32,
        listen_addresses: Vec<String>,
    ) -> tonic::Request<api::StartBgpRequest> {
        tonic::Request::new(api::StartBgpRequest {
            global: Some(api::Global {
                asn: 65001,
                router_id: "10.0.0.1".to_string(),
                listen_port,
                listen_addresses,
                ..Default::default()
            }),
        })
    }

    /// A local port that is free now.
    fn free_port() -> u16 {
        std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    }

    #[tokio::test]
    async fn start_bgp_port_zero_defaults_to_179() {
        let svc = make_unstarted_grpc_service();
        // Binding port 179 needs privileges, so accept both results. On
        // success the default port must be used.
        if svc.start_bgp(start_bgp_req(0)).await.is_ok() {
            assert_eq!(svc.global.read().await.listen_port, Some(Global::BGP_PORT));
        }
    }

    #[tokio::test]
    async fn start_bgp_port_minus_one_disables_listen() {
        let svc = make_unstarted_grpc_service();
        svc.start_bgp(start_bgp_req(-1)).await.unwrap();
        assert_eq!(svc.global.read().await.listen_port, None);
    }

    #[tokio::test]
    async fn start_bgp_port_valid_sets_port() {
        let svc = make_unstarted_grpc_service();
        let port = free_port();
        svc.start_bgp(start_bgp_req_with_addrs(
            port as i32,
            vec!["127.0.0.1".to_string()],
        ))
        .await
        .unwrap();
        assert_eq!(svc.global.read().await.listen_port, Some(port));
    }

    #[tokio::test]
    async fn start_bgp_uses_listen_addresses() {
        let svc = make_unstarted_grpc_service();
        let port = free_port();
        svc.start_bgp(start_bgp_req_with_addrs(
            port as i32,
            vec!["127.0.0.1".to_string()],
        ))
        .await
        .unwrap();
        let global = svc.global.read().await;
        let addrs: Vec<SocketAddr> = global
            .pending_listeners
            .iter()
            .map(|(l, _)| l.local_addr().unwrap())
            .collect();
        assert_eq!(
            addrs,
            vec![SocketAddr::new(Ipv4Addr::LOCALHOST.into(), port)]
        );
    }

    #[tokio::test]
    async fn start_bgp_bind_failure_is_error() {
        // Without SO_REUSEPORT on this socket, the second bind fails with
        // EADDRINUSE.
        let busy = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = busy.local_addr().unwrap().port();
        let svc = make_unstarted_grpc_service();
        let err = svc
            .start_bgp(start_bgp_req_with_addrs(
                port as i32,
                vec!["127.0.0.1".to_string()],
            ))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::FailedPrecondition);
        let global = svc.global.read().await;
        assert_eq!(global.asn, 0, "BGP must stay not started");
        assert_eq!(global.listen_port, None);
        assert!(global.pending_listeners.is_empty());
        drop(global);
        drop(busy);

        // The failed call must not block a retry.
        svc.start_bgp(start_bgp_req_with_addrs(
            port as i32,
            vec!["127.0.0.1".to_string()],
        ))
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn start_bgp_partial_bind_failure_closes_sockets() {
        let busy = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = busy.local_addr().unwrap().port();
        let svc = make_unstarted_grpc_service();
        // 127.0.0.2 binds, then 127.0.0.1 fails.
        assert!(
            svc.start_bgp(start_bgp_req_with_addrs(
                port as i32,
                vec!["127.0.0.2".to_string(), "127.0.0.1".to_string()],
            ))
            .await
            .is_err()
        );
        // The socket on 127.0.0.2 must be closed again.
        std::net::TcpListener::bind(("127.0.0.2", port)).unwrap();
    }

    #[test]
    fn ignorable_listen_error_only_default_ipv6_eafnosupport() {
        let eafnosupport = std::io::Error::from_raw_os_error(libc::EAFNOSUPPORT);
        let eacces = std::io::Error::from_raw_os_error(libc::EACCES);
        let v4 = SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), 179);
        let v6 = SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), 179);
        assert!(is_ignorable_listen_error(&v6, true, &eafnosupport));
        assert!(!is_ignorable_listen_error(&v6, false, &eafnosupport));
        assert!(!is_ignorable_listen_error(&v6, true, &eacces));
        assert!(!is_ignorable_listen_error(&v4, true, &eafnosupport));
    }

    #[test]
    fn listen_addrs_default_is_wildcard() {
        let (addrs, is_default) = listen_addrs(&[], 179);
        assert!(is_default);
        assert_eq!(
            addrs,
            vec![
                SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), 179),
                SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), 179),
            ]
        );
        let (addrs, is_default) = listen_addrs(&[Ipv4Addr::LOCALHOST.into()], 179);
        assert!(!is_default);
        assert_eq!(
            addrs,
            vec![SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 179)]
        );
    }

    #[tokio::test]
    async fn start_bgp_port_out_of_range_is_error() {
        let svc = make_unstarted_grpc_service();
        assert!(svc.start_bgp(start_bgp_req(65536)).await.is_err());
    }

    #[tokio::test]
    async fn start_bgp_twice_is_error() {
        let svc = make_unstarted_grpc_service();
        svc.start_bgp(start_bgp_req(-1)).await.unwrap();
        assert!(svc.start_bgp(start_bgp_req(-1)).await.is_err());
    }

    // --- peer group ASN=0 validation ---

    #[test]
    fn neighbor_config_peer_group_missing_peer_as_accepted() {
        let n = config::Neighbor {
            config: Some(config::NeighborConfig {
                neighbor_address: Some("10.0.0.1".parse().unwrap()),
                peer_as: None,
                peer_group: Some("grp".to_string()),
                ..Default::default()
            }),
            ..Default::default()
        };
        let params = PeerParams::try_from(&n).unwrap();
        assert_eq!(params.expected_remote_asn, 0);
    }

    #[test]
    fn neighbor_config_peer_group_zero_peer_as_accepted() {
        let n = config::Neighbor {
            config: Some(config::NeighborConfig {
                neighbor_address: Some("10.0.0.1".parse().unwrap()),
                peer_as: Some(0),
                peer_group: Some("grp".to_string()),
                ..Default::default()
            }),
            ..Default::default()
        };
        let params = PeerParams::try_from(&n).unwrap();
        assert_eq!(params.expected_remote_asn, 0);
    }

    #[test]
    fn neighbor_config_no_peer_group_missing_peer_as_rejected() {
        let n = config::Neighbor {
            config: Some(config::NeighborConfig {
                neighbor_address: Some("10.0.0.1".parse().unwrap()),
                peer_as: None,
                peer_group: None,
                ..Default::default()
            }),
            ..Default::default()
        };
        assert!(PeerParams::try_from(&n).is_err());
    }

    #[tokio::test]
    async fn add_peer_grpc_peer_group_zero_asn_accepted() {
        let svc = make_grpc_service();
        svc.add_peer_group(tonic::Request::new(api::AddPeerGroupRequest {
            peer_group: Some(api::PeerGroup {
                conf: Some(api::PeerGroupConf {
                    peer_group_name: "grp".to_string(),
                    peer_asn: 65002,
                    ..Default::default()
                }),
                ..Default::default()
            }),
        }))
        .await
        .unwrap();

        let result = svc
            .add_peer(tonic::Request::new(api::AddPeerRequest {
                peer: Some(api::Peer {
                    conf: Some(api::PeerConf {
                        neighbor_address: "10.0.0.1".to_string(),
                        peer_asn: 0,
                        peer_group: "grp".to_string(),
                        ..Default::default()
                    }),
                    ..Default::default()
                }),
            }))
            .await;
        assert!(
            result.is_ok(),
            "peer_asn=0 in a peer group must be accepted"
        );
    }

    #[tokio::test]
    async fn add_peer_grpc_no_peer_group_zero_asn_rejected() {
        let svc = make_grpc_service();
        let result = svc
            .add_peer(tonic::Request::new(api::AddPeerRequest {
                peer: Some(api::Peer {
                    conf: Some(api::PeerConf {
                        neighbor_address: "10.0.0.1".to_string(),
                        peer_asn: 0,
                        ..Default::default()
                    }),
                    ..Default::default()
                }),
            }))
            .await;
        assert!(
            result.is_err(),
            "peer_asn=0 without a peer group must be rejected"
        );
    }

    // --- hold_time gRPC validation ---

    fn peer_with_hold_time(addr: &str, asn: u32, hold_time: u64) -> api::AddPeerRequest {
        api::AddPeerRequest {
            peer: Some(api::Peer {
                conf: Some(api::PeerConf {
                    neighbor_address: addr.to_string(),
                    peer_asn: asn,
                    ..Default::default()
                }),
                timers: Some(api::Timers {
                    config: Some(api::TimersConfig {
                        hold_time,
                        ..Default::default()
                    }),
                    ..Default::default()
                }),
                ..Default::default()
            }),
        }
    }

    fn peer_group_with_hold_time(hold_time: u64) -> api::AddPeerGroupRequest {
        api::AddPeerGroupRequest {
            peer_group: Some(api::PeerGroup {
                conf: Some(api::PeerGroupConf {
                    peer_group_name: "grp".to_string(),
                    ..Default::default()
                }),
                timers: Some(api::Timers {
                    config: Some(api::TimersConfig {
                        hold_time,
                        ..Default::default()
                    }),
                    ..Default::default()
                }),
                ..Default::default()
            }),
        }
    }

    #[tokio::test]
    async fn add_peer_hold_time_zero_accepted() {
        let svc = make_grpc_service();
        assert!(
            svc.add_peer(tonic::Request::new(peer_with_hold_time(
                "10.0.0.1", 65001, 0
            )))
            .await
            .is_ok()
        );
    }

    #[tokio::test]
    async fn add_peer_hold_time_90_accepted() {
        let svc = make_grpc_service();
        assert!(
            svc.add_peer(tonic::Request::new(peer_with_hold_time(
                "10.0.0.1", 65001, 90
            )))
            .await
            .is_ok()
        );
    }

    #[tokio::test]
    async fn add_peer_hold_time_65535_accepted() {
        let svc = make_grpc_service();
        assert!(
            svc.add_peer(tonic::Request::new(peer_with_hold_time(
                "10.0.0.1", 65001, 65535
            )))
            .await
            .is_ok()
        );
    }

    #[tokio::test]
    async fn add_peer_hold_time_1_rejected() {
        let svc = make_grpc_service();
        assert!(
            svc.add_peer(tonic::Request::new(peer_with_hold_time(
                "10.0.0.1", 65001, 1
            )))
            .await
            .is_err()
        );
    }

    #[tokio::test]
    async fn add_peer_hold_time_2_rejected() {
        let svc = make_grpc_service();
        assert!(
            svc.add_peer(tonic::Request::new(peer_with_hold_time(
                "10.0.0.1", 65001, 2
            )))
            .await
            .is_err()
        );
    }

    #[tokio::test]
    async fn add_peer_hold_time_65536_rejected() {
        let svc = make_grpc_service();
        assert!(
            svc.add_peer(tonic::Request::new(peer_with_hold_time(
                "10.0.0.1", 65001, 65536
            )))
            .await
            .is_err()
        );
    }

    #[tokio::test]
    async fn add_peer_group_hold_time_90_accepted() {
        let svc = make_grpc_service();
        assert!(
            svc.add_peer_group(tonic::Request::new(peer_group_with_hold_time(90)))
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn add_peer_group_hold_time_1_rejected() {
        let svc = make_grpc_service();
        assert!(
            svc.add_peer_group(tonic::Request::new(peer_group_with_hold_time(1)))
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn add_peer_group_hold_time_65536_rejected() {
        let svc = make_grpc_service();
        assert!(
            svc.add_peer_group(tonic::Request::new(peer_group_with_hold_time(65536)))
                .await
                .is_err()
        );
    }

    // --- RPKI/BMP port validation ---

    #[tokio::test]
    async fn add_rpki_valid_port_accepted() {
        let svc = make_grpc_service();
        let result = svc
            .add_rpki(tonic::Request::new(api::AddRpkiRequest {
                address: "10.0.0.1".to_string(),
                port: 323,
                ..Default::default()
            }))
            .await;
        // May fail with AlreadyExists or succeed; either is not an InvalidArgument.
        assert!(
            result.is_ok()
                || result
                    .as_ref()
                    .err()
                    .is_some_and(|e| e.code() != tonic::Code::InvalidArgument)
        );
    }

    #[tokio::test]
    async fn add_rpki_port_zero_rejected() {
        let svc = make_grpc_service();
        let result = svc
            .add_rpki(tonic::Request::new(api::AddRpkiRequest {
                address: "10.0.0.1".to_string(),
                port: 0,
                ..Default::default()
            }))
            .await;
        assert!(result.is_err());
        assert_eq!(result.unwrap_err().code(), tonic::Code::InvalidArgument);
    }

    #[tokio::test]
    async fn add_rpki_port_65536_rejected() {
        let svc = make_grpc_service();
        let result = svc
            .add_rpki(tonic::Request::new(api::AddRpkiRequest {
                address: "10.0.0.1".to_string(),
                port: 65536,
                ..Default::default()
            }))
            .await;
        assert!(result.is_err());
        assert_eq!(result.unwrap_err().code(), tonic::Code::InvalidArgument);
    }

    #[tokio::test]
    async fn add_bmp_valid_port_accepted() {
        let svc = make_grpc_service();
        let result = svc
            .add_bmp(tonic::Request::new(api::AddBmpRequest {
                address: "10.0.0.1".to_string(),
                port: 4789,
                policy: api::add_bmp_request::MonitoringPolicy::Pre as i32,
                ..Default::default()
            }))
            .await;
        assert!(
            result.is_ok()
                || result
                    .as_ref()
                    .err()
                    .is_some_and(|e| e.code() != tonic::Code::InvalidArgument)
        );
    }

    #[tokio::test]
    async fn add_bmp_port_zero_rejected() {
        let svc = make_grpc_service();
        let result = svc
            .add_bmp(tonic::Request::new(api::AddBmpRequest {
                address: "10.0.0.1".to_string(),
                port: 0,
                policy: api::add_bmp_request::MonitoringPolicy::Pre as i32,
                ..Default::default()
            }))
            .await;
        assert!(result.is_err());
        assert_eq!(result.unwrap_err().code(), tonic::Code::InvalidArgument);
    }

    #[tokio::test]
    async fn add_bmp_port_65536_rejected() {
        let svc = make_grpc_service();
        let result = svc
            .add_bmp(tonic::Request::new(api::AddBmpRequest {
                address: "10.0.0.1".to_string(),
                port: 65536,
                policy: api::add_bmp_request::MonitoringPolicy::Pre as i32,
                ..Default::default()
            }))
            .await;
        assert!(result.is_err());
        assert_eq!(result.unwrap_err().code(), tonic::Code::InvalidArgument);
    }

    // --- remote_port validation ---

    fn peer_with_remote_port(addr: &str, asn: u32, remote_port: u32) -> api::AddPeerRequest {
        api::AddPeerRequest {
            peer: Some(api::Peer {
                conf: Some(api::PeerConf {
                    neighbor_address: addr.to_string(),
                    peer_asn: asn,
                    ..Default::default()
                }),
                transport: Some(api::Transport {
                    remote_port,
                    ..Default::default()
                }),
                ..Default::default()
            }),
        }
    }

    #[tokio::test]
    async fn add_peer_remote_port_zero_uses_default() {
        let svc = make_grpc_service();
        assert!(
            svc.add_peer(tonic::Request::new(peer_with_remote_port(
                "10.0.0.1", 65001, 0
            )))
            .await
            .is_ok()
        );
    }

    #[tokio::test]
    async fn add_peer_remote_port_179_accepted() {
        let svc = make_grpc_service();
        assert!(
            svc.add_peer(tonic::Request::new(peer_with_remote_port(
                "10.0.0.1", 65001, 179
            )))
            .await
            .is_ok()
        );
    }

    #[tokio::test]
    async fn add_peer_remote_port_65535_accepted() {
        let svc = make_grpc_service();
        assert!(
            svc.add_peer(tonic::Request::new(peer_with_remote_port(
                "10.0.0.1", 65001, 65535
            )))
            .await
            .is_ok()
        );
    }

    #[tokio::test]
    async fn add_peer_remote_port_65536_rejected() {
        let svc = make_grpc_service();
        assert!(
            svc.add_peer(tonic::Request::new(peer_with_remote_port(
                "10.0.0.1", 65001, 65536
            )))
            .await
            .is_err()
        );
    }

    // --- ttl_min validation ---

    fn peer_with_ttl_min(addr: &str, asn: u32, ttl_min: u32) -> api::AddPeerRequest {
        api::AddPeerRequest {
            peer: Some(api::Peer {
                conf: Some(api::PeerConf {
                    neighbor_address: addr.to_string(),
                    peer_asn: asn,
                    ..Default::default()
                }),
                ttl_security: Some(api::TtlSecurity {
                    enabled: true,
                    ttl_min,
                }),
                ..Default::default()
            }),
        }
    }

    fn peer_group_with_ttl_min(name: &str, ttl_min: u32) -> api::AddPeerGroupRequest {
        api::AddPeerGroupRequest {
            peer_group: Some(api::PeerGroup {
                conf: Some(api::PeerGroupConf {
                    peer_group_name: name.to_string(),
                    ..Default::default()
                }),
                ttl_security: Some(api::TtlSecurity {
                    enabled: true,
                    ttl_min,
                }),
                ..Default::default()
            }),
        }
    }

    #[tokio::test]
    async fn add_peer_ttl_min_255_accepted() {
        let svc = make_grpc_service();
        assert!(
            svc.add_peer(tonic::Request::new(peer_with_ttl_min(
                "10.0.0.1", 65001, 255
            )))
            .await
            .is_ok()
        );
    }

    #[tokio::test]
    async fn add_peer_ttl_min_1_accepted() {
        let svc = make_grpc_service();
        assert!(
            svc.add_peer(tonic::Request::new(peer_with_ttl_min("10.0.0.1", 65001, 1)))
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn add_peer_ttl_min_0_accepted() {
        let svc = make_grpc_service();
        assert!(
            svc.add_peer(tonic::Request::new(peer_with_ttl_min("10.0.0.1", 65001, 0)))
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn add_peer_ttl_min_256_rejected() {
        let svc = make_grpc_service();
        assert!(
            svc.add_peer(tonic::Request::new(peer_with_ttl_min(
                "10.0.0.1", 65001, 256
            )))
            .await
            .is_err()
        );
    }

    #[tokio::test]
    async fn add_peer_group_ttl_min_255_accepted() {
        let svc = make_grpc_service();
        assert!(
            svc.add_peer_group(tonic::Request::new(peer_group_with_ttl_min("g", 255)))
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn add_peer_group_ttl_min_256_rejected() {
        let svc = make_grpc_service();
        assert!(
            svc.add_peer_group(tonic::Request::new(peer_group_with_ttl_min("g", 256)))
                .await
                .is_err()
        );
    }

    // --- graceful_restart restart_time validation ---

    fn peer_with_gr_restart_time(addr: &str, asn: u32, restart_time: u32) -> api::AddPeerRequest {
        api::AddPeerRequest {
            peer: Some(api::Peer {
                conf: Some(api::PeerConf {
                    neighbor_address: addr.to_string(),
                    peer_asn: asn,
                    ..Default::default()
                }),
                graceful_restart: Some(api::GracefulRestart {
                    enabled: true,
                    restart_time,
                    ..Default::default()
                }),
                ..Default::default()
            }),
        }
    }

    fn peer_group_with_gr_restart_time(name: &str, restart_time: u32) -> api::AddPeerGroupRequest {
        api::AddPeerGroupRequest {
            peer_group: Some(api::PeerGroup {
                conf: Some(api::PeerGroupConf {
                    peer_group_name: name.to_string(),
                    ..Default::default()
                }),
                graceful_restart: Some(api::GracefulRestart {
                    enabled: true,
                    restart_time,
                    ..Default::default()
                }),
                ..Default::default()
            }),
        }
    }

    #[tokio::test]
    async fn add_peer_gr_restart_time_4095_accepted() {
        let svc = make_grpc_service();
        assert!(
            svc.add_peer(tonic::Request::new(peer_with_gr_restart_time(
                "10.0.0.1", 65001, 4095
            )))
            .await
            .is_ok()
        );
    }

    #[tokio::test]
    async fn add_peer_gr_restart_time_0_accepted() {
        let svc = make_grpc_service();
        assert!(
            svc.add_peer(tonic::Request::new(peer_with_gr_restart_time(
                "10.0.0.1", 65001, 0
            )))
            .await
            .is_ok()
        );
    }

    #[tokio::test]
    async fn add_peer_gr_restart_time_4096_rejected() {
        let svc = make_grpc_service();
        assert!(
            svc.add_peer(tonic::Request::new(peer_with_gr_restart_time(
                "10.0.0.1", 65001, 4096
            )))
            .await
            .is_err()
        );
    }

    #[tokio::test]
    async fn add_peer_group_gr_restart_time_4095_accepted() {
        let svc = make_grpc_service();
        assert!(
            svc.add_peer_group(tonic::Request::new(peer_group_with_gr_restart_time(
                "g", 4095
            )))
            .await
            .is_ok()
        );
    }

    #[tokio::test]
    async fn add_peer_group_gr_restart_time_4096_rejected() {
        let svc = make_grpc_service();
        assert!(
            svc.add_peer_group(tonic::Request::new(peer_group_with_gr_restart_time(
                "g", 4096
            )))
            .await
            .is_err()
        );
    }

    // --- LLGR stale_time validation ---

    fn ipv4_unicast_family() -> api::Family {
        api::Family {
            afi: api::family::Afi::Ip as i32,
            safi: api::family::Safi::Unicast as i32,
        }
    }

    fn peer_with_llgr_stale_time(addr: &str, asn: u32, stale_time: u32) -> api::AddPeerRequest {
        api::AddPeerRequest {
            peer: Some(api::Peer {
                conf: Some(api::PeerConf {
                    neighbor_address: addr.to_string(),
                    peer_asn: asn,
                    ..Default::default()
                }),
                afi_safis: vec![api::AfiSafi {
                    config: Some(api::AfiSafiConfig {
                        family: Some(ipv4_unicast_family()),
                        ..Default::default()
                    }),
                    long_lived_graceful_restart: Some(api::LongLivedGracefulRestart {
                        config: Some(api::LongLivedGracefulRestartConfig {
                            enabled: true,
                            restart_time: stale_time,
                        }),
                        ..Default::default()
                    }),
                    ..Default::default()
                }],
                ..Default::default()
            }),
        }
    }

    #[tokio::test]
    async fn add_peer_llgr_stale_time_max_accepted() {
        let svc = make_grpc_service();
        assert!(
            svc.add_peer(tonic::Request::new(peer_with_llgr_stale_time(
                "10.0.0.1", 65001, 0xFF_FFFF
            )))
            .await
            .is_ok()
        );
    }

    #[tokio::test]
    async fn add_peer_llgr_stale_time_overflow_rejected() {
        let svc = make_grpc_service();
        assert!(
            svc.add_peer(tonic::Request::new(peer_with_llgr_stale_time(
                "10.0.0.1", 65001, 0x100_0000
            )))
            .await
            .is_err()
        );
    }

    // --- auth_password length validation ---

    fn peer_with_auth_password(addr: &str, asn: u32, password: &str) -> api::AddPeerRequest {
        api::AddPeerRequest {
            peer: Some(api::Peer {
                conf: Some(api::PeerConf {
                    neighbor_address: addr.to_string(),
                    peer_asn: asn,
                    auth_password: password.to_string(),
                    ..Default::default()
                }),
                ..Default::default()
            }),
        }
    }

    fn peer_group_with_auth_password(name: &str, password: &str) -> api::AddPeerGroupRequest {
        api::AddPeerGroupRequest {
            peer_group: Some(api::PeerGroup {
                conf: Some(api::PeerGroupConf {
                    peer_group_name: name.to_string(),
                    auth_password: password.to_string(),
                    ..Default::default()
                }),
                ..Default::default()
            }),
        }
    }

    #[tokio::test]
    async fn add_peer_auth_password_80_bytes_accepted() {
        let svc = make_grpc_service();
        assert!(
            svc.add_peer(tonic::Request::new(peer_with_auth_password(
                "10.0.0.1",
                65001,
                &"a".repeat(80)
            )))
            .await
            .is_ok()
        );
    }

    #[tokio::test]
    async fn add_peer_auth_password_81_bytes_rejected() {
        let svc = make_grpc_service();
        assert!(
            svc.add_peer(tonic::Request::new(peer_with_auth_password(
                "10.0.0.1",
                65001,
                &"a".repeat(81)
            )))
            .await
            .is_err()
        );
    }

    #[tokio::test]
    async fn add_peer_group_auth_password_80_bytes_accepted() {
        let svc = make_grpc_service();
        assert!(
            svc.add_peer_group(tonic::Request::new(peer_group_with_auth_password(
                "g",
                &"a".repeat(80)
            )))
            .await
            .is_ok()
        );
    }

    #[tokio::test]
    async fn add_peer_group_auth_password_81_bytes_rejected() {
        let svc = make_grpc_service();
        assert!(
            svc.add_peer_group(tonic::Request::new(peer_group_with_auth_password(
                "g",
                &"a".repeat(81)
            )))
            .await
            .is_err()
        );
    }

    // --- multihop_ttl validation ---

    fn peer_with_multihop_ttl(addr: &str, asn: u32, ttl: u32) -> api::AddPeerRequest {
        api::AddPeerRequest {
            peer: Some(api::Peer {
                conf: Some(api::PeerConf {
                    neighbor_address: addr.to_string(),
                    peer_asn: asn,
                    ..Default::default()
                }),
                ebgp_multihop: Some(api::EbgpMultihop {
                    enabled: true,
                    multihop_ttl: ttl,
                }),
                ..Default::default()
            }),
        }
    }

    fn peer_group_with_multihop_ttl(name: &str, ttl: u32) -> api::AddPeerGroupRequest {
        api::AddPeerGroupRequest {
            peer_group: Some(api::PeerGroup {
                conf: Some(api::PeerGroupConf {
                    peer_group_name: name.to_string(),
                    ..Default::default()
                }),
                ebgp_multihop: Some(api::EbgpMultihop {
                    enabled: true,
                    multihop_ttl: ttl,
                }),
                ..Default::default()
            }),
        }
    }

    #[tokio::test]
    async fn add_peer_multihop_ttl_255_accepted() {
        let svc = make_grpc_service();
        assert!(
            svc.add_peer(tonic::Request::new(peer_with_multihop_ttl(
                "10.0.0.1", 65001, 255
            )))
            .await
            .is_ok()
        );
    }

    #[tokio::test]
    async fn add_peer_multihop_ttl_256_rejected() {
        let svc = make_grpc_service();
        assert!(
            svc.add_peer(tonic::Request::new(peer_with_multihop_ttl(
                "10.0.0.1", 65001, 256
            )))
            .await
            .is_err()
        );
    }

    #[tokio::test]
    async fn add_peer_group_multihop_ttl_255_accepted() {
        let svc = make_grpc_service();
        assert!(
            svc.add_peer_group(tonic::Request::new(peer_group_with_multihop_ttl("g", 255)))
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn add_peer_group_multihop_ttl_256_rejected() {
        let svc = make_grpc_service();
        assert!(
            svc.add_peer_group(tonic::Request::new(peer_group_with_multihop_ttl("g", 256)))
                .await
                .is_err()
        );
    }
    mod extended_nexthop {
        use super::*;
        use tokio::io::AsyncReadExt;

        fn frame(kind: u8, body: &[u8]) -> Vec<u8> {
            let mut wire = vec![0xff; 16];
            wire.extend_from_slice(&((19 + body.len()) as u16).to_be_bytes());
            wire.push(kind);
            wire.extend_from_slice(body);
            wire
        }

        async fn read_frame(stream: &mut TcpStream) -> Vec<u8> {
            let mut header = [0; 19];
            stream.read_exact(&mut header).await.unwrap();
            let len = u16::from_be_bytes([header[16], header[17]]) as usize;
            let mut wire = header.to_vec();
            wire.resize(len, 0);
            stream.read_exact(&mut wire[19..]).await.unwrap();
            wire
        }

        fn update(attrs: &[u8], reach: &[u8], withdrawn: &[u8]) -> Vec<u8> {
            let mut body = (withdrawn.len() as u16).to_be_bytes().to_vec();
            body.extend_from_slice(withdrawn);
            body.extend_from_slice(&(attrs.len() as u16).to_be_bytes());
            body.extend_from_slice(attrs);
            body.extend_from_slice(reach);
            frame(2, &body)
        }

        async fn wait_prefixes(tables: &TableHandle, peer: IpAddr, expected: u64) {
            tokio::time::timeout(Duration::from_secs(5), async {
                loop {
                    let stats = tables.collect_peer_stats(&[peer]);
                    if stats
                        .get(&peer)
                        .and_then(|s| s.get(&Family::IPV4))
                        .is_some_and(|s| s.received == expected && s.accepted == expected)
                    {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .expect("peer route counters did not converge");
        }

        #[tokio::test]
        async fn ipv4_session_receives_ipv6_nexthop_without_remote_capability() {
            for role in [crate::fsm::Role::Active, crate::fsm::Role::Passive] {
                let global = make_global();
                let tables = make_tables();
                let (mut client, server) = loopback_pair().await;
                let peer_addr = client.local_addr().unwrap().ip();
                {
                    let mut g = global.write().await;
                    g.asn = 65001;
                    g.router_id = "192.0.2.1".parse().unwrap();
                    let mut params = default_peer_params(peer_addr);
                    params.local_asn = 65001;
                    params.expected_remote_asn = 65001;
                    params.passive = true; // Do not initiate retries after test teardown.
                    params.families.insert(Family::IPV4, 0);
                    g.add_peer(params, None).unwrap();
                }
                let session = accept_connection(&global, &tables, server, role)
                    .await
                    .unwrap();
                let (active_tx, _active_rx) = mpsc::unbounded_channel();
                let task = tokio::spawn(session.run(global.clone(), active_tx));

                tokio::time::timeout(Duration::from_secs(5), async {
                    let open = bgp::PeerCodec::new()
                        .parse_message(&read_frame(&mut client).await)
                        .unwrap();
                    let bgp::ParsedMessage::Open(open) = open else {
                        panic!("expected OPEN")
                    };
                    assert!(
                        open.capability.iter().any(|c| matches!(c,
                            packet::Capability::ExtendedNexthop(tuples)
                                if tuples.contains(&(Family::IPV4, Family::AFI_IP6))
                        )),
                        "{role:?}: advertise RFC 8950 on IPv4 transport"
                    );

                    // The peer advertises IPv4 + AS4, but no Extended Nexthop
                    // capability. Our advertisement alone permits it to send us an
                    // IPv6 next hop; its advertisement would govern the reverse direction.
                    let remote_open = bgp::Message::Open(bgp::Open {
                        as_number: 65001,
                        holdtime: HoldTime::new(90).unwrap(),
                        router_id: u32::from("192.0.2.2".parse::<Ipv4Addr>().unwrap()),
                        capability: vec![
                            packet::Capability::MultiProtocol(Family::IPV4),
                            packet::Capability::FourOctetAsNumber(65001),
                        ],
                    });
                    let mut wire = bytes::BytesMut::new();
                    bgp::PeerCodec::new()
                        .encode_to(&remote_open, &mut wire)
                        .unwrap();
                    client.write_all(&wire).await.unwrap();
                    assert_eq!(read_frame(&mut client).await[18], 4); // KEEPALIVE
                    client.write_all(&frame(4, &[])).await.unwrap();
                })
                .await
                .expect("BGP handshake timed out");

                let next_hop: Ipv6Addr = "2001:db8::1234".parse().unwrap();
                // Hand-built wire fixture, independent of RustyBGP's UPDATE encoder.
                let mut common = vec![0x40, 1, 1, 0, 0x40, 2, 6, 2, 1];
                common.extend_from_slice(&65002u32.to_be_bytes());
                common.extend_from_slice(&[0x40, 5, 4, 0, 0, 0, 100]);
                let prefixes = [24, 198, 51, 100, 24, 203, 0, 113];
                let mut mp = vec![0, 1, 1, 16];
                mp.extend_from_slice(&next_hop.octets());
                mp.push(0);
                mp.extend_from_slice(&prefixes);
                let mut attrs = common.clone();
                attrs.extend_from_slice(&[0x80, 14, mp.len() as u8]);
                attrs.extend(mp);
                client.write_all(&update(&attrs, &[], &[])).await.unwrap();
                wait_prefixes(&tables, peer_addr, 2).await;
                let routes = tables.collect_paths(
                    table::TableQuery::AdjIn(peer_addr),
                    Family::IPV4,
                    vec![],
                    true,
                );
                assert_eq!(routes.len(), 2);
                for route in &routes {
                    assert_eq!(route.paths[0].nexthop, Some(bgp::Nexthop::V6(next_hop)));
                }
                let g = global.read().await;
                let peer: api::Peer = (&g.peers[&peer_addr].view(false)).into();
                assert!(
                    peer.state
                        .unwrap()
                        .local_cap
                        .iter()
                        .any(|c| matches!(c.cap, Some(api::capability::Cap::ExtendedNexthop(_))))
                );
                drop(g);

                // Legacy IPv4 NEXT_HOP announcements coexist on the same session.
                common.extend_from_slice(&[0x40, 3, 4, 192, 0, 2, 1]);
                let legacy = [24, 192, 0, 2];
                client
                    .write_all(&update(&common, &legacy, &[]))
                    .await
                    .unwrap();
                wait_prefixes(&tables, peer_addr, 3).await;

                let mut withdrawn = vec![0x80, 15, (3 + prefixes.len()) as u8, 0, 1, 1];
                withdrawn.extend(prefixes);
                client
                    .write_all(&update(&withdrawn, &[], &[]))
                    .await
                    .unwrap();
                wait_prefixes(&tables, peer_addr, 1).await;
                client.write_all(&update(&[], &[], &legacy)).await.unwrap();
                wait_prefixes(&tables, peer_addr, 0).await;
                drop(client);
                tokio::time::timeout(Duration::from_secs(5), task)
                    .await
                    .unwrap()
                    .unwrap();
            }
        }
    }
}

#[cfg(test)]
mod as_loop_tests {
    use super::*;

    fn as_path_attr(asns: &[u32]) -> bgp::Attribute {
        let mut data = Vec::new();
        data.push(bgp::Attribute::AS_PATH_TYPE_SEQ);
        data.push(asns.len() as u8);
        for asn in asns {
            data.extend_from_slice(&asn.to_be_bytes());
        }
        bgp::Attribute::new_with_bin(bgp::Attribute::AS_PATH, data).unwrap()
    }

    fn make_attr(asns: &[u32]) -> Arc<bgp::PathAttributes> {
        Arc::new(packet::PathAttributes::new(vec![as_path_attr(asns)]))
    }

    #[test]
    fn loop_detected_when_local_asn_in_path() {
        assert!(is_as_loop(&make_attr(&[65001, 65002]), 65001, 0));
    }

    #[test]
    fn no_loop_when_not_in_path() {
        assert!(!is_as_loop(&make_attr(&[65002, 65003]), 65001, 0));
    }

    #[test]
    fn confederation_loop_detected() {
        assert!(is_as_loop(&make_attr(&[65000, 65001]), 65001, 65000));
    }

    #[test]
    fn confederation_id_equal_to_local_asn_not_double_checked() {
        // When confederation_id == local_asn, the confederation check is skipped
        // (it would be redundant with the local_asn check).
        assert!(!is_as_loop(&make_attr(&[65002]), 65001, 65001));
    }

    #[test]
    fn no_as_path_attr_is_not_a_loop() {
        let attr = Arc::new(packet::PathAttributes::new(vec![
            bgp::Attribute::new_with_value(bgp::Attribute::ORIGIN, 0).unwrap(),
        ]));
        assert!(!is_as_loop(&attr, 65001, 0));
    }
}

#[cfg(test)]
mod local_pref_tests {
    use super::*;

    fn attr_with_codes(codes: &[u8]) -> Arc<packet::PathAttributes> {
        Arc::new(
            codes
                .iter()
                .map(|&code| packet::Attribute::new_with_value(code, 0).unwrap())
                .collect(),
        )
    }

    #[test]
    fn injects_default_when_absent() {
        let attr = attr_with_codes(&[packet::Attribute::ORIGIN]);
        let result = inject_local_pref_if_absent(attr);
        let lp = result
            .iter()
            .find(|a| a.code() == packet::Attribute::LOCAL_PREF);
        assert!(lp.is_some());
        assert_eq!(
            lp.unwrap().value().unwrap(),
            packet::Attribute::DEFAULT_LOCAL_PREF
        );
    }

    #[test]
    fn preserves_existing_local_pref() {
        let attr = Arc::new(packet::PathAttributes::new(vec![
            packet::Attribute::new_with_value(packet::Attribute::ORIGIN, 0).unwrap(),
            packet::Attribute::new_with_value(packet::Attribute::LOCAL_PREF, 200).unwrap(),
        ]));
        let result = inject_local_pref_if_absent(Arc::clone(&attr));
        assert!(Arc::ptr_eq(&result, &attr), "must return the same Arc");
        let lp = result
            .iter()
            .find(|a| a.code() == packet::Attribute::LOCAL_PREF);
        assert_eq!(lp.unwrap().value().unwrap(), 200);
    }

    #[test]
    fn insertion_preserves_attribute_order() {
        // ORIGIN(1), AS_PATH(2) — LOCAL_PREF(5) must be inserted in code order.
        let attr = attr_with_codes(&[packet::Attribute::ORIGIN, packet::Attribute::AS_PATH]);
        let result = inject_local_pref_if_absent(attr);
        let codes: Vec<u8> = result.iter().map(|a| a.code()).collect();
        assert!(
            codes.windows(2).all(|w| w[0] <= w[1]),
            "attributes out of order: {codes:?}"
        );
        assert!(codes.contains(&packet::Attribute::LOCAL_PREF));
    }

    #[test]
    fn no_allocation_when_already_present() {
        // Arc::ptr_eq confirms inject_local_pref_if_absent returns the original Arc.
        let attr = Arc::new(packet::PathAttributes::new(vec![
            packet::Attribute::new_with_value(packet::Attribute::LOCAL_PREF, 100).unwrap(),
        ]));
        let result = inject_local_pref_if_absent(Arc::clone(&attr));
        assert!(Arc::ptr_eq(&result, &attr));
    }
}

#[cfg(test)]
mod llgr_community_tests {
    use super::*;

    const LLGR_STALE: u32 = 0xffff_0006;

    fn community_attr(vals: &[u32]) -> packet::Attribute {
        let bin: Vec<u8> = vals.iter().flat_map(|v| v.to_be_bytes()).collect();
        packet::Attribute::new_with_bin(packet::Attribute::COMMUNITY, bin).unwrap()
    }

    fn has_community(attr: &Arc<packet::PathAttributes>, val: u32) -> bool {
        attr.iter()
            .find(|a| a.code() == packet::Attribute::COMMUNITY)
            .and_then(|a| a.binary())
            .is_some_and(|bin| {
                bin.chunks(4)
                    .any(|c| c.try_into().ok().map(u32::from_be_bytes) == Some(val))
            })
    }

    #[test]
    fn adds_community_when_none_present() {
        let attr = Arc::new(packet::PathAttributes::new(vec![
            packet::Attribute::new_with_value(packet::Attribute::ORIGIN, 0).unwrap(),
        ]));
        let result = with_llgr_stale_community(&attr);
        assert!(has_community(&result, LLGR_STALE));
    }

    #[test]
    fn appends_to_existing_community() {
        const OTHER: u32 = 0x0001_0002;
        let attr = Arc::new(packet::PathAttributes::new(vec![community_attr(&[OTHER])]));
        let result = with_llgr_stale_community(&attr);
        assert!(has_community(&result, LLGR_STALE));
        assert!(
            has_community(&result, OTHER),
            "existing community must be preserved"
        );
    }

    #[test]
    fn no_duplicate_when_already_tagged() {
        let attr = Arc::new(packet::PathAttributes::new(vec![community_attr(&[
            LLGR_STALE,
        ])]));
        let result = with_llgr_stale_community(&attr);
        assert!(Arc::ptr_eq(&result, &attr), "must return original Arc");
        let count = result
            .iter()
            .find(|a| a.code() == packet::Attribute::COMMUNITY)
            .and_then(|a| a.binary())
            .map(|bin| bin.chunks(4).count())
            .unwrap_or(0);
        assert_eq!(count, 1, "community must appear exactly once");
    }
}
