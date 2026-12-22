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

//! Graceful Restart state machines (RFC 4724 / RFC 9494).
//!
//! Pure logic — no async, no I/O. All types process events and return actions
//! that the driver translates into real I/O and table mutations.
//!
//! Two independent state machines live here:
//!
//! * [`GrState`] — **Helper side**, one instance per peer.  Preserves stale
//!   routes from a restarting remote peer until the peer reconnects and sends
//!   End-of-RIB, or the restart/LLGR stale timer expires.
//!
//! * [`RestartingDeferral`] — **Restarting Speaker side**, one global instance.
//!   Defers best-path selection for GR families until EOR is received from all
//!   configured helper peers, or the Selection Deferral Timer fires.
//!
//! # GrState state diagram
//!
//! G = the dropped session's GR families, L = its LLGR families, N = the
//! N-bit was negotiated in it (RFC 8538 §2).
//!
//!   Idle
//!     + SessionDropped { gr: Some(gp), llgr }
//!         output: [StartLlgrTimers(L - G)?  (RFC 9494 §4.2: at once),
//!                  StartTimer(gp.restart_time)]
//!         --> PeerRestarting { stale_families: G, llgr_running: L - G }
//!     + SessionDropped { gr: None, llgr: Some(lp) }
//!         output: [StartLlgrTimers(L)]
//!         --> LlgrStaling { remaining: L }
//!
//!   PeerRestarting  (remote peer has restarted; we are the helper)
//!     + SessionEstablished { gr_families, llgr_families }
//!         output: [StopTimer, DeleteStaleRoutes(stale - gr_families)?,
//!                  per flushed LLGR family: StopLlgrTimer,
//!                  DeleteLlgrStaleRoutes(flushed)?, StartStaleTimer?]
//!         an LLGR stale family is kept (its timer runs on) only with GR
//!         and the F bit in the new OPEN (RFC 9494 §4.2); the stale timer
//!         (RFC 8538 §4.1) is armed unless it already runs
//!         --> PeerReconnected, or Idle when nothing waits
//!     + TimerExpired, or StaleTimerExpired (then also StopTimer)
//!         per stale family: StartLlgrTimers / MarkLlgrStale when LLGR
//!         covers it, else DeleteStaleRoutes / DeleteGrOnlyStale
//!         --> LlgrStaling, or Idle
//!     + LlgrTimerExpired(f) for a running family
//!         output: [DeleteLlgrStaleRoutes([f])]
//!     + SessionDropped: see "consecutive restart" below
//!     + SessionEndedWithoutGr
//!         output: [StopTimer, StopStaleTimer?, DeleteStaleRoutes(stale)?,
//!                  StopLlgrTimers?, DeleteLlgrStaleRoutes(running)?] --> Idle
//!
//!   LlgrStaling  (GR timer expired; LLGR stale period running per family)
//!     + SessionEstablished { gr_families, llgr_families }
//!         as from PeerRestarting, for the LLGR families only
//!         --> PeerReconnected, or Idle when nothing is kept
//!     + LlgrTimerExpired(family)
//!         output: [DeleteLlgrStaleRoutes([family])]
//!         if remaining empty: --> Idle
//!         else:               --> LlgrStaling { remaining - family }
//!     + SessionDropped: no-op (timers keep running; session was already down)
//!     + SessionEndedWithoutGr
//!         output: [StopLlgrTimers, DeleteLlgrStaleRoutes(remaining)?] --> Idle
//!
//!   PeerReconnected  (remote peer reconnected; waiting for EOR per family)
//!     + EorReceived(family)
//!         output: [DeleteStaleRoutes([family])?  (GR stale),
//!                  StopLlgrTimer(family), DeleteLlgrStaleRoutes([family])?
//!                  (LLGR stale, RFC 9494 §4.2), StopStaleTimer?]
//!         if nothing waits: --> Idle
//!     + StaleTimerExpired
//!         output: [DeleteGrOnlyStale(gr_pending)?]  (RFC 8538 §4.1)
//!     + LlgrTimerExpired(family)
//!         output: [DeleteLlgrStaleRoutes([family])]; the family is
//!         remembered as expired (RFC 9494 §4.2)
//!     + SessionDropped: consecutive restart, see below
//!     + SessionEndedWithoutGr
//!         output: [StopStaleTimer?, DeleteStaleRoutes(gr_pending)?,
//!                  StopLlgrTimers?, DeleteLlgrStaleRoutes(llgr_pending)?]
//!         --> Idle
//!
//!   Consecutive restart (SessionDropped with GR from PeerRestarting or
//!   PeerReconnected)
//!     without N, after a re-establishment: [StopStaleTimer?,
//!       DeleteGrOnlyStale(gr_pending - L)?]  (RFC 4724 §4.2; RFC 9494 §4.2
//!       keeps those of the families the session covers with LLGR until
//!       their LLST expires); the stale timer stops only when none is kept
//!       (gr_pending - L = gr_pending), else it keeps running, not re-armed
//!       (RFC 8538 §4.1, §9); with N the stale routes and the running stale
//!       timer are kept (RFC 8538 §4.1, §9)
//!     [DropFamilies(expired)?]  (RFC 9494 §4.2: LLST expired during sync)
//!     LLGR families whose timer runs keep it, not updated, and are not
//!     deleted (RFC 9494 §4.2): [MarkLlgrStale(...)?]
//!     then as from Idle --> PeerRestarting, or LlgrStaling / Idle when
//!     no GR family is left
//!
//!   SessionEndedWithoutGr is only fed for a session that reached
//!   Established, and when the peer is disabled or deleted (the driver's
//!   purge). A connection that fails before Established feeds nothing: the
//!   restart / LLGR timers keep running (RFC 4724 §4.2).
//!
//!   All other (state, input) combinations are no-ops.

use fnv::{FnvHashMap, FnvHashSet};
use rustybgp_packet::bgp::Family;
use std::net::IpAddr;
use std::time::Duration;

/// GR parameters carried in a session-drop event.
pub(crate) struct GrParams {
    pub families: Vec<Family>,
    pub restart_time: Duration,
    /// The RFC 8538 §4.1 stale timer of this peer (neighbor
    /// `stale-routes-time`): the upper bound on how long stale routes are
    /// kept after the peer re-establishes.
    pub stale_time: Duration,
    /// Both sides advertised the N-bit in the session that dropped
    /// (RFC 8538 §2).
    pub n_bit: bool,
}

/// LLGR parameters: per-family stale times negotiated in the peer's OPEN.
pub(crate) struct LlgrParams {
    /// `(family, stale_time)` for each LLGR-negotiated family.
    pub families: Vec<(Family, Duration)>,
}

/// Events fed into the GR/LLGR state machine.
pub(crate) enum GrInput {
    /// The peer session dropped.
    ///
    /// `gr` is `Some` when GR was negotiated (provides families + restart_time).
    /// `llgr` is `Some` when LLGR was negotiated (provides per-family stale times).
    /// At least one of `gr` / `llgr` must be `Some`; both `None` is a no-op.
    SessionDropped {
        gr: Option<GrParams>,
        llgr: Option<LlgrParams>,
    },
    /// The peer reconnected and GR was re-negotiated for `gr_families`.
    /// The restart timer is stopped; the machine waits for EOR per family.
    /// `llgr_families` is the peer's LLGR capability in the new OPEN, as
    /// `(family, F bit)`; empty when the peer sent no LLGR capability or no
    /// GR capability (RFC 9494 §4.5).
    SessionEstablished {
        gr_families: Vec<Family>,
        llgr_families: Vec<(Family, bool)>,
    },
    /// End-of-RIB received for this family; stale routes for it can be removed.
    EorReceived(Family),
    /// The GR restart timer fired.
    TimerExpired,
    /// The LLGR stale timer for `family` fired.
    LlgrTimerExpired(Family),
    /// The RFC 8538 §4.1 stale timer fired.
    StaleTimerExpired,
    /// A session that reached Established ended and neither GR nor LLGR
    /// applies to the disconnect, or the peer was disabled or deleted (the
    /// driver purges its helper state). Never sent for a session that
    /// failed before Established: that one must leave the GR state alone.
    SessionEndedWithoutGr,
}

/// Actions the driver should perform in response to a GR/LLGR input.
pub(crate) enum GrOutput {
    /// Start (or restart) the GR restart timer with the given duration.
    StartTimer(Duration),
    /// Cancel the GR restart timer.
    StopTimer,
    /// Delete GR stale routes for the given families.
    DeleteStaleRoutes(Vec<Family>),
    /// Start per-family LLGR stale timers.
    ///
    /// The driver must also mark the source as LLGR stale and delete any
    /// routes that carry the NO_LLGR community (0xFFFF0007).
    StartLlgrTimers(Vec<(Family, Duration)>),
    /// Cancel all pending LLGR family timers.
    StopLlgrTimers,
    /// Delete LLGR stale routes for the given families (LLGR timer expired
    /// or peer reconnected during the LLGR stale period). LLGR stale is the
    /// Source flag we set, not a received LLGR_STALE community (RFC 9494
    /// §4.2 / §4.3).
    DeleteLlgrStaleRoutes(Vec<Family>),
    /// Cancel the LLGR stale timer of one family.
    StopLlgrTimer(Family),
    /// Start the RFC 8538 §4.1 stale timer with the given duration.
    StartStaleTimer(Duration),
    /// Cancel the RFC 8538 §4.1 stale timer.
    StopStaleTimer,
    /// Delete the GR stale routes of the given families that are not LLGR
    /// stale, except the paths of the Sources of the session that is ending
    /// (the driver passes those). Both flags are the Source's; a received
    /// LLGR_STALE community does not keep a GR stale route (RFC 8538 §4.1).
    DeleteGrOnlyStale(Vec<Family>),
    /// Delete every route of the peer in the given families.
    DropFamilies(Vec<Family>),
    /// Mark the peer's routes of the given families LLGR stale and delete
    /// its NO_LLGR routes, without starting a timer: the family's LLGR stale
    /// timer already runs.
    MarkLlgrStale(Vec<Family>),
}

enum Inner {
    /// No GR or LLGR in progress.
    Idle,
    /// Remote peer dropped; GR restart timer running. Stale routes have been marked.
    PeerRestarting {
        stale_families: Vec<Family>,
        /// LLGR stale times of the GR families, for the restart timer's
        /// expiry.
        llgr: Vec<(Family, Duration)>,
        /// Families whose LLGR stale timer already runs: those LLGR covers
        /// but GR does not (RFC 9494 §4.2), and those carried over from a
        /// re-establishment that ended before End-of-RIB.
        llgr_running: FnvHashSet<Family>,
        /// The RFC 8538 §4.1 stale timer runs (armed at an earlier
        /// re-establishment, kept across an N-bit restart).
        stale_timer_armed: bool,
        /// The stale timer to arm at the re-establishment.
        stale_time: Duration,
    },
    /// LLGR stale period: per-family timers running, source marked LLGR stale.
    LlgrStaling { remaining: FnvHashSet<Family> },
    /// Remote peer reconnected; waiting for EOR per family.
    PeerReconnected {
        /// GR stale families waiting for End-of-RIB.
        gr_pending: FnvHashSet<Family>,
        /// LLGR stale families waiting for End-of-RIB; their LLGR stale
        /// timer still runs (RFC 9494 §4.2).
        llgr_pending: FnvHashSet<Family>,
        /// Families whose LLGR stale timer expired before End-of-RIB: if
        /// the session resets before it, the rest of their routes go
        /// (RFC 9494 §4.2).
        llgr_expired: FnvHashSet<Family>,
        /// The RFC 8538 §4.1 stale timer runs.
        stale_timer_armed: bool,
    },
}

/// GR/LLGR helper state machine for a single BGP peer.
pub(crate) struct GrState {
    state: Inner,
}

/// What a session drop inherits from the state it interrupts.
#[derive(Default)]
struct Carried {
    /// GR stale families of the earlier restart still waiting.
    gr_stale: Vec<Family>,
    /// Families whose LLGR stale timer runs.
    llgr_running: FnvHashSet<Family>,
    /// Families whose LLGR stale timer expired before End-of-RIB.
    llgr_expired: FnvHashSet<Family>,
    /// The GR restart timer runs.
    restart_timer: bool,
    /// The RFC 8538 §4.1 stale timer runs.
    stale_timer_armed: bool,
}

impl Carried {
    fn from(state: Inner) -> Self {
        match state {
            Inner::Idle | Inner::LlgrStaling { .. } => Carried::default(),
            Inner::PeerRestarting {
                stale_families,
                llgr_running,
                stale_timer_armed,
                ..
            } => Carried {
                gr_stale: stale_families,
                llgr_running,
                llgr_expired: FnvHashSet::default(),
                restart_timer: true,
                stale_timer_armed,
            },
            Inner::PeerReconnected {
                gr_pending,
                llgr_pending,
                llgr_expired,
                stale_timer_armed,
            } => Carried {
                gr_stale: gr_pending.into_iter().collect(),
                llgr_running: llgr_pending,
                llgr_expired,
                restart_timer: false,
                stale_timer_armed,
            },
        }
    }
}

/// The families in `set`, in a stable order for the outputs.
fn sorted(set: &FnvHashSet<Family>) -> Vec<Family> {
    let mut v: Vec<Family> = set.iter().copied().collect();
    v.sort_unstable_by_key(|f| (f.afi(), f.safi()));
    v
}

impl GrState {
    pub(crate) fn new() -> Self {
        GrState { state: Inner::Idle }
    }

    /// Returns true while the remote peer is restarting or in the LLGR stale
    /// period (helper side: GR/LLGR timer running or waiting for EOR).
    pub(crate) fn is_peer_restarting(&self) -> bool {
        matches!(
            self.state,
            Inner::PeerRestarting { .. }
                | Inner::PeerReconnected { .. }
                | Inner::LlgrStaling { .. }
        )
    }

    pub(crate) fn process(&mut self, input: GrInput) -> Vec<GrOutput> {
        let state = std::mem::replace(&mut self.state, Inner::Idle);
        let (new_state, outputs) = match (state, input) {
            // LlgrStaling: session drop is a no-op (LLGR timers keep running;
            // the session was already down when LLGR started).
            (s @ Inner::LlgrStaling { .. }, GrInput::SessionDropped { .. }) => (s, vec![]),

            // Session drop with GR (from any non-LlgrStaling state).
            (state, GrInput::SessionDropped { gr: Some(gp), llgr }) => {
                Self::gr_drop(Carried::from(state), gp, llgr)
            }

            // Session drop with LLGR only (no GR): enter LLGR stale immediately.
            (
                state,
                GrInput::SessionDropped {
                    gr: None,
                    llgr: Some(lp),
                },
            ) => Self::llgr_drop(Carried::from(state), lp),

            // The GR restart timer expired.
            (
                Inner::PeerRestarting {
                    stale_families,
                    llgr,
                    llgr_running,
                    stale_timer_armed,
                    ..
                },
                GrInput::TimerExpired,
            ) => Self::restart_over(
                stale_families,
                llgr,
                llgr_running,
                stale_timer_armed,
                vec![],
            ),

            // RFC 8538 §4.1: the stale timer bounds the stale routes; it
            // expired while the peer restarts again (N-bit), which ends the
            // restart as the restart timer's expiry would.
            (
                Inner::PeerRestarting {
                    stale_families,
                    llgr,
                    llgr_running,
                    stale_timer_armed: true,
                    ..
                },
                GrInput::StaleTimerExpired,
            ) => Self::restart_over(
                stale_families,
                llgr,
                llgr_running,
                false,
                vec![GrOutput::StopTimer],
            ),

            // RFC 8538 §4.1: the stale timer expired before End-of-RIB: the
            // GR stale routes still held go. LLGR stale routes run on their
            // own timer (RFC 9494 §4.2).
            (
                Inner::PeerReconnected {
                    gr_pending,
                    llgr_pending,
                    llgr_expired,
                    stale_timer_armed: true,
                },
                GrInput::StaleTimerExpired,
            ) => {
                let mut outputs = vec![];
                if !gr_pending.is_empty() {
                    outputs.push(GrOutput::DeleteGrOnlyStale(sorted(&gr_pending)));
                }
                let new_state = if llgr_pending.is_empty() && llgr_expired.is_empty() {
                    Inner::Idle
                } else {
                    Inner::PeerReconnected {
                        gr_pending: FnvHashSet::default(),
                        llgr_pending,
                        llgr_expired,
                        stale_timer_armed: false,
                    }
                };
                (new_state, outputs)
            }

            // Peer reconnected while GR restart timer was running.
            (
                Inner::PeerRestarting {
                    stale_families,
                    llgr_running,
                    stale_timer_armed,
                    stale_time,
                    ..
                },
                GrInput::SessionEstablished {
                    gr_families,
                    llgr_families,
                },
            ) => {
                let gr_set: FnvHashSet<Family> = gr_families.into_iter().collect();
                let dropped: Vec<Family> = stale_families
                    .iter()
                    .filter(|f| !gr_set.contains(f))
                    .copied()
                    .collect();
                let mut outputs = vec![GrOutput::StopTimer];
                if !dropped.is_empty() {
                    outputs.push(GrOutput::DeleteStaleRoutes(dropped));
                }
                let llgr_pending =
                    Self::llgr_reconnect(llgr_running, &gr_set, &llgr_families, &mut outputs);
                let gr_pending: FnvHashSet<Family> = stale_families
                    .into_iter()
                    .filter(|f| gr_set.contains(f))
                    .collect();
                let mut armed = stale_timer_armed;
                // RFC 8538 §4.1: the stale timer starts when the session is
                // re-established; it is not re-armed while it runs (§9).
                if !armed && !gr_pending.is_empty() {
                    outputs.push(GrOutput::StartStaleTimer(stale_time));
                    armed = true;
                }
                let new_state = Self::reconnected(
                    gr_pending,
                    llgr_pending,
                    FnvHashSet::default(),
                    armed,
                    &mut outputs,
                );
                (new_state, outputs)
            }

            // Peer reconnected during LLGR stale period.
            (
                Inner::LlgrStaling { remaining },
                GrInput::SessionEstablished {
                    gr_families,
                    llgr_families,
                },
            ) => {
                let gr_set: FnvHashSet<Family> = gr_families.into_iter().collect();
                let mut outputs = vec![];
                let llgr_pending =
                    Self::llgr_reconnect(remaining, &gr_set, &llgr_families, &mut outputs);
                let new_state = Self::reconnected(
                    FnvHashSet::default(),
                    llgr_pending,
                    FnvHashSet::default(),
                    false,
                    &mut outputs,
                );
                (new_state, outputs)
            }

            // LLGR stale timer expired for one family.
            (Inner::LlgrStaling { mut remaining }, GrInput::LlgrTimerExpired(family)) => {
                remaining.remove(&family);
                let new_state = if remaining.is_empty() {
                    Inner::Idle
                } else {
                    Inner::LlgrStaling { remaining }
                };
                (
                    new_state,
                    vec![GrOutput::DeleteLlgrStaleRoutes(vec![family])],
                )
            }

            // RFC 9494 §4.2: the LLGR stale timer of a family expired while
            // its routes are being synchronized: the LLGR stale routes not
            // refreshed yet go. The family is remembered so that a reset
            // before End-of-RIB removes the rest.
            (
                Inner::PeerReconnected {
                    gr_pending,
                    mut llgr_pending,
                    mut llgr_expired,
                    stale_timer_armed,
                },
                GrInput::LlgrTimerExpired(family),
            ) if llgr_pending.contains(&family) => {
                llgr_pending.remove(&family);
                llgr_expired.insert(family);
                (
                    Inner::PeerReconnected {
                        gr_pending,
                        llgr_pending,
                        llgr_expired,
                        stale_timer_armed,
                    },
                    vec![GrOutput::DeleteLlgrStaleRoutes(vec![family])],
                )
            }

            // RFC 9494 §4.2: the LLGR stale timer of a family carried into
            // a restart expired: its LLGR stale routes go, and the family
            // does not get a new LLGR stale period when the restart timer
            // expires (the timer is not updated).
            //
            // Interpretation (RFC-C07): §4.2 says that while the session is
            // down, the LLST's expiry is treated like the Restart Time's,
            // and RFC 4724 §4.2 then deletes all stale routes. We read the
            // family's GR stale routes, those this restart marked, as still
            // in their own GR period: they stay until the restart timer
            // expires (at most the Restart Time, 4095 s) or End-of-RIB
            // removes them. Only the routes the expired LLST covered go
            // now.
            (
                Inner::PeerRestarting {
                    stale_families,
                    mut llgr,
                    mut llgr_running,
                    stale_timer_armed,
                    stale_time,
                },
                GrInput::LlgrTimerExpired(family),
            ) if llgr_running.contains(&family) => {
                llgr_running.remove(&family);
                llgr.retain(|(f, _)| *f != family);
                (
                    Inner::PeerRestarting {
                        stale_families,
                        llgr,
                        llgr_running,
                        stale_timer_armed,
                        stale_time,
                    },
                    vec![GrOutput::DeleteLlgrStaleRoutes(vec![family])],
                )
            }

            // End-of-RIB after the reconnect: delete that family's stale
            // routes. RFC 9494 §4.2: its LLGR stale timer stops now.
            (
                Inner::PeerReconnected {
                    mut gr_pending,
                    mut llgr_pending,
                    mut llgr_expired,
                    stale_timer_armed,
                },
                GrInput::EorReceived(family),
            ) => {
                let mut outputs = vec![];
                if gr_pending.remove(&family) {
                    outputs.push(GrOutput::DeleteStaleRoutes(vec![family]));
                }
                if llgr_pending.remove(&family) {
                    outputs.push(GrOutput::StopLlgrTimer(family));
                    outputs.push(GrOutput::DeleteLlgrStaleRoutes(vec![family]));
                }
                llgr_expired.remove(&family);
                let new_state = Self::reconnected(
                    gr_pending,
                    llgr_pending,
                    llgr_expired,
                    stale_timer_armed,
                    &mut outputs,
                );
                (new_state, outputs)
            }

            // RFC 4724 §4.2 / RFC 9494 §4.2: an Established session ended
            // and neither GR nor LLGR applies to its end, so the peer is not
            // restarting any more. Stop what still runs and delete what the
            // state still holds stale, then go Idle. The driver has already
            // dropped the families the session carried; this covers the
            // ones it did not, which would otherwise be left with no state
            // or timer to remove them.
            (
                Inner::PeerRestarting {
                    stale_families,
                    llgr_running,
                    stale_timer_armed,
                    ..
                },
                GrInput::SessionEndedWithoutGr,
            ) => {
                let mut outputs = vec![GrOutput::StopTimer];
                if stale_timer_armed {
                    outputs.push(GrOutput::StopStaleTimer);
                }
                if !stale_families.is_empty() {
                    outputs.push(GrOutput::DeleteStaleRoutes(stale_families));
                }
                if !llgr_running.is_empty() {
                    outputs.push(GrOutput::StopLlgrTimers);
                    outputs.push(GrOutput::DeleteLlgrStaleRoutes(sorted(&llgr_running)));
                }
                (Inner::Idle, outputs)
            }
            (Inner::LlgrStaling { remaining }, GrInput::SessionEndedWithoutGr) => {
                let mut outputs = vec![GrOutput::StopLlgrTimers];
                if !remaining.is_empty() {
                    outputs.push(GrOutput::DeleteLlgrStaleRoutes(sorted(&remaining)));
                }
                (Inner::Idle, outputs)
            }
            // The restart timer was stopped at SessionEstablished, but the
            // stale timer and the LLGR stale timers (RFC 9494 §4.2) still
            // run: stop them with the routes still waiting for End-of-RIB.
            (
                Inner::PeerReconnected {
                    gr_pending,
                    llgr_pending,
                    stale_timer_armed,
                    ..
                },
                GrInput::SessionEndedWithoutGr,
            ) => {
                let mut outputs = vec![];
                if stale_timer_armed {
                    outputs.push(GrOutput::StopStaleTimer);
                }
                if !gr_pending.is_empty() {
                    outputs.push(GrOutput::DeleteStaleRoutes(sorted(&gr_pending)));
                }
                if !llgr_pending.is_empty() {
                    outputs.push(GrOutput::StopLlgrTimers);
                    outputs.push(GrOutput::DeleteLlgrStaleRoutes(sorted(&llgr_pending)));
                }
                (Inner::Idle, outputs)
            }

            // All other combinations are no-ops.
            (state, _) => (state, vec![]),
        };
        self.state = new_state;
        outputs
    }

    /// A session with GR dropped while `prev` describes the restart in
    /// progress, if any.
    fn gr_drop(prev: Carried, gp: GrParams, llgr: Option<LlgrParams>) -> (Inner, Vec<GrOutput>) {
        let mut outputs = vec![];
        let mut armed = prev.stale_timer_armed;
        let llgr_families = llgr.map(|lp| lp.families).unwrap_or_default();
        if !gp.n_bit {
            // RFC 4724 §4.2 (RFC 8538 §4.1 keeps it for the case without
            // the N-bit): the peer restarted again before End-of-RIB, so
            // the routes still stale from the previous restart are
            // deleted.
            //
            // RFC 9494 §4.2 (RFC-C01): "in the case of consecutive
            // restarts, the previously marked stale routes MUST NOT be
            // deleted before the timer for the Long-Lived Stale Time
            // expires": a family this session covers with LLGR keeps them.
            // They stay stale on their Sources and enter the LLGR stale
            // period with the family (at once for an LLGR-only family, at
            // the restart timer's expiry otherwise).
            let gone: Vec<Family> = prev
                .gr_stale
                .iter()
                .filter(|f| !llgr_families.iter().any(|(l, _)| l == *f))
                .copied()
                .collect();
            // RFC 8538 §4.1 / §9 (RFC-C08): the stale timer that bounded
            // them stops only when none of them is kept. Otherwise it keeps
            // running and is not re-armed at the next re-establishment, as
            // under the N-bit: a peer that keeps restarting before
            // End-of-RIB cannot keep the kept routes as GR stale past it.
            if armed && gone.len() == prev.gr_stale.len() {
                outputs.push(GrOutput::StopStaleTimer);
                armed = false;
            }
            if !prev.restart_timer && !gone.is_empty() {
                outputs.push(GrOutput::DeleteGrOnlyStale(gone));
            }
        }
        // RFC 8538 §4.1 / §9: with the N-bit they are kept, and the stale
        // timer keeps running without being restarted.
        //
        // RFC 9494 §4.2: a family whose LLGR stale timer expired during the
        // synchronization that this reset interrupts loses its remaining
        // routes.
        let expired = sorted(&prev.llgr_expired);
        if !expired.is_empty() {
            outputs.push(GrOutput::DropFamilies(expired));
        }
        let stale_families: Vec<Family> = gp
            .families
            .iter()
            .filter(|f| !prev.llgr_expired.contains(f))
            .copied()
            .collect();
        let gr_set: FnvHashSet<Family> = gp.families.iter().copied().collect();
        let mut llgr_running = prev.llgr_running;
        let mut start = vec![];
        let mut mark = vec![];
        let mut llgr_of_gr = vec![];
        for (f, d) in llgr_families {
            if prev.llgr_expired.contains(&f) {
                continue;
            }
            if gr_set.contains(&f) {
                llgr_of_gr.push((f, d));
            } else if llgr_running.contains(&f) {
                // RFC 9494 §4.2: LLGR stale routes are not deleted before
                // their timer expires, and the timer is not updated.
                mark.push(f);
            } else {
                // RFC 9494 §4.2: a family that LLGR covers but GR does not
                // enters the LLGR stale period at once.
                start.push((f, d));
            }
        }
        if !start.is_empty() {
            llgr_running.extend(start.iter().map(|(f, _)| *f));
            outputs.push(GrOutput::StartLlgrTimers(start));
        }
        if !mark.is_empty() {
            outputs.push(GrOutput::MarkLlgrStale(mark));
        }
        if stale_families.is_empty() {
            if armed {
                outputs.push(GrOutput::StopStaleTimer);
            }
            if prev.restart_timer {
                outputs.push(GrOutput::StopTimer);
            }
            let new_state = if llgr_running.is_empty() {
                Inner::Idle
            } else {
                Inner::LlgrStaling {
                    remaining: llgr_running,
                }
            };
            return (new_state, outputs);
        }
        outputs.push(GrOutput::StartTimer(gp.restart_time));
        (
            Inner::PeerRestarting {
                stale_families,
                llgr: llgr_of_gr,
                llgr_running,
                stale_timer_armed: armed,
                stale_time: gp.stale_time,
            },
            outputs,
        )
    }

    /// A session with LLGR and no GR dropped: every LLGR family enters the
    /// LLGR stale period at once (RFC 9494 §4.2).
    fn llgr_drop(prev: Carried, lp: LlgrParams) -> (Inner, Vec<GrOutput>) {
        let mut outputs = vec![];
        if prev.restart_timer {
            outputs.push(GrOutput::StopTimer);
        }
        if prev.stale_timer_armed {
            outputs.push(GrOutput::StopStaleTimer);
        }
        let expired = sorted(&prev.llgr_expired);
        if !expired.is_empty() {
            outputs.push(GrOutput::DropFamilies(expired));
        }
        let mut remaining = prev.llgr_running.clone();
        let mut start = vec![];
        let mut mark = vec![];
        for (f, d) in lp.families {
            if prev.llgr_expired.contains(&f) {
                continue;
            }
            if prev.llgr_running.contains(&f) {
                // RFC 9494 §4.2: the timer that runs is not updated.
                mark.push(f);
            } else {
                start.push((f, d));
            }
            remaining.insert(f);
        }
        // The GR stale routes of a family LLGR does not cover now have no
        // timer left to remove them.
        let gr_only: Vec<Family> = prev
            .gr_stale
            .into_iter()
            .filter(|f| !remaining.contains(f))
            .collect();
        if !gr_only.is_empty() {
            outputs.push(GrOutput::DeleteGrOnlyStale(gr_only));
        }
        if !start.is_empty() {
            outputs.push(GrOutput::StartLlgrTimers(start));
        }
        if !mark.is_empty() {
            outputs.push(GrOutput::MarkLlgrStale(mark));
        }
        let new_state = if remaining.is_empty() {
            Inner::Idle
        } else {
            Inner::LlgrStaling { remaining }
        };
        (new_state, outputs)
    }

    /// The restart ended without a re-establishment (restart timer, or
    /// stale timer under the N-bit): each GR family's stale routes enter
    /// the LLGR stale period when LLGR covers it, or are deleted
    /// (RFC 4724 §4.2, RFC 9494 §4.2).
    fn restart_over(
        stale_families: Vec<Family>,
        llgr: Vec<(Family, Duration)>,
        mut llgr_running: FnvHashSet<Family>,
        stale_timer_armed: bool,
        mut outputs: Vec<GrOutput>,
    ) -> (Inner, Vec<GrOutput>) {
        let llgr: FnvHashMap<Family, Duration> = llgr.into_iter().collect();
        let (mut start, mut mark, mut gr_only, mut delete) = (vec![], vec![], vec![], vec![]);
        for f in stale_families {
            match (llgr.get(&f), llgr_running.contains(&f)) {
                // RFC 9494 §4.2: the LLGR stale timer that already runs
                // for the family (carried from an earlier restart) is not
                // updated; the new routes join it.
                (Some(_), true) => mark.push(f),
                (Some(d), false) => start.push((f, *d)),
                // The LLGR stale routes left from an earlier restart keep
                // their timer; the GR stale ones go.
                (None, true) => gr_only.push(f),
                (None, false) => delete.push(f),
            }
        }
        if stale_timer_armed {
            outputs.push(GrOutput::StopStaleTimer);
        }
        if !start.is_empty() {
            llgr_running.extend(start.iter().map(|(f, _)| *f));
            outputs.push(GrOutput::StartLlgrTimers(start));
        }
        if !mark.is_empty() {
            outputs.push(GrOutput::MarkLlgrStale(mark));
        }
        if !gr_only.is_empty() {
            outputs.push(GrOutput::DeleteGrOnlyStale(gr_only));
        }
        if !delete.is_empty() {
            outputs.push(GrOutput::DeleteStaleRoutes(delete));
        }
        let new_state = if llgr_running.is_empty() {
            Inner::Idle
        } else {
            Inner::LlgrStaling {
                remaining: llgr_running,
            }
        };
        (new_state, outputs)
    }

    /// RFC 9494 §4.2: at the re-establishment, the LLGR stale routes of a
    /// family are kept (and its timer keeps running, not updated) only when
    /// the new OPEN has GR for it and the F bit set for it in the LLGR
    /// capability; the others are deleted and their timers stopped.
    /// Returns the families kept.
    fn llgr_reconnect(
        running: FnvHashSet<Family>,
        gr_set: &FnvHashSet<Family>,
        llgr_families: &[(Family, bool)],
        outputs: &mut Vec<GrOutput>,
    ) -> FnvHashSet<Family> {
        let forwarding: FnvHashSet<Family> = llgr_families
            .iter()
            .filter(|(_, f_bit)| *f_bit)
            .map(|(f, _)| *f)
            .collect();
        let (keep, flush): (FnvHashSet<Family>, FnvHashSet<Family>) = running
            .into_iter()
            .partition(|f| gr_set.contains(f) && forwarding.contains(f));
        if !flush.is_empty() {
            let flush = sorted(&flush);
            outputs.extend(flush.iter().map(|f| GrOutput::StopLlgrTimer(*f)));
            outputs.push(GrOutput::DeleteLlgrStaleRoutes(flush));
        }
        keep
    }

    /// The state after a re-establishment or an End-of-RIB: Idle once
    /// nothing waits any more, with the stale timer stopped once no GR
    /// stale family is left for it.
    fn reconnected(
        gr_pending: FnvHashSet<Family>,
        llgr_pending: FnvHashSet<Family>,
        llgr_expired: FnvHashSet<Family>,
        mut stale_timer_armed: bool,
        outputs: &mut Vec<GrOutput>,
    ) -> Inner {
        if stale_timer_armed && gr_pending.is_empty() {
            outputs.push(GrOutput::StopStaleTimer);
            stale_timer_armed = false;
        }
        if gr_pending.is_empty() && llgr_pending.is_empty() && llgr_expired.is_empty() {
            Inner::Idle
        } else {
            Inner::PeerReconnected {
                gr_pending,
                llgr_pending,
                llgr_expired,
                stale_timer_armed,
            }
        }
    }
}

// ============================================================================
// Restarting Speaker deferral state machine (RFC 4724 §4.1)
// ============================================================================

/// Events for the Restarting Speaker deferral state machine.
pub(crate) enum RestartingInput {
    /// A peer session established.  `families` is the set of GR families
    /// negotiated in the OPEN; empty means this peer does not support GR.
    PeerEstablished(IpAddr, Vec<Family>),
    /// End-of-RIB received from `addr` for `family`.
    EorReceived(IpAddr, Family),
    /// The peer has no session left, and one of its sessions ended after
    /// reaching Established since the peer last (re)established. Not sent
    /// when only connections that failed before Established ended: the peer
    /// may still come up and send End-of-RIB (RFC 4724 §4.1). Also sent when
    /// the peer is deleted (DeletePeer or a config reload; E4), whether or
    /// not it ever established.
    PeerWithdrawn(IpAddr),
    /// The global Selection Deferral Timer expired.
    TimerExpired,
}

/// Actions the driver performs for the Restarting Speaker deferral machine.
pub(crate) enum RestartingOutput {
    /// Emitted from `new()`: set the table deferral flag for these families.
    DeferFamilies(Vec<Family>),
    /// Emitted from `new()` only: start the global Selection Deferral Timer.
    /// `None` means the timer is disabled (wait indefinitely for EOR).
    StartDeferralTimer(Option<Duration>),
    /// This family is fully acknowledged: clear its table flag and re-advertise.
    FamilyDeferralComplete(Family),
    /// All deferral is done.  Remaining families (non-empty only on timer expiry)
    /// need their table flags cleared; driver must then call `clear_restarting()`.
    EndDeferral(Vec<Family>),
}

// Restarting Speaker state diagram:
//
//   new(gr_peers={p:fams,...}) --> AwaitingStart
//     output: [DeferFamilies(all_families), StartDeferralTimer(duration)]
//     (RFC 4724 §4.1: the timer bounds the deferral from its creation, so
//     it also ends it when no GR peer ever reaches Established)
//
//   new(gr_peers={}) --> Completed  (no output)
//
//   AwaitingStart (no GR peer has established yet)
//     + PeerEstablished(addr, non-empty, known)
//         update pending[addr] = negotiated families
//         output: [FamilyDeferralComplete*]   (no second timer)
//         --> Deferring
//     + PeerWithdrawn(addr) | PeerEstablished(addr, [])
//         remove addr from pending; check newly-complete families
//         output: [FamilyDeferralComplete*]
//         if pending empty: output += [EndDeferral([])]  --> Completed
//         else:                                          --> AwaitingStart
//     + TimerExpired
//         output: [EndDeferral(remaining_families)]  --> Completed
//     + EorReceived: no-op
//
//   Deferring
//     + EorReceived(addr, fam)
//         remove fam from pending[addr] (drop entry if empty)
//         if fam no longer in any pending entry: output [FamilyDeferralComplete(fam)]
//         if pending empty: output += [EndDeferral([])]  --> Completed
//         else:                                          --> Deferring
//     + PeerWithdrawn(addr) | PeerEstablished(addr, [])
//         remove addr from pending; check newly-complete families
//         output: [FamilyDeferralComplete*]
//         if pending empty: output += [EndDeferral([])]  --> Completed
//         else:                                          --> Deferring
//     + TimerExpired
//         output: [EndDeferral(remaining_families)]  --> Completed
//
//   Completed: all inputs are no-ops

enum RestartingInner {
    AwaitingStart {
        pending: FnvHashMap<IpAddr, FnvHashSet<Family>>,
    },
    Deferring {
        pending: FnvHashMap<IpAddr, FnvHashSet<Family>>,
    },
    Completed,
}

/// Restarting Speaker Selection Deferral state machine (RFC 4724 §4.1).
///
/// Created at startup with the configured GR-capable peers.  Emits
/// `DeferFamilies` and `StartDeferralTimer` immediately so the driver can flag
/// the right table families before any peer connects and start the one
/// Selection_Deferral_Timer.  Advances to `Completed` once all expected EOR
/// has arrived or the timer fires.
pub(crate) struct RestartingDeferral {
    state: RestartingInner,
}

impl RestartingDeferral {
    /// Create the state machine.
    ///
    /// `gr_peers`: each peer's configured GR families (peers with an empty
    /// list are skipped).  Returns `(machine, outputs)`; unless the machine is
    /// already `Completed` (then there is no output), outputs are
    /// `DeferFamilies` followed by `StartDeferralTimer(duration)`.
    /// `duration`: how long the Selection Deferral Timer runs, measured from
    /// this call (RFC 4724 §4.1).  `None` disables the timer: EOR (or the
    /// peer's withdrawal) is then awaited indefinitely.
    pub(crate) fn new(
        gr_peers: FnvHashMap<IpAddr, Vec<Family>>,
        duration: Option<Duration>,
    ) -> (Self, Vec<RestartingOutput>) {
        let pending: FnvHashMap<IpAddr, FnvHashSet<Family>> = gr_peers
            .into_iter()
            .filter_map(|(addr, fams)| {
                if fams.is_empty() {
                    None
                } else {
                    Some((addr, fams.into_iter().collect()))
                }
            })
            .collect();

        if pending.is_empty() {
            return (
                Self {
                    state: RestartingInner::Completed,
                },
                vec![],
            );
        }

        let all_families: FnvHashSet<Family> = pending.values().flatten().copied().collect();
        let mut fam_vec: Vec<Family> = all_families.into_iter().collect();
        fam_vec.sort_unstable_by_key(|f| (f.afi(), f.safi()));

        // RFC 4724 §4.1: the Selection_Deferral_Timer is the upper bound on
        // the deferral, so it starts now, not when the first GR peer
        // establishes: a peer that never reaches Established must not hold
        // the deferral open.
        (
            Self {
                state: RestartingInner::AwaitingStart { pending },
            },
            vec![
                RestartingOutput::DeferFamilies(fam_vec),
                RestartingOutput::StartDeferralTimer(duration),
            ],
        )
    }

    pub(crate) fn is_completed(&self) -> bool {
        matches!(self.state, RestartingInner::Completed)
    }

    pub(crate) fn process(&mut self, input: RestartingInput) -> Vec<RestartingOutput> {
        let state = std::mem::replace(&mut self.state, RestartingInner::Completed);
        let (new_state, outputs) = match (state, input) {
            // AwaitingStart: first GR peer establishes -> transition to Deferring
            (
                RestartingInner::AwaitingStart { mut pending },
                RestartingInput::PeerEstablished(addr, families),
            ) => {
                if families.is_empty() {
                    let out = Self::remove_peer(&mut pending, addr);
                    Self::finish_awaiting(pending, out)
                } else if let std::collections::hash_map::Entry::Occupied(mut e) =
                    pending.entry(addr)
                {
                    let new_set: FnvHashSet<Family> = families.into_iter().collect();
                    let old_set = e.insert(new_set);
                    let removed: Vec<Family> = old_set
                        .iter()
                        .filter(|f| !e.get().contains(f))
                        .copied()
                        .collect();
                    // The timer has run since `new()`; the bound does not
                    // move (RFC 4724 §4.1).
                    let out = Self::complete_for(&pending, &removed);
                    (RestartingInner::Deferring { pending }, out)
                } else {
                    // Unknown peer: ignore
                    (RestartingInner::AwaitingStart { pending }, vec![])
                }
            }

            // AwaitingStart: peer withdrawn before any establish
            (
                RestartingInner::AwaitingStart { mut pending },
                RestartingInput::PeerWithdrawn(addr),
            ) => {
                let out = Self::remove_peer(&mut pending, addr);
                Self::finish_awaiting(pending, out)
            }

            // Deferring: EOR received for one family from one peer
            (
                RestartingInner::Deferring { mut pending },
                RestartingInput::EorReceived(addr, family),
            ) => {
                let mut out = vec![];
                if let Some(peer_set) = pending.get_mut(&addr) {
                    peer_set.remove(&family);
                    if peer_set.is_empty() {
                        pending.remove(&addr);
                    }
                    if !pending.values().any(|fs| fs.contains(&family)) {
                        out.push(RestartingOutput::FamilyDeferralComplete(family));
                    }
                }
                if pending.is_empty() {
                    out.push(RestartingOutput::EndDeferral(vec![]));
                    (RestartingInner::Completed, out)
                } else {
                    (RestartingInner::Deferring { pending }, out)
                }
            }

            // Deferring: peer established without GR or re-established with GR
            (
                RestartingInner::Deferring { mut pending },
                RestartingInput::PeerEstablished(addr, families),
            ) => {
                if families.is_empty() {
                    let out = Self::remove_peer(&mut pending, addr);
                    Self::finish_deferring(pending, out)
                } else if let std::collections::hash_map::Entry::Occupied(mut e) =
                    pending.entry(addr)
                {
                    // Update to negotiated families; emit completions for dropped families
                    let new_set: FnvHashSet<Family> = families.into_iter().collect();
                    let old_set = e.insert(new_set);
                    let removed: Vec<Family> = old_set
                        .iter()
                        .filter(|f| !e.get().contains(f))
                        .copied()
                        .collect();
                    let out = Self::complete_for(&pending, &removed);
                    (RestartingInner::Deferring { pending }, out)
                } else {
                    // Unknown peer: ignore
                    (RestartingInner::Deferring { pending }, vec![])
                }
            }

            // Deferring: peer dropped
            (RestartingInner::Deferring { mut pending }, RestartingInput::PeerWithdrawn(addr)) => {
                let out = Self::remove_peer(&mut pending, addr);
                Self::finish_deferring(pending, out)
            }

            // RFC 4724 §4.1: the timer fired; end all remaining deferral
            // immediately, whether or not any GR peer reached Established.
            (
                RestartingInner::AwaitingStart { pending } | RestartingInner::Deferring { pending },
                RestartingInput::TimerExpired,
            ) => {
                let remaining: Vec<Family> = pending
                    .into_values()
                    .flatten()
                    .collect::<FnvHashSet<Family>>()
                    .into_iter()
                    .collect();
                (
                    RestartingInner::Completed,
                    vec![RestartingOutput::EndDeferral(remaining)],
                )
            }

            // Completed: all inputs are no-ops
            (RestartingInner::Completed, _) => (RestartingInner::Completed, vec![]),

            // Everything else (EorReceived in AwaitingStart) is a no-op
            (state, _) => (state, vec![]),
        };
        self.state = new_state;
        outputs
    }

    /// Remove `addr` from `pending` and return `FamilyDeferralComplete` for
    /// each family no longer present in any remaining pending entry.
    fn remove_peer(
        pending: &mut FnvHashMap<IpAddr, FnvHashSet<Family>>,
        addr: IpAddr,
    ) -> Vec<RestartingOutput> {
        if let Some(removed_set) = pending.remove(&addr) {
            let candidates: Vec<Family> = removed_set.into_iter().collect();
            Self::complete_for(pending, &candidates)
        } else {
            vec![]
        }
    }

    /// For each family in `candidates` not found in any `pending` entry,
    /// emit `FamilyDeferralComplete`.
    fn complete_for(
        pending: &FnvHashMap<IpAddr, FnvHashSet<Family>>,
        candidates: &[Family],
    ) -> Vec<RestartingOutput> {
        candidates
            .iter()
            .filter(|f| !pending.values().any(|fs| fs.contains(f)))
            .map(|&f| RestartingOutput::FamilyDeferralComplete(f))
            .collect()
    }

    fn finish_awaiting(
        pending: FnvHashMap<IpAddr, FnvHashSet<Family>>,
        mut outputs: Vec<RestartingOutput>,
    ) -> (RestartingInner, Vec<RestartingOutput>) {
        if pending.is_empty() {
            outputs.push(RestartingOutput::EndDeferral(vec![]));
            (RestartingInner::Completed, outputs)
        } else {
            (RestartingInner::AwaitingStart { pending }, outputs)
        }
    }

    fn finish_deferring(
        pending: FnvHashMap<IpAddr, FnvHashSet<Family>>,
        mut outputs: Vec<RestartingOutput>,
    ) -> (RestartingInner, Vec<RestartingOutput>) {
        if pending.is_empty() {
            outputs.push(RestartingOutput::EndDeferral(vec![]));
            (RestartingInner::Completed, outputs)
        } else {
            (RestartingInner::Deferring { pending }, outputs)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ipv4() -> Family {
        Family::IPV4
    }

    fn ipv6() -> Family {
        Family::IPV6
    }

    fn restart_time() -> Duration {
        Duration::from_secs(120)
    }

    fn llgr_time() -> Duration {
        Duration::from_secs(3600)
    }

    fn drop_gr(gr: &mut GrState, families: Vec<Family>) -> Vec<GrOutput> {
        gr.process(GrInput::SessionDropped {
            gr: Some(GrParams {
                families,
                restart_time: restart_time(),
                stale_time: Duration::from_secs(360),
                n_bit: false,
            }),
            llgr: None,
        })
    }

    fn drop_gr_llgr(gr: &mut GrState, families: Vec<Family>) -> Vec<GrOutput> {
        gr.process(GrInput::SessionDropped {
            gr: Some(GrParams {
                families: families.clone(),
                restart_time: restart_time(),
                stale_time: Duration::from_secs(360),
                n_bit: false,
            }),
            llgr: Some(LlgrParams {
                families: families.into_iter().map(|f| (f, llgr_time())).collect(),
            }),
        })
    }

    fn drop_llgr_only(gr: &mut GrState, families: Vec<Family>) -> Vec<GrOutput> {
        gr.process(GrInput::SessionDropped {
            gr: None,
            llgr: Some(LlgrParams {
                families: families.into_iter().map(|f| (f, llgr_time())).collect(),
            }),
        })
    }

    /// The peer re-establishes with GR for `families` and an LLGR
    /// capability that has the F bit set for each of them, so that LLGR
    /// stale routes of those families are kept until End-of-RIB.
    fn establish(gr: &mut GrState, families: Vec<Family>) -> Vec<GrOutput> {
        let llgr_families = families.iter().map(|f| (*f, true)).collect();
        establish_llgr(gr, families, llgr_families)
    }

    /// The peer re-establishes with GR for `gr_families` and the LLGR
    /// capability `llgr_families` (`(family, F bit)`).
    fn establish_llgr(
        gr: &mut GrState,
        gr_families: Vec<Family>,
        llgr_families: Vec<(Family, bool)>,
    ) -> Vec<GrOutput> {
        gr.process(GrInput::SessionEstablished {
            gr_families,
            llgr_families,
        })
    }

    // =========================================================================
    // GR-only tests (existing behavior, updated API)
    // =========================================================================

    #[test]
    fn session_dropped_starts_timer() {
        let mut gr = GrState::new();
        let outputs = drop_gr(&mut gr, vec![ipv4()]);

        assert_eq!(outputs.len(), 1);
        assert!(matches!(&outputs[0], GrOutput::StartTimer(d) if *d == restart_time()));
        assert!(matches!(gr.state, Inner::PeerRestarting { .. }));
    }

    #[test]
    fn timer_expiry_deletes_stale_routes() {
        let mut gr = GrState::new();
        drop_gr(&mut gr, vec![ipv4()]);

        let outputs = gr.process(GrInput::TimerExpired);

        assert_eq!(outputs.len(), 1);
        assert!(matches!(&outputs[0], GrOutput::DeleteStaleRoutes(f) if f == &[ipv4()]));
        assert!(matches!(gr.state, Inner::Idle));
    }

    #[test]
    fn reconnect_stops_timer() {
        let mut gr = GrState::new();
        drop_gr(&mut gr, vec![ipv4()]);

        let outputs = establish(&mut gr, vec![ipv4()]);

        // RFC 8538 §4.1: the stale timer starts at the re-establishment.
        assert_eq!(outputs.len(), 2);
        assert!(matches!(outputs[0], GrOutput::StopTimer));
        assert!(matches!(outputs[1], GrOutput::StartStaleTimer(_)));
        assert!(matches!(gr.state, Inner::PeerReconnected { .. }));
    }

    #[test]
    fn eor_deletes_stale_routes() {
        let mut gr = GrState::new();
        drop_gr(&mut gr, vec![ipv4()]);
        establish(&mut gr, vec![ipv4()]);

        let outputs = gr.process(GrInput::EorReceived(ipv4()));

        // The stale timer stops with the last GR stale family.
        assert_eq!(outputs.len(), 2);
        assert!(matches!(&outputs[0], GrOutput::DeleteStaleRoutes(f) if f == &[ipv4()]));
        assert!(matches!(outputs[1], GrOutput::StopStaleTimer));
        assert!(matches!(gr.state, Inner::Idle));
    }

    #[test]
    fn partial_eor_stays_reconnected() {
        let mut gr = GrState::new();
        drop_gr(&mut gr, vec![ipv4(), ipv6()]);
        establish(&mut gr, vec![ipv4(), ipv6()]);

        let outputs = gr.process(GrInput::EorReceived(ipv4()));
        assert_eq!(outputs.len(), 1);
        assert!(matches!(&outputs[0], GrOutput::DeleteStaleRoutes(f) if f == &[ipv4()]));
        assert!(matches!(gr.state, Inner::PeerReconnected { .. }));

        let outputs = gr.process(GrInput::EorReceived(ipv6()));
        assert_eq!(outputs.len(), 2);
        assert!(matches!(&outputs[0], GrOutput::DeleteStaleRoutes(f) if f == &[ipv6()]));
        assert!(matches!(outputs[1], GrOutput::StopStaleTimer));
        assert!(matches!(gr.state, Inner::Idle));
    }

    #[test]
    fn eor_in_idle_is_noop() {
        let mut gr = GrState::new();
        let outputs = gr.process(GrInput::EorReceived(ipv4()));
        assert!(outputs.is_empty());
        assert!(matches!(gr.state, Inner::Idle));
    }

    #[test]
    fn session_dropped_again_during_restarting_restarts_gr() {
        let mut gr = GrState::new();
        drop_gr(&mut gr, vec![ipv4()]);

        let outputs = gr.process(GrInput::SessionDropped {
            gr: Some(GrParams {
                families: vec![ipv4(), ipv6()],
                restart_time: Duration::from_secs(60),
                stale_time: Duration::from_secs(360),
                n_bit: false,
            }),
            llgr: None,
        });

        assert_eq!(outputs.len(), 1);
        assert!(matches!(&outputs[0], GrOutput::StartTimer(d) if *d == Duration::from_secs(60)));
        assert!(matches!(gr.state, Inner::PeerRestarting { .. }));
    }

    #[test]
    fn reconnect_with_fewer_gr_families_deletes_dropped_families() {
        let mut gr = GrState::new();
        drop_gr(&mut gr, vec![ipv4(), ipv6()]);

        let outputs = establish(&mut gr, vec![ipv4()]);

        assert_eq!(outputs.len(), 3);
        assert!(matches!(outputs[0], GrOutput::StopTimer));
        assert!(matches!(&outputs[1], GrOutput::DeleteStaleRoutes(f) if f == &[ipv6()]));
        assert!(matches!(outputs[2], GrOutput::StartStaleTimer(_)));
        assert!(matches!(gr.state, Inner::PeerReconnected { .. }));
    }

    #[test]
    fn reconnect_with_no_gr_families_deletes_all_and_goes_idle() {
        let mut gr = GrState::new();
        drop_gr(&mut gr, vec![ipv4(), ipv6()]);

        let outputs = establish(&mut gr, vec![]);

        assert_eq!(outputs.len(), 2);
        assert!(matches!(outputs[0], GrOutput::StopTimer));
        assert!(matches!(&outputs[1], GrOutput::DeleteStaleRoutes(f) if f.len() == 2));
        assert!(matches!(gr.state, Inner::Idle));
    }

    #[test]
    fn session_dropped_during_waiting_eor_restarts_gr() {
        let mut gr = GrState::new();
        drop_gr(&mut gr, vec![ipv4()]);
        establish(&mut gr, vec![ipv4()]);
        assert!(matches!(gr.state, Inner::PeerReconnected { .. }));

        let outputs = drop_gr(&mut gr, vec![ipv4()]);

        // RFC 4724 §4.2: without the N-bit, the routes still stale from
        // the previous restart go, and the stale timer with them.
        assert_eq!(outputs.len(), 3);
        assert!(matches!(outputs[0], GrOutput::StopStaleTimer));
        assert!(matches!(&outputs[1], GrOutput::DeleteGrOnlyStale(f) if f == &[ipv4()]));
        assert!(matches!(outputs[2], GrOutput::StartTimer(d) if d == restart_time()));
        assert!(matches!(gr.state, Inner::PeerRestarting { .. }));
    }

    // =========================================================================
    // LLGR tests
    // =========================================================================

    #[test]
    fn gr_timer_expiry_with_llgr_starts_llgr_timers() {
        let mut gr = GrState::new();
        drop_gr_llgr(&mut gr, vec![ipv4()]);

        let outputs = gr.process(GrInput::TimerExpired);

        assert_eq!(outputs.len(), 1);
        assert!(
            matches!(&outputs[0], GrOutput::StartLlgrTimers(v) if v == &[(ipv4(), llgr_time())])
        );
        assert!(matches!(gr.state, Inner::LlgrStaling { .. }));
    }

    #[test]
    fn llgr_timer_expiry_deletes_llgr_stale_routes() {
        let mut gr = GrState::new();
        drop_gr_llgr(&mut gr, vec![ipv4()]);
        gr.process(GrInput::TimerExpired);

        let outputs = gr.process(GrInput::LlgrTimerExpired(ipv4()));

        assert_eq!(outputs.len(), 1);
        assert!(matches!(&outputs[0], GrOutput::DeleteLlgrStaleRoutes(f) if f == &[ipv4()]));
        assert!(matches!(gr.state, Inner::Idle));
    }

    #[test]
    fn llgr_partial_timer_stays_staling() {
        let mut gr = GrState::new();
        drop_gr_llgr(&mut gr, vec![ipv4(), ipv6()]);
        gr.process(GrInput::TimerExpired);

        let outputs = gr.process(GrInput::LlgrTimerExpired(ipv4()));
        assert!(matches!(&outputs[0], GrOutput::DeleteLlgrStaleRoutes(f) if f == &[ipv4()]));
        assert!(matches!(gr.state, Inner::LlgrStaling { .. }));

        let outputs = gr.process(GrInput::LlgrTimerExpired(ipv6()));
        assert!(matches!(&outputs[0], GrOutput::DeleteLlgrStaleRoutes(f) if f == &[ipv6()]));
        assert!(matches!(gr.state, Inner::Idle));
    }

    #[test]
    fn llgr_only_session_drop_enters_llgr_staling_directly() {
        let mut gr = GrState::new();
        let outputs = drop_llgr_only(&mut gr, vec![ipv4()]);

        assert_eq!(outputs.len(), 1);
        assert!(
            matches!(&outputs[0], GrOutput::StartLlgrTimers(v) if v == &[(ipv4(), llgr_time())])
        );
        assert!(matches!(gr.state, Inner::LlgrStaling { .. }));
    }

    #[test]
    fn session_drop_during_llgr_staling_is_noop() {
        let mut gr = GrState::new();
        drop_llgr_only(&mut gr, vec![ipv4()]);

        let outputs = gr.process(GrInput::SessionDropped {
            gr: None,
            llgr: Some(LlgrParams {
                families: vec![(ipv4(), llgr_time())],
            }),
        });

        assert!(outputs.is_empty());
        assert!(matches!(gr.state, Inner::LlgrStaling { .. }));
    }

    #[test]
    fn reconnect_during_llgr_keeps_timers_and_waits_for_eor() {
        // RFC 9494 §4.2: the LLST keeps running after the re-establishment.
        let mut gr = GrState::new();
        drop_gr_llgr(&mut gr, vec![ipv4()]);
        gr.process(GrInput::TimerExpired);

        let outputs = establish(&mut gr, vec![ipv4()]);

        assert!(outputs.is_empty());
        assert!(matches!(gr.state, Inner::PeerReconnected { .. }));
    }

    #[test]
    fn eor_after_llgr_reconnect_deletes_llgr_stale_routes() {
        let mut gr = GrState::new();
        drop_gr_llgr(&mut gr, vec![ipv4()]);
        gr.process(GrInput::TimerExpired);
        establish(&mut gr, vec![ipv4()]);

        let outputs = gr.process(GrInput::EorReceived(ipv4()));

        // RFC 9494 §4.2: End-of-RIB stops the family's LLST.
        assert_eq!(outputs.len(), 2);
        assert!(matches!(outputs[0], GrOutput::StopLlgrTimer(f) if f == ipv4()));
        assert!(matches!(&outputs[1], GrOutput::DeleteLlgrStaleRoutes(f) if f == &[ipv4()]));
        assert!(matches!(gr.state, Inner::Idle));
    }

    #[test]
    fn reconnect_during_llgr_with_no_gr_goes_idle() {
        let mut gr = GrState::new();
        drop_llgr_only(&mut gr, vec![ipv4()]);

        let outputs = establish(&mut gr, vec![]);

        // StopLlgrTimer + DeleteLlgrStaleRoutes for the remaining family (ipv4).
        assert_eq!(outputs.len(), 2);
        assert!(matches!(outputs[0], GrOutput::StopLlgrTimer(f) if f == ipv4()));
        assert!(matches!(&outputs[1], GrOutput::DeleteLlgrStaleRoutes(f) if f == &[ipv4()]));
        assert!(matches!(gr.state, Inner::Idle));
    }

    #[test]
    fn reconnect_during_llgr_with_partial_gr_deletes_other_families() {
        // RFC 4724 §4.2 / RFC 9494 §4.2: IPv4 and IPv6 are LLGR stale; the
        // new session negotiates GR for IPv6 only. IPv4 gets no EoR and its
        // timer is stopped, so its stale routes are deleted at once; IPv6
        // waits for EoR.
        for (label, llgr_only) in [("GR+LLGR", false), ("LLGR only", true)] {
            let mut gr = GrState::new();
            if llgr_only {
                drop_llgr_only(&mut gr, vec![ipv4(), ipv6()]);
            } else {
                drop_gr_llgr(&mut gr, vec![ipv4(), ipv6()]);
                gr.process(GrInput::TimerExpired);
            }

            let outputs = establish(&mut gr, vec![ipv6()]);
            assert_eq!(outputs.len(), 2, "{label}");
            assert!(
                matches!(outputs[0], GrOutput::StopLlgrTimer(f) if f == ipv4()),
                "{label}"
            );
            assert!(
                matches!(&outputs[1], GrOutput::DeleteLlgrStaleRoutes(f) if f == &[ipv4()]),
                "{label}"
            );
            assert!(matches!(gr.state, Inner::PeerReconnected { .. }), "{label}");

            // RFC 9494 §4.2: IPv6's LLST ran on until its End-of-RIB.
            let outputs = gr.process(GrInput::EorReceived(ipv6()));
            assert!(
                matches!(
                    &outputs[..],
                    [GrOutput::StopLlgrTimer(s), GrOutput::DeleteLlgrStaleRoutes(f)]
                        if *s == ipv6() && f == &[ipv6()]
                ),
                "{label}"
            );
            assert!(matches!(gr.state, Inner::Idle), "{label}");
        }
    }

    #[test]
    fn is_peer_restarting_true_in_llgr_staling() {
        let mut gr = GrState::new();
        drop_llgr_only(&mut gr, vec![ipv4()]);
        assert!(gr.is_peer_restarting());
    }

    #[test]
    fn llgr_only_reconnect_with_gr_families_eor_deletes_llgr_stale_routes() {
        // LLGR-only: LlgrStaling -> reconnect with GR families -> EOR
        // should delete LLGR stale routes (not GR stale routes).
        let mut gr = GrState::new();
        drop_llgr_only(&mut gr, vec![ipv4()]);

        // RFC 9494 §4.2: the LLST keeps running until End-of-RIB.
        let outputs = establish(&mut gr, vec![ipv4()]);
        assert!(outputs.is_empty());
        assert!(matches!(gr.state, Inner::PeerReconnected { .. }));

        let outputs = gr.process(GrInput::EorReceived(ipv4()));
        assert_eq!(outputs.len(), 2);
        assert!(matches!(outputs[0], GrOutput::StopLlgrTimer(f) if f == ipv4()));
        assert!(matches!(&outputs[1], GrOutput::DeleteLlgrStaleRoutes(f) if f == &[ipv4()]));
        assert!(matches!(gr.state, Inner::Idle));
    }

    #[test]
    fn gr_llgr_session_drop_during_restarting_resets_timer_with_new_params() {
        // GR+LLGR: second session drop while PeerRestarting{llgr:Some} must
        // reset the GR timer and carry the new LLGR params forward.
        let mut gr = GrState::new();
        drop_gr_llgr(&mut gr, vec![ipv4()]);
        assert!(matches!(gr.state, Inner::PeerRestarting { .. }));

        // Second drop with updated GR+LLGR params (e.g. different restart_time).
        let outputs = gr.process(GrInput::SessionDropped {
            gr: Some(GrParams {
                families: vec![ipv4(), ipv6()],
                restart_time: Duration::from_secs(60),
                stale_time: Duration::from_secs(360),
                n_bit: false,
            }),
            llgr: Some(LlgrParams {
                families: vec![(ipv4(), Duration::from_secs(7200))],
            }),
        });

        assert_eq!(outputs.len(), 1);
        assert!(matches!(&outputs[0], GrOutput::StartTimer(d) if *d == Duration::from_secs(60)));
        // Still in PeerRestarting; GR timer expiry should now use new LLGR params.
        assert!(matches!(gr.state, Inner::PeerRestarting { .. }));

        // Verify the new LLGR params survive by checking timer expiry output.
        // IPv6 has GR but no LLGR any more: its stale routes go
        // (RFC 4724 §4.2).
        let outputs = gr.process(GrInput::TimerExpired);
        assert_eq!(outputs.len(), 2);
        assert!(matches!(
            &outputs[0],
            GrOutput::StartLlgrTimers(v) if v == &[(ipv4(), Duration::from_secs(7200))]
        ));
        assert!(matches!(&outputs[1], GrOutput::DeleteStaleRoutes(f) if f == &[ipv6()]));
        assert!(matches!(gr.state, Inner::LlgrStaling { .. }));
    }

    // =========================================================================
    // SessionEndedWithoutGr (RFC 4724 §4.2)
    // =========================================================================

    fn end_without_gr(gr: &mut GrState) -> Vec<GrOutput> {
        gr.process(GrInput::SessionEndedWithoutGr)
    }

    fn family_set(families: &[Family]) -> FnvHashSet<Family> {
        families.iter().copied().collect()
    }

    #[test]
    fn session_ended_without_gr_in_idle_is_noop() {
        let mut gr = GrState::new();
        assert!(end_without_gr(&mut gr).is_empty());
        assert!(matches!(gr.state, Inner::Idle));
    }

    #[test]
    fn session_ended_without_gr_while_restarting_stops_timer_and_deletes_stale() {
        // Reachable only through the RFC-006 overlap: every establishment
        // feeds SessionEstablished (also while our own Selection Deferral
        // runs), which leaves PeerRestarting, so the state is back there at
        // this session's end only when another connection's GR drop was
        // processed after this session's establishment. This session's end
        // is the newer event, so GR is over and its stale routes go.
        for with_llgr in [false, true] {
            let mut gr = GrState::new();
            if with_llgr {
                drop_gr_llgr(&mut gr, vec![ipv4(), ipv6()]);
            } else {
                drop_gr(&mut gr, vec![ipv4(), ipv6()]);
            }

            let outputs = end_without_gr(&mut gr);

            assert_eq!(outputs.len(), 2, "llgr={with_llgr}");
            assert!(matches!(outputs[0], GrOutput::StopTimer));
            assert!(matches!(
                &outputs[1],
                GrOutput::DeleteStaleRoutes(f) if family_set(f) == family_set(&[ipv4(), ipv6()])
            ));
            assert!(matches!(gr.state, Inner::Idle));
            assert!(!gr.is_peer_restarting());
            // A timer task that already fired finds Idle: no LLGR start.
            assert!(gr.process(GrInput::TimerExpired).is_empty());
        }
    }

    #[test]
    fn session_ended_without_gr_during_llgr_stops_timers_and_deletes_llgr_stale() {
        let mut gr = GrState::new();
        drop_llgr_only(&mut gr, vec![ipv4(), ipv6()]);

        let outputs = end_without_gr(&mut gr);

        assert_eq!(outputs.len(), 2);
        assert!(matches!(outputs[0], GrOutput::StopLlgrTimers));
        assert!(matches!(
            &outputs[1],
            GrOutput::DeleteLlgrStaleRoutes(f) if family_set(f) == family_set(&[ipv4(), ipv6()])
        ));
        assert!(matches!(gr.state, Inner::Idle));
        assert!(gr.process(GrInput::LlgrTimerExpired(ipv4())).is_empty());
    }

    #[test]
    fn session_ended_without_gr_before_eor_deletes_pending_stale_and_goes_idle() {
        // RFC-011: our max-prefix Hard Reset (or any non-GR end) of the
        // reconnected session before End-of-RIB: GR is over.
        let mut gr = GrState::new();
        drop_gr(&mut gr, vec![ipv4(), ipv6()]);
        establish(&mut gr, vec![ipv4(), ipv6()]);
        // EoR already came for IPv4: only IPv6 is still tracked.
        gr.process(GrInput::EorReceived(ipv4()));
        assert!(gr.is_peer_restarting());

        let outputs = end_without_gr(&mut gr);

        // The stale timer still runs (RFC 8538 §4.1): it stops too.
        assert_eq!(outputs.len(), 2);
        assert!(matches!(outputs[0], GrOutput::StopStaleTimer));
        assert!(matches!(&outputs[1], GrOutput::DeleteStaleRoutes(f) if f == &[ipv6()]));
        assert!(matches!(gr.state, Inner::Idle));
        assert!(!gr.is_peer_restarting());
        assert!(gr.process(GrInput::EorReceived(ipv6())).is_empty());
    }

    #[test]
    fn session_ended_without_gr_before_eor_after_llgr_deletes_llgr_stale() {
        let mut gr = GrState::new();
        drop_llgr_only(&mut gr, vec![ipv4()]);
        establish(&mut gr, vec![ipv4()]);

        let outputs = end_without_gr(&mut gr);

        // RFC 9494 §4.2: the LLST still runs after the re-establishment.
        assert_eq!(outputs.len(), 2);
        assert!(matches!(outputs[0], GrOutput::StopLlgrTimers));
        assert!(matches!(&outputs[1], GrOutput::DeleteLlgrStaleRoutes(f) if f == &[ipv4()]));
        assert!(matches!(gr.state, Inner::Idle));
    }

    #[test]
    fn session_ended_without_gr_then_new_gr_drop_starts_a_new_cycle() {
        // QA: the reset leaves nothing behind that blocks the next restart.
        // The next GR drop arms the timer again, and its expiry (with and
        // without LLGR) deletes the stale routes / starts LLGR as usual.
        for with_llgr in [false, true] {
            let mut gr = GrState::new();
            drop_gr(&mut gr, vec![ipv4()]);
            establish(&mut gr, vec![ipv4()]);
            end_without_gr(&mut gr);
            assert!(matches!(gr.state, Inner::Idle), "llgr={with_llgr}");

            let outputs = if with_llgr {
                drop_gr_llgr(&mut gr, vec![ipv4()])
            } else {
                drop_gr(&mut gr, vec![ipv4()])
            };
            assert_eq!(outputs.len(), 1, "llgr={with_llgr}");
            assert!(matches!(&outputs[0], GrOutput::StartTimer(d) if *d == restart_time()));
            assert!(gr.is_peer_restarting());

            let outputs = gr.process(GrInput::TimerExpired);
            assert_eq!(outputs.len(), 1, "llgr={with_llgr}");
            if with_llgr {
                assert!(matches!(
                    &outputs[0],
                    GrOutput::StartLlgrTimers(v) if v == &[(ipv4(), llgr_time())]
                ));
                assert!(matches!(gr.state, Inner::LlgrStaling { .. }));
            } else {
                assert!(matches!(&outputs[0], GrOutput::DeleteStaleRoutes(f) if f == &[ipv4()]));
                assert!(matches!(gr.state, Inner::Idle));
            }
        }
    }

    // =========================================================================
    // Consecutive restarts, the RFC 8538 stale timer and LLGR across a
    // re-establishment (RFC-002, SEC-007, RFC-009)
    // =========================================================================

    fn stale_time() -> Duration {
        Duration::from_secs(360)
    }

    /// A drop with GR for `families` (N-bit `n_bit`) and LLGR for
    /// `llgr_families`.
    fn drop_n(
        gr: &mut GrState,
        families: Vec<Family>,
        llgr_families: Vec<Family>,
        n_bit: bool,
    ) -> Vec<GrOutput> {
        let llgr = if llgr_families.is_empty() {
            None
        } else {
            Some(LlgrParams {
                families: llgr_families
                    .into_iter()
                    .map(|f| (f, llgr_time()))
                    .collect(),
            })
        };
        gr.process(GrInput::SessionDropped {
            gr: Some(GrParams {
                families,
                restart_time: restart_time(),
                stale_time: stale_time(),
                n_bit,
            }),
            llgr,
        })
    }

    /// The families of every output `pick` selects, sorted.
    fn fams(outputs: &[GrOutput], pick: impl Fn(&GrOutput) -> Option<Vec<Family>>) -> Vec<Family> {
        let mut v: Vec<Family> = outputs.iter().filter_map(pick).flatten().collect();
        v.sort_unstable_by_key(|f| (f.afi(), f.safi()));
        v
    }

    fn gr_only_deleted(o: &[GrOutput]) -> Vec<Family> {
        fams(o, |o| match o {
            GrOutput::DeleteGrOnlyStale(f) => Some(f.clone()),
            _ => None,
        })
    }

    fn stale_deleted(o: &[GrOutput]) -> Vec<Family> {
        fams(o, |o| match o {
            GrOutput::DeleteStaleRoutes(f) => Some(f.clone()),
            _ => None,
        })
    }

    fn llgr_deleted(o: &[GrOutput]) -> Vec<Family> {
        fams(o, |o| match o {
            GrOutput::DeleteLlgrStaleRoutes(f) => Some(f.clone()),
            _ => None,
        })
    }

    fn llgr_started(o: &[GrOutput]) -> Vec<Family> {
        fams(o, |o| match o {
            GrOutput::StartLlgrTimers(f) => Some(f.iter().map(|(f, _)| *f).collect()),
            _ => None,
        })
    }

    fn llgr_marked(o: &[GrOutput]) -> Vec<Family> {
        fams(o, |o| match o {
            GrOutput::MarkLlgrStale(f) => Some(f.clone()),
            _ => None,
        })
    }

    fn families_dropped(o: &[GrOutput]) -> Vec<Family> {
        fams(o, |o| match o {
            GrOutput::DropFamilies(f) => Some(f.clone()),
            _ => None,
        })
    }

    /// The LLGR timers `o` stops; every one for `StopLlgrTimers`.
    fn llgr_stopped(o: &[GrOutput], running: &[Family]) -> Vec<Family> {
        fams(o, |o| match o {
            GrOutput::StopLlgrTimer(f) => Some(vec![*f]),
            GrOutput::StopLlgrTimers => Some(running.to_vec()),
            _ => None,
        })
    }

    fn stale_timer_starts(o: &[GrOutput]) -> usize {
        o.iter()
            .filter(|o| matches!(o, GrOutput::StartStaleTimer(d) if *d == stale_time()))
            .count()
    }

    fn stale_timer_stopped(o: &[GrOutput]) -> bool {
        o.iter().any(|o| matches!(o, GrOutput::StopStaleTimer))
    }

    fn restart_timer_started(o: &[GrOutput]) -> bool {
        o.iter()
            .any(|o| matches!(o, GrOutput::StartTimer(d) if *d == restart_time()))
    }

    #[test]
    fn consecutive_drop_without_n_deletes_previous_gr_stale() {
        // RFC 4724 §4.2 (as RFC 8538 §4.1 amends it): without the N-bit,
        // when the peer restarts again before End-of-RIB, the routes still
        // marked stale from the previous restart MUST be deleted. The
        // stale timer (armed at the re-establishment) stops with them.
        let mut gr = GrState::new();
        drop_n(&mut gr, vec![ipv4(), ipv6()], vec![], false);
        let out = establish(&mut gr, vec![ipv4(), ipv6()]);
        assert_eq!(stale_timer_starts(&out), 1, "stale timer not armed");

        let out = drop_n(&mut gr, vec![ipv4(), ipv6()], vec![], false);
        assert_eq!(gr_only_deleted(&out), vec![ipv4(), ipv6()]);
        assert!(
            stale_deleted(&out).is_empty(),
            "this session's routes go too"
        );
        assert!(stale_timer_stopped(&out));
        assert!(restart_timer_started(&out));
        assert!(gr.is_peer_restarting());
    }

    #[test]
    fn consecutive_drop_without_n_keeps_previous_stale_of_llgr_families() {
        // RFC 9494 §4.2 (RFC-C01): "in the case of consecutive restarts,
        // the previously marked stale routes MUST NOT be deleted before the
        // timer for the Long-Lived Stale Time expires". Without the N-bit,
        // the previous restart's stale routes go only in the families the
        // dropping session does not cover with LLGR (RFC 4724 §4.2); the
        // LLGR family keeps them, and they enter its LLGR stale period when
        // the restart timer expires.
        let mut gr = GrState::new();
        drop_n(&mut gr, vec![ipv4(), ipv6()], vec![ipv4()], false);
        establish(&mut gr, vec![ipv4(), ipv6()]);

        let out = drop_n(&mut gr, vec![ipv4(), ipv6()], vec![ipv4()], false);
        assert_eq!(
            gr_only_deleted(&out),
            vec![ipv6()],
            "previously stale routes of the LLGR family deleted"
        );
        assert!(stale_deleted(&out).is_empty());
        assert!(restart_timer_started(&out));

        // At the restart timer's expiry, IPv4 (covered by LLGR) enters the
        // LLGR stale period with them; IPv6 is deleted.
        let out = gr.process(GrInput::TimerExpired);
        assert_eq!(llgr_started(&out), vec![ipv4()]);
        assert_eq!(stale_deleted(&out), vec![ipv6()]);
        assert!(gr.is_peer_restarting());

        // A family the session covers with LLGR only (IPv6 here) keeps
        // them too: it enters the LLGR stale period at the drop.
        let mut gr = GrState::new();
        drop_n(&mut gr, vec![ipv4(), ipv6()], vec![], false);
        establish(&mut gr, vec![ipv4(), ipv6()]);
        let out = drop_n(&mut gr, vec![ipv4()], vec![ipv6()], false);
        assert_eq!(gr_only_deleted(&out), vec![ipv4()]);
        assert_eq!(llgr_started(&out), vec![ipv6()]);
    }

    #[test]
    fn consecutive_drops_without_n_keep_stale_timer_for_llgr_families() {
        // RFC 8538 §4.1 / §9 (RFC-C08): without the N-bit, a consecutive
        // restart keeps the previous restart's stale routes of a family the
        // session covers with LLGR (RFC 9494 §4.2). The stale timer armed
        // at the first re-establishment then keeps bounding them: it is not
        // stopped at the drops and not re-armed at the re-establishments,
        // so a peer that keeps flapping before End-of-RIB cannot keep them
        // for ever. Its expiry while the peer restarts ends the GR period:
        // they enter the LLGR stale period.
        let mut gr = GrState::new();
        let mut starts = stale_timer_starts(&drop_n(&mut gr, vec![ipv4()], vec![ipv4()], false));
        for cycle in 0..2 {
            starts += stale_timer_starts(&establish(&mut gr, vec![ipv4()]));
            let out = drop_n(&mut gr, vec![ipv4()], vec![ipv4()], false);
            assert!(
                !stale_timer_stopped(&out),
                "cycle {cycle}: the stale timer stopped at a consecutive drop"
            );
            assert!(gr_only_deleted(&out).is_empty());
            starts += stale_timer_starts(&out);
        }
        assert_eq!(starts, 1, "the stale timer re-armed");
        let out = gr.process(GrInput::StaleTimerExpired);
        assert!(out.iter().any(|o| matches!(o, GrOutput::StopTimer)));
        assert_eq!(llgr_started(&out), vec![ipv4()]);
        assert!(gr.is_peer_restarting(), "LLGR stale period");

        // A family the session does not cover with LLGR loses them, as
        // before; the timer still runs for the LLGR family.
        let mut gr = GrState::new();
        drop_n(&mut gr, vec![ipv4(), ipv6()], vec![ipv4()], false);
        establish(&mut gr, vec![ipv4(), ipv6()]);
        let out = drop_n(&mut gr, vec![ipv4(), ipv6()], vec![ipv4()], false);
        assert_eq!(gr_only_deleted(&out), vec![ipv6()]);
        assert!(!stale_timer_stopped(&out));

        // Nothing kept: the timer stops with them (RFC 4724 §4.2).
        let mut gr = GrState::new();
        drop_n(&mut gr, vec![ipv4()], vec![], false);
        establish(&mut gr, vec![ipv4()]);
        let out = drop_n(&mut gr, vec![ipv4()], vec![], false);
        assert_eq!(gr_only_deleted(&out), vec![ipv4()]);
        assert!(stale_timer_stopped(&out));
    }

    #[test]
    fn consecutive_drop_with_n_keeps_stale_and_stale_timer() {
        // RFC 8538 §4.1: with the N-bit the previously stale routes are
        // kept at a consecutive restart, and the stale timer is not
        // restarted (§9: repeated resets cannot keep them forever). Its
        // expiry while the peer is restarting ends the restart like the
        // restart timer.
        let mut gr = GrState::new();
        drop_n(&mut gr, vec![ipv4()], vec![], true);
        let out = establish(&mut gr, vec![ipv4()]);
        assert_eq!(stale_timer_starts(&out), 1, "stale timer not armed");

        let out = drop_n(&mut gr, vec![ipv4()], vec![], true);
        assert!(
            gr_only_deleted(&out).is_empty(),
            "{:?}",
            gr_only_deleted(&out)
        );
        assert!(stale_deleted(&out).is_empty());
        assert!(!stale_timer_stopped(&out), "stale timer stopped under N");
        assert!(restart_timer_started(&out), "Restart Time of the new OPEN");

        let out = gr.process(GrInput::StaleTimerExpired);
        assert!(out.iter().any(|o| matches!(o, GrOutput::StopTimer)));
        assert_eq!(stale_deleted(&out), vec![ipv4()]);
        assert!(!gr.is_peer_restarting());
        assert!(gr.process(GrInput::TimerExpired).is_empty());
    }

    #[test]
    fn stale_timer_armed_once_across_n_restarts() {
        // RFC 8538 §4.1 / §9: the stale timer is armed at the first
        // re-establishment and not re-armed by later ones while the peer
        // keeps restarting under the N-bit.
        let mut gr = GrState::new();
        let mut starts = 0;
        drop_n(&mut gr, vec![ipv4()], vec![], true);
        for _ in 0..3 {
            starts += stale_timer_starts(&establish(&mut gr, vec![ipv4()]));
            starts += stale_timer_starts(&drop_n(&mut gr, vec![ipv4()], vec![], true));
        }
        starts += stale_timer_starts(&establish(&mut gr, vec![ipv4()]));
        assert_eq!(starts, 1);
        // Without the N-bit the timer stops at each consecutive drop, so the
        // next re-establishment arms a new one.
        let mut gr = GrState::new();
        drop_n(&mut gr, vec![ipv4()], vec![], false);
        let mut starts = stale_timer_starts(&establish(&mut gr, vec![ipv4()]));
        drop_n(&mut gr, vec![ipv4()], vec![], false);
        starts += stale_timer_starts(&establish(&mut gr, vec![ipv4()]));
        assert_eq!(starts, 2);
    }

    #[test]
    fn stale_timer_expiry_deletes_gr_stale_only() {
        // RFC 8538 §4.1: the stale timer bounds the GR stale routes; the
        // LLGR stale ones run on their own timer (RFC 9494 §4.2). IPv4 is
        // GR stale, IPv6 is covered by LLGR only (so it is LLGR stale from
        // the drop on).
        let mut gr = GrState::new();
        drop_n(&mut gr, vec![ipv4()], vec![ipv6()], false);
        establish_llgr(&mut gr, vec![ipv4(), ipv6()], vec![(ipv6(), true)]);

        let out = gr.process(GrInput::StaleTimerExpired);
        assert_eq!(gr_only_deleted(&out), vec![ipv4()]);
        assert!(llgr_deleted(&out).is_empty());
        assert!(llgr_stopped(&out, &[ipv6()]).is_empty());
        assert!(gr.is_peer_restarting(), "IPv6 still waits for End-of-RIB");
        assert!(gr.process(GrInput::StaleTimerExpired).is_empty());
    }

    #[test]
    fn llst_keeps_running_after_reconnect_until_eor() {
        // RFC 9494 §4.2: the LLST timer keeps running after the session is
        // re-established and is not updated; End-of-RIB stops it.
        let mut gr = GrState::new();
        drop_gr_llgr(&mut gr, vec![ipv4()]);
        gr.process(GrInput::TimerExpired);

        let out = establish(&mut gr, vec![ipv4()]);
        assert!(llgr_stopped(&out, &[ipv4()]).is_empty(), "LLST stopped");
        assert!(llgr_deleted(&out).is_empty());
        assert!(gr.is_peer_restarting());

        let out = gr.process(GrInput::EorReceived(ipv4()));
        assert_eq!(llgr_stopped(&out, &[ipv4()]), vec![ipv4()]);
        assert_eq!(llgr_deleted(&out), vec![ipv4()]);
        assert!(!gr.is_peer_restarting());
    }

    #[test]
    fn eor_stops_only_that_family_llst() {
        // RFC 9494 §4.2: the LLST is stopped per family, on that family's
        // End-of-RIB.
        let mut gr = GrState::new();
        drop_llgr_only(&mut gr, vec![ipv4(), ipv6()]);
        establish(&mut gr, vec![ipv4(), ipv6()]);

        let out = gr.process(GrInput::EorReceived(ipv4()));
        assert_eq!(llgr_stopped(&out, &[ipv4(), ipv6()]), vec![ipv4()]);
        assert_eq!(llgr_deleted(&out), vec![ipv4()]);
        assert!(gr.is_peer_restarting());
    }

    #[test]
    fn llst_expiry_after_reconnect_deletes_unrefreshed_llgr_stale() {
        // RFC 9494 §4.2: when the LLST expires while the routes are being
        // synchronized, the LLGR stale routes not yet refreshed go.
        let mut gr = GrState::new();
        drop_llgr_only(&mut gr, vec![ipv4(), ipv6()]);
        establish(&mut gr, vec![ipv4(), ipv6()]);

        let out = gr.process(GrInput::LlgrTimerExpired(ipv4()));
        assert_eq!(llgr_deleted(&out), vec![ipv4()]);
        assert!(gr.is_peer_restarting(), "IPv6 still waits");
    }

    #[test]
    fn consecutive_drop_never_deletes_llgr_stale_before_llst() {
        // RFC 9494 §4.2: on a consecutive restart, LLGR stale routes MUST NOT
        // be deleted before their LLST expires, and the LLST is not
        // updated: the restart timer's expiry marks the new session's routes
        // LLGR stale under the running timer.
        for n_bit in [false, true] {
            let mut gr = GrState::new();
            drop_gr_llgr(&mut gr, vec![ipv4()]);
            gr.process(GrInput::TimerExpired);
            let out = establish(&mut gr, vec![ipv4()]);
            assert!(llgr_stopped(&out, &[ipv4()]).is_empty(), "N={n_bit}");

            let out = drop_n(&mut gr, vec![ipv4()], vec![ipv4()], n_bit);
            assert!(llgr_deleted(&out).is_empty(), "N={n_bit}");
            assert!(stale_deleted(&out).is_empty(), "N={n_bit}");
            assert!(llgr_stopped(&out, &[ipv4()]).is_empty(), "N={n_bit}");
            assert!(llgr_started(&out).is_empty(), "N={n_bit}: LLST restarted");

            let out = gr.process(GrInput::TimerExpired);
            assert!(llgr_deleted(&out).is_empty(), "N={n_bit}");
            assert!(stale_deleted(&out).is_empty(), "N={n_bit}");
            assert!(llgr_started(&out).is_empty(), "N={n_bit}: LLST updated");
            assert_eq!(llgr_marked(&out), vec![ipv4()], "N={n_bit}");

            let out = gr.process(GrInput::LlgrTimerExpired(ipv4()));
            assert_eq!(llgr_deleted(&out), vec![ipv4()], "N={n_bit}");
            assert!(!gr.is_peer_restarting(), "N={n_bit}");
        }
    }

    #[test]
    fn reset_before_sync_after_llst_expiry_drops_family() {
        // RFC 9494 §4.2: the LLST expired during the synchronization and
        // the session resets before End-of-RIB: the routes that remain for
        // that family are removed, not kept stale again.
        let mut gr = GrState::new();
        drop_llgr_only(&mut gr, vec![ipv4()]);
        establish(&mut gr, vec![ipv4()]);
        gr.process(GrInput::LlgrTimerExpired(ipv4()));

        let out = drop_n(&mut gr, vec![ipv4()], vec![ipv4()], false);
        assert_eq!(families_dropped(&out), vec![ipv4()]);
        assert!(llgr_started(&out).is_empty());
        assert!(!gr.is_peer_restarting(), "nothing left to restart");
        assert!(gr.process(GrInput::TimerExpired).is_empty());
    }

    #[test]
    fn reconnected_from_llgr_ended_without_gr_stops_llgr_timers() {
        // RFC 9494 §4.2 / RFC-002 coupling: the LLST runs on after the
        // re-establishment, so a non-GR end of that session must stop it
        // along with deleting the LLGR stale routes.
        let mut gr = GrState::new();
        drop_llgr_only(&mut gr, vec![ipv4()]);
        establish(&mut gr, vec![ipv4()]);

        let out = gr.process(GrInput::SessionEndedWithoutGr);
        assert_eq!(llgr_stopped(&out, &[ipv4()]), vec![ipv4()]);
        assert_eq!(llgr_deleted(&out), vec![ipv4()]);
        assert!(!gr.is_peer_restarting());
        assert!(gr.process(GrInput::LlgrTimerExpired(ipv4())).is_empty());
    }

    #[test]
    fn llgr_only_family_enters_llgr_at_drop() {
        // RFC 9494 §4.2 (SEC-007): a family that LLGR covers but GR does not
        // enters the LLGR stale period at once; the GR families wait for the
        // restart timer, whose expiry does not start the others again.
        let mut gr = GrState::new();
        let out = drop_n(&mut gr, vec![ipv4()], vec![ipv4(), ipv6()], false);
        assert!(restart_timer_started(&out));
        assert_eq!(llgr_started(&out), vec![ipv6()]);

        let out = gr.process(GrInput::TimerExpired);
        assert_eq!(llgr_started(&out), vec![ipv4()]);
        assert!(stale_deleted(&out).is_empty());
    }

    #[test]
    fn restart_expiry_deletes_gr_families_without_llgr() {
        // RFC 4724 §4.2 / RFC 9494 §4.2: when the restart timer expires,
        // the stale routes of a GR family that LLGR does not cover are
        // deleted; only the LLGR families enter the LLGR stale period.
        let mut gr = GrState::new();
        drop_n(&mut gr, vec![ipv4(), ipv6()], vec![ipv4()], false);
        let out = gr.process(GrInput::TimerExpired);
        assert_eq!(llgr_started(&out), vec![ipv4()]);
        assert_eq!(stale_deleted(&out), vec![ipv6()]);
    }

    #[test]
    fn llgr_reconnect_without_f_bit_flushes_family() {
        // RFC 9494 §4.2: once LLGR has begun, a family whose F bit is clear
        // in the new LLGR capability (or which it leaves out) has its stale
        // routes deleted at once; the others keep their LLST.
        let mut gr = GrState::new();
        drop_llgr_only(&mut gr, vec![ipv4(), ipv6()]);
        let out = establish_llgr(
            &mut gr,
            vec![ipv4(), ipv6()],
            vec![(ipv4(), true), (ipv6(), false)],
        );
        assert_eq!(llgr_stopped(&out, &[ipv4(), ipv6()]), vec![ipv6()]);
        assert_eq!(llgr_deleted(&out), vec![ipv6()]);
        assert!(gr.is_peer_restarting(), "IPv4 waits for End-of-RIB");

        // No LLGR capability at all: every family goes.
        let mut gr = GrState::new();
        drop_llgr_only(&mut gr, vec![ipv4(), ipv6()]);
        let out = establish_llgr(&mut gr, vec![ipv4(), ipv6()], vec![]);
        assert_eq!(llgr_stopped(&out, &[ipv4(), ipv6()]), vec![ipv4(), ipv6()]);
        assert_eq!(llgr_deleted(&out), vec![ipv4(), ipv6()]);
        assert!(!gr.is_peer_restarting());
    }

    #[test]
    fn llgr_reconnect_with_f_bit_keeps_until_eor() {
        // RFC 9494 §4.2: F set for the family in the new LLGR capability and
        // GR renegotiated for it: its LLGR stale routes stay, under the
        // running LLST, until End-of-RIB.
        let mut gr = GrState::new();
        drop_gr_llgr(&mut gr, vec![ipv4()]);
        gr.process(GrInput::TimerExpired);
        let out = establish_llgr(&mut gr, vec![ipv4()], vec![(ipv4(), true)]);
        assert!(out.is_empty(), "nothing deleted or stopped");
        assert!(gr.is_peer_restarting());
        let out = gr.process(GrInput::EorReceived(ipv4()));
        assert_eq!(llgr_deleted(&out), vec![ipv4()]);
        assert!(!gr.is_peer_restarting());
    }

    #[test]
    fn llgr_reconnect_without_gr_cap_flushes_all() {
        // RFC 9494 §4.2 / §4.5 (QA, plan §3 RFC-009): once LLGR has begun,
        // a new session without GR for a family deletes its LLGR stale
        // routes at once, even when the LLGR capability sets F for it (the
        // driver also drops an LLGR capability sent without GR, §4.5).
        // From LlgrStaling:
        let mut gr = GrState::new();
        drop_llgr_only(&mut gr, vec![ipv4(), ipv6()]);
        let out = establish_llgr(&mut gr, vec![], vec![(ipv4(), true), (ipv6(), true)]);
        assert_eq!(llgr_stopped(&out, &[ipv4(), ipv6()]), vec![ipv4(), ipv6()]);
        assert_eq!(llgr_deleted(&out), vec![ipv4(), ipv6()]);
        assert_eq!(stale_timer_starts(&out), 0);
        assert!(!gr.is_peer_restarting());

        // From PeerRestarting: IPv4 is GR stale, IPv6 (LLGR, not GR)
        // entered LLGR at the drop (SEC-007). Both go, and nothing waits.
        let mut gr = GrState::new();
        drop_n(&mut gr, vec![ipv4()], vec![ipv4(), ipv6()], false);
        let out = establish_llgr(&mut gr, vec![], vec![(ipv4(), true), (ipv6(), true)]);
        assert!(out.iter().any(|o| matches!(o, GrOutput::StopTimer)));
        assert_eq!(stale_deleted(&out), vec![ipv4()]);
        assert_eq!(llgr_stopped(&out, &[ipv6()]), vec![ipv6()]);
        assert_eq!(llgr_deleted(&out), vec![ipv6()]);
        assert_eq!(stale_timer_starts(&out), 0, "nothing left for it");
        assert!(!gr.is_peer_restarting());
    }

    // =========================================================================
    // RestartingDeferral tests
    // =========================================================================

    use std::net::{IpAddr, Ipv4Addr};

    fn peer(n: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, n))
    }

    fn make_deferral(
        peers: &[(IpAddr, Vec<Family>)],
    ) -> (RestartingDeferral, Vec<RestartingOutput>) {
        let map: FnvHashMap<IpAddr, Vec<Family>> = peers.iter().cloned().collect();
        RestartingDeferral::new(map, Some(Duration::from_secs(360)))
    }

    fn rd_deferred_families(outputs: &[RestartingOutput]) -> Vec<Family> {
        for o in outputs {
            if let RestartingOutput::DeferFamilies(v) = o {
                return v.clone();
            }
        }
        vec![]
    }

    fn rd_complete_families(outputs: &[RestartingOutput]) -> Vec<Family> {
        outputs
            .iter()
            .filter_map(|o| {
                if let RestartingOutput::FamilyDeferralComplete(f) = o {
                    Some(*f)
                } else {
                    None
                }
            })
            .collect()
    }

    fn rd_end_deferral(outputs: &[RestartingOutput]) -> Option<Vec<Family>> {
        for o in outputs {
            if let RestartingOutput::EndDeferral(v) = o {
                return Some(v.clone());
            }
        }
        None
    }

    fn has_start_timer(outputs: &[RestartingOutput]) -> bool {
        outputs
            .iter()
            .any(|o| matches!(o, RestartingOutput::StartDeferralTimer(_)))
    }

    #[test]
    fn rd_new_empty_peers_returns_completed() {
        let (rd, outputs) = make_deferral(&[]);
        assert!(outputs.is_empty());
        assert!(rd.is_completed());
    }

    #[test]
    fn rd_new_all_empty_families_returns_completed() {
        let (rd, outputs) = make_deferral(&[(peer(1), vec![])]);
        assert!(outputs.is_empty());
        assert!(rd.is_completed());
    }

    #[test]
    fn rd_new_single_peer_emits_defer_families() {
        let (rd, outputs) = make_deferral(&[(peer(1), vec![ipv4()])]);
        // DeferFamilies, then the Selection_Deferral_Timer (RFC-021).
        assert_eq!(outputs.len(), 2);
        assert_eq!(rd_deferred_families(&outputs), vec![ipv4()]);
        assert!(!rd.is_completed());
        assert!(matches!(rd.state, RestartingInner::AwaitingStart { .. }));
    }

    #[test]
    fn rd_new_two_peers_union_of_families() {
        let (rd, outputs) = make_deferral(&[(peer(1), vec![ipv4()]), (peer(2), vec![ipv6()])]);
        let mut fams = rd_deferred_families(&outputs);
        fams.sort_unstable_by_key(|f| (f.afi(), f.safi()));
        assert_eq!(fams, vec![ipv4(), ipv6()]);
        assert!(!rd.is_completed());
    }

    #[test]
    fn rd_awaiting_first_establish_moves_to_deferring() {
        // Until RFC-021 this started the timer; it now runs from `new()`.
        let (mut rd, outputs) = make_deferral(&[(peer(1), vec![ipv4()])]);
        assert!(matches!(
            outputs.last(),
            Some(RestartingOutput::StartDeferralTimer(Some(d))) if *d == Duration::from_secs(360)
        ));
        let outputs = rd.process(RestartingInput::PeerEstablished(peer(1), vec![ipv4()]));
        assert!(!has_start_timer(&outputs));
        assert!(matches!(rd.state, RestartingInner::Deferring { .. }));
    }

    #[test]
    fn rd_awaiting_unknown_peer_noop() {
        let (mut rd, _) = make_deferral(&[(peer(1), vec![ipv4()])]);
        let outputs = rd.process(RestartingInput::PeerEstablished(peer(9), vec![ipv4()]));
        assert!(outputs.is_empty());
        assert!(matches!(rd.state, RestartingInner::AwaitingStart { .. }));
    }

    #[test]
    fn rd_awaiting_withdraw_only_peer_completes() {
        let (mut rd, _) = make_deferral(&[(peer(1), vec![ipv4()])]);
        let outputs = rd.process(RestartingInput::PeerWithdrawn(peer(1)));
        let complete = rd_complete_families(&outputs);
        assert!(complete.contains(&ipv4()));
        assert!(rd_end_deferral(&outputs).is_some());
        assert!(rd.is_completed());
    }

    #[test]
    fn rd_awaiting_withdraw_one_of_two_stays_awaiting() {
        let (mut rd, _) = make_deferral(&[(peer(1), vec![ipv4()]), (peer(2), vec![ipv4()])]);
        let outputs = rd.process(RestartingInput::PeerWithdrawn(peer(1)));
        assert!(rd_complete_families(&outputs).is_empty());
        assert!(rd_end_deferral(&outputs).is_none());
        assert!(matches!(rd.state, RestartingInner::AwaitingStart { .. }));
    }

    #[test]
    fn rd_awaiting_establish_empty_families_same_as_withdraw() {
        let (mut rd, _) = make_deferral(&[(peer(1), vec![ipv4()])]);
        let outputs = rd.process(RestartingInput::PeerEstablished(peer(1), vec![]));
        assert!(rd_end_deferral(&outputs).is_some());
        assert!(rd.is_completed());
    }

    #[test]
    fn rd_awaiting_establish_negotiated_subset_emits_complete_for_dropped() {
        let (mut rd, _) = make_deferral(&[(peer(1), vec![ipv4(), ipv6()])]);
        let outputs = rd.process(RestartingInput::PeerEstablished(peer(1), vec![ipv4()]));
        let complete = rd_complete_families(&outputs);
        assert!(complete.contains(&ipv6()));
        assert!(!complete.contains(&ipv4()));
        // The timer already runs from `new()` (RFC-021).
        assert!(!has_start_timer(&outputs));
        assert!(matches!(rd.state, RestartingInner::Deferring { .. }));
    }

    #[test]
    fn rd_awaiting_timer_expired_ends_deferral() {
        // Was a no-op until RFC-021: nothing then bounded a deferral in
        // which no GR peer reached Established.
        let (mut rd, _) = make_deferral(&[(peer(1), vec![ipv4()])]);
        let outputs = rd.process(RestartingInput::TimerExpired);
        assert_eq!(rd_end_deferral(&outputs), Some(vec![ipv4()]));
        assert!(rd.is_completed());
    }

    /// The Selection_Deferral_Timer that `new()` asks the driver to start.
    fn rd_start_timer(outputs: &[RestartingOutput]) -> Option<Option<Duration>> {
        outputs.iter().find_map(|o| match o {
            RestartingOutput::StartDeferralTimer(d) => Some(*d),
            _ => None,
        })
    }

    #[test]
    fn rd_timer_from_creation_ends_deferral_of_peers_never_established() {
        // RFC-021, RFC 4724 §4.1: the Selection_Deferral_Timer bounds the
        // deferral from the moment it is created. GR peers that never reach
        // Established (an OPEN that always fails, a TCP connect that never
        // succeeds) must not hold the deferred families forever.
        let (mut rd, outputs) =
            make_deferral(&[(peer(1), vec![ipv4(), ipv6()]), (peer(2), vec![ipv4()])]);
        assert_eq!(
            rd_start_timer(&outputs),
            Some(Some(Duration::from_secs(360))),
            "Selection_Deferral_Timer not started at creation"
        );
        let outputs = rd.process(RestartingInput::TimerExpired);
        let mut remaining = rd_end_deferral(&outputs).expect("timer expiry ignored");
        remaining.sort_unstable_by_key(|f| (f.afi(), f.safi()));
        assert_eq!(remaining, vec![ipv4(), ipv6()]);
        assert!(rd.is_completed());
    }

    #[test]
    fn rd_first_establish_keeps_the_creation_timer() {
        // RFC-021: one timer, started at creation. The first GR peer that
        // establishes must not start a second one, which would move the
        // bound to "first establishment + duration".
        let (mut rd, outputs) = make_deferral(&[(peer(1), vec![ipv4()]), (peer(2), vec![ipv6()])]);
        assert!(has_start_timer(&outputs), "timer not started at creation");
        let outputs = rd.process(RestartingInput::PeerEstablished(peer(1), vec![ipv4()]));
        assert!(!has_start_timer(&outputs), "second timer started");
        assert!(matches!(rd.state, RestartingInner::Deferring { .. }));
        let outputs = rd.process(RestartingInput::TimerExpired);
        let mut remaining = rd_end_deferral(&outputs).expect("timer expiry ignored");
        remaining.sort_unstable_by_key(|f| (f.afi(), f.safi()));
        assert_eq!(remaining, vec![ipv4(), ipv6()]);
        assert!(rd.is_completed());
    }

    #[test]
    fn rd_disabled_timer_is_reported_at_creation() {
        // `stale_routes_time = 0` (duration `None`): no timer; the deferral
        // ends only when every pending peer sent End-of-RIB or withdrew.
        let map: FnvHashMap<IpAddr, Vec<Family>> = [(peer(1), vec![ipv4()])].into_iter().collect();
        let (mut rd, outputs) = RestartingDeferral::new(map, None);
        assert_eq!(rd_start_timer(&outputs), Some(None));
        let outputs = rd.process(RestartingInput::PeerEstablished(peer(1), vec![ipv4()]));
        assert!(!has_start_timer(&outputs));
        let outputs = rd.process(RestartingInput::EorReceived(peer(1), ipv4()));
        assert_eq!(rd_end_deferral(&outputs), Some(vec![]));
        assert!(rd.is_completed());
    }

    #[test]
    fn rd_deferring_eor_single_peer_single_family_completes() {
        let (mut rd, _) = make_deferral(&[(peer(1), vec![ipv4()])]);
        rd.process(RestartingInput::PeerEstablished(peer(1), vec![ipv4()]));

        let outputs = rd.process(RestartingInput::EorReceived(peer(1), ipv4()));
        assert!(rd_complete_families(&outputs).contains(&ipv4()));
        assert!(rd_end_deferral(&outputs).is_some());
        assert!(rd.is_completed());
    }

    #[test]
    fn rd_deferring_partial_eor_stays_deferring() {
        let (mut rd, _) = make_deferral(&[(peer(1), vec![ipv4(), ipv6()])]);
        rd.process(RestartingInput::PeerEstablished(
            peer(1),
            vec![ipv4(), ipv6()],
        ));

        let outputs = rd.process(RestartingInput::EorReceived(peer(1), ipv4()));
        assert!(rd_complete_families(&outputs).contains(&ipv4()));
        assert!(rd_end_deferral(&outputs).is_none());
        assert!(matches!(rd.state, RestartingInner::Deferring { .. }));

        let outputs = rd.process(RestartingInput::EorReceived(peer(1), ipv6()));
        assert!(rd_complete_families(&outputs).contains(&ipv6()));
        assert!(rd_end_deferral(&outputs).is_some());
        assert!(rd.is_completed());
    }

    #[test]
    fn rd_deferring_shared_family_waits_for_all_peers() {
        let (mut rd, _) = make_deferral(&[(peer(1), vec![ipv4()]), (peer(2), vec![ipv4()])]);
        rd.process(RestartingInput::PeerEstablished(peer(1), vec![ipv4()]));
        rd.process(RestartingInput::PeerEstablished(peer(2), vec![ipv4()]));

        let outputs = rd.process(RestartingInput::EorReceived(peer(1), ipv4()));
        assert!(rd_complete_families(&outputs).is_empty());
        assert!(rd_end_deferral(&outputs).is_none());
        assert!(matches!(rd.state, RestartingInner::Deferring { .. }));

        let outputs = rd.process(RestartingInput::EorReceived(peer(2), ipv4()));
        assert!(rd_complete_families(&outputs).contains(&ipv4()));
        assert!(rd_end_deferral(&outputs).is_some());
        assert!(rd.is_completed());
    }

    #[test]
    fn rd_deferring_withdraw_frees_exclusive_family() {
        let (mut rd, _) = make_deferral(&[(peer(1), vec![ipv4()]), (peer(2), vec![ipv6()])]);
        rd.process(RestartingInput::PeerEstablished(peer(1), vec![ipv4()]));
        rd.process(RestartingInput::PeerEstablished(peer(2), vec![ipv6()]));

        let outputs = rd.process(RestartingInput::PeerWithdrawn(peer(2)));
        assert!(rd_complete_families(&outputs).contains(&ipv6()));
        assert!(rd_end_deferral(&outputs).is_none());
        assert!(matches!(rd.state, RestartingInner::Deferring { .. }));
    }

    #[test]
    fn rd_deferring_withdraw_last_peer_completes() {
        let (mut rd, _) = make_deferral(&[(peer(1), vec![ipv4()])]);
        rd.process(RestartingInput::PeerEstablished(peer(1), vec![ipv4()]));

        let outputs = rd.process(RestartingInput::PeerWithdrawn(peer(1)));
        assert!(rd_complete_families(&outputs).contains(&ipv4()));
        assert!(rd_end_deferral(&outputs).is_some());
        assert!(rd.is_completed());
    }

    #[test]
    fn rd_deferring_timer_expired_ends_remaining() {
        let (mut rd, _) = make_deferral(&[(peer(1), vec![ipv4(), ipv6()])]);
        rd.process(RestartingInput::PeerEstablished(
            peer(1),
            vec![ipv4(), ipv6()],
        ));
        rd.process(RestartingInput::EorReceived(peer(1), ipv4()));

        let outputs = rd.process(RestartingInput::TimerExpired);
        assert!(rd_end_deferral(&outputs).is_some());
        let remaining = rd_end_deferral(&outputs).unwrap();
        assert!(remaining.contains(&ipv6()));
        assert!(!remaining.contains(&ipv4()));
        assert!(rd.is_completed());
    }

    #[test]
    fn rd_completed_all_inputs_noop() {
        let (mut rd, _) = make_deferral(&[]);
        assert!(rd.is_completed());

        assert!(
            rd.process(RestartingInput::PeerEstablished(peer(1), vec![ipv4()]))
                .is_empty()
        );
        assert!(
            rd.process(RestartingInput::EorReceived(peer(1), ipv4()))
                .is_empty()
        );
        assert!(
            rd.process(RestartingInput::PeerWithdrawn(peer(1)))
                .is_empty()
        );
        assert!(rd.process(RestartingInput::TimerExpired).is_empty());
        assert!(rd.is_completed());
    }

    #[test]
    fn rd_deferring_eor_unknown_peer_noop() {
        let (mut rd, _) = make_deferral(&[(peer(1), vec![ipv4()])]);
        rd.process(RestartingInput::PeerEstablished(peer(1), vec![ipv4()]));

        let outputs = rd.process(RestartingInput::EorReceived(peer(9), ipv4()));
        assert!(outputs.is_empty());
        assert!(matches!(rd.state, RestartingInner::Deferring { .. }));
    }

    #[test]
    fn rd_second_establish_in_deferring_updates_families() {
        let (mut rd, _) = make_deferral(&[(peer(1), vec![ipv4(), ipv6()])]);
        rd.process(RestartingInput::PeerEstablished(
            peer(1),
            vec![ipv4(), ipv6()],
        ));

        let outputs = rd.process(RestartingInput::PeerEstablished(peer(1), vec![ipv4()]));
        assert!(rd_complete_families(&outputs).contains(&ipv6()));
        assert!(matches!(rd.state, RestartingInner::Deferring { .. }));
    }
}
