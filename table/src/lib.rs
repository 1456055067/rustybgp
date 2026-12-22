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

use fnv::FnvHashMap;
use patricia_tree::PatriciaMap;
use std::collections::HashSet;
use std::convert::Into;
use std::hash::{Hash, Hasher};
use std::net::{IpAddr, Ipv4Addr};
use std::ops::AddAssign;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock};

use rustybgp_packet::{self as packet, Attribute, Family, bgp};

/// Hash map for keys that a neighbor, gRPC client or RPKI cache can choose
/// (NLRIs, path attributes, next hops, dynamic-neighbor addresses).
///
/// FNV is unkeyed and public, so a neighbor can precompute keys whose hashes
/// share the low bits that pick a hashbrown bucket and make every insert and
/// lookup probe a long run, quadratic in the set size, often under a shard
/// lock. Seeding FNV does not help: its low output bits depend only on the
/// low seed bits, which iteration order (ListPath, MRT, BMP) reveals.
/// `RandomState` is SipHash-1-3 under a 128-bit key from the OS RNG, and
/// every `RandomState::new()` (so every `default()` map) gets a different
/// key. The keys are distinct but related: std increments `k0` per instance
/// from an OS-RNG draw per thread, which std accepts for HashDoS resistance.
///
/// Maps keyed by config or locally allocated values (`Family`, policy names,
/// dest_id, local path IDs) stay on FNV.
pub type KeyedHashMap<K, V> = std::collections::HashMap<K, V, std::hash::RandomState>;

/// Hash set counterpart of [`KeyedHashMap`]; the same rule applies.
pub type KeyedHashSet<T> = std::collections::HashSet<T, std::hash::RandomState>;

#[derive(Debug, thiserror::Error)]
pub enum TableError {
    #[error("argument is incorrect")]
    InvalidArgument(String),
    #[error("entity already exists")]
    AlreadyExists(String),
    #[error("entity not found")]
    NotFound,
    #[error("entity still in use")]
    StillInUse(String),
}

/// VRF (Virtual Routing and Forwarding) instance for BGP/MPLS IP VPN (RFC 4364).
///
/// Routes received from peers are imported when their extended communities
/// contain at least one RT that matches `import_rt`.  Routes injected via
/// the API are exported to the global VPN table with `rd`, `label`, and
/// the `export_rt` set attached as extended communities.
#[derive(Clone, Debug)]
pub struct Vrf {
    pub name: String,
    pub rd: packet::rd::RouteDistinguisher,
    /// Each entry is the 8-byte wire encoding of a Route Target extended
    /// community (type/sub-type + value).  Stored as raw bytes for O(1)
    /// lookup against the extended communities of incoming VPN routes.
    pub import_rt: HashSet<[u8; 8]>,
    pub export_rt: Vec<[u8; 8]>,
    pub label: packet::mpls::MplsLabel,
    /// Linux routing table ID for kernel FIB integration.  Zero means no
    /// kernel table is associated with this VRF.
    pub id: u32,
}

impl Vrf {
    /// Returns true when at least one RT in `attrs` extended communities
    /// matches this VRF's import_rt set.
    pub fn can_import(&self, attrs: &packet::PathAttributes) -> bool {
        attrs
            .get(Attribute::EXTENDED_COMMUNITY)
            .and_then(|a| a.binary())
            .is_some_and(|data| {
                data.as_chunks::<8>()
                    .0
                    .iter()
                    .any(|bytes| self.import_rt.contains(bytes))
            })
    }
}

/// Strip the VPN envelope from a VPNv4/VPNv6 NLRI, returning the plain
/// IPv4/IPv6 prefix as seen inside the VRF.
pub fn vpn_to_local_nlri(nlri: &packet::Nlri) -> Option<packet::Nlri> {
    match nlri {
        packet::Nlri::VpnV4(v) => Some(packet::Nlri::V4(v.prefix)),
        packet::Nlri::VpnV6(v) => Some(packet::Nlri::V6(v.prefix)),
        _ => None,
    }
}

#[derive(Clone, Copy, PartialEq)]
pub enum RpkiValidationState {
    NotFound,
    Valid,
    Invalid,
}

pub enum RpkiValidationReason {
    None,
    Asn,
    Length,
}

/// Identifies which routing table to query and, for per-peer tables,
/// which peer to scope the query to.
#[derive(Clone, Copy)]
pub enum TableQuery {
    /// The global RIB: best paths selected from all peers.
    Global,
    /// Adj-RIB-In for the given peer: all paths received from that peer.
    AdjIn(IpAddr),
    /// Route Server local-RIB view for the given RS client: the best path
    /// from all RS-client peers excluding `peer` itself, with pre-import-policy
    /// attributes (equivalent to GoBGP TABLE_TYPE_LOCAL with an RS client address).
    RsLocal(IpAddr),
}

/// Controls how a prefix in a query is matched against RIB entries.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum LookupType {
    /// Exact prefix match only.
    Exact,
    /// The RIB entry is equally or more specific than the query prefix
    /// (i.e. the RIB prefix is contained within the query prefix).
    Longer,
    /// The RIB entry is equally or less specific than the query prefix
    /// (i.e. the RIB prefix contains the query prefix).
    Shorter,
}

/// A prefix together with the match semantics to apply when filtering RIB entries.
#[derive(Clone)]
pub struct PrefixFilter {
    pub prefix: packet::Nlri,
    pub lookup_type: LookupType,
}

/// Returns true when `supernet` contains `subnet` (i.e. `subnet` is equally or
/// more specific than `supernet`).  Mixed address families always return false.
fn nlri_contains(supernet: &packet::Nlri, subnet: &packet::Nlri) -> bool {
    match (supernet, subnet) {
        (packet::Nlri::V4(sup), packet::Nlri::V4(sub)) => {
            if sup.mask > sub.mask {
                return false;
            }
            if sup.mask == 0 {
                return true;
            }
            let shift = 32 - u32::from(sup.mask);
            u32::from(sup.addr) >> shift == u32::from(sub.addr) >> shift
        }
        (packet::Nlri::V6(sup), packet::Nlri::V6(sub)) => {
            if sup.mask > sub.mask {
                return false;
            }
            if sup.mask == 0 {
                return true;
            }
            let shift = 128 - u32::from(sup.mask);
            u128::from(sup.addr) >> shift == u128::from(sub.addr) >> shift
        }
        _ => false,
    }
}

pub struct DestinationEntry {
    pub net: packet::Nlri,
    pub paths: Vec<PathEntry>,
}

/// A read-only snapshot of one BGP path, returned by [`Table::destinations`]
/// for gRPC `ListPath` responses and similar inspection APIs.
///
/// Contains display fields (timestamp, RPKI validation, policy state) that are
/// not needed for route distribution. The nexthop is kept separately from the
/// attributes in the RIB and must be restored in API responses.
pub struct PathEntry {
    pub source: Arc<Source>,
    pub nexthop: Option<bgp::Nexthop>,
    /// AddPath path identifier received from the peer (0 when AddPath is not in use).
    /// AddPath path identifier received from the peer (0 when AddPath is not in use).
    pub remote_path_id: u32,
    pub timestamp: u32,
    pub attr: Arc<packet::PathAttributes>,
    pub validation: Option<RpkiValidation>,
    /// True when this path is marked stale during Graceful Restart (RFC 4724).
    pub stale: bool,
    /// True when this path was suppressed by import/export policy.
    /// Only present when the caller requested filtered paths.
    pub filtered: bool,
}

pub struct RpkiValidation {
    pub state: RpkiValidationState,
    pub reason: RpkiValidationReason,
    pub matched: Vec<(packet::IpNet, Roa)>,
    pub unmatched_asn: Vec<(packet::IpNet, Roa)>,
    pub unmatched_length: Vec<(packet::IpNet, Roa)>,
}

/// Options for best-path selection.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SelectionOptions {
    /// Compare MULTI_EXIT_DISC also between paths from different
    /// neighbor ASes.
    pub always_compare_med: bool,
    /// Compare the BGP Identifier also between eBGP paths, instead of
    /// keeping the current best path (RFC 5004).
    pub external_compare_router_id: bool,
}

impl SelectionOptions {
    /// Whether MULTI_EXIT_DISC is compared between paths with these
    /// neighbor ASes.
    fn compare_med(&self, a: Option<u32>, b: Option<u32>) -> bool {
        self.always_compare_med || a == b
    }
}

// Readers for the path attribute values used by best-path selection.

fn attr_local_pref(attr: &packet::PathAttributes) -> u32 {
    attr.get(Attribute::LOCAL_PREF)
        .map_or(Attribute::DEFAULT_LOCAL_PREF, |a| a.value().unwrap())
}

fn attr_as_path_len(attr: &packet::PathAttributes) -> usize {
    attr.get(Attribute::AS_PATH)
        .map_or(0, |a| a.as_path_length())
}

fn attr_origin(attr: &packet::PathAttributes) -> u8 {
    attr.get(Attribute::ORIGIN)
        .map_or(Attribute::ORIGIN_INCOMPLETE, |a| a.value().unwrap() as u8)
}

/// MULTI_EXIT_DISC, or 0 when absent. RFC 4271 section 9.1.2.2 c): "If
/// route n has no MULTI_EXIT_DISC attribute, the function returns the
/// lowest possible MULTI_EXIT_DISC value (i.e., 0)."
fn attr_med(attr: &packet::PathAttributes) -> u32 {
    attr.get(Attribute::MULTI_EXIT_DESC)
        .map_or(0, |a| a.value().unwrap())
}

/// Neighbor AS for the MULTI_EXIT_DISC comparison. None means the local AS
/// (see `Attribute::as_path_neighbor_as()`).
fn attr_neighbor_as(attr: &packet::PathAttributes) -> Option<u32> {
    attr.get(Attribute::AS_PATH)
        .and_then(|a| a.as_path_neighbor_as())
}

fn attr_cluster_list_len(attr: &packet::PathAttributes) -> usize {
    attr.get(Attribute::CLUSTER_LIST)
        .and_then(|a| a.binary())
        .map_or(0, |b| b.len() / 4)
}

/// ORIGINATOR_ID, or the BGP Identifier of the peer when it is absent.
fn path_router_id(path: &Path) -> u32 {
    path.attr
        .get(Attribute::ORIGINATOR_ID)
        .map_or(path.source.router_id, |a| a.value().unwrap())
}

/// Sequence number of the MAC Mobility extended community, if present.
fn mac_mobility_seq(attr: &packet::PathAttributes) -> Option<u32> {
    packet::evpn::mac_mobility(attr).map(|(seq, _)| seq)
}

fn is_evpn_type2(net: &packet::Nlri) -> bool {
    matches!(
        net,
        packet::Nlri::Evpn(packet::evpn::EvpnNlri::MacIpAdvertisement(_))
    )
}

/// A path snapshot shared outside the table crate.
/// All fields are Arc-backed so cloning is cheap.
#[derive(Clone)]
/// A BGP path distributed to peer TX queues via [`NlriChange`].
///
/// Contains the fields needed to encode a BGP UPDATE message for a neighbour.
/// Display-only metadata (timestamp, RPKI validation, policy filter state) is
/// kept in [`PathEntry`], which is built on demand for read-path APIs.
pub struct Path {
    pub local_path_id: u32,
    pub source: Arc<Source>,
    pub nexthop: Option<bgp::Nexthop>,
    pub attr: Arc<packet::PathAttributes>,
}

struct RibEntry {
    path: Path,
    /// Pre-import-policy attributes received from the peer (Adj-RIB-In view).
    ///
    /// When import policy does not modify attributes this Arc points to the same
    /// allocation as `path.attr`, so storing it costs only a reference-count
    /// increment.
    original_attr: Arc<packet::PathAttributes>,
    // There is no separate pre-import-policy nexthop. Import policy cannot
    // change the nexthop (PolicyTable::build_assignment() rejects nexthop
    // actions in import policies), so `path.nexthop` is also the nexthop
    // received from the peer. Keeping one copy keeps RibEntry small: it is
    // stored once per path for every peer.
    remote_path_id: u32,
    timestamp: u32,
    flags: u8,
}

/// Returns true if `attrs` contains the LLGR_STALE well-known community (0xFFFF0006).
fn has_llgr_stale_community(attrs: &packet::PathAttributes) -> bool {
    const LLGR_STALE: u32 = 0xffff_0006;
    attrs
        .get(packet::Attribute::COMMUNITY)
        .and_then(|a| a.binary())
        .is_some_and(|bin| {
            bin.chunks(4)
                .any(|c| c.try_into().ok().map(u32::from_be_bytes) == Some(LLGR_STALE))
        })
}

/// Returns true if `attrs` contains the NO_LLGR well-known community (0xFFFF0007).
pub fn has_no_llgr_community(attrs: &packet::PathAttributes) -> bool {
    const NO_LLGR: u32 = 0xffff_0007;
    attrs
        .get(packet::Attribute::COMMUNITY)
        .and_then(|a| a.binary())
        .is_some_and(|bin| {
            bin.chunks(4)
                .any(|c| c.try_into().ok().map(u32::from_be_bytes) == Some(NO_LLGR))
        })
}

// RibEntry is stored once per path for every peer, so its size matters with
// many full-table peers. Fail the build if a new field makes it bigger.
#[cfg(target_pointer_width = "64")]
const _: () = assert!(std::mem::size_of::<RibEntry>() <= 80);

impl RibEntry {
    const FLAG_FILTERED: u8 = 1 << 0;
    const FLAG_NEXTHOP_INVALID: u8 = 1 << 1;
    /// The attributes carry the LLGR_STALE community. The attributes of an
    /// entry never change, so this is checked once when the entry is made.
    const FLAG_LLGR_STALE_COMMUNITY: u8 = 1 << 2;

    fn is_filtered(&self) -> bool {
        self.flags & RibEntry::FLAG_FILTERED != 0
    }

    fn is_nexthop_invalid(&self) -> bool {
        self.flags & RibEntry::FLAG_NEXTHOP_INVALID != 0
    }

    /// Filtered entries and entries with an unreachable nexthop are not
    /// candidates for best-path selection.
    fn is_eligible(&self) -> bool {
        self.flags & (RibEntry::FLAG_FILTERED | RibEntry::FLAG_NEXTHOP_INVALID) == 0
    }

    fn set_nexthop_invalid(&mut self, invalid: bool) {
        if invalid {
            self.flags |= RibEntry::FLAG_NEXTHOP_INVALID;
        } else {
            self.flags &= !RibEntry::FLAG_NEXTHOP_INVALID;
        }
    }

    /// True if this entry is least preferred in best-path selection: either
    /// we marked its Source LLGR stale, or the received attributes carry the
    /// LLGR_STALE community (0xFFFF0006) of another helper (RFC 9494 §4.3 /
    /// §4.4).
    ///
    /// Only for preference. Whether a path is stale, and so removed by a
    /// timer or End-of-RIB, is the Source flags that we set (`Source::
    /// is_stale` / `Source::is_llgr_stale`), never the received community
    /// (QA-C-F1 / QA-C-F2).
    fn is_llgr_least_preferred(&self) -> bool {
        self.path.source.is_llgr_stale() || self.flags & RibEntry::FLAG_LLGR_STALE_COMMUNITY != 0
    }
}

/// The entry being inserted into a destination.
///
/// It is compared with each entry it passes on the way to its position. So
/// each of its values is read from the attributes only when a comparison
/// first needs it, and then kept. The values of the other entry are read
/// when needed and not kept.
struct NewEntry<'a> {
    entry: &'a RibEntry,
    mac_mobility: Option<Option<u32>>,
    local_pref: Option<u32>,
    as_path_len: Option<usize>,
    origin: Option<u8>,
    neighbor_as: Option<Option<u32>>,
    med: Option<u32>,
    cluster_list_len: Option<usize>,
    router_id: Option<u32>,
}

impl<'a> NewEntry<'a> {
    fn new(entry: &'a RibEntry) -> Self {
        NewEntry {
            entry,
            mac_mobility: None,
            local_pref: None,
            as_path_len: None,
            origin: None,
            neighbor_as: None,
            med: None,
            cluster_list_len: None,
            router_id: None,
        }
    }

    fn mac_mobility(&mut self) -> Option<u32> {
        let e = self.entry;
        *self
            .mac_mobility
            .get_or_insert_with(|| mac_mobility_seq(&e.path.attr))
    }

    fn local_pref(&mut self) -> u32 {
        let e = self.entry;
        *self
            .local_pref
            .get_or_insert_with(|| attr_local_pref(&e.path.attr))
    }

    fn as_path_len(&mut self) -> usize {
        let e = self.entry;
        *self
            .as_path_len
            .get_or_insert_with(|| attr_as_path_len(&e.path.attr))
    }

    fn origin(&mut self) -> u8 {
        let e = self.entry;
        *self.origin.get_or_insert_with(|| attr_origin(&e.path.attr))
    }

    fn neighbor_as(&mut self) -> Option<u32> {
        let e = self.entry;
        *self
            .neighbor_as
            .get_or_insert_with(|| attr_neighbor_as(&e.path.attr))
    }

    fn med(&mut self) -> u32 {
        let e = self.entry;
        *self.med.get_or_insert_with(|| attr_med(&e.path.attr))
    }

    fn cluster_list_len(&mut self) -> usize {
        let e = self.entry;
        *self
            .cluster_list_len
            .get_or_insert_with(|| attr_cluster_list_len(&e.path.attr))
    }

    fn router_id(&mut self) -> u32 {
        let e = self.entry;
        *self
            .router_id
            .get_or_insert_with(|| path_router_id(&e.path))
    }
}

/// Compares the entry being inserted with `other`, an entry already in the
/// destination. Less means that `new` is preferred. `evpn_type2` is true for
/// an EVPN MAC/IP Advertisement route. `best` is the local path ID of the
/// best path before the change.
///
/// Steps, in order:
/// 1. Eligible entries (see `RibEntry::is_eligible()`) first.
/// 2. Not LLGR stale. RFC 9494 section 4.4: "A least preferred route MUST be
///    treated as less preferred than any other route that is not also least
///    preferred."
/// 3. EVPN MAC/IP Advertisement routes only: a higher MAC Mobility sequence
///    number. A route with MAC Mobility is preferred over one without.
/// 4. Higher LOCAL_PREF.
/// 5. Shorter AS_PATH.
/// 6. Lower ORIGIN.
/// 7. Lower MULTI_EXIT_DISC, only when both paths have the same neighbor
///    AS, or when `always_compare_med` is set. RFC 4271 section 9.1.2.2 c):
///    "MULTI_EXIT_DISC is only comparable between routes learned from the
///    same neighboring AS (the neighboring AS is determined from the
///    AS_PATH attribute)."
/// 8. eBGP over iBGP. A confederation eBGP peer counts as iBGP.
/// 9. The best path, when both paths are from eBGP peers with different
///    BGP Identifiers, unless `external_compare_router_id` is set. RFC 5004
///    section 3: "When comparing all the paths in route selection, if
///    neither Path A nor Path B is eliminated by the route selection
///    algorithm prior to Step f) -- BGP identifier comparison (Section
///    9.1.2.2, [BGP]) -- we propose that the existing best path (Path A) be
///    kept as the best path (thus avoiding switching the best path to Path
///    B)." A confederation eBGP peer counts as iBGP here too: "This
///    algorithm SHOULD NOT be applied when either path is from a BGP
///    Confederation peer." A path that replaces the best path keeps its
///    local path ID, so it stays the best path.
/// 10. Lower ORIGINATOR_ID, or BGP Identifier of the peer when absent.
/// 11. Shorter CLUSTER_LIST. RFC 4456 section 9: "In addition, the
///     following rule SHOULD be inserted between Steps f) and g): a BGP
///     Speaker SHOULD prefer a route with the shorter CLUSTER_LIST length."
/// 12. Lower peer address. RFC 4271 section 9.1.2.2 g): "Prefer the route
///     received from the lowest peer address."
/// 13. Lower Add-Path path ID, for paths from the same peer.
///
/// Step 7 is not transitive, so the order can depend on the order of
/// arrival. For example, A and B are from AS 1 and B has the lower MED, and
/// C is from AS 2. B is preferred over A, but later steps can prefer A over
/// C and C over B. Like GoBGP and the default of BIRD and FRR, the paths
/// are not grouped by neighbor AS (deterministic MED) to avoid this.
///
/// The GR stale state is not compared, as in GoBGP and BIRD. A GR stale
/// path keeps its place, so the best path does not change when a peer
/// restarts and again when it comes back.
///
/// An entry is identified by its peer address and path ID, so two
/// different entries never compare Equal.
fn compare(
    new: &mut NewEntry<'_>,
    other: &RibEntry,
    evpn_type2: bool,
    opts: SelectionOptions,
    best: Option<u32>,
) -> std::cmp::Ordering {
    let a = new.entry;
    let b = other;

    let ord = b.is_eligible().cmp(&a.is_eligible());
    if ord.is_ne() {
        return ord;
    }
    // RFC 9494 §4.3 / §4.4: a route that is LLGR stale, ours or marked by
    // another helper with the LLGR_STALE community, is least preferred.
    let ord = a
        .is_llgr_least_preferred()
        .cmp(&b.is_llgr_least_preferred());
    if ord.is_ne() {
        return ord;
    }
    if evpn_type2 {
        // None < Some, so a route with MAC Mobility comes first.
        let ord = mac_mobility_seq(&b.path.attr).cmp(&new.mac_mobility());
        if ord.is_ne() {
            return ord;
        }
    }
    let ord = attr_local_pref(&b.path.attr).cmp(&new.local_pref());
    if ord.is_ne() {
        return ord;
    }
    let ord = new.as_path_len().cmp(&attr_as_path_len(&b.path.attr));
    if ord.is_ne() {
        return ord;
    }
    let ord = new.origin().cmp(&attr_origin(&b.path.attr));
    if ord.is_ne() {
        return ord;
    }
    if opts.compare_med(new.neighbor_as(), attr_neighbor_as(&b.path.attr)) {
        let ord = new.med().cmp(&attr_med(&b.path.attr));
        if ord.is_ne() {
            return ord;
        }
    }
    let ord = b
        .path
        .source
        .role
        .prefers_over_ibgp()
        .cmp(&a.path.source.role.prefers_over_ibgp());
    if ord.is_ne() {
        return ord;
    }
    if let Some(best) = best
        && !opts.external_compare_router_id
        && a.path.source.role.prefers_over_ibgp()
        && b.path.source.role.prefers_over_ibgp()
        && a.path.source.router_id != b.path.source.router_id
    {
        if a.path.local_path_id == best {
            return std::cmp::Ordering::Less;
        }
        if b.path.local_path_id == best {
            return std::cmp::Ordering::Greater;
        }
    }
    let ord = new.router_id().cmp(&path_router_id(&b.path));
    if ord.is_ne() {
        return ord;
    }
    let ord = new
        .cluster_list_len()
        .cmp(&attr_cluster_list_len(&b.path.attr));
    if ord.is_ne() {
        return ord;
    }
    let ord = a.path.source.remote_addr.cmp(&b.path.source.remote_addr);
    if ord.is_ne() {
        return ord;
    }
    a.remote_path_id.cmp(&b.remote_path_id)
}

/// Number of bits of a dest_id that hold the local ID. The shard index is
/// packed into the bits above them.
const LOCAL_ID_BITS: u32 = 24;

/// Maximum number of destinations one shard can hold per address family
/// (one `Rib`). A dest_id packs the shard index into bits [31:24], so the
/// local ID has 24 bits. `Table::insert` refuses a new destination past this
/// limit ([`InsertResult::TableFull`]) rather than reusing an ID.
pub const MAX_DESTINATIONS_PER_SHARD: u32 = 1 << LOCAL_ID_BITS;

/// Bitmap-based allocator for per-Rib destination IDs.
///
/// Bit i set = local ID i is in use (same convention as BIRD's hmap).
/// Allocates the lowest free local ID and packs `shard_idx` into bits
/// [31:24] of the returned dest_id so that dest_ids are globally unique
/// across all shards. `dealloc` accepts the full combined dest_id and strips
/// the shard bits internally; callers need not know the encoding.
///
/// `bits` has one bit per local ID. `full` has one bit per word of `bits`,
/// set when that word has no free ID, so finding the lowest free ID reads
/// one word of `full` per 4096 IDs instead of one word of `bits` per 64.
/// `full_hint` is a word index of `full` such that every word before it is
/// all ones; the search starts there.
///
/// Cost: `alloc` reads at most `max_ids / 4096` summary words per call
/// (4096 at the real limit), plus one word of `bits`. `dealloc` can lower
/// `full_hint`, so a later `alloc` may rescan from there; for monotone loads
/// (no frees) the hint only moves forward and `alloc` is amortized O(1).
///
/// Invariants (checked by `check_invariants` in tests):
/// - `full.len() == bits.len().div_ceil(64)`;
/// - bit i of `full` is set iff `bits[i] == u64::MAX`, and bits of `full`
///   for word indexes `>= bits.len()` are zero;
/// - every word of `full` before `full_hint` is all ones, and
///   `full_hint <= full.len()`;
/// - `bits` has no trailing zero word.
struct IdAllocator {
    bits: Vec<u64>,
    full: SummaryWords,
    full_hint: usize,
    /// Number of local IDs that may be handed out. Smaller than
    /// `MAX_DESTINATIONS_PER_SHARD` only in tests.
    max_ids: u32,
    shard_idx: u32,
}

impl IdAllocator {
    #[cfg(test)]
    fn new(shard_idx: u32) -> Self {
        Self::with_max_ids(shard_idx, MAX_DESTINATIONS_PER_SHARD)
    }

    fn with_max_ids(shard_idx: u32, max_ids: u32) -> Self {
        assert!(
            (shard_idx as usize) <= MAX_NUM_SHARDS,
            "shard_idx must fit in bits [31:24] (max 255)"
        );
        assert!(
            (1..=MAX_DESTINATIONS_PER_SHARD).contains(&max_ids),
            "max_ids must be in 1..=MAX_DESTINATIONS_PER_SHARD"
        );
        IdAllocator {
            bits: Vec::new(),
            full: SummaryWords::new(),
            full_hint: 0,
            max_ids,
            shard_idx,
        }
    }

    /// Returns the lowest free dest_id, or `None` when `max_ids` local IDs
    /// are in use. Never returns an ID whose local part spills into the
    /// shard bits. Reads at most `max_ids / 4096` summary words per call;
    /// amortized O(1) for monotone loads.
    fn alloc(&mut self) -> Option<u32> {
        let mut s = self.full_hint;
        while s < self.full.len() && self.full[s] == u64::MAX {
            s += 1;
        }
        self.full_hint = s;
        // The lowest word of `bits` with a free ID. Bits of `full` past the
        // end of `bits` are zero, so when every existing word is full this
        // is `bits.len()`, the next word to add.
        let w = match self.full.get(s) {
            Some(f) => s * 64 + f.trailing_ones() as usize,
            None => self.bits.len(),
        };
        let bit = match self.bits.get(w) {
            Some(word) => word.trailing_ones(),
            None => 0,
        };
        // Check the exact limit before changing any state. Done in u64 so a
        // large word index cannot wrap.
        let local_id = w as u64 * 64 + u64::from(bit);
        if local_id >= u64::from(self.max_ids) {
            return None;
        }
        if w == self.bits.len() {
            self.bits.push(0);
            if w / 64 == self.full.len() {
                self.full.push(0);
            }
        }
        self.bits[w] |= 1u64 << bit;
        if self.bits[w] == u64::MAX {
            self.full[w / 64] |= 1u64 << (w % 64);
        }
        // local_id < max_ids <= 2^24, so it fits below the shard bits.
        Some((self.shard_idx << LOCAL_ID_BITS) | local_id as u32)
    }

    fn dealloc(&mut self, id: u32) {
        debug_assert_eq!(
            id >> LOCAL_ID_BITS,
            self.shard_idx,
            "dest_id from another shard"
        );
        let local_id = id & (MAX_DESTINATIONS_PER_SHARD - 1);
        let w = (local_id / 64) as usize;
        let bit = local_id % 64;
        // A double free would let two destinations get the same ID later.
        debug_assert!(self.bits[w] & (1u64 << bit) != 0, "dest_id freed twice");
        self.bits[w] &= !(1u64 << bit);
        self.full[w / 64] &= !(1u64 << (w % 64));
        self.full_hint = self.full_hint.min(w / 64);
        while self.bits.last() == Some(&0) {
            self.bits.pop();
        }
        // Words removed from `bits` were empty, so their bits in `full` are
        // already zero; drop the words of `full` that no longer cover any.
        self.full.truncate(self.bits.len().div_ceil(64));
        self.full_hint = self.full_hint.min(self.full.len());
    }

    /// Asserts the invariants listed on the struct.
    #[cfg(test)]
    fn check_invariants(&self) {
        assert_eq!(self.full.len(), self.bits.len().div_ceil(64), "I1");
        for (s, f) in self.full.iter().enumerate() {
            for b in 0..64 {
                let w = s * 64 + b;
                let set = f & (1u64 << b) != 0;
                let word_full = self.bits.get(w) == Some(&u64::MAX);
                assert_eq!(set, word_full, "I2: full bit for word {w}");
            }
        }
        assert!(self.full_hint <= self.full.len(), "I3: hint in range");
        assert!(
            self.full[..self.full_hint].iter().all(|f| *f == u64::MAX),
            "I3: words before hint are full"
        );
        assert_ne!(self.bits.last(), Some(&0), "I4: trailing zero word");
    }
}

struct Destination {
    entry: Vec<RibEntry>,
    next_path_id: u32,
    /// Stable per-Rib integer ID assigned at insertion, freed at removal.
    id: u32,
}

impl Destination {
    fn with_id(id: u32) -> Self {
        Destination {
            entry: Vec::new(),
            next_path_id: 1,
            id,
        }
    }

    fn alloc_path_id(&mut self) -> u32 {
        if self.entry.is_empty() {
            // Fast path: when there are no active paths, just reset to 1.
            self.next_path_id = 1;
        }

        loop {
            let id = self.next_path_id;
            // Advance and maintain the original wrap/skip-0 behavior.
            self.next_path_id = self.next_path_id.wrapping_add(1);
            if self.next_path_id == 0 {
                self.next_path_id = 1;
            }

            // Ensure we do not reuse an ID that is still in use by an active path.
            if !self.entry.iter().any(|p| p.path.local_path_id == id) {
                return id;
            }
        }
    }

    fn unfiltered_iter(&self) -> impl Iterator<Item = &RibEntry> + '_ {
        self.entry
            .iter()
            .filter(|p| !p.is_filtered() && !p.is_nexthop_invalid())
    }

    fn unfiltered_best(&self) -> Option<&RibEntry> {
        self.unfiltered_iter().next()
    }

    /// Inserts `entry` before the first entry that it is preferred over (see
    /// `compare()`), or at the end. The entries stay ordered best first.
    /// `best` is the local path ID of the best path before the change.
    fn insert_ordered(
        &mut self,
        entry: RibEntry,
        evpn_type2: bool,
        opts: SelectionOptions,
        best: Option<u32>,
    ) {
        let mut new = NewEntry::new(&entry);
        let idx = self
            .entry
            .iter()
            .position(|e| compare(&mut new, e, evpn_type2, opts, best).is_lt())
            .unwrap_or(self.entry.len());
        // Double from one slot. Vec's own growth starts at 4 slots, which
        // leaves half or more of them unused at 1-2 paths. The cost: the
        // 1- and 2-slot buffers freed on the way to 4 can stay resident in
        // the allocator (docs/scale-baseline.md, step 5). Growing by one slot
        // at a time leaves more such sizes behind and had a higher load peak.
        if self.entry.len() == self.entry.capacity() {
            self.entry.reserve_exact(self.entry.len().max(1));
        }
        self.entry.insert(idx, entry);
    }

    /// Takes out the entries for which `pred` returns true and inserts them
    /// again. Used after a change that can move entries in the order, such
    /// as a change of the stale state or of the nexthop reachability.
    fn reposition(
        &mut self,
        evpn_type2: bool,
        opts: SelectionOptions,
        mut pred: impl FnMut(&RibEntry) -> bool,
    ) {
        let best = self.unfiltered_best().map(|e| e.path.local_path_id);
        let moved: Vec<RibEntry> = self.entry.extract_if(.., |e| pred(e)).collect();
        for e in moved {
            self.insert_ordered(e, evpn_type2, opts, best);
        }
    }
}

#[derive(Default, Clone, Debug)]
pub struct TableState {
    pub num_destination: usize,
    pub num_path: usize,
    pub num_accepted: usize,
}

impl AddAssign for TableState {
    fn add_assign(&mut self, other: Self) {
        *self = Self {
            num_destination: self.num_destination + other.num_destination,
            num_path: self.num_path + other.num_path,
            num_accepted: self.num_accepted + other.num_accepted,
        }
    }
}

/// Per-peer, per-family prefix counters in the Rib.
///
/// GoBGP API naming : received  / accepted
/// OpenConfig YANG  : received-pre-policy / received
#[derive(Default, Clone, Debug)]
pub struct PrefixStats {
    /// Unique prefixes received from this peer (pre import-policy).
    pub received: u64,
    /// Prefixes that passed import policy.
    pub accepted: u64,
}

pub struct Reach {
    pub source: Arc<Source>,
    pub family: Family,
    pub net: packet::PathNlri,
    pub attr: Arc<packet::PathAttributes>,
    pub nexthop: Option<bgp::Nexthop>,
    pub timestamp: u32,
}

impl From<Reach> for bgp::Message {
    fn from(c: Reach) -> bgp::Message {
        bgp::Message::Update(bgp::Update::Reach {
            family: c.family,
            entries: vec![c.net],
            nexthop: c.nexthop,
            attr: c.attr,
        })
    }
}

/// Return value of `Rib::insert()`.
pub enum InsertResult {
    /// No routing change; caller need not act.
    NoChange,
    /// Per-peer prefix limit (RFC 4486 §4) exceeded; caller must send CEASE
    /// NOTIFICATION (Error Code 6, Subcode 1) and close the session.
    PrefixLimitExceeded,
    /// The route is for a new destination and its shard already holds
    /// [`MAX_DESTINATIONS_PER_SHARD`] destinations for this family. The route
    /// was not stored and nothing changed; the caller should log it. Carries
    /// the refused NLRI back so the caller can name it without cloning every
    /// NLRI it inserts.
    TableFull(packet::Nlri),
    /// Routing table changed; caller should distribute the update.
    Changed(NlriChange),
}

impl InsertResult {
    /// Returns a reference to the inner `NlriChange` if this is `Changed`,
    /// or `None` otherwise.  Mirrors `Option::as_ref` for ergonomic test code.
    pub fn as_changed(&self) -> Option<&NlriChange> {
        match self {
            Self::Changed(c) => Some(c),
            _ => None,
        }
    }
}

/// One path entry returned by [`Table::collect_adj_in_paths`].
pub type SoftResetPath = (
    Family,
    packet::Nlri,
    u32,
    Option<bgp::Nexthop>,
    Arc<Source>,
    Arc<packet::PathAttributes>,
    u32,
);

/// Result of a single `Table::insert()` or `Table::remove()` operation.
///
/// Non-Add-Path peers can skip processing when `best_changed` is false.
/// Add-Path peers can skip when `any_changed` is false.
#[derive(Clone)]
pub struct NlriChange {
    pub family: Family,
    pub net: packet::Nlri,
    /// Stable integer ID for the Destination within its Rib.
    /// Used by ExportMap as a cheap u32 key instead of hashing Nlri.
    pub dest_id: u32,

    // Non-Add-Path peers use the following two fields only.
    /// True when the best path changed. Non-Add-Path peers skip if false.
    pub best_changed: bool,

    // Add-Path peers use the following three fields.
    /// True when any path change may affect what is advertised to peers.
    /// Add-Path peers skip if false.
    pub any_changed: bool,
    /// local_path_id of the path that was replaced (same id, new attrs).
    /// Used by Add-Path peers to detect re-advertisement needs.
    pub replaced_path_id: Option<u32>,
    /// All current unfiltered paths sorted by preference. Shared via Arc.
    pub current_paths: Arc<Vec<Path>>,
}

impl NlriChange {
    /// Best path after mutation. None when all paths filtered or prefix gone.
    pub fn new_best(&self) -> Option<&Path> {
        self.current_paths.first()
    }

    /// All paths tied with the best on LLGR stale, LOCAL_PREF, AS_PATH
    /// length, ORIGIN, MULTI_EXIT_DISC, eBGP/iBGP and CLUSTER_LIST length.
    /// MULTI_EXIT_DISC is compared under the same condition as in best-path
    /// selection. The router-id tie-break is not used.
    ///
    /// Returns an empty slice when there are no paths.  Used to build the
    /// ECMP nexthop set for kernel FIB installation.
    pub fn ecmp_paths(&self, opts: SelectionOptions) -> Vec<&Path> {
        let Some(best) = self.current_paths.first() else {
            return vec![];
        };
        let best_neighbor_as = attr_neighbor_as(&best.attr);
        let best_med = attr_med(&best.attr);
        let med_tied = |p: &Path| {
            !opts.compare_med(attr_neighbor_as(&p.attr), best_neighbor_as)
                || attr_med(&p.attr) == best_med
        };
        let key = |p: &Path| {
            (
                // RFC 9494 §4.3 / §4.4: as in `compare`, the received
                // LLGR_STALE community de-prefers too.
                p.source.is_llgr_stale() || has_llgr_stale_community(&p.attr),
                attr_local_pref(&p.attr),
                attr_as_path_len(&p.attr),
                attr_origin(&p.attr),
                p.source.role.prefers_over_ibgp(),
                attr_cluster_list_len(&p.attr),
            )
        };
        // filter(), not take_while(): MULTI_EXIT_DISC is not transitive and
        // the router ID is compared before the CLUSTER_LIST length, so a tied
        // path can come after one that is not tied.
        let best_key = key(best);
        self.current_paths
            .iter()
            .filter(|p| key(p) == best_key && med_tied(p))
            .collect()
    }
}

/// Per-session peer role used for best-path selection, adj-out filtering,
/// and attribute export decisions.
///
/// The ordering (Ebgp < RsClient < Ibgp < IbgpRrClient < ConfedEbgp) is
/// intentionally NOT the best-path ordering; use `prefers_over_ibgp()`
/// for the RFC 4271 "prefer eBGP over iBGP" tie-breaker.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeerRole {
    /// External BGP peer (different AS, outside any confederation).
    Ebgp,
    /// Route-server client (eBGP, RS isolation applies).
    RsClient,
    /// Internal BGP peer (same AS).
    Ibgp,
    /// Internal BGP peer that is a route-reflector client.
    IbgpRrClient,
    /// eBGP session between two member-ASes within the same confederation.
    /// Keeps LOCAL_PREF and uses AS_CONFED_SEQUENCE; treated as iBGP for
    /// the best-path eBGP-over-iBGP preference step (RFC 5065 §9).
    ConfedEbgp,
}

impl PeerRole {
    /// Returns true when this role is preferred over iBGP in the best-path
    /// eBGP-over-iBGP tie-breaker (RFC 4271 §9.1.2.2 step (e)).
    ///
    /// ConfedEbgp returns false: RFC 5065 §9 prohibits confederation eBGP
    /// from being preferred over iBGP in this step.
    pub(crate) fn prefers_over_ibgp(self) -> bool {
        matches!(self, PeerRole::Ebgp | PeerRole::RsClient)
    }
}

pub struct Source {
    pub remote_addr: IpAddr,
    pub local_addr: IpAddr,
    pub remote_asn: u32,
    pub local_asn: u32,
    pub router_id: u32,
    pub role: PeerRole,
    stale: AtomicBool,
    llgr_stale: AtomicBool,
}

impl Hash for Source {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.remote_addr.hash(state);
    }
}

/// Canonical source for locally-injected routes (add_path gRPC API).
/// All clones share the same allocation, enabling O(1) pointer-based
/// identity checks via Source::is_local().
static LOCAL_SOURCE: LazyLock<Arc<Source>> = LazyLock::new(|| {
    Arc::new(Source {
        remote_addr: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        local_addr: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        remote_asn: 0,
        local_asn: 0,
        router_id: 0,
        role: PeerRole::Ibgp,
        stale: AtomicBool::new(false),
        llgr_stale: AtomicBool::new(false),
    })
});

/// Canonical source for kernel-redistributed routes (static, connected, etc.).
/// Distinct from LOCAL_SOURCE so kernel routes and gRPC-injected routes can be
/// distinguished and withdrawn independently.
static KERNEL_SOURCE: LazyLock<Arc<Source>> = LazyLock::new(|| {
    Arc::new(Source {
        remote_addr: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        local_addr: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        remote_asn: 0,
        local_asn: 0,
        router_id: 0,
        role: PeerRole::Ibgp,
        stale: AtomicBool::new(false),
        llgr_stale: AtomicBool::new(false),
    })
});

impl Source {
    pub fn local() -> Arc<Self> {
        Arc::clone(&LOCAL_SOURCE)
    }

    pub fn is_local(&self) -> bool {
        std::ptr::eq(self as *const Source, Arc::as_ptr(&LOCAL_SOURCE))
    }

    pub fn kernel() -> Arc<Self> {
        Arc::clone(&KERNEL_SOURCE)
    }

    pub fn is_kernel(&self) -> bool {
        std::ptr::eq(self as *const Source, Arc::as_ptr(&KERNEL_SOURCE))
    }

    pub fn new(
        remote_addr: IpAddr,
        local_addr: IpAddr,
        remote_asn: u32,
        local_asn: u32,
        router_id: Ipv4Addr,
        role: PeerRole,
    ) -> Self {
        Source {
            remote_addr,
            local_addr,
            remote_asn,
            local_asn,
            router_id: router_id.into(),
            role,
            stale: AtomicBool::new(false),
            llgr_stale: AtomicBool::new(false),
        }
    }

    pub fn is_rr_client(&self) -> bool {
        matches!(self.role, PeerRole::IbgpRrClient)
    }

    pub fn is_rs_client(&self) -> bool {
        matches!(self.role, PeerRole::RsClient)
    }

    pub fn mark_stale(&self) {
        debug_assert!(!self.is_local() && !self.is_kernel());
        self.stale.store(true, Ordering::Relaxed);
    }

    pub fn is_stale(&self) -> bool {
        self.stale.load(Ordering::Relaxed)
    }

    pub fn mark_llgr_stale(&self) {
        debug_assert!(!self.is_local() && !self.is_kernel());
        self.llgr_stale.store(true, Ordering::Relaxed);
    }

    pub fn clear_llgr_stale(&self) {
        self.llgr_stale.store(false, Ordering::Relaxed);
    }

    pub fn is_llgr_stale(&self) -> bool {
        self.llgr_stale.load(Ordering::Relaxed)
    }
}

/// RFC 9494 §4.2 (SEC-C02): `source` holds routes we retain for its peer
/// after a session ended: it is already GR stale, or it is one of
/// `ending`, the Sources of the session that just ended.
fn is_retained(source: &Arc<Source>, ending: &[Arc<Source>]) -> bool {
    source.is_stale() || ending.iter().any(|e| Arc::ptr_eq(e, source))
}

/// Per-family routing table slot.
///
/// `deferring` is set while the local speaker is in Restarting Speaker mode
/// (RFC 4724 §4.2): best-path selection is suppressed for this family until
/// EOR has been received from all helper peers or the deferral timer fires.
pub struct Rib {
    pub deferring: bool,
    /// Keyed per instance: a neighbor chooses the NLRIs and this map grows
    /// under the shard lock (see [`KeyedHashMap`]).
    destinations: KeyedHashMap<packet::Nlri, Destination>,
    id_allocator: IdAllocator,
}

impl Rib {
    fn new(shard_idx: u32, max_destinations: u32) -> Self {
        Rib {
            deferring: false,
            destinations: KeyedHashMap::default(),
            id_allocator: IdAllocator::with_max_ids(shard_idx, max_destinations),
        }
    }
}

/// Maximum number of RIB shards.
///
/// dest_id packs shard_idx into bits [31:24], so at most 256 distinct shard
/// indices (0-255) can be represented without overlapping the local-id field.
/// Capping at 255 keeps shard_idx safely within one byte.
pub const MAX_NUM_SHARDS: usize = 255;

/// RFC 4486 §4: the peer has one prefix fewer. Saturates at 0 rather than
/// wrapping to `u64::MAX`, which would refuse every later prefix and reset
/// the session with Cease subcode 1. Saturation is a backstop: the counter
/// is seeded from the RIB at session establishment, so a decrement at 0
/// means the count is already wrong, and under-counting by one is better
/// than refusing every route.
fn dec_prefix_counter(counter: &AtomicU64) {
    // A plain CAS loop (not `fetch_update` / `try_update`) so the crate
    // builds on the same toolchains as before. `checked_sub` is None at 0,
    // which leaves the value unchanged.
    let mut current = counter.load(Ordering::Relaxed);
    while let Some(next) = current.checked_sub(1) {
        match counter.compare_exchange_weak(current, next, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => return,
            Err(actual) => current = actual,
        }
    }
}

/// Keeps a peer's `route_stats` and prefix counter exact after a partial
/// removal (`Table::drop_paths_where`: the GR / LLGR stale removals,
/// `drop_no_llgr`, `drop_source`) took paths from one destination: `removed_accepted` is the number of
/// removed paths that were not import-filtered (how `insert` and `remove`
/// count `accepted`), and `prefix_gone` says the peer has no path left for
/// the prefix.
fn account_removed(
    stats: Option<&mut PrefixStats>,
    counter: Option<&Arc<AtomicU64>>,
    removed_accepted: u64,
    prefix_gone: bool,
) {
    if let Some(stats) = stats {
        stats.accepted = stats.accepted.saturating_sub(removed_accepted);
        if prefix_gone {
            stats.received = stats.received.saturating_sub(1);
        }
    }
    if prefix_gone && let Some(counter) = counter {
        dec_prefix_counter(counter);
    }
}

pub struct Table {
    ribs: FnvHashMap<Family, Rib>,
    /// Keyed: a dynamic neighbor's address is chosen by the remote side
    /// within the configured range (see [`KeyedHashMap`]).
    route_stats: KeyedHashMap<IpAddr, FnvHashMap<Family, PrefixStats>>,
    shard_idx: u32,
    /// Destinations each `Rib` may hold; `MAX_DESTINATIONS_PER_SHARD`
    /// outside tests.
    max_destinations: u32,
    selection_options: SelectionOptions,
}

impl Default for Table {
    fn default() -> Self {
        Self::new(0)
    }
}

impl Table {
    /// Returns one [`NlriChange`] per destination in the Loc-RIB for `family`.
    ///
    /// Each change has `best_changed` and `any_changed` set to `true` so that
    /// callers treating it as a fresh event (initial dump, route refresh) will
    /// unconditionally advertise every prefix.
    fn collect_loc_rib_paths_impl(&self, family: &Family, max_paths: usize) -> Vec<NlriChange> {
        let Some(t) = self.ribs.get(family) else {
            return Vec::new();
        };
        t.destinations
            .iter()
            .filter_map(|(net, dst)| {
                let paths: Vec<Path> = dst
                    .unfiltered_iter()
                    .take(max_paths)
                    .map(|e| e.path.clone())
                    .collect();
                if paths.is_empty() {
                    return None;
                }
                Some(NlriChange {
                    family: *family,
                    net: net.clone(),
                    dest_id: dst.id,
                    best_changed: true,
                    any_changed: true,
                    replaced_path_id: None,
                    current_paths: Arc::new(paths),
                })
            })
            .collect()
    }

    pub fn collect_loc_rib_paths(&self, family: &Family) -> Vec<NlriChange> {
        self.collect_loc_rib_paths_impl(family, usize::MAX)
    }

    pub fn collect_loc_rib_paths_limited(
        &self,
        family: &Family,
        max_paths: usize,
    ) -> Vec<NlriChange> {
        self.collect_loc_rib_paths_impl(family, max_paths)
    }

    pub fn state(&self, family: Family) -> TableState {
        match self.ribs.get(&family) {
            Some(t) => {
                let entries = t.destinations.values().flat_map(|x| x.entry.iter());
                let mut num_path = 0;
                let mut num_accepted = 0;
                for p in entries {
                    num_path += 1;
                    if !p.is_filtered() {
                        num_accepted += 1;
                    }
                }
                TableState {
                    num_destination: t.destinations.len(),
                    num_path,
                    num_accepted,
                }
            }

            None => TableState::default(),
        }
    }

    pub fn peer_stats(
        &self,
        peer_addr: &IpAddr,
    ) -> Option<impl Iterator<Item = (Family, &PrefixStats)> + '_> {
        self.route_stats
            .get(peer_addr)
            .map(|m| m.iter().map(|(f, s)| (*f, s)))
    }

    pub fn iter_reach(&self, family: Family) -> impl Iterator<Item = Reach> + '_ {
        self.ribs
            .get(&family)
            .unwrap_or_else(|| self.ribs.get(&Family::EMPTY).unwrap())
            .destinations
            .iter()
            .flat_map(move |(net, dst)| {
                dst.entry.iter().map(move |e| Reach {
                    source: e.path.source.clone(),
                    family,
                    net: packet::bgp::PathNlri {
                        nlri: net.clone(),
                        path_id: e.remote_path_id,
                    },
                    attr: e.original_attr.clone(),
                    nexthop: e.path.nexthop,
                    timestamp: e.timestamp,
                })
            })
    }

    /// Post-import-policy Adj-RIB-In snapshot: filtered entries are excluded
    /// and `path.attr` (post-policy attributes) is returned.
    pub fn iter_reach_post(&self, family: Family) -> impl Iterator<Item = Reach> + '_ {
        self.ribs
            .get(&family)
            .unwrap_or_else(|| self.ribs.get(&Family::EMPTY).unwrap())
            .destinations
            .iter()
            .flat_map(move |(net, dst)| {
                dst.entry
                    .iter()
                    .filter(|e| !e.is_filtered())
                    .map(move |e| Reach {
                        source: e.path.source.clone(),
                        family,
                        net: packet::bgp::PathNlri {
                            nlri: net.clone(),
                            path_id: e.remote_path_id,
                        },
                        attr: e.path.attr.clone(),
                        nexthop: e.path.nexthop,
                        timestamp: e.timestamp,
                    })
            })
    }

    pub fn families(&self) -> impl Iterator<Item = Family> + '_ {
        self.ribs.keys().filter(|f| **f != Family::EMPTY).copied()
    }

    /// Collects paths from `peer` across the RIB.
    ///
    /// The returned tuples carry the pre-import-policy attributes
    /// (`original_attr`) so the caller can re-apply the current import policy
    /// and re-insert with [`Table::insert`].
    ///
    /// When `family` is `Some(f)` only paths for that address family are
    /// returned; `None` returns paths from all families.
    ///
    /// When `include_stale` is false, stale paths (held during GR helper mode)
    /// are excluded.  Soft reset IN uses `false` because re-applying policy to
    /// stale routes has no practical effect and would cause spurious churn.
    /// RTC filter construction uses `true` when the peer is reconnecting so
    /// that the pre-GR RT interests continue to gate VPN advertisement until
    /// a fresh RTC End-of-RIB arrives (RFC 4684 ss.5-6).
    pub fn collect_adj_in_paths(
        &self,
        peer: std::net::IpAddr,
        family: Option<Family>,
        include_stale: bool,
    ) -> Vec<SoftResetPath> {
        let mut out = Vec::new();
        for (fam, rib) in &self.ribs {
            if *fam == Family::EMPTY {
                continue;
            }
            if let Some(filter) = family
                && *fam != filter
            {
                continue;
            }
            for (net, dst) in &rib.destinations {
                for entry in &dst.entry {
                    if entry.path.source.remote_addr != peer {
                        continue;
                    }
                    if !include_stale && entry.path.source.is_stale() {
                        continue;
                    }
                    out.push((
                        *fam,
                        net.clone(),
                        entry.remote_path_id,
                        entry.path.nexthop,
                        Arc::clone(&entry.path.source),
                        Arc::clone(&entry.original_attr),
                        entry.timestamp,
                    ));
                }
            }
        }
        out
    }

    /// Returns paths in the global RIB for the given destination.
    ///
    /// When `enable_filtered` is false only unfiltered (policy-accepted) paths
    /// are returned.  When true all paths are returned and those suppressed by
    /// import policy have `filtered` set to true.
    fn global_paths(dst: &Destination, enable_filtered: bool) -> Vec<PathEntry> {
        dst.entry
            .iter()
            .filter(|p| enable_filtered || !p.is_filtered())
            .map(|p| PathEntry {
                source: p.path.source.clone(),
                nexthop: p.path.nexthop,
                remote_path_id: p.remote_path_id,
                timestamp: p.timestamp,
                attr: p.path.attr.clone(),
                validation: None,
                stale: p.path.source.is_stale(),
                filtered: p.is_filtered(),
            })
            .collect()
    }

    /// Returns paths received from `peer` (Adj-RIB-In view).
    ///
    /// When `enable_filtered` is false only unfiltered paths are returned.
    /// When true all paths from that peer are returned and those suppressed by
    /// import policy have `filtered` set to true.
    fn adj_in_paths(dst: &Destination, peer: IpAddr, enable_filtered: bool) -> Vec<PathEntry> {
        dst.entry
            .iter()
            .filter(|p| p.path.source.remote_addr == peer)
            .filter(|p| enable_filtered || !p.is_filtered())
            .map(|p| PathEntry {
                source: p.path.source.clone(),
                nexthop: p.path.nexthop,
                remote_path_id: p.remote_path_id,
                timestamp: p.timestamp,
                attr: p.original_attr.clone(),
                validation: None,
                stale: p.path.source.is_stale(),
                filtered: p.is_filtered(),
            })
            .collect()
    }

    /// Returns the RS local-RIB best path for `peer`: the best path from all
    /// RS-client peers excluding `peer` itself.
    ///
    /// Uses pre-import-policy attributes (`original_attr`) so callers see what
    /// the originating peer actually sent, mirroring GoBGP's rsRib behaviour.
    fn rs_local_paths(dst: &Destination, peer: IpAddr) -> Vec<PathEntry> {
        // dst.entry is ordered best first, so the first candidate is the best
        // one.
        let best = dst.entry.iter().find(|e| {
            e.path.source.is_rs_client() && e.path.source.remote_addr != peer && !e.is_filtered()
        });
        best.into_iter()
            .map(|p| PathEntry {
                source: p.path.source.clone(),
                nexthop: p.path.nexthop,
                remote_path_id: 0,
                timestamp: p.timestamp,
                attr: p.original_attr.clone(),
                validation: None,
                stale: p.path.source.is_stale(),
                filtered: false,
            })
            .collect()
    }

    /// Iterates destinations matching `query` and `prefixes` for the given `family`.
    ///
    /// When `prefixes` is empty all destinations are returned; otherwise only
    /// destinations matching at least one `PrefixFilter` are included.
    /// `LookupType::Exact` requires an identical prefix; `Longer` returns
    /// entries that are equally or more specific; `Shorter` returns entries
    /// that are equally or less specific.
    pub fn destinations(
        &self,
        query: TableQuery,
        family: Family,
        prefixes: Vec<PrefixFilter>,
        enable_filtered: bool,
    ) -> impl Iterator<Item = DestinationEntry> + '_ {
        self.ribs
            .get(&family)
            .unwrap_or_else(|| self.ribs.get(&Family::EMPTY).unwrap())
            .destinations
            .iter()
            .filter(move |(net, _)| {
                prefixes.is_empty()
                    || prefixes.iter().any(|f| match f.lookup_type {
                        LookupType::Exact => **net == f.prefix,
                        LookupType::Longer => nlri_contains(&f.prefix, net),
                        LookupType::Shorter => nlri_contains(net, &f.prefix),
                    })
            })
            .map(move |(net, dst)| {
                let paths = match query {
                    TableQuery::Global => Self::global_paths(dst, enable_filtered),
                    TableQuery::AdjIn(peer) => Self::adj_in_paths(dst, peer, enable_filtered),
                    TableQuery::RsLocal(peer) => Self::rs_local_paths(dst, peer),
                };
                DestinationEntry {
                    net: net.clone(),
                    paths,
                }
            })
            .filter(|d| !d.paths.is_empty())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn insert(
        &mut self,
        source: Arc<Source>,
        family: Family,
        net: packet::Nlri,
        remote_id: u32,
        nexthop: Option<bgp::Nexthop>,
        attr: Arc<packet::PathAttributes>,
        original_attr: Option<Arc<packet::PathAttributes>>,
        filtered: bool,
        nexthop_invalid: bool,
        prefix_limit: Option<(u32, &Arc<AtomicU64>)>,
        timestamp: u32,
    ) -> InsertResult {
        let flags = if filtered { RibEntry::FLAG_FILTERED } else { 0 }
            | if nexthop_invalid {
                RibEntry::FLAG_NEXTHOP_INVALID
            } else {
                0
            }
            | if has_llgr_stale_community(&attr) {
                RibEntry::FLAG_LLGR_STALE_COMMUNITY
            } else {
                0
            };

        let (shard_idx, max_destinations) = (self.shard_idx, self.max_destinations);
        let rt = self
            .ribs
            .entry(family)
            .or_insert_with(|| Rib::new(shard_idx, max_destinations));
        let deferring = rt.deferring;
        let mut created = false;
        let dst = match rt.destinations.entry(net.clone()) {
            std::collections::hash_map::Entry::Occupied(e) => e.into_mut(),
            std::collections::hash_map::Entry::Vacant(e) => {
                // A vacant destination is always a new prefix for this peer.
                // RFC 4486 §4: check the per-peer limit before allocating so
                // a refused prefix leaves no empty destination and no ID
                // behind. The peer's limit takes precedence over TableFull.
                if let Some((max, counter)) = prefix_limit
                    && counter.load(Ordering::Relaxed) >= u64::from(max)
                {
                    return InsertResult::PrefixLimitExceeded;
                }
                // The 24-bit local dest_id space of this shard and family is
                // used up. Refuse the route rather than hand out an ID that
                // collides with another destination; nothing is stored.
                let Some(id) = rt.id_allocator.alloc() else {
                    return InsertResult::TableFull(net);
                };
                created = true;
                e.insert(Destination::with_id(id))
            }
        };

        // Used by the RFC 5004 step of compare().
        let old_best_id = dst.unfiltered_best().map(|e| e.path.local_path_id);

        // Capture the current best's (source, attr, nexthop) before any modification.
        // Comparing it with the post-insertion best detects all best-path changes:
        // new path wins, old best replaced (same local_path_id, new attrs), or
        // old best displaced by a different path after attribute update.
        // Both source and attr are needed: paths may share the same attr Arc when
        // attrs.clone() is used within one UPDATE message (same allocation, same ptr),
        // so attr alone cannot distinguish a different path becoming best.
        // The nexthop is compared too because it lives in a separate Path field, not
        // in attr: without it a re-advertisement that changes only the nexthop of an
        // interned (shared-Arc) attr set would compare equal and be suppressed.
        let old_best_key = dst.unfiltered_best().map(|p| {
            (
                Arc::as_ptr(&p.path.source),
                Arc::as_ptr(&p.path.attr),
                p.path.nexthop,
            )
        });

        // Single pass: find replaced index, check peer_has_path.
        let mut replaced_idx: Option<usize> = None;
        let mut peer_has_path = false;
        for (i, e) in dst.entry.iter().enumerate() {
            // Match by remote_addr + path_id, not by Arc identity.  This correctly
            // replaces a stale path from a previous session (different Source Arc but
            // same peer) when the peer reconnects after GR and re-sends the same route.
            // For non-GR sessions there is at most one Source per remote_addr in the
            // RIB, so the result is identical to an Arc::ptr_eq check.
            if e.path.source.remote_addr == source.remote_addr && e.remote_path_id == remote_id {
                replaced_idx = Some(i);
            } else if e.path.source.remote_addr == source.remote_addr {
                // Count peer paths that are NOT the one being replaced.
                peer_has_path = true;
            }
        }
        let replaced = replaced_idx.map(|i| dst.entry.remove(i));
        // A prefix is "new" for this peer when neither a replacement was found nor
        // does the peer have any other path for this prefix (including Add-Path paths
        // with different path IDs).  This correctly counts unique prefixes per peer.
        let is_new = replaced.is_none() && !peer_has_path;

        // 3. Check the per-peer prefix limit and increment counter for new prefixes.
        //    Replacements and additional Add-Path paths for an already-known prefix
        //    are always accepted regardless of the limit.
        //    A destination made by this call already passed the check above.
        //    It is not repeated: the counter is shared across shards and may
        //    have moved since, and returning here would leave an empty
        //    destination holding an ID.
        if is_new && let Some((max, counter)) = prefix_limit {
            if !created && counter.load(Ordering::Relaxed) >= max as u64 {
                return InsertResult::PrefixLimitExceeded;
            }
            counter.fetch_add(1, Ordering::Relaxed);
        }

        // 4. Build and insert the path.
        let local_path_id = replaced
            .as_ref()
            .map_or_else(|| dst.alloc_path_id(), |old| old.path.local_path_id);

        let original_attr = original_attr.unwrap_or_else(|| Arc::clone(&attr));

        let entry = RibEntry {
            path: Path {
                local_path_id,
                source: source.clone(),
                nexthop,
                attr,
            },
            original_attr,
            remote_path_id: remote_id,
            timestamp,
            flags,
        };

        let stats = self
            .route_stats
            .entry(source.remote_addr)
            .or_default()
            .entry(family)
            .or_default();

        if let Some(ref old) = replaced {
            match (old.is_filtered(), filtered) {
                (true, false) => stats.accepted += 1,
                (false, true) => stats.accepted -= 1,
                _ => {}
            }
        } else if is_new {
            // First path for this prefix from this peer: count the prefix.
            stats.received += 1;
            if !filtered {
                stats.accepted += 1;
            }
        } else {
            // Add-Path: additional path for an already-counted prefix.
            // received stays unchanged; accepted tracks unfiltered paths.
            if !filtered {
                stats.accepted += 1;
            }
        }

        dst.insert_ordered(
            entry,
            is_evpn_type2(&net),
            self.selection_options,
            old_best_id,
        );

        // During Restarting Speaker deferral, routes are accumulated but
        // best-path changes are suppressed; end_deferral() emits them all at once.
        if deferring {
            return InsertResult::NoChange;
        }

        // Compute change flags.
        let new_best_key = dst.unfiltered_best().map(|p| {
            (
                Arc::as_ptr(&p.path.source),
                Arc::as_ptr(&p.path.attr),
                p.path.nexthop,
            )
        });
        let best_changed = old_best_key != new_best_key;
        let any_changed = !filtered || replaced.as_ref().is_some_and(|r| !r.is_filtered());
        if !best_changed && !any_changed {
            return InsertResult::NoChange;
        }
        let replaced_path_id = replaced.as_ref().map(|r| r.path.local_path_id);

        let current_paths = Arc::new(dst.unfiltered_iter().map(|e| e.path.clone()).collect());
        let dest_id = dst.id;

        InsertResult::Changed(NlriChange {
            family,
            net,
            dest_id,
            best_changed,
            any_changed,
            replaced_path_id,
            current_paths,
        })
    }

    /// Set the deferral flag for `family`: best-path changes from `insert()` are
    /// suppressed until `end_deferral()` is called.
    pub fn start_deferral(&mut self, family: Family) {
        let (shard_idx, max) = (self.shard_idx, self.max_destinations);
        self.ribs
            .entry(family)
            .or_insert_with(|| Rib::new(shard_idx, max))
            .deferring = true;
    }

    /// True while best-path changes of `family` are suppressed by
    /// `start_deferral()` (RFC 4724 §4.1).
    pub fn is_deferring(&self, family: Family) -> bool {
        self.ribs.get(&family).is_some_and(|rib| rib.deferring)
    }

    /// Clear the deferral flag for `family` and return one NlriChange per
    /// destination with all current unfiltered paths ready for distribution.
    pub fn end_deferral(&mut self, family: Family) -> Vec<NlriChange> {
        if let Some(ft) = self.ribs.get_mut(&family) {
            ft.deferring = false;
        }
        self.collect_loc_rib_paths(&family)
    }

    /// Returns the nexthop currently stored for the given (remote_addr, family, net, path_id).
    /// Used by callers to look up the old nexthop before calling insert() so they can
    /// unregister it from NHT tracking when the path is replaced.
    pub fn lookup_nexthop(
        &self,
        remote_addr: IpAddr,
        family: Family,
        net: &packet::Nlri,
        path_id: u32,
    ) -> Option<bgp::Nexthop> {
        self.ribs
            .get(&family)?
            .destinations
            .get(net)?
            .entry
            .iter()
            .find(|e| e.path.source.remote_addr == remote_addr && e.remote_path_id == path_id)
            .and_then(|e| e.path.nexthop)
    }

    /// Returns the routing change (if any) and the nexthop of the removed path.
    /// The nexthop is used by the caller to unregister NHT tracking.
    pub fn remove(
        &mut self,
        source: Arc<Source>,
        family: Family,
        net: packet::Nlri,
        remote_id: u32,
        prefix_counter: Option<&Arc<AtomicU64>>,
    ) -> (Option<NlriChange>, Option<bgp::Nexthop>) {
        let Some(rt) = self.ribs.get_mut(&family) else {
            return (None, None);
        };
        let Some(dst) = rt.destinations.get_mut(&net) else {
            return (None, None);
        };
        let dst_id = dst.id;
        // Match by remote_addr + path_id, not by Arc identity.  This correctly
        // removes a stale path from a previous GR session (different Source Arc
        // but same peer) when the peer reconnects and sends a WITHDRAW.
        let Some(i) = dst.entry.iter().position(|e| {
            e.path.source.remote_addr == source.remote_addr
                && e.remote_path_id == remote_id
                // Canonical local and kernel sources both use 0.0.0.0, but
                // an API withdrawal must never remove a kernel-owned path.
                && e.path.source.is_local() == source.is_local()
                && e.path.source.is_kernel() == source.is_kernel()
        }) else {
            return (None, None);
        };

        // Capture (source, attr, nexthop) before removal for best_changed detection.
        let old_best_key = dst.unfiltered_best().map(|p| {
            (
                Arc::as_ptr(&p.path.source),
                Arc::as_ptr(&p.path.attr),
                p.path.nexthop,
            )
        });
        let was_unfiltered = !dst.entry[i].is_filtered();

        let removed = dst.entry.remove(i);
        let removed_nexthop = removed.path.nexthop;
        let removed_was_unfiltered = !removed.is_filtered();

        // Decrement prefix counter if this peer has no more paths for this prefix.
        let peer_still_has_path = dst
            .entry
            .iter()
            .any(|p| p.path.source.remote_addr == source.remote_addr);

        // A path from this peer implies a stats entry; if that ever breaks,
        // skip the stats rather than panic under the shard lock, and never
        // wrap below 0.
        if let Some(stats) = self
            .route_stats
            .get_mut(&source.remote_addr)
            .and_then(|m| m.get_mut(&family))
        {
            if !peer_still_has_path {
                stats.received = stats.received.saturating_sub(1);
            }
            if removed_was_unfiltered {
                stats.accepted = stats.accepted.saturating_sub(1);
            }
        }
        if !peer_still_has_path && let Some(counter) = prefix_counter {
            // Last path for this prefix: decrement the prefix counter.
            dec_prefix_counter(counter);
        }

        if dst.entry.is_empty() {
            rt.id_allocator.dealloc(dst_id);
            rt.destinations.remove(&net);
            let change = if was_unfiltered {
                Some(NlriChange {
                    family,
                    net,
                    dest_id: dst_id,
                    best_changed: true,
                    any_changed: true,
                    replaced_path_id: None,
                    current_paths: Arc::new(vec![]),
                })
            } else {
                None
            };
            return (change, removed_nexthop);
        }

        let new_best_key = dst.unfiltered_best().map(|p| {
            (
                Arc::as_ptr(&p.path.source),
                Arc::as_ptr(&p.path.attr),
                p.path.nexthop,
            )
        });
        let best_changed = old_best_key != new_best_key;
        let any_changed = was_unfiltered;

        if !best_changed && !any_changed {
            return (None, removed_nexthop);
        }

        let current_paths = Arc::new(dst.unfiltered_iter().map(|e| e.path.clone()).collect());

        (
            Some(NlriChange {
                family,
                net,
                dest_id: dst_id,
                best_changed,
                any_changed,
                replaced_path_id: None,
                current_paths,
            }),
            removed_nexthop,
        )
    }

    /// Returns routing changes and the nexthops of all removed paths (for NHT unregistration).
    pub fn drop(&mut self, addr: IpAddr, family: Family) -> (Vec<NlriChange>, Vec<IpAddr>) {
        let mut changes = Vec::new();
        let mut removed_nexthops: Vec<IpAddr> = Vec::new();
        if let Some(fm) = self.route_stats.get_mut(&addr) {
            fm.remove(&family);
            if fm.is_empty() {
                self.route_stats.remove(&addr);
            }
        }
        if let Some(rt) = self.ribs.get_mut(&family) {
            let mut freed_ids = Vec::new();
            rt.destinations.retain(|net, dst| {
                if !dst.entry.iter().any(|e| e.path.source.remote_addr == addr) {
                    return true;
                }
                let old_best_id = dst.unfiltered_best().map(|e| e.path.local_path_id);
                let removed_any_unfiltered = dst.entry.iter().any(|e| {
                    e.path.source.remote_addr == addr && !e.is_filtered() && !e.is_nexthop_invalid()
                });

                // Collect nexthops before removing entries.
                for e in dst.entry.iter() {
                    if e.path.source.remote_addr == addr
                        && let Some(nh) = e.path.nexthop
                    {
                        removed_nexthops.push(nh.addr());
                    }
                }
                dst.entry.retain(|e| e.path.source.remote_addr != addr);

                if !removed_any_unfiltered {
                    if dst.entry.is_empty() {
                        freed_ids.push(dst.id);
                    }
                    return !dst.entry.is_empty();
                }

                if dst.entry.is_empty() {
                    changes.push(NlriChange {
                        family,
                        net: net.clone(),
                        dest_id: dst.id,
                        best_changed: true,
                        any_changed: true,
                        replaced_path_id: None,
                        current_paths: Arc::new(vec![]),
                    });
                    freed_ids.push(dst.id);
                    return false;
                }

                let new_best_id = dst.unfiltered_best().map(|e| e.path.local_path_id);
                let current_paths =
                    Arc::new(dst.unfiltered_iter().map(|e| e.path.clone()).collect());
                changes.push(NlriChange {
                    family,
                    net: net.clone(),
                    dest_id: dst.id,
                    best_changed: old_best_id != new_best_id,
                    any_changed: true,
                    replaced_path_id: None,
                    current_paths,
                });
                true
            });
            for id in freed_ids {
                rt.id_allocator.dealloc(id);
            }
        }
        (changes, removed_nexthops)
    }

    /// Remove only stale paths from `addr` in `family` and re-run best-path
    /// selection.  Used by GR helpers after EOR or deferral timer expiry, where
    /// the peer may have already sent fresh routes in the new session that must
    /// not be disturbed.
    ///
    /// Returns routing changes and the nexthops of all removed paths (for NHT
    /// unregistration).
    pub fn drop_stale(
        &mut self,
        addr: IpAddr,
        family: Family,
        prefix_counter: Option<&Arc<AtomicU64>>,
    ) -> (Vec<NlriChange>, Vec<IpAddr>) {
        // RFC 4724 §4.2: the stale paths are gone. A prefix with a fresh
        // path from the new session stays counted.
        let (changes, nexthops, _) =
            self.drop_paths_where(addr, family, prefix_counter, |e| e.path.source.is_stale());
        (changes, nexthops)
    }

    /// Remove LLGR stale routes for `addr` in `family` when the LLGR stale
    /// timer expires or End-of-RIB ends the synchronization. Mirrors
    /// `drop_stale()` for the LLGR stale flag of the Source.
    pub fn drop_llgr_stale(
        &mut self,
        addr: IpAddr,
        family: Family,
        prefix_counter: Option<&Arc<AtomicU64>>,
    ) -> (Vec<NlriChange>, Vec<IpAddr>) {
        // RFC 9494 §4.2: the paths we retained LLGR stale (Source flag) are
        // gone. A path the live session sent with the LLGR_STALE community
        // is not retained by us: it stays until its sender withdraws it
        // (RFC 9494 §4.3 / §4.4 only makes it least preferred). QA-C-F1.
        let (changes, nexthops, _) = self.drop_paths_where(addr, family, prefix_counter, |e| {
            e.path.source.is_llgr_stale()
        });
        (changes, nexthops)
    }

    /// Removes the paths of `addr` in `family` for which `remove` holds and
    /// re-runs best-path selection where a removed path was a candidate.
    /// `route_stats` and `prefix_counter` stay exact (`account_removed`): a
    /// prefix is uncounted only when the peer has no path left for it.
    ///
    /// Returns the routing changes, the nexthops of the removed paths (for
    /// NHT unregistration) and the number of removed paths.
    fn drop_paths_where(
        &mut self,
        addr: IpAddr,
        family: Family,
        prefix_counter: Option<&Arc<AtomicU64>>,
        remove: impl Fn(&RibEntry) -> bool,
    ) -> (Vec<NlriChange>, Vec<IpAddr>, usize) {
        let matches = |e: &RibEntry| e.path.source.remote_addr == addr && remove(e);
        let mut changes = Vec::new();
        let mut removed_nexthops: Vec<IpAddr> = Vec::new();
        let mut removed_paths = 0usize;
        // Disjoint fields: the stats are kept exact while the RIB is walked.
        let mut stats = self
            .route_stats
            .get_mut(&addr)
            .and_then(|m| m.get_mut(&family));
        if let Some(rt) = self.ribs.get_mut(&family) {
            let mut freed_ids = Vec::new();
            rt.destinations.retain(|net, dst| {
                if !dst.entry.iter().any(&matches) {
                    return true;
                }

                let old_best_id = dst.unfiltered_best().map(|e| e.path.local_path_id);
                let removed_any_unfiltered = dst
                    .entry
                    .iter()
                    .any(|e| matches(e) && !e.is_filtered() && !e.is_nexthop_invalid());

                // Collect nexthops and count accepted paths before removing.
                let mut removed_accepted = 0;
                for e in dst.entry.iter().filter(|e| matches(e)) {
                    removed_paths += 1;
                    removed_accepted += u64::from(!e.is_filtered());
                    if let Some(nh) = e.path.nexthop {
                        removed_nexthops.push(nh.addr());
                    }
                }
                dst.entry.retain(|e| !matches(e));

                let peer_still_has_path =
                    dst.entry.iter().any(|p| p.path.source.remote_addr == addr);
                account_removed(
                    stats.as_deref_mut(),
                    prefix_counter,
                    removed_accepted,
                    !peer_still_has_path,
                );

                if !removed_any_unfiltered {
                    if dst.entry.is_empty() {
                        freed_ids.push(dst.id);
                    }
                    return !dst.entry.is_empty();
                }

                if dst.entry.is_empty() {
                    changes.push(NlriChange {
                        family,
                        net: net.clone(),
                        dest_id: dst.id,
                        best_changed: true,
                        any_changed: true,
                        replaced_path_id: None,
                        current_paths: Arc::new(vec![]),
                    });
                    freed_ids.push(dst.id);
                    return false;
                }

                let new_best_id = dst.unfiltered_best().map(|e| e.path.local_path_id);
                let current_paths =
                    Arc::new(dst.unfiltered_iter().map(|e| e.path.clone()).collect());
                changes.push(NlriChange {
                    family,
                    net: net.clone(),
                    dest_id: dst.id,
                    best_changed: old_best_id != new_best_id,
                    any_changed: true,
                    replaced_path_id: None,
                    current_paths,
                });
                true
            });
            for id in freed_ids {
                rt.id_allocator.dealloc(id);
            }
        }
        // PERF-C06 (L5): the peer's last path of the family went, so its
        // stats entry goes too, as in `Table::drop`; `insert` creates it
        // again. O(1); a dynamic neighbor's address is chosen remotely.
        if let Some(fm) = self.route_stats.get_mut(&addr) {
            if fm
                .get(&family)
                .is_some_and(|s| s.received == 0 && s.accepted == 0)
            {
                fm.remove(&family);
            }
            if fm.is_empty() {
                self.route_stats.remove(&addr);
            }
        }
        (changes, removed_nexthops, removed_paths)
    }

    /// Update the nexthop-invalid flag for all paths whose nexthop equals `addr`.
    ///
    /// When `reachable` is false, those paths are excluded from best-path
    /// selection as if they were import-filtered.  When `reachable` is true,
    /// the flag is cleared and they become eligible again.
    ///
    /// Returns one `NlriChange` per destination where the flag changed.
    pub fn update_nexthop_validity(&mut self, addr: IpAddr, reachable: bool) -> Vec<NlriChange> {
        let mut changes = Vec::new();
        for (family, rt) in &mut self.ribs {
            for (net, dst) in &mut rt.destinations {
                // Phase 1: capture best before modification.
                let old_best_key = dst
                    .entry
                    .iter()
                    .find(|p| !p.is_filtered() && !p.is_nexthop_invalid())
                    .map(|p| {
                        (
                            Arc::as_ptr(&p.path.source),
                            Arc::as_ptr(&p.path.attr),
                            p.path.nexthop,
                        )
                    });

                // Phase 2: update flags for matching entries.
                let mut any_changed = false;
                for entry in &mut dst.entry {
                    if entry.path.nexthop.map(|nh| nh.addr()) == Some(addr) {
                        let now_invalid = !reachable;
                        if entry.is_nexthop_invalid() != now_invalid {
                            entry.set_nexthop_invalid(now_invalid);
                            any_changed = true;
                        }
                    }
                }
                if !any_changed {
                    continue;
                }
                // Reachability is part of the order: entries with an
                // unreachable nexthop are kept after the eligible ones.
                dst.reposition(is_evpn_type2(net), self.selection_options, |e| {
                    e.path.nexthop.map(|nh| nh.addr()) == Some(addr)
                });

                // Phase 3: compute change after modification.
                let new_best_key = dst
                    .entry
                    .iter()
                    .find(|p| !p.is_filtered() && !p.is_nexthop_invalid())
                    .map(|p| {
                        (
                            Arc::as_ptr(&p.path.source),
                            Arc::as_ptr(&p.path.attr),
                            p.path.nexthop,
                        )
                    });
                let best_changed = old_best_key != new_best_key;
                let current_paths =
                    Arc::new(dst.unfiltered_iter().map(|e| e.path.clone()).collect());
                changes.push(NlriChange {
                    family: *family,
                    net: net.clone(),
                    dest_id: dst.id,
                    best_changed,
                    any_changed: true,
                    replaced_path_id: None,
                    current_paths,
                });
            }
        }
        changes
    }

    /// Mark all paths from `addr` in `family` as GR stale.
    ///
    /// The GR stale state is not used in best-path selection, so this does
    /// not change the best path or the order of the paths.
    pub fn restale(&mut self, addr: IpAddr, family: Family) {
        if let Some(rt) = self.ribs.get(&family) {
            for dst in rt.destinations.values() {
                for p in &dst.entry {
                    if p.path.source.remote_addr == addr {
                        p.path.source.mark_stale();
                    }
                }
            }
        }
    }

    /// Mark the source for `addr` as LLGR stale in `family`.
    ///
    /// Sets `source.mark_llgr_stale()` on all paths from `addr`, re-sorts
    /// affected destinations, and returns best-path changes for distribution.
    /// Mirrors `restale()` but for the LLGR stale flag.
    ///
    /// The caller must also call `drop_no_llgr()` for the same addr/family to
    /// delete paths that carry the NO_LLGR community (RFC 9494 §4.2 MUST).
    pub fn restale_llgr(&mut self, addr: IpAddr, family: Family) -> Vec<NlriChange> {
        self.restale_llgr_where(addr, family, |_| true)
    }

    /// Like [`Table::restale_llgr`], but only for the paths of `addr` in
    /// `family` whose Source we retain for the peer: one already GR stale
    /// (`Source::is_stale`), or one of `ending`, the Sources of the session
    /// whose end starts the LLGR stale period.
    ///
    /// RFC 9494 §4.2 (SEC-C02): the LLGR stale period covers the routes
    /// retained for the peer that went down. A path of any other Source of
    /// the address (a live session of the peer) is not marked, so a timer
    /// can never make the live session's routes LLGR stale, nor have them
    /// removed as such later.
    pub fn restale_llgr_retained(
        &mut self,
        addr: IpAddr,
        family: Family,
        ending: &[Arc<Source>],
    ) -> Vec<NlriChange> {
        self.restale_llgr_where(addr, family, |s| is_retained(s, ending))
    }

    fn restale_llgr_where(
        &mut self,
        addr: IpAddr,
        family: Family,
        retained: impl Fn(&Arc<Source>) -> bool,
    ) -> Vec<NlriChange> {
        let matches = |e: &RibEntry| e.path.source.remote_addr == addr && retained(&e.path.source);
        let mut changes = Vec::new();
        if let Some(rt) = self.ribs.get_mut(&family) {
            for (net, dst) in rt.destinations.iter_mut() {
                if !dst.entry.iter().any(matches) {
                    continue;
                }
                let old_best_id = dst.unfiltered_best().map(|e| e.path.local_path_id);
                let any_unfiltered_from_addr =
                    dst.entry.iter().any(|e| matches(e) && !e.is_filtered());
                for p in dst.entry.iter() {
                    if matches(p) {
                        p.path.source.mark_llgr_stale();
                    }
                }
                dst.reposition(is_evpn_type2(net), self.selection_options, matches);
                let new_best_id = dst.unfiltered_best().map(|e| e.path.local_path_id);
                let best_changed = old_best_id != new_best_id;
                if best_changed || any_unfiltered_from_addr {
                    let current_paths = Arc::new(
                        dst.entry
                            .iter()
                            .filter(|e| !e.is_filtered())
                            .map(|e| e.path.clone())
                            .collect(),
                    );
                    changes.push(NlriChange {
                        family,
                        net: net.clone(),
                        dest_id: dst.id,
                        best_changed,
                        any_changed: any_unfiltered_from_addr,
                        replaced_path_id: None,
                        current_paths,
                    });
                }
            }
        }
        changes
    }

    /// Remove routes from `addr` in `family` that carry the NO_LLGR community
    /// (0xFFFF0007).  Called together with `restale_llgr()` when the LLGR stale
    /// period begins (RFC 9494 §4.2 MUST).
    pub fn drop_no_llgr(
        &mut self,
        addr: IpAddr,
        family: Family,
        prefix_counter: Option<&Arc<AtomicU64>>,
    ) -> (Vec<NlriChange>, Vec<IpAddr>) {
        // RFC 9494 §4.2: the NO_LLGR paths are gone.
        let (changes, nexthops, _) = self.drop_paths_where(addr, family, prefix_counter, |e| {
            has_no_llgr_community(&e.path.attr)
        });
        (changes, nexthops)
    }

    /// Like [`Table::drop_no_llgr`], but only for the paths whose Source we
    /// retain (see [`Table::restale_llgr_retained`]): RFC 9494 §4.2 deletes
    /// the NO_LLGR routes that would otherwise be retained LLGR stale, not
    /// a live session's (SEC-C02).
    pub fn drop_no_llgr_retained(
        &mut self,
        addr: IpAddr,
        family: Family,
        ending: &[Arc<Source>],
        prefix_counter: Option<&Arc<AtomicU64>>,
    ) -> (Vec<NlriChange>, Vec<IpAddr>) {
        let (changes, nexthops, _) = self.drop_paths_where(addr, family, prefix_counter, |e| {
            has_no_llgr_community(&e.path.attr) && is_retained(&e.path.source, ending)
        });
        (changes, nexthops)
    }

    /// Removes the paths of `source` itself in `family`; paths of other
    /// Sources with the same address (a newer session of the peer) stay.
    /// `prefix_counter` and `route_stats` follow (`drop_paths_where`).
    ///
    /// RFC 4724 §4.2 (RFC-006): the teardown of a session that a newer
    /// session of the same peer has superseded removes only what it still
    /// holds itself, so it does not touch the live session's routes.
    ///
    /// Returns the routing changes, the nexthops of the removed paths and
    /// the number of removed paths.
    pub fn drop_source(
        &mut self,
        family: Family,
        source: &Arc<Source>,
        prefix_counter: Option<&Arc<AtomicU64>>,
    ) -> (Vec<NlriChange>, Vec<IpAddr>, usize) {
        self.drop_paths_where(source.remote_addr, family, prefix_counter, |e| {
            Arc::ptr_eq(&e.path.source, source)
        })
    }

    /// Removes the GR-stale paths of `addr` in `family` whose Source is not
    /// LLGR-stale and not in `exclude`.
    ///
    /// RFC 4724 §4.2 / RFC 8538 §4.1: the GR stale routes go at a
    /// consecutive restart without the N-bit or when the stale timer runs
    /// out; LLGR-stale routes are bounded by their own timer (RFC 9494
    /// §4.2), and the caller excludes the Sources it has just marked stale.
    ///
    /// Returns the routing changes, the nexthops of the removed paths and
    /// the number of removed paths.
    pub fn drop_gr_only_stale(
        &mut self,
        addr: IpAddr,
        family: Family,
        exclude: &[Arc<Source>],
        prefix_counter: Option<&Arc<AtomicU64>>,
    ) -> (Vec<NlriChange>, Vec<IpAddr>, usize) {
        // RFC 8538 §4.1: the stale timer deletes every route still GR stale.
        // LLGR stale means that we marked the Source (RFC 9494 §4.2); a
        // received LLGR_STALE community does not start an LLGR stale period
        // for the path, so it does not keep it (QA-C-F2).
        self.drop_paths_where(addr, family, prefix_counter, |e| {
            e.path.source.is_stale()
                && !e.path.source.is_llgr_stale()
                && !exclude.iter().any(|x| Arc::ptr_eq(x, &e.path.source))
        })
    }

    pub fn new(shard_idx: u32) -> Self {
        Self::with_destination_limit(shard_idx, MAX_DESTINATIONS_PER_SHARD)
    }

    /// Like [`Table::new`], but each `Rib` holds at most `max_destinations`
    /// destinations. Only tests use a value below
    /// `MAX_DESTINATIONS_PER_SHARD`; it is public so the daemon's tests can
    /// reach the [`InsertResult::TableFull`] path.
    ///
    /// # Panics
    ///
    /// Panics unless `max_destinations` is in
    /// `1..=MAX_DESTINATIONS_PER_SHARD`, or if `shard_idx` does not fit in
    /// the 8 shard bits of a dest_id. Callers must validate any value that
    /// does not come from a constant.
    #[doc(hidden)]
    pub fn with_destination_limit(shard_idx: u32, max_destinations: u32) -> Self {
        assert!(
            (1..=MAX_DESTINATIONS_PER_SHARD).contains(&max_destinations),
            "max_destinations must be in 1..=MAX_DESTINATIONS_PER_SHARD"
        );
        Table {
            ribs: vec![(Family::EMPTY, Rib::new(shard_idx, max_destinations))]
                .into_iter()
                .collect(),
            route_stats: KeyedHashMap::default(),
            shard_idx,
            max_destinations,
            selection_options: SelectionOptions::default(),
        }
    }

    /// Index of this shard, as packed into bits [31:24] of its dest_ids.
    pub fn shard_idx(&self) -> u32 {
        self.shard_idx
    }

    /// Destinations each per-family RIB of this table may hold before
    /// [`Table::insert`] returns [`InsertResult::TableFull`] for a new one.
    /// [`MAX_DESTINATIONS_PER_SHARD`] unless built with
    /// [`Table::with_destination_limit`].
    pub fn max_destinations(&self) -> u32 {
        self.max_destinations
    }

    /// Sets the options for best-path selection. Called once before BGP
    /// starts, at StartBgp or when the config file is loaded. The options
    /// are not changed after that, so paths already in the table are not
    /// ordered again.
    pub fn set_selection_options(&mut self, opts: SelectionOptions) {
        self.selection_options = opts;
    }

    pub fn selection_options(&self) -> SelectionOptions {
        self.selection_options
    }

    #[allow(clippy::too_many_arguments)]
    pub fn apply_policy(
        assignment: &PolicyAssignment,
        source: &Arc<Source>,
        net: &packet::Nlri,
        attr: &mut Arc<packet::PathAttributes>,
        nexthop: &mut Option<bgp::Nexthop>,
        local_addr: IpAddr,
        peer_addr: IpAddr,
        rpki: Option<&RpkiTable>,
        original_nexthop: Option<bgp::Nexthop>,
        is_confed: bool,
    ) -> Disposition {
        assignment.apply(
            source,
            net,
            attr,
            nexthop,
            original_nexthop,
            is_confed,
            local_addr,
            peer_addr,
            rpki,
        )
    }
}

pub mod policy;
pub use policy::*;

#[derive(Clone)]
pub struct Roa {
    pub max_length: u8,
    pub as_number: u32,
    pub source: Arc<IpAddr>,
}

impl Roa {
    pub fn new(max_length: u8, as_number: u32, source: Arc<IpAddr>) -> Self {
        Roa {
            max_length,
            as_number,
            source,
        }
    }
}

#[derive(Default)]
pub struct RpkiTableState {
    pub num_records_v4: u32,
    pub num_records_v6: u32,
    pub num_prefixes_v4: u32,
    pub num_prefixes_v6: u32,
}

#[derive(Default, Clone)]
pub struct RpkiTable {
    roas: FnvHashMap<Family, PatriciaMap<Vec<Arc<Roa>>>>,
}

impl RpkiTable {
    pub fn new() -> Self {
        let roas: FnvHashMap<Family, PatriciaMap<_>> = vec![
            (Family::IPV4, PatriciaMap::default()),
            (Family::IPV6, PatriciaMap::default()),
        ]
        .drain(..)
        .collect();
        RpkiTable { roas }
    }

    fn key_to_addr(mut key: Vec<u8>) -> packet::IpNet {
        let mask = key
            .pop()
            .expect("RPKI trie key must end with a prefix-length byte");
        let prefix = match key.len() {
            4 => {
                let mut octets = [0_u8; 4];
                octets.clone_from_slice(&key[..]);
                IpAddr::from(octets)
            }
            16 => {
                let mut octets = [0_u8; 16];
                octets.clone_from_slice(&key[..]);
                IpAddr::from(octets)
            }
            n => {
                unreachable!("RPKI trie key address length must be 4 (IPv4) or 16 (IPv6), got {n}")
            }
        };
        packet::IpNet::new(prefix, mask)
    }

    /// Builds the trie key for a prefix: the full-width address with the
    /// host bits cleared, followed by the prefix length.
    fn prefix_key(mut addr: Vec<u8>, len: u8) -> Vec<u8> {
        for (i, b) in addr.iter_mut().enumerate() {
            let bits = (len as usize).saturating_sub(i * 8).min(8);
            *b &= !(0xff_u16 >> bits) as u8;
        }
        addr.push(len);
        addr
    }

    pub fn validate(
        &self,
        source: &Arc<Source>,
        net: &packet::Nlri,
        attr: &Arc<packet::PathAttributes>,
    ) -> Option<RpkiValidation> {
        let (family, addr_bytes, mask) = match net {
            packet::Nlri::V4(n) => (Family::IPV4, n.addr.octets().to_vec(), n.mask),
            packet::Nlri::V6(n) => (Family::IPV6, n.addr.octets().to_vec(), n.mask),
            _ => return None,
        };
        let m = self.roas.get(&family)?;
        if m.is_empty() {
            return None;
        }
        let mut result = RpkiValidation {
            state: RpkiValidationState::NotFound,
            reason: RpkiValidationReason::None,
            matched: Vec::new(),
            unmatched_asn: Vec::new(),
            unmatched_length: Vec::new(),
        };
        // RFC 6811 §2: the origin AS is the rightmost AS of the final
        // AS_SEQUENCE segment; if the final segment is an AS_SET the origin is
        // NONE, which no ROA can match. A route with no AS_PATH segments
        // (confederation segments aside) originated in our own AS.
        let asn = match attr.get(packet::Attribute::AS_PATH) {
            Some(a) => {
                let stripped = a.as_path_strip_confed();
                if stripped.binary().is_none_or(|b| b.is_empty()) {
                    Some(source.local_asn)
                } else {
                    stripped.as_path_origin()
                }
            }
            None => Some(source.local_asn),
        };
        // RFC 6811 §2: a ROA covers the route when its prefix length is no
        // longer than the route's and the route's address falls within it.
        // Trie keys are the full-width network address followed by the
        // prefix length, so probe each candidate length in turn.
        for len in 0..=mask {
            let key = RpkiTable::prefix_key(addr_bytes.clone(), len);
            let Some(entry) = m.get(&key) else {
                continue;
            };
            let ipnet = RpkiTable::key_to_addr(key);
            for roa in entry {
                if mask <= roa.max_length {
                    if roa.as_number != 0 && Some(roa.as_number) == asn {
                        result.matched.push((ipnet.clone(), roa.as_ref().clone()));
                    } else {
                        result
                            .unmatched_asn
                            .push((ipnet.clone(), roa.as_ref().clone()));
                    }
                } else {
                    result
                        .unmatched_length
                        .push((ipnet.clone(), roa.as_ref().clone()));
                }
            }
        }
        if !result.matched.is_empty() {
            result.state = RpkiValidationState::Valid;
        } else if !result.unmatched_asn.is_empty() {
            result.state = RpkiValidationState::Invalid;
            result.reason = RpkiValidationReason::Asn;
        } else if !result.unmatched_length.is_empty() {
            result.state = RpkiValidationState::Invalid;
            result.reason = RpkiValidationReason::Length;
        }
        Some(result)
    }

    pub fn insert(&mut self, net: packet::IpNet, roa: Arc<Roa>) {
        let (family, key, mask) = match net {
            packet::IpNet::V4(net) => (Family::IPV4, net.addr.octets().to_vec(), net.mask),
            packet::IpNet::V6(net) => (Family::IPV6, net.addr.octets().to_vec(), net.mask),
        };
        let key = RpkiTable::prefix_key(key, mask);
        match self.roas.get_mut(&family).unwrap().get_mut(&key) {
            Some(entry) => {
                for e in entry.iter() {
                    if Arc::ptr_eq(&e.source, &roa.source)
                        && e.max_length == roa.max_length
                        && e.as_number == roa.as_number
                    {
                        return;
                    }
                }
                entry.push(roa);
            }
            None => {
                self.roas.get_mut(&family).unwrap().insert(key, vec![roa]);
            }
        }
    }

    pub fn remove(&mut self, net: packet::IpNet, roa: &Roa) {
        let (family, key, mask) = match net {
            packet::IpNet::V4(n) => (Family::IPV4, n.addr.octets().to_vec(), n.mask),
            packet::IpNet::V6(n) => (Family::IPV6, n.addr.octets().to_vec(), n.mask),
        };
        let key = RpkiTable::prefix_key(key, mask);
        let trie = self.roas.get_mut(&family).unwrap();
        let is_empty = if let Some(entry) = trie.get_mut(&key) {
            entry.retain(|e| {
                !(Arc::ptr_eq(&e.source, &roa.source)
                    && e.max_length == roa.max_length
                    && e.as_number == roa.as_number)
            });
            entry.is_empty()
        } else {
            false
        };
        if is_empty {
            trie.remove(key);
        }
    }

    pub fn drop_source(&mut self, source: Arc<IpAddr>) {
        for roa in self.roas.values_mut() {
            let mut empty = Vec::new();
            for (n, e) in roa.iter_mut() {
                let mut i = 0;
                while i != e.len() {
                    if Arc::ptr_eq(&e[i].source, &source) {
                        e.remove(i);
                    } else {
                        i += 1;
                    }
                }
                if e.is_empty() {
                    empty.push(n);
                }
            }
            for n in empty {
                roa.remove(n);
            }
        }
    }

    pub fn state(&self, addr: &IpAddr) -> RpkiTableState {
        let mut state = RpkiTableState::default();
        for (family, roas) in self.roas.iter() {
            let mut records = 0;
            let mut prefixes = 0;
            for (_, e) in roas.iter() {
                for r in e {
                    if &*r.source == addr {
                        prefixes += 1;
                    }
                }
                if prefixes != 0 {
                    records += 1;
                }
            }
            match *family {
                Family::IPV4 => {
                    state.num_records_v4 += records;
                    state.num_prefixes_v4 += prefixes;
                }
                Family::IPV6 => {
                    state.num_records_v6 += records;
                    state.num_prefixes_v6 += prefixes;
                }
                _ => {}
            }
        }
        state
    }

    pub fn iter(&self, family: Family) -> impl Iterator<Item = (packet::IpNet, &Roa)> + '_ {
        self.roas.get(&family).unwrap().iter().flat_map(|(n, e)| {
            let net = RpkiTable::key_to_addr(n);
            e.iter().map(move |r| (net.clone(), r.as_ref()))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn source(addr: u8, remote_asn: u32, local_asn: u32, router_id: u8) -> Arc<Source> {
        let role = if remote_asn == local_asn {
            PeerRole::Ibgp
        } else {
            PeerRole::Ebgp
        };
        Arc::new(Source::new(
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, addr)),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 254)),
            remote_asn,
            local_asn,
            Ipv4Addr::new(0, 0, 0, router_id),
            role,
        ))
    }

    fn nlri(a: u8, b: u8, c: u8, d: u8, mask: u8) -> packet::Nlri {
        packet::Nlri::V4(packet::bgp::Ipv4Net {
            addr: Ipv4Addr::new(a, b, c, d),
            mask,
        })
    }

    fn nh() -> Option<bgp::Nexthop> {
        Some(bgp::Nexthop::V4(Ipv4Addr::new(10, 0, 0, 1)))
    }

    fn empty_attrs() -> Arc<packet::PathAttributes> {
        Arc::new(packet::PathAttributes::default())
    }

    #[test]
    fn remove_keeps_local_and_kernel_sources_distinct() {
        for (owner, other) in [
            (Source::kernel(), Source::local()),
            (Source::local(), Source::kernel()),
        ] {
            let mut rt = Table::new(0);
            let net = nlri(10, 0, 0, 0, 24);
            rt.insert(
                owner.clone(),
                Family::IPV4,
                net.clone(),
                0,
                nh(),
                empty_attrs(),
                None,
                false,
                false,
                None,
                0,
            );
            assert!(
                rt.remove(other, Family::IPV4, net.clone(), 0, None)
                    .0
                    .is_none()
            );
            assert_eq!(rt.collect_loc_rib_paths(&Family::IPV4).len(), 1);
            assert!(rt.remove(owner, Family::IPV4, net, 0, None).0.is_some());
            assert!(rt.collect_loc_rib_paths(&Family::IPV4).is_empty());
        }
    }

    fn attrs_with_local_pref(val: u32) -> Arc<packet::PathAttributes> {
        Arc::new(packet::PathAttributes::new(vec![
            packet::Attribute::new_with_value(packet::Attribute::LOCAL_PREF, val).unwrap(),
        ]))
    }

    fn attrs_with_origin(val: u32) -> Arc<packet::PathAttributes> {
        Arc::new(packet::PathAttributes::new(vec![
            packet::Attribute::new_with_value(packet::Attribute::ORIGIN, val).unwrap(),
        ]))
    }

    fn attrs_with_as_path_len(len: u8) -> Arc<packet::PathAttributes> {
        // Build AS_PATH binary: type=SEQ, count=len, then len * 4 bytes (dummy ASNs)
        let mut bin = Vec::new();
        bin.push(packet::Attribute::AS_PATH_TYPE_SEQ);
        bin.push(len);
        for i in 0..len as u32 {
            bin.extend_from_slice(&(65000 + i).to_be_bytes());
        }
        Arc::new(packet::PathAttributes::new(vec![
            packet::Attribute::new_with_bin(packet::Attribute::AS_PATH, bin).unwrap(),
        ]))
    }

    /// Flat list of (nlri, path, rank) from collect_loc_rib_paths(), sorted by nlri then rank.
    /// Replaces old rt.best() which returned a flat Vec<Change>.
    fn flat_best(rt: &Table, family: &Family) -> Vec<(packet::Nlri, Path, usize)> {
        let mut result = Vec::new();
        for change in rt.collect_loc_rib_paths(family) {
            for (i, path) in change.current_paths.iter().cloned().enumerate() {
                result.push((change.net.clone(), path, i + 1));
            }
        }
        result
    }

    // --- drop ---

    #[test]
    fn drop_source() {
        let s1 = Arc::new(Source::new(
            IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            IpAddr::V4(Ipv4Addr::new(1, 1, 1, 2)),
            1,
            2,
            Ipv4Addr::new(1, 1, 1, 1),
            PeerRole::Ebgp,
        ));
        let s2 = Arc::new(Source::new(
            IpAddr::V4(Ipv4Addr::new(1, 1, 1, 2)),
            IpAddr::V4(Ipv4Addr::new(1, 1, 1, 2)),
            1,
            2,
            Ipv4Addr::new(1, 1, 1, 2),
            PeerRole::Ebgp,
        ));

        let n1 = nlri(1, 0, 0, 0, 24);
        let n2 = nlri(2, 0, 0, 0, 24);
        let n3 = nlri(3, 0, 0, 0, 24);

        let mut rt = Table::new(0);
        let family = Family::IPV4;
        let attrs = Arc::new(packet::PathAttributes::default());

        rt.insert(
            s1.clone(),
            family,
            n1.clone(),
            0,
            nh(),
            attrs.clone(),
            None,
            false,
            false,
            None,
            0u32,
        );
        rt.insert(
            s2,
            family,
            n1.clone(),
            0,
            nh(),
            attrs.clone(),
            None,
            false,
            false,
            None,
            0u32,
        );
        rt.insert(
            s1.clone(),
            family,
            n2.clone(),
            0,
            nh(),
            attrs.clone(),
            None,
            false,
            false,
            None,
            0u32,
        );
        rt.insert(
            s1.clone(),
            family,
            n3.clone(),
            0,
            nh(),
            attrs.clone(),
            None,
            false,
            false,
            None,
            0u32,
        );

        assert_eq!(rt.ribs.get(&family).unwrap().destinations.len(), 3);
        rt.drop(s1.remote_addr, family);
        assert_eq!(rt.ribs.get(&family).unwrap().destinations.len(), 1);
    }

    // --- single_aspath_match ---

    #[test]
    fn single_aspath_match() {
        assert_eq!(
            SingleAsPathMatch::LeftMost(65100),
            SingleAsPathMatch::new("^65100_").unwrap()
        );
        assert_eq!(
            SingleAsPathMatch::Origin(65100),
            SingleAsPathMatch::new("_65100$").unwrap()
        );
        assert_eq!(
            SingleAsPathMatch::Include(65100),
            SingleAsPathMatch::new("_65100_").unwrap()
        );
        assert_eq!(
            SingleAsPathMatch::Only(65100),
            SingleAsPathMatch::new("^65100$").unwrap(),
        );
    }

    // --- insert basic ---

    #[test]
    fn insert_single() {
        let mut rt = Table::new(0);
        let update = rt.insert(
            source(1, 65001, 65000, 1),
            Family::IPV4,
            nlri(10, 0, 0, 0, 24),
            0,
            nh(),
            empty_attrs(),
            None,
            false,
            false,
            None,
            0u32,
        );
        assert!(update.as_changed().unwrap().any_changed);
        assert!(update.as_changed().unwrap().best_changed);
    }

    #[test]
    fn insert_same_nlri_no_best_change() {
        let mut rt = Table::new(0);
        let net = nlri(10, 0, 0, 0, 24);
        // Insert with router_id=1 (lower, so this is best)
        rt.insert(
            source(1, 65001, 65000, 1),
            Family::IPV4,
            net.clone(),
            0,
            nh(),
            empty_attrs(),
            None,
            false,
            false,
            None,
            0u32,
        );
        // Insert with router_id=2 (higher, won't become best)
        let update = rt.insert(
            source(2, 65002, 65000, 2),
            Family::IPV4,
            net.clone(),
            0,
            nh(),
            empty_attrs(),
            None,
            false,
            false,
            None,
            0u32,
        );
        // Best did not change; second path entered current_paths at index 1
        assert!(!update.as_changed().unwrap().best_changed);
        assert!(update.as_changed().unwrap().any_changed);
        assert_eq!(update.as_changed().unwrap().current_paths.len(), 2);
    }

    // Regression: a re-advertisement that changes only the nexthop of an
    // otherwise identical path (same source, same attr Arc, same route key)
    // must be detected as a best-path change, not suppressed. Mirrors GoBGP
    // #3496, where Path.Equal compared an attributes hash that excluded the
    // MP_REACH nexthop and wrongly suppressed such re-advertisements. Here the
    // attr Arc is shared across inserts (the interned-attr case) so the only
    // difference the change detector can see is the separate nexthop field.
    #[test]
    fn insert_nexthop_only_change_is_best_change() {
        let mut rt = Table::new(0);
        let net = nlri(10, 0, 0, 0, 24);
        let attr = attrs_with_local_pref(100);
        let src = source(1, 65001, 65000, 1);
        let nh1 = Some(bgp::Nexthop::V4(Ipv4Addr::new(10, 0, 0, 1)));
        let nh2 = Some(bgp::Nexthop::V4(Ipv4Addr::new(10, 0, 0, 2)));

        rt.insert(
            src.clone(),
            Family::IPV4,
            net.clone(),
            0,
            nh1,
            attr.clone(),
            None,
            false,
            false,
            None,
            0u32,
        );

        // Same source, same attr Arc, same route key; only the nexthop changed.
        let update = rt.insert(
            src.clone(),
            Family::IPV4,
            net.clone(),
            0,
            nh2,
            attr.clone(),
            None,
            false,
            false,
            None,
            0u32,
        );
        assert!(
            update.as_changed().unwrap().best_changed,
            "nexthop-only change must be a best-path change"
        );
        assert_eq!(
            update.as_changed().unwrap().new_best().unwrap().nexthop,
            nh2
        );

        // Identical re-add (nexthop unchanged too): best must not change.
        let update = rt.insert(
            src.clone(),
            Family::IPV4,
            net.clone(),
            0,
            nh2,
            attr.clone(),
            None,
            false,
            false,
            None,
            0u32,
        );
        assert!(
            !update.as_changed().unwrap().best_changed,
            "identical re-add must not be a best-path change"
        );
    }

    // --- best path selection ---

    #[test]
    fn best_path_local_pref() {
        let mut rt = Table::new(0);
        let net = nlri(10, 0, 0, 0, 24);
        rt.insert(
            source(1, 65001, 65000, 1),
            Family::IPV4,
            net.clone(),
            0,
            nh(),
            attrs_with_local_pref(100),
            None,
            false,
            false,
            None,
            0u32,
        );
        let update = rt.insert(
            source(2, 65002, 65000, 2),
            Family::IPV4,
            net.clone(),
            0,
            nh(),
            attrs_with_local_pref(200),
            None,
            false,
            false,
            None,
            0u32,
        );
        // Higher local_pref wins → best changes to source 2
        assert!(update.as_changed().unwrap().best_changed);
        let best = update.as_changed().unwrap().new_best().unwrap();
        assert_eq!(
            best.source.remote_addr,
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))
        );
    }

    #[test]
    fn best_path_as_path_length() {
        let mut rt = Table::new(0);
        let net = nlri(10, 0, 0, 0, 24);
        rt.insert(
            source(1, 65001, 65000, 1),
            Family::IPV4,
            net.clone(),
            0,
            nh(),
            attrs_with_as_path_len(3),
            None,
            false,
            false,
            None,
            0u32,
        );
        let update = rt.insert(
            source(2, 65002, 65000, 2),
            Family::IPV4,
            net.clone(),
            0,
            nh(),
            attrs_with_as_path_len(1),
            None,
            false,
            false,
            None,
            0u32,
        );
        // Shorter AS path wins
        assert!(update.as_changed().unwrap().best_changed);
        let best = update.as_changed().unwrap().new_best().unwrap();
        assert_eq!(
            best.source.remote_addr,
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))
        );
    }

    #[test]
    fn best_path_origin() {
        let mut rt = Table::new(0);
        let net = nlri(10, 0, 0, 0, 24);
        // Insert with ORIGIN=Incomplete(2), router_id=1
        rt.insert(
            source(1, 65001, 65000, 1),
            Family::IPV4,
            net.clone(),
            0,
            nh(),
            attrs_with_origin(2),
            None,
            false,
            false,
            None,
            0u32,
        );
        // Insert with ORIGIN=IGP(0), router_id=2
        let update = rt.insert(
            source(2, 65002, 65000, 2),
            Family::IPV4,
            net.clone(),
            0,
            nh(),
            attrs_with_origin(0),
            None,
            false,
            false,
            None,
            0u32,
        );
        // IGP (lower origin value) wins
        assert!(update.as_changed().unwrap().best_changed);
        let best = update.as_changed().unwrap().new_best().unwrap();
        assert_eq!(
            best.source.remote_addr,
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))
        );
    }

    #[test]
    fn best_path_ebgp_over_ibgp() {
        let mut rt = Table::new(0);
        let net = nlri(10, 0, 0, 0, 24);
        // iBGP peer (remote_asn == local_asn), router_id=1 (lower)
        rt.insert(
            source(1, 65000, 65000, 1),
            Family::IPV4,
            net.clone(),
            0,
            nh(),
            empty_attrs(),
            None,
            false,
            false,
            None,
            0u32,
        );
        // eBGP peer (remote_asn != local_asn), router_id=2 (higher)
        let update = rt.insert(
            source(2, 65001, 65000, 2),
            Family::IPV4,
            net.clone(),
            0,
            nh(),
            empty_attrs(),
            None,
            false,
            false,
            None,
            0u32,
        );
        // eBGP wins even though router_id is higher
        assert!(update.as_changed().unwrap().best_changed);
        let best = update.as_changed().unwrap().new_best().unwrap();
        assert_eq!(
            best.source.remote_addr,
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))
        );
    }

    #[test]
    fn best_path_router_id() {
        let mut rt = Table::new(0);
        let net = nlri(10, 0, 0, 0, 24);
        // router_id=10
        rt.insert(
            source(1, 65000, 65000, 10),
            Family::IPV4,
            net.clone(),
            0,
            nh(),
            empty_attrs(),
            None,
            false,
            false,
            None,
            0u32,
        );
        // router_id=5 (lower wins)
        let update = rt.insert(
            source(2, 65000, 65000, 5),
            Family::IPV4,
            net.clone(),
            0,
            nh(),
            empty_attrs(),
            None,
            false,
            false,
            None,
            0u32,
        );
        assert!(update.as_changed().unwrap().best_changed);
        let best = update.as_changed().unwrap().new_best().unwrap();
        assert_eq!(
            best.source.remote_addr,
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))
        );
    }

    fn attrs_with_cluster_list(ids: &[u8]) -> Arc<packet::PathAttributes> {
        // Each id is used as the last octet of a 4-byte cluster ID (0.0.0.id).
        let bytes: Vec<u8> = ids.iter().flat_map(|&id| [0u8, 0, 0, id]).collect();
        Arc::new(packet::PathAttributes::new(vec![
            packet::Attribute::new_with_bin(packet::Attribute::CLUSTER_LIST, bytes).unwrap(),
        ]))
    }

    #[test]
    fn best_path_shorter_cluster_list_wins() {
        let mut rt = Table::new(0);
        let net = nlri(10, 0, 0, 0, 24);
        // Two hops in CLUSTER_LIST — inserted first
        rt.insert(
            source(1, 65001, 65000, 1),
            Family::IPV4,
            net.clone(),
            0,
            nh(),
            attrs_with_cluster_list(&[1, 2]),
            None,
            false,
            false,
            None,
            0u32,
        );
        // One hop in CLUSTER_LIST - shorter wins. Same router ID, so
        // CLUSTER_LIST decides.
        let update = rt.insert(
            source(2, 65001, 65000, 1),
            Family::IPV4,
            net.clone(),
            0,
            nh(),
            attrs_with_cluster_list(&[1]),
            None,
            false,
            false,
            None,
            0u32,
        );
        assert!(update.as_changed().unwrap().best_changed);
        let best = update.as_changed().unwrap().new_best().unwrap();
        assert_eq!(
            best.source.remote_addr,
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))
        );
    }

    /// CLUSTER_LIST of length 1 and the given ORIGINATOR_ID.
    fn attrs_reflected(originator_id: Ipv4Addr) -> Arc<packet::PathAttributes> {
        let mut attrs = (*attrs_with_cluster_list(&[1])).clone();
        attrs.insert(
            packet::Attribute::new_with_value(
                packet::Attribute::ORIGINATOR_ID,
                u32::from(originator_id),
            )
            .unwrap(),
        );
        Arc::new(attrs)
    }

    #[test]
    fn best_path_lowest_peer_address_breaks_tie() {
        // Two route reflectors send the same client route: same
        // ORIGINATOR_ID and CLUSTER_LIST length. The lower peer address wins,
        // whatever the order of arrival.
        let rr1 = source(1, 65000, 65000, 1);
        let rr2 = source(2, 65000, 65000, 2);
        let originator = Ipv4Addr::new(192, 0, 2, 9);
        for order in [[&rr2, &rr1], [&rr1, &rr2]] {
            let mut rt = Table::new(0);
            let net = nlri(10, 0, 0, 0, 24);
            for src in order {
                rt.insert(
                    src.clone(),
                    Family::IPV4,
                    net.clone(),
                    0,
                    nh(),
                    attrs_reflected(originator),
                    None,
                    false,
                    false,
                    None,
                    0u32,
                );
            }
            assert_eq!(
                entry_order(&rt, &net),
                vec![rr1.remote_addr, rr2.remote_addr]
            );
        }
    }

    #[test]
    fn best_path_lowest_path_id_breaks_tie_for_same_peer() {
        let mut rt = Table::new(0);
        let net = nlri(10, 0, 0, 0, 24);
        let s = source(1, 65001, 65000, 1);
        for remote_path_id in [2, 1] {
            rt.insert(
                s.clone(),
                Family::IPV4,
                net.clone(),
                remote_path_id,
                nh(),
                empty_attrs(),
                None,
                false,
                false,
                None,
                0u32,
            );
        }
        let ids: Vec<u32> = rt
            .destinations(TableQuery::Global, Family::IPV4, vec![], true)
            .flat_map(|d| d.paths.into_iter().map(|p| p.remote_path_id))
            .collect();
        assert_eq!(ids, vec![1, 2]);
    }

    /// AS_PATH with one AS_SEQUENCE of `neighbor_as` (empty when None), and
    /// MULTI_EXIT_DISC when `med` is Some.
    fn attrs_with_med(neighbor_as: Option<u32>, med: Option<u32>) -> Arc<packet::PathAttributes> {
        let mut bin = Vec::new();
        if let Some(asn) = neighbor_as {
            bin.push(packet::Attribute::AS_PATH_TYPE_SEQ);
            bin.push(1);
            bin.extend_from_slice(&asn.to_be_bytes());
        }
        let mut attrs =
            vec![packet::Attribute::new_with_bin(packet::Attribute::AS_PATH, bin).unwrap()];
        if let Some(med) = med {
            attrs.push(
                packet::Attribute::new_with_value(packet::Attribute::MULTI_EXIT_DESC, med).unwrap(),
            );
        }
        Arc::new(packet::PathAttributes::new(attrs))
    }

    /// Inserts one path from each of `paths` into a new table, in order, and
    /// returns the remote addresses in the order of the destination.
    fn insert_order(
        opts: SelectionOptions,
        paths: &[(&Arc<Source>, Arc<packet::PathAttributes>)],
    ) -> Vec<IpAddr> {
        let mut rt = Table::new(0);
        rt.set_selection_options(opts);
        let net = nlri(10, 0, 0, 0, 24);
        for (src, attrs) in paths {
            rt.insert(
                (*src).clone(),
                Family::IPV4,
                net.clone(),
                0,
                nh(),
                attrs.clone(),
                None,
                false,
                false,
                None,
                0u32,
            );
        }
        entry_order(&rt, &net)
    }

    #[test]
    fn best_path_lower_med_wins_for_same_neighbor_as() {
        // The second peer has the higher router ID but the lower MED.
        let s1 = source(1, 65001, 65000, 1);
        let s2 = source(2, 65001, 65000, 2);
        let a1 = attrs_with_med(Some(65001), Some(20));
        let a2 = attrs_with_med(Some(65001), Some(10));
        for order in [
            [(&s1, a1.clone()), (&s2, a2.clone())],
            [(&s2, a2.clone()), (&s1, a1.clone())],
        ] {
            assert_eq!(
                insert_order(SelectionOptions::default(), &order),
                vec![s2.remote_addr, s1.remote_addr]
            );
        }
    }

    #[test]
    fn best_path_missing_med_is_lowest() {
        let s1 = source(1, 65001, 65000, 1);
        let s2 = source(2, 65001, 65000, 2);
        let order = [
            (&s1, attrs_with_med(Some(65001), Some(1))),
            (&s2, attrs_with_med(Some(65001), None)),
        ];
        assert_eq!(
            insert_order(SelectionOptions::default(), &order),
            vec![s2.remote_addr, s1.remote_addr]
        );
    }

    #[test]
    fn best_path_med_compared_for_empty_as_path() {
        // Both paths are originated in the local AS, so the neighbor AS is
        // the same.
        let s1 = source(1, 65000, 65000, 1);
        let s2 = source(2, 65000, 65000, 2);
        let order = [
            (&s1, attrs_with_med(None, Some(20))),
            (&s2, attrs_with_med(None, Some(10))),
        ];
        assert_eq!(
            insert_order(SelectionOptions::default(), &order),
            vec![s2.remote_addr, s1.remote_addr]
        );
    }

    #[test]
    fn best_path_med_compared_across_neighbor_as_only_when_always() {
        // Different neighbor ASes: MED is ignored and the lower router ID
        // wins, unless always_compare_med is set.
        let s1 = source(1, 65001, 65000, 1);
        let s2 = source(2, 65002, 65000, 2);
        let order = [
            (&s1, attrs_with_med(Some(65001), Some(20))),
            (&s2, attrs_with_med(Some(65002), Some(10))),
        ];
        assert_eq!(
            insert_order(SelectionOptions::default(), &order),
            vec![s1.remote_addr, s2.remote_addr]
        );
        let always = SelectionOptions {
            always_compare_med: true,
            ..Default::default()
        };
        assert_eq!(
            insert_order(always, &order),
            vec![s2.remote_addr, s1.remote_addr]
        );
    }

    #[test]
    fn best_path_med_compared_after_origin() {
        // A lower MED does not beat a lower ORIGIN.
        let s1 = source(1, 65001, 65000, 1);
        let s2 = source(2, 65001, 65000, 2);
        let mut a1 = (*attrs_with_med(Some(65001), Some(20))).clone();
        a1.insert(packet::Attribute::new_with_value(packet::Attribute::ORIGIN, 0).unwrap());
        let mut a2 = (*attrs_with_med(Some(65001), Some(10))).clone();
        a2.insert(packet::Attribute::new_with_value(packet::Attribute::ORIGIN, 1).unwrap());
        let order = [(&s2, Arc::new(a2)), (&s1, Arc::new(a1))];
        assert_eq!(
            insert_order(SelectionOptions::default(), &order),
            vec![s1.remote_addr, s2.remote_addr]
        );
    }

    #[test]
    fn rfc5004_keeps_current_ebgp_best() {
        // s2 has the lower router ID but arrives later.
        let s1 = source(1, 65001, 65000, 10);
        let s2 = source(2, 65002, 65000, 5);
        let s3 = source(3, 65003, 65000, 7);
        let order = [
            (&s1, empty_attrs()),
            (&s2, empty_attrs()),
            (&s3, empty_attrs()),
        ];
        // The paths that are not the best are ordered by router ID.
        assert_eq!(
            insert_order(SelectionOptions::default(), &order),
            vec![s1.remote_addr, s2.remote_addr, s3.remote_addr]
        );
        let opts = SelectionOptions {
            external_compare_router_id: true,
            ..Default::default()
        };
        assert_eq!(
            insert_order(opts, &order),
            vec![s2.remote_addr, s3.remote_addr, s1.remote_addr]
        );
    }

    #[test]
    fn rfc5004_not_applied_for_same_bgp_identifier() {
        // Parallel sessions to the same speaker: the lower peer address
        // wins.
        let s1 = source(2, 65001, 65000, 7);
        let s2 = source(1, 65001, 65000, 7);
        let order = [(&s1, empty_attrs()), (&s2, empty_attrs())];
        assert_eq!(
            insert_order(SelectionOptions::default(), &order),
            vec![s2.remote_addr, s1.remote_addr]
        );
    }

    #[test]
    fn rfc5004_not_applied_for_confed_peer() {
        let confed = |addr: u8, router_id: u8| {
            Arc::new(Source::new(
                IpAddr::V4(Ipv4Addr::new(10, 0, 0, addr)),
                IpAddr::V4(Ipv4Addr::new(10, 0, 0, 254)),
                65001,
                65000,
                Ipv4Addr::new(0, 0, 0, router_id),
                PeerRole::ConfedEbgp,
            ))
        };
        let s1 = confed(1, 10);
        let s2 = confed(2, 5);
        let order = [(&s1, empty_attrs()), (&s2, empty_attrs())];
        assert_eq!(
            insert_order(SelectionOptions::default(), &order),
            vec![s2.remote_addr, s1.remote_addr]
        );
    }

    #[test]
    fn rfc5004_replaced_best_stays_best() {
        let s1 = source(1, 65001, 65000, 10);
        let s2 = source(2, 65002, 65000, 5);
        // s1 sends the path again with other attributes.
        let order = [
            (&s1, empty_attrs()),
            (&s2, empty_attrs()),
            (
                &s1,
                Arc::new(packet::PathAttributes::new(vec![community_attr(
                    0x0001_0001,
                )])),
            ),
        ];
        assert_eq!(
            insert_order(SelectionOptions::default(), &order),
            vec![s1.remote_addr, s2.remote_addr]
        );
    }

    #[test]
    fn best_path_router_id_compared_before_cluster_list() {
        let mut rt = Table::new(0);
        let net = nlri(10, 0, 0, 0, 24);
        // Lower router ID but longer CLUSTER_LIST: wins, because the router
        // ID is compared first.
        rt.insert(
            source(1, 65001, 65000, 1),
            Family::IPV4,
            net.clone(),
            0,
            nh(),
            attrs_with_cluster_list(&[1, 2]),
            None,
            false,
            false,
            None,
            0u32,
        );
        rt.insert(
            source(2, 65001, 65000, 2),
            Family::IPV4,
            net.clone(),
            0,
            nh(),
            attrs_with_cluster_list(&[1]),
            None,
            false,
            false,
            None,
            0u32,
        );
        let best = flat_best(&rt, &Family::IPV4);
        assert_eq!(
            best[0].1.source.remote_addr,
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))
        );
    }

    #[test]
    fn best_path_no_cluster_list_beats_one_hop() {
        let mut rt = Table::new(0);
        let net = nlri(10, 0, 0, 0, 24);
        // One hop in CLUSTER_LIST
        rt.insert(
            source(1, 65001, 65000, 1),
            Family::IPV4,
            net.clone(),
            0,
            nh(),
            attrs_with_cluster_list(&[1]),
            None,
            false,
            false,
            None,
            0u32,
        );
        // No CLUSTER_LIST (length 0) - wins. Same router ID, so
        // CLUSTER_LIST decides.
        let update = rt.insert(
            source(2, 65001, 65000, 1),
            Family::IPV4,
            net.clone(),
            0,
            nh(),
            empty_attrs(),
            None,
            false,
            false,
            None,
            0u32,
        );
        assert!(update.as_changed().unwrap().best_changed);
        let best = update.as_changed().unwrap().new_best().unwrap();
        assert_eq!(
            best.source.remote_addr,
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))
        );
    }

    /// Remote addresses of the paths of `net` in the order of the
    /// destination, filtered paths included.
    fn entry_order(rt: &Table, net: &packet::Nlri) -> Vec<IpAddr> {
        rt.destinations(TableQuery::Global, Family::IPV4, vec![], true)
            .find(|d| &d.net == net)
            .map(|d| d.paths.iter().map(|p| p.source.remote_addr).collect())
            .unwrap_or_default()
    }

    #[test]
    fn ineligible_paths_are_kept_after_eligible_ones() {
        let mut rt = Table::new(0);
        let net = nlri(10, 0, 0, 0, 24);
        let filtered = source(1, 65001, 65000, 1);
        let accepted = source(2, 65002, 65000, 2);
        // The filtered path has the higher LOCAL_PREF but must not come
        // before the accepted one.
        for (src, local_pref, is_filtered) in [(&filtered, 200, true), (&accepted, 100, false)] {
            rt.insert(
                src.clone(),
                Family::IPV4,
                net.clone(),
                0,
                nh(),
                attrs_with_local_pref(local_pref),
                None,
                is_filtered,
                false,
                None,
                0u32,
            );
        }
        assert_eq!(
            entry_order(&rt, &net),
            vec![accepted.remote_addr, filtered.remote_addr]
        );
    }

    #[test]
    fn nexthop_reachability_change_repositions_paths() {
        let mut rt = Table::new(0);
        let net = nlri(10, 0, 0, 0, 24);
        let a = source(1, 65001, 65000, 1);
        let b = source(2, 65002, 65000, 2);
        let c = source(3, 65003, 65000, 3);
        let b_nexthop = Ipv4Addr::new(192, 0, 2, 2);
        for (src, local_pref, nexthop) in [
            (&a, 300, Ipv4Addr::new(192, 0, 2, 1)),
            (&b, 200, b_nexthop),
            (&c, 100, Ipv4Addr::new(192, 0, 2, 3)),
        ] {
            rt.insert(
                src.clone(),
                Family::IPV4,
                net.clone(),
                0,
                Some(bgp::Nexthop::V4(nexthop)),
                attrs_with_local_pref(local_pref),
                None,
                false,
                false,
                None,
                0u32,
            );
        }
        let in_order = vec![a.remote_addr, b.remote_addr, c.remote_addr];
        assert_eq!(entry_order(&rt, &net), in_order);

        // An unreachable nexthop moves b after the eligible paths.
        rt.update_nexthop_validity(IpAddr::V4(b_nexthop), false);
        assert_eq!(
            entry_order(&rt, &net),
            vec![a.remote_addr, c.remote_addr, b.remote_addr]
        );

        // Reachable again: b goes back to its place by LOCAL_PREF.
        rt.update_nexthop_validity(IpAddr::V4(b_nexthop), true);
        assert_eq!(entry_order(&rt, &net), in_order);
    }

    #[test]
    fn best_path_equal_cluster_list_falls_through_to_originator_id() {
        let mut rt = Table::new(0);
        let net = nlri(10, 0, 0, 0, 24);
        // Same CLUSTER_LIST length (1), higher ORIGINATOR_ID
        rt.insert(
            source(1, 65000, 65000, 1),
            Family::IPV4,
            net.clone(),
            0,
            nh(),
            {
                let mut attrs = (*attrs_with_cluster_list(&[99])).clone();
                attrs.insert(
                    packet::Attribute::new_with_value(
                        packet::Attribute::ORIGINATOR_ID,
                        u32::from(Ipv4Addr::new(0, 0, 0, 10)),
                    )
                    .unwrap(),
                );
                Arc::new(attrs)
            },
            None,
            false,
            false,
            None,
            0u32,
        );
        // Same CLUSTER_LIST length (1), lower ORIGINATOR_ID — wins
        let update = rt.insert(
            source(2, 65000, 65000, 2),
            Family::IPV4,
            net.clone(),
            0,
            nh(),
            {
                let mut attrs = (*attrs_with_cluster_list(&[99])).clone();
                attrs.insert(
                    packet::Attribute::new_with_value(
                        packet::Attribute::ORIGINATOR_ID,
                        u32::from(Ipv4Addr::new(0, 0, 0, 5)),
                    )
                    .unwrap(),
                );
                Arc::new(attrs)
            },
            None,
            false,
            false,
            None,
            0u32,
        );
        assert!(update.as_changed().unwrap().best_changed);
        let best = update.as_changed().unwrap().new_best().unwrap();
        assert_eq!(
            best.source.remote_addr,
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))
        );
    }

    // --- remove ---

    #[test]
    fn remove_best_path() {
        let mut rt = Table::new(0);
        let net = nlri(10, 0, 0, 0, 24);
        let s1 = source(1, 65001, 65000, 1);
        let s2 = source(2, 65002, 65000, 2);
        rt.insert(
            s1.clone(),
            Family::IPV4,
            net.clone(),
            0,
            nh(),
            empty_attrs(),
            None,
            false,
            false,
            None,
            0u32,
        );
        rt.insert(
            s2.clone(),
            Family::IPV4,
            net.clone(),
            0,
            nh(),
            empty_attrs(),
            None,
            false,
            false,
            None,
            0u32,
        );
        // Remove best (router_id=1) → s2 promoted to best
        let (update, _) = rt.remove(s1, Family::IPV4, net, 0, None);
        assert!(update.as_ref().unwrap().best_changed);
        let best = update.as_ref().unwrap().new_best().unwrap();
        assert_eq!(
            best.source.remote_addr,
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))
        );
    }

    #[test]
    fn remove_non_best_path() {
        let mut rt = Table::new(0);
        let net = nlri(10, 0, 0, 0, 24);
        let s1 = source(1, 65001, 65000, 1);
        let s2 = source(2, 65002, 65000, 2);
        rt.insert(
            s1.clone(),
            Family::IPV4,
            net.clone(),
            0,
            nh(),
            empty_attrs(),
            None,
            false,
            false,
            None,
            0u32,
        );
        rt.insert(
            s2.clone(),
            Family::IPV4,
            net.clone(),
            0,
            nh(),
            empty_attrs(),
            None,
            false,
            false,
            None,
            0u32,
        );
        // Remove non-best (router_id=2) → best unchanged, s1 still best
        let (update, _) = rt.remove(s2, Family::IPV4, net, 0, None);
        assert!(!update.as_ref().unwrap().best_changed);
        assert!(update.as_ref().unwrap().any_changed);
        let best = update.as_ref().unwrap().new_best().unwrap();
        assert_eq!(
            best.source.remote_addr,
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))
        );
    }

    #[test]
    fn remove_last_path() {
        let mut rt = Table::new(0);
        let net = nlri(10, 0, 0, 0, 24);
        let s1 = source(1, 65001, 65000, 1);
        rt.insert(
            s1.clone(),
            Family::IPV4,
            net.clone(),
            0,
            nh(),
            empty_attrs(),
            None,
            false,
            false,
            None,
            0u32,
        );
        let (update, _) = rt.remove(s1, Family::IPV4, net, 0, None);
        // Withdrawal: best gone
        assert!(update.as_ref().unwrap().best_changed);
        assert!(update.as_ref().unwrap().new_best().is_none());
    }

    // --- filtered ---

    #[test]
    fn filtered_path_no_change() {
        let mut rt = Table::new(0);
        let net = nlri(10, 0, 0, 0, 24);
        // Only filtered path → no best change, no any_changed
        let update = rt.insert(
            source(1, 65001, 65000, 1),
            Family::IPV4,
            net.clone(),
            0,
            nh(),
            empty_attrs(),
            None,
            true,
            false,
            None,
            0u32,
        );
        assert!(
            update.as_changed().is_none(),
            "filtered-only insert must be a no-op"
        );

        // Unfiltered path added → best changes, new_best points to the unfiltered path
        let s2 = source(2, 65002, 65000, 2);
        let update = rt.insert(
            s2.clone(),
            Family::IPV4,
            net.clone(),
            0,
            nh(),
            empty_attrs(),
            None,
            false,
            false,
            None,
            0u32,
        );
        assert!(update.as_changed().unwrap().best_changed);
        let best = update.as_changed().unwrap().new_best().unwrap();
        assert!(Arc::ptr_eq(&best.source, &s2));
    }

    // A2: filtered at head, insert unfiltered behind existing unfiltered best
    #[test]
    fn filtered_head_insert_unfiltered_non_best() {
        let mut rt = Table::new(0);
        let net = nlri(10, 0, 0, 0, 24);
        // filtered path at head (router_id=1)
        rt.insert(
            source(1, 65001, 65000, 1),
            Family::IPV4,
            net.clone(),
            0,
            nh(),
            empty_attrs(),
            None,
            true,
            false,
            None,
            0u32,
        );
        // unfiltered best (router_id=2)
        let s2 = source(2, 65002, 65000, 2);
        let update = rt.insert(
            s2.clone(),
            Family::IPV4,
            net.clone(),
            0,
            nh(),
            empty_attrs(),
            None,
            false,
            false,
            None,
            0u32,
        );
        assert!(update.as_changed().unwrap().best_changed);
        let best = update.as_changed().unwrap().new_best().unwrap();
        assert!(Arc::ptr_eq(&best.source, &s2));
        // another unfiltered but worse (router_id=3) → best unchanged, but any_changed
        let update = rt.insert(
            source(3, 65003, 65000, 3),
            Family::IPV4,
            net.clone(),
            0,
            nh(),
            empty_attrs(),
            None,
            false,
            false,
            None,
            0u32,
        );
        assert!(!update.as_changed().unwrap().best_changed);
        assert!(update.as_changed().unwrap().any_changed);
        assert_eq!(update.as_changed().unwrap().current_paths.len(), 2);
    }

    // B1: replace filtered path at index 0 → unfiltered best unchanged
    #[test]
    fn replace_filtered_head_no_best_change() {
        let mut rt = Table::new(0);
        let net = nlri(10, 0, 0, 0, 24);
        let s1 = source(1, 65001, 65000, 1);
        // filtered at head
        rt.insert(
            s1.clone(),
            Family::IPV4,
            net.clone(),
            0,
            nh(),
            empty_attrs(),
            None,
            true,
            false,
            None,
            0u32,
        );
        // unfiltered best
        rt.insert(
            source(2, 65002, 65000, 2),
            Family::IPV4,
            net.clone(),
            0,
            nh(),
            empty_attrs(),
            None,
            false,
            false,
            None,
            0u32,
        );
        // replace the filtered head with updated attrs (still filtered) → no best change, no any_changed
        let update = rt.insert(
            s1,
            Family::IPV4,
            net.clone(),
            0,
            nh(),
            attrs_with_local_pref(200),
            None,
            true,
            false,
            None,
            0u32,
        );
        assert!(
            update.as_changed().is_none(),
            "filtered-to-filtered replace must be a no-op"
        );
    }

    // B2: replace unfiltered best with filtered → best changes to another unfiltered
    #[test]
    fn replace_unfiltered_best_changes() {
        let mut rt = Table::new(0);
        let net = nlri(10, 0, 0, 0, 24);
        let s1 = source(1, 65001, 65000, 1);
        // filtered at head (router_id=3, won't be best)
        rt.insert(
            source(3, 65003, 65000, 3),
            Family::IPV4,
            net.clone(),
            0,
            nh(),
            empty_attrs(),
            None,
            true,
            false,
            None,
            0u32,
        );
        // unfiltered best (router_id=1)
        rt.insert(
            s1.clone(),
            Family::IPV4,
            net.clone(),
            0,
            nh(),
            empty_attrs(),
            None,
            false,
            false,
            None,
            0u32,
        );
        // another unfiltered (router_id=2)
        let s2 = source(2, 65002, 65000, 2);
        rt.insert(
            s2.clone(),
            Family::IPV4,
            net.clone(),
            0,
            nh(),
            empty_attrs(),
            None,
            false,
            false,
            None,
            0u32,
        );
        // replace s1 as filtered → s2 becomes unfiltered best
        let update = rt.insert(
            s1,
            Family::IPV4,
            net.clone(),
            0,
            nh(),
            empty_attrs(),
            None,
            true,
            false,
            None,
            0u32,
        );
        assert!(update.as_changed().unwrap().best_changed);
        let best = update.as_changed().unwrap().new_best().unwrap();
        assert!(Arc::ptr_eq(&best.source, &s2));
    }

    // B2b: replace unfiltered best with worse attrs → another path becomes best
    #[test]
    fn replace_unfiltered_best_with_worse_attrs_changes_best() {
        let mut rt = Table::new(0);
        let net = nlri(10, 0, 0, 0, 24);
        let s1 = source(1, 65001, 65000, 1);
        let s2 = source(2, 65002, 65000, 2);

        // s1 is best (local_pref=200 wins over s2's local_pref=100)
        rt.insert(
            s1.clone(),
            Family::IPV4,
            net.clone(),
            0,
            nh(),
            attrs_with_local_pref(200),
            None,
            false,
            false,
            None,
            0u32,
        );
        rt.insert(
            s2.clone(),
            Family::IPV4,
            net.clone(),
            0,
            nh(),
            attrs_with_local_pref(100),
            None,
            false,
            false,
            None,
            0u32,
        );

        // Replace s1 with worse attrs (local_pref=50) → s2 (local_pref=100) becomes best.
        let update = rt.insert(
            s1,
            Family::IPV4,
            net.clone(),
            0,
            nh(),
            attrs_with_local_pref(50),
            None,
            false,
            false,
            None,
            0u32,
        );

        let update = update
            .as_changed()
            .expect("replacement must produce NlriChange");
        assert!(
            update.best_changed,
            "best must change when attrs demote the old best"
        );
        let best = update.new_best().unwrap();
        assert!(Arc::ptr_eq(&best.source, &s2), "s2 must be the new best");
    }

    // B3: replace unfiltered non-best → no best change, but any_changed
    #[test]
    fn replace_unfiltered_non_best_no_change() {
        let mut rt = Table::new(0);
        let net = nlri(10, 0, 0, 0, 24);
        // filtered at head
        rt.insert(
            source(3, 65003, 65000, 3),
            Family::IPV4,
            net.clone(),
            0,
            nh(),
            empty_attrs(),
            None,
            true,
            false,
            None,
            0u32,
        );
        // unfiltered best (router_id=1)
        let s1 = source(1, 65001, 65000, 1);
        rt.insert(
            s1.clone(),
            Family::IPV4,
            net.clone(),
            0,
            nh(),
            empty_attrs(),
            None,
            false,
            false,
            None,
            0u32,
        );
        // unfiltered non-best (router_id=2)
        let s2 = source(2, 65002, 65000, 2);
        rt.insert(
            s2.clone(),
            Family::IPV4,
            net.clone(),
            0,
            nh(),
            empty_attrs(),
            None,
            false,
            false,
            None,
            0u32,
        );
        // replace s2 with different attrs → still non-best
        let update = rt.insert(
            s2,
            Family::IPV4,
            net.clone(),
            0,
            nh(),
            attrs_with_local_pref(50),
            None,
            false,
            false,
            None,
            0u32,
        );
        assert!(!update.as_changed().unwrap().best_changed);
        assert!(update.as_changed().unwrap().any_changed);
        // s1 is still best
        let best = update.as_changed().unwrap().new_best().unwrap();
        assert!(Arc::ptr_eq(&best.source, &s1));
    }

    #[test]
    fn filtered_path_peer_stats() {
        let mut rt = Table::new(0);
        let net = nlri(10, 0, 0, 0, 24);
        let s1 = source(1, 65001, 65000, 1);
        rt.insert(
            s1.clone(),
            Family::IPV4,
            net.clone(),
            0,
            nh(),
            empty_attrs(),
            None,
            true,
            false,
            None,
            0u32,
        );
        // filtered path: received=1, accepted=0
        let stats: Vec<_> = rt.peer_stats(&s1.remote_addr).unwrap().collect();
        assert_eq!(stats.len(), 1);
        let (_, s) = stats[0];
        assert_eq!(s.received, 1);
        assert_eq!(s.accepted, 0);
    }

    #[test]
    fn addpath_peer_stats_counts_prefixes_not_paths() {
        // Add-Path: two paths (path_id=1, path_id=2) for the same prefix from
        // the same peer must count as received=1, not received=2.
        let mut rt = Table::new(0);
        let net = nlri(10, 0, 0, 0, 24);
        let src = source(1, 65001, 65000, 1);

        // First path (path_id=1): new prefix -> received++, accepted++
        rt.insert(
            src.clone(),
            Family::IPV4,
            net.clone(),
            1,
            nh(),
            empty_attrs(),
            None,
            false,
            false,
            None,
            0u32,
        );
        // Second path (path_id=2): same prefix, additional Add-Path path.
        // received must NOT increment again.
        rt.insert(
            src.clone(),
            Family::IPV4,
            net.clone(),
            2,
            nh(),
            empty_attrs(),
            None,
            false,
            false,
            None,
            0u32,
        );

        let stats: Vec<_> = rt.peer_stats(&src.remote_addr).unwrap().collect();
        let (_, s) = stats[0];
        assert_eq!(
            s.received, 1,
            "two Add-Path paths for same prefix must count as one received"
        );
        assert_eq!(
            s.accepted, 2,
            "each unfiltered path contributes to accepted"
        );
    }

    #[test]
    fn addpath_remove_last_path_decrements_received() {
        // Removing the last path for a prefix must decrement received.
        // Removing one of two Add-Path paths must NOT decrement received.
        let mut rt = Table::new(0);
        let net = nlri(10, 0, 0, 0, 24);
        let src = source(1, 65001, 65000, 1);

        rt.insert(
            src.clone(),
            Family::IPV4,
            net.clone(),
            1,
            nh(),
            empty_attrs(),
            None,
            false,
            false,
            None,
            0u32,
        );
        rt.insert(
            src.clone(),
            Family::IPV4,
            net.clone(),
            2,
            nh(),
            empty_attrs(),
            None,
            false,
            false,
            None,
            0u32,
        );

        // Remove path_id=1: path_id=2 still exists -> received must stay 1
        rt.remove(src.clone(), Family::IPV4, net.clone(), 1, None);
        let stats: Vec<_> = rt.peer_stats(&src.remote_addr).unwrap().collect();
        let (_, s) = stats[0];
        assert_eq!(
            s.received, 1,
            "received must stay 1 while a path for the prefix remains"
        );
        assert_eq!(s.accepted, 1);

        // Remove path_id=2: no more paths -> received must drop to 0
        rt.remove(src.clone(), Family::IPV4, net, 2, None);
        let stats: Vec<_> = rt.peer_stats(&src.remote_addr).unwrap().collect();
        let (_, s) = stats[0];
        assert_eq!(
            s.received, 0,
            "received must drop to 0 when last path is removed"
        );
        assert_eq!(s.accepted, 0);
    }

    // --- best() ---

    #[test]
    fn best_returns_all_prefixes() {
        let mut rt = Table::new(0);
        let s1 = source(1, 65001, 65000, 1);
        rt.insert(
            s1.clone(),
            Family::IPV4,
            nlri(10, 0, 0, 0, 24),
            0,
            nh(),
            empty_attrs(),
            None,
            false,
            false,
            None,
            0u32,
        );
        rt.insert(
            s1.clone(),
            Family::IPV4,
            nlri(10, 0, 1, 0, 24),
            0,
            nh(),
            empty_attrs(),
            None,
            false,
            false,
            None,
            0u32,
        );
        rt.insert(
            s1.clone(),
            Family::IPV4,
            nlri(10, 0, 2, 0, 24),
            0,
            nh(),
            empty_attrs(),
            None,
            false,
            false,
            None,
            0u32,
        );
        assert_eq!(flat_best(&rt, &Family::IPV4).len(), 3);
    }

    // --- policy ---

    #[test]
    fn policy_prefix_reject() {
        let _rt = Table::new(0);
        let mut ptable = PolicyTable::new();

        ptable
            .add_defined_set(DefinedSetConfig::Prefix {
                name: "ps1".to_string(),
                prefixes: vec![PrefixConfig {
                    ip_prefix: "10.0.0.0/24".to_string(),
                    mask_length_min: 24,
                    mask_length_max: 24,
                }],
            })
            .unwrap();
        ptable
            .add_statement(
                "st1",
                vec![ConditionConfig::PrefixSet(
                    "ps1".to_string(),
                    MatchOption::Any,
                )],
                Some(Disposition::Reject),
                Actions::default(),
            )
            .unwrap();
        ptable.add_policy("pol1", vec!["st1".to_string()]).unwrap();
        let (_, assignment) = ptable
            .add_assignment(
                "ribs",
                PolicyDirection::Import,
                Disposition::Accept,
                vec!["pol1".to_string()],
            )
            .unwrap();

        let s = source(1, 65001, 65000, 1);
        let net = nlri(10, 0, 0, 0, 24);
        let result = Table::apply_policy(
            &assignment,
            &s,
            &net,
            &mut empty_attrs(),
            &mut nh(),
            IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            s.remote_addr,
            None,
            None,
            false,
        );
        assert_eq!(result, Disposition::Reject);
    }

    #[test]
    fn policy_default_accept() {
        let _rt = Table::new(0);
        let mut ptable = PolicyTable::new();

        ptable
            .add_defined_set(DefinedSetConfig::Prefix {
                name: "ps1".to_string(),
                prefixes: vec![PrefixConfig {
                    ip_prefix: "10.0.0.0/24".to_string(),
                    mask_length_min: 24,
                    mask_length_max: 24,
                }],
            })
            .unwrap();
        ptable
            .add_statement(
                "st1",
                vec![ConditionConfig::PrefixSet(
                    "ps1".to_string(),
                    MatchOption::Any,
                )],
                Some(Disposition::Reject),
                Actions::default(),
            )
            .unwrap();
        ptable.add_policy("pol1", vec!["st1".to_string()]).unwrap();
        let (_, assignment) = ptable
            .add_assignment(
                "ribs",
                PolicyDirection::Import,
                Disposition::Accept,
                vec!["pol1".to_string()],
            )
            .unwrap();

        let s = source(1, 65001, 65000, 1);
        // Different prefix → no match → default disposition (Accept)
        let net = nlri(192, 168, 0, 0, 24);
        let result = Table::apply_policy(
            &assignment,
            &s,
            &net,
            &mut empty_attrs(),
            &mut nh(),
            IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            s.remote_addr,
            None,
            None,
            false,
        );
        assert_eq!(result, Disposition::Accept);
    }

    #[test]
    fn policy_nexthop_action_address() {
        let _rt = Table::new(0);
        let mut ptable = PolicyTable::new();

        ptable
            .add_defined_set(DefinedSetConfig::Prefix {
                name: "ps1".to_string(),
                prefixes: vec![PrefixConfig {
                    ip_prefix: "10.0.0.0/24".to_string(),
                    mask_length_min: 24,
                    mask_length_max: 24,
                }],
            })
            .unwrap();
        ptable
            .add_statement(
                "st1",
                vec![ConditionConfig::PrefixSet(
                    "ps1".to_string(),
                    MatchOption::Any,
                )],
                Some(Disposition::Accept),
                Actions {
                    nexthop: Some(NexthopAction::Address(IpAddr::V4(Ipv4Addr::new(
                        192, 168, 1, 1,
                    )))),
                    ..Actions::default()
                },
            )
            .unwrap();
        ptable.add_policy("pol1", vec!["st1".to_string()]).unwrap();
        let (_, assignment) = ptable
            .add_assignment(
                "ribs",
                PolicyDirection::Export,
                Disposition::Accept,
                vec!["pol1".to_string()],
            )
            .unwrap();

        let s = source(1, 65001, 65000, 1);
        let net = nlri(10, 0, 0, 0, 24);
        let mut nexthop = Some(bgp::Nexthop::V4(Ipv4Addr::new(10, 0, 0, 1)));
        let result = Table::apply_policy(
            &assignment,
            &s,
            &net,
            &mut empty_attrs(),
            &mut nexthop,
            IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            s.remote_addr,
            None,
            None,
            false,
        );
        assert_eq!(result, Disposition::Accept);
        assert_eq!(
            nexthop,
            Some(bgp::Nexthop::V4(Ipv4Addr::new(192, 168, 1, 1)))
        );
    }

    #[test]
    fn policy_nexthop_action_self() {
        let _rt = Table::new(0);
        let mut ptable = PolicyTable::new();

        ptable
            .add_defined_set(DefinedSetConfig::Prefix {
                name: "ps1".to_string(),
                prefixes: vec![PrefixConfig {
                    ip_prefix: "10.0.0.0/24".to_string(),
                    mask_length_min: 24,
                    mask_length_max: 24,
                }],
            })
            .unwrap();
        ptable
            .add_statement(
                "st1",
                vec![ConditionConfig::PrefixSet(
                    "ps1".to_string(),
                    MatchOption::Any,
                )],
                Some(Disposition::Accept),
                Actions {
                    nexthop: Some(NexthopAction::PeerSelf),
                    ..Actions::default()
                },
            )
            .unwrap();
        ptable.add_policy("pol1", vec!["st1".to_string()]).unwrap();
        let (_, assignment) = ptable
            .add_assignment(
                "ribs",
                PolicyDirection::Export,
                Disposition::Accept,
                vec!["pol1".to_string()],
            )
            .unwrap();

        let s = source(1, 65001, 65000, 1);
        let net = nlri(10, 0, 0, 0, 24);
        let local_addr = IpAddr::V4(Ipv4Addr::new(172, 16, 0, 1));
        let mut nexthop = Some(bgp::Nexthop::V4(Ipv4Addr::new(10, 0, 0, 1)));
        let result = Table::apply_policy(
            &assignment,
            &s,
            &net,
            &mut empty_attrs(),
            &mut nexthop,
            local_addr,
            s.remote_addr,
            None,
            None,
            false,
        );
        assert_eq!(result, Disposition::Accept);
        assert_eq!(
            nexthop,
            Some(bgp::Nexthop::V4(Ipv4Addr::new(172, 16, 0, 1)))
        );
    }

    #[test]
    fn policy_nexthop_no_match_unchanged() {
        let _rt = Table::new(0);
        let mut ptable = PolicyTable::new();

        ptable
            .add_defined_set(DefinedSetConfig::Prefix {
                name: "ps1".to_string(),
                prefixes: vec![PrefixConfig {
                    ip_prefix: "10.0.0.0/24".to_string(),
                    mask_length_min: 24,
                    mask_length_max: 24,
                }],
            })
            .unwrap();
        ptable
            .add_statement(
                "st1",
                vec![ConditionConfig::PrefixSet(
                    "ps1".to_string(),
                    MatchOption::Any,
                )],
                Some(Disposition::Accept),
                Actions {
                    nexthop: Some(NexthopAction::Address(IpAddr::V4(Ipv4Addr::new(
                        192, 168, 1, 1,
                    )))),
                    ..Actions::default()
                },
            )
            .unwrap();
        ptable.add_policy("pol1", vec!["st1".to_string()]).unwrap();
        let (_, assignment) = ptable
            .add_assignment(
                "ribs",
                PolicyDirection::Export,
                Disposition::Accept,
                vec!["pol1".to_string()],
            )
            .unwrap();

        let s = source(1, 65001, 65000, 1);
        // Different prefix → no match → nexthop should not change
        let net = nlri(192, 168, 0, 0, 24);
        let original = Some(bgp::Nexthop::V4(Ipv4Addr::new(10, 0, 0, 1)));
        let mut nexthop = original;
        let _result = Table::apply_policy(
            &assignment,
            &s,
            &net,
            &mut empty_attrs(),
            &mut nexthop,
            IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            s.remote_addr,
            None,
            None,
            false,
        );
        assert_eq!(nexthop, original);
    }

    #[test]
    fn import_policy_with_nexthop_action_is_rejected() {
        // Nexthop rewriting in import policy is not allowed: the pre-policy
        // nexthop is stored in Path.nexthop rather than in the attribute list,
        // so a nexthop-set action would bypass Adj-RIB-In recording.
        let mut ptable = PolicyTable::new();
        ptable
            .add_statement(
                "st1",
                vec![],
                Some(Disposition::Accept),
                Actions {
                    nexthop: Some(NexthopAction::Address(IpAddr::V4(Ipv4Addr::new(
                        192, 168, 1, 1,
                    )))),
                    ..Actions::default()
                },
            )
            .unwrap();
        ptable.add_policy("pol1", vec!["st1".to_string()]).unwrap();
        let result = ptable.add_assignment(
            "ribs",
            PolicyDirection::Import,
            Disposition::Accept,
            vec!["pol1".to_string()],
        );
        assert!(
            result.is_err(),
            "import policy with nexthop action must be rejected"
        );
    }

    // --- Ord regression: higher-priority attribute must win ---

    #[test]
    fn best_path_local_pref_over_router_id() {
        // Regression: previously, a path losing on LOCAL_PREF could still
        // win on router_id due to missing "lose" checks in the comparison loop.
        let mut rt = Table::new(0);
        let net = nlri(10, 0, 0, 0, 24);
        // s1: local_pref=200, router_id=2
        let s1 = source(1, 65001, 65000, 2);
        rt.insert(
            s1.clone(),
            Family::IPV4,
            net.clone(),
            0,
            nh(),
            attrs_with_local_pref(200),
            None,
            false,
            false,
            None,
            0u32,
        );
        // s2: local_pref=50, router_id=1 (better router_id, worse local_pref)
        let s2 = source(2, 65002, 65000, 1);
        let update = rt.insert(
            s2,
            Family::IPV4,
            net.clone(),
            0,
            nh(),
            attrs_with_local_pref(50),
            None,
            false,
            false,
            None,
            0u32,
        );
        // s1 must remain best (higher local_pref wins over lower router_id)
        // s2 enters as a new current path, best unchanged
        assert!(!update.as_changed().unwrap().best_changed);
        assert!(update.as_changed().unwrap().any_changed);
        let best = update.as_changed().unwrap().new_best().unwrap();
        assert!(Arc::ptr_eq(&best.source, &s1));
    }

    #[test]
    fn replace_unfiltered_to_filtered_withdraws() {
        let mut rt = Table::new(0);
        let net = nlri(10, 0, 0, 0, 24);
        let s1 = source(1, 65001, 65000, 1);
        // Insert unfiltered path
        let update = rt.insert(
            s1.clone(),
            Family::IPV4,
            net.clone(),
            0,
            nh(),
            empty_attrs(),
            None,
            false,
            false,
            None,
            0u32,
        );
        assert!(update.as_changed().unwrap().best_changed);
        // Replace with filtered → no unfiltered best remains → best_changed, new_best=None
        let update = rt.insert(
            s1,
            Family::IPV4,
            net.clone(),
            0,
            nh(),
            empty_attrs(),
            None,
            true,
            false,
            None,
            0u32,
        );
        assert!(update.as_changed().unwrap().best_changed);
        assert!(update.as_changed().unwrap().new_best().is_none());
    }

    #[test]
    fn withdraw_source_is_old_best() {
        // When all paths become filtered, the update should indicate best_changed and new_best=None.
        let mut rt = Table::new(0);
        let net = nlri(10, 0, 0, 0, 24);
        let s1 = source(1, 65001, 65000, 1);
        // s1 is unfiltered best
        rt.insert(
            s1.clone(),
            Family::IPV4,
            net.clone(),
            0,
            nh(),
            empty_attrs(),
            None,
            false,
            false,
            None,
            0u32,
        );
        // s2 inserts a filtered path
        let s2 = source(2, 65002, 65000, 2);
        rt.insert(
            s2.clone(),
            Family::IPV4,
            net.clone(),
            0,
            nh(),
            empty_attrs(),
            None,
            true,
            false,
            None,
            0u32,
        );
        // s1 gets replaced as filtered → all filtered → withdrawal
        let update = rt.insert(
            s1.clone(),
            Family::IPV4,
            net.clone(),
            0,
            nh(),
            empty_attrs(),
            None,
            true,
            false,
            None,
            0u32,
        );
        assert!(update.as_changed().unwrap().best_changed);
        assert!(update.as_changed().unwrap().new_best().is_none());
    }

    // --- best() with filtered head ---

    #[test]
    fn best_skips_filtered_paths() {
        let mut rt = Table::new(0);
        let net = nlri(10, 0, 0, 0, 24);
        // filtered path (better router_id)
        rt.insert(
            source(1, 65001, 65000, 1),
            Family::IPV4,
            net.clone(),
            0,
            nh(),
            empty_attrs(),
            None,
            true,
            false,
            None,
            0u32,
        );
        // unfiltered path
        let s2 = source(2, 65002, 65000, 2);
        rt.insert(
            s2.clone(),
            Family::IPV4,
            net.clone(),
            0,
            nh(),
            empty_attrs(),
            None,
            false,
            false,
            None,
            0u32,
        );
        let bests = flat_best(&rt, &Family::IPV4);
        assert_eq!(bests.len(), 1);
        assert!(Arc::ptr_eq(&bests[0].1.source, &s2));
    }

    #[test]
    fn best_skips_all_filtered_destination() {
        let mut rt = Table::new(0);
        let net = nlri(10, 0, 0, 0, 24);
        rt.insert(
            source(1, 65001, 65000, 1),
            Family::IPV4,
            net.clone(),
            0,
            nh(),
            empty_attrs(),
            None,
            true,
            false,
            None,
            0u32,
        );
        assert!(rt.collect_loc_rib_paths(&Family::IPV4).is_empty());
    }

    // --- remove() with filtered head ---

    #[test]
    fn remove_best_with_filtered_head() {
        let mut rt = Table::new(0);
        let net = nlri(10, 0, 0, 0, 24);
        // Each peer produces its own Arc<PathAttributes> (realistic: separate UPDATE messages).
        // filtered at head
        rt.insert(
            source(1, 65001, 65000, 1),
            Family::IPV4,
            net.clone(),
            0,
            nh(),
            attrs_with_local_pref(100),
            None,
            true,
            false,
            None,
            0u32,
        );
        // unfiltered best (router_id=2)
        let s2 = source(2, 65002, 65000, 2);
        rt.insert(
            s2.clone(),
            Family::IPV4,
            net.clone(),
            0,
            nh(),
            attrs_with_local_pref(100),
            None,
            false,
            false,
            None,
            0u32,
        );
        // unfiltered non-best (router_id=3)
        let s3 = source(3, 65003, 65000, 3);
        rt.insert(
            s3.clone(),
            Family::IPV4,
            net.clone(),
            0,
            nh(),
            attrs_with_local_pref(100),
            None,
            false,
            false,
            None,
            0u32,
        );
        // remove s2 (best) → s3 becomes new best
        let (update, _) = rt.remove(s2, Family::IPV4, net, 0, None);
        assert!(update.as_ref().unwrap().best_changed);
        let best = update.as_ref().unwrap().new_best().unwrap();
        assert!(Arc::ptr_eq(&best.source, &s3));
    }

    #[test]
    fn remove_last_unfiltered_withdraws() {
        let mut rt = Table::new(0);
        let net = nlri(10, 0, 0, 0, 24);
        // filtered path
        rt.insert(
            source(1, 65001, 65000, 1),
            Family::IPV4,
            net.clone(),
            0,
            nh(),
            empty_attrs(),
            None,
            true,
            false,
            None,
            0u32,
        );
        // only unfiltered path
        let s2 = source(2, 65002, 65000, 2);
        rt.insert(
            s2.clone(),
            Family::IPV4,
            net.clone(),
            0,
            nh(),
            empty_attrs(),
            None,
            false,
            false,
            None,
            0u32,
        );
        // remove s2 → all filtered → withdrawal (best_changed=true, new_best=None)
        let (update, _) = rt.remove(s2, Family::IPV4, net, 0, None);
        assert!(update.as_ref().unwrap().best_changed);
        assert!(update.as_ref().unwrap().new_best().is_none());
    }

    // --- drop() with filtered head ---

    #[test]
    fn drop_best_with_filtered_head() {
        let mut rt = Table::new(0);
        let net = nlri(10, 0, 0, 0, 24);
        let attrs = attrs_with_local_pref(100);
        // filtered at head
        rt.insert(
            source(1, 65001, 65000, 1),
            Family::IPV4,
            net.clone(),
            0,
            nh(),
            attrs.clone(),
            None,
            true,
            false,
            None,
            0u32,
        );
        // unfiltered best
        let s2 = source(2, 65002, 65000, 2);
        rt.insert(
            s2.clone(),
            Family::IPV4,
            net.clone(),
            0,
            nh(),
            attrs.clone(),
            None,
            false,
            false,
            None,
            0u32,
        );
        // unfiltered non-best
        let s3 = source(3, 65003, 65000, 3);
        rt.insert(
            s3.clone(),
            Family::IPV4,
            net.clone(),
            0,
            nh(),
            attrs.clone(),
            None,
            false,
            false,
            None,
            0u32,
        );
        // drop s2 → s3 becomes new best
        let (changes, _) = rt.drop(s2.remote_addr, Family::IPV4);
        assert_eq!(changes.len(), 1);
        assert!(changes[0].best_changed);
        let best = changes[0].new_best().unwrap();
        assert!(Arc::ptr_eq(&best.source, &s3));
    }

    #[test]
    fn drop_filtered_no_change() {
        let mut rt = Table::new(0);
        let net = nlri(10, 0, 0, 0, 24);
        // filtered path from s1
        let s1 = source(1, 65001, 65000, 1);
        rt.insert(
            s1.clone(),
            Family::IPV4,
            net.clone(),
            0,
            nh(),
            empty_attrs(),
            None,
            true,
            false,
            None,
            0u32,
        );
        // unfiltered best from s2
        let s2 = source(2, 65002, 65000, 2);
        rt.insert(
            s2,
            Family::IPV4,
            net.clone(),
            0,
            nh(),
            empty_attrs(),
            None,
            false,
            false,
            None,
            0u32,
        );
        // drop s1 (filtered) → no best change
        let (changes, _) = rt.drop(s1.remote_addr, Family::IPV4);
        assert!(changes.is_empty());
    }

    // --- state() counts ---

    #[test]
    fn state_counts_filtered_as_not_accepted() {
        let mut rt = Table::new(0);
        let net = nlri(10, 0, 0, 0, 24);
        // 1 filtered path
        rt.insert(
            source(1, 65001, 65000, 1),
            Family::IPV4,
            net.clone(),
            0,
            nh(),
            empty_attrs(),
            None,
            true,
            false,
            None,
            0u32,
        );
        // 1 unfiltered path
        rt.insert(
            source(2, 65002, 65000, 2),
            Family::IPV4,
            net.clone(),
            0,
            nh(),
            empty_attrs(),
            None,
            false,
            false,
            None,
            0u32,
        );
        let s = rt.state(Family::IPV4);
        assert_eq!(s.num_destination, 1);
        assert_eq!(s.num_path, 2);
        assert_eq!(s.num_accepted, 1);
    }

    // --- stable path IDs ---

    #[test]
    fn stable_id_new_best_no_churn() {
        // Inserting a new best should update best and current_paths correctly.
        let mut rt = Table::new(0);
        let net = nlri(10, 0, 0, 0, 24);
        let s1 = source(1, 65000, 65000, 10); // router_id=10
        let s2 = source(2, 65000, 65000, 5); // router_id=5, better

        // Insert s1 → best, local_path_id=1
        let update = rt.insert(
            s1.clone(),
            Family::IPV4,
            net.clone(),
            0,
            nh(),
            empty_attrs(),
            None,
            false,
            false,
            None,
            0u32,
        );
        assert!(update.as_changed().unwrap().best_changed);
        let best = update.as_changed().unwrap().new_best().unwrap();
        assert_eq!(best.local_path_id, 1);

        // Insert s2 → new best (lower router_id)
        let update = rt.insert(
            s2.clone(),
            Family::IPV4,
            net.clone(),
            0,
            nh(),
            empty_attrs(),
            None,
            false,
            false,
            None,
            0u32,
        );
        assert!(update.as_changed().unwrap().best_changed);
        assert_eq!(update.as_changed().unwrap().current_paths.len(), 2);
        // s2 is the new best (rank 0 in current_paths)
        assert_eq!(
            update
                .as_changed()
                .unwrap()
                .new_best()
                .unwrap()
                .local_path_id,
            2
        );
        assert!(Arc::ptr_eq(
            &update.as_changed().unwrap().new_best().unwrap().source,
            &s2
        ));
        // s1 is at index 1 in current_paths
        let s1_path = update
            .as_changed()
            .unwrap()
            .current_paths
            .iter()
            .find(|p| p.local_path_id == 1)
            .unwrap();
        assert!(Arc::ptr_eq(&s1_path.source, &s1));
    }

    #[test]
    fn stable_id_preserved_on_replacement() {
        // Replacing a path's attributes preserves its stable local_path_id.
        let mut rt = Table::new(0);
        let net = nlri(10, 0, 0, 0, 24);
        let s1 = source(1, 65001, 65000, 1);

        let update = rt.insert(
            s1.clone(),
            Family::IPV4,
            net.clone(),
            0,
            nh(),
            empty_attrs(),
            None,
            false,
            false,
            None,
            0u32,
        );
        let original_id = update
            .as_changed()
            .unwrap()
            .new_best()
            .unwrap()
            .local_path_id;

        // Replace with new attributes
        let update = rt.insert(
            s1.clone(),
            Family::IPV4,
            net.clone(),
            0,
            nh(),
            attrs_with_local_pref(200),
            None,
            false,
            false,
            None,
            0u32,
        );
        // Same path_id preserved, replaced_path_id indicates what was replaced
        assert_eq!(
            update.as_changed().unwrap().replaced_path_id,
            Some(original_id)
        );
        let best = update.as_changed().unwrap().new_best().unwrap();
        assert_eq!(best.local_path_id, original_id);
    }

    #[test]
    fn stable_id_withdraw_uses_original_id() {
        // When a path is removed, the update indicates best_changed and the new best.
        let mut rt = Table::new(0);
        let net = nlri(10, 0, 0, 0, 24);

        let s1 = source(1, 65001, 65000, 1); // best (router_id=1)
        let s2 = source(2, 65002, 65000, 2);
        let u1 = rt.insert(
            s1.clone(),
            Family::IPV4,
            net.clone(),
            0,
            nh(),
            empty_attrs(),
            None,
            false,
            false,
            None,
            0u32,
        );
        let s1_id = u1.as_changed().unwrap().new_best().unwrap().local_path_id;
        rt.insert(
            s2.clone(),
            Family::IPV4,
            net.clone(),
            0,
            nh(),
            empty_attrs(),
            None,
            false,
            false,
            None,
            0u32,
        );

        // Remove s1 → s2 becomes new best; s1_id was the old best
        let (update, _) = rt.remove(s1, Family::IPV4, net, 0, None);
        assert!(update.as_ref().unwrap().best_changed);
        // s1_id (1) is no longer in current_paths
        assert!(
            !update
                .as_ref()
                .unwrap()
                .current_paths
                .iter()
                .any(|p| p.local_path_id == s1_id)
        );
        // s2 is the new best
        let best = update.as_ref().unwrap().new_best().unwrap();
        assert_eq!(best.local_path_id, 2);
    }

    #[test]
    fn stable_id_best_uses_stored_ids() {
        let mut rt = Table::new(0);
        let net = nlri(10, 0, 0, 0, 24);
        let s1 = source(1, 65001, 65000, 1);
        let s2 = source(2, 65002, 65000, 2);

        rt.insert(
            s1.clone(),
            Family::IPV4,
            net.clone(),
            0,
            nh(),
            empty_attrs(),
            None,
            false,
            false,
            None,
            0u32,
        );
        rt.insert(
            s2.clone(),
            Family::IPV4,
            net.clone(),
            0,
            nh(),
            empty_attrs(),
            None,
            false,
            false,
            None,
            0u32,
        );

        let best = flat_best(&rt, &Family::IPV4);
        assert_eq!(best.len(), 2);
        // IDs should be stable (1 and 2), not re-computed from rank
        let ids: Vec<u32> = best.iter().map(|(_, p, _)| p.local_path_id).collect();
        assert!(ids.contains(&1));
        assert!(ids.contains(&2));
    }

    // --- GR stale ---

    #[test]
    fn mark_stale_sets_flag() {
        let s = source(1, 65001, 65000, 1);
        assert!(!s.is_stale());
        s.mark_stale();
        assert!(s.is_stale());
    }

    #[test]
    fn stale_routes_still_returned_by_best() {
        let mut rt = Table::new(0);
        let net = nlri(10, 0, 0, 0, 24);
        let s = source(1, 65001, 65000, 1);
        rt.insert(
            s.clone(),
            Family::IPV4,
            net.clone(),
            0,
            nh(),
            attrs_with_origin(0),
            None,
            false,
            false,
            None,
            0u32,
        );

        s.mark_stale();

        let best = flat_best(&rt, &Family::IPV4);
        assert_eq!(best.len(), 1);
        assert!(best[0].1.source.is_stale());
    }

    #[test]
    fn fresh_and_stale_compete_in_best_path() {
        // Simulate GR: existing route is marked stale, then a fresh route arrives
        // from a different peer. The GR stale state is not used in best-path
        // selection, so the stale path with the lower router_id stays the best.
        let mut rt = Table::new(0);
        let net = nlri(10, 0, 0, 0, 24);
        let stale_src = source(1, 65001, 65000, 1); // router_id=1 (better tie-breaker)
        let fresh_src = source(2, 65002, 65000, 2); // router_id=2 (worse tie-breaker)

        rt.insert(
            stale_src.clone(),
            Family::IPV4,
            net.clone(),
            0,
            nh(),
            attrs_with_origin(0),
            None,
            false,
            false,
            None,
            0u32,
        );

        // Mark stale before the fresh route arrives (as GR does after session drop)
        stale_src.mark_stale();

        rt.insert(
            fresh_src.clone(),
            Family::IPV4,
            net.clone(),
            0,
            nh(),
            attrs_with_origin(0),
            None,
            false,
            false,
            None,
            0u32,
        );

        let best = flat_best(&rt, &Family::IPV4);
        assert_eq!(best.len(), 2);
        // rank=1 (best) is the stale source, which has the lower router_id.
        let winner = best.iter().find(|(_, _, r)| *r == 1).unwrap();
        assert!(winner.1.source.is_stale());
        let other = best.iter().find(|(_, _, r)| *r == 2).unwrap();
        assert!(!other.1.source.is_stale());
    }

    #[test]
    fn drop_stale_source_removes_routes() {
        let mut rt = Table::new(0);
        let net = nlri(10, 0, 0, 0, 24);
        let s = source(1, 65001, 65000, 1);
        rt.insert(
            s.clone(),
            Family::IPV4,
            net.clone(),
            0,
            nh(),
            attrs_with_origin(0),
            None,
            false,
            false,
            None,
            0u32,
        );

        s.mark_stale();
        assert_eq!(flat_best(&rt, &Family::IPV4).len(), 1);

        rt.drop(s.remote_addr, Family::IPV4);
        assert!(rt.collect_loc_rib_paths(&Family::IPV4).is_empty());
    }

    // --- drop_stale ---

    #[test]
    fn drop_stale_removes_only_stale_paths_keeps_fresh() {
        // fresh_src and stale_src have routes for the same prefix.
        // drop_stale should remove the stale route but leave the fresh one.
        let mut rt = Table::new(0);
        let net = nlri(10, 0, 0, 0, 24);
        let stale_src = source(1, 65001, 65000, 1);
        let fresh_src = source(2, 65001, 65000, 2);

        rt.insert(
            stale_src.clone(),
            Family::IPV4,
            net.clone(),
            0,
            nh(),
            attrs_with_origin(0),
            None,
            false,
            false,
            None,
            0u32,
        );
        rt.insert(
            fresh_src.clone(),
            Family::IPV4,
            net.clone(),
            0,
            nh(),
            attrs_with_origin(0),
            None,
            false,
            false,
            None,
            0u32,
        );

        stale_src.mark_stale();
        let (changes, _) = rt.drop_stale(stale_src.remote_addr, Family::IPV4, None);

        // The stale path is gone but the fresh one remains as rank=1.
        let best = flat_best(&rt, &Family::IPV4);
        assert_eq!(best.len(), 1);
        assert_eq!(best[0].2, 1);
        assert_eq!(best[0].1.source.remote_addr, fresh_src.remote_addr);

        // A path-change event is emitted because the best path shifted.
        assert!(!changes.is_empty());
    }

    #[test]
    fn drop_stale_removes_route_when_no_fresh_alternative() {
        // Only one source; after mark_stale, drop_stale removes it completely.
        let mut rt = Table::new(0);
        let net = nlri(10, 0, 0, 0, 24);
        let s = source(1, 65001, 65000, 1);
        rt.insert(
            s.clone(),
            Family::IPV4,
            net.clone(),
            0,
            nh(),
            attrs_with_origin(0),
            None,
            false,
            false,
            None,
            0u32,
        );

        s.mark_stale();
        rt.drop_stale(s.remote_addr, Family::IPV4, None);
        assert!(rt.collect_loc_rib_paths(&Family::IPV4).is_empty());
    }

    #[test]
    fn drop_stale_leaves_fresh_routes_untouched() {
        // Source has fresh (not stale) routes; drop_stale must not remove them.
        let mut rt = Table::new(0);
        let net = nlri(10, 0, 0, 0, 24);
        let s = source(1, 65001, 65000, 1);
        rt.insert(
            s.clone(),
            Family::IPV4,
            net.clone(),
            0,
            nh(),
            attrs_with_origin(0),
            None,
            false,
            false,
            None,
            0u32,
        );

        let (changes, _) = rt.drop_stale(s.remote_addr, Family::IPV4, None);
        assert!(changes.is_empty());
        assert_eq!(flat_best(&rt, &Family::IPV4).len(), 1);
    }

    // --- restale ---

    #[test]
    fn restale_keeps_stale_best_when_fresh_alternative_exists() {
        // The stale source has the lower router_id, so it is the best path.
        // The GR stale state is not used in best-path selection, so it stays
        // the best path after restale().
        let mut rt = Table::new(0);
        let net = nlri(10, 0, 0, 0, 24);
        let stale_src = source(1, 65001, 65000, 1); // router_id 1 (better without stale)
        let fresh_src = source(2, 65001, 65000, 2); // router_id 2 (worse without stale)

        rt.insert(
            stale_src.clone(),
            Family::IPV4,
            net.clone(),
            0,
            nh(),
            attrs_with_origin(0),
            None,
            false,
            false,
            None,
            0u32,
        );
        rt.insert(
            fresh_src.clone(),
            Family::IPV4,
            net.clone(),
            0,
            nh(),
            attrs_with_origin(0),
            None,
            false,
            false,
            None,
            0u32,
        );

        // Without stale, stale_src wins (lower router_id).
        let best = flat_best(&rt, &Family::IPV4);
        assert!(
            best.iter()
                .find(|(_, _, r)| *r == 1)
                .unwrap()
                .1
                .source
                .remote_addr
                == stale_src.remote_addr
        );

        rt.restale(stale_src.remote_addr, Family::IPV4);

        let best = flat_best(&rt, &Family::IPV4);
        let winner = best.iter().find(|(_, _, r)| *r == 1).unwrap();
        assert_eq!(winner.1.source.remote_addr, stale_src.remote_addr);
        assert!(winner.1.source.is_stale());
        let other = best.iter().find(|(_, _, r)| *r == 2).unwrap();
        assert_eq!(other.1.source.remote_addr, fresh_src.remote_addr);
    }

    /// GR helper: when the same peer reconnects after a session drop and re-sends
    /// the same NLRI with the same path_id, the stale path from the old session
    /// must be replaced by the fresh path (not accumulated alongside it).
    ///
    /// Concretely: the replacement check uses remote_addr + path_id, not Arc
    /// identity, so a fresh Source (new session) correctly supersedes the stale
    /// Source (old session) for the same (peer, path_id) pair.
    #[test]
    fn gr_fresh_path_replaces_stale_on_reconnect() {
        let mut rt = Table::new(0);
        let net = nlri(10, 0, 0, 0, 24);

        // Session 1: insert a path, then mark it stale (simulating TCP drop + GR).
        let s1 = source(1, 65001, 65000, 1);
        rt.insert(
            s1.clone(),
            Family::IPV4,
            net.clone(),
            0, // remote_id / path_id
            nh(),
            attrs_with_origin(0),
            None,
            false,
            false,
            None,
            0u32,
        );
        s1.mark_stale();

        // Verify: one stale path in the table.
        {
            let best = flat_best(&rt, &Family::IPV4);
            assert_eq!(best.len(), 1);
            assert!(best[0].1.source.is_stale());
        }

        // Session 2: same peer re-establishes and re-sends the same NLRI (id=0).
        // A new Source object is created for the new session.
        let s2 = source(1, 65001, 65000, 1); // same remote_addr, different Arc
        assert!(
            !Arc::ptr_eq(&s1, &s2),
            "precondition: different Arc objects"
        );

        let update = rt.insert(
            s2.clone(),
            Family::IPV4,
            net.clone(),
            0, // same remote_id as session 1
            nh(),
            attrs_with_origin(0),
            None,
            false,
            false,
            None,
            0u32,
        );

        // The stale path from session 1 must be replaced, not accumulated.
        // After insert, there should be exactly one path for this NLRI.
        let best = flat_best(&rt, &Family::IPV4);
        assert_eq!(
            best.len(),
            1,
            "stale path must be replaced, not accumulated alongside fresh path"
        );
        assert!(
            !best[0].1.source.is_stale(),
            "surviving path must be the fresh one"
        );
        assert!(
            Arc::ptr_eq(&best[0].1.source, &s2),
            "surviving path must belong to session 2"
        );

        // NlriChange must signal a best-path change (old stale -> new fresh).
        let update = update
            .as_changed()
            .expect("insert of fresh path must produce NlriChange");
        assert!(update.best_changed);
    }

    /// GR helper: when the peer reconnects and sends a WITHDRAW for a route
    /// that is still in the RIB as a stale path from the old session, the
    /// stale path must be removed even though the Source Arc differs.
    #[test]
    fn gr_withdraw_removes_stale_path_from_prior_session() {
        let mut rt = Table::new(0);
        let net = nlri(10, 0, 0, 0, 24);

        // Session 1: insert path, then mark stale.
        let s1 = source(1, 65001, 65000, 1);
        rt.insert(
            s1.clone(),
            Family::IPV4,
            net.clone(),
            0,
            nh(),
            attrs_with_origin(0),
            None,
            false,
            false,
            None,
            0u32,
        );
        s1.mark_stale();

        // Session 2 establishes (new Source Arc, same remote_addr).
        let s2 = source(1, 65001, 65000, 1);
        assert!(
            !Arc::ptr_eq(&s1, &s2),
            "precondition: different Arc objects"
        );

        // Session 2 sends WITHDRAW (id=0) for the same prefix.
        let (update, _) = rt.remove(s2, Family::IPV4, net, 0, None);

        // The stale path must be removed.
        assert!(
            update.is_some(),
            "WITHDRAW of stale path must produce NlriChange"
        );
        assert!(
            rt.collect_loc_rib_paths(&Family::IPV4).is_empty(),
            "RIB must be empty after withdraw"
        );
    }

    /// GR helper, Add-Path: only the path with a matching remote_id is replaced;
    /// stale paths with other path_ids survive until drop_stale.
    #[test]
    fn gr_fresh_path_replaces_only_matching_path_id() {
        let mut rt = Table::new(0);
        let net = nlri(10, 0, 0, 0, 24);

        // Session 1: insert two Add-Path paths (id=1 and id=2), then go stale.
        let s1 = source(1, 65001, 65000, 1);
        rt.insert(
            s1.clone(),
            Family::IPV4,
            net.clone(),
            1,
            nh(),
            attrs_with_origin(0),
            None,
            false,
            false,
            None,
            0u32,
        );
        rt.insert(
            s1.clone(),
            Family::IPV4,
            net.clone(),
            2,
            nh(),
            attrs_with_origin(0),
            None,
            false,
            false,
            None,
            0u32,
        );
        s1.mark_stale();
        assert_eq!(flat_best(&rt, &Family::IPV4).len(), 2);

        // Session 2: re-sends only id=1.
        let s2 = source(1, 65001, 65000, 1);
        rt.insert(
            s2.clone(),
            Family::IPV4,
            net.clone(),
            1,
            nh(),
            attrs_with_origin(0),
            None,
            false,
            false,
            None,
            0u32,
        );

        // id=1 replaced (now fresh), id=2 still stale.
        let best = flat_best(&rt, &Family::IPV4);
        assert_eq!(best.len(), 2, "id=1 replaced + id=2 still stale = 2 paths");
        let fresh: Vec<_> = best.iter().filter(|e| !e.1.source.is_stale()).collect();
        let stale: Vec<_> = best.iter().filter(|e| e.1.source.is_stale()).collect();
        assert_eq!(fresh.len(), 1);
        assert_eq!(stale.len(), 1);
        assert!(Arc::ptr_eq(&fresh[0].1.source, &s2));
    }

    #[test]
    fn restale_no_alternative_keeps_stale_as_best() {
        // Only one source; after restale(), it stays as rank=1.
        let mut rt = Table::new(0);
        let net = nlri(10, 0, 0, 0, 24);
        let src = source(1, 65001, 65000, 1);

        rt.insert(
            src.clone(),
            Family::IPV4,
            net.clone(),
            0,
            nh(),
            attrs_with_origin(0),
            None,
            false,
            false,
            None,
            0u32,
        );

        rt.restale(src.remote_addr, Family::IPV4);

        let best = flat_best(&rt, &Family::IPV4);
        assert_eq!(best.len(), 1);
        assert_eq!(best[0].2, 1);
        assert!(best[0].1.source.is_stale());
    }

    // ---- Selection Deferral (RFC 4724 section 4.1) ----

    #[test]
    fn deferral_suppresses_insert_changes() {
        // While deferring, insert() stores the route but returns no changes.
        let mut rt = Table::new(0);
        let net = nlri(10, 0, 0, 0, 24);
        let src = source(1, 65001, 65000, 1);

        rt.start_deferral(Family::IPV4);

        let update = rt.insert(
            src,
            Family::IPV4,
            net.clone(),
            0,
            nh(),
            empty_attrs(),
            None,
            false,
            false,
            None,
            0u32,
        );
        assert!(
            update.as_changed().is_none(),
            "deferral must suppress insert changes"
        );
        assert!(
            rt.ribs.get(&Family::IPV4).unwrap().deferring,
            "deferring flag must be set"
        );
    }

    #[test]
    fn deferral_does_not_affect_other_families() {
        // Deferring IPv4 must not suppress IPv6 inserts.
        let mut rt = Table::new(0);
        let net6 = packet::Nlri::V6(packet::bgp::Ipv6Net {
            addr: std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0),
            mask: 32,
        });
        let src = source(1, 65001, 65000, 1);

        rt.start_deferral(Family::IPV4);

        let nh6 = Some(bgp::Nexthop::V6(std::net::Ipv6Addr::new(
            0xfe80, 0, 0, 0, 0, 0, 0, 1,
        )));
        let update = rt.insert(
            src,
            Family::IPV6,
            net6,
            0,
            nh6,
            empty_attrs(),
            None,
            false,
            false,
            None,
            0u32,
        );
        assert!(
            update.as_changed().unwrap().best_changed || update.as_changed().unwrap().any_changed,
            "IPv6 insert must not be suppressed"
        );
    }

    #[test]
    fn end_deferral_returns_accumulated_routes() {
        // Routes inserted during deferral are returned by end_deferral().
        let mut rt = Table::new(0);
        let n1 = nlri(10, 0, 0, 0, 24);
        let n2 = nlri(10, 0, 1, 0, 24);
        let src = source(1, 65001, 65000, 1);

        rt.start_deferral(Family::IPV4);

        // Both inserts are suppressed.
        {
            let u = rt.insert(
                src.clone(),
                Family::IPV4,
                n1,
                0,
                nh(),
                empty_attrs(),
                None,
                false,
                false,
                None,
                0u32,
            );
            assert!(u.as_changed().is_none());
        }
        {
            let u = rt.insert(
                src,
                Family::IPV4,
                n2,
                0,
                nh(),
                empty_attrs(),
                None,
                false,
                false,
                None,
                0u32,
            );
            assert!(u.as_changed().is_none());
        }

        // end_deferral clears flag and returns all accumulated best paths.
        let changes = rt.end_deferral(Family::IPV4);
        assert_eq!(changes.len(), 2);
        assert!(changes.iter().all(|c| c.best_changed));
        assert!(changes.iter().all(|c| c.any_changed));
        assert!(changes.iter().all(|c| c.new_best().is_some()));
        assert!(
            !rt.ribs.get(&Family::IPV4).unwrap().deferring,
            "deferring flag must be cleared"
        );
    }

    #[test]
    fn end_deferral_on_non_deferred_family_is_noop() {
        // end_deferral on a family that was never deferred returns empty.
        let mut rt = Table::new(0);
        let changes = rt.end_deferral(Family::IPV4);
        assert!(changes.is_empty());
    }

    #[test]
    fn insert_after_end_deferral_distributes_normally() {
        // After deferral ends, subsequent inserts produce changes as usual.
        let mut rt = Table::new(0);
        let net = nlri(10, 0, 0, 0, 24);
        let src = source(1, 65001, 65000, 1);

        rt.start_deferral(Family::IPV4);
        rt.end_deferral(Family::IPV4);

        let update = rt.insert(
            src,
            Family::IPV4,
            net.clone(),
            0,
            nh(),
            empty_attrs(),
            None,
            false,
            false,
            None,
            0u32,
        );
        assert!(
            update.as_changed().unwrap().best_changed || update.as_changed().unwrap().any_changed,
            "insert after end_deferral must produce changes"
        );
    }

    // --- prefix_limit ---

    #[test]
    fn prefix_limit_blocks_new_prefix_when_exceeded() {
        // A fresh prefix must be rejected when the counter is already at max.
        let mut rt = Table::new(0);
        let src = source(1, 65001, 65000, 1);
        let counter = Arc::new(AtomicU64::new(1));
        let max: u32 = 1;
        let pl = Some((max, &counter));

        let net = nlri(10, 0, 0, 0, 24);
        let result = rt.insert(
            src,
            Family::IPV4,
            net.clone(),
            0,
            nh(),
            empty_attrs(),
            None,
            false,
            false,
            pl,
            0u32,
        );
        assert!(
            matches!(result, InsertResult::PrefixLimitExceeded),
            "insert must return PrefixLimitExceeded when counter >= max"
        );
        // Route must not be stored.
        assert!(rt.collect_loc_rib_paths(&Family::IPV4).is_empty());
        // Counter must not be incremented further.
        assert_eq!(counter.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn prefix_limit_allows_replacement_when_exceeded() {
        // Replacing an existing path for the same peer/path_id is always
        // allowed even when the counter is at max.
        let mut rt = Table::new(0);
        let src = source(1, 65001, 65000, 1);
        let counter = Arc::new(AtomicU64::new(0));
        let max: u32 = 1;

        // Insert first prefix (counter 0 → 1).
        let net1 = nlri(10, 0, 0, 0, 24);
        rt.insert(
            src.clone(),
            Family::IPV4,
            net1.clone(),
            0,
            nh(),
            empty_attrs(),
            None,
            false,
            false,
            Some((max, &counter)),
            0u32,
        );
        assert_eq!(counter.load(Ordering::Relaxed), 1);

        // Re-insert the same prefix (replacement, not new) must succeed even though counter == max.
        let result = rt.insert(
            src,
            Family::IPV4,
            net1,
            0,
            nh(),
            empty_attrs(),
            None,
            false,
            false,
            Some((max, &counter)),
            0u32,
        );
        assert!(
            !matches!(result, InsertResult::PrefixLimitExceeded),
            "replacement of existing prefix must not be blocked by prefix limit"
        );
        // Counter unchanged (replacement, not new).
        assert_eq!(counter.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn prefix_limit_increments_counter_for_new_prefixes() {
        // Each genuinely new prefix increments the counter.
        let mut rt = Table::new(0);
        let src = source(1, 65001, 65000, 1);
        let counter = Arc::new(AtomicU64::new(0));
        let max: u32 = 3;

        for (i, net) in [
            nlri(10, 0, 0, 0, 24),
            nlri(10, 0, 1, 0, 24),
            nlri(10, 0, 2, 0, 24),
        ]
        .into_iter()
        .enumerate()
        {
            let result = rt.insert(
                src.clone(),
                Family::IPV4,
                net,
                0,
                nh(),
                empty_attrs(),
                None,
                false,
                false,
                Some((max, &counter)),
                0u32,
            );
            assert!(
                !matches!(result, InsertResult::PrefixLimitExceeded),
                "prefix {} must be accepted",
                i + 1
            );
            assert_eq!(counter.load(Ordering::Relaxed), (i + 1) as u64);
        }

        // Fourth prefix must be rejected.
        let net_extra = nlri(10, 0, 3, 0, 24);
        let result = rt.insert(
            src,
            Family::IPV4,
            net_extra,
            0,
            nh(),
            empty_attrs(),
            None,
            false,
            false,
            Some((max, &counter)),
            0u32,
        );
        assert!(matches!(result, InsertResult::PrefixLimitExceeded));
        assert_eq!(counter.load(Ordering::Relaxed), 3);
    }

    // --- destinations() / TableQuery tests ---

    /// Insert a path from `src` for `net` into `rt` with no filtering.
    fn insert_path(rt: &mut Table, src: &Arc<Source>, net: &packet::Nlri) {
        rt.insert(
            src.clone(),
            Family::IPV4,
            net.clone(),
            0,
            nh(),
            empty_attrs(),
            None,
            false,
            false,
            None,
            0u32,
        );
    }

    #[test]
    fn destinations_global_returns_all_paths() {
        let s1 = source(1, 65001, 65000, 1);
        let s2 = source(2, 65002, 65000, 2);
        let n1 = nlri(10, 0, 0, 0, 24);
        let n2 = nlri(10, 0, 1, 0, 24);

        let mut rt = Table::new(0);
        insert_path(&mut rt, &s1, &n1);
        insert_path(&mut rt, &s2, &n2);

        let dests: Vec<_> = rt
            .destinations(TableQuery::Global, Family::IPV4, vec![], false)
            .collect();
        assert_eq!(dests.len(), 2);
        assert!(dests.iter().all(|d| !d.paths.is_empty()));
    }

    #[test]
    fn destinations_adj_in_filters_by_peer() {
        let s1 = source(1, 65001, 65000, 1);
        let s2 = source(2, 65002, 65000, 2);
        let n1 = nlri(10, 0, 0, 0, 24);

        let mut rt = Table::new(0);
        insert_path(&mut rt, &s1, &n1);
        insert_path(&mut rt, &s2, &n1);

        let peer1 = s1.remote_addr;
        let dests: Vec<_> = rt
            .destinations(TableQuery::AdjIn(peer1), Family::IPV4, vec![], false)
            .collect();

        assert_eq!(dests.len(), 1);
        assert_eq!(dests[0].paths.len(), 1);
        assert_eq!(dests[0].paths[0].source.remote_addr, peer1);
    }

    fn exact(net: packet::Nlri) -> PrefixFilter {
        PrefixFilter {
            prefix: net,
            lookup_type: LookupType::Exact,
        }
    }

    fn longer(net: packet::Nlri) -> PrefixFilter {
        PrefixFilter {
            prefix: net,
            lookup_type: LookupType::Longer,
        }
    }

    fn shorter(net: packet::Nlri) -> PrefixFilter {
        PrefixFilter {
            prefix: net,
            lookup_type: LookupType::Shorter,
        }
    }

    #[test]
    fn destinations_prefix_filter_exact_returns_only_matching() {
        let s1 = source(1, 65001, 65000, 1);
        let n1 = nlri(10, 0, 0, 0, 24);
        let n2 = nlri(10, 0, 1, 0, 24);
        let n3 = nlri(10, 0, 2, 0, 24);

        let mut rt = Table::new(0);
        insert_path(&mut rt, &s1, &n1);
        insert_path(&mut rt, &s1, &n2);
        insert_path(&mut rt, &s1, &n3);

        let dests: Vec<_> = rt
            .destinations(
                TableQuery::Global,
                Family::IPV4,
                vec![exact(n2.clone())],
                false,
            )
            .collect();

        assert_eq!(dests.len(), 1);
        assert_eq!(dests[0].net, n2);
    }

    #[test]
    fn destinations_prefix_filter_empty_returns_all() {
        let s1 = source(1, 65001, 65000, 1);
        let n1 = nlri(10, 0, 0, 0, 24);
        let n2 = nlri(10, 0, 1, 0, 24);

        let mut rt = Table::new(0);
        insert_path(&mut rt, &s1, &n1);
        insert_path(&mut rt, &s1, &n2);

        let dests: Vec<_> = rt
            .destinations(TableQuery::Global, Family::IPV4, vec![], false)
            .collect();
        assert_eq!(dests.len(), 2);
    }

    #[test]
    fn destinations_prefix_filter_longer_returns_more_specific() {
        let s1 = source(1, 65001, 65000, 1);
        // supernet: 10.0.0.0/16
        let super16 = nlri(10, 0, 0, 0, 16);
        // contained: 10.0.1.0/24 and 10.0.2.0/24
        let sub24a = nlri(10, 0, 1, 0, 24);
        let sub24b = nlri(10, 0, 2, 0, 24);
        // outside: 10.1.0.0/24
        let other = nlri(10, 1, 0, 0, 24);

        let mut rt = Table::new(0);
        insert_path(&mut rt, &s1, &super16);
        insert_path(&mut rt, &s1, &sub24a);
        insert_path(&mut rt, &s1, &sub24b);
        insert_path(&mut rt, &s1, &other);

        // Longer query against 10.0.0.0/16: should return /16, /24, /24 inside it.
        let mut nets: Vec<_> = rt
            .destinations(
                TableQuery::Global,
                Family::IPV4,
                vec![longer(super16.clone())],
                false,
            )
            .map(|d| d.net)
            .collect();
        nets.sort_by_key(|n| n.to_string());

        assert_eq!(nets.len(), 3);
        assert!(nets.contains(&super16));
        assert!(nets.contains(&sub24a));
        assert!(nets.contains(&sub24b));
        assert!(!nets.contains(&other));
    }

    #[test]
    fn destinations_prefix_filter_shorter_returns_less_specific() {
        let s1 = source(1, 65001, 65000, 1);
        let super16 = nlri(10, 0, 0, 0, 16);
        let sub24 = nlri(10, 0, 1, 0, 24);
        let other = nlri(10, 1, 0, 0, 24);

        let mut rt = Table::new(0);
        insert_path(&mut rt, &s1, &super16);
        insert_path(&mut rt, &s1, &sub24);
        insert_path(&mut rt, &s1, &other);

        // Shorter query against 10.0.1.0/24: should return /24 itself and /16 (less specific).
        let mut nets: Vec<_> = rt
            .destinations(
                TableQuery::Global,
                Family::IPV4,
                vec![shorter(sub24.clone())],
                false,
            )
            .map(|d| d.net)
            .collect();
        nets.sort_by_key(|n| n.to_string());

        assert_eq!(nets.len(), 2);
        assert!(nets.contains(&super16));
        assert!(nets.contains(&sub24));
        assert!(!nets.contains(&other));
    }

    fn insert_filtered_path(rt: &mut Table, src: &Arc<Source>, net: &packet::Nlri) {
        rt.insert(
            src.clone(),
            Family::IPV4,
            net.clone(),
            0,
            nh(),
            empty_attrs(),
            None,
            true, // filtered = true
            false,
            None,
            0u32,
        );
    }

    #[test]
    fn destinations_enable_filtered_false_excludes_filtered_paths() {
        let s1 = source(1, 65001, 65000, 1);
        let n1 = nlri(10, 0, 0, 0, 24);

        let mut rt = Table::new(0);
        insert_filtered_path(&mut rt, &s1, &n1);

        // Without enable_filtered the destination has no unfiltered paths and is omitted.
        let dests: Vec<_> = rt
            .destinations(TableQuery::Global, Family::IPV4, vec![], false)
            .collect();
        assert!(dests.is_empty());
    }

    #[test]
    fn destinations_enable_filtered_true_includes_filtered_paths() {
        let s1 = source(1, 65001, 65000, 1);
        let n1 = nlri(10, 0, 0, 0, 24);
        let n2 = nlri(10, 0, 1, 0, 24);

        let mut rt = Table::new(0);
        insert_path(&mut rt, &s1, &n1); // unfiltered
        insert_filtered_path(&mut rt, &s1, &n2); // filtered

        let dests: Vec<_> = rt
            .destinations(TableQuery::Global, Family::IPV4, vec![], true)
            .collect();

        assert_eq!(dests.len(), 2);
        let d1 = dests.iter().find(|d| d.net == n1).unwrap();
        let d2 = dests.iter().find(|d| d.net == n2).unwrap();
        assert!(!d1.paths[0].filtered);
        assert!(d2.paths[0].filtered);
    }

    // --- Adj-RIB-In (original_attr) tests ---

    #[test]
    fn adj_in_returns_original_attr_not_post_policy() {
        // Simulate import policy that modifies LOCAL_PREF:
        //   original (pre-policy) = 100, post-policy = 200.
        // destinations(AdjIn) must expose the original; Global exposes post-policy.
        let s1 = source(1, 65001, 65000, 1);
        let n1 = nlri(10, 0, 0, 0, 24);
        let post_policy = attrs_with_local_pref(200);
        let original = attrs_with_local_pref(100);

        let mut rt = Table::new(0);
        rt.insert(
            s1.clone(),
            Family::IPV4,
            n1.clone(),
            0,
            nh(),
            post_policy.clone(),
            Some(original.clone()),
            false,
            false,
            None,
            0u32,
        );

        let peer = s1.remote_addr;

        let global: Vec<_> = rt
            .destinations(TableQuery::Global, Family::IPV4, vec![], false)
            .collect();
        assert_eq!(global.len(), 1);
        assert_eq!(global[0].paths[0].attr, post_policy);

        let adj_in: Vec<_> = rt
            .destinations(TableQuery::AdjIn(peer), Family::IPV4, vec![], false)
            .collect();
        assert_eq!(adj_in.len(), 1);
        assert_eq!(adj_in[0].paths[0].attr, original);
    }

    #[test]
    fn adj_in_no_policy_attr_unchanged() {
        // When no policy modifies attrs, original_attr == post-policy attr.
        // Both Global and AdjIn views return the same content.
        let s1 = source(1, 65001, 65000, 1);
        let n1 = nlri(10, 0, 0, 0, 24);
        let attr = attrs_with_local_pref(100);

        let mut rt = Table::new(0);
        // Pass None for original_attr: the insert() body falls back to Arc::clone(&attr).
        rt.insert(
            s1.clone(),
            Family::IPV4,
            n1.clone(),
            0,
            nh(),
            attr.clone(),
            None,
            false,
            false,
            None,
            0u32,
        );

        let peer = s1.remote_addr;

        let global: Vec<_> = rt
            .destinations(TableQuery::Global, Family::IPV4, vec![], false)
            .collect();
        let adj_in: Vec<_> = rt
            .destinations(TableQuery::AdjIn(peer), Family::IPV4, vec![], false)
            .collect();

        assert_eq!(global[0].paths[0].attr, attr);
        assert_eq!(adj_in[0].paths[0].attr, attr);
    }

    #[test]
    fn all_views_return_received_nexthop() {
        // Import policy cannot change the nexthop, so the Adj-RIB-In views
        // and the post-policy views all return the nexthop that was received.
        let source = source(1, 65001, 65000, 1);
        let nexthop = Some(bgp::Nexthop::V4(Ipv4Addr::new(192, 0, 2, 1)));
        let mut table = Table::new(0);
        table.insert(
            source.clone(),
            Family::IPV4,
            nlri(203, 0, 113, 0, 24),
            0,
            nexthop,
            attrs_with_local_pref(200),
            Some(attrs_with_local_pref(100)),
            false,
            false,
            None,
            0,
        );

        let global: Vec<_> = table
            .destinations(TableQuery::Global, Family::IPV4, vec![], false)
            .collect();
        let adj_in: Vec<_> = table
            .destinations(
                TableQuery::AdjIn(source.remote_addr),
                Family::IPV4,
                vec![],
                false,
            )
            .collect();
        assert_eq!(global[0].paths[0].nexthop, nexthop);
        assert_eq!(adj_in[0].paths[0].nexthop, nexthop);
        assert_eq!(
            table.iter_reach(Family::IPV4).next().unwrap().nexthop,
            nexthop
        );
        assert_eq!(
            table.iter_reach_post(Family::IPV4).next().unwrap().nexthop,
            nexthop
        );
        assert_eq!(
            table.collect_adj_in_paths(source.remote_addr, Some(Family::IPV4), false)[0].3,
            nexthop
        );
    }

    #[test]
    fn iter_reach_returns_original_attr() {
        // iter_reach() is used by BMP RouteMonitoring and must carry pre-policy attrs.
        let s1 = source(1, 65001, 65000, 1);
        let n1 = nlri(10, 0, 0, 0, 24);
        let post_policy = attrs_with_local_pref(200);
        let original = attrs_with_local_pref(100);

        let mut rt = Table::new(0);
        rt.insert(
            s1.clone(),
            Family::IPV4,
            n1.clone(),
            0,
            nh(),
            post_policy,
            Some(original.clone()),
            false,
            false,
            None,
            0u32,
        );

        let reaches: Vec<_> = rt.iter_reach(Family::IPV4).collect();
        assert_eq!(reaches.len(), 1);
        assert_eq!(reaches[0].attr, original);
    }

    // --- Vrf::can_import ---

    fn make_vrf(import_rts: Vec<[u8; 8]>) -> Vrf {
        Vrf {
            name: "test".to_string(),
            rd: packet::rd::RouteDistinguisher::TwoOctetAs {
                admin: 65000,
                assigned: 1,
            },
            import_rt: import_rts.into_iter().collect(),
            export_rt: Vec::new(),
            label: packet::mpls::MplsLabel::new(16),
            id: 0,
        }
    }

    fn ext_community_attr(rts: &[[u8; 8]]) -> packet::Attribute {
        let mut data = Vec::with_capacity(rts.len() * 8);
        for rt in rts {
            data.extend_from_slice(rt);
        }
        packet::Attribute::new_with_bin(packet::Attribute::EXTENDED_COMMUNITY, data).unwrap()
    }

    #[test]
    fn can_import_matching_rt() {
        let rt: [u8; 8] = [0x00, 0x02, 0xfd, 0xe8, 0x00, 0x00, 0x00, 0x64];
        let vrf = make_vrf(vec![rt]);
        let attrs = packet::PathAttributes::new(vec![ext_community_attr(&[rt])]);
        assert!(vrf.can_import(&attrs));
    }

    #[test]
    fn can_import_no_match() {
        let rt_import: [u8; 8] = [0x00, 0x02, 0xfd, 0xe8, 0x00, 0x00, 0x00, 0x64];
        let rt_other: [u8; 8] = [0x00, 0x02, 0xfd, 0xe8, 0x00, 0x00, 0x00, 0x65];
        let vrf = make_vrf(vec![rt_import]);
        let attrs = packet::PathAttributes::new(vec![ext_community_attr(&[rt_other])]);
        assert!(!vrf.can_import(&attrs));
    }

    #[test]
    fn can_import_multiple_rts_one_matches() {
        let rt_a: [u8; 8] = [0x00, 0x02, 0xfd, 0xe8, 0x00, 0x00, 0x00, 0x01];
        let rt_b: [u8; 8] = [0x00, 0x02, 0xfd, 0xe8, 0x00, 0x00, 0x00, 0x02];
        let vrf = make_vrf(vec![rt_b]);
        // path carries both RT A and RT B; RT B matches
        let attrs = packet::PathAttributes::new(vec![ext_community_attr(&[rt_a, rt_b])]);
        assert!(vrf.can_import(&attrs));
    }

    #[test]
    fn can_import_empty_import_rt() {
        let rt: [u8; 8] = [0x00, 0x02, 0xfd, 0xe8, 0x00, 0x00, 0x00, 0x64];
        let vrf = make_vrf(vec![]);
        let attrs = packet::PathAttributes::new(vec![ext_community_attr(&[rt])]);
        assert!(!vrf.can_import(&attrs));
    }

    #[test]
    fn can_import_no_ext_community_attr() {
        let rt: [u8; 8] = [0x00, 0x02, 0xfd, 0xe8, 0x00, 0x00, 0x00, 0x64];
        let vrf = make_vrf(vec![rt]);
        let attrs = packet::PathAttributes::default();
        assert!(!vrf.can_import(&attrs));
    }

    // --- vpn_to_local_nlri ---

    #[test]
    fn vpn_to_local_nlri_v4() {
        use std::net::Ipv4Addr;
        let prefix = packet::bgp::Ipv4Net {
            addr: Ipv4Addr::new(10, 0, 1, 0),
            mask: 24,
        };
        let rd = packet::rd::RouteDistinguisher::TwoOctetAs {
            admin: 65000,
            assigned: 100,
        };
        let labels = packet::mpls::MplsLabelStack::new(vec![packet::mpls::MplsLabel::new(16)]);
        let vpn = packet::Nlri::VpnV4(packet::vpn::VpnV4Nlri { prefix, rd, labels });
        let local = vpn_to_local_nlri(&vpn).unwrap();
        assert_eq!(local, packet::Nlri::V4(prefix));
    }

    #[test]
    fn vpn_to_local_nlri_non_vpn_returns_none() {
        use std::net::Ipv4Addr;
        let plain = packet::Nlri::V4(packet::bgp::Ipv4Net {
            addr: Ipv4Addr::new(10, 0, 0, 0),
            mask: 8,
        });
        assert!(vpn_to_local_nlri(&plain).is_none());
    }

    fn rs_source(addr: u8, remote_asn: u32) -> Arc<Source> {
        Arc::new(Source::new(
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, addr)),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 254)),
            remote_asn,
            65000,
            Ipv4Addr::new(0, 0, 0, addr),
            PeerRole::RsClient,
        ))
    }

    #[test]
    fn rs_local_returns_other_rs_client_best_path() {
        let peer1 = rs_source(1, 65001);
        let peer2 = rs_source(2, 65002);
        let n1 = nlri(10, 0, 1, 0, 24);

        let mut rt = Table::new(0);
        insert_path(&mut rt, &peer2, &n1);

        let peer1_addr = peer1.remote_addr;
        let dests: Vec<_> = rt
            .destinations(TableQuery::RsLocal(peer1_addr), Family::IPV4, vec![], false)
            .collect();
        assert_eq!(dests.len(), 1);
        assert_eq!(dests[0].paths.len(), 1);
        assert_eq!(dests[0].paths[0].source.remote_addr, peer2.remote_addr);
    }

    #[test]
    fn rs_local_returns_best_not_worst_path() {
        let peer1 = rs_source(1, 65001);
        let peer2 = rs_source(2, 65002);
        let peer3 = rs_source(3, 65003);
        let n1 = nlri(10, 0, 1, 0, 24);

        let mut rt = Table::new(0);
        for (src, local_pref) in [(&peer3, 200), (&peer2, 100)] {
            rt.insert(
                src.clone(),
                Family::IPV4,
                n1.clone(),
                0,
                nh(),
                attrs_with_local_pref(local_pref),
                None,
                false,
                false,
                None,
                0u32,
            );
        }

        // peer3 has the higher LOCAL_PREF, so it is the best path for peer1.
        let dests: Vec<_> = rt
            .destinations(
                TableQuery::RsLocal(peer1.remote_addr),
                Family::IPV4,
                vec![],
                false,
            )
            .collect();
        assert_eq!(dests.len(), 1);
        assert_eq!(dests[0].paths.len(), 1);
        assert_eq!(dests[0].paths[0].source.remote_addr, peer3.remote_addr);
    }

    #[test]
    fn rs_local_excludes_queried_peer_own_paths() {
        let peer1 = rs_source(1, 65001);
        let peer2 = rs_source(2, 65002);
        let n1 = nlri(10, 0, 1, 0, 24);

        let mut rt = Table::new(0);
        insert_path(&mut rt, &peer1, &n1);
        insert_path(&mut rt, &peer2, &n1);

        // RsLocal(peer1) must not include peer1's own path.
        let peer1_addr = peer1.remote_addr;
        let dests: Vec<_> = rt
            .destinations(TableQuery::RsLocal(peer1_addr), Family::IPV4, vec![], false)
            .collect();
        assert_eq!(dests.len(), 1);
        assert_eq!(dests[0].paths.len(), 1);
        assert_eq!(dests[0].paths[0].source.remote_addr, peer2.remote_addr);
    }

    #[test]
    fn rs_local_excludes_non_rs_client_paths() {
        // peer1 is RS client; peer2 is a regular eBGP peer (rs_client=false).
        let peer1 = rs_source(1, 65001);
        let peer2 = source(2, 65002, 65000, 2); // rs_client=false
        let n1 = nlri(10, 0, 1, 0, 24);

        let mut rt = Table::new(0);
        insert_path(&mut rt, &peer2, &n1);

        // RsLocal(peer1) must not include non-RS-client peer2's path.
        let peer1_addr = peer1.remote_addr;
        let dests: Vec<_> = rt
            .destinations(TableQuery::RsLocal(peer1_addr), Family::IPV4, vec![], false)
            .collect();
        assert_eq!(dests.len(), 0);
    }

    #[test]
    fn rs_local_empty_when_no_other_rs_clients() {
        let peer1 = rs_source(1, 65001);
        let n1 = nlri(10, 0, 1, 0, 24);

        let mut rt = Table::new(0);
        insert_path(&mut rt, &peer1, &n1);

        let peer1_addr = peer1.remote_addr;
        let dests: Vec<_> = rt
            .destinations(TableQuery::RsLocal(peer1_addr), Family::IPV4, vec![], false)
            .collect();
        assert_eq!(dests.len(), 0, "no other RS clients -> empty result");
    }

    #[test]
    fn rs_local_uses_original_attr() {
        let peer1 = rs_source(1, 65001);
        let peer2 = rs_source(2, 65002);
        let n1 = nlri(10, 0, 1, 0, 24);

        // Insert peer2's path; original_attr differs from post-import attr.
        let original = attrs_with_local_pref(200);
        let post_import = attrs_with_local_pref(100);
        let mut rt = Table::new(0);
        rt.insert(
            peer2.clone(),
            Family::IPV4,
            n1.clone(),
            0,
            nh(),
            post_import.clone(),
            Some(original.clone()),
            false,
            false,
            None,
            0u32,
        );

        let peer1_addr = peer1.remote_addr;
        let dests: Vec<_> = rt
            .destinations(TableQuery::RsLocal(peer1_addr), Family::IPV4, vec![], false)
            .collect();
        assert_eq!(dests.len(), 1);
        // RsLocal must expose original_attr (pre-import-policy), not post-import.
        assert_eq!(dests[0].paths[0].attr, original);
    }

    fn make_nlri_change(paths: Vec<Path>) -> NlriChange {
        NlriChange {
            family: Family::IPV4,
            net: nlri(10, 0, 0, 0, 24),
            dest_id: 1,
            best_changed: true,
            any_changed: true,
            replaced_path_id: None,
            current_paths: Arc::new(paths),
        }
    }

    fn path_with_nh(src: Arc<Source>, nexthop_addr: u8, attr: Arc<packet::PathAttributes>) -> Path {
        Path {
            local_path_id: 0,
            source: src,
            nexthop: Some(bgp::Nexthop::V4(Ipv4Addr::new(10, 0, 0, nexthop_addr))),
            attr,
        }
    }

    #[test]
    fn ecmp_paths_empty_when_no_paths() {
        let change = make_nlri_change(vec![]);
        assert!(change.ecmp_paths(SelectionOptions::default()).is_empty());
    }

    #[test]
    fn ecmp_paths_single_path() {
        let src = source(1, 65001, 65000, 1);
        let change = make_nlri_change(vec![path_with_nh(src, 1, empty_attrs())]);
        assert_eq!(change.ecmp_paths(SelectionOptions::default()).len(), 1);
    }

    #[test]
    fn ecmp_paths_two_equal_paths() {
        // Two iBGP paths with identical attributes differ only in router-id
        // (captured in source.router_id) -- both should be ECMP candidates.
        let src1 = source(1, 65000, 65000, 1);
        let src2 = source(2, 65000, 65000, 2);
        let attr = empty_attrs();
        let change = make_nlri_change(vec![
            path_with_nh(src1, 1, attr.clone()),
            path_with_nh(src2, 2, attr.clone()),
        ]);
        assert_eq!(change.ecmp_paths(SelectionOptions::default()).len(), 2);
    }

    #[test]
    fn ecmp_paths_stops_at_lower_local_pref() {
        // First path has LocalPref 200, second has 100 -- only the first is ECMP.
        let src1 = source(1, 65000, 65000, 1);
        let src2 = source(2, 65000, 65000, 2);
        let change = make_nlri_change(vec![
            path_with_nh(src1, 1, attrs_with_local_pref(200)),
            path_with_nh(src2, 2, attrs_with_local_pref(100)),
        ]);
        assert_eq!(change.ecmp_paths(SelectionOptions::default()).len(), 1);
    }

    #[test]
    fn ecmp_paths_excludes_llgr_stale_path() {
        // Same attributes except LLGR_STALE: the stale path is least
        // preferred, so it is not an ECMP member of the fresh best.
        let src1 = source(1, 65000, 65000, 1);
        let src2 = source(2, 65000, 65000, 2);
        let change = make_nlri_change(vec![
            path_with_nh(src1, 1, empty_attrs()),
            path_with_nh(
                src2,
                2,
                Arc::new(packet::PathAttributes::new(vec![community_attr(
                    0xffff_0006,
                )])),
            ),
        ]);
        assert_eq!(change.ecmp_paths(SelectionOptions::default()).len(), 1);
    }

    #[test]
    fn ecmp_paths_includes_gr_stale_path() {
        // The GR stale state is not used in best-path selection, so a GR
        // stale path stays an ECMP member.
        let src1 = source(1, 65000, 65000, 1);
        let src2 = source(2, 65000, 65000, 2);
        src2.mark_stale();
        let change = make_nlri_change(vec![
            path_with_nh(src1, 1, empty_attrs()),
            path_with_nh(src2, 2, empty_attrs()),
        ]);
        assert_eq!(change.ecmp_paths(SelectionOptions::default()).len(), 2);
    }

    #[test]
    fn ecmp_paths_compares_med_only_for_same_neighbor_as() {
        let src1 = source(1, 65001, 65000, 1);
        let src2 = source(2, 65001, 65000, 2);
        let src3 = source(3, 65002, 65000, 3);
        // src2 has a higher MED from the same AS, src3 from a different AS.
        let change = make_nlri_change(vec![
            path_with_nh(src1, 1, attrs_with_med(Some(65001), Some(10))),
            path_with_nh(src2, 2, attrs_with_med(Some(65001), Some(20))),
            path_with_nh(src3, 3, attrs_with_med(Some(65002), Some(20))),
        ]);
        let addrs = |opts| -> Vec<IpAddr> {
            change
                .ecmp_paths(opts)
                .iter()
                .map(|p| p.source.remote_addr)
                .collect()
        };
        assert_eq!(
            addrs(SelectionOptions::default()),
            vec![
                IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
                IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3))
            ]
        );
        assert_eq!(
            addrs(SelectionOptions {
                always_compare_med: true,
                ..Default::default()
            }),
            vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))]
        );
    }

    #[test]
    fn ecmp_paths_stops_at_longer_as_path() {
        let src1 = source(1, 65001, 65000, 1);
        let src2 = source(2, 65002, 65000, 2);
        let change = make_nlri_change(vec![
            path_with_nh(src1, 1, attrs_with_as_path_len(1)),
            path_with_nh(src2, 2, attrs_with_as_path_len(2)),
        ]);
        assert_eq!(change.ecmp_paths(SelectionOptions::default()).len(), 1);
    }

    // --- EVPN Type-2 best-path selection ---

    fn evpn_type2_nlri(etag: u32) -> packet::Nlri {
        use packet::evpn::{Esi, EvpnNlri, MacIpAdvertisement};
        use packet::rd::RouteDistinguisher;
        packet::Nlri::Evpn(EvpnNlri::MacIpAdvertisement(MacIpAdvertisement {
            rd: RouteDistinguisher::TwoOctetAs {
                admin: 1,
                assigned: 1,
            },
            esi: Esi::ZERO,
            etag,
            mac: [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff],
            ip: None,
            label1: 100,
            label2: None,
        }))
    }

    fn attrs_with_mac_mobility(seq: u32) -> Arc<packet::PathAttributes> {
        // Extended Community: type=0x06 (EVPN), subtype=0x00 (MAC Mobility),
        // flags=0x00 (non-sticky), reserved=0x00, seq (4 bytes big-endian).
        let mut ec = vec![0x06u8, 0x00, 0x00, 0x00];
        ec.extend_from_slice(&seq.to_be_bytes());
        Arc::new(packet::PathAttributes::new(vec![
            packet::Attribute::new_with_bin(packet::Attribute::EXTENDED_COMMUNITY, ec).unwrap(),
        ]))
    }

    fn evpn_insert(
        rt: &mut Table,
        src: &Arc<Source>,
        net: &packet::Nlri,
        attrs: Arc<packet::PathAttributes>,
    ) {
        rt.insert(
            src.clone(),
            Family::L2VPN_EVPN,
            net.clone(),
            0,
            nh(),
            attrs,
            None,
            false,
            false,
            None,
            0u32,
        );
    }

    #[test]
    fn evpn_type2_higher_mac_mobility_seq_wins() {
        let src1 = source(1, 65001, 65000, 1);
        let src2 = source(2, 65002, 65000, 2);
        let net = evpn_type2_nlri(0);
        let mut rt = Table::new(0);
        // src1 advertises seq=1, src2 advertises seq=5; src2 should win.
        evpn_insert(&mut rt, &src1, &net, attrs_with_mac_mobility(1));
        evpn_insert(&mut rt, &src2, &net, attrs_with_mac_mobility(5));
        let dests: Vec<_> = rt
            .destinations(TableQuery::Global, Family::L2VPN_EVPN, vec![], false)
            .collect();
        assert_eq!(dests.len(), 1);
        let best_src = dests[0].paths[0].source.remote_addr;
        assert_eq!(best_src, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)));
    }

    #[test]
    fn evpn_type2_with_mobility_beats_without() {
        let src1 = source(1, 65001, 65000, 1);
        let src2 = source(2, 65002, 65000, 2);
        let net = evpn_type2_nlri(0);
        let mut rt = Table::new(0);
        // src1 has no MAC Mobility, src2 has seq=1; src2 wins.
        evpn_insert(&mut rt, &src1, &net, empty_attrs());
        evpn_insert(&mut rt, &src2, &net, attrs_with_mac_mobility(1));
        let dests: Vec<_> = rt
            .destinations(TableQuery::Global, Family::L2VPN_EVPN, vec![], false)
            .collect();
        assert_eq!(dests.len(), 1);
        let best_src = dests[0].paths[0].source.remote_addr;
        assert_eq!(best_src, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)));
    }

    #[test]
    fn evpn_type2_equal_seq_falls_through_to_standard() {
        // Both have seq=3; standard BGP best-path (router-id) decides.
        // Lower router-id wins in iBGP (both are iBGP peers here).
        let src1 = source(1, 65000, 65000, 1); // router_id = 0.0.0.1
        let src2 = source(2, 65000, 65000, 2); // router_id = 0.0.0.2
        let net = evpn_type2_nlri(0);
        let mut rt = Table::new(0);
        evpn_insert(&mut rt, &src1, &net, attrs_with_mac_mobility(3));
        evpn_insert(&mut rt, &src2, &net, attrs_with_mac_mobility(3));
        let dests: Vec<_> = rt
            .destinations(TableQuery::Global, Family::L2VPN_EVPN, vec![], false)
            .collect();
        assert_eq!(dests.len(), 1);
        // src1 has lower router-id, so it should win.
        let best_src = dests[0].paths[0].source.remote_addr;
        assert_eq!(best_src, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
    }

    #[test]
    fn evpn_type2_no_mobility_uses_standard_best_path() {
        // Neither path has MAC Mobility; standard BGP best-path applies.
        let src1 = source(1, 65000, 65000, 1);
        let src2 = source(2, 65000, 65000, 2);
        let net = evpn_type2_nlri(0);
        let mut rt = Table::new(0);
        evpn_insert(&mut rt, &src1, &net, empty_attrs());
        evpn_insert(&mut rt, &src2, &net, empty_attrs());
        let dests: Vec<_> = rt
            .destinations(TableQuery::Global, Family::L2VPN_EVPN, vec![], false)
            .collect();
        assert_eq!(dests.len(), 1);
        let best_src = dests[0].paths[0].source.remote_addr;
        assert_eq!(best_src, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
    }

    // -------------------------------------------------------------------------
    // collect_adj_in_paths
    // -------------------------------------------------------------------------

    fn insert_for_family(rt: &mut Table, src: &Arc<Source>, family: Family, a: u8) {
        rt.insert(
            src.clone(),
            family,
            nlri(a, 0, 0, 0, 8),
            0,
            nh(),
            empty_attrs(),
            None,
            false,
            false,
            None,
            0u32,
        );
    }

    #[test]
    fn collect_adj_in_paths_no_family_filter_returns_all_families() {
        let peer_addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let s = source(1, 65001, 65000, 1);
        let mut rt = Table::new(0);
        insert_for_family(&mut rt, &s, Family::IPV4, 1);
        insert_for_family(&mut rt, &s, Family::RTC, 2);

        let paths = rt.collect_adj_in_paths(peer_addr, None, false);
        assert_eq!(paths.len(), 2);
    }

    #[test]
    fn collect_adj_in_paths_family_filter_returns_only_matching_family() {
        let peer_addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let s = source(1, 65001, 65000, 1);
        let mut rt = Table::new(0);
        insert_for_family(&mut rt, &s, Family::IPV4, 1);
        insert_for_family(&mut rt, &s, Family::RTC, 2);

        let paths = rt.collect_adj_in_paths(peer_addr, Some(Family::RTC), false);
        assert_eq!(paths.len(), 1);
        assert_eq!(paths[0].0, Family::RTC);
    }

    #[test]
    fn collect_adj_in_paths_stale_excluded_when_include_stale_false() {
        let peer_addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let s_fresh = source(1, 65001, 65000, 1);
        let s_stale = source(1, 65001, 65000, 1);
        s_stale.mark_stale();

        let mut rt = Table::new(0);
        insert_for_family(&mut rt, &s_fresh, Family::RTC, 1);
        insert_for_family(&mut rt, &s_stale, Family::RTC, 2);

        let paths = rt.collect_adj_in_paths(peer_addr, Some(Family::RTC), false);
        assert_eq!(paths.len(), 1);
        assert!(!paths[0].4.is_stale());
    }

    #[test]
    fn collect_adj_in_paths_stale_included_when_include_stale_true() {
        let peer_addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let s_fresh = source(1, 65001, 65000, 1);
        let s_stale = source(1, 65001, 65000, 1);
        s_stale.mark_stale();

        let mut rt = Table::new(0);
        insert_for_family(&mut rt, &s_fresh, Family::RTC, 1);
        insert_for_family(&mut rt, &s_stale, Family::RTC, 2);

        let paths = rt.collect_adj_in_paths(peer_addr, Some(Family::RTC), true);
        assert_eq!(paths.len(), 2);
        let stale_count = paths.iter().filter(|p| p.4.is_stale()).count();
        assert_eq!(stale_count, 1);
    }

    // =========================================================================
    // restale_llgr / drop_no_llgr / drop_llgr_stale tests
    // =========================================================================

    fn community_attr(community: u32) -> packet::Attribute {
        packet::Attribute::new_with_bin(
            packet::Attribute::COMMUNITY,
            community.to_be_bytes().to_vec(),
        )
        .unwrap()
    }

    fn attrs_with_no_llgr() -> Arc<packet::PathAttributes> {
        Arc::new(packet::PathAttributes::new(vec![community_attr(
            0xffff_0007,
        )]))
    }

    fn attrs_with_llgr_stale() -> Arc<packet::PathAttributes> {
        Arc::new(packet::PathAttributes::new(vec![community_attr(
            0xffff_0006,
        )]))
    }

    fn insert_with_attrs(
        rt: &mut Table,
        source: &Arc<Source>,
        net: &packet::Nlri,
        attrs: Arc<packet::PathAttributes>,
    ) {
        rt.insert(
            source.clone(),
            Family::IPV4,
            net.clone(),
            0,
            nh(),
            attrs,
            None,
            false,
            false,
            None,
            0u32,
        );
    }

    // --- restale_llgr ---

    #[test]
    fn restale_llgr_sets_source_flag() {
        let mut rt = Table::new(0);
        let net = nlri(10, 0, 0, 0, 24);
        let s = source(1, 65001, 65000, 1);
        insert_with_attrs(&mut rt, &s, &net, attrs_with_origin(0));

        assert!(!s.is_llgr_stale());
        rt.restale_llgr(s.remote_addr, Family::IPV4);
        assert!(s.is_llgr_stale());
    }

    #[test]
    fn restale_llgr_keeps_routes() {
        let mut rt = Table::new(0);
        let net = nlri(10, 0, 0, 0, 24);
        let s = source(1, 65001, 65000, 1);
        insert_with_attrs(&mut rt, &s, &net, attrs_with_origin(0));

        rt.restale_llgr(s.remote_addr, Family::IPV4);

        assert_eq!(flat_best(&rt, &Family::IPV4).len(), 1);
    }

    #[test]
    fn restale_llgr_emits_change_when_best_demoted() {
        let mut rt = Table::new(0);
        let net = nlri(10, 0, 0, 0, 24);
        // s1 has lower router-id so it wins the tiebreak before marking.
        let s1 = source(1, 65001, 65000, 1);
        let s2 = source(2, 65002, 65000, 2);
        // Equal local-pref: LLGR stale flag becomes the tiebreaker.
        insert_with_attrs(&mut rt, &s1, &net, attrs_with_local_pref(100));
        insert_with_attrs(&mut rt, &s2, &net, attrs_with_local_pref(100));

        let changes = rt.restale_llgr(s1.remote_addr, Family::IPV4);

        assert!(!changes.is_empty());
        assert!(changes[0].best_changed);
        let best = flat_best(&rt, &Family::IPV4);
        assert_eq!(best[0].1.source.remote_addr, s2.remote_addr);
    }

    #[test]
    fn llgr_stale_community_path_loses_despite_higher_local_pref() {
        let mut rt = Table::new(0);
        let net = nlri(10, 0, 0, 0, 24);
        let stale = source(1, 65001, 65000, 1);
        let fresh = source(2, 65002, 65000, 2);
        insert_with_attrs(
            &mut rt,
            &stale,
            &net,
            Arc::new(packet::PathAttributes::new(vec![
                packet::Attribute::new_with_value(packet::Attribute::LOCAL_PREF, 200).unwrap(),
                community_attr(0xffff_0006),
            ])),
        );
        insert_with_attrs(&mut rt, &fresh, &net, attrs_with_local_pref(100));

        let best = flat_best(&rt, &Family::IPV4);
        assert_eq!(best[0].1.source.remote_addr, fresh.remote_addr);
    }

    #[test]
    fn restale_llgr_demotes_path_despite_higher_local_pref() {
        let mut rt = Table::new(0);
        let net = nlri(10, 0, 0, 0, 24);
        let s1 = source(1, 65001, 65000, 1);
        let s2 = source(2, 65002, 65000, 2);
        insert_with_attrs(&mut rt, &s1, &net, attrs_with_local_pref(200));
        insert_with_attrs(&mut rt, &s2, &net, attrs_with_local_pref(100));
        assert_eq!(
            flat_best(&rt, &Family::IPV4)[0].1.source.remote_addr,
            s1.remote_addr
        );

        let changes = rt.restale_llgr(s1.remote_addr, Family::IPV4);

        assert!(changes[0].best_changed);
        let best = flat_best(&rt, &Family::IPV4);
        assert_eq!(best[0].1.source.remote_addr, s2.remote_addr);
    }

    #[test]
    fn restale_llgr_retained_marks_only_retained_sources() {
        // RFC 9494 §4.2 (SEC-C02): the LLGR stale period covers the Sources
        // retained for the peer: the GR stale one and the ending session's.
        // The same address's live Source is left as it is.
        let mut rt = Table::new(0);
        let stale = source(1, 65001, 65000, 1);
        let ending = source(1, 65001, 65000, 1);
        let live = source(1, 65001, 65000, 1);
        stale.mark_stale();
        insert_with_attrs(
            &mut rt,
            &stale,
            &nlri(10, 0, 0, 0, 24),
            attrs_with_origin(0),
        );
        insert_with_attrs(
            &mut rt,
            &ending,
            &nlri(10, 0, 1, 0, 24),
            attrs_with_origin(0),
        );
        insert_with_attrs(&mut rt, &live, &nlri(10, 0, 2, 0, 24), attrs_with_origin(0));

        let changes =
            rt.restale_llgr_retained(live.remote_addr, Family::IPV4, &[Arc::clone(&ending)]);

        assert!(stale.is_llgr_stale());
        assert!(ending.is_llgr_stale());
        assert!(!live.is_llgr_stale(), "live Source marked LLGR stale");
        assert_eq!(changes.len(), 2, "one change per retained destination");
    }

    #[test]
    fn drop_no_llgr_retained_keeps_live_source() {
        // RFC 9494 §4.2 (SEC-C02): the NO_LLGR routes of the retained
        // Sources go; a live session's NO_LLGR route stays.
        let mut rt = Table::new(0);
        let stale = source(1, 65001, 65000, 1);
        let live = source(1, 65001, 65000, 1);
        stale.mark_stale();
        insert_with_attrs(
            &mut rt,
            &stale,
            &nlri(10, 0, 0, 0, 24),
            attrs_with_no_llgr(),
        );
        insert_with_attrs(&mut rt, &live, &nlri(10, 0, 1, 0, 24), attrs_with_no_llgr());

        let (changes, _) = rt.drop_no_llgr_retained(live.remote_addr, Family::IPV4, &[], None);

        assert_eq!(changes.len(), 1);
        assert_eq!(stats_of(&rt, &live), (1, 1));
        let left: Vec<_> = flat_best(&rt, &Family::IPV4)
            .into_iter()
            .map(|(_, p, _)| Arc::ptr_eq(&p.source, &live))
            .collect();
        assert_eq!(left, vec![true]);
    }

    // --- drop_no_llgr ---

    #[test]
    fn drop_no_llgr_removes_no_llgr_routes() {
        let mut rt = Table::new(0);
        let net = nlri(10, 0, 0, 0, 24);
        let s = source(1, 65001, 65000, 1);
        insert_with_attrs(&mut rt, &s, &net, attrs_with_no_llgr());

        let (changes, nexthops) = rt.drop_no_llgr(s.remote_addr, Family::IPV4, None);

        assert!(flat_best(&rt, &Family::IPV4).is_empty());
        assert_eq!(changes.len(), 1);
        assert!(changes[0].current_paths.is_empty());
        assert_eq!(nexthops.len(), 1);
    }

    #[test]
    fn drop_no_llgr_keeps_normal_routes() {
        let mut rt = Table::new(0);
        let net = nlri(10, 0, 0, 0, 24);
        let s = source(1, 65001, 65000, 1);
        insert_with_attrs(&mut rt, &s, &net, attrs_with_origin(0));

        let (changes, nexthops) = rt.drop_no_llgr(s.remote_addr, Family::IPV4, None);

        assert_eq!(flat_best(&rt, &Family::IPV4).len(), 1);
        assert!(changes.is_empty());
        assert!(nexthops.is_empty());
    }

    #[test]
    fn drop_no_llgr_keeps_other_peer_no_llgr_route() {
        let mut rt = Table::new(0);
        let net = nlri(10, 0, 0, 0, 24);
        let s1 = source(1, 65001, 65000, 1);
        let s2 = source(2, 65002, 65000, 2);
        insert_with_attrs(&mut rt, &s1, &net, attrs_with_no_llgr());
        insert_with_attrs(&mut rt, &s2, &net, attrs_with_origin(0));

        rt.drop_no_llgr(s1.remote_addr, Family::IPV4, None);

        let best = flat_best(&rt, &Family::IPV4);
        assert_eq!(best.len(), 1);
        assert_eq!(best[0].1.source.remote_addr, s2.remote_addr);
    }

    #[test]
    fn drop_llgr_stale_removes_llgr_stale_routes() {
        let mut rt = Table::new(0);
        let net = nlri(10, 0, 0, 0, 24);
        let s = source(1, 65001, 65000, 1);
        insert_with_attrs(&mut rt, &s, &net, attrs_with_origin(0));
        s.mark_llgr_stale();

        let (changes, _) = rt.drop_llgr_stale(s.remote_addr, Family::IPV4, None);

        assert!(flat_best(&rt, &Family::IPV4).is_empty());
        assert_eq!(changes.len(), 1);
        assert!(changes[0].current_paths.is_empty());
    }

    #[test]
    fn drop_llgr_stale_keeps_routes_from_other_peer() {
        // drop_llgr_stale only removes routes from the target addr;
        // routes from other peers (even if they carry LLGR_STALE community)
        // are not touched.
        let mut rt = Table::new(0);
        let net = nlri(10, 0, 0, 0, 24);
        let s1 = source(1, 65001, 65000, 1);
        let s2 = source(2, 65002, 65000, 2);
        s1.mark_llgr_stale();
        insert_with_attrs(&mut rt, &s1, &net, attrs_with_origin(0));
        insert_with_attrs(&mut rt, &s2, &net, attrs_with_llgr_stale());

        rt.drop_llgr_stale(s1.remote_addr, Family::IPV4, None);

        // s2's route stays because drop_llgr_stale filters by source.remote_addr == addr.
        let best = flat_best(&rt, &Family::IPV4);
        assert_eq!(best.len(), 1);
        assert_eq!(best[0].1.source.remote_addr, s2.remote_addr);
    }

    #[test]
    fn drop_llgr_stale_no_routes_is_noop() {
        let mut rt = Table::new(0);
        let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let (changes, nexthops) = rt.drop_llgr_stale(addr, Family::IPV4, None);
        assert!(changes.is_empty());
        assert!(nexthops.is_empty());
    }

    // ---- IdAllocator dest_id lifecycle tests ----

    #[test]
    fn id_allocator_alloc_sequential() {
        let mut alloc = IdAllocator::new(0);
        assert_eq!(alloc.alloc(), Some(0));
        assert_eq!(alloc.alloc(), Some(1));
        assert_eq!(alloc.alloc(), Some(2));
    }

    #[test]
    fn id_allocator_dealloc_reuses_lowest_free_id() {
        let mut alloc = IdAllocator::new(0);
        let id0 = alloc.alloc().unwrap();
        let id1 = alloc.alloc().unwrap();
        let _id2 = alloc.alloc().unwrap();
        // Free id0; the next alloc must return the lowest free slot.
        alloc.dealloc(id0);
        assert_eq!(alloc.alloc(), Some(id0));
        // Free id1; next alloc returns id1 (lower than id2+1).
        alloc.dealloc(id1);
        assert_eq!(alloc.alloc(), Some(id1));
    }

    #[test]
    fn id_allocator_encodes_shard_idx_in_high_bits() {
        let shard: u32 = 5;
        let mut alloc = IdAllocator::new(shard);
        let id = alloc.alloc().unwrap();
        assert_eq!(id >> 24, shard, "shard_idx must occupy bits [31:24]");
        assert_eq!(id & 0x00FF_FFFF, 0, "first local_id must be 0");
        // dealloc accepts the full combined id.
        alloc.dealloc(id);
        assert_eq!(alloc.alloc(), Some(id), "freed id must be reused");
    }

    /// Deterministic xorshift64 PRNG, so the model tests need no new
    /// dependency and every run sees the same sequence.
    struct XorShift(u64);

    impl XorShift {
        fn next(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            self.0 = x;
            x
        }

        fn below(&mut self, n: u64) -> u64 {
            self.next() % n
        }
    }

    /// Runs `ops` random alloc/dealloc operations against a `BTreeSet`
    /// model and checks lowest-free semantics, the limit and the invariants
    /// after every operation.
    fn id_allocator_model_run(max_ids: u32, ops: usize, seed: u64) {
        use std::collections::BTreeSet;
        let shard = 7u32;
        let mut alloc = IdAllocator::with_max_ids(shard, max_ids);
        // Model: the free local IDs (lowest first) and the live ones.
        let mut free: BTreeSet<u32> = (0..max_ids).collect();
        let mut live: Vec<u32> = Vec::new();
        let mut rng = XorShift(seed);
        for _ in 0..ops {
            // Bias towards alloc so the allocator spends time near the limit
            // as well as near empty.
            let do_alloc = live.is_empty() || rng.below(100) < 55;
            if do_alloc {
                let got = alloc.alloc();
                match free.pop_first() {
                    Some(local) => {
                        assert_eq!(got, Some((shard << 24) | local));
                        live.push(local);
                    }
                    None => assert_eq!(got, None, "alloc past the limit"),
                }
            } else {
                let idx = rng.below(live.len() as u64) as usize;
                let local = live.swap_remove(idx);
                free.insert(local);
                alloc.dealloc((shard << 24) | local);
            }
            alloc.check_invariants();
        }
    }

    #[test]
    fn id_allocator_model_random() {
        // Crosses summary words and uses a limit that is not a multiple of
        // 64.
        id_allocator_model_run(3 * 4096 + 17, 200_000, 0x9E37_79B9_7F4A_7C15);
        // Exactly one word of `bits`.
        id_allocator_model_run(64, 200_000, 0xD1B5_4A32_D192_ED03);
    }

    #[test]
    fn id_allocator_exact_limit_small() {
        let mut alloc = IdAllocator::with_max_ids(0, 3);
        assert_eq!(alloc.alloc(), Some(0));
        assert_eq!(alloc.alloc(), Some(1));
        assert_eq!(alloc.alloc(), Some(2));
        assert_eq!(alloc.alloc(), None);
        assert_eq!(alloc.alloc(), None, "refusal must not change state");
        alloc.dealloc(1);
        assert_eq!(alloc.alloc(), Some(1));
        assert_eq!(alloc.alloc(), None);
        alloc.check_invariants();
    }

    #[test]
    fn id_allocator_real_limit_is_2_pow_24() {
        let shard = 254u32;
        let mut alloc = IdAllocator::new(shard);
        let mut last = 0;
        for i in 0..MAX_DESTINATIONS_PER_SHARD {
            let id = alloc.alloc().unwrap();
            if id >> 24 != shard || id & 0x00FF_FFFF != i {
                panic!("alloc {i} returned {id:#x}");
            }
            last = id;
        }
        assert_eq!(MAX_DESTINATIONS_PER_SHARD, 1 << 24);
        assert_eq!(last, (254 << 24) | 0x00FF_FFFF);
        // The next local ID would spill into the shard bits.
        assert_eq!(alloc.alloc(), None);
        alloc.check_invariants();
        let mid = (shard << 24) | 0x0080_0001;
        alloc.dealloc(mid);
        assert_eq!(alloc.alloc(), Some(mid));
        assert_eq!(alloc.alloc(), None);
    }

    #[test]
    fn id_allocator_shrink_on_dealloc() {
        let n = 64 * 70;
        let mut alloc = IdAllocator::new(0);
        for _ in 0..n {
            alloc.alloc().unwrap();
        }
        assert_eq!(alloc.bits.len(), 70);
        assert_eq!(alloc.full.len(), 2);
        for id in (0..n).rev() {
            alloc.dealloc(id);
            alloc.check_invariants();
        }
        assert!(alloc.bits.is_empty());
        assert!(alloc.full.is_empty());
        assert_eq!(alloc.full_hint, 0);
        assert_eq!(alloc.alloc(), Some(0));

        // Shrinking stops at the highest word that still has a live ID.
        let mut alloc = IdAllocator::new(0);
        for _ in 0..n {
            alloc.alloc().unwrap();
        }
        let keep = 64 * 10 + 5;
        for id in (0..n).rev().filter(|id| *id != keep) {
            alloc.dealloc(id);
        }
        alloc.check_invariants();
        assert_eq!(alloc.bits.len(), 11);
        assert_eq!(alloc.full.len(), 1);
        assert_eq!(alloc.alloc(), Some(0));
    }

    #[test]
    fn id_allocator_churn_reuses_freed_id() {
        // Protects the hint logic: after filling, each freed ID is the one
        // handed out next.
        let n = 1u32 << 20;
        let mut alloc = IdAllocator::new(0);
        for _ in 0..n {
            alloc.alloc().unwrap();
        }
        let mut rng = XorShift(0x2545_F491_4F6C_DD1D);
        for _ in 0..100_000 {
            let id = rng.below(u64::from(n)) as u32;
            alloc.dealloc(id);
            assert_eq!(alloc.alloc(), Some(id));
        }
        alloc.check_invariants();
    }

    // ---- TableFull and prefix-limit cleanup ----

    /// IPv4 /32 in 192.0.2.0/24 (RFC 5737), or in 198.51.100.0/24 for
    /// `i >= 256`.
    fn doc_net(i: u16) -> packet::Nlri {
        let [hi, lo] = i.to_be_bytes();
        match hi {
            0 => nlri(192, 0, 2, lo, 32),
            _ => nlri(198, 51, 100, lo, 32),
        }
    }

    fn insert_with(
        rt: &mut Table,
        src: &Arc<Source>,
        net: &packet::Nlri,
        remote_id: u32,
        prefix_limit: Option<(u32, &Arc<AtomicU64>)>,
    ) -> InsertResult {
        rt.insert(
            src.clone(),
            Family::IPV4,
            net.clone(),
            remote_id,
            nh(),
            empty_attrs(),
            None,
            false,
            false,
            prefix_limit,
            0u32,
        )
    }

    fn dest_ids(rt: &Table) -> Vec<(packet::Nlri, u32)> {
        rt.ribs
            .get(&Family::IPV4)
            .map(|r| {
                r.destinations
                    .iter()
                    .map(|(n, d)| (n.clone(), d.id))
                    .collect()
            })
            .unwrap_or_default()
    }

    fn dest_id_of(rt: &Table, net: &packet::Nlri) -> Option<u32> {
        dest_ids(rt)
            .into_iter()
            .find(|(n, _)| n == net)
            .map(|x| x.1)
    }

    fn stats_of(rt: &Table, src: &Arc<Source>) -> (u64, u64) {
        rt.peer_stats(&src.remote_addr)
            .and_then(|mut it| it.find(|(f, _)| *f == Family::IPV4))
            .map(|(_, s)| (s.received, s.accepted))
            .unwrap_or((0, 0))
    }

    #[test]
    fn insert_table_full_refuses_new_destination() {
        let s1 = source(1, 65001, 65000, 1);
        let (a, b, c) = (doc_net(1), doc_net(2), doc_net(3));
        let mut rt = Table::with_destination_limit(0, 2);
        assert!(matches!(
            insert_with(&mut rt, &s1, &a, 0, None),
            InsertResult::Changed(_)
        ));
        assert!(matches!(
            insert_with(&mut rt, &s1, &b, 0, None),
            InsertResult::Changed(_)
        ));
        let stats_before = stats_of(&rt, &s1);
        assert!(matches!(
            insert_with(&mut rt, &s1, &c, 0, None),
            InsertResult::TableFull(_)
        ));
        assert_eq!(
            dest_id_of(&rt, &c),
            None,
            "refused route must not be stored"
        );
        assert_eq!(dest_ids(&rt).len(), 2);
        assert_eq!(stats_of(&rt, &s1), stats_before);
        let listed: Vec<_> = rt
            .destinations(TableQuery::Global, Family::IPV4, Vec::new(), false)
            .map(|d| d.net)
            .collect();
        assert!(!listed.contains(&c));
    }

    #[test]
    fn insert_table_full_accepts_existing_destination() {
        let s1 = source(1, 65001, 65000, 1);
        let s2 = source(2, 65002, 65000, 2);
        let (a, b) = (doc_net(1), doc_net(2));
        let mut rt = Table::with_destination_limit(0, 1);
        insert_with(&mut rt, &s1, &a, 0, None);
        assert!(matches!(
            insert_with(&mut rt, &s1, &b, 0, None),
            InsertResult::TableFull(_)
        ));
        // Second peer, same destination.
        assert!(!matches!(
            insert_with(&mut rt, &s2, &a, 0, None),
            InsertResult::TableFull(_)
        ));
        // Replacement from the first peer.
        assert!(!matches!(
            insert_with(&mut rt, &s1, &a, 0, None),
            InsertResult::TableFull(_)
        ));
        // RFC 7911: an extra Add-Path path for the same destination.
        assert!(!matches!(
            insert_with(&mut rt, &s1, &a, 7, None),
            InsertResult::TableFull(_)
        ));
        let paths = rt
            .destinations(TableQuery::Global, Family::IPV4, Vec::new(), false)
            .find(|d| d.net == a)
            .map(|d| d.paths.len());
        assert_eq!(paths, Some(3));
        assert_eq!(dest_ids(&rt).len(), 1);
    }

    #[test]
    fn insert_table_full_then_freed_accepts() {
        let s1 = source(1, 65001, 65000, 1);
        let (a, b, c) = (doc_net(1), doc_net(2), doc_net(3));
        let mut rt = Table::with_destination_limit(0, 2);
        insert_with(&mut rt, &s1, &a, 0, None);
        insert_with(&mut rt, &s1, &b, 0, None);
        let id_a = dest_id_of(&rt, &a).unwrap();
        assert!(matches!(
            insert_with(&mut rt, &s1, &c, 0, None),
            InsertResult::TableFull(_)
        ));
        rt.remove(s1.clone(), Family::IPV4, a.clone(), 0, None);
        assert!(matches!(
            insert_with(&mut rt, &s1, &c, 0, None),
            InsertResult::Changed(_)
        ));
        assert_eq!(dest_id_of(&rt, &c), Some(id_a), "lowest free ID reused");
    }

    #[test]
    fn insert_no_duplicate_dest_ids() {
        // Acceptance test: no two live destinations in one Rib share a
        // dest_id, including at the limit.
        let peers = [
            source(1, 65001, 65000, 1),
            source(2, 65002, 65000, 2),
            source(3, 65003, 65000, 3),
        ];
        let max = 37u32;
        let mut rt = Table::with_destination_limit(3, max);
        let mut rng = XorShift(0xA076_1D64_78BD_642F);
        let mut saw_full = false;
        for _ in 0..20_000 {
            let p = &peers[rng.below(peers.len() as u64) as usize];
            let net = doc_net(rng.below(300) as u16);
            // RFC 7911: two Add-Path IDs per peer, so a destination can hold
            // several paths from one peer.
            let path_id = rng.below(2) as u32;
            match rng.below(100) {
                0..=64 => {
                    let r = insert_with(&mut rt, p, &net, path_id, None);
                    saw_full |= matches!(r, InsertResult::TableFull(_));
                }
                65..=97 => {
                    rt.remove(p.clone(), Family::IPV4, net, path_id, None);
                }
                _ => {
                    rt.drop(p.remote_addr, Family::IPV4);
                }
            }
            let ids = dest_ids(&rt);
            assert!(ids.len() <= max as usize);
            let mut seen = std::collections::HashSet::new();
            for (net, id) in &ids {
                assert_eq!(id >> 24, 3, "shard bits of {net}");
                assert!(id & 0x00FF_FFFF < max, "local id of {net}");
                assert!(seen.insert(*id), "dest_id {id:#x} shared");
            }
            // The Rib exists once the first insert has run.
            if let Some(rib) = rt.ribs.get(&Family::IPV4) {
                assert!(rib.destinations.values().all(|d| !d.entry.is_empty()));
                rib.id_allocator.check_invariants();
                // The allocator holds exactly the IDs of live destinations:
                // no leaked ID (removed destination not freed) and no live
                // destination whose ID was freed (would be handed out again).
                let live: std::collections::BTreeSet<u32> = ids.iter().map(|(_, id)| *id).collect();
                assert_eq!(allocated_ids(&rib.id_allocator), live);
            }
        }
        assert!(saw_full, "the test must reach the limit");
    }

    #[test]
    fn prefix_limit_refusal_leaves_no_destination() {
        let s1 = source(1, 65001, 65000, 1);
        let s2 = source(2, 65002, 65000, 2);
        let (a, b, c) = (doc_net(1), doc_net(2), doc_net(3));
        let counter = Arc::new(AtomicU64::new(0));
        let mut rt = Table::new(0);
        assert!(matches!(
            insert_with(&mut rt, &s1, &a, 0, Some((1, &counter))),
            InsertResult::Changed(_)
        ));
        let id_a = dest_id_of(&rt, &a).unwrap();
        assert!(matches!(
            insert_with(&mut rt, &s1, &b, 0, Some((1, &counter))),
            InsertResult::PrefixLimitExceeded
        ));
        assert_eq!(dest_id_of(&rt, &b), None, "no empty destination left");
        assert_eq!(dest_ids(&rt).len(), 1);
        assert_eq!(counter.load(Ordering::Relaxed), 1);
        // No ID was consumed by the refusal.
        insert_with(&mut rt, &s2, &c, 0, None);
        assert_eq!(dest_id_of(&rt, &c), Some(id_a + 1));
    }

    #[test]
    fn prefix_limit_takes_precedence_over_table_full() {
        let s1 = source(1, 65001, 65000, 1);
        let s2 = source(2, 65002, 65000, 2);
        let (a, b) = (doc_net(1), doc_net(2));
        let c1 = Arc::new(AtomicU64::new(0));
        let c2 = Arc::new(AtomicU64::new(0));
        let mut rt = Table::with_destination_limit(0, 1);
        insert_with(&mut rt, &s1, &a, 0, Some((1, &c1)));
        assert!(matches!(
            insert_with(&mut rt, &s1, &b, 0, Some((1, &c1))),
            InsertResult::PrefixLimitExceeded
        ));
        assert!(matches!(
            insert_with(&mut rt, &s2, &b, 0, Some((10, &c2))),
            InsertResult::TableFull(_)
        ));
        assert_eq!(c1.load(Ordering::Relaxed), 1);
        assert_eq!(c2.load(Ordering::Relaxed), 0, "TableFull must not count");
        assert_eq!(stats_of(&rt, &s2), (0, 0));
    }

    #[test]
    fn table_shard_idx_getter() {
        assert_eq!(Table::new(9).shard_idx(), 9);
        assert_eq!(Table::with_destination_limit(4, 2).shard_idx(), 4);
    }

    #[test]
    fn table_max_destinations_getter() {
        assert_eq!(Table::new(0).max_destinations(), MAX_DESTINATIONS_PER_SHARD);
        assert_eq!(Table::with_destination_limit(0, 7).max_destinations(), 7);
    }

    /// No destination in `rt` is empty (an empty one would hold a dest_id
    /// for a prefix nobody announced).
    fn assert_no_empty_destination(rt: &Table) {
        assert!(!has_empty_destination(rt), "empty destination left");
    }

    fn has_empty_destination(rt: &Table) -> bool {
        rt.ribs
            .values()
            .any(|rib| rib.destinations.values().any(|d| d.entry.is_empty()))
    }

    #[test]
    fn prefix_limit_shared_counter_across_tables() {
        // RFC 4486 §4 / RFC-003: the per-peer counter is shared by every
        // shard. Two tables stand in for two shards. Sequential part: the
        // counter moves between calls, as when another shard accepts a
        // prefix first.
        let s1 = source(1, 65001, 65000, 1);
        let counter = Arc::new(AtomicU64::new(0));
        let max = 3u32;
        let mut a = Table::new(0);
        let mut b = Table::new(1);
        insert_with(&mut a, &s1, &doc_net(1), 0, Some((max, &counter)));
        insert_with(&mut b, &s1, &doc_net(2), 0, Some((max, &counter)));
        assert_eq!(counter.load(Ordering::Relaxed), 2);
        // Shard A takes the last slot; shard B is then at the limit.
        assert!(matches!(
            insert_with(&mut a, &s1, &doc_net(3), 0, Some((max, &counter))),
            InsertResult::Changed(_)
        ));
        assert!(matches!(
            insert_with(&mut b, &s1, &doc_net(4), 0, Some((max, &counter))),
            InsertResult::PrefixLimitExceeded
        ));
        assert_eq!(dest_id_of(&b, &doc_net(4)), None);
        // Another shard overshot (up to shards - 1 past max): still refused,
        // still nothing left behind.
        counter.fetch_add(1, Ordering::Relaxed);
        assert!(matches!(
            insert_with(&mut b, &s1, &doc_net(5), 0, Some((max, &counter))),
            InsertResult::PrefixLimitExceeded
        ));
        assert_no_empty_destination(&a);
        assert_no_empty_destination(&b);
        assert_eq!(dest_ids(&a).len(), 2);
        assert_eq!(dest_ids(&b).len(), 1);
        assert_eq!(counter.load(Ordering::Relaxed), u64::from(max) + 1);

        // Concurrent part. It races two shards for real; the deterministic
        // single-call check is `prefix_limit_counter_moves_inside_insert`,
        // which uses a test seam. Each round both threads insert a new
        // prefix for the same peer with one slot left. When both pass the
        // first check before either increments (the window the `created`
        // flag covers), both are accepted and the counter ends at max + 1; the old double check
        // could refuse one of them after creating its destination.
        // Every round must leave no empty destination and a counter equal
        // to the number of routes accepted. Workers record failures instead
        // of panicking, so one failing thread cannot leave the other stuck
        // on the barrier.
        const ROUNDS: usize = 20_000;
        let counter = Arc::new(AtomicU64::new(0));
        let barrier = std::sync::Barrier::new(2);
        let (accepted, observed) = std::thread::scope(|scope| {
            let worker = |t: u32| {
                let (counter, barrier, s1) = (&counter, &barrier, &s1);
                scope.spawn(move || {
                    let mut rt = Table::new(t);
                    let net = doc_net(10 + t as u16);
                    let mut accepted = Vec::with_capacity(ROUNDS);
                    let mut observed = Vec::with_capacity(ROUNDS);
                    for _ in 0..ROUNDS {
                        if t == 0 {
                            counter.store(0, Ordering::Relaxed);
                        }
                        barrier.wait();
                        let res = insert_with(&mut rt, s1, &net, 0, Some((1, counter)));
                        let ok = matches!(res, InsertResult::Changed(_));
                        let consistent = (ok || matches!(res, InsertResult::PrefixLimitExceeded))
                            && dest_id_of(&rt, &net).is_some() == ok
                            && !has_empty_destination(&rt);
                        accepted.push((ok, consistent));
                        barrier.wait();
                        if t == 0 {
                            observed.push(counter.load(Ordering::Relaxed));
                        }
                        // Start the next round with an empty table.
                        rt = Table::new(t);
                    }
                    (accepted, observed)
                })
            };
            let (h0, h1) = (worker(0), worker(1));
            let (acc0, observed) = h0.join().unwrap();
            let (acc1, _) = h1.join().unwrap();
            for (round, (x, y)) in acc0.iter().zip(&acc1).enumerate() {
                assert!(x.1 && y.1, "round {round}: refusal left state behind");
            }
            let accepted: Vec<u64> = acc0
                .iter()
                .zip(&acc1)
                .map(|(x, y)| u64::from(x.0) + u64::from(y.0))
                .collect();
            (accepted, observed)
        });
        assert_eq!(observed, accepted, "counter == routes accepted, per round");
        assert!(accepted.iter().all(|n| (1..=2).contains(n)));
        let raced = accepted.iter().filter(|n| **n == 2).count();
        eprintln!("{raced} of {ROUNDS} rounds accepted both (counter max + 1)");
    }

    #[test]
    fn prefix_limit_counter_moves_inside_insert() {
        // RFC 4486 §4 / RFC-003, deterministic: another shard pushes the
        // shared per-peer counter to max right after this insert's
        // vacant-entry check read it, before step 3. The route is accepted
        // (the counter ends at max + 1, the documented overshoot) and no
        // empty destination is left. With the old double check, step 3
        // re-read the counter and refused the route after the destination
        // was made.
        let s1 = source(1, 65001, 65000, 1);
        let max = 3u32;
        let counter = Arc::new(AtomicU64::new(u64::from(max) - 1));
        let fired = Arc::new(AtomicBool::new(false));
        let mut rt = Table::new(0);
        {
            let (counter, fired) = (counter.clone(), fired.clone());
            test_hooks::set_after_next_load(move || {
                counter.store(u64::from(max), Ordering::Relaxed);
                fired.store(true, Ordering::Relaxed);
            });
        }
        let res = insert_with(&mut rt, &s1, &doc_net(1), 0, Some((max, &counter)));
        assert!(fired.load(Ordering::Relaxed), "hook did not run");
        assert!(
            matches!(res, InsertResult::Changed(_)),
            "new destination refused after the vacant-entry check passed"
        );
        assert!(dest_id_of(&rt, &doc_net(1)).is_some());
        assert_no_empty_destination(&rt);
        assert_eq!(counter.load(Ordering::Relaxed), u64::from(max) + 1);
        assert_eq!(stats_of(&rt, &s1), (1, 1));

        // An existing destination (another peer's prefix) is still checked
        // at step 3: a peer at its limit is refused, and the destination
        // keeps the other peer's path.
        let s2 = source(2, 65002, 65000, 2);
        let c2 = Arc::new(AtomicU64::new(u64::from(max)));
        let res = insert_with(&mut rt, &s2, &doc_net(1), 0, Some((max, &c2)));
        assert!(matches!(res, InsertResult::PrefixLimitExceeded));
        assert_eq!(c2.load(Ordering::Relaxed), u64::from(max));
        assert_no_empty_destination(&rt);
        assert_eq!(dest_ids(&rt).len(), 1);
    }

    // ---- prefix counter and route_stats across a Graceful Restart ----

    fn insert_gr_path(
        rt: &mut Table,
        src: &Arc<Source>,
        net: &packet::Nlri,
        remote_id: u32,
        attrs: Arc<packet::PathAttributes>,
        filtered: bool,
        prefix_limit: Option<(u32, &Arc<AtomicU64>)>,
    ) -> InsertResult {
        rt.insert(
            src.clone(),
            Family::IPV4,
            net.clone(),
            remote_id,
            nh(),
            attrs,
            None,
            filtered,
            false,
            prefix_limit,
            0u32,
        )
    }

    /// (received, accepted) for `addr` counted from the RIB itself:
    /// distinct prefixes holding a path from `addr`, and unfiltered paths.
    fn rib_count(rt: &Table, addr: IpAddr) -> (u64, u64) {
        let Some(rib) = rt.ribs.get(&Family::IPV4) else {
            return (0, 0);
        };
        let mut received = 0;
        let mut accepted = 0;
        for dst in rib.destinations.values() {
            let mut any = false;
            for e in dst
                .entry
                .iter()
                .filter(|e| e.path.source.remote_addr == addr)
            {
                any = true;
                if !e.is_filtered() {
                    accepted += 1;
                }
            }
            received += u64::from(any);
        }
        (received, accepted)
    }

    /// Session 1 of the peer announces doc_net(1) (unfiltered), doc_net(2)
    /// (import-filtered), doc_net(3) path 0 and doc_net(3) path 7 (RFC 7911
    /// Add-Path), all with `attrs`. Returns the session 1 source.
    fn gr_session1(rt: &mut Table, attrs: &Arc<packet::PathAttributes>) -> Arc<Source> {
        let s1 = source(1, 65001, 65000, 1);
        insert_gr_path(rt, &s1, &doc_net(1), 0, attrs.clone(), false, None);
        insert_gr_path(rt, &s1, &doc_net(2), 0, attrs.clone(), true, None);
        insert_gr_path(rt, &s1, &doc_net(3), 0, attrs.clone(), false, None);
        insert_gr_path(rt, &s1, &doc_net(3), 7, attrs.clone(), false, None);
        assert_eq!(stats_of(rt, &s1), (3, 3));
        s1
    }

    #[test]
    fn gr_remove_after_stale_replacement_does_not_wrap_counter() {
        // RFC 4486 §4 / RFC 4724 §4.2: the new session's counter starts
        // below the number of the peer's prefixes in the RIB (here 0, not
        // seeded). A re-sent prefix replaces its stale path (not new, no
        // increment); its withdraw must not wrap the counter to u64::MAX.
        let mut rt = Table::new(0);
        let s1 = source(1, 65001, 65000, 1);
        let c1 = Arc::new(AtomicU64::new(0));
        insert_with(&mut rt, &s1, &doc_net(1), 0, Some((2, &c1)));
        rt.restale(s1.remote_addr, Family::IPV4);

        let s2 = source(1, 65001, 65000, 1);
        let c2 = Arc::new(AtomicU64::new(0));
        assert!(matches!(
            insert_with(&mut rt, &s2, &doc_net(1), 0, Some((2, &c2))),
            InsertResult::Changed(_) | InsertResult::NoChange
        ));
        assert_eq!(c2.load(Ordering::Relaxed), 0, "replacement is not new");
        rt.remove(s2.clone(), Family::IPV4, doc_net(1), 0, Some(&c2));
        assert_eq!(c2.load(Ordering::Relaxed), 0, "counter wrapped below 0");
        assert!(matches!(
            insert_with(&mut rt, &s2, &doc_net(2), 0, Some((2, &c2))),
            InsertResult::Changed(_)
        ));
        assert_eq!(c2.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn gr_drop_stale_decrements_counter_per_prefix_and_saturates() {
        // RFC 4724 §4.2: stale paths removed at End-of-RIB free room under
        // the RFC 4486 §4 limit: one decrement per prefix the peer no
        // longer has. A prefix that keeps a fresh path is not decremented.
        let mut rt = Table::new(0);
        let s1 = gr_session1(&mut rt, &empty_attrs());
        rt.restale(s1.remote_addr, Family::IPV4);
        // Seeded as the daemon does: the peer's prefixes in the RIB.
        let counter = Arc::new(AtomicU64::new(3));
        let s2 = source(1, 65001, 65000, 1);
        // Fresh doc_net(3) path 0 replaces the stale one; path 7 stays stale.
        insert_gr_path(
            &mut rt,
            &s2,
            &doc_net(3),
            0,
            empty_attrs(),
            false,
            Some((3, &counter)),
        );
        assert_eq!(counter.load(Ordering::Relaxed), 3);

        rt.drop_stale(s1.remote_addr, Family::IPV4, Some(&counter));
        // doc_net(1) and doc_net(2) are gone; doc_net(3) keeps path 0.
        assert_eq!(counter.load(Ordering::Relaxed), 1);
        assert_eq!(rib_count(&rt, s1.remote_addr), (1, 1));

        // Saturating: a counter already at 0 (another shard's view, or a
        // counter that was never seeded) does not wrap.
        rt.restale(s2.remote_addr, Family::IPV4);
        let zero = Arc::new(AtomicU64::new(0));
        rt.drop_stale(s2.remote_addr, Family::IPV4, Some(&zero));
        assert_eq!(zero.load(Ordering::Relaxed), 0, "counter wrapped below 0");
        assert_eq!(rib_count(&rt, s2.remote_addr), (0, 0));
    }

    #[test]
    fn gr_drop_llgr_stale_and_no_llgr_saturate_counter() {
        // RFC 9494 §4.2: the LLGR removals decrement saturating, too.
        let mut rt = Table::new(0);
        let s1 = source(1, 65001, 65000, 1);
        insert_gr_path(&mut rt, &s1, &doc_net(1), 0, empty_attrs(), false, None);
        insert_gr_path(
            &mut rt,
            &s1,
            &doc_net(2),
            0,
            attrs_with_no_llgr(),
            false,
            None,
        );
        let zero = Arc::new(AtomicU64::new(0));
        rt.drop_no_llgr(s1.remote_addr, Family::IPV4, Some(&zero));
        assert_eq!(zero.load(Ordering::Relaxed), 0, "drop_no_llgr wrapped");
        s1.mark_llgr_stale();
        rt.drop_llgr_stale(s1.remote_addr, Family::IPV4, Some(&zero));
        assert_eq!(zero.load(Ordering::Relaxed), 0, "drop_llgr_stale wrapped");
        assert_eq!(rib_count(&rt, s1.remote_addr), (0, 0));

        let one = Arc::new(AtomicU64::new(1));
        insert_gr_path(&mut rt, &s1, &doc_net(3), 0, empty_attrs(), false, None);
        rt.drop_llgr_stale(s1.remote_addr, Family::IPV4, Some(&one));
        assert_eq!(one.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn gr_remove_saturates_counter() {
        let mut rt = Table::new(0);
        let s1 = source(1, 65001, 65000, 1);
        insert_with(&mut rt, &s1, &doc_net(1), 0, None);
        let zero = Arc::new(AtomicU64::new(0));
        rt.remove(s1.clone(), Family::IPV4, doc_net(1), 0, Some(&zero));
        assert_eq!(zero.load(Ordering::Relaxed), 0, "counter wrapped below 0");
    }

    #[test]
    fn gr_drop_stale_keeps_route_stats_exact() {
        // RFC 4724 §4.2: after the stale paths are removed, received and
        // accepted match the RIB. The filtered path counts in received
        // only; the surviving fresh path keeps doc_net(3) received.
        let mut rt = Table::new(0);
        let s1 = gr_session1(&mut rt, &empty_attrs());
        rt.restale(s1.remote_addr, Family::IPV4);
        let s2 = source(1, 65001, 65000, 1);
        insert_gr_path(&mut rt, &s2, &doc_net(3), 0, empty_attrs(), false, None);
        assert_eq!(stats_of(&rt, &s2), (3, 3));

        rt.drop_stale(s1.remote_addr, Family::IPV4, None);
        assert_eq!(rib_count(&rt, s1.remote_addr), (1, 1));
        assert_eq!(stats_of(&rt, &s2), (1, 1));
        // The last withdraw leaves both at 0 (an inexact count would
        // underflow here).
        rt.remove(s2.clone(), Family::IPV4, doc_net(3), 0, None);
        assert_eq!(stats_of(&rt, &s2), (0, 0));
    }

    #[test]
    fn gr_drop_llgr_stale_keeps_route_stats_exact() {
        // RFC 9494 §4.2: the same after the LLGR stale period.
        let mut rt = Table::new(0);
        let s1 = gr_session1(&mut rt, &empty_attrs());
        s1.mark_llgr_stale();
        let s2 = source(1, 65001, 65000, 1);
        insert_gr_path(&mut rt, &s2, &doc_net(3), 0, empty_attrs(), false, None);

        rt.drop_llgr_stale(s1.remote_addr, Family::IPV4, None);
        assert_eq!(rib_count(&rt, s1.remote_addr), (1, 1));
        assert_eq!(stats_of(&rt, &s2), (1, 1));
        rt.remove(s2.clone(), Family::IPV4, doc_net(3), 0, None);
        assert_eq!(stats_of(&rt, &s2), (0, 0));
    }

    #[test]
    fn gr_drop_no_llgr_keeps_route_stats_exact() {
        // RFC 9494 §4.2: NO_LLGR paths are deleted when the LLGR stale
        // period begins. doc_net(3) path 0 has no NO_LLGR community and
        // stays.
        let mut rt = Table::new(0);
        let s1 = gr_session1(&mut rt, &attrs_with_no_llgr());
        insert_gr_path(&mut rt, &s1, &doc_net(3), 0, empty_attrs(), false, None);
        assert_eq!(stats_of(&rt, &s1), (3, 3));

        rt.drop_no_llgr(s1.remote_addr, Family::IPV4, None);
        assert_eq!(rib_count(&rt, s1.remote_addr), (1, 1));
        assert_eq!(stats_of(&rt, &s1), (1, 1));
        rt.remove(s1.clone(), Family::IPV4, doc_net(3), 0, None);
        assert_eq!(stats_of(&rt, &s1), (0, 0));
    }

    #[test]
    fn emptied_peer_leaves_no_route_stats_entry() {
        // PERF-C06 (L5): a removal outside `Table::drop` (the GR / LLGR
        // stale removals, `drop_source`) that takes the peer's last path of
        // the family frees its `route_stats` entry, as `Table::drop` does:
        // a dynamic neighbor's address is chosen by the remote side, so
        // zeroed entries must not pile up. A partial removal keeps it, and
        // the next insert creates it again.
        type Removal = fn(&mut Table, &Arc<Source>);
        let removals: [(&str, Removal); 3] = [
            ("drop_llgr_stale", |rt, s| {
                s.mark_llgr_stale();
                rt.drop_llgr_stale(s.remote_addr, Family::IPV4, None);
            }),
            ("drop_stale", |rt, s| {
                rt.restale(s.remote_addr, Family::IPV4);
                rt.drop_stale(s.remote_addr, Family::IPV4, None);
            }),
            ("drop_source", |rt, s| {
                rt.drop_source(Family::IPV4, s, None);
            }),
        ];
        for (name, remove_all) in removals {
            let mut rt = Table::new(0);
            let s1 = gr_session1(&mut rt, &empty_attrs());
            remove_all(&mut rt, &s1);
            assert_eq!(rib_count(&rt, s1.remote_addr), (0, 0), "{name}");
            assert!(
                !rt.route_stats.contains_key(&s1.remote_addr),
                "{name}: a zeroed route_stats entry left for the emptied peer"
            );
            insert_gr_path(&mut rt, &s1, &doc_net(1), 0, empty_attrs(), false, None);
            assert_eq!(stats_of(&rt, &s1), (1, 1), "{name}: entry not recreated");
        }

        // Partial: a fresh path of the new session stays, and so does the
        // entry, exact.
        let mut rt = Table::new(0);
        let s1 = gr_session1(&mut rt, &empty_attrs());
        rt.restale(s1.remote_addr, Family::IPV4);
        let s2 = source(1, 65001, 65000, 1);
        insert_gr_path(&mut rt, &s2, &doc_net(4), 0, empty_attrs(), false, None);
        rt.drop_stale(s1.remote_addr, Family::IPV4, None);
        assert_eq!(stats_of(&rt, &s2), (1, 1));
        assert!(rt.route_stats.contains_key(&s2.remote_addr));
    }

    #[test]
    fn gr_drop_stale_addpath_fresh_path_other_id_keeps_prefix_counted() {
        // RFC 7911 + RFC 4724 §4.2: the stale paths of a prefix (path IDs 0
        // and 7) and a fresh path from the new session with a different
        // path ID (9). The fresh path is not a new prefix (no increment),
        // and dropping the stale paths leaves the prefix held (no
        // decrement): counter, received and accepted stay at 1 until the
        // fresh path is withdrawn.
        for llgr in [false, true] {
            let mut rt = Table::new(0);
            let s1 = source(1, 65001, 65000, 1);
            insert_gr_path(&mut rt, &s1, &doc_net(3), 0, empty_attrs(), false, None);
            insert_gr_path(&mut rt, &s1, &doc_net(3), 7, empty_attrs(), false, None);
            assert_eq!(stats_of(&rt, &s1), (1, 2));
            if llgr {
                s1.mark_llgr_stale();
            } else {
                rt.restale(s1.remote_addr, Family::IPV4);
            }
            // Seeded as the daemon does: one prefix in the RIB.
            let counter = Arc::new(AtomicU64::new(1));
            let s2 = source(1, 65001, 65000, 1);
            assert!(matches!(
                insert_gr_path(
                    &mut rt,
                    &s2,
                    &doc_net(3),
                    9,
                    empty_attrs(),
                    false,
                    Some((1, &counter)),
                ),
                InsertResult::Changed(_) | InsertResult::NoChange
            ));
            assert_eq!(counter.load(Ordering::Relaxed), 1, "llgr={llgr}");
            assert_eq!(stats_of(&rt, &s2), (1, 3), "llgr={llgr}");

            if llgr {
                rt.drop_llgr_stale(s1.remote_addr, Family::IPV4, Some(&counter));
            } else {
                rt.drop_stale(s1.remote_addr, Family::IPV4, Some(&counter));
            }
            assert_eq!(counter.load(Ordering::Relaxed), 1, "llgr={llgr}");
            assert_eq!(rib_count(&rt, s1.remote_addr), (1, 1), "llgr={llgr}");
            assert_eq!(stats_of(&rt, &s2), (1, 1), "llgr={llgr}");

            rt.remove(s2.clone(), Family::IPV4, doc_net(3), 9, Some(&counter));
            assert_eq!(counter.load(Ordering::Relaxed), 0, "llgr={llgr}");
            assert_eq!(stats_of(&rt, &s2), (0, 0), "llgr={llgr}");
        }
    }

    #[test]
    fn drop_source_removes_only_matching_source() {
        // RFC 4724 §4.2 (RFC-006): the teardown of a session that a newer
        // session of the same peer has replaced removes only the paths of
        // its own Source. Session 1 holds doc_net(1) (unfiltered),
        // doc_net(2) (filtered) and doc_net(3) paths 0 and 7; session 2 has
        // re-sent doc_net(3) path 0 (a replacement) and sent doc_net(4).
        let mut rt = Table::new(0);
        let s1 = gr_session1(&mut rt, &empty_attrs());
        let s2 = source(1, 65001, 65000, 1);
        // Seeded as the daemon does: the peer's 3 prefixes in the RIB.
        let counter = Arc::new(AtomicU64::new(3));
        for net in [doc_net(3), doc_net(4)] {
            insert_gr_path(
                &mut rt,
                &s2,
                &net,
                0,
                empty_attrs(),
                false,
                Some((10, &counter)),
            );
        }
        assert_eq!(counter.load(Ordering::Relaxed), 4);
        // A path of another peer on doc_net(1) keeps the destination.
        let other = source(2, 65002, 65000, 2);
        insert_gr_path(&mut rt, &other, &doc_net(1), 0, empty_attrs(), false, None);

        let (changes, _, removed) = rt.drop_source(Family::IPV4, &s1, Some(&counter));
        // doc_net(1), doc_net(2) and doc_net(3) path 7 were session 1's.
        assert_eq!(removed, 3);
        assert!(!changes.is_empty(), "best path of doc_net(1) changed");
        // doc_net(1) and doc_net(2) are gone for the peer; doc_net(3) keeps
        // session 2's path 0, so it stays counted.
        assert_eq!(counter.load(Ordering::Relaxed), 2);
        assert_eq!(rib_count(&rt, s1.remote_addr), (2, 2));
        assert_eq!(stats_of(&rt, &s2), (2, 2));
        assert_eq!(rib_count(&rt, other.remote_addr), (1, 1));
        let held: Vec<bool> = rt
            .ribs
            .get(&Family::IPV4)
            .map(|rib| {
                rib.destinations
                    .values()
                    .flat_map(|d| d.entry.iter())
                    .filter(|e| e.path.source.remote_addr == s1.remote_addr)
                    .map(|e| Arc::ptr_eq(&e.path.source, &s2))
                    .collect()
            })
            .unwrap_or_default();
        assert_eq!(held, vec![true, true], "a path of session 1 survived");
        assert!(!s2.is_stale(), "the live Source was touched");
        assert_no_empty_destination(&rt);

        // Idempotent: nothing of session 1 is left.
        let (_, _, again) = rt.drop_source(Family::IPV4, &s1, Some(&counter));
        assert_eq!(again, 0);
        assert_eq!(counter.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn drop_gr_only_stale_keeps_llgr_stale_and_excluded_sources() {
        // RFC 4724 §4.2 / RFC 8538 §4.1 vs RFC 9494 §4.2: a GR-only stale
        // removal takes the GR-stale paths, but not the LLGR-stale ones
        // (bounded by their own timer) and not those of the Sources the
        // caller excludes. A GR-stale path that carries the LLGR_STALE
        // community is GR stale (its Source is not LLGR stale) and goes
        // (QA-C-F2).
        let mut rt = Table::new(0);
        let gr_only = source(1, 65001, 65000, 1);
        let llgr = source(1, 65001, 65000, 1);
        let excluded = source(1, 65001, 65000, 1);
        let fresh = source(1, 65001, 65000, 1);
        insert_gr_path(
            &mut rt,
            &gr_only,
            &doc_net(1),
            0,
            empty_attrs(),
            false,
            None,
        );
        insert_gr_path(&mut rt, &gr_only, &doc_net(2), 0, empty_attrs(), true, None);
        insert_gr_path(&mut rt, &llgr, &doc_net(3), 0, empty_attrs(), false, None);
        insert_gr_path(
            &mut rt,
            &excluded,
            &doc_net(4),
            0,
            empty_attrs(),
            false,
            None,
        );
        insert_gr_path(&mut rt, &fresh, &doc_net(5), 0, empty_attrs(), false, None);
        // A GR-stale path of a session whose routes carry LLGR_STALE.
        let community = source(1, 65001, 65000, 1);
        insert_gr_path(
            &mut rt,
            &community,
            &doc_net(6),
            0,
            attrs_with_llgr_stale(),
            false,
            None,
        );
        gr_only.mark_stale();
        llgr.mark_stale();
        llgr.mark_llgr_stale();
        excluded.mark_stale();
        community.mark_stale();
        assert_eq!(stats_of(&rt, &fresh), (6, 5));
        let counter = Arc::new(AtomicU64::new(6));

        rt.drop_gr_only_stale(
            gr_only.remote_addr,
            Family::IPV4,
            &[Arc::clone(&excluded)],
            Some(&counter),
        );
        // doc_net(1), doc_net(2) and doc_net(6) (GR stale, with the
        // LLGR_STALE community) go; 3 (LLGR stale), 4 (excluded) and 5
        // (fresh) stay.
        assert_eq!(counter.load(Ordering::Relaxed), 3);
        assert_eq!(rib_count(&rt, gr_only.remote_addr), (3, 3));
        assert_eq!(stats_of(&rt, &fresh), (3, 3));
        assert_no_empty_destination(&rt);
    }

    #[test]
    fn drop_llgr_stale_keeps_fresh_paths_with_llgr_stale_community() {
        // RFC 9494 §4.2 / §4.3 (QA-C-F1): the LLGR stale removal takes the
        // paths whose Source we marked LLGR stale. The live session's own
        // paths stay, also those that carry the LLGR_STALE community; they
        // are only least preferred. The counter and route stats stay exact.
        let mut rt = Table::new(0);
        let old = source(1, 65001, 65000, 1);
        let live = source(1, 65001, 65000, 1);
        insert_gr_path(&mut rt, &old, &doc_net(1), 0, empty_attrs(), false, None);
        insert_gr_path(
            &mut rt,
            &old,
            &doc_net(2),
            0,
            attrs_with_llgr_stale(),
            false,
            None,
        );
        old.mark_stale();
        old.mark_llgr_stale();
        insert_gr_path(&mut rt, &live, &doc_net(3), 0, empty_attrs(), false, None);
        insert_gr_path(
            &mut rt,
            &live,
            &doc_net(4),
            0,
            attrs_with_llgr_stale(),
            false,
            None,
        );
        assert_eq!(stats_of(&rt, &live), (4, 4));
        let counter = Arc::new(AtomicU64::new(4));

        rt.drop_llgr_stale(old.remote_addr, Family::IPV4, Some(&counter));
        // doc_net(1) and doc_net(2) (ours, LLGR stale) go; doc_net(3) and
        // doc_net(4) (live, doc_net(4) with the community) stay.
        assert_eq!(counter.load(Ordering::Relaxed), 2);
        assert_eq!(rib_count(&rt, live.remote_addr), (2, 2));
        assert_eq!(stats_of(&rt, &live), (2, 2));
        let held: Vec<bool> = rt
            .ribs
            .get(&Family::IPV4)
            .map(|rib| {
                rib.destinations
                    .values()
                    .flat_map(|d| d.entry.iter())
                    .map(|e| Arc::ptr_eq(&e.path.source, &live))
                    .collect()
            })
            .unwrap_or_default();
        assert_eq!(held, vec![true, true], "a path of the old session survived");
        assert_no_empty_destination(&rt);
    }

    #[test]
    fn llgr_stale_community_path_of_live_session_is_least_preferred() {
        // RFC 9494 §4.3 / §4.4: the received LLGR_STALE community still
        // de-prefers the path in best-path selection, although it does not
        // make the path removable as LLGR stale.
        let mut rt = Table::new(0);
        let net = nlri(10, 0, 0, 0, 24);
        let tagged = source(1, 65001, 65000, 1);
        let plain = source(2, 65002, 65000, 2);
        insert_with_attrs(&mut rt, &tagged, &net, attrs_with_llgr_stale());
        insert_with_attrs(&mut rt, &plain, &net, attrs_with_local_pref(100));
        assert!(!tagged.is_llgr_stale());
        let best = flat_best(&rt, &Family::IPV4);
        assert_eq!(best[0].1.source.remote_addr, plain.remote_addr);
    }

    #[test]
    fn gr_drop_stale_filtered_only_prefix_frees_counter() {
        // RFC 4486 §4: an import-filtered path still occupies the RIB, so
        // its prefix counts (received, counter) but not in accepted. When
        // the stale filtered path is dropped, received and the counter go
        // down by one and accepted is unchanged.
        let mut rt = Table::new(0);
        let s1 = source(1, 65001, 65000, 1);
        insert_gr_path(&mut rt, &s1, &doc_net(1), 0, empty_attrs(), true, None);
        insert_gr_path(&mut rt, &s1, &doc_net(2), 0, empty_attrs(), false, None);
        assert_eq!(stats_of(&rt, &s1), (2, 1));
        rt.restale(s1.remote_addr, Family::IPV4);
        let counter = Arc::new(AtomicU64::new(2));
        let s2 = source(1, 65001, 65000, 1);
        // doc_net(2) re-sent: replacement, still counted once.
        insert_gr_path(
            &mut rt,
            &s2,
            &doc_net(2),
            0,
            empty_attrs(),
            false,
            Some((2, &counter)),
        );
        assert_eq!(counter.load(Ordering::Relaxed), 2);
        rt.drop_stale(s1.remote_addr, Family::IPV4, Some(&counter));
        assert_eq!(counter.load(Ordering::Relaxed), 1);
        assert_eq!(stats_of(&rt, &s2), (1, 1));
        assert_eq!(rib_count(&rt, s2.remote_addr), (1, 1));
    }

    /// PERF-002: coarse backstop against a linear scan coming back into
    /// `IdAllocator::alloc`. The primary guard is the deterministic,
    /// timing-free `id_allocator_summary_reads_are_bounded`, which runs in
    /// debug (and so in CI). Filling 2^24 IDs takes about 0.06 s in release;
    /// the old per-call scan of `bits` was quadratic (hours at this size),
    /// and dropping `full_hint` takes about 10 s. The 3 s bound leaves wide
    /// headroom for slow or instrumented release runners. Release only, as
    /// debug timing is not meaningful.
    /// `cargo test --release -p rustybgp-table id_allocator_fill_2_pow_24_is_fast`
    #[cfg(not(debug_assertions))]
    #[test]
    fn id_allocator_fill_2_pow_24_is_fast() {
        let mut alloc = IdAllocator::new(0);
        let start = std::time::Instant::now();
        for _ in 0..MAX_DESTINATIONS_PER_SHARD {
            assert!(alloc.alloc().is_some());
        }
        assert_eq!(alloc.alloc(), None);
        let elapsed = start.elapsed();
        // About 50x headroom over the real fill, and about 3x below a fill
        // that ignores `full_hint`.
        assert!(
            elapsed < std::time::Duration::from_secs(3),
            "filling 2^24 IDs took {elapsed:?}"
        );
    }

    #[test]
    fn id_allocator_summary_reads_are_bounded() {
        // PERF-002, timing free: count the words of `full` that `alloc`
        // reads. A monotone fill reads each summary word at most once past
        // the hint plus one word per call, so the total is at most
        // allocs + full.len(). Without `full_hint` each call rescans from
        // word 0 and the total is about allocs * full.len() / 2. Checked
        // after every call, so a regression fails fast. The counter is per
        // thread, so other tests do not disturb it.
        const N: u32 = MAX_DESTINATIONS_PER_SHARD;
        let words = u64::from(N) / 4096;
        let base = test_hooks::summary_reads();
        let mut alloc = IdAllocator::new(0);
        for i in 0..N {
            assert_eq!(alloc.alloc(), Some(i));
            let reads = test_hooks::summary_reads() - base;
            assert!(
                reads <= u64::from(i) + 1 + words,
                "after {} allocs, {reads} summary words read",
                i + 1
            );
        }
        assert_eq!(alloc.alloc(), None);
        assert_eq!(alloc.full.len() as u64, words);
        let total = test_hooks::summary_reads() - base;
        assert!(total <= u64::from(N) + 1 + words);
        // PERF-004: lower bound. Every call after the first reads at least
        // one summary word, so a search loop that stops going through the
        // counted `Index<usize>` (an iterator or `.get()` rewrite) reads 0
        // here and fails instead of passing the upper bounds vacuously.
        assert!(
            total >= u64::from(N) - 1,
            "search loop no longer counted: {total} summary words read for {N} allocs"
        );

        // Churn on the full allocator: free one ID, then allocate. Each call
        // reads at most full.len() words, and gets the freed ID back.
        let mut x: u32 = 0x1234_5678;
        for _ in 0..10_000 {
            // xorshift32; deterministic.
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            let id = x % N;
            alloc.dealloc(id);
            let before = test_hooks::summary_reads();
            assert_eq!(alloc.alloc(), Some(id));
            let reads = test_hooks::summary_reads() - before;
            assert!(reads <= words, "one alloc read {reads} of {words} words");
        }
        alloc.check_invariants();
    }

    /// The dest_ids the allocator currently has marked in use.
    fn allocated_ids(alloc: &IdAllocator) -> std::collections::BTreeSet<u32> {
        let mut out = std::collections::BTreeSet::new();
        for (w, word) in alloc.bits.iter().enumerate() {
            for b in 0..64u32 {
                if word & (1u64 << b) != 0 {
                    out.insert((alloc.shard_idx << 24) | (w as u32 * 64 + b));
                }
            }
        }
        out
    }

    /// 2001:db8:i::/48 (RFC 3849).
    fn net6(i: u16) -> packet::Nlri {
        packet::Nlri::V6(packet::bgp::Ipv6Net {
            addr: std::net::Ipv6Addr::new(0x2001, 0xdb8, i, 0, 0, 0, 0, 0),
            mask: 48,
        })
    }

    fn insert_v6(rt: &mut Table, src: &Arc<Source>, net: &packet::Nlri) -> InsertResult {
        rt.insert(
            src.clone(),
            Family::IPV6,
            net.clone(),
            0,
            Some(bgp::Nexthop::V6(std::net::Ipv6Addr::new(
                0x2001, 0xdb8, 0xffff, 0, 0, 0, 0, 1,
            ))),
            empty_attrs(),
            None,
            false,
            false,
            None,
            0u32,
        )
    }

    #[test]
    fn insert_table_full_returns_refused_nlri() {
        // The daemon logs the NLRI carried back in TableFull; it must be the
        // refused one.
        let s1 = source(1, 65001, 65000, 1);
        let mut rt = Table::with_destination_limit(0, 1);
        insert_with(&mut rt, &s1, &doc_net(1), 0, None);
        match insert_with(&mut rt, &s1, &doc_net(2), 0, None) {
            InsertResult::TableFull(n) => assert_eq!(n, doc_net(2)),
            _ => panic!("expected TableFull"),
        }
    }

    #[test]
    fn insert_table_full_creates_no_route_stats_for_new_peer() {
        // A peer whose first route is refused gets no route_stats entry.
        let s1 = source(1, 65001, 65000, 1);
        let s2 = source(2, 65002, 65000, 2);
        let mut rt = Table::with_destination_limit(0, 1);
        insert_with(&mut rt, &s1, &doc_net(1), 0, None);
        let before = stats_of(&rt, &s1);
        assert!(matches!(
            insert_with(&mut rt, &s2, &doc_net(2), 0, None),
            InsertResult::TableFull(_)
        ));
        assert!(rt.peer_stats(&s2.remote_addr).is_none());
        assert_eq!(stats_of(&rt, &s1), before);
        // Repeated refusals from the existing peer do not move its counters.
        for i in 3..10 {
            assert!(matches!(
                insert_with(&mut rt, &s1, &doc_net(i), 0, None),
                InsertResult::TableFull(_)
            ));
        }
        assert_eq!(stats_of(&rt, &s1), before);
    }

    #[test]
    fn insert_table_full_withdraw_of_refused_route_is_noop() {
        // A peer may withdraw the route that was refused. Nothing is stored,
        // so the withdraw changes nothing, frees no ID and does not touch
        // the prefix counter.
        let s1 = source(1, 65001, 65000, 1);
        let (a, b) = (doc_net(1), doc_net(2));
        let counter = Arc::new(AtomicU64::new(0));
        let mut rt = Table::with_destination_limit(0, 1);
        insert_with(&mut rt, &s1, &a, 0, Some((10, &counter)));
        assert!(matches!(
            insert_with(&mut rt, &s1, &b, 0, Some((10, &counter))),
            InsertResult::TableFull(_)
        ));
        assert_eq!(counter.load(Ordering::Relaxed), 1);
        let before = dest_ids(&rt);
        let (change, nh) = rt.remove(s1.clone(), Family::IPV4, b.clone(), 0, Some(&counter));
        assert!(change.is_none());
        assert!(nh.is_none());
        assert_eq!(dest_ids(&rt), before);
        assert_eq!(
            counter.load(Ordering::Relaxed),
            1,
            "counter not decremented"
        );
        // Still full: the withdraw did not free an ID.
        assert!(matches!(
            insert_with(&mut rt, &s1, &b, 0, Some((10, &counter))),
            InsertResult::TableFull(_)
        ));
    }

    #[test]
    fn insert_table_full_is_per_family() {
        // The limit is per Rib (shard and family): a full IPv4 Rib does not
        // refuse IPv6 routes, and the IPv6 Rib has its own limit.
        let s1 = source(1, 65001, 65000, 1);
        let mut rt = Table::with_destination_limit(2, 1);
        insert_with(&mut rt, &s1, &doc_net(1), 0, None);
        assert!(matches!(
            insert_with(&mut rt, &s1, &doc_net(2), 0, None),
            InsertResult::TableFull(_)
        ));
        assert!(matches!(
            insert_v6(&mut rt, &s1, &net6(1)),
            InsertResult::Changed(_)
        ));
        assert!(matches!(
            insert_v6(&mut rt, &s1, &net6(2)),
            InsertResult::TableFull(_)
        ));
        // Each Rib numbers from local ID 0 under the same shard bits.
        let v6_id = rt.ribs[&Family::IPV6].destinations[&net6(1)].id;
        assert_eq!(v6_id, 2 << 24);
        assert_eq!(dest_id_of(&rt, &doc_net(1)), Some(2 << 24));
    }

    #[test]
    fn insert_table_full_applies_to_rib_created_by_deferral() {
        // start_deferral can create the Rib before any insert; it must carry
        // the same limit.
        let s1 = source(1, 65001, 65000, 1);
        let mut rt = Table::with_destination_limit(0, 1);
        rt.start_deferral(Family::IPV4);
        insert_with(&mut rt, &s1, &doc_net(1), 0, None);
        assert!(matches!(
            insert_with(&mut rt, &s1, &doc_net(2), 0, None),
            InsertResult::TableFull(_)
        ));
        let changes = rt.end_deferral(Family::IPV4);
        assert!(changes.iter().all(|c| c.net != doc_net(2)));
        assert_eq!(dest_ids(&rt).len(), 1);
    }

    #[test]
    fn insert_table_full_then_peer_drop_frees_ids() {
        // Dropping a peer frees the IDs of destinations that become empty,
        // and a refused prefix is then accepted with the lowest free ID.
        let s1 = source(1, 65001, 65000, 1);
        let s2 = source(2, 65002, 65000, 2);
        let mut rt = Table::with_destination_limit(0, 2);
        insert_with(&mut rt, &s1, &doc_net(1), 0, None);
        insert_with(&mut rt, &s1, &doc_net(2), 0, None);
        assert!(matches!(
            insert_with(&mut rt, &s2, &doc_net(3), 0, None),
            InsertResult::TableFull(_)
        ));
        rt.drop(s1.remote_addr, Family::IPV4);
        assert!(dest_ids(&rt).is_empty());
        assert!(allocated_ids(&rt.ribs[&Family::IPV4].id_allocator).is_empty());
        assert!(matches!(
            insert_with(&mut rt, &s2, &doc_net(3), 0, None),
            InsertResult::Changed(_)
        ));
        assert_eq!(dest_id_of(&rt, &doc_net(3)), Some(0));
    }

    #[test]
    fn insert_existing_destination_at_limit_counts_prefix() {
        // At the limit, a second peer's first path for an existing
        // destination is a new prefix for that peer: it is accepted and its
        // prefix-limit counter and route_stats move as usual.
        let s1 = source(1, 65001, 65000, 1);
        let s2 = source(2, 65002, 65000, 2);
        let c2 = Arc::new(AtomicU64::new(0));
        let mut rt = Table::with_destination_limit(0, 1);
        insert_with(&mut rt, &s1, &doc_net(1), 0, None);
        assert!(!matches!(
            insert_with(&mut rt, &s2, &doc_net(1), 0, Some((5, &c2))),
            InsertResult::TableFull(_) | InsertResult::PrefixLimitExceeded
        ));
        assert_eq!(c2.load(Ordering::Relaxed), 1);
        assert_eq!(stats_of(&rt, &s2).0, 1);
        // The per-peer limit still applies to an existing destination.
        let s3 = source(3, 65003, 65000, 3);
        let c3 = Arc::new(AtomicU64::new(1));
        assert!(matches!(
            insert_with(&mut rt, &s3, &doc_net(1), 0, Some((1, &c3))),
            InsertResult::PrefixLimitExceeded
        ));
        assert_eq!(dest_ids(&rt).len(), 1);
    }

    #[test]
    #[should_panic(expected = "max_destinations must be in")]
    fn table_destination_limit_zero_rejected() {
        let _ = Table::with_destination_limit(0, 0);
    }

    #[test]
    #[should_panic(expected = "max_destinations must be in")]
    fn table_destination_limit_above_24_bits_rejected() {
        let _ = Table::with_destination_limit(0, MAX_DESTINATIONS_PER_SHARD + 1);
    }

    #[test]
    fn id_allocator_limit_one() {
        let mut alloc = IdAllocator::with_max_ids(1, 1);
        assert_eq!(alloc.alloc(), Some(1 << 24));
        assert_eq!(alloc.alloc(), None);
        alloc.dealloc(1 << 24);
        alloc.check_invariants();
        assert!(alloc.bits.is_empty());
        assert_eq!(alloc.alloc(), Some(1 << 24));
    }

    #[test]
    fn id_allocator_full_summary_word_boundary() {
        // Fill exactly one summary word (64 * 64 IDs); the next ID starts a
        // new summary word. Frees in the first summary word must be found
        // again, lowest first.
        let mut alloc = IdAllocator::new(0);
        for i in 0..4096u32 {
            assert_eq!(alloc.alloc(), Some(i));
        }
        assert_eq!(alloc.full.len(), 1);
        assert_eq!(alloc.full[0], u64::MAX);
        assert_eq!(alloc.alloc(), Some(4096));
        assert_eq!(alloc.full.len(), 2);
        alloc.check_invariants();
        alloc.dealloc(4095);
        alloc.dealloc(5);
        alloc.check_invariants();
        assert_eq!(alloc.alloc(), Some(5));
        assert_eq!(alloc.alloc(), Some(4095));
        assert_eq!(alloc.alloc(), Some(4097));
        alloc.check_invariants();
    }

    #[test]
    fn remove_last_path_frees_dest_id_for_reuse() {
        // Removing the last path from a destination must deallocate its dest_id
        // so that subsequent inserts can reuse it (lowest-free allocation).
        let s1 = source(1, 65001, 65000, 1);
        let n1 = nlri(10, 0, 0, 0, 24);
        let n2 = nlri(10, 0, 1, 0, 24);
        let n3 = nlri(10, 0, 2, 0, 24);

        let mut rt = Table::new(0);
        insert_path(&mut rt, &s1, &n1); // dest_id = 0
        insert_path(&mut rt, &s1, &n2); // dest_id = 1

        let id_n1 = rt
            .collect_loc_rib_paths_limited(&Family::IPV4, 1)
            .into_iter()
            .find(|c| c.net == n1)
            .expect("n1 must be in RIB")
            .dest_id;

        // Remove all paths for n1; its dest_id must be freed.
        rt.remove(s1.clone(), Family::IPV4, n1, 0, None);

        // Insert n3: must receive the freed dest_id (lowest free = id_n1).
        insert_path(&mut rt, &s1, &n3);
        let id_n3 = rt
            .collect_loc_rib_paths_limited(&Family::IPV4, 1)
            .into_iter()
            .find(|c| c.net == n3)
            .expect("n3 must be in RIB")
            .dest_id;

        assert_eq!(id_n3, id_n1, "dest_id must be recycled after remove");
    }

    #[test]
    fn drop_peer_routes_frees_dest_ids_for_reuse() {
        // Dropping all routes from a peer must free their dest_ids.
        let s1 = source(1, 65001, 65000, 1);
        let s2 = source(2, 65002, 65000, 2);
        let n1 = nlri(10, 0, 0, 0, 24);
        let n2 = nlri(10, 0, 1, 0, 24);
        let n3 = nlri(10, 0, 2, 0, 24);

        let mut rt = Table::new(0);
        insert_path(&mut rt, &s1, &n1); // dest_id = 0
        insert_path(&mut rt, &s1, &n2); // dest_id = 1

        // Drop all routes from s1; dest_ids 0 and 1 must be freed.
        rt.drop(s1.remote_addr, Family::IPV4);

        // Insert n3 via s2: must reuse the lowest freed id (0).
        insert_path(&mut rt, &s2, &n3);
        let id_n3 = rt
            .collect_loc_rib_paths_limited(&Family::IPV4, 1)
            .into_iter()
            .next()
            .expect("n3 must be in RIB")
            .dest_id;

        assert_eq!(
            id_n3 & 0x00FF_FFFF,
            0,
            "lowest freed local_id must be reused"
        );
    }

    // --- RPKI origin validation (RFC 6811) ---

    fn as_path_segments(segs: &[(u8, &[u32])]) -> Arc<packet::PathAttributes> {
        let mut bin = Vec::new();
        for (t, asns) in segs {
            bin.push(*t);
            bin.push(asns.len() as u8);
            for a in *asns {
                bin.extend_from_slice(&a.to_be_bytes());
            }
        }
        Arc::new(packet::PathAttributes::new(vec![
            packet::Attribute::new_with_bin(packet::Attribute::AS_PATH, bin).unwrap(),
        ]))
    }

    fn origin_seq(asn: u32) -> Arc<packet::PathAttributes> {
        as_path_segments(&[(packet::Attribute::AS_PATH_TYPE_SEQ, &[65000, asn])])
    }

    fn rpki_table(roas: &[(&str, u8, u32)]) -> RpkiTable {
        let src = Arc::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)));
        let mut t = RpkiTable::new();
        for (prefix, max_length, asn) in roas {
            let (addr, len) = prefix.split_once('/').unwrap();
            let net = packet::IpNet::new(addr.parse().unwrap(), len.parse().unwrap());
            t.insert(net, Arc::new(Roa::new(*max_length, *asn, src.clone())));
        }
        t
    }

    fn route(prefix: &str) -> packet::Nlri {
        let (addr, len) = prefix.split_once('/').unwrap();
        let mask = len.parse().unwrap();
        match addr.parse().unwrap() {
            IpAddr::V4(addr) => packet::Nlri::V4(packet::bgp::Ipv4Net { addr, mask }),
            IpAddr::V6(addr) => packet::Nlri::V6(packet::bgp::Ipv6Net { addr, mask }),
        }
    }

    fn validate(
        t: &RpkiTable,
        prefix: &str,
        attr: Arc<packet::PathAttributes>,
    ) -> RpkiValidationState {
        t.validate(&source(1, 65001, 65100, 1), &route(prefix), &attr)
            .unwrap()
            .state
    }

    #[test]
    fn rpki_covering_less_specific_roa_is_valid() {
        let t = rpki_table(&[("10.0.0.0/16", 24, 65001)]);
        assert!(validate(&t, "10.0.1.0/24", origin_seq(65001)) == RpkiValidationState::Valid);
        assert!(validate(&t, "10.0.0.0/16", origin_seq(65001)) == RpkiValidationState::Valid);
    }

    #[test]
    fn rpki_max_length_exceeded_is_invalid() {
        let t = rpki_table(&[("10.0.0.0/16", 24, 65001)]);
        let r = t
            .validate(
                &source(1, 65001, 65100, 1),
                &route("10.0.1.128/25"),
                &origin_seq(65001),
            )
            .unwrap();
        assert!(r.state == RpkiValidationState::Invalid);
        assert!(matches!(r.reason, RpkiValidationReason::Length));
    }

    #[test]
    fn rpki_wrong_origin_is_invalid() {
        let t = rpki_table(&[("10.0.0.0/16", 24, 65001)]);
        assert!(validate(&t, "10.0.1.0/24", origin_seq(65002)) == RpkiValidationState::Invalid);
    }

    #[test]
    fn rpki_non_covering_more_specific_roa_is_not_found() {
        let t = rpki_table(&[("10.0.1.0/24", 24, 65002)]);
        assert!(validate(&t, "10.0.0.0/16", origin_seq(65001)) == RpkiValidationState::NotFound);
        // A ROA for a sibling prefix does not cover the route either.
        assert!(validate(&t, "10.0.2.0/24", origin_seq(65001)) == RpkiValidationState::NotFound);
    }

    #[test]
    fn rpki_as_set_origin_is_none() {
        let t = rpki_table(&[("10.0.0.0/16", 24, 65001), ("10.0.0.0/16", 24, 65100)]);
        // Final segment AS_SET → origin NONE: never Valid, even if the set
        // contains the ROA's AS or the local AS.
        let attr = as_path_segments(&[
            (packet::Attribute::AS_PATH_TYPE_SEQ, &[65000]),
            (packet::Attribute::AS_PATH_TYPE_SET, &[65001, 65100]),
        ]);
        assert!(validate(&t, "10.0.1.0/24", attr.clone()) == RpkiValidationState::Invalid);
        assert!(validate(&t, "192.0.2.0/24", attr) == RpkiValidationState::NotFound);
    }

    #[test]
    fn rpki_empty_as_path_uses_local_asn() {
        let t = rpki_table(&[("10.0.0.0/16", 24, 65100)]);
        assert!(validate(&t, "10.0.1.0/24", as_path_segments(&[])) == RpkiValidationState::Valid);
        assert!(validate(&t, "10.0.1.0/24", empty_attrs()) == RpkiValidationState::Valid);
        let confed_only =
            as_path_segments(&[(packet::Attribute::AS_PATH_TYPE_CONFED_SEQ, &[64512])]);
        assert!(validate(&t, "10.0.1.0/24", confed_only) == RpkiValidationState::Valid);
    }

    #[test]
    fn rpki_as0_roa_never_matches() {
        let t = rpki_table(&[("10.0.0.0/16", 24, 0)]);
        assert!(validate(&t, "10.0.1.0/24", origin_seq(65001)) == RpkiValidationState::Invalid);
        assert!(validate(&t, "10.0.1.0/24", origin_seq(0)) == RpkiValidationState::Invalid);
        // AS0 alongside a matching ROA: the matching ROA wins.
        let t = rpki_table(&[("10.0.0.0/16", 24, 0), ("10.0.0.0/20", 24, 65001)]);
        assert!(validate(&t, "10.0.1.0/24", origin_seq(65001)) == RpkiValidationState::Valid);
    }

    #[test]
    fn rpki_non_byte_aligned_prefixes() {
        let t = rpki_table(&[("10.0.16.0/20", 22, 65001)]);
        assert!(validate(&t, "10.0.20.0/22", origin_seq(65001)) == RpkiValidationState::Valid);
        assert!(validate(&t, "10.0.31.0/24", origin_seq(65001)) == RpkiValidationState::Invalid);
        // 10.0.32.0/22 lies outside 10.0.16.0/20 despite sharing the first two bytes.
        assert!(validate(&t, "10.0.32.0/22", origin_seq(65001)) == RpkiValidationState::NotFound);
        // A less-specific route is not covered by the /20.
        assert!(validate(&t, "10.0.0.0/19", origin_seq(65001)) == RpkiValidationState::NotFound);
    }

    #[test]
    fn rpki_ipv6() {
        let t = rpki_table(&[
            ("2001:db8::/32", 48, 65001),
            ("2001:db8:ff00::/40", 40, 65009),
        ]);
        assert!(validate(&t, "2001:db8:1::/48", origin_seq(65001)) == RpkiValidationState::Valid);
        assert!(validate(&t, "2001:db8:1::/49", origin_seq(65001)) == RpkiValidationState::Invalid);
        assert!(validate(&t, "2001:db8::/32", origin_seq(65002)) == RpkiValidationState::Invalid);
        assert!(validate(&t, "2001:db9::/32", origin_seq(65001)) == RpkiValidationState::NotFound);
        // Non-covering more-specific ROA (2001:db8:ff00::/40) vs a /36.
        let t = rpki_table(&[("2001:db8:ff00::/40", 48, 65009)]);
        assert!(
            validate(&t, "2001:db8:f000::/36", origin_seq(65001)) == RpkiValidationState::NotFound
        );
        // Non-byte-aligned: /36 ROA covers a /44 inside it, not one outside.
        let t = rpki_table(&[("2001:db8:1000::/36", 48, 65001)]);
        assert!(
            validate(&t, "2001:db8:1f00::/44", origin_seq(65001)) == RpkiValidationState::Valid
        );
        assert!(
            validate(&t, "2001:db8:2000::/44", origin_seq(65001)) == RpkiValidationState::NotFound
        );
    }

    #[test]
    fn rpki_insert_normalizes_host_bits() {
        let t = rpki_table(&[("10.0.1.7/16", 24, 65001)]);
        assert!(validate(&t, "10.0.1.0/24", origin_seq(65001)) == RpkiValidationState::Valid);
        assert_eq!(
            t.iter(Family::IPV4).next().unwrap().0.to_string(),
            "10.0.0.0/16"
        );
    }

    // --- Keyed destination maps (in-shard HashDoS) ---

    use std::hash::BuildHasher;

    /// Fixed NLRIs of the families a neighbor can flood: v4, v6, VPNv4 and
    /// EVPN type-2, four of each, all in documentation ranges.
    fn keyed_probe_nlris() -> Vec<packet::Nlri> {
        use packet::evpn::{Esi, EvpnNlri, MacIpAdvertisement};
        use packet::rd::RouteDistinguisher;
        let mut v = Vec::new();
        for i in 0..4u8 {
            v.push(nlri(192, 0, 2, i * 64, 26));
            v.push(packet::Nlri::V6(packet::bgp::Ipv6Net {
                addr: std::net::Ipv6Addr::new(0x2001, 0xdb8, u16::from(i), 0, 0, 0, 0, 0),
                mask: 64,
            }));
            v.push(packet::Nlri::VpnV4(packet::vpn::VpnV4Nlri {
                prefix: packet::bgp::Ipv4Net {
                    addr: Ipv4Addr::new(198, 51, 100, 0),
                    mask: 24,
                },
                rd: RouteDistinguisher::TwoOctetAs {
                    admin: 64512,
                    assigned: u32::from(i),
                },
                labels: packet::mpls::MplsLabelStack::new(vec![packet::mpls::MplsLabel::new(16)]),
            }));
            v.push(packet::Nlri::Evpn(EvpnNlri::MacIpAdvertisement(
                MacIpAdvertisement {
                    rd: RouteDistinguisher::TwoOctetAs {
                        admin: 64512,
                        assigned: 1,
                    },
                    esi: Esi::ZERO,
                    etag: 0,
                    mac: [0x02, 0, 0, 0, 0, i],
                    ip: None,
                    label1: 100,
                    label2: None,
                },
            )));
        }
        v
    }

    /// How many of `keys` hash differently under `a` and `b`.
    fn hashers_disagree<S: BuildHasher, K: Hash>(a: &S, b: &S, keys: &[K]) -> usize {
        keys.iter()
            .filter(|k| a.hash_one(k) != b.hash_one(k))
            .count()
    }

    fn doc_v6_source() -> Arc<Source> {
        Arc::new(Source::new(
            IpAddr::V6(std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
            IpAddr::V6(std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2)),
            64512,
            64513,
            Ipv4Addr::new(192, 0, 2, 1),
            PeerRole::Ebgp,
        ))
    }

    #[test]
    fn destination_maps_are_keyed_per_instance() {
        // Each destination map draws its own SipHash key, so two maps hash
        // the same NLRI to unrelated values. An unkeyed hasher (FNV,
        // `BuildHasherDefault<DefaultHasher>`), a constant key or one key
        // shared by every map would make all 16 agree. With independent
        // 64-bit outputs a false failure needs 2 equal hashes: ~2^-60.
        let keys = keyed_probe_nlris();
        assert_eq!(keys.len(), 16);
        let a = Rib::new(0, MAX_DESTINATIONS_PER_SHARD);
        let b = Rib::new(0, MAX_DESTINATIONS_PER_SHARD);
        assert!(hashers_disagree(a.destinations.hasher(), b.destinations.hasher(), &keys) >= 15);

        // The same holds for the maps a `Table` creates on first insert, in
        // the same shard index, and for its per-peer statistics map.
        let mut t1 = Table::new(0);
        let mut t2 = Table::new(0);
        let src = doc_v6_source();
        for t in [&mut t1, &mut t2] {
            t.insert(
                src.clone(),
                Family::IPV4,
                nlri(192, 0, 2, 0, 24),
                0,
                nh(),
                empty_attrs(),
                None,
                false,
                false,
                None,
                0,
            );
        }
        let (r1, r2) = (&t1.ribs[&Family::IPV4], &t2.ribs[&Family::IPV4]);
        assert!(hashers_disagree(r1.destinations.hasher(), r2.destinations.hasher(), &keys) >= 15);
        // Nor does a Table's per-family map share a key with its own
        // `Family::EMPTY` placeholder.
        let r0 = &t1.ribs[&Family::EMPTY];
        assert!(hashers_disagree(r0.destinations.hasher(), r1.destinations.hasher(), &keys) >= 15);

        let peers: Vec<IpAddr> = (1..=16u16)
            .map(|i| IpAddr::V6(std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, i)))
            .collect();
        assert!(hashers_disagree(t1.route_stats.hasher(), t2.route_stats.hasher(), &peers) >= 15);
    }

    /// The FNV-1a 64 prime.
    const FNV_PRIME: u64 = 0x100_0000_01b3;

    /// The inverse of [`FNV_PRIME`] mod 2^64.
    fn fnv_prime_inverse() -> u64 {
        // Newton iteration doubles the correct low bits each step; 6 steps
        // reach 64 bits from the 3 correct bits of an odd seed.
        let mut x = FNV_PRIME;
        for _ in 0..6 {
            x = x.wrapping_mul(2u64.wrapping_sub(FNV_PRIME.wrapping_mul(x)));
        }
        assert_eq!(x.wrapping_mul(FNV_PRIME), 1);
        x
    }

    fn fnv_extend(state: u64, bytes: &[u8]) -> u64 {
        bytes
            .iter()
            .fold(state, |h, &b| (h ^ u64::from(b)).wrapping_mul(FNV_PRIME))
    }

    /// Records the byte stream `Hash` feeds a hasher.
    #[derive(Default)]
    struct RecordingHasher(Vec<u8>);

    impl Hasher for RecordingHasher {
        fn write(&mut self, bytes: &[u8]) {
            self.0.extend_from_slice(bytes);
        }
        fn finish(&self) -> u64 {
            0
        }
    }

    /// `count` distinct IPv6 /128s in 2001:db8::/32 whose FNV-1a hash (the
    /// `fnv` crate's default basis) has its low `bits` bits equal to
    /// `target`: a set a neighbor could precompute against an unkeyed
    /// destination map. It solves for the last address byte instead of
    /// searching, so it is deterministic and fast in a debug build.
    fn fnv_colliding_v6(count: usize, bits: u32, target: u64) -> Vec<packet::Nlri> {
        assert!((9..=24).contains(&bits));
        let mask = (1u64 << bits) - 1;
        let pinv = fnv_prime_inverse();
        let base: u128 = 0x2001_0db8 << 96;
        let v6 = |a: u128| {
            packet::Nlri::V6(packet::bgp::Ipv6Net {
                addr: std::net::Ipv6Addr::from(a),
                mask: 128,
            })
        };

        // Layout guard: the v6 `Nlri` stream must be [8-byte discriminant]
        // [16 octets][mask]. If the derived `Hash` changes, fail here rather
        // than craft keys that do not collide.
        let mut rec = RecordingHasher::default();
        v6(base).hash(&mut rec);
        let stream = rec.0;
        assert_eq!(stream.len(), 25, "unexpected v6 Nlri hash stream");
        assert_eq!(stream[8..24], std::net::Ipv6Addr::from(base).octets());
        assert_eq!(stream[24], 128);

        // With s the state before the last octet d, the hash is
        // ((s ^ d) * P ^ mask) * P. Solve (s ^ d) mod 2^bits = y; any s whose
        // bits 8.. already match y leaves a d (its low 8 bits) that does.
        let s4 = (target.wrapping_mul(pinv) ^ u64::from(stream[24])) & mask;
        let y = s4.wrapping_mul(pinv) & mask;
        let basis = fnv::FnvHasher::default().finish();
        let mut out = Vec::with_capacity(count);
        let mut hi: u128 = 0;
        'outer: loop {
            let addr_hi = base | (hi << 32);
            let octets = std::net::Ipv6Addr::from(addr_hi).octets();
            let s_pre = fnv_extend(fnv_extend(basis, &stream[..8]), &octets[..12]);
            for abc in 0u32..(1 << 24) {
                let [_, a, b, c] = abc.to_be_bytes();
                let s = fnv_extend(s_pre, &[a, b, c]);
                if ((s ^ y) & mask) >> 8 == 0 {
                    let d = (s ^ y) & 0xff;
                    let addr = addr_hi
                        | (u128::from(a) << 24)
                        | (u128::from(b) << 16)
                        | (u128::from(c) << 8)
                        | u128::from(d);
                    out.push(v6(addr));
                    if out.len() == count {
                        break 'outer;
                    }
                }
            }
            hi += 1;
        }
        out
    }

    #[test]
    fn fnv_collision_set_spreads_in_destination_map() {
        // A time-free proxy for "a crafted set does not cluster": hashbrown
        // starts each probe at the low bits of the hash, so keys with equal
        // low bits under the map's hasher share one long probe run.
        const COUNT: usize = 1024;
        const BITS: u32 = 12;
        const TARGET: u64 = 0x5a5;
        let residue = (1u64 << BITS) - 1;
        let keys = fnv_colliding_v6(COUNT, BITS, TARGET);

        // Sanity: the set is distinct and does collide under FNV (one
        // residue, 1,024 times), so the assertions below are not vacuous.
        let distinct: HashSet<&packet::Nlri> = keys.iter().collect();
        assert_eq!(distinct.len(), COUNT);
        let fnv = fnv::FnvBuildHasher::default();
        assert!(keys.iter().all(|k| fnv.hash_one(k) & residue == TARGET));

        // Under the destination map's own hasher the same keys spread like
        // random ones: 1,024 balls in 4,096 bins give ~906 distinct bins
        // (sd ~9), and a bin with more than 8 has probability ~4e-8.
        let rib = Rib::new(0, MAX_DESTINATIONS_PER_SHARD);
        let mut bins: std::collections::HashMap<u64, usize> = std::collections::HashMap::new();
        for k in &keys {
            *bins
                .entry(rib.destinations.hasher().hash_one(k) & residue)
                .or_default() += 1;
        }
        assert!(bins.len() >= 800, "{} distinct residues", bins.len());
        let worst = bins.values().copied().max().unwrap_or(0);
        assert!(worst <= 8, "{worst} keys share one residue");

        // The keyed map still behaves as a map: insert, look up and remove
        // every key of the set.
        let mut t = Table::new(0);
        let src = doc_v6_source();
        let gw = bgp::Nexthop::V6(std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1));
        for k in &keys {
            assert!(matches!(
                t.insert(
                    src.clone(),
                    Family::IPV6,
                    k.clone(),
                    0,
                    Some(gw),
                    empty_attrs(),
                    None,
                    false,
                    false,
                    None,
                    0,
                ),
                InsertResult::Changed(_)
            ));
        }
        assert_eq!(t.collect_loc_rib_paths(&Family::IPV6).len(), COUNT);
        for k in &keys {
            assert_eq!(
                t.lookup_nexthop(src.remote_addr, Family::IPV6, k, 0),
                Some(gw)
            );
        }
        for k in &keys {
            assert!(
                t.remove(src.clone(), Family::IPV6, k.clone(), 0, None)
                    .0
                    .is_some()
            );
        }
        assert!(t.collect_loc_rib_paths(&Family::IPV6).is_empty());
        assert!(t.ribs[&Family::IPV6].destinations.is_empty());
    }

    /// Every listing a `Table` offers (Loc-RIB, Adj-RIB-In pre/post, soft
    /// reset, counters), reduced to an order-free form.
    #[derive(Debug, PartialEq)]
    struct ListingSummary {
        /// net -> source addresses of its unfiltered paths, best first.
        loc_rib: std::collections::BTreeMap<String, Vec<IpAddr>>,
        /// (net, path id, source) of `iter_reach` and `iter_reach_post`.
        reach: std::collections::BTreeSet<(String, u32, IpAddr)>,
        reach_post: std::collections::BTreeSet<(String, u32, IpAddr)>,
        /// (family, net, path id) that `collect_adj_in_paths` returns for peer 1.
        adj_in_peer1: std::collections::BTreeSet<(String, String, u32)>,
        /// (destinations, paths, accepted).
        state: (usize, usize, usize),
    }

    fn listing_summary(t: &Table, family: Family) -> ListingSummary {
        let mut loc_rib = std::collections::BTreeMap::new();
        for c in t.collect_loc_rib_paths(&family) {
            let srcs: Vec<IpAddr> = c
                .current_paths
                .iter()
                .map(|p| p.source.remote_addr)
                .collect();
            assert!(
                loc_rib.insert(c.net.to_string(), srcs).is_none(),
                "net listed twice"
            );
        }
        let reach = t
            .iter_reach(family)
            .map(|r| (r.net.nlri.to_string(), r.net.path_id, r.source.remote_addr))
            .collect();
        let reach_post = t
            .iter_reach_post(family)
            .map(|r| (r.net.nlri.to_string(), r.net.path_id, r.source.remote_addr))
            .collect();
        let adj_in_peer1 = t
            .collect_adj_in_paths(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), None, false)
            .into_iter()
            .map(|p| (format!("{:?}", p.0), p.1.to_string(), p.2))
            .collect();
        let s = t.state(family);
        ListingSummary {
            loc_rib,
            reach,
            reach_post,
            adj_in_peer1,
            state: (s.num_destination, s.num_path, s.num_accepted),
        }
    }

    #[test]
    fn rib_listings_are_complete_and_stable_under_any_key() {
        // ListPath, MRT, BMP and the initial dump read a shard's RIB in
        // destination-map order. With a keyed map that order differs per
        // instance; the content, the per-destination best-path order and the
        // counters must not.
        const N: u8 = 200;
        let s1 = source(1, 65001, 65000, 1);
        let s2 = source(2, 65002, 65000, 2);
        let build = || {
            let mut t = Table::new(0);
            for i in 0..N {
                // Every prefix from peer 1 (LOCAL_PREF 100); every other one
                // also from peer 2 with a higher LOCAL_PREF, and every fifth
                // of peer 2's is filtered by import policy.
                t.insert(
                    s1.clone(),
                    Family::IPV4,
                    nlri(198, 18, i, 0, 24),
                    0,
                    nh(),
                    attrs_with_local_pref(100),
                    None,
                    false,
                    false,
                    None,
                    0,
                );
                if i % 2 == 0 {
                    t.insert(
                        s2.clone(),
                        Family::IPV4,
                        nlri(198, 18, i, 0, 24),
                        0,
                        nh(),
                        attrs_with_local_pref(200),
                        None,
                        i % 10 == 0,
                        false,
                        None,
                        0,
                    );
                }
            }
            t
        };
        let tables: Vec<Table> = (0..4).map(|_| build()).collect();
        let s0 = listing_summary(&tables[0], Family::IPV4);

        // Exact content, independent of any hasher.
        assert_eq!(s0.loc_rib.len(), usize::from(N));
        for i in 0..N {
            let want: Vec<IpAddr> = if i % 2 == 0 && i % 10 != 0 {
                vec![s2.remote_addr, s1.remote_addr]
            } else {
                vec![s1.remote_addr]
            };
            assert_eq!(
                s0.loc_rib[&format!("198.18.{i}.0/24")],
                want,
                "198.18.{i}.0/24"
            );
        }
        let total = usize::from(N) + usize::from(N) / 2;
        assert_eq!(s0.reach.len(), total);
        assert_eq!(s0.reach_post.len(), total - usize::from(N) / 10);
        assert_eq!(s0.adj_in_peer1.len(), usize::from(N));
        assert_eq!(
            s0.state,
            (usize::from(N), total, total - usize::from(N) / 10)
        );

        // Same set from every instance, whatever its key.
        for t in &tables[1..] {
            assert_eq!(listing_summary(t, Family::IPV4), s0);
        }

        // Within one instance an unchanged RIB lists in the same order on
        // every call (plan §3: repeated ListPath calls agree).
        let order = |t: &Table| -> Vec<String> {
            t.collect_loc_rib_paths(&Family::IPV4)
                .iter()
                .map(|c| c.net.to_string())
                .collect()
        };
        for t in &tables {
            assert_eq!(order(t), order(t));
        }
        // Across instances the order is per-key. Four maps of 200 keys all
        // iterating identically under independent keys has probability far
        // below 2^-100; an unkeyed or shared-key hasher makes them equal.
        let o0 = order(&tables[0]);
        assert!(
            tables[1..].iter().any(|t| order(t) != o0),
            "all instances list in the same order: the map is not keyed per instance"
        );
    }

    const UPDATE_SIZE: &str = "Update this value when a size changes on purpose.";

    /// Sizes of what the RIB stores once per destination or per path. The
    /// build-time ceiling on `RibEntry` above stays; this pins the exact
    /// values so a change in either direction is seen, and each message says
    /// which planned scale change should move the value.
    #[test]
    #[cfg(target_pointer_width = "64")]
    fn type_sizes_64bit() {
        use std::mem::size_of;
        assert_eq!(
            size_of::<NlriChange>(),
            104,
            "NlriChange holds a packet::Nlri (72 B since Nlri::Ls is boxed, scale \
             step 4); no planned scale step changes it. {UPDATE_SIZE}"
        );
        assert_eq!(
            size_of::<RibEntry>(),
            80,
            "RibEntry is stored once per path for every peer; moving the nexthop into \
             the shared attribute allocation (scale step 11) should bring it to about \
             40 B, and the const ceiling next to RibEntry should be lowered then. \
             {UPDATE_SIZE}"
        );
        assert_eq!(
            size_of::<Destination>(),
            32,
            "Destination is a Vec<RibEntry> header + next_path_id + id; no planned \
             scale step changes it (step 5 changed the Vec capacity, not the header). \
             {UPDATE_SIZE}"
        );
        assert_eq!(
            size_of::<Path>(),
            56,
            "Path carries the nexthop (33 B); moving it into the shared attribute \
             allocation (scale step 11) should bring Path to about 24 B. {UPDATE_SIZE}"
        );
        assert_eq!(
            size_of::<(packet::Nlri, Destination)>(),
            104,
            "(Nlri, Destination) is one destination hash-map slot, Nlri 72 B + \
             Destination 32 B; no planned scale step changes it. {UPDATE_SIZE}"
        );
    }

    /// The `Vec<RibEntry>` of a destination with one path has room for just
    /// that path. Spare room would be the largest per-path cost with ~1 path
    /// per prefix.
    #[test]
    fn destination_vec_capacity_after_one_path() {
        let mut rt = Table::new(0);
        let net = nlri(192, 0, 2, 0, 24);
        rt.insert(
            source(1, 65001, 65000, 1),
            Family::IPV4,
            net.clone(),
            0,
            nh(),
            empty_attrs(),
            None,
            false,
            false,
            None,
            0,
        );
        let dest = rt
            .ribs
            .get(&Family::IPV4)
            .and_then(|rib| rib.destinations.get(&net))
            .expect("destination was inserted");
        assert_eq!(dest.entry.len(), 1);
        assert_eq!(
            dest.entry.capacity(),
            1,
            "insert_ordered() starts the Vec<RibEntry> at one slot (80 B, scale step 5) \
             and doubles it; Vec's own growth would start at 4 (320 B). {UPDATE_SIZE}"
        );
    }

    /// Inserts a path with LOCAL_PREF `pref`, and `pref` as its timestamp too
    /// so that `dest_prefs` can name it.
    fn insert_pref(
        rt: &mut Table,
        src: &Arc<Source>,
        net: &packet::Nlri,
        remote_id: u32,
        nexthop: Ipv4Addr,
        pref: u32,
    ) {
        let r = rt.insert(
            src.clone(),
            Family::IPV4,
            net.clone(),
            remote_id,
            Some(bgp::Nexthop::V4(nexthop)),
            attrs_with_local_pref(pref),
            None,
            false,
            false,
            None,
            pref,
        );
        assert!(r.as_changed().is_some());
    }

    fn v4_dest<'a>(rt: &'a Table, net: &packet::Nlri) -> &'a Destination {
        rt.ribs[&Family::IPV4]
            .destinations
            .get(net)
            .expect("destination exists")
    }

    /// The LOCAL_PREFs of the paths of `net`, in stored order.
    fn dest_prefs(rt: &Table, net: &packet::Nlri) -> Vec<u32> {
        v4_dest(rt, net).entry.iter().map(|e| e.timestamp).collect()
    }

    /// A destination with paths of LOCAL_PREF 104, 103 .. 101, best first,
    /// from peers 4, 3 .. 1, each with nexthop 192.0.2.<peer>. Its Vec is
    /// full, so any growth beyond the paths it holds changes the capacity.
    fn full_dest_of_four(net: &packet::Nlri) -> (Table, Vec<Arc<Source>>) {
        let mut rt = Table::new(0);
        let peers: Vec<_> = (1..=4u8)
            .map(|p| source(p, 65000 + u32::from(p), 65000, p))
            .collect();
        for (p, src) in (1..=4u8).zip(&peers) {
            let nexthop = Ipv4Addr::new(192, 0, 2, p);
            insert_pref(&mut rt, src, net, 0, nexthop, 100 + u32::from(p));
        }
        assert_eq!(dest_prefs(&rt, net), [104, 103, 102, 101]);
        assert_eq!(v4_dest(&rt, net).entry.capacity(), 4);
        (rt, peers)
    }

    /// The Vec doubles from one slot (1, 2, 4, 8 ..) as paths are added,
    /// wherever they land in the order, and the paths stay ordered best first.
    #[test]
    fn destination_vec_doubles_from_one_slot() {
        const N: u32 = 40;
        let net = nlri(192, 0, 2, 0, 24);
        let nexthop = Ipv4Addr::new(192, 0, 2, 1);
        let ascending: Vec<u32> = (0..N).map(|i| 100 + i).collect();
        let descending: Vec<u32> = ascending.iter().rev().copied().collect();
        // 7 and 40 are coprime, so this is a permutation.
        let mixed: Vec<u32> = (0..N).map(|i| 100 + i * 7 % N).collect();
        for add_path in [false, true] {
            for (name, prefs) in [
                ("new path best", &ascending),
                ("new path last", &descending),
                ("mixed", &mixed),
            ] {
                let mut rt = Table::new(0);
                let mut expected: Vec<u32> = Vec::new();
                for (i, &pref) in (1..=N as u8).zip(prefs) {
                    // N peers with one path each, or one peer with N path IDs.
                    let (peer, id) = if add_path { (1, u32::from(i)) } else { (i, 0) };
                    let src = source(peer, 65000 + u32::from(peer), 65000, peer);
                    insert_pref(&mut rt, &src, &net, id, nexthop, pref);
                    expected.push(pref);
                    expected.sort_unstable_by(|a, b| b.cmp(a));

                    let what = format!("{name}, add_path={add_path}, path {i}");
                    let entry = &v4_dest(&rt, &net).entry;
                    assert_eq!(entry.len(), usize::from(i), "{what}");
                    assert_eq!(entry.capacity(), entry.len().next_power_of_two(), "{what}");
                    assert_eq!(dest_prefs(&rt, &net), expected, "{what}");
                }
            }
        }
    }

    /// Replacing a path, and withdrawing one of several paths and announcing
    /// it again, reuse the slot: same allocation, same capacity.
    #[test]
    fn destination_vec_not_reallocated_by_replace_or_reannounce() {
        let net = nlri(192, 0, 2, 0, 24);
        let (mut rt, peers) = full_dest_of_four(&net);
        let buf = v4_dest(&rt, &net).entry.as_ptr();
        let check = |rt: &Table, what: &str| {
            let entry = &v4_dest(rt, &net).entry;
            assert_eq!(entry.capacity(), 4, "{what}");
            assert_eq!(entry.as_ptr(), buf, "{what}: moved");
        };

        for (p, src) in (1..=4u8).zip(&peers) {
            let nexthop = Ipv4Addr::new(192, 0, 2, p);
            let pref = 100 + u32::from(p);
            // To the best place, to the last place, and back to its own.
            insert_pref(&mut rt, src, &net, 0, nexthop, 200);
            assert_eq!(dest_prefs(&rt, &net)[0], 200);
            check(&rt, &format!("peer {p} replaced as best"));
            insert_pref(&mut rt, src, &net, 0, nexthop, 50);
            assert_eq!(dest_prefs(&rt, &net)[3], 50);
            check(&rt, &format!("peer {p} replaced as last"));
            insert_pref(&mut rt, src, &net, 0, nexthop, pref);
            check(&rt, &format!("peer {p} replaced as before"));

            let (change, _) = rt.remove(src.clone(), Family::IPV4, net.clone(), 0, None);
            assert!(change.is_some());
            assert_eq!(v4_dest(&rt, &net).entry.len(), 3);
            check(&rt, &format!("peer {p} withdrawn"));
            insert_pref(&mut rt, src, &net, 0, nexthop, pref);
            assert_eq!(dest_prefs(&rt, &net), [104, 103, 102, 101]);
            check(&rt, &format!("peer {p} announced again"));
        }
    }

    /// Repositioning after a nexthop or LLGR stale change puts back only what
    /// it took out, so it never grows or moves the Vec.
    #[test]
    fn destination_vec_not_reallocated_by_reposition() {
        let net = nlri(192, 0, 2, 0, 24);
        let (mut rt, peers) = full_dest_of_four(&net);
        let buf = v4_dest(&rt, &net).entry.as_ptr();
        let check = |rt: &Table, order: [u32; 4]| {
            let entry = &v4_dest(rt, &net).entry;
            assert_eq!(dest_prefs(rt, &net), order);
            assert_eq!(entry.capacity(), 4);
            assert_eq!(entry.as_ptr(), buf, "moved");
        };

        let best_nexthop = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 4));
        rt.update_nexthop_validity(best_nexthop, false);
        check(&rt, [103, 102, 101, 104]);
        rt.update_nexthop_validity(best_nexthop, true);
        check(&rt, [104, 103, 102, 101]);

        rt.restale_llgr(peers[3].remote_addr, Family::IPV4);
        check(&rt, [103, 102, 101, 104]);
    }

    /// `Nlri::Ls` holds a `Box<BgpLsNlri>` (scale step 4). As a destination
    /// key it must behave like any other: a key built separately (another
    /// box, another address) finds the same destination, replaces the same
    /// path, and withdraws it.
    #[test]
    fn ls_destination_insert_replace_withdraw() {
        use packet::ls;
        let ls_net = |identifier: u64| {
            packet::Nlri::Ls(Box::new(ls::BgpLsNlri::Node(ls::BgpLsNodeNlri {
                protocol_id: ls::PROTOCOL_ISIS_L2,
                identifier,
                local_node: ls::NodeDescriptor {
                    asn: Some(65001),
                    igp_router_id: Some(vec![0x01, 0x02, 0x03, 0x04, 0x05, 0x06]),
                    ..Default::default()
                },
            })))
        };
        let src1 = source(1, 65001, 65000, 1);
        let src2 = source(2, 65002, 65000, 2);
        let counter1 = Arc::new(AtomicU64::new(0));
        let mut rt = Table::new(0);
        let ins = |rt: &mut Table, src: &Arc<Source>, net: packet::Nlri| {
            let limit = Arc::ptr_eq(src, &src1).then_some((10, &counter1));
            rt.insert(
                src.clone(),
                Family::LS,
                net,
                0,
                nh(),
                empty_attrs(),
                None,
                false,
                false,
                limit,
                0,
            )
        };

        let r = ins(&mut rt, &src1, ls_net(1));
        let change = r.as_changed().expect("new LS destination");
        assert_eq!(change.family, Family::LS);
        assert_eq!(change.net, ls_net(1));
        assert!(change.best_changed);
        assert!(ins(&mut rt, &src1, ls_net(2)).as_changed().is_some());
        // Same peer, same key built again: a replacement, not a new prefix.
        ins(&mut rt, &src1, ls_net(1));
        assert_eq!(counter1.load(Ordering::Relaxed), 2, "two distinct LS keys");
        // A second peer joins the same destination.
        assert!(ins(&mut rt, &src2, ls_net(1)).as_changed().is_some());

        let dests: Vec<_> = rt
            .destinations(TableQuery::Global, Family::LS, vec![], false)
            .collect();
        assert_eq!(dests.len(), 2);
        let d1 = dests.iter().find(|d| d.net == ls_net(1)).expect("dest 1");
        assert_eq!(d1.paths.len(), 2);
        let loc_rib = rt.collect_loc_rib_paths(&Family::LS);
        assert_eq!(loc_rib.len(), 2);
        assert!(loc_rib.iter().all(|c| c.family == Family::LS));

        // Withdraws, each with a freshly built key.
        assert!(rt.remove(src2, Family::LS, ls_net(1), 0, None).0.is_some());
        assert!(
            rt.remove(src1.clone(), Family::LS, ls_net(1), 0, None)
                .0
                .is_some()
        );
        assert!(
            rt.remove(src1.clone(), Family::LS, ls_net(1), 0, None)
                .0
                .is_none()
        );
        let left: Vec<_> = rt
            .destinations(TableQuery::Global, Family::LS, vec![], false)
            .map(|d| d.net)
            .collect();
        assert_eq!(left, vec![ls_net(2)]);
        assert!(rt.remove(src1, Family::LS, ls_net(2), 0, None).0.is_some());
        assert!(rt.collect_loc_rib_paths(&Family::LS).is_empty());
    }
}

// Test seams. They live at the end of the file and change only types, so
// that no line of production code moves (panic locations stay the same) and
// a non-test build is unchanged: outside `cfg(test)` they are the std types.

/// The summary words of `IdAllocator` (`full`).
#[cfg(not(test))]
type SummaryWords = Vec<u64>;
#[cfg(test)]
use test_hooks::SummaryWords;

/// The per-peer prefix counter shared by all shards.
#[cfg(not(test))]
use std::sync::atomic::AtomicU64;
#[cfg(test)]
use test_hooks::AtomicU64;

#[cfg(test)]
mod test_hooks {
    use std::cell::{Cell, RefCell};
    use std::ops::{Deref, DerefMut, Index, IndexMut, RangeTo};
    use std::sync::atomic::Ordering;

    type Hook = Box<dyn FnOnce()>;

    thread_local! {
        static AFTER_NEXT_LOAD: RefCell<Option<Hook>> = const { RefCell::new(None) };
        static SUMMARY_READS: Cell<u64> = const { Cell::new(0) };
    }

    /// `Vec<u64>` that counts, per thread, the words read by `full[i]`.
    /// `IdAllocator::alloc` reads `full` only that way in its search loop.
    #[derive(Default)]
    pub(super) struct SummaryWords(Vec<u64>);

    impl SummaryWords {
        pub(super) fn new() -> Self {
            Self(Vec::new())
        }
    }

    impl Deref for SummaryWords {
        type Target = Vec<u64>;
        fn deref(&self) -> &Vec<u64> {
            &self.0
        }
    }

    impl DerefMut for SummaryWords {
        fn deref_mut(&mut self) -> &mut Vec<u64> {
            &mut self.0
        }
    }

    impl Index<usize> for SummaryWords {
        type Output = u64;
        fn index(&self, i: usize) -> &u64 {
            SUMMARY_READS.with(|c| c.set(c.get() + 1));
            &self.0[i]
        }
    }

    /// Used by `check_invariants`; not counted.
    impl Index<RangeTo<usize>> for SummaryWords {
        type Output = [u64];
        fn index(&self, r: RangeTo<usize>) -> &[u64] {
            &self.0[r]
        }
    }

    impl IndexMut<usize> for SummaryWords {
        fn index_mut(&mut self, i: usize) -> &mut u64 {
            &mut self.0[i]
        }
    }

    /// Summary words read through `SummaryWords[i]` on this thread so far.
    pub(super) fn summary_reads() -> u64 {
        SUMMARY_READS.with(Cell::get)
    }

    /// `std::sync::atomic::AtomicU64` with a hook: `set_after_next_load`
    /// runs a closure right after the next `load` on this thread returns.
    #[derive(Debug, Default)]
    pub struct AtomicU64(std::sync::atomic::AtomicU64);

    impl AtomicU64 {
        pub const fn new(v: u64) -> Self {
            Self(std::sync::atomic::AtomicU64::new(v))
        }
        pub fn load(&self, order: Ordering) -> u64 {
            let v = self.0.load(order);
            if let Some(f) = AFTER_NEXT_LOAD.with(|h| h.borrow_mut().take()) {
                f();
            }
            v
        }
        pub fn store(&self, v: u64, order: Ordering) {
            self.0.store(v, order)
        }
        pub fn fetch_add(&self, v: u64, order: Ordering) -> u64 {
            self.0.fetch_add(v, order)
        }
        pub fn compare_exchange_weak(
            &self,
            current: u64,
            new: u64,
            success: Ordering,
            failure: Ordering,
        ) -> Result<u64, u64> {
            self.0.compare_exchange_weak(current, new, success, failure)
        }
    }

    /// Runs `f` once, on this thread, right after the next prefix-counter
    /// load returns. In `Table::insert` for a new prefix that load is the
    /// vacant-entry check, so `f` runs inside the window before step 3 and
    /// can move the shared counter as another shard could.
    pub(super) fn set_after_next_load(f: impl FnOnce() + 'static) {
        AFTER_NEXT_LOAD.with(|h| *h.borrow_mut() = Some(Box::new(f)));
    }
}
