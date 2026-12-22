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

//! Loads the parts of the config file that the gRPC API can also change:
//! peer groups, policies, dynamic neighbors and neighbors. Each part goes
//! through the same `Global` method as the matching gRPC handler.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::PathBuf;
use std::str::FromStr;

use tokio::net::TcpStream;
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::mpsc;

use crate::config;
use crate::convert;
use crate::error::Error;
use crate::rib_shards::RibShards;
use rustybgp_kernel as kernel;
use rustybgp_packet as packet;

use super::{GlobalHandle, PeerGroup, PeerParams, TableHandle};

pub(super) async fn apply_peer_policy_config(
    global: &GlobalHandle,
    tables: &TableHandle,
    active_tx: &mpsc::UnboundedSender<TcpStream>,
    config: &config::BgpConfig,
) -> Result<(), Error> {
    {
        let mut server = global.write().await;

        for pg in config.peer_groups.iter().flatten() {
            if let Some(name) = pg.config.as_ref().and_then(|x| x.peer_group_name.clone())
                && let Err(e) = server.add_peer_group(name.clone(), PeerGroup::from(pg))
            {
                log::warn!("skipping peer group {name}: {e:?}");
            }
        }

        let (ptable, (import, export)) = convert::policy_table_from_config(config)?;
        server.replace_policies(tables, ptable, import, export)?;

        for n in config.dynamic_neighbors.iter().flatten() {
            let Some((prefix, name)) = n
                .config
                .as_ref()
                .and_then(|c| c.prefix.as_deref().zip(c.peer_group.as_deref()))
            else {
                log::warn!("skipping dynamic neighbor without prefix or peer group");
                continue;
            };
            let Ok(net) = packet::IpNet::from_str(prefix) else {
                log::warn!("skipping dynamic neighbor {prefix}: invalid prefix");
                continue;
            };
            if let Err(e) = server.add_dynamic_neighbor(name, net) {
                log::warn!("skipping dynamic neighbor {prefix}: {e:?}");
            }
        }
    }

    // Resolve params outside the write lock so that async NDP lookups
    // for unnumbered peers (neighbor-interface) do not hold the lock.
    let mut resolved: Vec<(PeerParams, Option<String>)> = Vec::new();
    for p in config.neighbors.iter().flatten() {
        match PeerParams::try_from(p) {
            Ok(mut params) => {
                if let Some(ifname) = params.neighbor_interface.as_deref() {
                    match kernel::get_link_local_neighbor(ifname).await {
                        Ok(ll) => params.remote_addr = IpAddr::V6(ll),
                        Err(e) => {
                            log::warn!("skipping unnumbered peer {ifname}: NDP lookup failed: {e}");
                            continue;
                        }
                    }
                }
                let pg = p.config.as_ref().and_then(|c| c.peer_group.clone());
                resolved.push((params, pg));
            }
            Err(e) => log::warn!("skipping invalid peer config: {}", e),
        }
    }
    let mut server = global.write().await;
    for (params, pg_name) in resolved {
        if let Err(e) = server.add_static_peer(params, pg_name.as_deref(), Some(active_tx.clone()))
        {
            log::error!("failed to add peer from config: {}", e);
        }
    }
    Ok(())
}

/// Reloads the config file at `path` on SIGHUP. `current` is the config
/// loaded at startup. Each reload compares the new file with the config that
/// runs now, as GoBGP does, and applies only what changed.
///
/// Reloaded: policies (defined sets, policy definitions and the global
/// apply-policy), and added or deleted neighbors, peer groups and dynamic
/// neighbors. A changed neighbor or peer group, an unnumbered neighbor and
/// the other sections are not applied; a warning is logged instead. That
/// includes `global.config.rib-shards`: the shard count is fixed at startup
/// (`rib_shards` is the running one, named in the warning). Routes
/// already in the tables are not re-evaluated with new policies; a soft reset
/// applies them.
pub(super) fn spawn_reloader(
    global: GlobalHandle,
    tables: TableHandle,
    active_tx: mpsc::UnboundedSender<TcpStream>,
    path: PathBuf,
    mut current: config::BgpConfig,
    rib_shards: RibShards,
) {
    let mut hup = match signal(SignalKind::hangup()) {
        Ok(s) => s,
        Err(e) => {
            log::error!("failed to install the SIGHUP handler: {e}");
            return;
        }
    };
    tokio::spawn(async move {
        while hup.recv().await.is_some() {
            log::info!("reloading config file {}", path.display());
            let new = match config::read_from_file(&path) {
                Ok(c) => c,
                Err(e) => {
                    log::warn!("failed to read config file {}: {e}", path.display());
                    continue;
                }
            };
            let old = std::mem::take(&mut current);
            current = reload(&global, &tables, &active_tx, &rib_shards, old, new).await;
        }
    });
}

fn global_apply_policy(c: &config::BgpConfig) -> Option<&config::generate::ApplyPolicy> {
    c.global.as_ref().and_then(|g| g.apply_policy.as_ref())
}

fn policy_changed(old: &config::BgpConfig, new: &config::BgpConfig) -> bool {
    old.defined_sets != new.defined_sets
        || old.policy_definitions != new.policy_definitions
        || global_apply_policy(old) != global_apply_policy(new)
}

fn global_config_mut(c: &mut config::BgpConfig) -> Option<&mut config::generate::GlobalConfig> {
    c.global.as_mut().and_then(|g| g.config.as_mut())
}

/// Returns a warning for each section that differs between `old` and `new`
/// but is not reloaded. `rib_shards` is the shard count that runs now.
fn not_reloaded(
    old: &mut config::BgpConfig,
    new: &mut config::BgpConfig,
    rib_shards: &RibShards,
) -> Vec<String> {
    let mut warnings = Vec::new();
    // The shard count is startup-only and gets its own warning that names
    // the running value.
    let take_shards =
        |c: &mut config::BgpConfig| global_config_mut(c).and_then(|g| g.rib_shards.take());
    let (old_shards, new_shards) = (take_shards(old), take_shards(new));
    if let Some(w) = rib_shards.reload_warning(old_shards, new_shards) {
        warnings.push(w);
    }
    // global is compared without apply-policy, which is reloaded.
    let take = |c: &mut config::BgpConfig| c.global.as_mut().and_then(|g| g.apply_policy.take());
    let (old_ap, new_ap) = (take(old), take(new));
    let mut changed = Vec::new();
    if old.global != new.global {
        changed.push("global");
    }
    if let Some(g) = old.global.as_mut() {
        g.apply_policy = old_ap;
    }
    if let Some(g) = new.global.as_mut() {
        g.apply_policy = new_ap;
    }
    if let Some(g) = global_config_mut(old) {
        g.rib_shards = old_shards;
    }
    if let Some(g) = global_config_mut(new) {
        g.rib_shards = new_shards;
    }
    if old.rpki_servers != new.rpki_servers {
        changed.push("rpki-servers");
    }
    if old.bmp_servers != new.bmp_servers {
        changed.push("bmp-servers");
    }
    if old.vrfs != new.vrfs {
        changed.push("vrfs");
    }
    if old.mrt_dump != new.mrt_dump {
        changed.push("mrt-dump");
    }
    if old.zebra != new.zebra {
        changed.push("zebra");
    }
    if old.collector != new.collector {
        changed.push("collector");
    }
    for section in changed {
        warnings.push(format!(
            "{section} is changed; it is not applied until restart"
        ));
    }
    warnings
}

fn is_unnumbered(n: &config::generate::Neighbor) -> bool {
    n.config
        .as_ref()
        .is_some_and(|c| c.neighbor_interface.is_some())
}

fn neighbor_address(n: &config::generate::Neighbor) -> Option<IpAddr> {
    n.config.as_ref().and_then(|c| c.neighbor_address)
}

fn peer_group_name(pg: &config::generate::PeerGroup) -> Option<&str> {
    pg.config
        .as_ref()
        .and_then(|c| c.peer_group_name.as_deref())
}

/// Returns the (peer group, prefix) pair of a dynamic neighbor.
fn dynamic_neighbor_key(n: &config::generate::DynamicNeighbor) -> Option<(String, String)> {
    let c = n.config.as_ref()?;
    Some((c.peer_group.clone()?, c.prefix.clone()?))
}

/// Applies the difference between `old`, the config that runs now, and
/// `new`, and returns the config that runs after the reload. An entry that
/// failed to be added is left out of the result, so the next reload tries
/// it again. A changed entry is not applied and the result keeps the old
/// one.
async fn reload(
    global: &GlobalHandle,
    tables: &TableHandle,
    active_tx: &mpsc::UnboundedSender<TcpStream>,
    rib_shards: &RibShards,
    old: config::BgpConfig,
    mut new: config::BgpConfig,
) -> config::BgpConfig {
    let mut applied = old;
    // `applied` keeps the old global section, rib-shards included: the
    // shard count is never changed at runtime, and a later reload back to
    // the startup value is silent.
    for w in not_reloaded(&mut applied, &mut new, rib_shards) {
        log::warn!("{w}");
    }

    // Unnumbered neighbors are not reloaded.
    let (old_unnumbered, old_neighbors): (Vec<_>, Vec<_>) = applied
        .neighbors
        .take()
        .unwrap_or_default()
        .into_iter()
        .partition(is_unnumbered);
    let (new_unnumbered, new_neighbors): (Vec<_>, Vec<_>) = new
        .neighbors
        .take()
        .unwrap_or_default()
        .into_iter()
        .partition(is_unnumbered);
    if old_unnumbered != new_unnumbered {
        log::warn!("unnumbered neighbors are changed; they are not applied until restart");
    }
    let mut neighbors = old_unnumbered;
    let old_neighbors: BTreeMap<_, _> = old_neighbors
        .into_iter()
        .filter_map(|n| Some((neighbor_address(&n)?, n)))
        .collect();
    let mut new_neighbors: BTreeMap<_, _> = new_neighbors
        .into_iter()
        .filter_map(|n| Some((neighbor_address(&n)?, n)))
        .collect();

    let old_groups: BTreeMap<_, _> = applied
        .peer_groups
        .take()
        .unwrap_or_default()
        .into_iter()
        .filter_map(|pg| Some((peer_group_name(&pg)?.to_string(), pg)))
        .collect();
    let mut new_groups: BTreeMap<_, _> = new
        .peer_groups
        .take()
        .unwrap_or_default()
        .into_iter()
        .filter_map(|pg| Some((peer_group_name(&pg)?.to_string(), pg)))
        .collect();
    let mut groups = Vec::new();

    let old_dynamic: BTreeMap<_, _> = applied
        .dynamic_neighbors
        .take()
        .unwrap_or_default()
        .into_iter()
        .filter_map(|n| Some((dynamic_neighbor_key(&n)?, n)))
        .collect();
    let mut new_dynamic: BTreeMap<_, _> = new
        .dynamic_neighbors
        .take()
        .unwrap_or_default()
        .into_iter()
        .filter_map(|n| Some((dynamic_neighbor_key(&n)?, n)))
        .collect();
    let mut dynamic = Vec::new();

    let mut server = global.write().await;
    // Selection Deferral outputs of deleted neighbors, applied once the
    // global lock is released (`process_restarting_outputs` takes it).
    let mut deferral = Vec::new();
    // PERF-C05: the Peers taken out, whose helper state is purged and whose
    // sessions are closed once the global lock is released.
    let mut removed = Vec::new();

    // Delete first, so that the policies of a deleted neighbor do not
    // block a new policy table that no longer has them.
    for (addr, n) in old_neighbors {
        match new_neighbors.remove(&addr) {
            None => match server.delete_peer(addr) {
                Ok((peer, out)) => {
                    removed.push(peer);
                    deferral.extend(out);
                    log::info!("neighbor {addr} is deleted");
                }
                Err(e) => log::warn!("failed to delete neighbor {addr}: {e:?}"),
            },
            Some(new) => {
                if new != n {
                    log::warn!("neighbor {addr} is changed; it is not applied until restart");
                }
                neighbors.push(n);
            }
        }
    }
    for ((pg, prefix), n) in old_dynamic {
        if new_dynamic.remove(&(pg.clone(), prefix.clone())).is_some() {
            dynamic.push(n);
            continue;
        }
        let r = packet::IpNet::from_str(&prefix)
            .map_err(|_| Error::InvalidArgument("invalid prefix".to_string()))
            .and_then(|net| server.delete_dynamic_neighbor(&pg, net));
        match r {
            Ok(kept) => {
                // SEC-C10: the kept dynamic neighbors the range admitted.
                removed.extend(kept);
                log::info!("dynamic neighbor {prefix} in {pg} is deleted");
            }
            Err(e) => log::warn!("failed to delete dynamic neighbor {prefix} in {pg}: {e:?}"),
        }
    }
    for (name, pg) in old_groups {
        match new_groups.remove(&name) {
            None => match server.delete_peer_group(&name) {
                Ok(()) => log::info!("peer group {name} is deleted"),
                Err(e) => {
                    log::warn!("failed to delete peer group {name}: {e:?}");
                    if server.peer_group.contains_key(&name) {
                        groups.push(pg);
                    }
                }
            },
            Some(new) => {
                if new != pg {
                    log::warn!("peer group {name} is changed; it is not applied until restart");
                }
                groups.push(pg);
            }
        }
    }

    if policy_changed(&applied, &new) {
        let r = convert::policy_table_from_config(&new).and_then(|(ptable, (import, export))| {
            server.replace_policies(tables, ptable, import, export)
        });
        match r {
            Ok(()) => {
                log::info!("policies are updated");
                applied.defined_sets = new.defined_sets.take();
                applied.policy_definitions = new.policy_definitions.take();
                if let (Some(a), Some(n)) = (applied.global.as_mut(), new.global.as_mut()) {
                    a.apply_policy = n.apply_policy.take();
                }
            }
            Err(e) => log::warn!("failed to update policies: {e:?}"),
        }
    }

    for (name, pg) in new_groups {
        match server.add_peer_group(name.clone(), PeerGroup::from(&pg)) {
            Ok(()) => {
                log::info!("peer group {name} is added");
                groups.push(pg);
            }
            Err(e) => log::warn!("failed to add peer group {name}: {e:?}"),
        }
    }
    for ((pg, prefix), n) in new_dynamic {
        let r = packet::IpNet::from_str(&prefix)
            .map_err(|_| Error::InvalidArgument("invalid prefix".to_string()))
            .and_then(|net| server.add_dynamic_neighbor(&pg, net));
        match r {
            Ok(()) => {
                log::info!("dynamic neighbor {prefix} in {pg} is added");
                dynamic.push(n);
            }
            Err(e) => log::warn!("failed to add dynamic neighbor {prefix} in {pg}: {e:?}"),
        }
    }
    for (addr, n) in new_neighbors {
        let pg = n.config.as_ref().and_then(|c| c.peer_group.as_deref());
        let r = PeerParams::try_from(&n)
            .map_err(|e| Error::InvalidArgument(e.to_string()))
            .and_then(|params| server.add_static_peer(params, pg, Some(active_tx.clone())));
        match r {
            Ok(()) => {
                log::info!("neighbor {addr} is added");
                neighbors.push(n);
            }
            Err(e) => log::warn!("failed to add neighbor {addr}: {e:?}"),
        }
    }
    drop(server);
    for peer in removed {
        peer.finish(tables).await;
    }
    super::process_restarting_outputs(deferral, global, tables).await;

    applied.neighbors = (!neighbors.is_empty()).then_some(neighbors);
    applied.peer_groups = (!groups.is_empty()).then_some(groups);
    applied.dynamic_neighbors = (!dynamic.is_empty()).then_some(dynamic);
    applied
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::event::Global;
    use crate::rib_shards::RibShardsSource;
    use crate::table_manager::TableManager;

    struct Env {
        global: GlobalHandle,
        tables: TableHandle,
        active_tx: mpsc::UnboundedSender<TcpStream>,
        rib_shards: RibShards,
    }

    impl Env {
        fn new() -> Self {
            Self::with_rib_shards(RibShards {
                count: 1,
                source: RibShardsSource::Default,
                overridden_config: None,
            })
        }

        fn with_rib_shards(rib_shards: RibShards) -> Self {
            let (tx, _rx) = mpsc::unbounded_channel();
            let (bfd_tx, _bfd_rx) = mpsc::unbounded_channel();
            let (active_tx, _) = mpsc::unbounded_channel();
            Env {
                global: Arc::new(tokio::sync::RwLock::new(Global::new(tx, bfd_tx))),
                tables: Arc::new(TableManager::new(rib_shards.count)),
                active_tx,
                rib_shards,
            }
        }

        async fn reload(&self, old: config::BgpConfig, new: &str) -> config::BgpConfig {
            reload(
                &self.global,
                &self.tables,
                &self.active_tx,
                &self.rib_shards,
                old,
                conf(new),
            )
            .await
        }
    }

    const GLOBAL: &str = r#"
[global.config]
as = 65001
router-id = "192.0.2.1"
"#;

    fn conf(body: &str) -> config::BgpConfig {
        toml::from_str(&format!("{GLOBAL}{body}")).unwrap()
    }

    // Passive, so that the tests do not try to connect.
    fn neighbor(addr: &str, extra: &str) -> String {
        format!(
            r#"
[[neighbors]]
[neighbors.config]
neighbor-address = "{addr}"
peer-as = 65002
[neighbors.transport.config]
passive-mode = true
{extra}
"#
        )
    }

    fn policies(import_policy: &str, statement: &str) -> String {
        format!(
            r#"
[global.apply-policy.config]
import-policy-list = ["{import_policy}"]

[[policy-definitions]]
name = "p1"
[[policy-definitions.statements]]
name = "{statement}"
"#
        )
    }

    fn import_statement(tables: &TableHandle) -> String {
        tables.import_policy.load_full().unwrap().policies[0].statements[0]
            .name
            .to_string()
    }

    fn addrs(c: &config::BgpConfig) -> Vec<IpAddr> {
        c.neighbors
            .iter()
            .flatten()
            .filter_map(neighbor_address)
            .collect()
    }

    async fn peers(env: &Env) -> Vec<IpAddr> {
        let mut v: Vec<_> = env.global.read().await.peers.keys().copied().collect();
        v.sort();
        v
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[tokio::test]
    async fn reload_policies() {
        let env = Env::new();
        let c = env.reload(conf(""), &policies("p1", "s1")).await;
        assert_eq!(import_statement(&env.tables), "s1");

        // No change: the assignment is not rebuilt.
        let before = env.tables.import_policy.load_full().unwrap();
        let c = env.reload(c, &policies("p1", "s1")).await;
        assert!(Arc::ptr_eq(
            &before,
            &env.tables.import_policy.load_full().unwrap()
        ));

        let c = env.reload(c, &policies("p1", "s2")).await;
        assert_eq!(import_statement(&env.tables), "s2");

        // An unknown policy name fails; the policies and the returned
        // config stay as they were.
        let c = env.reload(c, &policies("p9", "s3")).await;
        assert_eq!(import_statement(&env.tables), "s2");
        assert_eq!(c, conf(&policies("p1", "s2")));
    }

    #[tokio::test]
    async fn reload_neighbors() {
        let env = Env::new();
        let c = env
            .reload(
                conf(""),
                &(neighbor("10.0.0.1", "") + &neighbor("10.0.0.2", "")),
            )
            .await;
        assert_eq!(peers(&env).await, vec![ip("10.0.0.1"), ip("10.0.0.2")]);

        // Delete .1, change .2, add .3. The change is not applied.
        let changed = "[neighbors.timers.config]\nhold-time = 30.0\n";
        let c = env
            .reload(
                c,
                &(neighbor("10.0.0.2", changed) + &neighbor("10.0.0.3", "")),
            )
            .await;
        assert_eq!(peers(&env).await, vec![ip("10.0.0.2"), ip("10.0.0.3")]);
        let mut a = addrs(&c);
        a.sort();
        assert_eq!(a, vec![ip("10.0.0.2"), ip("10.0.0.3")]);
        let old = conf(&neighbor("10.0.0.2", "")).neighbors.unwrap().remove(0);
        assert!(c.neighbors.iter().flatten().any(|n| *n == old));

        // A neighbor that cannot be added is left out of the result, so the
        // next reload tries it again.
        let bad = "[neighbors.apply-policy.config]\nexport-policy-list = [\"none\"]\n";
        let c = env.reload(c, &neighbor("10.0.0.4", bad)).await;
        assert_eq!(peers(&env).await, Vec::<IpAddr>::new());
        assert!(addrs(&c).is_empty());
    }

    #[tokio::test]
    async fn reload_delete_never_established_gr_peer_leaves_deferral() {
        // RFC 4724 §4.1 (E4): a neighbor deleted by a reload is no longer
        // awaited by our Selection Deferral. Peers {.1, .2}, neither ever
        // established: deleting .1 leaves .2 pending, deleting .2 ends the
        // deferral (no timer left). The reload takes the global lock; the
        // deferral outputs run after it is released, so nothing deadlocks.
        let env = Env::new();
        let gr = r#"
[neighbors.graceful-restart.config]
enabled = true
[[neighbors.afi-safis]]
[neighbors.afi-safis.config]
afi-safi-name = "ipv4-unicast"
[neighbors.afi-safis.mp-graceful-restart.config]
enabled = true
"#;
        let c = env
            .reload(
                conf(""),
                &(neighbor("10.0.0.1", gr) + &neighbor("10.0.0.2", gr)),
            )
            .await;
        assert_eq!(peers(&env).await, vec![ip("10.0.0.1"), ip("10.0.0.2")]);
        let (gr_peers, _) = env.global.read().await.selection_deferral_peers();
        assert_eq!(gr_peers.len(), 2);
        super::super::start_selection_deferral(
            &env.global,
            &env.tables,
            gr_peers,
            Some(std::time::Duration::from_secs(360)),
        )
        .await;

        let timeout = std::time::Duration::from_secs(5);
        let c = tokio::time::timeout(timeout, env.reload(c, &neighbor("10.0.0.2", gr)))
            .await
            .expect("reload deadlocked");
        assert!(env.global.read().await.selection_deferral.is_some());
        tokio::time::timeout(timeout, env.reload(c, ""))
            .await
            .expect("reload deadlocked");
        let g = env.global.read().await;
        assert!(
            g.selection_deferral.is_none(),
            "deleted neighbors still pending in the deferral"
        );
        assert!(g.selection_deferral_timer.is_none());
        assert_eq!(env.tables.deferring_shards(packet::Family::IPV4), 0);
    }

    #[tokio::test]
    async fn reload_purges_deleted_neighbor_without_the_global_lock() {
        // PERF-C05 (K2): a reload that deletes a neighbor waits for the
        // neighbor's teardown gate (held here, as by a long route removal)
        // without the global lock.
        let env = Env::new();
        let c = env.reload(conf(""), &neighbor("192.0.2.2", "")).await;
        let context = env.global.read().await.peers[&ip("192.0.2.2")]
            .context
            .clone();
        let gate = super::super::teardown_gate(&context);
        let held = gate.lock().await;
        let r = env.reload(c, "");
        tokio::pin!(r);
        let wait = std::time::Duration::from_millis(100);
        assert!(
            tokio::time::timeout(wait, &mut r).await.is_err(),
            "the reload did not wait for the teardown gate"
        );
        assert!(
            env.global.try_write().is_ok(),
            "the global lock is held while waiting for the neighbor's teardown gate"
        );
        drop(held);
        tokio::time::timeout(std::time::Duration::from_secs(5), r)
            .await
            .expect("reload stuck after the gate was released");
        assert!(peers(&env).await.is_empty());
    }

    #[tokio::test]
    async fn reload_peer_groups_and_dynamic_neighbors() {
        let group = |name: &str| {
            format!(
                "\n[[peer-groups]]\n[peer-groups.config]\npeer-group-name = \"{name}\"\npeer-as = 65002\n"
            )
        };
        let dynamic = |pg: &str| {
            format!(
                "\n[[dynamic-neighbors]]\n[dynamic-neighbors.config]\nprefix = \"10.1.0.0/16\"\npeer-group = \"{pg}\"\n"
            )
        };
        let env = Env::new();
        let c = env.reload(conf(""), &(group("g1") + &dynamic("g1"))).await;
        assert_eq!(
            env.global.read().await.peer_group["g1"].dynamic_peers.len(),
            1
        );

        // Move the prefix to a new group and delete the old group.
        let c = env.reload(c, &(group("g2") + &dynamic("g2"))).await;
        {
            let g = env.global.read().await;
            assert!(!g.peer_group.contains_key("g1"));
            assert_eq!(g.peer_group["g2"].dynamic_peers.len(), 1);
        }
        assert_eq!(c, conf(&(group("g2") + &dynamic("g2"))));
    }

    #[tokio::test]
    async fn reload_deletes_neighbor_before_its_policy() {
        let p1 = "\n[[policy-definitions]]\nname = \"p1\"\n[[policy-definitions.statements]]\nname = \"s1\"\n";
        let export = "[neighbors.apply-policy.config]\nexport-policy-list = [\"p1\"]\n";
        let env = Env::new();
        let c = env
            .reload(conf(""), &(neighbor("10.0.0.1", export) + p1))
            .await;
        assert_eq!(peers(&env).await, vec![ip("10.0.0.1")]);

        // The neighbor and the only policy it uses are removed together.
        let c = env.reload(c, "").await;
        assert!(peers(&env).await.is_empty());
        assert!(
            env.global
                .read()
                .await
                .ptable
                .iter_policies("p1".to_string())
                .next()
                .is_none()
        );
        assert_eq!(c, conf(""));
    }

    // --- global.config.rib-shards is startup-only ---

    fn shards(n: u16) -> String {
        format!("rib-shards = {n}\n")
    }

    fn rib_shards_of(c: &config::BgpConfig) -> Option<u16> {
        crate::rib_shards::config_value(c)
    }

    fn from_config(count: usize) -> RibShards {
        RibShards {
            count,
            source: RibShardsSource::Config,
            overridden_config: None,
        }
    }

    fn messages(old: &str, new: &str, rib_shards: &RibShards) -> Vec<String> {
        not_reloaded(&mut conf(old), &mut conf(new), rib_shards)
    }

    #[tokio::test]
    async fn reload_keeps_rib_shards() {
        let env = Env::with_rib_shards(from_config(2));
        let c = env.reload(conf(&shards(2)), &shards(3)).await;
        assert_eq!(rib_shards_of(&c), Some(2));
        assert_eq!(env.tables.num_shards(), 2);
        // A later reload back to the running value changes nothing.
        let c = env.reload(c, &shards(2)).await;
        assert_eq!(c, conf(&shards(2)));
        assert_eq!(env.tables.num_shards(), 2);
    }

    #[tokio::test]
    async fn reload_keeps_rib_shards_and_applies_policies() {
        let env = Env::with_rib_shards(from_config(2));
        let c = env
            .reload(conf(&shards(2)), &(shards(3) + &policies("p1", "s1")))
            .await;
        assert_eq!(import_statement(&env.tables), "s1");
        assert_eq!(c, conf(&(shards(2) + &policies("p1", "s1"))));
        assert_eq!(env.tables.num_shards(), 2);
    }

    #[test]
    fn rib_shards_only_change_has_its_own_warning() {
        let m = messages(&shards(2), &shards(3), &from_config(2));
        assert_eq!(
            m,
            vec![
                "global.config.rib-shards is changed (2 -> 3); it is not applied until restart; running with 2 RIB shards (from config rib-shards)"
                    .to_string()
            ]
        );
    }

    #[test]
    fn rib_shards_set_or_unset_on_reload() {
        let flag = RibShards {
            count: 4,
            source: RibShardsSource::Flag,
            overridden_config: None,
        };
        assert_eq!(
            messages("", &shards(12), &flag),
            vec![
                "global.config.rib-shards is changed (unset -> 12); it is not applied until restart; running with 4 RIB shards (from --rib-shards, which overrides the config file)"
                    .to_string()
            ]
        );
        assert_eq!(
            messages(&shards(8), "", &from_config(8)),
            vec![
                "global.config.rib-shards is changed (8 -> unset); it is not applied until restart; running with 8 RIB shards (from config rib-shards)"
                    .to_string()
            ]
        );
    }

    #[test]
    fn rib_shards_and_other_global_change() {
        let m = messages(&shards(2), &(shards(3) + "port = 1790\n"), &from_config(2));
        assert_eq!(m.len(), 2, "{m:?}");
        assert!(
            m[0].starts_with("global.config.rib-shards is changed (2 -> 3);"),
            "{m:?}"
        );
        assert_eq!(m[1], "global is changed; it is not applied until restart");
    }

    #[test]
    fn rib_shards_unchanged_has_no_warning() {
        assert!(messages(&shards(2), &shards(2), &from_config(2)).is_empty());
        assert!(messages("", "", &from_config(2)).is_empty());
        // Other global changes still get the generic line only.
        assert_eq!(
            messages(&shards(2), &(shards(2) + "port = 1790\n"), &from_config(2)),
            vec!["global is changed; it is not applied until restart".to_string()]
        );
    }

    const SHARDS_2_TO_3: &str = "global.config.rib-shards is changed (2 -> 3); it is not applied until restart; running with 2 RIB shards (from config rib-shards)";

    #[tokio::test]
    async fn reload_unset_to_set_keeps_running_default() {
        let env = Env::new();
        let new = shards(4) + &neighbor("10.0.0.1", "");
        let mut c = env.reload(conf(""), &new).await;
        // The new neighbor is added; rib-shards stays unset.
        assert_eq!(peers(&env).await, vec![ip("10.0.0.1")]);
        assert_eq!(rib_shards_of(&c), None);
        assert_eq!(c, conf(&neighbor("10.0.0.1", "")));
        assert_eq!(env.tables.num_shards(), 1);
        // The file still differs from what runs, so the next SIGHUP warns
        // again.
        assert_eq!(
            not_reloaded(&mut c, &mut conf(&new), &env.rib_shards),
            vec![
                "global.config.rib-shards is changed (unset -> 4); it is not applied until restart; running with 1 RIB shards (default: one per cpu, at most 255)"
                    .to_string()
            ]
        );
        let c = env.reload(c, &new).await;
        assert_eq!(c, conf(&neighbor("10.0.0.1", "")));
        assert_eq!(env.tables.num_shards(), 1);
    }

    #[tokio::test]
    async fn reload_set_to_unset_keeps_running_value() {
        let env = Env::with_rib_shards(from_config(2));
        let c = env.reload(conf(&shards(2)), "").await;
        assert_eq!(rib_shards_of(&c), Some(2));
        assert_eq!(c, conf(&shards(2)));
        assert_eq!(env.tables.num_shards(), 2);
    }

    #[tokio::test]
    async fn reload_same_change_twice_warns_twice() {
        let env = Env::with_rib_shards(from_config(2));
        let mut c = env.reload(conf(&shards(2)), &shards(3)).await;
        assert_eq!(
            not_reloaded(&mut c, &mut conf(&shards(3)), &env.rib_shards),
            vec![SHARDS_2_TO_3.to_string()]
        );
        let c = env.reload(c, &shards(3)).await;
        assert_eq!(c, conf(&shards(2)));
    }

    #[tokio::test]
    async fn reload_with_other_global_change_keeps_old_global_then_reverts_silently() {
        let env = Env::with_rib_shards(from_config(2));
        let c = env
            .reload(conf(&shards(2)), &(shards(3) + "port = 1790\n"))
            .await;
        // Neither rib-shards nor port is applied.
        assert_eq!(c, conf(&shards(2)));
        assert_eq!(env.tables.num_shards(), 2);
        // Back to the startup file: nothing to warn about.
        let mut c = env.reload(c, &shards(2)).await;
        assert_eq!(c, conf(&shards(2)));
        assert!(not_reloaded(&mut c, &mut conf(&shards(2)), &env.rib_shards).is_empty());
    }

    #[test]
    fn rib_shards_and_policy_change_warns_for_rib_shards_only() {
        // apply-policy and rib-shards are both masked from the generic
        // global comparison at once.
        assert_eq!(
            messages(
                &(shards(2) + &policies("p1", "s1")),
                &(shards(3) + &policies("p2", "s2")),
                &from_config(2)
            ),
            vec![SHARDS_2_TO_3.to_string()]
        );
    }

    #[test]
    fn rib_shards_warning_names_flag_and_default_sources() {
        let flag = RibShards {
            count: 4,
            source: RibShardsSource::Flag,
            overridden_config: Some(8),
        };
        assert_eq!(
            messages(&shards(8), &shards(12), &flag),
            vec![
                "global.config.rib-shards is changed (8 -> 12); it is not applied until restart; running with 4 RIB shards (from --rib-shards, which overrides the config file)"
                    .to_string()
            ]
        );
        assert!(messages(&shards(8), &shards(8), &flag).is_empty());
        let default = RibShards {
            count: 6,
            source: RibShardsSource::Default,
            overridden_config: None,
        };
        assert_eq!(
            messages("", &shards(2), &default),
            vec![
                "global.config.rib-shards is changed (unset -> 2); it is not applied until restart; running with 6 RIB shards (default: one per cpu, at most 255)"
                    .to_string()
            ]
        );
    }

    #[test]
    fn not_reloaded_restores_both_configs() {
        let (mut old, mut new) = (
            conf(&(shards(2) + &policies("p1", "s1"))),
            conf(&(shards(3) + &policies("p1", "s2"))),
        );
        not_reloaded(&mut old, &mut new, &from_config(2));
        assert_eq!(old, conf(&(shards(2) + &policies("p1", "s1"))));
        assert_eq!(new, conf(&(shards(3) + &policies("p1", "s2"))));
    }
}
