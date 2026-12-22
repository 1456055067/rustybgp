// Copyright (C) 2021-2022 The RustyBGP Authors.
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

#![allow(dead_code)]
use crate::generate::*;

use serde::Deserialize;

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("invalid configuration: {0}")]
    InvalidConfiguration(String),
}

/// Parse a transport source address, including an optional IPv6 zone (`%eth0`).
/// Callers treat an empty setting as automatic source selection.
pub fn parse_local_address(value: &str) -> Result<(std::net::IpAddr, Option<&str>), ConfigError> {
    let (ip, zone) = value
        .split_once('%')
        .map_or((value, None), |(ip, zone)| (ip, Some(zone)));
    let ip: std::net::IpAddr = ip.parse().map_err(|_| {
        ConfigError::InvalidConfiguration(format!("invalid transport local-address: {value}"))
    })?;
    if zone.is_some_and(|z| z.is_empty() || z.contains('%') || !ip.is_ipv6()) {
        return Err(ConfigError::InvalidConfiguration(format!(
            "invalid transport local-address zone: {value}"
        )));
    }
    Ok((ip.to_canonical(), zone))
}

fn validate_transport(transport: Option<&Transport>) -> Result<(), ConfigError> {
    if let Some(value) = transport
        .and_then(|t| t.config.as_ref())
        .and_then(|c| c.local_address.as_deref())
        .filter(|s| !s.is_empty())
    {
        parse_local_address(value)?;
    }
    Ok(())
}

/// Largest accepted `global.config.rib-shards`. A dest_id packs the shard
/// index into 8 bits (`table::MAX_NUM_SHARDS`); this crate does not depend
/// on `table`, so the daemon checks at compile time that the two agree.
pub const MAX_RIB_SHARDS: u16 = 255;

#[derive(Deserialize, Debug, Default, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct BgpConfig {
    pub global: Option<Global>,
    pub neighbors: Option<Vec<Neighbor>>,
    #[serde(rename = "peer-groups")]
    pub peer_groups: Option<Vec<PeerGroup>>,
    #[serde(rename = "rpki-servers")]
    pub rpki_servers: Option<Vec<RpkiServer>>,
    #[serde(rename = "bmp-servers")]
    pub bmp_servers: Option<Vec<BmpServer>>,
    pub vrfs: Option<Vec<Vrf>>,
    #[serde(rename = "mrt-dump")]
    pub mrt_dump: Option<Vec<Mrt>>,
    pub zebra: Option<Zebra>,
    pub collector: Option<Collector>,
    #[serde(rename = "defined-sets")]
    pub defined_sets: Option<DefinedSets>,
    #[serde(rename = "policy-definitions")]
    pub policy_definitions: Option<Vec<PolicyDefinition>>,
    #[serde(rename = "dynamic-neighbors")]
    pub dynamic_neighbors: Option<Vec<DynamicNeighbor>>,
}

impl BgpConfig {
    pub fn validate(&self) -> Result<(), ConfigError> {
        let g = self.global.as_ref().ok_or_else(|| {
            ConfigError::InvalidConfiguration("empty global configuration".to_string())
        })?;

        let global_config = g.config.as_ref().ok_or_else(|| {
            ConfigError::InvalidConfiguration("empty global configuration".to_string())
        })?;

        let asn = global_config.r#as.as_ref().ok_or_else(|| {
            ConfigError::InvalidConfiguration("empty global as number".to_string())
        })?;
        if *asn == 0 {
            return Err(ConfigError::InvalidConfiguration(
                "zero as number".to_string(),
            ));
        }

        let _router_id = global_config
            .router_id
            .as_ref()
            .ok_or_else(|| ConfigError::InvalidConfiguration("empty router-id".to_string()))?;

        // 0 is invalid, not "auto": leave the key out for the default.
        if let Some(n) = global_config.rib_shards
            && !(1..=MAX_RIB_SHARDS).contains(&n)
        {
            return Err(ConfigError::InvalidConfiguration(format!(
                "global.config.rib-shards must be in 1..={MAX_RIB_SHARDS}, got {n}"
            )));
        }

        if let Some(stale) = g
            .graceful_restart
            .as_ref()
            .and_then(|gr| gr.config.as_ref())
            .and_then(|c| c.stale_routes_time)
        {
            validate_stale_routes_time(stale)?;
        }

        if let Some(peers) = self.neighbors.as_ref() {
            for n in peers {
                n.validate()?;
            }
        }

        if let Some(peer_groups) = self.peer_groups.as_ref() {
            for pg in peer_groups {
                pg.validate()?;
            }
        }

        if let Some(bmp_servers) = self.bmp_servers.as_ref() {
            for n in bmp_servers {
                n.validate()?;
            }
        }

        if let Some(vrfs) = self.vrfs.as_ref() {
            for v in vrfs {
                v.validate()?;
            }
        }

        Ok(())
    }
}

impl BmpServer {
    fn validate(&self) -> Result<(), ConfigError> {
        let config = self.config.as_ref().ok_or_else(|| {
            ConfigError::InvalidConfiguration("empty bmp server configuration".to_string())
        })?;
        let _addr = config
            .address
            .as_ref()
            .ok_or_else(|| ConfigError::InvalidConfiguration("empty bmp address".to_string()))?;
        let port = config
            .port
            .as_ref()
            .ok_or_else(|| ConfigError::InvalidConfiguration("empty bmp port".to_string()))?;
        if *port > u16::MAX as u32 {
            return Err(ConfigError::InvalidConfiguration(
                "port number is too big".to_string(),
            ));
        }
        if let Some(policy) = &config.route_monitoring_policy
            && policy != &BmpRouteMonitoringPolicyType::PrePolicy
        {
            return Err(ConfigError::InvalidConfiguration(
                "unsupported monitoring policy".to_string(),
            ));
        }
        Ok(())
    }
}

impl Vrf {
    fn validate(&self) -> Result<(), ConfigError> {
        let name = self
            .config
            .as_ref()
            .and_then(|c| c.name.as_deref())
            .unwrap_or("");
        if name.is_empty() {
            return Err(ConfigError::InvalidConfiguration(
                "vrf name is empty".to_string(),
            ));
        }
        Ok(())
    }
}

/// RFC 4271 §4.2: hold time is a 2-byte field.  Valid values are 0
/// (disabled) or 3–65535.  Values 1 and 2 are explicitly forbidden.
fn validate_hold_time(hold_time: f64) -> Result<(), ConfigError> {
    if hold_time != 0.0 && !(3.0..=65535.0).contains(&hold_time) {
        return Err(ConfigError::InvalidConfiguration(format!(
            "hold-time {hold_time} is invalid: must be 0 or 3-65535"
        )));
    }
    Ok(())
}

/// RFC 4724 §3: restart_time is a 12-bit field in the OPEN message.
/// Values 0–4095 are valid; larger values cannot be encoded.
fn validate_gr_restart_time(restart_time: u16) -> Result<(), ConfigError> {
    if restart_time > 4095 {
        return Err(ConfigError::InvalidConfiguration(format!(
            "graceful-restart restart-time {restart_time} exceeds maximum of 4095"
        )));
    }
    Ok(())
}

/// `stale-routes-time`, in seconds: per neighbor / peer-group the RFC 8538
/// §4.1 stale timer, globally the legacy Selection_Deferral_Timer (RFC 4724
/// §4.1). It must be a finite number in 0..=65535 (0: the default, or no
/// bound for the global one); anything else (negative, NaN, infinite, too
/// large) is refused here, at load and reload, instead of reaching the
/// daemon's `Duration` conversion (E3).
fn validate_stale_routes_time(stale: f64) -> Result<(), ConfigError> {
    if !(stale.is_finite() && (0.0..=f64::from(u16::MAX)).contains(&stale)) {
        return Err(ConfigError::InvalidConfiguration(format!(
            "graceful-restart stale-routes-time must be a finite number of seconds in 0..=65535, got {stale}"
        )));
    }
    Ok(())
}

/// The Linux TCP_MD5SIG key buffer is 80 bytes; passwords longer than that
/// cannot be set via setsockopt and must be rejected.
fn validate_auth_password(password: &str) -> Result<(), ConfigError> {
    if password.len() > 80 {
        return Err(ConfigError::InvalidConfiguration(format!(
            "auth-password length {} exceeds maximum of 80 bytes",
            password.len()
        )));
    }
    Ok(())
}

/// RFC 9494 §3: the LLGR stale time is a 24-bit field in the capability.
/// Values 0-16777215 (0xFF_FFFF) are valid.
fn validate_llgr_stale_time(stale_time: u32) -> Result<(), ConfigError> {
    if stale_time > 0xFF_FFFF {
        return Err(ConfigError::InvalidConfiguration(format!(
            "long-lived-graceful-restart restart-time {stale_time} exceeds maximum of 16777215"
        )));
    }
    Ok(())
}

/// AFI-SAFI-level and peer-group-level apply-policy are not read by the
/// daemon at all (only neighbor-level export-policy is); reject any such
/// config so it fails validation instead of being silently ignored.
fn reject_apply_policy(ap: Option<&ApplyPolicy>, context: &str) -> Result<(), ConfigError> {
    if ap.is_some() {
        return Err(ConfigError::InvalidConfiguration(format!(
            "{context}: apply-policy is not supported here; configure policy under global or per-neighbor export-policy"
        )));
    }
    Ok(())
}

impl Neighbor {
    fn validate(&self) -> Result<(), ConfigError> {
        validate_transport(self.transport.as_ref())?;
        let config = self.config.as_ref().ok_or_else(|| {
            ConfigError::InvalidConfiguration("empty peer configuration".to_string())
        })?;

        // Unnumbered BGP peers (RFC 7938) identify the peer by interface name
        // rather than by address+AS.  Skip address/AS validation for them.
        if config.neighbor_interface.is_some() {
            return Ok(());
        }

        // Peers in a peer group may omit peer_as (ASN=0) and inherit the AS
        // from the group; peer_as=0 is also valid when the group accepts any AS.
        if config.peer_group.is_none() {
            let asn = config
                .peer_as
                .as_ref()
                .ok_or_else(|| ConfigError::InvalidConfiguration("empty peer as".to_string()))?;
            if *asn == 0 {
                return Err(ConfigError::InvalidConfiguration(
                    "zero as number".to_string(),
                ));
            }
        }

        let addr = config.neighbor_address.as_ref().ok_or_else(|| {
            ConfigError::InvalidConfiguration("empty neighbor address".to_string())
        })?;

        if let Some(h) = self
            .timers
            .as_ref()
            .and_then(|t| t.config.as_ref())
            .and_then(|c| c.hold_time)
        {
            validate_hold_time(h)?;
        }

        if let Some(rt) = self
            .graceful_restart
            .as_ref()
            .and_then(|gr| gr.config.as_ref())
            .and_then(|c| c.restart_time)
        {
            validate_gr_restart_time(rt)?;
        }
        if let Some(stale) = self
            .graceful_restart
            .as_ref()
            .and_then(|gr| gr.config.as_ref())
            .and_then(|c| c.stale_routes_time)
        {
            validate_stale_routes_time(stale)?;
        }

        if let Some(afi_safis) = self.afi_safis.as_ref() {
            for a in afi_safis {
                if let Some(st) = a
                    .long_lived_graceful_restart
                    .as_ref()
                    .and_then(|llgr| llgr.config.as_ref())
                    .and_then(|c| c.restart_time)
                {
                    validate_llgr_stale_time(st)?;
                }
                reject_apply_policy(
                    a.apply_policy.as_ref(),
                    &format!("neighbor {addr} afi-safi"),
                )?;
            }
        }

        if let Some(pw) = config.auth_password.as_deref().filter(|s| !s.is_empty()) {
            validate_auth_password(pw)?;
        }

        if self.add_paths.is_some() {
            return Err(ConfigError::InvalidConfiguration(
                "use per-family addpath config".to_string(),
            ));
        }

        if self
            .apply_policy
            .as_ref()
            .and_then(|ap| ap.config.as_ref())
            .map(|c| c.import_policy_list.is_some() || c.default_import_policy.is_some())
            .unwrap_or(false)
        {
            return Err(ConfigError::InvalidConfiguration(format!(
                "neighbor {addr}: per-neighbor import policy is not supported; configure policy under global"
            )));
        }

        Ok(())
    }
}

impl PeerGroup {
    fn validate(&self) -> Result<(), ConfigError> {
        validate_transport(self.transport.as_ref())?;
        let name = self
            .config
            .as_ref()
            .and_then(|c| c.peer_group_name.as_deref())
            .unwrap_or("<unnamed>");

        if let Some(h) = self
            .timers
            .as_ref()
            .and_then(|t| t.config.as_ref())
            .and_then(|c| c.hold_time)
        {
            validate_hold_time(h)?;
        }
        if let Some(rt) = self
            .graceful_restart
            .as_ref()
            .and_then(|gr| gr.config.as_ref())
            .and_then(|c| c.restart_time)
        {
            validate_gr_restart_time(rt)?;
        }
        if let Some(stale) = self
            .graceful_restart
            .as_ref()
            .and_then(|gr| gr.config.as_ref())
            .and_then(|c| c.stale_routes_time)
        {
            validate_stale_routes_time(stale)?;
        }
        if let Some(afi_safis) = self.afi_safis.as_ref() {
            for a in afi_safis {
                if let Some(st) = a
                    .long_lived_graceful_restart
                    .as_ref()
                    .and_then(|llgr| llgr.config.as_ref())
                    .and_then(|c| c.restart_time)
                {
                    validate_llgr_stale_time(st)?;
                }
                reject_apply_policy(
                    a.apply_policy.as_ref(),
                    &format!("peer-group {name} afi-safi"),
                )?;
            }
        }
        if let Some(pw) = self
            .config
            .as_ref()
            .and_then(|c| c.auth_password.as_deref())
            .filter(|s| !s.is_empty())
        {
            validate_auth_password(pw)?;
        }
        reject_apply_policy(self.apply_policy.as_ref(), &format!("peer-group {name}"))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_global() -> Global {
        Global {
            config: Some(GlobalConfig {
                r#as: Some(65001),
                router_id: Some(std::net::Ipv4Addr::new(10, 0, 0, 1)),
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    fn neighbor(peer_group: Option<&str>, peer_as: Option<u32>, addr: Option<&str>) -> Neighbor {
        Neighbor {
            config: Some(NeighborConfig {
                peer_group: peer_group.map(str::to_string),
                peer_as,
                neighbor_address: addr.and_then(|a| a.parse().ok()),
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    #[test]
    fn neighbor_in_peer_group_missing_peer_as_passes() {
        assert!(
            neighbor(Some("grp"), None, Some("10.0.0.1"))
                .validate()
                .is_ok()
        );
    }

    #[test]
    fn neighbor_in_peer_group_zero_peer_as_passes() {
        assert!(
            neighbor(Some("grp"), Some(0), Some("10.0.0.1"))
                .validate()
                .is_ok()
        );
    }

    #[test]
    fn neighbor_without_peer_group_missing_peer_as_fails() {
        assert!(neighbor(None, None, Some("10.0.0.1")).validate().is_err());
    }

    #[test]
    fn neighbor_without_peer_group_zero_peer_as_fails() {
        assert!(
            neighbor(None, Some(0), Some("10.0.0.1"))
                .validate()
                .is_err()
        );
    }

    #[test]
    fn bgp_config_with_peer_group_zero_peer_as_passes() {
        let cfg = BgpConfig {
            global: Some(valid_global()),
            neighbors: Some(vec![neighbor(Some("grp"), Some(0), Some("10.0.0.1"))]),
            ..Default::default()
        };
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn bgp_config_with_peer_group_missing_peer_as_passes() {
        let cfg = BgpConfig {
            global: Some(valid_global()),
            neighbors: Some(vec![neighbor(Some("grp"), None, Some("10.0.0.1"))]),
            ..Default::default()
        };
        assert!(cfg.validate().is_ok());
    }

    // --- apply-policy: Neighbor ---

    fn neighbor_with_apply_policy(apply_policy: ApplyPolicy) -> Neighbor {
        Neighbor {
            config: Some(NeighborConfig {
                neighbor_address: Some("10.0.0.1".parse().unwrap()),
                peer_as: Some(65001),
                ..Default::default()
            }),
            apply_policy: Some(apply_policy),
            ..Default::default()
        }
    }

    #[test]
    fn neighbor_export_policy_list_passes() {
        let ap = ApplyPolicy {
            config: Some(ApplyPolicyConfig {
                export_policy_list: Some(vec!["p1".to_string()]),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert!(neighbor_with_apply_policy(ap).validate().is_ok());
    }

    #[test]
    fn neighbor_default_export_policy_passes() {
        let ap = ApplyPolicy {
            config: Some(ApplyPolicyConfig {
                default_export_policy: Some(DefaultPolicyType::RejectRoute),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert!(neighbor_with_apply_policy(ap).validate().is_ok());
    }

    #[test]
    fn neighbor_import_policy_list_fails() {
        let ap = ApplyPolicy {
            config: Some(ApplyPolicyConfig {
                import_policy_list: Some(vec!["p1".to_string()]),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert!(neighbor_with_apply_policy(ap).validate().is_err());
    }

    #[test]
    fn neighbor_default_import_policy_alone_fails() {
        let ap = ApplyPolicy {
            config: Some(ApplyPolicyConfig {
                default_import_policy: Some(DefaultPolicyType::RejectRoute),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert!(neighbor_with_apply_policy(ap).validate().is_err());
    }

    #[test]
    fn neighbor_afi_safi_apply_policy_fails() {
        let n = Neighbor {
            config: Some(NeighborConfig {
                neighbor_address: Some("10.0.0.1".parse().unwrap()),
                peer_as: Some(65001),
                ..Default::default()
            }),
            afi_safis: Some(vec![AfiSafi {
                apply_policy: Some(ApplyPolicy {
                    config: Some(ApplyPolicyConfig {
                        export_policy_list: Some(vec!["p1".to_string()]),
                        ..Default::default()
                    }),
                    ..Default::default()
                }),
                ..Default::default()
            }]),
            ..Default::default()
        };
        assert!(n.validate().is_err());
    }

    // --- apply-policy: PeerGroup ---

    #[test]
    fn peer_group_apply_policy_fails() {
        let pg = PeerGroup {
            apply_policy: Some(ApplyPolicy {
                config: Some(ApplyPolicyConfig {
                    export_policy_list: Some(vec!["p1".to_string()]),
                    ..Default::default()
                }),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert!(pg.validate().is_err());
    }

    #[test]
    fn peer_group_afi_safi_apply_policy_fails() {
        let pg = PeerGroup {
            afi_safis: Some(vec![AfiSafi {
                apply_policy: Some(ApplyPolicy {
                    config: Some(ApplyPolicyConfig {
                        default_export_policy: Some(DefaultPolicyType::RejectRoute),
                        ..Default::default()
                    }),
                    ..Default::default()
                }),
                ..Default::default()
            }]),
            ..Default::default()
        };
        assert!(pg.validate().is_err());
    }

    #[test]
    fn peer_group_without_apply_policy_passes() {
        assert!(PeerGroup::default().validate().is_ok());
    }

    fn neighbor_with_hold_time(peer_as: u32, hold_time: f64) -> Neighbor {
        Neighbor {
            config: Some(NeighborConfig {
                neighbor_address: Some("10.0.0.1".parse().unwrap()),
                peer_as: Some(peer_as),
                ..Default::default()
            }),
            timers: Some(Timers {
                config: Some(TimersConfig {
                    hold_time: Some(hold_time),
                    ..Default::default()
                }),
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    fn peer_group_with_hold_time(hold_time: f64) -> PeerGroup {
        PeerGroup {
            timers: Some(Timers {
                config: Some(TimersConfig {
                    hold_time: Some(hold_time),
                    ..Default::default()
                }),
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    // --- hold_time: Neighbor ---

    #[test]
    fn neighbor_hold_time_zero_passes() {
        assert!(neighbor_with_hold_time(65001, 0.0).validate().is_ok());
    }

    #[test]
    fn neighbor_hold_time_3_passes() {
        assert!(neighbor_with_hold_time(65001, 3.0).validate().is_ok());
    }

    #[test]
    fn neighbor_hold_time_65535_passes() {
        assert!(neighbor_with_hold_time(65001, 65535.0).validate().is_ok());
    }

    #[test]
    fn neighbor_hold_time_1_fails() {
        assert!(neighbor_with_hold_time(65001, 1.0).validate().is_err());
    }

    #[test]
    fn neighbor_hold_time_2_fails() {
        assert!(neighbor_with_hold_time(65001, 2.0).validate().is_err());
    }

    #[test]
    fn neighbor_hold_time_65536_fails() {
        assert!(neighbor_with_hold_time(65001, 65536.0).validate().is_err());
    }

    // --- hold_time: PeerGroup ---

    #[test]
    fn peer_group_hold_time_90_passes() {
        assert!(peer_group_with_hold_time(90.0).validate().is_ok());
    }

    #[test]
    fn peer_group_hold_time_2_fails() {
        assert!(peer_group_with_hold_time(2.0).validate().is_err());
    }

    #[test]
    fn peer_group_hold_time_65536_fails() {
        assert!(peer_group_with_hold_time(65536.0).validate().is_err());
    }

    // --- BgpConfig: peer_groups hold_time propagated ---

    #[test]
    fn bgp_config_peer_group_invalid_hold_time_fails() {
        let cfg = BgpConfig {
            global: Some(valid_global()),
            peer_groups: Some(vec![peer_group_with_hold_time(1.0)]),
            ..Default::default()
        };
        assert!(cfg.validate().is_err());
    }

    // --- graceful_restart restart_time ---

    fn neighbor_with_gr_restart_time(peer_as: u32, restart_time: u16) -> Neighbor {
        Neighbor {
            config: Some(NeighborConfig {
                neighbor_address: Some("10.0.0.1".parse().unwrap()),
                peer_as: Some(peer_as),
                ..Default::default()
            }),
            graceful_restart: Some(GracefulRestart {
                config: Some(GracefulRestartConfig {
                    restart_time: Some(restart_time),
                    ..Default::default()
                }),
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    fn peer_group_with_gr_restart_time(restart_time: u16) -> PeerGroup {
        PeerGroup {
            graceful_restart: Some(GracefulRestart {
                config: Some(GracefulRestartConfig {
                    restart_time: Some(restart_time),
                    ..Default::default()
                }),
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    #[test]
    fn neighbor_gr_restart_time_4095_passes() {
        assert!(
            neighbor_with_gr_restart_time(65001, 4095)
                .validate()
                .is_ok()
        );
    }

    #[test]
    fn neighbor_gr_restart_time_0_passes() {
        assert!(neighbor_with_gr_restart_time(65001, 0).validate().is_ok());
    }

    #[test]
    fn neighbor_gr_restart_time_4096_fails() {
        assert!(
            neighbor_with_gr_restart_time(65001, 4096)
                .validate()
                .is_err()
        );
    }

    #[test]
    fn peer_group_gr_restart_time_4095_passes() {
        assert!(peer_group_with_gr_restart_time(4095).validate().is_ok());
    }

    #[test]
    fn peer_group_gr_restart_time_4096_fails() {
        assert!(peer_group_with_gr_restart_time(4096).validate().is_err());
    }

    // --- graceful_restart stale-routes-time (RFC 8538 §4.1, E3) ---

    fn neighbor_with_stale_routes_time(stale: f64) -> Neighbor {
        Neighbor {
            config: Some(NeighborConfig {
                neighbor_address: Some("192.0.2.2".parse().unwrap()),
                peer_as: Some(65002),
                ..Default::default()
            }),
            graceful_restart: Some(GracefulRestart {
                config: Some(GracefulRestartConfig {
                    stale_routes_time: Some(stale),
                    ..Default::default()
                }),
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    fn peer_group_with_stale_routes_time(stale: f64) -> PeerGroup {
        PeerGroup {
            graceful_restart: Some(GracefulRestart {
                config: Some(GracefulRestartConfig {
                    stale_routes_time: Some(stale),
                    ..Default::default()
                }),
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    #[test]
    fn stale_routes_time_must_be_finite_seconds() {
        // E3: the neighbor (and peer-group) stale-routes-time is the RFC 8538
        // §4.1 stale timer. A value that is not a finite number of seconds
        // in 0..=65535 is a config error, never a panic later.
        for ok in [0.0, 1.0, 360.0, 65535.0] {
            assert!(
                neighbor_with_stale_routes_time(ok).validate().is_ok(),
                "{ok}"
            );
            assert!(
                peer_group_with_stale_routes_time(ok).validate().is_ok(),
                "{ok}"
            );
        }
        for bad in [
            -1.0,
            f64::NAN,
            f64::INFINITY,
            f64::NEG_INFINITY,
            1e30,
            65535.5,
        ] {
            let e = neighbor_with_stale_routes_time(bad).validate().unwrap_err();
            assert!(e.to_string().contains("stale-routes-time"), "{bad}: {e}");
            assert!(
                peer_group_with_stale_routes_time(bad).validate().is_err(),
                "{bad}"
            );
        }
        let yaml = |v: &str| {
            format!(
                "{GOBGP_GLOBAL_YAML}neighbors:\n  - config:\n      neighbor-address: 192.0.2.2\n      peer-as: 65002\n    graceful-restart:\n      config:\n        enabled: true\n        stale-routes-time: {v}\n"
            )
        };
        for bad in ["-1", ".nan", ".inf", "1.0e+30"] {
            let e = read_config(&format!("stale-{bad}"), "yaml", &yaml(bad)).unwrap_err();
            assert!(e.contains("stale-routes-time"), "{bad}: {e}");
        }
        read_config("stale-ok", "yaml", &yaml("120")).unwrap();
    }

    #[test]
    fn global_stale_routes_time_must_be_finite_seconds() {
        // E3: the global stale-routes-time is the legacy Selection_Deferral_
        // Timer (RFC 4724 §4.1). A value that is not a finite number of
        // seconds in 0..=65535 fails the load (and a reload), instead of
        // panicking in the daemon's Duration conversion.
        let yaml = |v: &str| {
            format!(
                "{GOBGP_GLOBAL_YAML}  graceful-restart:\n    config:\n      enabled: true\n      stale-routes-time: {v}\n      deferral-time: 120\n"
            )
        };
        for bad in ["-1", ".nan", ".inf", "-.inf", "1.0e+30", "65535.5"] {
            let e = read_config(&format!("global-stale-{bad}"), "yaml", &yaml(bad)).unwrap_err();
            assert!(e.contains("stale-routes-time"), "{bad}: {e}");
        }
        for ok in ["0", "0.5", "360", "65535"] {
            read_config(&format!("global-stale-{ok}"), "yaml", &yaml(ok)).unwrap();
        }
    }

    // --- LLGR stale_time ---

    fn neighbor_with_llgr_stale_time(peer_as: u32, stale_time: u32) -> Neighbor {
        Neighbor {
            config: Some(NeighborConfig {
                neighbor_address: Some("10.0.0.1".parse().unwrap()),
                peer_as: Some(peer_as),
                ..Default::default()
            }),
            afi_safis: Some(vec![AfiSafi {
                config: Some(AfiSafiConfig {
                    afi_safi_name: Some(AfiSafiType::Ipv4Unicast),
                    ..Default::default()
                }),
                long_lived_graceful_restart: Some(LongLivedGracefulRestart {
                    config: Some(LongLivedGracefulRestartConfig {
                        enabled: Some(true),
                        restart_time: Some(stale_time),
                    }),
                    ..Default::default()
                }),
                ..Default::default()
            }]),
            ..Default::default()
        }
    }

    fn peer_group_with_llgr_stale_time(stale_time: u32) -> PeerGroup {
        PeerGroup {
            afi_safis: Some(vec![AfiSafi {
                config: Some(AfiSafiConfig {
                    afi_safi_name: Some(AfiSafiType::Ipv4Unicast),
                    ..Default::default()
                }),
                long_lived_graceful_restart: Some(LongLivedGracefulRestart {
                    config: Some(LongLivedGracefulRestartConfig {
                        enabled: Some(true),
                        restart_time: Some(stale_time),
                    }),
                    ..Default::default()
                }),
                ..Default::default()
            }]),
            ..Default::default()
        }
    }

    #[test]
    fn neighbor_llgr_stale_time_max_passes() {
        assert!(
            neighbor_with_llgr_stale_time(65001, 0xFF_FFFF)
                .validate()
                .is_ok()
        );
    }

    #[test]
    fn neighbor_llgr_stale_time_0_passes() {
        assert!(neighbor_with_llgr_stale_time(65001, 0).validate().is_ok());
    }

    #[test]
    fn neighbor_llgr_stale_time_overflow_fails() {
        assert!(
            neighbor_with_llgr_stale_time(65001, 0x100_0000)
                .validate()
                .is_err()
        );
    }

    #[test]
    fn peer_group_llgr_stale_time_max_passes() {
        assert!(
            peer_group_with_llgr_stale_time(0xFF_FFFF)
                .validate()
                .is_ok()
        );
    }

    #[test]
    fn peer_group_llgr_stale_time_overflow_fails() {
        assert!(
            peer_group_with_llgr_stale_time(0x100_0000)
                .validate()
                .is_err()
        );
    }

    // --- auth_password length ---

    fn neighbor_with_auth_password(peer_as: u32, password: &str) -> Neighbor {
        Neighbor {
            config: Some(NeighborConfig {
                neighbor_address: Some("10.0.0.1".parse().unwrap()),
                peer_as: Some(peer_as),
                auth_password: Some(password.to_string()),
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    fn peer_group_with_auth_password(password: &str) -> PeerGroup {
        PeerGroup {
            config: Some(PeerGroupConfig {
                auth_password: Some(password.to_string()),
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    #[test]
    fn neighbor_auth_password_80_bytes_passes() {
        assert!(
            neighbor_with_auth_password(65001, &"a".repeat(80))
                .validate()
                .is_ok()
        );
    }

    #[test]
    fn neighbor_auth_password_empty_passes() {
        assert!(neighbor_with_auth_password(65001, "").validate().is_ok());
    }

    #[test]
    fn neighbor_auth_password_81_bytes_fails() {
        assert!(
            neighbor_with_auth_password(65001, &"a".repeat(81))
                .validate()
                .is_err()
        );
    }

    #[test]
    fn peer_group_auth_password_80_bytes_passes() {
        assert!(
            peer_group_with_auth_password(&"a".repeat(80))
                .validate()
                .is_ok()
        );
    }

    #[test]
    fn peer_group_auth_password_81_bytes_fails() {
        assert!(
            peer_group_with_auth_password(&"a".repeat(81))
                .validate()
                .is_err()
        );
    }

    // --- VRF name ---

    fn bgp_config_with_vrf(name: Option<&str>) -> BgpConfig {
        BgpConfig {
            global: Some(valid_global()),
            vrfs: Some(vec![Vrf {
                config: Some(VrfConfig {
                    name: name.map(str::to_string),
                    ..Default::default()
                }),
                ..Default::default()
            }]),
            ..Default::default()
        }
    }

    #[test]
    fn vrf_with_name_passes() {
        assert!(bgp_config_with_vrf(Some("vrf1")).validate().is_ok());
    }

    #[test]
    fn vrf_with_empty_name_fails() {
        assert!(bgp_config_with_vrf(Some("")).validate().is_err());
    }

    #[test]
    fn vrf_with_missing_name_fails() {
        assert!(bgp_config_with_vrf(None).validate().is_err());
    }

    // --- global.config.rib-shards (rustybgp.yang) ---

    /// A GoBGP config file: global keys only, no RustyBGP extension.
    const GOBGP_GLOBAL_TOML: &str = r#"
[global.config]
as = 64512
router-id = "192.0.2.1"
port = 1790
local-address-list = ["192.0.2.1", "2001:db8::1"]
bind-to-device = "eth0"
"#;

    const GOBGP_GLOBAL_YAML: &str = r#"
global:
  config:
    as: 64512
    router-id: 192.0.2.1
    port: 1790
    local-address-list: [192.0.2.1, "2001:db8::1"]
    bind-to-device: eth0
"#;

    fn toml_with_rib_shards(value: &str) -> String {
        format!("{GOBGP_GLOBAL_TOML}rib-shards = {value}\n")
    }

    fn global_config(c: &BgpConfig) -> &GlobalConfig {
        c.global.as_ref().unwrap().config.as_ref().unwrap()
    }

    fn rib_shards_error(c: &BgpConfig) -> String {
        match c.validate() {
            Err(e) => e.to_string(),
            Ok(()) => panic!("rib-shards out of range must fail"),
        }
    }

    #[test]
    fn gobgp_global_toml_without_rib_shards_parses_unchanged() {
        let c: BgpConfig = toml::from_str(GOBGP_GLOBAL_TOML).unwrap();
        let g = global_config(&c);
        assert_eq!(g.rib_shards, None);
        assert_eq!(g.r#as, Some(64512));
        assert_eq!(g.port, Some(1790));
        assert_eq!(g.bind_to_device.as_deref(), Some("eth0"));
        assert_eq!(g.local_address_list.as_ref().map(Vec::len), Some(2));
        assert!(c.validate().is_ok());
    }

    #[test]
    fn gobgp_global_yaml_without_rib_shards_parses_unchanged() {
        let c: BgpConfig = serde_yaml_bw::from_str(GOBGP_GLOBAL_YAML).unwrap();
        let toml: BgpConfig = toml::from_str(GOBGP_GLOBAL_TOML).unwrap();
        assert_eq!(c, toml);
        assert_eq!(global_config(&c).rib_shards, None);
        assert!(c.validate().is_ok());
    }

    #[test]
    fn rib_shards_1_and_255_pass() {
        for n in [1u16, 255] {
            let c: BgpConfig = toml::from_str(&toml_with_rib_shards(&n.to_string())).unwrap();
            assert_eq!(global_config(&c).rib_shards, Some(n));
            assert!(c.validate().is_ok(), "rib-shards = {n}");
        }
    }

    #[test]
    fn rib_shards_0_and_256_fail_validation() {
        for n in [0u16, 256] {
            let c: BgpConfig = toml::from_str(&toml_with_rib_shards(&n.to_string())).unwrap();
            let e = rib_shards_error(&c);
            assert!(e.contains("global.config.rib-shards"), "{e}");
            assert!(e.contains("1..=255"), "{e}");
            assert!(e.contains(&format!("got {n}")), "{e}");
        }
    }

    #[test]
    fn rib_shards_out_of_u16_fails_to_parse() {
        for v in ["65536", "-1", "\"8\"", "2.5"] {
            assert!(
                toml::from_str::<BgpConfig>(&toml_with_rib_shards(v)).is_err(),
                "rib-shards = {v}"
            );
        }
    }

    #[test]
    fn rib_shards_parses_from_yaml() {
        let c: BgpConfig =
            serde_yaml_bw::from_str(&format!("{GOBGP_GLOBAL_YAML}    rib-shards: 12\n")).unwrap();
        assert_eq!(global_config(&c).rib_shards, Some(12));
        assert!(c.validate().is_ok());

        let c: BgpConfig =
            serde_yaml_bw::from_str(&format!("{GOBGP_GLOBAL_YAML}    rib-shards: 0\n")).unwrap();
        assert!(rib_shards_error(&c).contains("global.config.rib-shards"));
    }

    #[test]
    fn max_rib_shards_fits_the_dest_id_shard_bits() {
        // A dest_id has 8 shard bits; the daemon pins this against
        // table::MAX_NUM_SHARDS at compile time.
        assert_eq!(MAX_RIB_SHARDS, u16::from(u8::MAX));
    }

    fn yaml_with_rib_shards(value: &str) -> String {
        format!("{GOBGP_GLOBAL_YAML}    rib-shards: {value}\n")
    }

    #[test]
    fn rib_shards_yaml_range_matches_toml() {
        for n in [1u16, 2, 254, 255] {
            let c: BgpConfig = serde_yaml_bw::from_str(&yaml_with_rib_shards(&n.to_string()))
                .unwrap_or_else(|e| panic!("rib-shards: {n}: {e}"));
            assert_eq!(global_config(&c).rib_shards, Some(n));
            assert!(c.validate().is_ok(), "rib-shards: {n}");
            let t: BgpConfig = toml::from_str(&toml_with_rib_shards(&n.to_string())).unwrap();
            assert_eq!(c, t, "rib-shards: {n}");
        }
        for n in [0u16, 256, 1000, u16::MAX] {
            let c: BgpConfig =
                serde_yaml_bw::from_str(&yaml_with_rib_shards(&n.to_string())).unwrap();
            let e = rib_shards_error(&c);
            assert_eq!(
                e,
                format!(
                    "invalid configuration: global.config.rib-shards must be in 1..=255, got {n}"
                )
            );
        }
    }

    #[test]
    fn rib_shards_yaml_bad_values_fail_to_parse() {
        for v in [
            "-1",
            "65536",
            "4294967296",
            "18446744073709551616",
            "\"8\"",
            "'8'",
            "2.5",
            "true",
            "[8]",
            "{n: 8}",
        ] {
            assert!(
                serde_yaml_bw::from_str::<BgpConfig>(&yaml_with_rib_shards(v)).is_err(),
                "rib-shards: {v}"
            );
        }
    }

    #[test]
    fn rib_shards_toml_huge_and_odd_values_fail_to_parse() {
        for v in [
            "4294967296",
            "9223372036854775807",
            "-9223372036854775808",
            "true",
            "[8]",
            "{ n = 8 }",
            "1e2",
        ] {
            assert!(
                toml::from_str::<BgpConfig>(&toml_with_rib_shards(v)).is_err(),
                "rib-shards = {v}"
            );
        }
    }

    #[test]
    fn rib_shards_u16_boundaries_reach_validation() {
        // Values that fit u16 but not 1..=255 parse and are refused by
        // validate with the range message, not with a serde type error.
        for n in [0u16, 256, u16::MAX] {
            let c: BgpConfig = toml::from_str(&toml_with_rib_shards(&n.to_string())).unwrap();
            assert_eq!(
                rib_shards_error(&c),
                format!(
                    "invalid configuration: global.config.rib-shards must be in 1..=255, got {n}"
                )
            );
        }
    }

    #[test]
    fn rib_shards_only_under_global_config() {
        // A misplaced or misspelt key is an error, not a silent default.
        let toml_cases = [
            "rib-shards = 2\n[global.config]\nas = 1\nrouter-id = \"192.0.2.1\"\n".to_string(),
            "[global]\nrib-shards = 2\n[global.config]\nas = 1\nrouter-id = \"192.0.2.1\"\n"
                .to_string(),
            format!("{GOBGP_GLOBAL_TOML}rib_shards = 2\n"),
            format!("{GOBGP_GLOBAL_TOML}rib-shard = 2\n"),
            format!("{GOBGP_GLOBAL_TOML}ribshards = 2\n"),
        ];
        for s in &toml_cases {
            assert!(toml::from_str::<BgpConfig>(s).is_err(), "{s}");
        }
        let yaml_cases = [
            format!("rib-shards: 2\n{GOBGP_GLOBAL_YAML}"),
            format!("{GOBGP_GLOBAL_YAML}  rib-shards: 2\n"),
            format!("{GOBGP_GLOBAL_YAML}    rib_shards: 2\n"),
        ];
        for s in &yaml_cases {
            assert!(serde_yaml_bw::from_str::<BgpConfig>(s).is_err(), "{s}");
        }
    }

    /// Writes `contents` to a fresh file with extension `ext` and reads it
    /// with `read_from_file`, the function `rustybgpd -f` and the SIGHUP
    /// reloader use.
    fn read_config(name: &str, ext: &str, contents: &str) -> Result<BgpConfig, String> {
        let dir = std::env::temp_dir().join(format!(
            "rustybgp-config-test-{}-{name}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(format!("rustybgpd.{ext}"));
        std::fs::write(&path, contents).unwrap();
        let r = crate::read_from_file(&path).map_err(|e| e.to_string());
        std::fs::remove_dir_all(&dir).unwrap();
        r
    }

    #[test]
    fn read_from_file_refuses_out_of_range_rib_shards() {
        // `rustybgpd -f` reads the file before it looks at --rib-shards, so
        // an invalid file refuses to start even with a valid flag; a reload
        // of such a file is skipped as a whole.
        for n in [0u16, 256] {
            let toml = toml_with_rib_shards(&n.to_string());
            let yaml = yaml_with_rib_shards(&n.to_string());
            for (ext, contents) in [("toml", &toml), ("yaml", &yaml), ("yml", &yaml)] {
                let e = read_config(&format!("bad-{n}-{ext}"), ext, contents).unwrap_err();
                assert!(
                    e.contains("global.config.rib-shards must be in 1..=255"),
                    "{ext} {n}: {e}"
                );
                assert!(e.contains(&format!("got {n}")), "{ext} {n}: {e}");
            }
        }
        for (ext, contents) in [
            ("toml", toml_with_rib_shards("65536")),
            ("toml", toml_with_rib_shards("-1")),
            ("yaml", yaml_with_rib_shards("65536")),
            ("yaml", yaml_with_rib_shards("-1")),
        ] {
            assert!(
                read_config("bad-parse", ext, &contents).is_err(),
                "{contents}"
            );
        }
    }

    #[test]
    fn read_from_file_accepts_rib_shards_and_its_absence() {
        for (ext, contents, want) in [
            ("toml", toml_with_rib_shards("2"), Some(2)),
            ("yaml", yaml_with_rib_shards("2"), Some(2)),
            ("yml", yaml_with_rib_shards("255"), Some(255)),
            ("toml", GOBGP_GLOBAL_TOML.to_string(), None),
            ("yaml", GOBGP_GLOBAL_YAML.to_string(), None),
        ] {
            let c = read_config(&format!("ok-{ext}-{want:?}"), ext, &contents)
                .unwrap_or_else(|e| panic!("{ext}: {e}"));
            assert_eq!(global_config(&c).rib_shards, want, "{ext}");
        }
    }
}
