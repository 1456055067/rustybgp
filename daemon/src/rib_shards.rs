// Copyright (C) 2026 The RustyBGP Authors.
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

//! The RIB shard count. It is resolved once in `main`, before any table
//! exists, and never changes: `--rib-shards` overrides
//! `global.config.rib-shards`, which overrides one shard per CPU. A shard is
//! a mutex around one `table::Table`, not a task, so the count adds no
//! threads; it sets the per-family ceiling of `count x 2^24` destinations.

use rustybgp_table as table;

use crate::config;
use crate::table_manager::TableManager;

// The config crate does not depend on `table`; keep its bound in step with
// the 8 shard bits of a dest_id.
const _: () = assert!(config::MAX_RIB_SHARDS as usize == table::MAX_NUM_SHARDS);

/// Where the running shard count came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RibShardsSource {
    Flag,
    Config,
    Default,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RibShards {
    pub(crate) count: usize,
    pub(crate) source: RibShardsSource,
    /// The config file value that `--rib-shards` overrode, if any.
    pub(crate) overridden_config: Option<u16>,
}

/// The `global.config.rib-shards` value of a config file.
pub(crate) fn config_value(c: &config::BgpConfig) -> Option<u16> {
    c.global
        .as_ref()
        .and_then(|g| g.config.as_ref())
        .and_then(|c| c.rib_shards)
}

fn check(name: &str, n: u16) -> Result<usize, String> {
    if (1..=config::MAX_RIB_SHARDS).contains(&n) {
        Ok(usize::from(n))
    } else {
        Err(format!(
            "{name} must be in 1..={}, got {n}",
            config::MAX_RIB_SHARDS
        ))
    }
}

impl RibShards {
    /// Picks the shard count: `flag`, then `config`, then `cpus` limited to
    /// 1..=255. Both sources are already range-checked (clap and
    /// `BgpConfig::validate`); this checks again so it never returns a
    /// count that `TableManager` cannot pack into a dest_id. An invalid
    /// config value is an error even when a valid flag overrides it.
    pub(crate) fn resolve(
        flag: Option<u16>,
        config: Option<u16>,
        cpus: usize,
    ) -> Result<Self, String> {
        let config_count = config
            .map(|n| check("global.config.rib-shards", n))
            .transpose()?;
        if let Some(n) = flag {
            return Ok(RibShards {
                count: check("--rib-shards", n)?,
                source: RibShardsSource::Flag,
                overridden_config: config,
            });
        }
        Ok(match config_count {
            Some(count) => RibShards {
                count,
                source: RibShardsSource::Config,
                overridden_config: None,
            },
            None => RibShards {
                count: cpus.clamp(1, table::MAX_NUM_SHARDS),
                source: RibShardsSource::Default,
                overridden_config: None,
            },
        })
    }

    fn default_origin() -> String {
        format!("default: one per cpu, at most {}", config::MAX_RIB_SHARDS)
    }

    /// The info line logged once at startup. The numbers come from the
    /// built `tables`, so the logged limit is the one that applies.
    pub(crate) fn startup_line(&self, cpus: usize, tables: &TableManager) -> String {
        let origin = match (self.source, self.overridden_config) {
            (RibShardsSource::Flag, Some(c)) => {
                format!("from --rib-shards, overrides config rib-shards {c}")
            }
            (RibShardsSource::Flag, None) => "from --rib-shards".to_string(),
            (RibShardsSource::Config, _) => "from config rib-shards".to_string(),
            (RibShardsSource::Default, _) => Self::default_origin(),
        };
        let n = tables.num_shards();
        // "up to": each shard has its own limit. `dealer` spreads a family
        // evenly with a keyed hash, so the first shard fills at about 99.9%
        // of the total, not exactly at it.
        format!(
            "RIB shards: {n} ({origin}), {cpus} cpus; per-family destination limit up to {} ({n} x {} per shard)",
            tables.destination_limit_per_family(),
            tables.max_destinations_per_shard(),
        )
    }

    /// The warning logged once at startup, after [`Self::startup_line`],
    /// when `--rib-shards` or `global.config.rib-shards` set fewer shards
    /// than the default would (`cpus` limited to 1..=255); `None` for the
    /// default or an explicit value at or above it. Integers and fixed
    /// text only.
    pub(crate) fn below_default_warning(
        &self,
        cpus: usize,
        tables: &TableManager,
    ) -> Option<String> {
        let origin = match self.source {
            RibShardsSource::Flag => "--rib-shards",
            RibShardsSource::Config => "config rib-shards",
            RibShardsSource::Default => return None,
        };
        let n = tables.num_shards();
        let default = cpus.clamp(1, table::MAX_NUM_SHARDS);
        if n >= default {
            return None;
        }
        let per_shard = tables.max_destinations_per_shard();
        // RFC 4271 §9 / RFC 4486: past the ceiling a shard refuses new
        // destinations (TableFull), so fewer shards means fewer routes.
        // TODO(rfc): audit F-2 (P1 #4): shard locks are std mutexes taken
        // on tokio workers and a whole-shard walk holds one for 1/N of a
        // family; with a small N that can delay KEEPALIVEs (RFC 4271
        // §4.4) until the dumps are chunked (scale steps 7-8).
        Some(format!(
            "RIB shards: explicit {n} from {origin} is below the default {default} (one per cpu, at most {}); per-family destination limit lowered to {} ({n} x {per_shard}) from the default {} ({default} x {per_shard}); whole-shard walks (ROUTE-REFRESH, initial dump to a new peer) hold a single lock for 1/{n} of the table, which can delay keepalives; recommend rib-shards >= {default} for large tables",
            config::MAX_RIB_SHARDS,
            tables.destination_limit_per_family(),
            default as u64 * u64::from(per_shard),
        ))
    }

    /// The warning for a reload that changes `global.config.rib-shards`
    /// from `old` to `new`, or `None` if it did not change. The shard count
    /// is startup-only: a reload never reshards.
    pub(crate) fn reload_warning(&self, old: Option<u16>, new: Option<u16>) -> Option<String> {
        if old == new {
            return None;
        }
        let show = |v: Option<u16>| v.map_or_else(|| "unset".to_string(), |n| n.to_string());
        let origin = match self.source {
            RibShardsSource::Flag => {
                "from --rib-shards, which overrides the config file".to_string()
            }
            RibShardsSource::Config => "from config rib-shards".to_string(),
            RibShardsSource::Default => Self::default_origin(),
        };
        Some(format!(
            "global.config.rib-shards is changed ({} -> {}); it is not applied until restart; running with {} RIB shards ({origin})",
            show(old),
            show(new),
            self.count,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn resolve(flag: Option<u16>, config: Option<u16>, cpus: usize) -> RibShards {
        RibShards::resolve(flag, config, cpus).unwrap()
    }

    fn shards(count: usize, source: RibShardsSource, overridden_config: Option<u16>) -> RibShards {
        RibShards {
            count,
            source,
            overridden_config,
        }
    }

    #[test]
    fn resolve_precedence() {
        use RibShardsSource::*;
        assert_eq!(resolve(Some(4), Some(8), 16), shards(4, Flag, Some(8)));
        assert_eq!(resolve(Some(4), None, 16), shards(4, Flag, None));
        assert_eq!(resolve(None, Some(8), 16), shards(8, Config, None));
        assert_eq!(resolve(None, None, 16), shards(16, Default, None));
        assert_eq!(resolve(None, None, 1000), shards(255, Default, None));
        assert_eq!(resolve(None, None, 0), shards(1, Default, None));
        assert_eq!(resolve(Some(1), Some(255), 4), shards(1, Flag, Some(255)));
        assert_eq!(resolve(Some(255), None, 4), shards(255, Flag, None));
        assert_eq!(resolve(None, Some(1), 4), shards(1, Config, None));
    }

    #[test]
    fn resolve_rejects_out_of_range() {
        for n in [0u16, 256] {
            let e = RibShards::resolve(Some(n), None, 4).unwrap_err();
            assert_eq!(e, format!("--rib-shards must be in 1..=255, got {n}"));
            let e = RibShards::resolve(None, Some(n), 4).unwrap_err();
            assert_eq!(
                e,
                format!("global.config.rib-shards must be in 1..=255, got {n}")
            );
            // The file is invalid even when a valid flag overrides it.
            let e = RibShards::resolve(Some(8), Some(n), 4).unwrap_err();
            assert!(e.starts_with("global.config.rib-shards"), "{e}");
        }
    }

    #[test]
    fn resolve_matrix() {
        // Every combination of flag and config over the boundary values:
        // an invalid config is an error whatever the flag; otherwise an
        // invalid flag is an error; otherwise flag > config > default.
        use RibShardsSource::*;
        let values = [
            None,
            Some(0u16),
            Some(1),
            Some(2),
            Some(255),
            Some(256),
            Some(u16::MAX),
        ];
        let valid = |v: u16| (1..=255).contains(&v);
        for flag in values {
            for config in values {
                for cpus in [0usize, 1, 6, 255, 256, usize::MAX] {
                    let got = RibShards::resolve(flag, config, cpus);
                    let want = match (flag, config) {
                        (_, Some(c)) if !valid(c) => Err(format!(
                            "global.config.rib-shards must be in 1..=255, got {c}"
                        )),
                        (Some(f), _) if !valid(f) => {
                            Err(format!("--rib-shards must be in 1..=255, got {f}"))
                        }
                        (Some(f), c) => Ok(shards(usize::from(f), Flag, c)),
                        (None, Some(c)) => Ok(shards(usize::from(c), Config, None)),
                        (None, None) => Ok(shards(cpus.clamp(1, 255), Default, None)),
                    };
                    assert_eq!(got, want, "flag {flag:?} config {config:?} cpus {cpus}");
                }
            }
        }
    }

    #[test]
    fn default_follows_cpus_up_to_255() {
        for (cpus, want) in [(1, 1), (2, 2), (254, 254), (255, 255), (256, 255)] {
            assert_eq!(resolve(None, None, cpus).count, want, "cpus {cpus}");
        }
    }

    #[test]
    fn config_value_reads_global_config() {
        let parse = |s: &str| -> config::BgpConfig { toml::from_str(s).unwrap() };
        assert_eq!(config_value(&config::BgpConfig::default()), None);
        assert_eq!(config_value(&parse("[global]\n")), None);
        assert_eq!(config_value(&parse("[global.config]\nas = 1\n")), None);
        assert_eq!(
            config_value(&parse("[global.config]\nas = 1\nrib-shards = 7\n")),
            Some(7)
        );
        // Out of range values are passed through; `resolve` refuses them.
        assert_eq!(
            config_value(&parse("[global.config]\nrib-shards = 0\n")),
            Some(0)
        );
    }

    #[test]
    fn startup_line_numbers_come_from_the_tables() {
        // The line reports the built tables, not the requested count.
        let rs = shards(3, RibShardsSource::Config, None);
        let tables = TableManager::new(5);
        assert_eq!(
            rs.startup_line(2, &tables),
            "RIB shards: 5 (from config rib-shards), 2 cpus; per-family destination limit up to 83886080 (5 x 16777216 per shard)"
        );
    }

    #[test]
    fn startup_lines_at_the_bounds() {
        for (rs, cpus, want) in [
            (
                resolve(Some(1), Some(255), 64),
                64,
                "RIB shards: 1 (from --rib-shards, overrides config rib-shards 255), 64 cpus; per-family destination limit up to 16777216 (1 x 16777216 per shard)",
            ),
            (
                resolve(None, Some(255), 1),
                1,
                "RIB shards: 255 (from config rib-shards), 1 cpus; per-family destination limit up to 4278190080 (255 x 16777216 per shard)",
            ),
            (
                resolve(None, None, 0),
                0,
                "RIB shards: 1 (default: one per cpu, at most 255), 0 cpus; per-family destination limit up to 16777216 (1 x 16777216 per shard)",
            ),
        ] {
            let tables = TableManager::new(rs.count);
            assert_eq!(rs.startup_line(cpus, &tables), want);
        }
    }

    #[test]
    fn reload_warning_with_overridden_config() {
        // The flag overrode config 8 at startup; the file now says 12.
        let rs = resolve(Some(4), Some(8), 16);
        assert_eq!(
            rs.reload_warning(Some(8), Some(12)).unwrap(),
            "global.config.rib-shards is changed (8 -> 12); it is not applied until restart; running with 4 RIB shards (from --rib-shards, which overrides the config file)"
        );
        assert_eq!(rs.reload_warning(Some(8), Some(8)), None);
        assert_eq!(
            rs.reload_warning(Some(8), None).unwrap(),
            "global.config.rib-shards is changed (8 -> unset); it is not applied until restart; running with 4 RIB shards (from --rib-shards, which overrides the config file)"
        );
    }

    #[test]
    fn startup_lines() {
        use RibShardsSource::*;
        let cases = [
            (
                shards(8, Config, None),
                "RIB shards: 8 (from config rib-shards), 4 cpus; per-family destination limit up to 134217728 (8 x 16777216 per shard)",
            ),
            (
                shards(12, Flag, Some(8)),
                "RIB shards: 12 (from --rib-shards, overrides config rib-shards 8), 4 cpus; per-family destination limit up to 201326592 (12 x 16777216 per shard)",
            ),
            (
                shards(12, Flag, None),
                "RIB shards: 12 (from --rib-shards), 4 cpus; per-family destination limit up to 201326592 (12 x 16777216 per shard)",
            ),
            (
                shards(4, Default, None),
                "RIB shards: 4 (default: one per cpu, at most 255), 4 cpus; per-family destination limit up to 67108864 (4 x 16777216 per shard)",
            ),
        ];
        for (rs, want) in cases {
            let tables = TableManager::new(rs.count);
            assert_eq!(rs.startup_line(4, &tables), want);
        }
    }

    #[test]
    fn startup_line_at_max_shards() {
        let rs = resolve(None, None, 1000);
        let tables = TableManager::new(rs.count);
        assert_eq!(
            rs.startup_line(1000, &tables),
            "RIB shards: 255 (default: one per cpu, at most 255), 1000 cpus; per-family destination limit up to 4278190080 (255 x 16777216 per shard)"
        );
    }

    fn below_default(rs: RibShards, cpus: usize) -> Option<String> {
        rs.below_default_warning(cpus, &TableManager::new(rs.count))
    }

    #[test]
    fn below_default_warning_flag() {
        assert_eq!(
            below_default(resolve(Some(1), None, 8), 8).unwrap(),
            "RIB shards: explicit 1 from --rib-shards is below the default 8 (one per cpu, at most 255); per-family destination limit lowered to 16777216 (1 x 16777216) from the default 134217728 (8 x 16777216); whole-shard walks (ROUTE-REFRESH, initial dump to a new peer) hold a single lock for 1/1 of the table, which can delay keepalives; recommend rib-shards >= 8 for large tables"
        );
        // A flag that overrides a config value names the flag.
        assert_eq!(
            below_default(resolve(Some(2), Some(16), 4), 4).unwrap(),
            "RIB shards: explicit 2 from --rib-shards is below the default 4 (one per cpu, at most 255); per-family destination limit lowered to 33554432 (2 x 16777216) from the default 67108864 (4 x 16777216); whole-shard walks (ROUTE-REFRESH, initial dump to a new peer) hold a single lock for 1/2 of the table, which can delay keepalives; recommend rib-shards >= 4 for large tables"
        );
    }

    #[test]
    fn below_default_warning_config() {
        assert_eq!(
            below_default(resolve(None, Some(2), 16), 16).unwrap(),
            "RIB shards: explicit 2 from config rib-shards is below the default 16 (one per cpu, at most 255); per-family destination limit lowered to 33554432 (2 x 16777216) from the default 268435456 (16 x 16777216); whole-shard walks (ROUTE-REFRESH, initial dump to a new peer) hold a single lock for 1/2 of the table, which can delay keepalives; recommend rib-shards >= 16 for large tables"
        );
    }

    #[test]
    fn no_below_default_warning_at_or_above_the_default() {
        // Equal to the default.
        assert_eq!(below_default(resolve(Some(8), None, 8), 8), None);
        assert_eq!(below_default(resolve(None, Some(8), 8), 8), None);
        assert_eq!(below_default(resolve(Some(1), None, 1), 1), None);
        // cpus = 0 still has a default of 1.
        assert_eq!(below_default(resolve(Some(1), None, 0), 0), None);
        // Above the default.
        assert_eq!(below_default(resolve(Some(12), None, 8), 8), None);
        assert_eq!(below_default(resolve(None, Some(255), 2), 2), None);
    }

    #[test]
    fn default_source_never_warns() {
        for cpus in [0usize, 1, 2, 8, 255, 256, 1000, usize::MAX] {
            let rs = resolve(None, None, cpus);
            assert_eq!(rs.source, RibShardsSource::Default);
            assert_eq!(below_default(rs, cpus), None, "cpus {cpus}");
        }
        // Even if the tables were built smaller than the default.
        let rs = shards(4, RibShardsSource::Default, None);
        assert_eq!(rs.below_default_warning(64, &TableManager::new(1)), None);
    }

    #[test]
    fn below_default_warning_past_255_cpus() {
        // More than 255 cpus: the default is 255, so 255 is not below it
        // and the advice never asks for more than 255.
        assert_eq!(below_default(resolve(Some(255), None, 1000), 1000), None);
        assert_eq!(below_default(resolve(None, Some(255), 256), 256), None);
        assert_eq!(
            below_default(resolve(None, Some(128), 1000), 1000).unwrap(),
            "RIB shards: explicit 128 from config rib-shards is below the default 255 (one per cpu, at most 255); per-family destination limit lowered to 2147483648 (128 x 16777216) from the default 4278190080 (255 x 16777216); whole-shard walks (ROUTE-REFRESH, initial dump to a new peer) hold a single lock for 1/128 of the table, which can delay keepalives; recommend rib-shards >= 255 for large tables"
        );
    }

    #[test]
    fn below_default_warning_numbers_come_from_the_tables() {
        // Like the startup line, the warning reports the built tables.
        let rs = shards(3, RibShardsSource::Flag, None);
        let tables = TableManager::with_destination_limit(2, 4);
        assert_eq!(
            rs.below_default_warning(6, &tables).unwrap(),
            "RIB shards: explicit 2 from --rib-shards is below the default 6 (one per cpu, at most 255); per-family destination limit lowered to 8 (2 x 4) from the default 24 (6 x 4); whole-shard walks (ROUTE-REFRESH, initial dump to a new peer) hold a single lock for 1/2 of the table, which can delay keepalives; recommend rib-shards >= 6 for large tables"
        );
    }

    #[test]
    fn reload_warnings() {
        use RibShardsSource::*;
        let config = shards(8, Config, None);
        assert_eq!(config.reload_warning(Some(8), Some(8)), None);
        assert_eq!(config.reload_warning(None, None), None);
        assert_eq!(
            config.reload_warning(Some(8), Some(12)).unwrap(),
            "global.config.rib-shards is changed (8 -> 12); it is not applied until restart; running with 8 RIB shards (from config rib-shards)"
        );
        assert_eq!(
            config.reload_warning(Some(8), None).unwrap(),
            "global.config.rib-shards is changed (8 -> unset); it is not applied until restart; running with 8 RIB shards (from config rib-shards)"
        );

        let flag = shards(4, Flag, None);
        assert_eq!(
            flag.reload_warning(None, Some(12)).unwrap(),
            "global.config.rib-shards is changed (unset -> 12); it is not applied until restart; running with 4 RIB shards (from --rib-shards, which overrides the config file)"
        );

        let default = shards(4, Default, None);
        assert_eq!(
            default.reload_warning(None, Some(2)).unwrap(),
            "global.config.rib-shards is changed (unset -> 2); it is not applied until restart; running with 4 RIB shards (default: one per cpu, at most 255)"
        );
    }
}
