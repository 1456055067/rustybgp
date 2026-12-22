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

#![recursion_limit = "1024"]
#![warn(unreachable_pub)]

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
pub(crate) use rustybgp_api as api;
pub(crate) use rustybgp_config as config;
mod auth;
mod bfd;
mod bmp;
mod convert;
mod error;
mod event;
mod fsm;
mod gr;
mod lock_stats;
mod mrt;
mod peer_tx;
mod proto;
mod rib_shards;
mod rpki;
mod rtc;
mod table_manager;
use std::str::FromStr;

use clap::{Arg, Command};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

fn cli() -> Command {
    let version: &'static str = concat!("v", env!("CARGO_PKG_VERSION"), "-", env!("GIT_HASH"));
    Command::new("rustybgpd")
        .version(version)
        .arg(
            Arg::new("config")
                .short('f')
                .long("config-file")
                .num_args(1)
                .help("specifying a config file"),
        )
        .arg(
            Arg::new("asn")
                .long("as-number")
                .num_args(1)
                .help("specify as number"),
        )
        .arg(
            Arg::new("id")
                .long("router-id")
                .num_args(1)
                .value_parser(clap::value_parser!(std::net::Ipv4Addr))
                .help("specify router id"),
        )
        .arg(
            Arg::new("any")
                .long("any-peers")
                .action(clap::ArgAction::SetTrue)
                .help("accept any peers"),
        )
        .arg(
            Arg::new("graceful-restart")
                .long("graceful-restart")
                .action(clap::ArgAction::SetTrue)
                .help("set Restart State bit (R) in GR capability; clear after all peers send EOR"),
        )
        .arg(
            Arg::new("api-hosts")
                .long("api-hosts")
                .num_args(1)
                .help("specify the host that the API server listens on (default: 0.0.0.0:50051)"),
        )
        .arg(
            Arg::new("rib-shards")
                .long("rib-shards")
                .value_name("N")
                .num_args(1)
                .value_parser(clap::value_parser!(u16).range(1..=i64::from(config::MAX_RIB_SHARDS)))
                .help(
                    "number of RIB shards, 1-255; overrides global.config.rib-shards \
                     (default: number of CPUs, at most 255)",
                ),
        )
}

#[tokio::main]
async fn main() -> Result<(), std::io::Error> {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();
    let args = cli().get_matches();

    let conf_path = args
        .get_one::<String>("config")
        .map(std::path::PathBuf::from);
    let conf = if let Some(conf) = conf_path.as_ref() {
        let conf: config::BgpConfig = config::read_from_file(conf).expect("invalid configuration");
        Some(conf)
    } else {
        let as_number = if let Some(asn) = args.get_one::<String>("asn") {
            asn.parse().unwrap()
        } else {
            0
        };
        let router_id = if let Some(id) = args.get_one::<Ipv4Addr>("id") {
            Some(*id)
        } else {
            if as_number != 0 {
                panic!("both as number and router-id must be specified");
            }
            None
        };
        if as_number != 0 {
            let conf = config::BgpConfig {
                global: Some(config::Global {
                    config: Some(config::GlobalConfig {
                        r#as: Some(as_number),
                        router_id,
                        ..Default::default()
                    }),
                    ..Default::default()
                }),
                ..Default::default()
            };
            Some(conf)
        } else {
            None
        }
    };

    let cpus = num_cpus::get();
    log::info!("Hello, RustyBGPd ({} cpus)!", cpus);

    // Fixed for the life of the process; a config reload does not change it.
    let rib_shards = match rib_shards::RibShards::resolve(
        args.get_one::<u16>("rib-shards").copied(),
        conf.as_ref().and_then(rib_shards::config_value),
        cpus,
    ) {
        Ok(r) => r,
        Err(e) => {
            log::error!("{e}");
            std::process::exit(1);
        }
    };

    let api_sockaddr = if let Some(api_hosts) = args.get_one::<String>("api-hosts") {
        SocketAddr::from_str(api_hosts).expect("invalid API host address")
    } else {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 50051)
    };

    #[cfg(feature = "shard-lock-stats")]
    lock_stats::start_reporter();

    event::main(
        conf,
        conf_path,
        args.get_flag("any"),
        args.get_flag("graceful-restart"),
        api_sockaddr,
        rib_shards,
    )
    .await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(value: &str) -> Result<Option<u16>, clap::error::ErrorKind> {
        cli()
            .try_get_matches_from(["rustybgpd", "--rib-shards", value])
            .map(|m| m.get_one::<u16>("rib-shards").copied())
            .map_err(|e| e.kind())
    }

    #[test]
    fn rib_shards_flag_range() {
        assert_eq!(parse("1"), Ok(Some(1)));
        assert_eq!(parse("255"), Ok(Some(255)));
        for bad in ["0", "256", "-1", "abc", "65536"] {
            assert!(parse(bad).is_err(), "--rib-shards {bad}");
        }
        let e = cli()
            .try_get_matches_from(["rustybgpd", "--rib-shards", "0"])
            .unwrap_err()
            .to_string();
        assert!(e.contains("--rib-shards <N>"), "{e}");
        assert!(e.contains("1..=255"), "{e}");
    }

    #[test]
    fn rib_shards_flag_absent() {
        let m = cli().try_get_matches_from(["rustybgpd"]).unwrap();
        assert_eq!(m.get_one::<u16>("rib-shards"), None);
    }

    #[test]
    fn rib_shards_flag_forms() {
        let get = |args: &[&str]| {
            cli()
                .try_get_matches_from(args)
                .map(|m| m.get_one::<u16>("rib-shards").copied())
                .map_err(|e| e.kind())
        };
        assert_eq!(get(&["rustybgpd", "--rib-shards=8"]), Ok(Some(8)));
        assert_eq!(get(&["rustybgpd", "--rib-shards", "2"]), Ok(Some(2)));
        assert_eq!(get(&["rustybgpd", "--rib-shards", "254"]), Ok(Some(254)));
        // Together with a config file: both are kept, the flag wins later.
        let m = cli()
            .try_get_matches_from(["rustybgpd", "-f", "x.toml", "--rib-shards", "12"])
            .unwrap();
        assert_eq!(
            m.get_one::<String>("config").map(String::as_str),
            Some("x.toml")
        );
        assert_eq!(m.get_one::<u16>("rib-shards"), Some(&12));
        // A missing value, an empty value and a repeated flag are errors.
        assert!(get(&["rustybgpd", "--rib-shards"]).is_err());
        assert!(get(&["rustybgpd", "--rib-shards="]).is_err());
        assert!(get(&["rustybgpd", "--rib-shards", "2", "--rib-shards", "3"]).is_err());
        for bad in ["4294967296", "18446744073709551616", "1.5", "0x10", "8 "] {
            assert!(get(&["rustybgpd", "--rib-shards", bad]).is_err(), "{bad}");
        }
    }

    #[test]
    fn rib_shards_flag_256_error_names_the_range() {
        let e = cli()
            .try_get_matches_from(["rustybgpd", "--rib-shards", "256"])
            .unwrap_err();
        assert_eq!(e.kind(), clap::error::ErrorKind::ValueValidation);
        let e = e.to_string();
        assert!(e.contains("--rib-shards <N>"), "{e}");
        assert!(e.contains("1..=255"), "{e}");
        // clap exits with 2 on a usage error.
        assert_eq!(
            cli()
                .try_get_matches_from(["rustybgpd", "--rib-shards", "0"])
                .unwrap_err()
                .exit_code(),
            2
        );
    }

    #[test]
    fn cli_is_consistent() {
        cli().debug_assert();
    }
}
