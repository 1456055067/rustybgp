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

use futures::{FutureExt, StreamExt};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, SystemTime};
use tokio::io::AsyncWriteExt;
use tokio::time::Instant;
use tokio_stream::wrappers::UnboundedReceiverStream;
use tokio_util::codec::Encoder;
use tokio_util::sync::CancellationToken;

use rustybgp_packet::{Family, bgp, mrt};

use crate::error::Error;
use crate::event::{AdjRibInChange, BgpEvent, TableHandle};

fn adj_rib_in_to_mrt(change: &AdjRibInChange) -> mrt::Message {
    let header = mrt::MpHeader::new(
        change.source.remote_asn,
        change.source.local_asn,
        0,
        change.source.remote_addr,
        change.source.local_addr,
        true,
    );
    let body = if let Some(attrs) = &change.attrs {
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
    };
    mrt::Message::Mp {
        header,
        body,
        addpath: change.addpath,
    }
}

pub(crate) struct MrtDumper {
    pub(crate) filename: String,
    interval: u64,
}

impl MrtDumper {
    pub(crate) fn new(filename: &str, interval: u64) -> Self {
        MrtDumper {
            filename: filename.to_string(),
            interval,
        }
    }

    pub(crate) fn pathname(&self) -> String {
        if self.interval != 0 {
            chrono::Local::now().format(&self.filename).to_string()
        } else {
            self.filename.clone()
        }
    }

    pub(crate) async fn serve(
        &mut self,
        mut file: tokio::fs::File,
        cancel: CancellationToken,
        tables: TableHandle,
    ) -> Result<(), Error> {
        let subscription = tables.subscribe(false);
        let result = self.run_loop(&mut file, subscription.rx, cancel).await;
        tables.unsubscribe(subscription.id);
        result
    }

    pub(crate) async fn serve_table(
        &mut self,
        mut file: tokio::fs::File,
        cancel: CancellationToken,
        tables: TableHandle,
        router_id: Ipv4Addr,
    ) -> Result<(), Error> {
        dump_table(router_id, &tables, &mut file).await?;
        if self.interval == 0 {
            return Ok(());
        }
        let start = Instant::now() + Duration::from_secs(self.interval);
        let mut timer = tokio::time::interval_at(start, Duration::from_secs(self.interval));
        loop {
            tokio::select! {
                _ = timer.tick().fuse() => {
                    file = tokio::fs::File::create(std::path::Path::new(&self.pathname())).await?;
                    dump_table(router_id, &tables, &mut file).await?;
                }
                _ = cancel.cancelled() => return Ok(()),
            }
        }
    }

    async fn run_loop(
        &self,
        file: &mut tokio::fs::File,
        rx: tokio::sync::mpsc::UnboundedReceiver<BgpEvent>,
        cancel: CancellationToken,
    ) -> Result<(), Error> {
        let mut codec = mrt::MrtCodec::new();
        let mut rx = UnboundedReceiverStream::new(rx);
        let interval = if self.interval == 0 {
            60 * 24 * 60 * 365 * 100
        } else {
            self.interval
        };
        let start = Instant::now() + Duration::from_secs(interval);
        let mut timer = tokio::time::interval_at(start, Duration::from_secs(interval));
        loop {
            tokio::select! {
                event = rx.next() => {
                    match event {
                        Some(BgpEvent::AdjRibIn(change)) => {
                            let msg = adj_rib_in_to_mrt(&change);
                            let mut buf = bytes::BytesMut::with_capacity(8192);
                            codec.encode(&msg, &mut buf)?;
                            file.write_all(&buf).await?;
                        }
                        Some(BgpEvent::AdjRibInPost(_))
                        | Some(BgpEvent::AdjRibOutPre(_))
                        | Some(BgpEvent::AdjRibOutPost(_))
                        | Some(BgpEvent::PeerUp(_))
                        | Some(BgpEvent::PeerDown(_))
                        | Some(BgpEvent::LocRib(_))
                        | Some(BgpEvent::EndOfRib(_))
                        | Some(BgpEvent::EndOfSnapshot) => {}
                        None => return Ok(()),
                    }
                }
                _ = timer.tick().fuse() => {
                    if self.interval != 0 {
                        *file = tokio::fs::File::create(std::path::Path::new(&self.pathname()))
                            .await?;
                    }
                }
                _ = cancel.cancelled() => return Ok(()),
            }
        }
    }
}

pub(crate) async fn dump_table(
    router_id: Ipv4Addr,
    tables: &TableHandle,
    file: &mut tokio::fs::File,
) -> Result<(), Error> {
    let timestamp = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_secs() as u32;

    let ipv4_changes = tables.collect_loc_rib_paths(Family::IPV4);
    let ipv6_changes = tables.collect_loc_rib_paths(Family::IPV6);

    // Build peer index: one entry per unique remote peer address.
    let mut peer_index: HashMap<IpAddr, u16> = HashMap::new();
    let mut peers: Vec<mrt::PeerEntry> = Vec::new();
    for change in ipv4_changes.iter().chain(ipv6_changes.iter()) {
        for path in change.current_paths.iter() {
            let addr = path.source.remote_addr;
            let next_idx = peers.len() as u16;
            peer_index.entry(addr).or_insert_with(|| {
                peers.push(mrt::PeerEntry {
                    bgp_id: Ipv4Addr::from(path.source.router_id),
                    addr,
                    asn: path.source.remote_asn,
                });
                next_idx
            });
        }
    }

    let mut buf = bytes::BytesMut::with_capacity(4096);
    mrt::encode_table_dump(
        timestamp,
        &mrt::TableDumpRecord::PeerIndexTable { router_id, peers },
        &mut buf,
    )?;
    file.write_all(&buf).await?;

    let mut seq = 0u32;
    for change in &ipv4_changes {
        let entries: Vec<mrt::RibEntry> = change
            .current_paths
            .iter()
            .filter_map(|path| {
                let &idx = peer_index.get(&path.source.remote_addr)?;
                Some(mrt::RibEntry {
                    peer_index: idx,
                    originated: timestamp,
                    nexthop: path.nexthop,
                    attrs: path.attr.clone(),
                })
            })
            .collect();
        if entries.is_empty() {
            continue;
        }
        buf.clear();
        mrt::encode_table_dump(
            timestamp,
            &mrt::TableDumpRecord::RibIpv4Unicast {
                seq,
                prefix: change.net.clone(),
                entries,
            },
            &mut buf,
        )?;
        file.write_all(&buf).await?;
        seq += 1;
    }

    seq = 0;
    for change in &ipv6_changes {
        let entries: Vec<mrt::RibEntry> = change
            .current_paths
            .iter()
            .filter_map(|path| {
                let &idx = peer_index.get(&path.source.remote_addr)?;
                Some(mrt::RibEntry {
                    peer_index: idx,
                    originated: timestamp,
                    nexthop: path.nexthop,
                    attrs: path.attr.clone(),
                })
            })
            .collect();
        if entries.is_empty() {
            continue;
        }
        buf.clear();
        mrt::encode_table_dump(
            timestamp,
            &mrt::TableDumpRecord::RibIpv6Unicast {
                seq,
                prefix: change.net.clone(),
                entries,
            },
            &mut buf,
        )?;
        file.write_all(&buf).await?;
        seq += 1;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::table_manager::TableManager;
    use rustybgp_packet as packet;
    use rustybgp_table as table;
    use std::collections::{BTreeMap, BTreeSet};
    use std::sync::Arc;

    fn peer(last: u8) -> Arc<table::Source> {
        Arc::new(table::Source::new(
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, last)),
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 254)),
            64512 + u32::from(last),
            64512,
            Ipv4Addr::new(192, 0, 2, last),
            table::PeerRole::Ebgp,
        ))
    }

    /// Decoded TABLE_DUMP_V2 file: the PEER_INDEX_TABLE addresses in
    /// order, and per RIB_IPV4_UNICAST record (seq, prefix, peer indexes).
    struct Dump {
        peers: Vec<IpAddr>,
        ribs: Vec<(u32, String, Vec<u16>)>,
    }

    fn be16(b: &[u8]) -> u16 {
        u16::from_be_bytes([b[0], b[1]])
    }

    fn be32(b: &[u8]) -> u32 {
        u32::from_be_bytes([b[0], b[1], b[2], b[3]])
    }

    fn decode(mut buf: &[u8]) -> Dump {
        let mut dump = Dump {
            peers: Vec::new(),
            ribs: Vec::new(),
        };
        let mut first = true;
        while !buf.is_empty() {
            let (kind, subtype, len) = (be16(&buf[4..]), be16(&buf[6..]), be32(&buf[8..]));
            assert_eq!(kind, 13, "TABLE_DUMP_V2");
            let body = &buf[12..12 + len as usize];
            buf = &buf[12 + len as usize..];
            match subtype {
                1 => {
                    assert!(first, "PEER_INDEX_TABLE must be the first record");
                    let view_len = usize::from(be16(&body[4..]));
                    let mut p = &body[6 + view_len..];
                    let count = be16(p);
                    p = &p[2..];
                    for _ in 0..count {
                        let ty = p[0];
                        let alen = if ty & 1 == 1 { 16 } else { 4 };
                        let addr = if alen == 4 {
                            IpAddr::V4(Ipv4Addr::new(p[5], p[6], p[7], p[8]))
                        } else {
                            let mut o = [0u8; 16];
                            o.copy_from_slice(&p[5..21]);
                            IpAddr::from(o)
                        };
                        dump.peers.push(addr);
                        p = &p[5 + alen + if ty & 2 == 2 { 4 } else { 2 }..];
                    }
                    assert!(p.is_empty());
                }
                2 => {
                    assert!(!first);
                    let seq = be32(body);
                    let mask = body[4];
                    let plen = usize::from(mask).div_ceil(8);
                    let mut o = [0u8; 4];
                    o[..plen].copy_from_slice(&body[5..5 + plen]);
                    let prefix = format!("{}/{mask}", Ipv4Addr::from(o));
                    let mut p = &body[5 + plen..];
                    let count = be16(p);
                    p = &p[2..];
                    let mut idx = Vec::new();
                    for _ in 0..count {
                        idx.push(be16(p));
                        let alen = usize::from(be16(&p[6..]));
                        p = &p[8 + alen..];
                    }
                    assert!(p.is_empty());
                    dump.ribs.push((seq, prefix, idx));
                }
                other => panic!("unexpected subtype {other}"),
            }
            first = false;
        }
        dump
    }

    #[tokio::test]
    async fn table_dump_is_complete_and_consistent_for_many_keys() {
        // TABLE_DUMP_V2 follows Loc-RIB order, which is per destination-map
        // key; the PEER_INDEX_TABLE is built in first-seen order over that
        // same walk, so its order varies too. Whatever the order, every RIB
        // entry's peer index must resolve to the right peer, sequence numbers
        // must run 0.., and the set of prefixes must be the Loc-RIB.
        let (a, b, c) = (peer(1), peer(2), peer(3));
        let mut want: BTreeMap<String, BTreeSet<IpAddr>> = BTreeMap::new();
        for i in 0..96u32 {
            let e = want.entry(format!("198.18.{i}.0/24")).or_default();
            e.insert(a.remote_addr);
            if i % 2 == 0 {
                e.insert(b.remote_addr);
            }
            if i % 3 == 0 {
                e.insert(c.remote_addr);
            }
        }
        let path = std::env::temp_dir().join(format!(
            "rustybgp-qa-mrt-{}-{:?}.dump",
            std::process::id(),
            std::thread::current().id()
        ));
        let mut pit_orders = BTreeSet::new();
        for _ in 0..16 {
            let tables = Arc::new(TableManager::new(4));
            for (net, srcs) in &want {
                for src in [&a, &b, &c] {
                    if srcs.contains(&src.remote_addr) {
                        let nlri: packet::Nlri = net.parse().unwrap();
                        tables.insert_route(
                            Arc::clone(src),
                            Family::IPV4,
                            packet::PathNlri::new(nlri),
                            Some(bgp::Nexthop::V4(Ipv4Addr::new(192, 0, 2, 1))),
                            Arc::new(packet::PathAttributes::default()),
                            None,
                            0,
                        );
                    }
                }
            }
            let mut file = tokio::fs::File::create(&path).await.unwrap();
            dump_table(Ipv4Addr::new(192, 0, 2, 254), &tables, &mut file)
                .await
                .unwrap();
            file.flush().await.unwrap();
            drop(file);
            let dump = decode(&std::fs::read(&path).unwrap());

            let pit: BTreeSet<IpAddr> = dump.peers.iter().copied().collect();
            assert_eq!(pit.len(), 3, "a peer listed twice or missing");
            assert_eq!(pit.len(), dump.peers.len());
            pit_orders.insert(dump.peers.clone());
            assert_eq!(dump.ribs.len(), want.len());
            let mut got: BTreeMap<String, BTreeSet<IpAddr>> = BTreeMap::new();
            for (i, (seq, prefix, idx)) in dump.ribs.iter().enumerate() {
                assert_eq!(*seq as usize, i, "sequence numbers must run 0..");
                let peers: BTreeSet<IpAddr> =
                    idx.iter().map(|&k| dump.peers[usize::from(k)]).collect();
                assert_eq!(peers.len(), idx.len());
                assert!(
                    got.insert(prefix.clone(), peers).is_none(),
                    "{prefix} twice"
                );
            }
            assert_eq!(got, want);
        }
        let _ = std::fs::remove_file(&path);
        // Not asserted (it can legitimately repeat): how many distinct
        // PEER_INDEX_TABLE orders 16 dumps produced.
        eprintln!("distinct PEER_INDEX_TABLE orders: {}", pit_orders.len());
    }
}
