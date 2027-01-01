//! Async BEP-15 announce: connect then announce over one UdpSocket, with bounded UDP
//! retries, transaction-id filtering, and short-lived `connection_id` reuse.
use crate::codec::{
    build_announce_request, build_connect_request, parse_announce_response, parse_connect_response,
    AnnounceEvent, TransferState,
};
use crate::{Result, TrackerError};
use std::collections::HashMap;
use std::net::{SocketAddr, SocketAddrV4};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio::time::timeout;

const RECV_TIMEOUT: Duration = Duration::from_secs(8);
const RETRY_INTERVAL: Duration = Duration::from_millis(750);
const MAX_STRAY_DATAGRAMS: usize = 16;
/// BEP-15 `connection_id`s remain valid for 60 s; reuse them for 50 s so warm announces and
/// periodic seeder refreshes complete in 1 RTT instead of 2 RTT.
const CONN_ID_TTL: Duration = Duration::from_secs(50);
const MAX_CONN_CACHE_ENTRIES: usize = 256;

struct CachedConn {
    conn_id: u64,
    generation: u64,
    expires: Instant,
}

#[derive(Default)]
struct ConnIdCache {
    next_gen: u64,
    entries: HashMap<SocketAddrV4, CachedConn>,
}

impl ConnIdCache {
    fn get(&mut self, tracker: SocketAddrV4, now: Instant) -> Option<(u64, u64)> {
        self.entries.retain(|_, entry| entry.expires > now);
        self.entries
            .get(&tracker)
            .map(|entry| (entry.conn_id, entry.generation))
    }

    fn insert(&mut self, tracker: SocketAddrV4, conn_id: u64, now: Instant) -> u64 {
        self.entries.retain(|_, entry| entry.expires > now);
        if self.entries.len() >= MAX_CONN_CACHE_ENTRIES && !self.entries.contains_key(&tracker) {
            if let Some(oldest) = self
                .entries
                .iter()
                .min_by_key(|(_, entry)| entry.expires)
                .map(|(k, _)| *k)
            {
                self.entries.remove(&oldest);
            }
        }
        self.next_gen = self.next_gen.wrapping_add(1);
        let generation = self.next_gen;
        self.entries.insert(
            tracker,
            CachedConn {
                conn_id,
                generation,
                expires: now + CONN_ID_TTL,
            },
        );
        generation
    }

    fn remove_if_gen(&mut self, tracker: SocketAddrV4, expected_gen: u64) {
        if self
            .entries
            .get(&tracker)
            .is_some_and(|entry| entry.generation == expected_gen)
        {
            self.entries.remove(&tracker);
        }
    }
}

enum ConnectOrCachedAnnounce {
    Connected(u64),
    CachedAnnounce(Vec<SocketAddrV4>),
}

fn datagram_txid(pkt: &[u8]) -> Option<u32> {
    (pkt.len() >= 8).then(|| u32::from_be_bytes([pkt[4], pkt[5], pkt[6], pkt[7]]))
}

fn parse_connect_datagram(pkt: &[u8], expected_txid: u32) -> Option<Result<u64>> {
    if datagram_txid(pkt)? != expected_txid {
        return None;
    }
    match parse_connect_response(pkt, expected_txid) {
        Ok(conn_id) => Some(Ok(conn_id)),
        Err(TrackerError::Tracker(msg)) => Some(Err(TrackerError::Tracker(msg))),
        Err(_) => None,
    }
}

fn parse_announce_datagram(pkt: &[u8], expected_txid: u32) -> Option<Result<Vec<SocketAddrV4>>> {
    if datagram_txid(pkt)? != expected_txid {
        return None;
    }
    match parse_announce_response(pkt, expected_txid) {
        Ok((_interval, peers)) => Some(Ok(peers)),
        Err(TrackerError::Tracker(msg)) => Some(Err(TrackerError::Tracker(msg))),
        Err(_) => None,
    }
}

fn global_conn_cache() -> &'static Mutex<ConnIdCache> {
    static CACHE: OnceLock<Mutex<ConnIdCache>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(ConnIdCache::default()))
}

/// Announce to a UDP tracker and return its peer list.
#[allow(clippy::too_many_arguments)]
pub async fn announce(
    tracker: SocketAddrV4,
    infohash: &[u8; 20],
    peer_id: &[u8; 20],
    port: u16,
    num_want: i32,
    transfer: TransferState,
    event: AnnounceEvent,
) -> Result<Vec<SocketAddrV4>> {
    announce_with_options(
        tracker,
        infohash,
        peer_id,
        port,
        num_want,
        transfer,
        event,
        global_conn_cache(),
        RETRY_INTERVAL,
        RECV_TIMEOUT,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn announce_with_options(
    tracker: SocketAddrV4,
    infohash: &[u8; 20],
    peer_id: &[u8; 20],
    port: u16,
    num_want: i32,
    transfer: TransferState,
    event: AnnounceEvent,
    cache: &Mutex<ConnIdCache>,
    retry_interval: Duration,
    total_timeout: Duration,
) -> Result<Vec<SocketAddrV4>> {
    let sock = UdpSocket::bind("0.0.0.0:0").await?;
    sock.connect(SocketAddr::V4(tracker)).await?;
    let mut buf = [0u8; 4096];
    let overall_deadline = tokio::time::Instant::now() + total_timeout;

    // Fast path: reuse a recently obtained BEP-15 connection_id (1 RTT). If the tracker
    // explicitly rejects it, invalidate only that generation and fall back to a fresh connect.
    // If it merely times out after `retry_interval` (e.g. high-RTT tracker > 750 ms), keep its
    // transaction id active while starting a fresh connect so a valid late reply is still accepted.
    let mut pending_cached: Option<(u32, u64)> = None;
    let cached = cache
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(tracker, Instant::now());
    if let Some((connection_id, cached_gen)) = cached {
        let cached_atxid: u32 = rand::random();
        let req = build_announce_request(
            connection_id,
            cached_atxid,
            infohash,
            peer_id,
            port,
            num_want,
            &transfer,
            event,
        );
        let fast_deadline = overall_deadline.min(tokio::time::Instant::now() + retry_interval);
        match send_and_parse(
            &sock,
            &req,
            &mut buf,
            retry_interval,
            fast_deadline,
            |pkt| parse_announce_datagram(pkt, cached_atxid),
        )
        .await
        {
            Ok(peers) => return Ok(peers),
            Err(TrackerError::Timeout) => {
                // Keep the in-flight cached announce live during fallback so a slow-but-healthy
                // tracker (RTT > retry_interval) can still complete in 1 RTT.
                pending_cached = Some((cached_atxid, cached_gen));
            }
            Err(_) => {
                cache
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove_if_gen(tracker, cached_gen);
            }
        }
    }

    // Fresh connect (with bounded UDP retry; still accepts a valid late reply to a timed-out
    // cached announce on the same socket).
    let mut ctxid: u32 = rand::random();
    while pending_cached.is_some_and(|(atxid, _)| atxid == ctxid) {
        ctxid = rand::random();
    }
    let creq = build_connect_request(ctxid);
    let pending_atxid = pending_cached.map(|(atxid, _)| atxid);
    let connect_result = send_and_parse(
        &sock,
        &creq,
        &mut buf,
        retry_interval,
        overall_deadline,
        |pkt| {
            if let Some(res) = parse_connect_datagram(pkt, ctxid) {
                return Some(res.map(ConnectOrCachedAnnounce::Connected));
            }
            if let Some(cached_atxid) = pending_atxid {
                if let Some(Ok(peers)) = parse_announce_datagram(pkt, cached_atxid) {
                    return Some(Ok(ConnectOrCachedAnnounce::CachedAnnounce(peers)));
                }
            }
            None
        },
    )
    .await;
    let connection_id = match connect_result {
        Ok(ConnectOrCachedAnnounce::CachedAnnounce(peers)) => return Ok(peers),
        Ok(ConnectOrCachedAnnounce::Connected(conn_id)) => conn_id,
        Err(err) => {
            if let Some((_, cached_gen)) = pending_cached {
                cache
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove_if_gen(tracker, cached_gen);
            }
            return Err(err);
        }
    };
    cache
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(tracker, connection_id, Instant::now());

    // Announce (with bounded UDP retry; skips late duplicate connect replies by txid and still
    // accepts a valid late cached-announce reply if one arrives first).
    let mut atxid: u32 = rand::random();
    while atxid == ctxid || pending_atxid == Some(atxid) {
        atxid = rand::random();
    }
    let req = build_announce_request(
        connection_id,
        atxid,
        infohash,
        peer_id,
        port,
        num_want,
        &transfer,
        event,
    );
    send_and_parse(
        &sock,
        &req,
        &mut buf,
        retry_interval,
        overall_deadline,
        |pkt| {
            if let Some(res) = parse_announce_datagram(pkt, atxid) {
                return Some(res);
            }
            if let Some(cached_atxid) = pending_atxid {
                if let Some(Ok(peers)) = parse_announce_datagram(pkt, cached_atxid) {
                    return Some(Ok(peers));
                }
            }
            None
        },
    )
    .await
}

/// Send `req` and wait for a datagram accepted by `parse`, resending `req` every `retry_interval`
/// until `deadline`. Both send and receive are bounded by `deadline`. Stray or malformed datagrams
/// (such as a late duplicate `connect` response arriving during `announce`) are skipped up to
/// `MAX_STRAY_DATAGRAMS` without poisoning the exchange.
async fn send_and_parse<T>(
    sock: &UdpSocket,
    req: &[u8],
    buf: &mut [u8],
    retry_interval: Duration,
    deadline: tokio::time::Instant,
    parse: impl Fn(&[u8]) -> Option<Result<T>>,
) -> Result<T> {
    let mut stray = 0usize;
    loop {
        let now = tokio::time::Instant::now();
        let remaining_total = deadline.saturating_duration_since(now);
        if remaining_total.is_zero() {
            return Err(TrackerError::Timeout);
        }
        match timeout(remaining_total, sock.send(req)).await {
            Ok(Ok(_)) => {}
            Ok(Err(e)) => return Err(e.into()),
            Err(_) => return Err(TrackerError::Timeout),
        }
        let attempt_deadline = deadline.min(now + retry_interval);
        loop {
            let remaining = attempt_deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                break;
            }
            match timeout(remaining, sock.recv(buf)).await {
                Ok(Ok(n)) => {
                    if let Some(parsed) = parse(&buf[..n]) {
                        return parsed;
                    }
                    stray += 1;
                    if stray > MAX_STRAY_DATAGRAMS {
                        return Err(TrackerError::TransactionMismatch);
                    }
                }
                Ok(Err(e)) => return Err(e.into()),
                Err(_) => break, // retry interval elapsed; retransmit
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Deterministic: a local fake "tracker" that answers one connect + one announce.
    #[tokio::test]
    async fn announce_against_local_fake_tracker() {
        use tokio::net::UdpSocket;
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_addr = server.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            // connect
            let (n, peer) = server.recv_from(&mut buf).await.unwrap();
            let txid = u32::from_be_bytes([buf[12], buf[13], buf[14], buf[15]]);
            assert_eq!(n, 16);
            let mut resp = Vec::new();
            resp.extend_from_slice(&0u32.to_be_bytes());
            resp.extend_from_slice(&txid.to_be_bytes());
            resp.extend_from_slice(&42u64.to_be_bytes()); // conn id
            server.send_to(&resp, peer).await.unwrap();
            // announce
            let (_n, peer) = server.recv_from(&mut buf).await.unwrap();
            let atxid = u32::from_be_bytes([buf[12], buf[13], buf[14], buf[15]]);
            let mut ar = Vec::new();
            ar.extend_from_slice(&1u32.to_be_bytes());
            ar.extend_from_slice(&atxid.to_be_bytes());
            ar.extend_from_slice(&1800u32.to_be_bytes());
            ar.extend_from_slice(&0u32.to_be_bytes());
            ar.extend_from_slice(&1u32.to_be_bytes());
            ar.extend_from_slice(&[9, 9, 9, 9]);
            ar.extend_from_slice(&1234u16.to_be_bytes());
            server.send_to(&ar, peer).await.unwrap();
        });

        let server_v4 = match server_addr {
            std::net::SocketAddr::V4(a) => a,
            _ => panic!("want v4"),
        };
        let peers = announce(
            server_v4,
            &[1u8; 20],
            &[2u8; 20],
            6881,
            50,
            TransferState::default(),
            AnnounceEvent::Started,
        )
        .await
        .unwrap();
        assert_eq!(peers, vec!["9.9.9.9:1234".parse().unwrap()]);
        handle.await.unwrap();
    }

    #[test]
    fn a_connect_refusal_is_an_answer_even_when_it_is_short() {
        let mut refusal = 3u32.to_be_bytes().to_vec();
        refusal.extend_from_slice(&7u32.to_be_bytes());
        refusal.extend_from_slice(b"no");
        assert!(matches!(
            parse_connect_datagram(&refusal, 7),
            Some(Err(TrackerError::Tracker(msg))) if msg == "no"
        ));
        // Another transaction's refusal is a stray datagram.
        assert!(parse_connect_datagram(&refusal, 8).is_none());
    }

    #[tokio::test]
    async fn retry_recovers_from_dropped_connect_and_announce_packets() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_v4 = match server.local_addr().unwrap() {
            SocketAddr::V4(a) => a,
            _ => panic!("want v4"),
        };
        let handle = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            // Drop first connect packet, answer the retry.
            let (n1, _) = server.recv_from(&mut buf).await.unwrap();
            assert_eq!(n1, 16);
            let (n2, peer) = server.recv_from(&mut buf).await.unwrap();
            assert_eq!(n2, 16);
            let ctxid = u32::from_be_bytes([buf[12], buf[13], buf[14], buf[15]]);
            let mut resp = Vec::new();
            resp.extend_from_slice(&0u32.to_be_bytes());
            resp.extend_from_slice(&ctxid.to_be_bytes());
            resp.extend_from_slice(&77u64.to_be_bytes());
            server.send_to(&resp, peer).await.unwrap();

            // Drop first announce packet, answer the retry.
            let (a1, _) = server.recv_from(&mut buf).await.unwrap();
            assert_eq!(a1, 98);
            let (a2, peer) = server.recv_from(&mut buf).await.unwrap();
            assert_eq!(a2, 98);
            let atxid = u32::from_be_bytes([buf[12], buf[13], buf[14], buf[15]]);
            let mut ar = Vec::new();
            ar.extend_from_slice(&1u32.to_be_bytes());
            ar.extend_from_slice(&atxid.to_be_bytes());
            ar.extend_from_slice(&1800u32.to_be_bytes());
            ar.extend_from_slice(&0u32.to_be_bytes());
            ar.extend_from_slice(&1u32.to_be_bytes());
            ar.extend_from_slice(&[203, 0, 113, 10]);
            ar.extend_from_slice(&8621u16.to_be_bytes());
            server.send_to(&ar, peer).await.unwrap();
        });

        let cache = Mutex::new(ConnIdCache::default());
        let peers = announce_with_options(
            server_v4,
            &[1u8; 20],
            &[2u8; 20],
            6881,
            50,
            TransferState::default(),
            AnnounceEvent::Started,
            &cache,
            Duration::from_millis(50),
            Duration::from_secs(2),
        )
        .await
        .unwrap();
        assert_eq!(peers, vec!["203.0.113.10:8621".parse().unwrap()]);
        handle.await.unwrap();
    }

    #[tokio::test]
    async fn late_duplicate_connect_reply_does_not_poison_announce() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_v4 = match server.local_addr().unwrap() {
            SocketAddr::V4(a) => a,
            _ => panic!("want v4"),
        };
        let handle = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            let (_, peer) = server.recv_from(&mut buf).await.unwrap();
            let ctxid = u32::from_be_bytes([buf[12], buf[13], buf[14], buf[15]]);
            let mut cresp = Vec::new();
            cresp.extend_from_slice(&0u32.to_be_bytes());
            cresp.extend_from_slice(&ctxid.to_be_bytes());
            cresp.extend_from_slice(&99u64.to_be_bytes());
            server.send_to(&cresp, peer).await.unwrap();

            // Receive announce, then send a stray duplicate connect response BEFORE the real
            // announce response — simulating a delayed retry reply arriving during announce.
            let (_, peer) = server.recv_from(&mut buf).await.unwrap();
            let atxid = u32::from_be_bytes([buf[12], buf[13], buf[14], buf[15]]);
            server.send_to(&cresp, peer).await.unwrap();

            let mut ar = Vec::new();
            ar.extend_from_slice(&1u32.to_be_bytes());
            ar.extend_from_slice(&atxid.to_be_bytes());
            ar.extend_from_slice(&1800u32.to_be_bytes());
            ar.extend_from_slice(&0u32.to_be_bytes());
            ar.extend_from_slice(&1u32.to_be_bytes());
            ar.extend_from_slice(&[203, 0, 113, 11]);
            ar.extend_from_slice(&8622u16.to_be_bytes());
            server.send_to(&ar, peer).await.unwrap();
        });

        let cache = Mutex::new(ConnIdCache::default());
        let peers = announce_with_options(
            server_v4,
            &[3u8; 20],
            &[4u8; 20],
            6881,
            50,
            TransferState::default(),
            AnnounceEvent::Started,
            &cache,
            Duration::from_millis(200),
            Duration::from_secs(2),
        )
        .await
        .unwrap();
        assert_eq!(peers, vec!["203.0.113.11:8622".parse().unwrap()]);
        handle.await.unwrap();
    }

    #[tokio::test]
    async fn cached_connection_id_reuses_one_rtt_and_falls_back_on_tracker_error() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_v4 = match server.local_addr().unwrap() {
            SocketAddr::V4(a) => a,
            _ => panic!("want v4"),
        };
        let handle = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            // Call 1: connect + announce (issues conn_id 101).
            let (n, peer) = server.recv_from(&mut buf).await.unwrap();
            assert_eq!(n, 16);
            let ctxid = u32::from_be_bytes([buf[12], buf[13], buf[14], buf[15]]);
            let mut cresp = Vec::new();
            cresp.extend_from_slice(&0u32.to_be_bytes());
            cresp.extend_from_slice(&ctxid.to_be_bytes());
            cresp.extend_from_slice(&101u64.to_be_bytes());
            server.send_to(&cresp, peer).await.unwrap();

            let (n, peer) = server.recv_from(&mut buf).await.unwrap();
            assert_eq!(n, 98);
            assert_eq!(u64::from_be_bytes(buf[..8].try_into().unwrap()), 101);
            let atxid = u32::from_be_bytes([buf[12], buf[13], buf[14], buf[15]]);
            let mut ar = Vec::new();
            ar.extend_from_slice(&1u32.to_be_bytes());
            ar.extend_from_slice(&atxid.to_be_bytes());
            ar.extend_from_slice(&1800u32.to_be_bytes());
            ar.extend_from_slice(&0u32.to_be_bytes());
            ar.extend_from_slice(&1u32.to_be_bytes());
            ar.extend_from_slice(&[203, 0, 113, 12]);
            ar.extend_from_slice(&8621u16.to_be_bytes());
            server.send_to(&ar, peer).await.unwrap();

            // Call 2: direct announce with cached conn_id 101 (no connect packet!).
            let (n, peer) = server.recv_from(&mut buf).await.unwrap();
            assert_eq!(
                n, 98,
                "second announce must skip connect using cached conn_id"
            );
            assert_eq!(u64::from_be_bytes(buf[..8].try_into().unwrap()), 101);
            let atxid = u32::from_be_bytes([buf[12], buf[13], buf[14], buf[15]]);
            ar[4..8].copy_from_slice(&atxid.to_be_bytes());
            server.send_to(&ar, peer).await.unwrap();

            // Call 3: server rejects stale conn_id 101 with action=3 error; client must fall back
            // to fresh connect (conn_id 202) and complete announce.
            let (n, peer) = server.recv_from(&mut buf).await.unwrap();
            assert_eq!(n, 98);
            let atxid = u32::from_be_bytes([buf[12], buf[13], buf[14], buf[15]]);
            let mut eresp = Vec::new();
            eresp.extend_from_slice(&3u32.to_be_bytes());
            eresp.extend_from_slice(&atxid.to_be_bytes());
            eresp.extend_from_slice(b"expired connection_id");
            server.send_to(&eresp, peer).await.unwrap();

            let (n, peer) = server.recv_from(&mut buf).await.unwrap();
            assert_eq!(n, 16, "fallback must perform fresh connect");
            let ctxid = u32::from_be_bytes([buf[12], buf[13], buf[14], buf[15]]);
            cresp[4..8].copy_from_slice(&ctxid.to_be_bytes());
            cresp[8..16].copy_from_slice(&202u64.to_be_bytes());
            server.send_to(&cresp, peer).await.unwrap();

            let (n, peer) = server.recv_from(&mut buf).await.unwrap();
            assert_eq!(n, 98);
            assert_eq!(u64::from_be_bytes(buf[..8].try_into().unwrap()), 202);
            let atxid = u32::from_be_bytes([buf[12], buf[13], buf[14], buf[15]]);
            ar[4..8].copy_from_slice(&atxid.to_be_bytes());
            server.send_to(&ar, peer).await.unwrap();
        });

        let cache = Mutex::new(ConnIdCache::default());
        for _ in 0..3 {
            let peers = announce_with_options(
                server_v4,
                &[5u8; 20],
                &[6u8; 20],
                6881,
                50,
                TransferState::default(),
                AnnounceEvent::Started,
                &cache,
                Duration::from_millis(200),
                Duration::from_secs(2),
            )
            .await
            .unwrap();
            assert_eq!(peers, vec!["203.0.113.12:8621".parse().unwrap()]);
        }
        handle.await.unwrap();
    }

    #[tokio::test]
    #[ignore = "bounded synthetic UDP tracker benchmark; run explicitly in release mode"]
    async fn udp_tracker_announce_measurement() {
        const ITERATIONS: usize = 50;
        const ONE_WAY_DELAY: Duration = Duration::from_millis(10);

        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_v4 = match server.local_addr().unwrap() {
            SocketAddr::V4(a) => a,
            _ => panic!("want v4"),
        };
        let srv = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, peer)) = server.recv_from(&mut buf).await {
                tokio::time::sleep(ONE_WAY_DELAY).await;
                if n == 16 {
                    let txid = u32::from_be_bytes([buf[12], buf[13], buf[14], buf[15]]);
                    let mut resp = Vec::with_capacity(16);
                    resp.extend_from_slice(&0u32.to_be_bytes());
                    resp.extend_from_slice(&txid.to_be_bytes());
                    resp.extend_from_slice(&42u64.to_be_bytes());
                    let _ = server.send_to(&resp, peer).await;
                } else if n >= 98 {
                    let txid = u32::from_be_bytes([buf[12], buf[13], buf[14], buf[15]]);
                    let mut ar = Vec::with_capacity(26);
                    ar.extend_from_slice(&1u32.to_be_bytes());
                    ar.extend_from_slice(&txid.to_be_bytes());
                    ar.extend_from_slice(&1800u32.to_be_bytes());
                    ar.extend_from_slice(&0u32.to_be_bytes());
                    ar.extend_from_slice(&1u32.to_be_bytes());
                    ar.extend_from_slice(&[203, 0, 113, 1]);
                    ar.extend_from_slice(&8621u16.to_be_bytes());
                    let _ = server.send_to(&ar, peer).await;
                }
            }
        });

        for trial in 0..=3 {
            let modes = if trial % 2 == 0 {
                ["cold_2rtt", "cached_1rtt"]
            } else {
                ["cached_1rtt", "cold_2rtt"]
            };
            for mode in modes {
                let cache = Mutex::new(ConnIdCache::default());
                if mode == "cached_1rtt" {
                    // Warm once before timing.
                    let _ = announce_with_options(
                        server_v4,
                        &[1u8; 20],
                        &[2u8; 20],
                        6881,
                        50,
                        TransferState::default(),
                        AnnounceEvent::Started,
                        &cache,
                        RETRY_INTERVAL,
                        RECV_TIMEOUT,
                    )
                    .await
                    .unwrap();
                }
                let start = Instant::now();
                for _ in 0..ITERATIONS {
                    if mode == "cold_2rtt" {
                        cache.lock().unwrap().entries.remove(&server_v4);
                    }
                    let peers = announce_with_options(
                        server_v4,
                        &[1u8; 20],
                        &[2u8; 20],
                        6881,
                        50,
                        TransferState::default(),
                        AnnounceEvent::Started,
                        &cache,
                        RETRY_INTERVAL,
                        RECV_TIMEOUT,
                    )
                    .await
                    .unwrap();
                    assert_eq!(peers.len(), 1);
                }
                let seconds = start.elapsed().as_secs_f64();
                if trial != 0 {
                    let ms_per_announce = (seconds * 1e3) / ITERATIONS as f64;
                    println!(
                        "{{\"mode\":\"{mode}\",\"iterations\":{ITERATIONS},\"trial\":{trial},\"seconds\":{seconds:.6},\"ms_per_announce\":{ms_per_announce:.2}}}"
                    );
                }
            }
        }
        srv.abort();
    }

    #[tokio::test]
    async fn late_cached_announce_reply_succeeds_during_fallback_connect() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = match server.local_addr().unwrap() {
            SocketAddr::V4(v4) => v4,
            _ => unreachable!(),
        };
        let srv = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            let server = std::sync::Arc::new(server);
            while let Ok((n, peer)) = server.recv_from(&mut buf).await {
                let pkt = buf[..n].to_vec();
                let sock = server.clone();
                tokio::spawn(async move {
                    // Simulate a slow-but-healthy 90 ms RTT (> 40 ms retry_interval).
                    tokio::time::sleep(Duration::from_millis(90)).await;
                    if pkt.len() == 16 {
                        let txid = u32::from_be_bytes([pkt[12], pkt[13], pkt[14], pkt[15]]);
                        let mut resp = Vec::new();
                        resp.extend_from_slice(&0u32.to_be_bytes());
                        resp.extend_from_slice(&txid.to_be_bytes());
                        resp.extend_from_slice(&0xDEAD_BEEFu64.to_be_bytes());
                        let _ = sock.send_to(&resp, peer).await;
                    } else if pkt.len() >= 98 {
                        let txid = u32::from_be_bytes([pkt[12], pkt[13], pkt[14], pkt[15]]);
                        let mut ar = Vec::new();
                        ar.extend_from_slice(&1u32.to_be_bytes());
                        ar.extend_from_slice(&txid.to_be_bytes());
                        ar.extend_from_slice(&1800u32.to_be_bytes());
                        ar.extend_from_slice(&0u32.to_be_bytes());
                        ar.extend_from_slice(&1u32.to_be_bytes());
                        ar.extend_from_slice(&[203, 0, 113, 99]);
                        ar.extend_from_slice(&8621u16.to_be_bytes());
                        let _ = sock.send_to(&ar, peer).await;
                    }
                });
            }
        });

        let cache = Mutex::new(ConnIdCache::default());
        cache
            .lock()
            .unwrap()
            .insert(addr, 0xCAFE_BABE, Instant::now());

        // retry_interval = 40 ms < 90 ms RTT, while total_timeout = 160 ms < 2 RTT (180 ms).
        // The cached announce times out at 40 ms and starts a fallback connect, then accepts the
        // valid cached announce reply at ~90 ms instead of discarding it and timing out.
        let peers = announce_with_options(
            addr,
            &[3u8; 20],
            &[4u8; 20],
            6881,
            10,
            TransferState::default(),
            AnnounceEvent::Started,
            &cache,
            Duration::from_millis(40),
            Duration::from_millis(160),
        )
        .await
        .expect("late cached announce reply must be accepted during fallback connect");
        srv.abort();
        assert_eq!(peers, vec!["203.0.113.99:8621".parse().unwrap()]);
        // The valid cached entry remains intact.
        assert_eq!(
            cache
                .lock()
                .unwrap()
                .get(addr, Instant::now())
                .map(|(id, _)| id),
            Some(0xCAFE_BABE)
        );
    }

    #[test]
    fn stale_cached_attempt_failure_does_not_evict_newer_cache_generation() {
        let tracker: SocketAddrV4 = "198.51.100.10:2710".parse().unwrap();
        let now = Instant::now();
        let mut cache = ConnIdCache::default();
        let gen1 = cache.insert(tracker, 101, now);
        let gen2 = cache.insert(tracker, 202, now);
        assert_ne!(gen1, gen2);

        // Failing attempt using gen1 must not delete gen2.
        cache.remove_if_gen(tracker, gen1);
        assert_eq!(cache.get(tracker, now), Some((202, gen2)));

        // Failing attempt using gen2 does delete gen2.
        cache.remove_if_gen(tracker, gen2);
        assert_eq!(cache.get(tracker, now), None);
    }

    #[tokio::test]
    #[ignore] // live network: hits the real Acestream tracker
    async fn announce_against_real_tracker() {
        use tokio::net::lookup_host;
        let addr = lookup_host("t1.torrentstream.org:2710")
            .await
            .unwrap()
            .next()
            .unwrap();
        let v4 = match addr {
            std::net::SocketAddr::V4(a) => a,
            _ => panic!("want v4"),
        };
        let infohash = hex::decode("50e93529d3eb46a50506b14464185a15292d6e47").unwrap();
        let mut ih = [0u8; 20];
        ih.copy_from_slice(&infohash);
        let peers = announce(
            v4,
            &ih,
            &[7u8; 20],
            6881,
            50,
            TransferState::default(),
            AnnounceEvent::Started,
        )
        .await
        .unwrap();
        println!("live tracker returned {} peers", peers.len());
    }
}
