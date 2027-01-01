use super::*;
use crate::ace_provider::announce::announce_infohash_periodically_dynamic_with;

#[tokio::test]
async fn seeder_announce_never_fires_without_an_inbound_port() {
    // `None` (no inbound listener to back an advertisable endpoint) must never even attempt
    // a tracker announce, which would otherwise invite peers to dial a port nobody serves.
    let res = tokio::time::timeout(
        std::time::Duration::from_millis(50),
        announce_seeder_periodically(info(), tokio::sync::watch::channel(None).1),
    )
    .await;
    assert!(res.is_err(), "must never resolve without an inbound port");
}

#[tokio::test]
async fn closed_inbound_port_watch_keeps_self_announce_pending() {
    let (port_tx, port_rx) = tokio::sync::watch::channel(None);
    drop(port_tx);

    let res = tokio::time::timeout(
        std::time::Duration::from_millis(50),
        announce_infohash_periodically_dynamic(vec![], [0; 20], port_rx),
    )
    .await;

    assert!(
        res.is_err(),
        "a closed disabled-port watch must not cancel the live follower"
    );
}

#[test]
fn leech_self_announce_uses_the_peer_port_never_the_http_port() {
    // Regression for #21: a leeching provider configured the way `build_runtime` wires it
    // (peer_listen 8621, HTTP/bind 6878, inbound enabled) must advertise the PEER port on
    // its seeder self-announce — dialing the HTTP port would speak the wrong protocol.
    const PEER_PORT: u16 = 8621;
    const HTTP_PORT: u16 = 6878;
    let p = AceProvider::new(Arc::new(Identity::generate()), PEER_PORT)
        .with_inbound_announce_port(Some(PEER_PORT));
    assert_eq!(p.seeder_announce_port(), Some(PEER_PORT));
    assert_ne!(
        p.seeder_announce_port(),
        Some(HTTP_PORT),
        "must never advertise the HTTP API port"
    );
    // Discovery announces (which also register us as a peer) use the same resolved port.
    assert_eq!(discovery_port(&p.announce_peer_port), PEER_PORT);

    // Without an inbound listener (the default, and `enable_inbound = false`), we advertise
    // no dial-able endpoint at all — matching the broadcast path's `inbound_peer_port`.
    let leech_only = AceProvider::new(Arc::new(Identity::generate()), PEER_PORT);
    assert_eq!(leech_only.seeder_announce_port(), None);
    assert_eq!(discovery_port(&leech_only.announce_peer_port), 0);
}

#[tokio::test]
async fn resolved_or_disabled_port_is_encoded_in_the_tracker_discovery_announce() {
    use tokio::net::UdpSocket;
    const LOCAL_PORT: u16 = 8621;
    const MAPPED_PORT: u16 = 48621;
    let (port_tx, port_rx) = tokio::sync::watch::channel(Some(MAPPED_PORT));
    let provider = AceProvider::new(Arc::new(Identity::generate()), LOCAL_PORT)
        .with_inbound_announce_port_receiver(port_rx);
    assert_eq!(discovery_port(&provider.announce_peer_port), MAPPED_PORT);

    async fn capture_wire_port(port: u16) -> u16 {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = match server.local_addr().unwrap() {
            std::net::SocketAddr::V4(addr) => addr,
            _ => unreachable!(),
        };
        let capture = tokio::spawn(async move {
            let mut buf = [0_u8; 2048];
            let (_, peer) = server.recv_from(&mut buf).await.unwrap();
            let txid = u32::from_be_bytes(buf[12..16].try_into().unwrap());
            let mut response = Vec::new();
            response.extend_from_slice(&0_u32.to_be_bytes());
            response.extend_from_slice(&txid.to_be_bytes());
            response.extend_from_slice(&42_u64.to_be_bytes());
            server.send_to(&response, peer).await.unwrap();
            let (len, peer) = server.recv_from(&mut buf).await.unwrap();
            assert_eq!(len, 98);
            let announced_port = u16::from_be_bytes(buf[96..98].try_into().unwrap());
            let txid = u32::from_be_bytes(buf[12..16].try_into().unwrap());
            let mut response = Vec::new();
            response.extend_from_slice(&1_u32.to_be_bytes());
            response.extend_from_slice(&txid.to_be_bytes());
            response.extend_from_slice(&1800_u32.to_be_bytes());
            response.extend_from_slice(&0_u32.to_be_bytes());
            response.extend_from_slice(&0_u32.to_be_bytes());
            server.send_to(&response, peer).await.unwrap();
            announced_port
        });
        acestream_tracker::client::announce(
            addr,
            &[1_u8; 20],
            &[2_u8; 20],
            port,
            50,
            acestream_tracker::codec::TransferState::default(),
            acestream_tracker::codec::AnnounceEvent::Started,
        )
        .await
        .unwrap();
        capture.await.unwrap()
    }
    assert_eq!(
        capture_wire_port(discovery_port(&provider.announce_peer_port)).await,
        MAPPED_PORT
    );
    assert_ne!(MAPPED_PORT, LOCAL_PORT);
    // A moved listener reaches the next discovery announce of a session that already runs.
    port_tx.send_replace(Some(MAPPED_PORT + 1));
    assert_eq!(
        capture_wire_port(discovery_port(&provider.announce_peer_port)).await,
        MAPPED_PORT + 1
    );
    let inbound_disabled = AceProvider::new(Arc::new(Identity::generate()), LOCAL_PORT);
    assert_eq!(
        capture_wire_port(discovery_port(&inbound_disabled.announce_peer_port)).await,
        0
    );
}

#[tokio::test]
async fn withdrawing_port_cancels_in_flight_self_announce_round() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio::sync::Notify;

    let (port_tx, port_rx) = tokio::sync::watch::channel(Some(8621));
    let started = Arc::new(Notify::new());
    let completed = Arc::new(AtomicBool::new(false));
    let dropped = Arc::new(Notify::new());

    struct DropSignal(Arc<Notify>);
    impl Drop for DropSignal {
        fn drop(&mut self) {
            self.0.notify_one();
        }
    }

    let started_cb = started.clone();
    let completed_cb = completed.clone();
    let dropped_cb = dropped.clone();
    let task = tokio::spawn(announce_infohash_periodically_dynamic_with(
        port_rx,
        move |port| {
            let started = started_cb.clone();
            let completed = completed_cb.clone();
            let dropped = dropped_cb.clone();
            async move {
                assert_eq!(port, 8621);
                let _guard = DropSignal(dropped);
                started.notify_one();
                std::future::pending::<()>().await;
                completed.store(true, Ordering::SeqCst);
            }
        },
    ));

    tokio::time::timeout(std::time::Duration::from_secs(1), started.notified())
        .await
        .expect("announce round should start");

    port_tx.send_replace(None);

    tokio::time::timeout(std::time::Duration::from_secs(1), dropped.notified())
        .await
        .expect("withdrawing the port must cancel the in-flight announce round");
    assert!(!completed.load(Ordering::SeqCst));
    task.abort();
}

#[tokio::test]
async fn replacing_port_cancels_old_round_and_announces_new_port() {
    use tokio::sync::{Mutex, Notify};

    let (port_tx, port_rx) = tokio::sync::watch::channel(Some(8621));
    let first_started = Arc::new(Notify::new());
    let second_seen = Arc::new(Notify::new());
    let seen_ports = Arc::new(Mutex::new(Vec::new()));

    let first_started_cb = first_started.clone();
    let second_seen_cb = second_seen.clone();
    let seen_ports_cb = seen_ports.clone();
    let task = tokio::spawn(announce_infohash_periodically_dynamic_with(
        port_rx,
        move |port| {
            let first_started = first_started_cb.clone();
            let second_seen = second_seen_cb.clone();
            let seen_ports = seen_ports_cb.clone();
            async move {
                seen_ports.lock().await.push(port);
                if port == 8621 {
                    first_started.notify_one();
                    std::future::pending::<()>().await;
                } else {
                    second_seen.notify_one();
                }
            }
        },
    ));

    tokio::time::timeout(std::time::Duration::from_secs(1), first_started.notified())
        .await
        .expect("initial announce round should start");

    port_tx.send_replace(Some(49152));

    tokio::time::timeout(std::time::Duration::from_secs(1), second_seen.notified())
        .await
        .expect("replacing the port must start a round for the new port");
    assert_eq!(*seen_ports.lock().await, vec![8621, 49152]);
    task.abort();
}

#[tokio::test]
async fn fixed_port_builder_performs_initial_announce_and_cancels_when_provider_drops() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio::sync::{Mutex, Notify};

    let provider = AceProvider::new(Arc::new(Identity::generate()), 8621)
        .with_inbound_announce_port(Some(8621));
    let port_rx = provider.announce_peer_port.clone();

    let started = Arc::new(Notify::new());
    let dropped_flag = Arc::new(AtomicBool::new(false));
    let dropped_notify = Arc::new(Notify::new());
    let seen_ports = Arc::new(Mutex::new(Vec::new()));

    struct DropSignal(Arc<AtomicBool>, Arc<Notify>);
    impl Drop for DropSignal {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
            self.1.notify_one();
        }
    }

    let started_cb = started.clone();
    let dropped_flag_cb = dropped_flag.clone();
    let dropped_notify_cb = dropped_notify.clone();
    let seen_ports_cb = seen_ports.clone();
    let task = tokio::spawn(announce_infohash_periodically_dynamic_with(
        port_rx,
        move |port| {
            let started = started_cb.clone();
            let dropped_flag = dropped_flag_cb.clone();
            let dropped_notify = dropped_notify_cb.clone();
            let seen_ports = seen_ports_cb.clone();
            async move {
                let _guard = DropSignal(dropped_flag, dropped_notify);
                seen_ports.lock().await.push(port);
                started.notify_one();
                std::future::pending::<()>().await;
            }
        },
    ));

    tokio::time::timeout(std::time::Duration::from_secs(1), started.notified())
        .await
        .expect("fixed-port builder must keep watch open for initial self-announce");
    assert_eq!(*seen_ports.lock().await, vec![8621]);
    assert!(!dropped_flag.load(Ordering::SeqCst));

    // Dropping the provider closes the owned watch sender and cancels the in-flight round.
    drop(provider);
    tokio::time::timeout(std::time::Duration::from_secs(1), dropped_notify.notified())
        .await
        .expect("dropping the provider must cancel an in-flight self-announce");
    assert!(dropped_flag.load(Ordering::SeqCst));
    task.abort();
}

#[tokio::test]
async fn repeating_same_port_does_not_cancel_in_flight_self_announce() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::sync::Notify;

    let (port_tx, port_rx) = tokio::sync::watch::channel(Some(8621));
    let started = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let finished = Arc::new(Notify::new());
    let attempts = Arc::new(AtomicUsize::new(0));

    let started_cb = started.clone();
    let release_cb = release.clone();
    let finished_cb = finished.clone();
    let attempts_cb = attempts.clone();
    let task = tokio::spawn(announce_infohash_periodically_dynamic_with(
        port_rx,
        move |port| {
            assert_eq!(port, 8621);
            let started = started_cb.clone();
            let release = release_cb.clone();
            let finished = finished_cb.clone();
            let attempts = attempts_cb.clone();
            async move {
                attempts.fetch_add(1, Ordering::SeqCst);
                started.notify_one();
                release.notified().await;
                finished.notify_one();
            }
        },
    ));

    tokio::time::timeout(std::time::Duration::from_secs(1), started.notified())
        .await
        .expect("initial announce round should start");

    // Publishing the identical port value must not cancel or restart the active round.
    port_tx.send_replace(Some(8621));
    tokio::task::yield_now().await;
    assert_eq!(attempts.load(Ordering::SeqCst), 1);

    release.notify_one();
    tokio::time::timeout(std::time::Duration::from_secs(1), finished.notified())
        .await
        .expect("active announce round should complete uninterrupted");
    assert_eq!(attempts.load(Ordering::SeqCst), 1);
    task.abort();
}
