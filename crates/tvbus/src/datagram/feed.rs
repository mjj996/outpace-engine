//! Feeds hostile datagrams to a state machine that has one established connection. The fuzz
//! target `tvbus_datagrams` is built on it.

use super::kcp::{checksum, Kcp};
use super::{enet::Enet, wire, Millis, Protocol, State};
use std::net::SocketAddrV4;

/// How far an input got, so that a test can tell whether seeds reach the accepting paths.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Fed {
    /// Whole messages that a reader would get.
    pub messages: usize,
    /// Inbound connections that completed.
    pub accepted: usize,
}

const TARGET: SocketAddrV4 = SocketAddrV4::new(std::net::Ipv4Addr::new(192, 0, 2, 1), 4001);
const PEER: SocketAddrV4 = SocketAddrV4::new(std::net::Ipv4Addr::new(192, 0, 2, 2), 4002);
const STRANGER: SocketAddrV4 = SocketAddrV4::new(std::net::Ipv4Addr::new(192, 0, 2, 3), 4003);

/// The host under test, and what identifies its connection to `PEER` on the wire.
struct Feed {
    now: Millis,
    host: Box<dyn Protocol>,
    slots: Vec<usize>,
    fed: Fed,
    /// Bytes delivered to readers.
    delivered: usize,
}

impl Feed {
    /// Send everything due, then check what every step must leave behind.
    fn settle(&mut self) -> Vec<Vec<u8>> {
        let (mut sent, mut out) = (Vec::new(), Vec::new());
        while self.host.transmit(self.now, &mut out).is_some() {
            assert!(!out.is_empty() && out.len() <= 1354);
            sent.push(out.clone());
            assert!(sent.len() < 1000, "a flood");
        }
        // The driver would spin on a deadline that `transmit` does not clear.
        assert!(self.host.deadline().is_none_or(|at| at > self.now));
        while let Some((slot, _)) = self.host.accept() {
            self.fed.accepted += 1;
            self.slots.push(slot);
        }
        for slot in &self.slots {
            let unread = self.host.pipe(*slot).unread.split();
            self.delivered += unread.len();
            let mut unread = &unread[..];
            while !unread.is_empty() {
                let len = wire::message_len(unread).unwrap().unwrap();
                unread = &unread[len..];
                self.fed.messages += 1;
            }
        }
        sent
    }
}

/// The first byte selects the transport. Then follow datagrams: two bytes of length, one of
/// flags, and the contents. Flag 1 gives the datagram the connection's identity, which nobody
/// could guess; flag 2 sends it from a stranger; the rest is time before it, in units of 50 ms.
pub fn feed(data: &[u8]) -> Fed {
    let Some((kind, mut rest)) = data.split_first() else {
        return Fed::default();
    };
    let is_kcp = kind & 1 != 0;
    let new = || -> Box<dyn Protocol> {
        if is_kcp {
            Box::new(Kcp::new(4))
        } else {
            Box::new(Enet::new(4))
        }
    };
    let mut peer = new();
    let mut feed = Feed {
        now: 0,
        host: new(),
        slots: Vec::new(),
        fed: Fed::default(),
        delivered: 0,
    };
    let slot = feed.host.connect(0, PEER, None).unwrap();
    feed.slots.push(slot);
    let mut identity = [0; 4];
    let mut out = Vec::new();
    for _ in 0..2 {
        for mut datagram in feed.settle() {
            if is_kcp {
                identity.copy_from_slice(&datagram[4..8]);
            } else {
                identity[3] = datagram[3];
            }
            peer.receive(0, TARGET, &mut datagram);
        }
        while peer.transmit(0, &mut out).is_some() {
            feed.host.receive(0, PEER, &mut out);
        }
    }
    assert_eq!(feed.host.pipe(slot).state, State::Open);
    feed.host.send(0, slot, &[0, 4, 1, 0x28]);
    feed.settle();

    while let Some((&[high, low, flags], after)) = rest.split_first_chunk::<3>() {
        let len = usize::from(u16::from_be_bytes([high, low])).min(after.len());
        let (datagram, after) = after.split_at(len);
        rest = after;
        let mut datagram = datagram.to_vec();
        if flags & 1 != 0 {
            identify(&mut datagram, is_kcp, identity);
        }
        let from = if flags & 2 == 0 { PEER } else { STRANGER };
        feed.now += Millis::from(flags >> 2) * 50;
        feed.host.receive(feed.now, from, &mut datagram);
        feed.settle();
    }
    // Nothing is delivered twice or invented.
    assert!(feed.delivered <= data.len());

    // Every connection ends in bounded time once its user is gone.
    for slot in std::mem::take(&mut feed.slots) {
        feed.host.release(feed.now, slot);
    }
    let until = feed.now + 60_000;
    while !feed.host.is_idle() {
        feed.settle();
        assert!(feed.now < until, "a connection stays forever");
        feed.now = feed.host.deadline().unwrap_or(feed.now + 1).max(feed.now);
    }
    feed.fed
}

/// Make a datagram pass as one of the established connection.
fn identify(datagram: &mut [u8], is_kcp: bool, identity: [u8; 4]) {
    if !is_kcp {
        if let Some(header) = datagram.first_chunk_mut::<4>() {
            *header = [0, 0, header[2], identity[3]];
        }
        return;
    }
    let mut at = 4;
    while let Some(head) = datagram.get_mut(at..at + 24) {
        head[..4].copy_from_slice(&identity);
        let len = u32::from_le_bytes([head[20], head[21], head[22], head[23]]);
        at = at.saturating_add(24).saturating_add(len as usize);
    }
    if let Some((sum, segments)) = datagram.split_first_chunk_mut::<4>() {
        *sum = checksum(segments).to_le_bytes();
    }
}
