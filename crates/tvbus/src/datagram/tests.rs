//! Both state machines over a simulated network, on a simulated clock.

use super::enet::Enet;
use super::kcp::Kcp;
use super::{Millis, Protocol, State};
use std::collections::BTreeMap;
use std::net::SocketAddrV4;

fn address(last: u8) -> SocketAddrV4 {
    SocketAddrV4::new([192, 0, 2, last].into(), 4000 + u16::from(last))
}

/// A message with its length and recognizable contents.
fn message(index: usize, len: usize) -> Vec<u8> {
    let mut out = (len as u16).to_be_bytes().to_vec();
    out.extend((index as u32).to_be_bytes());
    out.resize(len, index as u8);
    out
}

struct Net {
    now: Millis,
    hosts: Vec<(SocketAddrV4, Box<dyn Protocol>)>,
    in_flight: BTreeMap<(Millis, u64), (SocketAddrV4, SocketAddrV4, Vec<u8>)>,
    /// Each datagram's fate comes from here, so that runs repeat.
    seed: u64,
    /// Per mille.
    loss: u64,
    /// Hosts that only hear from addresses they have sent to.
    behind_nat: Vec<SocketAddrV4>,
    opened: Vec<(SocketAddrV4, SocketAddrV4)>,
    sent: usize,
}

impl Net {
    fn new(hosts: Vec<Box<dyn Protocol>>, loss: u64) -> Self {
        let hosts = hosts.into_iter().enumerate();
        Self {
            now: 0,
            hosts: hosts.map(|(at, host)| (address(at as u8), host)).collect(),
            in_flight: BTreeMap::new(),
            seed: 1,
            loss,
            behind_nat: Vec::new(),
            opened: Vec::new(),
            sent: 0,
        }
    }

    fn random(&mut self) -> u64 {
        self.seed = self
            .seed
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        self.seed >> 33
    }

    fn flush(&mut self) {
        let mut out = Vec::new();
        for at in 0..self.hosts.len() {
            while let Some(to) = self.hosts[at].1.transmit(self.now, &mut out) {
                let from = self.hosts[at].0;
                assert!(!out.is_empty() && out.len() <= 1354);
                self.opened.push((from, to));
                self.sent += 1;
                assert!(self.sent < 100_000, "a flood");
                if self.random() % 1000 >= self.loss {
                    // Enough jitter to reorder.
                    let arrives = self.now + 20 + self.random() % 15;
                    let key = (arrives, self.sent as u64);
                    self.in_flight.insert(key, (from, to, out.clone()));
                }
            }
        }
    }

    /// Advance to the next event, at most to `until`.
    fn step(&mut self, until: Millis) {
        self.flush();
        let timers = self.hosts.iter().filter_map(|(_, host)| host.deadline());
        let arrivals = self.in_flight.keys().next().map(|(at, _)| *at);
        let next = timers.chain(arrivals).min().unwrap_or(until);
        self.now = next.clamp(self.now, until);
        while let Some(entry) = self.in_flight.first_entry() {
            if entry.key().0 > self.now {
                break;
            }
            let (from, to, mut datagram) = entry.remove();
            let blocked = self.behind_nat.contains(&to) && !self.opened.contains(&(to, from));
            if let Some((_, host)) = self.hosts.iter_mut().find(|(at, _)| *at == to) {
                if !blocked {
                    host.receive(self.now, from, &mut datagram);
                }
            }
        }
        self.flush();
    }

    fn run(&mut self, millis: Millis) {
        let until = self.now + millis;
        while self.now < until {
            self.step(until);
            if self.now == until {
                break;
            }
        }
    }

    fn connect(&mut self, from: usize, to: usize, relay: Option<usize>) -> usize {
        let relay = relay.map(|relay| self.hosts[relay].0);
        let to = self.hosts[to].0;
        self.hosts[from].1.connect(self.now, to, relay).unwrap()
    }

    fn state(&mut self, host: usize, slot: usize) -> State {
        self.hosts[host].1.pipe(slot).state
    }
}

type New = fn(usize) -> Box<dyn Protocol>;
const PROTOCOLS: [New; 2] = [
    |max| Box::new(Enet::new(max)),
    |max| Box::new(Kcp::new(max)),
];

/// Send messages of many sizes both ways, and check that each arrives once and in order.
#[test]
fn delivers_everything_in_order_over_a_bad_network() {
    for new in PROTOCOLS {
        for loss in [0, 50, 200] {
            let mut net = Net::new(vec![new(4), new(4)], loss);
            let client = net.connect(0, 1, None);
            net.run(8_000);
            assert_eq!(net.state(0, client), State::Open, "loss {loss}");
            // Nothing the client sends first: KCP then has no proof that it is real.
            let mut slots = [client, usize::MAX];
            let mut next = [0; 2];
            let mut received = [Vec::new(), Vec::new()];
            const COUNT: usize = 600;
            let size = |index: usize| 4 + 4 + index * 37 % 1293;
            while received.iter().map(Vec::len).min() < Some(COUNT) {
                assert!(
                    net.now < 300_000,
                    "loss {loss}: {:?}",
                    received.map(|r| r.len())
                );
                if let Some((slot, from)) = net.hosts[1].1.accept() {
                    assert_eq!(from, address(0));
                    slots[1] = slot;
                }
                for side in 0..2 {
                    if slots[side] == usize::MAX {
                        continue;
                    }
                    let (now, host) = (net.now, &mut net.hosts[side].1);
                    while next[side] < COUNT && host.can_send(slots[side]) {
                        let message = message(next[side], size(next[side]));
                        host.send(now, slots[side], &message);
                        next[side] += 1;
                    }
                    let unread = host.pipe(slots[side]).unread.split();
                    let mut unread = &unread[..];
                    while !unread.is_empty() {
                        let index = received[side].len();
                        let expected = message(index, size(index));
                        assert_eq!(unread[..expected.len()], expected);
                        received[side].push(());
                        unread = &unread[expected.len()..];
                    }
                }
                let until = net.now + 1_000;
                net.step(until);
            }
            net.run(5_000);
            let quiet = net.sent;
            net.run(1_000);
            assert_eq!(net.sent, quiet, "nothing is left to send");

            // A goodbye ends both sides, and releasing frees both slots.
            let now = net.now;
            net.hosts[0].1.close(now, slots[0]);
            // The goodbye itself may be lost, and then silence ends the other side.
            net.run(if loss == 0 { 4_000 } else { 40_000 });
            for (side, slot) in slots.into_iter().enumerate() {
                assert_eq!(net.state(side, slot), State::Closed);
                net.hosts[side].1.release(net.now, slot);
            }
            net.run(10);
            assert_eq!(net.connect(0, 1, None), slots[0], "the slot is free again");
        }
    }
}

#[test]
fn connects_through_a_relay() {
    for new in PROTOCOLS {
        // Host 1 is the relay, and host 2 is behind a NAT and connected to it.
        let mut net = Net::new(vec![new(4), new(4), new(4)], 0);
        net.behind_nat.push(address(2));
        let link = net.connect(2, 1, None);
        net.run(200);
        let now = net.now;
        net.hosts[2].1.send(now, link, &message(0, 20));
        net.run(200);
        assert!(net.hosts[1].1.accept().is_some());

        let direct = net.connect(0, 2, None);
        for index in 0..12 {
            let now = net.now;
            net.hosts[2].1.send(now, link, &message(index, 20));
            net.run(1_000);
        }
        assert_eq!(net.state(0, direct), State::Closed);
        let relayed = net.connect(0, 2, Some(1));
        net.run(1_500);
        assert_eq!(net.state(0, relayed), State::Open);
        // A host that is no peer of the relay is not announced to.
        let before = net.opened.len();
        let stranger = net.hosts[0]
            .1
            .connect(net.now, address(9), Some(address(1)));
        net.run(1_000);
        assert_eq!(net.state(0, stranger.unwrap()), State::Connecting);
        assert!(!net.opened[before..].contains(&(address(1), address(9))));
    }
}

#[test]
fn a_silent_peer_and_a_full_host_end_the_attempt() {
    for new in PROTOCOLS {
        let mut net = Net::new(vec![new(4), new(0)], 0);
        let refused = net.connect(0, 1, None);
        net.run(15_000);
        assert_eq!(net.state(0, refused), State::Closed);
        assert!(net.sent < 20);
    }
    // A connection that dies is noticed even while idle.
    for new in PROTOCOLS {
        let mut net = Net::new(vec![new(4), new(4)], 0);
        let slot = net.connect(0, 1, None);
        net.run(500);
        assert_eq!(net.state(0, slot), State::Open);
        net.loss = 1000;
        net.run(60_000);
        assert_eq!(net.state(0, slot), State::Closed);
    }
}

#[test]
fn enet_survives_idle_periods_and_learns_its_address() {
    let mut net = Net::new(vec![PROTOCOLS[0](4), PROTOCOLS[0](4)], 100);
    let slot = net.connect(0, 1, None);
    net.run(120_000);
    assert_eq!(net.state(0, slot), State::Open);
    let external = net.hosts[0].1.external().unwrap();
    assert_eq!((external.address, external.symmetric), (address(0), false));
}

#[test]
fn unread_data_is_bounded() {
    for new in PROTOCOLS {
        let mut net = Net::new(vec![new(4), new(4)], 0);
        let slot = net.connect(0, 1, None);
        net.run(200);
        let mut accepted = None;
        for index in 0..3_000 {
            let now = net.now;
            if net.hosts[0].1.can_send(slot) {
                net.hosts[0].1.send(now, slot, &message(index, 1300));
            }
            net.step(now + 5);
            accepted = accepted.or(net.hosts[1].1.accept());
        }
        let unread = net.hosts[1].1.pipe(accepted.unwrap().0).unread.len();
        assert!((200_000..300_000).contains(&unread), "{unread}");
    }
}

/// A peer that withholds one command must not make us hold much of what follows.
#[test]
fn data_out_of_order_is_bounded() {
    for new in PROTOCOLS {
        let mut net = Net::new(vec![new(4), new(4)], 0);
        let slot = net.connect(0, 1, None);
        net.run(200);
        net.hosts[0].1.send(net.now, slot, &message(0, 1300));
        let mut out = Vec::new();
        let mut first = None;
        let mut accepted = None;
        // The sender hears nothing back, so repeat what it sends as new messages.
        for index in 1..6_000 {
            let now = net.now;
            if net.hosts[0].1.can_send(slot) {
                net.hosts[0].1.send(now, slot, &message(index, 1300));
            }
            while net.hosts[0].1.transmit(now, &mut out).is_some() {
                if out.len() > 1300 && first.is_none() {
                    first = Some(out.clone());
                } else if first
                    .as_ref()
                    .is_none_or(|first| first.len() != out.len() || first[24..] != out[24..])
                {
                    net.hosts[1].1.receive(now, address(0), &mut out);
                }
            }
            while net.hosts[1].1.transmit(now, &mut out).is_some() {
                net.hosts[0].1.receive(now, address(1), &mut out);
            }
            accepted = accepted.or(net.hosts[1].1.accept());
            net.now += 1;
        }
        let slot = accepted.unwrap().0;
        let now = net.now;
        net.hosts[1].1.receive(now, address(0), &mut first.unwrap());
        let unread = net.hosts[1].1.pipe(slot).unread.len();
        assert!(unread <= 256 * 1024 + 1300, "{unread}");
    }
}

/// Data in order on one ENet channel shares the limit with what waits on the other.
#[test]
fn enet_channels_share_one_limit() {
    let mut host = Enet::new(1);
    let mut out = Vec::new();
    let mut caller = Enet::new(0);
    let slot = caller.connect(0, address(1), None).unwrap();
    for now in 0..20 {
        while caller.transmit(now, &mut out).is_some() {
            host.receive(now, address(0), &mut out);
        }
        while host.transmit(now, &mut out).is_some() {
            caller.receive(now, address(1), &mut out);
        }
    }
    let (accepted, _) = host.accept().unwrap();
    caller.send(20, slot, &message(0, 1300));
    caller.transmit(20, &mut out).unwrap();
    // The command starts after the packet's header: kind, channel, length and sequence.
    let mut put = |host: &mut Enet, channel: u8, sequence: u32| {
        out[9] = channel;
        out[12..16].copy_from_slice(&sequence.to_be_bytes());
        host.receive(20, address(0), &mut out);
    };
    for sequence in 2..400 {
        put(&mut host, 0, sequence);
    }
    for sequence in 1..400 {
        put(&mut host, 1, sequence);
    }
    let unread = host.pipe(accepted).unread.len();
    assert!((64_000..68_000).contains(&unread), "{unread}");
    // The missing command still gets through once the reader has caught up.
    host.pipe(accepted).unread.clear();
    put(&mut host, 0, 1);
    let unread = host.pipe(accepted).unread.len();
    assert!(unread > 250_000, "{unread}");
    host.release(20, accepted);
    put(&mut host, 1, 60);
    assert_eq!(host.pipe(accepted).unread.len(), 0);
}

#[test]
fn hostile_datagrams_do_no_harm() {
    let mut seed = 7u64;
    let mut random = move || {
        seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
        (seed >> 40) as usize
    };
    for new in PROTOCOLS {
        let mut net = Net::new(vec![new(4), new(4)], 0);
        let slot = net.connect(0, 1, None);
        net.run(500);
        // Real datagrams of the connection, damaged.
        let mut samples = Vec::new();
        for index in 0..200 {
            let now = net.now;
            for (_, host) in &mut net.hosts {
                if host.can_send(slot) {
                    host.send(now, slot, &message(index, 8 + index * 6));
                }
            }
            net.flush();
            samples.extend(net.in_flight.values().cloned());
            net.step(now + 5);
        }
        for _ in 0..20_000 {
            let (from, to, mut datagram) = samples[random() % samples.len()].clone();
            for _ in 0..random() % 4 {
                let at = random() % datagram.len();
                datagram[at] = random() as u8;
            }
            datagram.truncate(random() % 1400);
            let now = net.now;
            let host = usize::from(to == address(1));
            net.hosts[host].1.receive(now, from, &mut datagram);
            net.step(now + 1);
        }
    }
}

/// The vectors of protocol note 77.
#[test]
fn opening_datagrams_match_the_note() {
    let first = |new: New| {
        let mut out = Vec::new();
        let mut host = new(0);
        host.connect(0, address(1), None);
        host.transmit(0, &mut out).unwrap();
        out
    };
    let mut enet = first(PROTOCOLS[0]);
    enet[3] = 0x5a; // random
    let expected = "ffff015a00000000 02ff002c0000000101000000 000005280000c00000000002\
                    0000000000000000000013880000000200000002";
    assert_eq!(hex::encode(enet), expected.replace(' ', ""));

    let mut kcp = first(PROTOCOLS[1]);
    kcp[4..8].copy_from_slice(&[1, 2, 3, 4]); // random
    let sum = super::kcp::checksum(&kcp[4..]).to_le_bytes();
    kcp[..4].copy_from_slice(&sum);
    let expected = "bead23d4 0102030451000002 000000000000000000000000 020000000100";
    assert_eq!(hex::encode(kcp), expected.replace(' ', ""));
}

/// Cost of moving media between two hosts, both sides included, without sockets:
/// `cargo test --release --locked -p tvbus datagram_measurement -- --ignored --nocapture`.
#[test]
#[ignore = "benchmark"]
fn datagram_measurement() {
    const MESSAGES: usize = 200_000;
    for (name, new) in ["ENet", "KCP"].into_iter().zip(PROTOCOLS) {
        let (mut sender, mut receiver) = (new(4), new(4));
        let slot = sender.connect(0, address(1), None).unwrap();
        let (mut out, mut inbound) = (Vec::new(), None);
        let (mut queued, mut received, mut now) = (0, 0, 0);
        let message = message(7, 1300);
        let began = std::time::Instant::now();
        while received < MESSAGES * message.len() {
            now += 1;
            while queued < MESSAGES && sender.can_send(slot) {
                sender.send(now, slot, &message);
                queued += 1;
            }
            while sender.transmit(now, &mut out).is_some() {
                receiver.receive(now, address(0), &mut out);
            }
            inbound = inbound.or_else(|| receiver.accept());
            if let Some((slot, _)) = inbound {
                received += receiver.pipe(slot).unread.split().len();
            }
            while receiver.transmit(now, &mut out).is_some() {
                sender.receive(now, address(1), &mut out);
            }
        }
        let rate = received as f64 / began.elapsed().as_secs_f64() / 1e6;
        println!("{name}: {rate:.0} MB/s");
    }
}
