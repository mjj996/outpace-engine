//! KCP as TVBus players run it: stock segments behind a CRC-32, with a two-byte prefix on
//! every message. Layouts and parameters are those of protocol note 77.
//!
//! Unlike the rest of the protocol, KCP's integers are little-endian.

use super::{address_at, Millis, Pipe, Protocol, State};
use std::collections::{BTreeMap, VecDeque};
use std::net::SocketAddrV4;

const CHECKSUM: usize = 4;
const SEGMENT_HEADER: usize = 24;
/// Segments per datagram, without the checksum.
const MTU: usize = 1350;
const SEGMENT_DATA: usize = MTU - SEGMENT_HEADER;

const PUSH: u8 = 81;
const ACK: u8 = 82;
const ASK_WINDOW: u8 = 83;
const TELL_WINDOW: u8 = 84;

const SYN: [u8; 2] = [1, 0];
const FIN: [u8; 2] = [1, 1];
const DATA: [u8; 2] = [1, 2];

const RECEIVE_WINDOW: u32 = 512;
/// Players allow 512 unacknowledged segments without any congestion control. This is gentler.
const SEND_WINDOW: u32 = 128;
const MAX_UNSENT: usize = 32;
const FAST_RESEND: u32 = 2;
const MAX_TRANSMITS: u32 = 20;
const MAX_MESSAGE_SEGMENTS: usize = 8;

const INITIAL_TIMEOUT: Millis = 200;
const MIN_TIMEOUT: Millis = 150;
const MAX_TIMEOUT: Millis = 5_000;
const CONNECT_LIFETIME: Millis = 10_000;
/// Players give up on a connection after this long without a datagram.
const IDLE_LIFETIME: Millis = 10_000;
const CLOSE_LIFETIME: Millis = 2_000;
const WINDOW_PROBE: Millis = 1_000;
const RELAY_REPEAT: Millis = 1_000;

const MAX_SLOTS: usize = 64;
const MAX_HALF_OPEN: usize = 8;
const MAX_REPLIES: usize = 32;

/// Around a request to a relay, and around the relay's message to the target.
const RELAY: [u8; 4] = [0x23, 0x39, 0xf3, 0x97];
const RELAYED: [u8; 4] = [0x23, 0x39, 0xf3, 0x98];
/// Opens the target's NAT for the connection that follows.
const PUNCH: [u8; 2] = [0x23, 0x39];

struct Segment {
    sequence: u32,
    /// Segments of the same message still to come.
    remaining: u8,
    data: Vec<u8>,
    timeout: Millis,
    resend_at: Millis,
    transmits: u32,
    skipped: u32,
}

struct Peer {
    pipe: Pipe,
    address: SocketAddrV4,
    conversation: u32,
    owned: bool,
    /// A relay to ask, and when to ask it next.
    relay: Option<(SocketAddrV4, Millis)>,
    started_at: Millis,
    heard_at: Millis,
    closing: Option<Millis>,
    said_goodbye: bool,
    dead: bool,

    next_send: u32,
    queue: VecDeque<(u8, Vec<u8>)>,
    sent: VecDeque<Segment>,
    remote_window: u32,
    probe_at: Option<Millis>,
    round_trip: Option<(Millis, Millis)>,
    timeout: Millis,

    next_receive: u32,
    reordered: BTreeMap<u32, (u8, Vec<u8>)>,
    /// Bytes in `reordered`.
    held: usize,
    assembling: Vec<u8>,
    segments: usize,
    acks: Vec<(u32, u32)>,
    tell_window: bool,
}

impl Peer {
    fn new(now: Millis, address: SocketAddrV4, conversation: u32) -> Self {
        Self {
            pipe: Pipe::new(),
            address,
            conversation,
            owned: true,
            relay: None,
            started_at: now,
            heard_at: now,
            closing: None,
            said_goodbye: false,
            dead: false,
            next_send: 0,
            queue: VecDeque::new(),
            sent: VecDeque::new(),
            remote_window: RECEIVE_WINDOW,
            probe_at: None,
            round_trip: None,
            timeout: INITIAL_TIMEOUT,
            next_receive: 0,
            reordered: BTreeMap::new(),
            held: 0,
            assembling: Vec::new(),
            segments: 0,
            acks: Vec::new(),
            tell_window: false,
        }
    }

    fn end(&mut self) {
        self.dead = true;
        self.pipe.set_state(State::Closed);
        self.queue.clear();
        self.sent.clear();
        self.discard();
        if !self.owned {
            self.pipe.released = true;
        }
    }

    fn discard(&mut self) {
        self.reordered = BTreeMap::new();
        self.held = 0;
        self.assembling = Vec::new();
    }

    fn queue_message(&mut self, prefix: [u8; 2], message: &[u8]) {
        let mut data = Vec::with_capacity(prefix.len() + message.len());
        data.extend(prefix);
        data.extend_from_slice(message);
        if data.len() <= SEGMENT_DATA {
            self.queue.push_back((0, data));
            return;
        }
        let parts = data.chunks(SEGMENT_DATA);
        let count = parts.len();
        for (index, part) in parts.enumerate() {
            let remaining = (count - 1 - index) as u8;
            self.queue.push_back((remaining, part.to_vec()));
        }
    }

    fn measure(&mut self, sample: Millis) {
        let (smooth, variance) = match self.round_trip {
            None => (sample, sample / 2),
            Some((smooth, variance)) => (
                (7 * smooth + sample) / 8,
                (3 * variance + smooth.abs_diff(sample)) / 4,
            ),
        };
        self.round_trip = Some((smooth, variance));
        self.timeout = (smooth + (4 * variance).max(40)).clamp(MIN_TIMEOUT, MAX_TIMEOUT);
    }

    /// Handle every segment of a datagram whose checksum was right.
    fn receive(&mut self, now: Millis, mut data: &[u8]) {
        let mut newest = None;
        while let Some((head, rest)) = data.split_first_chunk::<SEGMENT_HEADER>() {
            let word = |at: usize| {
                u32::from_le_bytes([head[at], head[at + 1], head[at + 2], head[at + 3]])
            };
            let (sent, sequence, acknowledged) = (word(8), word(12), word(16));
            let len = word(20) as usize;
            if word(0) != self.conversation || len > rest.len() {
                break;
            }
            let (payload, after) = rest.split_at(len);
            data = after;
            self.remote_window = u32::from(u16::from_le_bytes([head[6], head[7]]));
            while self
                .sent
                .front()
                .is_some_and(|first| before(first.sequence, acknowledged))
            {
                self.sent.pop_front();
            }
            match head[4] {
                PUSH => self.push(sequence, sent, head[5], payload),
                ACK => {
                    let elapsed = Millis::from((now as u32).wrapping_sub(sent));
                    if elapsed <= 2 * CONNECT_LIFETIME {
                        self.measure(elapsed);
                    }
                    if let Some(at) = self.sent.iter().position(|s| s.sequence == sequence) {
                        self.sent.remove(at);
                    }
                    if newest.is_none_or(|newest| before(newest, sequence)) {
                        newest = Some(sequence);
                    }
                }
                ASK_WINDOW => self.tell_window = true,
                TELL_WINDOW => {}
                _ => break,
            }
            if self.dead {
                return;
            }
        }
        if let Some(newest) = newest {
            for segment in &mut self.sent {
                if before(segment.sequence, newest) {
                    segment.skipped += 1;
                }
            }
        }
        self.pipe.wake_writer();
    }

    fn push(&mut self, sequence: u32, sent: u32, remaining: u8, payload: &[u8]) {
        if self.pipe.released {
            self.acks.push((sequence, sent));
            return;
        }
        let ahead = sequence.wrapping_sub(self.next_receive);
        let repeat = ahead > u32::MAX / 2;
        let held = self.held + self.assembling.len();
        if !repeat && (ahead >= RECEIVE_WINDOW || !self.pipe.has_room(held)) {
            return;
        }
        let known = repeat || self.reordered.contains_key(&sequence);
        if !known && ahead > 0 && !self.pipe.may_hold(held, payload.len()) {
            return;
        }
        self.acks.push((sequence, sent));
        if known {
            return;
        }
        if ahead > 0 {
            self.held += payload.len();
            self.reordered
                .insert(sequence, (remaining, payload.to_vec()));
            return;
        }
        self.take(remaining, payload);
        while let Some((remaining, payload)) = self.reordered.remove(&self.next_receive) {
            self.held -= payload.len();
            self.take(remaining, &payload);
        }
    }

    /// The next segment in order.
    fn take(&mut self, remaining: u8, payload: &[u8]) {
        self.next_receive = self.next_receive.wrapping_add(1);
        if self.dead {
            return;
        }
        if remaining == 0 && self.segments == 0 {
            return self.message(payload);
        }
        self.segments += 1;
        self.assembling.extend_from_slice(payload);
        if self.segments > MAX_MESSAGE_SEGMENTS {
            self.end();
        } else if remaining == 0 {
            let whole = std::mem::take(&mut self.assembling);
            self.segments = 0;
            self.message(&whole);
        }
    }

    fn message(&mut self, data: &[u8]) {
        let valid = match data.split_first_chunk::<2>() {
            Some((&SYN, _)) => true,
            Some((&FIN, _)) => false,
            Some((&DATA, message)) => self.pipe.deliver(message),
            _ => false,
        };
        if !valid {
            self.end();
        }
    }

    fn segment(&self, out: &mut Vec<u8>, now: Millis, kind: u8, remaining: u8, data: &[u8]) {
        let window = RECEIVE_WINDOW - self.reordered.len() as u32;
        out.extend(self.conversation.to_le_bytes());
        out.extend([kind, remaining]);
        out.extend((window as u16).to_le_bytes());
        out.extend((now as u32).to_le_bytes());
        out.extend([0; 4]);
        out.extend(self.next_receive.to_le_bytes());
        out.extend((data.len() as u32).to_le_bytes());
        out.extend_from_slice(data);
    }

    fn expired(&self, now: Millis) -> bool {
        match self.pipe.state {
            State::Connecting => now >= self.started_at + CONNECT_LIFETIME,
            _ => now >= self.heard_at + IDLE_LIFETIME || self.closing.is_some_and(|at| now >= at),
        }
    }

    /// Fill one datagram. Leaves `out` empty when nothing is due.
    fn fill(&mut self, now: Millis, out: &mut Vec<u8>) {
        out.extend([0; CHECKSUM]);
        let room = |out: &Vec<u8>| CHECKSUM + MTU - out.len();
        let fit = MTU / SEGMENT_HEADER;
        let acks: Vec<_> = self.acks.drain(..self.acks.len().min(fit)).collect();
        for (sequence, sent) in acks {
            let at = out.len();
            self.segment(out, now, ACK, 0, &[]);
            // An acknowledgement returns the segment's own time and number.
            out[at + 8..at + 12].copy_from_slice(&sent.to_le_bytes());
            out[at + 12..at + 16].copy_from_slice(&sequence.to_le_bytes());
        }
        if !self.dead && room(out) >= 2 * SEGMENT_HEADER {
            if std::mem::take(&mut self.tell_window) {
                self.segment(out, now, TELL_WINDOW, 0, &[]);
            }
            if self.remote_window > 0 {
                self.probe_at = None;
            } else if now >= *self.probe_at.get_or_insert(now + WINDOW_PROBE) {
                self.probe_at = Some(now + WINDOW_PROBE);
                self.segment(out, now, ASK_WINDOW, 0, &[]);
            }
        }
        let window = SEND_WINDOW.min(self.remote_window) as usize;
        while self.sent.len() < window {
            let Some((remaining, data)) = self.queue.pop_front() else {
                break;
            };
            self.sent.push_back(Segment {
                sequence: self.next_send,
                remaining,
                data,
                timeout: self.timeout,
                resend_at: now,
                transmits: 0,
                skipped: 0,
            });
            self.next_send = self.next_send.wrapping_add(1);
        }
        for at in 0..self.sent.len() {
            let segment = &self.sent[at];
            if now < segment.resend_at && segment.skipped < FAST_RESEND {
                continue;
            }
            if room(out) < SEGMENT_HEADER + segment.data.len() {
                break;
            }
            let start = out.len();
            self.segment(out, now, PUSH, segment.remaining, &segment.data);
            out[start + 12..start + 16].copy_from_slice(&segment.sequence.to_le_bytes());
            let timeout = self.timeout;
            let segment = &mut self.sent[at];
            if segment.transmits > 0 && segment.skipped < FAST_RESEND {
                segment.timeout = (segment.timeout + timeout).min(MAX_TIMEOUT);
            }
            segment.transmits += 1;
            segment.skipped = 0;
            segment.resend_at = now + segment.timeout;
            if segment.transmits > MAX_TRANSMITS {
                self.end();
                break;
            }
        }
        if out.len() == CHECKSUM {
            out.clear();
        } else {
            let checksum = checksum(&out[CHECKSUM..]);
            out[..CHECKSUM].copy_from_slice(&checksum.to_le_bytes());
        }
    }
}

/// Whether `a` comes before `b`. Sequence numbers wrap.
fn before(a: u32, b: u32) -> bool {
    a != b && b.wrapping_sub(a) < u32::MAX / 2
}

pub(super) fn checksum(data: &[u8]) -> u32 {
    let mut crc = flate2::Crc::new();
    crc.update(data);
    crc.sum()
}

fn relay_message(mark: [u8; 4], address: SocketAddrV4) -> Vec<u8> {
    let mut out = mark.to_vec();
    out.extend([1, 4]);
    out.extend(address.ip().octets());
    out.extend(address.port().to_be_bytes());
    out.extend(mark);
    out
}

pub(crate) struct Kcp {
    slots: Vec<Option<Peer>>,
    max_inbound: usize,
    accepted: VecDeque<usize>,
    replies: VecDeque<(SocketAddrV4, Vec<u8>)>,
    turn: usize,
}

impl Kcp {
    pub fn new(max_inbound: usize) -> Self {
        Self {
            slots: Vec::new(),
            max_inbound,
            accepted: VecDeque::new(),
            replies: VecDeque::new(),
            turn: 0,
        }
    }

    fn insert(&mut self, peer: Peer) -> Option<usize> {
        let slot = match self.slots.iter().position(Option::is_none) {
            Some(free) => free,
            None if self.slots.len() < MAX_SLOTS => {
                self.slots.push(None);
                self.slots.len() - 1
            }
            None => return None,
        };
        self.slots[slot] = Some(peer);
        Some(slot)
    }

    fn peer(&mut self, slot: usize) -> &mut Peer {
        self.slots[slot].as_mut().expect("the slot is in use")
    }

    fn reply(&mut self, to: SocketAddrV4, packet: Vec<u8>) {
        if self.replies.len() < MAX_REPLIES {
            self.replies.push_back((to, packet));
        }
    }

    /// The first datagram of an inbound connection holds just a two-byte `SYN` message.
    fn greet(&mut self, now: Millis, from: SocketAddrV4, segments: &[u8]) -> Option<usize> {
        let opens = segments.len() == SEGMENT_HEADER + SYN.len()
            && segments[4] == PUSH
            && segments[SEGMENT_HEADER..] == SYN;
        let inbound = self.slots.iter().flatten().filter(|peer| !peer.owned);
        let held = self.slots.iter().flatten().count();
        if !opens || inbound.count() >= MAX_HALF_OPEN || held >= self.max_inbound {
            return None;
        }
        let conversation = [segments[0], segments[1], segments[2], segments[3]];
        let mut peer = Peer::new(now, from, u32::from_le_bytes(conversation));
        peer.owned = false;
        self.insert(peer)
    }
}

impl Protocol for Kcp {
    fn connect(
        &mut self,
        now: Millis,
        to: SocketAddrV4,
        relay: Option<SocketAddrV4>,
    ) -> Option<usize> {
        let mut peer = Peer::new(now, to, rand::random());
        peer.relay = relay.map(|relay| (relay, now));
        peer.queue_message(SYN, &[]);
        self.insert(peer)
    }

    fn pipe(&mut self, slot: usize) -> &mut Pipe {
        &mut self.peer(slot).pipe
    }

    fn can_send(&self, slot: usize) -> bool {
        self.slots[slot].as_ref().is_some_and(|peer| {
            peer.pipe.state == State::Open
                && peer.closing.is_none()
                && peer.queue.len() < MAX_UNSENT
        })
    }

    fn send(&mut self, _: Millis, slot: usize, message: &[u8]) {
        self.peer(slot).queue_message(DATA, message);
    }

    fn close(&mut self, now: Millis, slot: usize) {
        let peer = self.peer(slot);
        if peer.pipe.state == State::Connecting {
            peer.end();
        } else if peer.closing.is_none() {
            peer.closing = Some(now + CLOSE_LIFETIME);
        }
    }

    fn release(&mut self, now: Millis, slot: usize) {
        self.close(now, slot);
        let peer = self.peer(slot);
        peer.pipe.release();
        peer.discard();
    }

    fn end_all(&mut self) {
        self.slots.iter_mut().flatten().for_each(Peer::end);
    }

    fn receive(&mut self, now: Millis, from: SocketAddrV4, datagram: &mut [u8]) {
        if let Ok(message) = <&[u8; 16]>::try_from(&*datagram) {
            let (mark, address) = (&message[..4], address_at(message, 6));
            if message[4..6] == [1, 4] && message[12..] == *mark {
                if mark == RELAYED {
                    return self.reply(address, PUNCH.to_vec());
                }
                let mut peers = self.slots.iter().flatten();
                // Only peers of ours can be reached through us.
                let known = |peer: &Peer| peer.address == address && peer.pipe.state == State::Open;
                if mark == RELAY && peers.any(known) {
                    return self.reply(address, relay_message(RELAYED, from));
                }
            }
        }
        let Some((sum, segments)) = datagram.split_first_chunk::<CHECKSUM>() else {
            return;
        };
        if segments.len() < SEGMENT_HEADER || u32::from_le_bytes(*sum) != checksum(segments) {
            return;
        }
        let same = |peer: &Peer| {
            peer.conversation.to_le_bytes() == segments[..4] && peer.address.ip() == from.ip()
        };
        let known = self
            .slots
            .iter()
            .position(|peer| peer.as_ref().is_some_and(same));
        let Some(slot) = known.or_else(|| self.greet(now, from, segments)) else {
            return;
        };
        let peer = self.peer(slot);
        if peer.dead {
            return;
        }
        peer.address = from;
        peer.heard_at = now;
        peer.receive(now, segments);
        // The first valid datagram completes a connection. For an inbound one, that is the
        // first after its greeting, which shows that the address is real.
        let greeting =
            !peer.owned && peer.next_receive <= 1 && segments.len() == SEGMENT_HEADER + 2;
        if peer.pipe.state == State::Connecting && !greeting {
            peer.pipe.set_state(State::Open);
            if !std::mem::replace(&mut peer.owned, true) {
                self.accepted.push_back(slot);
            }
        }
    }

    fn transmit(&mut self, now: Millis, out: &mut Vec<u8>) -> Option<SocketAddrV4> {
        out.clear();
        if let Some((to, packet)) = self.replies.pop_front() {
            out.extend(packet);
            return Some(to);
        }
        for _ in 0..self.slots.len() {
            self.turn = (self.turn + 1) % self.slots.len();
            let entry = &mut self.slots[self.turn];
            let Some(peer) = entry else { continue };
            if !peer.dead && peer.expired(now) {
                peer.end();
            }
            if peer.dead && peer.acks.is_empty() {
                if peer.pipe.released {
                    *entry = None;
                }
                continue;
            }
            if let (State::Connecting, Some((relay, at))) = (peer.pipe.state, &mut peer.relay) {
                if now >= *at {
                    *at = now + RELAY_REPEAT;
                    out.extend(relay_message(RELAY, peer.address));
                    return Some(*relay);
                }
            }
            let done = peer.queue.is_empty() && peer.sent.is_empty();
            if peer.closing.is_some() && done && !peer.dead {
                if std::mem::replace(&mut peer.said_goodbye, true) {
                    peer.end();
                } else {
                    peer.queue_message(FIN, &[]);
                }
            }
            peer.fill(now, out);
            if !out.is_empty() {
                peer.pipe.wake_writer();
                return Some(peer.address);
            }
        }
        None
    }

    fn deadline(&self) -> Option<Millis> {
        let peers = self.slots.iter().flatten().filter(|peer| !peer.dead);
        peers
            .map(|peer| {
                let connecting = peer.pipe.state == State::Connecting;
                let expiry = if connecting {
                    peer.started_at + CONNECT_LIFETIME
                } else {
                    peer.heard_at + IDLE_LIFETIME
                };
                let relay = peer.relay.filter(|_| connecting).map(|(_, at)| at);
                let resend = peer.sent.iter().map(|segment| segment.resend_at).min();
                [relay, resend, peer.closing, peer.probe_at]
                    .into_iter()
                    .flatten()
                    .fold(expiry, Millis::min)
            })
            .min()
    }

    fn is_idle(&self) -> bool {
        self.slots.iter().all(Option::is_none)
    }

    fn accept(&mut self) -> Option<(usize, SocketAddrV4)> {
        let slot = self.accepted.pop_front()?;
        Some((slot, self.peer(slot).address))
    }
}
