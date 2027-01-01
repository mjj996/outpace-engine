//! The modified ENet that TVBus players call "UDP". Layouts are those of protocol note 77.
//!
//! One host serves every connection on a socket, in both directions. It also does its part in
//! relaying: it asks a relay to announce a connection to a peer behind a NAT, answers such
//! announcements, and passes them on, but only to peers it is connected to.

use super::{address_at, u16_at, u32_at, External, Millis, Pipe, Protocol, State};
use std::collections::{BTreeMap, VecDeque};
use std::net::SocketAddrV4;
use std::time::{SystemTime, UNIX_EPOCH};

const PACKET_HEADER: usize = 8;
const COMMAND_HEADER: usize = 12;
const FRAGMENT_HEADER: usize = 32;
/// "No connection yet" in a packet header.
const NO_PEER: u16 = 0xffff;
/// The channel of commands that manage the connection.
const CONTROL: u8 = 0xff;
/// The channel that carries messages.
const MESSAGES: u8 = 1;
const CHANNELS: usize = 2;
/// Set on commands that must be acknowledged.
const RELIABLE: u8 = 1;

const ACK: u8 = 1;
const CONNECT: u8 = 2;
const VERIFY: u8 = 3;
const DISCONNECT: u8 = 4;
const PING: u8 = 5;
const DATA: u8 = 6;
const FRAGMENT: u8 = 8;
const RELAYED: u8 = 11;
const RELAY: u8 = 12;
const SYNC_TIME: u8 = 13;

const MTU: u16 = 1320;
const MIN_MTU: u16 = 576;
/// The window field players send, and the initial congestion window.
const WINDOW: u32 = 0xc000;
const MIN_WINDOW: u32 = 0x1800;
const MAX_WINDOW: u32 = 512 * 1024;
const SLOW_START: u32 = 0x18000;
/// Bandwidth-throttle settings. Players reject a reply that does not repeat them.
const THROTTLE: [u32; 3] = [5000, 2, 2];

const MAX_SLOTS: usize = 128;
/// Inbound connections that have not proven their address yet.
const MAX_HALF_OPEN: usize = 8;
const MAX_COMMANDS: usize = 32;
/// Received out of order, per channel.
const MAX_REORDERED: usize = 1024;
/// Replies outside any connection.
const MAX_REPLIES: usize = 32;
/// Written but not yet sent, per connection.
const MAX_UNSENT: usize = 32 * 1024;
const MAX_ASSEMBLED: usize = 0xffff;
const MAX_SPARE: usize = 64;

const INITIAL_RTT: Millis = 300;
const MIN_TIMEOUT: Millis = 50;
const MAX_TIMEOUT: Millis = 3_000;
/// How long to repeat a command without an answer.
const CONNECT_LIFETIME: Millis = 10_000;
/// Short, because the address may be spoofed.
const HALF_OPEN_LIFETIME: Millis = 3_000;
const LIFETIME: Millis = 15_000;
const CLOSE_LIFETIME: Millis = 3_000;
const PING_AFTER: Millis = 15_000;

struct Command {
    /// The whole command, header included.
    bytes: Vec<u8>,
    /// Payload bytes, which count towards the window.
    data: u32,
    first_sent: Option<Millis>,
    sent_at: Millis,
    timeout: Millis,
}

impl Command {
    fn kind(&self) -> u8 {
        self.bytes[0]
    }

    fn matches(&self, channel: u8, sequence: u32) -> bool {
        self.bytes[1] == channel && u32_at(&self.bytes, 4) == sequence
    }
}

#[derive(Default)]
struct Channel {
    sent: u32,
    received: u32,
    reordered: BTreeMap<u32, Vec<u8>>,
    /// Bytes in `reordered`.
    held: usize,
    /// A message split over fragments, and its full length.
    assembling: Vec<u8>,
}

struct Peer {
    pipe: Pipe,
    address: SocketAddrV4,
    relay: Option<SocketAddrV4>,
    remote: u16,
    session: u8,
    inbound: bool,
    /// Handed to the application, or opened by it.
    owned: bool,
    /// Nothing more to receive. The slot is freed once acknowledgements are out.
    dead: bool,
    closing: Option<Millis>,
    mtu: u16,
    window: u32,
    threshold: u32,
    in_flight: u32,
    unsent: usize,
    rtt: Millis,
    variance: Millis,
    control_sent: u32,
    channels: [Channel; CHANNELS],
    queue: VecDeque<Command>,
    sent: VecDeque<Command>,
    /// No sent command times out before this.
    next_timeout: Millis,
    /// Channel, sequence number and send time of commands to acknowledge.
    acks: Vec<(u8, u32, u32)>,
    heard_at: Millis,
}

impl Peer {
    fn new(now: Millis, address: SocketAddrV4, session: u8) -> Self {
        Self {
            pipe: Pipe::new(),
            address,
            relay: None,
            remote: NO_PEER,
            session,
            inbound: false,
            owned: true,
            dead: false,
            closing: None,
            mtu: MTU,
            window: WINDOW,
            threshold: SLOW_START,
            in_flight: 0,
            unsent: 0,
            rtt: INITIAL_RTT,
            variance: 0,
            control_sent: 0,
            channels: Default::default(),
            queue: VecDeque::new(),
            sent: VecDeque::new(),
            next_timeout: Millis::MAX,
            acks: Vec::new(),
            heard_at: now,
        }
    }

    fn queue_control(&mut self, kind: u8, body: &[u8]) {
        self.control_sent += 1;
        let mut bytes = Vec::with_capacity(COMMAND_HEADER + body.len());
        put_command(&mut bytes, kind, CONTROL, self.control_sent, RELIABLE, body);
        self.queue.push_back(Command {
            bytes,
            data: 0,
            first_sent: None,
            sent_at: 0,
            timeout: 0,
        });
    }

    fn queue_data(&mut self, mut bytes: Vec<u8>, kind: u8, fields: &[u8], data: &[u8]) {
        let channel = &mut self.channels[usize::from(MESSAGES)];
        channel.sent = channel.sent.wrapping_add(1);
        bytes.clear();
        put_command(&mut bytes, kind, MESSAGES, channel.sent, RELIABLE, fields);
        bytes.extend_from_slice(data);
        let len = bytes.len() as u16;
        bytes[2..4].copy_from_slice(&len.to_be_bytes());
        self.unsent += data.len();
        self.queue.push_back(Command {
            bytes,
            data: data.len() as u32,
            first_sent: None,
            sent_at: 0,
            timeout: 0,
        });
    }

    fn end(&mut self) {
        self.dead = true;
        self.pipe.set_state(State::Closed);
        self.queue.clear();
        self.sent.clear();
        self.channels = Default::default();
        if !self.owned {
            self.pipe.released = true;
        }
    }

    fn lifetime(&self) -> Millis {
        match self.pipe.state {
            State::Connecting if self.inbound => HALF_OPEN_LIFETIME,
            State::Connecting => CONNECT_LIFETIME,
            _ => LIFETIME,
        }
    }

    fn acknowledge(&mut self, now: Millis, command: &[u8]) -> Option<Command> {
        let elapsed = u64::from((now as u32).wrapping_sub(u32_at(command, 16)));
        // Anything longer is a clock that is not ours.
        if elapsed > 2 * LIFETIME {
            return None;
        }
        let (channel, sequence) = (command[1], u32_at(command, 12));
        let found =
            |list: &VecDeque<Command>| list.iter().position(|sent| sent.matches(channel, sequence));
        let done = if let Some(at) = found(&self.sent) {
            let done = self.sent.remove(at)?;
            self.in_flight -= done.data;
            done
        } else {
            // It was about to be sent again.
            let at = found(&self.queue).filter(|at| self.queue[*at].first_sent.is_some())?;
            let done = self.queue.remove(at)?;
            self.unsent -= done.data as usize;
            done
        };
        self.variance -= self.variance / 4;
        self.variance += elapsed.abs_diff(self.rtt) / 4;
        self.rtt = if elapsed >= self.rtt {
            self.rtt + (elapsed - self.rtt) / 8
        } else {
            self.rtt - (self.rtt - elapsed) / 8
        };
        let segment = u32::from(self.mtu) - 20;
        let growth = if self.window < self.threshold {
            2 * segment
        } else {
            2 * segment * segment / self.window
        };
        self.window = (self.window + growth).min(MAX_WINDOW);
        Some(done)
    }

    /// Queue unanswered commands again. False once one has gone unanswered for too long.
    fn expire(&mut self, now: Millis) -> bool {
        if now < self.next_timeout {
            return true;
        }
        self.next_timeout = Millis::MAX;
        let lifetime = self.lifetime();
        let mut lost = Vec::new();
        for _ in 0..self.sent.len() {
            let Some(command) = self.sent.pop_front() else {
                break;
            };
            if now < command.sent_at + command.timeout {
                self.next_timeout = self.next_timeout.min(command.sent_at + command.timeout);
                self.sent.push_back(command);
                continue;
            }
            if command
                .first_sent
                .is_some_and(|first| now - first >= lifetime)
            {
                return false;
            }
            self.in_flight -= command.data;
            self.unsent += command.data as usize;
            lost.push(command);
        }
        if !lost.is_empty() {
            let segment = u32::from(self.mtu) - 20;
            self.threshold = self.window.max(2 * segment);
            self.window = (self.window - self.window / 12).max(2 * segment);
        }
        for command in lost.into_iter().rev() {
            self.queue.push_front(command);
        }
        true
    }

    /// Take one sequenced command, which carries `body`. False if it must not be acknowledged.
    fn sequence(&mut self, command: &[u8]) -> bool {
        if self.pipe.released {
            return true;
        }
        let sequence = u32_at(command, 4);
        let held = |channel: &Channel| channel.held + channel.assembling.len();
        let held = self.channels.iter().map(held).sum();
        let Some(channel) = self.channels.get_mut(usize::from(command[1])) else {
            return false;
        };
        let ahead = sequence.wrapping_sub(channel.received);
        if ahead == 0 || ahead > u32::MAX / 2 {
            return true; // a repeat
        }
        if !self.pipe.has_room(held) {
            return false;
        }
        if ahead > 1 {
            if channel.reordered.contains_key(&sequence) {
                return true;
            }
            if ahead as usize > MAX_REORDERED || !self.pipe.may_hold(held, command.len()) {
                return false;
            }
            channel.held += command.len();
            channel.reordered.insert(sequence, command.to_vec());
            return true;
        }
        channel.received = sequence;
        let mut valid = take_data(&mut self.pipe, &mut channel.assembling, command);
        while let Some(next) = channel
            .reordered
            .remove(&(channel.received.wrapping_add(1)))
        {
            channel.received = channel.received.wrapping_add(1);
            channel.held -= next.len();
            valid &= take_data(&mut self.pipe, &mut channel.assembling, &next);
        }
        if !valid {
            self.end();
        }
        true
    }

    /// Whether the first queued command may go out now.
    fn may_send(&self) -> bool {
        self.queue.front().is_some_and(|command| {
            command.data == 0 || self.in_flight == 0 || self.in_flight + command.data <= self.window
        })
    }
}

/// Deliver one in-order `DATA` or `FRAGMENT` command. False if it breaks the protocol.
fn take_data(pipe: &mut Pipe, assembling: &mut Vec<u8>, command: &[u8]) -> bool {
    if command[0] == DATA {
        return assembling.is_empty() && pipe.deliver(&command[COMMAND_HEADER..]);
    }
    // Each fragment has its own sequence number, so they arrive here in order.
    let total = u32_at(command, 24) as usize;
    let offset = u32_at(command, 28) as usize;
    let data = &command[FRAGMENT_HEADER..];
    if total > MAX_ASSEMBLED || offset != assembling.len() || offset + data.len() > total {
        return false;
    }
    assembling.extend_from_slice(data);
    if assembling.len() < total {
        return true;
    }
    let whole = pipe.deliver(assembling);
    assembling.clear();
    whole
}

pub(crate) struct Enet {
    slots: Vec<Option<Peer>>,
    /// Most inbound connections to hold. Zero refuses all.
    max_inbound: usize,
    accepted: VecDeque<usize>,
    replies: VecDeque<(SocketAddrV4, Vec<u8>)>,
    external: Option<External>,
    /// Where `transmit` left off, so that no connection starves the others.
    turn: usize,
    /// Buffers of acknowledged messages, for reuse.
    spare: Vec<Vec<u8>>,
}

impl Enet {
    pub fn new(max_inbound: usize) -> Self {
        Self {
            slots: Vec::new(),
            max_inbound,
            accepted: VecDeque::new(),
            replies: VecDeque::new(),
            external: None,
            turn: 0,
            spare: Vec::new(),
        }
    }

    fn free_slot(&mut self) -> Option<usize> {
        if let Some(free) = self.slots.iter().position(Option::is_none) {
            return Some(free);
        }
        (self.slots.len() < MAX_SLOTS).then(|| {
            self.slots.push(None);
            self.slots.len() - 1
        })
    }

    fn peer(&mut self, slot: usize) -> &mut Peer {
        self.slots[slot].as_mut().expect("the slot is in use")
    }

    fn reply(&mut self, to: SocketAddrV4, packet: Vec<u8>) {
        if self.replies.len() < MAX_REPLIES {
            self.replies.push_back((to, packet));
        }
    }

    fn learn_external(&mut self, address: SocketAddrV4) {
        if address.ip().is_unspecified() || address.port() == 0 {
            return;
        }
        match &mut self.external {
            Some(known) if known.address.ip() == address.ip() => {
                known.symmetric |= known.address.port() != address.port();
            }
            Some(_) => {}
            unknown => {
                *unknown = Some(External {
                    address,
                    symmetric: false,
                })
            }
        }
    }

    /// `CONNECT`, possibly announced by a relay. Returns the new slot.
    fn connected_to(
        &mut self,
        now: Millis,
        from: SocketAddrV4,
        session: u8,
        command: &[u8],
    ) -> Option<usize> {
        if command.len() < 44 || !(1..=255).contains(&u32_at(command, 20)) {
            return None;
        }
        let peers = || self.slots.iter().flatten();
        let known = |peer: &Peer| peer.address == from && peer.session == session;
        let inbound = peers().filter(|peer| peer.inbound).count();
        let half_open = |peer: &&Peer| peer.inbound && peer.pipe.state == State::Connecting;
        if peers().any(known)
            || inbound >= self.max_inbound
            || peers().filter(half_open).count() >= MAX_HALF_OPEN
        {
            return None;
        }
        let slot = self.free_slot()?;
        let mut peer = Peer::new(now, from, session);
        peer.inbound = true;
        peer.owned = false;
        peer.remote = u16_at(command, 12);
        peer.mtu = u16_at(command, 14).clamp(MIN_MTU, MTU);
        let mut body = connection_fields(slot, peer.mtu, u32_at(command, 20));
        // Whatever the caller uses has to come back unchanged.
        body[20..32].copy_from_slice(&command[32..44]);
        body.extend(from.ip().octets());
        body.extend(from.port().to_be_bytes());
        body.extend([0; 2]);
        peer.queue_control(VERIFY, &body);
        self.slots[slot] = Some(peer);
        Some(slot)
    }

    /// Announce the sender to `target`, if it is one of our peers.
    fn relay(&mut self, from: SocketAddrV4, header: [u8; PACKET_HEADER], command: &[u8]) {
        let target = address_at(command, 60);
        let connected = |peer: &Peer| peer.address == target && peer.pipe.state == State::Open;
        if !self.slots.iter().flatten().any(connected) {
            return;
        }
        let mut packet = header.to_vec();
        packet[2] = 1;
        packet.extend_from_slice(&command[..68]);
        let command = &mut packet[PACKET_HEADER..];
        command[0] = RELAYED;
        command[2..4].copy_from_slice(&68u16.to_be_bytes());
        // The answer must go to whoever asked, not to an address of their choice.
        command[52..56].copy_from_slice(&from.ip().octets());
        if u16_at(command, 56) == 0 {
            command[56..58].copy_from_slice(&from.port().to_be_bytes());
        }
        self.reply(target, packet);
    }

    /// Handle one command for `slot`. Returns whether to acknowledge it.
    fn command(&mut self, now: Millis, slot: usize, command: &[u8]) -> bool {
        let peer = self.slots[slot].as_mut().expect("the slot is in use");
        match command[0] {
            ACK if command.len() >= 20 => {
                let done = peer.acknowledge(now, command);
                peer.pipe.wake_writer();
                let Some(done) = done else { return false };
                match done.kind() {
                    VERIFY if peer.pipe.state == State::Connecting => {
                        peer.pipe.set_state(State::Open);
                        peer.owned = true;
                        self.accepted.push_back(slot);
                    }
                    DISCONNECT => peer.end(),
                    _ => {}
                }
                if done.data > 0 && self.spare.len() < MAX_SPARE {
                    self.spare.push(done.bytes);
                }
                false
            }
            VERIFY if command.len() >= 52 => {
                if peer.pipe.state != State::Connecting || peer.inbound {
                    return true;
                }
                let settings = [32, 36, 40].map(|at| u32_at(command, at));
                if u32_at(command, 20) != CHANNELS as u32 || settings != THROTTLE {
                    peer.end();
                    return false;
                }
                peer.remote = u16_at(command, 12);
                peer.mtu = u16_at(command, 14).clamp(MIN_MTU, peer.mtu);
                peer.window = u32_at(command, 16).clamp(MIN_WINDOW, peer.window);
                peer.queue.clear();
                peer.sent.clear();
                peer.next_timeout = Millis::MAX;
                peer.pipe.set_state(State::Open);
                self.learn_external(address_at(command, 44));
                true
            }
            DISCONNECT => {
                peer.end();
                true
            }
            DATA if command.len() > COMMAND_HEADER => peer.sequence(command),
            FRAGMENT if command.len() > FRAGMENT_HEADER => peer.sequence(command),
            SYNC_TIME if command.len() >= 24 => {
                if command[16..24] == [0; 8] && peer.pipe.state == State::Open {
                    let unix = SystemTime::now().duration_since(UNIX_EPOCH);
                    let unix = unix.map_or(0, |since| since.as_millis() as u32);
                    let mut body = command[12..16].to_vec();
                    body.extend(unix.to_be_bytes());
                    body.extend(unix.to_be_bytes());
                    let mut packet = Vec::with_capacity(PACKET_HEADER + 24);
                    put_header(&mut packet, peer.remote, 1, peer.session, now);
                    put_command(&mut packet, SYNC_TIME, 0, 0, 0, &body);
                    let to = peer.address;
                    self.reply(to, packet);
                }
                false
            }
            // Bandwidth limits and throttling only affect unreliable data, which nobody sends.
            // A malformed command is acknowledged too, so that it does not come back.
            _ => true,
        }
    }

    /// Build the next packet for `slot`.
    fn packet(&mut self, now: Millis, slot: usize, out: &mut Vec<u8>) -> Option<SocketAddrV4> {
        let peer = self.slots[slot].as_mut()?;
        if !peer.dead && !peer.expire(now) {
            peer.end();
        }
        if let (Some(at), false) = (peer.closing, peer.dead) {
            if now >= at {
                peer.end();
            } else if peer.queue.is_empty() && peer.sent.is_empty() {
                peer.queue_control(DISCONNECT, &[]);
            }
        }
        if peer.dead && peer.acks.is_empty() {
            if peer.pipe.released {
                self.slots[slot] = None;
            }
            return None;
        }
        let idle = !peer.dead && peer.queue.is_empty() && peer.sent.is_empty();
        if idle && peer.pipe.state == State::Open && now >= peer.heard_at + PING_AFTER {
            peer.queue_control(PING, &[]);
        }
        if peer.acks.is_empty() && !peer.may_send() {
            return None;
        }

        put_header(out, peer.remote, 0, peer.session, now);
        let mut count = 0;
        let mut to = peer.address;
        // Commands acknowledged together arrived in the same few packets.
        let fit = (usize::from(peer.mtu) - PACKET_HEADER) / 20;
        for (channel, sequence, sent) in peer.acks.drain(..peer.acks.len().min(fit.min(32))) {
            let mut body = [0; 8];
            body[..4].copy_from_slice(&sequence.to_be_bytes());
            body[4..].copy_from_slice(&sent.to_be_bytes());
            put_command(out, ACK, channel, sequence, 0, &body);
            count += 1;
        }
        while count < MAX_COMMANDS && peer.may_send() {
            let next = peer.queue.front()?;
            let relayed = next.kind() == RELAY;
            // A relay request goes out alone, to the relay.
            if out.len() + next.bytes.len() > usize::from(peer.mtu) || (relayed && count > 0) {
                break;
            }
            let mut command = peer.queue.pop_front()?;
            out.extend_from_slice(&command.bytes);
            count += 1;
            command.timeout = if command.first_sent.is_none() {
                (peer.rtt + 4 * peer.variance).clamp(MIN_TIMEOUT, MAX_TIMEOUT)
            } else {
                (command.timeout * 2).min(MAX_TIMEOUT)
            };
            command.first_sent.get_or_insert(now);
            command.sent_at = now;
            peer.next_timeout = peer.next_timeout.min(now + command.timeout);
            peer.in_flight += command.data;
            peer.unsent -= command.data as usize;
            peer.sent.push_back(command);
            if relayed {
                to = peer.relay?;
                break;
            }
        }
        if count == 0 {
            out.clear();
            return None;
        }
        out[2] = count as u8;
        peer.pipe.wake_writer();
        Some(to)
    }
}

impl Protocol for Enet {
    fn connect(
        &mut self,
        now: Millis,
        to: SocketAddrV4,
        relay: Option<SocketAddrV4>,
    ) -> Option<usize> {
        let slot = self.free_slot()?;
        let mut peer = Peer::new(now, to, rand::random());
        peer.relay = relay;
        let fields = connection_fields(slot, MTU, CHANNELS as u32);
        if let Some(relay) = relay {
            let mut body = fields.clone();
            put_address(&mut body, relay);
            let unknown = SocketAddrV4::new([0, 0, 0, 0].into(), 0);
            put_address(
                &mut body,
                self.external.map_or(unknown, |known| known.address),
            );
            put_address(&mut body, to);
            peer.queue_control(RELAY, &body);
        }
        peer.queue_control(CONNECT, &fields);
        self.slots[slot] = Some(peer);
        Some(slot)
    }

    fn pipe(&mut self, slot: usize) -> &mut Pipe {
        &mut self.peer(slot).pipe
    }

    fn can_send(&self, slot: usize) -> bool {
        self.slots[slot].as_ref().is_some_and(|peer| {
            peer.pipe.state == State::Open && peer.closing.is_none() && peer.unsent < MAX_UNSENT
        })
    }

    fn send(&mut self, _: Millis, slot: usize, message: &[u8]) {
        let peer = self.slots[slot].as_mut().expect("the slot is in use");
        let room = usize::from(peer.mtu) - PACKET_HEADER;
        if message.len() + COMMAND_HEADER <= room {
            let bytes = self.spare.pop().unwrap_or_default();
            peer.queue_data(bytes, DATA, &[], message);
            return;
        }
        // Only a peer with an unusually small MTU needs this.
        let start = peer.channels[usize::from(MESSAGES)].sent.wrapping_add(1);
        let size = room - FRAGMENT_HEADER;
        let count = message.len().div_ceil(size) as u32;
        for (index, part) in message.chunks(size).enumerate() {
            let (total, offset) = (message.len() as u32, (index * size) as u32);
            let fields = [start, count, index as u32, total, offset].map(u32::to_be_bytes);
            peer.queue_data(Vec::new(), FRAGMENT, fields.as_flattened(), part);
        }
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
        for channel in &mut peer.channels {
            channel.reordered = BTreeMap::new();
            channel.held = 0;
            channel.assembling = Vec::new();
        }
    }

    fn end_all(&mut self) {
        self.slots.iter_mut().flatten().for_each(Peer::end);
    }

    fn receive(&mut self, now: Millis, from: SocketAddrV4, datagram: &mut [u8]) {
        let Some((header, mut rest)) = datagram.split_first_chunk::<PACKET_HEADER>() else {
            return;
        };
        let (id, count, session) = (u16_at(header, 0), header[2], header[3]);
        let sent = u32_at(header, 4);
        let mut slot = None;
        if id != NO_PEER {
            let Some(Some(peer)) = self.slots.get_mut(usize::from(id)) else {
                return;
            };
            if peer.dead || peer.address.ip() != from.ip() || peer.session != session {
                return;
            }
            // A NAT may have moved the peer to another port.
            peer.address = from;
            peer.heard_at = now;
            slot = Some(usize::from(id));
        }
        for _ in 0..count {
            if rest.len() < COMMAND_HEADER {
                return;
            }
            let len = usize::from(u16_at(rest, 2));
            if len < COMMAND_HEADER || len > rest.len() {
                return;
            }
            let (command, after) = rest.split_at(len);
            rest = after;
            let mut answer = command[8] & RELIABLE != 0;
            match (slot, command[0]) {
                (_, CONNECT) => slot = self.connected_to(now, from, session, command),
                (_, RELAYED) if len >= 68 => {
                    slot = self.connected_to(now, address_at(command, 52), session, &command[..44]);
                }
                (_, RELAY) if len >= 68 => {
                    self.relay(from, *header, command);
                    answer = false;
                }
                (None, PING) => {
                    let mut packet = Vec::with_capacity(PACKET_HEADER + 20);
                    put_header(&mut packet, NO_PEER, 1, 0, now);
                    put_command(&mut packet, ACK, CONTROL, 0, 0, &[0; 8]);
                    self.reply(from, packet);
                    return;
                }
                (Some(slot), _) => answer &= self.command(now, slot, command),
                (None, _) => return,
            }
            let Some(peer) = slot.and_then(|slot| self.slots[slot].as_mut()) else {
                return;
            };
            // Bounded, because a packet holds few commands and replies go out at every batch.
            if answer {
                peer.acks.push((command[1], u32_at(command, 4), sent));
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
            if let Some(to) = self.packet(now, self.turn, out) {
                return Some(to);
            }
        }
        None
    }

    fn deadline(&self) -> Option<Millis> {
        let peers = self.slots.iter().flatten().filter(|peer| !peer.dead);
        peers
            .map(|peer| {
                let ping = peer.heard_at + PING_AFTER;
                let idle = peer.sent.is_empty() && peer.pipe.state == State::Open;
                let ping = if idle { ping } else { Millis::MAX };
                let closing = peer.closing.unwrap_or(Millis::MAX);
                ping.min(peer.next_timeout).min(closing)
            })
            .min()
            .filter(|at| *at != Millis::MAX)
    }

    fn is_idle(&self) -> bool {
        self.slots.iter().all(Option::is_none)
    }

    fn accept(&mut self) -> Option<(usize, SocketAddrV4)> {
        let slot = self.accepted.pop_front()?;
        Some((slot, self.peer(slot).address))
    }

    fn set_max_inbound(&mut self, most: usize) {
        self.max_inbound = most;
    }

    fn external(&self) -> Option<External> {
        self.external
    }
}

fn put_header(out: &mut Vec<u8>, peer: u16, commands: u8, session: u8, now: Millis) {
    out.extend(peer.to_be_bytes());
    out.extend([commands, session]);
    out.extend((now as u32).to_be_bytes());
}

fn put_command(out: &mut Vec<u8>, kind: u8, channel: u8, sequence: u32, flags: u8, body: &[u8]) {
    let len = (COMMAND_HEADER + body.len()) as u16;
    out.extend([kind, channel]);
    out.extend(len.to_be_bytes());
    out.extend(sequence.to_be_bytes());
    out.extend([flags, 0, 0, 0]);
    out.extend_from_slice(body);
}

/// An address as `RELAY` carries it: four bytes, a port and two zeros.
fn put_address(out: &mut Vec<u8>, address: SocketAddrV4) {
    out.extend(address.ip().octets());
    out.extend(address.port().to_be_bytes());
    out.extend([0; 2]);
}

/// The fields that `CONNECT`, `VERIFY` and `RELAY` share.
fn connection_fields(slot: usize, mtu: u16, channels: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(56);
    out.extend((slot as u16).to_be_bytes());
    out.extend(mtu.to_be_bytes());
    // Unlimited bandwidth in both directions.
    let fields = [
        WINDOW,
        channels,
        0,
        0,
        THROTTLE[0],
        THROTTLE[1],
        THROTTLE[2],
    ];
    fields
        .iter()
        .for_each(|field| out.extend(field.to_be_bytes()));
    out
}
