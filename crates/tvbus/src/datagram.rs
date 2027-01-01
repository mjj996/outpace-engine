//! Reliable message connections over UDP: the modified ENet that players call "UDP", and KCP.
//!
//! [`enet`] and [`kcp`] do no I/O. Each is a state machine behind a mutex, which one task per
//! socket drives; [`Connection`] exposes a connection as a byte stream, so a peer session is
//! the same over every transport.

pub(crate) mod enet;
#[cfg(any(test, feature = "test-support"))]
pub(crate) mod feed;
pub(crate) mod kcp;

use crate::wire;
use crate::DatagramSocket;
use bytes::{Buf, BytesMut};
use std::future::poll_fn;
use std::io;
use std::net::SocketAddrV4;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll, Waker};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{mpsc, Notify};
use tokio::task::JoinHandle;
use tokio::time::{sleep_until, Instant};

/// Largest message that fits one datagram on both transports.
pub(crate) const MAX_MESSAGE: usize = 1300;
/// Larger than any datagram either transport may send.
const RECEIVE_BUFFER: usize = 4096;
/// Datagrams handled before replies go out, so that acknowledgements share packets.
const RECEIVE_BATCH: usize = 32;
/// Received data of one connection, whether unread, out of order or incomplete. Beyond this,
/// data is not acknowledged and the peer sends it again.
const MAX_RECEIVED: usize = 256 * 1024;
/// Data in order is still taken with less than this unread, or data that waits for a missing
/// part could use all the room and keep that part out.
const RECOVERY_ROOM: usize = 64 * 1024;

/// Milliseconds since the host started.
pub(crate) type Millis = u64;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum State {
    Connecting,
    Open,
    Closed,
}

/// The application's side of a connection.
pub(crate) struct Pipe {
    pub state: State,
    /// Whole messages in order, each starting with its length.
    unread: BytesMut,
    reader: Option<Waker>,
    writer: Option<Waker>,
    /// The [`Connection`] is gone, so the slot may be reused once the protocol is done.
    pub released: bool,
}

impl Pipe {
    pub fn new() -> Self {
        Self {
            state: State::Connecting,
            unread: BytesMut::new(),
            reader: None,
            writer: None,
            released: false,
        }
    }

    pub fn set_state(&mut self, state: State) {
        if self.state != State::Closed && self.state != state {
            self.state = state;
            self.reader.take().into_iter().for_each(Waker::wake);
            self.wake_writer();
        }
    }

    pub fn wake_writer(&mut self) {
        self.writer.take().into_iter().for_each(Waker::wake);
    }

    /// Whether to take data that arrived in order, with `held` bytes that cannot be read yet.
    pub fn has_room(&self, held: usize) -> bool {
        self.unread.len() + held < MAX_RECEIVED || self.unread.len() < RECOVERY_ROOM
    }

    /// Whether to hold `len` more bytes that arrived out of order, besides `held`.
    pub fn may_hold(&self, held: usize, len: usize) -> bool {
        self.unread.len() + held + len <= MAX_RECEIVED
    }

    /// Nobody will read any more.
    pub fn release(&mut self) {
        self.released = true;
        self.unread = BytesMut::new();
    }

    /// Append one received message. False if its length field disagrees with its size.
    pub fn deliver(&mut self, message: &[u8]) -> bool {
        if wire::message_len(message) != Ok(Some(message.len())) {
            return false;
        }
        self.unread.extend_from_slice(message);
        self.reader.take().into_iter().for_each(Waker::wake);
        true
    }
}

/// A transport's state machine for one socket.
pub(crate) trait Protocol: Send + 'static {
    /// Start connecting, through `relay` if the target sits behind a NAT. `None` when full.
    fn connect(
        &mut self,
        now: Millis,
        to: SocketAddrV4,
        relay: Option<SocketAddrV4>,
    ) -> Option<usize>;
    /// The connection in a slot. Slots stay valid until released.
    fn pipe(&mut self, slot: usize) -> &mut Pipe;
    /// Whether `send` may queue another message.
    fn can_send(&self, slot: usize) -> bool;
    fn send(&mut self, now: Millis, slot: usize, message: &[u8]);
    /// Say goodbye once everything queued has arrived.
    fn close(&mut self, now: Millis, slot: usize);
    /// Close, and drop all received data. What still arrives is acknowledged and ignored, so
    /// that the peer can finish too.
    fn release(&mut self, now: Millis, slot: usize);
    /// End every connection, because nothing will be sent or received any more.
    fn end_all(&mut self);
    fn receive(&mut self, now: Millis, from: SocketAddrV4, datagram: &mut [u8]);
    /// Write the next datagram to send, if any is due.
    fn transmit(&mut self, now: Millis, out: &mut Vec<u8>) -> Option<SocketAddrV4>;
    /// When `transmit` next has work without new input.
    fn deadline(&self) -> Option<Millis>;
    /// A connection that a peer opened and nobody has taken yet.
    fn accept(&mut self) -> Option<(usize, SocketAddrV4)>;
    /// Whether no connection is left.
    fn is_idle(&self) -> bool;
    /// Change how many inbound connections to hold. Existing ones stay.
    fn set_max_inbound(&mut self, _most: usize) {}
    /// Our address as connected peers see it.
    fn external(&self) -> Option<External> {
        None
    }
}

/// How peers see this host.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct External {
    pub address: SocketAddrV4,
    /// Different peers see different ports, so others cannot reach the address.
    pub symmetric: bool,
}

struct Shared {
    protocol: Mutex<Box<dyn Protocol>>,
    changed: Notify,
    epoch: Instant,
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, Box<dyn Protocol>> {
        self.protocol.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn now(&self) -> Millis {
        self.epoch.elapsed().as_millis() as Millis
    }
}

/// Opens connections on one socket, which closes with the last clone of the host.
#[derive(Clone)]
pub(crate) struct Host {
    shared: Arc<Shared>,
    driver: Arc<Driver>,
}

struct Driver {
    shared: Arc<Shared>,
    task: JoinHandle<()>,
}

impl Driver {
    fn stop(&self) {
        self.task.abort();
        self.shared.lock().end_all();
    }
}

impl Drop for Driver {
    /// Nothing moves without the task, so whoever still uses a connection has to know.
    fn drop(&mut self) {
        self.stop();
    }
}

/// An inbound connection and where it came from.
pub(crate) type Inbound = (Connection, SocketAddrV4);

impl Host {
    /// Start a host. Inbound connections go to `accepted`.
    pub fn new(
        protocol: Box<dyn Protocol>,
        socket: Arc<dyn DatagramSocket>,
        accepted: Option<mpsc::Sender<Inbound>>,
    ) -> Self {
        let shared = Arc::new(Shared {
            protocol: Mutex::new(protocol),
            changed: Notify::new(),
            epoch: Instant::now(),
        });
        let driver = Driver {
            shared: shared.clone(),
            task: tokio::spawn(drive(shared.clone(), socket, accepted)),
        };
        Self {
            shared,
            driver: Arc::new(driver),
        }
    }

    pub async fn connect(
        &self,
        to: SocketAddrV4,
        relay: Option<SocketAddrV4>,
    ) -> io::Result<Connection> {
        let slot = self.shared.lock().connect(self.shared.now(), to, relay);
        let connection = Connection {
            shared: self.shared.clone(),
            slot: slot.ok_or(io::ErrorKind::QuotaExceeded)?,
        };
        self.shared.changed.notify_one();
        poll_fn(|cx| {
            let mut protocol = connection.shared.lock();
            let pipe = protocol.pipe(connection.slot);
            match pipe.state {
                State::Connecting => {
                    pipe.reader = Some(cx.waker().clone());
                    Poll::Pending
                }
                State::Open => Poll::Ready(Ok(())),
                State::Closed => Poll::Ready(Err(io::Error::from(io::ErrorKind::TimedOut))),
            }
        })
        .await?;
        Ok(connection)
    }

    /// End every connection at once, without goodbyes, whoever else still holds the host.
    pub fn stop(&self) {
        self.driver.stop();
    }

    pub fn set_max_inbound(&self, most: usize) {
        self.shared.lock().set_max_inbound(most);
    }

    pub fn external(&self) -> Option<External> {
        self.shared.lock().external()
    }

    /// Wait until every closed connection has said goodbye. The caller bounds the time.
    pub async fn settle(&self) {
        while !self.shared.lock().is_idle() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
}

/// Runs for as long as it is polled: a socket error is as transient as a lost datagram.
async fn drive(
    shared: Arc<Shared>,
    socket: Arc<dyn DatagramSocket>,
    accepted: Option<mpsc::Sender<Inbound>>,
) {
    let mut incoming = vec![0u8; RECEIVE_BUFFER].into_boxed_slice();
    let mut outgoing = Vec::with_capacity(RECEIVE_BUFFER);
    loop {
        loop {
            let to = shared.lock().transmit(shared.now(), &mut outgoing);
            let Some(to) = to else { break };
            let _ = poll_fn(|cx| socket.poll_send_to(cx, &outgoing, to)).await;
        }
        let deadline = shared.lock().deadline();
        let deadline = deadline.map(|at| shared.epoch + Duration::from_millis(at));
        tokio::select! {
            failed = poll_fn(|cx| receive(cx, &shared, &*socket, &mut incoming)) => {
                if failed {
                    // Nothing says that the error will clear at once.
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            }
            () = shared.changed.notified() => {}
            () = sleep_until(deadline.unwrap_or_else(Instant::now)), if deadline.is_some() => {}
        }
        loop {
            let next = shared.lock().accept();
            let Some((slot, from)) = next else { break };
            let connection = Connection {
                shared: shared.clone(),
                slot,
            };
            // Dropping one that nobody takes closes it.
            if let Some(accepted) = &accepted {
                let _ = accepted.try_send((connection, from));
            }
        }
    }
}

/// Handle what has arrived. Ready with whether the socket failed.
fn receive(
    cx: &mut Context<'_>,
    shared: &Shared,
    socket: &dyn DatagramSocket,
    buffer: &mut [u8],
) -> Poll<bool> {
    for handled in 0..RECEIVE_BATCH {
        let mut read = ReadBuf::new(buffer);
        match socket.poll_recv_from(cx, &mut read) {
            Poll::Ready(Ok(from)) => {
                let datagram = read.filled_mut();
                shared.lock().receive(shared.now(), from, datagram);
            }
            Poll::Ready(Err(_)) => return Poll::Ready(true),
            Poll::Pending if handled == 0 => return Poll::Pending,
            Poll::Pending => break,
        }
    }
    Poll::Ready(false)
}

/// A connection as a byte stream of whole messages. Dropping it closes the connection.
pub(crate) struct Connection {
    shared: Arc<Shared>,
    slot: usize,
}

impl AsyncRead for Connection {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let mut protocol = self.shared.lock();
        let pipe = protocol.pipe(self.slot);
        if pipe.unread.is_empty() {
            if pipe.state == State::Closed {
                return Poll::Ready(Ok(()));
            }
            pipe.reader = Some(cx.waker().clone());
            return Poll::Pending;
        }
        let len = out.remaining().min(pipe.unread.len());
        out.put_slice(&pipe.unread[..len]);
        pipe.unread.advance(len);
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Connection {
    /// Accepts whole messages only, each of at most [`MAX_MESSAGE`] bytes.
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut protocol = self.shared.lock();
        let mut written = 0;
        while written < data.len() {
            let pipe = protocol.pipe(self.slot);
            if pipe.state == State::Closed {
                return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
            }
            let len = match wire::message_len(&data[written..]) {
                Ok(Some(len)) if len <= MAX_MESSAGE && len <= data.len() - written => len,
                _ => return Poll::Ready(Err(io::ErrorKind::InvalidInput.into())),
            };
            if !protocol.can_send(self.slot) {
                if written == 0 {
                    protocol.pipe(self.slot).writer = Some(cx.waker().clone());
                    return Poll::Pending;
                }
                break;
            }
            let message = &data[written..written + len];
            protocol.send(self.shared.now(), self.slot, message);
            written += len;
        }
        drop(protocol);
        self.shared.changed.notify_one();
        Poll::Ready(Ok(written))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.shared.lock().close(self.shared.now(), self.slot);
        self.shared.changed.notify_one();
        Poll::Ready(Ok(()))
    }
}

impl Drop for Connection {
    fn drop(&mut self) {
        let mut protocol = self.shared.lock();
        protocol.release(self.shared.now(), self.slot);
        drop(protocol);
        self.shared.changed.notify_one();
    }
}

fn u16_at(data: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([data[at], data[at + 1]])
}

fn u32_at(data: &[u8], at: usize) -> u32 {
    u32::from_be_bytes([data[at], data[at + 1], data[at + 2], data[at + 3]])
}

fn address_at(data: &[u8], at: usize) -> SocketAddrV4 {
    let ip: [u8; 4] = [data[at], data[at + 1], data[at + 2], data[at + 3]];
    SocketAddrV4::new(ip.into(), u16_at(data, at + 4))
}

#[cfg(test)]
mod tests;
