//! Client for public, unencrypted TVBus channels, written from
//! `docs/protocol/notes/77-tvbus-public-client.md`.
//!
//! It reaches peers over TCP, the modified ENet that players call "UDP", and KCP, directly or
//! through a relay. It uploads what it plays, and accepts connections, when the caller allows
//! it. Accounts, access codes and premium channels are out of scope.
//!
//! The crate opens no sockets itself. The caller supplies a [`Transport`], which keeps proxying,
//! TLS and address policy in one place. Errors and `Debug` output never contain a channel
//! address, a broker host or a peer address.

pub mod address;
pub mod broker;
pub mod client;
mod crypto;
mod datagram;
mod peer;
mod shared;
#[cfg(any(test, feature = "test-support"))]
pub mod testing;
pub mod wire;

pub use address::{Address, AddressError};
pub use client::{open, Block, MediaStream, OpenError, Options, Stats, StreamError};
pub use shared::Upload;

use async_trait::async_trait;
use std::io;
use std::net::SocketAddrV4;
use std::sync::Arc;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// A connected peer byte stream.
pub trait PeerStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> PeerStream for T {}

/// A UDP socket. A datagram that must not be sent or received, by the caller's address policy,
/// should simply disappear, as if the network had lost it.
pub trait DatagramSocket: Send + Sync + 'static {
    fn local_port(&self) -> u16;
    fn poll_recv_from(
        &self,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<SocketAddrV4>>;
    fn poll_send_to(
        &self,
        cx: &mut Context<'_>,
        datagram: &[u8],
        to: SocketAddrV4,
    ) -> Poll<io::Result<()>>;
}

/// Accepts peers' TCP connections.
#[async_trait]
pub trait Listener: Send + 'static {
    async fn accept(&mut self) -> io::Result<(Box<dyn PeerStream>, SocketAddrV4)>;
}

/// All network access. Addresses come from the channel address, the broker and other peers, so
/// an implementation must apply its own destination policy to every method and bound their
/// time.
#[async_trait]
pub trait Transport: Send + Sync + 'static {
    /// POST `request` without following redirects. The reply body must be capped at
    /// [`broker::MAX_REPLY`] bytes and must not be decompressed. A `direct_only` request must
    /// fail if it would go through a proxy, judged when its route is chosen.
    async fn post(&self, request: broker::HttpRequest) -> io::Result<broker::HttpReply>;
    /// Open a TCP connection to a peer.
    async fn dial(&self, peer: SocketAddrV4) -> io::Result<Box<dyn PeerStream>>;
    /// Whether traffic leaves from our own address. Once it does not, as when a proxy takes
    /// over, the client forgets its public address, takes a new identity and stops using UDP
    /// and accepting connections.
    fn is_direct(&self) -> bool {
        true
    }
    /// Open a UDP socket on any port. An error means that UDP is not to be used.
    async fn bind_udp(&self) -> io::Result<Arc<dyn DatagramSocket>> {
        Err(io::ErrorKind::Unsupported.into())
    }
    /// Accept TCP connections on `port`. An error means that none are accepted.
    async fn listen(&self, _port: u16) -> io::Result<Box<dyn Listener>> {
        Err(io::ErrorKind::Unsupported.into())
    }
}
