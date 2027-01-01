//! Plays a real public channel. Ignored by default.
//!
//! `TVBUS_ADDRESS` is the channel address, which must never be recorded in the repository.
//! `TVBUS_SECONDS` (default 60) is how long to play, and `TVBUS_OUTPUT` optionally names a file
//! for the media, for checking with a decoder. `TVBUS_TRANSPORT` can be `tcp` or `udp` to use
//! only that one, and `TVBUS_UPLOAD=0` turns uploading off. Output never identifies the channel
//! or a peer.
//!
//! ```sh
//! TVBUS_ADDRESS=... cargo test --release -p tvbus --test live -- --ignored --nocapture
//! ```

use async_trait::async_trait;
use std::collections::HashMap;
use std::io::{self, Write};
use std::net::{IpAddr, SocketAddrV4};
use std::sync::Arc;
use std::task::{ready, Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::time::timeout;
use tvbus::broker::{HttpReply, HttpRequest, MAX_REPLY};
use tvbus::{DatagramSocket, Listener, Options, PeerStream, Transport, Upload};

/// Direct connections and just enough HTTP/1.1 for a plain `http://` broker.
struct Direct {
    tcp: bool,
    udp: bool,
}

struct Socket(UdpSocket);

impl DatagramSocket for Socket {
    fn local_port(&self) -> u16 {
        self.0.local_addr().unwrap().port()
    }

    fn poll_recv_from(
        &self,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<SocketAddrV4>> {
        match ready!(self.0.poll_recv_from(cx, buffer))? {
            std::net::SocketAddr::V4(from) => Poll::Ready(Ok(from)),
            _ => Poll::Ready(Err(malformed())),
        }
    }

    fn poll_send_to(
        &self,
        cx: &mut Context<'_>,
        datagram: &[u8],
        to: SocketAddrV4,
    ) -> Poll<io::Result<()>> {
        if !public((*to.ip()).into()) {
            return Poll::Ready(Ok(()));
        }
        ready!(self.0.poll_send_to(cx, datagram, to.into()))?;
        Poll::Ready(Ok(()))
    }
}

struct Inbound(TcpListener);

#[async_trait]
impl Listener for Inbound {
    async fn accept(&mut self) -> io::Result<(Box<dyn PeerStream>, SocketAddrV4)> {
        match self.0.accept().await? {
            (stream, std::net::SocketAddr::V4(from)) => Ok((Box::new(stream), from)),
            _ => Err(malformed()),
        }
    }
}

fn public(ip: IpAddr) -> bool {
    matches!(ip, IpAddr::V4(ip) if !(ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_multicast()
        || (ip.octets()[0] == 100 && ip.octets()[1] & 0xc0 == 64)))
}

fn malformed() -> io::Error {
    io::ErrorKind::InvalidData.into()
}

#[async_trait]
impl Transport for Direct {
    async fn post(&self, request: HttpRequest) -> io::Result<HttpReply> {
        let target = request.url.strip_prefix("http://");
        let (host, path) = target
            .and_then(|target| target.split_once('/'))
            .ok_or(io::ErrorKind::Unsupported)?;
        let exchange = async {
            let mut resolved = tokio::net::lookup_host(host).await?;
            let broker = resolved
                .find(|at| public(at.ip()))
                .ok_or(io::ErrorKind::AddrNotAvailable)?;
            let mut stream = TcpStream::connect(broker).await?;
            let mut head = format!(
                "POST /{path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nContent-Length: {}\r\n",
                request.body.len()
            );
            for (name, value) in &request.headers {
                head.push_str(&format!("{name}: {value}\r\n"));
            }
            head.push_str("\r\n");
            stream.write_all(head.as_bytes()).await?;
            stream.write_all(&request.body).await?;
            let mut reply = Vec::new();
            let limit = MAX_REPLY as u64 + 65_536;
            stream.take(limit).read_to_end(&mut reply).await?;
            io::Result::Ok(reply)
        };
        let reply = timeout(Duration::from_secs(15), exchange)
            .await
            .map_err(|_| io::ErrorKind::TimedOut)??;
        let split = reply.windows(4).position(|at| at == b"\r\n\r\n");
        let split = split.ok_or_else(malformed)?;
        let head = String::from_utf8_lossy(&reply[..split]).to_ascii_lowercase();
        let status = head.split(' ').nth(1).and_then(|code| code.parse().ok());
        let mut body = reply[split + 4..].to_vec();
        if head.contains("transfer-encoding: chunked") {
            body = dechunk(&body).ok_or_else(malformed)?;
        }
        Ok(HttpReply {
            status: status.ok_or_else(malformed)?,
            body,
        })
    }

    async fn dial(&self, peer: SocketAddrV4) -> io::Result<Box<dyn PeerStream>> {
        if !self.tcp || !public((*peer.ip()).into()) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let stream = TcpStream::connect(peer).await?;
        stream.set_nodelay(true)?;
        Ok(Box::new(stream))
    }

    async fn bind_udp(&self) -> io::Result<Arc<dyn DatagramSocket>> {
        if !self.udp {
            return Err(io::ErrorKind::Unsupported.into());
        }
        Ok(Arc::new(Socket(UdpSocket::bind("0.0.0.0:0").await?)))
    }

    async fn listen(&self, port: u16) -> io::Result<Box<dyn Listener>> {
        if !self.tcp {
            return Err(io::ErrorKind::Unsupported.into());
        }
        Ok(Box::new(Inbound(
            TcpListener::bind(("0.0.0.0", port)).await?,
        )))
    }
}

fn dechunk(mut data: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let line = data.windows(2).position(|at| at == b"\r\n")?;
        let size = std::str::from_utf8(&data[..line]).ok()?;
        let size = usize::from_str_radix(size.split(';').next()?.trim(), 16).ok()?;
        data = &data[line + 2..];
        if size == 0 {
            return Some(out);
        }
        out.extend(data.get(..size)?);
        data = data.get(size + 2..)?;
    }
}

/// Counts lost sync bytes and continuity errors across the whole stream.
#[derive(Default)]
struct TsCheck {
    counters: HashMap<u16, u8>,
    lost_sync: u64,
    discontinuities: u64,
    packets: u64,
}

impl TsCheck {
    fn push(&mut self, media: &[u8]) {
        let (packets, rest) = media.as_chunks::<188>();
        self.lost_sync += u64::from(!rest.is_empty());
        for packet in packets {
            self.packets += 1;
            if packet[0] != 0x47 {
                self.lost_sync += 1;
                continue;
            }
            let pid = u16::from_be_bytes([packet[1] & 31, packet[2]]);
            let flagged = packet[3] & 0x20 != 0 && packet[4] > 0 && packet[5] & 0x80 != 0;
            if pid == 0x1fff || packet[3] & 0x10 == 0 {
                continue;
            }
            let counter = packet[3] & 15;
            if let Some(last) = self.counters.insert(pid, counter) {
                self.discontinuities += u64::from(counter != (last + 1) & 15 && !flagged);
            }
        }
    }
}

#[tokio::test]
#[ignore = "needs TVBUS_ADDRESS and network access"]
async fn plays_a_live_channel() {
    let address = std::env::var("TVBUS_ADDRESS").expect("set TVBUS_ADDRESS");
    let address = address.parse().expect("invalid TVBUS_ADDRESS");
    let seconds = std::env::var("TVBUS_SECONDS").map_or(60, |text| text.parse().unwrap());
    let mut output = std::env::var_os("TVBUS_OUTPUT")
        .map(|path| io::BufWriter::new(std::fs::File::create(path).unwrap()));

    let only = std::env::var("TVBUS_TRANSPORT").unwrap_or_default();
    let transport = Direct {
        tcp: only != "udp",
        udp: only != "tcp",
    };
    let quiet = std::env::var("TVBUS_UPLOAD").is_ok_and(|text| text == "0");
    let options = Options {
        behind: Duration::from_secs(15),
        upload: (!quiet).then_some(Upload {
            retention: Duration::from_secs(45),
            max_bytes: 128 << 20,
            max_inbound: tokio::sync::watch::channel(16).1,
        }),
    };

    let began = Instant::now();
    let mut stream = tvbus::open(&address, Arc::new(transport), options)
        .await
        .unwrap();
    let registered = began.elapsed();
    let stats = stream.stats();
    let (mut check, mut blocks, mut gaps) = (TsCheck::default(), 0u64, 0u64);
    let (mut first, mut longest_wait) = (None, Duration::ZERO);
    // Media time read so far, less time spent: how far a real-time player would be ahead.
    let mut least_ahead = f64::MAX;
    while began.elapsed() < Duration::from_secs(seconds) {
        let waiting = Instant::now();
        let block = stream.next().await.unwrap();
        blocks += 1;
        gaps += u64::from(block.discontinuity);
        check.push(&block.media);
        if let Some(output) = &mut output {
            output.write_all(&block.media).unwrap();
        }
        let started = *first.get_or_insert_with(Instant::now);
        if blocks > 1 {
            longest_wait = longest_wait.max(waiting.elapsed());
        }
        let media_secs = blocks as f64 * f64::from(stats.snapshot().block_ms) / 1000.0;
        least_ahead = least_ahead.min(media_secs - started.elapsed().as_secs_f64());
    }
    let last = stats.snapshot();
    stream.shutdown().await;
    println!(
        "registered in {registered:.2?}, first block at {:.2?}",
        first.unwrap() - began
    );
    println!(
        "{blocks} blocks, {} bytes, {gaps} gaps, {} skips, {} peers at the end",
        last.downloaded, last.skips, last.peers
    );
    println!("{} bytes uploaded", last.uploaded);
    println!("longest wait {longest_wait:.2?}, least media ahead {least_ahead:.2} s");
    println!(
        "{} packets, {} lost sync, {} continuity errors",
        check.packets, check.lost_sync, check.discontinuities
    );
    assert_eq!((check.lost_sync, gaps), (0, 0));
    assert_eq!(check.discontinuities, 0);
}
