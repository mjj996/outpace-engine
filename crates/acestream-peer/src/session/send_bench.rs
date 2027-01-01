//! Explicit, bounded synthetic chunk-request send benchmark; not a network latency test.
use super::*;
use acestream_wire::live_codec::{chunk_request, chunk_request_frame};
use std::hint::black_box;
use std::time::Instant;

const PIECES: usize = 5_000;

struct CountingSink {
    writes: usize,
    bytes: usize,
}

impl AsyncRead for CountingSink {
    fn poll_read(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _target: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for CountingSink {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        b: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        this.writes += 1;
        this.bytes += b.len();
        Poll::Ready(Ok(b.len()))
    }
    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[tokio::test]
#[ignore = "bounded synthetic chunk-request send benchmark; run explicitly in release mode"]
async fn chunk_request_send_measurement() {
    for chunks_per_piece in [16u16, 64u16] {
        for trial in 0..=3 {
            let modes = if trial % 2 == 0 {
                ["per_chunk", "batched"]
            } else {
                ["batched", "per_chunk"]
            };
            for mode in modes {
                let mut session = PeerSession::new(CountingSink {
                    writes: 0,
                    bytes: 0,
                });
                let start = Instant::now();
                match mode {
                    "per_chunk" => {
                        for piece in 0..PIECES as u32 {
                            for chunk in 0..chunks_per_piece {
                                session
                                    .send(black_box(&chunk_request(piece, chunk)))
                                    .await
                                    .unwrap();
                            }
                        }
                    }
                    "batched" => {
                        let mut batch = Vec::with_capacity(usize::from(chunks_per_piece) * 15);
                        for piece in 0..PIECES as u32 {
                            batch.clear();
                            for chunk in 0..chunks_per_piece {
                                batch.extend_from_slice(&chunk_request_frame(piece, chunk));
                            }
                            session.send_frame(black_box(&batch)).await.unwrap();
                        }
                    }
                    _ => unreachable!(),
                }
                let seconds = start.elapsed().as_secs_f64();
                let expected_bytes = PIECES * usize::from(chunks_per_piece) * 15;
                assert_eq!(session.stream.bytes, expected_bytes);
                if trial != 0 {
                    let ns_per_piece = (seconds * 1e9) / PIECES as f64;
                    println!(
                        "{{\"mode\":\"{mode}\",\"chunks_per_piece\":{chunks_per_piece},\"pieces\":{PIECES},\"writes\":{},\"bytes\":{},\"trial\":{trial},\"seconds\":{seconds:.9},\"ns_per_piece\":{ns_per_piece:.1}}}",
                        session.stream.writes, session.stream.bytes
                    );
                }
            }
        }
    }
}
