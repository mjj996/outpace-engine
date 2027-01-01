# Parser fuzzing

outpace parses bytes from untrusted peers and sources: bencoded metadata, peer-wire frames
and handshakes, peer-exchange and `ut_metadata` extension payloads, and MPEG-TS media. The
fuzzing setup checks that those parsers never panic and keep their round-trip and bounds
invariants on arbitrary input.

It has two parts:

| Part | Where | Runs |
|---|---|---|
| Invariants and committed seeds | `crates/fuzz-invariants` | Every `cargo test --workspace`, so ordinary CI |
| libFuzzer targets | `fuzz/` (separate workspace, nightly) | By hand, when you want a mutation campaign |

`crates/fuzz-invariants/src/lib.rs` holds one invariant function per target. The seed replay test
(`crates/fuzz-invariants/tests/corpus.rs`) feeds every file under `crates/fuzz-invariants/corpus/<target>/`
through it, and a positive-control test proves the seeds reach the parsers' accepted paths
rather than only their rejection paths.

## Targets

| Target | Parsers | Key invariants |
|---|---|---|
| `metadata` | bencode prefix parsing, metainfo decoding | Re-encoding round-trips; piece geometry is consistent and never allocated from advertised sizes |
| `peer_frames` | peer-wire messages, AceStream and BitTorrent handshakes | Decoded frames re-encode byte-for-byte; a frame is never emitted before its last byte |
| `peer_extensions` | `ut_metadata`, peer exchange, peer announce, window ranking | Messages round-trip; peer counts are bounded by input size; ranking order is stable |
| `media_resync` | MPEG-TS resync, PCR timing, startup gating, HLS segmentation | Resynced and gated outputs are packet-aligned and independent of chunk size; segments concatenate back to the input |
| `tvbus_messages` | TVBus peer messages and channel addresses | Borrowed parts stay inside their message; a message is never accepted before its last byte; scrambling round-trips |
| `tvbus_datagrams` | TVBus's modified ENet and KCP, with one connection established | Readers get whole messages, never more bytes than arrived; no reply flood; the driver never spins; every connection ends in bounded time |
| `lists` | Channel lists and M3U export | Deterministic parsing, bounded rows, safe path segments and exactly two output lines per entry |

Inputs are capped at 16 KiB (`fuzz_invariants::MAX_INPUT`).

## Running a campaign

The libFuzzer targets need a nightly toolchain and `cargo-fuzz`:

```sh
rustup toolchain install nightly
cargo install cargo-fuzz --locked

# From the repository root. The committed seeds are read-only input; new corpus
# entries go to the gitignored fuzz/corpus/<target>/ directory.
cargo +nightly fuzz run metadata fuzz/corpus/metadata crates/fuzz-invariants/corpus/metadata \
  -- -max_total_time=600 -max_len=16384
```

Replace `metadata` with `peer_frames`, `peer_extensions`, `media_resync`, `tvbus_messages`
`tvbus_datagrams` or `lists`. A crash writes input to `fuzz/artifacts/<target>/`; reproduce it with
`cargo +nightly fuzz run <target> fuzz/artifacts/<target>/<file>`.

## Adding seeds

When a campaign finds a crash, fix the parser, then minimize the input
(`cargo +nightly fuzz tmin <target> <file>`) and commit it under
`crates/fuzz-invariants/corpus/<target>/` with a descriptive name, so the regression runs in CI from
then on. Seeds must be synthetic: never commit captured traffic, private captures, or
anything containing a real content id or infohash (see the identifier hygiene rules in
`AGENTS.md`).
