# 77. TVBus public client

[Issue #877](https://github.com/outpace-stream/outpace-engine/issues/877)
asks whether a second provider could feed the existing MPEG-TS pipeline.
This note describes the public, unencrypted TVBus player protocol in enough
detail to write a client: address decoding, broker registration, the three peer
transports, relays, peer messages, block reconstruction and uploading. The
`tvbus` crate implements it.

Partner accounts, access codes, device authentication and premium content
are out of scope. All identifiers, addresses and vectors here are synthetic.

## Evidence

The main sources are the Darwin 555 (2018) and Android 651 (2020) players
from the official SDKs. Statements about Android refer to 651 unless noted.

| Level | What it covers |
| --- | --- |
| **Live** | The broker request and both reply types, and playback sessions made with an independent client over TCP, the modified ENet and KCP, directly and through relays, in both directions. See [Live session](#live-session) and [Sessions with viewers](#sessions-with-viewers) |
| **Executed** | Peer message layouts, both ciphers, availability maps, block receive and fragment sizing. The original functions ran offline with synthetic state |
| **Static** | Everything else, read from the player code |

Both official Android demos returned HTTP 200 with `result_code` `"-104"`
(channel offline), and the desktop demo brokers timed out. The live session
used another public channel, which is not identified here. The original
player has not been observed in a successful session.

For the executed checks, Android 651 x86-64 functions ran in an emulator
against an independent codec: 166 comparisons, no mismatches. The
fragment-sizing helpers of both players were swept separately (see
[Fragment sizes](#fragment-sizes)).

## Live session

On 2026-12-30 a small independent client, written from this note, registered
with a broker over plain HTTP and fetched media from two peers over TCP. It
sent no access code or account. Both peers were cache nodes running version
652.

| Checked | Result |
| --- | --- |
| Registration | Accepted with a random `peer_id` and without `git_hash`, `app_hash`, `device_id`, `msg_rand` and similar fields |
| Scrambling, `05`, `01`, `1c`, `1d`, `16`, `29`, `3c`, `3d`, `3e` | Worked as described below |
| Media | 90 consecutive blocks, each a whole number of 188-byte packets starting with a sync byte. No continuity errors. H.264 and AAC decoded |
| Fragments | 19,327 fragments matched the sizing formula with P = 1440 |
| Block clock | Window starts were 3 to 6 blocks behind the 32-bit Unix millisecond clock divided by the block interval |
| Keyframe bit | Set on exactly the 22 blocks that contained an H.264 SPS, out of 90 |
| Unavailable block | One request was answered with size `ffffffff` |

Maps arrived about once per block interval. A requested block took about 0.3
seconds to arrive complete. The real block sizes were larger than the nominal
size in the header.

**Reachability over TCP is poor.** In a second run, 4 of 37 peers that
advertised TCP could be reached. Three accepted, all of them cache nodes, and
one sent a peer list and closed. The rest timed out. The test client was behind
a VPN without a forwarded port, so this is one sample, not a general rate. A
TCP-only client may depend on cache nodes.

### Ten-minute run

A third run on the same day lasted ten minutes, again behind the VPN. It
registered once, never sent `peer_status`, uploaded nothing and advertised an
empty map every five seconds.

| Measured | Result |
| --- | --- |
| Media | 1,258 consecutive blocks (149 MB), none missing, no sync or continuity errors |
| Block latency | Median 0.36 s, 99th percentile 0.92 s, maximum 1.14 s. No block was requested twice |
| Position | The newest completed block stayed 104 to 106 blocks into the 112-block window at three sampled times |
| Peers | 37 candidates: 3 accepted, all cache nodes, 1 closed without accepting, and the rest timed out |

The two peers with role flag `20` supplied 96% of the blocks. One stayed
connected throughout. The other closed once after 326 seconds and accepted a
reconnection 15 seconds later. The peer with role flag `40` closed every
connection after about 31 seconds, whether or not blocks had been requested
recently. The reason is unknown. A client should keep several peers and
reconnect.

The run had no missed block.

### Sessions with viewers

On the same day the `tvbus` crate, with all three transports, uploading and
inbound connections, played the channel again behind the same VPN.

| Measured | 300 s, all transports | 60 s, no TCP |
| --- | --- | --- |
| Blocks | 620, none missing | 149, none missing |
| Continuity errors | 0 | 0 |
| Peers at the end | 13 | 12 |
| Uploaded | 242 kB | not recorded |

Most peers were ordinary viewers, some of them reached through a relay. Viewers
also connected to the client over ENet, supplied blocks to it on those
connections, and requested blocks from it. The first `VERIFY` gave the client
its external address.

Two things only showed up live:

- **A cache node denies every block until it has received a `29` map**, even
  blocks in its own map. Send a map before the first `3c`.
- **A calling player treats a `16` as a refusal until it has received a `29`.**
  A listener must therefore send `01`, then `29`, and only then `16`.

## Conventions

Byte ranges are half-open: `4:8` is four bytes starting at offset 4.
Multi-byte integers are big-endian. Type numbers are hexadecimal.
"Window" means the ring of recent blocks a player keeps.

## Address envelope

The text after `tvbus://` is Base58 with the Bitcoin alphabet, without a
checksum. To decode it:

1. Base58-decode the text. Call the result `raw`.
2. If `(len(raw) - 4) % 8 != 0`, remove the first byte. It holds flags.
3. Remove four seed bytes, one at a time, at positions 2, 3, 6 and 8. Each
   position applies to the buffer left by the previous removal.
4. Build an eight-byte DES key. Write each seed byte as two lowercase hex
   characters, swap them, and place the pairs at key offsets 6, 4, 2 and 0.
5. Decrypt the rest with DES-ECB. Cut each eight-byte block at its first
   NUL, then join the blocks.
6. The result must be `sop://host:port/channel`.

The players also accept an already decoded `sop://` address.

| Flag | Meaning in Android 651 |
| --- | --- |
| bit 0 | Send the peer ID in `X-Message-Seed-1` instead of `X-Message-Seed` |
| bit 1 | Use HTTPS for the broker |

Darwin 555 treats any nonzero flags byte as a single boolean and always
builds `http://` broker URLs. Keep the flags when normalizing an address,
because the `sop://` form does not carry them.

| Vector | Value |
| --- | --- |
| Flags 0 | `tvbus://12R813tVL89596Gs7ZZzu69PJGfA1ayFy9S9nbRBXKtr5iJpZGo` |
| Flags 2 | `tvbus://6JcMWnZ2yVXQjSGviozojLw8VtbJzf1YRaNGtnyWdud4xSmTZd` |
| Seed, DES key | `11223344`, `3434333332323131` |
| Both decode to | `sop://broker.example:443/11` |

## Identity and session key

| Value | Construction in Android 651 |
| --- | --- |
| `peer_id` | 8 bytes: the external IPv4 address with the top bit of its third byte cleared, then 4 pseudorandom bytes. All 8 are pseudorandom if the address is unknown, with the same bit cleared |
| `user_id` | First 2 bytes of `MD5(package_name + "pid")`, then 6 zero bytes |
| `sesskey` | First 8 bytes of `MD5(peer_id + 10 20 30 40 50 60 70 80)` |

Darwin 555 takes `user_id` from the host application instead. The official
player's `peer_id` exposes most of the user's address. A new client can use
random bytes, which the live broker accepted.

Vector: `peer_id` `0102030405060708` gives `sesskey` `f72cbeae6ad4c94a`.

`sesskey` provides no confidentiality. It is derived from `peer_id`, which
travels in a request header.

**Body cipher.** Apply DES-ECB with `sesskey` to every complete eight-byte
block. XOR any remaining bytes with `b7`.

## Broker registration

```
POST /v1/new_peer HTTP/1.1
Content-Type: application/vnd.brk
Accept: */*
Accept-Encoding: deflate
X-Message-Seed: 0102030405060708
```

`X-Message-Seed` is `peer_id` in lowercase hex. Android builds
`https://host/v1/new_peer`, without the port, when envelope bit 1 is set.
Otherwise it builds `http://host:port/v1/new_peer`. The players disable
certificate verification. Outpace should not copy that without a reason.

**Request body, Android 651:** JSON, zero-padded to a multiple of eight, then
the body cipher. Darwin 555 compresses the JSON with zlib before padding. The
current demo broker answered the Darwin form with an empty HTTP 400, so use
the Android form.

**Response body:** apply the body cipher in reverse. If the response has
`Content-Encoding: deflate`, decompress it with zlib. Strip trailing NULs and
parse the JSON.

### Request fields

Every value is a JSON string.

| Field | Value in a public Android start |
| --- | --- |
| `protocol_version` | `"1"` |
| `channel_id` | Decimal channel from the address |
| `user_id`, `peer_id` | 16 hex characters each |
| `peer_version` | `"651"` |
| `role` | `"peer"`. Other names are `cache`, `mkcache` and `originator` |
| `external_ip`, `external_port` | Mapped address |
| `internal_ip`, `internal_port` | Local address and listening port |
| `link_type` | See below |
| `mk_cache`, `cdn_first`, `partner_no` | `""`, `"0"`, `"0"` |
| `quick_channel` | `"1"` while the channel ID is zero, otherwise `"0"` |

The player also sends application, device and build details: `git_hash`,
`app_name`, `app_name_1`, `app_name_2`, `app_version`, `app_hash`,
`device_brand`, `device_model`, `device_id`, `device_os_version` and
`msg_rand`. The live broker did not require most of them. The minimum set is
unknown. Public starts contained no `access_code`.

### Link type

`link_type` is decimal in JSON and a 16-bit integer on the wire. The players
test its low bits to choose a transport.

| Bit | Transport |
| --- | --- |
| 0 | "UDP", which is a modified ENet |
| 1 | TCP |
| 2 | KCP |

A startup probe produces the value. `81` means the UDP port mapping kept the
same port, and it was the live value. Android forces `82` for TCP only and
`84` for KCP only.

Bits 4 to 7 matter in one case: a high nibble of 6, as in `96` and `98`, means
unreachable. A peer is otherwise usable if a low bit is set or if there is a
relay for it. The Android player then prefers TCP if bit 1 is set, KCP if bit 2
is set, and ENet otherwise. `80` therefore means that the peer is behind a
symmetric NAT and needs a relay. Bit 1 is added once the player has seen an
inbound TCP connection. Cache nodes with TCP and KCP reported `22`.

A client can skip the probe, which needs the vendor's servers. The
[`VERIFY`](#modified-enet) of each ENet peer contains the client's external
address. Different ports from different peers mean a symmetric NAT.

| Probe result | Android 651 | Darwin 555 |
| --- | ---: | ---: |
| UDP, same port | 81 | 81 |
| UDP, different port | 19 | not established |
| TCP, same port | 18 | 18 |
| TCP, different port | 96 | 98 |
| Both probes failed | 0 | 98 |

### Response fields

| Field | Use |
| --- | --- |
| `result_code` | String. `"0"` is success, `"-104"` is channel offline |
| `users`, `qc` | Stored counters |
| `peers[]` | `peer_id`, `external_ip`, `external_port`, `internal_ip`, `internal_port`, `link_type` |
| `peers[].sn_ip`, `peers[].sn_port` | Android: relay for UDP and KCP connections, when present |
| `stream_info.block_time` | Android: block interval in milliseconds, as a decimal string |
| `redirect_url` | Android: with `"-111"`, the address to restart from |
| `cdn_feed`, `cdn_first` | Android: optional CDN source. Not covered here |

The players also recognize `-105`, `-112`, `-210`, `-211`, `-212` and, on
Android, `-500`. Their meanings are unknown. Check `result_code` before using
any peer.

Other broker verbs are `peer_status`, `del_peer`, `new_channel` and
`del_channel`. No player code path was found that sends the last two.

### Status and leaving

Both use the same envelope and body as `new_peer`, and their replies are not
needed for playback. `del_peer` identifies the peer and channel only.
`peer_status` is sent every 60 seconds and when the external address or link type
changes. It adds these decimal strings:

| Field | Value |
| --- | --- |
| `external_ip`, `external_port`, `link_type` | As now known |
| `peers`, `lifetime`, `buffer` | Connected peers, seconds since start, buffered blocks |
| `download_rate`, `upload_rate` | Bytes per second |
| `download_total`, `upload_total` | Bytes |
| `download_bandwidth`, `upload_bandwidth` | Peak rates |

## Peer transport and scrambling

A peer message starts with this header:

```
0:2  total length, including these two bytes
2    message version, normally 01
3    type
```

On TCP, read two bytes, then `length - 2` more. On datagram transports, the
length must equal the datagram size.

Ordinary peer connections leave the length in the clear and XOR every later
byte with a one-byte key. The key is the sum of the two bytes of the
**receiver's internal port**, modulo 256. The two directions therefore use
different keys. When sending, use the remote peer's internal port from its
peer record or connect message. When receiving, use your own. For example,
port 5100 is `13 ec`, so the key is `ff`.

Two other modes exist. Clock synchronization uses no scrambling. Binary
broker sessions leave the first 10 bytes in the clear and apply the body
cipher to the rest.

A player listens for TCP and ENet on the same port number and for KCP 500 ports
higher. Peer records carry the port to use as it is.

## Modified ENet

Players call this transport "UDP". It is ENet with other header layouts, a
per-packet session byte and relay commands. Integers are big-endian and times
are in milliseconds. One datagram is one packet:

```
packet   0:2 receiver's peer index, ffff while unknown   2 command count
         3 session   4:8 sender's clock   8: commands
command  0 type   1 channel   2:4 length, header included
         4:8 sequence number   8 flags, bit 0 = acknowledge   9:12 zero   12: body
```

The connector picks a random session byte, which both directions then use. A
packet holds at most 32 commands and 1320 bytes. Connection commands use channel
`ff` and messages use channel 1. Each channel has its own sequence numbers,
starting at 1.

| Type | Length | Name | Body, by offset from the command's start |
| ---: | ---: | --- | --- |
| 1 | 20 | `ACK` | 12:16 acknowledged sequence number, 16:20 the clock of the packet it came in. Flags 0, on the channel of the acknowledged command |
| 2 | 44 | `CONNECT` | 12:14 sender's peer index, 14:16 MTU 1320, 16:20 window `c000`, 20:24 channel count 2, 24:32 bandwidth limits 0, 32:44 throttle settings 5000, 2 and 2 |
| 3 | 52 | `VERIFY` | As `CONNECT`, then 44:48 the connector's external IPv4, 48:50 its port, 50:52 zero |
| 4 | 12 | `DISCONNECT` | |
| 5 | 12 | `PING` | Sent after 15 seconds without traffic. With peer index `ffff` it asks for an immediate `ACK` outside any connection |
| 6 | 12 + data | `DATA` | One peer message |
| 7 | 16 + data | Unreliable data | Never seen in use |
| 8 | 32 + data | `FRAGMENT` | 12:16 first sequence number, 16:20 fragment count, 20:24 index, 24:28 total length, 28:32 offset. Each fragment has its own sequence number |
| 9, 10 | | Bandwidth limit, throttle | Only affect unreliable data |
| 11 | 68 | `RELAYED` | As `RELAY`, passed on by the relay |
| 12 | 68 | `RELAY` | As `CONNECT`, then relay, origin and target, each as IPv4, port and two zero bytes |
| 13 | 24 | Time | A query has zeros at 16:24. The reply repeats 12:16 and has the Unix time in ms at 16:20 and 20:24. Flags 0 |

To connect, send `CONNECT` and wait for `VERIFY`. The player rejects a `VERIFY`
whose channel count or throttle settings differ from its own. The listener's
connection is open once its `VERIFY` is acknowledged. A repeated `CONNECT` from the
same address with the same session byte is ignored.

Every command with flag bit 0 is repeated until it is acknowledged. The timeout
is the smoothed round trip, first 300 ms, plus four times its variation, and
doubles with every repeat. Commands are handled in sequence order on each channel.

Peer messages must fit one command. The player leaves room for 1300 bytes.

### Connecting through a relay

A NAT drops a `CONNECT` from a stranger, so a peer already connected to both
sides announces it.

1. The connector sends `RELAY` alone in a packet to the relay, and `CONNECT` to
   the target. The first opens the relay path, the second its own NAT.
2. The relay changes the type to `RELAYED`, fills in the connector's address if
   the origin is zero, and sends the packet to the target if it is connected to it.
3. The target sends `VERIFY` straight to the origin address, which opens its NAT.
4. The connector continues as if its `CONNECT` had been answered.

For peers learned from a `16` list, the relay is whoever sent the list. For peers
from the broker it is `sn_ip` and `sn_port`. Relays should only announce to peers
they are connected to, or they could be used to send traffic to anyone.

### Vector

`CONNECT` from peer index 0, with session byte `5a` and clock 0:

```
ffff 01 5a 00000000
02 ff 002c 00000001 01 000000
0000 0528 0000c000 00000002 00000000 00000000 00001388 00000002 00000002
```

## KCP

This is stock KCP, whose integers are **little-endian**, behind a checksum:

```
datagram  0:4 CRC-32 (zlib) of the rest   4: segments
segment   0:4 conversation   4 command   5 fragments still to come
          6:8 window   8:12 clock   12:16 sequence   16:20 next expected
          20:24 data length   24: data
```

Commands are `51` data, `52` acknowledgement, `53` window query and `54` window
reply. The connector picks a random conversation number. Players use an MTU of
1350 for the segments, 512-segment windows, no-delay mode with a 40 ms interval,
fast resend after two skips, no congestion control and a minimum timeout of
150 ms. They drop a connection after 10 seconds without a datagram.

Each KCP message starts with two bytes: `01 00` opens the connection, `01 01`
closes it and `01 02` precedes a peer message. The listener only accepts an
opening datagram of exactly 30 bytes, which is one segment with `01 00`.

To connect through a relay, send it this 16-byte datagram about once a second:

```
23 39 f3 97   01 04   target IPv4   target port, big-endian   23 39 f3 97
```

The relay sends the target the same layout with `98` for `97` and the sender's
address. The target sends the two bytes `23 39` to that address, which opens its
NAT.

Opening datagram for conversation `04030201` and clock 0:

```
bead23d4 01020304 51 00 0002 00000000 00000000 00000000 02000000 0100
```

## Peer messages

| Type | Size | Meaning |
| --- | ---: | --- |
| `01` / `02` | 20 / 12 | Accept / deny |
| `05` | 54 | Connect |
| `06` | 24 | Quit |
| `09` | 12 | Peer ID in bytes 4:12 |
| `14` / `15` | 62 / 10 | Request peers, long / short form |
| `16` | 14 + 28 × N | Peer list |
| `1c` / `1d` | 54 / 28 + payload | Request / supply stream header |
| `28` / `29` | 4 / variable | Request / supply availability map |
| `2a` / `2b` | 4 / 44 | Request / supply peer statistics |
| `2d` | 28 + payload | Replacement stream header, laid out as `1d` |
| `3c` | 12 + bitmap | Request blocks |
| `3d` / `3e` | 13 / 12 + media | First / later fragment |
| `40` | 16 | Request system-channel data. Not needed for playback |
| `46` | 16 | Clock synchronization: milliseconds in bytes 4:8, then zeros |

Players ignore unknown types after the handshake.

### Connection setup

1. The caller sends `05`.
2. The listener replies `01`, or `02` with a reason. Reason 2 means a
   different channel. A full listener sends a peer list instead.
3. After accepting, the listener sends an availability map and then up to 10
   peers, in that order.
4. A client without a stream header sends `1c` and waits for `1d`.
5. Both sides exchange `29` maps. The client then sends `3c` requests.

While it waits for `01`, the caller must also handle `1c` and `29`. A `16` at
this point is a refusal that offers other peers: the player saves the list and
closes the connection. The player keeps to these rules after `01` too, until the
first `29` arrives. Versions 505 and older use a slightly different
handshake, which is not covered here.

### Connect and stream-header request, `05` and `1c`

```
4:8    channel ID
8:16   peer ID
16:20  external IPv4         20:22  external port
22:26  internal IPv4         26:28  internal port
28:30  link type
30:36  zero
36:38  peer version
38:46  05: user ID           1c: first 8 marker bytes
46:54  05: see below         1c: last 8 marker bytes
```

In `05`, byte 46 is the role: 1 originator, 2 peer, 5 mkcache or 6 cache.
Byte 47 holds role flags: `80` originator, `40` mkcache and `20` cache. The
rest is zero. The `1c` marker is the ASCII text `key8482765976534`. It is not
an encryption key. Whether receivers check it is unknown.

### Accept, deny and quit

```
01  4:6 peer version   6:8 constant 0009   8 role flags   9:12 channel ID   12:20 peer ID
02  4:8 reason         8:12 zero
06  4:8 channel ID     8:16 first ID       16:24 second ID
```

The caller compares the 24-bit channel in `01` with its own.

### Peer lists

A `16` message has the channel at 4:8, zeros at 8:14, then 28-byte records.
The broker's JSON peers are packed into the same record:

```
0:8    peer ID
8:12   external IPv4         12:14  external port
14:18  internal IPv4         18:20  internal port
20:22  link type             22:26  relay IPv4 or zero    26:28  relay port
```

If a peer's external address equals your own, connect to its internal
address. The scrambling key uses the internal port in either case.

The short request `15` holds the channel at 4:8 and the version at 8:10. The
long form `14` holds the channel, user ID, peer ID and `sesskey` at 4:32, the
address fields and link type at 32:46, zeros at 46:52, the version at 52:54
and eight further bytes that were not identified.

### Peer statistics, `2b`

Bytes 4:12 hold the channel, the version and 651 again. Next are two 16-bit
values, the peer count and a word that was not identified. The u32 values
from byte 16 are upload rate, download rate, upload total >> 16, download
total >> 16, peak upload rate, peak download rate and buffered blocks, capped
at 100. Players ignore `2b` when they receive it.

## Stream header and block clock

```
1d  4:8    media type        8:12   bit rate
    12:16  block size        16:20  block interval, ms
    20:22  buffer ratio      22:24  window size, in blocks
    24:28  sender's window start
    28:    payload
```

Media type 11 (`0b`) is MPEG-TS. Types 1 and 2 are ASF, 3 and 4 RealMedia, 7
MP3, 12 MPEG-PS and 13 SHOUTcast. Outpace only needs type 11.

Block IDs follow the clock. After reading a header, the player sets its
window start to its 32-bit millisecond clock divided by the block interval,
rounded down. It synchronizes that clock with other peers.

When the broker supplies a nonzero `stream_info.block_time`, Android builds
the header itself: type 11, 200000 bit/s, block size 100000, that interval,
ratio 100, window 112 and a 28-byte payload that starts `00 00 00 bc`
(188). A successful session may therefore contain no `1c` or `1d`. The block
size here is nominal. Each block carries its real size.

## Availability maps, `29`

Android chooses the layout from the remote peer's version:

| Remote version | Message version | Map starts at | Encoding |
| --- | ---: | ---: | --- |
| above 521 | 2 | 34 | 2 bits per block |
| 505 to 521 | 1 | 8 | 2 bits per block |
| up to 504 | 1 | 8 | 1 byte per block |

Message version 1 has only the window start, at 4:8. Version 2 has:

```
4:8    channel ID              8:12   window start
12:14  zero                    14:16  peer count
16:20  peak upload, bit/s      20:24  current upload, bit/s
24:28  seconds since start
28:32  the receiver's IPv4 as the sender sees it, or zero
32:34  the receiver's port, in the same way
```

Entry `i` describes block `window start + i`. In the two-bit form, the first
block uses the **highest** two bits of a byte. The low bit of each pair means
available and the high bit means keyframe. In the byte form, `80` means
available and `40` means keyframe.

Android 651 accepts only version 2. Darwin 555 accepts both. Check the
channel and window bounds before applying a map.

## Requesting blocks, `3c`

```
4:8   ID of the first block in the bitmap
8:12  requester's window start
12:   bitmap, one bit per block
```

Bit `i` requests block `first + i`. Here the first block uses the **lowest**
bit of a byte, the opposite of the availability map. The bitmap covers the
whole window: 14 bytes for 112 blocks. The bitmap selects whole blocks. No
way to request a single fragment was found.

The sender answers each requested block with its fragments, or with "not
available" (see below). It also uses the requester's window start to drop
older blocks still waiting to be sent.

## Receiving blocks, `3d` and `3e`

```
3d  4:8  block ID   8:12 block size                       12 queue size   13: media
3e  4:8  block ID   8:11 offset within the media          11 queue size   12: media
```

The block size in `3d` selects the case:

| Block size | Meaning |
| --- | --- |
| `ffffffff` | The peer cannot supply the block. Ask another peer |
| `0` | The block exists but is empty. Any payload is discarded |
| equal to the payload length | The whole block is in this message |
| larger than the payload length | `3e` fragments follow |

A peer that uploads answers `3c` in the order of the request. The window in its map has to follow the clock. A client that copies the
window start of its peers can stand still if they in turn copied it from the
client.

The player marks a block complete as soon as it receives the fragment that
ends at the block size. It does not check that the earlier fragments
arrived. An offline run with a missing middle fragment still produced a
"complete" block. Outpace must track which byte ranges it has received and
must never emit a block with a gap. It should also cap block and window
sizes before allocating.

IDs from `fffffff0` upward are reserved for system-channel data.

### Fragment sizes

For a fixed packet budget P and media length B, the first fragment holds up
to P − 13 bytes and later fragments hold up to P − 12.

| B with P = 1200 | Media ranges, end exclusive |
| ---: | --- |
| 1187 | [0, 1187) |
| 1188 | [0, 1187), [1187, 1188) |
| 2375 | [0, 1187), [1187, 2375) |
| 2376 | [0, 1187), [1187, 2375), [2375, 2376) |

For P > 13 the count is `1 + floor(B / (P - 12))`. Fragment zero starts at
zero. Fragment i ≥ 1 starts at `i * (P - 12) - 1`.

Under qemu-i386, the original `speer_block_packet_count`,
`speer_block_packet_offset` and `speer_block_packet_length` from Darwin 555
and Android 651 x86 were compared with an independent loop. For each P in
{14, 64, 512, 524, 1200, 1500, 65535}, B ran from 1 through
`4 * (P - 12) + 1`. Both builds matched on all 277,067 blocks and 692,713
fragments.

This tests arithmetic only. Android's sender also refuses to send when the
transport reports P ≤ 524 for the first fragment or P ≤ 512 for a later one.
The live TCP session used P = 1440.

## Vectors

These use channel 11, peer `0102030405060708`, user `aabb000000000000`,
external address `192.0.2.10:4000`, internal address `198.51.100.20:5000`,
link type 81 and window start 1000. They are shown before scrambling.
Android 651 produced identical bytes for every message except the block
fragments. Its receiver accepted those in this layout.

```
05 connect
  00360105 0000000b 01020304 05060708 c000020a 0fa0 c6336414 1388 0051
  000000000000 028b aabb0000 00000000 02 00 000000000000
01 accept
  00140101 028b 0009 00 00000b 01020304 05060708
02 deny, reason 2
  000c0102 00000002 00000000
06 quit
  00180106 0000000b 01020304 05060708 11121314 15161718
15 short peer request
  000a0115 0000000b 028b
16 peer list, one record
  002a0116 0000000b 000000000000
  11121314 15161718 c000021e 1004 c6336428 13ec 0051 000000000000
1c stream-header request
  0036011c 0000000b 01020304 05060708 c000020a 0fa0 c6336414 1388 0051
  000000000000 028b 6b657938 34383237 36353937 36353334
1d stream header
  0038011d 0000000b 00030d40 000186a0 00000fa0 0064 0070 000003e8
  000000bc then 24 zero bytes
2a statistics request
  0004012a
3c request for blocks 1000, 1003 and 1009
  001a013c 000003e8 000003e8 0902 then 12 zero bytes
3d first 100 bytes of a 188-byte block
  0071013d 000003e8 000000bc 00 then 100 media bytes
3e remaining 88 bytes
  0064013e 000003e8 000064 00 then 88 media bytes
```

The two-bit map entries for keyframe and available, available, missing,
available pack into the byte `d1`. For a receiver whose internal port is
5100, the connect message starts `0036 fefa fffffff4` once scrambled.

## Binary broker sessions

Older players also contain a persistent broker connection, separate from
HTTP. Its header is 12 bytes: length, an eight-byte ID, version and type.
Peer requests use types `14` (70 bytes) and `15` (18 bytes), with the fields
of the peer messages above.

A server message of type `17` carries a string, with its length at 22:24 and
the text from byte 24. The player stores the string and closes the connection
with status −46. If the player later stops with −111, it restarts from that
string as a new address. What turns the first status into the second is
unproven. No playback path that opens this connection was found, so a first
client does not need it.

## Differences between player builds

| Build | Notable differences |
| --- | --- |
| Darwin and Win32, 2018 | Contain the binary broker session. No `redirect_url` |
| Darwin 555 | zlib-compressed requests. Accepts both availability message versions |
| Android 501, 505, 558 | As Darwin: binary broker session, no `redirect_url` |
| Android 565 | Keeps the broker session and adds `redirect_url` |
| Android 612, 629 | Nothing starts the broker session. 629 adds `X-Message-Seed-1` |
| Android 649, 651 | Add the HTTPS flag and the CDN source |

These were compared statically. Builds from 636 to 749 found in third-party
applications follow the same general design.

## Publishing side

The players contain code to announce a channel, listen as an originator and
serve blocks, but no working path starts it, and none feeds media into it.
Publishing cannot be implemented from this material.

## Local playback

The players serve the reassembled stream over HTTP on the local machine.
Darwin uses `/live.ts`, Android uses `/mpegts_live`, and both offer
`/<channel>/index.m3u8`. The output is block media with the 13-byte prefix
removed. Outpace would use its own output path instead.

## What still needs work

1. Why role `40` peers close after about 31 seconds.
2. The minimum registration fields.
3. Whether players ever send unreliable data or fragments over ENet. Neither was
   seen live.
4. The original player has not been observed in a complete session of its own,
   only as the other end of a connection.

Keep captures and real addresses private.
