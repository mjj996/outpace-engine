//! Requests to the channel's broker, and the reply to a registration.

use crate::address::Address;
use crate::crypto::BodyCipher;
use crate::wire::{usable, Identity, PeerRecord, Totals};
use serde_json::{json, Value};
use std::io::Read;
use std::net::{Ipv4Addr, SocketAddrV4};

/// Largest reply body a [`Transport`](crate::Transport) may return.
pub const MAX_REPLY: usize = 1024 * 1024;
const MAX_JSON: u64 = 4 * 1024 * 1024;
const MAX_PEERS: usize = 256;

/// `Debug` hides the URL, headers and body, which identify the channel.
#[derive(Clone)]
pub struct HttpRequest {
    pub url: String,
    pub headers: Vec<(&'static str, String)>,
    pub body: Vec<u8>,
    /// The request names an identity that peers know by our own address, so it must fail
    /// rather than go through a proxy.
    pub direct_only: bool,
}

impl std::fmt::Debug for HttpRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpRequest").finish_non_exhaustive()
    }
}

#[derive(Debug, Clone)]
pub struct HttpReply {
    pub status: u16,
    pub body: Vec<u8>,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Reply {
    Registered {
        peers: Vec<PeerRecord>,
        block_ms: Option<u32>,
    },
    /// Restart from another channel address.
    Redirect(String),
    Refused(i32),
    Malformed,
}

/// What a request tells the broker.
pub(crate) enum Verb {
    Register,
    /// Sent once a minute. It also reports a changed address.
    Status {
        peers: usize,
        uptime_secs: u64,
        totals: Totals,
    },
    Leave,
}

/// `direct_only` as in [`HttpRequest`].
pub(crate) fn request(
    address: &Address,
    me: &Identity,
    direct_only: bool,
    verb: &Verb,
) -> HttpRequest {
    let name = match verb {
        Verb::Register => "new_peer",
        Verb::Status { .. } => "peer_status",
        Verb::Leave => "del_peer",
    };
    let url = if address.https {
        format!("https://{}/v1/{name}", address.host)
    } else {
        format!("http://{}:{}/v1/{name}", address.host, address.port)
    };
    let seed = hex(&me.peer_id);
    let mut fields = json!({
        "protocol_version": "1",
        "channel_id": address.channel.to_string(),
        "user_id": hex(&me.user_id),
        "peer_id": &seed,
        "peer_version": crate::wire::VERSION.to_string(),
    });
    let mut add = |name: &str, value: String| fields[name] = Value::String(value);
    if !matches!(verb, Verb::Leave) {
        // The fields a live broker accepted. The minimum set is unknown.
        for (name, value) in [("role", "peer"), ("app_name", "tvbus"), ("partner_no", "0")] {
            add(name, value.to_owned());
        }
        add("device_brand", "generic".to_owned());
        add("device_model", "probe".to_owned());
        add("external_ip", me.external.ip().to_string());
        add("external_port", me.external.port().to_string());
        add("link_type", me.link_type.to_string());
    }
    match verb {
        Verb::Register => {
            add("internal_ip", me.ip.to_string());
            add("internal_port", me.port.to_string());
            add("mk_cache", String::new());
            add("cdn_first", "0".to_owned());
        }
        Verb::Status {
            peers,
            uptime_secs,
            totals,
        } => {
            add("peers", peers.to_string());
            add("download_rate", totals.download_rate.to_string());
            add("upload_rate", totals.upload_rate.to_string());
            add("download_total", totals.downloaded.to_string());
            add("upload_total", totals.uploaded.to_string());
            add("download_bandwidth", totals.peak_download_rate.to_string());
            add("upload_bandwidth", totals.peak_upload_rate.to_string());
            add("buffer", totals.buffered_blocks.to_string());
            add("lifetime", uptime_secs.to_string());
        }
        Verb::Leave => {}
    }
    let mut body = fields.to_string().into_bytes();
    body.resize(body.len().next_multiple_of(8), 0);
    BodyCipher::new(me.peer_id).encrypt(&mut body);
    let seed_header = if address.alternate_seed {
        "X-Message-Seed-1"
    } else {
        "X-Message-Seed"
    };
    HttpRequest {
        url,
        headers: vec![
            ("Content-Type", "application/vnd.brk".to_owned()),
            ("Accept", "*/*".to_owned()),
            ("Accept-Encoding", "deflate".to_owned()),
            (seed_header, seed),
        ],
        body,
        direct_only,
    }
}

pub(crate) fn parse_reply(mut body: Vec<u8>, me: &Identity) -> Reply {
    if body.len() > MAX_REPLY {
        return Reply::Malformed;
    }
    BodyCipher::new(me.peer_id).decrypt(&mut body);
    // Brokers may answer uncompressed, and a JSON object can never start a zlib stream.
    if body.first() != Some(&b'{') {
        let mut inflated = Vec::new();
        let decoder = flate2::read::ZlibDecoder::new(&body[..]);
        if decoder.take(MAX_JSON).read_to_end(&mut inflated).is_err() {
            return Reply::Malformed;
        }
        body = inflated;
    }
    let json = body.trim_ascii_end();
    let end = json
        .iter()
        .rposition(|b| *b != 0)
        .map_or(0, |last| last + 1);
    let Ok(json) = serde_json::from_slice::<Value>(&json[..end]) else {
        return Reply::Malformed;
    };
    match number::<i32>(&json["result_code"]) {
        Some(0) => {}
        Some(-111) => {
            return match json["redirect_url"].as_str() {
                Some(url) => Reply::Redirect(url.to_owned()),
                None => Reply::Refused(-111),
            }
        }
        Some(code) => return Reply::Refused(code),
        None => return Reply::Malformed,
    }
    let peers = json["peers"].as_array().map_or(&[][..], Vec::as_slice);
    Reply::Registered {
        peers: peers.iter().filter_map(peer).take(MAX_PEERS).collect(),
        block_ms: number(&json["stream_info"]["block_time"]).filter(|ms| *ms > 0),
    }
}

/// One usable entry; anything malformed is skipped without failing the reply.
fn peer(value: &Value) -> Option<PeerRecord> {
    let id = value["peer_id"].as_str()?;
    if id.len() != 16 {
        return None;
    }
    let address = |ip: &str, port: &str| -> Option<SocketAddrV4> {
        let ip = value[ip].as_str()?.parse().ok()?;
        Some(SocketAddrV4::new(ip, number(&value[port])?))
    };
    let internal = value["internal_ip"].as_str().and_then(|ip| ip.parse().ok());
    Some(PeerRecord {
        id: u64::from_str_radix(id, 16).ok()?.to_be_bytes(),
        external: address("external_ip", "external_port")?,
        internal_ip: internal.unwrap_or(Ipv4Addr::UNSPECIFIED),
        internal_port: number(&value["internal_port"])?,
        link_type: number(&value["link_type"])?,
        relay: address("sn_ip", "sn_port").filter(|relay| usable(*relay)),
    })
}

/// Values are normally JSON strings; accept bare integers too.
fn number<T: std::str::FromStr>(value: &Value) -> Option<T> {
    match value {
        Value::String(text) => text.trim().parse().ok(),
        Value::Number(number) => number.to_string().parse().ok(),
        _ => None,
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Encode a broker reply the way a real broker does.
#[cfg(any(test, feature = "test-support"))]
pub(crate) fn encode_reply(json: &Value, peer_id: [u8; 8]) -> Vec<u8> {
    use std::io::Write;
    let mut encoder = flate2::write::ZlibEncoder::new(Vec::new(), Default::default());
    encoder.write_all(json.to_string().as_bytes()).unwrap();
    let mut body = encoder.finish().unwrap();
    BodyCipher::new(peer_id).encrypt(&mut body);
    body
}

#[cfg(test)]
mod tests {
    use super::*;

    fn me() -> Identity {
        Identity {
            peer_id: [1, 2, 3, 4, 5, 6, 7, 8],
            user_id: [0xaa, 0xbb, 0, 0, 0, 0, 0, 0],
            ip: [10, 0, 0, 2].into(),
            port: 5000,
            external: "192.0.2.10:4000".parse().unwrap(),
            link_type: 82,
        }
    }

    fn parse(json: Value) -> Reply {
        parse_reply(encode_reply(&json, me().peer_id), &me())
    }

    #[test]
    fn request_is_padded_encrypted_and_seeded() {
        let mut address: Address = "sop://broker.example:8080/11".parse().unwrap();
        let sent = request(&address, &me(), true, &Verb::Register);
        assert_eq!(sent.url, "http://broker.example:8080/v1/new_peer");
        assert!(sent
            .headers
            .contains(&("X-Message-Seed", "0102030405060708".to_owned())));
        assert_eq!(sent.body.len() % 8, 0);
        let mut body = sent.body;
        BodyCipher::new(me().peer_id).decrypt(&mut body);
        let end = body.iter().rposition(|b| *b != 0).unwrap() + 1;
        let json: Value = serde_json::from_slice(&body[..end]).unwrap();
        assert_eq!(json["channel_id"], "11");
        assert_eq!(json["link_type"], "82");
        assert_eq!(
            (&json["external_port"], &json["internal_port"]),
            (&json!("4000"), &json!("5000"))
        );
        assert!(json.as_object().unwrap().values().all(Value::is_string));

        address.https = true;
        address.alternate_seed = true;
        let sent = request(&address, &me(), true, &Verb::Register);
        assert_eq!(sent.url, "https://broker.example/v1/new_peer");
        assert!(sent.headers.iter().any(|(k, _)| *k == "X-Message-Seed-1"));

        let sent = request(&address, &me(), true, &Verb::Leave);
        assert_eq!(sent.url, "https://broker.example/v1/del_peer");
    }

    #[test]
    fn reads_peers_and_skips_malformed_entries() {
        let good = json!({"peer_id": "1112131415161718", "external_ip": "192.0.2.30",
            "external_port": "4100", "internal_ip": "198.51.100.40", "internal_port": "5100",
            "link_type": 18, "sn_ip": "192.0.2.40", "sn_port": "6000"});
        let mut bad = good.clone();
        bad["external_port"] = json!("70000");
        let reply = parse(
            json!({"result_code": "0", "stream_info": {"block_time": "500"},
            "peers": [bad, good, 7, {"peer_id": "+112131415161718"}]}),
        );
        let Reply::Registered { peers, block_ms } = reply else {
            panic!("{reply:?}")
        };
        assert_eq!(block_ms, Some(500));
        assert_eq!(peers.len(), 1);
        assert_eq!(peers[0].external, "192.0.2.30:4100".parse().unwrap());
        assert_eq!((peers[0].internal_port, peers[0].link_type), (5100, 18));
        assert_eq!(peers[0].relay, Some("192.0.2.40:6000".parse().unwrap()));
    }

    #[test]
    fn classifies_failures() {
        assert_eq!(parse(json!({"result_code": "-104"})), Reply::Refused(-104));
        assert_eq!(parse(json!({"result_code": "-111"})), Reply::Refused(-111));
        assert_eq!(
            parse(json!({"result_code": "-111", "redirect_url": "sop://b.example:80/2"})),
            Reply::Redirect("sop://b.example:80/2".into())
        );
        assert_eq!(parse(json!({})), Reply::Malformed);
        assert_eq!(parse_reply(Vec::new(), &me()), Reply::Malformed);
        assert_eq!(parse_reply(vec![0; 40], &me()), Reply::Malformed);
    }

    #[test]
    fn accepts_an_uncompressed_padded_reply() {
        let mut body = json!({"result_code": "-104"}).to_string().into_bytes();
        body.resize(body.len().next_multiple_of(8), 0);
        BodyCipher::new(me().peer_id).encrypt(&mut body);
        assert_eq!(parse_reply(body, &me()), Reply::Refused(-104));
    }
}
