//! `tvbus://` address decoding.

use crate::crypto;
use std::fmt;

/// Longer than any real address, and short enough to bound the quadratic Base58 decode.
const MAX_ADDRESS: usize = 512;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddressError {
    Scheme,
    TooLong,
    Base58,
    Envelope,
    /// The envelope decoded to something other than `sop://host:port/channel`.
    Target,
}

impl fmt::Display for AddressError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Scheme => "expected a tvbus:// or sop:// address",
            Self::TooLong => "the address is too long",
            Self::Base58 => "the address is not valid Base58",
            Self::Envelope => "the address envelope is malformed",
            Self::Target => "the address does not name a broker and channel",
        })
    }
}

impl std::error::Error for AddressError {}

/// A decoded channel address. `Debug` hides the broker and channel.
#[derive(Clone, PartialEq, Eq)]
pub struct Address {
    pub(crate) host: String,
    pub(crate) port: u16,
    pub(crate) channel: u32,
    /// Envelope bit 0: send the peer id in `X-Message-Seed-1`.
    pub(crate) alternate_seed: bool,
    /// Envelope bit 1: reach the broker over HTTPS, on its default port.
    pub(crate) https: bool,
}

impl fmt::Debug for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Address")
            .field("alternate_seed", &self.alternate_seed)
            .field("https", &self.https)
            .finish_non_exhaustive()
    }
}

impl std::str::FromStr for Address {
    type Err = AddressError;

    fn from_str(text: &str) -> Result<Self, AddressError> {
        let text = text.trim();
        if text.len() > MAX_ADDRESS {
            return Err(AddressError::TooLong);
        }
        if let Some(target) = strip_scheme(text, "sop://") {
            return parse_target(target, 0);
        }
        let body = strip_scheme(text, "tvbus://").ok_or(AddressError::Scheme)?;
        let (flags, target) = open_envelope(base58(body)?)?;
        let target = std::str::from_utf8(&target).map_err(|_| AddressError::Target)?;
        parse_target(
            target.strip_prefix("sop://").ok_or(AddressError::Target)?,
            flags,
        )
    }
}

fn strip_scheme<'a>(text: &'a str, scheme: &str) -> Option<&'a str> {
    let (head, tail) = text.split_at_checked(scheme.len())?;
    head.eq_ignore_ascii_case(scheme).then_some(tail)
}

fn parse_target(target: &str, flags: u8) -> Result<Address, AddressError> {
    let (authority, channel) = target.split_once('/').ok_or(AddressError::Target)?;
    let (host, port) = authority.split_once(':').ok_or(AddressError::Target)?;
    let host_ok = !host.is_empty()
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'));
    let decimal = |text: &str| !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit());
    if !host_ok || !decimal(port) || !decimal(channel) {
        return Err(AddressError::Target);
    }
    let port = port.parse().map_err(|_| AddressError::Target)?;
    let channel = channel.parse().map_err(|_| AddressError::Target)?;
    if port == 0 {
        return Err(AddressError::Target);
    }
    Ok(Address {
        host: host.to_owned(),
        port,
        channel,
        alternate_seed: flags & 1 != 0,
        https: flags & 2 != 0,
    })
}

/// Undo the envelope: an optional flags byte, four interleaved seed bytes, then DES-ECB.
fn open_envelope(mut raw: Vec<u8>) -> Result<(u8, Vec<u8>), AddressError> {
    let mut flags = 0;
    if !raw.len().wrapping_sub(4).is_multiple_of(8) {
        if raw.is_empty() {
            return Err(AddressError::Envelope);
        }
        flags = raw.remove(0);
    }
    if raw.len() < 12 {
        return Err(AddressError::Envelope);
    }
    let mut key = [0; 8];
    for (position, target) in [(2, 6), (3, 4), (6, 2), (8, 0)] {
        let seed = raw.remove(position);
        let digit = |nibble: u8| b"0123456789abcdef"[usize::from(nibble)];
        key[target] = digit(seed & 15);
        key[target + 1] = digit(seed >> 4);
    }
    let (blocks, []) = raw.as_chunks::<8>() else {
        return Err(AddressError::Envelope);
    };
    let cipher = crypto::des(key);
    let mut target = Vec::with_capacity(raw.len());
    for block in blocks {
        let plain = crypto::decrypt_block(&cipher, *block);
        target.extend(plain.iter().take_while(|byte| **byte != 0));
    }
    Ok((flags, target))
}

fn base58(text: &str) -> Result<Vec<u8>, AddressError> {
    const ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    let zeros = text.bytes().take_while(|byte| *byte == b'1').count();
    // Little-endian base 256.
    let mut out: Vec<u8> = Vec::new();
    for byte in text.bytes().skip(zeros) {
        let digit = ALPHABET.iter().position(|symbol| *symbol == byte);
        let mut carry = digit.ok_or(AddressError::Base58)? as u32;
        for value in &mut out {
            carry += u32::from(*value) * 58;
            *value = carry as u8;
            carry >>= 8;
        }
        if carry > 0 {
            out.push(carry as u8);
        }
    }
    out.resize(out.len() + zeros, 0);
    out.reverse();
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const FLAGS_0: &str = "tvbus://12R813tVL89596Gs7ZZzu69PJGfA1ayFy9S9nbRBXKtr5iJpZGo";
    const FLAGS_2: &str = "tvbus://6JcMWnZ2yVXQjSGviozojLw8VtbJzf1YRaNGtnyWdud4xSmTZd";

    #[test]
    fn decodes_the_note_vectors() {
        for (text, https) in [(FLAGS_0, false), (FLAGS_2, true)] {
            let address: Address = text.parse().unwrap();
            assert_eq!(address.host, "broker.example");
            assert_eq!((address.port, address.channel), (443, 11));
            assert_eq!((address.https, address.alternate_seed), (https, false));
        }
    }

    #[test]
    fn accepts_a_decoded_address_and_any_scheme_case() {
        let decoded: Address = " SOP://broker.example:443/11\n".parse().unwrap();
        assert_eq!(decoded, FLAGS_0.parse().unwrap());
        assert!(FLAGS_0.replace("tvbus", "TVBus").parse::<Address>().is_ok());
    }

    #[test]
    fn debug_hides_the_broker_and_channel() {
        let text = format!("{:?}", FLAGS_0.parse::<Address>().unwrap());
        assert!(!text.contains("example") && !text.contains("443") && !text.contains("11"));
    }

    #[test]
    fn rejects_malformed_addresses() {
        let error = |text: &str| text.parse::<Address>().unwrap_err();
        assert_eq!(error("http://broker.example:80/1"), AddressError::Scheme);
        assert_eq!(error(""), AddressError::Scheme);
        assert_eq!(error("tvbus://0OIl"), AddressError::Base58);
        assert_eq!(error("tvbus://"), AddressError::Envelope);
        assert_eq!(error("tvbus://1111"), AddressError::Envelope);
        assert_eq!(error(&FLAGS_0[..40]), AddressError::Envelope);
        assert_eq!(
            error(&format!("tvbus://{}", "z".repeat(600))),
            AddressError::TooLong
        );
        for target in [
            "host/1",
            "host:80",
            "host:0/1",
            "host:80/",
            "host:80/+1",
            "host:80/x",
            "host:99999/1",
            "host:80/99999999999",
            "user@host:80/1",
            ":80/1",
        ] {
            assert_eq!(error(&format!("sop://{target}")), AddressError::Target);
        }
    }
}
