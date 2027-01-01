//! DES-ECB helpers. TVBus uses DES to obscure data whose key travels alongside it.

use des::cipher::{Array, BlockCipherDecrypt, BlockCipherEncrypt, KeyInit};
use des::Des;
use md5::{Digest, Md5};

pub(crate) fn des(key: [u8; 8]) -> Des {
    Des::new(&Array::from(key))
}

pub(crate) fn decrypt_block(cipher: &Des, block: [u8; 8]) -> [u8; 8] {
    let mut block = Array::from(block);
    cipher.decrypt_block(&mut block);
    block.into()
}

/// The broker body cipher, keyed from the peer id.
pub(crate) struct BodyCipher(Des);

impl BodyCipher {
    pub(crate) fn new(peer_id: [u8; 8]) -> Self {
        Self(des(session_key(peer_id)))
    }

    pub(crate) fn encrypt(&self, data: &mut [u8]) {
        let (blocks, tail) = data.as_chunks_mut::<8>();
        for block in blocks {
            let mut array = Array::from(*block);
            self.0.encrypt_block(&mut array);
            *block = array.into();
        }
        tail.iter_mut().for_each(|byte| *byte ^= 0xb7);
    }

    pub(crate) fn decrypt(&self, data: &mut [u8]) {
        let (blocks, tail) = data.as_chunks_mut::<8>();
        for block in blocks {
            *block = decrypt_block(&self.0, *block);
        }
        tail.iter_mut().for_each(|byte| *byte ^= 0xb7);
    }
}

fn session_key(peer_id: [u8; 8]) -> [u8; 8] {
    let mut hash = Md5::new();
    hash.update(peer_id);
    hash.update([0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80]);
    let digest = hash.finalize();
    let mut key = [0; 8];
    key.copy_from_slice(&digest[..8]);
    key
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_key_matches_the_note() {
        let key = session_key([1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(hex::encode(key), "f72cbeae6ad4c94a");
    }

    #[test]
    fn body_cipher_round_trips_and_masks_the_tail() {
        let cipher = BodyCipher::new([1, 2, 3, 4, 5, 6, 7, 8]);
        let plain: Vec<u8> = (0..27).collect();
        let mut data = plain.clone();
        cipher.encrypt(&mut data);
        assert_eq!(data[24..], [24 ^ 0xb7, 25 ^ 0xb7, 26 ^ 0xb7]);
        assert_ne!(data[..8], plain[..8]);
        cipher.decrypt(&mut data);
        assert_eq!(data, plain);
    }
}
