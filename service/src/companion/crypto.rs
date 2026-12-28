// SPDX-License-Identifier: GPL-2.0-only AND MIT
//! The keys and the sealing of a connection. The primitives are ring's.

use ring::{aead, agreement, hkdf, rand::SystemRandom, signature::{ED25519, Ed25519KeyPair, UnparsedPublicKey}};

use crate::{Error, Result};

pub const TAG: usize = 16;
pub type Key = [u8; 32];

fn failed<E>(what: &'static str) -> impl Fn(E) -> Error {
    move |_| Error::bad(what)
}

/// Our half of an X25519 agreement, good for one
pub struct Ephemeral {
    secret: agreement::EphemeralPrivateKey,
    pub public: Vec<u8>,
}

impl Ephemeral {
    pub fn new() -> Result<Ephemeral> {
        let secret = agreement::EphemeralPrivateKey::generate(&agreement::X25519, &SystemRandom::new()).map_err(failed("no random numbers"))?;
        let public = secret.compute_public_key().map_err(failed("no key for the connection"))?.as_ref().to_vec();
        Ok(Ephemeral { secret, public })
    }

    pub fn agree(self, theirs: &[u8]) -> Result<Vec<u8>> {
        let theirs = agreement::UnparsedPublicKey::new(&agreement::X25519, theirs);
        agreement::agree_ephemeral(self.secret, &theirs, <[u8]>::to_vec).map_err(failed("the other device's key is not usable"))
    }
}

/// HKDF with SHA-512
pub fn derive(secret: &[u8], salt: &[u8], info: &[u8]) -> Key {
    let mut key = Key::default();
    let prk = hkdf::Salt::new(hkdf::HKDF_SHA512, salt).extract(secret);
    prk.expand(&[info], &aead::CHACHA20_POLY1305).and_then(|okm| okm.fill(&mut key)).expect("32 bytes are allowed");
    key
}

pub fn sign(seed: &[u8], message: &[u8]) -> Result<Vec<u8>> {
    let pair = Ed25519KeyPair::from_seed_unchecked(seed).map_err(failed("the key in the identity files is not usable"))?;
    Ok(pair.sign(message).as_ref().to_vec())
}

#[cfg(test)]
pub fn public_of(seed: &[u8]) -> Vec<u8> {
    use ring::signature::KeyPair;
    Ed25519KeyPair::from_seed_unchecked(seed).unwrap().public_key().as_ref().to_vec()
}

/// Whether the holder of this public key signed that
pub fn signed_by(public: &[u8], message: &[u8], signature: &[u8]) -> bool {
    UnparsedPublicKey::new(&ED25519, public).verify(message, signature).is_ok()
}

/// ChaCha20-Poly1305: `data` with its tag behind it
pub fn seal(key: &Key, nonce: [u8; 12], aad: &[u8], data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() + TAG);
    out.extend_from_slice(data);
    lock(key).seal_in_place_append_tag(aead::Nonce::assume_unique_for_key(nonce), aead::Aad::from(aad), &mut out).expect("messages are far below the limit");
    out
}

pub fn open(key: &Key, nonce: [u8; 12], aad: &[u8], mut sealed: Vec<u8>) -> Result<Vec<u8>> {
    let len = lock(key).open_in_place(aead::Nonce::assume_unique_for_key(nonce), aead::Aad::from(aad), &mut sealed)
        .map_err(failed("a message that was sealed with another key"))?.len();
    sealed.truncate(len);
    Ok(sealed)
}

fn lock(key: &Key) -> aead::LessSafeKey {
    aead::LessSafeKey::new(aead::UnboundKey::new(&aead::CHACHA20_POLY1305, key).expect("the key has its length"))
}
