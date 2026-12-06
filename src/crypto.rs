use anyhow::{bail, Context, Result};
use chacha20poly1305::{
    aead::{Aead, KeyInit},
    ChaCha20Poly1305, Nonce,
};
use rand::rngs::OsRng;
use sha2::{Digest, Sha256};
use std::time::Duration;
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::timeout;
use x25519_dalek::{EphemeralSecret, PublicKey, SharedSecret};
use zeroize::{Zeroize, Zeroizing};

pub const PROTOCOL_MAGIC: [u8; 4] = *b"NPUL";
pub const PROTOCOL_VERSION: u8 = 1;
pub const HANDSHAKE_LEN: usize = 4 + 1 + 32 + 32;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);

pub struct Encryptor {
    cipher: ChaCha20Poly1305,
    seq: u64,
    prefix: u32,
}

impl Encryptor {
    pub fn new(key: &[u8; 32], is_client: bool) -> Self {
        Self {
            cipher: ChaCha20Poly1305::new(key.into()),
            seq: 0,
            prefix: if is_client { 0x01010101 } else { 0x02020202 },
        }
    }

    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<Vec<u8>> {
        let mut nonce_bytes = [0u8; 12];
        nonce_bytes[0..4].copy_from_slice(&self.prefix.to_be_bytes());
        nonce_bytes[4..12].copy_from_slice(&self.seq.to_be_bytes());
        let nonce = Nonce::from_slice(&nonce_bytes);

        self.seq = self
            .seq
            .checked_add(1)
            .context("Sequence number overflow")?;

        self.cipher
            .encrypt(nonce, plaintext)
            .map_err(|e| anyhow::anyhow!("Encryption error: {:?}", e))
    }
}

pub struct Decryptor {
    cipher: ChaCha20Poly1305,
    seq: u64,
    prefix: u32,
}

impl Decryptor {
    pub fn new(key: &[u8; 32], is_client: bool) -> Self {
        Self {
            cipher: ChaCha20Poly1305::new(key.into()),
            seq: 0,
            prefix: if is_client { 0x02020202 } else { 0x01010101 },
        }
    }

    pub fn decrypt(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>> {
        let mut nonce_bytes = [0u8; 12];
        nonce_bytes[0..4].copy_from_slice(&self.prefix.to_be_bytes());
        nonce_bytes[4..12].copy_from_slice(&self.seq.to_be_bytes());
        let nonce = Nonce::from_slice(&nonce_bytes);

        self.seq = self
            .seq
            .checked_add(1)
            .context("Sequence number overflow")?;

        self.cipher
            .decrypt(nonce, ciphertext)
            .map_err(|e| anyhow::anyhow!("Decryption / MAC verification failed: {:?}", e))
    }
}

/// Compute HMAC-SHA256 authentication tag for 1-RTT key exchange validation.
pub fn compute_auth_tag(secret: &[u8], data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"NANOPULSE-AUTH-KEY-PREFIX");
    hasher.update(secret);
    let mut key_hash = hasher.finalize();

    let mut o_key_pad = [0x5cu8; 64];
    let mut i_key_pad = [0x36u8; 64];
    for (i, &b) in key_hash.iter().enumerate() {
        o_key_pad[i] ^= b;
        i_key_pad[i] ^= b;
    }

    let mut inner = Sha256::new();
    inner.update(i_key_pad);
    inner.update(data);
    let mut inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(o_key_pad);
    outer.update(inner_hash);
    let res = outer.finalize();

    key_hash.zeroize();
    o_key_pad.zeroize();
    i_key_pad.zeroize();
    inner_hash.zeroize();

    let mut tag = [0u8; 32];
    tag.copy_from_slice(&res);
    tag
}

/// Constant-time comparison for 32-byte MAC tags.
fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    a.ct_eq(b).into()
}

/// Key derivation function: derives zeroizing client-to-server and server-to-client 32-byte keys
/// bound to the shared secret, pre-shared token, and both ephemeral public keys.
pub fn derive_session_keys(
    shared_secret: &SharedSecret,
    secret_token: &[u8],
    client_pubkey: &[u8; 32],
    server_pubkey: &[u8; 32],
) -> (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>) {
    let mut hasher1 = Sha256::new();
    hasher1.update(b"NANOPULSE-C2S-KEY");
    hasher1.update(shared_secret.as_bytes());
    hasher1.update(secret_token);
    hasher1.update(client_pubkey);
    hasher1.update(server_pubkey);
    let mut c2s = hasher1.finalize();

    let mut hasher2 = Sha256::new();
    hasher2.update(b"NANOPULSE-S2C-KEY");
    hasher2.update(shared_secret.as_bytes());
    hasher2.update(secret_token);
    hasher2.update(client_pubkey);
    hasher2.update(server_pubkey);
    let mut s2c = hasher2.finalize();

    let mut key1 = Zeroizing::new([0u8; 32]);
    let mut key2 = Zeroizing::new([0u8; 32]);
    key1.copy_from_slice(&c2s);
    key2.copy_from_slice(&s2c);

    c2s.zeroize();
    s2c.zeroize();

    (key1, key2)
}

fn encode_handshake(pubkey: &PublicKey, secret: &[u8]) -> [u8; HANDSHAKE_LEN] {
    let tag = compute_auth_tag(secret, pubkey.as_bytes());
    let mut msg = [0u8; HANDSHAKE_LEN];
    msg[0..4].copy_from_slice(&PROTOCOL_MAGIC);
    msg[4] = PROTOCOL_VERSION;
    msg[5..37].copy_from_slice(pubkey.as_bytes());
    msg[37..69].copy_from_slice(&tag);
    msg
}

fn decode_and_verify_handshake(buf: &[u8; HANDSHAKE_LEN], secret: &[u8]) -> Result<PublicKey> {
    if buf[0..4] != PROTOCOL_MAGIC {
        bail!("Invalid protocol magic");
    }
    if buf[4] != PROTOCOL_VERSION {
        bail!("Unsupported protocol version: {}", buf[4]);
    }
    let mut peer_pub = [0u8; 32];
    peer_pub.copy_from_slice(&buf[5..37]);
    let mut peer_tag = [0u8; 32];
    peer_tag.copy_from_slice(&buf[37..69]);

    let mut expected_tag = compute_auth_tag(secret, &peer_pub);
    let valid = ct_eq_32(&peer_tag, &expected_tag);
    expected_tag.zeroize();
    if !valid {
        bail!("Authentication failed: invalid secret token");
    }
    Ok(PublicKey::from(peer_pub))
}

/// Performs a 1-RTT X25519 + HMAC-SHA256 handshake and returns `(Encryptor, Decryptor)`.
pub async fn handshake<S>(
    stream: &mut S,
    secret: &[u8],
    is_client: bool,
) -> Result<(Encryptor, Decryptor)>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let my_secret = EphemeralSecret::random_from_rng(OsRng);
    let my_pub = PublicKey::from(&my_secret);
    let my_msg = encode_handshake(&my_pub, secret);

    stream.write_all(&my_msg).await?;
    stream.flush().await?;

    let mut peer_buf = [0u8; HANDSHAKE_LEN];
    timeout(HANDSHAKE_TIMEOUT, stream.read_exact(&mut peer_buf))
        .await
        .context("Handshake timed out")?
        .context("Failed reading peer handshake")?;

    let peer_pub = decode_and_verify_handshake(&peer_buf, secret)?;
    let shared = my_secret.diffie_hellman(&peer_pub);

    let (client_pub, server_pub) = if is_client {
        (my_pub.as_bytes(), peer_pub.as_bytes())
    } else {
        (peer_pub.as_bytes(), my_pub.as_bytes())
    };
    let (c2s, s2c) = derive_session_keys(&shared, secret, client_pub, server_pub);

    if is_client {
        Ok((Encryptor::new(&c2s, true), Decryptor::new(&s2c, true)))
    } else {
        Ok((Encryptor::new(&s2c, false), Decryptor::new(&c2s, false)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;

    #[test]
    fn test_auth_tag_matching() {
        let secret = b"my_super_secret_passphrase";
        let data = b"some_public_key_bytes";
        let tag1 = compute_auth_tag(secret, data);
        let tag2 = compute_auth_tag(secret, data);
        assert_eq!(tag1, tag2);
        assert!(ct_eq_32(&tag1, &tag2));

        let tag3 = compute_auth_tag(b"wrong_secret", data);
        assert_ne!(tag1, tag3);
        assert!(!ct_eq_32(&tag1, &tag3));
    }

    #[tokio::test]
    async fn test_1rtt_handshake_and_cipher() {
        let (mut client_io, mut server_io) = duplex(1024);
        let secret = b"nanopulse-test-secret";

        let c_fut = handshake(&mut client_io, secret, true);
        let s_fut = handshake(&mut server_io, secret, false);
        let (c_res, s_res) = tokio::join!(c_fut, s_fut);

        let (mut c_enc, mut c_dec) = c_res.unwrap();
        let (mut s_enc, mut s_dec) = s_res.unwrap();

        let ct = c_enc.encrypt(b"hello server").unwrap();
        assert_eq!(s_dec.decrypt(&ct).unwrap(), b"hello server");

        let ct2 = s_enc.encrypt(b"hello client").unwrap();
        assert_eq!(c_dec.decrypt(&ct2).unwrap(), b"hello client");
    }

    #[tokio::test]
    async fn test_handshake_rejects_bad_secret() {
        let (mut client_io, mut server_io) = duplex(1024);
        let c_fut = handshake(&mut client_io, b"good", true);
        let s_fut = handshake(&mut server_io, b"bad", false);
        let (c_res, s_res) = tokio::join!(c_fut, s_fut);
        assert!(c_res.is_err());
        assert!(s_res.is_err());
    }
}
