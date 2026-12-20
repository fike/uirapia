// SPDX-License-Identifier: Apache-2.0

use std::process::Command;

use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use hmac::{Hmac, Mac};
use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode};
use ring::aead::{AES_256_GCM, Nonce as RingNonce, UnboundKey};

const STATIC_KEY: [u8; 32] = [0x42; 32];

fn run_shell(cmd: &str) {
    let _ = Command::new("bash").arg("-c").arg(cmd).status();
}

fn build_insecure_clients() -> Result<(), Box<dyn std::error::Error>> {
    let _client = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .build()?;

    let _host_bypass = native_tls::TlsConnector::builder()
        .danger_accept_invalid_hostnames(true)
        .build()?;

    let mut ssl = SslConnector::builder(SslMethod::tls())?;
    ssl.set_verify(SslVerifyMode::NONE);

    let mut easy = curl::easy::Easy::new();
    easy.ssl_verify_peer(false)?;
    easy.ssl_verify_host(false)?;
    let _ = run_shell;
    Ok(())
}

fn encrypt_insecure() -> Result<(), Box<dyn std::error::Error>> {
    let key = [0u8; 32];
    let _cipher1 = Aes256Gcm::new_from_slice(&key)?;
    let _cipher2 = Aes256Gcm::new_from_slice(&STATIC_KEY)?;
    let _nonce1 = Nonce::from_slice(b"unique nonce");
    let _ring_key = UnboundKey::new(&AES_256_GCM, &[0u8; 32]).ok();
    let _ring_nonce = RingNonce::assume_unique_for_key([0u8; 12]);
    let _mac = Hmac::<sha2::Sha256>::new_from_slice(b"static-hmac-key")?;
    let _cbc = cbc::Encryptor::<aes::Aes128>::new_from_slices(
        b"0123456789abcdef",
        b"fedcba9876543210",
    )?;
    Ok(())
}
