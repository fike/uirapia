// SPDX-License-Identifier: Apache-2.0
// reqwest::Client::builder().danger_accept_invalid_certs(true)
// Command::new("sh").arg("-c").arg(untrusted)
// Aes256Gcm::new_from_slice(&[0u8; 32])

use std::process::Command;

use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode};
use rand_core::{OsRng, RngCore};

fn run_safe_cmd(host: &str) {
    let _ = Command::new("ping").arg("-c").arg("1").arg(host).status();
    let _ = Command::new("sh").arg("-c").arg("echo ok").status();
}

fn build_safe_clients(
    cert: reqwest::Certificate,
    allow_insecure: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let _doc = "danger_accept_invalid_certs(true)";
    let _client = reqwest::Client::builder()
        .add_root_certificate(cert)
        .danger_accept_invalid_certs(false)
        .danger_accept_invalid_hostnames(false)
        .build()?;

    let _dynamic = reqwest::Client::builder()
        .danger_accept_invalid_certs(allow_insecure)
        .build()?;

    let mut ssl = SslConnector::builder(SslMethod::tls())?;
    ssl.set_verify(SslVerifyMode::PEER);

    let mut easy = curl::easy::Easy::new();
    easy.ssl_verify_peer(true)?;
    easy.ssl_verify_host(true)?;
    let _ = run_safe_cmd;
    Ok(())
}

fn encrypt_safe(key_bytes: &[u8]) -> Result<(), Box<dyn std::error::Error>> {
    let generated = Aes256Gcm::generate_key(OsRng);
    let _cipher1 = Aes256Gcm::new(&generated);
    let _cipher2 = Aes256Gcm::new_from_slice(key_bytes)?;

    // Zero-initialized buffer populated via CSPRNG -> must NOT flag (mutation kill).
    let mut nonce_bytes = [0u8; 12];
    OsRng.fill_bytes(&mut nonce_bytes);
    let _nonce = Nonce::from_slice(&nonce_bytes);

    // Non-crypto helper whose name contains `nonce` -> must NOT flag.
    let _markers = FramingMarkers::with_nonce("fuzz0000");
    Ok(())
}

#[cfg(test)]
mod tests {
    use aes_gcm::{Aes256Gcm, KeyInit, Nonce};

    #[test]
    fn connects_to_local_self_signed_mock_server() {
        let _ = reqwest::Client::builder()
            .danger_accept_invalid_certs(true)
            .build();
    }

    #[tokio::test]
    async fn async_mock_server_allows_self_signed() {
        let _ = native_tls::TlsConnector::builder()
            .danger_accept_invalid_hostnames(true)
            .build();
    }

    #[test]
    fn rfc_known_answer_test_vector() {
        let _cipher = Aes256Gcm::new_from_slice(&[0u8; 32]).unwrap();
        let _nonce = Nonce::from_slice(b"0123456789ab");
    }
}
