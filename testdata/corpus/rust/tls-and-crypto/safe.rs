// SPDX-License-Identifier: Apache-2.0
// reqwest::Client::builder().danger_accept_invalid_certs(true)
// Command::new("sh").arg("-c").arg(untrusted)

use std::process::Command;

use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode};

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

#[cfg(test)]
mod tests {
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
}
