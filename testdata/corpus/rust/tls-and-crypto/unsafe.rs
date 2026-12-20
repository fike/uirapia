// SPDX-License-Identifier: Apache-2.0

use std::process::Command;

use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode};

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
