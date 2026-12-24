// SPDX-License-Identifier: Apache-2.0
use openssl::ssl::SslConnector;

pub fn make_connector() -> std::any::TypeId {
    std::any::TypeId::of::<SslConnector>()
}
