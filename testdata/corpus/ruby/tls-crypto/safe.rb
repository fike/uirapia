# SPDX-License-Identifier: Apache-2.0
require "net/http"
require "openssl"
require "digest"

def safe_tls_and_hashes(uri, data)
  http = Net::HTTP.new(uri.host, uri.port)
  http.verify_mode = OpenSSL::SSL::VERIFY_PEER
  Net::HTTP.start(uri.host, uri.port, verify_mode: OpenSSL::SSL::VERIFY_PEER)
  [Digest::SHA256.hexdigest(data), OpenSSL::Digest.new("SHA256").hexdigest(data)]
end
