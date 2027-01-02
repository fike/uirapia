# SPDX-License-Identifier: Apache-2.0
require "net/http"
require "openssl"
require "digest"

def bad_tls_and_hashes(uri, data)
  http = Net::HTTP.new(uri.host, uri.port)
  http.verify_mode = OpenSSL::SSL::VERIFY_NONE
  Net::HTTP.start(uri.host, uri.port, verify_mode: OpenSSL::SSL::VERIFY_NONE)
  [Digest::MD5.hexdigest(data), OpenSSL::Digest.new("SHA1").hexdigest(data)]
end
