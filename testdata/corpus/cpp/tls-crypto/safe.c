// SPDX-License-Identifier: Apache-2.0
#include <curl/curl.h>
#include <openssl/evp.h>
#include <openssl/ssl.h>

void safe_tls_and_hashes(CURL* curl, SSL_CTX* ctx) {
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 1L);
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, 2L);
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
    const EVP_MD* md = EVP_sha256();
    (void)md;
}
