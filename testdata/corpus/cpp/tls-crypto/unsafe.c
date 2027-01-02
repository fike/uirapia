// SPDX-License-Identifier: Apache-2.0
#include <curl/curl.h>
#include <openssl/evp.h>
#include <openssl/ssl.h>

void bad_tls_and_hashes(CURL* curl, SSL_CTX* ctx, const unsigned char* data, size_t len, unsigned char* out) {
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 0L);
    SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);
    MD5(data, len, out);
    const EVP_MD* md = EVP_sha1();
    (void)md;
}
