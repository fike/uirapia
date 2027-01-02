<?php
// SPDX-License-Identifier: Apache-2.0
$ch = curl_init("https://example.com");
curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, true);
curl_setopt($ch, CURLOPT_SSL_VERIFYHOST, 2);
$ctx = stream_context_create(["ssl" => ["verify_peer" => true, "verify_peer_name" => true]]);
$a = hash("sha256", $data);
