<?php
// SPDX-License-Identifier: Apache-2.0
$ch = curl_init("https://example.com");
curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, false);
$ctx = stream_context_create(["ssl" => ["verify_peer" => false]]);
$a = md5($data);
$b = hash("sha1", $data);
