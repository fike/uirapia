// SPDX-License-Identifier: Apache-2.0
const https = require("node:https");
const crypto = require("node:crypto");

function badTlsAndHashes(url, data) {
  process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";
  https.get(url, { rejectUnauthorized: false });
  const a = crypto.createHash("md5").update(data).digest("hex");
  const b = crypto.subtle.digest("SHA-1", data);
  return { a, b };
}
