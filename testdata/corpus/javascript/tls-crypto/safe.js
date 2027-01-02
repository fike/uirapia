// SPDX-License-Identifier: Apache-2.0
const https = require("node:https");
const crypto = require("node:crypto");

function safeTlsAndHashes(url, data) {
  process.env.NODE_TLS_REJECT_UNAUTHORIZED = "1";
  https.get(url, { rejectUnauthorized: true });
  const a = crypto.createHash("sha256").update(data).digest("hex");
  const b = crypto.subtle.digest("SHA-256", data);
  return { a, b };
}
