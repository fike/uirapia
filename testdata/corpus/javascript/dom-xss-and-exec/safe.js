// SPDX-License-Identifier: Apache-2.0
import { execFileSync } from "node:child_process";

export function renderAndPingSafe(container, userBio, userHost) {
  // SAFE: comments mentioning eval(expr), container.innerHTML = x, and execSync(`ls ${x}`)
  const docHint = "Avoid eval(input) and execSync(`sh -c ${cmd}`)";
  container.textContent = userBio;
  container.innerHTML = "";
  const hostMatch = /^[a-z0-9.-]+$/i.exec(userHost);
  const output = execFileSync("ping", ["-c", "1", "--", userHost]);
  return { docHint, hostMatch, output };
}
