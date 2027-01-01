// SPDX-License-Identifier: Apache-2.0
import { execSync, execSync as runSync, spawn as runSpawn } from "node:child_process";

export function renderAndPingUnsafe(container, userBio, userHost, expr) {
  // UNSAFE (CWE-95): dynamic code evaluation
  const computed = eval(expr);
  // UNSAFE (CWE-79): untrusted HTML sink via innerHTML
  container.innerHTML = `<div class="bio">${userBio}</div>`;
  // UNSAFE (CWE-78): shell command interpolation via template substitution
  const output = execSync(`ping -c 1 ${userHost}`);
  return { computed, output };
}

export function runAliasedUnsafe(userHost) {
  const { exec: runExec } = require("child_process");
  // UNSAFE (CWE-78): destructured require alias + ESM named aliases
  const a = runExec("ls " + userHost);
  const b = runSync(`id ${userHost}`);
  const c = runSpawn("ls", [userHost], { shell: true });
  return [a, b, c];
}
