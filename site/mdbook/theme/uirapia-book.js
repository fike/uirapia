// SPDX-License-Identifier: Apache-2.0

"use strict";

(function attachUirapiaHomeLink() {
  const rightButtons = document.querySelector(".right-buttons");
  if (!rightButtons) return;

  const rootPrefix = typeof path_to_root === "string" ? path_to_root : "";
  const link = document.createElement("a");
  link.className = "uirapia-home-link";
  link.href = `${rootPrefix}../`;
  link.textContent = "← Uirapia Home";
  link.setAttribute("title", "Return to Uirapia landing page");
  rightButtons.prepend(link);
})();
