// SPDX-License-Identifier: Apache-2.0

"use strict";

(function syncLandingTheme() {
  const html = document.documentElement;
  const themeClasses = ["light", "rust", "coal", "navy", "ayu"];
  const darkThemes = new Set(["coal", "navy", "ayu"]);
  const redundantIds = [
    "mdbook-theme-rust",
    "mdbook-theme-navy",
    "mdbook-theme-ayu",
    "rust",
    "navy",
    "ayu",
  ];
  let syncingFromStorage = false;

  const themeList =
    document.getElementById("mdbook-theme-list") || document.getElementById("theme-list");

  // Remove redundant theme options from DOM so arrow/Home/End keyboard navigation works cleanly.
  if (themeList) {
    for (const id of redundantIds) {
      const btn = document.getElementById(id);
      if (btn) {
        const item = btn.closest("li");
        if (item && themeList.contains(item)) {
          item.remove();
        } else {
          btn.remove();
        }
      }
    }
  }

  function findHighlightSheet(names) {
    for (const name of names) {
      const el = document.getElementById(name);
      if (el instanceof HTMLLinkElement) return el;
    }
    return null;
  }

  function resolveCurrentTheme() {
    for (const cls of themeClasses) {
      if (html.classList.contains(cls)) {
        return darkThemes.has(cls) ? "coal" : "light";
      }
    }
    return window.matchMedia("(prefers-color-scheme: dark)").matches ? "coal" : "light";
  }

  function syncHighlightAndClasses(theme) {
    const normalized = darkThemes.has(theme) ? "coal" : "light";
    for (const cls of themeClasses) {
      if (cls !== normalized) {
        html.classList.remove(cls);
      }
    }
    if (!html.classList.contains(normalized)) {
      html.classList.add(normalized);
    }

    const lightSheet = findHighlightSheet(["mdbook-highlight-css", "highlight-css"]);
    const darkSheet = findHighlightSheet(["mdbook-tomorrow-night-css", "tomorrow-night-css"]);
    const ayuSheet = findHighlightSheet(["mdbook-ayu-highlight-css", "ayu-highlight-css"]);
    if (ayuSheet) ayuSheet.disabled = true;
    if (darkSheet) darkSheet.disabled = normalized !== "coal";
    if (lightSheet) lightSheet.disabled = normalized === "coal";
  }

  function findThemeButton(target) {
    return (
      document.getElementById(`mdbook-theme-${target}`) || document.getElementById(target)
    );
  }

  function activateBookTheme(target) {
    const resolved =
      target === "default_theme"
        ? window.matchMedia("(prefers-color-scheme: dark)").matches
          ? "coal"
          : "light"
        : darkThemes.has(target)
          ? "coal"
          : "light";
    const btn = themeList ? findThemeButton(target) : null;
    if (btn) {
      syncingFromStorage = true;
      try {
        btn.click();
      } finally {
        syncingFromStorage = false;
      }
    }
    syncHighlightAndClasses(resolved);
  }

  try {
    const landingScheme = localStorage.getItem("color-scheme");
    if (landingScheme === "light" || landingScheme === "dark") {
      const target = landingScheme === "dark" ? "coal" : "light";
      if (!html.classList.contains(target) || html.classList.contains(target === "coal" ? "light" : "coal")) {
        activateBookTheme(target);
      } else {
        syncHighlightAndClasses(target);
      }
    } else {
      syncHighlightAndClasses(resolveCurrentTheme());
    }
  } catch {
    syncHighlightAndClasses(resolveCurrentTheme());
  }

  if (themeList) {
    themeList.addEventListener("click", (event) => {
      if (syncingFromStorage) return;
      const btn = event.target instanceof Element ? event.target.closest("button.theme") : null;
      if (!btn || !btn.id) return;
      const rawTheme = btn.id.replace(/^mdbook-theme-/, "");
      if (rawTheme === "default_theme") {
        try {
          localStorage.removeItem("color-scheme");
        } catch {
          // Ignore restricted storage contexts.
        }
        const sysTheme = window.matchMedia("(prefers-color-scheme: dark)").matches
          ? "coal"
          : "light";
        queueMicrotask(() => syncHighlightAndClasses(sysTheme));
        return;
      }
      const normalized = darkThemes.has(rawTheme) ? "coal" : "light";
      try {
        localStorage.setItem("color-scheme", normalized === "coal" ? "dark" : "light");
      } catch {
        // Ignore restricted storage contexts.
      }
      queueMicrotask(() => syncHighlightAndClasses(normalized));
    });
  }

  window.addEventListener("storage", (event) => {
    if (event.key === "color-scheme") {
      const val = event.newValue;
      if (val === "light" || val === "dark") {
        activateBookTheme(val === "dark" ? "coal" : "light");
      } else {
        activateBookTheme("default_theme");
      }
    } else if (event.key === "mdbook-theme") {
      const val = event.newValue;
      if (val && themeClasses.includes(val)) {
        activateBookTheme(darkThemes.has(val) ? "coal" : "light");
      } else if (!val) {
        activateBookTheme("default_theme");
      }
    }
  });
})();

(function attachUirapiaHomeLink() {
  if (document.querySelector(".uirapia-home-link")) return;
  const rightButtons = document.querySelector(".right-buttons");
  if (!rightButtons) return;

  const rootPrefix = typeof path_to_root === "string" ? path_to_root : "";
  const link = document.createElement("a");
  link.className = "uirapia-home-link";
  link.href = `${rootPrefix}../`;
  link.setAttribute("aria-label", "Uirapia Home");

  const arrow = document.createElement("span");
  arrow.setAttribute("aria-hidden", "true");
  arrow.textContent = "\u2190";
  const full = document.createElement("span");
  full.className = "uirapia-home-full";
  full.textContent = "Uirapia";
  const tail = document.createElement("span");
  tail.textContent = "Home";
  link.append(arrow, " ", full, " ", tail);
  rightButtons.prepend(link);
})();

(function initDocChartZoom() {
  const rawImages = document.querySelectorAll(
    '#mdbook-content main img[src$=".svg"], #content main img[src$=".svg"]',
  );
  const images = Array.from(rawImages).filter((img) => !img.closest(".img-wrapper"));
  if (images.length === 0) return;

  const dialog = document.createElement("dialog");
  dialog.className = "uirapia-zoom-dialog";
  dialog.setAttribute("closedby", "any");
  dialog.setAttribute("aria-labelledby", "uirapia-zoom-title");

  const header = document.createElement("div");
  header.className = "uirapia-zoom-header";

  const titleEl = document.createElement("h2");
  titleEl.id = "uirapia-zoom-title";
  titleEl.className = "uirapia-zoom-title";
  titleEl.textContent = "Diagram";

  const actions = document.createElement("div");
  actions.className = "uirapia-zoom-actions";

  const scaleBtn = document.createElement("button");
  scaleBtn.type = "button";
  scaleBtn.className = "uirapia-zoom-btn";
  scaleBtn.setAttribute("aria-pressed", "false");
  scaleBtn.textContent = "150% Detail";

  const rawLink = document.createElement("a");
  rawLink.className = "uirapia-zoom-btn";
  rawLink.target = "_blank";
  rawLink.rel = "noopener noreferrer";
  rawLink.textContent = "Open SVG";

  const closeForm = document.createElement("form");
  closeForm.method = "dialog";
  closeForm.className = "uirapia-zoom-close-form";
  closeForm.addEventListener("submit", (event) => {
    event.stopPropagation();
  });

  const closeBtn = document.createElement("button");
  closeBtn.type = "submit";
  closeBtn.className = "uirapia-zoom-btn";
  closeBtn.autofocus = true;
  closeBtn.textContent = "Close [Esc]";

  closeForm.append(closeBtn);
  actions.append(scaleBtn, rawLink, closeForm);
  header.append(titleEl, actions);

  const stage = document.createElement("div");
  stage.className = "uirapia-zoom-stage";
  stage.tabIndex = 0;
  stage.setAttribute("role", "region");
  stage.setAttribute("aria-labelledby", "uirapia-zoom-title");

  dialog.append(header, stage);
  if (typeof dialog.showModal !== "function") return;
  document.body.append(dialog);

  let lastInvoker = null;

  function setMagnified(magnified) {
    if (magnified) {
      stage.setAttribute("data-magnified", "true");
      scaleBtn.setAttribute("aria-pressed", "true");
      scaleBtn.textContent = "100% Fit";
    } else {
      stage.removeAttribute("data-magnified");
      scaleBtn.setAttribute("aria-pressed", "false");
      scaleBtn.textContent = "150% Detail";
      stage.scrollLeft = 0;
      stage.scrollTop = 0;
    }
  }

  function cloneSvgWithPrefixedIds(sourceSvg, prefix) {
    const clone = sourceSvg.cloneNode(true);
    const idMap = new Map();
    for (const el of clone.querySelectorAll("[id]")) {
      const oldId = el.getAttribute("id");
      if (!oldId) continue;
      const newId = `${prefix}${oldId}`;
      idMap.set(oldId, newId);
      el.setAttribute("id", newId);
    }
    if (idMap.size > 0) {
      const all = [clone, ...clone.querySelectorAll("*")];
      for (const el of all) {
        const labelled = el.getAttribute("aria-labelledby");
        if (labelled) {
          el.setAttribute(
            "aria-labelledby",
            labelled
              .split(/\s+/)
              .map((tok) => idMap.get(tok) || tok)
              .join(" "),
          );
        }
        const fill = el.getAttribute("fill");
        if (fill && fill.startsWith("url(#") && fill.endsWith(")")) {
          const refId = fill.slice(5, -1);
          if (idMap.has(refId)) {
            el.setAttribute("fill", `url(#${idMap.get(refId)})`);
          }
        }
        const markerEnd = el.getAttribute("marker-end");
        if (markerEnd && markerEnd.startsWith("url(#") && markerEnd.endsWith(")")) {
          const refId = markerEnd.slice(5, -1);
          if (idMap.has(refId)) {
            el.setAttribute("marker-end", `url(#${idMap.get(refId)})`);
          }
        }
        const markerStart = el.getAttribute("marker-start");
        if (markerStart && markerStart.startsWith("url(#") && markerStart.endsWith(")")) {
          const refId = markerStart.slice(5, -1);
          if (idMap.has(refId)) {
            el.setAttribute("marker-start", `url(#${idMap.get(refId)})`);
          }
        }
      }
    }
    return clone;
  }

  function openChart(figure, rawSrc, label, invoker) {
    titleEl.textContent = label;
    rawLink.href = rawSrc;
    const inlineSvg = figure.querySelector(".uirapia-chart-trigger svg");
    if (inlineSvg) {
      const cloned = cloneSvgWithPrefixedIds(inlineSvg, "zoom-");
      stage.replaceChildren(cloned);
    } else {
      const img = figure.querySelector(".uirapia-chart-trigger img");
      const fallbackImg = document.createElement("img");
      fallbackImg.className = "uirapia-zoom-img";
      fallbackImg.src = img ? img.currentSrc || img.src : rawSrc;
      fallbackImg.alt = label;
      stage.replaceChildren(fallbackImg);
    }
    setMagnified(false);

    lastInvoker = invoker instanceof HTMLElement ? invoker : null;
    if (lastInvoker) {
      lastInvoker.focus({ preventScroll: true });
    }
    dialog.showModal();
  }

  async function tryInlineSvg(trigger, img, rawSrc, label, idx) {
    if (window.location.protocol === "file:") return;
    try {
      const res = await fetch(rawSrc);
      if (!res.ok) return;
      const text = await res.text();
      const parsed = new DOMParser().parseFromString(text, "image/svg+xml");
      const svgRoot = parsed.documentElement;
      if (!svgRoot || svgRoot.localName !== "svg") return;
      if (svgRoot.querySelector("parsererror")) return;
      const imported = document.importNode(svgRoot, true);
      const unique = cloneSvgWithPrefixedIds(imported, `inline-${idx}-`);
      if (!unique.getAttribute("aria-labelledby") && !unique.getAttribute("aria-label")) {
        unique.setAttribute("aria-label", label);
      }
      if (!unique.classList.contains("uirapia-svg-bench")) {
        unique.classList.add("uirapia-svg-bench");
      }
      img.replaceWith(unique);
    } catch {
      // Keep the fallback <img> when inline fetch fails.
    }
  }

  images.forEach((img, idx) => {
    if (img.closest("a, button, .uirapia-chart-figure")) return;

    const rawSrc = img.getAttribute("src") || img.src;
    const label = (img.getAttribute("alt") || "Diagram").trim();
    const figure = document.createElement("figure");
    figure.className = "uirapia-chart-figure";

    const trigger = document.createElement("button");
    trigger.type = "button";
    trigger.className = "uirapia-chart-trigger";
    trigger.setAttribute("aria-label", `Zoom diagram: ${label}`);

    const caption = document.createElement("figcaption");
    caption.className = "uirapia-chart-bar";

    const capText = document.createElement("span");
    capText.textContent = label;

    const hint = document.createElement("span");
    hint.className = "uirapia-chart-hint";
    hint.textContent = "+ Click to zoom";

    caption.append(capText, hint);

    // Replace mdBook's <label class="checkbox-label"> wrapper and avoid placing <figure> inside <p>.
    const checkboxWrapper = img.closest("label.checkbox-label");
    const anchorNode = checkboxWrapper || img;
    const parent = anchorNode.parentNode;
    if (!parent) return;

    trigger.append(img);
    figure.append(trigger, caption);

    if (parent instanceof HTMLElement && parent.tagName === "P") {
      if (checkboxWrapper) {
        checkboxWrapper.remove();
      }
      if (parent.textContent.trim() === "" && parent.children.length === 0) {
        parent.replaceWith(figure);
      } else {
        parent.after(figure);
      }
    } else {
      parent.insertBefore(figure, anchorNode);
      if (checkboxWrapper) {
        checkboxWrapper.remove();
      }
    }

    trigger.addEventListener("click", () => openChart(figure, rawSrc, label, trigger));
    void tryInlineSvg(trigger, img, rawSrc, label, idx);
  });

  scaleBtn.addEventListener("click", () => {
    setMagnified(stage.getAttribute("data-magnified") !== "true");
  });

  stage.addEventListener("click", () => {
    const selection = window.getSelection();
    if (selection && selection.toString().trim().length > 0) return;
    setMagnified(stage.getAttribute("data-magnified") !== "true");
  });

  dialog.addEventListener("keydown", (event) => {
    if (!dialog.open) return;
    event.stopPropagation();
  });

  window.addEventListener(
    "keydown",
    (event) => {
      if (!dialog.open) return;
      if (event.key === "Escape" && !event.altKey && !event.ctrlKey && !event.metaKey) {
        event.preventDefault();
        event.stopPropagation();
        dialog.close();
        return;
      }
      if (
        !event.altKey &&
        !event.ctrlKey &&
        !event.metaKey &&
        !(event.target instanceof Node && dialog.contains(event.target)) &&
        (event.key === "/" ||
          event.key === "s" ||
          event.key === "S" ||
          event.key === "?" ||
          event.key === "ArrowLeft" ||
          event.key === "ArrowRight")
      ) {
        event.preventDefault();
        event.stopPropagation();
      }
    },
    true,
  );

  dialog.addEventListener("close", () => {
    dialog.returnValue = "";
    setMagnified(false);
    stage.replaceChildren();
    if (lastInvoker && lastInvoker.isConnected) {
      lastInvoker.focus({ preventScroll: true });
    }
    lastInvoker = null;
  });

  if (!("closedBy" in HTMLDialogElement.prototype)) {
    const isOutside = (event) => {
      const rect = dialog.getBoundingClientRect();
      return (
        event.clientX < rect.left ||
        event.clientX > rect.right ||
        event.clientY < rect.top ||
        event.clientY > rect.bottom
      );
    };
    let pressedOutside = false;
    dialog.addEventListener("pointerdown", (event) => {
      pressedOutside = isOutside(event);
    });
    dialog.addEventListener("pointercancel", () => {
      pressedOutside = false;
    });
    dialog.addEventListener("pointerup", (event) => {
      if (pressedOutside && isOutside(event)) {
        dialog.close();
      }
      pressedOutside = false;
    });
  }
})();

(function initDocScrollableTables() {
  const main = document.querySelector("#mdbook-content main, #content main");
  if (!main) return;

  for (const table of main.querySelectorAll("table")) {
    if (table.closest(".table-wrapper")) continue;
    const wrapper = document.createElement("div");
    wrapper.className = "table-wrapper";
    table.before(wrapper);
    wrapper.append(table);
  }

  const wrappers = Array.from(main.querySelectorAll(".table-wrapper"));
  if (wrappers.length === 0) return;

  function labelForWrapper(wrapper) {
    let cur = wrapper;
    while (cur && cur !== main) {
      let prev = cur.previousElementSibling;
      while (prev) {
        if (/^H[2-4]$/.test(prev.tagName)) {
          const text = (prev.textContent || "").trim();
          if (text) return text;
        }
        prev = prev.previousElementSibling;
      }
      cur = cur.parentElement;
    }
    return "Data table";
  }

  function syncWrapper(wrapper) {
    if (wrapper.scrollWidth > wrapper.clientWidth + 1) {
      wrapper.setAttribute("tabindex", "0");
    } else {
      wrapper.removeAttribute("tabindex");
    }
  }

  for (const wrapper of wrappers) {
    if (!wrapper.hasAttribute("role")) wrapper.setAttribute("role", "region");
    if (!wrapper.hasAttribute("aria-label") && !wrapper.hasAttribute("aria-labelledby")) {
      wrapper.setAttribute("aria-label", labelForWrapper(wrapper));
    }
  }

  if (typeof ResizeObserver === "function") {
    const ro = new ResizeObserver((entries) => {
      for (const entry of entries) {
        if (entry.target instanceof HTMLElement) syncWrapper(entry.target);
      }
    });
    for (const wrapper of wrappers) {
      ro.observe(wrapper);
      syncWrapper(wrapper);
    }
  } else {
    for (const wrapper of wrappers) syncWrapper(wrapper);
  }

  if (document.fonts && typeof document.fonts.ready?.then === "function") {
    document.fonts.ready
      .then(() => {
        for (const wrapper of wrappers) syncWrapper(wrapper);
      })
      .catch(() => {});
  }
})();
