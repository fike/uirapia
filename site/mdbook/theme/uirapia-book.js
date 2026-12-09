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

(function initDocChartZoom() {
  const images = document.querySelectorAll('#content main img[src$=".svg"]');
  if (images.length === 0) return;

  const dialog = document.createElement("dialog");
  dialog.className = "uirapia-zoom-dialog";
  dialog.setAttribute("closedby", "any");
  dialog.setAttribute("aria-labelledby", "uirapia-zoom-title");

  const header = document.createElement("div");
  header.className = "uirapia-zoom-header";

  const titleEl = document.createElement("h1");
  titleEl.id = "uirapia-zoom-title";
  titleEl.className = "uirapia-zoom-title";
  titleEl.textContent = "Benchmark Chart";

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
  rawLink.rel = "noopener";
  rawLink.textContent = "Open SVG";

  const closeForm = document.createElement("form");
  closeForm.method = "dialog";
  closeForm.className = "uirapia-zoom-close-form";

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

  const zoomImg = document.createElement("img");
  zoomImg.className = "uirapia-zoom-img";
  zoomImg.alt = "";
  stage.append(zoomImg);

  dialog.append(header, stage);
  document.body.append(dialog);

  if (typeof dialog.showModal !== "function") return;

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

  function openImage(img, invoker) {
    const label = (img.getAttribute("alt") || "Benchmark Chart").trim();
    titleEl.textContent = label;
    zoomImg.src = img.currentSrc || img.src;
    zoomImg.alt = label;
    rawLink.href = img.getAttribute("src") || img.src;
    setMagnified(false);

    if (invoker instanceof HTMLElement) {
      invoker.focus({ preventScroll: true });
    }
    dialog.showModal();
  }

  for (const img of images) {
    if (img.closest("a, button, .uirapia-chart-figure")) continue;

    const label = (img.getAttribute("alt") || "Benchmark Chart").trim();
    const figure = document.createElement("figure");
    figure.className = "uirapia-chart-figure";

    const trigger = document.createElement("button");
    trigger.type = "button";
    trigger.className = "uirapia-chart-trigger";
    trigger.setAttribute("aria-label", `Zoom chart: ${label}`);

    const caption = document.createElement("figcaption");
    caption.className = "uirapia-chart-bar";

    const capText = document.createElement("span");
    capText.textContent = label;

    const hint = document.createElement("span");
    hint.className = "uirapia-chart-hint";
    hint.textContent = "+ Click to zoom";

    caption.append(capText, hint);

    const parent = img.parentNode;
    if (!parent) continue;
    parent.insertBefore(figure, img);
    trigger.append(img);
    figure.append(trigger, caption);

    trigger.addEventListener("click", () => openImage(img, trigger));
  }

  scaleBtn.addEventListener("click", () => {
    setMagnified(stage.getAttribute("data-magnified") !== "true");
  });

  stage.addEventListener("click", () => {
    setMagnified(stage.getAttribute("data-magnified") !== "true");
  });

  dialog.addEventListener("close", () => {
    dialog.returnValue = "";
    setMagnified(false);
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
    dialog.addEventListener("pointerup", (event) => {
      if (pressedOutside && isOutside(event)) {
        dialog.close();
      }
      pressedOutside = false;
    });
  }
})();
