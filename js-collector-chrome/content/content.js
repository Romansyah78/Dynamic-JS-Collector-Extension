/* Captures inline JavaScript only while the user has enabled collection for this tab. */
(() => {
  "use strict";
  if (window.__jsCollectorContentInstalled) return;
  window.__jsCollectorContentInstalled = true;

  const JS_TYPES = new Set([
    "", "module", "text/javascript", "application/javascript",
    "application/ecmascript", "text/ecmascript", "application/x-javascript",
    "text/jscript"
  ]);
  const seen = new WeakSet();
  let active = false;
  let observer = null;
  let inlineIndex = 0;

  function send(record) {
    try {
      chrome.runtime.sendMessage({ type: "INLINE_CAPTURE", record }).catch(() => {});
    } catch (_) {
      // The extension may be shutting down or unavailable in a restricted frame.
    }
  }

  function captureScript(node) {
    if (!node || node.nodeType !== Node.ELEMENT_NODE || node.tagName !== "SCRIPT") return;
    if (node.hasAttribute("src") || seen.has(node)) return;
    const type = (node.getAttribute("type") || "").trim().toLowerCase();
    if (!JS_TYPES.has(type)) return;
    const code = node.textContent || "";
    if (!code.trim() || code.length > 2 * 1024 * 1024) return;
    seen.add(node);
    inlineIndex += 1;
    send({
      code,
      type: type || "classic",
      id: node.id || "",
      className: typeof node.className === "string" ? node.className : "",
      index: inlineIndex,
      frameUrl: location.href,
      pageTitle: document.title || "",
      capturedAt: new Date().toISOString()
    });
  }

  function scanNode(node) {
    if (!node) return;
    if (node.nodeType === Node.ELEMENT_NODE) {
      captureScript(node);
      if (typeof node.querySelectorAll === "function") {
        node.querySelectorAll("script").forEach(captureScript);
      }
    } else if (node.nodeType === Node.TEXT_NODE && node.parentElement?.tagName === "SCRIPT") {
      captureScript(node.parentElement);
    }
  }

  function activate() {
    if (active) return;
    active = true;
    document.querySelectorAll("script").forEach(captureScript);
    observer = new MutationObserver((mutations) => {
      for (const mutation of mutations) {
        if (mutation.type === "characterData") {
          scanNode(mutation.target);
          continue;
        }
        for (const node of mutation.addedNodes) scanNode(node);
      }
    });
    observer.observe(document, { subtree: true, childList: true, characterData: true });
  }

  function deactivate() {
    active = false;
    if (observer) observer.disconnect();
    observer = null;
  }

  chrome.runtime.onMessage.addListener((message) => {
    if (message?.type === "ACTIVATE_INLINE_CAPTURE") activate();
    if (message?.type === "DEACTIVATE_INLINE_CAPTURE") deactivate();
  });

  chrome.runtime.sendMessage({ type: "FRAME_READY", frameUrl: location.href })
    .then((response) => {
      if (response?.active) activate();
    })
    .catch(() => {});
})();
