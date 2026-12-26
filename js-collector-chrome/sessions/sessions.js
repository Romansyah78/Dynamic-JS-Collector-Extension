(() => {
  "use strict";
  const $ = (id) => document.getElementById(id);
  async function sendRequest(message) {
    const response = await chrome.runtime.sendMessage(message);
    if (response && response.__jscError) throw new Error(response.__jscError);
    return response;
  }
  const escapeHtml = (value) => String(value ?? "").replace(/[&<>"']/g, (char) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[char]));
  const formatBytes = (bytes) => {
    if (!bytes) return "0 B";
    const units = ["B", "KB", "MB", "GB"];
    let value = bytes, unit = 0;
    while (value >= 1024 && unit < units.length - 1) { value /= 1024; unit += 1; }
    return `${value.toFixed(unit ? 1 : 0)} ${units[unit]}`;
  };

  async function render() {
    const sessions = await sendRequest({ type: "GET_SESSIONS" });
    const list = $("sessionList");
    list.innerHTML = "";
    $("emptyState").classList.toggle("hidden", sessions.length > 0);
    for (const session of sessions) {
      const counts = await sendRequest({ type: "GET_SESSION_COUNTS", sessionId: session.id });
      const card = document.createElement("article");
      card.className = "session-card";
      card.innerHTML = `
        <div>
          <div class="session-title">${escapeHtml(session.rootTitle || new URL(session.rootUrl).host || "Captured session")}</div>
          <div class="session-url">${escapeHtml(session.rootUrl)}</div>
          <div class="meta">
            <span class="pill ${session.state === "recording" ? "recording" : ""}">${escapeHtml(session.state)}</span>
            <span>${counts.total} records</span>
            <span>${counts.unique} unique contents</span>
            <span>${formatBytes(counts.bytes)}</span>
            <span>Started ${escapeHtml(new Date(session.createdAt).toLocaleString())}</span>
          </div>
        </div>
        <div class="actions">
          <button class="button primary" data-action="export" data-id="${escapeHtml(session.id)}">Export ZIP + Analyze</button>
          <button class="button secondary" data-action="delete" data-id="${escapeHtml(session.id)}">Delete</button>
        </div>`;
      list.appendChild(card);
    }
  }

  $("sessionList").addEventListener("click", async (event) => {
    const button = event.target.closest("button[data-action]");
    if (!button) return;
    const sessionId = button.dataset.id;
    if (button.dataset.action === "export") {
      await chrome.tabs.create({ url: chrome.runtime.getURL(`export/export.html?session=${encodeURIComponent(sessionId)}`) });
    } else if (button.dataset.action === "delete") {
      if (!confirm("Delete this session and all collected files? This cannot be undone.")) return;
      await sendRequest({ type: "DELETE_SESSION", sessionId });
      $("status").textContent = "Session deleted.";
      await render();
    }
  });

  $("clearAll").addEventListener("click", async () => {
    if (!confirm("Delete every saved session and captured file? This cannot be undone.")) return;
    await sendRequest({ type: "CLEAR_ALL" });
    $("status").textContent = "All local collection data deleted.";
    await render();
  });

  render().catch((error) => { $("status").textContent = error.message || String(error); });
})();
