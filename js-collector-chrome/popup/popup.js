(() => {
  "use strict";
  const $ = (id) => document.getElementById(id);
  async function sendRequest(message) {
    const response = await chrome.runtime.sendMessage(message);
    if (response && response.__jscError) throw new Error(response.__jscError);
    return response;
  }
  let currentTab = null;
  let currentSessionId = null;

  function formatBytes(bytes) {
    if (!bytes) return "0 B";
    const units = ["B", "KB", "MB", "GB"];
    let value = bytes;
    let unit = 0;
    while (value >= 1024 && unit < units.length - 1) { value /= 1024; unit += 1; }
    return `${value.toFixed(unit === 0 ? 0 : 1)} ${units[unit]}`;
  }

  function showMessage(message, error = false) {
    $("message").textContent = message || "";
    $("message").style.color = error ? "#b91c1c" : "#64748b";
  }

  async function loadTab() {
    const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
    currentTab = tabs[0] || null;
    if (!currentTab) throw new Error("No active tab found.");
    const url = currentTab.url || "";
    try { $("targetHost").textContent = new URL(url).host; }
    catch (_) { $("targetHost").textContent = "Unsupported browser page"; }
    $("targetUrl").textContent = url;
    const status = await sendRequest({ type: "GET_TAB_STATUS", tabId: currentTab.id });
    currentSessionId = status.session?.id || null;
    setActive(Boolean(status.active));
    if (currentSessionId) await refreshStats();
  }

  function setActive(active) {
    $("statusDot").classList.toggle("active", active);
    $("statusText").textContent = active ? "Recording this tab" : "Not recording";
    $("startButton").disabled = active;
    $("reloadButton").disabled = active;
    $("stopButton").disabled = !active;
    $("liveStats").classList.toggle("hidden", !active && !currentSessionId);
  }

  async function readOptions() {
    return {
      includeThirdParty: $("includeThirdParty").checked,
      captureFetchResponses: $("captureFetchResponses").checked,
      fetchSourceMaps: $("fetchSourceMaps").checked
    };
  }

  async function start(reload) {
    if (!currentTab) return;
    try {
      showMessage(reload ? "Starting and reloading…" : "Starting capture…");
      const result = await sendRequest({
        type: "START_CAPTURE",
        tabId: currentTab.id,
        options: await readOptions(),
        reload
      });
      currentSessionId = result.sessionId;
      setActive(true);
      await chrome.storage.local.set({ jscOptions: await readOptions() });
      if (result.alreadyActive) showMessage("Already recording.");
      else showMessage(reload ? "Reload started." : "Capture started.");
      await refreshStats();
    } catch (error) {
      showMessage(error.message || String(error), true);
    }
  }

  async function stop() {
    if (!currentTab) return;
    try {
      const result = await sendRequest({ type: "STOP_CAPTURE", tabId: currentTab.id });
      currentSessionId = result.sessionId || currentSessionId;
      setActive(false);
      showMessage(result.stopped ? "Capture stopped." : "No active capture.");
      await refreshStats();
    } catch (error) {
      showMessage(error.message || String(error), true);
    }
  }

  async function refreshStats() {
    if (!currentSessionId) return;
    try {
      const counts = await sendRequest({ type: "GET_SESSION_COUNTS", sessionId: currentSessionId });
      $("captureCount").textContent = String(counts.total || 0);
      $("captureBytes").textContent = formatBytes(counts.bytes || 0);
      $("liveStats").classList.remove("hidden");
    } catch (_) {}
  }

  async function initialize() {
    try {
      const stored = await chrome.storage.local.get("jscOptions");
      const options = stored.jscOptions || {};
      $("includeThirdParty").checked = options.includeThirdParty !== false;
      $("captureFetchResponses").checked = options.captureFetchResponses === true;
      $("fetchSourceMaps").checked = options.fetchSourceMaps !== false;
      await loadTab();
    } catch (error) {
      showMessage(error.message || String(error), true);
    }
  }

  $("startButton").addEventListener("click", () => start(false));
  $("reloadButton").addEventListener("click", () => start(true));
  $("stopButton").addEventListener("click", stop);
  $("sessionsButton").addEventListener("click", () => chrome.tabs.create({ url: chrome.runtime.getURL("sessions/sessions.html") }));
  initialize();
})();
