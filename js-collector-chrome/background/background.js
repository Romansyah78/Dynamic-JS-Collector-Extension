/* Chrome MV3 collection engine. Uses chrome.debugger + CDP Network for tab-scoped response capture. */
(function () {
  "use strict";

  const activeSessions = new Map();
  const requestMetadata = new Map();
  const attachedTargets = new Set();
  const pendingCapturesByTab = new Map();
  const seenSourceMaps = new Set();
  const MAX_SINGLE_CAPTURE_BYTES = 12 * 1024 * 1024;
  const MAX_SESSION_BYTES = 200 * 1024 * 1024;
  const MAX_SOURCE_MAP_BYTES = 16 * 1024 * 1024;
  const MAX_SOURCE_CONTENT_BYTES = 3 * 1024 * 1024;

  function makeId(prefix) {
    const random = new Uint8Array(8);
    crypto.getRandomValues(random);
    return `${prefix}_${Date.now()}_${Array.from(random, (b) => b.toString(16).padStart(2, "0")).join("")}`;
  }

  function safeName(value, fallback = "script", max = 100) {
    const cleaned = String(value || "")
      .replace(/[\\/:*?"<>|\u0000-\u001f]+/g, "_")
      .replace(/\s+/g, "_")
      .replace(/^\.+|\.+$/g, "")
      .replace(/[^A-Za-z0-9._-]/g, "_")
      .slice(0, max);
    return cleaned || fallback;
  }

  function redactUrl(rawUrl) {
    try {
      const parsed = new URL(rawUrl);
      parsed.username = "";
      parsed.password = "";
      const sensitive = /(?:token|secret|password|passwd|authorization|credential|api[_-]?key|client[_-]?secret|signature|(^|[_-])sig(nature)?($|[_-])|session|jwt|code_verifier)/i;
      for (const key of Array.from(parsed.searchParams.keys())) {
        if (sensitive.test(key)) parsed.searchParams.set(key, "[REDACTED]");
      }
      parsed.hash = "";
      return parsed.href;
    } catch (_) {
      return String(rawUrl || "");
    }
  }

  function basenameFromUrl(rawUrl, fallback = "script.js") {
    try {
      const parsed = new URL(rawUrl);
      const name = parsed.pathname.split("/").filter(Boolean).pop();
      return safeName(name || fallback, fallback);
    } catch (_) {
      return fallback;
    }
  }

  async function sha256(blob) {
    const digest = await crypto.subtle.digest("SHA-256", await blob.arrayBuffer());
    return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join("");
  }

  function getHeader(headers, wanted) {
    const item = (headers || []).find((h) => h.name?.toLowerCase() === wanted.toLowerCase());
    return item?.value || "";
  }

  function isJavaScriptMime(value) {
    return /(?:java|ecma)script/i.test(String(value || "").split(";", 1)[0]);
  }

  function hasJsExtension(rawUrl) {
    try {
      return /\.(?:m?js|cjs)(?:$|[?#])/i.test(new URL(rawUrl).pathname);
    } catch (_) {
      return /\.(?:m?js|cjs)(?:$|[?#])/i.test(rawUrl || "");
    }
  }

  function looksLikeHtmlOrJson(text) {
    const sample = String(text || "").replace(/^\uFEFF/, "").trimStart().slice(0, 500).toLowerCase();
    if (!sample) return true;
    if (sample.startsWith("<!doctype html") || sample.startsWith("<html") || sample.startsWith("<head") || sample.startsWith("<body")) return true;
    if (sample.startsWith("{") || sample.startsWith("[")) {
      try {
        JSON.parse(text);
        return true;
      } catch (_) {
        // A JavaScript expression can also begin with braces or brackets.
      }
    }
    return false;
  }

  async function updateSession(session) {
    try {
      await JSCDb.putSession(session);
    } catch (error) {
      console.error("JS Collector: could not update session", error);
    }
  }

  async function storeCapture(session, data) {
    if (!data.blob || data.blob.size === 0) return null;
    if ((session.capturedBytes || 0) + data.blob.size > MAX_SESSION_BYTES) {
      session.warnings = session.warnings || [];
      if (!session.warnings.includes("Session storage limit reached (200 MiB). Further files were skipped.")) {
        session.warnings.push("Session storage limit reached (200 MiB). Further files were skipped.");
        await updateSession(session);
      }
      return null;
    }

    const digest = await sha256(data.blob);
    const base = safeName(data.filename || basenameFromUrl(data.sourceUrl), "script.js");
    const ext = /\.[A-Za-z0-9]{1,8}$/.test(base) ? "" : ".js";
    const filename = `${digest.slice(0, 12)}_${base}${ext}`;
    const record = {
      id: makeId("capture"),
      sessionId: session.id,
      kind: data.kind,
      filename,
      originalName: base,
      sourceUrl: redactUrl(data.sourceUrl || ""),
      documentUrl: redactUrl(data.documentUrl || ""),
      frameUrl: redactUrl(data.frameUrl || ""),
      frameId: Number.isInteger(data.frameId) ? data.frameId : 0,
      resourceType: data.resourceType || "inline",
      mimeType: data.mimeType || data.blob.type || "application/javascript",
      statusCode: data.statusCode ?? null,
      capturedAt: data.capturedAt || new Date().toISOString(),
      sha256: digest,
      byteLength: data.blob.size,
      blob: data.blob,
      parentCaptureId: data.parentCaptureId || null,
      sourceMapSource: data.sourceMapSource || null,
      note: data.note || ""
    };

    await JSCDb.putCapture(record);
    session.capturedBytes = (session.capturedBytes || 0) + data.blob.size;
    session.captureCount = (session.captureCount || 0) + 1;
    session.uniqueHashes = session.uniqueHashes || [];
    if (!session.uniqueHashes.includes(digest)) session.uniqueHashes.push(digest);
    session.lastCaptureAt = record.capturedAt;
    await updateSession(session);
    return record;
  }

  function sourceMapReference(sourceText) {
    const match = String(sourceText || "").match(/(?:\/\/[#@]\s*sourceMappingURL\s*=\s*([^\s*]+)|\/\*[#@]\s*sourceMappingURL\s*=\s*([^*]+?)\s*\*\/)/);
    return match ? String(match[1] || match[2] || "").trim() : "";
  }

  function decodeDataUrl(dataUrl) {
    const comma = dataUrl.indexOf(",");
    if (comma < 0) throw new Error("Malformed source-map data URL.");
    const meta = dataUrl.slice(5, comma);
    const payload = dataUrl.slice(comma + 1);
    let text;
    if (/;base64/i.test(meta)) {
      const binary = atob(payload.replace(/\s/g, ""));
      const bytes = Uint8Array.from(binary, (char) => char.charCodeAt(0));
      text = new TextDecoder("utf-8").decode(bytes);
    } else {
      text = decodeURIComponent(payload);
    }
    return text;
  }

  function sourcePathName(sourcePath, index) {
    const normalized = String(sourcePath || `source-${index + 1}.js`).replace(/\\/g, "/");
    const tail = normalized.split("/").filter(Boolean).slice(-3).join("_") || `source-${index + 1}.js`;
    return safeName(tail, `source-${index + 1}.js`, 140);
  }

  async function storeSourceMap(session, scriptRecord, mapUrl, mapText, mapOrigin) {
    if (mapText.length > MAX_SOURCE_MAP_BYTES) {
      session.mapNotes = session.mapNotes || [];
      session.mapNotes.push({ script: scriptRecord.filename, mapUrl: redactUrl(mapUrl), status: "skipped_too_large" });
      await updateSession(session);
      return;
    }

    let map;
    try {
      map = JSON.parse(mapText);
    } catch (_) {
      session.mapNotes = session.mapNotes || [];
      session.mapNotes.push({ script: scriptRecord.filename, mapUrl: redactUrl(mapUrl), status: "invalid_json" });
      await updateSession(session);
      return;
    }
    if (!map || typeof map !== "object" || map.version !== 3) {
      session.mapNotes = session.mapNotes || [];
      session.mapNotes.push({ script: scriptRecord.filename, mapUrl: redactUrl(mapUrl), status: "unsupported_source_map_version" });
      await updateSession(session);
      return;
    }

    const mapRecord = await storeCapture(session, {
      kind: "source-map",
      filename: `${scriptRecord.filename}.map.json`,
      sourceUrl: mapUrl,
      documentUrl: scriptRecord.documentUrl,
      frameUrl: scriptRecord.frameUrl,
      mimeType: "application/json",
      resourceType: "source-map",
      parentCaptureId: scriptRecord.id,
      blob: new Blob([mapText], { type: "application/json" })
    });

    let extracted = 0;
    let extractedBytes = 0;
    const sources = Array.isArray(map.sources) ? map.sources : [];
    const contents = Array.isArray(map.sourcesContent) ? map.sourcesContent : [];
    for (let index = 0; index < Math.min(sources.length, contents.length); index += 1) {
      const sourceText = contents[index];
      if (typeof sourceText !== "string" || !sourceText.trim()) continue;
      const blob = new Blob([sourceText], { type: "application/javascript" });
      if (blob.size > MAX_SOURCE_CONTENT_BYTES || extractedBytes + blob.size > 20 * 1024 * 1024) continue;
      const savedSource = await storeCapture(session, {
        kind: "source-map-source",
        filename: sourcePathName(sources[index], index),
        sourceUrl: `${mapUrl}#source=${encodeURIComponent(sources[index])}`,
        documentUrl: scriptRecord.documentUrl,
        frameUrl: scriptRecord.frameUrl,
        mimeType: "application/javascript",
        resourceType: "source-map-source",
        parentCaptureId: mapRecord?.id || scriptRecord.id,
        sourceMapSource: sources[index],
        blob
      });
      if (savedSource) {
        extracted += 1;
        extractedBytes += blob.size;
      }
    }

    session.mapNotes = session.mapNotes || [];
    session.mapNotes.push({
      script: scriptRecord.filename,
      mapUrl: redactUrl(mapUrl),
      status: "parsed",
      sourceCount: sources.length,
      embeddedSourceCount: extracted
    });
    await updateSession(session);
  }

  async function maybeCaptureSourceMap(session, scriptRecord, scriptText, originalScriptUrl) {
    if (!session.options.fetchSourceMaps) return;
    const reference = sourceMapReference(scriptText);
    if (!reference) return;
    const uniqueKey = `${session.id}|${scriptRecord.sourceUrl}|${reference}`;
    if (seenSourceMaps.has(uniqueKey)) return;
    seenSourceMaps.add(uniqueKey);

    try {
      let mapText;
      let mapUrl = reference;
      if (reference.startsWith("data:application/json")) {
        if (reference.length > MAX_SOURCE_MAP_BYTES * 1.8) throw new Error("Inline source map exceeds size limit.");
        mapText = decodeDataUrl(reference);
        mapUrl = `${scriptRecord.sourceUrl || scriptRecord.frameUrl}#inline-source-map`;
      } else {
        const baseUrl = originalScriptUrl || scriptRecord.sourceUrl || scriptRecord.frameUrl;
        const base = new URL(baseUrl);
        if (base.username || base.password) throw new Error("Source-map fetch skipped for URL with embedded credentials.");
        const resolved = new URL(reference, base);
        if (!/^https?:$/.test(resolved.protocol)) return;
        const baseOrigin = new URL(baseUrl).origin;
        // Only fetch maps from the same origin as the script. This avoids
        // sending a site's authenticated session to a different host.
        if (resolved.origin !== baseOrigin) {
          session.mapNotes = session.mapNotes || [];
          session.mapNotes.push({ script: scriptRecord.filename, mapUrl: redactUrl(resolved.href), status: "skipped_cross_origin" });
          await updateSession(session);
          return;
        }
        mapUrl = resolved.href;
        const response = await fetch(mapUrl, {
          method: "GET",
          credentials: "include",
          cache: "no-store",
          redirect: "error"
        });
        if (!response.ok) {
          session.mapNotes = session.mapNotes || [];
          session.mapNotes.push({ script: scriptRecord.filename, mapUrl: redactUrl(mapUrl), status: `http_${response.status}` });
          await updateSession(session);
          return;
        }
        const contentLength = Number(response.headers.get("content-length") || 0);
        if (contentLength > MAX_SOURCE_MAP_BYTES) throw new Error("Source map exceeds size limit.");
        mapText = await response.text();
      }
      await storeSourceMap(session, scriptRecord, mapUrl, mapText, new URL(scriptRecord.sourceUrl || scriptRecord.frameUrl).origin);
    } catch (error) {
      session.mapNotes = session.mapNotes || [];
      session.mapNotes.push({ script: scriptRecord.filename, mapUrl: reference.startsWith("data:") ? "data:inline-source-map" : redactUrl(reference), status: "fetch_or_parse_error", message: String(error.message || error).slice(0, 180) });
      await updateSession(session);
    }
  }

  async function saveNetworkResponse(state, meta) {
    if (state.exceeded || state.totalBytes === 0) return;
    const statusCode = meta?.statusCode ?? null;
    if (statusCode !== null && (statusCode < 200 || statusCode >= 300)) return;
    const blob = new Blob(state.chunks, { type: meta?.contentType || "application/javascript" });
    if (!blob.size) return;

    const isScript = state.resourceType === "script";
    const mimeType = meta?.contentType || "";
    if (!isScript && !isJavaScriptMime(mimeType) && !hasJsExtension(state.url)) return;

    const text = await blob.text();
    if (looksLikeHtmlOrJson(text)) return;
    if (!isJavaScriptMime(mimeType) && !hasJsExtension(state.url) && !/\b(?:function|const|let|var|import|export|class)\b/.test(text.slice(0, 3000))) return;

    const session = activeSessions.get(state.tabId) || state.session;
    if (!session) return;
    const record = await storeCapture(session, {
      kind: isScript ? "network-script" : "fetch-response-script",
      filename: basenameFromUrl(state.url),
      sourceUrl: state.url,
      documentUrl: state.documentUrl,
      frameUrl: state.documentUrl,
      frameId: state.frameId,
      resourceType: state.resourceType,
      mimeType: mimeType || "application/javascript",
      statusCode,
      blob
    });
    if (record && (record.kind === "network-script" || record.kind === "fetch-response-script")) {
      await maybeCaptureSourceMap(session, record, text, state.url);
    }
  }

  const MAX_CDP_TOTAL_BUFFER_BYTES = 200 * 1024 * 1024;
  const MAX_PENDING_BODY_REQUESTS = 100;

  function targetKey(tabId, sessionId) {
    return `${tabId}:${sessionId || "root"}`;
  }

  function requestKey(tabId, sessionId, requestId) {
    return `${targetKey(tabId, sessionId)}:${requestId}`;
  }

  function debuggee(tabId, sessionId) {
    return sessionId ? { tabId, sessionId } : { tabId };
  }

  async function cdp(tabId, method, params = {}, sessionId = null) {
    return chrome.debugger.sendCommand(debuggee(tabId, sessionId), method, params);
  }

  function addWarning(session, message) {
    session.warnings = session.warnings || [];
    if (!session.warnings.includes(message)) {
      session.warnings.push(message);
      updateSession(session);
    }
  }

  async function configureNetworkTarget(tabId, sessionId = null) {
    await cdp(tabId, "Network.enable", {
      maxTotalBufferSize: MAX_CDP_TOTAL_BUFFER_BYTES,
      maxResourceBufferSize: MAX_SINGLE_CAPTURE_BYTES + 1024 * 1024,
      maxPostDataSize: 0
    }, sessionId);
    // Recursively observe out-of-process iframes and workers where Chrome exposes
    // them as child debugger targets. Some target types may reject this command.
    try {
      await cdp(tabId, "Target.setAutoAttach", {
        autoAttach: true,
        waitForDebuggerOnStart: false,
        flatten: true
      }, sessionId);
    } catch (_) {
      // Network capture for the current target remains active.
    }
  }

  function isAllowedByThirdPartySetting(session, rawUrl) {
    if (session.options.includeThirdParty) return true;
    try {
      return new URL(rawUrl).origin === (session.currentTopOrigin || session.rootOrigin);
    } catch (_) {
      return false;
    }
  }

  function isCaptureCandidate(session, meta) {
    if (!meta || !/^https?:/i.test(meta.url || "")) return false;
    if (!isAllowedByThirdPartySetting(session, meta.url)) return false;
    const script = meta.resourceType === "Script";
    const fetchLike = meta.resourceType === "XHR" || meta.resourceType === "Fetch";
    return script || (fetchLike && session.options.captureFetchResponses);
  }

  function decodeCdpBody(body, base64Encoded) {
    if (base64Encoded) {
      const binary = atob(body || "");
      const bytes = new Uint8Array(binary.length);
      for (let i = 0; i < binary.length; i += 1) bytes[i] = binary.charCodeAt(i);
      return bytes;
    }
    return new TextEncoder().encode(body || "");
  }

  async function captureCompletedRequest(tabId, sessionId, requestId, meta, encodedDataLength) {
    const session = activeSessions.get(tabId);
    if (!session || !session.accepting) return;
    if (!isCaptureCandidate(session, meta)) return;

    if (Number(encodedDataLength || 0) > MAX_SINGLE_CAPTURE_BYTES + 1024 * 1024) {
      addWarning(session, "One or more responses were skipped because they exceeded the 12 MiB per-file capture limit.");
      return;
    }

    const statusCode = Number(meta.statusCode || 0);
    if (statusCode && (statusCode < 200 || statusCode >= 300)) return;

    try {
      const response = await cdp(tabId, "Network.getResponseBody", { requestId }, sessionId);
      if (!response || typeof response.body !== "string") return;
      const bytes = decodeCdpBody(response.body, Boolean(response.base64Encoded));
      if (!bytes.byteLength) return;
      if (bytes.byteLength > MAX_SINGLE_CAPTURE_BYTES) {
        addWarning(session, "One or more responses were skipped because they exceeded the 12 MiB per-file capture limit.");
        return;
      }

      const mimeType = meta.mimeType || "";
      const isScript = meta.resourceType === "Script";
      if (!isScript && !isJavaScriptMime(mimeType) && !hasJsExtension(meta.url)) return;

      const blob = new Blob([bytes], { type: mimeType || "application/javascript" });
      const text = await blob.text();
      if (looksLikeHtmlOrJson(text)) return;
      if (!isJavaScriptMime(mimeType) && !hasJsExtension(meta.url) && !/\b(?:function|const|let|var|import|export|class)\b/.test(text.slice(0, 3000))) return;

      const record = await storeCapture(session, {
        kind: isScript ? "network-script" : "fetch-response-script",
        filename: basenameFromUrl(meta.url),
        sourceUrl: meta.url,
        documentUrl: meta.documentUrl || session.rootUrl,
        frameUrl: meta.documentUrl || session.rootUrl,
        frameId: Number.isInteger(meta.frameId) ? meta.frameId : 0,
        resourceType: meta.resourceType || "Script",
        mimeType: mimeType || "application/javascript",
        statusCode: statusCode || null,
        blob
      });
      if (record) await maybeCaptureSourceMap(session, record, text, meta.url);
    } catch (error) {
      const message = String(error?.message || error || "Unknown CDP response-body error");
      // Bodies can become unavailable after cache eviction, a redirect, or a
      // browser-internal request. Keep a compact diagnostic, not raw response data.
      session.bodyReadErrors = (session.bodyReadErrors || 0) + 1;
      if (session.bodyReadErrors <= 5) addWarning(session, `Some response bodies could not be retrieved through Chrome DevTools Protocol (${message.slice(0, 120)}).`);
    }
  }

  function queueCapture(session, promise) {
    let pending = pendingCapturesByTab.get(session.tabId);
    if (!pending) {
      pending = new Set();
      pendingCapturesByTab.set(session.tabId, pending);
    }
    const wrapped = Promise.resolve(promise)
      .catch((error) => console.warn("JS Collector: response capture failed", error))
      .finally(() => {
        pending.delete(wrapped);
        if (pending.size === 0) pendingCapturesByTab.delete(session.tabId);
      });
    pending.add(wrapped);
  }

  async function handleDebuggerEvent(source, method, params) {
    const tabId = source.tabId;
    if (!Number.isInteger(tabId)) return;
    const session = activeSessions.get(tabId);
    if (!session) return;
    const sessionId = source.sessionId || null;
    const targetId = targetKey(tabId, sessionId);

    if (method === "Target.attachedToTarget") {
      const childSessionId = params?.sessionId;
      const info = params?.targetInfo || {};
      if (!childSessionId || !["iframe", "worker", "shared_worker", "service_worker"].includes(info.type)) return;
      const childKey = targetKey(tabId, childSessionId);
      if (attachedTargets.has(childKey)) return;
      attachedTargets.add(childKey);
      configureNetworkTarget(tabId, childSessionId).catch((error) => {
        addWarning(session, `Could not enable network capture for a ${info.type || "child"} target: ${String(error.message || error).slice(0, 100)}`);
      });
      return;
    }

    if (method === "Target.detachedFromTarget") {
      const childSessionId = params?.sessionId;
      if (childSessionId) {
        attachedTargets.delete(targetKey(tabId, childSessionId));
        const prefix = `${targetKey(tabId, childSessionId)}:`;
        for (const key of requestMetadata.keys()) if (key.startsWith(prefix)) requestMetadata.delete(key);
      }
      return;
    }

    if (!method.startsWith("Network.")) return;
    if (!session.accepting) return;

    if (method === "Network.requestWillBeSent") {
      const type = params.type || "Other";
      const isRelevantType = type === "Script" || ((type === "XHR" || type === "Fetch") && session.options.captureFetchResponses);
      if (!isRelevantType) return;
      const url = params.request?.url || "";
      if (!/^https?:/i.test(url) || !isAllowedByThirdPartySetting(session, url)) return;
      const key = requestKey(tabId, sessionId, params.requestId);
      requestMetadata.set(key, {
        url,
        documentUrl: params.documentURL || session.rootUrl,
        frameId: params.frameId,
        resourceType: type,
        requestId: params.requestId,
        sessionId,
        statusCode: null,
        mimeType: "",
        responseUrl: ""
      });
      return;
    }

    if (method === "Network.responseReceived") {
      const key = requestKey(tabId, sessionId, params.requestId);
      const meta = requestMetadata.get(key);
      if (!meta) return;
      const response = params.response || {};
      meta.url = response.url || meta.url;
      meta.statusCode = response.status;
      meta.mimeType = response.mimeType || "";
      meta.fromDiskCache = Boolean(response.fromDiskCache);
      meta.fromServiceWorker = Boolean(response.fromServiceWorker);
      return;
    }

    if (method === "Network.loadingFinished") {
      const key = requestKey(tabId, sessionId, params.requestId);
      const meta = requestMetadata.get(key);
      if (!meta) return;
      requestMetadata.delete(key);
      if ((pendingCapturesByTab.get(tabId)?.size || 0) >= MAX_PENDING_BODY_REQUESTS) {
        addWarning(session, "Some responses were skipped because too many response bodies were pending retrieval.");
        return;
      }
      queueCapture(session, captureCompletedRequest(tabId, sessionId, params.requestId, meta, params.encodedDataLength));
      return;
    }

    if (method === "Network.loadingFailed") {
      requestMetadata.delete(requestKey(tabId, sessionId, params.requestId));
    }
  }

  chrome.debugger.onEvent.addListener((source, method, params) => {
    handleDebuggerEvent(source, method, params).catch((error) => console.warn("JS Collector: debugger event error", error));
  });

  chrome.debugger.onDetach.addListener((source, reason) => {
    const tabId = source.tabId;
    const session = activeSessions.get(tabId);
    if (!session) return;
    activeSessions.delete(tabId);
    session.accepting = false;
    session.state = "interrupted";
    session.stoppedAt = new Date().toISOString();
    session.warnings = session.warnings || [];
    session.warnings.push(`Chrome debugger detached the capture session (${reason || "unknown reason"}). If DevTools was opened for this tab, close it and start a new capture.`);
    updateSession(session);
    deactivateContentScripts(tabId).catch(() => {});
    for (const key of requestMetadata.keys()) if (key.startsWith(`${tabId}:`)) requestMetadata.delete(key);
    for (const key of attachedTargets) if (key.startsWith(`${tabId}:`)) attachedTargets.delete(key);
  });

  chrome.webNavigation.onCommitted.addListener((details) => {
    if (details.frameId !== 0) return;
    const session = activeSessions.get(details.tabId);
    if (!session) return;
    try {
      session.currentTopOrigin = new URL(details.url).origin;
      updateSession(session);
    } catch (_) {}
  });

  async function activateContentScripts(tabId) {
    try {
      const frames = await chrome.webNavigation.getAllFrames({ tabId });
      await Promise.all((frames || []).map((frame) =>
        chrome.tabs.sendMessage(tabId, { type: "ACTIVATE_INLINE_CAPTURE" }, { frameId: frame.frameId }).catch(() => {})
      ));
    } catch (error) {
      console.warn("JS Collector: could not activate inline capture in every frame", error);
    }
  }

  async function deactivateContentScripts(tabId) {
    try {
      const frames = await chrome.webNavigation.getAllFrames({ tabId });
      await Promise.all((frames || []).map((frame) =>
        chrome.tabs.sendMessage(tabId, { type: "DEACTIVATE_INLINE_CAPTURE" }, { frameId: frame.frameId }).catch(() => {})
      ));
    } catch (_) {}
  }

  async function startCapture(tabId, options, reload) {
    const tab = await chrome.tabs.get(tabId);
    if (!tab.url || !/^https?:/i.test(tab.url)) {
      throw new Error("Open an ordinary HTTP or HTTPS page before starting capture.");
    }
    const existing = activeSessions.get(tabId);
    if (existing) return { sessionId: existing.id, alreadyActive: true };

    const session = {
      id: makeId("session"),
      tabId,
      rootUrl: redactUrl(tab.url),
      rootOrigin: new URL(tab.url).origin,
      currentTopOrigin: new URL(tab.url).origin,
      rootTitle: tab.title || "",
      createdAt: new Date().toISOString(),
      state: "recording",
      accepting: true,
      options: {
        includeThirdParty: options?.includeThirdParty !== false,
        captureFetchResponses: options?.captureFetchResponses === true,
        fetchSourceMaps: options?.fetchSourceMaps !== false
      },
      captureCount: 0,
      capturedBytes: 0,
      uniqueHashes: [],
      warnings: [],
      mapNotes: []
    };

    try {
      await chrome.debugger.attach({ tabId }, "1.3");
    } catch (error) {
      const message = String(error?.message || error);
      if (/another debugger|already attached|Another debugger/i.test(message)) {
        throw new Error("Chrome could not attach because DevTools or another debugger is already attached to this tab. Close DevTools and retry.");
      }
      throw new Error(`Could not attach Chrome's network debugger: ${message}`);
    }

    activeSessions.set(tabId, session);
    try {
      await configureNetworkTarget(tabId, null);
      await JSCDb.putSession(session);
      if (reload) {
        await chrome.tabs.reload(tabId);
      } else {
        await activateContentScripts(tabId);
      }
    } catch (error) {
      activeSessions.delete(tabId);
      try { await chrome.debugger.detach({ tabId }); } catch (_) {}
      throw error;
    }
    return { sessionId: session.id, alreadyActive: false };
  }

  async function stopCapture(tabId) {
    const session = activeSessions.get(tabId);
    if (!session) return { stopped: false };
    session.accepting = false;
    const pending = Array.from(pendingCapturesByTab.get(tabId) || []);
    if (pending.length) {
      await Promise.race([
        Promise.allSettled(pending),
        new Promise((resolve) => setTimeout(resolve, 10000))
      ]);
    }
    activeSessions.delete(tabId);
    session.state = "stopped";
    session.stoppedAt = new Date().toISOString();
    await updateSession(session);
    await deactivateContentScripts(tabId);
    try { await chrome.debugger.detach({ tabId }); } catch (_) {}
    for (const key of requestMetadata.keys()) if (key.startsWith(`${tabId}:`)) requestMetadata.delete(key);
    for (const key of attachedTargets) if (key.startsWith(`${tabId}:`)) attachedTargets.delete(key);
    pendingCapturesByTab.delete(tabId);
    return { stopped: true, sessionId: session.id };
  }

  chrome.tabs.onRemoved.addListener((tabId) => {
    if (activeSessions.has(tabId)) stopCapture(tabId).catch(() => {});
  });

  function handleRuntimeMessage(message, sender) {
    if (!message || !message.type) return undefined;

    if (message.type === "FRAME_READY") {
      const tabId = sender.tab?.id;
      const session = Number.isInteger(tabId) ? activeSessions.get(tabId) : null;
      return session ? { active: true, options: session.options } : { active: false };
    }

    if (message.type === "INLINE_CAPTURE") {
      const tabId = sender.tab?.id;
      const session = Number.isInteger(tabId) ? activeSessions.get(tabId) : null;
      if (!session || !session.accepting || typeof message.record?.code !== "string") return { saved: false };
      if (!session.options.includeThirdParty) {
        try {
          if (new URL(message.record.frameUrl || sender.url || session.rootUrl).origin !== (session.currentTopOrigin || session.rootOrigin)) {
            return { saved: false };
          }
        } catch (_) {
          return { saved: false };
        }
      }
      const code = message.record.code;
      if (!code.trim() || code.length > 2 * 1024 * 1024) return { saved: false };
      const record = message.record;
      const blob = new Blob([code], { type: "application/javascript" });
      return storeCapture(session, {
        kind: "inline-script",
        filename: `inline-${record.index || Date.now()}.js`,
        sourceUrl: record.frameUrl || sender.url || session.rootUrl,
        documentUrl: record.frameUrl || sender.url || session.rootUrl,
        frameUrl: record.frameUrl || sender.url || session.rootUrl,
        frameId: sender.frameId,
        resourceType: "inline",
        mimeType: record.type === "module" ? "text/javascript; module" : "application/javascript",
        blob
      }).then(async (saved) => {
        if (saved) await maybeCaptureSourceMap(session, saved, code, record.frameUrl || sender.url || session.rootUrl);
        return { saved: Boolean(saved) };
      });
    }

    if (message.type === "START_CAPTURE") {
      return startCapture(message.tabId, message.options || {}, Boolean(message.reload));
    }
    if (message.type === "STOP_CAPTURE") return stopCapture(message.tabId);
    if (message.type === "GET_TAB_STATUS") {
      const session = activeSessions.get(message.tabId);
      return { active: Boolean(session), session: session || null };
    }
    if (message.type === "GET_SESSIONS") {
      return JSCDb.getSessions().then((sessions) => sessions.sort((a, b) => b.createdAt.localeCompare(a.createdAt)));
    }
    if (message.type === "GET_SESSION_COUNTS") {
      return JSCDb.getCaptures(message.sessionId).then((records) => ({
        total: records.length,
        unique: new Set(records.map((r) => r.sha256)).size,
        bytes: records.reduce((sum, record) => sum + (record.byteLength || 0), 0),
        byKind: records.reduce((acc, record) => { acc[record.kind] = (acc[record.kind] || 0) + 1; return acc; }, {})
      }));
    }
    if (message.type === "DELETE_SESSION") {
      return (async () => {
        for (const [tabId, session] of activeSessions.entries()) {
          if (session.id === message.sessionId) await stopCapture(tabId);
        }
        await JSCDb.deleteSession(message.sessionId);
        return { deleted: true };
      })();
    }
    if (message.type === "CLEAR_ALL") {
      return (async () => {
        const tabIds = Array.from(activeSessions.keys());
        await Promise.all(tabIds.map((tabId) => stopCapture(tabId)));
        await JSCDb.clearAll();
        return { cleared: true };
      })();
    }
    return undefined;
    }

  // Use sendResponse + return true for compatibility with Chrome versions before
  // Promise-returning onMessage listeners became available.
  chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
    let result;
    try {
      result = handleRuntimeMessage(message, sender);
    } catch (error) {
      sendResponse({ __jscError: String(error?.message || error) });
      return false;
    }
    if (result === undefined) return false;
    Promise.resolve(result).then(
      (value) => sendResponse(value),
      (error) => sendResponse({ __jscError: String(error?.message || error) })
    );
    return true;
  });

  async function markInterruptedSessions() {
    try {
      const sessions = await JSCDb.getSessions();
      for (const session of sessions) {
        if (session.state === "recording") {
          session.state = "interrupted";
          session.stoppedAt = new Date().toISOString();
          session.warnings = session.warnings || [];
          session.warnings.push("Chrome restarted or the extension reloaded while this session was recording; capture did not resume automatically.");
          await JSCDb.putSession(session);
        }
      }
    } catch (error) {
      console.warn("JS Collector: could not mark interrupted sessions", error);
    }
  }

  chrome.runtime.onStartup.addListener(markInterruptedSessions);
  chrome.runtime.onInstalled.addListener((details) => {
    if (details.reason === "update") markInterruptedSessions();
    console.info("JavaScript Collector for Chrome installed. Capture is inactive until started for a tab.");
  });
})();
