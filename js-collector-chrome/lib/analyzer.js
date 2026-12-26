/* Static JavaScript analysis built on Acorn. Findings are leads, not vulnerability verdicts. */
(function (root) {
  "use strict";

  const MAX_ITEMS_PER_CATEGORY = 500;
  const ENDPOINT_RE = /^(?:https?:\/\/|\/)(?:[^\s"'<>`]+)$/i;
  const API_PATH_RE = /(?:^|\/)(?:api|graphql|rest|rpc|auth|oauth|oidc|token|session|account|users?|v[0-9]+)(?:\/|\?|$)/i;
  const URL_RE = /https?:\/\/[^\s"'`<>)]{5,}/gi;

  function truncate(value, limit = 220) {
    const text = String(value ?? "").replace(/\s+/g, " ").trim();
    return text.length > limit ? `${text.slice(0, limit)}…` : text;
  }

  function getMemberName(node) {
    if (!node || node.type !== "MemberExpression") return "";
    if (!node.computed && node.property?.type === "Identifier") return node.property.name;
    if (node.computed && (node.property?.type === "Literal" || node.property?.type === "StringLiteral")) return String(node.property.value);
    return "";
  }

  function literalString(node) {
    if (!node) return null;
    if (node.type === "Literal" && typeof node.value === "string") return node.value;
    if (node.type === "TemplateLiteral" && node.expressions.length === 0) return node.quasis[0]?.value?.cooked ?? node.quasis[0]?.value?.raw ?? null;
    return null;
  }

  function addLimited(array, item) {
    if (array.length < MAX_ITEMS_PER_CATEGORY) array.push(item);
  }

  // Keep analysis reports useful without echoing obvious secrets embedded in
  // URL literals. Original source files are preserved unchanged for review.
  const SENSITIVE_QUERY_KEY = /^(?:access[_-]?token|refresh[_-]?token|id[_-]?token|token|secret|password|passwd|authorization|credential|api[_-]?key|client[_-]?secret|signature|sig|session|sessionid|jwt|code|code_verifier)$/i;

  function redactCandidate(value) {
    const input = String(value ?? "").trim();
    if (!input) return input;
    try {
      if (/^https?:\/\//i.test(input)) {
        const url = new URL(input);
        url.username = "";
        url.password = "";
        for (const key of Array.from(url.searchParams.keys())) {
          if (SENSITIVE_QUERY_KEY.test(key)) url.searchParams.set(key, "[REDACTED]");
        }
        url.hash = "";
        return url.href;
      }
    } catch (_) {}
    const withoutFragment = input.split("#", 1)[0];
    return withoutFragment.replace(/([?&])([^=&#]+)=([^&#]*)/g, (match, separator, key) => {
      let decodedKey = key;
      try { decodedKey = decodeURIComponent(key.replace(/\+/g, " ")); } catch (_) {}
      return SENSITIVE_QUERY_KEY.test(decodedKey) ? `${separator}${key}=[REDACTED]` : match;
    });
  }

  function safeSourceMapReference(value) {
    return /^data:/i.test(String(value || "")) ? "data:inline-source-map" : redactCandidate(value);
  }

  function location(node) {
    return {
      line: node?.loc?.start?.line ?? null,
      column: node?.loc?.start?.column ?? null
    };
  }

  function findSourceMapReferences(code) {
    const matches = [];
    const regex = /(?:\/\/[#@]\s*sourceMappingURL\s*=\s*([^\s*]+)|\/\*[#@]\s*sourceMappingURL\s*=\s*([^*]+?)\s*\*\/)/g;
    let match;
    while ((match = regex.exec(code))) addLimited(matches, safeSourceMapReference((match[1] || match[2] || "").trim()));
    return Array.from(new Set(matches));
  }

  function parseSource(code) {
    if (!root.acorn || typeof root.acorn.parse !== "function") throw new Error("Acorn parser is unavailable.");
    const common = { ecmaVersion: "latest", locations: true, allowHashBang: true };
    try {
      return root.acorn.parse(code, { ...common, sourceType: "module" });
    } catch (moduleError) {
      try {
        return root.acorn.parse(code, { ...common, sourceType: "script" });
      } catch (scriptError) {
        throw new Error(scriptError.message || moduleError.message || "JavaScript parse failed.");
      }
    }
  }

  function analyzeFile(record, code) {
    const result = {
      id: record.id,
      filename: record.filename,
      kind: record.kind,
      sourceUrl: record.sourceUrl,
      sha256: record.sha256,
      bytes: record.byteLength,
      parseStatus: "parsed",
      parseError: null,
      sourceMapReferences: findSourceMapReferences(code),
      dynamicCode: [],
      networkCalls: [],
      imports: [],
      dynamicScripts: [],
      workers: [],
      blobUsage: [],
      storageReferences: [],
      endpointCandidates: [],
      routeCandidates: [],
      obfuscationIndicators: [],
      authIndicators: []
    };

    // These are context indicators only. The analyzer deliberately does not
    // extract or print credential values from source literals.
    const indicatorRules = [
      ["localStorage", /\blocalStorage\b/i],
      ["sessionStorage", /\bsessionStorage\b/i],
      ["document.cookie", /\bdocument\s*\.\s*cookie\b/i],
      ["Authorization header", /\bAuthorization\b/i],
      ["Bearer token handling", /\bBearer\s+/i],
      ["access-token terminology", /\baccess[_-]?token\b/i],
      ["refresh-token terminology", /\brefresh[_-]?token\b/i],
      ["CSRF/XSRF terminology", /\b(?:csrf|xsrf)\b/i],
      ["OAuth/OIDC terminology", /\b(?:oauth|oidc|pkce)\b/i]
    ];
    for (const [name, regex] of indicatorRules) if (regex.test(code)) result.authIndicators.push(name);

    const obfuscationRules = [
      ["Base64 decoding/encoding", /\b(?:atob|btoa)\s*\(/],
      ["URI decoding/encoding", /\b(?:decodeURIComponent|decodeURI|encodeURIComponent)\s*\(/],
      ["character-code conversion", /\b(?:fromCharCode|charCodeAt|codePointAt)\s*\(/],
      ["string escape decoding", /\b(?:unescape|escape)\s*\(/],
      ["Web Crypto usage", /\bcrypto\s*\.\s*subtle\b/],
      ["large escaped-string patterns", /(?:\\x[0-9a-f]{2}){8,}|(?:\\u[0-9a-f]{4}){8,}/i]
    ];
    for (const [name, regex] of obfuscationRules) if (regex.test(code)) result.obfuscationIndicators.push(name);

    let ast;
    try {
      ast = parseSource(code);
    } catch (error) {
      result.parseStatus = "parse_error";
      result.parseError = truncate(error.message, 400);
      // Even when AST parsing fails, recover obvious absolute URL literals and
      // keep the file in the report for manual review.
      const urls = code.match(URL_RE) || [];
      for (const url of urls) addLimited(result.endpointCandidates, { value: truncate(redactCandidate(url), 300), line: null, source: "text-scan" });
      return result;
    }

    const addEndpoint = (value, node, source) => {
      if (typeof value !== "string" || value.length < 2 || value.length > 500) return;
      const normalized = redactCandidate(value);
      if (!ENDPOINT_RE.test(normalized)) return;
      if (!/^https?:\/\//i.test(normalized) && !API_PATH_RE.test(normalized)) return;
      addLimited(result.endpointCandidates, { value: normalized, ...location(node), source });
    };

    const addRoute = (value, node) => {
      if (typeof value !== "string" || value.length < 2 || value.length > 180) return;
      if (!value.startsWith("/") || value.startsWith("//") || API_PATH_RE.test(value)) return;
      if (!/[a-z]/i.test(value)) return;
      addLimited(result.routeCandidates, { value: redactCandidate(value), ...location(node) });
    };

    const addDynamic = (kind, node, detail) => addLimited(result.dynamicCode, { kind, ...location(node), detail: truncate(detail, 240) });
    const addImport = (kind, value, node) => {
      let resolvedUrl = null;
      if (value && record.sourceUrl) {
        try { resolvedUrl = redactCandidate(new URL(value, record.sourceUrl).href); } catch (_) {}
      }
      addLimited(result.imports, { kind, value: value ? redactCandidate(value) : "non-literal/dynamic", resolvedUrl, ...location(node) });
    };

    function walk(node, parent) {
      if (!node || typeof node !== "object") return;
      if (Array.isArray(node)) {
        for (const child of node) walk(child, parent);
        return;
      }
      if (typeof node.type === "string") {
        if (node.type === "Literal" && typeof node.value === "string") {
          addEndpoint(node.value, node, "string-literal");
          addRoute(node.value, node);
          if (/^https?:\/\//i.test(node.value)) {
            try {
              const hostname = new URL(node.value).hostname;
              if (hostname) addLimited(result.networkCalls, { kind: "URL literal", hostname, value: truncate(redactCandidate(node.value), 260), ...location(node) });
            } catch (_) {}
          }
        }

        if (node.type === "ImportDeclaration" || node.type === "ExportNamedDeclaration" || node.type === "ExportAllDeclaration") {
          const value = literalString(node.source);
          if (value) addImport(node.type, value, node);
        }
        if (node.type === "ImportExpression") {
          const value = literalString(node.source);
          addImport("dynamic import()", value, node);
          if (value) addEndpoint(value, node, "dynamic-import");
        }

        if (node.type === "CallExpression") {
          const callee = node.callee;
          const name = callee?.type === "Identifier" ? callee.name : getMemberName(callee);
          const first = literalString(node.arguments?.[0]);
          if (name === "eval") addDynamic("eval()", node, first !== null ? `String literal argument (${first.length} characters); source omitted from report.` : "Argument is computed at runtime.");
          if (name === "setTimeout" || name === "setInterval") {
            if (first !== null) addDynamic(`${name}(string)`, node, `String literal argument (${first.length} characters); source omitted from report.`);
          }
          const isXhrOpen = name === "open" && callee?.type === "MemberExpression" && (node.arguments || []).length >= 2;
          if (name === "fetch" || isXhrOpen) {
            const urlArgument = name === "fetch" ? node.arguments?.[0] : node.arguments?.[1];
            const requestUrl = literalString(urlArgument);
            const method = isXhrOpen ? literalString(node.arguments?.[0]) : null;
            if (requestUrl) {
              addLimited(result.networkCalls, { kind: name === "fetch" ? "fetch()" : `XMLHttpRequest.open(${method || "method"})`, value: redactCandidate(requestUrl), ...location(node) });
              addEndpoint(requestUrl, node, "network-call");
            } else {
              addLimited(result.networkCalls, { kind: `${name}()`, value: "Computed or variable URL", ...location(node) });
            }
          }
          if (name === "importScripts") {
            for (const argument of node.arguments || []) {
              const value = literalString(argument);
              addImport("importScripts()", value, node);
              if (value) addEndpoint(value, node, "worker-import");
            }
          }
          if (name === "createObjectURL") addLimited(result.blobUsage, { kind: "URL.createObjectURL()", ...location(node), detail: "Object URL created; inspect nearby Blob construction and usage." });
          if (name === "createElement" && first?.toLowerCase() === "script") {
            addLimited(result.dynamicScripts, { kind: "document.createElement('script')", value: "Script element created; inspect src/text assignment and insertion.", ...location(node) });
          }
          if (name === "setAttribute" && first?.toLowerCase() === "src") {
            const assigned = literalString(node.arguments?.[1]);
            addLimited(result.dynamicScripts, { kind: "setAttribute('src')", value: assigned ? redactCandidate(assigned) : "Computed script/resource URL", ...location(node) });
            if (assigned) addEndpoint(assigned, node, "dynamic-script-src");
          }
          if ((name === "appendChild" || name === "insertBefore") && callee?.type === "MemberExpression") {
            addLimited(result.dynamicScripts, { kind: `${name}()`, value: "DOM node insertion; inspect whether the inserted node is a script element.", ...location(node) });
          }
          if (name === "write" && callee?.object?.type === "Identifier" && callee.object.name === "document" && /<\s*script\b/i.test(first || "")) {
            addLimited(result.dynamicScripts, { kind: "document.write(script markup)", value: "Literal script markup detected; markup omitted from report.", ...location(node) });
          }
          if (name === "atob" || name === "btoa" || name === "decodeURIComponent" || name === "decodeURI" || name === "unescape") {
            addLimited(result.obfuscationIndicators, `${name}() at line ${node.loc?.start?.line ?? "?"}`);
          }
          if (name === "register" && callee?.object?.type === "MemberExpression" && getMemberName(callee.object) === "serviceWorker") {
            addLimited(result.workers, { kind: "ServiceWorker.register()", value: first ? redactCandidate(first) : "Computed service-worker URL", ...location(node) });
          }
        }

        if (node.type === "AssignmentExpression" && node.left?.type === "MemberExpression") {
          const property = getMemberName(node.left);
          const assigned = literalString(node.right);
          if (property === "src") {
            addLimited(result.dynamicScripts, { kind: "element.src assignment", value: assigned || "Computed script/resource URL", ...location(node) });
            if (assigned) addEndpoint(assigned, node, "element-src-assignment");
          }
          if ((property === "innerHTML" || property === "outerHTML" || property === "textContent") && assigned && /<\s*script\b/i.test(assigned)) {
            addLimited(result.dynamicScripts, { kind: `${property} script markup`, value: "Literal script markup detected; markup omitted from report.", ...location(node) });
          }
        }

        if (node.type === "NewExpression") {
          const name = node.callee?.type === "Identifier" ? node.callee.name : "";
          const first = literalString(node.arguments?.[0]);
          if (name === "Function") {
            const literalArgumentCount = (node.arguments || []).filter((argument) => literalString(argument) !== null).length;
            addDynamic("new Function()", node, `${literalArgumentCount} literal argument(s); generated function source omitted from report.`);
          }
          if (name === "Blob") addLimited(result.blobUsage, { kind: "new Blob()", ...location(node), detail: "Blob constructed; inspect its parts and subsequent object-URL/worker use." });
          if (name === "Worker" || name === "SharedWorker") {
            addLimited(result.workers, { kind: `new ${name}()`, value: first ? redactCandidate(first) : "Computed worker URL", ...location(node) });
            if (first) addEndpoint(first, node, "worker-url");
          }
          if (name === "WebSocket" || name === "EventSource") {
            addLimited(result.networkCalls, { kind: `new ${name}()`, value: first ? redactCandidate(first) : "Computed URL", ...location(node) });
          }
        }

        if (node.type === "MemberExpression") {
          const property = getMemberName(node);
          const objectName = node.object?.type === "Identifier" ? node.object.name : "";
          if ((objectName === "localStorage" || objectName === "sessionStorage") && property) {
            addLimited(result.storageReferences, { kind: objectName, operation: property, ...location(node) });
          }
          if (objectName === "document" && property === "cookie") {
            addLimited(result.storageReferences, { kind: "document.cookie", operation: "read/write reference", ...location(node) });
          }
          if (objectName === "indexedDB") addLimited(result.storageReferences, { kind: "indexedDB", operation: property || "access", ...location(node) });
        }
      }

      for (const key of Object.keys(node)) {
        if (key === "loc" || key === "start" || key === "end" || key === "range") continue;
        const value = node[key];
        if (value && typeof value === "object") walk(value, node);
      }
    }

    walk(ast, null);
    result.endpointCandidates = dedupeBy(result.endpointCandidates, (item) => item.value);
    result.routeCandidates = dedupeBy(result.routeCandidates, (item) => item.value);
    result.imports = dedupeBy(result.imports, (item) => `${item.kind}|${item.value}`);
    result.authIndicators = Array.from(new Set(result.authIndicators));
    result.obfuscationIndicators = Array.from(new Set(result.obfuscationIndicators));
    result.dynamicCode = dedupeBy(result.dynamicCode, (item) => `${item.kind}|${item.line}|${item.detail}`);
    return result;
  }

  function dedupeBy(array, keyFn) {
    const seen = new Set();
    return array.filter((item) => {
      const key = keyFn(item);
      if (seen.has(key)) return false;
      seen.add(key);
      return true;
    });
  }

  async function analyzeSession(session, records) {
    const sourceRecords = records.filter((record) => ["network-script", "inline-script", "fetch-response-script", "source-map-source"].includes(record.kind));
    const files = [];
    for (const record of sourceRecords) {
      let code = "";
      try {
        code = await record.blob.text();
      } catch (error) {
        files.push({ filename: record.filename, kind: record.kind, parseStatus: "read_error", parseError: truncate(error.message) });
        continue;
      }
      files.push(analyzeFile(record, code));
    }

    const aggregate = {
      sessionId: session.id,
      rootUrl: session.rootUrl,
      createdAt: session.createdAt,
      analyzedAt: new Date().toISOString(),
      totals: {
        captures: records.length,
        uniqueHashes: new Set(records.map((record) => record.sha256)).size,
        analyzedSourceFiles: sourceRecords.length,
        parsedFiles: files.filter((file) => file.parseStatus === "parsed").length,
        parseErrors: files.filter((file) => file.parseStatus !== "parsed").length,
        endpoints: new Set(files.flatMap((file) => (file.endpointCandidates || []).map((item) => item.value))).size,
        dynamicCodeSites: files.reduce((sum, file) => sum + (file.dynamicCode?.length || 0), 0)
      },
      sessionWarnings: session.warnings || [],
      sourceMapNotes: session.mapNotes || [],
      files
    };
    return aggregate;
  }

  function reportMarkdown(report) {
    const lines = [
      "# JavaScript Collector — Static Analysis Report",
      "",
      `- **Target at capture start:** ${report.rootUrl}`,
      `- **Session:** ${report.sessionId}`,
      `- **Captured:** ${report.createdAt}`,
      `- **Analyzed:** ${report.analyzedAt}`,
      "",
      "## Summary",
      "",
      `- Captured records: ${report.totals.captures}`,
      `- Unique content hashes: ${report.totals.uniqueHashes}`,
      `- Source files analyzed: ${report.totals.analyzedSourceFiles}`,
      `- Parsed successfully: ${report.totals.parsedFiles}`,
      `- Parse errors: ${report.totals.parseErrors}`,
      `- Unique endpoint candidates: ${report.totals.endpoints}`,
      `- Dynamic-code sites: ${report.totals.dynamicCodeSites}`,
      "",
      "> This report is heuristic static analysis. Findings are investigation leads, not proof of vulnerabilities or proof that a code path executed.",
      ""
    ];

    const sections = [
      ["Dynamic code generation", "dynamicCode", (item) => `- **${item.filename}** line ${item.line ?? "?"}: ${item.kind} — \`${item.detail}\``],
      ["API and network call candidates", "networkCalls", (item) => `- **${item.filename}** line ${item.line ?? "?"}: ${item.kind} — \`${item.value}\``],
      ["Endpoint candidates", "endpointCandidates", (item) => `- **${item.filename}** line ${item.line ?? "?"}: \`${item.value}\``],
      ["Frontend route candidates", "routeCandidates", (item) => `- **${item.filename}** line ${item.line ?? "?"}: \`${item.value}\``],
      ["Module and worker imports", "imports", (item) => `- **${item.filename}** line ${item.line ?? "?"}: ${item.kind} — \`${item.value}\``],
      ["Dynamic script and DOM insertion patterns", "dynamicScripts", (item) => `- **${item.filename}** line ${item.line ?? "?"}: ${item.kind} — ${item.value}`],
      ["Worker creation", "workers", (item) => `- **${item.filename}** line ${item.line ?? "?"}: ${item.kind} — \`${item.value}\``],
      ["Blob usage", "blobUsage", (item) => `- **${item.filename}** line ${item.line ?? "?"}: ${item.kind} — ${item.detail || ""}`],
      ["Browser storage references", "storageReferences", (item) => `- **${item.filename}** line ${item.line ?? "?"}: ${item.kind} — ${item.operation}`]
    ];

    for (const [title, field, formatter] of sections) {
      const entries = report.files.flatMap((file) => (file[field] || []).map((item) => ({ ...item, filename: file.filename })));
      lines.push(`## ${title}`, "");
      if (!entries.length) lines.push("No findings in this category.", "");
      else {
        for (const item of entries.slice(0, 150)) lines.push(formatter(item));
        if (entries.length > 150) lines.push(`- … ${entries.length - 150} additional findings are available in analysis.json.`);
        lines.push("");
      }
    }

    lines.push("## Authentication and session indicators", "");
    const authRows = report.files.filter((file) => file.authIndicators?.length).map((file) => `- **${file.filename}:** ${file.authIndicators.join(", ")}`);
    lines.push(...(authRows.length ? authRows : ["No common authentication/session indicators found."]), "");

    lines.push("## Obfuscation and transformation indicators", "");
    const obfuscationRows = report.files.filter((file) => file.obfuscationIndicators?.length).map((file) => `- **${file.filename}:** ${file.obfuscationIndicators.join(", ")}`);
    lines.push(...(obfuscationRows.length ? obfuscationRows : ["No common transformation indicators found."]), "");

    lines.push("## Source maps", "");
    lines.push(...(report.sourceMapNotes.length ? report.sourceMapNotes.map((note) => `- ${note.script}: ${note.status} — ${note.mapUrl}`) : ["No source-map references were collected or resolved."]), "");

    lines.push("## Parse errors", "");
    const parseErrors = report.files.filter((file) => file.parseStatus !== "parsed");
    lines.push(...(parseErrors.length ? parseErrors.map((file) => `- **${file.filename}:** ${file.parseError || file.parseStatus}`) : ["No parse errors."]), "");

    if (report.sessionWarnings.length) {
      lines.push("## Collection warnings", "", ...report.sessionWarnings.map((warning) => `- ${warning}`), "");
    }
    return lines.join("\n");
  }

  root.JSCAnalyzer = { analyzeSession, reportMarkdown, analyzeFile };
})(typeof self !== "undefined" ? self : window);
