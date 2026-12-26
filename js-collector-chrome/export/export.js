(() => {
  "use strict";
  const $ = (id) => document.getElementById(id);
  const params = new URLSearchParams(location.search);
  const sessionId = params.get("session");
  const safe = (value) => String(value || "session").replace(/[^A-Za-z0-9._-]+/g, "_").slice(0, 70);
  const extensionPathFor = (record) => {
    const filename = safe(record.filename || "capture.js");
    switch (record.kind) {
      case "network-script": return `scripts/${filename}`;
      case "fetch-response-script": return `fetch-responses/${filename}`;
      case "inline-script": return `inline/${filename}`;
      case "source-map": return `source-maps/${filename}`;
      case "source-map-source": return `source-map-sources/${filename}`;
      default: return `other/${filename}`;
    }
  };

  function log(message) {
    $("details").textContent += `${message}\n`;
  }
  function setProgress(percent) {
    $("progress").style.width = `${Math.max(0, Math.min(100, percent))}%`;
  }

  async function run() {
    if (!sessionId) throw new Error("Missing session identifier in the export URL.");
    if (!window.JSZip || !window.JSCAnalyzer || !window.JSCDb) throw new Error("An export dependency did not load.");
    const session = await JSCDb.getSession(sessionId);
    if (!session) throw new Error("The selected session no longer exists.");
    const records = await JSCDb.getCaptures(sessionId);
    $("status").textContent = `Analyzing ${records.length} captured records…`;
    log(`Session: ${session.rootUrl}`);
    log(`Captured records: ${records.length}`);

    const report = await JSCAnalyzer.analyzeSession(session, records);
    const reportMd = JSCAnalyzer.reportMarkdown(report);
    log(`Parsed source files: ${report.totals.parsedFiles}`);
    log(`Parse errors: ${report.totals.parseErrors}`);
    log(`Endpoint candidates: ${report.totals.endpoints}`);
    log(`Dynamic-code sites: ${report.totals.dynamicCodeSites}`);

    const zip = new JSZip();
    const manifestRecords = [];
    records.forEach((record, index) => {
      if (record.blob) zip.file(extensionPathFor(record), record.blob);
      const { blob, ...metadata } = record;
      manifestRecords.push(metadata);
      if (index % 10 === 0) setProgress(8 + (index / Math.max(records.length, 1)) * 25);
    });

    const exportManifest = {
      product: "JavaScript Collector",
      version: "2.1.0",
      exportedAt: new Date().toISOString(),
      collectionSession: session,
      captureRecords: manifestRecords,
      notes: [
        "The extension collected resources from the user-selected tab while capture was enabled.",
        "Third-party script responses are included when the corresponding option was enabled.",
        "Fetch/XHR responses are included only when enabled and identified as JavaScript.",
        "Source maps are fetched only when referenced by a collected source and hosted on the same origin as that script.",
        "Static-analysis findings are heuristics and are not vulnerability verdicts."
      ]
    };
    zip.file("manifest.json", JSON.stringify(exportManifest, null, 2));
    zip.folder("analysis").file("analysis.json", JSON.stringify(report, null, 2));
    zip.folder("analysis").file("analysis.md", reportMd);
    zip.file("README.txt", [
      "JavaScript Collector export",
      "",
      "Folders:",
      "  scripts/             Network-loaded script responses",
      "  fetch-responses/     JavaScript MIME/extension responses from fetch/XHR (when enabled)",
      "  inline/              Inline and dynamically inserted inline scripts",
      "  source-maps/         Source map files discovered from sourceMappingURL comments",
      "  source-map-sources/  Embedded sourcesContent recovered from source maps",
      "  analysis/            Static analysis JSON and Markdown report",
      "",
      "Static analysis is heuristic. Review original source and application context before drawing conclusions.",
      "Captured data remains local to the browser until the user exports it."
    ].join("\n"));

    $("status").textContent = "Building ZIP archive…";
    setProgress(40);
    const blob = await zip.generateAsync(
      { type: "blob", compression: "DEFLATE", compressionOptions: { level: 5 } },
      (metadata) => setProgress(40 + metadata.percent * 0.58)
    );
    const filename = `js-collector_${safe(new URL(session.rootUrl).hostname)}_${new Date(session.createdAt).toISOString().replace(/[:.]/g, "-")}.zip`;
    const objectUrl = URL.createObjectURL(blob);
    $("status").textContent = `Archive ready (${(blob.size / 1024 / 1024).toFixed(2)} MiB). Starting download…`;
    setProgress(100);
    try {
      await chrome.downloads.download({ url: objectUrl, filename, saveAs: true });
      $("status").textContent = `Download started: ${filename}`;
    } catch (error) {
      const link = document.createElement("a");
      link.href = objectUrl;
      link.download = filename;
      link.click();
      $("status").textContent = `Download triggered. ${error.message || ""}`;
    }
    setTimeout(() => URL.revokeObjectURL(objectUrl), 60000);
  }

  run().catch((error) => {
    $("status").textContent = `Export failed: ${error.message || error}`;
    log(String(error.stack || error));
  });
})();
