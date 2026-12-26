# JavaScript Collector for Chrome (v2.1.0)

A Chrome Manifest V3 extension for collecting JavaScript resources loaded by a tab that you explicitly choose, including resources loaded after authentication, and analyzing the collected source locally.

## Main capabilities

- Capture network-loaded JavaScript from the selected tab, including third-party CDN scripts when enabled.
- Capture inline and dynamically inserted inline `<script>` elements in frames where Chrome permits the content script to run.
- Optionally capture Fetch/XHR response bodies only when the response is identified as JavaScript by MIME type or URL extension.
- Discover `sourceMappingURL` references in collected scripts.
- Fetch source maps only when they are same-origin with the JavaScript file that references them. Embedded `sourcesContent` files are extracted when present.
- Run local Acorn-based AST analysis over collected source files.
- Produce a ZIP containing source files, source maps, metadata, and static-analysis JSON/Markdown reports.
- Store collected content in the extension's local IndexedDB database. Nothing is uploaded to a remote service.

## Install in Chrome (unpacked developer installation)

1. Download and extract `js-collector-chrome.zip`.
2. Open `chrome://extensions`.
3. Enable **Developer mode**.
4. Select **Load unpacked**.
5. Choose the extracted `js-collector-chrome` folder — the folder that directly contains `manifest.json`.
6. Pin **JavaScript Collector** to the Chrome toolbar.

This is an unpacked developer installation. A distributable `.crx` or Chrome Web Store release requires Chrome's extension packaging/signing process; this source ZIP is not a signed CRX.

## Important Chrome permission and debugger behavior

This build uses `chrome.debugger` and the Chrome DevTools Protocol (CDP) `Network` domain to retrieve response bodies. Chrome requires the `debugger` permission for this. During capture, Chrome displays a debugger-attachment warning. The extension only attaches after you explicitly start capture for the selected tab, but Chrome's permission warning is broad because the debugger API is powerful.

**Do not open Chrome DevTools for the tab while capture is running.** Opening DevTools, another debugger attaching, or dismissing the debugger warning can detach the extension. The extension will mark the session as interrupted and add a warning to the session record. Stop capture before opening DevTools.

The minimum supported Chrome version is 125. This release uses debugger child-session identifiers to capture out-of-process frames and worker targets where Chrome exposes them.

## Use

1. Navigate to a website you own or are authorized to assess.
2. Log in normally, if the application requires authentication.
3. Click the JavaScript Collector toolbar button.
4. Choose capture options:
   - **Third-party scripts**: includes JavaScript served from CDNs and other origins requested by the selected tab.
   - **JavaScript fetch/XHR responses**: adds response-body retrieval for Fetch/XHR requests; only responses identified as JavaScript are saved. This is off by default to minimize overhead.
   - **Discover source maps**: follows source-map references from collected scripts. The extension fetches only same-origin maps and sends cookies only to that script's own origin.
5. Click **Start capture** to collect from the current page and future navigation in that tab, or **Start + reload tab** to arm capture and reload. Start + reload is recommended when you want resources from the beginning of a page load.
6. Use the page normally. Navigate through authenticated sections and interact with the application as needed.
7. Click the toolbar button again and choose **Stop capture**.
8. Open **Sessions and exports**, then choose **Export ZIP + Analyze**.

The capture remains associated with the selected tab. If you navigate that tab to another page while capture is active, the extension continues collecting resources requested by that tab until you stop capture or close the tab.

## Export layout

```text
js-collector_<host>_<timestamp>.zip
├── manifest.json
├── README.txt
├── scripts/                 # Network-loaded script responses
├── fetch-responses/         # JavaScript MIME/extension responses from Fetch/XHR
├── inline/                  # Inline and dynamically inserted inline scripts
├── source-maps/             # Source maps discovered from sourceMappingURL comments
├── source-map-sources/      # Sources extracted from source maps' sourcesContent
└── analysis/
    ├── analysis.json
    └── analysis.md
```

## Static analysis coverage

The Acorn-based analyzer identifies source-level leads such as:

- Static imports, exports, and dynamic imports.
- `fetch()`, common XHR `open()` calls, `importScripts()`, WebSocket, and EventSource use.
- Dynamic-code mechanisms such as `eval()`, `new Function()`, and string-based timers.
- Blob construction, object-URL creation, Web Worker/SharedWorker creation, and Service Worker registration.
- Endpoint and route string candidates.
- Browser storage references and authentication/session terminology indicators.
- Common encoding, decoding, character-code, and Web Crypto indicators.
- Source-map references and parse failures.

These are heuristic indicators, not vulnerability findings. The analysis report redacts common sensitive query-parameter values and avoids copying literal source passed to `eval()`, `new Function()`, or string-based timers into findings. Original JavaScript files are preserved verbatim for review and may themselves contain hardcoded secrets or environment configuration. The analyzer does not execute collected code or attempt to deobfuscate arbitrary scripts.

## Permissions and privacy

The extension requests HTTP/HTTPS host access because JavaScript dependencies can be served from different origins. It also requests the `debugger` permission to retrieve the selected tab's response bodies through CDP. Chrome displays a broad permission warning for this API. Although the extension can technically attach to tabs, it attaches only when you explicitly start a capture for a selected tab.

The extension does not read passwords or form fields, and it does not read live cookie, localStorage, or sessionStorage values. It does store JavaScript source verbatim; an application may itself embed configuration or sensitive literals inside a script, so review an export before sharing it. URL metadata redacts common sensitive query-parameter names. The extension does not send captured data anywhere. Collected response bodies and inline scripts are stored locally in Chrome IndexedDB until you export or delete them.

Source-map fetching is limited to the same origin as the script that references the map. This avoids forwarding the authenticated session to a different host. Cross-origin source-map references are recorded as skipped in session metadata.

The optional Fetch/XHR setting uses CDP response-body retrieval for those request types in the selected tab. This can add overhead on applications with many API requests. Leave it disabled unless needed.

Use only on systems and accounts you own or are authorized to assess. Follow the site's terms, engagement scope, and applicable laws.

## Technical notes and limitations

- This is a Chrome Manifest V3 build. It uses `chrome.debugger` + CDP Network events rather than Firefox's `webRequest.filterResponseData()` API.
- CDP response bodies are retrieved after `Network.loadingFinished`. Chrome can make a body unavailable if it has been evicted or the target detaches before retrieval; such cases are recorded as warnings. This is not a streaming copy of the response as it arrives.
- Chrome's debugger attachment may conflict with DevTools. Opening DevTools for the captured tab normally detaches the extension and interrupts capture.
- A page already loaded before capture starts may have already fetched external scripts. Use **Start + reload tab** to collect from navigation start. Inline scripts already present in the current DOM are scanned when capture starts.
- The extension only captures resources delivered to the browser. It does not bypass login, MFA, authorization, CSP, WAF, or other controls.
- Out-of-process iframe and worker targets are captured where Chrome exposes them through CDP auto-attachment. Browser-internal and unrelated background requests may not have an attributable tab session.
- A Fetch/XHR response is saved only when its MIME type or URL indicates JavaScript. Arbitrary JSON/text API payloads are not stored as source files.
- Source maps are recovered when a collected script references them. Same-origin maps are fetched; cross-origin maps are intentionally skipped. Sources without embedded `sourcesContent` are not reconstructed from mapping coordinates.
- Dynamic code assembled from server data is not reconstructed by the static analyzer. The report can identify the code path that consumes that data, but runtime values may be needed to establish the final source.
- Very large individual resources (>12 MiB) and sessions exceeding 200 MiB are skipped after limits are reached, to protect browser stability.
- Incognito capture is disabled in the manifest.

## Verification status

The package has passed JSON/manifest reference checks, JavaScript syntax checks, an Acorn analyzer smoke test, and a JSZip archive smoke test. I could not run a real Chrome end-to-end capture in the build environment because Chrome/Chromium is not installed there. Please test the first capture on a site you control before using it in a broader assessment.

## Troubleshooting

- **Could not attach debugger:** close DevTools for that tab and make sure another debugging extension or tool is not attached.
- **Capture stops unexpectedly:** check whether DevTools was opened or the debugger warning was canceled. Start a new capture after closing DevTools.
- **No network scripts captured:** use **Start + reload tab**, check that the page uses HTTP/HTTPS, and confirm that the extension is enabled for the site.
- **Third-party scripts missing:** ensure **Third-party scripts** is enabled.
- **Source map not present:** inspect `analysis.json` or `manifest.json` for `sourceMapNotes`. Cross-origin maps are intentionally skipped; maps may also be unavailable or omit `sourcesContent`.
- **Some response bodies unavailable:** retry with **Start + reload tab** and avoid opening DevTools during the session. Chrome may evict response bodies before the extension retrieves them.
- **Export fails:** close other extension tabs and retry. Large sessions need available memory and disk space.

## Third-party libraries

- Acorn 8.15.0 — MIT License. See `vendor/ACORN-LICENSE.txt`.
- JSZip 3.10.1 — MIT OR GPL-3.0-or-later. See `vendor/JSZIP-LICENSE.txt`.
