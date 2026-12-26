# Changelog

## 2.1.0 — Chrome edition
- Ported the Firefox collector UI, local IndexedDB storage, source-map extraction, Acorn analysis, session management, and ZIP export to Chrome Manifest V3.
- Replaced Firefox-only `webRequest.filterResponseData()` response capture with Chrome DevTools Protocol Network events through `chrome.debugger`.
- Added collection for Script resources and optional Fetch/XHR JavaScript responses, including third-party resources and child frame/worker targets where Chrome exposes them.
- Added explicit debugger attach/detach handling and warnings when DevTools or another debugger detaches the extension.
- Kept runtime-generated-code instrumentation out of the default collector.
