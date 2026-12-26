const assert = require('node:assert/strict');
global.self = global;
global.acorn = require('../vendor/acorn.js');
require('../lib/analyzer.js');

const source = `
import api from './api-client.js';
const endpoint = '/api/v2/profile';
fetch(endpoint);
const xhr = new XMLHttpRequest();
xhr.open('POST', '/api/auth/session');
const dynamic = new Function('return 1');
eval(atob('Y29uc29sZS5sb2coMSk='));
const worker = new Worker('/workers/telemetry.js');
const script = document.createElement('script');
script.src = '/assets/lazy-module.js';
document.head.appendChild(script);
const blob = new Blob(['console.log(1)'], { type: 'text/javascript' });
localStorage.getItem('access_token');
//# sourceMappingURL=app.js.map
`;
const result = JSCAnalyzer.analyzeFile({
  id: 'fixture', filename: 'fixture.js', kind: 'network-script',
  sourceUrl: 'https://example.test/assets/app.js', sha256: 'fixture-hash', byteLength: source.length
}, source);

assert.equal(result.parseStatus, 'parsed');
assert.ok(result.imports.some((item) => item.value === './api-client.js'));
assert.ok(result.endpointCandidates.some((item) => item.value === '/api/v2/profile'));
assert.ok(result.endpointCandidates.some((item) => item.value === '/api/auth/session'));
assert.ok(result.dynamicCode.some((item) => item.kind === 'new Function()'));
assert.ok(result.dynamicCode.some((item) => item.kind === 'eval()'));
assert.ok(result.workers.some((item) => item.kind === 'new Worker()'));
assert.ok(result.dynamicScripts.some((item) => item.kind === "document.createElement('script')"));
assert.ok(result.blobUsage.some((item) => item.kind === 'new Blob()'));
assert.ok(result.storageReferences.some((item) => item.kind === 'localStorage'));
assert.ok(result.sourceMapReferences.includes('app.js.map'));

const sensitiveSource = `
fetch("https://example.test/api/profile?access_token=super-secret&view=full#private-fragment");
eval("console.log('generated-secret-source')");
new Function("return 'generated-function-secret'");
//# sourceMappingURL=https://example.test/app.js.map?signature=map-secret
`;
const sensitiveResult = JSCAnalyzer.analyzeFile({
  id: 'sensitive-fixture', filename: 'sensitive.js', kind: 'network-script',
  sourceUrl: 'https://example.test/app.js', sha256: 'sensitive-hash', byteLength: sensitiveSource.length
}, sensitiveSource);
const reportText = JSON.stringify(sensitiveResult);
assert.ok(reportText.includes('REDACTED'));
assert.ok(!reportText.includes('super-secret'));
assert.ok(!reportText.includes('private-fragment'));
assert.ok(!reportText.includes('generated-secret-source'));
assert.ok(!reportText.includes('generated-function-secret'));
assert.ok(!reportText.includes('map-secret'));
console.log('Analyzer smoke test passed (including report redaction).');
