'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');

const {
  parseLighthouseReport,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildInventoryMarkdown,
  buildInventoryCsv,
} = require('../src/lighthousereport');
const { LighthouseReportViewModel } = require('../src/view');
const { editorHtml, csp } = require('../src/html');

test('parses Lighthouse JSON with poor score, slow LCP, high CLS, high TBT, secret and local path', () => {
  const sample = fs.readFileSync(path.join(__dirname, '..', 'samples', 'storefront.lighthouse.json'));
  const parsed = parseLighthouseReport(sample, 'storefront.lighthouse.json');
  assert.equal(parsed.meta.format, 'Lighthouse v12.2.1');
  assert.ok(parsed.stats.findingErrors >= 4);
  assert.ok(parsed.findings.some((f) => f.rule === 'poor-category-score'));
  assert.ok(parsed.findings.some((f) => f.rule === 'slow-lcp'));
  assert.ok(parsed.findings.some((f) => f.rule === 'high-cls'));
  assert.ok(parsed.findings.some((f) => f.rule === 'high-tbt'));
  assert.ok(parsed.findings.some((f) => f.rule === 'embedded-secret'));
  assert.ok(parsed.findings.some((f) => f.rule === 'local-path-leak'));
  assert.ok(parsed.findings.some((f) => f.rule === 'insecure-http-url'));
});

test('parses Core Web Vitals JSON and flags INP warning', () => {
  const sample = fs.readFileSync(path.join(__dirname, '..', 'samples', 'checkout.vitals.json'));
  const parsed = parseLighthouseReport(sample, 'checkout.vitals.json');
  assert.equal(parsed.meta.format, 'Core Web Vitals JSON');
  assert.ok(parsed.findings.some((f) => f.rule === 'high-inp' && f.severity === 'warning'));
  assert.equal(parsed.stats.findingErrors, 0);
});

test('view model filters by text, kind and findings and returns detail', () => {
  const sample = fs.readFileSync(path.join(__dirname, '..', 'samples', 'storefront.lighthouse.json'));
  const parsed = parseLighthouseReport(sample, 'storefront.lighthouse.json');
  const vm = new LighthouseReportViewModel(parsed, 'storefront.lighthouse.json', sample.length);
  assert.ok(vm.totalCount() >= 8);
  const fCount = vm.setFilter({ kind: 'findings' });
  assert.ok(fCount >= 4);
  const qCount = vm.setFilter({ text: 'largest contentful' });
  assert.equal(qCount, 1);
  const detail = vm.detail(vm.rows(0, 10)[0].index);
  assert.ok(detail && detail.attrs && detail.findings.length >= 1);
});

test('builds audit, diff and CSV/Markdown inventories', () => {
  const leftBuf = fs.readFileSync(path.join(__dirname, '..', 'samples', 'storefront.lighthouse.json'));
  const rightBuf = fs.readFileSync(path.join(__dirname, '..', 'samples', 'checkout.vitals.json'));
  const left = parseLighthouseReport(leftBuf, 'storefront.lighthouse.json');
  const right = parseLighthouseReport(rightBuf, 'checkout.vitals.json');
  const audit = buildAuditMarkdown([{ fileName: 'storefront.lighthouse.json', parsed: left }]);
  assert.match(audit, /Lighthouse & Core Web Vitals Offline Audit/);
  assert.match(audit, /embedded-secret/);
  const diff = buildDiffMarkdown('storefront.lighthouse.json', left, 'checkout.vitals.json', right);
  assert.match(diff, /Lighthouse Report Comparison/);
  const invMd = buildInventoryMarkdown(left, 'storefront.lighthouse.json');
  assert.match(invMd, /Lighthouse Inventory/);
  const invCsv = buildInventoryCsv(left);
  assert.match(invCsv, /^badge,name,scope,value,score,risk,errors,warnings/);
});

test('html CSP locks down scripts and styles with nonce', () => {
  const policy = csp('vscode-webview://test', 'abc123');
  assert.match(policy, /default-src 'none'/);
  assert.match(policy, /script-src 'nonce-abc123'/);
  const html = editorHtml({ cspSource: 'vscode-webview://test', script: 'v.js', styleUri: 'v.css', title: 'test.lighthouse.json', nonce: 'abc123' });
  assert.match(html, /nonce="abc123"/);
});
