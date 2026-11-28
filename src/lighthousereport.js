'use strict';
// Offline parser and auditor for Lighthouse JSON, WebPageTest JSON and Core Web Vitals JSON.

const SECRET_RE = /(?:sk_(?:live|test)_[0-9a-zA-Z]{16,}|ghp_[0-9a-zA-Z]{20,}|AKIA[0-9A-Z]{16}|eyJ[a-zA-Z0-9_-]{12,}\.[a-zA-Z0-9_-]{12,}\.[a-zA-Z0-9_-]{8,}|(?:api[_-]?key|access[_-]?token|client[_-]?secret|auth[_-]?token|password)\s*[=:]\s*["']?[A-Za-z0-9._~+/=-]{8,}|Bearer\s+[A-Za-z0-9._~+/=-]{12,})/i;
const LOCAL_PATH_RE = /(?:\/Users\/[A-Za-z0-9._-]+\/|\/home\/[A-Za-z0-9._-]+\/|[A-Z]:\\Users\\[A-Za-z0-9._-]+\\)/;
const INSECURE_HTTP_RE = /^http:\/\/(?!localhost\b|127\.0\.0\.1\b|\[::1\])/i;

function fmtMs(ms) {
  if (!Number.isFinite(ms)) return 'n/a';
  if (ms >= 1000) return `${(ms / 1000).toFixed(2)} s`;
  return `${Math.round(ms)} ms`;
}

function fmtBytes(bytes) {
  if (!Number.isFinite(bytes)) return 'n/a';
  if (bytes >= 1048576) return `${(bytes / 1048576).toFixed(2)} MB`;
  if (bytes >= 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${Math.round(bytes)} B`;
}

function scorePct(score) {
  if (score == null || !Number.isFinite(Number(score))) return null;
  const n = Number(score);
  return n <= 1 ? Math.round(n * 100) : Math.round(n);
}

function scanStringsForLeaks(obj, scope, findings) {
  const raw = typeof obj === 'string' ? obj : JSON.stringify(obj || '');
  if (!raw) return;
  if (SECRET_RE.test(raw)) {
    findings.push({
      severity: 'error',
      rule: 'embedded-secret',
      scope,
      message: `Possible API key, Bearer token or secret found in ${scope}. Redact before sharing report.`,
    });
  }
  if (LOCAL_PATH_RE.test(raw)) {
    findings.push({
      severity: 'warning',
      rule: 'local-path-leak',
      scope,
      message: `Workstation file path detected in ${scope}. Strip local paths before committing CI artifacts.`,
    });
  }
}

function makeRow({ index, line, name, scope, kind, badge, value, scoreText, attrs, rawObj, findings }) {
  const f = findings || [];
  const errorCount = f.filter((x) => x.severity === 'error').length;
  const warningCount = f.filter((x) => x.severity === 'warning').length;
  const risk = errorCount > 0 ? 'error' : warningCount > 0 ? 'warning' : 'ok';
  const security = errorCount > 0
    ? `${errorCount} error${errorCount > 1 ? 's' : ''}`
    : warningCount > 0
      ? `${warningCount} warning${warningCount > 1 ? 's' : ''}`
      : 'ok';
  return {
    index,
    line,
    name,
    scope,
    kind,
    badge,
    value,
    scoreText: scoreText || '—',
    risk,
    security,
    errorCount,
    warningCount,
    findings: f,
    attrs: attrs || {},
    raw: JSON.stringify(rawObj, null, 2).slice(0, 4000),
  };
}

function parseLighthouseLhr(data, fileName) {
  const rows = [];
  const hotspots = [];
  const runtime = [];
  const allFindings = [];
  let idx = 0;

  const targetUrl = data.finalDisplayedUrl || data.finalUrl || data.requestedUrl || fileName;
  const lhVer = data.lighthouseVersion || 'unknown';
  const formFactor = (data.configSettings && data.configSettings.formFactor) || 'mobile';

  // 1. Category scores
  const categories = data.categories && typeof data.categories === 'object' ? data.categories : {};
  for (const [catId, cat] of Object.entries(categories)) {
    if (!cat || typeof cat !== 'object') continue;
    const pct = scorePct(cat.score);
    const f = [];
    if (pct !== null && pct < 50) {
      f.push({ severity: 'error', rule: 'poor-category-score', scope: catId, message: `${cat.title || catId} score is ${pct}/100 (poor, below 50).` });
    } else if (pct !== null && pct < 90) {
      f.push({ severity: 'warning', rule: 'needs-improvement-score', scope: catId, message: `${cat.title || catId} score is ${pct}/100 (below 90).` });
    }
    const row = makeRow({
      index: idx,
      line: idx + 1,
      name: cat.title || catId,
      scope: `category:${catId}`,
      kind: 'hotspot',
      badge: 'CAT',
      value: pct !== null ? `${pct}/100` : 'n/a',
      scoreText: pct !== null ? `${pct}` : 'n/a',
      attrs: { Category: cat.title || catId, ID: catId, Score: pct !== null ? `${pct}/100` : 'n/a', Audits: Array.isArray(cat.auditRefs) ? cat.auditRefs.length : 0 },
      rawObj: { id: catId, title: cat.title, score: cat.score },
      findings: f,
    });
    rows.push(row);
    hotspots.push(row);
    allFindings.push(...f);
    idx += 1;
  }

  // 2. Audits & Core Web Vitals
  const audits = data.audits && typeof data.audits === 'object' ? data.audits : {};
  const cwvKeys = new Set([
    'largest-contentful-paint',
    'cumulative-layout-shift',
    'total-blocking-time',
    'interaction-to-next-paint',
    'first-contentful-paint',
    'speed-index',
    'server-response-time',
  ]);

  const auditEntries = Object.entries(audits)
    .filter(([, a]) => a && typeof a === 'object')
    .sort(([, a], [, b]) => {
      const sa = a.score == null ? 1 : Number(a.score);
      const sb = b.score == null ? 1 : Number(b.score);
      if (sa !== sb) return sa - sb;
      const msA = (a.details && a.details.overallSavingsMs) || 0;
      const msB = (b.details && b.details.overallSavingsMs) || 0;
      return msB - msA;
    });

  for (const [auditId, audit] of auditEntries) {
    const isCwv = cwvKeys.has(auditId);
    const pct = scorePct(audit.score);
    const numVal = Number(audit.numericValue);
    const savingsMs = audit.details && Number(audit.details.overallSavingsMs) || 0;
    const savingsBytes = audit.details && Number(audit.details.overallSavingsBytes) || 0;
    const f = [];

    if (auditId === 'largest-contentful-paint' && Number.isFinite(numVal)) {
      if (numVal > 4000) f.push({ severity: 'error', rule: 'slow-lcp', scope: auditId, message: `LCP is ${fmtMs(numVal)} (poor, > 4.0 s).` });
      else if (numVal > 2500) f.push({ severity: 'warning', rule: 'slow-lcp', scope: auditId, message: `LCP is ${fmtMs(numVal)} (needs improvement, > 2.5 s).` });
    } else if (auditId === 'cumulative-layout-shift' && Number.isFinite(numVal)) {
      if (numVal > 0.25) f.push({ severity: 'error', rule: 'high-cls', scope: auditId, message: `CLS is ${numVal.toFixed(3)} (poor, > 0.25).` });
      else if (numVal > 0.1) f.push({ severity: 'warning', rule: 'high-cls', scope: auditId, message: `CLS is ${numVal.toFixed(3)} (needs improvement, > 0.10).` });
    } else if (auditId === 'total-blocking-time' && Number.isFinite(numVal)) {
      if (numVal > 600) f.push({ severity: 'error', rule: 'high-tbt', scope: auditId, message: `TBT is ${fmtMs(numVal)} (poor, > 600 ms).` });
      else if (numVal > 200) f.push({ severity: 'warning', rule: 'high-tbt', scope: auditId, message: `TBT is ${fmtMs(numVal)} (needs improvement, > 200 ms).` });
    } else if (auditId === 'interaction-to-next-paint' && Number.isFinite(numVal)) {
      if (numVal > 500) f.push({ severity: 'error', rule: 'high-inp', scope: auditId, message: `INP is ${fmtMs(numVal)} (poor, > 500 ms).` });
      else if (numVal > 200) f.push({ severity: 'warning', rule: 'high-inp', scope: auditId, message: `INP is ${fmtMs(numVal)} (needs improvement, > 200 ms).` });
    } else if (pct !== null && pct < 50 && (savingsMs >= 500 || savingsBytes >= 102400)) {
      f.push({
        severity: 'error',
        rule: 'high-impact-audit',
        scope: auditId,
        message: `${audit.title || auditId} failed (score ${pct}) with potential savings of ${savingsMs ? fmtMs(savingsMs) : fmtBytes(savingsBytes)}.`,
      });
    } else if (pct !== null && pct < 90 && (savingsMs >= 150 || savingsBytes >= 51200 || audit.scoreDisplayMode === 'binary')) {
      f.push({
        severity: 'warning',
        rule: 'failing-audit',
        scope: auditId,
        message: `${audit.title || auditId} scored ${pct}/100${savingsMs ? ` (est. savings ${fmtMs(savingsMs)})` : ''}.`,
      });
    }

    scanStringsForLeaks(audit, `audit:${auditId}`, f);

    const displayVal = audit.displayValue
      || (savingsMs ? `Save ${fmtMs(savingsMs)}` : savingsBytes ? `Save ${fmtBytes(savingsBytes)}` : Number.isFinite(numVal) ? String(Math.round(numVal * 1000) / 1000) : '—');

    const row = makeRow({
      index: idx,
      line: idx + 1,
      name: audit.title || auditId,
      scope: isCwv ? 'core-web-vitals' : `audit:${auditId}`,
      kind: 'hotspot',
      badge: isCwv ? 'CWV' : 'AUD',
      value: displayVal,
      scoreText: pct !== null ? `${pct}` : 'info',
      attrs: {
        Audit: auditId,
        Title: audit.title || auditId,
        Score: pct !== null ? `${pct}/100` : 'informative',
        Value: displayVal,
        ...(savingsMs ? { 'Est. Time Savings': fmtMs(savingsMs) } : {}),
        ...(savingsBytes ? { 'Est. Byte Savings': fmtBytes(savingsBytes) } : {}),
      },
      rawObj: { id: auditId, title: audit.title, score: audit.score, displayValue: audit.displayValue, numericValue: audit.numericValue },
      findings: f,
    });
    rows.push(row);
    hotspots.push(row);
    allFindings.push(...f);
    idx += 1;
  }

  // 3. Environment & URL metadata
  const envEntries = [
    ['Requested URL', data.requestedUrl || 'n/a', 'url'],
    ['Final URL', data.finalDisplayedUrl || data.finalUrl || 'n/a', 'url'],
    ['Lighthouse Version', lhVer, 'environment'],
    ['Form Factor', formFactor, 'configSettings'],
    ['Fetch Time', data.fetchTime || 'n/a', 'environment'],
    ['User Agent', (data.environment && data.environment.networkUserAgent) || data.userAgent || 'n/a', 'environment'],
  ];

  for (const [k, v, scope] of envEntries) {
    const f = [];
    if (scope === 'url' && typeof v === 'string' && INSECURE_HTTP_RE.test(v)) {
      f.push({ severity: 'warning', rule: 'insecure-http-url', scope: k, message: `${k} uses unencrypted HTTP (${v}).` });
    }
    scanStringsForLeaks(v, `env:${k}`, f);
    const row = makeRow({
      index: idx,
      line: idx + 1,
      name: k,
      scope,
      kind: 'runtime',
      badge: 'ENV',
      value: String(v),
      scoreText: '—',
      attrs: { Field: k, Value: String(v) },
      rawObj: { [k]: v },
      findings: f,
    });
    rows.push(row);
    runtime.push(row);
    allFindings.push(...f);
    idx += 1;
  }

  return {
    meta: { format: `Lighthouse v${lhVer}`, targetUrl, formFactor },
    totalLines: rows.length,
    rows,
    hotspots,
    runtime,
    findings: allFindings,
    stats: {
      rowCount: rows.length,
      hotspotCount: hotspots.length,
      runtimeCount: runtime.length,
      findingErrors: allFindings.filter((x) => x.severity === 'error').length,
      findingWarnings: allFindings.filter((x) => x.severity === 'warning').length,
    },
  };
}

function parseVitalsOrWpt(data, fileName) {
  const rows = [];
  const hotspots = [];
  const runtime = [];
  const allFindings = [];
  let idx = 0;

  const isWpt = Boolean(data.data && data.data.median && data.data.median.firstView);
  const fv = isWpt ? data.data.median.firstView : null;
  const targetUrl = (isWpt && (data.data.url || fv.URL)) || data.url || data.origin || fileName;
  const format = isWpt ? 'WebPageTest JSON' : 'Core Web Vitals JSON';

  const metrics = [];
  if (isWpt) {
    if (fv['chromeUserTiming.LargestContentfulPaint'] != null) metrics.push({ id: 'LCP', value: Number(fv['chromeUserTiming.LargestContentfulPaint']), unit: 'ms' });
    if (fv['chromeUserTiming.CumulativeLayoutShift'] != null) metrics.push({ id: 'CLS', value: Number(fv['chromeUserTiming.CumulativeLayoutShift']), unit: 'score' });
    if (fv.TotalBlockingTime != null) metrics.push({ id: 'TBT', value: Number(fv.TotalBlockingTime), unit: 'ms' });
    if (fv.TTFB != null) metrics.push({ id: 'TTFB', value: Number(fv.TTFB), unit: 'ms' });
    if (fv.SpeedIndex != null) metrics.push({ id: 'SpeedIndex', value: Number(fv.SpeedIndex), unit: 'ms' });
    if (fv.bytesIn != null) metrics.push({ id: 'TotalBytes', value: Number(fv.bytesIn), unit: 'bytes' });
  } else {
    const rawList = Array.isArray(data.metrics)
      ? data.metrics
      : Object.entries(data.metrics || data).filter(([k, v]) => typeof v === 'number' || (v && typeof v === 'object' && (v.p75 != null || v.value != null))).map(([k, v]) => ({
        id: k,
        value: typeof v === 'number' ? v : Number(v.p75 != null ? v.p75 : v.value),
        unit: (v && v.unit) || (k.toUpperCase() === 'CLS' ? 'score' : 'ms'),
      }));
    for (const m of rawList) {
      metrics.push({ id: String(m.name || m.id || 'metric'), value: Number(m.p75 != null ? m.p75 : m.value), unit: m.unit || (String(m.name || m.id).toUpperCase() === 'CLS' ? 'score' : 'ms') });
    }
  }

  for (const m of metrics) {
    const f = [];
    const upper = m.id.toUpperCase();
    if (upper === 'LCP' && m.value > 4000) f.push({ severity: 'error', rule: 'slow-lcp', scope: m.id, message: `LCP is ${fmtMs(m.value)} (> 4.0 s).` });
    else if (upper === 'LCP' && m.value > 2500) f.push({ severity: 'warning', rule: 'slow-lcp', scope: m.id, message: `LCP is ${fmtMs(m.value)} (> 2.5 s).` });
    if (upper === 'CLS' && m.value > 0.25) f.push({ severity: 'error', rule: 'high-cls', scope: m.id, message: `CLS is ${m.value.toFixed(3)} (> 0.25).` });
    else if (upper === 'CLS' && m.value > 0.1) f.push({ severity: 'warning', rule: 'high-cls', scope: m.id, message: `CLS is ${m.value.toFixed(3)} (> 0.10).` });
    if (upper === 'INP' && m.value > 500) f.push({ severity: 'error', rule: 'high-inp', scope: m.id, message: `INP is ${fmtMs(m.value)} (> 500 ms).` });
    else if (upper === 'INP' && m.value > 200) f.push({ severity: 'warning', rule: 'high-inp', scope: m.id, message: `INP is ${fmtMs(m.value)} (> 200 ms).` });
    if (upper === 'TBT' && m.value > 600) f.push({ severity: 'error', rule: 'high-tbt', scope: m.id, message: `TBT is ${fmtMs(m.value)} (> 600 ms).` });
    else if (upper === 'TBT' && m.value > 200) f.push({ severity: 'warning', rule: 'high-tbt', scope: m.id, message: `TBT is ${fmtMs(m.value)} (> 200 ms).` });

    const disp = m.unit === 'bytes' ? fmtBytes(m.value) : m.unit === 'score' ? m.value.toFixed(3) : fmtMs(m.value);
    const row = makeRow({
      index: idx,
      line: idx + 1,
      name: m.id,
      scope: 'core-web-vitals',
      kind: 'hotspot',
      badge: 'CWV',
      value: disp,
      scoreText: f.length ? f[0].severity : 'good',
      attrs: { Metric: m.id, Value: disp, Unit: m.unit },
      rawObj: m,
      findings: f,
    });
    rows.push(row);
    hotspots.push(row);
    allFindings.push(...f);
    idx += 1;
  }

  const metaFindings = [];
  if (typeof targetUrl === 'string' && INSECURE_HTTP_RE.test(targetUrl)) {
    metaFindings.push({ severity: 'warning', rule: 'insecure-http-url', scope: 'url', message: `Target URL uses unencrypted HTTP (${targetUrl}).` });
  }
  scanStringsForLeaks(data, 'report', metaFindings);
  const envRow = makeRow({
    index: idx,
    line: idx + 1,
    name: 'Target URL',
    scope: 'environment',
    kind: 'runtime',
    badge: 'ENV',
    value: String(targetUrl),
    scoreText: '—',
    attrs: { Format: format, Target: String(targetUrl) },
    rawObj: { format, targetUrl },
    findings: metaFindings,
  });
  rows.push(envRow);
  runtime.push(envRow);
  allFindings.push(...metaFindings);

  return {
    meta: { format, targetUrl, formFactor: data.formFactor || 'mobile' },
    totalLines: rows.length,
    rows,
    hotspots,
    runtime,
    findings: allFindings,
    stats: {
      rowCount: rows.length,
      hotspotCount: hotspots.length,
      runtimeCount: runtime.length,
      findingErrors: allFindings.filter((x) => x.severity === 'error').length,
      findingWarnings: allFindings.filter((x) => x.severity === 'warning').length,
    },
  };
}

function parseLighthouseReport(input, fileName = 'report.lighthouse.json') {
  const text = Buffer.isBuffer(input) ? input.toString('utf8') : String(input || '');
  if (!text.trim()) throw new Error('Empty JSON file.');
  let data;
  try {
    data = JSON.parse(text);
  } catch (e) {
    throw new Error(`Invalid JSON in ${fileName}: ${e.message}`);
  }
  if (!data || typeof data !== 'object') throw new Error('Expected a JSON object for Lighthouse or Web Vitals report.');
  if (data.categories || data.audits || data.lighthouseVersion) {
    return parseLighthouseLhr(data, fileName);
  }
  return parseVitalsOrWpt(data, fileName);
}

function buildAuditMarkdown(entries) {
  const lines = ['# Lighthouse & Core Web Vitals Offline Audit', ''];
  for (const { fileName, parsed } of entries) {
    lines.push(`## ${fileName}`);
    lines.push(`- Format: ${parsed.meta.format}`);
    lines.push(`- Target: ${parsed.meta.targetUrl}`);
    lines.push(`- Audits & Vitals: ${parsed.stats.hotspotCount} | Errors: ${parsed.stats.findingErrors} | Warnings: ${parsed.stats.findingWarnings}`);
    lines.push('');
    if (parsed.findings.length) {
      lines.push('| Severity | Rule | Scope | Message |');
      lines.push('| --- | --- | --- | --- |');
      for (const f of parsed.findings) {
        lines.push(`| ${f.severity.toUpperCase()} | \`${f.rule}\` | ${f.scope} | ${f.message.replace(/\|/g, '\\|')} |`);
      }
      lines.push('');
    } else {
      lines.push('No performance or security findings flagged.', '');
    }
  }
  return lines.join('\n');
}

function buildDiffMarkdown(leftName, left, rightName, right) {
  const lines = [
    '# Lighthouse Report Comparison',
    '',
    `- Baseline: \`${leftName}\` (${left.meta.format}, ${left.stats.findingErrors} errors, ${left.stats.findingWarnings} warnings)`,
    `- Candidate: \`${rightName}\` (${right.meta.format}, ${right.stats.findingErrors} errors, ${right.stats.findingWarnings} warnings)`,
    '',
    '| Entry | Baseline | Candidate | Status |',
    '| --- | --- | --- | --- |',
  ];
  const leftMap = new Map(left.hotspots.map((h) => [h.name, h]));
  const rightMap = new Map(right.hotspots.map((h) => [h.name, h]));
  const names = new Set([...leftMap.keys(), ...rightMap.keys()]);
  for (const name of names) {
    const a = leftMap.get(name);
    const b = rightMap.get(name);
    const av = a ? a.value : '—';
    const bv = b ? b.value : '—';
    const status = !a ? 'Added' : !b ? 'Removed' : av === bv ? 'Unchanged' : 'Changed';
    lines.push(`| ${name.replace(/\|/g, '\\|')} | ${av} | ${bv} | ${status} |`);
  }
  lines.push('');
  return lines.join('\n');
}

function buildInventoryMarkdown(parsed, fileName) {
  const lines = [
    `# Lighthouse Inventory: ${fileName}`,
    '',
    `- Format: ${parsed.meta.format}`,
    `- Target: ${parsed.meta.targetUrl}`,
    `- Total entries: ${parsed.stats.rowCount}`,
    '',
    '| Badge | Name | Scope | Value | Risk |',
    '| --- | --- | --- | --- | --- |',
  ];
  for (const r of parsed.rows) {
    lines.push(`| ${r.badge} | ${r.name.replace(/\|/g, '\\|')} | ${r.scope} | ${String(r.value).replace(/\|/g, '\\|')} | ${r.risk} |`);
  }
  lines.push('');
  return lines.join('\n');
}

function csvCell(v) {
  const s = String(v == null ? '' : v);
  return /[",\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

function buildInventoryCsv(parsed) {
  const lines = ['badge,name,scope,value,score,risk,errors,warnings'];
  for (const r of parsed.rows) {
    lines.push([r.badge, r.name, r.scope, r.value, r.scoreText, r.risk, r.errorCount, r.warningCount].map(csvCell).join(','));
  }
  return `${lines.join('\n')}\n`;
}

module.exports = {
  parseLighthouseReport,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildInventoryMarkdown,
  buildInventoryCsv,
};
