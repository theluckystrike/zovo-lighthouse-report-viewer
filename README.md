# Lighthouse Report Viewer for VS Code

Inspect Google Lighthouse JSON results (`*.lighthouse.json`, `*.lhr.json`, `*lighthouse-report*.json`), WebPageTest exports (`*.wpt.json`) and Core Web Vitals summaries (`*.vitals.json`) locally with zero network calls. Runs 100% offline in Cursor, Windsurf, VSCodium, Trae, and VS Code.

Lighthouse CI and browser performance runs write large single-line JSON files packed with category scores, Core Web Vitals timings, failing audit details and request metadata. This extension parses them statically in plain JavaScript without opening a browser viewer or uploading internal staging URLs to a third-party service.

![Lighthouse Report Viewer showing category scores, Core Web Vitals, failing audits and findings](https://github.com/theluckystrike/zovo-lighthouse-report-viewer/raw/HEAD/images/screenshot.png)

## What it opens

- Google Lighthouse JSON exports (`*.lighthouse.json`, `*.lhr.json`, `*lighthouse-report*.json`).
- WebPageTest median and run JSON captures (`*.wpt.json`).
- Core Web Vitals and CrUX p75 metric summaries (`*.vitals.json`).

## The free part

- Summary bar shows report format, tested URL, category scores, Core Web Vitals count and flagged findings.
- Main table lists every category score, Core Web Vitals metric, failing or warning audit and environment setting with timing savings and risk status.
- Audits & Vitals view isolates slow LCP/INP/TBT metrics, layout shifts (CLS) and high-impact failing audits sorted by estimated savings.
- Environment & Meta view shows Lighthouse version, form factor, throttling preset, user agent and fetch timestamp.
- Findings view flags poor category scores, slow LCP/TBT/INP, high CLS, insecure HTTP origins, leaked workstation paths and API keys or tokens in request URLs.

## The Pro tools, with 1 free try

Pro adds the audit, diff and export steps. Generate a Markdown performance and security audit for one Lighthouse or Web Vitals file or a folder, compare two reports in Markdown to spot category score or LCP/CLS/TBT regressions, or export Markdown and CSV inventories locally. Your first try of each Pro tool is free. Zovo Pro is USD 19 once, and the team licence is USD 59.

## Why not plain text

Raw Lighthouse JSON files embed megabytes of base64 filmstrip thumbnails, DOM node lists and nested audit items on a single line. Opening them in a local table viewer brings category scores, Core Web Vitals thresholds, failing audit savings and accidental token leaks to the surface immediately without sending staging data off your machine.

## More tools by Zovo

See full docs and install options at [vscode.zovo.one/extensions/zovo-lighthouse-report-viewer/](https://vscode.zovo.one/extensions/zovo-lighthouse-report-viewer/), browse Open VSX builds at [vscode.zovo.one/open-vsx/](https://vscode.zovo.one/open-vsx/), check team licensing at [vscode.zovo.one/enterprise/](https://vscode.zovo.one/enterprise/), or view [Zovo Pro](https://vscode.zovo.one/pro/).

## Related Offline Zovo Tools

- [JS Bundle & Metafile Viewer](https://open-vsx.org/extension/zovo/zovo-bundle-stats-viewer)
- [Chrome Trace & Perf Viewer](https://open-vsx.org/extension/zovo/zovo-chrome-trace-viewer)
- [HAR Archive Viewer](https://open-vsx.org/extension/zovo/zovo-har-viewer)
