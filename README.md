### CognitivTrust – Secure Coding Assistant (VS Code Extension)

CognitivTrust enriches AI prompts with security requirements and scans code in real time using Semgrep to detect and help fix security anti-patterns.

### Features

- Prompt enrichment (copies enriched prompt to clipboard)
- Real-time Semgrep scans on typing (debounced) and on save
- Diagnostics surfaced inline with Quick Fix actions
- One-click auto-fix for hardcoded secrets → replace with `process.env.SECRET`
- Sample rules: hardcoded secrets and Express routes missing auth middleware

### Requirements

- VS Code 1.85+
- Node.js 18+
- Semgrep installed and on PATH (or configure path in settings)

### Setup

1) Install deps:
```bash
npm install
```
2) Build:
```bash
npm run compile
```
3) Run Extension Host: press F5 in VS Code

### Usage

- Command: "CognitivTrust: Enrich AI Prompt with Security" on selected text or whole file. Enriched text is copied to clipboard.
- Scans: Edits and saves trigger scans of the active file. Findings appear as diagnostics.
- Quick Fix: For `hardcoded-secret`, use the lightbulb to replace literal secret with `process.env.SECRET`.

### Settings

- `cognitivtrust.semgrepPath` – path to Semgrep executable
- `cognitivtrust.enableTypingScan` – scan on typing (default true)
- `cognitivtrust.typingDebounceMs` – debounce ms (default 800)
- `cognitivtrust.enableSaveScan` – scan on save (default true)

### Semgrep Rules

Rules located in `resources/semgrep-rules/`:
- `hardcoded-secrets.yaml`
- `express-missing-auth.yaml`

### Demo Script (≤5 min)

1) Enrich a natural-language prompt
2) Type a hardcoded API key; apply Quick Fix
3) Add an Express route without auth; see diagnostic suggestion

### Design Summary

- Activation: on typing (debounced) and on save
- Scanning: runs Semgrep `--json`, filters to current file, maps to diagnostics
- Autofix: regex replacement of quoted secret with `process.env.SECRET`
- Prompt enrichment: appends curated security checklist
- Extensibility: add rules in `resources/semgrep-rules/`, support more languages and auto-fixes

### Packaging

```bash
# optional
vsce package
```

### License

MIT


