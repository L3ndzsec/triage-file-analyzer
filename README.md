```
███████╗██╗██╗     ███████╗    ████████╗██████╗ ██╗ █████╗  ██████╗ ███████╗
██╔════╝██║██║     ██╔════╝    ╚══██╔══╝██╔══██╗██║██╔══██╗██╔════╝ ██╔════╝
█████╗  ██║██║     █████╗         ██║   ██████╔╝██║███████║██║  ███╗█████╗  
██╔══╝  ██║██║     ██╔══╝         ██║   ██╔══██╗██║██╔══██║██║   ██║██╔══╝  
██║     ██║███████╗███████╗       ██║   ██║  ██║██║██║  ██║╚██████╔╝███████╗
╚═╝     ╚═╝╚══════╝╚══════╝       ╚═╝   ╚═╝  ╚═╝╚═╝╚═╝  ╚═╝ ╚═════╝ ╚══════╝

 █████╗ ███╗   ██╗ █████╗ ██╗  ██╗   ██╗███████╗███████╗██████╗ 
██╔══██╗████╗  ██║██╔══██╗██║  ╚██╗ ██╔╝╚══███╔╝██╔════╝██╔══██╗
███████║██╔██╗ ██║███████║██║   ╚████╔╝   ███╔╝ █████╗  ██████╔╝
██╔══██║██║╚██╗██║██╔══██║██║    ╚██╔╝   ███╔╝  ██╔══╝  ██╔══██╗
██║  ██║██║ ╚████║██║  ██║███████╗██║   ███████╗███████╗██║  ██║
╚═╝  ╚═╝╚═╝  ╚═══╝╚═╝  ╚═╝╚══════╝╚═╝   ╚══════╝╚══════╝╚═╝  ╚═╝
```

# File Triage Analyzer

File Triage Analyzer is a static, browser-only web application for defensive triage of Windows PE binaries, PDF files, and Microsoft Office documents. It identifies suspicious characteristics without uploading, executing, or opening the selected file in its native application.

The analyzer does **not** trust filename extensions. A PE executable named `sample.dat`, a PDF named `invoice.bin`, or an Office document named `report.tmp` is routed according to signatures and confirmed internal structure.

## Run locally on Windows 11

1. Double-click `Start.bat`.
2. The launcher starts a static server on `http://localhost:8686` and opens the page in Google Chrome. If Chrome is unavailable, it uses the Windows default browser.
3. Keep the server window open while using the application. Press Ctrl-C or close that window to stop it.

The launcher checks for `py -3`, `python`, and then Node.js. Python is used only as a static file server through `python -m http.server`. It does not create a virtual environment or install any packages. The Node.js fallback in `server.js` also has no package dependencies.

Do not open `index.html` through `file://`; use `Start.bat` so browser security features such as Web Crypto work consistently.

## Static hosting

The project can be deployed unchanged to a static host:

- **Netlify:** deploy this folder. `netlify.toml` publishes the project root and adds defensive response headers.
- **GitHub Pages:** publish the project root or a Pages branch. `.nojekyll` disables Jekyll processing.
- **Any static server:** serve `index.html` and the `assets` directory over HTTPS.

There is no Python application backend, serverless function, upload API, database, package installation, CDN, remote font, analytics request, or runtime Internet dependency. The static server delivers files; the browser performs the analysis.

## Browser analysis workflow

1. The browser reads the selected file with `File.arrayBuffer()`.
2. JavaScript detects PE, PDF, OOXML, or OLE structures from bytes and internal metadata.
3. The appropriate browser-side parser extracts static characteristics.
4. SHA-256 is calculated with the browser Web Crypto API.
5. Findings and the transparent suspicion score are rendered locally.
6. **Clear** releases the in-memory references and fully resets the report.

Use **Export JSON** to save a completed report. Use **Import JSON Report** to restore a report previously exported by this application; imported data is validated, its suspicion score is recomputed from the findings, and the interface clearly identifies that the file itself was not reanalyzed.

For demonstration clarity, the multi-stage progress panel remains visible for at least 4.2 seconds even when a small file finishes processing sooner. The displayed phases describe the actual browser workflow.

No `fetch`, `XMLHttpRequest`, WebSocket, form submission, or remote-analysis endpoint is used. The Content Security Policy also sets `connect-src 'none'`.

## Supported analysis

| Category | Detection | Browser-side inspection |
|---|---|---|
| Windows PE | `MZ`, `e_lfanew`, and `PE\0\0` | PE32/PE32+, architecture, timestamp, entry point, image base, sections, permissions, entropy, import DLLs/APIs, behavioral API groups, strings, overlays, and packing/anomaly indicators |
| PDF | `%PDF-` header within the header region | Version, estimated page count, encryption marker, JavaScript/actions, OpenAction, Launch, forms/XFA, attachments, URLs, streams, and incremental revisions |
| Office Open XML | ZIP central directory plus Office content types, relationships, and expected document parts | Word/Excel/PowerPoint family, VBA projects, macro declarations, external relationships/templates, hyperlinks, embedded objects, ActiveX, member names, and container anomalies |
| Legacy Office / OLE | CFBF signature and compound-file directory | Office family hints, directory streams, VBA-related names, embedded packages, ActiveX-related names, and categorized readable strings |
| Unknown | No supported structure confirmed | SHA-256, sample entropy, and limited categorized strings |

The minified browser engine includes its ZIP decompression implementation. No runtime library download is required.

## Scoring

Every finding has a displayed severity, reason, evidence, and category. High findings add 6 points, medium 3, low 1, and informational 0. The total maps to no notable indicators, low suspicion, medium suspicion, or high suspicion. This is a review-prioritization score—not a malware probability.

## Tests

If Node.js is installed, run:

```bat
node tests\test.js
```

The tests load the shipped minified engine and create synthetic PE, PDF, OOXML, OLE-signature, and unknown files entirely in memory. They also verify that the production page has no backend API dependency.

## Project structure

```text
Triage File Analyzer/
├── index.html
├── Start.bat
├── open-browser.ps1
├── server.js
├── netlify.toml
├── .nojekyll
├── assets/
│   ├── engine.min.js
│   ├── app.min.js
│   ├── styles.min.css
│   └── hero.svg
├── tests/
│   └── test.js
├── THIRD_PARTY_NOTICES.txt
├── README.md
└── suspicious_file_analyzer_prompt.md
```

The production JavaScript and CSS are minified, no source maps are shipped, and the Python backend from the earlier version has been removed.

## Limitations

- Static indicators do not prove maliciousness, and absence of findings does not prove safety.
- Browser memory limits apply. Files are capped at 100 MB.
- Packed, encrypted, password-protected, malformed, ZIP64, multi-disk ZIP, and unsupported structures may limit inspection.
- PDF page counts and action discovery are structural estimates. Compressed PDF streams are not fully decoded.
- OOXML relationships and package members are inspected, but VBA is not decompiled.
- Legacy OLE inspection traverses the compound directory and stream metadata; it does not fully decode every stream or embedded object.
- PE imports cannot show APIs resolved dynamically at runtime.
- Digital-signature trust and certificate chains are not validated.
