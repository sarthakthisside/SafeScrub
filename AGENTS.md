# AGENTS.md — SafeScrub Security & Privacy Rules

All contributors and coding agents working in this repository MUST obey these rules without exception:

## SECURITY RULES
1. **Zero network**: no `fetch`, `XMLHttpRequest` (`XHR`), `WebSocket`, `navigator.sendBeacon`, analytics, or remote assets (no CDNs, no external web fonts, no remote scripts/styles/images). Include a `Content-Security-Policy` `<meta>` tag with `connect-src 'none'` in `index.html` and confirm the app still works cleanly under it. Show a `"100% local, nothing is uploaded"` badge in the UI.
2. **Treat all input as hostile**: render all user-provided text, filenames, tooltips, and sanitized output via `textContent` / DOM node APIs (`document.createTextNode`, `document.createElement`), never `innerHTML`, `outerHTML`, `insertAdjacentHTML`, or `document.write` with user text.
3. **Never write PII to storage or logs**: never write PII or user input/output to `console`, `localStorage`, `sessionStorage`, `IndexedDB`, or `cookies`. All state (including pseudonym mappings) lives in memory only and is wiped on Clear.
4. **Fictional data only**: all sample texts, fixtures, and automated/manual tests must use strictly fictional data only.
5. **5 MB responsiveness**: a 5 MB input must be processed cleanly without freezing the UI.
