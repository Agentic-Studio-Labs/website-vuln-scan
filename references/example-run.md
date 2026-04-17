# Example run

A walkthrough on `httpbin.org` — a public test site that's useful because it returns predictable headers and has almost no real vulnerabilities, which makes the output of each scanner easy to interpret.

**You must add `httpbin.org` to your allowlist before this will run.** `httpbin.org` is operated by a third party, so scan politely and sparingly.

## Setup

```bash
echo "httpbin.org" >> ~/.config/website-vuln-scan/allowlist.txt
```

## Invoke

In Claude Code:

> Run the website-vuln-scan skill against https://httpbin.org

Claude will show the commands, ask for confirmation, then run each scanner.

## Expected output shape

`./reports/<timestamp>/findings.md` will typically contain:

- A handful of **low** findings on missing security headers (CSP, Permissions-Policy).
- Several **info** findings on cookie attributes and response timing.
- Zero **high** or **critical** — if you see any, inspect the raw output to confirm it's not a false positive (httpbin is a harmless echo service).

`findings.json` mirrors the same content in structured form; pipe it through `jq` if you want to filter:

```bash
jq '[.[] | select(.severity == "low") | {title, url}]' \
  reports/<timestamp>/findings.json
```

## Reading raw output

- `raw/nikto.xml` — one `<item>` per finding.
- `raw/zap-baseline.json` — nested under `site[].alerts[]`.
- `raw/nuclei.jsonl` — one JSON object per line.
- `raw/zap-baseline.html` — handy if you want to share ZAP's own formatted report.

## Things this run will NOT catch

- Anything behind authentication.
- Business-logic flaws (e.g., IDOR, broken access control) — no active testing.
- Client-side issues that require a real browser (XSS via JS, prototype pollution).

Those need different tools and usually a human. This skill is the 80% passive baseline.
