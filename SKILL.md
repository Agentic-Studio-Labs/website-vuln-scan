---
name: website-vuln-scan
description: Automated passive vulnerability scanning for static websites — orchestrates Nikto, OWASP ZAP baseline, and Nuclei, then produces a deduplicated findings report. Use this skill whenever the user asks to scan a site, check a site for vulnerabilities, look for security issues on a web page, audit a domain they control, check security headers, look for outdated server software, run Nikto or ZAP or Nuclei, or wants a security baseline on a website. Also use it when the user pastes a URL they control and asks "what's wrong with this security-wise?" This skill enforces a domain allowlist so it only ever runs against targets the operator owns. It is NOT a pen test — it does not exploit findings, does not authenticate, does not perform active attacks. Use a human pentester if you need any of those.
---

# website-vuln-scan

**This is not a pen test.** It's automated passive scanning — the kind of thing you run monthly on a static site to catch hygiene regressions, outdated software versions, missing headers, and known-CVE patterns. It won't exploit anything it finds, won't log in, won't think about business logic, and won't chain findings together. If the user needs any of that, steer them to a human pentester.

What it actually does: orchestrate three scanners (**Nikto**, **OWASP ZAP baseline** via Docker, **Nuclei**) against a target the operator owns, normalize severities, dedupe findings across tools, and emit a Markdown report plus structured JSON. Raw tool output is preserved for audit.

## When this skill should run

Trigger on any of these:

- "Scan [URL] for vulnerabilities"
- "Run a vuln scan against [URL]"
- "Check the security headers on [URL]"
- "Audit [my domain]"
- "Run Nikto / ZAP / Nuclei on [URL]"
- "Give me a security baseline on [URL]"
- The user pastes a URL they own and asks about security, headers, or hardening.

If the user asks for a "pen test" specifically, still trigger — but open by clarifying that this tool is passive scanning, not a real pen test, and ask if that's what they want. Offer to point them at `references/not-a-pentest.md` or at professional pentesting services if they need the real thing.

Do **not** trigger if the user is asking about source-code review, dependency scanning (SCA), or secrets scanning — those belong to different skills.

## Non-negotiables

Three rules that exist because scanning the wrong target is a legal and ethical hazard, not a technical one. Explain the rule if the user tries to bypass it; do not silently comply.

1. **The target must appear in the allowlist.** The allowlist lives at `~/.config/website-vuln-scan/allowlist.txt` (or at `./allowlist.txt` if present in the working directory — the local file wins). Each line is a hostname, optionally with a port. Wildcards are allowed for subdomains: `*.example.com`. If the target fails the allowlist check, stop and ask the user to either add the host to the allowlist or pick a different target. Do not suggest a `--no-allowlist` workaround; there isn't one.

2. **Explicit confirmation before every scan run.** Even when the target passes the allowlist, print the exact commands you're about to run and ask the user to confirm. Claude Code's permission prompts already gate `bash` commands, but the confirmation also lets the user catch mistakes like a wrong subdomain or an unintended port.

3. **Only passive / baseline modes.** ZAP is called with `zap-baseline.py`, which is spider + passive scan only — no active injection. Nuclei is called with its default non-intrusive template set (no `-tags intrusive` or `-as` active scanning). Nikto is run in its default mode; it's noisy on the server's access logs but does not attempt exploitation. If the user asks for active scanning, decline and point them at authenticated professional tooling.

## Workflow

### 1. Read the target and confirm authorization

Parse the target URL. Then run:

```bash
python scripts/check_target.py --target "<url>"
```

The script exits 0 if the target is on the allowlist and prints a normalized hostname. It exits non-zero with a clear error otherwise.

If the user hasn't set up an allowlist yet, show them `allowlist.example.txt` and tell them where to put their real one (`~/.config/website-vuln-scan/allowlist.txt`). Do not proceed until the allowlist is in place and the target passes.

### 2. Prepare the run directory

Each run gets its own timestamped directory so reports don't overwrite each other:

```bash
RUN_DIR="./reports/$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "$RUN_DIR/raw"
```

Write a small `run.json` with the target, timestamp, and which scanners will execute. This becomes the input to the parser later.

### 3. Run the scanners

Run them sequentially — parallel runs tend to trip rate limiters and make Nikto's timing-based detections unreliable. Each wrapper writes its raw output under `$RUN_DIR/raw/`.

```bash
bash scripts/run_nikto.sh "<target>" "$RUN_DIR"
bash scripts/run_zap_baseline.sh "<target>" "$RUN_DIR"
bash scripts/run_nuclei.sh "<target>" "$RUN_DIR"
```

If a scanner isn't installed, the wrapper prints an install hint and exits cleanly (non-fatal). A missing scanner is reported as a gap in the final summary rather than a hard failure — users can install them one at a time.

Timeouts default to 10 minutes per scanner. For a small static site that's generous; for a larger one, surface the timeout and let the user adjust via env var (`PENTEST_TIMEOUT=1800` — variable name kept for backward compatibility with earlier versions).

### 4. Parse and summarize

```bash
python scripts/parse_reports.py "$RUN_DIR"
```

This produces:
- `$RUN_DIR/findings.json` — structured findings, one record per issue, with fields `id`, `scanner`, `severity`, `title`, `evidence`, `url`, `cwe`, `remediation`.
- `$RUN_DIR/findings.md` — human-readable report grouped by severity (Critical → Info), with a short exec summary at the top.
- Raw tool output left intact under `$RUN_DIR/raw/`.

The parser dedupes findings by scanner + normalized title + URL path. If Nikto and ZAP both flag "missing X-Content-Type-Options" on the same URL, it shows as one finding with both scanners listed.

### 5. Report to the user

Show the user the path to `findings.md` and give them the top-line counts (e.g., "3 Medium, 7 Low, 12 Info"). Do **not** dump the entire Markdown into the chat — it's long and hard to skim in a terminal. If the user asks about a specific finding, read the relevant section out of `findings.md`.

If any finding is High or Critical, briefly call it out in the chat with the URL and one-line remediation, since those are the ones worth acting on first. Add a reminder that these findings are scanner outputs and should be verified by hand before acting on them — scanners false-positive, especially Nikto.

## What this skill does NOT do

This is worth repeating explicitly so the output is never mistaken for a real assessment:

- **No exploitation.** Findings are based on response patterns and signatures, not proof of exploitability. A "possible SQLi" from Nuclei means "a pattern matched," not "I extracted your user table."
- **No authentication.** Everything runs unauthenticated. Anything behind a login isn't tested.
- **No business-logic testing.** Scanners can't reason about access control, IDOR, workflow bypasses, or privilege escalation.
- **No client-side JavaScript analysis.** DOM-based XSS, prototype pollution, and similar issues need a real browser and a pentester.
- **No chaining.** Low-severity findings that compose into something serious won't be flagged as such.

If the user wants any of the above, recommend they hire a pentester or use interactive tools (ZAP GUI, Burp Suite Pro) with a human driving.

## Output format

### `findings.md` structure

```markdown
# website-vuln-scan report

**Target:** https://example.com
**Scanned:** 2026-04-17T14:32:11Z
**Scanners:** nikto (v2.5.0), zap-baseline (2.14.0), nuclei (v3.2.0)

## Summary

| Severity | Count |
|----------|-------|
| Critical | 0     |
| High     | 1     |
| Medium   | 3     |
| Low      | 7     |
| Info     | 12    |

## Findings

### [HIGH] Missing Content-Security-Policy on all responses
**URL:** https://example.com/
**Scanners:** zap-baseline, nikto
**Evidence:** Response headers did not contain a `Content-Security-Policy` directive...
**Remediation:** Add a CSP header starting restrictive...
...
```

### `findings.json` schema

One record per deduplicated finding:

```json
{
  "id": "sha1-of-scanner+title+url",
  "scanner": ["zap-baseline", "nikto"],
  "severity": "high",
  "title": "Missing Content-Security-Policy",
  "url": "https://example.com/",
  "evidence": "Response headers did not contain...",
  "cwe": "CWE-693",
  "remediation": "Add a CSP header...",
  "raw_refs": ["raw/zap-baseline.json#site[0].alerts[2]", "raw/nikto.xml#item[14]"]
}
```

## Installation and dependencies

See `references/installation.md` for step-by-step install for Nikto, Docker (for ZAP), and Nuclei on macOS and Linux. The short version:

- **Nikto**: `brew install nikto` or `apt install nikto`
- **ZAP baseline**: requires Docker; image is `zaproxy/zap-stable` (~1GB first pull)
- **Nuclei**: `brew install nuclei` or download release binary; then `nuclei -update-templates`

The wrappers detect missing tools and print the exact install command for the user's OS.

## Edge cases and gotchas

- **Target redirects to a different host.** If `example.com` 301s to `www.example.com`, both must be on the allowlist. The check script follows redirects once and verifies the final host.
- **Scanner hangs.** The wrappers enforce a per-scanner timeout (default 600s). A timed-out scanner is reported in the summary as "timed out, partial results only."
- **Target is behind Cloudflare / WAF.** Nikto and Nuclei will often get 403'd into oblivion. Mention this to the user when you see a run where >80% of requests came back 403 — the scan's signal-to-noise is very low in that case and the results shouldn't be trusted.
- **IPv6 / non-HTTPS.** The allowlist check normalizes to lowercase hostname and ignores scheme. Both `http://` and `https://` are accepted; the scan runs against whatever scheme was passed.
- **User asks for authenticated scanning.** Decline and explain that authenticated scanning needs a session cookie or token, which is out of scope for a passive skill. Point them at ZAP's full GUI or Burp Suite Professional.
- **User says they want a "pen test".** Clarify that this is scanning, not a pen test. See `references/not-a-pentest.md` for the short explanation to share.

## References

- `references/installation.md` — detailed install steps per OS.
- `references/severity-mapping.md` — how Nikto OSVDB IDs, ZAP risk levels, and Nuclei severity are normalized into the same five-level scale.
- `references/example-run.md` — a worked example against `httpbin.org` (which the user must allowlist themselves to follow along).
- `references/not-a-pentest.md` — the short explanation of why automated scanning isn't the same as a pen test.
