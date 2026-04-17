# website-vuln-scan

A Claude Code skill for **automated passive vulnerability scanning** of static websites — _not_ a pen test. It orchestrates three scanners — **Nikto**, **OWASP ZAP baseline** (via Docker), and **Nuclei** — then produces a deduplicated Markdown summary plus a JSON report, with raw tool output preserved.

## What it is (and isn't)

**It is:** a monthly-baseline tool. Run it on a static site you own to catch hygiene regressions (missing headers, outdated server software, exposed admin paths, known CVE patterns). It's passive — no attack payloads, no logged-in crawling, no exploitation.

**It is not a pen test.** A real pen test involves a human who exploits findings to confirm impact, reasons about business logic, chains low-severity issues into something meaningful, tests authenticated flows, and reviews source code. This skill does none of that. If you need a real assessment, hire a pentester. See `references/not-a-pentest.md` for more.

## Install

```bash
# 1. Drop the skill into your Claude Code skills directory
cp -r website-vuln-scan ~/.claude/skills/

# 2. Set up your target allowlist (one-time)
mkdir -p ~/.config/website-vuln-scan
cp ~/.claude/skills/website-vuln-scan/allowlist.example.txt \
   ~/.config/website-vuln-scan/allowlist.txt
# then edit ~/.config/website-vuln-scan/allowlist.txt and add hosts YOU OWN

# 3. Install the scanners (any you skip will be reported as "unavailable")
#    macOS:
brew install nikto nuclei
brew install --cask docker       # for ZAP baseline
docker pull zaproxy/zap-stable   # ~1GB first time
nuclei -update-templates

#    Debian/Ubuntu:
sudo apt install nikto docker.io
# nuclei: grab the binary from https://github.com/projectdiscovery/nuclei/releases
docker pull zaproxy/zap-stable
nuclei -update-templates
```

## Use

In Claude Code, ask in plain English:

> Scan https://example.com for vulnerabilities

Claude will:

1. Check the target against your allowlist (refuses if missing).
2. Show you the commands it's about to run and ask for confirmation.
3. Run each installed scanner in sequence.
4. Parse results into `./reports/<timestamp>/findings.md` + `findings.json`.
5. Give you the top-line counts and call out any High/Critical findings inline — with a reminder that scanner findings should be verified by hand before acting on them.

## Layout

```
website-vuln-scan/
├── SKILL.md                    # the skill definition Claude reads
├── README.md                   # this file
├── allowlist.example.txt       # template for your allowlist
├── scripts/
│   ├── check_target.py         # allowlist enforcement
│   ├── run_nikto.sh            # Nikto wrapper
│   ├── run_zap_baseline.sh     # ZAP baseline via Docker
│   ├── run_nuclei.sh           # Nuclei wrapper
│   └── parse_reports.py        # XML/JSON/JSONL -> findings.{md,json}
└── references/
    ├── installation.md         # detailed install per OS
    ├── severity-mapping.md     # how we normalize severity across tools
    ├── example-run.md          # worked example against httpbin.org
    └── not-a-pentest.md        # why this isn't a real pen test
```

## Safety model

- **Allowlist-first.** The skill refuses to scan anything not in `~/.config/website-vuln-scan/allowlist.txt` (or a project-local `./allowlist.txt`). Wildcards are supported for subdomains, and the check follows one redirect hop to catch apex → www redirects.
- **Passive only.** ZAP is called with `zap-baseline.py` (spider + passive scan). Nuclei runs with its default template set, no `-tags intrusive`. Nikto uses `-Tuning x 6` to skip DoS-adjacent checks.
- **Per-command confirmation.** Claude Code's permission system prompts for every `bash` invocation. Even if you auto-approve, the skill shows you the full command before running.
- **No authentication, no forms, no link-following.** The skill never logs in, submits forms, or clicks links found on the site.

## When to reach past this skill

- **You want a real pen test** → hire a pentester. Scanners catch hygiene; pentesters find the issues that actually hurt. Resources: HackerOne, Bugcrowd, or a local firm.
- **Authenticated / session-based testing** → ZAP's full GUI or Burp Suite Pro, driven by a human.
- **Active fuzzing / payload injection** → ZAP Active Scan, `ffuf`, Burp Intruder — and make sure you have written authorization.
- **Dependency / SCA scanning** → `npm audit`, Trivy, Snyk.
- **Secrets in source** → `trufflehog`, `gitleaks`.

Those are all fine tools and services; they're just not what this skill does.

## Troubleshooting

- **"refused: host is not on the allowlist"** — by design. Add the host to your allowlist or pick a different target.
- **ZAP wrote files as root on Linux** — the wrapper passes `--user $(id -u):$(id -g)` on Linux; if you still see this, check Docker's `userns-remap` setting.
- **>80% of requests returned 403** — the target is behind a WAF/CDN. Results are unreliable; either scan from an allowed IP or add your source IP to the WAF allowlist.
- **Nuclei complains about templates** — run `nuclei -update-templates`. Templates update frequently.
