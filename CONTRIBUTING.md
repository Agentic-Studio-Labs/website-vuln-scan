# Contributing to website-vuln-scan

Thanks for your interest. Before you open an issue or PR, a few ground rules that matter more here than in a typical project.

## Scope

This skill is **passive scanning only**. PRs that add active attack capability (payload injection, fuzzing, credential stuffing, authenticated crawling with stored sessions) will be declined — not because they're bad ideas, but because they belong in a different tool with a different safety posture.

Things that are in scope:

- Additional passive scanners that work against static sites (e.g., `testssl.sh` for TLS analysis).
- Better parsers for existing scanners' output.
- Improvements to the allowlist / target-safety logic.
- Severity-mapping refinements.
- Documentation fixes.
- CI improvements.

Things that are out of scope:

- Anything that sends exploitation payloads.
- Anything that bypasses or relaxes the allowlist.
- "Stealth mode" or evasion features — the whole point is that the site operator knows and authorizes the scan.
- Authenticated scanning via stored credentials in the skill.

## Reporting a vulnerability

If you find a security issue in the skill itself (e.g., an allowlist-bypass bug, path traversal in a wrapper, a malicious-input parser crash), please **do not open a public issue**. Open a GitHub security advisory via the "Security" tab on this repo, or email the maintainer listed in the repo profile.

For scanner false positives / false negatives, a regular issue is fine — those aren't security bugs in this project.

## Development setup

```bash
git clone https://github.com/<you>/website-vuln-scan
cd website-vuln-scan

# Lint
python3 -m py_compile scripts/*.py
for f in scripts/*.sh; do bash -n "$f"; done
shellcheck scripts/*.sh        # optional but recommended

# Smoke test the allowlist
echo "example.com" > /tmp/allowlist.txt
cd /tmp && python3 /path/to/scripts/check_target.py --target example.com --no-redirect-check
```

CI runs the same checks on every push and PR.

## Commit style

- One logical change per commit.
- Commit messages: present-tense imperative ("add Nuclei version flag"), short summary line under 72 chars, optional body explaining the _why_.
- Reference issues as `Fixes #N` in the commit body when applicable.

## Pull requests

- Keep PRs small and focused. If you're adding a new scanner, that's its own PR; report-format changes are another PR.
- Update `references/installation.md` if your change affects install steps.
- Update `references/severity-mapping.md` if your change affects severity normalization.
- Update the SKILL.md description only if you're changing what the skill *triggers on* — otherwise leave it.

## Code style

- Python: standard library only. No external dependencies in the core scripts. If you really need a dependency, justify it in the PR description.
- Shell: portable bash; test on both macOS (zsh default, bash available) and Linux. Avoid GNU-isms without fallbacks (the Nikto wrapper already deals with this for `timeout`).
- Comments: explain *why*, not *what*. The code explains what.
