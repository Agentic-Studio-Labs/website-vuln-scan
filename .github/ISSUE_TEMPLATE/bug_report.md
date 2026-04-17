---
name: Bug report
about: The skill didn't behave as described
title: "[bug] "
labels: bug
---

<!--
If this is a SECURITY issue in the skill itself (allowlist bypass, parser
crash on malicious input, etc.), please do NOT use this template. Open a
GitHub security advisory instead (Security tab on this repo).
-->

## What happened

A clear, brief description of the behavior you observed.

## What you expected

What you expected to happen instead.

## Repro

Minimal steps to reproduce. Please **do not** include the URL of a target
you scanned unless it's public and you have the right to share it.

1. `python scripts/check_target.py --target ...`
2. `bash scripts/run_nikto.sh ...`
3. ...

## Environment

- OS and version: <!-- e.g., macOS 14.4, Ubuntu 22.04 -->
- Bash version: `bash --version | head -1`
- Python version: `python3 --version`
- Scanner versions:
  - `nikto -Version` →
  - `docker run --rm zaproxy/zap-stable zap-baseline.py --help | head -1` →
  - `nuclei -version` →
- Skill version / commit SHA:

## Logs

Relevant output from `$RUN_DIR/raw/*.log` — **scrub any hostnames or
response bodies you don't want public** before pasting.

```
<paste here>
```
