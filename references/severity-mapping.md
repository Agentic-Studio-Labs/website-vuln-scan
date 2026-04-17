# Severity mapping

Each scanner speaks its own severity vocabulary. The parser normalizes them into a single five-level scale so the final report is consistent.

## Normalized scale

| Level     | What it means                                                         |
|-----------|-----------------------------------------------------------------------|
| critical  | Working exploit or credential exposure. Act today.                    |
| high      | Clear misconfiguration with material security impact. Act this week.  |
| medium    | Hardening gap or missing defence-in-depth. Schedule a fix.            |
| low       | Minor hygiene issue. Nice to have.                                    |
| info      | Informational — behavior observed, not necessarily a problem.         |

## Source mapping

### OWASP ZAP (baseline)

ZAP emits `riskcode` 0-3 and `confidence` 0-3. The parser:

| ZAP riskcode | Normalized |
|--------------|-----------|
| 3 (High)     | high      |
| 2 (Medium)   | medium    |
| 1 (Low)      | low       |
| 0 (Info)     | info      |

Findings with `confidence == 0` (ZAP's false-positive flag) are dropped entirely.

ZAP rarely emits "critical" — it does passive only, so escalation to critical happens on our side when the same finding is corroborated by Nuclei at critical severity.

### Nuclei

Nuclei severities map one-to-one:

| Nuclei severity | Normalized |
|-----------------|------------|
| critical        | critical   |
| high            | high       |
| medium          | medium     |
| low             | low        |
| info / unknown  | info       |

### Nikto

Nikto does not emit structured severities. We default every Nikto finding to **info** and upgrade only when the description matches conservative heuristics:

- `high`: description contains "default admin", "default password", or "anonymous access".
- `medium`: description contains "outdated", "directory indexing", or "exposed".
- everything else: `info`.

This is deliberately conservative. Nikto is noisy; treating it as info by default means the real highs (ZAP + Nuclei) surface first in the report, and the operator can skim Nikto's long tail separately.

## Deduplication

When two scanners flag the same issue (same title + URL), the dedup step:

1. Unions the `scanner` list on the merged finding.
2. Takes the **higher** of the two severities.
3. Keeps the first non-empty `remediation` text.
4. Concatenates `raw_refs` so you can jump back to either source file.

Example: Nikto reports "missing X-Content-Type-Options" on `/` as info; ZAP reports the same as low. The merged finding shows as **low**, scanners `[nikto, zap-baseline]`, with both raw refs preserved.
