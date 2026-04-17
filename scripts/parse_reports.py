#!/usr/bin/env python3
"""
parse_reports.py — turn raw scanner output into findings.json + findings.md.

Reads whatever the wrappers managed to produce under <run-dir>/raw/ (any
scanner may be missing — that's expected when a tool wasn't installed or
timed out) and emits:

  <run-dir>/findings.json   — list of deduplicated findings
  <run-dir>/findings.md     — human summary, grouped by severity

Severity normalization:
  ZAP risk 3 (High) | Nuclei "critical"     -> "critical"
  ZAP risk 3 (High) | Nuclei "high"         -> "high"
  ZAP risk 2 (Med)  | Nuclei "medium"       -> "medium"
  ZAP risk 1 (Low)  | Nuclei "low"          -> "low"
  ZAP risk 0 (Info) | Nuclei "info" | Nikto -> "info"

Nikto's own reports don't carry a numeric severity, so by default we treat
each Nikto finding as "info" unless its OSVDB ID matches a small allowlist
of known-high issues. This is deliberately conservative: Nikto over-reports,
so defaulting to info means the real highs (ZAP + Nuclei) rise to the top of
the final report.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Iterable

SEVERITIES = ["critical", "high", "medium", "low", "info"]
SEVERITY_ORDER = {s: i for i, s in enumerate(SEVERITIES)}


def finding(
    *,
    scanner: str,
    severity: str,
    title: str,
    url: str,
    evidence: str = "",
    cwe: str = "",
    remediation: str = "",
    raw_ref: str = "",
) -> dict:
    severity = severity.lower()
    if severity not in SEVERITY_ORDER:
        severity = "info"
    sig = hashlib.sha1(f"{title}|{url}".encode()).hexdigest()[:12]
    return {
        "id": sig,
        "scanner": [scanner],
        "severity": severity,
        "title": title.strip(),
        "url": url,
        "evidence": evidence.strip(),
        "cwe": cwe,
        "remediation": remediation.strip(),
        "raw_refs": [raw_ref] if raw_ref else [],
    }


# -------- Nikto (XML) --------

def parse_nikto(xml_path: Path) -> Iterable[dict]:
    if not xml_path.exists() or xml_path.stat().st_size == 0:
        return []
    try:
        tree = ET.parse(xml_path)
    except ET.ParseError as e:
        print(f"[parse] nikto XML is malformed ({e}); skipping", file=sys.stderr)
        return []
    root = tree.getroot()
    out = []
    for idx, item in enumerate(root.iter("item")):
        desc = (item.findtext("description") or "").strip()
        uri = (item.findtext("uri") or "").strip()
        namelink = (item.findtext("namelink") or "").strip()
        osvdb = item.get("osvdbid") or item.get("osvdb") or ""
        # Nikto rarely ships a severity; default to info.
        sev = "info"
        # Basic upgrade rules — tune over time.
        desc_lower = desc.lower()
        if any(k in desc_lower for k in ("default admin", "default password", "anonymous access")):
            sev = "high"
        elif any(k in desc_lower for k in ("outdated", "directory indexing", "exposed")):
            sev = "medium"
        out.append(
            finding(
                scanner="nikto",
                severity=sev,
                title=desc[:120] if desc else f"nikto finding {idx}",
                url=namelink or uri,
                evidence=desc,
                cwe=f"OSVDB-{osvdb}" if osvdb else "",
                raw_ref=f"raw/nikto.xml#item[{idx}]",
            )
        )
    return out


# -------- ZAP baseline (JSON) --------

ZAP_RISK_MAP = {"3": "high", "2": "medium", "1": "low", "0": "info"}


def parse_zap(json_path: Path) -> Iterable[dict]:
    if not json_path.exists() or json_path.stat().st_size == 0:
        return []
    try:
        data = json.loads(json_path.read_text())
    except json.JSONDecodeError as e:
        print(f"[parse] zap JSON is malformed ({e}); skipping", file=sys.stderr)
        return []
    out = []
    for s_idx, site in enumerate(data.get("site", [])):
        for a_idx, alert in enumerate(site.get("alerts", [])):
            risk = str(alert.get("riskcode", "0"))
            sev = ZAP_RISK_MAP.get(risk, "info")
            # ZAP's "confidence" 0 is a false-positive flag. Drop those.
            if str(alert.get("confidence", "1")) == "0":
                continue
            instances = alert.get("instances", [{}])
            url = instances[0].get("uri", site.get("@name", ""))
            out.append(
                finding(
                    scanner="zap-baseline",
                    severity=sev,
                    title=alert.get("name", "ZAP finding"),
                    url=url,
                    evidence=alert.get("desc", ""),
                    cwe=f"CWE-{alert['cweid']}" if alert.get("cweid") else "",
                    remediation=alert.get("solution", ""),
                    raw_ref=f"raw/zap-baseline.json#site[{s_idx}].alerts[{a_idx}]",
                )
            )
    return out


# -------- Nuclei (JSONL) --------

NUCLEI_SEVERITY_MAP = {
    "critical": "critical",
    "high": "high",
    "medium": "medium",
    "low": "low",
    "info": "info",
    "unknown": "info",
}


def parse_nuclei(jsonl_path: Path) -> Iterable[dict]:
    if not jsonl_path.exists() or jsonl_path.stat().st_size == 0:
        return []
    out = []
    for idx, line in enumerate(jsonl_path.read_text().splitlines()):
        line = line.strip()
        if not line:
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError:
            continue
        info = row.get("info", {})
        sev = NUCLEI_SEVERITY_MAP.get(str(info.get("severity", "info")).lower(), "info")
        out.append(
            finding(
                scanner="nuclei",
                severity=sev,
                title=info.get("name", row.get("template-id", "Nuclei finding")),
                url=row.get("matched-at") or row.get("host", ""),
                evidence=info.get("description", ""),
                remediation=info.get("remediation", ""),
                raw_ref=f"raw/nuclei.jsonl#L{idx + 1}",
            )
        )
    return out


# -------- Dedup --------

def dedupe(findings: list[dict]) -> list[dict]:
    """Merge findings with matching (title, url) pairs, unioning scanners."""
    bucket: dict[tuple[str, str], dict] = {}
    for f in findings:
        key = (f["title"].lower(), f["url"])
        if key in bucket:
            existing = bucket[key]
            # Union scanners.
            for s in f["scanner"]:
                if s not in existing["scanner"]:
                    existing["scanner"].append(s)
            # Take the most severe rating.
            if SEVERITY_ORDER[f["severity"]] < SEVERITY_ORDER[existing["severity"]]:
                existing["severity"] = f["severity"]
            # Extend raw refs.
            existing["raw_refs"].extend(r for r in f["raw_refs"] if r not in existing["raw_refs"])
            # Prefer non-empty remediation.
            if not existing["remediation"] and f["remediation"]:
                existing["remediation"] = f["remediation"]
        else:
            bucket[key] = dict(f)
    return sorted(
        bucket.values(),
        key=lambda f: (SEVERITY_ORDER[f["severity"]], f["title"].lower()),
    )


# -------- Markdown render --------

def render_markdown(findings: list[dict], run_meta: dict) -> str:
    counts = {s: 0 for s in SEVERITIES}
    for f in findings:
        counts[f["severity"]] += 1

    lines = []
    lines.append("# website-vuln-scan report")
    lines.append("")
    lines.append(f"**Target:** {run_meta.get('target', 'unknown')}")
    lines.append(f"**Scanned:** {run_meta.get('timestamp', 'unknown')}")
    scanners = run_meta.get("scanners", [])
    if scanners:
        lines.append(f"**Scanners attempted:** {', '.join(scanners)}")
    lines.append("")
    lines.append("## Summary")
    lines.append("")
    lines.append("| Severity | Count |")
    lines.append("|----------|-------|")
    for sev in SEVERITIES:
        lines.append(f"| {sev.capitalize():<8} | {counts[sev]:<5} |")
    lines.append("")

    if not findings:
        lines.append("_No findings produced. Either the scan ran cleanly or all scanners were unavailable._")
        return "\n".join(lines) + "\n"

    lines.append("## Findings")
    lines.append("")
    current_sev = None
    for f in findings:
        if f["severity"] != current_sev:
            current_sev = f["severity"]
            lines.append(f"### {current_sev.upper()}")
            lines.append("")
        lines.append(f"#### {f['title']}")
        lines.append("")
        lines.append(f"- **URL:** {f['url'] or '_(n/a)_'}")
        lines.append(f"- **Scanners:** {', '.join(f['scanner'])}")
        if f.get("cwe"):
            lines.append(f"- **Reference:** {f['cwe']}")
        if f.get("evidence"):
            ev = f["evidence"].strip()
            if len(ev) > 500:
                ev = ev[:500] + "…"
            lines.append("")
            lines.append("**Evidence:**")
            lines.append("")
            lines.append("```")
            lines.append(ev)
            lines.append("```")
        if f.get("remediation"):
            lines.append("")
            lines.append(f"**Remediation:** {f['remediation'].strip()}")
        if f.get("raw_refs"):
            lines.append("")
            lines.append(f"_Raw refs: {', '.join(f['raw_refs'])}_")
        lines.append("")

    return "\n".join(lines) + "\n"


# -------- main --------

def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description="Parse raw scanner output into a unified report.")
    ap.add_argument("run_dir", help="Run directory containing raw/ subfolder")
    args = ap.parse_args(argv)

    run_dir = Path(args.run_dir)
    raw = run_dir / "raw"
    if not raw.is_dir():
        print(f"error: {raw} does not exist", file=sys.stderr)
        return 1

    run_meta_path = run_dir / "run.json"
    run_meta = {}
    if run_meta_path.exists():
        try:
            run_meta = json.loads(run_meta_path.read_text())
        except json.JSONDecodeError:
            pass

    all_findings: list[dict] = []
    all_findings.extend(parse_nikto(raw / "nikto.xml"))
    all_findings.extend(parse_zap(raw / "zap-baseline.json"))
    all_findings.extend(parse_nuclei(raw / "nuclei.jsonl"))

    deduped = dedupe(all_findings)

    (run_dir / "findings.json").write_text(json.dumps(deduped, indent=2) + "\n")
    (run_dir / "findings.md").write_text(render_markdown(deduped, run_meta))

    counts = {s: sum(1 for f in deduped if f["severity"] == s) for s in SEVERITIES}
    counts_str = ", ".join(f"{counts[s]} {s}" for s in SEVERITIES if counts[s])
    print(f"wrote {len(deduped)} deduplicated findings to {run_dir}/findings.{{json,md}}")
    if counts_str:
        print(f"breakdown: {counts_str}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
