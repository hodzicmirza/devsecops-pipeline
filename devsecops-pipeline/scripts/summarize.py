#!/usr/bin/env python3
"""Skuplja rezultate svih alata u jednu Markdown tabelu i primjenjuje quality gate.

Čita:
  *.sarif           Semgrep, CodeQL, Trivy
  zap-*.json        OWASP ZAP (baseline, full, api, api-auth, full-auth)
  junit-*.xml       Pytest (funkcionalni i sigurnosni testovi)

Piše:
  --output fajl (npr. reports/SUMMARY.md) i, u GitHub Actions,
  $GITHUB_STEP_SUMMARY (tabela se vidi na stranici pokretanja).

Gate (--gate true) obara build (exit 1) ako:
  - postoji bar jedan nalaz visokog rizika (HIGH/CRITICAL) u bilo kom alatu,
  - pada ijedan sigurnosni ili funkcionalni test.

Koristi samo standardnu biblioteku, pa ne treba pip install.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import xml.etree.ElementTree as ET
from collections import Counter
from pathlib import Path

LEVELS = ["high", "medium", "low"]

ZAP_RISK = {"3": "high", "2": "medium", "1": "low", "0": "info"}

# Ime fajla zap-<sken>.json -> ime reda u tabeli
ZAP_SCANS = {
    "baseline": "ZAP Baseline (pasivni)",
    "full": "ZAP Full scan (aktivni, spider)",
    "full-auth": "ZAP Full scan sa prijavom (aktivni)",
    "api": "ZAP API scan (aktivni)",
    "api-auth": "ZAP API scan sa prijavom (aktivni)",
}


def tool_name_for(path: Path, sarif_run: dict) -> str:
    stem = path.stem.lower()
    if stem.startswith("trivy-fs"):
        return "Trivy fs (zavisnosti, tajne, Dockerfile)"
    if stem.startswith("trivy-image"):
        return "Trivy image"
    driver = sarif_run.get("tool", {}).get("driver", {}).get("name", path.stem)
    if "codeql" in driver.lower() or "codeql" in str(path).lower():
        return "CodeQL"
    if "semgrep" in driver.lower() or "semgrep" in stem:
        return "Semgrep"
    return driver


def sarif_severity(result: dict, rules: dict) -> str:
    """Mapira SARIF nalaz na high/medium/low.

    Prednost ima 'security-severity' (CVSS-like broj koji koriste CodeQL i
    Trivy). Ako ga nema, koristi se SARIF level (error/warning/note).
    """
    rule = rules.get(result.get("ruleId"), {})
    props = {**rule.get("properties", {}), **result.get("properties", {})}
    sev = props.get("security-severity")
    if sev is not None:
        try:
            score = float(sev)
        except (TypeError, ValueError):
            score = None
        if score is not None:
            if score >= 7.0:
                return "high"
            if score >= 4.0:
                return "medium"
            return "low"
    level = result.get("level") or rule.get("defaultConfiguration", {}).get("level", "warning")
    return {"error": "high", "warning": "medium", "note": "low", "none": "low"}.get(level, "medium")


def location_of(result: dict) -> str:
    try:
        loc = result["locations"][0]["physicalLocation"]
        uri = loc["artifactLocation"]["uri"]
        line = loc.get("region", {}).get("startLine")
        return f"{uri}:{line}" if line else uri
    except (KeyError, IndexError):
        return "-"


def parse_sarif(path: Path) -> list[tuple[str, list[dict]]]:
    data = json.loads(path.read_text(encoding="utf-8"))
    out = []
    for run in data.get("runs", []):
        rules = {r.get("id"): r for r in run.get("tool", {}).get("driver", {}).get("rules", [])}
        for ext in run.get("tool", {}).get("extensions", []) or []:
            rules.update({r.get("id"): r for r in ext.get("rules", [])})
        findings = []
        for res in run.get("results", []):
            if res.get("suppressions"):
                continue
            findings.append(
                {
                    "severity": sarif_severity(res, rules),
                    "rule": str(res.get("ruleId", "?")).split(".")[-1],
                    "where": location_of(res),
                }
            )
        out.append((tool_name_for(path, run), findings))
    return out


def parse_zap(path: Path) -> tuple[str, list[dict]]:
    data = json.loads(path.read_text(encoding="utf-8"))
    scan = path.stem.removeprefix("zap-")
    name = ZAP_SCANS.get(scan, f"ZAP {scan}")
    findings = []
    for site in data.get("site", []):
        for alert in site.get("alerts", []):
            sev = ZAP_RISK.get(str(alert.get("riskcode")), "low")
            if sev == "info":
                continue
            instances = alert.get("instances") or [{}]
            findings.append(
                {
                    "severity": sev,
                    "rule": f"{alert.get('pluginid', '?')} {alert.get('alert') or alert.get('name', '')}",
                    "where": f"{len(instances)} URL(-ova), npr. {instances[0].get('uri', '-')}",
                }
            )
    return name, findings


def parse_junit(path: Path) -> dict:
    root = ET.parse(path).getroot()
    suites = [root] if root.tag == "testsuite" else root.findall("testsuite")
    total = failed = 0
    failed_names = []
    for suite in suites:
        for case in suite.iter("testcase"):
            total += 1
            if case.find("failure") is not None or case.find("error") is not None:
                failed += 1
                failed_names.append(case.get("name", "?"))
    return {"total": total, "failed": failed, "failed_names": failed_names}


def build_report(reports: Path) -> tuple[str, int, dict]:
    tools: dict[str, list[dict]] = {}
    for sarif in sorted(reports.rglob("*.sarif")):
        for name, findings in parse_sarif(sarif):
            tools.setdefault(name, []).extend(findings)
    for zap in sorted(reports.rglob("zap-*.json")):
        name, findings = parse_zap(zap)
        tools.setdefault(name, []).extend(findings)

    tests = {}
    for junit in sorted(reports.rglob("junit-*.xml")):
        tests[junit.stem.removeprefix("junit-")] = parse_junit(junit)

    lines = ["# Sazetak sigurnosnog skeniranja", ""]
    lines += ["## Nalazi po alatu", "", "| Alat | Visok | Srednji | Nizak | Ukupno |", "|---|---:|---:|---:|---:|"]
    total = Counter()
    for name in sorted(tools):
        c = Counter(f["severity"] for f in tools[name])
        total.update(c)
        lines.append(f"| {name} | {c['high']} | {c['medium']} | {c['low']} | {sum(c[l] for l in LEVELS)} |")
    if not tools:
        lines.append("| (nema izvjestaja) | - | - | - | - |")
    lines.append(f"| **Ukupno** | **{total['high']}** | **{total['medium']}** | **{total['low']}** | **{sum(total[l] for l in LEVELS)}** |")

    if tests:
        lines += ["", "## Testovi", "", "| Grupa | Ukupno | Palo |", "|---|---:|---:|"]
        for group, t in tests.items():
            lines.append(f"| {group} | {t['total']} | {t['failed']} |")
        for group, t in tests.items():
            if t["failed_names"]:
                lines += ["", f"Pali testovi ({group}): " + ", ".join(f"`{n}`" for n in t["failed_names"])]

    lines += ["", "## Nalazi visokog i srednjeg rizika", ""]
    for name in sorted(tools):
        important = [f for f in tools[name] if f["severity"] in ("high", "medium")]
        if not important:
            continue
        lines += [f"### {name}", "", "| Rizik | Pravilo | Lokacija |", "|---|---|---|"]
        important.sort(key=lambda f: LEVELS.index(f["severity"]))
        for f in important[:25]:
            lines.append(f"| {f['severity']} | `{f['rule']}` | {f['where']} |")
        if len(important) > 25:
            lines.append(f"| ... | jos {len(important) - 25} | |")
        lines.append("")

    stats = {
        "high": total["high"],
        "security_failed": tests.get("security", {}).get("failed", 0),
        "functional_failed": tests.get("functional", {}).get("failed", 0),
        "has_tests": bool(tests),
    }
    return "\n".join(lines) + "\n", total["high"], stats


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("reports", type=Path, help="folder sa izvjestajima")
    ap.add_argument("--output", type=Path, help="gdje upisati Markdown sazetak")
    ap.add_argument("--gate", default="false", help="true = oboriti build na nalaze visokog rizika")
    args = ap.parse_args()

    if not args.reports.is_dir():
        print(f"Folder {args.reports} ne postoji.", file=sys.stderr)
        return 2

    report, _, stats = build_report(args.reports)
    gate_on = str(args.gate).lower() in ("true", "1", "yes")

    reasons = []
    if stats["high"]:
        reasons.append(f"{stats['high']} nalaz(a) visokog rizika")
    if stats["security_failed"]:
        reasons.append(f"{stats['security_failed']} sigurnosni(h) test(ova) pada")
    if stats["functional_failed"]:
        reasons.append(f"{stats['functional_failed']} funkcionalni(h) test(ova) pada (regresija)")

    report += "\n## Quality gate\n\n"
    if not gate_on:
        report += "Gate je **iskljucen** (Faza 1). Nalazi su zabiljezeni, build se ne obara.\n"
    elif reasons:
        report += "Gate je **ukljucen** i **NIJE PROSAO**: " + "; ".join(reasons) + ".\n"
    else:
        report += "Gate je **ukljucen** i **PROSAO**: nema nalaza visokog rizika, svi testovi prolaze.\n"

    print(report)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(report, encoding="utf-8")
    summary_file = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_file:
        with open(summary_file, "a", encoding="utf-8") as fh:
            fh.write(report)

    if gate_on and reasons:
        print("::error::Quality gate nije prosao: " + "; ".join(reasons))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
