"""Conservative, configurable DokuWiki assessment export."""
import json
import os
from collections import Counter
from pathlib import Path
from urllib.parse import urlsplit
from jinja2 import Environment, FileSystemLoader, StrictUndefined

STATUS = {
    "KRITIEK": "alert", "TE VERBETEREN": "important", "VERBETERD": "info",
    "OPGELOST": "safety", "VOLDOET": "safety", "TE VERIFIËREN": "important",
    "NIET GETEST": "lo", "GEACCEPTEERD": "lo", "INFORMATIEF": "lo",
}
SEVERITY = {"critical": "KRITIEK", "high": "HOOG", "medium": "MEDIUM",
            "low": "LAAG", "info": "INFORMATIEF", "unknown": "ONBEKEND"}

def cell(value):
    # Treat external text as literal, never as wiki syntax.
    text = " ".join(str(value if value is not None else "Onbekend").split())
    text = text.translate(str.maketrans({"<":"‹", ">":"›", "|":"¦", "^":"ˆ", "\\":"／"}))
    return "<nowiki>" + text + "</nowiki>"

def status(value):
    return '<wrap ' + STATUS[value] + '>**' + value + '**</wrap>'

def severity(value):
    key = str(value).lower()
    if key not in SEVERITY:
        key = "unknown"
    return '<wrap severity-' + key + '>**' + SEVERITY[key] + '**</wrap>'

def export_assessment(out, manifest, findings, comparison=None):
    out = Path(out)
    default = Path(__file__).parent / "templates"
    directory = Path(os.environ.get("WEBSCANNER_ASSESSMENT_TEMPLATE_DIR", str(default)))
    env = Environment(loader=FileSystemLoader(directory), undefined=StrictUndefined,
                      autoescape=False, trim_blocks=True, lstrip_blocks=True,
                      keep_trailing_newline=True)
    env.filters.update(cell=cell, status=status, severity=severity)
    config = {"organisation": "Niet opgegeven", "author": "Niet opgegeven",
              "classification": "Intern", "document_version": "0.1"}
    config_path = os.environ.get("WEBSCANNER_ASSESSMENT_CONFIG")
    if config_path:
        config.update(json.loads(Path(config_path).read_text(encoding="utf-8")))
    records = []
    for finding in findings:
        # Scanner severity is not confirmation or formal risk acceptance.
        records.append({
            "id": finding.get("id", "Onbekend"),
            "title": finding.get("title", "Onbekend"),
            "severity": finding.get("severity", "unknown"),
            "scanner": finding.get("scanner", "Onbekend"),
            "status": "TE VERIFIËREN",
            "cve": ", ".join(str(x) for x in (finding.get("cve") or [])) if isinstance(finding.get("cve"), list) else finding.get("cve") or "Niet vastgesteld",
            "reference": finding.get("template") or "findings.json",
        })
    counts = Counter(x["status"] for x in records)
    scanners = manifest.get("scanners", [])
    # Never publish raw target paths, cookies, query strings or scanner log text.
    host = urlsplit(manifest.get("target", "")).hostname or "Onbekend"
    coverage = manifest.get("metrics", {}).get("nuclei_coverage", {})
    inventory = []
    from inventory import inventory_rows
    if manifest.get("inventory"):
        inventory = list(inventory_rows(manifest["inventory"]))
    text = env.get_template("assessment.dokuwiki.j2").render(
        host=host, config=config, version=manifest.get("version", "Onbekend"),
        profile=manifest.get("profile", "Onbekend"),
        created=manifest.get("created_at", "Onbekend"), records=records,
        counts=counts, statuses=STATUS, severity_labels=SEVERITY,
        scanners=[{"title": s["title"], "status": s["status"]} for s in scanners],
        coverage=coverage, inventory=inventory,
        waf=manifest.get("security_controls", {}).get("crowdsec_appsec", {}).get("status", "UNVERIFIED"),
        comparison_status=comparison.get("status", "Onbekend") if comparison else "Niet aangevraagd",
        evidence=[name for name in ("scan-manifest.json", "findings.json", "inventory.json", "events.jsonl", "testssl.json", "observatory.json", "browser.json", "zap-passive.json", "comparison.json") if (out/name).is_file()])
    path = out / "assessment.dokuwiki.txt"
    path.write_text(text, encoding="utf-8")
    return path
