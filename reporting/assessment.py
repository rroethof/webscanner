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

def severity_key(value):
    key = str(value).strip().lower()
    return key if key in SEVERITY else "unknown"

def severity(value):
    key = severity_key(value)
    return '<wrap severity-' + key + '>**' + SEVERITY[key] + '**</wrap>'

def resolve_host_config(config, host):
    """Apply global, wildcard suffix, then exact host settings."""
    result = dict(config)
    name = host.lower().rstrip(".")
    hosts = {key.lower().rstrip("."): value for key, value in config.get("hosts", {}).items()}
    patterns = sorted(
        (key for key in hosts if key.startswith("*.") and
         name.endswith("." + key[2:])),
        key=len,
    )
    for key in patterns + ([name] if name in hosts else []):
        result.update(hosts[key])
    return result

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
    if not config_path and (Path(__file__).parent.parent / "config/assessment.json").is_file():
        config_path = str(Path(__file__).parent.parent / "config/assessment.json")
    if config_path:
        config.update(json.loads(Path(config_path).read_text(encoding="utf-8")))
    host = urlsplit(manifest.get("target", "")).hostname or "Onbekend"
    config = resolve_host_config(config, host)
    records = []
    for finding in findings:
        # Scanner severity is not confirmation or formal risk acceptance.
        records.append({
            "id": finding.get("id", "Onbekend"),
            "title": finding.get("title", "Onbekend"),
            "severity": severity_key(finding.get("severity", "unknown")),
            "scanner": finding.get("scanner", "Onbekend"),
            "status": "TE VERIFIËREN",
            "cve": ", ".join(str(x) for x in (finding.get("cve") or [])) if isinstance(finding.get("cve"), list) else finding.get("cve") or "Niet vastgesteld",
            "reference": finding.get("template") or "findings.json",
        })
    from assessment_controls import collect_controls
    controls, extra = collect_controls(out, manifest)
    existing = {str(r["reference"]) for r in records}
    for record in extra:
        if record["reference"] not in existing:
            records.append(record)
            existing.add(record["reference"])
    for record in records:
        review = config.get("reviewed_findings", {}).get(record["id"], {})
        for key in ("risk", "remediation", "acceptance", "owner", "evidence"):
            if key in review:
                record[key] = review[key]
        if review.get("status") in STATUS and review.get("evidence"):
            record["status"] = review["status"]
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
        coverage=coverage, inventory=inventory, controls=controls,
        severity_counts=Counter(r["severity"] for r in records),
        waf=manifest.get("security_controls", {}).get("crowdsec_appsec", {}).get("status", "UNVERIFIED"),
        comparison_status=comparison.get("status", "Onbekend") if comparison else "Niet aangevraagd",
        evidence=[name for name in ("scan-manifest.json", "findings.json", "inventory.json", "events.jsonl", "testssl.json", "observatory.json", "browser.json", "zap-passive.json", "comparison.json") if (out/name).is_file()])
    path = out / "assessment.dokuwiki.txt"
    path.write_text(text, encoding="utf-8")
    overview = env.get_template("host-overview.dokuwiki.j2").render(host=host, config=config, records=records, counts=counts, statuses=STATUS, controls=controls, created=manifest.get("created_at", "Onbekend"))
    (out / "start.dokuwiki.txt").write_text(overview, encoding="utf-8")
    return path
