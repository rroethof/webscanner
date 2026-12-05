"""Read structured web controls without treating missing data as a pass."""
import hashlib
import json
from urllib.parse import urlsplit

def collect_controls(out, manifest):
    controls, findings = [], []
    target = manifest.get("target", "")
    host = urlsplit(target).hostname or target
    def read(name):
        try:
            return json.loads((out / name).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
    def add(key, title, state, detail, source, level=None, remediation=None):
        controls.append({"title": title, "status": state, "detail": detail, "source": source})
        if level:
            findings.append({"id": hashlib.sha256((host + "|" + key).encode()).hexdigest()[:16],
                             "title": title, "severity": level, "scanner": source,
                             "status": "TE VERIFIËREN", "cve": "Niet vastgesteld",
                             "reference": key, "evidence": source,
                             "remediation": remediation or "Valideer de meting en corrigeer de configuratie indien nodig."})
    data = read("observatory.json")
    tests = data.get("tests", {}) if isinstance(data, dict) else {}
    if not isinstance(tests, dict):
        tests = {}
    for key, title, level, remediation in [
        ("strict-transport-security", "HTTP Strict Transport Security", "medium", "Configureer HSTS conform platformbeleid en hertest HTTPS-responses."),
        ("content-security-policy", "Content Security Policy", "medium", "Beoordeel applicatie-eigen CSP en compatibiliteit; beperk onnodige bronnen."),
        ("x-content-type-options", "X-Content-Type-Options", "low", "Controleer nosniff op relevante responses."),
        ("x-frame-options", "Framebescherming", "low", "Controleer frame-ancestors en X-Frame-Options in samenhang."),
    ]:
        test = tests.get(key, {})
        passed = test.get("pass") if isinstance(test, dict) else None
        add(key, title, "VOLDOET" if passed is True else "TE VERIFIËREN" if passed is False else "NIET GETEST",
            str(test.get("result", "Geen bruikbaar gestructureerd bewijs")) if isinstance(test, dict) else "Geen bruikbaar bewijs",
            "observatory.json", level if passed is False else None, remediation)
    tls = read("testssl.json")
    rows = tls if isinstance(tls, list) else []
    # Only summarize recognized structured check identifiers; no arbitrary raw payloads.
    checks = {"SSLv2", "SSLv3", "TLS1", "TLS1_1", "TLS1_2", "TLS1_3", "FS", "HSTS", "BREACH", "CRIME",
              "cert_expirationStatus", "cert_chain_of_trust", "cert_signatureAlgorithm", "cert_notAfter",
              "early_data", "TLS13_early_data", "PQC", "KEMs"}
    for row in rows:
        if not isinstance(row, dict) or row.get("id") not in checks:
            continue
        key = row["id"]
        level = str(row.get("severity", "")).lower()
        detail = row.get("finding", "")
        if not isinstance(detail, str):
            continue
        # Scanner data is observation, not an independent confirmation.
        add("tls-" + key, "TLS: " + key, "TE VERIFIËREN" if level in {"low","medium","high","critical","warn"} else "INFORMATIEF",
            detail[:400], "testssl.json", level if level in {"low","medium","high","critical"} and key != "HSTS" else None)
    if not rows:
        add("tls", "TLS / PQC", "TE VERIFIËREN", "Geen ondersteunde gestructureerde TLS-uitvoer beschikbaar", "testssl.json")
    return controls, findings
