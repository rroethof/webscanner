# DokuWiki assessment

Each scan also generates assessment.dokuwiki.txt. Existing reports remain unchanged.
The assessment is a concept, not a confirmed vulnerability register.

Install Jinja2 locally for report regeneration and tests:
```bash
python3 -m pip install Jinja2==3.1.6
python3 -m unittest discover -s tests -v
```

Override the built-in template by setting WEBSCANNER_ASSESSMENT_TEMPLATE_DIR to a directory containing assessment.dokuwiki.j2.
Optionally set WEBSCANNER_ASSESSMENT_CONFIG to a JSON file with organisation, author, classification and document_version.
Mount these paths read-only when using Docker. Use trusted templates only.
Copy dokuwiki/userstyle.css into your DokuWiki conf/userstyle.css (merge with existing CSS).
Verify your PDF exporter supports custom WRAP classes. Existing status classes are unchanged.

The initial version consumes normalized findings, inventory, scanner status and Nuclei coverage. TLS/header normalization, reviewed remediation and historical status reconciliation are not yet implemented. No automatic risk acceptance. Raw evidence may contain sensitive data and must remain access-controlled.

## Private configuration

Copy `config/assessment.example.json` to `config/assessment.json` and edit the copy. The latter, `config/hosts/` and `config/templates/` are ignored by Git. Never commit private host or review data. Host-specific settings are stored under the `hosts` object, keyed by hostname. Reviewed findings use stable scanner IDs; record a status only alongside evidence. The overview is a draft of current findings, not a reconstruction of historical records.

Docker example (append these options before the image name in your existing authorized scan command):

```bash
-v "$PWD/config/assessment.json:/config/assessment.json:ro" \
-e WEBSCANNER_ASSESSMENT_CONFIG=/config/assessment.json
```

The report creates assessment.dokuwiki.txt, start.dokuwiki.txt and assessment-status.json. Selected HTTP and TLS observations appear in the assessment; unrecognized or missing evidence must be reviewed. A template failure does not stop HTML reporting. Historical reconciliation, complete TLS normalization and PDF rendering still require validation.
