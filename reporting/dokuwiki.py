#!/usr/bin/env python3
"""Generate DokuWiki assessment overview with conservative ISO 27001 references."""
from pathlib import Path
from urllib.parse import urlsplit
from inventory import inventory_rows

def clean(v):
    return str(v).replace('|','/').replace('\n',' ').replace('\r',' ').replace('\\','')

def export_report(out:Path, manifest:dict, findings:list, comparison=None):
    target=manifest['target']
    host=urlsplit(target).hostname or target
    rows=['====== Ronny WebScanner | '+clean(host)+' ======',
          '===== Technisch security assessment =====','',
          '^ Eigenschap ^ Waarde ^',
          '| Platform | Ronny WebScanner |',
          '| Omschrijving | '+clean(manifest.get('description','Ronny WebScanner'))+' |',
          '| Versie | '+clean(manifest['version'])+' |',
          '| Doel | '+clean(target)+' |',
          '| Scanprofiel | '+clean(manifest['profile'])+' |',
          '| Uitgevoerd (UTC) | '+clean(manifest['created_at'])+' |',
          '| Broncode | [[https://github.com/rroethof/webscanner|Ronny WebScanner]] |',
          '| Herkomst | [[https://github.com/kpirnie/webscanner|KP WebScanner]] door Kevin Pirnie (MIT) |',
          '', '===== Samenvatting =====',
          'Dit overzicht is technische scanregistratie. Bevindingen zijn niet automatisch bevestigde kwetsbaarheden.',
          'Geen bevindingen is niet hetzelfde als een aantoonbaar veilige configuratie.',
          '', '^ Scanner ^ Status ^ Toelichting ^']
    for s in manifest['scanners']:
        rows.append('| '+clean(s['title'])+' | '+clean(s['status'])+' | '+clean(s['note'])+' |')
    inventory = manifest.get('inventory')
    if inventory is not None:
        rows.extend(['', '===== Asset- en service-inventaris =====',
                     'Nmap-import: ' + inventory['status'],
                     '^ IP-adres ^ Hostnames ^ Poort ^ Status ^ Service ^'])
        for row in inventory_rows(inventory):
            cells = ['<nowiki>' + clean(value).replace('<', '‹').replace('>', '›') + '</nowiki>' for value in row]
            rows.append('| ' + ' | '.join(cells) + ' |')
    infrastructure = manifest.get('infrastructure')
    if infrastructure is not None:
        rows.extend(['', '===== Netwerkexposure =====',
                     'Geautoriseerd IP: ' + clean(infrastructure['address']),
                     'Technisch bewijs: infrastructure.json',
                     '^ TCP-poort ^ Classificatie ^'])
        for service in infrastructure['network_exposure']:
            rows.append('| ' + clean(service['port']) + ' | ' + clean(service['classification']) + ' |')
        if infrastructure.get('coverage'):
            rows.extend(['', '^ TCP-poort ^ Discovery ^ SSH ^ TLS ^'])
            for service in infrastructure['coverage']:
                rows.append('| ' + ' | '.join(clean(service[key]) for key in ('port', 'discovery', 'ssh', 'tls')) + ' |')
        for item in infrastructure.get('tls', []):
            details = ' '.join(item.get(key, '') or '' for key in ('mode', 'version', 'cipher', 'certificate_validation', 'certificate_sha256'))
            rows.append('TLS ' + clean(item['port']) + '/tcp ' + clean(item['status']) + ' ' + clean(details))
        for assessment in infrastructure.get('testssl', []):
            rows.append('testssl.sh ' + clean(assessment['port']) + '/tcp ' +
                        clean(assessment['mode']) + ' ' + clean(assessment['status']))
            for category, status in assessment['coverage'].items():
                rows.append('  * ' + clean(category) + ': ' + clean(status))
            if assessment.get('source'):
                rows.append('  * Technisch bewijs: ' + clean(assessment['source']))
        rows.append('ISO-referenties voor technisch bewijs: ' + clean(', '.join(infrastructure['control_mapping'])))
    waf=manifest.get('security_controls',{}).get('crowdsec_appsec',{})
    rows.extend(['', '===== Security controls (afzonderlijke beoordeling) =====',
                 'Scanneruitvoering en testdekking blijven onafhankelijk van de beveiligingscontrole.',
                 '^ Controle ^ Status ^ Toelichting ^',
                 '| CrowdSec AppSec | '+clean(waf.get('status','UNVERIFIED'))+' | '+clean(waf.get('note','Geen gecorreleerd bewijs aangeleverd'))+' |'])
    for event in waf.get('events', []):
        rows.append('  * Alert '+clean(event.get('crowdsec_alert_id',''))+
                    ', regel '+clean(event.get('crowdsec_rule',''))+
                    ', CrowdSec-bewijs: '+clean(event.get('crowdsec_alert_reference',''))+
                    ', proxybewijs: '+clean(event.get('proxy_log_reference','')))
    rows.append('Een HTTP 403 zonder gekoppeld CrowdSec-alert en reverse-proxybewijs is geen bewezen CrowdSec-blokkering.')
    execution=manifest.get('execution_log',{})
    rows.extend(['', '===== Uitvoeringslogging =====',
                 'Gestructureerde gebeurtenissen: '+clean(execution.get('events',0))+'.',
                 'Afgeronde scanners: '+clean(execution.get('finished_stages',0))+'.',
                 'Scanners met foutcode: '+clean(execution.get('failed_stages',0))+'.',
                 'Voor volledige uitvoer: scan.log, events.jsonl, logs/ en de originele scanneroutput.'])
    ssh_audit = manifest.get('ssh_audit')
    if ssh_audit is not None:
        rows.extend(['', '===== SSH-cryptografie =====',
                     'Uitvoeringsstatus: ' + clean(ssh_audit['status']),
                     'Uitvoeringsgegevens: ssh-audit.json',
                     'Ruwe tooluitvoer: ssh-audit-raw.json indien beschikbaar'])
    mail_policy = manifest.get('mail_policy')
    if mail_policy is not None:
        rows.extend(['', '===== Mailbeleid =====',
                     'Uitvoeringsstatus: ' + clean(mail_policy['status']),
                     'Technisch bewijs: checkdmarc.json indien beschikbaar'])
    dns_policy = manifest.get('dns_policy')
    if dns_policy is not None:
        rows.extend(['', '===== DNS-beleid =====',
                     'Uitvoeringsstatus: ' + dns_policy['status'],
                     'Technisch bewijs: dns-policy.json'])
    browser = manifest.get('browser')
    if browser is not None:
        rows.extend(['', '===== Browserobservaties =====',
                     'Uitvoeringsstatus: ' + clean(browser['status']),
                     'JavaScript-assets: ' + clean(browser.get('javascript_assets', 'onbekend')),
                     'API-verzoeken: ' + clean(browser.get('api_requests', 'onbekend')),
                     'WebSocket-pogingen: ' + clean(browser.get('websocket_attempts', 'onbekend')),
                     'CSP-overtredingen: ' + clean(browser.get('csp_violations', 'onbekend')),
                     'Technisch bewijs: browser.json en optioneel browser.png',
                     'Referenties: OWASP A05:2021 en ISO/IEC 27001:2022 A.8.26'])
    passive_zap = manifest.get('zap_passive')
    if passive_zap is not None:
        rows.extend(['', '===== Passieve ZAP-analyse =====',
                     'Uitvoeringsstatus: ' + clean(passive_zap['status']),
                     'Geïmporteerde observaties: ' + clean(passive_zap.get('imported', 0)),
                     'Dekking: gearchiveerde HTTP-metadata',
                     'Referenties: OWASP A05:2021 en ISO/IEC 27001:2022 A.8.26'])
    javascript = manifest.get('javascript')
    if javascript is not None:
        rows.extend(['', '===== JavaScript-libraries =====',
                     'Uitvoeringsstatus: ' + clean(javascript['status']),
                     'Technisch bewijs: retirejs-raw.json indien beschikbaar',
                     'Referenties: OWASP A06:2021 en ISO/IEC 27001:2022 A.8.8'])
        if javascript['findings']:
            rows.append('^ Bibliotheek ^ Versie ^ Confidence ^ CVE en CWE ^')
            for finding in javascript['findings']:
                values = (finding['component'], finding['version'], finding['confidence'],
                          ', '.join(finding['cve'] + finding['cwe']))
                rows.append('| ' + ' | '.join(clean(value) for value in values) + ' |')
    rows.extend(['','===== Bevindingen =====','',
                 '^ Severity ^ Omschrijving ^ Getroffen URL ^ Referentie ^'])
    for f in findings:
        rows.append('| '+clean(f.get('severity','unknown'))+' | '+clean(f.get('title',''))+' | '+clean(f.get('target',''))+' | '+clean(f.get('id',''))+' |')
    if not findings:rows.append('Geen geparste Nuclei-bevindingen; controleer de scannerstatus.')
    coverage=manifest.get('metrics',{}).get('nuclei_coverage',{})
    rows.extend(['','===== Controledekking ====='])
    if coverage.get('observed'):
        rows.append('Nuclei: '+str(coverage.get('requests_completed'))+'/'+str(coverage.get('requests_expected'))+' requests ('+str(coverage.get('coverage_percent'))+'%), requestfouten: '+str(coverage.get('request_errors'))+'.')
        rows.append('Volledig en zonder fouten: '+('ja' if coverage.get('complete') else 'nee')+'.')
        rows.append(clean(coverage.get('reason','')))
    else:rows.append('Nuclei-dekking niet aantoonbaar of scanner uitgeschakeld.')
    diagnosis=manifest.get('metrics',{}).get('nuclei_error_diagnostics',{})
    rows.extend(['','===== Nuclei-foutdiagnose =====',
                 'Classificatie: '+clean(diagnosis.get('classification','UNKNOWN'))+'.',
                 'Niet-toegewezen requestfouten: '+clean(diagnosis.get('unattributed_request_errors','onbekend'))+'.',
                 'Logsignalen (geen per-request telling): '+clean(', '.join(diagnosis.get('observed_log_signals',[])) or 'geen')+'.',
                 clean(diagnosis.get('note','Geen betrouwbare foutattributie mogelijk.'))])
    rows.extend(['','===== Positieve controles en beperkingen ====='])
    rows.append('Voltooide technische controles: '+', '.join(clean(x['title']) for x in manifest['scanners'] if x['status']=='COMPLETED')+'.')
    for x in manifest['scanners']:
        if x['status'] in ('PARTIAL','FAILED','UNVERIFIED'):
            rows.append('  * '+clean(x['title'])+': '+clean(x['status'])+' - '+clean(x['note']))
    rows.extend(['','===== Openstaande acties =====',
                 '  * Controleer onvolledige of foutief afgesloten scanners tegen de ruwe logs.',
                 '  * Valideer bevindingen handmatig voordat een incident of kwetsbaarheid wordt geregistreerd.',
                 '  * Leg eigenaar, datum en eventuele remediation vast op de hostpagina.'])
    if comparison:
        rows.extend(['','===== Verschillen met vorige scan ====='])
        if comparison['status']=='COMPARABLE':
            summary=comparison['summary']
            rows.append('Nieuwe: '+str(summary['new'])+', niet meer gedetecteerd: '+str(summary['resolved'])+', ongewijzigd: '+str(summary['unchanged'])+'.')
            rows.append('Verdwenen bevindingen vereisen handmatige verificatie voordat ze als opgelost gelden.')
        else:rows.append('Geen betrouwbare vergelijking mogelijk: '+clean(comparison['reason']))
    rows.extend(['','===== ISO/IEC 27001:2022 =====',
                 'Mogelijk relevante Annex A-controls: 8.8 Management of technical vulnerabilities en 8.9 Configuration management.',
                 'Toepasselijkheid en formele controlmapping moeten per systeem worden beoordeeld. ISOPlanner blijft leidend voor het ISMS.',
                 '', '===== Auditbewijs =====',
                 'De gegenereerde bestanden bevinden zich in dezelfde scanmap:',
                 '  * scan-manifest.json (scannerstatussen en scope)',
                 '  * findings.json (genormaliseerde bevindingen)',
                 '  * report.html (offline dashboard)',
                 '  * events.jsonl (uitvoeringsgebeurtenissen, exitcodes en duur)',
                 '  * scan.log en logs/ (volledige logging, waar beschikbaar)',
                 '  * originele scanneroutputs (onbewerkte technische resultaten)',
                 '', '===== Beperkingen ====='])
    for item in manifest.get('limitations',[]):rows.append('  * '+clean(item))
    rows.extend(['','===== Opvolging =====','Status: te beoordelen. Technische validatie, eigenaar en eventuele acties moeten handmatig worden geregistreerd.',''])
    (out/'report.dokuwiki.txt').write_text('\n'.join(rows),encoding='utf-8')
