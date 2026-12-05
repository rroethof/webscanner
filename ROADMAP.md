# Roadmap Ronny WebScanner

Actuele broncode: `master`. Releaseversies worden pas vastgelegd na expliciete releasevalidatie.

## Prioriteiten na de assessmentronde van 5 december 2026

De operationele assessments tonen dat betrouwbare dekking en historische
reconciliatie belangrijker zijn dan het aantal geïntegreerde tools.
Nuclei en Nikto waren gedeeltelijk uitgevoerd in de tot nu toe beoordeelde
baselines. Een ontbrekende match is geen bewijs van afwezigheid van
kwetsbaarheden. Onderstaande roadmap is gepland werk, tenzij expliciet
als geïntegreerd beschreven.

| Prioriteit | Werkpakket | Acceptatiecriterium |
| --- | --- | --- |
| P0 | Scandekking en foutdiagnostiek | Per module aantoonbare eindstatus, requestfouten, scope en relevante versiegegevens; geen stille successen |
| P0 | Normalisatie en offline hergeneratie | Bestaande ruwe scanarchieven opnieuw verwerken zonder netwerkverkeer; positieve én negatieve controles met bronreferenties |
| P0 | Historie en auditbewijs | Persistente leesbare Finding-ID's, oorspronkelijke ernst en bewijs behouden; geen automatische afsluiting bij onvergelijkbare of gedeeltelijke tests |
| P1 | Eigen hardeningvalidators | Responsegebonden headers, cookies, compressie, redirects, CORS, caching en certificaatbewijs met geteste fixtures |
| P1 | CSP Evaluator en SSLyze | Aantoonbare extra dekking boven Observatory en testssl.sh |
| P2 | JavaScript Security Suite | Retire.js uitbreiden met lokale assetanalyse en geredigeerde bevindingen |
| P2 | API en aanvullende DAST | Offline contractanalyse eerst; actieve tests uitsluitend afzonderlijk geautoriseerd |
| P3 | Geauthenticeerde flows | Testaccounts, tokenredactie, beperkte scope en gecontroleerde testdata |
| P3 | Integraties en dashboard | Optionele inventaris-, hervalidatie- en remediationkoppelingen; geen automatische risicoacceptatie |

## Fase 1 — Betrouwbaarheid en veilige uitvoering

| Onderdeel | Bevinding in de huidige implementatie | Werk |
| --- | --- | --- |
| CLI en profielen | De CLI neemt één doel aan en leidt de hostname af met tekstsplitsing. IPv6-literals passen niet in die aanpak. | Gebruik één gevalideerde doelrepresentatie en test URL's, hostnames, poorten en IPv4/IPv6. Sinds deze wijziging is `baseline` het standaardprofiel. |
| Scope | Katana begrenst de crawl op hostname. De tweede filter controleert de origin voordat de gevonden URL's worden doorgegeven. Deze filter weigert nu ook ambigue URL's, waaronder URL's met poort 0. | Voeg defensieve scopebewaking toe voor redirects, DNS-wijzigingen en uitgaand verkeer van subprocessen. Test IPv4 en IPv6 afzonderlijk. |
| Logging en evidence | `run_logged` registreert de exitcode en duur van geselecteerde tools. Samengestelde stappen hebben minder consistente statusinformatie. Ruwe resultaten kunnen gevoelige gegevens bevatten. | Dek onderbrekingen, logschrijffouten en ontbrekende eindgebeurtenissen af. Leg versies en SHA256-checksums vast en voeg geteste secrets-redactie toe. |
| Container | De Dockerfile gebruikt meerdere dynamisch opgehaalde versies, waaronder Go-tools met `@latest` en Nuclei-templates. | Pin versies, image-digests en gegevensbestanden. Verifieer downloads en valideer de build op de ondersteunde architecturen. Leg benodigde capabilities vast en genereer een SBOM. |
| Rapportage | Het offline dashboard, de DokuWiki-export en configureerbare assessment- en hostoverzichttemplates zijn beschikbaar. Het legacyrapport gebruikt externe UIkit-assets en verwerkt enkele dynamische waarden rechtstreeks in HTML. | Escaping en offline werking afzonderlijk testen. |
| Tests | Er zijn fixtures voor scope, rapportage, Nuclei-diagnostiek, vergelijking, logging en security-control-bewijs. | Voeg tests toe voor CLI, interrupties, logschrijffouten, redirect- en DNS-beleid en de Docker-build. |

### Dekking als eerste verbeterpunt

- [ ] Onderzoek Nuclei-requestfouten en Nikto-foutlimieten met lokale
  reproductiefixtures; onderscheid netwerk-, proxy-, backend- en toolfouten.
- [ ] Registreer per run geplande en uitgevoerde controles, templateversies,
  foutcategorieën en onderbrekingen; percentages requestvoortgang zijn geen
  percentage geteste kwetsbaarheden.
- [ ] Correlatie met aangeleverde reverse-proxylogs uitsluitend bij voldoende
  tijd-, request- en bronbewijs; geen automatische toeschrijving aan WAF.
- [ ] Begrens retries, looptijd en belasting; respecteer blokkades en scope.

## Fase 2 — Findings en rapportage

Begin met het bestaande Nuclei-model en leg per bewijsbron vast welk vastgesteld gedrag een finding ondersteunt. Normaliseer bestaande uitvoer per scanner, met versiegebonden fixtures en behoud van de ruwe bron. Scheid de uitvoeringsstatus van de bevinding. Een versie-indicatie krijgt een lagere zekerheid dan direct bewijs. Voeg deduplicatie toe op basis van de combinatie van asset, service en controle. Houd bestaande fingerprints en vergelijkingsbestanden bruikbaar.

De huidige vergelijking controleert doel, profiel en Nuclei-status. Voeg vergelijkbaarheid van templateversies en instellingen toe voordat verdwenen bevindingen inhoudelijk worden geïnterpreteerd. Breid JSON, HTML en DokuWiki uit met inventarisatie, bereik van controles en concrete beperkingen. Beoordeel PDF en SARIF als optionele exports.

### Historische reconciliatie en offline rapportage

- [ ] Offline hergeneratie van JSON, HTML en DokuWiki uit opgeslagen
  scanarchieven, zonder opnieuw te scannen.
- [ ] Normaliseer testssl.sh JSON én tekstuitvoer met versiegebonden
  fixtures; rapporteer ontbrekend bewijs expliciet.
- [ ] Modelleer stabiele technische fingerprints naast persistente,
  leesbare Finding-ID's; behoud historische ernst, oorspronkelijke
  classificatie, bronlinks, status en datum.
- [ ] Scheid scannerernst, beoordelingszekerheid, opvolgstatus en
  testdekking. Retrospectieve classificatie vereist expliciete beoordeling;
  testbeperkingen krijgen geen fictieve kwetsbaarheidsernst.
- [ ] Maak herhaalruns op dezelfde dag uniek. Bewaar historische
  snapshots byte-identiek en genereer een afzonderlijk wijzigingsregister.
- [ ] Controleer statusaantallen, lokale bewijslinks en bronchecksums.
  Ondersteun configureerbare hosttemplates en gevalideerde bewijsredactie.
- [ ] Voeg SARIF toe indien de mapping betrouwbaar is; valideer
  DokuWiki/PDF-weergave afzonderlijk.

## Fase 3 — Service-inventaris en infrastructuur

Scheid assets, adressen, hostnames, virtuele hosts en services. De huidige Nmap-aanroep gebruikt al versiedetectie, maar de resultaten sturen het vervolgproces niet en de fallback begint met enkele vaste webpoorten. Offline import van bestaande Nmap-XML is geïmplementeerd voor IPv4 en IPv6 in JSON, HTML en DokuWiki. Services worden gededupliceerd per IP-adres, protocol en poort. Het model bewaart de waargenomen poortstatus, Nmap-detectiemethode en aanwezige NSE-script-ID’s. Fixtures valideren afwijkende poorten, beide adresfamilies en gedeeltelijke, ontbrekende en ongeldige XML. Gebruik hetzelfde datamodel voor IPv4 en IPv6. Werk daarna SSH-, DNS-, mail- en TLS-beoordeling uit op basis van aantoonbare meerwaarde per controle.

## Fase 4 — Web, browser en API

Voor aanvullende dekking zijn bestaande NSE-waarnemingen het eerste
uitgangspunt. `ssl-cert` kan certificaatbewijs leveren bij TLS-services en
`ssh-hostkey` kan publieke SSH-sleutels identificeren. De import legt vast
welke scripts in de XML zijn waargenomen. Nuclei ondersteunt ook passieve
verwerking van opgeslagen HTTP-responsen. De compatibiliteit per template en
met de versie in de container moet nog met fixtures worden gevalideerd.
[ssl-cert](https://nmap.org/nsedoc/scripts/ssl-cert.html) ·
[ssh-hostkey](https://nmap.org/nsedoc/scripts/ssh-hostkey.html) ·
[Nuclei-documentatie](https://github.com/projectdiscovery/nuclei-docs/blob/main/docs/nuclei/get-started.md)

Leg eerst de hiaten vast die met de huidige HTTP-uitvoer niet zichtbaar zijn. Beoordeel browsermetingen voor client-side gedrag en gebruik aangeleverde specificaties voor offline API-inventarisatie en contractcontrole. Ontwerp de verwerking van sessies en tokens samen met scopebewaking, secrets-redactie en gecontroleerde testdata.

### Eigen hardeningvalidators (voorgesteld)

| Controle | Gewenst bewijs |
| --- | --- |
| Headers / CSP | Per response en route; onderscheid header, meta-policy en report-only; lokale CSP Evaluator als aanvulling |
| Cookies | Attributen zonder cookiewaarden; onderscheid anoniem en geauthenticeerd |
| Redirects | Geautoriseerde keten, status en effectieve bestemming; stop buiten scope |
| HTTP-compressie / BREACH | Expliciete GET-onderhandeling identity/gzip/deflate/br/zstd; lege redirects niet als positieve inhoudsmeting; exploiteerbaarheid apart |
| CORS / caching | Routegebonden configuratiebewijs en onderscheid publieke en gevoelige inhoud; geen ongeautoriseerde datatoegang |
| HTTP/3 | Daadwerkelijk onderhandeld protocol onderscheiden van Alt-Svc-advertentie |
| TLS / PQC | Certificaatketen, identiteit, geldigheid en waargenomen sleuteluitwisseling; SSLyze als mogelijke tweede bron |
| security.txt | RFC 9116-syntaxis, geldigheid en contactmetadata |

### JavaScript en API

- [ ] Breid bestaande Retire.js- en optionele Playwright-integratie uit
  met veilige verzameling van toegestane assets, lokale jsluice-analyse
  en optionele Gitleaks-controle; redacteer potentiële secrets.
- [ ] Onderzoek OpenAPI/GraphQL-inventarisatie en offline contractcontrole.
  Schemathesis en Wapiti alleen in afzonderlijk goedgekeurde testprofielen
  met gecontroleerde testdata en vastgelegde belasting.
- [ ] OWASP Noir, Semgrep, Syft, Grype en Trivy zijn optionele offline
  kandidaten wanneer geautoriseerde broncode, manifesten of images
  beschikbaar zijn; geen automatische runtime-kwetsbaarheidsclaim.
- [ ] Ontwerp geauthenticeerde browserflows met testaccounts, veilige
  secretinjectie, redactie, gecontroleerde acties en expliciete scope.

## Fase 5 — Security controls, verrijking en auditbewijs

Behoud de scheiding tussen WAF-detectie, blokkadebewijs en uitvoeringsdekking. De CrowdSec-classificatie verwerkt aangeleverd bewijs. Nuclei-foutdiagnostiek staat daar afzonderlijk van. Breid dezelfde bewijsregels uit naar aanvullende platformen. Maak CVE-verrijking optioneel en leg aanvullende dekkingsstatussen en toepasselijke OWASP- en ISO-verwijzingen per controle vast. Rapporteer technisch bewijs met reikwijdte en beperkingen.

## Fase 6 — Integratie en releasevalidatie

Valideer parsers met lokale fixtures en werk de documentatie bij met uitvoeringsgedrag, resourcegebruik en bekende beperkingen per profiel. Meet bouwtijd, imagegrootte en verwerkingskosten met reproduceerbare inputs. Releasevalidatie omvat installatie, CLI-compatibiliteit, rapportages en een buildmatrix.

## Fase 7 — Optionele platformintegraties

- [ ] NetBox: read-only inventaris en scopesuggesties; nieuwe assets
  vereisen expliciete autorisatie voordat scans starten.
- [ ] ARTEX: optionele aanvullende hervalidatie met dezelfde scope,
  bewijsvereisten en testbeperkingen; menselijke beoordeling blijft leidend.
- [ ] Ansible: export van beoordeelde remediationtaken; geen automatische
  productiewijzigingen zonder afzonderlijke goedkeuring.
- [ ] DokuWiki en ISMS: configureerbare evidence- en opvolgexports;
  formele risicobesluiten blijven bij het aangewezen ISMS.
- [ ] Centrale API/dashboard: jobstatus, toegangsbeheer, auditlog,
  historie, evidence en resourcequota; pas na stabilisatie van het datamodel.

## Mogelijke toekomstige profielen

Dit zijn ontwerpvoorstellen, geen beschikbare CLI-opties:
`hardening`, `javascript`, `api`, `authenticated`, `dns`,
`mail`, `compliance` en `retest`. Behoud de bestaande
`baseline`, `webapp`, `extended` en `infra` interfaces.
Onderzoek eerst of bestaande flags en modulaire controles volstaan;
voorkom onnodige profielproliferatie.

## Toolselectie

Voorlopige selectie voor nader onderzoek. Toets vóór opname de vastgepinde upstreamversie, licentie, dependencies, resourcegebruik, Docker-build, outputschema en bewijsbetrouwbaarheid. Beoordeel voor netwerktools ook scope, belasting en foutafhandeling. Praktische metingen en compatibiliteit zijn nog niet gevalideerd.

| Kandidaat | Aandachtspunt |
| --- | --- |
| [ssh-audit](https://github.com/jtesta/ssh-audit) | SSH-algoritmen en beleidsbevindingen. Test schemawijzigingen in JSON per versie. |
| [SSLyze](https://github.com/nabla-c0d3/sslyze) | JSON als tweede TLS-bewijsbron. Eerst aantonen welke dekking ontbreekt in testssl.sh. |
| [Playwright](https://playwright.dev/) | Browserbewijs voor onder meer client-side gedrag. Weeg de browsers en runtime-dependencies af tegen de extra dekking. |
| [Schemathesis](https://schemathesis.readthedocs.io/) | Contracttests op basis van API-schema's. Beoordeel primair voor afzonderlijke testomgevingen met gecontroleerde data. |
| [Feroxbuster](https://github.com/epi052/feroxbuster) | Overlap met Gobuster en ffuf. Recursie moet aantoonbaar extra dekking bieden voordat toevoeging zinvol is. |
| [Retire.js](https://github.com/RetireJS/retire.js) | Geïntegreerd voor offline analyse van verzamelde JavaScript-assets met een vastgepinde database en rapportage. Validatie op meer bundlers staat nog open. |
| [DNSRecon](https://github.com/darkoperator/dnsrecon) | Vergelijk de gewenste DNS-recorddekking met DNSX en directe DNS-queries. |
| [checkdmarc](https://github.com/domainaware/checkdmarc) | Kandidaat voor mailbeleid, met onder meer SPF- en DMARC-validatie. Scheid DNS-fouten van beleidsbevindingen. |
| [tlsx](https://github.com/projectdiscovery/tlsx) | Vergelijk TLS-inventarisatie en exports met testssl.sh en de bestaande Nmap-resultaten. |
| [Nmap NSE](https://nmap.org/nsedoc/) | Bestaande dependency. Beoordeel iedere controle afzonderlijk op verkeer, bewijs en toepasselijkheid. |
| [Nuclei](https://docs.projectdiscovery.io/tools/nuclei/overview) | Begin met templateversies, dekkingsregistratie en betrouwbare vergelijking. |
| [ZAP Automation Framework](https://www.zaproxy.org/docs/automate/automation-framework/) | Geïntegreerd voor passieve analyse van dezelfde origin met HAR- of Playwright-headerbewijs. |
| [Syft](https://github.com/anchore/syft) | Aanvullende kandidaat voor een SBOM van de eigen scannercontainer. |
| [CSP Evaluator](https://github.com/google/csp-evaluator) | P1: lokale inhoudelijke policyanalyse; vergelijk met Observatory. |
| [jsluice](https://github.com/BishopFox/jsluice) | P2: lokale analyse van JavaScript-routes en potentiële secrets; redactie verplicht. |
| [Gitleaks](https://github.com/gitleaks/gitleaks) | P2: offline secretcontrole van geautoriseerde bestanden; geen geheimen in rapportages. |
| [Wapiti](https://github.com/wapiti-scanner/wapiti) | P2: aanvullende DAST; uitsluitend apart geautoriseerde actieve tests. |
| [mitmproxy](https://github.com/mitmproxy/mitmproxy) | Optioneel lokaal verkeersbewijs; bescherm sessiegegevens. |
| [OWASP Noir](https://github.com/owasp-noir/noir) | Offline API-inventarisatie uit beschikbare broncode. |
| [Semgrep](https://github.com/semgrep/semgrep) | Offline statische analyse van geautoriseerde broncode. |
| [Amass](https://github.com/owasp-amass/amass) | Discovery; overlap met Subfinder beoordelen, geen automatische scope-uitbreiding. |
| [Internet.nl](https://github.com/internetstandards/Internet.nl) | Onderzoek lokale validatie van internetstandaarden en overlap met eigen DNS/mail/TLS-controles. |
| [Trivy](https://github.com/aquasecurity/trivy) / [Grype](https://github.com/anchore/grype) | Offline dependency- en imageanalyse; vergelijk met OSV en SBOM-workflow. |

### DNS-beleidsbewijs

De afzonderlijke optie `--dns-policy` verzamelt CAA- en TXT-bewijs voor één
expliciet opgegeven domein. De JSON-uitvoer vermeldt ontbrekende namen,
lege antwoorden en resolverfouten afzonderlijk. Bij een reguliere scan activeert `--with-dns-policy` dezelfde controle.
Manifest, JSON-bevindingen, HTML en DokuWiki tonen de status en bevindingen.
De huidige beleidsregels melden meerdere SPF- of DMARC-records op dezelfde
exacte naam. Volledige beleidsvalidatie staat nog open.

### SSH-cryptografie

De optionele SSH-controle gebruikt ssh-audit 3.3.0 voor één expliciet
geautoriseerd IP-endpoint dat in de actuele inventaris als open SSH is
herkend. De rapportages tonen de uitvoering en genormaliseerde
algoritmebevindingen. Algemene servicegestuurde selectie staat nog open.

### Mailbeleid

`--with-mail-policy` gebruikt checkdmarc 6.0.4 voor SPF, DMARC, MTA-STS
en TLS-RPT op de al verzamelde TXT-records. Een expliciete DKIM-selector
activeert een afzonderlijke TXT-query en sleutelrecordcontrole. De
rapportages bevatten de status en configuratiebevindingen zonder dubbele
SPF- of DMARC-bevindingen. Validatie van externe DNS-verwijzingen, DKIM-
sleutelsterkte en het HTTPS-beleidsbestand van MTA-STS staan nog open.

### Infrastructuurprofiel

`--profile infra` gebruikt één expliciet toegestaan IPv4- of IPv6-adres,
bij een FQDN als afzonderlijke pin. Nmap inventariseert alleen de opgegeven
TCP-poorten. JSON, HTML en DokuWiki tonen onverwacht bereikbare services
afzonderlijk van configuratiebevindingen. Optionele controles omvatten
bevestigde SSH-cryptografie, DNS- en mailbeleid en directe TLS-handshakes
op opgegeven open poorten. Herbruikbare JSON-scope, gecontroleerde Nmap-import, SMTP STARTTLS,
optionele certificaatvalidatie en dekking per poort zijn toegevoegd.
Testssl.sh is nu optioneel per geautoriseerde poort voor uitgebreide TLS-
configuratiecontrole. STARTTLS-moduskeuzes omvatten SMTP, IMAP, POP3, FTP
en LDAP. Bewijs en dekking worden per poort gerapporteerd.


De lokale truststore en expliciete hostname- of IP-identiteit kunnen nu
ook worden gevalideerd op poorten die uitsluitend via testssl.sh zijn
geselecteerd. TLS-dekking onderscheidt gemengde categorieën met zowel
resultaten als overgeslagen controles. JSON en HTML bevatten ook de
gerapporteerde meetwaarden.


### JavaScript-libraries

Retire.js 6.1.2 analyseert verzamelde JavaScript-bestanden met een
vastgepinde database, bestandsgrootte- en looptijdlimieten en ISO- en
OWASP-verwijzingen. De rapportage koppelt exact overeenkomend
Nuclei-bewijs en bestaande OSV-afhankelijkheidsinformatie. Automatische
assetverzameling valt buiten deze module.

### Browserobservatie

De optionele Playwright/Chromium-image bevat een afzonderlijke
browserstap voor één gepinde web-origin. De module observeert client-side
gedrag zonder authenticatie of browserinteracties, draagt verzameld
JavaScript over aan Retire.js en rapporteert scopeblokkades en
geanonimiseerde browserwaarnemingen. Authenticated browserflows en het
volgen van redirects vallen buiten deze eerste versie.


### Passieve ZAP-dekking

De webprofielen gebruiken een versiebeheerd ZAP-plan met lokale HAR-import
en JSON-rapportage. Browsermetadata van het hoofddocument kan dienen
als invoer. De rapporten onderscheiden endpoints met responsbewijs van
ontdekte endpoints zonder bewijs. Actieve ZAP-scans en bodyanalyse maken
geen deel uit van dit profiel.
