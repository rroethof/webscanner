# Ronny WebScanner - Remote Web Application & Infrastructure Security Assessment Framework

**Status:** actuele versie op `master`. Gebruik een Git-commit voor reproduceerbare builds; een releaseversie wordt alleen vermeld wanneer die expliciet is vastgesteld.

Ronny WebScanner is een Docker-gebaseerde verzameling tools voor technische security-assessments van webapplicaties en hun publicatieomgeving. Het project is een fork van [KP WebScanner](https://github.com/kpirnie/webscanner) van Kevin Pirnie.

De scanner verzamelt technisch bewijs en helpt bij de beoordeling daarvan. Een scan zonder bevindingen is geen garantie dat een applicatie veilig is.

> Gebruik de scanner uitsluitend voor systemen waarvoor je expliciet toestemming hebt. Sommige profielen voeren actieve, potentieel belastende controles uit.

## Snel starten

Bouw de ontwikkelversie vanuit de actuele `master`-branch:

```bash
docker buildx build --load \
  --build-arg WEBSCANNER_REVISION="$(git rev-parse HEAD)" \
  -t ronny-webscanner:master .
```

Controleer of de benodigde tools in de container beschikbaar zijn:

```bash
docker run --rm ronny-webscanner:master --check-deps
```

Voer een beperkte scan uit op een geautoriseerd doel:

```bash
mkdir -p results

docker run --rm --network host \
  --cap-add NET_ADMIN --cap-add NET_RAW \
  -v "$PWD/results:/output" \
  -e SCAN_OUTPUT_UID="$(id -u)" -e SCAN_OUTPUT_GID="$(id -g)" \
  ronny-webscanner:master \
  https://example.org --profile baseline -o example
```

Voor een webapp-assessment:

```bash
docker run --rm --network host \
  --cap-add NET_ADMIN --cap-add NET_RAW \
  -v "$PWD/results:/output" \
  -e SCAN_OUTPUT_UID="$(id -u)" -e SCAN_OUTPUT_GID="$(id -g)" \
  ronny-webscanner:master \
  https://example.org --profile webapp \
  --skip-sqlmap --skip-zap --skip-botblocker \
  -o webapp-review
```

Vervang `example.org` door het geautoriseerde doel. De voorbeelden gebruiken `--network host` en netwerkcapabilities om de netwerktools binnen Docker te kunnen gebruiken. Controleer of deze rechten in jouw omgeving nodig en toegestaan zijn.

De container voert de scanners nog steeds als root uit. Met `SCAN_OUTPUT_UID` en `SCAN_OUTPUT_GID` zet het scanproces bij normale beëindiging de eigendom van de nieuw aangemaakte scanmap terug naar de hostgebruiker. Bij abrupt afbreken (bijvoorbeeld `docker kill -s KILL`) kan herstel van bestandsrechten alsnog nodig zijn. Gebruik bij `-o` uitsluitend één mapnaam, zonder padcomponenten.

Een bestaand rapport opnieuw genereren kan vanuit de host met `python3 reporting/generate.py --out /pad/naar/bestaande/scanmap --target https://example.org`. Een lege of niet-bestaande `--out` wordt geweigerd; bestaande scanmappen worden niet automatisch aangemaakt.

## Scanprofielen en opties

| Profiel | Gebruik | Standaard Nuclei-instellingen |
| --- | --- | --- |
| `baseline` | Beperkte technische uitgangsmeting, zonder crawlen | 10 requests/s, concurrency 3 |
| `webapp` | Webapplicatieonderzoek met endpoint discovery | 10 requests/s, concurrency 3 |
| `extended` | Uitgebreidere actieve controles | 20 requests/s, concurrency 5 |

Zonder `--profile` gebruikt de scanner `baseline`. Dit profiel voert actieve controles uit met een beperktere set scanners. Bestaande scripts die de uitgebreide scan nodig hebben, kunnen expliciet `--profile extended` meegeven.

Veelgebruikte opties:

| Optie | Betekenis |
| --- | --- |
| `-o NAAM` | Bewaar resultaten onder `/output/NAAM/` |
| `--profile baseline\|webapp\|extended` | Kies het scanprofiel |
| `--severity LEVELS` | Filter de Nuclei-severities |
| `--nuclei-rate N` | Stel de Nuclei-requestlimiet in |
| `--nuclei-concurrency N` | Stel de Nuclei-concurrency in |
| `--previous PAD` | Vergelijk met een eerdere scanmap |
| `--allow-oast` | Sta externe Nuclei OAST/Interactsh-callbacks expliciet toe |
| `--check-deps` | Controleer geïnstalleerde tools |
| `--skip-*` | Schakel specifieke controles uit; zie `--help` |

Nuclei gebruikt standaard `-ni`, zodat externe Interactsh-callbacks uitstaan. `--allow-oast` schakelt die beperking alleen uit wanneer dat uitdrukkelijk gewenst en toegestaan is.

De volledige CLI-help is beschikbaar met:

```bash
docker run --rm ronny-webscanner:master --help
```

## Scopebewaking

De scanner gebruikt twee maatregelen voor endpoint discovery:

1. Katana draait met `-fs fqdn` om de crawl tot de opgegeven hostname te beperken.
2. `scripts/scope_filter.py` filtert de gevonden URL's op exact HTTP(S)-origin (protocol, hostname en poort), dedupliceert ze en maakt een afzonderlijk bestand met afgewezen URL's.

De filter weigert onder meer poort 0, backslashes, witruimte in URL's en afwijkende authorities. Een hostname met afsluitende punt blijft een afzonderlijke origin.

De relevante bestanden zijn `endpoints-raw.txt`, `endpoints.txt` en `endpoints-out-of-scope.txt`. Vervolgscanners zoals Arjun en Dalfox gebruiken de gefilterde lijst; SQLMap kan die lijst eveneens gebruiken.

**Dit is nog geen volledige scopegarantie voor de gehele scanengine.** Redirects en afzonderlijke actieve tools moeten nog verder worden gecontroleerd. Gebruik de scanner niet voor een domein zonder toestemming voor de bijbehorende actieve tests.

## Resultaten en auditbewijs

De scanner maakt per run een map met de ruwe tooluitvoer en aanvullende rapportages.

| Bestand | Inhoud |
| --- | --- |
| `scan.log` | Gecombineerde uitvoer, standaard met UTC-tijdstempel per regel |
| `events.jsonl` | JSON Lines: start en afloop per gemeten scanner, exitcode en duur in seconden |
| `logs/*.log` | Afzonderlijke, volledige stdout/stderr-uitvoer van scanners die `run_logged` gebruiken |
| `*_console.txt` | Bestaande scannerlogs blijven behouden voor rapportage en foutdiagnose |
| `scanner-exitcodes.tsv` | Werkelijke exitcodes van geregistreerde scannerprocessen |
| `scanner-status.tsv` | Expliciete statuscorrecties, zoals `PARTIAL` en `NOT_APPLICABLE` |
| `scan-manifest.json` | Doel, profiel, scannerstatussen, dekking en beperkingen |
| `findings.json` | Genormaliseerde bevindingen uit Nuclei-, DNS-, mail- en SSH-controles |
| `report.html` | Zelfstandig offline dashboard |
| `report-legacy.html` | Oorspronkelijk uitgebreid UIkit-rapport |
| `report.dokuwiki.txt` | Technisch scanoverzicht voor DokuWiki |
| `assessment.dokuwiki.txt` | Configureerbaar technisch assessment in DokuWiki-formaat (concept) |
| `start.dokuwiki.txt` | Actueel hostoverzicht volgens v0.5 (concept) |
| `assessment-status.json` | Status van de assessmentexport |
| `comparison.json` | Vergelijking met een eerdere scan, indien aangevraagd |

De rapportgenerator normaliseert Nuclei-bevindingen en bevindingen uit de optionele DNS- en SSH-controles. De ruwe uitvoer blijft beschikbaar als technisch bewijs.

### Uitvoeringslogging

Standaard krijgt elke regel in `scan.log` een UTC-tijdstempel. De uitvoer blijft tegelijkertijd live in de terminal zichtbaar. Met `--no-log-timestamps` schakel je alleen de tijdstempels van de gecombineerde tekstuitvoer uit; `events.jsonl` houdt altijd gestructureerde tijdstempels.

Scanners die via `run_logged` lopen hebben een eigen logbestand onder `logs/`, een begin- en eindgebeurtenis en hun werkelijke exitcode. Per stap wordt ook de verstreken tijd in hele seconden opgeslagen. De ruwe resultaten zoals `nuclei.json`, `ports.txt` en `testssl.json` blijven ongewijzigd. Sommige samengestelde stappen, zoals de botblocker-controle en OSV-scanning, gebruiken nog eigen uitvoerbestanden; die zijn nog niet volledig opgenomen in de gestructureerde eventregistratie.

Een voorbeeld van `events.jsonl`:

```json
{"timestamp":"2026-11-25T08:00:00Z","scanner":"nuclei","event":"started"}
{"timestamp":"2026-11-25T08:01:10Z","scanner":"nuclei","event":"completed","exit_code":0,"duration_seconds":70}
```

Nieuwe scanmappen en logs worden standaard aangemaakt met beperkte bestandsrechten (`umask 077`). Scanneruitvoer kan gevoelige URL's, tokens of sessiegegevens bevatten. Logs worden daarom niet automatisch gepubliceerd of geredigeerd. Controleer ze vóór delen of uploaden. Retentie, checksums en automatische geheimenmaskering zijn nog niet geïmplementeerd.

### Scannerstatussen

| Status | Betekenis |
| --- | --- |
| `COMPLETED` | De tool heeft volgens de beschikbare uitvoeringsgegevens succesvol afgerond |
| `PARTIAL` | De scan is niet aantoonbaar volledig uitgevoerd |
| `FAILED` | De tool heeft een bekende foutstatus |
| `OUTPUT_PRESENT` | Er is uitvoer, maar succesvolle afronding is niet bevestigd |
| `UNVERIFIED` | Er is onvoldoende bewijs voor een betrouwbare status |
| `NOT_APPLICABLE` | De controle is voor het doel niet van toepassing |
| `SKIPPED` | De controle is bewust overgeslagen |

Bij Nuclei worden exitcode en gerapporteerde requestdekking apart beoordeeld. Een exitcode 0 met requestfouten leidt niet automatisch tot `COMPLETED`. Ook Nikto die op zijn HTTP-foutlimiet stopt en Arjun met bekende doelfouten worden als gedeeltelijk beoordeeld.

Een status zegt niets op zichzelf over de aanwezigheid of afwezigheid van kwetsbaarheden.

## CrowdSec en WAF-beoordeling

**Scanneruitvoering, testdekking en effectiviteit van beveiligingsmaatregelen zijn verschillende beoordelingen.** Een WAF die een aanval bewust met HTTP 403 tegenhoudt, kan correct functioneren terwijl een kwetsbaarheidstest de achterliggende applicatie niet volledig bereikt.

Een losse HTTP 403 bewijst niet dat CrowdSec de blokkering heeft veroorzaakt.

De rapportgenerator kan optioneel door een beheerder gecorreleerd bewijs verwerken. Plaats in de betreffende scanmap een `waf-evidence.json`:

```json
{
  "events": [
    {
      "host": "example.org",
      "http_status": 403,
      "crowdsec_alert_id": "ALERT_ID",
      "crowdsec_rule": "crowdsecurity/example-rule",
      "crowdsec_alert_reference": "cscli alerts inspect ALERT_ID",
      "proxy_log_reference": "access.log:2026-11-24T08:41:24"
    }
  ]
}
```

Bij een passende hostname, HTTP 403 en ingevulde verwijzingen naar zowel CrowdSec als de reverse-proxylog rapporteert de generator `CONTROL_EFFECTIVE` voor deze aangeleverde gebeurtenissen. Zonder bruikbaar bewijs blijft de status `UNVERIFIED`.

Deze classificatie is **geen automatische koppeling met CrowdSec**. Het programma controleert de externe logs niet zelfstandig en verifieert niet dat de bewijsverwijzingen inhoudelijk kloppen. Nuclei-requestfouten blijven afzonderlijk zichtbaar en worden niet automatisch aan CrowdSec toegeschreven.

De functie is momenteel onderdeel van `reporting/generate.py`, niet van de algemene `scan.sh`-CLI. Voor het opnieuw genereren van een bestaand rapport moet je de oorspronkelijke doel- en profielgegevens aan de rapportgenerator doorgeven; houd er rekening mee dat dit de rapportbestanden in de bestaande scanmap opnieuw schrijft.

## Asset- en service-inventaris

De offline rapportgenerator leest bestaande `nmap.xml`-resultaten en schrijft
`inventory.json` (schema 1). Dezelfde inventaris is opgenomen in het manifest,
HTML en DokuWiki. Services worden gekoppeld aan IP-adres, transportprotocol en
poort. Bij dubbele waarnemingen krijgt `open` voorrang op `open|filtered` en
actieve protocoldetectie (`probed`) op een poorttabel (`table`) bij gelijke
poortstatus. Hostnames blijven waargenomen namen bij hetzelfde IP-adres.

De importstatus is `IMPORTED`, `PARTIAL`, `MISSING` of `INVALID`. Een
inventaris beschrijft uitsluitend de beschikbare XML-waarnemingen. Ruwe XML
blijft beschikbaar als bewijs. Bij dubbele poortwaarnemingen blijven de
waargenomen NSE-script-ID's bewaard.

## Scans vergelijken

Gebruik `--previous` en zorg dat de eerdere scanmap via dezelfde Docker-volume beschikbaar is:

```bash
docker run --rm --network host \
  --cap-add NET_ADMIN --cap-add NET_RAW \
  -v "$PWD/results:/output" \
  -e SCAN_OUTPUT_UID="$(id -u)" -e SCAN_OUTPUT_GID="$(id -g)" \
  ronny-webscanner:master \
  https://example.org --profile baseline -o example \
  --previous /output/example/example.org_20261123_190000
```

Vergelijkingen vereisen hetzelfde doel, hetzelfde profiel en voldoende betrouwbare Nuclei-dekking. De vergelijking onderscheidt nieuwe, ongewijzigde en niet meer gedetecteerde findings. **Niet meer gedetecteerd is niet automatisch opgelost.**

Bij ontbrekend of structureel ongeldig vergelijkingsbewijs krijgt de vergelijking de status `NOT_COMPARABLE` met een reden. Het offline rapport van de huidige scan blijft beschikbaar.

## Ontwikkeling en kwaliteit

De actuele ontwikkelversie staat op [master](https://github.com/rroethof/webscanner/tree/master).
Gebruik een expliciete releasetag wanneer je een vaste versie wilt bouwen.

Voer de bestaande tests lokaal uit:

```bash
bash -n scan.sh
python3 -m unittest discover -s tests -v
```

De tests vervangen geen volledige Dockerbuild of gecontroleerde praktijkbeproeving. Een commit op master is niet automatisch een gevalideerde release.

Meerdere kernscanners leggen nu hun werkelijke procesexitcode vast via `run_logged`, waaronder WhatWeb, httpx, DNSX, Naabu, Nmap, testssl.sh, Nikto, Katana, Arjun, Dalfox, SQLMap, Nuclei en Wafw00f. Exitcode 0 bewijst op zichzelf geen volledige kwetsbaarheidsdekking.

De belangrijkste resterende werkzaamheden zijn exitcode- en timingregistratie voor de overige stappen, verdere redirect- en scopebeveiliging, betrouwbare verwerking van Nikto/Arjun/Dalfox en uitgebreidere rapportage. Zie [ROADMAP.md](ROADMAP.md) voor de ontwikkelplanning.

## Licentie en herkomst

Ronny WebScanner bouwt voort op [KP WebScanner](https://github.com/kpirnie/webscanner) van Kevin Pirnie, onder de MIT-licentie. De oorspronkelijke attributie blijft behouden in [LICENSE](LICENSE) en [NOTICE.md](NOTICE.md).

Meegeleverde externe scanners zijn afzonderlijke projecten met hun eigen licentievoorwaarden.

## DNS-beleidsrecords opvragen

Met `--dns-policy example.org` geeft de CLI uitsluitend JSON met CAA en
TXT-records voor het opgegeven domein en zijn vaste DMARC-, MTA-STS- en
TLS-RPT-namen. Dit gebruikt de ingestelde DNS-resolver. Er draait geen algemeen
scanprofiel. De uitvoer behoudt per query de DNS-status en de records voor
de gevraagde naam en het gevraagde type.

`NOERROR` met een lege lijst en `NXDOMAIN` blijven afzonderlijk zichtbaar.
Bij time-outs of resolverfouten levert de CLI gedeeltelijke uitvoer met
exitcode 1. Gebruik bij een reguliere scan `--with-dns-policy`. De controle gebruikt dan
de hostname uit de doel-URL, schrijft `dns-policy.json` en wordt opgenomen in
de uitvoeringslogging, het manifest en de offline rapporten. `--skip-dns`
slaat ook deze controle over.

De scanner meldt meerdere afzonderlijke SPF- of DMARC-records op dezelfde
exacte naam als configuratiebevinding. SPF- en DMARC-overerving, volledige
beleidsvalidatie, DNSSEC, CAA-overerving en MTA-STS-inhoud vallen buiten
de dekking. [SPF (RFC 7208)](https://www.rfc-editor.org/rfc/rfc7208.html) ·
[DMARC (RFC 9989)](https://www.rfc-editor.org/rfc/rfc9989.html)

## SSH-cryptografie beoordelen

Geef bij een reguliere scan expliciet één toegestaan numeriek endpoint op
met `--ssh-audit-endpoint 192.0.2.10:2222` of
`--ssh-audit-endpoint '[2001:db8::10]:2222'`. De controle start alleen als
een geslaagde Nmap-run exact dat IP en die TCP-poort als open SSH-service
heeft geïdentificeerd met een protocolprobe. Een poortnaam uit de Nmap-tabel
is onvoldoende. Als het numerieke IP ook de doelhost van de scan is, neemt
Nmap de expliciet opgegeven poort mee. Bij een hostname moet de poort al
in de bestaande Nmap-poortselectie vallen.
`--skip-ssh-audit` heeft voorrang.

De controle gebruikt SSH-handshakes voor protocol- en algoritmebeoordeling.
Er zijn geen inloggegevens nodig en de verbinding gebruikt het opgegeven IP
rechtstreeks. De snelheidstest van ssh-audit staat uit. Begrens de totale
toollooptijd met `--ssh-audit-timeout` (1–120 seconden, standaard 15).
[Upstream-opties voor ssh-audit 3.3.0](https://github.com/jtesta/ssh-audit/tree/v3.3.0)

In `ssh-audit.json` staan de status, werkelijke tool-exitcode en looptijd.
Exitcodes 2 en 3 duiden bij geldige algoritme-uitvoer op waarschuwingen of
configuratiebevindingen. `ssh-audit-raw.json` bevat de ongewijzigde
standaarduitvoer. Manifest, HTML, DokuWiki en `findings.json` nemen de
uitkomst op. Onbekende algoritmen blijven als ruwe waarneming beschikbaar.

## Mailbeleid beoordelen met checkdmarc

Gebruik `--with-mail-policy` bij een reguliere scan. Dit activeert de
bestaande DNS-beleidsverzameling en valideert de verkregen SPF-, DMARC-,
MTA-STS- en TLS-RPT-TXT-records met de parsers uit checkdmarc 6.0.4.
`--skip-dns` heeft voorrang. Voeg bekende DKIM-selectors toe met
`--dkim-selector NAME`, maximaal tien per scan. De DKIM-controle vraagt
alleen de genoemde selectors op en controleert onder meer het public-key-tag
en de Base64-codering.

`--mail-policy-timeout` begrenst de checkdmarc-stap op 1–120 seconden,
standaard 30. De voorafgaande DNS-beleidsverzameling houdt haar eigen
querytime-outs. De nieuwe module volgt geen DNS-aliases of externe
SPF-verwijzingen en haalt het MTA-STS-beleidsbestand niet via HTTPS op.
Checks die aanvullend DNS-bewijs nodig hebben, worden als gedeeltelijk
gerapporteerd. DKIM-sleutelsterkte en volledige MTA-STS-beleidsvalidatie
vallen buiten deze dekking.

`checkdmarc.json` bevat de ongewijzigde parserresultaten voor succesvol
geparseerde records, de status per controle en DKIM-DNS-bewijs. Het
scanmanifest en de offline rapporten tonen de uitvoeringsstatus. Relevante
configuratieproblemen verschijnen in `findings.json`. Dubbele SPF- en
DMARC-records blijven bevindingen van de bestaande DNS-beleidscontrole.
[checkdmarc 6.0.4](https://pypi.org/project/checkdmarc/6.0.4/)

## Infrastructuurprofiel

```bash
bash scan.sh 192.0.2.10 --profile infra \
  --infra-ports 22,443,993 --infra-expected-ports 22,993 \
  --ssh-audit-endpoint 192.0.2.10:22 --infra-tls-ports 993
```

Gebruik een letterlijk IPv4- of IPv6-adres. Voor een FQDN is een expliciete
`--infra-address IP` vereist. Deze keuze koppelt de naam aan het toegestane
adres. DNS-antwoorden wijzigen de netwerkbestemming niet. Geef maximaal
128 afzonderlijke TCP-poorten op. `--infra-expected-ports none` classificeert
alle open toegestane poorten als onverwacht. Zonder verwachtingen blijft
de classificatie open. Een onverwacht open poort is exposure, geen
bevestigde kwetsbaarheid.

Nmap gebruikt een TCP-connectscan met één parallelle probe, maximaal één
retry en `--infra-rate` (standaard 10) als Nmap-verkeerslimiet.
`--infra-stage-timeout` begrenst Nmap, DNS-verzameling en elke directe
TLS-stap. `--infra-timeout` begrenst alle netwerkstappen samen. Het offline
rapport wordt daarna gemaakt. De limiet in Nmap geldt niet als algemene
pakketlimiet voor SSH, DNS of TLS.

Met `--ssh-audit-endpoint` schakelt de Nmap-run lichte versieherkenning in.
De SSH-controle start alleen bij een bevestigde SSH-service binnen de
toegestane TCP-scope. Voor een FQDN activeren `--with-dns-policy` en
`--with-mail-policy` de bestaande beleidscontroles. `--infra-tls-ports`
test expliciet opgegeven open poorten met één directe TLS-handshake. Ook
niet-HTTP-services met impliciete TLS worden ondersteund. De handshake
registreert de onderhandelde TLS-versie, cipher en certificaatvingerafdruk.
SMTP STARTTLS en certificaatvertrouwen zijn optioneel via de hieronder
beschreven scopeopties. De enkele handshake inventariseert geen cipher suites. De hieronder beschreven
testssl.sh-controle test meerdere suites en protocolversies.

`infrastructure.json`, het manifest, HTML en DokuWiki tonen exposure,
TLS-waarnemingen en relevante ISO/IEC 27001:2022-verwijzingen. DNS-, mail-
en SSH-configuratiebevindingen blijven in `findings.json`. Het profiel gebruikt geen Naabu of Nuclei. Testssl.sh is optioneel per
geautoriseerde poort. De bestaande webprofielen
blijven beschikbaar.

### Herbruikbare infrastructuurscope

Leg de autorisatie en de gewenste controles eenmaal vast in bijvoorbeeld
`scope.json`. Start de scan met `bash scan.sh @scope.json --profile infra`.

```json
{
  "schema_version": 1,
  "target": "mail.example.org",
  "address": "192.0.2.10",
  "tcp_ports": [22, 25, 993],
  "expected_tcp_ports": [22, 25, 993],
  "ssh_port": 22,
  "tls_ports": [993],
  "smtp_starttls_ports": [25],
  "verify_tls": true,
  "mail_policy": true,
  "dkim_selectors": ["selector1"]
}
```

Gebruik `--infra-discovery pad/naar/nmap.xml` om één geslaagde inventaris
voor hetzelfde IP en dezelfde toegestane poorten te hergebruiken. De
rapportage onderscheidt geïmporteerd bewijs van een nieuwe Nmap-meting.
Geïmporteerde resultaten kunnen verouderd zijn. FQDN's blijven aan het
aangeleverde IP gekoppeld. Een DNS-antwoord kan die pin niet veranderen.

`verify_tls` (of `--infra-verify-tls`) valideert de certificaatketen en
identiteit met de truststore van de omgeving. Certificaatafwijzingen worden
configuratiebevindingen met de verificatiereden als bewijs. De
SMTP STARTTLS-controle doet alleen een begroeting, EHLO en STARTTLS.
De rapporten tonen per toegestane poort de discovery-, SSH- en TLS-dekking.
Het netwerkbudget geldt ook voor deze nieuwe controles.

### Uitgebreide TLS-beoordeling

Kies met `--infra-testssl PORT:MODE` expliciet welke open poorten een
uitgebreide TLS-beoordeling krijgen. De optie is herhaalbaar. In een
scopebestand kan hetzelfde met bijvoorbeeld
`"testssl": {"993": "direct", "143": "imap", "25": "smtp"}`.
De modi zijn `direct` voor impliciete TLS en `smtp`, `imap`, `pop3`,
`ftp` en `ldap` voor STARTTLS. `--skip-ssl` schakelt deze uitgebreide
controle uit.

De scanner gebruikt het geautoriseerde IP voor de verbinding en de
opgegeven FQDN voor SNI en identiteit. Met `--infra-verify-tls` of
`"verify_tls": true` valideert de scanner de certificaatketen en de FQDN
of het IP tegen de lokale truststore. Dit geldt ook wanneer de poort
uitsluitend via de uitgebreide testssl.sh-configuratie is opgegeven,
zowel voor directe TLS als voor de vijf STARTTLS-modi.

Testssl.sh draait met de protocol-, cipher-, forward-secrecy- en
certificaatcontroles. Het profiel start geen kwetsbaarheidstests,
MX-scan of online intrekkingscontrole. De uitgebreide controle kan
tientallen handshakes uitvoeren. De netwerk- en staptime-outs blijven
van toepassing. De Nmap-snelheidslimiet geldt niet voor testssl.sh.

Per poort bewaart de scanner `testssl-PORT.json` en de console-uitvoer.
Het manifest, HTML en DokuWiki tonen welke categorieën zijn gerapporteerd
en welke gedeeltelijk zijn uitgevoerd, zijn overgeslagen of ontbreken.
JSON en HTML tonen ook gerapporteerde meetwaarden, waaronder
protocolversies, cipher suites en signature algorithms. Eenzelfde certificaatafwijzing
uit de directe handshake en testssl.sh wordt één configuratiebevinding.
De dekking hangt af van OpenSSL, het doel en het netwerkbudget.
[Upstream-opties](https://github.com/testssl/testssl.sh/blob/e921d68e5e748cba438dd600b7e9923a1e1bd316/doc/testssl.1.md)

## Statische JavaScript-analyse

Voeg aan een webscan `--retirejs-assets /pad/naar/javascript` toe en mount
die map read-only in Docker. De scanner kan ook bestanden hergebruiken die
onder `javascript/` in de scanmap beschikbaar zijn. Retire.js analyseert
`.js`, `.mjs` en `.cjs` als data, inclusief herkenbare bibliotheken in
bundles en geminificeerde bestanden. De module voert JavaScript niet uit
en downloadt geen aanvullende bestanden.

Optioneel koppelt `.webscanner-assets.json` relatieve bestandsnamen aan
de oorspronkelijke URL's, bijvoorbeeld
`{"app.min.js":"https://example.org/assets/app.min.js"}`. De module weigert
een herkomst buiten dezelfde HTTP(S)-origin. Voor bestanden zonder mapping
rapporteert de scanner een lokaal pad en SHA256-hash. Symlinks worden niet
gevolgd.

Met `--retirejs-timeout` stel je 1–600 seconden in (standaard 45).
`--retirejs-max-bytes` begrenst één bestand (standaard 4 MiB, maximaal
16 MiB). Het totaal is begrensd op 512 bestanden en 64 MiB.
`--skip-retirejs` heeft voorrang. De Docker-image pint Retire.js op
6.1.2 en controleert de SHA256 van de database uit de overeenkomstige
upstreamrevisie. De scanner gebruikt die database offline.

De JSON-, HTML- en DokuWiki-rapportages tonen de uitvoeringsstatus.
`findings.json` bevat bibliotheek, versie, confidence, CVE en CWE waar
beschikbaar. Een identieke asset-URL en CVE koppelen Retire.js- en
Nuclei-bewijs aan één bevinding. Een OSV-match voor dezelfde npm-naam,
versie en CVE wordt als aanvullend afhankelijkheidsbewijs toegevoegd.
Versieherkenning berust op de beschikbare signaturen en kan bij zwaar
getransformeerde bundles onvolledig zijn.
[Retire.js 6.1.2](https://www.npmjs.com/package/retire/v/6.1.2)

## Browserobservatie met Playwright

Bouw de optionele browserimage met
`docker build --target browser -t ronny-webscanner:master-browser .`.
Die bevat Playwright 1.64.1 en de bijbehorende Chromium-build. De
standaardimage bevat Chromium niet. De browserstap draait als een aparte
non-rootgebruiker met ingeschakelde Chromium-sandbox. Gebruik een Docker-
seccompprofiel dat de benodigde user namespaces toestaat. Als de sandbox
niet start, faalt de browserstap. Behoud de sandbox en gebruik bij voorkeur
containerlimieten voor geheugen en processen.
[Playwright Docker-documentatie](https://playwright.dev/python/docs/docker)

Gebruik in een webprofiel `--with-playwright --playwright-address IP`.
De browser observeert het opgegeven hoofddocument en toegestane
subresources binnen dezelfde HTTP(S)-origin. Alle toegestane requests
gebruiken het opgegeven IP. Navigatie naar andere pagina's, redirects,
externe requests en andere HTTP-methoden dan GET en HEAD worden
geblokkeerd. WebSocket-pogingen worden geregistreerd zonder verbinding
met de server. De module vult geen formulieren in en stuurt geen
authenticatiegegevens mee.

Het manifest, `browser.json`, HTML en DokuWiki tonen CSP, mixed content,
cookie-attributen en aantallen consolefouten, API- en WebSocket-pogingen.
Externe verwijzingen blijven beperkt tot origins. API-paden worden gehasht.
De module bewaart geen cookie-inhoud, responsheaders met sessiewaarden,
querystrings of consoleberichten. `--playwright-screenshot` bewaart
optioneel de zichtbare pagina als bewijs. Behandel screenshots als
gevoelige scanuitvoer. Gebruik alleen anonieme doelen zonder secrets in
de opgegeven scan-URL.

Verzamelde JavaScript-responsen gaan automatisch naar Retire.js wanneer
die stap beschikbaar is. Een expliciete `--retirejs-assets`-map heeft
voorrang. `--skip-playwright` en `--skip-retirejs` zijn onafhankelijk.
Standaard gelden een totale looptijd van 25 seconden, 4 MiB per respons,
32 MiB totaal en maximaal 100 requests. Gebruik `--playwright-timeout`
en `--playwright-max-bytes` om de eerste twee grenzen aan te passen.
Sites die redirects, externe scripts, cookies, gecomprimeerde responsen
of ingelogde sessies vereisen kunnen hierdoor slechts deels renderen.

## Passieve ZAP-analyse

ZAP 2.17.1 gebruikt een versiebeheerd Automation Framework-plan met
passieve configuratie, lokale HAR-import, wachtrijverwerking en
JSON-rapportage. Voeg `--zap-har /pad/naar/opname.har` toe aan een
webprofiel, of laat Playwright automatisch de metadata van het
waargenomen hoofddocument aanleveren. `--skip-zap` heeft voorrang.

De import accepteert alleen geregistreerde GET- en HEAD-responsen van
dezelfde HTTP(S)-origin. De stap verzendt de requests niet opnieuw.
Requestheaders, cookies, querystrings en bodies worden verwijderd.
Alleen geselecteerde responsheaders blijven over. Een bestaand
`endpoints.txt` wordt gebruikt om te tellen welke ontdekte endpoints
responsbewijs hebben. Een endpoint zonder responsbewijs wordt niet getest.

`--zap-timeout` begrenst de stap op 1–600 seconden, standaard 90.
`--zap-max-entries` begrenst de import op 1–500 observaties, standaard
100. `zap-passive-raw.json` bewaart de oorspronkelijke ZAP-resultaten.
De offline rapporten tonen dekking, status en genormaliseerde alerts.
Een ontbrekende CSP op hetzelfde doel wordt gekoppeld aan gelijkwaardig
Playwright- of Nuclei-bewijs. De stap doet geen actieve analyse of
bodyanalyse. Gebruik opnames zonder gevoelige waarden in URL-paden of
in de geselecteerde responsheaders.
[ZAP Automation Framework](https://www.zaproxy.org/docs/desktop/addons/automation-framework/) ·
[HAR-import](https://www.zaproxy.org/docs/desktop/addons/import-export/automation/)

## DokuWiki assessment en lokale configuratie

Zie [README-assessment.md](README-assessment.md) voor de automatische exports, severity-kleuren, templates, Docker-mounts en configuratie. Kopieer [config/assessment.example.json](config/assessment.example.json) naar de door Git genegeerde `config/assessment.json`. De configuratie ondersteunt algemene instellingen, wildcard-domeinen en exacte hostnamen. Houd echte organisatie- en infrastructuurgegevens buiten Git. De exports zijn concepten; volledige historische reconciliatie en PDF-validatie zijn nog niet afgerond.

### Build-identiteit

De standaard buildversie is `master`; `WEBSCANNER_VERSION` kan bij een expliciete release worden ingesteld als build-argument. Geef `WEBSCANNER_REVISION` mee met de volledige Git-commit voor audittraceerbaarheid. Het scanmanifest bevat versie en revisie; zonder build-argument is de revisie `unknown`. Bouw vanuit een schone checkout voor betrouwbare herleidbaarheid. Externe tools en templates zijn nog niet allemaal vastgepind.
