# DokuWiki security-assessment

De actuele ontwikkelversie staat op [master](https://github.com/rroethof/webscanner/tree/master). De assessmentgenerator draait automatisch na een reguliere scan. De bestaande technische exports blijven behouden.

| Bestand | Functie |
| --- | --- |
| assessment.dokuwiki.txt | Gedateerd technisch assessment, concept |
| start.dokuwiki.txt | Hostoverzicht volgens de v0.5-structuur, huidige registraties |
| assessment-status.json | Status van de assessmentexport |
| report.dokuwiki.txt | Bestaande technische export |
| report.html | Bestaand offline dashboard |

Scannerclassificatie, opvolgstatus en testdekking zijn afzonderlijke dimensies. Scannerbevindingen zijn standaard TE VERIFIËREN. Geen automatische risicoacceptatie. De export bevat geselecteerde HTTP- en TLS-controles; volledige normalisatie en historische reconciliatie zijn nog niet voltooid.

## Lokale configuratie

```bash
git switch master
git pull --ff-only origin master
cp -n config/assessment.example.json config/assessment.json
git check-ignore -v config/assessment.json
```

Pas de lokale JSON aan. De openbare voorbeeldconfiguratie bevat fictieve gegevens. Commit geen private infrastructuurgegevens. Git negeert config/assessment.json, config/hosts/ en config/templates/. De laatste twee zijn gereserveerd voor lokale bestanden; hosts worden momenteel uit de JSON-configuratie gelezen.

De configuratie ondersteunt globale waarden, wildcard-domeinen en exacte hostnamen onder hosts. Globale waarden worden eerst toegepast, daarna passende wildcards van minst naar meest specifiek, en als laatste de exacte host. Sleutels worden hoofdletterongevoelig vergeleken; een afsluitende DNS-punt wordt genegeerd. Een wildcard *.example.org matcht subdomeinen op labelgrenzen, inclusief diepere subdomeinen, maar niet example.org zelf of example.org.invalid. Lijsten en objecten worden per top-level sleutel vervangen, niet samengevoegd. Een lege lijst kan dus geërfde shared_services uitschakelen.

Gebruik management_context voor expliciet bevestigde beheerinformatie en shared_services voor gedeelde IP-services. De netwerkmetingen blijven zichtbaar. Reviewed_findings (JSON-sleutel reviewed_findings) gebruikt stabiele scanner-ID's; statuswijzigingen vereisen een bewijsreferentie. De beheerder blijft verantwoordelijk voor validatie.

## Docker

```bash
docker buildx build --load --target browser \
  --build-arg WEBSCANNER_REVISION="$(git rev-parse HEAD)" \
  -t ronny-webscanner:master-browser .
```

Voeg vóór de image in het bestaande scancommando toe:

```bash
-v "$PWD/config/assessment.json:/config/assessment.json:ro" \
-e WEBSCANNER_ASSESSMENT_CONFIG=/config/assessment.json
```

Bij lokale rapportgeneratie wordt config/assessment.json automatisch gezocht naast de reporting-directory. De omgevingsvariabele heeft voorrang. In Docker is een expliciete read-only mount nodig.

## Templates en kleuren

Gebruik WEBSCANNER_ASSESSMENT_TEMPLATE_DIR voor een directory met beide templates: assessment.dokuwiki.j2 en host-overview.dokuwiki.j2. Mount de directory read-only in Docker. Gebruik uitsluitend vertrouwde templates.

Voeg dokuwiki/userstyle.css samen met conf/userstyle.css op de DokuWiki-server. De WRAP-plugin levert de statusopmaak; de aangepaste severity-classes leveren de ernstkleuren. Controleer of de PDF-exportplugin die CSS ondersteunt.

## Tests en beperkingen

```bash
python3 -m pip install Jinja2==3.1.6
bash -n scan.sh
python3 -m unittest discover -s tests -v
```

Docker- en PDF-validatie blijven nodig. Ruwe evidence kan gevoelige gegevens bevatten en moet beschermd worden opgeslagen. Een hostoverzicht bevat alleen actuele registraties en mag een bestaande historische startpagina niet blind overschrijven.
