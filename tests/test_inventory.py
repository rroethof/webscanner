import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

GENERATOR = Path(__file__).resolve().parents[1] / 'reporting' / 'generate.py'
NMAP_XML = '''<?xml version="1.0"?>
<!DOCTYPE nmaprun>
<nmaprun scanner="nmap" version="7.95">
  <host><address addr="192.0.2.5" addrtype="ipv4"/>
    <hostnames><hostname name="&lt;example&gt;"/></hostnames>
    <ports>
      <port protocol="tcp" portid="2222"><state state="open"/>
        <service name="ssh" method="probed"/><script id="ssh-hostkey"/>
      </port>
      <port protocol="tcp" portid="22"><state state="closed"/></port>
    </ports>
  </host>
  <host><address addr="192.0.2.5" addrtype="ipv4"/>
    <ports><port protocol="tcp" portid="2222"><state state="open"/>
      <service name="other" method="table"/>
    </port></ports>
  </host>
  <host><address addr="2001:0db8::1" addrtype="ipv6"/>
    <ports><port protocol="udp" portid="53"><state state="open|filtered"/>
      <service name="domain" method="table"/>
    </port></ports>
  </host>
  <runstats><finished exit="success"/></runstats>
</nmaprun>'''


class InventoryTests(unittest.TestCase):
    def render(self, directory, document):
        if document is not None:
            (directory / 'nmap.xml').write_text(document, encoding='utf-8')
        subprocess.run(
            [sys.executable, str(GENERATOR), '--out', str(directory),
             '--target', 'https://example.org'], check=True, capture_output=True,
        )
        inventory = json.loads((directory / 'inventory.json').read_text())
        manifest = json.loads((directory / 'scan-manifest.json').read_text())
        self.assertEqual(manifest['inventory'], inventory)
        return inventory

    def test_import_deduplication_and_offline_exports(self):
        with TemporaryDirectory() as tmp:
            directory = Path(tmp)
            inventory = self.render(directory, NMAP_XML)
            self.assertEqual(inventory['status'], 'IMPORTED')
            ipv4, ipv6 = inventory['assets']
            self.assertEqual(ipv4['address'], '192.0.2.5')
            self.assertEqual(len(ipv4['services']), 1)
            self.assertEqual(ipv4['services'][0]['name'], 'ssh')
            self.assertEqual(ipv4['services'][0]['port'], 2222)
            self.assertEqual(ipv4['services'][0]['script_ids'], ['ssh-hostkey'])
            self.assertEqual(ipv6['address'], '2001:db8::1')
            self.assertEqual(ipv6['services'][0]['state'], 'open|filtered')
            html = (directory / 'report.html').read_text()
            self.assertIn('&lt;example&gt;', html)
            self.assertNotIn('<example>', html)
            self.assertIn('2222/tcp', html)
            self.assertIn('53/udp', (directory / 'report.dokuwiki.txt').read_text())

    def test_missing_invalid_and_partial_evidence(self):
        for source, status in (
            (None, 'MISSING'),
            ('<nmaprun', 'INVALID'),
            (NMAP_XML.replace('<!DOCTYPE nmaprun>', '<!DOCTYPE nmaprun [<!ENTITY x "test">]>'), 'INVALID'),
            (NMAP_XML.replace('exit="success"', 'exit="error"'), 'PARTIAL'),
        ):
            with self.subTest(status=status), TemporaryDirectory() as tmp:
                self.assertEqual(self.render(Path(tmp), source)['status'], status)
