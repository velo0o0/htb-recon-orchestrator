import tempfile
import unittest
from pathlib import Path

from recon_orchestrator.nmap import find_web_endpoints, parse_nmap_xml


NMAP_XML = """<?xml version="1.0"?>
<nmaprun>
  <host>
    <ports>
      <port protocol="tcp" portid="80">
        <state state="open"/>
        <service name="http" product="Example" version="1.0"/>
      </port>
      <port protocol="tcp" portid="22">
        <state state="open"/>
        <service name="ssh"/>
      </port>
      <port protocol="udp" portid="8080">
        <state state="open"/>
        <service name="http"/>
      </port>
    </ports>
  </host>
</nmaprun>
"""


class NmapParsingTests(unittest.TestCase):
    def test_parses_open_ports_and_only_returns_tcp_web_endpoints(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            path = Path(temporary_directory) / "nmap.xml"
            path.write_text(NMAP_XML, encoding="utf-8")

            findings = parse_nmap_xml(path)
            endpoints = find_web_endpoints("10.10.10.5", findings)

        self.assertEqual(len(findings), 3)
        self.assertEqual([endpoint.url for endpoint in endpoints], ["http://10.10.10.5:80/"])


if __name__ == "__main__":
    unittest.main()
