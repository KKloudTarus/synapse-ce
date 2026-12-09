from pathlib import Path
from runpy import run_path

r = run_path(str(Path(__file__).with_name("java_rule_defaults.py")))["security_rule"]

RULES = [
    r(id="java-cleartext-url-http", type="hotspot", qual="sec", sev="medium", cwe="CWE-319", owasp="A02:2021",
      title="Cleartext HTTP URL", desc="Constructing a URL with the http:// scheme sends traffic unencrypted.",
      rationale="An http:// endpoint transmits data in cleartext, exposing it to interception and tampering.",
      remediation="Use https:// for network endpoints.", source="https://cwe.mitre.org/data/definitions/319.html",
      re=r'new\s+URL\s*\(\s*"http://', nc='new URL("http://api.example.com/data");', c='new URL("https://api.example.com/data");'),
]
