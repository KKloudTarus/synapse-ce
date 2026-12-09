from pathlib import Path
from runpy import run_path

r = run_path(str(Path(__file__).with_name("python_rule_defaults.py")))["security_rule"]


RULES = [
    r(id="python-flask-cors-wildcard", type="hotspot", qual="sec", sev="medium", cwe="CWE-942", owasp="A05:2021",
      title="Wildcard CORS (flask-cors)", desc='origins="*" allows any site to make cross-origin requests.',
      rationale="A wildcard origin lets any website read authenticated cross-origin responses.",
      remediation="Pass an explicit list of allowed origins.",
      source="https://cwe.mitre.org/data/definitions/942.html",
      re=r'''origins\s*=\s*["']\*["']''', nc='CORS(app, origins="*")', c='CORS(app, origins=["https://app.example.com"])'),
]
