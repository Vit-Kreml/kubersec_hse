
from stix2 import (Identity, Vulnerability, AttackPattern, Indicator,
                   Relationship, Bundle)

vendor = Identity(name="Project Jupyter", identity_class="organization")

vuln = Vulnerability(
    name="CVE-2024-22420",
    description="Stored XSS в Markdown Preview JupyterLab. Вредоносный Markdown-файл "
                "исполняет JavaScript в контексте сессии пользователя, позволяя "
                "читать данные и выполнять запросы от его имени.",
    external_references=[
        {"source_name": "cve", "external_id": "CVE-2024-22420"},
        {"source_name": "ghsa", "external_id": "GHSA-4m77-cmpx-vjc4"},
    ]
)

capec = AttackPattern(
    name="CAPEC-592 Stored XSS",
    description="Скрипт сохраняется в Markdown и исполняется при preview",
    external_references=[{"source_name": "capec", "external_id": "CAPEC-592"}]
)

attck = AttackPattern(
    name="T1059.007 JavaScript",
    description="XSS выполняется как JavaScript в браузере",
    external_references=[{"source_name": "mitre-attack", "external_id": "T1059.007"}]
)

indicator = Indicator(
    name="Markdown file with script tags or event handlers",
    pattern="[file:content MATCHES '.*(<script|onerror=|onload=|javascript:).*']",
    pattern_type="stix",
    valid_from="2024-01-19T00:00:00Z"
)

bundle = Bundle(objects=[
    vendor, vuln, capec, attck, indicator,
    Relationship(vuln.id, "targets", vendor.id),
    Relationship(vuln.id, "uses", capec.id),
    Relationship(vuln.id, "uses", attck.id),
    Relationship(indicator.id, "indicates", vuln.id),
])

with open("cve-2024-22420.stix.json", "w") as f:
    f.write(bundle.serialize(pretty=True))