"""Verify all 7 migrated SecurityWorkbench parsers using local synthetic fixtures only."""

from __future__ import annotations

import json

from utavo.security.parsers import (
    parse_dnsx,
    parse_holehe,
    parse_httpx,
    parse_katana,
    parse_nmap_xml,
    parse_nuclei,
    parse_subfinder,
)


def test_all_seven_security_workbench_parsers_synthetic_fixtures() -> None:
    # 1. Subfinder
    sub = parse_subfinder("api.example.com\napi.example.com\nevil.other.org\n", "example.com")
    assert sub.tool == "subfinder"
    assert sub.data["hosts"] == ["api.example.com"]
    assert sub.summary["duplicates_removed"] == 1
    assert sub.summary["rejected_out_of_scope"] == 1

    # 2. HTTPX
    hx_in = "\n".join([
        json.dumps({"url": "https://app.example.com/health", "status_code": 200}),
        json.dumps({"url": "https://other.org/x", "status_code": 200}),
        "not-json",
    ])
    hx = parse_httpx(hx_in, "app.example.com")
    assert hx.tool == "httpx"
    assert len(hx.data["services"]) == 1
    assert hx.summary["rejected_out_of_scope"] == 1
    assert hx.summary["malformed_records"] == 1

    # 3. Nuclei
    nuc_in = "\n".join([
        json.dumps({"matched-at": "https://app.example.com/login", "template-id": "test-tpl", "info": {"name": "Test Issue", "severity": "medium"}}),
        json.dumps({"matched-at": "https://other.org/login", "template-id": "oos-tpl", "info": {"name": "OOS", "severity": "high"}}),
    ])
    nuc = parse_nuclei(nuc_in, "app.example.com")
    assert nuc.tool == "nuclei"
    assert len(nuc.findings) == 1
    assert nuc.findings[0].severity == "medium"

    # 4. Nmap XML
    nmap_xml = '<nmaprun><host><ports><port protocol="tcp" portid="8080"><state state="open"/><service name="http" product="uvicorn" version="0.30"/></port></ports></host></nmaprun>'
    nm = parse_nmap_xml(nmap_xml, "127.0.0.1")
    assert nm.tool == "nmap"
    assert nm.summary["open_ports"] == 1
    assert len(nm.findings) == 1

    # 5. DNSX
    dnsx_in = "\n".join([
        json.dumps({"host": "app.example.com", "a": ["127.0.0.1"]}),
        json.dumps({"host": "evil.other.org", "a": ["1.2.3.4"]}),
        "{bad json",
    ])
    dx = parse_dnsx(dnsx_in, "app.example.com")
    assert dx.tool == "dnsx"
    assert dx.summary["resolved"] == 1
    assert dx.summary["rejected_out_of_scope"] == 1
    assert dx.summary["malformed_records"] == 1
    assert dx.data["hosts"] == ["app.example.com"]

    # 6. Katana
    kat_in = "\n".join([
        json.dumps({"request": {"endpoint": "https://app.example.com/api/v1/status"}}),
        json.dumps({"request": {"endpoint": "https://evil.other.org/leak"}}),
        "broken",
    ])
    kat = parse_katana(kat_in, "app.example.com")
    assert kat.tool == "katana"
    assert kat.summary["endpoints"] == 1
    assert kat.summary["rejected_out_of_scope"] == 1
    assert kat.summary["malformed_records"] == 1
    assert kat.data["endpoints"] == ["https://app.example.com/api/v1/status"]

    # 7. Holehe
    holehe_out = "\x1b[32m[+] github.com\x1b[0m\n[-] gitlab.com\n[x] twitter.com rate limited\n3 websites checked\n"
    ho = parse_holehe(holehe_out, "user@example.com")
    assert ho.tool == "holehe"
    assert ho.summary["services_checked"] == 3
    assert ho.summary["registered"] == 1
    assert ho.summary["not_registered"] == 1
    assert ho.summary["unknown"] == 1
    assert len(ho.findings) == 1
    assert ho.findings[0].finding_type == "account-registration"
