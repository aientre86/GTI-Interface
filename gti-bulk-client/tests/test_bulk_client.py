"""Unit and integration tests for the GTI Bulk Search MCP Client."""

from __future__ import annotations

import csv
import io
import sys
from pathlib import Path
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient

CLIENT_DIR = Path(__file__).resolve().parent.parent
if str(CLIENT_DIR) not in sys.path:
    sys.path.insert(0, str(CLIENT_DIR))

from abuseipdb import ABUSEIPDB_COLUMNS, AbuseIPDBClient
from app import app
from extractor import CSV_COLUMNS, export_records_to_csv
from ioc_parser import (
    classify_indicator,
    parse_bulk_text,
    parse_csv_content,
)
from mcp_client import GTIBulkMCPClient


def test_refang_and_classify_indicators():
    # MD5
    p_md5 = classify_indicator("44d88612fea8a8f36de82e1278abb02f")
    assert p_md5.indicator_type == "hash"
    assert p_md5.subtype == "MD5"
    assert p_md5.mcp_tool == "get_file_report"
    assert p_md5.valid is True

    # SHA-1
    p_sha1 = classify_indicator("3395856ce81f2b7382dee72602f798b642f14140")
    assert p_sha1.indicator_type == "hash"
    assert p_sha1.subtype == "SHA-1"

    # SHA-256
    p_sha256 = classify_indicator(
        "275A021BBFB6489E54D471899F7DB9D1663FC695EC2FE2A2C4538AABF651FD0F"
    )
    assert p_sha256.indicator_type == "hash"
    assert p_sha256.subtype == "SHA-256"
    assert p_sha256.indicator == "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"

    # Domain (including defanged)
    p_dom = classify_indicator("sub[.]malicious-domain[.]org")
    assert p_dom.indicator_type == "domain"
    assert p_dom.indicator == "sub.malicious-domain.org"
    assert p_dom.mcp_tool == "get_domain_report"

    # IPv4 (including defanged)
    p_ip4 = classify_indicator("198.51.100[.]42")
    assert p_ip4.indicator_type == "ip"
    assert p_ip4.subtype == "IPv4"
    assert p_ip4.indicator == "198.51.100.42"
    assert p_ip4.mcp_tool == "get_ip_address_report"

    # IPv6
    p_ip6 = classify_indicator("2001:4860:4860::8888")
    assert p_ip6.indicator_type == "ip"
    assert p_ip6.subtype == "IPv6"

    # URL (including defanged hxxps)
    p_url = classify_indicator("hxxps[:]//evil[.]example[.]com/login.php?id=1")
    assert p_url.indicator_type == "url"
    assert p_url.indicator == "https://evil.example.com/login.php?id=1"
    assert p_url.mcp_tool == "get_url_report"

    # CVE (disabled for now)
    p_cve = classify_indicator("cve-2024-3400")
    assert p_cve.indicator_type == "cve"
    assert p_cve.indicator == "CVE-2024-3400"
    assert p_cve.valid is False
    assert p_cve.mcp_tool == ""

    # Invalid / Filename
    p_inv = classify_indicator("notepad.exe")
    assert p_inv.valid is False
    assert p_inv.indicator_type == "unknown"


def test_parse_bulk_text_and_csv():
    raw_text = """
    # Threat Intel Feed
    44d88612fea8a8f36de82e1278abb02f, evil[.]com
    8.8.8.8; hxxp://bad[.]org/payload.bin
    44d88612fea8a8f36de82e1278abb02f
    """
    parsed = parse_bulk_text(raw_text, deduplicate=True)
    assert len(parsed) == 4
    types = [p.indicator_type for p in parsed]
    assert types == ["hash", "domain", "ip", "url"]

    csv_data = (
        "indicator,comment\n"
        "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f,EICAR\n"
        "1.1.1.1,DNS\n"
        "virustotal.com,Domain\n"
    )
    csv_parsed = parse_csv_content(csv_data, deduplicate=True)
    assert len(csv_parsed) == 3
    assert [p.indicator_type for p in csv_parsed] == ["hash", "ip", "domain"]


@pytest.mark.asyncio
async def test_stdio_mcp_server_list_tools():
    """Verifies that GTIBulkMCPClient connects to the real GTI MCP server over stdio."""
    client = GTIBulkMCPClient(transport="stdio")
    tools = await client.list_server_tools()
    tool_names = {t["name"] for t in tools}
    assert "get_file_report" in tool_names
    assert "get_domain_report" in tool_names
    assert "get_ip_address_report" in tool_names
    assert "get_url_report" in tool_names


@pytest.mark.asyncio
async def test_bulk_search_ioc_fields_and_ip_only_abuseipdb():
    """Tests Hash, Domain, IP (+ AbuseIPDB), URL, and skipped CVE via MCP."""
    indicators = parse_bulk_text(
        "\n".join(
            [
                "44d88612fea8a8f36de82e1278abb02f",
                "theevil.com",
                "8.8.8.8",
                "http://theevil.com/mal.exe",
                "CVE-2024-3400",
            ]
        )
    )

    class FakeVTObject:
        def __init__(self, obj_id: str, obj_type: str, attributes: dict, relationships: dict | None = None):
            self.id = obj_id
            self.error = None
            self._dict = {
                "id": obj_id,
                "type": obj_type,
                "attributes": attributes,
                "relationships": relationships or {},
            }

        def to_dict(self):
            return self._dict

    class FakeVTClient:
        async def get_object_async(self, path: str, params: dict | None = None):
            if path.startswith("/files/"):
                return FakeVTObject(
                    "44d88612fea8a8f36de82e1278abb02f",
                    "file",
                    {
                        "last_analysis_stats": {"malicious": 58, "suspicious": 2, "harmless": 0, "undetected": 10},
                        "tags": ["eicar", "dos"],
                        "last_seen_itw_date": 1700000000,
                        "mandiant_threat_actors": [{"name": "APT29"}],
                        "mandiant_malware_families": [{"name": "WELLMESS"}],
                        "gti_assessment": {
                            "verdict": {"value": "VERDICT_MALICIOUS"},
                            "threat_score": {"value": 95},
                            "contributing_factors": {
                                "mandiant_confidence_score": 90,
                            },
                        },
                    },
                )
            if path.startswith("/domains/"):
                return FakeVTObject(
                    "theevil.com",
                    "domain",
                    {
                        "last_analysis_stats": {"malicious": 12, "suspicious": 1, "harmless": 60, "undetected": 15},
                        "tags": ["phishing", "c2"],
                        "last_https_certificate": {"subject": {"CN": "*.theevil.com"}},
                        "gti_assessment": {
                            "verdict": {"value": "VERDICT_MALICIOUS"},
                            "contributing_factors": {"gti_confidence_score": 88},
                        },
                    },
                )
            if path.startswith("/ip_addresses/"):
                return FakeVTObject(
                    "8.8.8.8",
                    "ip_address",
                    {
                        "last_analysis_stats": {"malicious": 0, "suspicious": 0, "harmless": 75, "undetected": 12},
                        "as_owner": "GOOGLE",
                        "country": "US",
                        "tags": ["dns"],
                        "last_https_certificate": {"subject": {"CN": "dns.google"}},
                        "gti_assessment": {
                            "verdict": {"value": "VERDICT_UNDETECTED"},
                            "threat_score": {"value": 10},
                        },
                    },
                )
            if path.startswith("/urls/"):
                return FakeVTObject(
                    "url-id-123",
                    "url",
                    {
                        "last_analysis_stats": {"malicious": 8, "suspicious": 0, "harmless": 50, "undetected": 20},
                        "tags": ["malware-download"],
                    },
                )
            raise ValueError(f"Unexpected path: {path}")

        def iterator(self, endpoint: str, params: dict | None = None, limit: int = 10):
            async def _gen():
                if endpoint == "/collections" and "APT29" in (params or {}).get("filter", ""):
                    yield FakeVTObject(
                        "threat-actor--apt29",
                        "collection",
                        {
                            "name": "APT29",
                            "alt_names": [
                                "Midnight Blizzard (Microsoft)",
                                "COZY BEAR (CrowdStrike)",
                                "OtherAlias",
                            ],
                        },
                    )
                return

            return _gen()

        async def close_async(self):
            pass

    fake_abuse_result = {
        "AbuseIPDB | abuseConfidenceScore": 15,
        "AbuseIPDB | countryCode": "US",
        "AbuseIPDB | domain": "google.com",
        "AbuseIPDB | hostnames": "dns.google",
        "AbuseIPDB | isp": "Google LLC",
        "AbuseIPDB | lastReportedAt": "2026-01-15T10:00:00+00:00",
        "AbuseIPDB | totalReports": 4,
        "AbuseIPDB | Web offences": "Port Scan",
        "AbuseIPDB | abuseipdb link": "https://www.abuseipdb.com/check/8.8.8.8",
    }

    mcp_client = GTIBulkMCPClient(vt_api_key="dummy_key", transport="memory")
    server_root = str(mcp_client.server_root)
    if server_root not in sys.path:
        sys.path.insert(0, server_root)
    import gti_mcp.server

    mock_check_ip = AsyncMock(return_value=fake_abuse_result)
    with patch.object(gti_mcp.server, "vt_client_factory", return_value=FakeVTClient()), \
         patch.object(AbuseIPDBClient, "check_ip", mock_check_ip):
        records = await mcp_client.bulk_search(indicators)

    # AbuseIPDB must only be called once (for the IP indicator)
    assert mock_check_ip.await_count == 1
    assert mock_check_ip.await_args.args[1] == "8.8.8.8"

    assert len(records) == 5
    by_type = {r["type"]: r for r in records}

    # Hash
    assert by_type["hash"]["TI G_verdict"] == "Malicious"
    assert by_type["hash"]["TI G_score"] == 95
    assert "TI ICDC | IOC Score" not in CSV_COLUMNS
    assert by_type["hash"]["Virustotal | detections"] == 58
    assert by_type["hash"]["Virustotal | tags"] == "eicar; dos"
    assert by_type["hash"]["TI ICDC | Associated_Actors"] == "APT29"
    assert by_type["hash"]["TI ICDC | Associated_Malware"] == "WELLMESS"
    assert "Midnight Blizzard (Microsoft)" in by_type["hash"]["Associated Threat Actor"]
    assert "COZY BEAR (CrowdStrike)" in by_type["hash"]["Associated Threat Actor"]
    assert "OtherAlias" not in by_type["hash"]["Associated Threat Actor"]
    for col in ABUSEIPDB_COLUMNS:
        assert by_type["hash"][col] == ""

    # Domain
    assert by_type["domain"]["TI G_verdict"] == "Malicious"
    assert by_type["domain"]["TI G_score"] == 88
    assert by_type["domain"]["Virustotal | Certificate"] == "*.theevil.com"
    assert by_type["domain"]["Virustotal | detections"] == 12
    for col in ABUSEIPDB_COLUMNS:
        assert by_type["domain"][col] == ""

    # IP (GTI + AbuseIPDB)
    assert by_type["ip"]["verdict"] == "CLEAN"
    assert by_type["ip"]["TI G_verdict"] == "Undetected"
    assert by_type["ip"]["TI G_score"] == 10
    assert by_type["ip"]["Virustotal | as_owner"] == "GOOGLE"
    assert by_type["ip"]["Virustotal | country"] == "US"
    assert by_type["ip"]["Virustotal | Certificate"] == "dns.google"
    assert by_type["ip"]["AbuseIPDB | abuseConfidenceScore"] == 15
    assert by_type["ip"]["AbuseIPDB | isp"] == "Google LLC"
    assert by_type["ip"]["AbuseIPDB | Web offences"] == "Port Scan"
    assert by_type["ip"]["AbuseIPDB | abuseipdb link"] == "https://www.abuseipdb.com/check/8.8.8.8"

    # URL
    assert by_type["url"]["verdict"] == "MALICIOUS"
    assert by_type["url"]["Virustotal | detections"] == 8
    for col in ABUSEIPDB_COLUMNS:
        assert by_type["url"][col] == ""

    # CVE (disabled / skipped)
    assert by_type["cve"]["verdict"] == "INVALID"
    assert "disabled" in by_type["cve"]["Status"].lower()

    # Verify structured CSV export columns match IOC_IP_Investigation schema
    csv_text = export_records_to_csv(records)
    reader = list(csv.DictReader(io.StringIO(csv_text)))
    assert len(reader) == 5
    assert list(reader[0].keys()) == CSV_COLUMNS


def test_fastapi_endpoints():
    client = TestClient(app)

    # 1. Index page
    res_home = client.get("/")
    assert res_home.status_code == 200
    assert "Google Threat Intelligence" in res_home.text

    # 2. Parse endpoint
    res_parse = client.post(
        "/api/parse",
        json={"text": "8.8.8.8\nvirustotal.com\nCVE-2024-3400", "deduplicate": True},
    )
    assert res_parse.status_code == 200
    data = res_parse.json()
    assert data["counts"]["total"] == 3
    assert data["counts"]["ip"] == 1
    assert data["counts"]["domain"] == 1
    assert data["counts"]["valid"] == 2
    assert data["counts"]["invalid"] == 1

    # 3. Upload CSV endpoint
    csv_bytes = b"ioc,notes\n44d88612fea8a8f36de82e1278abb02f,test hash\nhxxps://example[.]com/test,test url\n"
    res_upload = client.post(
        "/api/upload-csv",
        files={"file": ("indicators.csv", csv_bytes, "text/csv")},
    )
    assert res_upload.status_code == 200
    up_data = res_upload.json()
    assert up_data["counts"]["hash"] == 1
    assert up_data["counts"]["url"] == 1

    # 4. Optional APP_ACCESS_TOKEN guard
    with patch.dict("os.environ", {"APP_ACCESS_TOKEN": "secret-token-123"}):
        res_unauth = client.post("/api/parse", json={"text": "8.8.8.8"})
        assert res_unauth.status_code == 401
        res_auth = client.post(
            "/api/parse",
            json={"text": "8.8.8.8"},
            headers={"X-Access-Token": "secret-token-123"},
        )
        assert res_auth.status_code == 200
