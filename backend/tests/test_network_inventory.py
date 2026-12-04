from types import SimpleNamespace
from unittest.mock import Mock

import httpx
import pytest
from fastapi import HTTPException

from app.services import network_inventory


def test_inventory_passes_only_validated_ip_and_parses_service(monkeypatch):
    run = Mock(return_value=b"""
        <nmaprun><host><ports><port portid="443"><state state="open"/>
        <service name="https" product="Example" version="1.0">
        <cpe>cpe:/a:example:server:1.0</cpe></service></port></ports></host></nmaprun>
    """)
    monkeypatch.setattr(network_inventory, "_run", run)
    asset = SimpleNamespace(
        hostname="8.8.8.8", target_url="https://8.8.8.8", environment="STAGING", excluded_paths=[],
    )

    result = network_inventory.inventory_tcp(asset, [443, 443])

    tool, args = run.call_args.args
    assert tool == "nmap"
    assert args[-1] == "8.8.8.8"
    assert args[args.index("-p") + 1] == "443"
    assert result["ports"] == [{
        "port": 443, "state": "open", "service": "https", "product": "Example",
        "version": "1.0", "cpes": ["cpe:/a:example:server:1.0"],
    }]


def test_inventory_rejects_private_destination_before_running(monkeypatch):
    run = Mock()
    monkeypatch.setattr(network_inventory, "_run", run)
    asset = SimpleNamespace(
        hostname="127.0.0.1", target_url="http://127.0.0.1", environment="STAGING", excluded_paths=[],
    )

    with pytest.raises(HTTPException) as failure:
        network_inventory.inventory_tcp(asset, [443])

    assert failure.value.status_code == 403
    run.assert_not_called()


def test_direct_port_check_skips_service_probes(monkeypatch):
    run = Mock(return_value=b"<nmaprun><host><ports/></host></nmaprun>")
    monkeypatch.setattr(network_inventory, "_run", run)
    asset = SimpleNamespace(
        hostname="8.8.8.8", target_url="https://8.8.8.8", environment="STAGING", excluded_paths=[],
    )

    network_inventory.inventory_tcp(asset, [443], identify_services=False)

    tool, args = run.call_args.args
    assert tool == "nmap"
    assert "-sT" in args
    assert "-sV" not in args


def test_inventory_sends_an_inclusive_port_interval(monkeypatch):
    run = Mock(return_value=b"<nmaprun><host><ports/></host></nmaprun>")
    monkeypatch.setattr(network_inventory, "_run", run)
    asset = SimpleNamespace(
        hostname="8.8.8.8", target_url="https://8.8.8.8", environment="STAGING", excluded_paths=[],
    )
    network_inventory.inventory_tcp(asset, range(17, 6658))
    tool, args = run.call_args.args
    assert tool == "nmap"
    assert args[args.index("-p") + 1] == "17-6657"
    assert "-sV" not in args


def test_capture_summarizes_protocols_and_conversations(monkeypatch):
    run = Mock(return_value=b"eth:ip:tcp:tcp\t192.0.2.1\t192.0.2.2\t\t\n")
    monkeypatch.setattr(network_inventory, "_run", run)
    result = network_inventory.summarize_capture(b"\x0a\x0d\x0d\x0a")

    assert result["packets"] == 1
    assert result["protocols"] == {"eth": 1, "ip": 1, "tcp": 1}
    assert result["conversations"] == [{"source": "192.0.2.1", "destination": "192.0.2.2", "packets": 1}]


def test_nvd_returns_reference_indicator_without_module_details(monkeypatch):
    response = httpx.Response(200, request=httpx.Request("GET", "https://services.nvd.nist.gov"), json={
        "totalResults": 1,
        "vulnerabilities": [{"cve": {
            "id": "CVE-2025-99999",
            "descriptions": [{"lang": "en", "value": "Example vulnerability."}],
            "references": [{"url": "https://www.rapid7.com/db/modules/example/"}],
        }}],
    })
    get = Mock(return_value=response)
    monkeypatch.setattr(network_inventory.httpx, "get", get)

    result = network_inventory.lookup_cve_candidates("cpe:/a:example:server:1.0")

    assert get.call_args.kwargs["params"]["cpeName"] == "cpe:2.3:a:example:server:1.0:*:*:*:*:*:*:*"
    assert result["candidates"] == [{
        "id": "CVE-2025-99999", "description": "Example vulnerability.", "has_metasploit_reference": True,
    }]


def test_attack_lab_uses_fixed_nse_scripts_and_reports_findings(monkeypatch):
    run = Mock(return_value=b"""
        <nmaprun><host>
          <ports>
            <port portid="445"><state state="open"/>
              <service name="microsoft-ds" product="Windows" version="10"/>
            </port>
          </ports>
          <hostscript><script id="smb-vuln-ms17-010" output="VULNERABLE: MS17-010"/></hostscript>
        </host></nmaprun>
    """)
    monkeypatch.setattr(network_inventory, "_run", run)
    asset = SimpleNamespace(
        hostname="8.8.8.8", target_url="https://8.8.8.8", environment="LAB", excluded_paths=[],
    )

    result = network_inventory.attack_lab_scan(asset, [445], profile="VULN", capture_seconds=0)

    tool, args = run.call_args.args
    assert tool == "nmap"
    assert args[-1] == "8.8.8.8"
    assert "--script-args" in args
    assert args[args.index("--script-args") + 1] == "unsafe=0"
    scripts = args[args.index("--script") + 1]
    assert "smb-vuln-ms17-010" in scripts
    assert "dos" not in scripts.split(",")
    assert result["profile"] == "VULN"
    assert result["capture"]["available"] is False
    assert result["summary"]["risk_level"] == "CRITICAL"
    assert any(finding["category"] == "NSE" for finding in result["findings"])


def test_attack_lab_rejects_non_lab_asset_before_running(monkeypatch):
    run = Mock()
    monkeypatch.setattr(network_inventory, "_run", run)
    asset = SimpleNamespace(
        hostname="8.8.8.8", target_url="https://8.8.8.8", environment="STAGING", excluded_paths=[],
    )

    with pytest.raises(HTTPException) as failure:
        network_inventory.attack_lab_scan(asset, [443])

    assert failure.value.status_code == 403
    run.assert_not_called()


def test_capture_extracts_attack_indicators_from_tshark_fields(monkeypatch):
    fields = [
        "eth:ip:tcp", "198.51.100.10", "192.0.2.20", "", "", "1",
        "50000", "80", "1", "0", "0", "", "", "", "",
        "GET", "/login?q=1%20UNION%20SELECT%201", "sqlmap/1.8", "",
        "", "", "", "", "",
    ]
    run = Mock(return_value="\t".join(fields).encode())
    monkeypatch.setattr(network_inventory, "_run", run)

    result = network_inventory.summarize_capture(b"\x0a\x0d\x0d\x0a")

    tool, args = run.call_args.args
    assert tool == "tshark"
    assert "http.user_agent" in args
    assert result["packets"] == 1
    assert result["attack_summary"]["risk_level"] in {"HIGH", "CRITICAL"}
    titles = {finding["title"] for finding in result["attack_indicators"]}
    assert "User-Agent de scanner ofensivo (sqlmap)" in titles
    assert "Tentativa de SQL Injection" in titles


def test_capture_rejects_invalid_file_signature(monkeypatch):
    run = Mock()
    monkeypatch.setattr(network_inventory, "_run", run)

    with pytest.raises(HTTPException) as failure:
        network_inventory.summarize_capture(b"not-a-pcap")

    assert failure.value.status_code == 422
    run.assert_not_called()


def test_finish_live_capture_summarizes_tshark_output(monkeypatch, tmp_path):
    pcap = tmp_path / "lab.pcapng"
    pcap.write_bytes(b"\x0a\x0d\x0d\x0a" + b"\x00" * 20)
    process = Mock()
    summary = Mock(return_value={"packets": 3, "attack_indicators": []})
    monkeypatch.setattr(network_inventory, "summarize_capture", summary)

    result = network_inventory._finish_live_capture(process, pcap, 5, None)

    process.wait.assert_called_once_with(timeout=10)
    summary.assert_called_once_with(pcap.read_bytes())
    assert result["available"] is True
    assert result["summary"]["packets"] == 3
