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
