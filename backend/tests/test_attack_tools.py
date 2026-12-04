"""Testes das ferramentas OSINT, payloads web, credenciais e wireless."""

from __future__ import annotations

from fastapi.testclient import TestClient
from sqlalchemy.orm import Session
from test_ssh_audits import register

from app.api.v1 import security_tools_routes
from app.schemas.attack_tools import (
    AttackToolSummary,
    CredentialCommandRequest,
    HashIdentifyRequest,
    OsintDnsResult,
    OsintHttpResult,
    OsintReconResponse,
    WebPayloadRequest,
    WirelessPlanRequest,
    WordlistRequest,
)
from app.services.attack_tools_logic import (
    build_credential_commands,
    build_web_payloads,
    build_wireless_plan,
    generate_wordlist,
    identify_hash,
)


def test_web_payload_lab_encodes_and_builds_curl_without_execution() -> None:
    result = build_web_payloads(
        WebPayloadRequest(
            category="XSS",
            encoding="URL",
            target_url="https://lab-target/search",
            method="GET",
            parameter="q",
        )
    )

    assert result.payloads
    assert all(item.category == "XSS" for item in result.payloads)
    assert result.payloads[0].payload == "<script>alert(1)</script>"
    assert "%3Cscript%3E" in result.payloads[0].encoded
    assert result.curl_command is not None
    assert "curl" in result.curl_command
    assert "lab-target" in result.curl_command
    assert any("não o executa" in note for note in result.safety_notes)


def test_credential_lab_identifies_bcrypt_and_generates_commands() -> None:
    bcrypt = "$2b$12$" + ("a" * 53)
    result = identify_hash(HashIdentifyRequest(hash_value=bcrypt))

    assert result.candidates[0].hash_type == "bcrypt"
    assert result.candidates[0].hashcat_mode == 3200
    assert any("hashcat -m 3200" in command for command in result.commands)
    assert any("john" in command for command in result.commands)


def test_wordlist_generator_is_deterministic_and_limited() -> None:
    request = WordlistRequest(
        base_words=["acme", "lab"],
        include_years=True,
        include_suffixes=True,
        leetspeak=True,
        max_results=40,
    )
    first = generate_wordlist(request)
    second = generate_wordlist(request)

    assert first.count == second.count
    assert first.words == second.words
    assert 0 < first.count <= 40
    assert "acme" in first.words
    assert any(word.startswith("4cm3") for word in first.words)


def test_credential_command_builder_rejects_shell_injection() -> None:
    try:
        build_credential_commands(
            CredentialCommandRequest(
                target_host="lab-target; rm -rf /",
                service="ssh",
                username="admin",
            )
        )
    except ValueError as exc:
        assert "Host inválido" in str(exc)
    else:  # pragma: no cover - proteção contra regressão
        raise AssertionError("Host com shell deveria ser rejeitado")


def test_credential_command_builder_limits_threads_and_generates_both_tools() -> None:
    result = build_credential_commands(
        CredentialCommandRequest(
            target_host="lab-target",
            service="ssh",
            username="admin",
            wordlist_path="/usr/share/wordlists/lab.txt",
            threads=4,
        )
    )

    assert "hydra" in result.hydra
    assert "medusa" in result.medusa
    assert "-t 4" in result.hydra
    assert any("Nenhum comando é executado" in note for note in result.notes)


def test_wireless_planner_builds_commands_and_validates_bssid() -> None:
    result = build_wireless_plan(
        WirelessPlanRequest(
            action="CAPTURE",
            interface="wlan0mon",
            bssid="AA:BB:CC:DD:EE:FF",
            channel=6,
            capture_file="lab-capture",
        )
    )

    assert result.commands
    assert "airodump-ng" in result.commands[0]
    assert "AA:BB:CC:DD:EE:FF" in result.commands[0]
    assert result.legal_warning

    try:
        build_wireless_plan(
            WirelessPlanRequest(action="DEAUTH", interface="wlan0mon", bssid="invalid")
        )
    except ValueError as exc:
        assert "BSSID" in str(exc)
    else:  # pragma: no cover - proteção contra regressão
        raise AssertionError("BSSID inválido deveria ser rejeitado")


def test_attack_tool_routes_record_audit_and_return_results(
    client: TestClient, db_session: Session
) -> None:
    owner = register(client, "attack-tools@lab.local")
    base = "/api/v1/security-tools/attack"

    payload = client.post(
        f"{base}/web-payloads",
        headers=owner,
        json={"category": "SQLI", "encoding": "RAW"},
    )
    assert payload.status_code == 200, payload.text
    assert payload.json()["payloads"]

    hashed = client.post(
        f"{base}/credentials/hash",
        headers=owner,
        json={"hash_value": "5d41402abc4b2a76b9719d911017c592"},
    )
    assert hashed.status_code == 200, hashed.text
    assert hashed.json()["candidates"]

    words = client.post(
        f"{base}/credentials/wordlist",
        headers=owner,
        json={"base_words": ["acme"], "max_results": 20},
    )
    assert words.status_code == 200, words.text
    assert 0 < words.json()["count"] <= 20

    command = client.post(
        f"{base}/credentials/command",
        headers=owner,
        json={"target_host": "lab-target", "service": "ssh", "username": "admin"},
    )
    assert command.status_code == 200, command.text
    assert "hydra" in command.json()["hydra"]

    invalid_command = client.post(
        f"{base}/credentials/command",
        headers=owner,
        json={"target_host": "lab; rm -rf /", "service": "ssh"},
    )
    assert invalid_command.status_code == 422

    wireless = client.post(
        f"{base}/wireless/plan",
        headers=owner,
        json={
            "action": "CAPTURE",
            "interface": "wlan0mon",
            "bssid": "AA:BB:CC:DD:EE:FF",
            "channel": 6,
        },
    )
    assert wireless.status_code == 200, wireless.text
    assert "airodump-ng" in wireless.json()["commands"][0]

    logs = client.get("/api/v1/audit-logs", headers=owner).json()
    actions = {entry["action"] for entry in logs}
    assert "WEB_PAYLOAD_LAB_REQUESTED" in actions
    assert "CREDENTIAL_HASH_IDENTIFIED" in actions
    assert "CREDENTIAL_WORDLIST_GENERATED" in actions
    assert "CREDENTIAL_COMMAND_BUILT" in actions
    assert "WIRELESS_PLAN_REQUESTED" in actions


def test_osint_route_uses_unrestricted_mode_and_audits(
    client: TestClient, db_session: Session, monkeypatch, unrestricted_settings
) -> None:
    owner = register(client, "osint-tools@lab.local")

    def fake_osint(target: str, **_: object) -> OsintReconResponse:
        return OsintReconResponse(
            target=target,
            hostname="example.com",
            resolved_ips=["203.0.113.10"],
            dns=OsintDnsResult(a=["203.0.113.10"], spf="v=spf1 -all", dmarc="v=DMARC1; p=reject"),
            http=OsintHttpResult(reachable=True, status_code=200),
            findings=[],
            summary=AttackToolSummary(
                total=0,
                by_severity={"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0},
                risk_level="NONE",
            ),
        )

    monkeypatch.setattr(security_tools_routes, "run_osint_recon", fake_osint)

    response = client.post(
        "/api/v1/security-tools/osint/recon",
        headers=owner,
        json={"target": "example.com"},
    )

    assert response.status_code == 200, response.text
    assert response.json()["hostname"] == "example.com"
    assert response.json()["summary"]["risk_level"] == "NONE"

    logs = client.get("/api/v1/audit-logs", headers=owner).json()
    assert any(entry["action"] == "OSINT_RECON_REQUESTED" for entry in logs)
