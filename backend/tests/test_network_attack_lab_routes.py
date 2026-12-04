"""Integração do laboratório de ataques controlados via Nmap/TShark."""

from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import Mock

from fastapi.testclient import TestClient
from sqlalchemy.orm import Session
from test_ssh_audits import authorize_lab, create_lab_asset, register

from app.api.v1 import security_tools_routes
from app.models.entities import Asset


def test_attack_lab_requires_verified_lab_asset_and_audits_request(
    client: TestClient, db_session: Session, monkeypatch
) -> None:
    owner = register(client, "attack-lab@lab.local")
    asset_url = create_lab_asset(client, owner)
    asset_id = asset_url.rsplit("/", 1)[-1]
    endpoint = "/api/v1/security-tools/network/attack-lab"
    payload = {"asset_id": asset_id, "profile": "RECON", "ports": [22, 80], "capture_seconds": 0}

    denied = client.post(endpoint, headers=owner, json=payload)
    assert denied.status_code == 403

    authorize_lab(client, owner, asset_url)
    scan = Mock(return_value={
        "address": "203.0.113.10",
        "profile": "RECON",
        "ports": [],
        "scripts": [],
        "findings": [],
        "summary": {
            "total": 0,
            "by_severity": {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0},
            "risk_level": "NONE",
        },
        "capture": {"available": False, "detail": "off", "summary": None},
    })
    monkeypatch.setattr(security_tools_routes, "attack_lab_scan", scan)

    response = client.post(endpoint, headers=owner, json=payload)
    assert response.status_code == 200, response.text
    assert response.json()["address"] == "203.0.113.10"
    assert scan.call_args.args[1] == [22, 80]
    assert scan.call_args.kwargs["profile"] == "RECON"
    assert scan.call_args.kwargs["capture_seconds"] == 0

    logs = client.get("/api/v1/audit-logs", headers=owner).json()
    assert any(entry["action"] == "NETWORK_ATTACK_LAB_REQUESTED" for entry in logs)


def test_attack_lab_rejects_non_lab_asset(
    client: TestClient, db_session: Session, monkeypatch
) -> None:
    owner = register(client, "attack-staging@lab.local")
    asset_url = create_lab_asset(client, owner)
    asset_id = asset_url.rsplit("/", 1)[-1]
    authorize_lab(client, owner, asset_url)

    asset = db_session.get(Asset, asset_id)
    assert asset is not None
    asset.environment = "STAGING"
    db_session.commit()
    scan = Mock()
    monkeypatch.setattr(security_tools_routes, "attack_lab_scan", scan)

    response = client.post(
        "/api/v1/security-tools/network/attack-lab",
        headers=owner,
        json={"asset_id": asset_id, "profile": "VULN", "ports": [443]},
    )

    assert response.status_code == 403
    scan.assert_not_called()


def test_attack_lab_is_disabled_in_production(client: TestClient, monkeypatch) -> None:
    owner = register(client, "attack-prod@lab.local")
    monkeypatch.setattr(
        security_tools_routes,
        "get_settings",
        lambda: SimpleNamespace(is_production=True),
    )

    response = client.post(
        "/api/v1/security-tools/network/attack-lab",
        headers=owner,
        json={
            "asset_id": "00000000-0000-0000-0000-000000000000",
            "profile": "RECON",
            "ports": [443],
        },
    )

    assert response.status_code == 403
