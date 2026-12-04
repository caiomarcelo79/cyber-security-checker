"""Inventário TCP autorizado e resumo de capturas locais."""

import os
import shutil
import subprocess
from collections import Counter
from ipaddress import ip_address
from pathlib import Path
from tempfile import TemporaryDirectory
from xml.etree import ElementTree

import httpx
from fastapi import HTTPException
from security_engine.policies.scope_validator import ScopeViolationError

from app.core.config import get_settings
from app.models.entities import Asset
from app.services.scan_orchestrator import ScanOrchestrator

MAX_CAPTURE_BYTES = 8 * 1024 * 1024
MAX_PACKETS = 10_000
WINDOWS_TOOL_FOLDERS = {"nmap": "Nmap", "tshark": "Wireshark"}


def lookup_cve_candidates(cpe: str) -> dict:
    parts = cpe.split(":")
    if len(parts) != 5 or parts[:2] != ["cpe", "/a"]:
        raise HTTPException(422, "Informe um CPE de aplicação com fornecedor, produto e versão.")
    vendor, product, version = parts[2:]
    if not all(
        part and part != "-" and all(char.isascii() and (char.isalnum() or char in "._-") for char in part)
        for part in (vendor, product, version)
    ):
        raise HTTPException(422, "O CPE precisa identificar uma versão específica.")
    name = f"cpe:2.3:a:{vendor}:{product}:{version}:*:*:*:*:*:*:*"
    try:
        response = httpx.get(
            "https://services.nvd.nist.gov/rest/json/cves/2.0",
            params={"cpeName": name, "isVulnerable": "", "noRejected": "", "resultsPerPage": 20},
            timeout=8,
        )
        response.raise_for_status()
        data = response.json()
    except (httpx.HTTPError, ValueError) as exc:
        raise HTTPException(503, "A consulta à base NVD está indisponível.") from exc
    candidates = []
    for item in data.get("vulnerabilities", []):
        cve = item["cve"]
        references = cve.get("references", [])
        candidates.append({
            "id": cve["id"],
            "description": next(
                (item["value"] for item in cve.get("descriptions", []) if item["lang"] == "en"), ""
            ),
            "has_metasploit_reference": any(
                ref["url"].lower().startswith((
                    "https://github.com/rapid7/metasploit-framework/",
                    "https://www.rapid7.com/db/modules/",
                ))
                for ref in references
            ),
        })
    return {"cpe": cpe, "total": data.get("totalResults", len(candidates)), "candidates": candidates}


def _run(tool: str, args: list[str], *, timeout: int = 25) -> bytes:
    executable = shutil.which(tool)
    if executable is None and os.name == "nt":
        folder = WINDOWS_TOOL_FOLDERS[tool]
        for variable in ("ProgramFiles", "ProgramFiles(x86)", "ProgramW6432"):
            if root := os.environ.get(variable):
                candidate = Path(root) / folder / f"{tool}.exe"
                if candidate.is_file():
                    executable = str(candidate)
                    break
    if executable is None:
        raise HTTPException(503, f"{tool} precisa estar instalado no servidor.")
    try:
        result = subprocess.run(
            [executable, *args],
            capture_output=True,
            check=True,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired as exc:
        raise HTTPException(504, f"{tool} excedeu o tempo de processamento.") from exc
    except (OSError, subprocess.CalledProcessError) as exc:
        raise HTTPException(422, f"{tool} não conseguiu processar a solicitação.") from exc
    return result.stdout


def inventory_tcp(asset: Asset, ports: list[int] | range, *, identify_services: bool = True) -> dict:
    try:
        scope = ScanOrchestrator.build_scope_validator_for_asset(asset)
        settings = get_settings()
        if not settings.unrestricted_targets:
            scope.block_private_networks = True
            scope.allow_local_lab_targets = (
                settings.allow_local_lab_targets
                and not settings.is_production
                and asset.environment == "LAB"
            )
            scope.lab_allowed_hosts.intersection_update(settings.parsed_lab_allowed_hosts)
        decision = scope.validate_url(asset.target_url, resolve_dns=True)
        address = ip_address(decision.resolved_ips[0])
        if address.version == 6 and address.ipv4_mapped is not None:
            address = address.ipv4_mapped
            scope.validate_ip_address(str(address), asset.hostname)
    except (ScopeViolationError, IndexError, ValueError) as exc:
        raise HTTPException(403, "Destino fora do escopo ou sem endereço válido.") from exc
    family = ["-6"] if address.version == 6 else []
    if isinstance(ports, range):
        requested_ports = ports
        args = [*family, "-n", "-Pn", "-sT", "-p", f"{ports.start}-{ports.stop - 1}", "-oX", "-", str(address)]
        output = _run("nmap", args, timeout=120)
    else:
        requested_ports = sorted(set(ports))
        port_list = ",".join(str(port) for port in requested_ports)
        service_options = ["-sV", "--version-light"] if identify_services else []
        output = _run("nmap", [
            *family, "-n", "-Pn", "-sT", *service_options, "--host-timeout", "20s",
            "-p", port_list, "-oX", "-", str(address),
        ])
    try:
        document = ElementTree.fromstring(output)
    except ElementTree.ParseError as exc:
        raise HTTPException(502, "O Nmap retornou um resultado inválido.") from exc
    host = document.find("host")
    if host is None or host.get("timedout") == "true":
        raise HTTPException(504, "O Nmap não concluiu o inventário do ativo.")
    rows = []
    for port in host.findall("./ports/port"):
        state = port.find("state")
        service = port.find("service")
        rows.append({
            "port": int(port.attrib["portid"]),
            "state": state.get("state", "unknown") if state is not None else "unknown",
            "service": service.get("name") if service is not None else None,
            "product": service.get("product") if service is not None else None,
            "version": service.get("version") if service is not None else None,
            "cpes": [item.text for item in service.findall("cpe") if item.text] if service is not None else [],
        })
    missing_ports = set(requested_ports) - {row["port"] for row in rows}
    grouped = host.findall("./ports/extraports")
    if len(grouped) == 1 and grouped[0].get("count") == str(len(missing_ports)):
        rows.extend({
            "port": port, "state": grouped[0].get("state", "unknown"),
            "service": None, "product": None, "version": None, "cpes": [],
        } for port in missing_ports)
    return {"address": str(address), "ports": sorted(rows, key=lambda row: row["port"])}


def summarize_capture(content: bytes) -> dict:
    if len(content) > MAX_CAPTURE_BYTES:
        raise HTTPException(413, "A captura excede 8 MiB.")
    if content[:4] not in {
        b"\x0a\x0d\x0d\x0a", b"\xa1\xb2\xc3\xd4", b"\xd4\xc3\xb2\xa1",
        b"\xa1\xb2\x3c\x4d", b"\x4d\x3c\xb2\xa1",
    }:
        raise HTTPException(422, "Envie uma captura PCAP ou PCAPNG.")
    with TemporaryDirectory() as directory:
        capture = Path(directory) / "capture.pcap"
        capture.write_bytes(content)
        output = _run("tshark", [
            "-n", "-r", str(capture), "-c", str(MAX_PACKETS),
            "-T", "fields", "-E", "occurrence=f", "-e", "frame.protocols",
            "-e", "ip.src", "-e", "ip.dst", "-e", "ipv6.src", "-e", "ipv6.dst",
        ])
    frames = output.decode("utf-8", errors="replace").splitlines()
    protocols: Counter[str] = Counter()
    conversations: Counter[tuple[str, str]] = Counter()
    for frame in frames:
        stack, source_v4, destination_v4, source_v6, destination_v6 = frame.split("\t", 4)
        protocols.update(set(stack.split(":")) - {""})
        source, destination = source_v4 or source_v6, destination_v4 or destination_v6
        if source and destination:
            conversations[source, destination] += 1
    return {
        "packets": len(frames),
        "packet_limit_reached": len(frames) == MAX_PACKETS,
        "protocols": dict(protocols.most_common()),
        "conversations": [
            {"source": source, "destination": destination, "packets": count}
            for (source, destination), count in conversations.most_common(20)
        ],
    }
