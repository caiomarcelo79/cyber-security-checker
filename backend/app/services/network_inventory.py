"""Inventário TCP autorizado, laboratório de ataques e resumo de capturas locais."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import time
from collections import Counter
from ipaddress import IPv4Address, IPv6Address, ip_address
from pathlib import Path
from tempfile import TemporaryDirectory
from xml.etree import ElementTree

import httpx
from fastapi import HTTPException
from security_engine.policies.scope_validator import ScopeViolationError

from app.core.config import get_settings
from app.models.entities import Asset
from app.services.network_attack_logic import (
    analyze_capture_packets,
    analyze_script_results,
    analyze_service_exposure,
    summarize_attack_findings,
)
from app.services.scan_orchestrator import ScanOrchestrator

MAX_CAPTURE_BYTES = 8 * 1024 * 1024
MAX_PACKETS = 10_000
MAX_LAB_PORTS = 256
MAX_LIVE_CAPTURE_SECONDS = 30
WINDOWS_TOOL_FOLDERS = {"nmap": "Nmap", "tshark": "Wireshark"}

LAB_PROFILES: dict[str, str] = {
    "RECON": (
        "banner,http-title,http-headers,http-server-header,http-methods,ssl-cert,"
        "ssh-auth-methods,ftp-anon,dns-zone-transfer,smb-os-discovery,smb-enum-shares"
    ),
    "VULN": (
        "http-shellshock,http-vuln-cve2017-5638,http-vuln-cve2014-3704,http-csrf,"
        "http-sql-injection,smb-vuln-ms17-010,smb-vuln-ms08-067,ssl-heartbleed,"
        "ssl-poodle,ftp-vsftpd-backdoor,ftp-anon,ssh-auth-methods"
    ),
}

_TSHARK_FIELDS = (
    "frame.protocols",
    "ip.src",
    "ip.dst",
    "ipv6.src",
    "ipv6.dst",
    "frame.time_epoch",
    "tcp.srcport",
    "tcp.dstport",
    "tcp.flags.syn",
    "tcp.flags.ack",
    "tcp.flags.reset",
    "udp.srcport",
    "udp.dstport",
    "dns.qry.name",
    "dns.flags.response",
    "http.request.method",
    "http.request.uri",
    "http.user_agent",
    "http.authorization",
    "arp.opcode",
    "arp.src.hw_mac",
    "arp.src.proto_ipv4",
    "arp.dst.proto_ipv4",
    "icmp.type",
)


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


def _decode_os_output(raw: bytes) -> str:
    for encoding in ("utf-8", "cp850", "cp1252", "latin-1"):
        try:
            return raw.decode(encoding)
        except UnicodeDecodeError:
            continue
    return raw.decode("utf-8", errors="replace")


def _find_executable(tool: str) -> str | None:
    executable = shutil.which(tool)
    if executable is not None or os.name != "nt":
        return executable
    folder = WINDOWS_TOOL_FOLDERS[tool]
    for variable in ("ProgramFiles", "ProgramFiles(x86)", "ProgramW6432"):
        if root := os.environ.get(variable):
            candidate = Path(root) / folder / f"{tool}.exe"
            if candidate.is_file():
                return str(candidate)
    return None


def _run(tool: str, args: list[str], *, timeout: int = 25) -> bytes:
    executable = _find_executable(tool)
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


def _resolve_target(asset: Asset) -> IPv4Address | IPv6Address:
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
    return address


def _parse_nmap_host(
    output: bytes, requested_ports: list[int] | range
) -> tuple[list[dict], list[dict]]:
    try:
        document = ElementTree.fromstring(output)
    except ElementTree.ParseError as exc:
        raise HTTPException(502, "O Nmap retornou um resultado inválido.") from exc
    host = document.find("host")
    if host is None or host.get("timedout") == "true":
        raise HTTPException(504, "O Nmap não concluiu o inventário do ativo.")

    rows: list[dict] = []
    scripts: list[dict] = []
    for port in host.findall("./ports/port"):
        port_number = int(port.attrib["portid"])
        state = port.find("state")
        service = port.find("service")
        rows.append({
            "port": port_number,
            "state": state.get("state", "unknown") if state is not None else "unknown",
            "service": service.get("name") if service is not None else None,
            "product": service.get("product") if service is not None else None,
            "version": service.get("version") if service is not None else None,
            "cpes": [item.text for item in service.findall("cpe") if item.text] if service is not None else [],
        })
        for script in port.findall("script"):
            scripts.append({
                "id": script.get("id", ""),
                "output": script.get("output", ""),
                "port": port_number,
            })

    for script in host.findall("./hostscript/script"):
        scripts.append({
            "id": script.get("id", ""),
            "output": script.get("output", ""),
            "port": None,
        })

    requested = set(requested_ports)
    missing_ports = requested - {row["port"] for row in rows}
    grouped = host.findall("./ports/extraports")
    if len(grouped) == 1 and grouped[0].get("count") == str(len(missing_ports)):
        rows.extend({
            "port": port,
            "state": grouped[0].get("state", "unknown"),
            "service": None,
            "product": None,
            "version": None,
            "cpes": [],
        } for port in missing_ports)
    return sorted(rows, key=lambda row: row["port"]), scripts


def _normalize_ports(
    ports: list[int] | range, *, max_range: int | None = None
) -> tuple[list[int] | range, str]:
    if isinstance(ports, range):
        if ports.stop <= ports.start:
            raise HTTPException(422, "Informe ao menos uma porta TCP.")
        if max_range is not None and ports.stop - ports.start > max_range:
            raise HTTPException(422, f"O laboratório aceita no máximo {max_range} portas por execução.")
        return ports, f"{ports.start}-{ports.stop - 1}"
    requested = sorted({int(port) for port in ports})
    if not requested:
        raise HTTPException(422, "Informe ao menos uma porta TCP.")
    if len(requested) > 32:
        raise HTTPException(422, "Informe no máximo 32 portas TCP.")
    return requested, ",".join(str(port) for port in requested)


def inventory_tcp(asset: Asset, ports: list[int] | range, *, identify_services: bool = True) -> dict:
    address = _resolve_target(asset)
    family = ["-6"] if address.version == 6 else []
    requested_ports, port_spec = _normalize_ports(ports)
    if isinstance(requested_ports, range):
        args = [*family, "-n", "-Pn", "-sT", "-p", port_spec, "-oX", "-", str(address)]
        output = _run("nmap", args, timeout=120)
    else:
        service_options = ["-sV", "--version-light"] if identify_services else []
        output = _run("nmap", [
            *family, "-n", "-Pn", "-sT", *service_options, "--host-timeout", "20s",
            "-p", port_spec, "-oX", "-", str(address),
        ])
    rows, _ = _parse_nmap_host(output, requested_ports)
    return {"address": str(address), "ports": rows}


def _windows_capture_interface(executable: str) -> str | None:
    try:
        result = subprocess.run([executable, "-D"], capture_output=True, timeout=10, check=False)
    except (OSError, subprocess.SubprocessError):
        return None
    for line in _decode_os_output(result.stdout or b"").splitlines():
        match = re.match(r"\s*(\d+)\.\s+(.+)", line)
        if match and "loopback" not in match.group(2).lower():
            return match.group(1)
    return None


def _start_live_capture(
    address: IPv4Address | IPv6Address, seconds: int, pcap_path: Path
) -> tuple[subprocess.Popen[bytes] | None, str | None]:
    if seconds <= 0:
        return None, "Captura ao vivo desativada."
    executable = _find_executable("tshark")
    if executable is None:
        return None, "TShark não está instalado no servidor."
    interface = _windows_capture_interface(executable) if os.name == "nt" else "any"
    if not interface:
        return None, "Nenhuma interface de captura disponível para o TShark."
    filter_expression = f"ip6 host {address}" if address.version == 6 else f"ip host {address}"
    args = [
        "-n", "-q", "-i", interface, "-f", filter_expression,
        "-a", f"duration:{seconds}", "-w", str(pcap_path),
    ]
    try:
        process = subprocess.Popen(
            [executable, *args],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    except OSError as exc:
        return None, f"Falha ao iniciar a captura TShark: {exc}"
    time.sleep(0.4)
    return process, None


def _finish_live_capture(
    process: subprocess.Popen[bytes] | None,
    pcap_path: Path,
    seconds: int,
    start_error: str | None,
) -> dict:
    if start_error or process is None:
        return {
            "available": False,
            "detail": start_error or "Captura ao vivo indisponível.",
            "summary": None,
        }
    try:
        process.wait(timeout=seconds + 5)
    except subprocess.TimeoutExpired:
        process.terminate()
        try:
            process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            process.kill()
    if not pcap_path.exists() or pcap_path.stat().st_size < 24:
        return {
            "available": False,
            "detail": (
                "O TShark não produziu uma captura utilizável. Verifique permissões de captura "
                "(CAP_NET_RAW/root) e a interface selecionada."
            ),
            "summary": None,
        }
    try:
        summary = summarize_capture(pcap_path.read_bytes())
    except HTTPException as exc:
        return {"available": False, "detail": str(exc.detail), "summary": None}
    return {
        "available": True,
        "detail": f"Captura ao vivo de {seconds}s processada pelo TShark.",
        "summary": summary,
    }


def attack_lab_scan(
    asset: Asset,
    ports: list[int] | range,
    *,
    profile: str = "RECON",
    capture_seconds: int = 0,
) -> dict:
    """Executa scripts NSE não destrutivos em ativo LAB e correlaciona a captura."""
    settings = get_settings()
    if settings.is_production:
        raise HTTPException(403, "O laboratório de ataques está desabilitado em produção.")
    if asset.environment != "LAB":
        raise HTTPException(403, "O laboratório de ataques aceita apenas ativos de ambiente LAB.")
    if profile not in LAB_PROFILES:
        raise HTTPException(422, "Perfil de ataque inválido.")
    seconds = max(0, min(int(capture_seconds), MAX_LIVE_CAPTURE_SECONDS))
    requested_ports, port_spec = _normalize_ports(ports, max_range=MAX_LAB_PORTS)
    address = _resolve_target(asset)
    family = ["-6"] if address.version == 6 else []

    args = [
        *family, "-n", "-Pn", "-sT", "-sV", "--version-light",
        "--host-timeout", "90s", "--script-timeout", "20s", "--max-retries", "1",
        "-p", port_spec,
        "--script", LAB_PROFILES[profile],
        "--script-args", "unsafe=0",
        "-oX", "-", str(address),
    ]

    with TemporaryDirectory() as directory:
        pcap_path = Path(directory) / "lab-attack.pcapng"
        process, capture_error = _start_live_capture(address, seconds, pcap_path)
        nmap_error: HTTPException | None = None
        output = b""
        try:
            output = _run("nmap", args, timeout=150)
        except HTTPException as exc:
            nmap_error = exc
        capture_result = _finish_live_capture(process, pcap_path, seconds, capture_error)
        if nmap_error is not None:
            raise nmap_error

    rows, scripts = _parse_nmap_host(output, requested_ports)
    findings = [*analyze_service_exposure(rows), *analyze_script_results(scripts)]
    return {
        "address": str(address),
        "profile": profile,
        "ports": rows,
        "scripts": scripts,
        "findings": findings,
        "summary": summarize_attack_findings(findings),
        "capture": capture_result,
    }


def _packet_from_row(row: dict[str, str]) -> dict[str, str]:
    return {
        "protocols": row.get("frame.protocols", ""),
        "src": row.get("ip.src", "") or row.get("ipv6.src", ""),
        "dst": row.get("ip.dst", "") or row.get("ipv6.dst", ""),
        "timestamp": row.get("frame.time_epoch", ""),
        "tcp_srcport": row.get("tcp.srcport", ""),
        "tcp_dstport": row.get("tcp.dstport", ""),
        "syn": row.get("tcp.flags.syn", ""),
        "ack": row.get("tcp.flags.ack", ""),
        "reset": row.get("tcp.flags.reset", ""),
        "udp_srcport": row.get("udp.srcport", ""),
        "udp_dstport": row.get("udp.dstport", ""),
        "dns_qname": row.get("dns.qry.name", ""),
        "dns_response": row.get("dns.flags.response", ""),
        "http_method": row.get("http.request.method", ""),
        "http_uri": row.get("http.request.uri", ""),
        "http_ua": row.get("http.user_agent", ""),
        "http_authorization": row.get("http.authorization", ""),
        "arp_opcode": row.get("arp.opcode", ""),
        "arp_src_mac": row.get("arp.src.hw_mac", ""),
        "arp_src_ip": row.get("arp.src.proto_ipv4", ""),
        "arp_dst_ip": row.get("arp.dst.proto_ipv4", ""),
        "icmp_type": row.get("icmp.type", ""),
    }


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
        args: list[str] = [
            "-n", "-r", str(capture), "-c", str(MAX_PACKETS),
            "-T", "fields", "-E", "occurrence=f",
        ]
        for field in _TSHARK_FIELDS:
            args.extend(["-e", field])
        output = _run("tshark", args, timeout=90)

    frames = output.decode("utf-8", errors="replace").splitlines()
    protocols: Counter[str] = Counter()
    conversations: Counter[tuple[str, str]] = Counter()
    packets: list[dict[str, str]] = []
    for frame in frames:
        values = frame.split("\t")
        if len(values) < len(_TSHARK_FIELDS):
            values.extend([""] * (len(_TSHARK_FIELDS) - len(values)))
        row = dict(zip(_TSHARK_FIELDS, values[: len(_TSHARK_FIELDS)], strict=False))
        packet = _packet_from_row(row)
        packets.append(packet)
        protocols.update(set(packet["protocols"].split(":")) - {""})
        if packet["src"] and packet["dst"]:
            conversations[packet["src"], packet["dst"]] += 1

    attack_indicators = analyze_capture_packets(packets)
    return {
        "packets": len(frames),
        "packet_limit_reached": len(frames) == MAX_PACKETS,
        "protocols": dict(protocols.most_common()),
        "conversations": [
            {"source": source, "destination": destination, "packets": count}
            for (source, destination), count in conversations.most_common(20)
        ],
        "attack_indicators": attack_indicators,
        "attack_summary": summarize_attack_findings(attack_indicators),
    }
