"""Testes das heurísticas de detecção de ataques em capturas e superfície Nmap."""

from __future__ import annotations

from app.services.network_attack_logic import (
    analyze_capture_packets,
    analyze_script_results,
    analyze_service_exposure,
    summarize_attack_findings,
)


def packet(**overrides: str) -> dict[str, str]:
    base = {
        "protocols": "eth:ip:tcp",
        "src": "198.51.100.10",
        "dst": "192.0.2.20",
        "timestamp": "1",
        "tcp_srcport": "50000",
        "tcp_dstport": "80",
        "syn": "0",
        "ack": "1",
        "reset": "0",
        "udp_srcport": "",
        "udp_dstport": "",
        "dns_qname": "",
        "dns_response": "",
        "http_method": "",
        "http_uri": "",
        "http_ua": "",
        "http_authorization": "",
        "arp_opcode": "",
        "arp_src_mac": "",
        "arp_src_ip": "",
        "arp_dst_ip": "",
        "icmp_type": "",
    }
    base.update(overrides)
    return base


def test_detects_port_scan_and_syn_flood() -> None:
    scan_packets = [
        packet(syn="1", ack="0", tcp_dstport=str(port)) for port in range(1, 21)
    ]
    flood_packets = [
        packet(src=f"203.0.113.{index % 10 + 1}", syn="1", ack="0", tcp_dstport="443")
        for index in range(120)
    ]

    findings = analyze_capture_packets([*scan_packets, *flood_packets])
    titles = {finding["title"] for finding in findings}

    assert "Possível varredura de portas" in titles
    assert "Possível SYN flood" in titles
    assert any(finding["mitre_attack"] == "T1046" for finding in findings)
    assert any(finding["mitre_attack"] == "T1498" for finding in findings)


def test_detects_bruteforce_scanner_and_web_payload() -> None:
    brute = [
        packet(src="198.51.100.77", syn="1", ack="0", tcp_dstport="22")
        for _ in range(35)
    ]
    web = [
        packet(
            http_method="GET",
            http_uri="/login?q=1%20UNION%20SELECT%20password%20FROM%20users",
            http_ua="sqlmap/1.8.2",
        )
    ]

    findings = analyze_capture_packets([*brute, *web])
    titles = {finding["title"] for finding in findings}
    categories = {finding["category"] for finding in findings}

    assert "Possível força bruta em SSH" in titles
    assert "User-Agent de scanner ofensivo (sqlmap)" in titles
    assert "Tentativa de SQL Injection" in titles
    assert {"FORCA_BRUTA", "RECONHECIMENTO", "EXPLORACAO_WEB"} <= categories


def test_detects_dns_tunneling_arp_spoofing_and_basic_auth() -> None:
    dns = [
        packet(
            protocols="eth:ip:udp:dns",
            dns_qname=(
                f"{index:02d}0123456789abcdef0123456789abcdef0123456789."
                "exfil.lab.invalid"
            ),
            dns_response="0",
        )
        for index in range(20)
    ]
    arp_one = packet(
        protocols="eth:arp",
        arp_opcode="2",
        arp_src_mac="aa:bb:cc:dd:ee:01",
        arp_src_ip="192.0.2.1",
    )
    arp_two = packet(
        protocols="eth:arp",
        arp_opcode="2",
        arp_src_mac="aa:bb:cc:dd:ee:02",
        arp_src_ip="192.0.2.1",
    )
    basic = packet(http_authorization="Basic dXNlcjpwYXNz")

    findings = analyze_capture_packets([*dns, arp_one, arp_two, basic])
    titles = {finding["title"] for finding in findings}

    assert "Possível tunelamento/exfiltração via DNS" in titles
    assert "Possível ARP spoofing" in titles
    assert "Autenticação HTTP Basic em texto claro" in titles
    basic_finding = next(
        finding for finding in findings if finding["title"] == "Autenticação HTTP Basic em texto claro"
    )
    assert "dXNlcjpwYXNz" not in basic_finding["evidence"]


def test_analyzes_service_exposure_and_nse_results() -> None:
    exposure = analyze_service_exposure(
        [
            {"port": 445, "state": "open", "service": "microsoft-ds", "product": "Windows", "version": "10"},
            {"port": 80, "state": "open", "service": "http", "product": None, "version": None},
            {"port": 22, "state": "closed", "service": "ssh", "product": None, "version": None},
        ]
    )
    scripts = analyze_script_results(
        [
            {"id": "smb-vuln-ms17-010", "output": "VULNERABLE: MS17-010", "port": 445},
            {"id": "ssl-poodle", "output": "NOT VULNERABLE", "port": 443},
            {"id": "ftp-anon", "output": "Anonymous FTP login allowed", "port": 21},
        ]
    )

    exposure_titles = {finding["title"] for finding in exposure}
    script_titles = {finding["title"] for finding in scripts}

    assert any("SMB exposto" in title for title in exposure_titles)
    assert any("texto claro" in title for title in exposure_titles)
    assert not any("SSH" in title for title in exposure_titles)
    assert "EternalBlue (MS17-010)" in script_titles
    assert "FTP anônimo habilitado" in script_titles
    assert not any("POODLE" in title for title in script_titles)

    summary = summarize_attack_findings([*exposure, *scripts])
    assert summary["total"] == len(exposure) + len(scripts)
    assert summary["risk_level"] == "CRITICAL"
    assert summary["by_severity"]["CRITICAL"] >= 1
    assert summary["by_severity"]["HIGH"] >= 2
