"""Heurísticas determinísticas de detecção de ataques e exposição de serviços.

As rotinas são deliberadamente conservadoras: cada resultado é um indício
técnico que precisa de confirmação humana. Nenhuma função executa tráfego;
elas apenas classificam pacotes já capturados pelo TShark e metadados
retornados pelo Nmap.
"""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from typing import Any
from urllib.parse import unquote

SEVERITY_ORDER = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")

_AUTH_PORTS = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    110: "POP3",
    143: "IMAP",
    389: "LDAP",
    445: "SMB",
    993: "IMAPS",
    995: "POP3S",
    1433: "MSSQL",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    5900: "VNC",
    6379: "Redis",
    27017: "MongoDB",
}

_SERVICE_EXPOSURE: dict[int, tuple[str, str, str, str]] = {
    21: (
        "FTP exposto",
        "HIGH",
        "CWE-319",
        "Desative FTP ou migre para SFTP/FTPS restrito por origem e por conta.",
    ),
    23: (
        "Telnet exposto",
        "CRITICAL",
        "CWE-319",
        "Desative o Telnet e utilize SSH com autenticação forte e MFA.",
    ),
    25: (
        "SMTP exposto",
        "MEDIUM",
        "CWE-319",
        "Restrinja o relay SMTP, habilite STARTTLS e autenticação de envio.",
    ),
    110: (
        "POP3 exposto",
        "MEDIUM",
        "CWE-319",
        "Substitua POP3 por POP3S ou IMAPS com TLS obrigatório.",
    ),
    143: (
        "IMAP exposto",
        "MEDIUM",
        "CWE-319",
        "Substitua IMAP por IMAPS com TLS obrigatório.",
    ),
    445: (
        "SMB exposto",
        "HIGH",
        "CWE-284",
        "Bloqueie SMB na borda, aplique patches do MS17-010 e restrinja a redes administrativas.",
    ),
    1433: (
        "MSSQL exposto",
        "HIGH",
        "CWE-284",
        "Restrinja o acesso ao banco a VPN/bastion e nunca o exponha à internet.",
    ),
    3306: (
        "MySQL/MariaDB exposto",
        "HIGH",
        "CWE-284",
        "Restrinja o acesso ao banco a VPN/bastion e nunca o exponha à internet.",
    ),
    3389: (
        "RDP exposto",
        "HIGH",
        "CWE-284",
        "Restrinja o RDP a VPN/bastion, habilite NLA e MFA e monitore tentativas de logon.",
    ),
    5432: (
        "PostgreSQL exposto",
        "HIGH",
        "CWE-284",
        "Restrinja o acesso ao banco a VPN/bastion e nunca o exponha à internet.",
    ),
    5900: (
        "VNC exposto",
        "HIGH",
        "CWE-284",
        "Restrinja o VNC a VPN/bastion e utilize autenticação forte com tunelamento TLS.",
    ),
    6379: (
        "Redis exposto",
        "CRITICAL",
        "CWE-284",
        "Restrinja o Redis a localhost/rede interna, habilite autenticação e desative comandos perigosos.",
    ),
    9200: (
        "Elasticsearch exposto",
        "CRITICAL",
        "CWE-284",
        "Restrinja o Elasticsearch a rede interna, habilite autenticação e TLS.",
    ),
    11211: (
        "Memcached exposto",
        "HIGH",
        "CWE-284",
        "Restrinja o Memcached a rede interna e habilite autenticação/SASL.",
    ),
    27017: (
        "MongoDB exposto",
        "HIGH",
        "CWE-284",
        "Restrinja o MongoDB a VPN/rede interna e habilite autenticação e TLS.",
    ),
}

_CLEARTEXT_SERVICES = {"ftp", "telnet", "http", "smtp", "pop3", "imap", "rlogin", "rsh"}

_SCANNER_USER_AGENTS: dict[str, str] = {
    "sqlmap": "sqlmap",
    "nikto": "Nikto",
    "nmap scripting engine": "Nmap NSE",
    "masscan": "Masscan",
    "zgrab": "zgrab",
    "nessus": "Nessus",
    "openvas": "OpenVAS",
    "acunetix": "Acunetix",
    "netsparker": "Netsparker",
    "gobuster": "Gobuster",
    "dirbuster": "DirBuster",
    "ffuf": "ffuf",
    "wfuzz": "Wfuzz",
    "nuclei": "Nuclei",
    "wpscan": "WPScan",
    "hydra": "Hydra",
}

_WEB_PATTERNS: tuple[tuple[str, re.Pattern[str], str, str, str, str], ...] = (
    (
        "PATH_TRAVERSAL",
        re.compile(r"(?:\.\./|%2e%2e(?:%2f|/)|\.\.%5c)", re.IGNORECASE),
        "HIGH",
        "CWE-22",
        "T1190",
        "Tentativa de path traversal",
    ),
    (
        "SQL_INJECTION",
        re.compile(
            r"(?:\bunion\b[\s+]+(?:all[\s+]+)?\bselect\b"
            r"|\bor\b[\s+]+['\"]?1['\"]?[\s+]*=[\s+]*['\"]?1\b"
            r"|\bsleep\s*\(|\bbenchmark\s*\(|information_schema)",
            re.IGNORECASE,
        ),
        "CRITICAL",
        "CWE-89",
        "T1190",
        "Tentativa de SQL Injection",
    ),
    (
        "XSS",
        re.compile(r"(?:<script|%3cscript|onerror\s*=|javascript:)", re.IGNORECASE),
        "HIGH",
        "CWE-79",
        "T1190",
        "Tentativa de Cross-Site Scripting",
    ),
    (
        "LOG4SHELL",
        re.compile(r"(?:\$\{jndi:|%24%7bjndi:)", re.IGNORECASE),
        "CRITICAL",
        "CWE-502",
        "T1190",
        "Tentativa de exploração Log4Shell",
    ),
    (
        "COMMAND_INJECTION",
        re.compile(
            r"(?:[;|&]{1,2}\s*(?:wget|curl|nc|bash|sh|cmd|powershell)\b"
            r"|\$\([^)]{1,120}\))",
            re.IGNORECASE,
        ),
        "CRITICAL",
        "CWE-78",
        "T1190",
        "Tentativa de injeção de comando",
    ),
    (
        "LOCAL_FILE_INCLUSION",
        re.compile(r"(?:etc/passwd|win\.ini|proc/self/environ)", re.IGNORECASE),
        "HIGH",
        "CWE-98",
        "T1190",
        "Tentativa de inclusão de arquivo local",
    ),
)

_SCRIPT_METADATA: dict[str, tuple[str, str, str, str, str]] = {
    "ssl-heartbleed": (
        "Heartbleed (CVE-2014-0160)",
        "CRITICAL",
        "CWE-125",
        "T1190",
        "Atualize o OpenSSL afetado e revogue certificados/chaves expostas.",
    ),
    "ssl-poodle": (
        "POODLE (CVE-2014-3566)",
        "HIGH",
        "CWE-327",
        "T1190",
        "Desative SSLv3 e cifras CBC legadas; prefira TLS 1.2+.",
    ),
    "smb-vuln-ms17-010": (
        "EternalBlue (MS17-010)",
        "CRITICAL",
        "CWE-787",
        "T1210",
        "Aplique o patch MS17-010 e bloqueie SMB na borda.",
    ),
    "smb-vuln-ms08-067": (
        "MS08-067",
        "CRITICAL",
        "CWE-787",
        "T1210",
        "Aplique o patch MS08-067 e desative SMBv1.",
    ),
    "http-shellshock": (
        "Shellshock (CVE-2014-6271)",
        "CRITICAL",
        "CWE-78",
        "T1190",
        "Atualize o Bash e remova variáveis de ambiente controladas pelo cliente.",
    ),
    "http-vuln-cve2017-5638": (
        "Apache Struts2 RCE (CVE-2017-5638)",
        "CRITICAL",
        "CWE-502",
        "T1190",
        "Atualize o Struts2 e valide o cabeçalho Content-Type.",
    ),
    "http-vuln-cve2014-3704": (
        "Drupalgeddon (CVE-2014-3704)",
        "CRITICAL",
        "CWE-89",
        "T1190",
        "Atualize o Drupal e aplique as correções oficiais.",
    ),
    "ftp-anon": (
        "FTP anônimo habilitado",
        "HIGH",
        "CWE-284",
        "T1078",
        "Desative o acesso anônimo e restrinja o FTP por origem e conta.",
    ),
    "ftp-vsftpd-backdoor": (
        "Backdoor do vsftpd 2.3.4",
        "CRITICAL",
        "CWE-506",
        "T1190",
        "Substitua imediatamente o vsftpd comprometido e investigue o host.",
    ),
    "http-sql-injection": (
        "Indício de SQL Injection",
        "HIGH",
        "CWE-89",
        "T1190",
        "Parametrize consultas, use ORM seguro e valide a entrada no servidor.",
    ),
    "http-csrf": (
        "Formulários sem proteção CSRF",
        "MEDIUM",
        "CWE-352",
        "T1204",
        "Implemente tokens anti-CSRF e cookies SameSite.",
    ),
    "dns-zone-transfer": (
        "Transferência de zona DNS permitida",
        "HIGH",
        "CWE-200",
        "T1590",
        "Restrinja AXFR/IXFR aos servidores secundários autorizados.",
    ),
}

_SENSITIVE_QUERY = re.compile(
    r"(?i)\b(password|passwd|pwd|token|secret|api[_-]?key)=([^&\s]+)"
)


def _sanitize(value: Any, limit: int = 240) -> str:
    text = " ".join(str(value or "").split())
    text = _SENSITIVE_QUERY.sub(r"\1=[REDACTED]", text)
    return text if len(text) <= limit else f"{text[:limit]}…"


def _integer(value: Any) -> int | None:
    try:
        parsed = int(str(value).strip())
    except (TypeError, ValueError):
        return None
    return parsed if 1 <= parsed <= 65535 else None


def _text(value: Any) -> str:
    return str(value).strip() if value is not None else ""


def _finding(
    finding_id: str,
    severity: str,
    category: str,
    title: str,
    description: str,
    evidence: str,
    remediation: str,
    *,
    mitre_attack: str | None = None,
    cwe_id: str | None = None,
    confidence: str = "MEDIUM",
) -> dict[str, Any]:
    return {
        "finding_id": finding_id,
        "severity": severity,
        "category": category,
        "title": title,
        "description": description,
        "evidence": _sanitize(evidence, 320),
        "mitre_attack": mitre_attack,
        "cwe_id": cwe_id,
        "remediation": remediation,
        "confidence": confidence,
    }


def _deduplicate(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    seen: set[str] = set()
    unique: list[dict[str, Any]] = []
    for finding in findings:
        key = str(finding["finding_id"])
        if key in seen:
            continue
        seen.add(key)
        unique.append(finding)
    return unique


def summarize_attack_findings(findings: list[dict[str, Any]]) -> dict[str, Any]:
    """Consolida severidade e nível de risco dos indícios encontrados."""
    counts = Counter(str(item.get("severity", "INFO")) for item in findings)
    if counts.get("CRITICAL"):
        risk_level = "CRITICAL"
    elif counts.get("HIGH"):
        risk_level = "HIGH"
    elif counts.get("MEDIUM"):
        risk_level = "MEDIUM"
    elif counts.get("LOW"):
        risk_level = "LOW"
    else:
        risk_level = "NONE"
    return {
        "total": len(findings),
        "by_severity": {severity: counts.get(severity, 0) for severity in SEVERITY_ORDER},
        "risk_level": risk_level,
    }


def analyze_service_exposure(ports: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Classifica portas/serviços abertos e aponta exposição de superfície."""
    findings: list[dict[str, Any]] = []
    open_rows = [row for row in ports if _text(row.get("state")).lower() == "open"]
    for row in open_rows:
        port = _integer(row.get("port"))
        if port is None:
            continue
        exposure = _SERVICE_EXPOSURE.get(port)
        if exposure:
            title, severity, cwe_id, remediation = exposure
            findings.append(
                _finding(
                    f"NMAP-EXPOSURE-{port}",
                    severity,
                    "SUPERFICIE_EXPOSTA",
                    f"Porta {port} aberta: {title}",
                    (
                        f"O Nmap confirmou a porta {port}/tcp aberta"
                        + (
                            f" executando {row.get('product')} {row.get('version') or ''}".rstrip()
                            if row.get("product")
                            else ""
                        )
                        + "."
                    ),
                    f"port={port} state=open service={row.get('service') or '-'}",
                    remediation,
                    cwe_id=cwe_id,
                    mitre_attack="T1046",
                    confidence="HIGH",
                )
            )
            continue
        service = _text(row.get("service")).lower()
        if service in _CLEARTEXT_SERVICES:
            findings.append(
                _finding(
                    f"NMAP-CLEARTEXT-{port}",
                    "MEDIUM",
                    "PROTOCOLO_TEXTO_CLARO",
                    f"Serviço em texto claro na porta {port}",
                    f"O serviço '{service}' foi identificado e não oferece transporte cifrado nativo.",
                    f"port={port} service={service}",
                    "Migre para TLS (HTTPS/SMTPS/IMAPS) ou restrinja o serviço à rede administrativa.",
                    cwe_id="CWE-319",
                    mitre_attack="T1040",
                    confidence="HIGH",
                )
            )
    if len(open_rows) >= 20:
        findings.append(
            _finding(
                "NMAP-EXPOSURE-WIDE",
                "MEDIUM",
                "SUPERFICIE_EXPOSTA",
                "Superfície de rede ampla",
                f"Foram encontradas {len(open_rows)} portas abertas no alvo.",
                f"open_ports={len(open_rows)}",
                "Reduza os serviços expostos ao mínimo necessário e revise a política de firewall.",
                cwe_id="CWE-284",
                mitre_attack="T1046",
                confidence="HIGH",
            )
        )
    return _deduplicate(findings)


def analyze_script_results(scripts: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Converte a saída dos scripts NSE em indícios com severidade controlada."""
    findings: list[dict[str, Any]] = []
    for script in scripts:
        script_id = _text(script.get("id"))
        output = _text(script.get("output"))
        if not script_id or not output:
            continue
        upper = output.upper()
        title, severity, cwe_id, mitre_attack, remediation = _SCRIPT_METADATA.get(
            script_id,
            (f"Script NSE {script_id}", "INFO", "CWE-200", "T1046", "Revise o achado no relatório do Nmap."),
        )
        if "NOT VULNERABLE" in upper:
            detected = False
        elif "LIKELY VULNERABLE" in upper:
            severity, detected = "HIGH", True
            title = f"{title} (provável)"
        else:
            detected = (
                "VULNERABLE" in upper
                or (script_id == "ftp-anon" and "ANONYMOUS" in upper and "LOGIN" in upper)
                or (script_id == "dns-zone-transfer" and "TRANSFER FAILED" not in upper)
                or (script_id == "http-csrf" and bool(output.strip()))
            )
        if not detected:
            continue
        findings.append(
            _finding(
                f"NMAP-SCRIPT-{script_id}-{script.get('port') or 'host'}",
                severity,
                "NSE",
                title,
                f"O script NSE '{script_id}' retornou evidência compatível com o achado.",
                output,
                remediation,
                mitre_attack=mitre_attack,
                cwe_id=cwe_id,
                confidence="MEDIUM" if severity != "CRITICAL" else "HIGH",
            )
        )
    return _deduplicate(findings)


def analyze_capture_packets(packets: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Detecta indícios de ataque a partir dos campos extraídos pelo TShark."""
    findings: list[dict[str, Any]] = []
    syn_ports: dict[tuple[str, str], set[int]] = defaultdict(set)
    syn_counts: Counter[tuple[str, str]] = Counter()
    syn_flood: Counter[tuple[str, int]] = Counter()
    auth_attempts: Counter[tuple[str, str, int]] = Counter()
    scanner_hits: Counter[tuple[str, str, str]] = Counter()
    scanner_samples: dict[tuple[str, str, str], str] = {}
    web_hits: dict[tuple[str, str, str], list[str]] = defaultdict(list)
    dns_queries: Counter[tuple[str, str]] = Counter()
    arp_owners: dict[str, set[str]] = defaultdict(set)
    icmp_echo: Counter[tuple[str, str]] = Counter()
    basic_auth_sources: set[tuple[str, str]] = set()
    cleartext_protocols: Counter[tuple[str, str, str]] = Counter()

    for packet in packets:
        source = _text(packet.get("src"))
        destination = _text(packet.get("dst"))
        syn = _text(packet.get("syn")) == "1"
        ack = _text(packet.get("ack")) == "1"
        destination_port = _integer(packet.get("tcp_dstport"))
        protocols = _text(packet.get("protocols")).lower()

        if syn and not ack and source and destination and destination_port:
            syn_ports[source, destination].add(destination_port)
            syn_counts[source, destination] += 1
            syn_flood[destination, destination_port] += 1
            if destination_port in _AUTH_PORTS:
                auth_attempts[source, destination, destination_port] += 1

        user_agent = _text(packet.get("http_ua"))
        if user_agent:
            lowered = user_agent.lower()
            for marker, label in _SCANNER_USER_AGENTS.items():
                if marker in lowered:
                    key = (source, destination, label)
                    scanner_hits[key] += 1
                    scanner_samples.setdefault(key, user_agent)

        uri = _text(packet.get("http_uri"))
        if uri:
            decoded = unquote(uri)
            for category, pattern, severity, cwe_id, mitre_attack, title in _WEB_PATTERNS:
                if pattern.search(decoded) or pattern.search(uri):
                    web_hits[source, destination, category].append(uri)

        query_name = _text(packet.get("dns_qname")).rstrip(".")
        if query_name and _text(packet.get("dns_response")) != "1":
            dns_queries[source, query_name] += 1

        arp_ip = _text(packet.get("arp_src_ip"))
        arp_mac = _text(packet.get("arp_src_mac")).lower()
        if arp_ip and arp_mac:
            arp_owners[arp_ip].add(arp_mac)

        if _text(packet.get("icmp_type")) == "8" and source and destination:
            icmp_echo[source, destination] += 1

        authorization = _text(packet.get("http_authorization"))
        if authorization.lower().startswith("basic "):
            basic_auth_sources.add((source, destination))

        for protocol in ("ftp", "telnet"):
            if protocol in protocols and source and destination:
                cleartext_protocols[source, destination, protocol] += 1

    for (source, destination), ports in syn_ports.items():
        if len(ports) < 12:
            continue
        severity = "CRITICAL" if len(ports) >= 50 else "HIGH"
        sample = ", ".join(str(port) for port in sorted(ports)[:12])
        findings.append(
            _finding(
                f"TSHARK-PORTSCAN-{source}-{destination}",
                severity,
                "RECONHECIMENTO",
                "Possível varredura de portas",
                (
                    f"{syn_counts[source, destination]} pacotes SYN partiram de {source} para "
                    f"{destination}, alcançando {len(ports)} portas TCP distintas."
                ),
                f"src={source} dst={destination} distinct_ports={len(ports)} sample={sample}",
                "Confirme a origem, bloqueie o scanner e revise a exposição das portas alcançadas.",
                mitre_attack="T1046",
                cwe_id="CWE-200",
                confidence="HIGH",
            )
        )

    for (destination, port), count in syn_flood.items():
        if count < 100:
            continue
        severity = "CRITICAL" if count >= 500 else "HIGH"
        findings.append(
            _finding(
                f"TSHARK-SYNFLOOD-{destination}-{port}",
                severity,
                "NEGACAO_DE_SERVICO",
                "Possível SYN flood",
                f"Foram observados {count} pacotes SYN sem ACK para {destination}:{port}.",
                f"dst={destination} dport={port} syn_packets={count}",
                "Ative SYN cookies, rate limiting e proteção anti-DDoS na borda.",
                mitre_attack="T1498",
                cwe_id="CWE-770",
                confidence="MEDIUM",
            )
        )

    for (source, destination, port), count in auth_attempts.items():
        if count < 30:
            continue
        severity = "CRITICAL" if count >= 100 else "HIGH"
        findings.append(
            _finding(
                f"TSHARK-BRUTEFORCE-{source}-{destination}-{port}",
                severity,
                "FORCA_BRUTA",
                f"Possível força bruta em {_AUTH_PORTS[port]}",
                f"{count} tentativas de conexão de {source} para {destination}:{port}.",
                f"src={source} dst={destination} dport={port} attempts={count}",
                "Bloqueie a origem, habilite MFA, aplique rate limiting e revise os logs de autenticação.",
                mitre_attack="T1110",
                cwe_id="CWE-307",
                confidence="MEDIUM",
            )
        )

    for (source, destination, label), count in scanner_hits.items():
        findings.append(
            _finding(
                f"TSHARK-SCANNER-{source}-{destination}-{label}",
                "HIGH",
                "RECONHECIMENTO",
                f"User-Agent de scanner ofensivo ({label})",
                (
                    f"O cliente {source} enviou {count} requisição(ões) HTTP para {destination} "
                    f"com assinatura de {label}."
                ),
                f"user_agent={scanner_samples[source, destination, label]} requests={count}",
                "Bloqueie o cliente no WAF/reverse proxy e investigue o escopo do reconhecimento.",
                mitre_attack="T1595",
                cwe_id="CWE-200",
                confidence="HIGH",
            )
        )

    for (source, destination, category), uris in web_hits.items():
        pattern_meta = next(item for item in _WEB_PATTERNS if item[0] == category)
        _, _, severity, cwe_id, mitre_attack, title = pattern_meta
        findings.append(
            _finding(
                f"TSHARK-WEB-{category}-{source}-{destination}",
                severity,
                "EXPLORACAO_WEB",
                title,
                (
                    f"Foram observadas {len(uris)} requisição(ões) de {source} para {destination} "
                    f"com payload compatível com {title.lower()}."
                ),
                f"uri={uris[0]} occurrences={len(uris)}",
                "Valide a entrada no servidor, use consultas parametrizadas e bloqueie o payload no WAF.",
                mitre_attack=mitre_attack,
                cwe_id=cwe_id,
                confidence="MEDIUM",
            )
        )

    unique_long_queries = {
        (source, query) for source, query in dns_queries if len(query) >= 60
    }
    if unique_long_queries:
        severity = "HIGH" if len(unique_long_queries) >= 20 else "MEDIUM"
        sample_source, sample_query = next(iter(unique_long_queries))
        findings.append(
            _finding(
                "TSHARK-DNS-TUNNEL",
                severity,
                "EXFILTRACAO",
                "Possível tunelamento/exfiltração via DNS",
                (
                    f"Foram identificadas {len(unique_long_queries)} consultas DNS com nomes "
                    "anormalmente longos, padrão comum em túneis DNS."
                ),
                f"src={sample_source} qname={sample_query}",
                "Bloqueie resolvedores não autorizados, inspecione consultas DNS e aplique políticas de egress.",
                mitre_attack="T1071.004",
                cwe_id="CWE-200",
                confidence="LOW",
            )
        )

    for ip, macs in arp_owners.items():
        if len(macs) < 2:
            continue
        findings.append(
            _finding(
                f"TSHARK-ARP-SPOOF-{ip}",
                "HIGH",
                "SPOOFING",
                "Possível ARP spoofing",
                f"O endereço IP {ip} foi anunciado por {len(macs)} endereços MAC distintos.",
                f"ip={ip} macs={', '.join(sorted(macs)[:5])}",
                "Habilite ARP inspection/DHCP snooping e valide a alteração junto à equipe de rede.",
                mitre_attack="T1557.002",
                cwe_id="CWE-290",
                confidence="LOW",
            )
        )

    for (source, destination), count in icmp_echo.items():
        if count < 100:
            continue
        severity = "CRITICAL" if count >= 1000 else "HIGH"
        findings.append(
            _finding(
                f"TSHARK-ICMPFLOOD-{source}-{destination}",
                severity,
                "NEGACAO_DE_SERVICO",
                "Possível ICMP flood",
                f"Foram observados {count} pedidos de eco ICMP de {source} para {destination}.",
                f"src={source} dst={destination} echo_requests={count}",
                "Aplique rate limiting de ICMP e proteção anti-DDoS na borda.",
                mitre_attack="T1498",
                cwe_id="CWE-770",
                confidence="MEDIUM",
            )
        )

    for source, destination in sorted(basic_auth_sources):
        findings.append(
            _finding(
                f"TSHARK-BASICAUTH-{source}-{destination}",
                "HIGH",
                "CREDENCIAL_EXPOSTA",
                "Autenticação HTTP Basic em texto claro",
                f"Credenciais Basic foram enviadas sem TLS de {source} para {destination}.",
                "authorization=Basic [REDACTED]",
                "Force HTTPS e substitua Basic Auth por um esquema com tokens de curta duração.",
                mitre_attack="T1040",
                cwe_id="CWE-319",
                confidence="HIGH",
            )
        )

    for (source, destination, protocol), count in cleartext_protocols.items():
        findings.append(
            _finding(
                f"TSHARK-CLEARTEXT-{protocol}-{source}-{destination}",
                "MEDIUM",
                "PROTOCOLO_TEXTO_CLARO",
                f"Tráfego {protocol.upper()} sem cifra",
                f"Foram observados {count} pacotes {protocol.upper()} entre {source} e {destination}.",
                f"src={source} dst={destination} protocol={protocol} packets={count}",
                "Migre para SFTP/SSH ou TLS e restrinja o serviço à rede administrativa.",
                mitre_attack="T1040",
                cwe_id="CWE-319",
                confidence="HIGH",
            )
        )

    return _deduplicate(findings)
