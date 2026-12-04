"""Reconhecimento passivo: DNS, HTTP, RDAP e Certificate Transparency."""

from __future__ import annotations

import html
import ipaddress
import re
import socket
from datetime import UTC, datetime
from urllib.parse import urljoin, urlsplit

import httpx

from app.schemas.attack_tools import (
    AttackToolFinding,
    AttackToolSummary,
    OsintCertificateTransparencyResult,
    OsintDnsResult,
    OsintHttpResult,
    OsintRdapResult,
    OsintReconResponse,
)
from app.services.network_attack_logic import summarize_attack_findings

_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
_SAFE_URL_RE = re.compile(r"^https?://", re.IGNORECASE)

_SECURITY_HEADERS: tuple[tuple[str, str, str], ...] = (
    ("Strict-Transport-Security", "MEDIUM", "CWE-319"),
    ("Content-Security-Policy", "MEDIUM", "CWE-79"),
    ("X-Frame-Options", "LOW", "CWE-1021"),
    ("X-Content-Type-Options", "LOW", "CWE-436"),
    ("Referrer-Policy", "LOW", "CWE-200"),
    ("Permissions-Policy", "LOW", "CWE-200"),
)

_TECH_SIGNATURES: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("WordPress", ("wp-content", "wp-includes")),
    ("Drupal", ("drupal", "sites/default/files")),
    ("Joomla", ("joomla", "/media/jui/")),
    ("Next.js", ("__next", "_next/static")),
    ("React", ("react", "data-reactroot")),
    ("Vue.js", ("vue.js", "__vue__")),
    ("Angular", ("ng-version", "angular")),
    ("Laravel", ("laravel", "xsrf-token")),
    ("Django", ("csrftoken", "django")),
    ("PHP", ("php", "phpsessid")),
    ("ASP.NET", ("asp.net", "x-aspnet-version")),
    ("Cloudflare", ("cloudflare", "cf-ray")),
    ("Nginx", ("nginx",)),
    ("Apache", ("apache",)),
    ("IIS", ("microsoft-iis",)),
    ("GraphQL", ("graphql",)),
    ("Swagger/OpenAPI", ("swagger", "openapi")),
)


def _dns_query(hostname: str, record_type: str) -> list[str]:
    try:
        import dns.resolver

        resolver = dns.resolver.Resolver()
        resolver.lifetime = 4.0
        resolver.timeout = 3.0
        answers = resolver.resolve(hostname, record_type, raise_on_no_answer=False)
    except Exception:  # noqa: BLE001 - DNS pode falhar por N motivos externos
        return []
    if answers is None:
        return []
    values: list[str] = []
    for answer in answers:
        if record_type == "MX":
            value = str(answer.exchange).rstrip(".")
        elif record_type == "NS":
            value = str(answer.target).rstrip(".")
        elif record_type == "TXT":
            value = str(answer).strip('"')
        else:
            value = str(answer).rstrip(".")
        if value:
            values.append(value)
    return values


def _resolve_ips(hostname: str, dns: OsintDnsResult) -> list[str]:
    ips = set(dns.a) | set(dns.aaaa)
    try:
        for result in socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM):
            ips.add(result[4][0])
    except OSError:
        pass
    return sorted(ips)


def _detect_technologies(headers: httpx.Headers, body: str) -> list[str]:
    haystack = " ".join(
        [
            headers.get("server", ""),
            headers.get("x-powered-by", ""),
            headers.get("via", ""),
            body[:200000],
        ]
    ).lower()
    found = [
        name
        for name, signatures in _TECH_SIGNATURES
        if any(signature.lower() in haystack for signature in signatures)
    ]
    return found


def _probe_path(client: httpx.Client, base_url: str, path: str) -> bool:
    try:
        response = client.get(urljoin(base_url, path))
    except httpx.HTTPError:
        return False
    content_type = response.headers.get("content-type", "")
    return response.status_code < 400 and bool(response.content) and "html" not in content_type.lower()


def _http_recon(url: str) -> OsintHttpResult:
    last_error: str | None = None
    for verify in (True, False):
        try:
            with httpx.Client(
                verify=verify,
                follow_redirects=True,
                timeout=8.0,
                headers={
                    "User-Agent": "CyberSecurityChecker-OSINT/1.0",
                    "Accept": "text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.8",
                },
            ) as client:
                response = client.get(url)
                body = response.content[:200000].decode("utf-8", errors="replace")
                title_match = _TITLE_RE.search(body)
                title = html.unescape(title_match.group(1)).strip()[:180] if title_match else None
                security_headers = {
                    name: response.headers[name]
                    for name, _, _ in _SECURITY_HEADERS
                    if response.headers.get(name)
                }
                missing = [
                    name for name, _, _ in _SECURITY_HEADERS if not response.headers.get(name)
                ]
                final_url = str(response.url)
                return OsintHttpResult(
                    reachable=True,
                    status_code=response.status_code,
                    final_url=final_url,
                    server=response.headers.get("server"),
                    powered_by=response.headers.get("x-powered-by"),
                    title=title,
                    technologies=_detect_technologies(response.headers, body),
                    security_headers=security_headers,
                    missing_security_headers=missing,
                    robots_txt=_probe_path(client, final_url, "/robots.txt"),
                    sitemap_xml=_probe_path(client, final_url, "/sitemap.xml"),
                    security_txt=_probe_path(client, final_url, "/.well-known/security.txt"),
                    tls_verified=verify,
                )
        except httpx.HTTPError as exc:
            last_error = str(exc)[:240]
    return OsintHttpResult(reachable=False, error=last_error or "Falha de conexão HTTP.")


def _rdap_lookup(hostname: str) -> OsintRdapResult | None:
    try:
        ipaddress.ip_address(hostname)
        url = f"https://rdap.org/ip/{hostname}"
    except ValueError:
        url = f"https://rdap.org/domain/{hostname}"
    try:
        response = httpx.get(url, timeout=8.0, follow_redirects=True)
        response.raise_for_status()
        data = response.json()
    except (httpx.HTTPError, ValueError):
        return None
    registrar: str | None = None
    for entity in data.get("entities", []):
        if "registrar" not in entity.get("roles", []):
            continue
        vcard = entity.get("vcardArray")
        if isinstance(vcard, list) and len(vcard) > 1:
            for item in vcard[1]:
                if isinstance(item, list) and item and item[0] == "fn" and len(item) > 3:
                    registrar = str(item[3])
                    break
        registrar = registrar or entity.get("handle")
        if registrar:
            break
    events = {
        str(item.get("eventAction")): str(item.get("eventDate"))
        for item in data.get("events", [])
        if item.get("eventAction") and item.get("eventDate")
    }
    nameservers = [
        str(item.get("ldhName"))
        for item in data.get("nameservers", [])
        if item.get("ldhName")
    ]
    return OsintRdapResult(
        statuses=[str(item) for item in data.get("status", [])],
        registrar=registrar,
        events=events,
        nameservers=nameservers,
    )


def _ct_lookup(hostname: str) -> OsintCertificateTransparencyResult | None:
    try:
        response = httpx.get(
            "https://crt.sh/",
            params={"q": f"%.{hostname}", "output": "json"},
            timeout=10.0,
        )
        response.raise_for_status()
        entries = response.json()
    except (httpx.HTTPError, ValueError):
        return None
    if not isinstance(entries, list):
        return None
    names: set[str] = set()
    for entry in entries:
        for name in str(entry.get("name_value", "")).splitlines():
            cleaned = name.strip().lower()
            if cleaned:
                names.add(cleaned)
    ordered = sorted(names)
    return OsintCertificateTransparencyResult(count=len(ordered), names=ordered[:100])


def _days_until(value: str) -> int | None:
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return (parsed - datetime.now(UTC)).days


def _finding(
    finding_id: str,
    severity: str,
    category: str,
    title: str,
    description: str,
    evidence: str,
    remediation: str,
    *,
    mitre_attack: str | None = "T1590",
    cwe_id: str | None = None,
    confidence: str = "HIGH",
) -> AttackToolFinding:
    return AttackToolFinding(
        finding_id=finding_id,
        severity=severity,  # type: ignore[arg-type]
        category=category,
        title=title,
        description=description,
        evidence=evidence[:320],
        mitre_attack=mitre_attack,
        cwe_id=cwe_id,
        remediation=remediation,
        confidence=confidence,  # type: ignore[arg-type]
    )


def _build_findings(
    hostname: str,
    dns: OsintDnsResult,
    http: OsintHttpResult,
    rdap: OsintRdapResult | None,
) -> list[AttackToolFinding]:
    findings: list[AttackToolFinding] = []
    if not http.reachable:
        findings.append(
            _finding(
                "OSINT-HTTP-UNREACHABLE",
                "LOW",
                "RECONHECIMENTO",
                "HTTP indisponível ou bloqueado",
                "Não foi possível confirmar a resposta HTTP do alvo durante o reconhecimento.",
                http.error or "sem resposta",
                "Confirme DNS, firewall e disponibilidade antes de concluir o fingerprint.",
                cwe_id="CWE-200",
                confidence="MEDIUM",
            )
        )
    if http.reachable and not http.tls_verified:
        findings.append(
            _finding(
                "OSINT-TLS-UNVERIFIED",
                "HIGH",
                "TRANSPORTE",
                "Certificado TLS inválido ou não confiável",
                "A conexão HTTPS só foi concluída sem validação do certificado.",
                f"target={hostname}",
                "Corrija a cadeia de certificados e renove/configure o TLS corretamente.",
                cwe_id="CWE-295",
            )
        )
    for header, severity, cwe_id in _SECURITY_HEADERS:
        if header in http.missing_security_headers:
            findings.append(
                _finding(
                    f"OSINT-HEADER-{header}",
                    severity,
                    "CABECALHOS",
                    f"Cabeçalho de segurança ausente: {header}",
                    f"O servidor não retornou o cabeçalho {header}.",
                    f"target={hostname}",
                    f"Adicione o cabeçalho {header} na borda/aplicação.",
                    cwe_id=cwe_id,
                )
            )
    if http.server or http.powered_by:
        findings.append(
            _finding(
                "OSINT-BANNER",
                "LOW",
                "RECONHECIMENTO",
                "Banner de tecnologia exposto",
                "Cabeçalhos revelam detalhes de servidor ou framework.",
                f"server={http.server or '-'} powered_by={http.powered_by or '-'}",
                "Reduza banners e versões expostas em produção.",
                cwe_id="CWE-200",
            )
        )
    if not dns.spf:
        findings.append(
            _finding(
                "OSINT-SPF-MISSING",
                "MEDIUM",
                "EMAIL",
                "SPF ausente",
                "Não foi encontrado registro SPF no DNS do domínio.",
                "TXT v=spf1 não encontrado",
                "Publique um registro SPF com mecanismos explícitos e -all.",
                mitre_attack="T1585",
                cwe_id="CWE-290",
            )
        )
    if not dns.dmarc:
        findings.append(
            _finding(
                "OSINT-DMARC-MISSING",
                "MEDIUM",
                "EMAIL",
                "DMARC ausente",
                "Não foi encontrado registro DMARC no DNS do domínio.",
                "_dmarc TXT v=DMARC1 não encontrado",
                "Publique DMARC com p=quarantine/reject e relatórios agregados.",
                mitre_attack="T1585",
                cwe_id="CWE-290",
            )
        )
    elif "p=none" in dns.dmarc.lower():
        findings.append(
            _finding(
                "OSINT-DMARC-NONE",
                "LOW",
                "EMAIL",
                "DMARC em modo monitoramento",
                "A política DMARC está em p=none e não bloqueia spoofing.",
                dns.dmarc,
                "Migre para p=quarantine e depois p=reject após validar os relatórios.",
                mitre_attack="T1585",
                cwe_id="CWE-290",
            )
        )
    if rdap:
        expiry = rdap.events.get("expiration")
        if expiry:
            days = _days_until(expiry)
            if days is not None and days <= 30:
                findings.append(
                    _finding(
                        "OSINT-DOMAIN-EXPIRY",
                        "MEDIUM",
                        "ATIVOS",
                        "Domínio próximo da expiração",
                        f"O domínio expira em {days} dia(s) segundo o RDAP.",
                        f"expiration={expiry}",
                        "Renove o domínio e configure alertas de expiração.",
                        cwe_id="CWE-404",
                    )
                )
    return findings


def run_osint_recon(
    target: str,
    *,
    include_rdap: bool = True,
    include_certificate_transparency: bool = True,
) -> OsintReconResponse:
    """Executa reconhecimento passivo e consolida achados de postura externa."""
    normalized = target.strip()
    if not _SAFE_URL_RE.match(normalized):
        normalized = f"https://{normalized}"
    parsed = urlsplit(normalized)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError("Informe um domínio ou URL HTTP/HTTPS válido.")
    hostname = parsed.hostname.lower()

    dns = OsintDnsResult(
        a=_dns_query(hostname, "A"),
        aaaa=_dns_query(hostname, "AAAA"),
        mx=_dns_query(hostname, "MX"),
        ns=_dns_query(hostname, "NS"),
        txt=_dns_query(hostname, "TXT"),
        cname=_dns_query(hostname, "CNAME"),
        soa=_dns_query(hostname, "SOA"),
    )
    dns.spf = next((item for item in dns.txt if item.lower().startswith("v=spf1")), None)
    dmarc_records = _dns_query(f"_dmarc.{hostname}", "TXT")
    dns.dmarc = next(
        (item for item in dmarc_records if item.lower().startswith("v=dmarc1")), None
    )
    http = _http_recon(normalized)
    rdap = _rdap_lookup(hostname) if include_rdap else None
    ct = _ct_lookup(hostname) if include_certificate_transparency else None
    findings = _build_findings(hostname, dns, http, rdap)
    summary_data = summarize_attack_findings([item.model_dump() for item in findings])
    return OsintReconResponse(
        target=normalized,
        hostname=hostname,
        resolved_ips=_resolve_ips(hostname, dns),
        dns=dns,
        http=http,
        rdap=rdap,
        certificate_transparency=ct,
        findings=findings,
        summary=AttackToolSummary(**summary_data),
    )
