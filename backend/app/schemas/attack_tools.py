"""Contratos das ferramentas de reconhecimento e ataque autorizado."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

FindingSeverity = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]


class AttackToolFinding(BaseModel):
    """Achado produzido por uma ferramenta ofensiva ou de reconhecimento."""

    finding_id: str
    severity: FindingSeverity
    category: str
    title: str
    description: str
    evidence: str
    mitre_attack: str | None = None
    cwe_id: str | None = None
    remediation: str
    confidence: Literal["HIGH", "MEDIUM", "LOW"] = "MEDIUM"


class AttackToolSummary(BaseModel):
    """Consolidação de severidade dos achados da ferramenta."""

    total: int
    by_severity: dict[str, int]
    risk_level: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"]


# ---------------------------------------------------------------------------
# OSINT / Recon
# ---------------------------------------------------------------------------


class OsintReconRequest(BaseModel):
    """Alvo passivo para reconhecimento DNS, HTTP, RDAP e Certificate Transparency."""

    model_config = ConfigDict(extra="forbid")

    target: str = Field(..., min_length=1, max_length=512)
    include_rdap: bool = True
    include_certificate_transparency: bool = True


class OsintDnsResult(BaseModel):
    """Registros DNS e políticas de e-mail coletados passivamente."""

    a: list[str] = Field(default_factory=list)
    aaaa: list[str] = Field(default_factory=list)
    mx: list[str] = Field(default_factory=list)
    ns: list[str] = Field(default_factory=list)
    txt: list[str] = Field(default_factory=list)
    cname: list[str] = Field(default_factory=list)
    soa: list[str] = Field(default_factory=list)
    spf: str | None = None
    dmarc: str | None = None


class OsintHttpResult(BaseModel):
    """Fingerprint HTTP, cabeçalhos de segurança e artefatos públicos."""

    reachable: bool
    status_code: int | None = None
    final_url: str | None = None
    server: str | None = None
    powered_by: str | None = None
    title: str | None = None
    technologies: list[str] = Field(default_factory=list)
    security_headers: dict[str, str] = Field(default_factory=dict)
    missing_security_headers: list[str] = Field(default_factory=list)
    robots_txt: bool = False
    sitemap_xml: bool = False
    security_txt: bool = False
    tls_verified: bool = True
    error: str | None = None


class OsintRdapResult(BaseModel):
    """Dados de registro de domínio ou bloco IP via RDAP."""

    statuses: list[str] = Field(default_factory=list)
    registrar: str | None = None
    events: dict[str, str] = Field(default_factory=dict)
    nameservers: list[str] = Field(default_factory=list)


class OsintCertificateTransparencyResult(BaseModel):
    """Nomes observados em Certificate Transparency para o domínio."""

    count: int
    names: list[str] = Field(default_factory=list)


class OsintReconResponse(BaseModel):
    """Relatório consolidado de reconhecimento passivo."""

    target: str
    hostname: str
    resolved_ips: list[str] = Field(default_factory=list)
    dns: OsintDnsResult
    http: OsintHttpResult
    rdap: OsintRdapResult | None = None
    certificate_transparency: OsintCertificateTransparencyResult | None = None
    findings: list[AttackToolFinding] = Field(default_factory=list)
    summary: AttackToolSummary


# ---------------------------------------------------------------------------
# Web Payload Lab
# ---------------------------------------------------------------------------


class WebPayloadRequest(BaseModel):
    """Geração de payloads de teste e comandos cURL para laboratório autorizado."""

    model_config = ConfigDict(extra="forbid")

    category: Literal[
        "XSS",
        "SQLI",
        "LFI",
        "CMDI",
        "SSRF",
        "XXE",
        "SSTI",
        "LOG4SHELL",
        "OPEN_REDIRECT",
        "ALL",
    ] = "ALL"
    encoding: Literal[
        "RAW", "URL", "DOUBLE_URL", "HTML_ENTITY", "BASE64", "HEX", "UNICODE"
    ] = "RAW"
    target_url: str | None = Field(default=None, max_length=512)
    method: Literal["GET", "POST", "PUT", "PATCH"] = "GET"
    parameter: str = Field(default="q", max_length=40)


class WebPayloadItem(BaseModel):
    """Payload individual com metadados de detecção e correção."""

    payload_id: str
    category: str
    name: str
    payload: str
    encoded: str
    detection: str
    impact: str
    remediation: str
    waf_notes: str


class WebPayloadResponse(BaseModel):
    """Catálogo de payloads selecionado e comando de teste opcional."""

    category: str
    encoding: str
    payloads: list[WebPayloadItem]
    curl_command: str | None = None
    safety_notes: list[str] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# Credential Lab
# ---------------------------------------------------------------------------


class HashIdentifyRequest(BaseModel):
    """Hash ou blob de autenticação para identificação de formato."""

    model_config = ConfigDict(extra="forbid")

    hash_value: str = Field(..., min_length=8, max_length=1024)


class HashCandidate(BaseModel):
    """Formato candidato e comandos de auditoria correspondentes."""

    hash_type: str
    confidence: Literal["HIGH", "MEDIUM", "LOW"]
    hashcat_mode: int | None = None
    john_format: str | None = None
    notes: str


class HashIdentifyResponse(BaseModel):
    """Resultado da identificação de hash, sem executar quebra."""

    candidates: list[HashCandidate]
    commands: list[str] = Field(default_factory=list)
    notes: list[str] = Field(default_factory=list)


class WordlistRequest(BaseModel):
    """Geração controlada de candidatos a partir de palavras-base autorizadas."""

    model_config = ConfigDict(extra="forbid")

    base_words: list[str] = Field(..., min_length=1, max_length=10)
    include_years: bool = True
    include_suffixes: bool = True
    leetspeak: bool = True
    max_results: int = Field(default=200, ge=1, le=500)


class WordlistResponse(BaseModel):
    """Lista gerada com contagem e orientações de uso."""

    count: int
    words: list[str] = Field(default_factory=list)
    notes: list[str] = Field(default_factory=list)


class CredentialCommandRequest(BaseModel):
    """Parâmetros para gerar comandos Hydra/Medusa sem executá-los."""

    model_config = ConfigDict(extra="forbid")

    target_host: str = Field(..., min_length=1, max_length=255)
    service: Literal[
        "ssh",
        "ftp",
        "rdp",
        "http-get",
        "http-post-form",
        "smb",
        "telnet",
        "mysql",
        "postgres",
    ] = "ssh"
    username: str | None = Field(default=None, max_length=120)
    wordlist_path: str = Field(
        default="/usr/share/wordlists/rockyou.txt", max_length=240
    )
    port: int | None = Field(default=None, ge=1, le=65535)
    threads: int = Field(default=4, ge=1, le=4)


class CredentialCommandResponse(BaseModel):
    """Comandos equivalentes para Hydra e Medusa, sem execução."""

    hydra: str
    medusa: str
    notes: list[str] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# Wireless Lab
# ---------------------------------------------------------------------------


class WirelessPlanRequest(BaseModel):
    """Plano de ataque wireless autorizado, restrito a geração de comandos."""

    model_config = ConfigDict(extra="forbid")

    action: Literal["MONITOR", "CAPTURE", "DEAUTH", "HANDSHAKE", "CRACK"] = "CAPTURE"
    interface: str = Field(default="wlan0mon", max_length=32)
    bssid: str | None = Field(default=None, max_length=17)
    channel: int | None = Field(default=None, ge=1, le=200)
    ssid: str | None = Field(default=None, max_length=64)
    capture_file: str = Field(default="capture", max_length=80)
    wordlist_path: str = Field(
        default="/usr/share/wordlists/rockyou.txt", max_length=240
    )


class WirelessPlanResponse(BaseModel):
    """Passos e comandos de um exercício wireless em ambiente controlado."""

    action: str
    steps: list[str] = Field(default_factory=list)
    commands: list[str] = Field(default_factory=list)
    notes: list[str] = Field(default_factory=list)
    legal_warning: str


# ---------------------------------------------------------------------------
# DoS Resilience Lab
# ---------------------------------------------------------------------------


class DosLabRequest(BaseModel):
    """Stress test HTTP limitado para medir resiliência em ativo LAB."""

    model_config = ConfigDict(extra="forbid")

    asset_id: str = Field(..., min_length=1, max_length=64)
    duration_seconds: int = Field(default=5, ge=1)
    concurrency: int = Field(default=3, ge=1)
    requests_per_second: int = Field(default=10, ge=1)
    path: str = Field(default="/", max_length=200)
    method: Literal["GET", "HEAD"] = "GET"


class DosLabResponse(BaseModel):
    """Resultado de um stress test HTTP controlado, sem técnicas de DoS destrutivo."""

    target: str
    duration_seconds: float
    total_requests: int
    successful_requests: int
    failed_requests: int
    status_codes: dict[str, int] = Field(default_factory=dict)
    average_latency_ms: float
    p95_latency_ms: float
    requests_per_second: float
    error_rate_percent: float
    limits: dict[str, int] = Field(default_factory=dict)
    notes: list[str] = Field(default_factory=list)
    legal_warning: str


class DosLabLimitsResponse(BaseModel):
    """Limites efetivos e máximos absolutos do DoS Resilience Lab."""

    max_duration_seconds: int
    max_concurrency: int
    max_requests_per_second: int
    absolute_max_duration_seconds: int
    absolute_max_concurrency: int
    absolute_max_requests_per_second: int

