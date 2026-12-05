"""Rotas REST v1 das ferramentas defensivas e ofensivas autorizadas do Console SOC."""

from __future__ import annotations

from typing import Annotated, Literal
from urllib.parse import urlsplit
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field, model_validator
from sqlalchemy import select
from starlette.concurrency import run_in_threadpool

from app.api.deps import (
    AuthenticatedPrincipal,
    DbSessionDep,
    get_optional_principal,
    require_minimum_role,
)
from app.core.config import get_settings
from app.core.security import UserRole
from app.models.entities import Asset
from app.schemas.attack_tools import (
    CredentialCommandRequest,
    CredentialCommandResponse,
    DosLabLimitsResponse,
    DosLabRequest,
    DosLabResponse,
    HashIdentifyRequest,
    HashIdentifyResponse,
    OsintReconRequest,
    OsintReconResponse,
    WebPayloadRequest,
    WebPayloadResponse,
    WirelessPlanRequest,
    WirelessPlanResponse,
    WordlistRequest,
    WordlistResponse,
)
from app.schemas.security_tools import (
    DdosAnalyzeRequest,
    DdosAnalyzeResponse,
    FirewallAnalyzeRequest,
    FirewallAnalyzeResponse,
    ForensicsAnalyzeRequest,
    ForensicsAnalyzeResponse,
    MalwareAnalyzeRequest,
    MalwareAnalyzeResponse,
    PasswordAnalyzeRequest,
    PasswordAnalyzeResponse,
    PasswordGenerateRequest,
    PasswordGenerateResponse,
    PentestPlanRequest,
    PentestPlanResponse,
    WifiAnalyzeRequest,
    WifiAnalyzeResponse,
    WifiLocalScanResponse,
)
from app.services.asset_service import AssetAuthorizationService
from app.services.attack_tools_logic import (
    build_credential_commands,
    build_web_payloads,
    build_wireless_plan,
    generate_wordlist,
    identify_hash,
)
from app.services.dos_lab_service import (
    ABSOLUTE_MAX_CONCURRENCY,
    ABSOLUTE_MAX_DURATION_SECONDS,
    ABSOLUTE_MAX_REQUESTS_PER_SECOND,
    get_dos_lab_limits,
    run_bounded_dos_lab,
)
from app.services.network_inventory import (
    MAX_CAPTURE_BYTES,
    attack_lab_scan,
    inventory_tcp,
    lookup_cve_candidates,
    summarize_capture,
)
from app.services.osint_service import run_osint_recon
from app.services.scan_orchestrator import ScanOrchestrator
from app.services.security_tools_service import (
    _load_authorized_asset,
    _record_tool_audit,
    create_pentest_plan,
    run_ddos_analysis,
    run_firewall_analysis,
    run_forensics_analysis,
    run_malware_analysis,
    run_password_analyze,
    run_password_generate,
    run_wifi_audit,
    run_wifi_local_scan,
)

router = APIRouter(prefix="/api/v1/security-tools", tags=["Ferramentas SOC"])
OptionalPrincipalDep = Annotated[AuthenticatedPrincipal | None, Depends(get_optional_principal)]
AnalystDep = Annotated[AuthenticatedPrincipal, Depends(require_minimum_role(UserRole.SECURITY_ANALYST))]
TcpPort = Annotated[int, Field(ge=1, le=65535, strict=True)]


class InventoryRequest(BaseModel):
    asset_id: UUID | None = None
    target_url: str | None = Field(default=None, min_length=1, max_length=512)
    ports: list[TcpPort] | None = Field(default=None, min_length=1, max_length=32)
    port_start: TcpPort | None = None
    port_end: TcpPort | None = None

    @model_validator(mode="after")
    def validate_target(self) -> InventoryRequest:
        if (self.asset_id is None) == (self.target_url is None):
            raise ValueError("Informe exatamente um alvo ou ativo.")
        if self.ports is None:
            if self.port_start is None or self.port_end is None or self.port_start > self.port_end:
                raise ValueError("Informe um intervalo de portas TCP em ordem crescente.")
        elif self.port_start is not None or self.port_end is not None:
            raise ValueError("Informe uma lista de portas ou um intervalo.")
        return self


class CveLookupRequest(BaseModel):
    cpe: str = Field(max_length=240)


class AttackLabRequest(BaseModel):
    asset_id: UUID
    profile: Literal["RECON", "VULN"] = "RECON"
    ports: list[TcpPort] | None = Field(default=None, min_length=1, max_length=32)
    port_start: TcpPort | None = None
    port_end: TcpPort | None = None
    capture_seconds: int = Field(default=0, ge=0, le=30)

    @model_validator(mode="after")
    def validate_ports(self) -> AttackLabRequest:
        if self.ports is None:
            if self.port_start is None or self.port_end is None or self.port_start > self.port_end:
                raise ValueError("Informe um intervalo de portas TCP em ordem crescente.")
        elif self.port_start is not None or self.port_end is not None:
            raise ValueError("Informe uma lista de portas ou um intervalo.")
        return self


def _require_operator(principal: AuthenticatedPrincipal) -> None:
    if principal.api_token_scopes is not None:
        raise HTTPException(403, "A ferramenta requer uma sessão de usuário.")


def _resolve_osint_target(
    db, principal: AuthenticatedPrincipal, target: str
) -> str:
    """Normaliza o alvo e aplica escopo/ativo autorizado quando o modo irrestrito está off."""
    candidate = target.strip()
    if "://" not in candidate:
        candidate = f"https://{candidate}"
    try:
        normalized_url, hostname = AssetAuthorizationService._extract_and_validate_target(
            candidate
        )
    except ValueError as exc:
        raise HTTPException(422, "Informe um domínio ou URL HTTP/HTTPS válido.") from exc
    settings = get_settings()
    if settings.unrestricted_targets:
        return normalized_url
    asset = db.scalar(
        select(Asset)
        .where(
            Asset.organization_id == principal.organization.id,
            Asset.hostname == hostname,
            Asset.authorization_status == "VERIFIED",
        )
        .order_by(Asset.id)
        .limit(1)
    )
    if asset is not None:
        ScanOrchestrator._verify_asset_authorization_gate(
            db, asset, principal.user.id, principal.client_ip
        )
        return normalized_url
    is_lab = (
        not settings.is_production
        and settings.allow_local_lab_targets
        and hostname in settings.parsed_lab_allowed_hosts
    )
    if not is_lab:
        raise HTTPException(
            403,
            "Ative o modo irrestrito ou cadastre/verifique o ativo antes de executar reconhecimento.",
        )
    return normalized_url


@router.post("/network/inventory")
def post_network_inventory(payload: InventoryRequest, db: DbSessionDep, principal: AnalystDep) -> dict:
    _require_operator(principal)
    direct_port_check = False
    ports: list[int] | range | None = payload.ports
    if ports is None:
        assert payload.port_start is not None and payload.port_end is not None
        ports = range(payload.port_start, payload.port_end + 1)
    if payload.target_url is None:
        asset = _load_authorized_asset(db, principal, str(payload.asset_id))
    else:
        try:
            normalized_url, hostname = AssetAuthorizationService._extract_and_validate_target(payload.target_url)
        except ValueError as exc:
            raise HTTPException(422, "Informe um link HTTP ou HTTPS válido.") from exc
        asset = db.scalar(
            select(Asset)
            .where(
                Asset.organization_id == principal.organization.id,
                Asset.hostname == hostname,
                Asset.authorization_status == "VERIFIED",
            )
            .order_by(Asset.id)
            .limit(1)
        )
        if asset is None:
            settings = get_settings()
            unrestricted = settings.unrestricted_targets
            is_lab = (
                not settings.is_production
                and settings.allow_local_lab_targets
                and hostname in settings.parsed_lab_allowed_hosts
            )
            if not unrestricted and not is_lab:
                if isinstance(ports, range):
                    raise HTTPException(403, "Intervalos exigem um ativo autorizado ou destino de laboratório.")
                try:
                    target = urlsplit(normalized_url)
                    port = target.port or (443 if target.scheme == "https" else 80)
                except ValueError as exc:
                    raise HTTPException(422, "A porta do link é inválida.") from exc
                if not set(ports) <= {80, 443, port}:
                    raise HTTPException(
                        403, "A checagem direta aceita as portas 80 e 443 e a porta indicada no link."
                    )
                direct_port_check = True
            asset = Asset(
                hostname=hostname,
                target_url=normalized_url,
                environment="LAB" if is_lab else "STAGING",
                excluded_paths=[],
            )
    if asset.id is not None:
        ScanOrchestrator._verify_asset_authorization_gate(db, asset, principal.user.id, principal.client_ip)
    _record_tool_audit(
        db, principal, action="NETWORK_INVENTORY_REQUESTED", resource_id=asset.id,
        metadata={
            "ports": payload.ports, "port_start": payload.port_start,
            "port_end": payload.port_end, "hostname": asset.hostname,
        },
    )
    return inventory_tcp(asset, ports, identify_services=not direct_port_check)


@router.post("/network/attack-lab")
def post_network_attack_lab(
    payload: AttackLabRequest, db: DbSessionDep, principal: AnalystDep
) -> dict:
    """Executa ataques controlados e não destrutivos em ativo LAB autorizado."""
    _require_operator(principal)
    if get_settings().is_production:
        raise HTTPException(403, "O laboratório de ataques está desabilitado em produção.")
    asset = _load_authorized_asset(db, principal, str(payload.asset_id))
    if asset.environment != "LAB":
        raise HTTPException(403, "O laboratório de ataques aceita apenas ativos de ambiente LAB.")
    ScanOrchestrator._verify_asset_authorization_gate(db, asset, principal.user.id, principal.client_ip)
    ports: list[int] | range | None = payload.ports
    if ports is None:
        assert payload.port_start is not None and payload.port_end is not None
        ports = range(payload.port_start, payload.port_end + 1)
    _record_tool_audit(
        db,
        principal,
        action="NETWORK_ATTACK_LAB_REQUESTED",
        resource_id=asset.id,
        metadata={
            "profile": payload.profile,
            "ports": payload.ports,
            "port_start": payload.port_start,
            "port_end": payload.port_end,
            "capture_seconds": payload.capture_seconds,
            "hostname": asset.hostname,
        },
    )
    return attack_lab_scan(
        asset,
        ports,
        profile=payload.profile,
        capture_seconds=payload.capture_seconds,
    )


@router.post("/network/capture")
async def post_network_capture(request: Request, principal: AnalystDep) -> dict:
    _require_operator(principal)
    content = bytearray()
    async for chunk in request.stream():
        if len(content) + len(chunk) > MAX_CAPTURE_BYTES:
            raise HTTPException(413, "A captura excede 8 MiB.")
        content.extend(chunk)
    return await run_in_threadpool(summarize_capture, bytes(content))


@router.post("/network/cve-candidates")
def post_network_cves(payload: CveLookupRequest, principal: AnalystDep) -> dict:
    _require_operator(principal)
    return lookup_cve_candidates(payload.cpe)


@router.post("/pentest-assistant/plan", response_model=PentestPlanResponse)
def post_pentest_plan(
    payload: PentestPlanRequest,
    db: DbSessionDep,
    principal: OptionalPrincipalDep,
) -> PentestPlanResponse:
    """Gera plano guiado OWASP WSTG integrado ao histórico do ativo autorizado."""
    return create_pentest_plan(db, principal, payload)


@router.post("/password/generate", response_model=PasswordGenerateResponse)
def post_password_generate(
    payload: PasswordGenerateRequest,
    db: DbSessionDep,
    principal: OptionalPrincipalDep,
) -> PasswordGenerateResponse:
    """Gera senha aleatória ou passphrase com entropia criptográfica."""
    return run_password_generate(db, principal, payload)


@router.post("/password/analyze", response_model=PasswordAnalyzeResponse)
def post_password_analyze(
    payload: PasswordAnalyzeRequest,
    db: DbSessionDep,
    principal: OptionalPrincipalDep,
) -> PasswordAnalyzeResponse:
    """Analisa força, padrões previsíveis e conformidade NIST/OWASP sem armazenar a senha."""
    return run_password_analyze(db, principal, payload)


@router.post("/forensics/analyze", response_model=ForensicsAnalyzeResponse)
def post_forensics_analyze(
    payload: ForensicsAnalyzeRequest,
    db: DbSessionDep,
    principal: OptionalPrincipalDep,
) -> ForensicsAnalyzeResponse:
    """Executa análise forense estática de logs, artefatos e tokens JWT."""
    return run_forensics_analysis(db, principal, payload)


@router.post("/firewall/test", response_model=FirewallAnalyzeResponse)
def post_firewall_test(
    payload: FirewallAnalyzeRequest,
    db: DbSessionDep,
    principal: OptionalPrincipalDep,
) -> FirewallAnalyzeResponse:
    """Audita regras iptables/UFW/genéricas e simula pacotes em modo estático."""
    return run_firewall_analysis(db, principal, payload)


@router.post("/malware/analyze", response_model=MalwareAnalyzeResponse)
def post_malware_analyze(
    payload: MalwareAnalyzeRequest,
    db: DbSessionDep,
    principal: OptionalPrincipalDep,
) -> MalwareAnalyzeResponse:
    """Analisa payloads estaticamente sem execução, com heurísticas MITRE ATT&CK."""
    return run_malware_analysis(db, principal, payload)


@router.post("/wifi/audit", response_model=WifiAnalyzeResponse)
def post_wifi_audit(
    payload: WifiAnalyzeRequest,
    db: DbSessionDep,
    principal: OptionalPrincipalDep,
) -> WifiAnalyzeResponse:
    """Audita passivamente varreduras Wi-Fi (netsh/nmcli) ou inventários de AP."""
    return run_wifi_audit(db, principal, payload)


@router.post("/wifi/scan-local", response_model=WifiLocalScanResponse)
def post_wifi_scan_local(
    db: DbSessionDep,
    principal: OptionalPrincipalDep,
) -> WifiLocalScanResponse:
    """Captura passivamente as redes Wi-Fi visíveis pela placa do host (netsh/nmcli)."""
    return run_wifi_local_scan(db, principal)


@router.post("/ddos/analyze", response_model=DdosAnalyzeResponse)
def post_ddos_analyze(
    payload: DdosAnalyzeRequest,
    db: DbSessionDep,
    principal: OptionalPrincipalDep,
) -> DdosAnalyzeResponse:
    """Analisa logs de acesso e postura defensiva gerando snippets de mitigação."""
    return run_ddos_analysis(db, principal, payload)


# ---------------------------------------------------------------------------
# Ferramentas ofensivas e de reconhecimento autorizado
# ---------------------------------------------------------------------------


@router.post("/osint/recon", response_model=OsintReconResponse)
def post_osint_recon(
    payload: OsintReconRequest,
    db: DbSessionDep,
    principal: AnalystDep,
) -> OsintReconResponse:
    """Executa reconhecimento passivo de DNS, HTTP, RDAP e Certificate Transparency."""
    _require_operator(principal)
    target = _resolve_osint_target(db, principal, payload.target)
    _record_tool_audit(
        db,
        principal,
        action="OSINT_RECON_REQUESTED",
        metadata={
            "target": target,
            "include_rdap": payload.include_rdap,
            "include_certificate_transparency": payload.include_certificate_transparency,
        },
    )
    try:
        return run_osint_recon(
            target,
            include_rdap=payload.include_rdap,
            include_certificate_transparency=payload.include_certificate_transparency,
        )
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc


@router.post("/attack/web-payloads", response_model=WebPayloadResponse)
def post_web_payloads(
    payload: WebPayloadRequest,
    db: DbSessionDep,
    principal: AnalystDep,
) -> WebPayloadResponse:
    """Gera payloads e comandos cURL de teste sem enviar tráfego ao alvo."""
    _require_operator(principal)
    try:
        result = build_web_payloads(payload)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    _record_tool_audit(
        db,
        principal,
        action="WEB_PAYLOAD_LAB_REQUESTED",
        metadata={"category": payload.category, "encoding": payload.encoding},
    )
    return result


@router.post("/attack/credentials/hash", response_model=HashIdentifyResponse)
def post_credentials_hash(
    payload: HashIdentifyRequest,
    db: DbSessionDep,
    principal: AnalystDep,
) -> HashIdentifyResponse:
    """Identifica formatos de hash e sugere comandos de auditoria sem executá-los."""
    _require_operator(principal)
    result = identify_hash(payload)
    _record_tool_audit(
        db,
        principal,
        action="CREDENTIAL_HASH_IDENTIFIED",
        metadata={"candidates": len(result.candidates)},
    )
    return result


@router.post("/attack/credentials/wordlist", response_model=WordlistResponse)
def post_credentials_wordlist(
    payload: WordlistRequest,
    db: DbSessionDep,
    principal: AnalystDep,
) -> WordlistResponse:
    """Gera uma wordlist determinística e limitada para laboratório autorizado."""
    _require_operator(principal)
    result = generate_wordlist(payload)
    _record_tool_audit(
        db,
        principal,
        action="CREDENTIAL_WORDLIST_GENERATED",
        metadata={"count": result.count, "base_words": len(payload.base_words)},
    )
    return result


@router.post("/attack/credentials/command", response_model=CredentialCommandResponse)
def post_credentials_command(
    payload: CredentialCommandRequest,
    db: DbSessionDep,
    principal: AnalystDep,
) -> CredentialCommandResponse:
    """Monta comandos Hydra/Medusa com validação e limites, sem executá-los."""
    _require_operator(principal)
    try:
        result = build_credential_commands(payload)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    _record_tool_audit(
        db,
        principal,
        action="CREDENTIAL_COMMAND_BUILT",
        metadata={"service": payload.service, "host": payload.target_host},
    )
    return result


@router.post("/attack/wireless/plan", response_model=WirelessPlanResponse)
def post_wireless_plan(
    payload: WirelessPlanRequest,
    db: DbSessionDep,
    principal: AnalystDep,
) -> WirelessPlanResponse:
    """Gera plano e comandos wireless para laboratório, sem executar nada."""
    _require_operator(principal)
    try:
        result = build_wireless_plan(payload)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    _record_tool_audit(
        db,
        principal,
        action="WIRELESS_PLAN_REQUESTED",
        metadata={"action": payload.action, "interface": payload.interface},
    )
    return result


@router.get("/attack/dos-lab/limits", response_model=DosLabLimitsResponse)
def get_dos_lab_limits_endpoint(principal: AnalystDep) -> DosLabLimitsResponse:
    """Retorna os tetos configurados e os máximos absolutos do stress test."""
    _require_operator(principal)
    duration, concurrency, rps = get_dos_lab_limits()
    return DosLabLimitsResponse(
        max_duration_seconds=duration,
        max_concurrency=concurrency,
        max_requests_per_second=rps,
        absolute_max_duration_seconds=ABSOLUTE_MAX_DURATION_SECONDS,
        absolute_max_concurrency=ABSOLUTE_MAX_CONCURRENCY,
        absolute_max_requests_per_second=ABSOLUTE_MAX_REQUESTS_PER_SECOND,
    )


@router.post("/attack/dos-lab", response_model=DosLabResponse)
async def post_dos_lab(
    payload: DosLabRequest,
    db: DbSessionDep,
    principal: AnalystDep,
) -> DosLabResponse:
    """Executa stress test HTTP limitado em ativo LAB, com parada automática."""
    _require_operator(principal)
    if get_settings().is_production:
        raise HTTPException(403, "O stress test está desabilitado em produção.")
    asset = _load_authorized_asset(db, principal, payload.asset_id)
    if asset.environment != "LAB":
        raise HTTPException(403, "O DoS Resilience Lab aceita apenas ativos de ambiente LAB.")
    ScanOrchestrator._verify_asset_authorization_gate(
        db, asset, principal.user.id, principal.client_ip
    )
    _record_tool_audit(
        db,
        principal,
        action="DOS_LAB_REQUESTED",
        resource_id=asset.id,
        metadata={
            "hostname": asset.hostname,
            "duration_seconds": payload.duration_seconds,
            "concurrency": payload.concurrency,
            "requests_per_second": payload.requests_per_second,
        },
    )
    try:
        return await run_bounded_dos_lab(
            asset.target_url,
            duration_seconds=payload.duration_seconds,
            concurrency=payload.concurrency,
            requests_per_second=payload.requests_per_second,
            path=payload.path,
            method=payload.method,
        )
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
