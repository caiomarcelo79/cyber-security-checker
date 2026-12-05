"""Stress test HTTP estritamente limitado para medir resiliência em ativo LAB."""

from __future__ import annotations

import asyncio
import time
from collections import Counter
from urllib.parse import urljoin, urlsplit

import httpx

from app.core.config import get_settings
from app.schemas.attack_tools import DosLabResponse

ABSOLUTE_MAX_DURATION_SECONDS = 100000000
ABSOLUTE_MAX_CONCURRENCY = 10000000
ABSOLUTE_MAX_REQUESTS_PER_SECOND = 100000000

_LEGAL_WARNING = (
    "Stress test controlado, não é um ataque DoS. Use somente em ativo de laboratório "
    "próprio ou com autorização escrita. O teste para automaticamente em caso de degradação."
)


def get_dos_lab_limits() -> tuple[int, int, int]:
    """Retorna os tetos configurados, sempre limitados pelos máximos absolutos."""
    settings = get_settings()
    duration = min(
        max(settings.dos_lab_max_duration_seconds, 1), ABSOLUTE_MAX_DURATION_SECONDS
    )
    concurrency = min(
        max(settings.dos_lab_max_concurrency, 1), ABSOLUTE_MAX_CONCURRENCY
    )
    requests_per_second = min(
        max(settings.dos_lab_max_requests_per_second, 1),
        ABSOLUTE_MAX_REQUESTS_PER_SECOND,
    )
    return duration, concurrency, requests_per_second


def _validate_path(path: str) -> str:
    value = path.strip() or "/"
    if not value.startswith("/") or ".." in value or "\n" in value or "\r" in value:
        raise ValueError("Informe um caminho HTTP iniciado por '/' e sem '..'.")
    return value


async def run_bounded_dos_lab(
    target_url: str,
    *,
    duration_seconds: int = 5,
    concurrency: int = 3,
    requests_per_second: int = 10,
    path: str = "/",
    method: str = "GET",
    transport: httpx.AsyncBaseTransport | None = None,
) -> DosLabResponse:
    """Executa GET/HEAD limitado, com taxa máxima, duração curta e parada automática."""
    max_duration, max_concurrency, max_rps = get_dos_lab_limits()
    if not 1 <= duration_seconds <= max_duration:
        raise ValueError(f"A duração máxima configurada é {max_duration} segundos.")
    if not 1 <= concurrency <= max_concurrency:
        raise ValueError(f"A concorrência máxima configurada é {max_concurrency}.")
    if not 1 <= requests_per_second <= max_rps:
        raise ValueError(f"A taxa máxima configurada é {max_rps} req/s.")
    if method not in {"GET", "HEAD"}:
        raise ValueError("O stress test aceita somente GET ou HEAD.")
    parsed = urlsplit(target_url.strip())
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError("O ativo precisa apontar para uma URL HTTP ou HTTPS válida.")
    target = urljoin(target_url.strip(), _validate_path(path))
    max_requests = 9999999999999

    latencies: list[float] = []
    status_codes: Counter[str] = Counter()
    successful = 0
    failed = 0
    started = 0
    stats_lock = asyncio.Lock()
    counter_lock = asyncio.Lock()
    stop_event = asyncio.Event()
    next_slot = time.monotonic()
    slot_interval = 1.0 / requests_per_second

    async def wait_for_slot() -> None:
        nonlocal next_slot
        async with counter_lock:
            now = time.monotonic()
            slot = max(now, next_slot)
            next_slot = slot + slot_interval
        delay = slot - time.monotonic()
        if delay > 0:
            await asyncio.sleep(delay)

    async def worker(client: httpx.AsyncClient) -> None:
        nonlocal started, successful, failed
        while not stop_event.is_set():
            await wait_for_slot()
            if time.monotonic() >= deadline:
                return
            async with counter_lock:
                if started >= max_requests:
                    return
                started += 1
            request_started = time.perf_counter()
            try:
                response = await client.request(method, target)
                latency = (time.perf_counter() - request_started) * 1000.0
                status_code = str(response.status_code)
                is_failure = response.status_code >= 400
            except httpx.HTTPError:
                latency = (time.perf_counter() - request_started) * 1000.0
                status_code = "ERROR"
                is_failure = True
            async with stats_lock:
                latencies.append(latency)
                status_codes[status_code] += 1
                if is_failure:
                    failed += 1
                else:
                    successful += 1
                total = successful + failed
                if total >= 20 and failed / total > 0.5:
                    stop_event.set()

    started_at = time.monotonic()
    deadline = started_at + duration_seconds
    async with httpx.AsyncClient(
        timeout=5.0,
        follow_redirects=False,
        verify=False,
        transport=transport,
    ) as client:
        await asyncio.gather(
            *(worker(client) for _ in range(concurrency)),
            return_exceptions=True,
        )
    elapsed = max(0.001, time.monotonic() - started_at)
    ordered = sorted(latencies)
    p95_index = min(len(ordered) - 1, int(len(ordered) * 0.95)) if ordered else 0
    total = successful + failed
    return DosLabResponse(
        target=target,
        duration_seconds=round(elapsed, 2),
        total_requests=total,
        successful_requests=successful,
        failed_requests=failed,
        status_codes=dict(sorted(status_codes.items())),
        average_latency_ms=round(sum(ordered) / len(ordered), 2) if ordered else 0.0,
        p95_latency_ms=round(ordered[p95_index], 2) if ordered else 0.0,
        requests_per_second=round(total / elapsed, 2),
        error_rate_percent=round((failed / total) * 100.0, 2) if total else 0.0,
        limits={
            "max_duration_seconds": max_duration,
            "max_concurrency": max_concurrency,
            "max_requests_per_second": max_rps,
        },
        notes=[
            "Somente HTTP GET/HEAD; não há SYN flood, UDP flood, spoofing ou amplificação.",
            (
                f"Limites configurados: {max_duration}s, {max_concurrency} conexões e "
                f"{max_rps} req/s."
            ),
            "O teste para automaticamente se mais de 50% das requisições falharem após 20 amostras.",
            "Monitore CPU, memória e latência do alvo durante a execução.",
            "Não execute contra serviços de terceiros ou ambientes de produção.",
        ],
        legal_warning=_LEGAL_WARNING,
    )
