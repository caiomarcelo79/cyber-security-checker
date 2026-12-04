"""Testes do modo irrestrito de alvos (trava de laboratório desativada)."""

from __future__ import annotations

from app.core.config import Settings


def test_unrestricted_targets_is_enabled_by_default(unrestricted_settings) -> None:
    assert Settings().unrestricted_targets is True


def test_unrestricted_targets_can_be_disabled_for_restricted_mode() -> None:
    settings = Settings(UNRESTRICTED_TARGETS=False)
    assert settings.unrestricted_targets is False
