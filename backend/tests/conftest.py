"""Fixtures compartilhadas para os testes automatizados do Backend."""

from __future__ import annotations

import os
from collections.abc import Generator
from contextlib import nullcontext

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

# A suíte histórica valida os guardrails de autorização/SSRF. O modo irrestrito
# é exercitado por testes dedicados que usam a fixture ``unrestricted_settings``.
os.environ["UNRESTRICTED_TARGETS"] = "false"

from app.core.database import Base, get_db, get_stream_session_factory
from app.main import app


@pytest.fixture()
def unrestricted_settings() -> Generator[None, None, None]:
    """Habilita o modo irrestrito temporariamente e limpa o cache de configuração."""
    from app.core.config import get_settings

    previous = os.environ.get("UNRESTRICTED_TARGETS")
    os.environ["UNRESTRICTED_TARGETS"] = "true"
    get_settings.cache_clear()
    try:
        yield
    finally:
        get_settings.cache_clear()
        if previous is None:
            os.environ.pop("UNRESTRICTED_TARGETS", None)
        else:
            os.environ["UNRESTRICTED_TARGETS"] = previous


@pytest.fixture()
def db_session() -> Generator[Session, None, None]:
    """Cria um banco relacional isolado em memória para cada teste."""
    test_engine = create_engine(
        "sqlite+pysqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
        future=True,
    )
    Base.metadata.create_all(bind=test_engine)
    TestingSessionLocal = sessionmaker(
        bind=test_engine, autoflush=False, autocommit=False, expire_on_commit=False
    )
    session = TestingSessionLocal()
    try:
        yield session
    finally:
        session.close()
        Base.metadata.drop_all(bind=test_engine)


@pytest.fixture()
def client(db_session: Session) -> Generator[TestClient, None, None]:
    """TestClient FastAPI com dependência de banco apontando para a sessão isolada do teste."""

    def _override_get_db() -> Generator[Session, None, None]:
        yield db_session

    app.dependency_overrides[get_db] = _override_get_db
    app.dependency_overrides[get_stream_session_factory] = lambda: lambda: nullcontext(db_session)
    with TestClient(app) as test_client:
        yield test_client
    app.dependency_overrides.clear()
