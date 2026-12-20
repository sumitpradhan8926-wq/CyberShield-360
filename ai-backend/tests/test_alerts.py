from datetime import datetime, timedelta, timezone

import jwt
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.config import settings
from app.db.base import Base
from app.db.session import get_db
from app.main import app
from app.models.security_alert import SecurityAlert
from app.models.user import User
from app.security.alert_store import TOOL_NAMES, generate_alert_from_scan
from app.security.scan_history_store import save_scan


@pytest.fixture
def alert_client(monkeypatch):
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    TestingSession = sessionmaker(bind=engine, expire_on_commit=False)
    secret = "alert-test-secret-that-is-long-enough"
    monkeypatch.setattr(settings, "jwt_secret_key", secret)
    monkeypatch.setattr(settings, "jwt_algorithm", "HS256")

    def override_get_db():
        db = TestingSession()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db
    with TestingSession() as db:
        user_a = User(username="alert_a", email="alert_a@example.com", password_hash="x", role="user")
        user_b = User(username="alert_b", email="alert_b@example.com", password_hash="x", role="user")
        db.add_all([user_a, user_b])
        db.commit()
        db.refresh(user_a)
        db.refresh(user_b)
        user_ids = (int(user_a.id), int(user_b.id))

    def token(user_id):
        now = datetime.now(timezone.utc)
        return jwt.encode(
            {"sub": str(user_id), "role": "user", "iat": now,
             "exp": now + timedelta(minutes=5), "type": "access"},
            secret,
            algorithm="HS256",
        )

    with TestClient(app) as client:
        yield client, TestingSession, user_ids, token
    app.dependency_overrides.clear()
    Base.metadata.drop_all(engine)
    engine.dispose()


def headers(token):
    return {"Authorization": f"Bearer {token}"}


def test_alert_creation_for_all_supported_tools(alert_client):
    client, session_factory, user_ids, token = alert_client
    with session_factory() as db:
        for index, scan_type in enumerate(TOOL_NAMES):
            save_scan(
                db,
                user_ids[0],
                scan_type,
                f"target-{index}",
                80,
                "HIGH",
                {"safe": "result"},
            )

    response = client.get("/api/v1/alerts", headers=headers(token(user_ids[0])))
    assert response.status_code == 200
    assert response.json()["total"] == 9
    assert {item["source_tool"] for item in response.json()["items"]} == set(TOOL_NAMES)


def test_alert_retrieval_and_user_isolation(alert_client):
    client, session_factory, user_ids, token = alert_client
    with session_factory() as db:
        record = save_scan(db, user_ids[0], "phishing", "private.example", 85, "HIGH", {}).record
        alert_id = db.query(SecurityAlert).filter(SecurityAlert.scan_history_id == record.id).one().id

    a_headers = headers(token(user_ids[0]))
    b_headers = headers(token(user_ids[1]))
    assert client.get(f"/api/v1/alerts/{alert_id}", headers=a_headers).status_code == 200
    assert client.get(f"/api/v1/alerts/{alert_id}", headers=b_headers).status_code == 404
    assert client.delete(f"/api/v1/alerts/{alert_id}", headers=b_headers).status_code == 404


def test_mark_read_resolve_delete_and_unread_count(alert_client):
    client, session_factory, user_ids, token = alert_client
    with session_factory() as db:
        record = save_scan(db, user_ids[0], "file", "malware.bin", 95, "CRITICAL", {}).record
        alert_id = db.query(SecurityAlert).filter(SecurityAlert.scan_history_id == record.id).one().id

    auth_headers = headers(token(user_ids[0]))
    assert client.get("/api/v1/alerts/unread-count", headers=auth_headers).json()["count"] == 1
    assert client.patch(f"/api/v1/alerts/{alert_id}/read", headers=auth_headers).json()["item"]["status"] == "Read"
    assert client.get("/api/v1/alerts/unread-count", headers=auth_headers).json()["count"] == 0

    resolved = client.patch(f"/api/v1/alerts/{alert_id}/resolve", headers=auth_headers)
    assert resolved.status_code == 200
    assert resolved.json()["item"]["status"] == "Resolved"
    assert resolved.json()["item"]["resolved_at"] is not None

    deleted = client.delete(f"/api/v1/alerts/{alert_id}", headers=auth_headers)
    assert deleted.status_code == 200
    assert client.get(f"/api/v1/alerts/{alert_id}", headers=auth_headers).status_code == 404


def test_filtering_pagination_and_duplicate_prevention(alert_client):
    client, session_factory, user_ids, token = alert_client
    with session_factory() as db:
        first = save_scan(db, user_ids[0], "website", "one.example", 85, "HIGH", {}).record
        existing_alert = db.query(SecurityAlert).filter(
            SecurityAlert.scan_history_id == first.id
        ).one()
        retried_alert = generate_alert_from_scan(db, first)
        assert retried_alert.id == existing_alert.id
        save_scan(db, user_ids[0], "qr", "two.example", 50, "MEDIUM", {})
        save_scan(db, user_ids[0], "email_header", "three.example", 20, "LOW", {})
        save_scan(db, user_ids[0], "ai", "AI Security Assistant", None, "GUIDANCE", {})
        duplicate = save_scan(db, user_ids[0], "website", "one.example", 85, "HIGH", {}).record
        assert db.query(SecurityAlert).filter(SecurityAlert.scan_history_id == first.id).count() == 1
        assert db.query(SecurityAlert).filter(SecurityAlert.scan_history_id == duplicate.id).count() == 1

    auth_headers = headers(token(user_ids[0]))
    filtered = client.get("/api/v1/alerts?severity=High&status=Unread&offset=0&limit=1", headers=auth_headers)
    assert filtered.status_code == 200
    assert filtered.json()["total"] == 2
    assert filtered.json()["count"] == 1
    assert len(filtered.json()["items"]) == 1
