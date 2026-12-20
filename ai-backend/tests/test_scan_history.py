import base64
import csv
import io
import re
import zlib
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import jwt
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, func, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.db.base import Base
from app.db.session import get_db
from app.main import app
from app.models.scan_history import ScanHistory
from app.models.security_alert import SecurityAlert
from app.models.security_report import SecurityReport
from app.models.user import User
from app.security.auth import get_current_user
from app.security.dashboard_analytics import get_dashboard_analytics
from app.security.scan_history_store import (
    ScanHistoryPersistenceError,
    _safe_target,
    _sanitize_result,
    save_scan,
)
from app.config import Settings, settings


@pytest.fixture
def history_client(monkeypatch):
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    TestingSession = sessionmaker(bind=engine, expire_on_commit=False)
    secret = "history-test-secret-that-is-long-enough"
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
        user_a = User(username="history_a", email="history_a@example.com", password_hash="x", role="user")
        user_b = User(username="history_b", email="history_b@example.com", password_hash="x", role="user")
        db.add_all([user_a, user_b])
        db.commit()
        db.refresh(user_a)
        db.refresh(user_b)
        user_ids = (int(user_a.id), int(user_b.id))

    def token(user_id):
        now = datetime.now(timezone.utc)
        return jwt.encode(
            {
                "sub": str(user_id),
                "role": "user",
                "iat": now,
                "exp": now + timedelta(minutes=5),
                "type": "access",
            },
            secret,
            algorithm="HS256",
        )

    with TestClient(app) as client:
        yield client, TestingSession, user_ids, token

    app.dependency_overrides.clear()
    Base.metadata.drop_all(engine)
    engine.dispose()


def test_history_requires_authentication():
    previous = app.dependency_overrides.copy()
    app.dependency_overrides.pop(get_current_user, None)
    try:
        with TestClient(app) as client:
            response = client.get("/api/v1/history")
    finally:
        app.dependency_overrides.clear()
        app.dependency_overrides.update(previous)
    assert response.status_code == 401


def test_history_redacts_credentials_from_targets_and_result_strings():
    target = _safe_target(
        "https://user:pass@example.test/report?password=synthetic-secret&view=public",
        "fallback",
    )
    result = _sanitize_result(
        {
            "request": "https://example.test/?access_token=synthetic-token&mode=check",
            "details": "API_KEY=synthetic-api-key",
            "access_token": "synthetic-field-token",
            "refresh_token": "synthetic-refresh-token",
            "set-cookie": "session=synthetic-cookie",
        }
    )

    assert "pass@" not in target
    assert "synthetic-secret" not in target
    assert "view=public" in target
    assert "synthetic-token" not in result["request"]
    assert "synthetic-api-key" not in result["details"]
    assert "access_token" not in result
    assert "refresh_token" not in result
    assert "set-cookie" not in result


def test_save_retrieve_and_delete_history(history_client):
    client, session_factory, user_ids, token = history_client
    headers = {"Authorization": f"Bearer {token(user_ids[0])}"}

    with session_factory() as db:
        record = save_scan(
            db,
            user_ids[0],
            "email_header",
            "Email header",
            20,
            "LOW",
            {"findings": [], "summary": "Header-only result"},
        ).record
        scan_id = record.id

    listed = client.get("/api/v1/history?offset=0&limit=20", headers=headers)
    detail = client.get(f"/api/v1/history/{scan_id}", headers=headers)
    deleted = client.delete(
        f"/api/v1/history/{scan_id}?delete_related=true",
        headers=headers,
    )

    assert listed.status_code == 200
    assert listed.json()["total"] == 1
    assert detail.status_code == 200
    assert detail.json()["item"]["scan_type"] == "email_header"
    assert deleted.status_code == 200
    assert client.get(f"/api/v1/history/{scan_id}", headers=headers).status_code == 404


def test_scan_history_retention_keeps_newest_per_user(history_client, monkeypatch):
    _, session_factory, user_ids, _ = history_client
    monkeypatch.setattr(settings, "max_scan_history", 2)
    monkeypatch.setattr(settings, "scan_history_retention_enabled", True)

    with session_factory() as db:
        first = save_scan(
            db, user_ids[0], "phishing", "first.example", 0, "SAFE", {}
        ).record
        second = save_scan(
            db, user_ids[0], "phishing", "second.example", 0, "SAFE", {}
        ).record
        other_user = save_scan(
            db, user_ids[1], "phishing", "other-user.example", 0, "SAFE", {}
        ).record
        third = save_scan(
            db, user_ids[0], "phishing", "third.example", 0, "SAFE", {}
        ).record

        retained_ids = set(
            db.scalars(
                select(ScanHistory.id).where(ScanHistory.user_id == user_ids[0])
            ).all()
        )
        other_user_record = db.get(ScanHistory, other_user.id)
        first_alert = db.scalar(
            select(SecurityAlert).where(SecurityAlert.scan_history_id.is_(None))
        )

    assert first.id not in retained_ids
    assert retained_ids == {second.id, third.id}
    assert other_user_record is not None
    assert first_alert is not None
    assert first_alert.user_id == user_ids[0]


def test_scan_history_retention_preserves_alerts_and_reports(history_client, monkeypatch):
    _, session_factory, user_ids, _ = history_client
    monkeypatch.setattr(settings, "max_scan_history", 1)
    monkeypatch.setattr(settings, "scan_history_retention_enabled", True)

    with session_factory() as db:
        alert_scan = save_scan(
            db, user_ids[0], "phishing", "alert.example", 90, "HIGH", {}
        ).record
        report_scan = save_scan(
            db, user_ids[0], "phishing", "report.example", 10, "LOW", {}
        ).record
        db.add(
            SecurityReport(
                user_id=user_ids[0],
                scan_history_id=report_scan.id,
                scan_type="phishing",
                target="report.example",
                risk_score=10,
                risk_level="LOW",
            )
        )
        db.commit()
        newest_scan = save_scan(
            db, user_ids[0], "phishing", "newest.example", 10, "LOW", {}
        ).record

        retained_ids = set(
            db.scalars(
                select(ScanHistory.id).where(ScanHistory.user_id == user_ids[0])
            ).all()
        )
        detached_alert = db.scalar(
            select(SecurityAlert).where(
                SecurityAlert.user_id == user_ids[0],
                SecurityAlert.scan_history_id.is_(None),
            )
        )
        report_count = db.scalar(
            select(func.count(SecurityReport.id)).where(
                SecurityReport.scan_history_id == report_scan.id
            )
        )

    assert retained_ids == {report_scan.id, newest_scan.id}
    assert alert_scan.id not in retained_ids
    assert detached_alert is not None
    assert detached_alert.target == "alert.example"
    assert report_count == 1


def test_scan_history_retention_can_be_disabled(history_client, monkeypatch):
    _, session_factory, user_ids, _ = history_client
    monkeypatch.setattr(settings, "max_scan_history", 1)
    monkeypatch.setattr(settings, "scan_history_retention_enabled", False)

    with session_factory() as db:
        records = [
            save_scan(
                db, user_ids[0], "phishing", f"scan-{index}.example", 10, "LOW", {}
            ).record
            for index in range(3)
        ]
        retained_count = db.scalar(
            select(func.count(ScanHistory.id)).where(
                ScanHistory.user_id == user_ids[0]
            )
        )

    assert retained_count == 3
    assert all(record.id for record in records)


def test_scan_history_retention_settings_are_environment_configurable(monkeypatch):
    monkeypatch.setenv("MAX_SCAN_HISTORY", "17")
    monkeypatch.setenv("SCAN_HISTORY_RETENTION_ENABLED", "false")

    configured = Settings.from_env()

    assert configured.max_scan_history == 17
    assert configured.scan_history_retention_enabled is False


def test_scan_history_retention_rejects_nonpositive_limit(monkeypatch):
    monkeypatch.setenv("MAX_SCAN_HISTORY", "0")

    with pytest.raises(ValueError, match="MAX_SCAN_HISTORY"):
        Settings.from_env()


def test_scan_history_retention_rolls_back_with_failed_save(history_client, monkeypatch):
    _, session_factory, user_ids, _ = history_client
    monkeypatch.setattr(settings, "max_scan_history", 10)

    with session_factory() as db:
        first = save_scan(
            db, user_ids[0], "phishing", "first.example", 10, "LOW", {}
        ).record
        first_id = first.id
        save_scan(
            db, user_ids[0], "phishing", "second.example", 10, "LOW", {}
        )
        first_alert = db.scalar(
            select(SecurityAlert).where(SecurityAlert.scan_history_id == first_id)
        )
        first_alert_id = first_alert.id
        original_commit = db.commit
        monkeypatch.setattr(settings, "max_scan_history", 1)

        def fail_commit():
            raise SQLAlchemyError("simulated commit failure")

        monkeypatch.setattr(db, "commit", fail_commit)
        with pytest.raises(ScanHistoryPersistenceError):
            save_scan(
                db, user_ids[0], "phishing", "third.example", 10, "LOW", {}
            )
        monkeypatch.setattr(db, "commit", original_commit)

        retained_ids = set(
            db.scalars(
                select(ScanHistory.id).where(ScanHistory.user_id == user_ids[0])
            ).all()
        )
        restored_alert = db.get(SecurityAlert, first_alert_id)

    assert first_id in retained_ids
    assert len(retained_ids) == 2
    assert restored_alert is not None
    assert restored_alert.scan_history_id == first_id


def test_delete_history_requires_confirmation_for_linked_records(history_client):
    client, session_factory, user_ids, token = history_client
    with session_factory() as db:
        scan = save_scan(
            db, user_ids[0], "phishing", "linked.example", 90, "HIGH", {}
        ).record
        db.add(
            SecurityReport(
                user_id=user_ids[0],
                scan_history_id=scan.id,
                scan_type="phishing",
                target="linked.example",
                risk_score=90,
                risk_level="HIGH",
            )
        )
        db.commit()
        scan_id = scan.id

    headers = {"Authorization": f"Bearer {token(user_ids[0])}"}
    confirmation = client.delete(f"/api/v1/history/{scan_id}", headers=headers)
    detail = confirmation.json()["error"]
    assert confirmation.status_code == 409
    assert detail["code"] == "related_records_require_confirmation"
    assert detail["related_alerts"] == 1
    assert detail["related_reports"] == 1

    deleted = client.delete(
        f"/api/v1/history/{scan_id}?delete_related=true",
        headers=headers,
    )
    assert deleted.status_code == 200
    assert deleted.json()["deleted_alerts"] == 1
    assert deleted.json()["deleted_reports"] == 1
    assert client.get(f"/api/v1/history/{scan_id}", headers=headers).status_code == 404

    with session_factory() as db:
        assert db.scalar(select(func.count(SecurityAlert.id))) == 0
        assert db.scalar(select(func.count(SecurityReport.id))) == 0


def test_delete_history_refuses_foreign_owned_linked_records(history_client):
    client, session_factory, user_ids, token = history_client
    with session_factory() as db:
        scan = save_scan(
            db, user_ids[0], "phishing", "cross-owner.example", 10, "LOW", {}
        ).record
        alert = db.scalar(
            select(SecurityAlert).where(SecurityAlert.scan_history_id == scan.id)
        )
        assert alert is not None
        alert.user_id = user_ids[1]
        db.commit()
        scan_id = scan.id

    response = client.delete(
        f"/api/v1/history/{scan_id}?delete_related=true",
        headers={"Authorization": f"Bearer {token(user_ids[0])}"},
    )

    assert response.status_code == 409
    with session_factory() as db:
        assert db.get(ScanHistory, scan_id) is not None
        assert db.scalar(
            select(func.count(SecurityAlert.id)).where(
                SecurityAlert.user_id == user_ids[1],
                SecurityAlert.scan_history_id == scan_id,
            )
        ) == 1


def test_list_offsets_are_bounded(history_client):
    client, _, user_ids, token = history_client
    headers = {"Authorization": f"Bearer {token(user_ids[0])}"}

    for path in ("/history", "/alerts", "/reports"):
        response = client.get(
            f"/api/v1{path}?offset=100001",
            headers=headers,
        )
        assert response.status_code == 422


def test_scan_history_failure_rolls_back_and_retry_persists_once(history_client, monkeypatch, caplog):
    _, session_factory, user_ids, _ = history_client
    with session_factory() as db:
        original_commit = db.commit
        commit_calls = 0

        def fail_first_commit():
            nonlocal commit_calls
            commit_calls += 1
            if commit_calls == 1:
                raise SQLAlchemyError("password=do-not-log-this")
            original_commit()

        monkeypatch.setattr(db, "commit", fail_first_commit)
        with pytest.raises(ScanHistoryPersistenceError):
            save_scan(
                db,
                user_ids[0],
                "phishing",
                "example.test",
                85,
                "HIGH",
                {"summary": "test"},
            )

        assert db.query(ScanHistory).count() == 0
        assert "do-not-log-this" not in caplog.text

        saved = save_scan(
            db,
            user_ids[0],
            "phishing",
            "example.test",
            85,
            "HIGH",
            {"summary": "test"},
        )
        assert saved.record.id is not None
        assert saved.alert_persisted is True
        assert db.query(ScanHistory).count() == 1


def test_alert_commit_failure_keeps_scan_and_does_not_log_error_details(
    history_client,
    monkeypatch,
    caplog,
):
    _, session_factory, user_ids, _ = history_client
    with session_factory() as db:
        original_commit = db.commit
        commit_calls = 0

        def fail_alert_commit():
            nonlocal commit_calls
            commit_calls += 1
            if commit_calls == 2:
                raise SQLAlchemyError("api_key=do-not-log-this")
            original_commit()

        monkeypatch.setattr(db, "commit", fail_alert_commit)
        saved = save_scan(
            db,
            user_ids[0],
            "phishing",
            "example.test",
            85,
            "HIGH",
            {"summary": "test"},
        )

        assert saved.alert_persisted is False
        assert db.query(ScanHistory).count() == 1
        assert db.query(SecurityAlert).count() == 0
        assert "do-not-log-this" not in caplog.text


def test_scan_route_reports_completed_scan_when_history_persistence_fails(
    history_client,
    monkeypatch,
):
    client, _, user_ids, token = history_client
    monkeypatch.setattr(
        "app.routers.scanners.analyze_url",
        lambda _: {"risk_score": 85, "risk_level": "HIGH"},
    )

    def fail_save(*_args, **_kwargs):
        raise ScanHistoryPersistenceError(
            "The scan completed, but its result could not be saved to history."
        )

    monkeypatch.setattr("app.routers.scanners.save_scan", fail_save)
    response = client.post(
        "/api/v1/scans/phishing",
        json={"url": "https://example.test"},
        headers={"Authorization": f"Bearer {token(user_ids[0])}"},
    )

    assert response.status_code == 503
    assert response.json()["scan_completed"] is True
    assert response.json()["history_persisted"] is False
    assert response.json()["alert_persisted"] is False


def test_scan_route_exposes_alert_persistence_failure(history_client, monkeypatch):
    client, session_factory, user_ids, token = history_client
    monkeypatch.setattr(
        "app.routers.scanners.analyze_url",
        lambda _: {"risk_score": 85, "risk_level": "HIGH"},
    )

    def fail_alert(*_args, **_kwargs):
        from app.security.alert_store import AlertGenerationError

        raise AlertGenerationError("The security alert could not be generated.")

    monkeypatch.setattr("app.security.alert_store.generate_alert_from_scan", fail_alert)
    response = client.post(
        "/api/v1/scans/phishing",
        json={"url": "https://example.test"},
        headers={"Authorization": f"Bearer {token(user_ids[0])}"},
    )

    assert response.status_code == 200
    assert response.json()["history_persisted"] is True
    assert response.json()["alert_persisted"] is False
    assert "persistence_warning" in response.json()
    with session_factory() as db:
        assert db.query(ScanHistory).count() == 1


def test_password_history_endpoint_reports_persistence_outcomes(history_client):
    client, _, user_ids, token = history_client
    response = client.post(
        "/api/v1/history/record",
        headers={"Authorization": f"Bearer {token(user_ids[0])}"},
        json={
            "scan_type": "password",
            "risk_score": 40,
            "risk_level": "MEDIUM",
            "result": {"strength": "medium", "score": 40},
        },
    )

    assert response.status_code == 200
    assert response.json()["history_persisted"] is True
    assert response.json()["alert_persisted"] is True
    assert response.json()["item"]["scan_type"] == "password"


def test_password_analysis_history_alerts_are_safe_and_user_scoped(
    history_client,
    caplog,
):
    client, session_factory, user_ids, token = history_client
    headers_a = {"Authorization": f"Bearer {token(user_ids[0])}"}
    headers_b = {"Authorization": f"Bearer {token(user_ids[1])}"}
    passwords = (
        ("synthetic-weak-Password123!", "weak"),
        ("violet valley green rocket meadow", "strong"),
    )

    for raw_password, expected_strength in passwords:
        analysis = client.post(
            "/api/v1/scans/password",
            headers=headers_a,
            json={"password": raw_password},
        )
        assert analysis.status_code == 200
        assert raw_password not in analysis.text
        result = analysis.json()["result"]
        assert result["strength"] == expected_strength

        history = client.post(
            "/api/v1/history/record",
            headers=headers_a,
            json={
                "scan_type": "password",
                "target": "Password strength analysis",
                "risk_score": result["score"],
                "risk_level": result["strength"],
                "result": {
                    "score": result["score"],
                    "strength": result["strength"],
                },
            },
        )
        assert history.status_code == 200
        assert raw_password not in history.text
        assert history.json()["history_persisted"] is True
        assert history.json()["alert_persisted"] is True

    history_a = client.get("/api/v1/history", headers=headers_a)
    history_b = client.get("/api/v1/history", headers=headers_b)
    password_records = [
        item for item in history_a.json()["items"]
        if item["scan_type"] == "password"
    ]
    assert history_a.status_code == 200
    assert history_b.status_code == 200
    assert len(password_records) == 2
    assert {item["risk_level"] for item in password_records} == {"WEAK", "STRONG"}
    assert all(item["target"] == "Password strength analysis" for item in password_records)
    assert all(set(item["result"]) == {"score", "strength"} for item in password_records)
    assert not any(item["scan_type"] == "password" for item in history_b.json()["items"])

    alerts_a = client.get("/api/v1/alerts", headers=headers_a)
    alerts_b = client.get("/api/v1/alerts", headers=headers_b)
    password_alerts = [
        item for item in alerts_a.json()["items"]
        if item["source_tool"] == "password"
    ]
    assert alerts_a.status_code == 200
    assert alerts_b.status_code == 200
    assert len(password_alerts) == 2
    assert {item["severity"] for item in password_alerts} == {"Medium", "Low"}
    assert not any(item["source_tool"] == "password" for item in alerts_b.json()["items"])

    with session_factory() as db:
        records = db.scalars(
            select(ScanHistory).where(
                ScanHistory.user_id == user_ids[0],
                ScanHistory.scan_type == "password",
            )
        ).all()
        alerts = db.scalars(
            select(SecurityAlert).where(
                SecurityAlert.user_id == user_ids[0],
                SecurityAlert.source_tool == "password",
            )
        ).all()
        assert len(records) == 2
        assert len(alerts) == 2
        for raw_password, _ in passwords:
            assert all(raw_password not in record.target for record in records)
            assert all(raw_password not in str(record.result_json) for record in records)
            assert all(
                raw_password not in f"{alert.title} {alert.description} {alert.target}"
                for alert in alerts
            )
            assert raw_password not in caplog.text


def test_legacy_website_score_is_consistent_in_history_and_dashboard(history_client):
    client, session_factory, user_ids, token = history_client
    with session_factory() as db:
        record = save_scan(
            db,
            user_ids[0],
            "website",
            "https://www.google.com",
            None,
            None,
            {
                "security_analysis": {
                    "risk_score": 28,
                    "risk_level": "Low",
                    "findings": [],
                },
            },
        ).record
        scan_id = record.id

    headers = {"Authorization": f"Bearer {token(user_ids[0])}"}
    history = client.get(f"/api/v1/history/{scan_id}", headers=headers)
    dashboard = client.get("/api/v1/dashboard/stats", headers=headers)

    assert history.json()["item"]["risk_score"] == 28
    assert history.json()["item"]["risk_level"] == "LOW"
    recent = next(
        scan for scan in dashboard.json()["recent_scans"]
        if scan["id"] == scan_id
    )
    assert recent["risk_score"] == 28
    assert recent["risk_level"] == "LOW"


def test_website_header_snapshot_values_survive_scan_history_storage(history_client):
    _, session_factory, user_ids, _ = history_client
    response_headers = {
        "Strict-Transport-Security": "max-age=31536000",
        "X-Content-Type-Options": "nosniff",
        "Content-Security-Policy-Report-Only": (
            "default-src 'self'; script-src nonce-0123456789abcdef"
        ),
    }

    with session_factory() as db:
        record = save_scan(
            db,
            user_ids[0],
            "website",
            "https://example.com",
            8,
            "LOW",
            {
                "http_method": "HEAD",
                "security_response_headers_complete": True,
                "security_response_headers": response_headers,
            },
        ).record

    stored = record.result_json["security_response_headers"]
    assert stored["Strict-Transport-Security"] == "max-age=31536000"
    assert stored["X-Content-Type-Options"] == "nosniff"
    assert stored["Content-Security-Policy-Report-Only"] == (
        "default-src 'self'; script-src [REDACTED]"
    )
    assert record.result_json["http_method"] == "HEAD"


def test_history_isolated_between_users(history_client):
    client, session_factory, user_ids, _ = history_client

    with session_factory() as db:
        user_a_record = save_scan(
            db,
            user_ids[0],
            "ip_dns",
            "example.com",
            10,
            "LOW",
            {"query": "example.com"},
        ).record
        scan_id = user_a_record.id

    a_headers = {"Authorization": f"Bearer {_token_for(user_ids[0])}"}
    b_headers = {"Authorization": f"Bearer {_token_for(user_ids[1])}"}

    assert client.get(f"/api/v1/history/{scan_id}", headers=b_headers).status_code == 404
    assert client.delete(f"/api/v1/history/{scan_id}", headers=b_headers).status_code == 404
    assert client.get(f"/api/v1/history/{scan_id}", headers=a_headers).status_code == 200


def _token_for(user_id):
    now = datetime.now(timezone.utc)
    return jwt.encode(
        {
            "sub": str(user_id),
            "role": "user",
            "iat": now,
            "exp": now + timedelta(minutes=5),
            "type": "access",
        },
        settings.jwt_secret_key,
        algorithm="HS256",
    )


def test_password_history_never_stores_raw_input(history_client):
    _, session_factory, user_ids, _ = history_client
    with session_factory() as db:
        record = save_scan(
            db,
            user_ids[0],
            "password",
            "Password strength analysis",
            40,
            "MEDIUM",
            {"strength": "medium", "password": "do-not-store", "score": 40},
        ).record
        assert record.target == "Password strength analysis"
        assert "password" not in record.result_json


def test_dashboard_stats_require_authentication():
    previous = app.dependency_overrides.copy()
    app.dependency_overrides.pop(get_current_user, None)
    try:
        with TestClient(app) as client:
            response = client.get("/api/v1/dashboard/stats")
    finally:
        app.dependency_overrides.clear()
        app.dependency_overrides.update(previous)
    assert response.status_code == 401


def test_dashboard_stats_are_accurate_and_user_isolated(history_client):
    client, session_factory, user_ids, token = history_client

    with session_factory() as db:
        save_scan(db, user_ids[0], "email_header", "safe.test", 20, "LOW", {"summary": "safe"})
        save_scan(db, user_ids[0], "phishing", "phish.test", 85, "HIGH", {"summary": "phishing"})
        save_scan(db, user_ids[0], "website", "medium.test", 45, "MEDIUM", {"summary": "medium"})
        save_scan(db, user_ids[1], "file", "other.test", 95, "HIGH", {"summary": "private"})

    headers = {"Authorization": f"Bearer {token(user_ids[0])}"}
    response = client.get("/api/v1/dashboard/stats", headers=headers)

    assert response.status_code == 200
    data = response.json()
    assert data["total_scans"] == 3
    assert data["threats_detected"] == 2
    assert data["safe_scans"] == 1
    assert data["high_risk_scans"] == 1
    assert data["medium_risk_scans"] == 1
    assert data["low_risk_scans"] == 1
    assert len(data["recent_scans"]) == 3
    assert len(data["latest_alerts"]) == 2
    assert all(alert["target"] != "other.test" for alert in data["latest_alerts"])


def test_dashboard_stats_classify_password_strength_consistently(history_client):
    client, session_factory, user_ids, token = history_client
    with session_factory() as db:
        weak = save_scan(
            db, user_ids[0], "password", "Password strength analysis",
            5, "WEAK", {"strength": "weak", "score": 5},
        ).record
        strong = save_scan(
            db, user_ids[0], "password", "Password strength analysis",
            95, "STRONG", {"strength": "strong", "score": 95},
        ).record

    response = client.get(
        "/api/v1/dashboard/stats",
        headers={"Authorization": f"Bearer {token(user_ids[0])}"},
    )

    assert response.status_code == 200
    data = response.json()
    assert data["threats_detected"] == 1
    assert data["medium_risk_scans"] == 1
    assert data["low_risk_scans"] == 1
    recent_by_id = {scan["id"]: scan for scan in data["recent_scans"]}
    assert recent_by_id[weak.id]["risk_level"] == "MEDIUM"
    assert recent_by_id[strong.id]["risk_level"] == "LOW"


def test_analytics_periods_aggregate_findings_and_isolate_users(history_client):
    client, session_factory, user_ids, token = history_client
    now = datetime.now(timezone.utc)
    with session_factory() as db:
        recent_phishing = save_scan(
            db,
            user_ids[0],
            "phishing",
            "phishing.example",
            85,
            "HIGH",
            {
                "findings": [
                    {"title": "Credential phishing page", "severity": "high"},
                    {"title": "=SUM(1,1)", "severity": "medium"},
                ],
                "password": "never-export-this-password",
            },
        ).record
        recent_website = save_scan(
            db,
            user_ids[0],
            "website",
            "website.example",
            95,
            "CRITICAL",
            {
                "findings": [{"title": "Duplicate must not count", "severity": "high"}],
                "security_analysis": {
                    "findings": [
                        {"issue": "Missing HSTS", "severity": "high"},
                        {"issue": "No suspicious indicators detected", "severity": "info"},
                    ],
                },
            },
        ).record
        failed_ip_scan = save_scan(
            db,
            user_ids[0],
            "ip_dns",
            "dns.example",
            50,
            "MEDIUM",
            {"findings": [{"name": "DNS anomaly", "severity": "medium"}]},
            status="failed",
        ).record
        older_scan = save_scan(
            db,
            user_ids[0],
            "email_header",
            "sender.example",
            10,
            "LOW",
            {"findings": []},
        ).record
        save_scan(
            db,
            user_ids[1],
            "file",
            "private-target.example",
            90,
            "HIGH",
            {"findings": [{"title": "private-threat-name", "severity": "high"}]},
        )
        recent_phishing.created_at = now
        recent_website.created_at = now - timedelta(days=2)
        failed_ip_scan.created_at = now - timedelta(days=4)
        older_scan.created_at = now - timedelta(days=15)
        db.commit()

    headers = {"Authorization": f"Bearer {token(user_ids[0])}"}
    recent = client.get("/api/v1/dashboard/analytics?period=7d", headers=headers)
    all_time = client.get("/api/v1/dashboard/analytics?period=all", headers=headers)
    all_time_csv = client.get(
        "/api/v1/dashboard/analytics/export?period=all&format=csv",
        headers=headers,
    )

    assert recent.status_code == 200
    data = recent.json()
    assert data["summary"]["total_scans"] == 3
    assert data["summary"]["total_threats"] == 4
    assert data["summary"]["risky_scans"] == 3
    assert data["summary"]["safe_scans"] == 0
    assert data["summary"]["successful_scans"] == 2
    assert data["summary"]["failed_scans"] == 1
    assert data["summary"]["daily_scans"] == 1
    assert data["summary"]["weekly_scans"] == 3
    assert data["summary"]["monthly_scans"] == 3
    assert {item["level"]: item["count"] for item in data["risk_distribution"]} == {
        "CRITICAL": 1,
        "HIGH": 1,
        "MEDIUM": 1,
        "LOW": 0,
    }
    assert len(data["tool_wise_counts"]) == 9
    assert all(item["count"] == 0 for item in data["tool_wise_counts"] if item["scan_type"] == "file")
    assert {item["name"]: item["count"] for item in data["top_threats"]} == {
        "Credential phishing page": 1,
        "DNS anomaly": 1,
        "Missing HSTS": 1,
        "=SUM(1,1)": 1,
    }
    assert all(item["target"] != "private-target.example" for item in data["recent_scans"])
    assert "private-target.example" not in recent.text
    assert "private-threat-name" not in recent.text
    assert "never-export-this-password" not in recent.text
    assert all(item["count"] >= 0 for item in data["scan_activity"])
    assert all(item["count"] >= 0 for item in data["monthly_threat_trends"])

    assert all_time.status_code == 200
    assert all_time.json()["summary"]["total_scans"] == 4
    assert all_time.json()["summary"]["monthly_scans"] == 4
    assert b"private-threat-name" not in all_time_csv.content


def test_analytics_requires_auth_and_rejects_invalid_period():
    previous = app.dependency_overrides.copy()
    app.dependency_overrides.pop(get_current_user, None)
    try:
        with TestClient(app) as client:
            unauthenticated = client.get("/api/v1/dashboard/analytics")
    finally:
        app.dependency_overrides.clear()
        app.dependency_overrides.update(previous)

    assert unauthenticated.status_code == 401


def test_analytics_timezone_changes_calendar_day_buckets_without_mutation(history_client):
    _, session_factory, user_ids, _ = history_client
    as_of = datetime(2026, 1, 2, 2, 0, tzinfo=timezone.utc)
    historical_timestamp = datetime(2026, 1, 1, 20, 0, tzinfo=timezone.utc)

    with session_factory() as db:
        record = save_scan(
            db,
            user_ids[0],
            "phishing",
            "timezone.example",
            75,
            "HIGH",
            {"findings": [{"title": "Test finding", "severity": "high"}]},
        ).record
        record.created_at = historical_timestamp
        db.commit()
        scan_id = record.id

        utc_data = get_dashboard_analytics(
            db,
            user_ids[0],
            "7d",
            timezone_name="UTC",
            now=as_of,
        )
        ist_data = get_dashboard_analytics(
            db,
            user_ids[0],
            "7d",
            timezone_name="IST",
            now=as_of,
        )
        stored = db.get(ScanHistory, scan_id)

    assert utc_data["summary"]["daily_scans"] == 0
    assert ist_data["summary"]["daily_scans"] == 1
    assert utc_data["summary"]["weekly_scans"] == ist_data["summary"]["weekly_scans"] == 1
    assert utc_data["scan_activity"][-1]["date"] == "2026-01-02"
    assert ist_data["scan_activity"][-1]["date"] == "2026-01-02"
    assert utc_data["range_start"] == "2025-12-27T00:00:00+00:00"
    assert ist_data["range_start"] == "2025-12-27T00:00:00+05:30"
    assert stored.created_at.replace(tzinfo=timezone.utc) == historical_timestamp


def _analytics_pdf_text(pdf_content):
    objects = {
        int(match.group(1)): match.group(2)
        for match in re.finditer(rb"(\d+) 0 obj(.*?)endobj", pdf_content, re.DOTALL)
    }
    page_objects = [
        body for body in objects.values()
        if re.search(rb"/Type\s*/Page\b", body)
    ]
    page_streams = []
    for page in page_objects:
        reference = re.search(rb"/Contents\s+(\d+)\s+0\s+R", page)
        assert reference is not None
        content_object = objects[int(reference.group(1))]
        stream = re.search(rb"stream\r?\n(.*?)endstream", content_object, re.DOTALL)
        assert stream is not None
        encoded = stream.group(1).strip().removesuffix(b"~>")
        page_streams.append(zlib.decompress(base64.a85decode(encoded)))
    return page_streams


def test_analytics_exports_csv_and_pdf_without_secrets(history_client):
    client, session_factory, user_ids, token = history_client
    with session_factory() as db:
        save_scan(
            db,
            user_ids[0],
            "phishing",
            "export.example",
            85,
            "HIGH",
            {
                "findings": [{"title": "=HYPERLINK(", "severity": "high"}],
                "password": "never-export-this-password",
                "api_key": "never-export-this-key",
            },
        )

    headers = {"Authorization": f"Bearer {token(user_ids[0])}"}
    invalid_period = client.get(
        "/api/v1/dashboard/analytics?period=365d",
        headers=headers,
    )
    invalid_timezone = client.get(
        "/api/v1/dashboard/analytics?timezone=Asia%2FKolkata",
        headers=headers,
    )
    analytics_response = client.get(
        "/api/v1/dashboard/analytics?period=30d&timezone=IST",
        headers=headers,
    )
    csv_response = client.get(
        "/api/v1/dashboard/analytics/export?period=30d&timezone=IST&format=csv",
        headers=headers,
    )
    pdf_response = client.get(
        "/api/v1/dashboard/analytics/export?period=30d&timezone=IST&format=pdf",
        headers=headers,
    )

    assert invalid_period.status_code == 422
    assert invalid_timezone.status_code == 422
    assert analytics_response.status_code == 200
    analytics = analytics_response.json()
    assert analytics["timezone"] == "IST"
    assert analytics["timezone_label"] == "IST (Asia/Kolkata)"
    assert csv_response.status_code == 200
    assert csv_response.headers["content-type"].startswith("text/csv")
    assert csv_response.content.startswith(b"\xef\xbb\xbf")
    assert b"'=HYPERLINK(" in csv_response.content
    assert b"never-export-this-password" not in csv_response.content
    assert b"never-export-this-key" not in csv_response.content
    csv_rows = list(csv.reader(io.StringIO(csv_response.content.decode("utf-8-sig"))))
    summary_rows = {
        row[1]: int(row[2])
        for row in csv_rows
        if row[0] == "Summary"
    }
    assert summary_rows == analytics["summary"]
    assert ["Metadata", "Timezone", "IST (Asia/Kolkata)"] in csv_rows
    assert any(row[0] == "Metric definition" and row[1] == "weekly_scans" for row in csv_rows)
    assert pdf_response.status_code == 200
    assert pdf_response.headers["content-type"] == "application/pdf"
    assert pdf_response.content.startswith(b"%PDF")
    assert b"never-export-this-password" not in pdf_response.content
    assert b"never-export-this-key" not in pdf_response.content
    pdf_pages = _analytics_pdf_text(pdf_response.content)
    pdf_text = b"\n".join(pdf_pages)
    assert len(pdf_pages) <= 2
    assert b"Risk distribution and tool usage" in pdf_text
    assert b"Daily scan activity" in pdf_text
    assert b"Monthly threat trends" in pdf_text
    assert b"Timezone: IST" in pdf_text
    assert b"Asia/Kolkata" in pdf_text
    formatted_as_of = datetime.fromisoformat(analytics["range_end"]).strftime(
        "%b %d, %Y %I:%M %p"
    )
    assert formatted_as_of.encode() in pdf_text
    assert b"Weekly scans" in pdf_text
