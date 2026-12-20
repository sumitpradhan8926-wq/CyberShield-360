import asyncio
import hashlib
import subprocess
import struct
import threading
import zlib
from pathlib import Path
from types import SimpleNamespace

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from fastapi import FastAPI, Request
from fastapi.testclient import TestClient
from sqlalchemy.pool import StaticPool
from starlette.exceptions import HTTPException
from starlette.responses import JSONResponse

from app.config import settings
from app.db.base import Base
from app.core.upload_limits import UploadRequestSizeLimitMiddleware
from app.db.session import get_db
from app.main import app
from app.security import file_scan
from app.security.auth import get_current_user
from app.security import file_scan_limits
from app.models.user import User


@pytest.fixture
def client(monkeypatch):
    previous_overrides = app.dependency_overrides.copy()
    app.dependency_overrides[get_current_user] = lambda: SimpleNamespace(id=1)
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    testing_session = sessionmaker(bind=engine, expire_on_commit=False)
    with testing_session() as db:
        db.add(
            User(
                id=1,
                username="file-scan-test",
                email="file-scan-test@example.test",
                password_hash="test-hash",
                role="user",
            )
        )
        db.commit()

    def override_get_db():
        db = testing_session()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db
    monkeypatch.setattr(settings, "max_file_upload_bytes", 10 * 1024 * 1024)
    monkeypatch.setattr(settings, "clamav_executable_path", None)
    monkeypatch.setattr(settings, "clamav_database_path", None)
    with TestClient(app, raise_server_exceptions=False) as test_client:
        yield test_client
    app.dependency_overrides.clear()
    app.dependency_overrides.update(previous_overrides)
    Base.metadata.drop_all(engine)
    engine.dispose()


def configure_clamav(monkeypatch, tmp_path):
    executable = tmp_path / "ClamAV Install" / "clamscan.exe"
    executable.parent.mkdir()
    executable.write_bytes(b"mock executable")
    database = tmp_path / "ClamAV Database"
    database.mkdir()
    monkeypatch.setattr(settings, "clamav_executable_path", str(executable))
    monkeypatch.setattr(settings, "clamav_database_path", str(database))
    return executable, database


def upload(client, filename="notes.txt", content=b"hello CyberShield", mime="text/plain"):
    return client.post(
        "/api/v1/scans/file",
        files={"file": (filename, content, mime)},
    )


def test_valid_upload_returns_real_metadata_sha256_and_unknown_without_engine(client):
    content = b"hello CyberShield"

    response = upload(client, content=content)

    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "completed"
    assert body["result"]["status"] == "UNKNOWN"
    assert body["result"]["risk_score"] == 0
    assert body["result"]["file"]["size_bytes"] == len(content)
    assert body["result"]["file"]["detected_mime_type"] == "text/plain"
    assert body["result"]["sha256"] == hashlib.sha256(content).hexdigest()
    assert body["result"]["malware_scan"]["status"] == "not_configured"
    assert "UNKNOWN" in body["result"]["summary"]


def test_empty_file_is_rejected(client):
    response = upload(client, content=b"")

    assert response.status_code == 400
    assert "Empty files" in response.json()["error"]


def test_oversized_file_is_rejected_by_configured_file_limit(client, monkeypatch):
    monkeypatch.setattr(settings, "max_file_upload_bytes", 8)

    response = upload(client, content=b"ninebytes")

    assert response.status_code == 413
    assert "configured" in response.json()["error"]


def test_unsupported_content_is_rejected(client):
    response = upload(client, content=b"\x00\xff\x00\xff")

    assert response.status_code == 415
    assert "Unsupported file content" in response.json()["error"]


def test_malformed_supported_signature_is_rejected(client):
    response = upload(
        client,
        filename="broken.pdf",
        content=b"%PDF-1.7\nmissing eof",
        mime="application/pdf",
    )

    assert response.status_code == 422
    assert "Malformed PDF" in response.json()["error"]


def test_valid_png_signature_and_chunk_framing_are_detected(client):
    def chunk(chunk_type, data):
        checksum = zlib.crc32(chunk_type + data)
        return (
            len(data).to_bytes(4, "big")
            + chunk_type
            + data
            + checksum.to_bytes(4, "big")
        )

    png = (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0))
        + chunk(b"IDAT", zlib.compress(b"\x00\x00\x00\x00"))
        + chunk(b"IEND", b"")
    )

    response = upload(client, "pixel.png", png, "image/png")

    assert response.status_code == 200
    assert response.json()["result"]["file"]["detected_mime_type"] == "image/png"
    assert response.json()["result"]["validation"]["valid"] is True


def test_mime_and_extension_mismatches_are_reported(client):
    response = upload(
        client,
        filename="invoice.pdf",
        content=b"plain text content",
        mime="application/pdf",
    )

    assert response.status_code == 200
    result = response.json()["result"]
    codes = {finding["code"] for finding in result["validation"]["findings"]}
    assert codes == {"extension_mismatch", "mime_mismatch"}
    assert result["status"] == "UNKNOWN"
    assert result["risk_score"] == 70


def test_authentication_is_required_for_file_upload(client):
    previous_user_override = app.dependency_overrides.pop(get_current_user)
    previous_db_override = app.dependency_overrides[get_db]

    def empty_db_dependency():
        yield None

    app.dependency_overrides[get_db] = empty_db_dependency
    try:
        response = client.post(
            "/api/v1/scans/file",
            files={"file": ("notes.txt", b"text", "text/plain")},
        )
    finally:
        app.dependency_overrides[get_current_user] = previous_user_override
        app.dependency_overrides[get_db] = previous_db_override

    assert response.status_code == 401


def test_temporary_upload_directory_is_cleaned_after_scan(client, monkeypatch, tmp_path):
    temp_root = tmp_path / "private-upload-temp"
    temp_root.mkdir()
    monkeypatch.setattr(file_scan.tempfile, "tempdir", str(temp_root))

    response = upload(client)

    assert response.status_code == 200
    assert list(temp_root.iterdir()) == []


def test_file_scan_returns_busy_when_concurrency_cap_is_reached(client, monkeypatch):
    monkeypatch.setattr(file_scan_limits, "_file_scan_semaphore", asyncio.Semaphore(0))

    response = upload(client)

    assert response.status_code == 503
    assert response.json()["error"] == "scanner_busy"


def test_upload_rejected_when_system_temp_directory_is_inside_frontend(
    client, monkeypatch
):
    frontend_temp = Path(__file__).resolve().parents[2] / "frontend" / "public"
    monkeypatch.setattr(file_scan.tempfile, "tempdir", str(frontend_temp))

    response = client.post(
        "/api/v1/scans/file",
        files={"file": ("notes.txt", b"hello CyberShield", "text/plain")},
        headers={"Origin": "http://localhost:5173"},
    )

    assert response.status_code == 503
    assert "outside the frontend tree" in response.json()["error"]
    assert response.headers["access-control-allow-origin"] == "http://localhost:5173"


def test_clamav_scan_error_leaves_result_unknown(client, monkeypatch, tmp_path):
    configure_clamav(monkeypatch, tmp_path)

    def run_process(args, **kwargs):
        return subprocess.CompletedProcess(args, 2, stdout="", stderr="scanner failure")

    monkeypatch.setattr(file_scan.subprocess, "run", run_process)

    response = upload(client)

    assert response.status_code == 200
    result = response.json()["result"]
    assert result["malware_scan"]["status"] == "error"
    assert result["status"] == "UNKNOWN"


def test_clamav_timeout_leaves_result_unknown_and_cleans_temp_files(
    client, monkeypatch, tmp_path
):
    configure_clamav(monkeypatch, tmp_path)
    temp_root = tmp_path / "private-upload-temp"
    temp_root.mkdir()
    monkeypatch.setattr(file_scan.tempfile, "tempdir", str(temp_root))
    monkeypatch.setattr(file_scan, "CLAMAV_TIMEOUT_SECONDS", 0.01)

    def timeout_process(args, **kwargs):
        raise subprocess.TimeoutExpired(args, kwargs["timeout"])

    monkeypatch.setattr(file_scan.subprocess, "run", timeout_process)

    response = upload(client)

    assert response.status_code == 200
    result = response.json()["result"]
    assert result["malware_scan"]["status"] == "timeout"
    assert "0.01-second time limit" in result["malware_scan"]["message"]
    assert result["status"] == "UNKNOWN"
    assert list(temp_root.iterdir()) == []


def test_clean_clamav_result_does_not_claim_guaranteed_safety(
    client, monkeypatch, tmp_path
):
    executable, database = configure_clamav(monkeypatch, tmp_path)
    captured = {}
    loop_thread = {}

    def run_process(args, **kwargs):
        captured["args"] = args
        captured["kwargs"] = kwargs
        captured["worker_thread"] = threading.get_ident()
        return subprocess.CompletedProcess(args, 0, stdout="uploaded-content: OK\n", stderr="")

    original_to_thread = asyncio.to_thread

    async def tracked_to_thread(function, *args, **kwargs):
        loop_thread["id"] = threading.get_ident()
        return await original_to_thread(function, *args, **kwargs)

    def unsupported_async_subprocess(*args, **kwargs):
        raise AssertionError("Windows asyncio subprocess must not be used.")

    monkeypatch.setattr(file_scan.subprocess, "run", run_process)
    monkeypatch.setattr(file_scan.asyncio, "to_thread", tracked_to_thread)
    monkeypatch.setattr(
        file_scan.asyncio,
        "create_subprocess_exec",
        unsupported_async_subprocess,
    )

    response = upload(client)

    assert response.status_code == 200
    result = response.json()["result"]
    assert result["status"] == "CLEAN"
    assert "not a guarantee" in result["summary"]
    assert captured["args"][0] == str(executable)
    assert captured["args"][1:3] == ["--no-summary", "--stdout"]
    assert captured["args"][3] == f"--database={database}"
    assert Path(captured["args"][4]).name == "uploaded-content"
    assert captured["kwargs"]["shell"] is False
    assert captured["kwargs"]["timeout"] == 30
    assert captured["worker_thread"] != loop_thread["id"]


def test_infected_clamav_result_is_malicious(client, monkeypatch, tmp_path):
    configure_clamav(monkeypatch, tmp_path)

    def run_process(args, **kwargs):
        return subprocess.CompletedProcess(
            args,
            1,
            stdout="uploaded-content: Test-Signature FOUND\n",
            stderr="",
        )

    monkeypatch.setattr(file_scan.subprocess, "run", run_process)

    response = upload(client)

    assert response.status_code == 200
    result = response.json()["result"]
    assert result["malware_scan"]["status"] == "malicious"
    assert result["status"] == "MALICIOUS"
    assert result["risk_score"] == 100


def test_missing_clamav_executable_never_returns_clean(client, monkeypatch, tmp_path):
    database = tmp_path / "ClamAV Database"
    database.mkdir()
    monkeypatch.setattr(
        settings,
        "clamav_executable_path",
        str(tmp_path / "missing-clamscan.exe"),
    )
    monkeypatch.setattr(settings, "clamav_database_path", str(database))

    response = upload(client)

    assert response.status_code == 200
    result = response.json()["result"]
    assert result["malware_scan"]["status"] == "not_configured"
    assert result["status"] == "UNKNOWN"


def test_missing_clamav_database_is_a_scanner_error(client, monkeypatch, tmp_path):
    executable, _database = configure_clamav(monkeypatch, tmp_path)
    monkeypatch.setattr(
        settings,
        "clamav_database_path",
        str(tmp_path / "missing-database"),
    )

    response = upload(client)

    assert executable.is_file()
    assert response.status_code == 200
    result = response.json()["result"]
    assert result["malware_scan"]["status"] == "error"
    assert result["status"] == "UNKNOWN"


def test_streamed_request_body_limit_rejects_overflow_without_content_length():
    inner_app = FastAPI()

    @inner_app.post("/upload")
    async def read_body(request: Request):
        return {"size": len(await request.body())}

    limited_app = UploadRequestSizeLimitMiddleware(
        inner_app,
        path="/upload",
        max_request_bytes=8,
    )
    messages = iter(
        [
            {"type": "http.request", "body": b"12345", "more_body": True},
            {"type": "http.request", "body": b"67890", "more_body": False},
        ]
    )
    sent = []

    async def receive():
        return next(messages)

    async def send(message):
        sent.append(message)

    async def run_request():
        try:
            await limited_app(
                {
                    "type": "http",
                    "asgi": {"version": "3.0"},
                    "http_version": "1.1",
                    "method": "POST",
                    "scheme": "http",
                    "path": "/upload",
                    "raw_path": b"/upload",
                    "query_string": b"",
                    "headers": [],
                    "client": ("testclient", 50000),
                    "server": ("testserver", 80),
                },
                receive,
                send,
            )
        except HTTPException as exc:
            await JSONResponse(
                status_code=exc.status_code,
                content={"detail": exc.detail},
            )(
                {
                    "type": "http",
                    "asgi": {"version": "3.0"},
                    "http_version": "1.1",
                    "method": "POST",
                    "scheme": "http",
                    "path": "/upload",
                    "raw_path": b"/upload",
                    "query_string": b"",
                    "headers": [],
                    "client": ("testclient", 50000),
                    "server": ("testserver", 80),
                },
                receive,
                send,
            )

    asyncio.run(run_request())

    assert sent[0]["status"] == 413
