import importlib.util
from pathlib import Path

from fastapi.testclient import TestClient


def load_legacy_app():
    project_root = Path(__file__).resolve().parents[2]
    legacy_path = (
        project_root
        / "frontend"
        / "Website-Checker-main"
        / "Website-Checker-Github"
        / "main.py"
    )
    spec = importlib.util.spec_from_file_location("legacy_website_checker", legacy_path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_legacy_website_endpoint_is_retired_without_fetching_targets(monkeypatch):
    module = load_legacy_app()
    monkeypatch.setattr(
        module.requests,
        "get",
        lambda *args, **kwargs: (_ for _ in ()).throw(
            AssertionError("retired endpoint must not make outbound requests")
        ),
    )

    with TestClient(module.app) as client:
        response = client.post(
            "/check-website",
            json={"url": "http://127.0.0.1:8000/private"},
        )

    assert response.status_code == 410
    assert "retired" in response.json()["detail"].lower()
