import importlib
import re

import pytest
from fastapi.testclient import TestClient

import src.app as app_module
import src.config as config_module


def _load_app_with_prefix(monkeypatch: pytest.MonkeyPatch, prefix: str | None):
    if prefix is None:
        monkeypatch.delenv("FACADE_ROUTE_PREFIX", raising=False)
    else:
        monkeypatch.setenv("FACADE_ROUTE_PREFIX", prefix)
    importlib.reload(config_module)
    reloaded = importlib.reload(app_module)
    return reloaded.app


def _extract_static_urls(html: str) -> list[str]:
    return re.findall(r'(?:href|src)="([^"]*static/[^"]*)"', html)


@pytest.fixture
def restore_default_app():
    yield
    importlib.reload(config_module)
    importlib.reload(app_module)


def test_default_ui_serves_resolvable_static_assets(restore_default_app, monkeypatch):
    app = _load_app_with_prefix(monkeypatch, None)
    client = TestClient(app)

    response = client.get("/llmforge", follow_redirects=False)
    assert response.status_code == 200
    assert "./static/" not in response.text

    asset_urls = _extract_static_urls(response.text)
    assert "/llmforge/static/styles.css" in asset_urls
    assert "/llmforge/static/app.js" in asset_urls
    for url in asset_urls:
        assert client.get(url).status_code == 200

    # Negative polarity: static files are not exposed at root when prefixed.
    assert client.get("/static/styles.css").status_code == 404
    assert client.get("/static/app.js").status_code == 404


def test_trailing_slash_redirects_to_ui_with_working_assets(restore_default_app, monkeypatch):
    app = _load_app_with_prefix(monkeypatch, "/llmforge")
    client = TestClient(app)

    response = client.get("/llmforge/", follow_redirects=True)
    assert response.status_code == 200
    assert response.url.path == "/llmforge"

    asset_urls = _extract_static_urls(response.text)
    assert asset_urls
    for url in asset_urls:
        assert client.get(url).status_code == 200


@pytest.mark.parametrize("raw_prefix,expected_path,expected_static", [
    ("/custom", "/custom", "/custom/static"),
    ("custom/", "/custom", "/custom/static"),
    ("", "/", "/static"),
    ("/", "/", "/static"),
])
def test_ui_static_assets_respect_facade_route_prefix(
    restore_default_app, monkeypatch, raw_prefix, expected_path, expected_static
):
    app = _load_app_with_prefix(monkeypatch, raw_prefix)
    client = TestClient(app)

    response = client.get(expected_path, follow_redirects=False)
    assert response.status_code == 200
    assert "./static/" not in response.text

    asset_urls = _extract_static_urls(response.text)
    assert f"{expected_static}/styles.css" in asset_urls
    assert f"{expected_static}/app.js" in asset_urls
    for url in asset_urls:
        assert client.get(url).status_code == 200

    if raw_prefix not in ("", "/"):
        assert client.get("/llmforge/static/styles.css").status_code == 404
