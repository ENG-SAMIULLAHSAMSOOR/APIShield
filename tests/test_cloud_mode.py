import pytest
from fastapi import HTTPException
from backend.routes.scans import create_scan


@pytest.mark.parametrize("mode", ["1", "true", "invalid"])
def test_cloud_mode_blocks_live_scans(monkeypatch, mode):
    monkeypatch.setenv("APISHIELD_CLOUD_MODE", mode)

    with pytest.raises(HTTPException) as exc:
        create_scan(None, None, None, None)

    assert exc.value.status_code == 403


def test_local_mode_preserves_authorization(monkeypatch):
    from types import SimpleNamespace

    monkeypatch.setenv("APISHIELD_CLOUD_MODE", "0")
    body = SimpleNamespace(authorized=False)

    with pytest.raises(HTTPException) as exc:
        create_scan(body, None, None, None)

    assert exc.value.status_code == 422
