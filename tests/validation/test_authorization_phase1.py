import pytest
from unittest.mock import Mock

from backend.scanner.auth_checks import login
from backend.scanner.config import ScanConfig
from backend.scanner.outcomes import negative_verified


@pytest.mark.parametrize(
    "payload, expected",
    [
        ({"token": "valid-test-token"}, "valid-test-token"),
        ({"token": None}, None),
        ({"token": 123}, None),
        ({"token": ""}, None),
        ({"token": "   "}, None),
        ({"token": "invalid token"}, None),
        ({"token": []}, None),
        ({"token": {}}, None),
        ({}, None),
        ([], None),
    ],
)
def test_login_token_validation(payload, expected):
    client = Mock()
    response = Mock()
    response.status_code = 200
    response.json.return_value = payload
    client.request.return_value = response

    cfg = ScanConfig(
        base_url="http://127.0.0.1:8001"
    )

    result = login(
        client,
        cfg,
        "synthetic-user",
        "synthetic-password"
    )

    assert result == expected
    assert client.session.cookies.clear.call_count == 2


def test_login_failed_response():
    client = Mock()
    client.request.return_value = None

    cfg = ScanConfig(
        base_url="http://127.0.0.1:8001"
    )

    assert login(client, cfg, "test", "test") is None
    assert client.session.cookies.clear.call_count == 2


def test_login_invalid_json():
    client = Mock()
    response = Mock()
    response.status_code = 200
    response.json.side_effect = ValueError()
    client.request.return_value = response

    cfg = ScanConfig(
        base_url="http://127.0.0.1:8001"
    )

    assert login(client, cfg, "test", "test") is None
    assert client.session.cookies.clear.call_count == 2


def make_records(valid=True):
    return [
        {
            "outcome": "RESPONSE",
            "status_code": code,
            "json_valid": valid,
            "json_structure_valid": valid,
            "json_nonempty": valid,
        }
        for code in [200, 200, 403, 404]
    ]


def test_bola_negative_valid_controls():
    cfg = ScanConfig(
        base_url="http://127.0.0.1:8002"
    )

    assert negative_verified(
        "bola", make_records(), cfg
    )


def test_bola_negative_invalid_controls():
    cfg = ScanConfig(
        base_url="http://127.0.0.1:8002"
    )

    assert not negative_verified(
        "bola", make_records(False), cfg
    )


def test_bola_duplicate_resource_ids():
    cfg = ScanConfig(
        base_url="http://127.0.0.1:8002",
        user1_resource_id=1,
        user2_resource_id=1,
    )

    assert not negative_verified(
        "bola", make_records(), cfg
    )



@pytest.mark.parametrize("index", [0, 1])
def test_bola_empty_owner_response(index):
    cfg = ScanConfig(
        base_url="http://127.0.0.1:8002"
    )

    records = make_records()
    records[index]["json_nonempty"] = False

    assert not negative_verified(
        "bola", records, cfg
    )


def test_bola_missing_content_evidence():
    cfg = ScanConfig(
        base_url="http://127.0.0.1:8002"
    )

    records = make_records()
    records[0].pop("json_nonempty")

    assert not negative_verified(
        "bola", records, cfg
    )
