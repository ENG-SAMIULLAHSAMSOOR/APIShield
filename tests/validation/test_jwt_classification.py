import pytest

from backend.scanner.jwt_classification import (
    classify_signature_response,
)

PROFILE = {
    "id": 1,
    "name": "Synthetic Test User",
    "environment": "local-testing",
}


@pytest.mark.parametrize("status", [401, 403])
def test_secure_signature(status):
    assert classify_signature_response(
        200, 401, 401, status
    ) == "NOT_DETECTED"


def test_simulated_vulnerability():
    assert classify_signature_response(
        200, 401, 401, 200,
        PROFILE, PROFILE.copy()
    ) == "DETECTED"


@pytest.mark.parametrize("body", [
    None,
    {},
    {"error": "Invalid token"},
    {"id": 2},
    {"status": "success"},
])
def test_false_positive_prevention(body):
    assert classify_signature_response(
        200, 401, 401, 200,
        PROFILE, body
    ) == "INCONCLUSIVE"


def test_empty_response():
    assert classify_signature_response(
        200, 401, 401, 200, {}, {}
    ) == "INCONCLUSIVE"


def test_request_failure():
    assert classify_signature_response(
        200, 401, 401, None
    ) == "ERROR"


def test_invalid_baseline():
    assert classify_signature_response(
        401, 401, 401, 200
    ) == "INCONCLUSIVE"


def test_anonymous_access():
    assert classify_signature_response(
        200, 200, 401, 200
    ) == "INCONCLUSIVE"


def test_malformed_token_accepted():
    assert classify_signature_response(
        200, 401, 200, 200
    ) == "INCONCLUSIVE"


@pytest.mark.parametrize("status", [404, 429, 500, 503])
def test_ambiguous_response(status):
    assert classify_signature_response(
        200, 401, 401, status
    ) == "INCONCLUSIVE"


def test_unrelated_matching_response():
    body = {"status": "success"}

    assert classify_signature_response(
        200, 401, 401, 200, body, body
    ) == "INCONCLUSIVE"
