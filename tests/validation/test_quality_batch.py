import json
import pytest
from fastapi import HTTPException
from backend.routes.scans import serialize_assessments, validate_advanced_options
from backend.scanner.outcomes import negative_verified
from backend.scanner.config import ScanConfig

@pytest.mark.parametrize("options", [{"login_path": 3}, {"protected_paths": "bad"}, {"resource_template": "/api/{id.foo}"}, {"user1_id": "../x"}, {"login_token_field": []}])
def test_invalid_options(options):
    with pytest.raises(HTTPException):
        validate_advanced_options(options, "http://127.0.0.1:8001")

def test_empty_exposure():
    cfg = ScanConfig(base_url="http://127.0.0.1:8001")
    record = dict(outcome="RESPONSE", status_code=200, json_structure_valid=True, json_nonempty=False, sensitive_properties_detected=False)
    assert not negative_verified("data-exposure", [record], cfg)
    record["json_nonempty"] = True
    assert negative_verified("data-exposure", [record], cfg)

def test_role_evidence():
    records = [{"check":"bfla", "status":"NOT_DETECTED", "assessment":{"admin_control_status":200,"ordinary_access_status":403,"role_control":"NOT_DETECTED","password":"secret"}}]
    evidence = json.loads(serialize_assessments(records))[0]["assessment"]
    assert evidence == {"admin_control_status":200,"ordinary_access_status":403,"role_control":"NOT_DETECTED"}
