from datetime import datetime
from typing import List, Optional
from pydantic import BaseModel, ConfigDict, Field


class ScanCreate(BaseModel):
    base_url: str = Field(min_length=8, max_length=2048, examples=["http://127.0.0.1:8001"])
    name: Optional[str] = Field(default=None, max_length=120)
    username: Optional[str] = Field(default=None, max_length=100)
    password: Optional[str] = Field(default=None, max_length=200)
    username2: Optional[str] = Field(default=None, max_length=100)
    password2: Optional[str] = Field(default=None, max_length=200)
    use_zap: bool = False
    options: dict = Field(default_factory=dict, description="Optional ScanConfig overrides (paths, ids)")
    authorized: bool = Field(description="Operator confirms they are authorized to test this target")


class FindingOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    check_id: str
    title: str
    owasp_id: Optional[str]
    owasp_name: Optional[str]
    severity: str
    confidence: str
    cvss_vector: Optional[str]
    cvss_score: Optional[float]
    endpoint: str
    method: str
    description: str
    evidence: str
    remediation: str


class ScanSummary(BaseModel):
    id: int
    name: str
    target_url: str
    status: str
    created_at: datetime
    started_at: Optional[datetime]
    finished_at: Optional[datetime]
    requests_made: int
    error: Optional[str]
    counts: dict
    risk_level: str
    risk_score: Optional[int]
    assessment_health: dict = Field(default_factory=dict)


class ScanDetail(ScanSummary):
    assessment_records: List[dict] = Field(default_factory=list)
    log: str
    findings: List[FindingOut]
