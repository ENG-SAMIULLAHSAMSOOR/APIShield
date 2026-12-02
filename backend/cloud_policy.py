from dataclasses import dataclass


@dataclass(frozen=True)
class CloudScanPolicy:
    max_requests: int = 60
    request_timeout: float = 3.0
    max_response_bytes: int = 262144
    max_scan_seconds: int = 90
    max_concurrent_scans: int = 1
    max_daily_scans_per_user: int = 5
    allow_zap: bool = False
    allow_rate_limit_testing: bool = False
    allow_external_targets: bool = False


CLOUD_POLICY = CloudScanPolicy()
