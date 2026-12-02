from backend.deployment import DeploymentMode, deployment_mode
from backend.cloud_policy import CLOUD_POLICY


def validate_cloud_configuration():
    mode = deployment_mode()

    if mode != DeploymentMode.INTERACTIVE:
        return

    if CLOUD_POLICY.allow_external_targets:
        raise RuntimeError("External target scanning is not enabled safely")

    if CLOUD_POLICY.allow_zap:
        raise RuntimeError("ZAP is disabled in interactive cloud mode")

    if CLOUD_POLICY.allow_rate_limit_testing:
        raise RuntimeError("Rate-limit testing is disabled in cloud mode")

    if CLOUD_POLICY.max_concurrent_scans != 1:
        raise RuntimeError("Invalid cloud concurrency configuration")


def require_isolated_scanner():
    if deployment_mode() == DeploymentMode.INTERACTIVE:
        raise RuntimeError(
            "Interactive scanner transport has not been configured"
        )
