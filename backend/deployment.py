import os
from enum import Enum


class DeploymentMode(str, Enum):
    LOCAL = "local"
    DEMO = "demo"
    INTERACTIVE = "interactive"


def deployment_mode() -> DeploymentMode:
    cloud = os.getenv("APISHIELD_CLOUD_MODE", "0") != "0"
    value = os.getenv("APISHIELD_DEPLOYMENT_MODE")

    if value is None:
        return DeploymentMode.DEMO if cloud else DeploymentMode.LOCAL

    mode = DeploymentMode(value.strip().lower())

    if cloud and mode == DeploymentMode.LOCAL:
        raise RuntimeError(
            "Local mode is forbidden in cloud deployment"
        )

    if mode == DeploymentMode.INTERACTIVE and not cloud:
        raise RuntimeError(
            "Interactive mode requires cloud protection"
        )

    return mode


def is_interactive() -> bool:
    return deployment_mode() == DeploymentMode.INTERACTIVE


def is_cloud() -> bool:
    return deployment_mode() != DeploymentMode.LOCAL
