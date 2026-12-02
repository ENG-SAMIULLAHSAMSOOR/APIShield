from dataclasses import dataclass, field, fields
from typing import Union


@dataclass
class ScanConfig:
    base_url: str
    username: str = None
    password: str = None
    username2: str = None
    password2: str = None

    login_path: str = "/api/login"
    root_path: str = "/"

    protected_paths: list = field(
        default_factory=lambda: ["/api/users/me"]
    )

    resource_template: str = "/api/orders/{id}"

    # Support numeric IDs and UUID strings
    user1_resource_id: Union[int, str] = 1
    user2_resource_id: Union[int, str] = 2

    user_path_template: str = "/api/users/{id}"
    user1_id: Union[int, str] = 1

    identity_path: str = "/api/users/me"

    verify_ownership: bool = False

    forbidden_properties: list = field(default_factory=list)

    admin_username: str = None
    admin_password: str = None
    admin_path: str = "/api/admin/users"
    error_probe_path: str = "/api/orders/abc"

    rate_limit_probe: int = 25
    enable_rate_limit_testing: bool = True
    max_requests: int = 150
    timeout: float = 5.0
    use_zap: bool = False

    # Configurable authentication fields
    login_identifier_field: str = "username"
    login_token_field: str = "token"

    @classmethod
    def from_dict(cls, d: dict):
        names = {f.name for f in fields(cls)}
        return cls(**{
            k: v for k, v in d.items()
            if k in names and v is not None
        })