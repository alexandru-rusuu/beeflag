"""Settings, read from BEEFLAG_* environment variables."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


def _env(name: str, default: str) -> str:
    return os.environ.get(f"BEEFLAG_{name}", default)


@dataclass(frozen=True)
class Settings:
    data_dir: Path
    sensor_name: str
    # SSH sensor
    ssh_host: str
    ssh_port: int
    ssh_version: str
    ssh_hostname: str
    ssh_login_policy: str  # "weak", "all" or "none"
    # HTTP sensor
    http_host: str
    http_port: int
    http_server_header: str

    @property
    def db_path(self) -> Path:
        return self.data_dir / "beeflag.db"

    @property
    def host_key_dir(self) -> Path:
        return self.data_dir / "keys"


def load_settings() -> Settings:
    return Settings(
        data_dir=Path(_env("DATA_DIR", "./data")).resolve(),
        sensor_name=_env("SENSOR_NAME", "beeflag-01"),
        ssh_host=_env("SSH_HOST", "0.0.0.0"),
        ssh_port=int(_env("SSH_PORT", "2222")),
        ssh_version=_env("SSH_VERSION", "OpenSSH_8.9p1 Ubuntu-3ubuntu0.10"),
        ssh_hostname=_env("SSH_HOSTNAME", "srv-prod-01"),
        ssh_login_policy=_env("SSH_LOGIN_POLICY", "weak"),
        http_host=_env("HTTP_HOST", "0.0.0.0"),
        http_port=int(_env("HTTP_PORT", "8080")),
        http_server_header=_env("HTTP_SERVER_HEADER", "Apache/2.4.52 (Ubuntu)"),
    )
