"""Settings, read from BEEFLAG_* environment variables."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[2]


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
    # Troll mode: slow fake shell, joke outputs and the MOTD banner below
    troll: bool
    ssh_motd_banner: str  # extra line after the Ubuntu MOTD; empty to hide
    # endlessh-style tarpit for SSH scanners on a separate port; 0 turns it off
    tarpit_host: str
    tarpit_port: int
    # Honeytokens (for example from canarytokens.org) planted in the fake .env,
    # ~/.aws/credentials and .git/config. Empty values fall back to harmless fakes.
    honeytoken_aws_key_id: str
    honeytoken_aws_secret: str
    honeytoken_url: str
    # HTTP sensor
    http_host: str
    http_port: int
    http_server_header: str
    # API and dashboard
    api_host: str
    api_port: int
    dashboard_dir: Path
    dashboard_user: str
    dashboard_password: str | None
    geoip_auto_update: bool

    @property
    def db_path(self) -> Path:
        return self.data_dir / "beeflag.db"

    @property
    def host_key_dir(self) -> Path:
        return self.data_dir / "keys"

    @property
    def geoip_dir(self) -> Path:
        return self.data_dir / "geoip"


def _flag(name: str, default: str) -> bool:
    return _env(name, default).strip().lower() not in {"0", "false", "no", "off", ""}


def load_settings() -> Settings:
    return Settings(
        data_dir=Path(_env("DATA_DIR", "./data")).resolve(),
        sensor_name=_env("SENSOR_NAME", "beeflag-01"),
        ssh_host=_env("SSH_HOST", "0.0.0.0"),
        ssh_port=int(_env("SSH_PORT", "2222")),
        ssh_version=_env("SSH_VERSION", "OpenSSH_8.9p1 Ubuntu-3ubuntu0.10"),
        ssh_hostname=_env("SSH_HOSTNAME", "srv-prod-01"),
        ssh_login_policy=_env("SSH_LOGIN_POLICY", "weak"),
        troll=_flag("TROLL", "0"),
        ssh_motd_banner=_env("SSH_MOTD_BANNER", "Welcome to BeeFlag 🐝, you've been logged."),
        tarpit_host=_env("TARPIT_HOST", "0.0.0.0"),
        tarpit_port=int(_env("TARPIT_PORT", "2223")),
        honeytoken_aws_key_id=_env("HONEYTOKEN_AWS_KEY_ID", ""),
        honeytoken_aws_secret=_env("HONEYTOKEN_AWS_SECRET", ""),
        honeytoken_url=_env("HONEYTOKEN_URL", ""),
        http_host=_env("HTTP_HOST", "0.0.0.0"),
        http_port=int(_env("HTTP_PORT", "8080")),
        http_server_header=_env("HTTP_SERVER_HEADER", "Apache/2.4.52 (Ubuntu)"),
        api_host=_env("API_HOST", "127.0.0.1"),
        api_port=int(_env("API_PORT", "8000")),
        dashboard_dir=Path(_env("DASHBOARD_DIR", str(_REPO_ROOT / "dashboard" / "dist"))),
        dashboard_user=_env("DASHBOARD_USER", "admin"),
        dashboard_password=_env("DASHBOARD_PASSWORD", "") or None,
        geoip_auto_update=_env("GEOIP_AUTO_UPDATE", "1") not in {"0", "false", "no"},
    )
