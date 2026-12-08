"""Fake secrets planted where attackers look for real ones.

Put a real *honeytoken* here (for example an AWS key from https://canarytokens.org) and
you get an e-mail when somebody tries to use it, with the IP address they used it from.
That address is often not the scanner's: it shows the infrastructure that actually
exploits stolen keys. Without configured tokens, BeeFlag plants keys that look real but
were never valid anywhere.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass

from .config import Settings

_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"


def _fake(seed: str, length: int, alphabet: str) -> str:
    digest = hashlib.sha256(seed.encode()).digest() * 4
    return "".join(alphabet[b % len(alphabet)] for b in digest[:length])


@dataclass(frozen=True)
class Honeytokens:
    aws_key_id: str
    aws_secret: str
    url: str
    #: True when the values are real canary tokens that alert on use
    armed: bool

    @classmethod
    def from_settings(cls, settings: Settings) -> Honeytokens:
        armed = bool(settings.honeytoken_aws_key_id and settings.honeytoken_aws_secret)
        seed = f"beeflag:{settings.sensor_name}"
        return cls(
            aws_key_id=settings.honeytoken_aws_key_id or "AKIA" + _fake(seed, 16, _ALPHABET),
            aws_secret=settings.honeytoken_aws_secret or _fake(
                seed + ":secret", 40,
                "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"),
            url=settings.honeytoken_url or "https://git.internal-prod.net/web/site.git",
            armed=armed or bool(settings.honeytoken_url),
        )

    def contains(self, text: str) -> bool:
        """Whether ``text`` hands out one of the tokens."""
        return self.aws_key_id in text or (bool(self.url) and self.url in text)

    def env_file(self) -> str:
        return f"""APP_NAME=Laravel
APP_ENV=production
APP_KEY=base64:{_fake(self.aws_key_id, 43, _ALPHABET + "abcdefghijklmnopqrstuvwxyz")}=
APP_DEBUG=false
APP_URL=http://localhost

DB_CONNECTION=mysql
DB_HOST=127.0.0.1
DB_PORT=3306
DB_DATABASE=app_prod
DB_USERNAME=app
DB_PASSWORD=Pr0d-db-2024!

MAIL_MAILER=smtp
MAIL_HOST=smtp.mailgun.org
MAIL_USERNAME=postmaster@mg.example.com
MAIL_PASSWORD=0e3c9f1b2a7d4e5f6a7b8c9d0e1f2a3b

AWS_ACCESS_KEY_ID={self.aws_key_id}
AWS_SECRET_ACCESS_KEY={self.aws_secret}
AWS_DEFAULT_REGION=us-east-1
AWS_BUCKET=prod-backups
"""

    def aws_credentials(self) -> str:
        return (f"[default]\naws_access_key_id = {self.aws_key_id}\n"
                f"aws_secret_access_key = {self.aws_secret}\nregion = us-east-1\n")

    def git_config(self) -> str:
        return f"""[core]
\trepositoryformatversion = 0
\tfilemode = true
\tbare = false
\tlogallrefupdates = true
[remote "origin"]
\turl = {self.url}
\tfetch = +refs/heads/*:refs/remotes/origin/*
[branch "main"]
\tremote = origin
\tmerge = refs/heads/main
"""
