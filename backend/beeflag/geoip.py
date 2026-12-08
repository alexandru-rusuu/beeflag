"""IP geolocation and ASN lookups with the free DB-IP Lite databases.

DB-IP Lite needs no account. The data is licensed CC BY 4.0, so the dashboard credits
DB-IP in its footer. https://db-ip.com/db/lite.php
"""

from __future__ import annotations

import gzip
import ipaddress
import logging
import shutil
import sqlite3
import time
import urllib.request
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

log = logging.getLogger("beeflag.geoip")

URL = "https://download.db-ip.com/free/dbip-{kind}-lite-{month}.mmdb.gz"
FILES = {"city": "dbip-city-lite.mmdb", "asn": "dbip-asn-lite.mmdb"}
MAX_AGE = 32 * 86400  # DB-IP publishes a new edition every month


def _months() -> list[str]:
    now = datetime.now(UTC)
    previous = (now.replace(day=1).timestamp() - 86400)
    return [now.strftime("%Y-%m"), datetime.fromtimestamp(previous, UTC).strftime("%Y-%m")]


def needs_update(geoip_dir: Path) -> bool:
    for name in FILES.values():
        path = geoip_dir / name
        if not path.exists() or time.time() - path.stat().st_mtime > MAX_AGE:
            return True
    return False


def download(geoip_dir: Path) -> None:
    """Download this month's DB-IP Lite databases (falls back to last month's)."""
    geoip_dir.mkdir(parents=True, exist_ok=True)
    for kind, name in FILES.items():
        for month in _months():
            url = URL.format(kind=kind, month=month)
            tmp = geoip_dir / f"{name}.download"
            try:
                log.info("downloading %s", url)
                request = urllib.request.Request(url, headers={"User-Agent": "beeflag-geoip"})
                with urllib.request.urlopen(request, timeout=120) as response, \
                        gzip.GzipFile(fileobj=response) as gz, tmp.open("wb") as out:
                    shutil.copyfileobj(gz, out)
                tmp.replace(geoip_dir / name)
                break
            except Exception as exc:
                log.warning("could not download %s: %s", url, exc)
                tmp.unlink(missing_ok=True)
        else:
            raise RuntimeError(f"could not download the DB-IP {kind} database")


class GeoIP:
    """Reads the .mmdb files. Missing files simply mean no enrichment yet."""

    def __init__(self, geoip_dir: Path):
        self.geoip_dir = geoip_dir
        self._city = self._asn = None
        self._loaded_at = 0.0
        self.reload()

    @property
    def available(self) -> bool:
        return self._city is not None

    def reload(self) -> None:
        try:
            import maxminddb
        except ImportError:  # the sensor image does not need it
            return
        for attr, name in (("_city", FILES["city"]), ("_asn", FILES["asn"])):
            path = self.geoip_dir / name
            if path.exists() and path.stat().st_mtime > self._loaded_at:
                setattr(self, attr, maxminddb.open_database(str(path)))
        self._loaded_at = time.time()

    def lookup(self, ip: str) -> dict[str, Any]:
        result: dict[str, Any] = {
            "country_code": None, "country": None, "city": None, "lat": None, "lon": None,
            "asn": None, "as_org": None,
        }
        try:
            if not ipaddress.ip_address(ip).is_global:
                result["country"] = "Private network"
                return result
        except ValueError:
            return result
        city = self._city.get(ip) if self._city else None
        if isinstance(city, dict):
            country = city.get("country") or {}
            result["country_code"] = country.get("iso_code")
            result["country"] = (country.get("names") or {}).get("en")
            result["city"] = ((city.get("city") or {}).get("names") or {}).get("en")
            location = city.get("location") or {}
            result["lat"] = location.get("latitude")
            result["lon"] = location.get("longitude")
        asn = self._asn.get(ip) if self._asn else None
        if isinstance(asn, dict):
            result["asn"] = asn.get("autonomous_system_number")
            result["as_org"] = asn.get("autonomous_system_organization")
        return result


def enrich_pending(conn: sqlite3.Connection, geo: GeoIP, limit: int = 1000) -> int:
    """Fill in location and ASN for attacker IPs that have none yet."""
    if not geo.available:
        return 0
    rows = conn.execute(
        "SELECT ip FROM ips WHERE enriched_at IS NULL LIMIT ?", (limit,)
    ).fetchall()
    now = time.time()
    with conn:
        for row in rows:
            info = geo.lookup(row["ip"])
            conn.execute(
                "UPDATE ips SET country_code = ?, country = ?, city = ?, lat = ?, lon = ?,"
                " asn = ?, as_org = ?, enriched_at = ? WHERE ip = ?",
                (info["country_code"], info["country"], info["city"], info["lat"],
                 info["lon"], info["asn"], info["as_org"], now, row["ip"]),
            )
    return len(rows)
