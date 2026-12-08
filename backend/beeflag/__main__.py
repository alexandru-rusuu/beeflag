"""Command line entry point: ``python -m beeflag <command>``."""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import logging
import sys

from .config import load_settings


def _setup_logging(verbose: bool) -> None:
    logging.basicConfig(
        level=logging.DEBUG if verbose else logging.INFO,
        format="%(asctime)s %(levelname)-7s %(name)s: %(message)s",
    )
    logging.getLogger("asyncssh").setLevel(logging.WARNING)


def cmd_sensor(args: argparse.Namespace) -> None:
    from .sensors import run_sensors

    with contextlib.suppress(KeyboardInterrupt):
        asyncio.run(run_sensors(load_settings()))


def cmd_api(args: argparse.Namespace) -> None:
    import uvicorn

    from .api import create_app

    settings = load_settings()
    uvicorn.run(create_app(settings), host=settings.api_host, port=settings.api_port,
                log_level="info", proxy_headers=False)


def cmd_simulate(args: argparse.Namespace) -> None:
    from .simulate import Simulator, purge
    from .store import Store

    settings = load_settings()
    store = Store(settings.db_path)
    log = logging.getLogger("beeflag.simulate")
    if args.purge:
        log.info("removed %d simulated events", purge(store))
        return
    simulator = Simulator(store, seed=args.seed, actors=args.actors)
    if args.days > 0:
        visits = simulator.backfill(days=args.days, visits_per_day=args.per_day)
        log.info("wrote %d simulated visits over %s days to %s", visits, args.days,
                 settings.db_path)
    if args.live:
        with contextlib.suppress(KeyboardInterrupt):
            simulator.live()


def cmd_geoip(args: argparse.Namespace) -> None:
    from .geoip import download

    settings = load_settings()
    download(settings.geoip_dir)
    logging.getLogger("beeflag.geoip").info("GeoIP databases saved to %s", settings.geoip_dir)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="beeflag", description="SSH + HTTP honeypot")
    parser.add_argument("-v", "--verbose", action="store_true", help="debug logging")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("sensor", help="run the SSH and HTTP honeypots").set_defaults(
        func=cmd_sensor
    )
    sub.add_parser("api", help="run the API and serve the dashboard").set_defaults(
        func=cmd_api
    )

    sim = sub.add_parser("simulate", help="fill the database with synthetic demo attacks")
    sim.add_argument("--days", type=float, default=14, help="days of history (default 14)")
    sim.add_argument("--per-day", type=int, default=600, help="attacker visits per day")
    sim.add_argument("--actors", type=int, default=600, help="number of fake attackers")
    sim.add_argument("--seed", type=int, default=None, help="random seed")
    sim.add_argument("--live", action="store_true", help="keep generating attacks live")
    sim.add_argument("--purge", action="store_true", help="delete all simulated data")
    sim.set_defaults(func=cmd_simulate)

    sub.add_parser("geoip", help="download the DB-IP Lite GeoIP databases").set_defaults(
        func=cmd_geoip
    )
    return parser


def main(argv: list[str] | None = None) -> None:
    args = build_parser().parse_args(argv)
    _setup_logging(args.verbose)
    args.func(args)


if __name__ == "__main__":
    main(sys.argv[1:])
