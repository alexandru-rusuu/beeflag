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


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="beeflag", description="SSH + HTTP honeypot")
    parser.add_argument("-v", "--verbose", action="store_true", help="debug logging")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("sensor", help="run the SSH and HTTP honeypots").set_defaults(
        func=cmd_sensor
    )
    return parser


def main(argv: list[str] | None = None) -> None:
    args = build_parser().parse_args(argv)
    _setup_logging(args.verbose)
    args.func(args)


if __name__ == "__main__":
    main(sys.argv[1:])
