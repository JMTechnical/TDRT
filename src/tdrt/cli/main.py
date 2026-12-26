"""tdrt command-line entry point. Each cmd_* module registers its own sub-commands."""
from __future__ import annotations

import argparse
import importlib
import logging
import os
import sys

from .. import __version__
from ..util import setup_logging

COMMAND_MODULES = ["cmd_acquire", "cmd_analyse", "cmd_process", "cmd_report"]


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="tdrt", description="Tesla Dashcam Recovery Toolkit")
    p.add_argument("--version", action="version", version=f"tdrt {__version__}")
    p.add_argument("--case", default=os.environ.get("TDRT_CASE"),
                   help="case directory (database + recovered artefacts); env TDRT_CASE")
    p.add_argument("-v", "--verbose", action="store_true")
    sub = p.add_subparsers(dest="command", metavar="command")
    for name in COMMAND_MODULES:
        importlib.import_module(f"{__package__}.{name}").register(sub)
    return p


def main(argv=None) -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.command:
        parser.print_help()
        return 2
    logfile = os.path.join(args.case, "logs", "tdrt.log") if args.case else None
    setup_logging(args.verbose, logfile)
    try:
        return int(args.func(args) or 0)
    except KeyboardInterrupt:
        print("interrupted", file=sys.stderr)
        return 130
    except Exception as e:  # top-level boundary: report cleanly, keep the trace in the log
        logging.getLogger("tdrt").debug("command failed", exc_info=True)
        print(f"error: {e}", file=sys.stderr)
        if args.verbose:
            raise
        return 1


if __name__ == "__main__":
    sys.exit(main())
