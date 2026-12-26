"""Helpers shared by the command modules."""
from __future__ import annotations

import argparse
from datetime import datetime
from typing import Optional

from .. import util


def open_case(args):
    """Case with its source opened (``--source`` or the case's most recent one)."""
    from ..engine import Case
    if not args.case:
        raise SystemExit("this command needs --case <directory> (or TDRT_CASE)")
    case = Case(args.case)
    try:
        case.open_source(getattr(args, "source", None))
    except Exception:
        case.close()
        raise
    return case


def need_recordings(case) -> None:
    if not case.db.one("SELECT 1 AS x FROM recordings WHERE source_id=? LIMIT 1", (case.source_id,)):
        raise SystemExit("no recordings in this case yet; run 'tdrt recover' (after 'tdrt inspect' / 'tdrt scan') first")


def parse_when(text: Optional[str], end: bool = False) -> Optional[datetime]:
    """argparse-friendly wrapper around util.parse_when."""
    try:
        return util.parse_when(text, end)
    except ValueError as e:
        raise argparse.ArgumentTypeError(str(e)) from None


def add_source(p: argparse.ArgumentParser) -> None:
    p.add_argument("--source", help="image or device (default: the case's most recent source)")


def add_window(p: argparse.ArgumentParser) -> None:
    p.add_argument("--from", dest="start", type=parse_when, metavar="WHEN",
                   help="start of the period of interest, vehicle local time (e.g. '2026-11-03 10:00')")
    p.add_argument("--to", dest="end", type=lambda s: parse_when(s, end=True), metavar="WHEN",
                   help="end of the period of interest, vehicle local time")
