"""Build a DEMO evidence locker with N days of daily runs against the fictional systems.

For testing and screenshots only: every run is labelled "DEMO DATA (fictional systems)".
    python tests/build_demo_history.py /tmp/demo-locker 45
Days 1..N/2 use the "broken" scenario, the rest "fixed", so drift and coverage have something to show.
"""
from __future__ import annotations

import argparse
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from auditlens.collect import __main__ as cli  # noqa: E402


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("locker")
    ap.add_argument("days", type=int, nargs="?", default=30)
    a = ap.parse_args()
    real = datetime.now(timezone.utc).replace(hour=11, minute=17, second=0, microsecond=0)
    for i in range(a.days, 0, -1):
        day = real - timedelta(days=i - 1)

        class Fixed(datetime):
            @classmethod
            def now(cls, tz=None):
                return day

        cli.datetime = Fixed
        scenario = "broken" if i > a.days // 2 else "fixed"
        cli.main(["run", "--demo", scenario, "--locker", a.locker])
    cli.datetime = datetime


if __name__ == "__main__":
    main()
