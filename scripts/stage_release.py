#!/usr/bin/env python3
"""Stage both monitor release trees without installing or activating them."""

import argparse
from pathlib import Path
import shutil


ROOT = Path(__file__).resolve().parents[1]
SHELL_FILES = ("check_sites.sh", "heartbeat.sh", "monitor_common.sh")
SCRIPT_MODULES = ("site_incidents.py", "site_status.py")
BOT_FILES = ("requirements.in", "requirements.txt", "credentials.example.json", "sites.example.txt")


def stage_release(destination: Path) -> None:
    destination.mkdir(parents=True, exist_ok=False)
    bot = destination / "bot"
    scripts = destination / "scripts"
    bot.mkdir()
    scripts.mkdir()

    # Every application module belongs in the bot release. The cron scripts
    # run with standard-library Python and need the incident writer and its
    # snapshot parser in their own directory.
    modules = sorted(path.name for path in ROOT.glob("*.py") if not path.name.startswith("test_"))
    for directory, files in (
        (bot, (*SHELL_FILES, *BOT_FILES, *modules)),
        (scripts, (*SHELL_FILES, *SCRIPT_MODULES)),
    ):
        for name in files:
            shutil.copyfile(ROOT / name, directory / name)
            (directory / name).chmod(0o555 if name in SHELL_FILES else 0o444)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("destination", type=Path, help="New directory for bot and scripts release payloads")
    args = parser.parse_args()
    stage_release(args.destination)
