import argparse
import re
import sqlite3
import sys
from contextlib import closing
from dataclasses import dataclass
from datetime import datetime
from hashlib import sha256
from pathlib import Path

from site_status import SiteResult, SiteSnapshot, format_duration, parse_site_snapshot


INCIDENT_DB = "incidents.sqlite3"
ALERT_COOLDOWN = 1800
TOR_FAILURE_LIMIT = 3
HISTORY_SECONDS = 90 * 86400
MAX_NOTIFICATIONS_PER_CHECK = 20
SCHEMA = """
    CREATE TABLE IF NOT EXISTS incidents (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        url TEXT NOT NULL,
        started_at INTEGER NOT NULL,
        ended_at INTEGER CHECK (ended_at >= started_at),
        end_reason TEXT CHECK (end_reason IN ('recovered', 'removed')),
        failed_code TEXT NOT NULL,
        recovery_code TEXT,
        last_alert_at INTEGER,
        recovery_sent INTEGER NOT NULL DEFAULT 0
    );
    CREATE UNIQUE INDEX IF NOT EXISTS one_active_incident
        ON incidents (url) WHERE ended_at IS NULL;
    CREATE INDEX IF NOT EXISTS incident_end_date ON incidents (ended_at);
    CREATE TABLE IF NOT EXISTS tor_streaks (
        url TEXT PRIMARY KEY,
        started_at INTEGER NOT NULL,
        failures INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS monitor_state (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        checked_at INTEGER NOT NULL
    );
"""


@dataclass(frozen=True)
class Notification:
    id: int
    kind: str
    timestamp: int
    message: str


def legacy_number(path: Path) -> int:
    try:
        with path.open(encoding="ascii") as stream:
            value = stream.read(20).strip()
    except (OSError, UnicodeError):
        return 0
    return int(value) if re.fullmatch(r"[1-9][0-9]{0,11}", value) else 0


def legacy_markers(directory: Path, url: str, now: int) -> tuple[int, int]:
    hashed = sha256(url.encode()).hexdigest()
    slug = url.split("://", 1)[1].replace("/", "_").replace(":", "_")
    alerts = (
        legacy_number(directory / f"{hashed}.alert"),
        legacy_number(directory / slug),
    )
    last_alert = max((value for value in alerts if value <= now), default=0)
    tor_streak = legacy_number(directory / f"{hashed}.tor")
    if not 1 <= tor_streak <= TOR_FAILURE_LIMIT:
        tor_streak = legacy_number(directory / f".tor-failures-{slug}")
    return last_alert, tor_streak if 1 <= tor_streak <= TOR_FAILURE_LIMIT else 0


def update_incidents(
    db: sqlite3.Connection, snapshot: SiteSnapshot, *, legacy_dir: Path | None,
) -> set[int]:
    now = snapshot.checked_at
    monitored = {result.url for result in snapshot.results}
    active = {row["url"]: row for row in db.execute("SELECT id, url FROM incidents WHERE ended_at IS NULL")}
    streaks = {row["url"]: row for row in db.execute("SELECT * FROM tor_streaks")}
    for url in active.keys() - monitored:
        db.execute(
            "UPDATE incidents SET ended_at = max(started_at, ?), end_reason = 'removed' WHERE id = ?",
            (now, active[url]["id"]),
        )
    for url in streaks.keys() - monitored:
        db.execute("DELETE FROM tor_streaks WHERE url = ?", (url,))

    confirmed = set()
    for result in snapshot.results:
        url, code = result.url, result.code
        incident = active.get(url)
        streak = streaks.get(url)
        last_alert, legacy_streak = 0, 0
        if legacy_dir is not None and not result.healthy:
            last_alert, legacy_streak = legacy_markers(legacy_dir, url, now)

        started_at = now
        if result.via_tor and code == "000":
            failures = min(TOR_FAILURE_LIMIT, legacy_streak + 1)
            if streak is not None:
                started_at = min(now, streak["started_at"])
                failures = min(TOR_FAILURE_LIMIT, streak["failures"] + 1)
            db.execute(
                "INSERT OR REPLACE INTO tor_streaks (url, started_at, failures) VALUES (?, ?, ?)",
                (url, started_at, failures),
            )
            if failures < TOR_FAILURE_LIMIT:
                continue
        elif streak is not None:
            db.execute("DELETE FROM tor_streaks WHERE url = ?", (url,))

        if result.healthy:
            if incident is not None:
                db.execute(
                    """UPDATE incidents SET ended_at = max(started_at, ?),
                       end_reason = 'recovered', recovery_code = ? WHERE id = ?""",
                    (now, code, incident["id"]),
                )
            continue

        if incident is not None:
            db.execute("UPDATE incidents SET failed_code = ? WHERE id = ?", (code, incident["id"]))
            confirmed.add(incident["id"])
            continue

        if last_alert:
            started_at = min(started_at, last_alert)
        cursor = db.execute(
            "INSERT INTO incidents (url, started_at, failed_code, last_alert_at) VALUES (?, ?, ?, ?)",
            (url, started_at, code, last_alert or None),
        )
        confirmed.add(cursor.lastrowid)

    db.execute("DELETE FROM incidents WHERE ended_at < ?", (now - HISTORY_SECONDS,))
    db.execute("INSERT OR REPLACE INTO monitor_state (id, checked_at) VALUES (1, ?)", (now,))
    return confirmed


def pending_notifications(db: sqlite3.Connection, confirmed: set[int], now: int) -> list[Notification]:
    recoveries = db.execute(
        """SELECT id, url, ended_at, started_at, recovery_code FROM incidents
           WHERE end_reason = 'recovered' AND last_alert_at IS NOT NULL AND recovery_sent = 0
           ORDER BY ended_at, id LIMIT ?""",
        (MAX_NOTIFICATIONS_PER_CHECK,),
    )
    notifications = []
    for row in recoveries:
        elapsed = format_duration(row["ended_at"] - row["started_at"])
        message = f"Site recovered after {elapsed}\n{row['url']}\nHTTP {row['recovery_code']}."
        notifications.append(Notification(row["id"], "recovery", now, message))

    failures = db.execute(
        """SELECT id, url, failed_code FROM incidents WHERE ended_at IS NULL
           AND (last_alert_at IS NULL OR last_alert_at <= ?)
           ORDER BY last_alert_at, started_at, id""",
        (now - ALERT_COOLDOWN,),
    )
    checked_at = datetime.fromtimestamp(now).astimezone().strftime("%Y-%m-%d %H:%M %Z")
    for row in failures:
        if len(notifications) >= MAX_NOTIFICATIONS_PER_CHECK:
            break
        if row["id"] not in confirmed:
            continue
        url, code = row["url"], row["failed_code"]
        if code == "000" and SiteResult(url, code).via_tor:
            message = f"Tor probe failed\n{url}\nNo HTTP response in three consecutive checks. Last attempt at {checked_at}."
        elif code == "000":
            message = f"Site probe failed\n{url}\nNo HTTP response at {checked_at}."
        else:
            message = f"Site probe failed\n{url}\nHTTP {code} at {checked_at}."
        notifications.append(Notification(row["id"], "failure", now, message))
    return notifications


def observe(state_dir: Path, snapshot: SiteSnapshot, mode: int = 0o600) -> list[Notification]:
    database = state_dir / INCIDENT_DB
    with closing(sqlite3.connect(database)) as db:
        database.chmod(mode)
        db.row_factory = sqlite3.Row
        version = db.execute("PRAGMA user_version").fetchone()[0]
        if version not in (0, 1):
            raise ValueError("Unsupported incident database version")
        if version == 0:
            db.executescript(SCHEMA)
        with db:
            db.execute("BEGIN IMMEDIATE")
            confirmed = update_incidents(db, snapshot, legacy_dir=state_dir if version == 0 else None)
            if version == 0:
                db.execute("PRAGMA user_version = 1")
            return pending_notifications(db, confirmed, snapshot.checked_at)


def mark_delivered(state_dir: Path, incident_id: int, kind: str, timestamp: int) -> None:
    database_uri = (state_dir / INCIDENT_DB).resolve().as_uri()
    with closing(sqlite3.connect(f"{database_uri}?mode=rw", uri=True)) as db, db:
        if kind == "recovery":
            db.execute(
                "UPDATE incidents SET recovery_sent = 1 WHERE id = ? AND end_reason = 'recovered'",
                (incident_id,),
            )
        else:
            db.execute(
                "UPDATE incidents SET last_alert_at = ? WHERE id = ? AND ended_at IS NULL",
                (timestamp, incident_id),
            )


def main() -> int:
    parser = argparse.ArgumentParser(description="Record website incidents and alert delivery")
    commands = parser.add_subparsers(dest="command", required=True)
    record = commands.add_parser("observe")
    record.add_argument("state_dir", type=Path)
    record.add_argument("mode", choices=("0600", "0640"))
    delivered = commands.add_parser("delivered")
    delivered.add_argument("state_dir", type=Path)
    delivered.add_argument("id", type=int)
    delivered.add_argument("kind", choices=("failure", "recovery"))
    delivered.add_argument("timestamp", type=int)
    args = parser.parse_args()

    try:
        if args.command == "observe":
            current = parse_site_snapshot(sys.stdin.buffer)
            for notice in observe(args.state_dir, current, int(args.mode, 8)):
                print(notice.id, notice.kind, notice.timestamp, notice.message, sep="\t", end="\0")
        else:
            mark_delivered(args.state_dir, args.id, args.kind, args.timestamp)
    except (OSError, ValueError, sqlite3.Error) as error:
        print(f"Could not update site incidents ({type(error).__name__}).", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
