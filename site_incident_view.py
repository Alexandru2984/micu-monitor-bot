import sqlite3
from contextlib import closing
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from site_status import SNAPSHOT_MAX_AGE_SECONDS, bounded_report, format_duration


INCIDENT_WINDOWS = {"24h": 86400, "7d": 7 * 86400, "30d": 30 * 86400}
PREVIEW_LIMIT = 12


@dataclass(frozen=True)
class IncidentRecord:
    url: str
    started_at: int
    ended_at: int | None
    end_reason: str | None
    failed_code: str
    recovery_code: str | None


@dataclass(frozen=True)
class IncidentOverview:
    checked_at: int
    active_count: int
    recovered_count: int
    removed_count: int
    entries: tuple[IncidentRecord, ...]


def open_incidents(path: Path) -> sqlite3.Connection:
    path.stat()
    return sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True, timeout=2)


def read_active_incidents(path: Path) -> dict[str, int]:
    with closing(open_incidents(path)) as db:
        return dict(db.execute("SELECT url, started_at FROM incidents WHERE ended_at IS NULL"))


def read_incident_overview(path: Path, *, now: int, window: str) -> IncidentOverview:
    since = now - INCIDENT_WINDOWS[window]
    with closing(open_incidents(path)) as db, db:
        db.execute("BEGIN")
        checkpoint = db.execute("SELECT checked_at FROM monitor_state WHERE id = 1").fetchone()
        if checkpoint is None:
            raise FileNotFoundError("No incident observations")
        counts = dict(db.execute(
            """SELECT end_reason, count(*) FROM incidents
               WHERE ended_at IS NULL OR ended_at BETWEEN ? AND ? GROUP BY end_reason""",
            (since, now),
        ))
        active = db.execute(
            """SELECT url, started_at, ended_at, end_reason, failed_code, recovery_code FROM incidents
               WHERE ended_at IS NULL ORDER BY started_at, id LIMIT ?""",
            (PREVIEW_LIMIT,),
        ).fetchall()
        recent = db.execute(
            """SELECT url, started_at, ended_at, end_reason, failed_code, recovery_code FROM incidents
               WHERE ended_at BETWEEN ? AND ? ORDER BY ended_at DESC, id DESC LIMIT ?""",
            (since, now, PREVIEW_LIMIT),
        ).fetchall()
        return IncidentOverview(
            checkpoint[0], counts.get(None, 0), counts.get("recovered", 0), counts.get("removed", 0),
            tuple(IncidentRecord(*row) for row in (*active, *recent)),
        )


def incident_row(record: IncidentRecord, checked_at: int) -> str:
    if record.ended_at is None:
        elapsed = format_duration(checked_at - record.started_at)
        status = "fără răspuns HTTP" if record.failed_code == "000" else f"HTTP {record.failed_code}"
        return f"🟠 {record.url} — {status} · incident de {elapsed}"

    closed_at = datetime.fromtimestamp(record.ended_at).astimezone()
    elapsed = format_duration(record.ended_at - record.started_at)
    if record.end_reason == "recovered":
        return f"✅ {record.url} — revenit la {closed_at:%d.%m %H:%M} după {elapsed} (HTTP {record.recovery_code})"
    return f"⏹ {record.url} — scos din monitorizare la {closed_at:%d.%m %H:%M}"


def format_incident_overview(overview: IncidentOverview, *, now: int, window: str) -> str:
    checked_at = datetime.fromtimestamp(overview.checked_at).astimezone()
    heading = [
        f"🕓 Incidente · istoric {window}",
        f"🟠 Active {overview.active_count} · ✅ Reveniri {overview.recovered_count} · ⏹ Eliminate {overview.removed_count}",
        f"Ultima verificare la {checked_at:%d.%m.%Y %H:%M %Z}",
    ]
    if not 0 <= now - overview.checked_at <= SNAPSHOT_MAX_AGE_SECONDS:
        heading.append("⚠️ Datele nu sunt recente.")
    if not overview.entries:
        heading.append("Niciun incident în intervalul selectat.")
        return "\n".join(heading)

    rows = (incident_row(record, overview.checked_at) for record in overview.entries)
    total = overview.active_count + overview.recovered_count + overview.removed_count
    return bounded_report(heading, rows, total=total, remainder="incidente în interval")
