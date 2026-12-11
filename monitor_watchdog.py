import json
import os
import tempfile
from dataclasses import dataclass
from pathlib import Path

from site_status import format_duration, read_site_snapshot


@dataclass(frozen=True)
class WatchdogState:
    unavailable_since: int | None = None
    notified: bool = False


def read_watchdog_state(path: Path, source: Path) -> WatchdogState:
    try:
        with path.open(encoding="utf-8") as stream:
            data = json.loads(stream.read(16 * 1024))
    except FileNotFoundError:
        return WatchdogState()
    if not isinstance(data, dict):
        raise ValueError("Invalid monitor watchdog state")
    if data.get("source") != str(source):
        return WatchdogState()
    since = data.get("unavailable_since")
    notified = data.get("notified")
    valid_since = type(since) is int and since > 0
    if type(notified) is not bool or (not valid_since and (since is not None or notified)):
        raise ValueError("Invalid monitor watchdog state")
    return WatchdogState(since, notified)


def save_watchdog_state(path: Path, source: Path, state: WatchdogState) -> None:
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent, delete=False) as stream:
        temporary = Path(stream.name)
        try:
            json.dump(
                {"source": str(source), "unavailable_since": state.unavailable_since, "notified": state.notified},
                stream,
            )
            stream.flush()
            os.fsync(stream.fileno())
            os.replace(temporary, path)
        finally:
            temporary.unlink(missing_ok=True)


def snapshot_problem(path: Path, *, now: int, threshold: int) -> tuple[str | None, int]:
    try:
        checked_at = read_site_snapshot(path).checked_at
    except FileNotFoundError:
        return "Fișierul cu rezultatele verificărilor lipsește.", now
    except ValueError:
        return "Fișierul cu rezultatele verificărilor este invalid.", now
    except OSError:
        return "Fișierul cu rezultatele verificărilor nu poate fi citit.", now

    age = now - checked_at
    if age < 0:
        return "Ora ultimei verificări este în viitor.", now
    if age >= threshold:
        return f"Ultima verificare înregistrată a fost acum {format_duration(age)}.", checked_at
    return None, now
