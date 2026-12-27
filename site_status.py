import re
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import BinaryIO, Iterable, Mapping


SNAPSHOT_MAX_BYTES = 1024 * 1024
SNAPSHOT_MAX_AGE_SECONDS = 180
REPORT_MAX_UNITS = 3500
HEALTHY_CODES = {"401", "403", "429"}


@dataclass(frozen=True)
class SiteResult:
    url: str
    code: str

    @property
    def healthy(self) -> bool:
        return self.code.startswith(("2", "3")) or self.code in HEALTHY_CODES

    @property
    def authority(self) -> str:
        return re.split(r"[/#?]", self.url.split("://", 1)[1], maxsplit=1)[0]

    @property
    def via_tor(self) -> bool:
        return self.authority.split(":", 1)[0].lower().endswith(".onion")


@dataclass(frozen=True)
class SiteSnapshot:
    checked_at: int
    results: tuple[SiteResult, ...]


def read_site_snapshot(path: Path) -> SiteSnapshot:
    with path.open("rb") as stream:
        return parse_site_snapshot(stream)


def parse_site_snapshot(stream: BinaryIO) -> SiteSnapshot:
    payload = stream.read(SNAPSHOT_MAX_BYTES + 1)
    if len(payload) > SNAPSHOT_MAX_BYTES or not payload.endswith(b"\n"):
        raise ValueError("Invalid site snapshot size or ending")

    header, *rows = payload[:-1].decode("utf-8").split("\n")
    timestamp = re.fullmatch(r"v1\t([1-9][0-9]{0,9})", header)
    if not timestamp or not rows:
        raise ValueError("Invalid site snapshot header")

    results = {}
    for row in rows:
        code, _, url = row.partition("\t")
        if (
            not re.fullmatch(r"[0-9]{3}", code)
            or not re.fullmatch(r"https?://[^\s/@?#]+(?:[/?#][^\s]*)?", url)
            or not url.isprintable()
            or len(url) > 1000
            or url in results
        ):
            raise ValueError("Invalid site snapshot row")
        results[url] = SiteResult(url, code)

    return SiteSnapshot(int(timestamp[1]), tuple(results.values()))


def format_duration(seconds: int) -> str:
    minutes, seconds = divmod(max(0, seconds), 60)
    hours, minutes = divmod(minutes, 60)
    if hours:
        return f"{hours}h {minutes}m"
    if minutes:
        return f"{minutes}m {seconds}s"
    return f"{seconds}s"


def bounded_report(heading: list[str], rows: Iterable[str], *, total: int, remainder: str) -> str:
    lines = [*heading, ""]
    remaining = REPORT_MAX_UNITS - len("\n".join(lines).encode("utf-16-le")) // 2 - 100
    shown = 0
    for row in rows:
        units = len(row.encode("utf-16-le")) // 2 + 1
        if units > remaining:
            break
        lines.append(row)
        remaining -= units
        shown += 1
    if shown < total:
        lines.append(f"… Încă {total - shown} {remainder}.")
    return "\n".join(lines)


def site_status_row(result: SiteResult, checked_at: int, active_since: Mapping[str, int]) -> str:
    if result.code == "000":
        line = f"⚠️ {result.url} — fără răspuns HTTP"
    else:
        icon = "✅" if result.healthy else "❌"
        line = f"{icon} {result.url} — HTTP {result.code}"
    start = active_since.get(result.url)
    if not result.healthy and start is not None and start <= checked_at:
        line += f" · incident de {format_duration(checked_at - start)}"
    return line


def format_site_status(
    snapshot: SiteSnapshot, *, now: float, active_since: Mapping[str, int] | None = None,
    hostname: str = "", problems_only: bool = False,
    max_age_seconds: int = SNAPSHOT_MAX_AGE_SECONDS,
) -> str:
    results = snapshot.results
    heading = "🌐 Site-uri monitorizate"
    empty_message = ""
    if problems_only:
        results = tuple(result for result in results if not result.healthy)
        heading = "⚠️ Verificări cu probleme"
        empty_message = "Nicio problemă la ultima verificare."
    elif hostname:
        term = hostname.casefold()
        results = tuple(result for result in results if term in result.authority.casefold())
        heading = f"🌐 Site-uri care conțin «{hostname}»"
        empty_message = "Niciun site găsit."

    healthy = sum(result.healthy for result in results)
    no_response = sum(result.code == "000" for result in results)
    errors = len(results) - healthy - no_response
    checked_at = datetime.fromtimestamp(snapshot.checked_at).astimezone()
    lines = [
        f"{heading} — {len(results)}",
        f"✅ {healthy} OK · ❌ Erori HTTP {errors} · ⚠️ {no_response} fără răspuns",
        f"Ultima verificare la {checked_at:%d.%m.%Y %H:%M %Z}",
    ]
    if not 0 <= now - snapshot.checked_at <= max_age_seconds:
        lines.append("⚠️ Datele nu sunt recente.")
    if not results and empty_message:
        lines.append(empty_message)
        return "\n".join(lines)
    starts = active_since or {}
    ordered = sorted(results, key=lambda item: item.healthy)
    rows = (site_status_row(result, snapshot.checked_at, starts) for result in ordered)
    return bounded_report(lines, rows, total=len(ordered), remainder="în raportul Heartbeat")
