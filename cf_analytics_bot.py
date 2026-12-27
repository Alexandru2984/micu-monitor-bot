import argparse
import asyncio
import datetime
import ipaddress
import json
import logging
import os
import re
import sqlite3
import stat
import tempfile
import time
from dataclasses import dataclass
from functools import wraps
from pathlib import Path
from typing import Any, Callable, Coroutine
from zoneinfo import ZoneInfo

import matplotlib

matplotlib.use("Agg")

import matplotlib.pyplot as plt
import psutil
import requests
from fpdf import FPDF
from matplotlib.dates import DateFormatter
from requests.adapters import HTTPAdapter
from telegram import LinkPreviewOptions, ReplyKeyboardMarkup, Update
from telegram.error import TelegramError
from telegram.ext import (
    Application,
    ApplicationBuilder,
    CommandHandler,
    ContextTypes,
    MessageHandler,
    filters,
)
from urllib3.util.retry import Retry

from monitor_watchdog import WatchdogState, read_watchdog_state, save_watchdog_state, snapshot_problem
from site_incident_view import (
    INCIDENT_WINDOWS,
    format_incident_overview,
    read_active_incidents,
    read_incident_overview,
)
from site_incidents import INCIDENT_DB
from site_status import SNAPSHOT_MAX_AGE_SECONDS, format_site_status, read_site_snapshot


LOGGER = logging.getLogger("cf_bot")
MAX_RESPONSE_BYTES = 2 * 1024 * 1024
MAX_LABEL_CHARACTERS = 80
MAX_LOG_BYTES = 32 * 1024
MAX_LOG_LINES = 10
CF_GRAPHQL_URL = "https://api.cloudflare.com/client/v4/graphql"
IP_LOOKUP_URL = "https://ipwho.is/{ip}"
TELEGRAM_TOKEN_PATTERN = re.compile(r"^[0-9]{8,12}:[A-Za-z0-9_-]{30,}$")
TELEGRAM_TOKEN_IN_TEXT = re.compile(r"[0-9]{8,12}:[A-Za-z0-9_-]{30,}")
BEARER_TOKEN_IN_TEXT = re.compile(r"(?i)(bearer\s+)[A-Za-z0-9._~+/-]{20,}")
ZONE_ID_PATTERN = re.compile(r"^[A-Fa-f0-9]{32}$")
DEFAULT_SITE_STATE_DIR = Path(__file__).resolve().parent / ".runtime" / "site-monitor"
SITE_PROBLEMS_BUTTON = "⚠️ Probleme"

MENU_BUTTONS = [
    ["📊 Trafic", "📡 DNS", "🍕 Status"],
    ["🌍 Țări", "🔗 Pagini", "🏠 Hosts"],
    ["📋 Sumar", "🛡️ Threats", "🖥️ Server"],
    ["🌐 Site-uri", SITE_PROBLEMS_BUTTON, "🕓 Incidente"],
    ["🔍 Nginx Errors", "🕵️ IP Lookup"],
]
MAIN_MARKUP = ReplyKeyboardMarkup(MENU_BUTTONS, resize_keyboard=True)


class ConfigurationError(RuntimeError):
    pass


class UpstreamError(RuntimeError):
    pass


def redact_sensitive(value: str) -> str:
    value = TELEGRAM_TOKEN_IN_TEXT.sub("[REDACTED_TELEGRAM_TOKEN]", value)
    return BEARER_TOKEN_IN_TEXT.sub(r"\1[REDACTED_TOKEN]", value)


class RedactingFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        return redact_sensitive(super().format(record))


def configure_logging() -> None:
    logging.basicConfig(level=os.environ.get("CF_BOT_LOG_LEVEL", "INFO"))
    formatter = RedactingFormatter(
        "%(asctime)s %(levelname)s %(name)s: %(message)s"
    )
    for handler in logging.getLogger().handlers:
        handler.setFormatter(formatter)
    logging.getLogger("httpx").setLevel(logging.WARNING)
    logging.getLogger("httpcore").setLevel(logging.WARNING)


@dataclass(frozen=True)
class Settings:
    bot_token: str
    allowed_chat_id: int
    cloudflare_api_token: str
    cloudflare_zone_id: str
    credentials_path: Path
    runtime_dir: Path
    nginx_error_log: Path
    site_snapshot_path: Path = DEFAULT_SITE_STATE_DIR / "sites.tsv"
    incident_database_path: Path = DEFAULT_SITE_STATE_DIR / INCIDENT_DB
    watchdog_threshold: int = 0
    watchdog_state_path: Path | None = None
    snapshot_max_age_seconds: int = SNAPSHOT_MAX_AGE_SECONDS
    self_ips: tuple[str, ...] = ()

    @classmethod
    def load(
        cls,
        credentials_path: Path | None = None,
        *,
        require_root_owner: bool = True,
    ) -> "Settings":
        path = credentials_path or Path(
            os.environ.get("CF_BOT_CREDENTIALS", "/etc/cf-bot/credentials.json")
        )
        if path.is_symlink():
            raise ConfigurationError("Credentials must not be a symbolic link")
        path = path.resolve(strict=True)
        flags = os.O_RDONLY | os.O_CLOEXEC
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW

        descriptor = os.open(path, flags)
        try:
            metadata = os.fstat(descriptor)
            if not stat.S_ISREG(metadata.st_mode):
                raise ConfigurationError("Credentials must be a regular file")
            if require_root_owner and metadata.st_uid != 0:
                raise ConfigurationError("Credentials must be owned by root")
            if stat.S_IMODE(metadata.st_mode) & 0o027:
                raise ConfigurationError("Credentials permissions are too broad")
            with os.fdopen(descriptor, encoding="utf-8") as stream:
                descriptor = -1
                payload = json.load(stream)
        except (OSError, json.JSONDecodeError) as exc:
            raise ConfigurationError("Credentials cannot be loaded") from exc
        finally:
            if descriptor >= 0:
                os.close(descriptor)

        required = {
            "bot_token",
            "allowed_chat_id",
            "cloudflare_api_token",
            "cloudflare_zone_id",
        }
        if not isinstance(payload, dict) or set(payload) != required:
            raise ConfigurationError("Credentials fields do not match the schema")

        bot_token = payload["bot_token"]
        api_token = payload["cloudflare_api_token"]
        zone_id = payload["cloudflare_zone_id"]
        chat_id = payload["allowed_chat_id"]
        if not isinstance(bot_token, str) or not TELEGRAM_TOKEN_PATTERN.fullmatch(bot_token):
            raise ConfigurationError("Telegram bot token has an invalid format")
        if not isinstance(api_token, str) or len(api_token) < 20 or any(ch.isspace() for ch in api_token):
            raise ConfigurationError("Cloudflare API token has an invalid format")
        if not isinstance(zone_id, str) or not ZONE_ID_PATTERN.fullmatch(zone_id):
            raise ConfigurationError("Cloudflare zone ID has an invalid format")
        if isinstance(chat_id, bool) or not isinstance(chat_id, int) or chat_id <= 0:
            raise ConfigurationError("Allowed chat ID must be a positive integer")

        runtime_dir = Path(os.environ.get("CF_BOT_RUNTIME_DIR", "/run/cf-bot")).resolve()
        nginx_error_log = Path(
            os.environ.get("CF_BOT_NGINX_ERROR_LOG", "/var/log/nginx/error.log")
        ).resolve()
        site_state_dir = Path(os.environ.get("MONITOR_STATE_DIR", DEFAULT_SITE_STATE_DIR))
        site_snapshot_path = Path(
            os.environ.get("MONITOR_SNAPSHOT_FILE", site_state_dir / "sites.tsv")
        ).resolve()
        incident_database_path = Path(
            os.environ.get("MONITOR_INCIDENT_DB", site_snapshot_path.with_name(INCIDENT_DB))
        ).resolve()
        threshold = os.environ.get("MONITOR_WATCHDOG_SECONDS", "0")
        if not re.fullmatch(r"[0-9]{1,9}", threshold):
            raise ConfigurationError("MONITOR_WATCHDOG_SECONDS must be a non-negative integer")
        max_age_raw = os.environ.get("MONITOR_SNAPSHOT_MAX_AGE_SECONDS", str(SNAPSHOT_MAX_AGE_SECONDS))
        if not re.fullmatch(r"[1-9][0-9]{0,5}", max_age_raw) or not 60 <= int(max_age_raw) <= 86400:
            raise ConfigurationError("MONITOR_SNAPSHOT_MAX_AGE_SECONDS must be between 60 and 86400")
        self_ips_raw = os.environ.get("CF_BOT_SELF_IPS", "").strip()
        parsed_self_ips: list[str] = []
        if self_ips_raw:
            for token in self_ips_raw.split(","):
                item = token.strip()
                if not item:
                    continue
                try:
                    addr = ipaddress.ip_address(item)
                except ValueError as exc:
                    raise ConfigurationError("CF_BOT_SELF_IPS contains an invalid IP address") from exc
                if not addr.is_global:
                    raise ConfigurationError("CF_BOT_SELF_IPS must contain only public IP addresses")
                if addr.compressed not in parsed_self_ips:
                    parsed_self_ips.append(addr.compressed)
        state_directory = os.environ.get("STATE_DIRECTORY", "").partition(":")[0]
        watchdog_directory = Path(state_directory) if state_directory else runtime_dir
        watchdog_state_path = Path(os.environ.get(
            "MONITOR_WATCHDOG_STATE_FILE", watchdog_directory / "monitor-watchdog.json",
        )).resolve()
        if int(threshold) and watchdog_state_path in (path, site_snapshot_path, incident_database_path, nginx_error_log):
            raise ConfigurationError("The monitor watchdog state needs its own file")
        return cls(
            bot_token=bot_token,
            allowed_chat_id=chat_id,
            cloudflare_api_token=api_token,
            cloudflare_zone_id=zone_id,
            credentials_path=path,
            runtime_dir=runtime_dir,
            nginx_error_log=nginx_error_log,
            site_snapshot_path=site_snapshot_path,
            incident_database_path=incident_database_path,
            watchdog_threshold=int(threshold),
            watchdog_state_path=watchdog_state_path,
            snapshot_max_age_seconds=int(max_age_raw),
            self_ips=tuple(parsed_self_ips),
        )


def build_http_session() -> requests.Session:
    retry = Retry(
        total=2,
        connect=2,
        read=1,
        backoff_factor=0.25,
        status_forcelist=(429, 500, 502, 503, 504),
        allowed_methods=frozenset({"GET", "POST"}),
        respect_retry_after_header=True,
    )
    adapter = HTTPAdapter(max_retries=retry, pool_connections=4, pool_maxsize=8)
    session = requests.Session()
    session.mount("https://", adapter)
    return session


def bounded_json_response(response: requests.Response) -> Any:
    if response.status_code != 200:
        raise UpstreamError(f"Upstream returned HTTP {response.status_code}")
    chunks: list[bytes] = []
    size = 0
    for chunk in response.iter_content(chunk_size=64 * 1024):
        size += len(chunk)
        if size > MAX_RESPONSE_BYTES:
            raise UpstreamError("Upstream response exceeded the size limit")
        chunks.append(chunk)
    try:
        return json.loads(b"".join(chunks))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise UpstreamError("Upstream returned invalid JSON") from exc


def safe_label(value: Any, limit: int = MAX_LABEL_CHARACTERS) -> str:
    text = str(value)
    text = "".join(ch if ch.isprintable() else " " for ch in text)
    text = " ".join(text.split())
    return text[:limit]


class CloudflareClient:
    def __init__(self, settings: Settings, session: requests.Session | None = None):
        self.zone_id = settings.cloudflare_zone_id
        self.self_ips: tuple[str, ...] = tuple(getattr(settings, "self_ips", ()))
        self.session = session or build_http_session()
        self.headers = {
            "Authorization": f"Bearer {settings.cloudflare_api_token}",
            "Content-Type": "application/json",
        }

    def query(self, query: str, variables: dict[str, Any]) -> dict[str, Any]:
        try:
            with self.session.post(
                CF_GRAPHQL_URL,
                headers=self.headers,
                json={"query": query, "variables": variables},
                timeout=(5, 20),
                stream=True,
            ) as response:
                payload = bounded_json_response(response)
        except requests.RequestException as exc:
            raise UpstreamError("Cloudflare request failed") from exc

        if not isinstance(payload, dict) or payload.get("errors"):
            raise UpstreamError("Cloudflare returned a GraphQL error")
        try:
            zones = payload["data"]["viewer"]["zones"]
        except (KeyError, TypeError) as exc:
            raise UpstreamError("Cloudflare response schema was invalid") from exc
        if not isinstance(zones, list) or len(zones) != 1 or not isinstance(zones[0], dict):
            raise UpstreamError("Cloudflare zone response was invalid")
        return zones[0]

    @staticmethod
    def window(hours: int) -> tuple[datetime.datetime, datetime.datetime]:
        if not 1 <= hours <= 48:
            raise ValueError("Hours must be between 1 and 48")
        until = datetime.datetime.now(datetime.UTC)
        return until - datetime.timedelta(hours=hours), until

    def traffic(self, hours: int = 24) -> tuple[list[datetime.datetime], list[int]]:
        since, until = self.window(hours)
        query = """
        query ($zoneTag: string, $since: Time, $until: Time) {
          viewer { zones(filter: {zoneTag: $zoneTag}) {
            httpRequests1hGroups(limit: 1000,
              filter: {datetime_geq: $since, datetime_lt: $until},
              orderBy: [datetime_ASC]) {
              dimensions { datetime }
              sum { requests }
            }
          }}
        }
        """
        groups = self.query(query, self._variables(since, until)).get("httpRequests1hGroups", [])
        groups = self._groups(groups)
        times = [datetime.datetime.strptime(item["dimensions"]["datetime"], "%Y-%m-%dT%H:%M:%SZ") for item in groups]
        counts = [max(0, int(item["sum"]["requests"])) for item in groups]
        return times, counts

    def dns(self, hours: int = 24) -> tuple[list[datetime.datetime], list[int]]:
        since, until = self.window(hours)
        query = """
        query ($zoneTag: string, $since: Time, $until: Time) {
          viewer { zones(filter: {zoneTag: $zoneTag}) {
            dnsAnalyticsAdaptiveGroups(limit: 1000,
              filter: {datetime_geq: $since, datetime_lt: $until},
              orderBy: [datetimeHour_ASC]) {
              dimensions { datetimeHour }
              count
            }
          }}
        }
        """
        groups = self.query(query, self._variables(since, until)).get("dnsAnalyticsAdaptiveGroups", [])
        groups = self._groups(groups)
        times = [datetime.datetime.strptime(item["dimensions"]["datetimeHour"], "%Y-%m-%dT%H:%M:%SZ") for item in groups]
        counts = [max(0, int(item["count"])) for item in groups]
        return times, counts

    def traffic_split(
        self, hours: int = 24
    ) -> tuple[list[datetime.datetime], list[int], list[int], list[int]]:
        if not self.self_ips:
            times, total = self.traffic(hours)
            return times, total, list(total), [0] * len(total)
        since, until = self.window(hours)
        query = """
        query ($zoneTag: string, $since: Time, $until: Time, $selfIps: [string!]) {
          viewer { zones(filter: {zoneTag: $zoneTag}) {
            extHourly: httpRequestsAdaptiveGroups(limit: 1000,
              orderBy: [datetimeHour_ASC],
              filter: {datetime_geq: $since, datetime_lt: $until, clientIP_notin: $selfIps}) {
              dimensions { datetimeHour }
              count
            }
            selfHourly: httpRequestsAdaptiveGroups(limit: 1000,
              orderBy: [datetimeHour_ASC],
              filter: {datetime_geq: $since, datetime_lt: $until, clientIP_in: $selfIps}) {
              dimensions { datetimeHour }
              count
            }
          }}
        }
        """
        variables = {**self._variables(since, until), "selfIps": list(self.self_ips)}
        zone = self.query(query, variables)
        ext_map: dict[datetime.datetime, int] = {}
        self_map: dict[datetime.datetime, int] = {}
        for item in self._groups(zone.get("extHourly", [])):
            dt = datetime.datetime.strptime(item["dimensions"]["datetimeHour"], "%Y-%m-%dT%H:%M:%SZ")
            ext_map[dt] = ext_map.get(dt, 0) + max(0, int(item["count"]))
        for item in self._groups(zone.get("selfHourly", [])):
            dt = datetime.datetime.strptime(item["dimensions"]["datetimeHour"], "%Y-%m-%dT%H:%M:%SZ")
            self_map[dt] = self_map.get(dt, 0) + max(0, int(item["count"]))
        times = sorted(set(ext_map) | set(self_map))
        ext_counts = [ext_map.get(dt, 0) for dt in times]
        self_counts = [self_map.get(dt, 0) for dt in times]
        total_counts = [e + s for e, s in zip(ext_counts, self_counts)]
        return times, total_counts, ext_counts, self_counts

    def traffic_totals(self, hours: int = 24) -> tuple[int, int, int]:
        if not self.self_ips:
            _, total = self.traffic(hours)
            s = sum(total)
            return s, s, 0
        since, until = self.window(hours)
        query = """
        query ($zoneTag: string, $since: Time, $until: Time, $selfIps: [string!]) {
          viewer { zones(filter: {zoneTag: $zoneTag}) {
            extTotal: httpRequestsAdaptiveGroups(limit: 1,
              filter: {datetime_geq: $since, datetime_lt: $until, clientIP_notin: $selfIps}) {
              count
            }
            selfTotal: httpRequestsAdaptiveGroups(limit: 1,
              filter: {datetime_geq: $since, datetime_lt: $until, clientIP_in: $selfIps}) {
              count
            }
          }}
        }
        """
        variables = {**self._variables(since, until), "selfIps": list(self.self_ips)}
        zone = self.query(query, variables)
        ext_groups = self._groups(zone.get("extTotal", []))
        self_groups = self._groups(zone.get("selfTotal", []))
        ext_total = sum(max(0, int(item["count"])) for item in ext_groups)
        self_total = sum(max(0, int(item["count"])) for item in self_groups)
        return ext_total + self_total, ext_total, self_total

    def grouped_metric(
        self,
        dimension: str,
        hours: int = 24,
        *,
        limit: int = 10,
        scope: str = "all",
    ) -> tuple[list[str], list[int]]:
        allowed_dimensions = {
            "clientCountryName",
            "edgeResponseStatus",
            "clientRequestPath",
            "clientRequestHTTPHost",
        }
        if dimension not in allowed_dimensions:
            raise ValueError("Unsupported Cloudflare dimension")
        if scope not in ("all", "external", "self"):
            raise ValueError("Unsupported Cloudflare traffic scope")
        since, until = self.window(hours)
        variables: dict[str, Any] = self._variables(since, until)
        extra_decl = ""
        extra_filter = ""
        if scope != "all" and self.self_ips:
            extra_decl = ", $selfIps: [string!]"
            variables["selfIps"] = list(self.self_ips)
            extra_filter = ", clientIP_notin: $selfIps" if scope == "external" else ", clientIP_in: $selfIps"
        query = f"""
        query ($zoneTag: string, $since: Time, $until: Time{extra_decl}) {{
          viewer {{ zones(filter: {{zoneTag: $zoneTag}}) {{
            httpRequestsAdaptiveGroups(limit: 1000,
              orderBy: [count_DESC],
              filter: {{datetime_geq: $since, datetime_lt: $until{extra_filter}}}) {{
              dimensions {{ {dimension} }}
              count
            }}
          }}}}
        }}
        """
        groups = self.query(query, variables).get("httpRequestsAdaptiveGroups", [])
        totals: dict[str, int] = {}
        for item in self._groups(groups):
            label = safe_label(item["dimensions"].get(dimension, "unknown"))
            totals[label] = totals.get(label, 0) + max(0, int(item["count"]))
        items = sorted(totals.items(), key=lambda pair: pair[1], reverse=True)[:limit]
        return [item[0] for item in items], [item[1] for item in items]

    def threats(self, hours: int = 24) -> tuple[list[datetime.datetime], list[int]]:
        since, until = self.window(hours)
        query = """
        query ($zoneTag: string, $since: Time, $until: Time) {
          viewer { zones(filter: {zoneTag: $zoneTag}) {
            httpRequests1hGroups(limit: 1000,
              filter: {datetime_geq: $since, datetime_lt: $until},
              orderBy: [datetime_ASC]) {
              dimensions { datetime }
              sum { threats }
            }
          }}
        }
        """
        groups = self.query(query, self._variables(since, until)).get("httpRequests1hGroups", [])
        groups = self._groups(groups)
        times = [datetime.datetime.strptime(item["dimensions"]["datetime"], "%Y-%m-%dT%H:%M:%SZ") for item in groups]
        counts = [max(0, int(item["sum"]["threats"])) for item in groups]
        return times, counts

    def recent_server_errors(self) -> list[dict[str, Any]]:
        until = datetime.datetime.now(datetime.UTC)
        since = until - datetime.timedelta(minutes=10)
        query = """
        query ($zoneTag: string, $since: Time, $until: Time) {
          viewer { zones(filter: {zoneTag: $zoneTag}) {
            httpRequestsAdaptiveGroups(limit: 5,
              orderBy: [count_DESC],
              filter: {datetime_geq: $since, datetime_lt: $until,
                       edgeResponseStatus_geq: 500}) {
              dimensions { edgeResponseStatus clientRequestPath clientRequestHTTPHost }
              count
            }
          }}
        }
        """
        groups = self.query(query, self._variables(since, until)).get("httpRequestsAdaptiveGroups", [])
        return self._groups(groups)[:5]

    def _variables(self, since: datetime.datetime, until: datetime.datetime) -> dict[str, str]:
        return {
            "zoneTag": self.zone_id,
            "since": since.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "until": until.strftime("%Y-%m-%dT%H:%M:%SZ"),
        }

    @staticmethod
    def _groups(value: Any) -> list[dict[str, Any]]:
        if not isinstance(value, list) or len(value) > 1000:
            raise UpstreamError("Cloudflare group response was invalid")
        if not all(isinstance(item, dict) for item in value):
            raise UpstreamError("Cloudflare group item was invalid")
        return value


class IPLookupClient:
    def __init__(self, session: requests.Session | None = None):
        self.session = session or build_http_session()

    def lookup(self, value: str) -> dict[str, str]:
        try:
            address = ipaddress.ip_address(value.strip())
        except ValueError as exc:
            raise ValueError("Adresa IP nu este validă.") from exc
        if not address.is_global:
            raise ValueError("Sunt acceptate numai adrese IP publice.")
        try:
            with self.session.get(
                IP_LOOKUP_URL.format(ip=address.compressed),
                timeout=(5, 10),
                stream=True,
            ) as response:
                payload = bounded_json_response(response)
        except requests.RequestException as exc:
            raise UpstreamError("IP lookup request failed") from exc
        if not isinstance(payload, dict) or payload.get("success") is not True:
            raise UpstreamError("IP lookup returned no result")
        connection = payload.get("connection") if isinstance(payload.get("connection"), dict) else {}
        return {
            "ip": address.compressed,
            "country": safe_label(payload.get("country", "unknown")),
            "city": safe_label(payload.get("city", "unknown")),
            "isp": safe_label(connection.get("isp", "unknown")),
            "org": safe_label(connection.get("org", "unknown")),
            "latitude": safe_label(payload.get("latitude", "unknown"), 24),
            "longitude": safe_label(payload.get("longitude", "unknown"), 24),
        }


def create_plot(
    x: list[Any],
    y: list[int],
    title: str,
    ylabel: str,
    filename: Path,
    *,
    is_bar: bool = False,
    is_pie: bool = False,
    color: str = "#00FFFF",
    series: list[tuple[str, list[int], str]] | None = None,
) -> None:
    if not x or len(x) != len(y) or len(x) > 1000:
        raise ValueError("Plot data is empty or invalid")
    figure, axis = plt.subplots(figsize=(10, 6))
    try:
        if is_pie:
            axis.pie(y, labels=x, autopct="%1.1f%%", startangle=140)
        elif is_bar:
            bars = axis.bar(x, y, color=color, alpha=0.8)
            axis.tick_params(axis="x", rotation=45)
            for bar in bars:
                axis.text(
                    bar.get_x() + bar.get_width() / 2,
                    bar.get_height(),
                    str(int(bar.get_height())),
                    va="bottom",
                    ha="center",
                    fontsize=9,
                )
        elif series:
            for label, values, line_color in series:
                if len(values) != len(x):
                    raise ValueError("Series length mismatch")
                axis.plot(x, values, marker="o", linestyle="-", color=line_color, linewidth=2, label=label)
                axis.fill_between(x, values, alpha=0.12, color=line_color)
            axis.xaxis.set_major_formatter(DateFormatter("%H:%M"))
            axis.legend(loc="upper right")
        else:
            axis.plot(x, y, marker="o", linestyle="-", color=color, linewidth=2)
            axis.fill_between(x, y, alpha=0.2, color=color)
            axis.xaxis.set_major_formatter(DateFormatter("%H:%M"))
        axis.set_title(title, fontsize=14, fontweight="bold", pad=20)
        if not is_pie:
            axis.set_ylabel(ylabel)
            axis.grid(True, linestyle="--", alpha=0.2)
        figure.tight_layout()
        figure.savefig(filename, dpi=120)
    finally:
        plt.close(figure)


def read_nginx_errors(path: Path) -> list[str]:
    with path.open("rb") as stream:
        stream.seek(0, os.SEEK_END)
        size = stream.tell()
        stream.seek(max(0, size - MAX_LOG_BYTES))
        data = stream.read(MAX_LOG_BYTES)
    lines = data.splitlines()[-MAX_LOG_LINES:]
    return [safe_label(line.decode("utf-8", errors="replace"), 180) for line in lines]


Handler = Callable[[Update, ContextTypes.DEFAULT_TYPE], Coroutine[Any, Any, None]]


def authorized(handler: Handler) -> Handler:
    @wraps(handler)
    async def wrapper(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        settings: Settings = context.application.bot_data["settings"]
        chat = update.effective_chat
        user = update.effective_user
        if (
            chat is None
            or user is None
            or chat.type != "private"
            or chat.id != settings.allowed_chat_id
            or user.id != settings.allowed_chat_id
        ):
            return
        await handler(update, context)

    return wrapper


async def reply_error(update: Update, operation: str) -> None:
    LOGGER.warning("Bot operation failed: %s", operation)
    if update.effective_message is not None:
        await update.effective_message.reply_text("Operația nu a putut fi finalizată. Încearcă din nou.")


@authorized
async def start(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    await update.effective_message.reply_text(
        "Cloudflare Analytics Bot\n\nFolosește meniul pentru statistici și diagnostic.",
        reply_markup=MAIN_MARKUP,
    )


async def send_chart(
    update: Update,
    context: ContextTypes.DEFAULT_TYPE,
    *,
    operation: str,
    loading_text: str,
    fetch: Callable[[], tuple[list[Any], list[int]]],
    title: str,
    ylabel: str,
    caption: str,
    is_bar: bool = False,
    is_pie: bool = False,
    color: str = "#00FFFF",
) -> None:
    status_message = await update.effective_message.reply_text(loading_text)
    settings: Settings = context.application.bot_data["settings"]
    plot_lock: asyncio.Lock = context.application.bot_data["plot_lock"]
    try:
        x, y = await asyncio.to_thread(fetch)
        if not x:
            await status_message.edit_text("Nu există date pentru intervalul cerut.")
            return
        with tempfile.TemporaryDirectory(prefix="chart-", dir=settings.runtime_dir) as temp_dir:
            path = Path(temp_dir) / "chart.png"
            async with plot_lock:
                await asyncio.to_thread(
                    create_plot,
                    x,
                    y,
                    title,
                    ylabel,
                    path,
                    is_bar=is_bar,
                    is_pie=is_pie,
                    color=color,
                )
            with path.open("rb") as photo:
                await update.effective_message.reply_photo(photo=photo, caption=caption)
        await status_message.delete()
    except (OSError, ValueError, UpstreamError, requests.RequestException):
        await status_message.edit_text("Operația nu a putut fi finalizată. Încearcă din nou.")
        LOGGER.warning("Chart operation failed: %s", operation)


def _has_self_ips(client: Any) -> bool:
    ips = getattr(client, "self_ips", ())
    return isinstance(ips, (tuple, list)) and bool(ips)


@authorized
async def traffic(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    client: CloudflareClient = context.application.bot_data["cloudflare"]
    if not _has_self_ips(client):
        await send_chart(
            update,
            context,
            operation="traffic",
            loading_text="Generez graficul de trafic...",
            fetch=client.traffic,
            title="Trafic HTTP - ultimele 24h",
            ylabel="Request-uri",
            caption="Trafic HTTP în ultimele 24h",
        )
        return

    status_message = await update.effective_message.reply_text("Generez graficul de trafic...")
    settings: Settings = context.application.bot_data["settings"]
    plot_lock: asyncio.Lock = context.application.bot_data["plot_lock"]
    try:
        times, total_counts, ext_counts, self_counts = await asyncio.to_thread(client.traffic_split, 24)
        if not times:
            await status_message.edit_text("Nu există date pentru intervalul cerut.")
            return
        with tempfile.TemporaryDirectory(prefix="chart-", dir=settings.runtime_dir) as temp_dir:
            path = Path(temp_dir) / "chart.png"
            series = [
                ("Total", total_counts, "#00BFFF"),
                ("Extern", ext_counts, "#32CD32"),
                ("Monitorizare proprie", self_counts, "#FFA500"),
            ]
            async with plot_lock:
                await asyncio.to_thread(
                    create_plot,
                    times,
                    total_counts,
                    "Trafic HTTP (Total vs Extern vs Propriu) - 24h",
                    "Request-uri",
                    path,
                    series=series,
                )
            caption = (
                f"Trafic HTTP (24h) — Total: {sum(total_counts):,} | "
                f"Extern: {sum(ext_counts):,} | Propriu: {sum(self_counts):,}"
            )
            with path.open("rb") as photo:
                await update.effective_message.reply_photo(photo=photo, caption=caption)
        await status_message.delete()
    except (OSError, ValueError, UpstreamError, requests.RequestException):
        await status_message.edit_text("Operația nu a putut fi finalizată. Încearcă din nou.")
        LOGGER.warning("Chart operation failed: traffic")


@authorized
async def dns(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    client: CloudflareClient = context.application.bot_data["cloudflare"]
    await send_chart(
        update,
        context,
        operation="dns",
        loading_text="Generez graficul DNS...",
        fetch=client.dns,
        title="Query-uri DNS - ultimele 24h",
        ylabel="Query-uri",
        caption="Query-uri DNS în ultimele 24h",
        color="#32CD32",
    )


async def grouped_chart(
    update: Update,
    context: ContextTypes.DEFAULT_TYPE,
    dimension: str,
    operation: str,
    title: str,
    caption: str,
    *,
    is_bar: bool = True,
    is_pie: bool = False,
    color: str = "#FFD700",
) -> None:
    client: CloudflareClient = context.application.bot_data["cloudflare"]
    has_self = _has_self_ips(client)
    scope = "external" if has_self else "all"
    effective_title = f"{title} (extern)" if has_self else title
    effective_caption = caption
    if has_self:
        try:
            total_24h, ext_24h, self_24h = await asyncio.to_thread(client.traffic_totals, 24)
            effective_caption = (
                f"{caption} (extern)\n"
                f"Extern: {ext_24h:,} | Propriu: {self_24h:,} | Total: {total_24h:,}"
            )
        except (ValueError, UpstreamError, requests.RequestException):
            effective_caption = f"{caption} (extern)"
    await send_chart(
        update,
        context,
        operation=operation,
        loading_text="Pregătesc datele...",
        fetch=lambda: client.grouped_metric(dimension, scope=scope),
        title=effective_title,
        ylabel="Request-uri",
        caption=effective_caption,
        is_bar=not is_pie,
        is_pie=is_pie,
        color=color,
    )


@authorized
async def countries(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    await grouped_chart(update, context, "clientCountryName", "countries", "Top țări - 24h", "Top 10 țări")


@authorized
async def status(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    await grouped_chart(update, context, "edgeResponseStatus", "status", "Coduri HTTP - 24h", "Distribuție coduri HTTP", is_pie=True)


@authorized
async def paths(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    await grouped_chart(update, context, "clientRequestPath", "paths", "Top pagini - 24h", "Top 10 pagini", color="#FF69B4")


@authorized
async def hosts(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    await grouped_chart(update, context, "clientRequestHTTPHost", "hosts", "Top hosts - 24h", "Top 10 hosts", color="#00FA9A")


@authorized
async def threats(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    client: CloudflareClient = context.application.bot_data["cloudflare"]
    await send_chart(
        update,
        context,
        operation="threats",
        loading_text="Verific amenințările...",
        fetch=client.threats,
        title="Amenințări blocate - 24h",
        ylabel="Amenințări",
        caption="Amenințări blocate în ultimele 24h",
        color="#FF4500",
    )


@authorized
async def summary(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    client: CloudflareClient = context.application.bot_data["cloudflare"]
    message = await update.effective_message.reply_text("Pregătesc sumarul...")
    try:
        if _has_self_ips(client):
            _, total_24, ext_24, self_24 = await asyncio.to_thread(client.traffic_split, 24)
            _, total_48, ext_48, _ = await asyncio.to_thread(client.traffic_split, 48)
            prev_ext = ext_48[: max(0, len(ext_48) - len(ext_24))]
            prev_total = total_48[: max(0, len(total_48) - len(total_24))]
            cur_total, cur_ext, cur_self = sum(total_24), sum(ext_24), sum(self_24)
            prev_ext_sum = sum(prev_ext)
            prev_total_sum = sum(prev_total)
            ext_change = ((cur_ext - prev_ext_sum) / prev_ext_sum * 100) if prev_ext_sum else 0.0
            total_change = ((cur_total - prev_total_sum) / prev_total_sum * 100) if prev_total_sum else 0.0
            self_pct = (cur_self / cur_total * 100) if cur_total else 0.0
            await message.edit_text(
                "Sumar Cloudflare\n\n"
                f"Trafic HTTP total (24h): {cur_total:,} ({total_change:+.1f}%)\n"
                f"Trafic extern (24h): {cur_ext:,} ({ext_change:+.1f}%)\n"
                f"Monitorizare proprie (24h): {cur_self:,} ({self_pct:.1f}%)\n"
                "Status: online"
            )
            return
        _, current = await asyncio.to_thread(client.traffic, 24)
        _, previous_window = await asyncio.to_thread(client.traffic, 48)
        previous = previous_window[: max(0, len(previous_window) - len(current))]
        current_total = sum(current)
        previous_total = sum(previous)
        change = ((current_total - previous_total) / previous_total * 100) if previous_total else 0
        await message.edit_text(
            "Sumar Cloudflare\n\n"
            f"Trafic HTTP (24h): {current_total:,} request-uri\n"
            f"Evoluție față de intervalul precedent: {change:+.1f}%\n"
            "Status: online"
        )
    except (ValueError, UpstreamError, requests.RequestException):
        await message.edit_text("Operația nu a putut fi finalizată. Încearcă din nou.")
        LOGGER.warning("Summary operation failed")


@authorized
async def server_health(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    cpu = await asyncio.to_thread(psutil.cpu_percent, 0.2)
    ram = psutil.virtual_memory()
    disk = psutil.disk_usage("/")
    await update.effective_message.reply_text(
        "Server Health\n\n"
        f"CPU: {cpu}%\n"
        f"RAM: {ram.percent}% ({ram.used // 1024 // 1024} MiB / {ram.total // 1024 // 1024} MiB)\n"
        f"Disk: {disk.percent}% ({disk.used // 1024 // 1024 // 1024} GiB / {disk.total // 1024 // 1024 // 1024} GiB)"
    )


@authorized
async def sites(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    args = context.args or []
    hostname = args[0] if args else ""
    if len(args) > 1 or len(hostname) > 253 or (hostname and not hostname.isprintable()):
        await update.effective_message.reply_text("Folosește /sites, /sites probleme sau /sites nume-site.")
        return
    problems_only = (
        update.effective_message.text == SITE_PROBLEMS_BUTTON or hostname.casefold() == "probleme"
    )
    settings: Settings = context.application.bot_data["settings"]
    try:
        snapshot = await asyncio.to_thread(read_site_snapshot, settings.site_snapshot_path)
    except FileNotFoundError:
        await update.effective_message.reply_text("Nu există încă rezultate pentru site-uri.")
        return
    except (OSError, ValueError):
        LOGGER.warning("Site status snapshot could not be read")
        await update.effective_message.reply_text("Rezultatele pentru site-uri nu sunt disponibile.")
        return

    active_since = {}
    try:
        active_since = await asyncio.to_thread(read_active_incidents, settings.incident_database_path)
    except FileNotFoundError:
        pass
    except (OSError, sqlite3.Error):
        LOGGER.warning("Active incidents could not be read")

    await update.effective_message.reply_text(
        format_site_status(
            snapshot,
            now=time.time(),
            active_since=active_since,
            hostname=hostname,
            problems_only=problems_only,
            max_age_seconds=getattr(settings, "snapshot_max_age_seconds", SNAPSHOT_MAX_AGE_SECONDS),
        ),
        link_preview_options=LinkPreviewOptions(is_disabled=True),
    )


@authorized
async def incidents(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    args = context.args or []
    window = args[0].lower() if args else "24h"
    if len(args) > 1 or window not in INCIDENT_WINDOWS:
        await update.effective_message.reply_text("Folosește /incidents 24h, /incidents 7d sau /incidents 30d.")
        return

    settings: Settings = context.application.bot_data["settings"]
    now = int(time.time())
    try:
        overview = await asyncio.to_thread(
            read_incident_overview, settings.incident_database_path, now=now, window=window,
        )
    except FileNotFoundError:
        await update.effective_message.reply_text("Monitorul nu a înregistrat încă verificări pentru istoric.")
        return
    except (OSError, sqlite3.Error):
        LOGGER.warning("Incident history could not be read")
        await update.effective_message.reply_text("Istoricul incidentelor nu este disponibil.")
        return

    await update.effective_message.reply_text(
        format_incident_overview(overview, now=now, window=window),
        link_preview_options=LinkPreviewOptions(is_disabled=True),
    )


@authorized
async def nginx_errors(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    settings: Settings = context.application.bot_data["settings"]
    try:
        lines = await asyncio.to_thread(read_nginx_errors, settings.nginx_error_log)
        text = "Ultimele erori Nginx:\n\n" + "\n".join(lines) if lines else "Nu există erori recente."
        await update.effective_message.reply_text(text[:3500])
    except OSError:
        await reply_error(update, "nginx-errors")


@authorized
async def ip_lookup_prompt(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    context.user_data["awaiting_ip"] = True
    await update.effective_message.reply_text("Trimite o adresă IP publică pentru verificare.")


@authorized
async def handle_text(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    text = (update.effective_message.text or "").strip()
    routes: dict[str, Handler] = {
        "📊 Trafic": traffic,
        "📡 DNS": dns,
        "🍕 Status": status,
        "🌍 Țări": countries,
        "🔗 Pagini": paths,
        "🏠 Hosts": hosts,
        "📋 Sumar": summary,
        "🛡️ Threats": threats,
        "🖥️ Server": server_health,
        "🌐 Site-uri": sites,
        SITE_PROBLEMS_BUTTON: sites,
        "🕓 Incidente": incidents,
        "🔍 Nginx Errors": nginx_errors,
        "🕵️ IP Lookup": ip_lookup_prompt,
    }
    if text in routes:
        await routes[text](update, context)
        return
    if not context.user_data.pop("awaiting_ip", False):
        return

    client: IPLookupClient = context.application.bot_data["ip_lookup"]
    try:
        result = await asyncio.to_thread(client.lookup, text)
        await update.effective_message.reply_text(
            f"IP Lookup: {result['ip']}\n\n"
            f"Țară: {result['country']}\n"
            f"Oraș: {result['city']}\n"
            f"ISP: {result['isp']}\n"
            f"Organizație: {result['org']}\n"
            f"Lat/Lon: {result['latitude']}, {result['longitude']}"
        )
    except ValueError as exc:
        await update.effective_message.reply_text(str(exc))
    except (UpstreamError, requests.RequestException):
        await reply_error(update, "ip-lookup")


async def check_monitor_watchdog(context: ContextTypes.DEFAULT_TYPE) -> None:
    settings: Settings = context.application.bot_data["settings"]
    path = settings.watchdog_state_path or settings.runtime_dir / "monitor-watchdog.json"
    source = settings.site_snapshot_path
    now = int(time.time())

    try:
        try:
            state = await asyncio.to_thread(read_watchdog_state, path, source)
        except ValueError:
            LOGGER.warning("Monitor watchdog state was invalid")
            state = WatchdogState()
        problem, observed_since = await asyncio.to_thread(
            snapshot_problem, source, now=now, threshold=settings.watchdog_threshold,
        )
        if problem is None:
            if state.notified:
                await context.bot.send_message(
                    chat_id=settings.allowed_chat_id,
                    text="✅ Monitorul site-urilor publică din nou rezultate recente.",
                )
            if state.unavailable_since is not None:
                await asyncio.to_thread(save_watchdog_state, path, source, WatchdogState())
            return

        since = min(state.unavailable_since or now, observed_since, now)
        pending = WatchdogState(since, state.notified)
        if pending != state:
            await asyncio.to_thread(save_watchdog_state, path, source, pending)
        if not pending.notified and now - since >= settings.watchdog_threshold:
            await context.bot.send_message(
                chat_id=settings.allowed_chat_id,
                text=f"⚠️ Monitorul site-urilor nu are rezultate recente.\n\n{problem}",
            )
            await asyncio.to_thread(save_watchdog_state, path, source, WatchdogState(since, True))
    except (OSError, TelegramError) as error:
        LOGGER.warning("Monitor watchdog check failed with %s", type(error).__name__)


async def check_alerts(context: ContextTypes.DEFAULT_TYPE) -> None:
    state = context.application.bot_data
    client: CloudflareClient = state["cloudflare"]
    settings: Settings = state["settings"]
    try:
        if _has_self_ips(client):
            hours, _, requests_per_hour, _ = await asyncio.to_thread(client.traffic_split, 6)
            spike_label = "Spike trafic extern detectat"
        else:
            hours, requests_per_hour = await asyncio.to_thread(client.traffic, 6)
            spike_label = "Spike detectat"
        if len(hours) == len(requests_per_hour) >= 2:
            current = requests_per_hour[-1]
            average = sum(requests_per_hour[:-1]) / len(requests_per_hour[:-1])
            hour = hours[-1]
            if current > average * 3 and current > 50 and state.get("last_spike") != hour:
                await context.bot.send_message(
                    chat_id=settings.allowed_chat_id,
                    text=f"{spike_label}: {current} request-uri/oră (medie {int(average)}).",
                )
                state["last_spike"] = hour
    except (KeyError, TypeError, ValueError, UpstreamError, requests.RequestException, TelegramError) as error:
        LOGGER.warning("Cloudflare traffic alert check failed with %s", type(error).__name__)

    try:
        errors = await asyncio.to_thread(client.recent_server_errors)
        active = {}
        for item in errors:
            dimensions = item.get("dimensions") if isinstance(item.get("dimensions"), dict) else {}
            status_code = safe_label(dimensions.get("edgeResponseStatus", "5xx"), 8)
            host = safe_label(dimensions.get("clientRequestHTTPHost", "unknown"))
            path = safe_label(dimensions.get("clientRequestPath", "unknown"))
            active[status_code, host, path] = None

        notified = state.get("notified_5xx", set()) & active.keys()
        state["notified_5xx"] = notified
        pending = [group for group in active if group not in notified]
        if pending:
            lines = [f"HTTP {code} — {host} {path}" for code, host, path in pending]
            await context.bot.send_message(
                chat_id=settings.allowed_chat_id,
                text="Erori 5xx detectate de Cloudflare\n\n" + "\n".join(lines),
                link_preview_options=LinkPreviewOptions(is_disabled=True),
            )
            state["notified_5xx"] = set(active)
    except (ValueError, UpstreamError, requests.RequestException, TelegramError) as error:
        LOGGER.warning("Cloudflare 5xx alert check failed with %s", type(error).__name__)


async def send_daily_report(context: ContextTypes.DEFAULT_TYPE) -> None:
    client: CloudflareClient = context.application.bot_data["cloudflare"]
    settings: Settings = context.application.bot_data["settings"]
    plot_lock: asyncio.Lock = context.application.bot_data["plot_lock"]
    has_self = _has_self_ips(client)
    scope = "external" if has_self else "all"
    try:
        summary_lines: list[str] = []
        if has_self:
            times, total_c, ext_c, self_c = await asyncio.to_thread(client.traffic_split, 24)
            traffic_series = [
                ("Total", total_c, "#00BFFF"),
                ("Extern", ext_c, "#32CD32"),
                ("Monitorizare proprie", self_c, "#FFA500"),
            ]
            summary_lines = [
                f"Total (24h): {sum(total_c):,} requests",
                f"External (24h): {sum(ext_c):,} requests",
                f"Self-monitoring (24h): {sum(self_c):,} requests",
            ]
            traffic_item = ("Trafic (Total vs Extern vs Propriu)", (times, total_c), False, False, traffic_series)
        else:
            traffic_item = ("Trafic", await asyncio.to_thread(client.traffic), False, False, None)
        suffix = " (extern)" if has_self else ""
        datasets = [
            traffic_item,
            (f"Status{suffix}", await asyncio.to_thread(client.grouped_metric, "edgeResponseStatus", scope=scope), False, True, None),
            (f"Pagini{suffix}", await asyncio.to_thread(client.grouped_metric, "clientRequestPath", scope=scope), True, False, None),
            (f"Hosts{suffix}", await asyncio.to_thread(client.grouped_metric, "clientRequestHTTPHost", scope=scope), True, False, None),
        ]
        with tempfile.TemporaryDirectory(prefix="report-", dir=settings.runtime_dir) as temp_dir:
            temp_path = Path(temp_dir)
            images: list[Path] = []
            async with plot_lock:
                for index, (name, data, is_bar, is_pie, series) in enumerate(datasets):
                    x, y = data
                    image = temp_path / f"chart-{index}.png"
                    await asyncio.to_thread(
                        create_plot,
                        x,
                        y,
                        f"{name} - ultimele 24h",
                        "Request-uri",
                        image,
                        is_bar=is_bar,
                        is_pie=is_pie,
                        series=series,
                    )
                    images.append(image)

            pdf_path = temp_path / "cloudflare-report.pdf"
            pdf = FPDF()
            pdf.add_page()
            pdf.set_font("Helvetica", "B", 20)
            pdf.cell(190, 20, "Cloudflare Report", align="C", ln=1)
            if summary_lines:
                pdf.set_font("Helvetica", "", 12)
                for line in summary_lines:
                    pdf.cell(190, 10, line, align="C", ln=1)
            for image in images:
                pdf.add_page()
                pdf.image(str(image), x=10, y=20, w=190)
            await asyncio.to_thread(pdf.output, str(pdf_path))
            with pdf_path.open("rb") as report:
                await context.bot.send_document(
                    chat_id=settings.allowed_chat_id,
                    document=report,
                    caption="Raportul Cloudflare zilnic",
                )
    except (OSError, ValueError, UpstreamError, requests.RequestException):
        LOGGER.warning("Daily report generation failed")


async def error_handler(update: object, context: ContextTypes.DEFAULT_TYPE) -> None:
    LOGGER.error("Telegram update failed with %s", type(context.error).__name__)


def build_application(settings: Settings) -> Application:
    application = (
        ApplicationBuilder()
        .token(settings.bot_token)
        .concurrent_updates(False)
        .connect_timeout(5)
        .read_timeout(20)
        .write_timeout(20)
        .pool_timeout(5)
        .build()
    )
    application.bot_data.update(
        {
            "settings": settings,
            "cloudflare": CloudflareClient(settings),
            "ip_lookup": IPLookupClient(),
            "plot_lock": asyncio.Lock(),
        }
    )
    application.add_handler(CommandHandler("start", start))
    application.add_handler(CommandHandler("server", server_health))
    application.add_handler(CommandHandler("status", status))
    application.add_handler(CommandHandler("sites", sites))
    application.add_handler(CommandHandler("incidents", incidents))
    application.add_handler(CommandHandler("traffic", traffic))
    application.add_handler(CommandHandler("dns", dns))
    application.add_handler(CommandHandler("countries", countries))
    application.add_handler(CommandHandler("paths", paths))
    application.add_handler(CommandHandler("hosts", hosts))
    application.add_handler(CommandHandler("summary", summary))
    application.add_handler(CommandHandler("threats", threats))
    application.add_handler(CommandHandler("errors", nginx_errors))
    application.add_handler(CommandHandler("ip", ip_lookup_prompt))
    application.add_handler(MessageHandler(filters.TEXT & ~filters.COMMAND, handle_text))
    application.add_error_handler(error_handler)

    if application.job_queue is None:
        raise ConfigurationError("Telegram job queue support is unavailable")
    application.job_queue.run_repeating(check_alerts, interval=300, first=60, name="alerts")
    if settings.watchdog_threshold:
        application.job_queue.run_repeating(check_monitor_watchdog, interval=60, first=1, name="monitor-watchdog")
    application.job_queue.run_daily(
        send_daily_report,
        time=datetime.time(hour=7, minute=0, tzinfo=ZoneInfo("Europe/Bucharest")),
        name="daily-report",
    )
    return application


def check_monitor_state(settings: Settings) -> bool:
    now = int(time.time())
    try:
        snapshot = read_site_snapshot(settings.site_snapshot_path)
    except (OSError, ValueError) as error:
        LOGGER.error("Website snapshot could not be read (%s)", type(error).__name__)
        return False
    try:
        incidents = read_incident_overview(settings.incident_database_path, now=now, window="24h")
    except (OSError, sqlite3.Error) as error:
        LOGGER.error("Incident database could not be read (%s)", type(error).__name__)
        return False

    max_age = getattr(settings, "snapshot_max_age_seconds", SNAPSHOT_MAX_AGE_SECONDS)
    if not 0 <= now - snapshot.checked_at <= max_age:
        LOGGER.error("Website snapshot is stale or dated in the future")
        return False
    if not 0 <= now - incidents.checked_at <= max_age:
        LOGGER.error("Incident database checkpoint is stale or dated in the future")
        return False

    print(f"Monitor snapshot and incident database are readable and fresh ({len(snapshot.results)} sites).")
    return True


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Telegram bot for Cloudflare and website monitoring")
    checks = parser.add_mutually_exclusive_group()
    checks.add_argument("--check-config", action="store_true", help="validate local bot configuration and exit")
    checks.add_argument(
        "--check-monitor-state", action="store_true", help="validate configuration and read current monitor state",
    )
    args = parser.parse_args(argv)
    configure_logging()
    try:
        settings = Settings.load()
    except ConfigurationError as error:
        LOGGER.error("Bot configuration is invalid: %s", error)
        return 1
    except OSError as error:
        LOGGER.error("Bot configuration could not be loaded (%s)", type(error).__name__)
        return 1

    if args.check_config:
        print("Bot configuration is valid.")
        return 0
    if args.check_monitor_state:
        return 0 if check_monitor_state(settings) else 1

    settings.runtime_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    if settings.watchdog_threshold and settings.watchdog_state_path is not None:
        settings.watchdog_state_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    application = build_application(settings)
    application.run_polling(drop_pending_updates=True, bootstrap_retries=3)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
