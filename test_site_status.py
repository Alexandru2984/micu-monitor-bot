import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import cf_analytics_bot as bot
from site_incidents import INCIDENT_DB, observe
from site_status import (
    REPORT_MAX_UNITS,
    SNAPSHOT_MAX_BYTES,
    SiteResult,
    SiteSnapshot,
    format_site_status,
    read_site_snapshot,
)


class SiteSnapshotTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.snapshot = Path(directory.name) / "sites.tsv"

    def test_orders_errors_before_healthy_results_and_labels_stale_data(self):
        checked_at = 1_800_000_000
        self.snapshot.write_text(
            f"v1\t{checked_at}\n"
            "403\thttps://protected.example.com\n"
            "000\thttps://timeout.example.com\n"
            "503\thttps://unavailable.example.com\n"
            "301\thttps://alias.example.com\n",
            encoding="utf-8",
        )
        snapshot = read_site_snapshot(self.snapshot)
        report = format_site_status(snapshot, now=checked_at + 181)
        self.assertIn("2 OK · ❌ Erori HTTP 1 · ⚠️ 1 fără răspuns", report)
        self.assertIn("Datele nu sunt recente", report)
        self.assertIn("https://timeout.example.com — fără răspuns HTTP", report)
        self.assertLess(report.index("unavailable"), report.index("protected"))
        self.assertNotIn("Datele nu sunt recente", format_site_status(snapshot, now=checked_at))

    def test_rejects_malformed_or_oversized_snapshot(self):
        for contents in (
            b"v2\t1800000000\n200\thttps://example.com\n",
            b"v1\t1800000000\n",
            b"v1\t1800000000\n200\thttps://example.com",
            b"v1\t1800000000\n200\thttps://user:pass@example.com\n",
            b"v1\t1800000000\n200\thttps://example.com\n500\thttps://example.com\n",
            b"v1\t1800000000\n200\thttps://example.com/\xff\n",
            b"x" * (SNAPSHOT_MAX_BYTES + 1),
        ):
            with self.subTest(length=len(contents)):
                self.snapshot.write_bytes(contents)
                with self.assertRaises(ValueError):
                    read_site_snapshot(self.snapshot)

    def test_limits_reply_size_while_retaining_error_count(self):
        results = tuple(
            SiteResult(f"https://site-{index}.example.com/{'🧪' * 200}", "200")
            for index in range(75)
        ) + (SiteResult("https://unavailable.example.com", "503"),)
        snapshot = SiteSnapshot(1_800_000_000, results)
        report = format_site_status(snapshot, now=snapshot.checked_at)
        self.assertLessEqual(len(report.encode("utf-16-le")) // 2, REPORT_MAX_UNITS)
        self.assertIn("Site-uri monitorizate — 76", report)
        self.assertIn("unavailable.example.com — HTTP 503", report)
        self.assertIn("Heartbeat", report)


class SiteCommandTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.snapshot = Path(directory.name) / "sites.tsv"
        settings = SimpleNamespace(
            allowed_chat_id=1234,
            site_snapshot_path=self.snapshot,
            incident_database_path=self.snapshot.with_name(INCIDENT_DB),
        )
        self.context = SimpleNamespace(application=SimpleNamespace(bot_data={"settings": settings}), args=None)
        self.update = SimpleNamespace(
            effective_chat=SimpleNamespace(id=1234, type="private"),
            effective_user=SimpleNamespace(id=1234),
            effective_message=SimpleNamespace(text="🌐 Site-uri", reply_text=AsyncMock()),
        )

    async def test_keyboard_button_displays_saved_results(self):
        self.snapshot.write_text(f"v1\t{int(time.time())}\n200\thttps://example.com\n")
        self.assertTrue(any("🌐 Site-uri" in row for row in bot.MENU_BUTTONS))
        await bot.handle_text(self.update, self.context)
        response = self.update.effective_message.reply_text.await_args
        self.assertIn("https://example.com — HTTP 200", response.args[0])
        self.assertTrue(response.kwargs["link_preview_options"].is_disabled)

    async def test_problems_button_and_case_insensitive_hostname_filter(self):
        self.snapshot.write_text(
            f"v1\t{int(time.time()) - 260}\n"
            "200\thttps://api.example.com\n"
            "503\thttps://broken.example.com\n"
            "000\thttps://timeout.example.org\n"
        )
        self.update.effective_message.text = bot.SITE_PROBLEMS_BUTTON
        await bot.handle_text(self.update, self.context)
        reply = self.update.effective_message.reply_text
        message = reply.await_args.args[0]
        self.assertIn("Verificări cu probleme — 2", message)
        self.assertIn("broken.example.com", message)
        self.assertIn("timeout.example.org", message)
        self.assertNotIn("api.example.com", message)
        self.assertIn("Datele nu sunt recente", message)

        self.update.effective_message.text = "/sites API.EXAMPLE"
        self.context.args = ["API.EXAMPLE"]
        await bot.sites(self.update, self.context)
        self.assertIn("api.example.com", reply.await_args.args[0])
        self.assertNotIn("broken.example.com", reply.await_args.args[0])

        self.context.args = ["missing.example.com"]
        await bot.sites(self.update, self.context)
        self.assertIn("Niciun site găsit", reply.await_args.args[0])

    async def test_sites_displays_duration_as_of_snapshot_time(self):
        checked_at = int(time.time()) - 260
        site = SiteResult("https://example.com", "503")
        observe(self.snapshot.parent, SiteSnapshot(checked_at - 120, (site,)))
        observe(self.snapshot.parent, SiteSnapshot(checked_at, (site,)))
        self.snapshot.write_text(f"v1\t{checked_at}\n503\t{site.url}\n")
        await bot.handle_text(self.update, self.context)
        reply = self.update.effective_message.reply_text.await_args.args[0]
        self.assertIn("HTTP 503 · incident de 2m 0s", reply)
        self.assertIn("Datele nu sunt recente", reply)

    async def test_direct_command_checks_authorization_before_reading(self):
        self.update.effective_user.id = 5678
        with patch.object(bot, "read_site_snapshot") as read:
            await bot.sites(self.update, self.context)
        read.assert_not_called()
        self.update.effective_message.reply_text.assert_not_awaited()

    async def test_missing_and_invalid_snapshot_return_friendly_replies(self):
        reply = self.update.effective_message.reply_text
        await bot.sites(self.update, self.context)
        reply.assert_awaited_once_with("Nu există încă rezultate pentru site-uri.")
        reply.reset_mock()
        self.snapshot.write_text("bad snapshot\n")
        with self.assertLogs(bot.LOGGER, level="WARNING"):
            await bot.sites(self.update, self.context)
        reply.assert_awaited_once_with("Rezultatele pentru site-uri nu sunt disponibile.")

    async def test_application_registers_sites_with_existing_commands(self):
        settings = SimpleNamespace(
            bot_token="12345678:" + "X" * 35,
            cloudflare_api_token="Y" * 40,
            cloudflare_zone_id="a" * 32,
            watchdog_threshold=0,
        )
        application = bot.build_application(settings)
        commands = {
            name: handler.callback
            for handlers in application.handlers.values()
            for handler in handlers
            for name in getattr(handler, "commands", ())
        }
        self.assertIs(commands["sites"], bot.sites)
        self.assertIs(commands["incidents"], bot.incidents)
        self.assertIs(commands["status"], bot.status)
