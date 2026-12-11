import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import cf_analytics_bot as bot
from site_incident_view import format_incident_overview, read_active_incidents, read_incident_overview
from site_incidents import INCIDENT_DB, observe
from site_status import SiteResult, SiteSnapshot


NOW = 1_800_000_000
RECOVERED = "https://recovered.example.com"
REMOVED = "https://removed.example.com"
ACTIVE = "https://active.example.com"


class IncidentViewTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.state = Path(directory.name)
        self.database = self.state / INCIDENT_DB

    def check(self, offset, *results):
        return observe(self.state, SiteSnapshot(NOW + offset, tuple(SiteResult(*pair) for pair in results)))

    def populate(self):
        self.check(-2 * 86400 - 420, (RECOVERED, "503"))
        self.check(-2 * 86400, (RECOVERED, "200"))
        self.check(-600, (RECOVERED, "200"), (REMOVED, "503"))
        self.check(-420, (RECOVERED, "200"), (REMOVED, "503"), (ACTIVE, "503"))
        self.check(-300, (RECOVERED, "200"), (ACTIVE, "503"))

    def test_windows_include_open_incidents_and_distinguish_removals(self):
        self.populate()
        self.assertEqual(read_active_incidents(self.database), {ACTIVE: NOW - 420})
        daily = read_incident_overview(self.database, now=NOW, window="24h")
        self.assertEqual((daily.active_count, daily.recovered_count, daily.removed_count), (1, 0, 1))
        weekly = read_incident_overview(self.database, now=NOW, window="7d")
        self.assertEqual((weekly.active_count, weekly.recovered_count, weekly.removed_count), (1, 1, 1))
        report = format_incident_overview(weekly, now=NOW, window="7d")
        self.assertIn(f"{ACTIVE} — HTTP 503 · incident de 2m 0s", report)
        self.assertIn(f"{REMOVED} — scos din monitorizare", report)
        self.assertIn("după 7m 0s (HTTP 200)", report)
        self.assertIn("Datele nu sunt recente", report)
        self.assertLess(report.index(ACTIVE), report.index(RECOVERED))

    def test_opening_missing_history_does_not_create_database(self):
        with self.assertRaises(FileNotFoundError):
            read_incident_overview(self.database, now=NOW, window="24h")
        self.assertFalse(self.database.exists())

    async def test_keyboard_and_incidents_command_read_history(self):
        self.populate()
        reply = AsyncMock()
        settings = SimpleNamespace(allowed_chat_id=1234, incident_database_path=self.database)
        context = SimpleNamespace(application=SimpleNamespace(bot_data={"settings": settings}), args=None)
        update = SimpleNamespace(
            effective_chat=SimpleNamespace(type="private", id=1234),
            effective_user=SimpleNamespace(id=1234),
            effective_message=SimpleNamespace(text="🕓 Incidente", reply_text=reply),
        )
        self.assertTrue(any("🕓 Incidente" in row for row in bot.MENU_BUTTONS))
        with patch.object(bot.time, "time", return_value=NOW):
            await bot.handle_text(update, context)
            self.assertIn("istoric 24h", reply.await_args.args[0])
            context.args = ["7d"]
            await bot.incidents(update, context)
            self.assertIn("istoric 7d", reply.await_args.args[0])
        context.args = ["60d"]
        await bot.incidents(update, context)
        self.assertIn("/incidents 30d", reply.await_args.args[0])

        reply.reset_mock()
        update.effective_chat.type = "group"
        await bot.incidents(update, context)
        reply.assert_not_awaited()
