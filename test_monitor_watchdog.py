import stat
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from telegram.error import TimedOut

import cf_analytics_bot as bot
from monitor_watchdog import WatchdogState, read_watchdog_state


NOW = 1_800_000_000


class MonitorWatchdogTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.directory = Path(directory.name)
        self.snapshot = self.directory / "sites.tsv"
        self.state = self.directory / "monitor-watchdog.json"
        self.settings = SimpleNamespace(
            allowed_chat_id=1234,
            runtime_dir=self.directory,
            watchdog_threshold=300,
            watchdog_state_path=self.state,
            site_snapshot_path=self.snapshot,
        )
        self.send = AsyncMock()

    def write_snapshot(self, checked_at):
        self.snapshot.write_text(f"v1\t{checked_at}\n200\thttps://example.com\n")

    async def check(self, now):
        context = SimpleNamespace(
            application=SimpleNamespace(bot_data={"settings": self.settings}),
            bot=SimpleNamespace(send_message=self.send),
        )
        with patch.object(bot.time, "time", return_value=now):
            await bot.check_monitor_watchdog(context)

    async def test_stalled_snapshot_alert_and_recovery_persist_across_contexts(self):
        self.write_snapshot(NOW - 300)
        await self.check(NOW)
        await self.check(NOW + 60)
        self.send.assert_awaited_once()
        self.assertIn("acum 5m 0s", self.send.await_args.kwargs["text"])
        self.assertEqual(read_watchdog_state(self.state, self.snapshot), WatchdogState(NOW - 300, True))
        self.assertEqual(stat.S_IMODE(self.state.stat().st_mode), 0o600)

        self.write_snapshot(NOW + 100)
        await self.check(NOW + 120)
        await self.check(NOW + 180)
        self.assertEqual(self.send.await_count, 2)
        self.assertIn("publică din nou", self.send.await_args.kwargs["text"])
        self.assertEqual(read_watchdog_state(self.state, self.snapshot), WatchdogState())

    async def test_missing_snapshot_waits_and_a_brief_gap_stays_silent(self):
        await self.check(NOW)
        await self.check(NOW + 180)
        self.send.assert_not_awaited()
        self.write_snapshot(NOW + 200)
        await self.check(NOW + 240)
        self.send.assert_not_awaited()

        self.snapshot.unlink()
        await self.check(NOW + 300)
        await self.check(NOW + 600)
        self.send.assert_awaited_once()
        self.assertIn("lipsește", self.send.await_args.kwargs["text"])

    async def test_telegram_failure_retries_outage_and_recovery(self):
        self.write_snapshot(NOW - 600)
        self.send.side_effect = TimedOut()
        with self.assertLogs(bot.LOGGER, level="WARNING"):
            await self.check(NOW)
        self.assertFalse(read_watchdog_state(self.state, self.snapshot).notified)

        self.send.side_effect = None
        await self.check(NOW + 60)
        self.assertTrue(read_watchdog_state(self.state, self.snapshot).notified)

        self.write_snapshot(NOW + 120)
        self.send.side_effect = TimedOut()
        with self.assertLogs(bot.LOGGER, level="WARNING"):
            await self.check(NOW + 120)
        self.assertTrue(read_watchdog_state(self.state, self.snapshot).notified)

        self.send.side_effect = None
        await self.check(NOW + 180)
        self.assertEqual(self.send.await_count, 4)
        self.assertEqual(read_watchdog_state(self.state, self.snapshot), WatchdogState())

    async def test_invalid_snapshot_uses_the_same_debounce(self):
        self.snapshot.write_text("invalid\n")
        await self.check(NOW)
        await self.check(NOW + 299)
        self.send.assert_not_awaited()
        await self.check(NOW + 300)
        self.send.assert_awaited_once()
        self.assertIn("invalid", self.send.await_args.kwargs["text"])

    async def test_watchdog_job_only_registers_when_enabled(self):
        settings = SimpleNamespace(
            bot_token="12345678:" + "X" * 35,
            cloudflare_api_token="Y" * 40,
            cloudflare_zone_id="a" * 32,
            watchdog_threshold=0,
        )
        self.assertFalse(bot.build_application(settings).job_queue.get_jobs_by_name("monitor-watchdog"))
        settings.watchdog_threshold = 300
        (job,) = bot.build_application(settings).job_queue.get_jobs_by_name("monitor-watchdog")
        self.assertIs(job.callback, bot.check_monitor_watchdog)
