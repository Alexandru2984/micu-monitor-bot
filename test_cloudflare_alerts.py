import unittest
from datetime import datetime, timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

from telegram.error import TimedOut

import cf_analytics_bot as bot


HOUR = datetime(2026, 12, 11, 12)


def server_error(host, code=503, path="/"):
    return {"dimensions": {
        "edgeResponseStatus": code,
        "clientRequestHTTPHost": host,
        "clientRequestPath": path,
    }}


class CloudflareAlertTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.client = Mock()
        self.client.traffic.return_value = ([HOUR - timedelta(hours=1), HOUR], [10, 10])
        self.client.recent_server_errors.return_value = []
        self.state = {"cloudflare": self.client, "settings": SimpleNamespace(allowed_chat_id=1234)}
        self.send = AsyncMock()
        self.context = SimpleNamespace(
            application=SimpleNamespace(bot_data=self.state),
            bot=SimpleNamespace(send_message=self.send),
        )

    async def test_spike_is_delivered_once_per_cloudflare_hour(self):
        self.client.traffic.return_value = ([HOUR - timedelta(hours=1), HOUR], [10, 80])
        self.send.side_effect = TimedOut()
        with self.assertLogs(bot.LOGGER, level="WARNING"):
            await bot.check_alerts(self.context)
        self.assertNotIn("last_spike", self.state)

        self.send.side_effect = None
        await bot.check_alerts(self.context)
        self.assertEqual(self.state["last_spike"], HOUR)
        self.client.traffic.return_value[1][-1] = 100
        await bot.check_alerts(self.context)
        self.assertEqual(self.send.await_count, 2)

        next_hour = HOUR + timedelta(hours=1)
        self.client.traffic.return_value = ([HOUR, next_hour], [20, 200])
        await bot.check_alerts(self.context)
        self.assertEqual(self.send.await_count, 3)
        self.assertEqual(self.state["last_spike"], next_hour)

    async def test_5xx_groups_batch_dedupe_and_alert_when_they_recur(self):
        first = server_error("a.example.com", path="/alpha")
        second = server_error("b.example.com", 502, "/beta")
        self.client.recent_server_errors.return_value = [first, second, first]
        self.send.side_effect = TimedOut()
        with self.assertLogs(bot.LOGGER, level="WARNING"):
            await bot.check_alerts(self.context)
        self.assertEqual(self.state["notified_5xx"], set())
        self.send.side_effect = None
        await bot.check_alerts(self.context)
        text = self.send.await_args.kwargs["text"]
        self.assertEqual(text.count("a.example.com"), 1)
        self.assertEqual(text.count("b.example.com"), 1)

        self.client.recent_server_errors.return_value = [second, first]
        await bot.check_alerts(self.context)
        self.client.recent_server_errors.return_value = [second]
        await bot.check_alerts(self.context)
        self.assertEqual(self.send.await_count, 2)

        self.client.recent_server_errors.return_value = [first, second]
        await bot.check_alerts(self.context)
        self.assertEqual(self.send.await_count, 3)
        self.assertIn("a.example.com", self.send.await_args.kwargs["text"])
        self.assertNotIn("b.example.com", self.send.await_args.kwargs["text"])

    async def test_traffic_failure_does_not_skip_5xx_query(self):
        self.client.traffic.side_effect = bot.UpstreamError("unexpected upstream failure")
        self.client.recent_server_errors.return_value = [server_error("b.example.com")]
        with self.assertLogs(bot.LOGGER, level="WARNING"):
            await bot.check_alerts(self.context)
        self.send.assert_awaited_once()
        self.assertIn("HTTP 503 — b.example.com", self.send.await_args.kwargs["text"])
