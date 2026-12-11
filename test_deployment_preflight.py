import io
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import cf_analytics_bot as bot
from site_incidents import INCIDENT_DB, observe
from site_status import SiteResult, SiteSnapshot


NOW = 1_800_000_000
SITE = "https://example.com"


class DeploymentPreflightTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.state = Path(directory.name)
        self.snapshot = self.state / "sites.tsv"
        self.settings = SimpleNamespace(
            site_snapshot_path=self.snapshot,
            incident_database_path=self.state / INCIDENT_DB,
        )

    def preflight(self, switch):
        stdout = io.StringIO()
        with (
            patch.object(bot.Settings, "load", return_value=self.settings),
            patch.object(bot, "configure_logging"),
            patch.object(bot.time, "time", return_value=NOW),
            patch.object(bot, "build_application") as build,
            redirect_stdout(stdout),
        ):
            result = bot.main([switch])
        build.assert_not_called()
        return result, stdout.getvalue()

    def test_config_preflight_only_needs_valid_settings(self):
        self.assertEqual(self.preflight("--check-config"), (0, "Bot configuration is valid.\n"))
        self.assertEqual(list(self.state.iterdir()), [])

    def test_monitor_preflight_requires_fresh_readable_state(self):
        with self.assertLogs(bot.LOGGER, level="ERROR"):
            self.assertEqual(self.preflight("--check-monitor-state")[0], 1)
        self.assertEqual(list(self.state.iterdir()), [])

        self.snapshot.write_text(f"v1\t{NOW}\n200\t{SITE}\n")
        observe(self.state, SiteSnapshot(NOW, (SiteResult(SITE, "200"),)))
        result, output = self.preflight("--check-monitor-state")
        self.assertEqual(result, 0)
        self.assertIn("readable and fresh (1 sites)", output)

        self.snapshot.write_text(f"v1\t{NOW - 181}\n200\t{SITE}\n")
        with self.assertLogs(bot.LOGGER, level="ERROR"):
            self.assertEqual(self.preflight("--check-monitor-state")[0], 1)

    def test_monitor_preflight_detects_stale_incident_checkpoint(self):
        self.snapshot.write_text(f"v1\t{NOW}\n200\t{SITE}\n")
        observe(self.state, SiteSnapshot(NOW - 181, (SiteResult(SITE, "200"),)))
        with self.assertLogs(bot.LOGGER, level="ERROR") as errors:
            self.assertEqual(self.preflight("--check-monitor-state")[0], 1)
        self.assertIn("Incident database checkpoint is stale", errors.output[0])
