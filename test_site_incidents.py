import sqlite3
import tempfile
import unittest
from contextlib import closing
from hashlib import sha256
from pathlib import Path

from site_incidents import ALERT_COOLDOWN, INCIDENT_DB, mark_delivered, observe
from site_status import SiteResult, SiteSnapshot


NOW = 1_800_000_000
SITE = "https://example.com"
OTHER = "https://other.example.com"
ONION = f"http://{'a' * 56}.onion"


class SiteIncidentTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.state = Path(directory.name)

    def check(self, offset, *results):
        snapshot = SiteSnapshot(NOW + offset, tuple(SiteResult(*result) for result in results))
        return observe(self.state, snapshot)

    def deliver(self, notice):
        mark_delivered(self.state, notice.id, notice.kind, notice.timestamp)

    def test_recovery_uses_observed_duration_and_closes_incident(self):
        failure, = self.check(0, (SITE, "503"))
        self.deliver(failure)
        self.assertEqual(self.check(60, (SITE, "504")), [])
        recovery, = self.check(7 * 60, (SITE, "200"))
        self.assertEqual(recovery.id, failure.id)
        self.assertEqual(recovery.kind, "recovery")
        self.assertIn("7m 0s", recovery.message)
        retry, = self.check(8 * 60, (SITE, "200"))
        self.assertEqual(retry.message, recovery.message)
        self.deliver(retry)
        self.assertEqual(self.check(9 * 60, (SITE, "200")), [])
        another, = self.check(10 * 60, (SITE, "503"))
        self.assertNotEqual(another.id, failure.id)

    def test_never_sends_recovery_for_an_unsent_failure(self):
        self.check(0, (SITE, "503"))
        self.assertEqual(self.check(60, (SITE, "200")), [])
        with closing(sqlite3.connect(self.state / INCIDENT_DB)) as db:
            self.assertEqual(db.execute("SELECT end_reason FROM incidents").fetchall(), [("recovered",)])

    def test_tor_incident_counts_from_first_failed_probe(self):
        self.assertEqual(self.check(0, (ONION, "000")), [])
        self.assertEqual(self.check(60, (ONION, "200")), [])
        self.assertEqual(self.check(120, (ONION, "000")), [])
        self.assertEqual(self.check(180, (ONION, "000")), [])
        failure, = self.check(240, (ONION, "000"))
        self.deliver(failure)
        recovery, = self.check(300, (ONION, "200"))
        self.assertIn("3m 0s", recovery.message)

    def test_removing_site_does_not_send_recovery(self):
        failure, = self.check(0, (SITE, "503"), (OTHER, "200"))
        self.deliver(failure)
        self.assertEqual(self.check(60, (OTHER, "200")), [])
        with closing(sqlite3.connect(self.state / INCIDENT_DB)) as db:
            self.assertEqual(db.execute("SELECT end_reason FROM incidents").fetchall(), [("removed",)])
            self.assertEqual(db.execute("SELECT checked_at FROM monitor_state").fetchone(), (NOW + 60,))

    def test_imports_legacy_cooldown_and_tor_streak(self):
        alert = self.state / (sha256(SITE.encode()).hexdigest() + ".alert")
        alert.write_text(f"{NOW - 60}\n")
        streak = self.state / (sha256(ONION.encode()).hexdigest() + ".tor")
        streak.write_text("2\n")
        failure, = self.check(0, (SITE, "503"), (ONION, "000"))
        self.assertIn(ONION, failure.message)
        self.deliver(failure)
        self.assertEqual(self.check(60, (SITE, "503"), (ONION, "000")), [])
        reminder, = self.check(ALERT_COOLDOWN - 60, (SITE, "503"), (ONION, "000"))
        self.assertIn(SITE, reminder.message)

    def test_imports_hostname_and_path_based_legacy_markers(self):
        health_url = f"{SITE}/health/live"
        alert = self.state / "example.com_health_live"
        alert.write_text(f"{NOW - 120}\n")
        streak = self.state / f".tor-failures-{'a' * 56}.onion"
        streak.write_text("1\n")
        self.assertEqual(self.check(0, (health_url, "503"), (ONION, "000")), [])
        failure, = self.check(60, (health_url, "503"), (ONION, "000"))
        self.assertIn(ONION, failure.message)
        self.deliver(failure)

        reminder, = self.check(ALERT_COOLDOWN - 120, (health_url, "503"), (ONION, "000"))
        self.assertIn(health_url, reminder.message)
        self.assertEqual(alert.read_text(), f"{NOW - 120}\n")
        self.assertEqual(streak.read_text(), "1\n")

    def test_batches_pending_notifications_without_losing_them(self):
        results = [(f"https://site-{index}.example.com", "503") for index in range(25)]
        batch = self.check(0, *results)
        self.assertEqual(len(batch), 20)
        for notice in batch:
            self.deliver(notice)
        remainder = self.check(60, *results)
        self.assertEqual(len(remainder), 5)
        self.assertFalse({notice.id for notice in batch} & {notice.id for notice in remainder})
