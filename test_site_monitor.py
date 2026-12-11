import json
import os
from pathlib import Path
import stat
import subprocess
import tempfile
import textwrap
import time
import unittest


DIRECT = "https://example.com"
ONION = f"http://{'a' * 56}.onion"
ROOT = Path(__file__).resolve().parent


class SiteMonitorTests(unittest.TestCase):
    def setUp(self):
        fixture = tempfile.TemporaryDirectory()
        self.addCleanup(fixture.cleanup)
        self.directory = Path(fixture.name)
        self.alerts = self.directory / "alerts.jsonl"
        self.sites = self.directory / "sites.txt"
        self.snapshot = self.directory / "state" / "sites.tsv"
        self.sites.write_text(f"# Test URLs\n{DIRECT}\n{ONION}\n{ONION}\n")
        curl = self.directory / "curl"
        curl.write_text(textwrap.dedent('''\
            #!/usr/bin/env python3
            import json
            import os
            import sys

            args = sys.argv[1:]
            if '--config' in args:
                assert all('synthetic' not in arg for arg in args)
                config = [json.loads(line.split(' = ', 1)[1]) for line in sys.stdin]
                assert config[0].endswith('/bot1:synthetic/sendMessage')
                assert config[1] == 'chat_id=42'
                if os.environ['MONITOR_TEST_SEND_FAILURE'] == '1':
                    sys.exit(22)
                with open(os.environ['MONITOR_TEST_ALERTS'], 'a') as stream:
                    stream.write(json.dumps(config[2].removeprefix('text=')) + '\\n')
                with open(args[args.index('--output') + 1], 'w') as stream:
                    json.dump({'ok': True}, stream)
                print('200', end='')
            else:
                via_tor = args[-1].endswith('.onion')
                assert ('--socks5-hostname' in args) == via_tor
                if via_tor:
                    assert args[args.index('--socks5-hostname') + 1] == '127.0.0.1:19050'
                status = os.environ['MONITOR_TEST_TOR' if via_tor else 'MONITOR_TEST_DIRECT']
                print(status, end='')
                if status == '000':
                    sys.exit(28)
            '''))
        curl.chmod(0o700)

    def run_monitor(self, script="check_sites.sh", *, tor="200", direct="200", send_failure=False, snapshot_mode="0600", probe_only=False):
        self.alerts.write_text("")
        env = dict(
            os.environ,
            PATH=f"{self.directory}:{os.environ['PATH']}",
            BOT_TOKEN="" if probe_only else "1:synthetic",
            CHAT_ID="" if probe_only else "42",
            MONITOR_ENV_FILE=str(self.directory / "missing.env"),
            MONITOR_SITES_FILE=str(self.sites),
            MONITOR_STATE_DIR=str(self.directory / "state"),
            MONITOR_SNAPSHOT_MODE=snapshot_mode,
            MONITOR_TOR_PROXY="127.0.0.1:19050",
            MONITOR_TEST_TOR=tor,
            MONITOR_TEST_DIRECT=direct,
            MONITOR_TEST_ALERTS=str(self.alerts),
            MONITOR_TEST_SEND_FAILURE=str(int(send_failure)),
        )
        command = ["bash", str(ROOT / script)]
        if probe_only:
            command.append("--probe-only")
        completed = subprocess.run(command, env=env, capture_output=True, text=True, timeout=15)
        messages = [json.loads(line) for line in self.alerts.read_text().splitlines()]
        return completed, messages

    def test_tor_failure_requires_three_consecutive_checks(self):
        for result in ("000", "000", "200", "000", "000"):
            completed, messages = self.run_monitor(tor=result)
            self.assertEqual(completed.returncode, 0, completed.stderr)
            self.assertEqual(messages, [])
        completed, messages = self.run_monitor(tor="000")
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(len(messages), 1)
        self.assertIn(ONION, messages[0])
        self.assertIn("three consecutive checks", messages[0])
        self.assertEqual(self.run_monitor(tor="000")[1], [])

    def test_telegram_failure_retries_without_waiting_for_cooldown(self):
        completed, messages = self.run_monitor(direct="503", send_failure=True)
        self.assertEqual(completed.returncode, 1, completed.stderr)
        self.assertEqual(messages, [])
        completed, messages = self.run_monitor(direct="503")
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(len(messages), 1)
        self.assertIn("HTTP 503", messages[0])
        self.assertEqual(self.run_monitor(direct="503")[1], [])

    def test_recovery_retries_after_delivery_error(self):
        self.assertIn("HTTP 503", self.run_monitor(direct="503")[1][0])
        completed, messages = self.run_monitor(send_failure=True)
        self.assertEqual(completed.returncode, 1, completed.stderr)
        self.assertEqual(messages, [])
        completed, messages = self.run_monitor()
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(len(messages), 1)
        self.assertIn("Site recovered after", messages[0])
        self.assertIn(DIRECT, messages[0])
        self.assertIn("HTTP 200", messages[0])
        self.assertEqual(self.run_monitor()[1], [])

    def test_heartbeat_reports_distinct_sites_and_transport_failure(self):
        completed, messages = self.run_monitor("heartbeat.sh", tor="000")
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(len(messages), 1)
        self.assertIn(f"{DIRECT} — HTTP 200", messages[0])
        self.assertIn(f"{ONION} — no HTTP response", messages[0])
        self.assertEqual(messages[0].count(ONION), 1)
        self.assertIn("Heartbeat delivered for 2 sites.", completed.stdout)

    def test_checker_writes_snapshot_and_heartbeat_reuses_it(self):
        completed, messages = self.run_monitor(tor="000")
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(messages, [])
        header, *results = self.snapshot.read_text().splitlines()
        version, checked_at = header.split("\t")
        self.assertEqual(version, "v1")
        self.assertLessEqual(abs(time.time() - int(checked_at)), 5)
        self.assertEqual(results, [f"200\t{DIRECT}", f"000\t{ONION}"])
        self.assertEqual(stat.S_IMODE(self.snapshot.stat().st_mode), 0o600)

        completed, messages = self.run_monitor("heartbeat.sh", direct="503", tor="200")
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertIn(f"{DIRECT} — HTTP 200", messages[0])
        self.assertIn(f"{ONION} — no HTTP response", messages[0])

        completed, _ = self.run_monitor(tor="200")
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertIn(f"200\t{ONION}\n", self.snapshot.read_text())
        self.assertEqual(list(self.snapshot.parent.glob(".sites.tsv.*")), [])

    def test_probe_only_prints_results_without_persistent_state_or_alerts(self):
        completed, messages = self.run_monitor(probe_only=True, direct="503", tor="000")
        self.assertEqual(completed.returncode, 0, completed.stderr)
        header, *results = completed.stdout.splitlines()
        self.assertRegex(header, r"^v1\t[0-9]+$")
        self.assertEqual(results, [f"503\t{DIRECT}", f"000\t{ONION}"])
        self.assertEqual(messages, [])
        self.assertFalse(self.snapshot.parent.exists())

    def test_heartbeat_probes_when_snapshot_does_not_match(self):
        self.snapshot.parent.mkdir()
        for timestamp, rows in (
            (int(time.time()) - 181, f"200\t{DIRECT}\n200\t{ONION}\n"),
            (int(time.time()), f"200\t{DIRECT}\n"),
            (int(time.time()), f"malformed\t{DIRECT}\n200\t{ONION}\n"),
        ):
            with self.subTest(timestamp=timestamp, snapshot_rows=rows):
                self.snapshot.write_text(f"v1\t{timestamp}\n{rows}")
                completed, messages = self.run_monitor("heartbeat.sh", direct="503")
                self.assertEqual(completed.returncode, 0, completed.stderr)
                self.assertIn(f"{DIRECT} — HTTP 503", messages[0])

    def test_snapshot_can_be_shared_with_a_group_only(self):
        completed, _ = self.run_monitor(snapshot_mode="0640")
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(stat.S_IMODE(self.snapshot.stat().st_mode), 0o640)
        self.assertEqual(stat.S_IMODE((self.snapshot.parent / "incidents.sqlite3").stat().st_mode), 0o640)
        previous = self.snapshot.read_text()
        completed, _ = self.run_monitor(snapshot_mode="0666")
        self.assertEqual(completed.returncode, 1, completed.stderr)
        self.assertEqual(self.snapshot.read_text(), previous)

    def test_url_credentials_are_rejected_before_probing(self):
        self.sites.write_text("https://user:pass@example.com/\n")
        completed, messages = self.run_monitor()
        self.assertEqual(completed.returncode, 1, completed.stderr)
        self.assertIn("omit credentials", completed.stderr)
        self.assertEqual(messages, [])


if __name__ == "__main__":
    unittest.main()
