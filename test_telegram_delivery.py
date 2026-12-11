import json
import os
import shutil
import subprocess
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs


ROOT = Path(__file__).resolve().parent


class TelegramDeliveryTests(unittest.TestCase):
    def deliver(self, responses):
        requests = []
        curl = shutil.which('curl')
        self.assertIsNotNone(curl)

        class TelegramFixture(BaseHTTPRequestHandler):
            def do_POST(self):
                requests.append(parse_qs(self.rfile.read(int(self.headers['Content-Length'])).decode('ascii')))
                status, payload = responses[len(requests) - 1]
                self.send_response(status)
                self.send_header('Content-Type', 'application/json')
                if status == 429:
                    self.send_header('Retry-After', '1')
                self.end_headers()
                self.wfile.write(json.dumps(payload).encode('utf-8'))

            def log_message(self, *_):
                pass

        with tempfile.TemporaryDirectory() as name, ThreadingHTTPServer(('127.0.0.1', 0), TelegramFixture) as server:
            directory = Path(name)
            wrapper = directory / 'curl'
            wrapper.write_text('''#!/usr/bin/env python3
import json
import os
import subprocess
import sys

config = sys.stdin.read().splitlines(keepends=True)
assert config[0].startswith('url = "https://api.telegram.org/bot1:synthetic/')
config[0] = 'url = ' + json.dumps(os.environ['MONITOR_TEST_API']) + '\\n'
raise SystemExit(subprocess.run([os.environ['MONITOR_TEST_CURL'], *sys.argv[1:]], input=''.join(config), text=True).returncode)
''')
            wrapper.chmod(0o700)
            thread = threading.Thread(target=server.serve_forever)
            thread.start()
            try:
                env = dict(
                    os.environ, PATH=f'{directory}:{os.environ["PATH"]}', TMPDIR=name,
                    BOT_TOKEN='1:synthetic', CHAT_ID='42', NO_PROXY='127.0.0.1',
                    MONITOR_TEST_CURL=curl, MONITOR_TEST_API=f'http://127.0.0.1:{server.server_port}/message',
                )
                execution = subprocess.run(
                    ['bash', '-c', 'source "$1"; send_telegram "$2" 3', 'test',
                     str(ROOT / 'monitor_common.sh'), 'Heartbeat\n✅ example.com'],
                    env=env, capture_output=True, timeout=15, text=True,
                )
                self.assertEqual(list(directory.iterdir()), [wrapper])
            finally:
                server.shutdown()
                thread.join()
        return execution, requests

    def test_real_curl_retries_rate_limited_heartbeat_and_checks_success(self):
        result, requests = self.deliver([(429, {'ok': False}), (200, {'ok': True})])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(requests, [{'chat_id': ['42'], 'text': ['Heartbeat\n✅ example.com']}] * 2)

    def test_curl_does_not_retry_permanent_http_error(self):
        result, requests = self.deliver([(403, {'ok': False, 'description': 'private response details'})])
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual(len(requests), 1)
        self.assertIn('HTTP 403, curl exit 0', result.stderr)
        self.assertNotIn('private response details', result.stderr)

    def test_http_success_without_telegram_confirmation_is_reported_as_failure(self):
        result, requests = self.deliver([(200, {'ok': False})])
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual(len(requests), 1)
        self.assertIn('did not confirm delivery (HTTP 200)', result.stderr)
