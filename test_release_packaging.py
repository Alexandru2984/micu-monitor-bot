import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from scripts.stage_release import stage_release


ROOT = Path(__file__).resolve().parent


class ReleasePackagingTests(unittest.TestCase):
    def test_isolated_release_contains_importable_runtime_modules(self):
        with tempfile.TemporaryDirectory() as directory:
            release = Path(directory) / "release"
            stage_release(release)
            expected = {
                path.name for path in ROOT.glob("*.py")
                if not path.name.startswith("test_")
            }
            self.assertEqual({path.name for path in (release / "bot").glob("*.py")}, expected)
            self.assertEqual(
                {path.name for path in (release / "scripts").glob("*.py")},
                {"site_incidents.py", "site_status.py"},
            )

            for payload, modules in (
                ("bot", sorted(Path(name).stem for name in expected)),
                ("scripts", ["site_incidents", "site_status"]),
            ):
                target = release / payload
                for name in ("check_sites.sh", "heartbeat.sh", "monitor_common.sh"):
                    self.assertTrue(os.access(target / name, os.X_OK))
                # Import from the packaged directory without access to the
                # source checkout through PYTHONPATH or the user site.
                code = (
                    "import importlib, pathlib, sys; "
                    "root = pathlib.Path.cwd(); "
                    "modules = [importlib.import_module(name) for name in sys.argv[1:]]; "
                    "assert all(pathlib.Path(m.__file__).parent == root for m in modules)"
                )
                result = subprocess.run(
                    [sys.executable, "-B", "-E", "-s", "-c", code, *modules],
                    cwd=target,
                    env={**os.environ, "MPLCONFIGDIR": str(Path(directory) / "mpl")},
                    text=True,
                    capture_output=True,
                    timeout=30,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
