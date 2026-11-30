"""OpenCode compatibility record: which plugin API the guard targets.

The guard implements the OpenCode 1.x plugin API (``tool.execute.before`` /
``tool.execute.after``). OpenCode 2 uses a newer plugin API and needs its own
check. This test records the installed CLI version and statically asserts the
guard still speaks the 1.x API, so a major-version upgrade fails loudly here
instead of silently unloading the guard.
"""

import pathlib
import re
import shutil
import subprocess
import unittest

SOURCE = pathlib.Path(__file__).resolve().parents[2]
PLUGIN = SOURCE / "opencode" / "credential-guard.ts"
OPENCODE = shutil.which("opencode")


class OpenCodeCompatTest(unittest.TestCase):
    def test_plugin_targets_v1_api(self):
        text = PLUGIN.read_text()
        self.assertIn("tool.execute.before", text)
        self.assertIn("tool.execute.after", text)
        # OpenCode 2 renamed these hooks; if both APIs appear, the compat
        # story needs an update, not a silent pass.
        self.assertNotIn("tool.execute.v2", text)

    @unittest.skipUnless(OPENCODE, "opencode is not on PATH")
    def test_installed_version_is_recorded(self):
        result = subprocess.run([OPENCODE, "--version"], text=True,
                                capture_output=True, timeout=15)
        version = (result.stdout + result.stderr).strip()
        match = re.search(r"(\d+)\.(\d+)\.(\d+)", version)
        self.assertIsNotNone(match, f"could not parse version from: {version!r}")
        major = int(match.group(1))
        print(f"\ninstalled opencode: {version} (major={major})")
        if major >= 2:
            self.fail("OpenCode 2.x detected: the 1.x plugin needs a dedicated compat pass")


if __name__ == "__main__":
    unittest.main()
