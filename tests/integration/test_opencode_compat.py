"""OpenCode version and static API declaration checks.

These are not behavioral compatibility tests and cannot detect every 1.x hook
contract change. ``test_opencode_live.py`` is the behavioral check for the
supported host; this module only records the major version and declarations.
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
    def test_plugin_declares_v1_hook_names(self):
        text = PLUGIN.read_text()
        self.assertIn("tool.execute.before", text)
        self.assertIn("tool.execute.after", text)
        # A major-version change requires a new behavioral compatibility pass.
        self.assertNotIn("tool.execute.v2", text)

    @unittest.skipUnless(OPENCODE, "opencode is not on PATH")
    def test_installed_major_version_is_supported(self):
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
