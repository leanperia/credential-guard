"""Exercise the Antigravity installer against disposable checkout and config paths."""

import json
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest


SOURCE = Path(__file__).resolve().parents[2]
ANTIGRAVITY_FILES = (
    Path("antigravity") / "plugin.json",
    Path("antigravity") / "hooks.json",
    Path("antigravity") / "run_guard.py",
    Path("antigravity") / "install.py",
    Path("credential_guard.py"),
)
INSTALLER = Path("antigravity") / "install.py"


class AntigravityInstallerTest(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory(prefix="agy-install-")
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.checkout = self.root / "checkout with spaces"
        (self.checkout / "antigravity").mkdir(parents=True)
        for path in ANTIGRAVITY_FILES:
            shutil.copy2(SOURCE / path, self.checkout / path)
        self.home = self.root / "isolated home"
        self.home.mkdir()

    def invoke(self, *args, config=None):
        environment = {"HOME": str(self.home)}
        if config is not None:
            environment["ANTIGRAVITY_CONFIG_DIR"] = str(config)
        return subprocess.run(
            [sys.executable, str(self.checkout / INSTALLER), *args],
            cwd=self.root, env=environment, text=True, capture_output=True, timeout=15,
        )

    def test_check_missing_is_read_only_then_install_uses_gemini_config(self):
        config = self.home / ".gemini" / "config"
        self.assertNotEqual(self.invoke("--check").returncode, 0)
        self.assertFalse(config.exists())

        result = self.invoke()
        self.assertEqual(result.returncode, 0, result.stderr)
        dest = config / "plugins" / "credential-guard"
        self.assertTrue(dest.is_dir() and not dest.is_symlink())
        self.assertEqual(self.invoke("--check").returncode, 0)

        # Verify the generated hooks.json command actually executes against the checkout with spaces.
        hooks = json.loads((dest / "hooks.json").read_text())
        command = hooks["credential-guard"]["PreToolUse"][0]["hooks"][0]["command"]
        payload = json.dumps({
            "hookEventName": "PreToolUse",
            "cwd": str(self.root),
            "toolCall": {"name": "read_file", "args": {"Path": str(self.root / ".env")}},
        })
        proc = subprocess.run(
            ["sh", "-c", command],
            input=payload, cwd=str(dest), env={"PATH": "/usr/bin:/bin", "HOME": str(self.home)},
            text=True, capture_output=True, timeout=15,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(json.loads(proc.stdout)["decision"], "deny")

    def test_workspace_install_and_idempotency(self):
        workspace = self.root / "sample workspace"
        workspace.mkdir()
        dest = workspace / ".agents" / "plugins" / "credential-guard"

        self.assertNotEqual(self.invoke("--workspace", str(workspace), "--check").returncode, 0)
        result = self.invoke("--workspace", str(workspace))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(dest.is_dir() and not dest.is_symlink())
        original = (dest / "hooks.json").stat()

        for args in (("--workspace", str(workspace), "--check"), ("--workspace", str(workspace))):
            result = self.invoke(*args)
            self.assertEqual(result.returncode, 0, result.stderr)
            current = (dest / "hooks.json").stat()
            self.assertEqual(current.st_ino, original.st_ino)
            self.assertEqual(current.st_mtime_ns, original.st_mtime_ns)

    def test_existing_destinations_are_preserved(self):
        other = self.root / "other plugin"
        other.mkdir()
        missing = self.root / "missing plugin"
        for kind, target in (("directory", None), ("unrelated", other), ("dangling", missing)):
            with self.subTest(kind=kind):
                config = self.root / kind
                dest = config / "plugins" / "credential-guard"
                dest.parent.mkdir(parents=True)
                if target is None:
                    dest.mkdir()
                    (dest / "marker.txt").write_text("existing\n")
                else:
                    dest.symlink_to(target, target_is_directory=True)

                for args in (("--check",), ()):
                    result = self.invoke(*args, config=config)
                    self.assertNotEqual(result.returncode, 0)
                    if target is None:
                        self.assertFalse(dest.is_symlink())
                        self.assertEqual((dest / "marker.txt").read_text(), "existing\n")
                    else:
                        self.assertEqual(dest.readlink(), target)


if __name__ == "__main__":
    unittest.main()
