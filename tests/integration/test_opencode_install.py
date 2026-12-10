"""Exercise the OpenCode installer against disposable checkout and config paths."""

from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest


SOURCE = Path(__file__).resolve().parents[2]
PLUGIN = Path("opencode") / "credential-guard.ts"
INSTALLER = Path("opencode") / "install.py"
CONFIG_PLUGIN = Path("opencode") / "plugins" / PLUGIN.name


class OpenCodeInstallerTest(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory(prefix="guard-install-")
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.checkout = self.root / "checkout with spaces"
        (self.checkout / "opencode").mkdir(parents=True)
        for path in (PLUGIN, INSTALLER, Path("credential_guard.py")):
            shutil.copy2(SOURCE / path, self.checkout / path)
        self.home = self.root / "isolated home"
        self.home.mkdir()

    def invoke(self, *args, config=None):
        environment = {"HOME": str(self.home)}
        if config is not None:
            environment["XDG_CONFIG_HOME"] = str(config)
        return subprocess.run(
            [sys.executable, str(self.checkout / INSTALLER), *args],
            cwd=self.root, env=environment, text=True, capture_output=True, timeout=15,
        )

    def test_check_missing_is_read_only_then_install_uses_home(self):
        config = self.home / ".config"
        self.assertNotEqual(self.invoke("--check").returncode, 0)
        self.assertFalse(config.exists())

        result = self.invoke()
        self.assertEqual(result.returncode, 0, result.stderr)
        link = config / CONFIG_PLUGIN
        self.assertTrue(link.is_symlink())
        self.assertEqual(link.resolve(strict=True), self.checkout / PLUGIN)

    def test_absolute_xdg_link_with_spaces_is_preserved(self):
        config = self.root / "XDG config with spaces"
        link = config / CONFIG_PLUGIN
        self.assertNotEqual(self.invoke("--check", config=config).returncode, 0)
        self.assertFalse(config.exists())

        result = self.invoke(config=config)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(link.is_symlink())
        self.assertEqual(link.resolve(strict=True), self.checkout / PLUGIN)
        original = link.lstat()

        for args in (("--check",), ()):
            with self.subTest(args=args):
                result = self.invoke(*args, config=config)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(link.resolve(strict=True), self.checkout / PLUGIN)
                current = link.lstat()
                self.assertEqual(current.st_ino, original.st_ino)
                self.assertEqual(current.st_mtime_ns, original.st_mtime_ns)
        self.assertFalse((self.home / ".config").exists())

    def test_existing_destinations_are_preserved(self):
        other = self.root / "unrelated adapter.ts"
        other.write_text("existing adapter\n")
        missing = self.root / "missing adapter.ts"
        for kind, target in (("regular", None), ("unrelated", other), ("dangling", missing)):
            with self.subTest(kind=kind):
                config = self.root / kind
                link = config / CONFIG_PLUGIN
                link.parent.mkdir(parents=True)
                if target is None:
                    link.write_text("existing plugin\n")
                else:
                    link.symlink_to(target)

                for args in (("--check",), ()):
                    result = self.invoke(*args, config=config)
                    self.assertNotEqual(result.returncode, 0)
                    if target is None:
                        self.assertFalse(link.is_symlink())
                        self.assertEqual(link.read_text(), "existing plugin\n")
                    else:
                        self.assertEqual(link.readlink(), target)


if __name__ == "__main__":
    unittest.main()
