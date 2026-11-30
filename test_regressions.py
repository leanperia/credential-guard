"""Regression checks using disposable files and profiles."""

import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import credential_guard as guard


class CredentialGuardRegressions(unittest.TestCase):
    def test_metadata_only_inventory(self):
        command = "rg --files --hidden -g '!.env*' -g '!*.pem' -g '!*.key' ."
        self.assertEqual(guard.decide({"command": command})["permission"], "allow")
        self.assertEqual(guard.decide({"command": "rg --files fixture.pem"})["permission"], "deny")
        self.assertEqual(guard.decide({"command": "cat fixture.pem"})["permission"], "deny")

    def test_tree_check_finds_protected_entries_and_symlinks(self):
        with TemporaryDirectory() as temp:
            root = Path(temp)
            tree = root / "tree"
            tree.mkdir()
            (tree / "notes.txt").touch()
            self.assertFalse(guard._tree_has_sensitive(tree))
            (tree / "named.pem").touch()
            self.assertTrue(guard._tree_has_sensitive(tree))
            (tree / "named.pem").unlink()
            target = root / ".env"
            target.touch()
            (tree / "project-settings").symlink_to(target)
            self.assertTrue(guard._tree_has_sensitive(tree))

    def test_tree_check_finds_scoped_auth_store(self):
        with TemporaryDirectory() as temp:
            home = Path(temp)
            with patch.dict("os.environ", {"HOME": str(home)}):
                scoped = home / ".local" / "share" / "opencode"
                scoped.mkdir(parents=True)
                (scoped / "auth.json").touch()
                self.assertTrue(guard._tree_has_sensitive(scoped))
                self.assertTrue(guard._tree_has_sensitive(scoped / "auth.json"))

    def test_redactor_filters_nested_fields_and_respects_scope(self):
        with TemporaryDirectory() as temp:
            root = Path(temp)
            home, project = root / "profile", root / "project"
            home.mkdir()
            project.mkdir()
            project_value = "synthetic-project-value-218"
            home_value = "synthetic-profile-value-403"
            (project / ".env").write_text(f"DEMO_TOKEN={project_value}\n")
            (home / ".env").write_text(f"DEMO_TOKEN={home_value}\n")
            outputs = {
                "title": f"Preview {project_value}",
                "output": f"{project_value} {home_value}",
                "metadata": {"display": [{"text": project_value, "lines": 1}]},
            }
            command = [sys.executable, guard.__file__, "--redact-json", "--cwd", str(project)]
            result = subprocess.run(
                command,
                input=json.dumps(outputs),
                env={"HOME": str(home)},
                text=True,
                capture_output=True,
                check=True,
            )
            self.assertEqual(
                json.loads(result.stdout),
                {
                    "title": "Preview ***",
                    "output": f"*** {home_value}",
                    "metadata": {"display": [{"text": "***", "lines": 1}]},
                },
            )


if __name__ == "__main__":
    unittest.main()
