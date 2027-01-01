"""Regression checks using disposable files and profiles."""

import json
from pathlib import Path
import shlex
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import credential_guard as guard


class CredentialGuardRegressions(unittest.TestCase):
    def test_key_name_pipeline_requires_a_read_only_sort(self):
        grep = "grep -oE '^[A-Za-z0-9_]+=' .env"
        self.assertEqual(guard.decide({"command": f"{grep} | sort --unique"})["permission"], "allow")
        for sort in ("sort -uo", "sort --unique --output=names.txt"):
            with self.subTest(sort=sort):
                self.assertEqual(guard.decide({"command": f"{grep} | {sort}"})["permission"], "deny")

    def test_metadata_only_inventory(self):
        for options in (
            "--files --hidden",
            "--hidden --files",
            "--no-config --files --hidden",
            "--no-config --hidden --files",
        ):
            with self.subTest(options=options):
                command = f"rg {options} -g '!.env*' -g '!*.pem' -g '!*.key' ."
                self.assertEqual(guard.decide({"command": command})["permission"], "allow")
        self.assertEqual(guard.decide({"command": "rg --files fixture.pem"})["permission"], "deny")
        self.assertEqual(guard.decide({"command": "rg --hidden --files fixture.pem"})["permission"], "deny")
        self.assertEqual(guard.decide({"command": "rg --hidden KEY fixture.pem"})["permission"], "deny")
        self.assertEqual(guard.decide({"command": "cat fixture.pem"})["permission"], "deny")

    def test_text_filter_allows_benign_search_but_credential_filter_stays_blocked(self):
        with TemporaryDirectory() as temp:
            project = Path(temp)
            (project / "notes.txt").write_text("ordinary engineering note\n")
            (project / ".env").write_text("DEMO_TOKEN=synthetic-search-value\n")
            (project / ".env.txt").write_text("DEMO_TOKEN=synthetic-hidden-overlap\n")
            base = {
                "tool_name": "grep",
                "cwd": str(project),
                "tool_input": {"path": str(project), "pattern": "DEMO_TOKEN"},
            }
            text_search = {
                **base,
                "tool_input": {**base["tool_input"], "include": "[!.]*.txt"},
            }
            credential_search = {
                **base,
                "tool_input": {**base["tool_input"], "include": ".env*"},
            }
            hidden_overlap = {
                **base,
                "tool_input": {**base["tool_input"], "include": "*.txt"},
            }
            self.assertEqual(guard.decide(text_search)["permission"], "allow")
            negated_search = {
                **base,
                "tool_input": {**base["tool_input"], "include": "!*.txt"},
            }
            self.assertEqual(guard.decide(hidden_overlap)["permission"], "deny")
            self.assertEqual(guard.decide(negated_search)["permission"], "deny")
            qualified_negation = {
                **base,
                "tool_input": {**base["tool_input"], "include": "!src/[!.]*.txt"},
            }
            self.assertEqual(guard.decide(qualified_negation)["permission"], "deny")
            self.assertEqual(guard.decide(credential_search)["permission"], "deny")
            default_root = {
                **base, "tool_input": {"pattern": "ordinary", "glob": "*.txt"},
            }
            self.assertEqual(guard.decide(default_root)["permission"], "deny")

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

    def test_profile_stores_and_values_file_are_scoped_sensitive_paths(self):
        with TemporaryDirectory() as temp:
            root = Path(temp)
            home = root / "home"
            project = root / "project"
            agent = root / "custom-agent"
            values_file = root / "configured values.txt"
            project.mkdir(parents=True)
            agent.mkdir()
            values_file.write_text("synthetic-values-file-444\n")
            sensitive = [
                home / ".pi" / "agent" / "auth.json",
                home / ".pi" / "agent" / "mcp-auth.json",
                agent / "auth.json",
                agent / "mcp-auth.json",
                root / "xdg-config" / "opencode" / "auth.json",
                root / "xdg-data" / "opencode" / "auth.json",
                home / ".gemini" / "antigravity-cli" / "antigravity-oauth-token",
                values_file,
            ]
            env = {
                "HOME": str(home),
                "PI_CODING_AGENT_DIR": str(agent),
                "XDG_CONFIG_HOME": str(root / "xdg-config"),
                "XDG_DATA_HOME": str(root / "xdg-data"),
                "CREDENTIAL_GUARD_VALUES_FILE": str(values_file),
            }
            with patch.dict("os.environ", env, clear=True):
                self.assertEqual(guard.decide({
                    "tool_name": "bash", "command": f"cat {shlex.quote(str(values_file))}",
                    "cwd": str(project),
                })["permission"], "deny")
                for path in sensitive:
                    with self.subTest(path=path):
                        decision = guard.decide({
                            "tool_name": "read", "tool_input": {"path": str(path)},
                            "cwd": str(project),
                        })
                        self.assertEqual(decision["permission"], "deny")
                for name in ("auth.json", "mcp-auth.json", "other-values.txt"):
                    decision = guard.decide({
                        "tool_name": "read", "tool_input": {"path": str(project / name)},
                        "cwd": str(project),
                    })
                    self.assertEqual(decision["permission"], "allow")

    def test_environment_secret_is_redacted(self):
        with TemporaryDirectory() as temp:
            marker = "syntheticEnvironmentOnly92731"
            result = subprocess.run(
                [sys.executable, guard.__file__, "--redact", "--cwd", temp],
                input=f"before {marker} after", text=True, capture_output=True,
                env={"HOME": temp, "FIXTURE_API_TOKEN": marker}, check=True,
            )
            self.assertEqual(result.stdout, "before *** after")

    def test_project_scan_opt_out_requires_values_file_and_no_cache_respects_it(self):
        with TemporaryDirectory() as temp:
            project = Path(temp)
            project_value = "synthetic-project-scan-333"
            file_value = "synthetic-values-file-444"
            (project / ".env").write_text(f"DEMO_TOKEN={project_value}\n")
            values_file = project / "values.txt"
            values_file.write_text(f"{file_value}\n")
            base = [sys.executable, guard.__file__, "--redact", "--cwd", str(project)]
            without_file = subprocess.run(
                base, input=project_value, text=True, capture_output=True,
                env={"CREDENTIAL_GUARD_PROJECT_SCAN": "0"},
            )
            self.assertEqual(without_file.returncode, 1)
            self.assertNotIn(project_value, without_file.stdout)
            self.assertIn("redaction-failed", without_file.stdout)
            with_file = subprocess.run(
                [*base, "--values-file", str(values_file)],
                input=f"{project_value} {file_value}", text=True, capture_output=True,
                env={
                    "CREDENTIAL_GUARD_PROJECT_SCAN": "0",
                    "CREDENTIAL_GUARD_NO_CACHE": "1",
                }, check=True,
            )
            self.assertEqual(with_file.stdout, f"{project_value} ***")

    def test_grep_content_pattern_is_not_treated_as_a_file_path(self):
        with TemporaryDirectory() as temp:
            project = Path(temp)
            (project / "app.py").write_text('ENV_FILE = ".env"\n')
            (project / ".env").write_text("DEMO_TOKEN=synthetic-value\n")
            for text in (".env", "credentials.json", "id_rsa"):
                with self.subTest(pattern=text):
                    scoped = guard.decide({
                        "tool_name": "grep",
                        "cwd": str(project),
                        "tool_input": {
                            "path": str(project),
                            "pattern": text,
                            "include": "[!.]*.py",
                        },
                    })
                    self.assertEqual(scoped["permission"], "allow")
            # Broad grep still blocks with search guidance when .env exists.
            broad = guard.decide({
                "tool_name": "Grep",
                "cwd": str(project),
                "tool_input": {"path": str(project), "pattern": ".env"},
            })
            self.assertEqual(broad["permission"], "deny")
            self.assertIn("[!.]*.py", broad["agent_message"])
            # Direct path targeting .env and glob pattern targeting .env remain denied.
            self.assertEqual(guard.decide({
                "tool_name": "grep",
                "cwd": str(project),
                "tool_input": {"path": str(project / ".env"), "pattern": "DEMO", "include": "[!.]*.py"},
            })["permission"], "deny")
            self.assertEqual(guard.decide({
                "tool_name": "glob",
                "cwd": str(project),
                "tool_input": {"path": str(project), "pattern": ".env"},
            })["permission"], "deny")

    def test_source_filter_still_blocks_configured_and_scoped_secret_paths(self):
        with TemporaryDirectory() as temp:
            root = Path(temp)
            vault = root / "vault"
            project = root / "project"
            aws_dir = root / ".aws"
            vault.mkdir()
            project.mkdir()
            aws_dir.mkdir()
            values_file = vault / "values.txt"
            values_file.write_text("synthetic-values-file-999\n")
            (aws_dir / "credentials").write_text("[default]\naws_secret_access_key=synthetic\n")
            (project / "notes.txt").write_text("harmless note\n")
            env = {"HOME": str(root), "CREDENTIAL_GUARD_VALUES_FILE": str(values_file)}
            with patch.dict("os.environ", env, clear=True):
                # Searching the vault or an ancestor with a .txt filter reaches values.txt.
                for target in (vault, root):
                    for tool, key in (("grep", "include"), ("glob", "pattern")):
                        with self.subTest(tool=tool, target=target.name):
                            decision = guard.decide({
                                "tool_name": tool,
                                "cwd": str(project),
                                "tool_input": {"path": str(target), "pattern": "synthetic", key: "[!.]*.txt"},
                            })
                            self.assertEqual(decision["permission"], "deny")
                # Non-overlapping extension or sibling project stays allowed.
                self.assertEqual(guard.decide({
                    "tool_name": "grep",
                    "cwd": str(project),
                    "tool_input": {"path": str(vault), "pattern": "synthetic", "include": "[!.]*.py"},
                })["permission"], "allow")
                self.assertEqual(guard.decide({
                    "tool_name": "grep",
                    "cwd": str(project),
                    "tool_input": {"path": str(project), "pattern": "harmless", "include": "[!.]*.txt"},
                })["permission"], "allow")
                # Scoped .aws/credentials cannot be searched via extension-less literal glob.
                for target in (aws_dir, root):
                    for tool, key in (("grep", "include"), ("glob", "pattern")):
                        with self.subTest(scoped=tool, target=target.name):
                            decision = guard.decide({
                                "tool_name": tool,
                                "cwd": str(project),
                                "tool_input": {"path": str(target), "pattern": "secret", key: "credentials"},
                            })
                            self.assertEqual(decision["permission"], "deny")

    def test_non_path_strings_raising_value_error_do_not_crash_guard(self):
        # Embedded NUL bytes raise ValueError in os.stat/Path.resolve on all platforms.
        self.assertFalse(guard._is_sensitive_path("prefix\x00suffix"))
        self.assertIsNone(guard._resolve_existing("prefix\x00suffix", {}))
        self.assertEqual(
            guard.decide({
                "hook_event_name": "preToolUse",
                "tool_name": "StrReplace",
                "tool_input": {
                    "path": "notes.md",
                    "old_string": "before\x00after",
                    "new_string": "updated",
                },
            })["permission"],
            "allow",
        )

        # Windows Python 3.12 raises ValueError ("stat: path too long for Windows")
        # when _walk_paths passes long old_string/new_string payloads to Path.resolve().
        real_resolve = Path.resolve

        def fake_resolve(path_obj, *args, **kwargs):
            if len(str(path_obj)) > 200:
                raise ValueError("stat: path too long for Windows")
            return real_resolve(path_obj, *args, **kwargs)

        with patch.object(Path, "resolve", fake_resolve):
            self.assertEqual(
                guard.decide({
                    "hook_event_name": "preToolUse",
                    "tool_name": "StrReplace",
                    "tool_input": {
                        "path": "notes.md",
                        "old_string": "x" * 300,
                        "new_string": "y" * 300,
                    },
                })["permission"],
                "allow",
            )
            # Basename sensitivity checks still deny even when Path.resolve raises ValueError.
            self.assertEqual(
                guard.decide({
                    "hook_event_name": "preToolUse",
                    "tool_name": "StrReplace",
                    "tool_input": {
                        "path": ("a/" * 120) + ".env",
                        "old_string": "x" * 300,
                        "new_string": "y" * 300,
                    },
                })["permission"],
                "deny",
            )

    def test_urls_and_windows_unc_paths_do_not_trigger_fs_resolution(self):
        real_realpath = guard.os.path.realpath
        real_resolve = Path.resolve
        fs_calls: list[str] = []

        def tracking_realpath(p, *args, **kwargs):
            fs_calls.append(str(p))
            return real_realpath(p, *args, **kwargs)

        def tracking_resolve(path_obj, *args, **kwargs):
            fs_calls.append(str(path_obj))
            return real_resolve(path_obj, *args, **kwargs)

        url = "https://script.googleapis.com/v1/projects/abc/deployments"
        with (
            patch.object(guard.os.path, "realpath", side_effect=tracking_realpath),
            patch.object(Path, "resolve", tracking_resolve),
        ):
            decision = guard.decide({
                "hook_event_name": "beforeShellExecution",
                "cwd": "/tmp",
                "command": f"curl -s {url} --url={url}",
            })
            self.assertEqual(decision["permission"], "allow")
            self.assertFalse(
                any("script.googleapis.com" in call for call in fs_calls),
                f"unexpected fs resolution on URL: {fs_calls}",
            )

            # Windows UNC paths must never hit realpath/resolve, while basename rules still deny.
            fs_calls.clear()
            with patch.object(guard, "_IS_WINDOWS", True):
                for unc in (
                    "//script.googleapis.com/v1/projects/abc/deployments",
                    r"\\script.googleapis.com\v1\projects\abc\deployments",
                    "/\\script.googleapis.com/v1/projects/abc/deployments",
                    r"\\?\UNC\script.googleapis.com\v1\deployments",
                ):
                    with self.subTest(unc=unc):
                        self.assertFalse(guard._is_sensitive_path(unc))
                        self.assertIsNone(guard._resolve_existing(unc, {}))
                self.assertTrue(guard._is_sensitive_path("//server/share/.env"))
                self.assertTrue(guard._is_sensitive_path(r"\\server\share\.aws\credentials"))
                self.assertFalse(
                    any("script.googleapis.com" in call or "server" in call for call in fs_calls),
                    f"unexpected fs resolution on Windows UNC path: {fs_calls}",
                )
                # Local Windows extended-length drive paths and C:// paths remain resolvable.
                self.assertFalse(guard._is_unc_path(r"\\?\C:\Users\User\notes.txt"))
                self.assertFalse(guard._skip_fs_resolve("C://Users/User/notes.txt"))

        # Non-URL colon syntax (git ref:path, scp host:path) stays denied.
        self.assertEqual(
            guard.decide({"command": "git show HEAD:.env"})["permission"],
            "deny",
        )
        self.assertEqual(
            guard.decide({"command": "scp host:/srv/.env ."})["permission"],
            "deny",
        )

        # On POSIX, leading // is a local path and must still resolve symlinks.
        with TemporaryDirectory() as temp:
            root = Path(temp)
            target = root / ".env"
            target.write_text("SECRET=1\n")
            link = root / "notes.txt"
            link.symlink_to(target)
            self.assertTrue(guard._is_sensitive_path("/" + str(link)))

            # Local file:/// URLs to scoped credential stores stay denied.
            home = root / "home"
            auth = home / ".local" / "share" / "opencode" / "auth.json"
            auth.parent.mkdir(parents=True)
            auth.write_text("{}\n")
            with patch.dict("os.environ", {"HOME": str(home)}, clear=True):
                self.assertEqual(
                    guard.decide({"command": f"curl -s file://{auth}"})["permission"],
                    "deny",
                )

    @unittest.skipUnless(shutil.which("node"), "Node.js is required for the Pi adapter")
    def test_pi_adapter_blocks_and_redacts(self):
        test_file = Path(guard.__file__).parent / "pi" / "credential-guard.test.mjs"
        result = subprocess.run(
            ["node", "--experimental-strip-types", str(test_file)],
            text=True,
            capture_output=True,
            timeout=45,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Pi adapter checks passed", result.stdout)


if __name__ == "__main__":
    unittest.main()
