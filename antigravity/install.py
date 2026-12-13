"""Install Credential Guard as a native Antigravity plugin.

Antigravity skips symlinked plugin directories during discovery, so this
installer creates a real plugin directory containing ``plugin.json`` and a
``hooks.json`` pointing directly at this checkout's ``antigravity/run_guard.py``.
"""

import argparse
import json
import os
from pathlib import Path
import shlex
import sys


def expected_hooks(run_guard: Path) -> dict:
    return {
        "credential-guard": {
            "PreToolUse": [
                {
                    "matcher": "*",
                    "hooks": [
                        {
                            "type": "command",
                            "command": f"python3 {shlex.quote(str(run_guard))}",
                            "timeout": 10,
                        }
                    ],
                }
            ]
        }
    }


def _matches_checkout(dest: Path, manifest: dict, hooks: dict) -> bool:
    if dest.is_symlink() or not dest.is_dir():
        return False
    try:
        current_manifest = json.loads((dest / "plugin.json").read_text())
        current_hooks = json.loads((dest / "hooks.json").read_text())
    except (OSError, ValueError):
        return False
    return current_manifest == manifest and current_hooks == hooks


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--check",
        action="store_true",
        help="check the installed plugin without changing any files",
    )
    parser.add_argument(
        "--workspace",
        type=Path,
        default=None,
        help="install into <workspace>/.agents/plugins instead of ~/.gemini/config/plugins",
    )
    args = parser.parse_args()

    plugin_dir = Path(__file__).resolve().parent
    manifest_src = plugin_dir / "plugin.json"
    run_guard = plugin_dir / "run_guard.py"
    required = (
        manifest_src,
        plugin_dir / "hooks.json",
        run_guard,
        plugin_dir.parent / "credential_guard.py",
    )
    if not all(path.is_file() for path in required):
        print("Run this script from a complete Credential Guard checkout.", file=sys.stderr)
        return 1

    manifest = json.loads(manifest_src.read_text())
    hooks = expected_hooks(run_guard)

    if args.workspace is not None:
        plugins_root = args.workspace.expanduser().resolve() / ".agents" / "plugins"
    else:
        config_dir = Path(os.environ.get("ANTIGRAVITY_CONFIG_DIR") or ".")
        if not config_dir.is_absolute():
            config_dir = Path.home() / ".gemini" / "config"
        plugins_root = config_dir / "plugins"
    dest = plugins_root / "credential-guard"

    if _matches_checkout(dest, manifest, hooks):
        print(f"Plugin points to this checkout: {dest}")
        return 0

    if not args.check:
        if dest.is_symlink() or dest.exists():
            print(
                f"Another entry occupies {dest}. Inspect or remove it before installing this checkout.",
                file=sys.stderr,
            )
            return 1
        dest.mkdir(parents=True, exist_ok=False)
        (dest / "plugin.json").write_text(json.dumps(manifest, indent=2) + "\n")
        (dest / "hooks.json").write_text(json.dumps(hooks, indent=2) + "\n")
        print(f"Installed {dest}. Start a new Antigravity CLI session to load the plugin.")
        return 0

    if not dest.is_symlink() and not dest.exists():
        print(f"Plugin is missing: {dest}. Run the installer without --check.", file=sys.stderr)
        return 1
    print(f"Another entry occupies {dest}. Inspect it before installing this checkout.", file=sys.stderr)
    return 1


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, RuntimeError) as error:
        sys.exit(f"Could not access the plugin installation: {error}")
