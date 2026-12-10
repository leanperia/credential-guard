"""Register this checkout's plugin in the OpenCode 1.x user configuration."""

import argparse
import os
from pathlib import Path
import sys


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="check the plugin link without changing any files")
    args = parser.parse_args()

    directory = Path(__file__).resolve().parent
    plugin = directory / "credential-guard.ts"
    config = Path(os.environ.get("XDG_CONFIG_HOME") or ".")
    if not config.is_absolute():
        config = Path.home() / ".config"
    link = config / "opencode" / "plugins" / plugin.name

    if not plugin.is_file() or not (directory.parent / "credential_guard.py").is_file():
        print("Run this script from a complete Credential Guard checkout.", file=sys.stderr)
        return 1

    if not args.check:
        link.parent.mkdir(parents=True, exist_ok=True)
        try:
            link.symlink_to(plugin)
        except FileExistsError:
            pass  # A previous or concurrent install may already have registered this checkout.
        else:
            print(f"Installed {link}. Restart OpenCode to load the plugin.")
            return 0

    if link.is_symlink() and link.resolve() == plugin:
        print(f"Plugin link points to this checkout: {link}")
        return 0
    if not link.is_symlink() and not link.exists():
        print(f"Plugin link is missing: {link}. Run the installer without --check.", file=sys.stderr)
        return 1
    print(f"Another entry occupies {link}. Inspect it before installing this checkout.", file=sys.stderr)
    return 1


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, RuntimeError) as error:
        sys.exit(f"Could not access the plugin installation: {error}")
