import os
import re
import subprocess
from pathlib import Path


def bump_semver_patch() -> None:
    init_path = Path("src/hibp_downloader/__init__.py")

    if not init_path.exists():
        raise FileNotFoundError(f"Could not find {init_path}")

    init_content = init_path.read_text(encoding="utf-8")
    match = re.search(r'^__version__\s*=\s*"([^"]+)"', init_content, re.MULTILINE)
    if not match:
        raise ValueError(f"Could not find __version__ in {init_path}")

    old_version = match.group(1)
    parts = old_version.split(".")
    if len(parts) != 3:
        raise ValueError(f"Version '{old_version}' is not semver X.Y.Z format")

    major, minor, patch = int(parts[0]), int(parts[1]), int(parts[2])
    new_version = f"{major}.{minor}.{patch + 1}"
    print(f"Bumping version from {old_version} to {new_version}...")

    init_content = re.sub(
        r'^__version__\s*=\s*"[^"]+"',
        f'__version__ = "{new_version}"',
        init_content,
        flags=re.MULTILINE,
    )
    init_path.write_text(init_content, encoding="utf-8")

    # Run uv lock with isolated venv/cache to synchronize uv.lock
    print("Running 'uv lock' to synchronize lock file...")
    env = {
        **os.environ,
        "UV_PROJECT_ENVIRONMENT": str(Path.home() / ".local/venvs/hibp-downloader"),
        "UV_CACHE_DIR": "/tmp/.uv-cache-hibp-downloader",
        "UV_LINK_MODE": "copy",
    }
    try:
        subprocess.run(["uv", "lock"], check=True, env=env)
    except FileNotFoundError:
        print("Warning: 'uv' executable not found. Please run 'uv lock' manually.")


if __name__ == "__main__":
    bump_semver_patch()
