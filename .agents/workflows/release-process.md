# Release & Versioning Workflow

Guidelines for updating the package version and building release distributions.

## Versioning Scheme

This project uses **Semantic Versioning (SemVer)**: `MAJOR.MINOR.PATCH`.
The version string is single-sourced in:
1. `src/hibp_downloader/__init__.py` (`__version__` string, consumed dynamically by `hatchling` via `[tool.hatch.version]`)

Releases are published to PyPI via GitHub Actions OIDC Trusted Publishing when a matching `vX.Y.Z` git tag is pushed (see `.github/workflows/publish.yml`).

---

## Bumping the Version

A helper script is provided at `.agents/workflows/scripts/bump_semver_patch.py` to automate patch version incrementing.

### Manual Bumping
Run the script directly with the isolated `uv` environment:
```bash
UV_PROJECT_ENVIRONMENT=${HOME}/.local/venvs/hibp-downloader \
UV_CACHE_DIR=/tmp/.uv-cache-hibp-downloader \
UV_LINK_MODE=copy \
uv run python .agents/workflows/scripts/bump_semver_patch.py
```

---

## How the Script Works

The `bump_semver_patch.py` script:
1. Locates `src/hibp_downloader/__init__.py`.
2. Parses `__version__` into `major`, `minor`, and `patch` integers.
3. Increments the `patch` digit by 1 and updates `src/hibp_downloader/__init__.py`.
4. Runs `uv lock` with isolated environment variables (`UV_PROJECT_ENVIRONMENT`, `UV_CACHE_DIR`, `UV_LINK_MODE=copy`).
