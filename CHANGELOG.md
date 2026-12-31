# Changelog

All notable changes to `hibp-downloader` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.5.2] - 2027-01-01

### Fixed
- Wired `HIBPDL_HASH_TYPE` environment variable to `--hash-type` on `query`, `generate`, and `validate` (matching `download` and top-level `--help`).
- Added aggregate progress logging in parallel `validate` mode, promoted missing `metadata_path` to `logger.error`, and simplified worker threshold branching.
- Removed unused post-refactor helpers (`pwnedpasswords_get_store_gather`, `append_stringfile`, `is_command`), standardized `validate.md` options table and Zensical config, and modernized `Makefile` `clean` target.

## [0.5.1] - 2026-12-21

### Fixed
- Fixed Windows CI test portability issues (`USERPROFILE`/`HOMEDRIVE`/`HOMEPATH` tilde expansion, UTF-8/wide-column subprocess env defaults, `time.time()` timer-tick sleep margin, dynamic RFC 2822 loopback `Date` headers, and UTF-8 byte stdin helpers).

## [0.5.0] - 2026-12-21

### Added
- `download --api-url` (`HIBPDL_API_URL`) option for mirror endpoints and offline loopback E2E testing.
- `download --json` and `validate --json` structured summary output for automation and monitoring pipelines.
- `query --hash` (pre-computed SHA-1/NTLM hash lookups), `--stdin` / `--hashes` (batch NDJSON mode with bounded prefix caching), and `--exit-code` (`0` found, `1` not found, `2` error).
- `validate --processes` for parallel multi-core validation via `ProcessPoolExecutor`.
- `generate --overwrite` (atomic replace) and `--skip-missing` options.
- `--version` / `-V` flag and `HIBPDL_HASH_TYPE`, `HIBPDL_HTTP_PROXY`, and `HIBPDL_HTTP_CERTIFICATES` environment variables.
- Clean-room BSD-3-Clause RFC 1320 MD4 fallback with `hashlib.new("md4")` fast-path (removing third-party WTFPL code).
- Automated `security.yml` workflow (Trivy, CodeQL, OSSF Scorecard), cross-platform CI matrix (`macos-latest`, `windows-latest`), coverage reporting (`pytest-cov` / `make test-cov`), `build-smoke` / `make smoke-wheel`, and split least-privilege `publish.yml` with CycloneDX SBOM, SBOM attestation, and `SHA256SUMS.txt`.

### Changed
- Replaced `multiprocessing.Manager().Queue()` with direct `multiprocessing.Queue` instances and switched download workers to a sliding-window `asyncio.Queue` consumer pool to eliminate chunk straggler stalls.
- Decoupled import-time `sys.argv` / logging side effects from `hibp_downloader.__init__` and lazy-loaded CLI command modules in `app.py`.
- Updated `User-Agent` to RFC 9110-compliant `hibp-downloader/<version>` and replaced deprecated `httpx` `verify=<str>` with `ssl.SSLContext`.
- Streamed `generate` output through a single temp file handle with atomic `os.replace()` and streamed `validate` prefixes lazily with `aiofiles.os`.
- Tightened `pyproject.toml` lower bounds to `httpx[http2]>=0.26.0` and `aiofiles>=23.1.0`.

### Fixed
- Detected crashed worker/results processes and incomplete prefix counts in `download` instead of silently exiting `0`.
- Stopped logging full SHA-1/NTLM hashes in `query --debug` (logs 5-character prefix only) and redacted proxy credentials in debug/error logs.
- Enforced gzip decompression-bomb cap (`50 MiB`), pre-stream `Content-Length` check, path-traversal validation in `generate_filepath()`, and finite `Retry-After` parsing.
- Handled corrupt JSON / non-UTF-8 `.meta` files in `validate` without deleting valid `.gz` files.
- Normalized naive ISO/RFC-2822 timestamps to UTC, handled malformed `Date`/`Last-Modified` headers safely, fixed `to_mbytes(val, 0)`, guarded empty `QueueItemStatsCompute([])`, and emitted final stats on short download runs.

## [0.4.10] - 2026-12-20

### Fixed
- Avoided runtime subscript on `multiprocessing.Queue` for Python 3.10–3.13 compatibility.

## [0.4.9] - 2026-12-20

### Changed
- Hardened download and validate safety (atomic writes, response validation, SHA-256 checksum checks, `--dry-run`, retry/backoff with `Retry-After`).
- Migrated packaging from `pdm-backend` to `hatchling`, typechecking from `mypy` to `basedpyright`, and documentation to Zensical.
- Split CI into `project-tests.yml` and `publish.yml` with 40-char SHA pinning and 14-day Dependabot cooldowns.

## [0.4.8] - 2026-06-07

### Changed
- Added CI release automation, build provenance attestations, and updated `query` documentation.

## [0.4.7] - 2026-06-07

### Fixed
- Added Windows `multiprocessing.freeze_support()` support in CLI entrypoint.

## [0.4.6] - 2026-06-07

### Fixed
- Fixed per-request ETag handling, missing-datafile detection in `load_metadata()`, and TTL refresh on HTTP `304 Not Modified`.

## [0.4.5] - 2026-06-06

### Changed
- Improved I/O exception handling in `filedata` and per-task exception handling in download gather loop.

## [0.4.4] - 2026-06-06

### Changed
- Added `Makefile` release helper and integrated docs `uv.lock` into build process.

## [0.3.4] - 2025-12-08

### Fixed
- Fixed local TTL calculation bug that prevented downloading new data (issue #11).
