# HIBP Downloader

[![PyPI](https://img.shields.io/pypi/v/hibp-downloader.svg)](https://pypi.org/project/hibp-downloader/)
[![Python](https://img.shields.io/pypi/pyversions/hibp-downloader.svg)](https://pypi.org/project/hibp-downloader/)
[![Tests](https://github.com/psaintelligence/hibp-downloader/actions/workflows/project-tests.yml/badge.svg?branch=main)](https://github.com/psaintelligence/hibp-downloader/actions/workflows/project-tests.yml)
[![Docs](https://github.com/psaintelligence/hibp-downloader/actions/workflows/docs.yml/badge.svg?branch=main)](https://github.com/psaintelligence/hibp-downloader/actions/workflows/docs.yml)
[![License](https://img.shields.io/badge/license-BSD--3--Clause-green.svg)](https://github.com/psaintelligence/hibp-downloader/blob/main/LICENSE)

Authored and maintained by **[PSA Intelligence Pte Ltd](https://www.psaintelligence.com)**.

This is a CLI tool to efficiently download a local copy of the pwned password hash data from the very awesome
[HIBP](https://haveibeenpwned.com/Passwords) pwned passwords [api-endpoint](https://api.pwnedpasswords.com) using
multiprocessing, async workers, local-caching, content-etags, and HTTP/2 connection pooling to make syncing as fast as
is Pythonly possible.

## Features
 - **Direct password lookups** via the `query` command — check passwords against the *compressed* data store with no database or decompression step needed. Fast enough to use behind a web service.
 - Download and store acquired data in gzip compressed format to save on storage and speed up queries.
 - Download the full dataset in under 45 mins (generally CPU bound).
 - Easily resume interrupted `download` operations into a `--data-path` without re-clobbering the API source.
 - Only download hash-prefix content blocks when the source content has changed (via content ETag values); making it
   easy to periodically sync-up when needed.
 - Atomic writes and response validation prevent partial or HTTP error responses from overwriting local data files.
 - Ability to generate a single text file with in-order pwned password hash values, similar to [PwnedPasswordsDownloader](https://github.com/HaveIBeenPwned/PwnedPasswordsDownloader) from
   the awesome HIBP team.
 - Per prefix file metadata in JSON format for easy data reuse by other tooling if required.
 - Standalone `validate` command to verify local gzip integrity, HIBP content format, and SHA-256 checksums, clean up corrupted files and orphaned metadata (with `--dry-run` support).

## Install
```commandline
uv tool install hibp-downloader
```
Or with `pipx`:
```commandline
pipx install hibp-downloader
```

## Usage (download)
![hibp-downloader CLI help output](https://raw.githubusercontent.com/psaintelligence/hibp-downloader/main/docs/docs/assets/img/screenshot-help.png)

```commandline
# Initial SHA-1 sync (full dataset: 00000..fffff)
hibp-downloader --data-path /path/to/data download

# Incremental update (skips entries within --local-cache-ttl, uses ETags thereafter)
hibp-downloader --data-path /path/to/data download --hash-type sha1

# Download a specific prefix range for NTLM hashes
hibp-downloader --data-path /path/to/data download --hash-type ntlm --first-hash 00000 --last-hash 00fff
```

## Performance
Sample download activity log; host with 32 cores on 500Mbit/s connection.
```text
...
2024-05-16T10:18:01-0400 | INFO | hibp-downloader | prefix=f80c7 source=[lc:13616 et:3 rc:1002358 ro:25 xx:1] processed=[17836.6MB ~414462H/s] api=[918req/s 17597.4MB] runtime=36.4min
2024-05-16T10:18:02-0400 | INFO | hibp-downloader | prefix=f81af source=[lc:13616 et:3 rc:1002558 ro:25 xx:1] processed=[17840.1MB ~414454H/s] api=[918req/s 17600.9MB] runtime=36.4min
2024-05-16T10:18:02-0400 | INFO | hibp-downloader | prefix=f826f source=[lc:13616 et:3 rc:1002758 ro:25 xx:1] processed=[17843.6MB ~414454H/s] api=[918req/s 17604.4MB] runtime=36.4min
2024-05-16T10:18:03-0400 | INFO | hibp-downloader | prefix=f833f source=[lc:13616 et:3 rc:1002958 ro:25 xx:1] processed=[17847.1MB ~414450H/s] api=[918req/s 17607.9MB] runtime=36.4min
```

 - 918x requests per second to `api.pwnedpasswords.com`
 - Log sources are shorthand:
     - `lc`: local-cache - request-responses handled locally without hitting the network.
     - `et`: ETag match - request-responses that confirmed our local data was up-to-date and did not require a new download.
     - `rc`: remote-cache - request-responses that were downloaded to local, but came from the remote-server cache.
     - `ro`: remote-origin - request-responses that were downloaded to local, and the download needed to be fetched from remote origin source.
     - `xx`: unknown/failed - prefixes that failed after exhausting retries (or returned an invalid/unexpected response) and were not updated locally.
 - ~17GB downloaded in ~36 minutes (full dataset)
 - Approx ~414k hash values received per second
 - Processing in this example appears to be CPU bound, measured traffic around ~160 Mbit/s.

## Usage (query)
Query passwords directly against the compressed data store — no decompression, no database
import required. This is the recommended approach for any password-checking lookup.
![hibp-downloader query command help output](https://raw.githubusercontent.com/psaintelligence/hibp-downloader/main/docs/docs/assets/img/screenshot-query-help.png)

```commandline
# Interactive hidden password prompt (recommended)
hibp-downloader --data-path /path/to/data query

# Non-interactive lookup via environment variable (avoids exposing password in shell history / argv)
HIBPDL_PASSWORD=foobar hibp-downloader --quiet --data-path /path/to/data query

# NTLM lookup
HIBPDL_PASSWORD=foobar hibp-downloader --quiet --data-path /path/to/data query --hash-type ntlm
```

## Usage (generate)
Generate a single decompressed text file from the data store. If you are generating this to
import into a database for lookups, consider using the `query` command directly instead —
it is faster to set up, far easier to maintain, and uses a fraction of the storage.
```commandline
hibp-downloader --data-path /path/to/data generate --filename pwned-hashes.txt --hash-type sha1
```

## Usage (validate)
Validate local pwned password files (gzip integrity, HIBP content format, and metadata SHA-256 checksums) and clean up corrupted data or orphaned metadata files (add `--dry-run` to inspect without deleting):
```commandline
hibp-downloader --data-path /path/to/data validate --hash-type sha1
```

## Development & Testing
This repository uses `uv` with isolated virtual environments via the `Makefile`:
```commandline
make setup        # Create isolated venv and sync dev dependencies
make lint         # Run ruff lint and format checks
make typecheck    # Run basedpyright
make test         # Run offline pytest suite
make test-cov     # Run offline pytest suite with coverage report
make test-live    # Run live integration tests against api.pwnedpasswords.com
make build        # Build sdist and wheel
make smoke-wheel  # Build wheel and smoke-test in an isolated temp venv
make docs-build   # Build Zensical documentation (--strict)
```

## Security
Please report vulnerabilities following the [PSA Intelligence Security Policy](https://github.com/psaintelligence/.github/blob/main/SECURITY.md).

Release artifacts published to GitHub Releases include GitHub Actions build provenance attestations. Verify a downloaded wheel or sdist with:
```commandline
gh attestation verify hibp_downloader-*.whl --repo psaintelligence/hibp-downloader
```

## Project

 - Docs - [psaintelligence.github.io/hibp-downloader](https://psaintelligence.github.io/hibp-downloader/)
 - PyPI - [pypi.org/project/hibp-downloader/](https://pypi.org/project/hibp-downloader/)
 - GitHub - [github.com/psaintelligence/hibp-downloader](https://github.com/psaintelligence/hibp-downloader)
 - Changelog - [CHANGELOG.md](CHANGELOG.md)
 - License - BSD-3-Clause (see [LICENSE](LICENSE))

