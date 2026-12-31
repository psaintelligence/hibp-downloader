# Validate

The `validate` command allows you to inspect and repair your local pwned password dataset. It verifies each hash-prefix
file for gzip integrity, valid HIBP `HEXSUFFIX:COUNT` decompressed content, SHA-256 `content_checksum` agreement with
the `.meta` file (when present), and orphaned metadata records.

If a file fails validation:

- Confirmed corrupted data and metadata files are deleted so they can be cleanly re-fetched on the next `download` run (unless `--dry-run` is passed).
- Orphaned metadata files (where the data file is missing) are cleaned up (unless `--dry-run` is passed).
- Transient I/O or permission errors (`OSError`, `PermissionError`, `EMFILE`) are reported as read errors and **never** cause data or metadata files to be deleted.
- The command exits with status code `1` if any missing, corrupted, or unreadable files are found, and `0` when all checked prefixes are valid.

## Usage

```commandline
hibp-downloader --data-path /path/to/data validate [OPTIONS]
```

## Options

| Option | Env Var | Default | Description |
|--------|---------|---------|-------------|
| `--hash-type` | `HIBPDL_HASH_TYPE` | `sha1` | Hash algorithm dataset to validate (`sha1` or `ntlm`). |
| `--first-hash` | — | `00000` | Start prefix (trimmed to first 5 hex chars). |
| `--last-hash` | — | `fffff` | End prefix (trimmed to first 5 hex chars). |
| `--processes` | — | CPU core count | Number of parallel worker processes for multi-core validation. |
| `--dry-run` | — | `false` | Report missing, corrupted, or unreadable files without deleting any files. |
| `--json` | — | `false` | Emit a structured JSON summary object to stdout upon completion. |

## Logs and Progress Updates

During validation, the tool outputs real-time status and rates (files per second). The progress line features four two-letter status counters:

* **`vd` (valid)**: Count of prefixes that successfully passed encoding, content format, and checksum checks.
* **`ms` (missing)**: Count of prefixes where no data file exists (expected if you haven't downloaded the full range).
* **`cr` (corrupted)**: Count of prefixes that failed decompression, HIBP content format, or checksum verification.
* **`er` (read-error)**: Count of prefixes that could not be read due to an OS/permission error (files left untouched).

## Example

```commandline
$ hibp-downloader --data-path /opt/storage/hibp-datastore validate --first-hash "00000" --last-hash "00fff"
2026-06-06T22:15:32+1000 | INFO | hibp-downloader | HIBP Downloader: v0.5.1
2026-06-06T22:15:32+1000 | INFO | hibp-downloader | data-path '/opt/storage/hibp-datastore'
2026-06-06T22:15:32+1000 | INFO | hibp-downloader | metadata-path '/opt/storage/hibp-datastore'
2026-06-06T22:15:32+1000 | INFO | hibp-downloader | Validating 4096 prefixes...
2026-06-06T22:15:32+1000 | INFO | hibp-downloader | Legend: vd = valid, ms = missing, cr = corrupted, er = read-error
2026-06-06T22:15:33+1000 | INFO | hibp-downloader | prefix=0063f checked=1600 stats=[vd:1600 ms:0 cr:0 er:0] rate=1452files/sec runtime=0.0min
2026-06-06T22:15:34+1000 | INFO | hibp-downloader | prefix=00c7f checked=3200 stats=[vd:3200 ms:0 cr:0 er:0] rate=1488files/sec runtime=0.0min
2026-06-06T22:15:35+1000 | INFO | hibp-downloader | prefix=00fff checked=4096 stats=[vd:4096 ms:0 cr:0 er:0] rate=1510files/sec runtime=0.0min
2026-06-06T22:15:35+1000 | INFO | hibp-downloader | Validation completed:
2026-06-06T22:15:35+1000 | INFO | hibp-downloader |   Checked prefixes:   4096
2026-06-06T22:15:35+1000 | INFO | hibp-downloader |   Valid datafiles:    4096
2026-06-06T22:15:35+1000 | INFO | hibp-downloader |   Missing datafiles:  0
2026-06-06T22:15:35+1000 | INFO | hibp-downloader |   Corrupted/deleted:  0
```
