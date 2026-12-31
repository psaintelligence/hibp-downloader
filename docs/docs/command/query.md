# Query

The `query` command is the **recommended way to check passwords** against your local HIBP data store.

Rather than decompressing the entire dataset and importing it into a database, `query` takes a 
fundamentally smarter approach: it locates the single compressed prefix file where a given 
password hash would live, decompresses just that one file on-the-fly, and checks for a match.
The result is returned in well under a second — even from network-attached storage.

## Why query instead of a database?

| Approach | Storage | Maintenance | Complexity |
|----------|---------|-------------|------------|
| **`query`** (recommended) | ~17 GB compressed | Just re-run `download` periodically | None — works directly on the data store |
| Decompress + database import | ~40+ GB uncompressed + DB overhead | Regenerate, re-import, re-index on every update | Database setup, schema, indexing, import pipeline |

The compressed data store from `download` is all you need.  The `query` command works directly 
against it — no intermediate steps, no database, no extra storage.

!!! tip "Building a password-checking service?"

    The query interface is efficient enough to use directly behind a web service at reasonable
    request loads.  Use the `--quiet` flag to suppress log output and capture only the JSON 
    result.  There is no need to decompress the dataset into a database for a lookup service.

## How it works

 1. Takes a SHA1 or NTLM hash of the supplied password.
 2. Uses the hash prefix to locate the correct compressed data file on disk.
 3. Decompresses that single file in memory and searches for the full hash.
 4. Returns the match status and HIBP occurrence count as JSON.

## Options

| Option | Env Var | Default | Description |
|--------|---------|---------|-------------|
| `--password` | `HIBPDL_PASSWORD` | prompt | Cleartext password to hash and query. |
| `--hash` | — | — | Pre-computed SHA-1 (40 hex) or NTLM (32 hex) hash. |
| `--hash-type` | `HIBPDL_HASH_TYPE` | `sha1` | Hash dataset (`sha1` or `ntlm`). |
| `--stdin` | — | `false` | Batch mode: read passwords line-by-line from stdin and emit NDJSON. |
| `--hashes` | — | `false` | Treat `--stdin` input lines as pre-computed hashes. |
| `--exit-code` | — | `false` | Exit `0` if found, `1` if not found, `2` on error. |

## Usage
![hibp-downloader query command help output](../assets/img/screenshot-query-help.png)

!!! caution

    By default the CLI prompts for the password without echoing it. For non-interactive usage, prefer passing
    the password via the `HIBPDL_PASSWORD` environment variable rather than `--password`, as CLI arguments are
    visible in shell history and `/proc/<pid>/cmdline` (a warning is logged whenever `--password` is used).

## Example: with prompt input
```commandline
$ hibp-downloader --data-path /opt/storage/hibp-datastore query
2026-06-06T22:03:23+1000 | INFO | hibp-downloader | HIBP Downloader: v0.5.1
Password:
2026-06-06T22:03:26+1000 | INFO | hibp-downloader | data-path '/opt/storage/hibp-datastore'
{
  "data_file": "/opt/storage/hibp-datastore/sha1/88/43/8843d.gz",
  "data_path": "/opt/storage/hibp-datastore",
  "hash": "8843D7F92416211DE9EBB963FF4CE28125932878",
  "hash_type": "sha1",
  "hibp_count": 19563,
  "status": "Found"
}
```

## Example: using HIBPDL_PASSWORD environment variable
```commandline
$ HIBPDL_PASSWORD=foobar hibp-downloader --data-path /opt/storage/hibp-datastore query
2026-06-06T22:05:38+1000 | INFO | hibp-downloader | HIBP Downloader: v0.5.1
2026-06-06T22:05:38+1000 | INFO | hibp-downloader | data-path '/opt/storage/hibp-datastore'
{
  "data_file": "/opt/storage/hibp-datastore/sha1/88/43/8843d.gz",
  "data_path": "/opt/storage/hibp-datastore",
  "hash": "8843D7F92416211DE9EBB963FF4CE28125932878",
  "hash_type": "sha1",
  "hibp_count": 19563,
  "status": "Found"
}
```

## Example: query time using --quiet
Response time at around 600ms from NFS-backed storage; fast enough to use directly for services.
```commandline
$ time HIBPDL_PASSWORD=foobar hibp-downloader --quiet --data-path /opt/storage/hibp-datastore query
{
  "data_file": "/opt/storage/hibp-datastore/sha1/88/43/8843d.gz",
  "data_path": "/opt/storage/hibp-datastore",
  "hash": "8843D7F92416211DE9EBB963FF4CE28125932878",
  "hash_type": "sha1",
  "hibp_count": 19563,
  "status": "Found"
}

real    0m0.591s
user    0m0.446s
sys     0m0.052s
```

## Example: pre-computed hash and batch stdin (NDJSON)
```commandline
# Query a pre-computed SHA-1 hash with scripting exit codes (0=found, 1=not found, 2=error)
hibp-downloader --quiet --data-path /opt/storage/hibp-datastore query --hash 8843D7F92416211DE9EBB963FF4CE28125932878 --exit-code

# Batch query pre-computed hashes from stdin (cached per 5-char prefix, outputs NDJSON)
printf "8843D7F92416211DE9EBB963FF4CE28125932878\n5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8\n" | \
  hibp-downloader --quiet --data-path /opt/storage/hibp-datastore query --stdin --hashes
```
