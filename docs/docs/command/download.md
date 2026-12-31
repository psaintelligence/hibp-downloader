# Download

The `hibp-downloader` CLI tool attempts to be as fast and efficient as Pythonly possible.

The downloader works by spawning multiple worker processes (based on host CPU cores) in a multiprocessing
worker-queue arrangement where each process runs an asyncio event loop over chunks of the hash-prefix address-space
over a pooled HTTP/2 connection.

The downloader collects the content for each hash-prefix in gzip format which is a deliberate choice over brotli
compression because CLI tools such as `zcat` and `zgrep` work directly with the stored files and similar brotli-based
alternatives are not commonly available. This also means received gzip content is written atomically to disk without
re-compression, saving considerable compute and processing time while verifying gzip integrity and HIBP range format.

The downloader stores a `.meta` file (JSON) alongside each content file that tracks the content timestamps, SHA-256
checksum, size, and ETag value; it is possible to use the `--metadata-path` option to store the metadata separately if
required.

Because the downloader tracks content ETag values we only receive new content from the remote source (i.e.
`api.pwnedpasswords.com`) when the content has actually changed. On HTTP `304 Not Modified`, the local data file is
untouched and the metadata timestamp is refreshed for local TTL caching. You can override this using `--ignore-etag`
to force all content to be re-fetched regardless of ETag.

The downloader also prevents requesting the same hash-prefix content block more than once per `--local-cache-ttl`
window (default 12 hours) to avoid unnecessary re-requests in short time periods.

The `--force` option is a convenience flag that sets both `--ignore-etag` and `--local-cache-ttl=0`.

Transient network errors and HTTP `429` / `5xx` responses are automatically retried with exponential backoff, jitter,
and `Retry-After` header support. Workers use a sliding-window `asyncio.Queue` pool over direct `multiprocessing.Queue`
IPC so a slow prefix does not stall peer requests.

## Options

| Option | Env Var | Default | Description |
|--------|---------|---------|-------------|
| `--hash-type` | `HIBPDL_HASH_TYPE` | `sha1` | Hash dataset (`sha1` or `ntlm`). |
| `--first-hash` | — | `00000` | Start prefix (trimmed to first 5 hex chars). |
| `--last-hash` | — | `fffff` | End prefix (trimmed to first 5 hex chars). |
| `--processes` | — | CPU count | Parallel worker processes. |
| `--chunk-size` | — | `8` | Concurrent prefix requests per worker process. |
| `--force` | — | `false` | Equivalent to `--local-cache-ttl=0 --ignore-etag`. |
| `--ignore-etag` | — | `false` | Ignore `If-None-Match` ETags. |
| `--local-cache-ttl` | — | `43200` | Local metadata cache TTL in seconds (12 hours). |
| `--api-url` | `HIBPDL_API_URL` | `https://api.pwnedpasswords.com` | Base API URL override (e.g., internal mirror). |
| `--http-timeout` | — | `30` | HTTP request timeout in seconds. |
| `--http-max-retries` | — | `5` | Maximum retry attempts on transient errors. |
| `--http-proxy` | `HIBPDL_HTTP_PROXY` | — | HTTP/HTTPS/SOCKS5 proxy URL (credentials redacted in logs). |
| `--http-certificates` | `HIBPDL_HTTP_CERTIFICATES` | — | Path to CA certificate file or directory. |
| `--json` | — | `false` | Emit a structured JSON summary object to stdout on completion. |

## Usage
![hibp-downloader download command help output](../assets/img/screenshot-download-help.png)

## Logs
The downloader logs emit information about the download progress, not each requested hash-prefix content
object. The log includes the current prefix position, the processed data size, hash rate, API query rates, and a `source` legend tracking where the files were fetched from:

 * `lc` (local-cache): count of locally-cached content objects that did not require any network request.
 * `et` (ETag match): count of ETag-match (`304 Not Modified`) content objects that did not require re-download from source.
 * `rc` (remote-cache): count of remote-cached content objects that came from remote-server cache (e.g. Cloudflare).
 * `ro` (remote-origin): count of remote-origin content objects that needed to be retrieved from the origin server.
 * `xx` (unknown/failed): count of prefixes that failed after retries or returned an invalid/unexpected response (local files are never overwritten on failure).


## Example
```commandline
$ hibp-downloader --data-path /opt/storage/hibp-datastore download --first-hash "00000" --last-hash "00fff" --force
2026-06-06T21:23:57+1000 | INFO | hibp-downloader | HIBP Downloader: v0.5.1
2026-06-06T21:23:57+1000 | INFO | hibp-downloader | data-path '/opt/storage/hibp-datastore'
2026-06-06T21:23:57+1000 | INFO | hibp-downloader | metadata-path '/opt/storage/hibp-datastore'
2026-06-06T21:23:57+1000 | INFO | hibp-downloader | Created 12 worker processes to consume a queue of prefix-hash values.
2026-06-06T21:23:57+1000 | INFO | hibp-downloader | Legend: lc = local-cache, et = ETag match, rc = remote-cache, ro = remote-origin, xx = unknown/failed
2026-06-06T21:23:59+1000 | INFO | hibp-downloader | prefix=00059 source=[lc:0 et:0 rc:50 ro:0 xx:0] processed=[0.8MB ~17290H/s] api=[40req/s 0.8MB] runtime=0.0min
2026-06-06T21:23:59+1000 | INFO | hibp-downloader | prefix=00077 source=[lc:0 et:0 rc:100 ro:0 xx:0] processed=[1.7MB ~28653H/s] api=[67req/s 1.7MB] runtime=0.0min
2026-06-06T21:24:01+1000 | INFO | hibp-downloader | prefix=0009f source=[lc:0 et:0 rc:150 ro:0 xx:0] processed=[2.5MB ~27690H/s] api=[66req/s 2.5MB] runtime=0.1min
2026-06-06T21:24:01+1000 | INFO | hibp-downloader | prefix=000a9 source=[lc:0 et:0 rc:200 ro:0 xx:0] processed=[3.3MB ~32863H/s] api=[78req/s 3.3MB] runtime=0.1min
2026-06-06T21:24:03+1000 | INFO | hibp-downloader | prefix=000f9 source=[lc:0 et:0 rc:250 ro:0 xx:0] processed=[4.1MB ~32441H/s] api=[77req/s 4.1MB] runtime=0.1min
```
