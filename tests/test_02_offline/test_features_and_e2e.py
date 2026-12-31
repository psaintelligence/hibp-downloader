import asyncio
import gzip
import json
import sys
import threading
from email.utils import formatdate
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from hibp_downloader.lib.filedata import generate_filepath, save_bytesfile, save_datafile
from hibp_downloader.lib.hashing import hashed_ntlm, hashed_sha1, hashed_sha256
from hibp_downloader.lib.md4 import MD4

from ..helpers.exec_helpers import exec_command

RFC1320_VECTORS: list[tuple[bytes, str]] = [
    (b"", "31d6cfe0d16ae931b73c59d7e0c089c0"),
    (b"a", "bde52cb31de33e46245e05fbdbd6fb24"),
    (b"abc", "a448017aaf21d8525fc10ae87aa6729d"),
    (b"message digest", "d9130a8164549fe818874806e1c7014b"),
    (b"abcdefghijklmnopqrstuvwxyz", "d79e1c308aa5bbcdeea8ed63df412da9"),
    (
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
        "043f8582f241db351ce627e153e7f0e4",
    ),
    (
        b"1234567890" * 8,
        "e33b4ddc9c38f2199c3e7b164fcc0536",
    ),
]


def _make_gz(lines: list[str]) -> bytes:
    return gzip.compress(("\r\n".join(lines) + "\r\n").encode("utf8"))


def test_md4_rfc1320_vectors_repr_and_ntlm_parity() -> None:
    for message, expected in RFC1320_VECTORS:
        digest = MD4(message)
        assert digest.hexdigest() == expected
        assert digest.hexbytes() == expected.encode("ascii")
        assert digest.bytes().hex() == expected
        assert str(digest) == expected

    # repr must never leak raw cleartext input
    assert "secret" not in repr(MD4(b"secret"))

    # hashed_ntlm must match pure-Python MD4 over UTF-16LE across edge cases
    for pw in ("", "password", "foobar", "pässwörd-🚀", "x" * 120):
        assert hashed_ntlm(pw) == MD4(pw.encode("utf-16le")).hexdigest().lower()


def test_import_has_no_side_effects_and_lazy_loads_commands() -> None:
    script = (
        "import logging, sys, hibp_downloader;"
        "assert logging.getLogger('hibp-downloader').handlers == [], 'handler attached on import';"
        "assert 'httpx' not in sys.modules, 'httpx imported on bare import';"
        "from hibp_downloader.lib import app;"
        "app.load_commands('query');"
        "assert 'hibp_downloader.commands.hibp_download' not in sys.modules, 'download eagerly loaded';"
        "assert 'httpx' not in sys.modules, 'httpx imported for query';"
    )
    stdout, stderr, rc = exec_command(sys.executable, ["-c", script])
    assert rc == 0, f"stdout={stdout.decode()} stderr={stderr.decode()}"


def test_download_loopback_e2e_json_etag_ttl_and_retry(tmp_path: Path) -> None:
    payload = _make_gz(["00000000000000000000000000000000001:7"])
    lock = threading.Lock()
    state: dict[str, int] = {"00003_hits": 0, "total_hits": 0}

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            prefix = self.path.removeprefix("/range/").split("?", 1)[0].lower()
            with lock:
                state["total_hits"] += 1
                if prefix == "00003" and state["00003_hits"] == 0:
                    state["00003_hits"] += 1
                    self.send_response(503)
                    self.send_header("Retry-After", "0")
                    self.end_headers()
                    return
                if prefix == "00003":
                    state["00003_hits"] += 1

            etag = f'"{prefix}-v1"'
            if self.headers.get("If-None-Match") == etag:
                self.send_response(304)
                self.send_header("ETag", etag)
                self.send_header("Date", formatdate(usegmt=True))
                self.end_headers()
                return

            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Encoding", "gzip")
            self.send_header("CF-Cache-Status", "HIT")
            self.send_header("ETag", etag)
            self.send_header("Date", formatdate(usegmt=True))
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    data_dir = tmp_path / "data"
    api_url = f"http://127.0.0.1:{port}"

    try:
        # 1. Invalid --api-url rejected cleanly
        _, stderr_bad, rc_bad = exec_command(
            "hibp-downloader",
            ["--data-path", str(data_dir), "download", "--api-url", "ftp://bad.invalid"],
        )
        assert rc_bad != 0
        assert "Invalid API URL" in stderr_bad.decode()

        # 2. Initial download (16 prefixes, 2 workers, 1 transient 503 retry on 00003)
        stdout1, stderr1, rc1 = exec_command(
            "hibp-downloader",
            [
                "--quiet",
                "--data-path",
                str(data_dir),
                "download",
                "--api-url",
                api_url,
                "--first-hash",
                "00000",
                "--last-hash",
                "0000f",
                "--processes",
                "2",
                "--chunk-size",
                "2",
                "--json",
            ],
            timeout=30,
        )
        assert rc1 == 0, stderr1.decode()
        summary1 = json.loads(stdout1.decode())
        assert summary1["status"] == "ok"
        assert summary1["processed_prefix_count"] == 16
        assert summary1["failed_prefix_count"] == 0
        assert summary1["sources"]["rc"] == 16
        assert summary1["bytes_received"] == 16 * len(payload)
        assert state["00003_hits"] == 2

        # 3. Re-run with --local-cache-ttl 0 -> all 16 ETag 304 matches
        stdout2, stderr2, rc2 = exec_command(
            "hibp-downloader",
            [
                "--quiet",
                "--data-path",
                str(data_dir),
                "download",
                "--api-url",
                api_url,
                "--first-hash",
                "00000",
                "--last-hash",
                "0000f",
                "--processes",
                "2",
                "--chunk-size",
                "2",
                "--local-cache-ttl",
                "0",
                "--json",
            ],
            timeout=30,
        )
        assert rc2 == 0, stderr2.decode()
        summary2 = json.loads(stdout2.decode())
        assert summary2["status"] == "ok"
        assert summary2["sources"]["et"] == 16
        assert summary2["bytes_received"] == 0

        # 4. Re-run with huge TTL -> all 16 local cache hits, no new network requests
        hits_before_lc = state["total_hits"]
        stdout3, stderr3, rc3 = exec_command(
            "hibp-downloader",
            [
                "--quiet",
                "--data-path",
                str(data_dir),
                "download",
                "--api-url",
                api_url,
                "--first-hash",
                "00000",
                "--last-hash",
                "0000f",
                "--processes",
                "2",
                "--chunk-size",
                "2",
                "--local-cache-ttl",
                "86400",
                "--json",
            ],
            timeout=30,
        )
        assert rc3 == 0, stderr3.decode()
        summary3 = json.loads(stdout3.decode())
        assert summary3["status"] == "ok"
        assert summary3["sources"]["lc"] == 16
        assert state["total_hits"] == hits_before_lc
    finally:
        server.shutdown()
        server.server_close()


def test_validate_parallel_processes_and_json_summary(tmp_path: Path) -> None:
    data_dir = tmp_path / "data"
    valid_gz = _make_gz(["00000000000000000000000000000000001:5"])
    checksum = hashed_sha256(valid_gz)

    async def seed() -> None:
        # Seed 130 valid prefixes (00000..00081) -> crosses >64/worker parallel threshold
        for idx in range(130):
            prefix = f"{idx:05x}"
            await save_datafile(data_dir, "sha1", prefix, "gz", valid_gz)
            await save_bytesfile(
                generate_filepath(data_dir, "sha1", prefix, "meta"),
                json.dumps({"prefix": prefix, "content_checksum": checksum}).encode("utf8"),
            )

    asyncio.run(seed())

    # Valid parallel run -> exit 0, status ok
    stdout_ok, stderr_ok, rc_ok = exec_command(
        "hibp-downloader",
        [
            "--quiet",
            "--data-path",
            str(data_dir),
            "validate",
            "--first-hash",
            "00000",
            "--last-hash",
            "00081",
            "--processes",
            "2",
            "--json",
        ],
    )
    assert rc_ok == 0, stderr_ok.decode()
    parsed_ok = json.loads(stdout_ok.decode())
    assert parsed_ok["status"] == "ok"
    assert parsed_ok["checked"] == 130
    assert parsed_ok["valid"] == 130
    assert parsed_ok["missing"] == 0
    assert parsed_ok["corrupted"] == 0

    # Corrupt 1 file and remove 1 file
    generate_filepath(data_dir, "sha1", "00010", "gz").write_bytes(b"corrupt")
    generate_filepath(data_dir, "sha1", "0007f", "gz").unlink()

    stdout_fail, _, rc_fail = exec_command(
        "hibp-downloader",
        [
            "--quiet",
            "--data-path",
            str(data_dir),
            "validate",
            "--first-hash",
            "00000",
            "--last-hash",
            "00081",
            "--processes",
            "2",
            "--dry-run",
            "--json",
        ],
    )
    assert rc_fail == 1
    parsed_fail = json.loads(stdout_fail.decode())
    assert parsed_fail["status"] == "failed"
    assert parsed_fail["checked"] == 130
    assert parsed_fail["valid"] == 128
    assert parsed_fail["missing"] == 1
    assert parsed_fail["corrupted"] == 1
    assert parsed_fail["dry_run"] is True


def test_query_hash_stdin_hashes_and_exit_code(tmp_path: Path) -> None:
    data_dir = tmp_path / "data"
    found_hash = hashed_sha1("foobar").upper()
    miss_hash = hashed_sha1("not-in-store").upper()
    found_prefix = found_hash[:5].lower()
    miss_prefix = miss_hash[:5].lower()
    ntlm_hash = hashed_ntlm("foobar").upper()

    async def seed() -> None:
        await save_datafile(data_dir, "sha1", found_prefix, "gz", _make_gz([f"{found_hash[5:]}:42"]))
        await save_datafile(data_dir, "sha1", miss_prefix, "gz", _make_gz(["0" * 35 + ":1"]))
        await save_datafile(data_dir, "ntlm", ntlm_hash[:5].lower(), "gz", _make_gz([f"{ntlm_hash[5:]}:9"]))

    asyncio.run(seed())

    # --hash found + --exit-code -> 0
    stdout, stderr, rc = exec_command(
        "hibp-downloader",
        ["--quiet", "--data-path", str(data_dir), "query", "--hash", found_hash, "--exit-code"],
    )
    assert rc == 0, stderr.decode()
    assert json.loads(stdout.decode())["hibp_count"] == 42

    # --hash NTLM found
    stdout_n, _, rc_n = exec_command(
        "hibp-downloader",
        [
            "--quiet",
            "--data-path",
            str(data_dir),
            "query",
            "--hash-type",
            "ntlm",
            "--hash",
            ntlm_hash.lower(),
            "--exit-code",
        ],
    )
    assert rc_n == 0
    assert json.loads(stdout_n.decode())["hibp_count"] == 9

    # --hash not found + --exit-code -> 1
    stdout_m, _, rc_m = exec_command(
        "hibp-downloader",
        ["--quiet", "--data-path", str(data_dir), "query", "--hash", miss_hash, "--exit-code"],
    )
    assert rc_m == 1
    assert json.loads(stdout_m.decode())["status"] == "Not Found"

    # --hash missing prefix datafile + --exit-code -> 2
    _, _, rc_err = exec_command(
        "hibp-downloader",
        ["--quiet", "--data-path", str(data_dir), "query", "--hash", "f" * 40, "--exit-code"],
    )
    assert rc_err == 2

    # Conflicting flags rejected
    _, _, rc_c1 = exec_command(
        "hibp-downloader",
        ["--data-path", str(data_dir), "query", "--hashes"],
    )
    assert rc_c1 != 0
    _, _, rc_c2 = exec_command(
        "hibp-downloader",
        ["--data-path", str(data_dir), "query", "--hash", found_hash, "--stdin"],
    )
    assert rc_c2 != 0

    # --stdin batch cleartext passwords -> NDJSON
    stdout_s, stderr_s, rc_s = exec_command(
        "hibp-downloader",
        ["--quiet", "--data-path", str(data_dir), "query", "--stdin"],
        input_bytes=b"foobar\nnot-in-store\n\n",
    )
    assert rc_s == 0, stderr_s.decode()
    lines = [json.loads(line) for line in stdout_s.decode().strip().splitlines()]
    assert len(lines) == 2
    assert lines[0]["status"] == "Found"
    assert lines[1]["status"] == "Not Found"

    # --stdin --hashes with repeated prefix + invalid hash + --exit-code -> 2
    stdout_h, _, rc_h = exec_command(
        "hibp-downloader",
        [
            "--quiet",
            "--data-path",
            str(data_dir),
            "query",
            "--stdin",
            "--hashes",
            "--exit-code",
        ],
        input_bytes=f"{found_hash}\n{found_hash}\nnot-a-hash\n".encode(),
    )
    assert rc_h == 2
    h_lines = [json.loads(line) for line in stdout_h.decode().strip().splitlines()]
    assert h_lines[0]["status"] == "Found"
    assert h_lines[1]["status"] == "Found"
    assert "Invalid sha1 hash" in h_lines[2]["status"]


def test_generate_overwrite_and_skip_missing(tmp_path: Path) -> None:
    data_dir = tmp_path / "data"
    out_file = tmp_path / "hashes.txt"

    async def seed() -> None:
        await save_datafile(data_dir, "sha1", "00000", "gz", _make_gz(["0" * 35 + ":1"]))
        await save_datafile(data_dir, "sha1", "00002", "gz", _make_gz(["2" * 35 + ":2"]))

    asyncio.run(seed())

    # Without --skip-missing, missing 00001 fails and leaves no output file
    _, _, rc_miss = exec_command(
        "hibp-downloader",
        [
            "--data-path",
            str(data_dir),
            "generate",
            "--first-hash",
            "00000",
            "--last-hash",
            "00002",
            "--filename",
            str(out_file),
        ],
    )
    assert rc_miss != 0
    assert not out_file.exists()

    # With --skip-missing, succeeds with 00000 and 00002
    _, stderr_skip, rc_skip = exec_command(
        "hibp-downloader",
        [
            "--data-path",
            str(data_dir),
            "generate",
            "--first-hash",
            "00000",
            "--last-hash",
            "00002",
            "--filename",
            str(out_file),
            "--skip-missing",
        ],
    )
    assert rc_skip == 0, stderr_skip.decode()
    assert out_file.read_text(encoding="utf8").splitlines() == [
        f"00000{'0' * 35}:1",
        f"00002{'2' * 35}:2",
    ]

    # Fails without --overwrite when output file already exists
    _, _, rc_exists = exec_command(
        "hibp-downloader",
        [
            "--data-path",
            str(data_dir),
            "generate",
            "--first-hash",
            "00000",
            "--last-hash",
            "00000",
            "--filename",
            str(out_file),
        ],
    )
    assert rc_exists == 1

    # Succeeds and atomically replaces with --overwrite
    _, stderr_ow, rc_ow = exec_command(
        "hibp-downloader",
        [
            "--data-path",
            str(data_dir),
            "generate",
            "--first-hash",
            "00000",
            "--last-hash",
            "00000",
            "--filename",
            str(out_file),
            "--overwrite",
        ],
    )
    assert rc_ow == 0, stderr_ow.decode()
    assert out_file.read_text(encoding="utf8").splitlines() == [f"00000{'0' * 35}:1"]


def test_env_hash_type_across_commands_and_parallel_validate_progress(tmp_path: Path) -> None:
    data_dir = tmp_path / "data"
    out_file = tmp_path / "ntlm.txt"
    ntlm_hash = "00000" + "A" * 27

    async def seed() -> None:
        for i in range(130):
            prefix = f"{i:05x}"
            suffix = ("A" * 27) if i == 0 else ("B" * 27)
            await save_datafile(data_dir, "ntlm", prefix, "gz", _make_gz([f"{suffix}:7"]))

    asyncio.run(seed())
    env = {"HIBPDL_HASH_TYPE": "ntlm"}

    # query honors HIBPDL_HASH_TYPE=ntlm
    stdout_q, stderr_q, rc_q = exec_command(
        "hibp-downloader",
        ["--quiet", "--data-path", str(data_dir), "query", "--hash", ntlm_hash],
        env=env,
    )
    assert rc_q == 0, stderr_q.decode()
    parsed = json.loads(stdout_q.decode())
    assert parsed["hash_type"] == "ntlm"
    assert parsed["status"] == "Found"

    # generate honors HIBPDL_HASH_TYPE=ntlm
    _, stderr_g, rc_g = exec_command(
        "hibp-downloader",
        [
            "--data-path",
            str(data_dir),
            "generate",
            "--first-hash",
            "00000",
            "--last-hash",
            "00000",
            "--filename",
            str(out_file),
        ],
        env=env,
    )
    assert rc_g == 0, stderr_g.decode()
    assert out_file.read_text(encoding="utf8").splitlines() == [f"00000{'A' * 27}:7"]

    # validate honors HIBPDL_HASH_TYPE=ntlm and logs parallel progress with --processes 2
    stdout_v, stderr_v, rc_v = exec_command(
        "hibp-downloader",
        [
            "--data-path",
            str(data_dir),
            "validate",
            "--first-hash",
            "00000",
            "--last-hash",
            "00081",
            "--processes",
            "2",
            "--json",
        ],
        env=env,
    )
    assert rc_v == 0, stderr_v.decode()
    summary = json.loads(stdout_v.decode())
    assert summary["hash_type"] == "ntlm"
    assert summary["valid"] == 130
    assert "stats=[vd:" in stderr_v.decode()
