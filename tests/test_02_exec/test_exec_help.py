from ..helpers.exec_helpers import exec_command


def test_exec_help_output01() -> None:
    args = ["--help"]

    stdout, stderr, rc = exec_command("hibp-downloader", args=args)

    assert rc == 0
    assert "-data" in stdout.decode()
    assert "-metadata" not in stdout.decode()


def test_exec_help_output02() -> None:
    args = ["--debug", "--help"]

    stdout, stderr, rc = exec_command("hibp-downloader", args=args)

    assert rc == 0
    assert "-data" in stdout.decode()
    assert "-metadata" in stdout.decode()
