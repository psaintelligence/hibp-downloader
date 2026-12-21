import os
import subprocess


def exec_command(
    command: str,
    args: list[str] | None = None,
    timeout: int = 30,
    cwd: str | None = None,
    env: dict[str, str] | None = None,
    input_bytes: bytes | None = None,
) -> tuple[bytes, bytes, int]:
    """
    Exec a command with args, current-working-directory and environment-variables
    """
    if not isinstance(command, str):
        raise ValueError("Parameter 'command' is not string type")

    if not args:
        args = []
    elif not isinstance(args, list):
        raise ValueError("Parameter 'args' is not list type")

    defaults = {"PYTHONUTF8": "1", "PYTHONIOENCODING": "utf-8", "COLUMNS": "200"}
    merged_env = {**os.environ.copy(), **defaults}
    if env:
        merged_env.update(env)

    try:
        sp = subprocess.run(
            [command, *args],
            shell=False,
            capture_output=True,
            timeout=timeout,
            check=False,
            cwd=cwd,
            env=merged_env,
            input=input_bytes,
        )
    except subprocess.TimeoutExpired as e:
        raise TimeoutError(e.output) from e

    return sp.stdout, sp.stderr, sp.returncode


def is_command(command: str) -> bool:
    _, _, rc = exec_command("which", ["which"])
    if rc != 0:
        raise OSError("Unable to locate the prerequisite 'which' command")

    _, _, rc = exec_command("which", [command])
    return rc == 0
