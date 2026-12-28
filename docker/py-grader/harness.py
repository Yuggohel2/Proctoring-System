"""Hardened Python grading harness baked into proctor-py-grader:1.0.

Trust boundary:
- Reads ONLY { sourceCode, inputs: [{ id, stdin, timeLimitMs }] } from stdin JSON.
- expectedStdout and test weights MUST NEVER enter this container.
- Runs each test in an isolated /tmp/run_<idx> directory with /tmp/solution.py (0444).
- Reaps the entire process group via os.killpg on both timeout and normal exit.
- Caps captured stdout/stderr at 65_536 bytes while draining excess to avoid OOM/pipe deadlock.
"""

from __future__ import annotations

import json
import os
import shutil
import signal
import subprocess
import sys
import threading
import time
from typing import Any

MAX_CODE_BYTES = 65_536
MAX_OUTPUT_BYTES = 65_536
MAX_PAYLOAD_BYTES = 2 * 1024 * 1024
MIN_TIMEOUT_SEC = 0.05
MAX_TIMEOUT_SEC = 30.0
MAX_INPUTS = 50
SOLUTION_PATH = "/tmp/solution.py"


def _drain_stream(stream: Any, bucket: bytearray, limit: int = MAX_OUTPUT_BYTES) -> None:
    """Read stream to EOF, storing at most `limit` bytes."""
    try:
        while True:
            chunk = stream.read(4096)
            if not chunk:
                break
            remaining = limit - len(bucket)
            if remaining > 0:
                bucket.extend(chunk[:remaining])
    except Exception:
        pass
    finally:
        try:
            stream.close()
        except Exception:
            pass


def _write_stdin(stream: Any, data: bytes) -> None:
    """Write stdin payload safely; ignore BrokenPipeError if student exits early."""
    try:
        if data:
            stream.write(data)
            stream.flush()
    except (BrokenPipeError, OSError):
        pass
    finally:
        try:
            stream.close()
        except Exception:
            pass


def _force_remove(_func: Any, path: str, _exc: BaseException) -> None:
    """Restore write/exec bits before retrying removal to defeat chmod sabotage."""
    parent = os.path.dirname(path)
    if parent:
        try:
            os.chmod(parent, 0o700)
        except OSError:
            pass
    if not os.path.islink(path):
        try:
            os.chmod(path, 0o700 if os.path.isdir(path) else 0o600)
        except OSError:
            pass
    try:
        if os.path.isdir(path) and not os.path.islink(path):
            os.rmdir(path)
        else:
            os.unlink(path)
    except OSError:
        pass


def _kill_process_group(pid: int) -> None:
    try:
        os.killpg(pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError, OSError):
        pass
    # Inside Docker, harness.py runs as PID 1; kill(-1) also reaps os.setsid()-escaped children.
    if os.getpid() == 1:
        try:
            os.kill(-1, signal.SIGKILL)
        except (ProcessLookupError, PermissionError, OSError):
            pass


def _reap_zombies() -> None:
    """Reap any orphaned zombie children reparented to PID 1 (harness.py)."""
    while True:
        try:
            pid, _ = os.waitpid(-1, os.WNOHANG)
            if pid <= 0:
                break
        except (ChildProcessError, OSError):
            break


def _chmod_tree_writable(root: str) -> None:
    """Iteratively restore permissions on directories/files without following symlinks."""
    stack = [root]
    while stack:
        current = stack.pop()
        if os.path.islink(current) or not os.path.exists(current):
            continue
        if os.path.isdir(current):
            try:
                os.chmod(current, 0o700)
            except OSError:
                pass
            try:
                with os.scandir(current) as it:
                    for entry in it:
                        if entry.is_symlink():
                            continue
                        if entry.is_dir(follow_symlinks=False):
                            stack.append(entry.path)
                        else:
                            try:
                                os.chmod(entry.path, 0o600)
                            except OSError:
                                pass
            except OSError:
                pass
        else:
            try:
                os.chmod(current, 0o600)
            except OSError:
                pass


def _rmtree_safe(target: str) -> None:
    """Remove a directory tree even if student code sabotaged nested permissions (e.g. chmod 000)."""
    if not os.path.exists(target):
        return
    _chmod_tree_writable(target)
    shutil.rmtree(target, onexc=_force_remove)
    if os.path.exists(target):
        _chmod_tree_writable(target)
        shutil.rmtree(target, onexc=_force_remove)


def _clean_stray_tmp_entries() -> None:
    """Remove any leftover files/dirs in /tmp outside /tmp/solution.py between test cases."""
    try:
        entries = os.listdir("/tmp")
    except OSError:
        return
    for name in entries:
        if name == "solution.py":
            continue
        full_path = os.path.join("/tmp", name)
        try:
            if os.path.isdir(full_path) and not os.path.islink(full_path):
                _rmtree_safe(full_path)
            else:
                if not os.path.islink(full_path):
                    try:
                        os.chmod(full_path, 0o600)
                    except OSError:
                        pass
                os.unlink(full_path)
        except OSError:
            pass


def _write_solution(source_code: str) -> None:
    encoded = source_code.encode("utf-8")
    if len(encoded) > MAX_CODE_BYTES:
        raise ValueError(f"sourceCode exceeds {MAX_CODE_BYTES} UTF-8 bytes")
    if os.path.lexists(SOLUTION_PATH):
        if os.path.isdir(SOLUTION_PATH) and not os.path.islink(SOLUTION_PATH):
            _rmtree_safe(SOLUTION_PATH)
        else:
            if not os.path.islink(SOLUTION_PATH):
                try:
                    os.chmod(SOLUTION_PATH, 0o600)
                except OSError:
                    pass
            os.unlink(SOLUTION_PATH)
    with open(SOLUTION_PATH, "wb") as f:
        f.write(encoded)
    os.chmod(SOLUTION_PATH, 0o444)


def _run_one(idx: int, tc: dict[str, Any], source_code: str) -> dict[str, Any]:
    tc_id = str(tc["id"])
    tc_stdin = tc.get("stdin", "")
    if not isinstance(tc_stdin, str):
        raise ValueError(f"input {tc_id} stdin must be a string")
    raw_limit_ms = float(tc.get("timeLimitMs", 3000))
    timeout_sec = max(MIN_TIMEOUT_SEC, min(raw_limit_ms / 1000.0, MAX_TIMEOUT_SEC))

    # Restore authoritative 0444 /tmp/solution.py before each test in case a prior test unlinked/chmod'd it.
    _write_solution(source_code)

    # Numeric directory index prevents path traversal via malicious tc["id"].
    run_dir = f"/tmp/run_{idx}"
    if os.path.exists(run_dir):
        _rmtree_safe(run_dir)
    os.makedirs(run_dir, mode=0o700, exist_ok=True)

    stdout_buf = bytearray()
    stderr_buf = bytearray()
    timed_out = False
    exit_code: int | None = None
    start = time.monotonic()

    proc: subprocess.Popen[bytes] | None = None
    t_out: threading.Thread | None = None
    t_err: threading.Thread | None = None
    t_in: threading.Thread | None = None

    try:
        proc = subprocess.Popen(
            ["python3", "-I", SOLUTION_PATH],
            cwd=run_dir,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
            env={
                "PATH": "/usr/local/bin:/usr/bin:/bin",
                "PYTHONDONTWRITEBYTECODE": "1",
                "PYTHONUNBUFFERED": "1",
                "HOME": run_dir,
                "TMPDIR": run_dir,
            },
        )

        t_out = threading.Thread(target=_drain_stream, args=(proc.stdout, stdout_buf), daemon=True)
        t_err = threading.Thread(target=_drain_stream, args=(proc.stderr, stderr_buf), daemon=True)
        t_in = threading.Thread(
            target=_write_stdin,
            args=(proc.stdin, tc_stdin.encode("utf-8")),
            daemon=True,
        )
        t_out.start()
        t_err.start()
        t_in.start()

        try:
            exit_code = proc.wait(timeout=timeout_sec)
        except subprocess.TimeoutExpired:
            timed_out = True
            _kill_process_group(proc.pid)
            exit_code = proc.wait(timeout=2.0)
    finally:
        if proc is not None:
            # Always reap the process group, even after exit code 0, to kill orphan children.
            _kill_process_group(proc.pid)
            if proc.poll() is None:
                try:
                    proc.wait(timeout=2.0)
                except subprocess.TimeoutExpired:
                    pass
        if t_in is not None:
            t_in.join(timeout=0.5)
        if t_out is not None:
            t_out.join(timeout=1.0)
        if t_err is not None:
            t_err.join(timeout=1.0)
        if proc is not None:
            for s in (proc.stdin, proc.stdout, proc.stderr):
                if s is not None and not s.closed:
                    try:
                        s.close()
                    except Exception:
                        pass
        _reap_zombies()
        _rmtree_safe(run_dir)
        _clean_stray_tmp_entries()

    runtime_ms = int(round((time.monotonic() - start) * 1000))
    return {
        "id": tc_id,
        "stdout": stdout_buf.decode("utf-8", errors="replace"),
        "stderr": stderr_buf.decode("utf-8", errors="replace"),
        "exitCode": -9 if timed_out else (exit_code if exit_code is not None else -1),
        "timedOut": timed_out,
        "runtimeMs": runtime_ms,
    }


def main() -> int:
    try:
        raw = sys.stdin.buffer.read(MAX_PAYLOAD_BYTES + 1)
        if len(raw) > MAX_PAYLOAD_BYTES:
            raise ValueError(f"Payload exceeds {MAX_PAYLOAD_BYTES} bytes")
        payload = json.loads(raw.decode("utf-8"))
        if not isinstance(payload, dict):
            raise ValueError("Payload must be a JSON object")

        source_code = payload.get("sourceCode")
        inputs = payload.get("inputs")
        if not isinstance(source_code, str):
            raise ValueError("sourceCode must be a string")
        if not isinstance(inputs, list) or len(inputs) > MAX_INPUTS:
            raise ValueError(f"inputs must be a list of at most {MAX_INPUTS} items")

        _write_solution(source_code)

        results = [_run_one(idx, tc, source_code) for idx, tc in enumerate(inputs)]
        sys.stdout.write(json.dumps({"results": results}))
        sys.stdout.flush()
        return 0
    except Exception as exc:
        sys.stderr.write(f"harness error: {exc}\n")
        sys.stderr.flush()
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
