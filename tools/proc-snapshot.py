#!/usr/bin/env python3
"""SyscallAegis — proc-snapshot (v1.1.0) | Non-invasive /proc DFIR Triage Collector"""
import argparse, datetime, hashlib, json, re, psutil
from pathlib import Path
from rich.console import Console

console = Console()
redact = lambda t: re.sub(r"/home/[^/\s]+", "/home/<redacted-user>", t or "")

def capture_pid(pid: int) -> dict:
    proc = psutil.Process(pid)
    try:
        exe_path = str(Path(f"/proc/{pid}/exe").readlink())
    except OSError:
        exe_path = "access_denied_or_kernel_thread"
    return {
        "pid": pid,
        "ppid": proc.ppid(),
        "name": proc.name(),
        "status": proc.status(),
        "exe": redact(exe_path),
        "deleted_binary_alert": "(deleted)" in exe_path,
        "cmdline": [redact(x) for x in proc.cmdline()],
        "captured_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
    }

if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--pid", type=int, default=0)
    p.add_argument("--out", default="")
    a = p.parse_args()
    target = a.pid or psutil.Process().pid
    payload = json.dumps(capture_pid(target), indent=2).encode("utf-8")
    digest = hashlib.sha256(payload).hexdigest()
    console.print(f"[bold rgb(252,163,17)]SYSCALL.AEGIS · /proc Triage Snapshot (PID {target})[/bold rgb(252,163,17)]")
    console.print(payload.decode("utf-8"))
    console.print(f"[bold green]SHA256SUM:[/bold green] {digest}")
    if a.out:
        Path(a.out).write_bytes(payload)
