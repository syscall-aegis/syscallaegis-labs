#!/usr/bin/env python3
"""SyscallAegis — trace-replay (v0.6.3) | Deterministic Incident Timeline Engine"""
import argparse, json
from pathlib import Path
from rich.console import Console

console = Console()
SAMPLE = [
    {"seq": 1, "timestamp_utc": "14:02:10", "tag": "KPROBE", "detail": "attach ok · __x64_sys_execve"},
    {"seq": 2, "timestamp_utc": "14:02:14", "tag": "SYSCALL", "detail": "execve /usr/bin/id uid=1000 · allow"},
    {"seq": 3, "timestamp_utc": "14:02:18", "tag": "ALERT", "detail": "openat(/etc/shadow, O_RDONLY) · unauthorized"},
    {"seq": 4, "timestamp_utc": "14:02:18", "tag": "POLICY", "detail": "SIGSTOP containment enforced in 6ms"},
]

if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--input", default="")
    p.add_argument("--export-md", default="")
    a = p.parse_args()
    events = SAMPLE
    if a.input and Path(a.input).exists():
        events = [json.loads(l) for l in Path(a.input).read_text().splitlines() if l.strip()]
    lines = ["# SyscallAegis Incident Replay Timeline\n", "| Seq | UTC | Stage | Detail |", "|---:|:---|:---|:---|"]
    for e in events:
        lines.append(f"| {e.get('seq')} | `{e.get('timestamp_utc')}` | **{e.get('tag')}** | `{e.get('detail')}` |")
    report = "\n".join(lines)
    console.print(report)
    if a.export_md:
        Path(a.export_md).write_text(report + "\n", encoding="utf-8")
