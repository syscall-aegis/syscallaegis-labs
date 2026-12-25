#!/usr/bin/env python3
"""
SyscallAegis — Ring-0 Telemetry & Runtime Defense Probe (aegis-probe.py)
Maintainer: Tariq Jameel (@tariq-jameel-2024) | Org: @syscall-aegis
Security Guarantee: 100% offline/local execution. Zero outbound network calls.
Automatic PII, hostname, and secret CLI argument sanitization enabled.
"""

import argparse
import datetime
import json
import os
import re
import signal
import sys
import time
from pathlib import Path
from typing import Dict, Optional, Set

import psutil
from rich.console import Console
from rich.panel import Panel

console = Console()

PROTECTED_PATHS = ("/etc/shadow", "/etc/gshadow", "/etc/sudoers", "/root/.ssh")

SECRET_PATTERN = re.compile(
    r"(--?(?:password|passwd|token|secret|api[-_]?key|auth)\s*[=\s]\s*)(\S+)",
    re.IGNORECASE,
)


def sanitize_text(raw: str) -> str:
    """Mask home usernames and secret CLI tokens so logs never leak personal data."""
    if not raw:
        return ""
    masked = re.sub(r"/home/[^/\s]+", "/home/<redacted-user>", raw)
    masked = SECRET_PATTERN.sub(r"\1[REDACTED]", masked)
    return masked


def emit_event(seq: int, tag: str, message: str, log_file: Optional[Path] = None) -> None:
    """Print sanitized telemetry in SyscallAegis terminal format and optional local JSONL."""
    ts = datetime.datetime.now(datetime.timezone.utc).strftime("%H:%M:%S")
    clean_msg = sanitize_text(message)

    tag_styles: Dict[str, str] = {
        "BCC": "bold cyan",
        "KPROBE": "bold green",
        "SYSCALL": "white",
        "ALERT": "bold black on rgb(252,163,17)",
        "POLICY": "bold rgb(252,163,17)",
        "TELEMETRY": "dim white",
    }
    style = tag_styles.get(tag, "white")
    console.print(f"[dim]{seq:02d}[/dim] [{style}] {tag:<9} [/{style}] {clean_msg}")

    if log_file:
        record = {
            "seq": seq,
            "timestamp_utc": ts,
            "node": "aegis-sanitized-node",
            "tag": tag,
            "detail": clean_msg,
        }
        with log_file.open("a", encoding="utf-8") as fp:
            fp.write(json.dumps(record) + "\n")


def try_run_ebpf_execve(log_file: Optional[Path]) -> bool:
    """Attach a real Ring-0 BCC kprobe to sys_execve if python3-bpfcc and root are present."""
    if os.geteuid() != 0:
        return False
    try:
        from bcc import BPF  # type: ignore
    except ImportError:
        return False

    bpf_program = r"""
    #include <uapi/linux/ptrace.h>
    #include <linux/sched.h>

    struct data_t {
        u32 pid;
        u32 uid;
        char comm[TASK_COMM_LEN];
    };

    BPF_PERF_OUTPUT(events);

    int kprobe__sys_execve(struct pt_regs *ctx) {
        struct data_t data = {};
        data.pid = bpf_get_current_pid_tgid() >> 32;
        data.uid = bpf_get_current_uid_gid() & 0xFFFFFFFF;
        bpf_get_current_comm(&data.comm, sizeof(data.comm));
        events.perf_submit(ctx, &data, sizeof(data));
        return 0;
    }
    """

    seq = 1
    emit_event(seq, "BCC", "loading BPF program -> kprobe/sys_execve (GPL-compatible)", log_file)
    b = BPF(text=bpf_program)
    seq += 1
    emit_event(seq, "KPROBE", f"attach ok · sys_execve · probe_pid={os.getpid()} (Ring-0 active)", log_file)

    def handle_event(_cpu: int, data: object, _size: int) -> None:
        nonlocal seq
        event = b["events"].event(data)
        comm = event.comm.decode("utf-8", "replace")
        seq += 1
        try:
            cmdline = " ".join(psutil.Process(event.pid).cmdline())
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            cmdline = comm

        if any(secret_path in cmdline for secret_path in PROTECTED_PATHS):
            emit_event(
                seq,
                "ALERT",
                f"protected path access attempt · pid={event.pid} uid={event.uid} cmd='{cmdline}'",
                log_file,
            )
        else:
            emit_event(
                seq,
                "SYSCALL",
                f"execve comm={comm} uid={event.uid} pid={event.pid} · allow",
                log_file,
            )

    b["events"].open_perf_buffer(handle_event)
    while True:
        b.perf_buffer_poll(timeout=500)


def run_userspace_proc_guard(log_file: Optional[Path]) -> None:
    """Fallback live Linux process & protected-path telemetry daemon using /proc + psutil."""
    seq = 1
    emit_event(
        seq,
        "BCC",
        "BCC kernel module not active -> engaging user-space /proc syscall monitor (zero-leak mode)",
        log_file,
    )
    seq += 1
    emit_event(seq, "POLICY", f"watching protected paths: {', '.join(PROTECTED_PATHS)}", log_file)

    seen_pids: Set[int] = {p.pid for p in psutil.process_iter()}

    while True:
        for proc in psutil.process_iter(["pid", "name", "uids", "cmdline"]):
            if proc.pid in seen_pids:
                continue
            seen_pids.add(proc.pid)

            try:
                info = proc.info
                uid = info["uids"].real if info.get("uids") else -1
                cmd_list = info.get("cmdline") or [info.get("name") or "unknown"]
                cmdline = " ".join(cmd_list)
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue

            seq += 1
            if any(p in cmdline for p in PROTECTED_PATHS):
                emit_event(
                    seq,
                    "ALERT",
                    f"sensitive path reference detected · pid={proc.pid} uid={uid} cmd='{cmdline}'",
                    log_file,
                )
            else:
                emit_event(
                    seq,
                    "SYSCALL",
                    f"execve {cmdline[:70]} · uid={uid} pid={proc.pid} · allow",
                    log_file,
                )
        time.sleep(0.4)


def main() -> None:
    parser = argparse.ArgumentParser(description="SyscallAegis Live Linux Security Probe")
    parser.add_argument("--attach", default="sys_execve", help="Target syscall hook (default: sys_execve)")
    parser.add_argument("--log", default="", help="Optional local JSONL output path (stays offline)")
    args = parser.parse_args()

    log_path = Path(args.log).resolve() if args.log else None

    console.print(
        Panel.fit(
            "[bold white]SYSCALL[/bold white][bold rgb(252,163,17)].AEGIS[/bold rgb(252,163,17)] "
            f"— Live Telemetry Probe ([cyan]{args.attach}[/cyan])\n"
            "[dim]Offline Mode: Active | PII & Secret Redaction: Enforced | Press Ctrl+C to detach[/dim]",
            border_style="rgb(20,33,61)",
        )
    )

    signal.signal(signal.SIGINT, lambda *_: sys.exit(0))

    if not try_run_ebpf_execve(log_path):
        run_userspace_proc_guard(log_path)


if __name__ == "__main__":
    main()
