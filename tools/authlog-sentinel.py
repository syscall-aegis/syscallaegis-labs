#!/usr/bin/env python3
"""SyscallAegis — authlog-sentinel.py (v0.3.1) | SSH Brute-Force Detector"""
import argparse, collections, re
from pathlib import Path
from rich.console import Console

console = Console()
SSH_RE = re.compile(r"Failed password for (?:invalid user )?(\S+) from (\d+\.\d+\.\d+\.\d+)")

def analyze(lines: list[str], threshold: int) -> None:
    counts = collections.Counter()
    users = collections.defaultdict(set)
    for l in lines:
        m = SSH_RE.search(l)
        if m:
            counts[m.group(2)] += 1
            users[m.group(2)].add(m.group(1))
    console.print("[bold rgb(252,163,17)]SYSCALL.AEGIS · AuthLog SSH Brute-Force Sentinel[/bold rgb(252,163,17)]")
    hit = False
    for ip, total in counts.most_common():
        if total >= threshold:
            hit = True
            console.print(f"[bold black on rgb(252,163,17)] ALERT [/bold black on rgb(252,163,17)] src={ip} fails={total} users={sorted(users[ip])}")
            console.print(f"  [cyan]nftables dry-run:[/cyan] sudo nft add element inet filter aegis_blocklist {{ {ip} }}")
    if not hit:
        console.print("[bold green]CLEAN:[/bold green] Zero sources exceeded threshold.")

if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--file", default="/var/log/auth.log")
    p.add_argument("--threshold", type=int, default=3)
    p.add_argument("--demo", action="store_true")
    a = p.parse_args()
    sample = [
        "Dec 25 14:10:01 node sshd: Failed password for invalid user admin from 203.0.113.45 port 51234 ssh2",
        "Dec 25 14:10:03 node sshd: Failed password for root from 203.0.113.45 port 51238 ssh2",
        "Dec 25 14:10:05 node sshd: Failed password for root from 203.0.113.45 port 51244 ssh2",
    ]
    if a.demo or not Path(a.file).exists():
        analyze(sample, a.threshold)
    else:
        analyze(Path(a.file).read_text(errors="replace").splitlines(), a.threshold)
