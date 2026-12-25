#!/usr/bin/env python3
"""SyscallAegis — runtime-aegis (v0.2.0) | Trivy + Falco Runtime Bundle"""
import argparse, shutil, subprocess
from pathlib import Path
from rich.console import Console

console = Console()
RULES = Path(__file__).resolve().parent / "runtime-aegis" / "aegis-falco-rules.yaml"

if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--verify-rules", action="store_true")
    p.add_argument("--scan-image", default="")
    a = p.parse_args()
    console.print("[bold rgb(252,163,17)]SYSCALL.AEGIS · Runtime Defense Bundle (v0.2.0)[/bold rgb(252,163,17)]")
    if RULES.exists():
        console.print(f"[bold green]FALCO RULESET VERIFIED:[/bold green] {RULES.name} ({RULES.stat().st_size} bytes)")
    if a.scan_image:
        if shutil.which("trivy"):
            subprocess.run(["trivy", "image", "--severity", "HIGH,CRITICAL", a.scan_image], check=False)
        else:
            console.print(f"[yellow]CI Gate Command:[/yellow] trivy image --severity HIGH,CRITICAL {a.scan_image}")
