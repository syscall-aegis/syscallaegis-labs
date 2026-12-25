#!/usr/bin/env python3
"""SyscallAegis — container-aegis (v0.4.0) | Offline Dockerfile Hardening Linter"""
import argparse, re, sys
from pathlib import Path
from rich.console import Console
from rich.table import Table

console = Console()
SECRET_RE = re.compile(r"(ENV|ARG)\s+.*(PASS|TOKEN|SECRET|KEY)\s*=", re.IGNORECASE)

def audit_dockerfile(path: Path) -> int:
    if not path.exists():
        console.print(f"[bold red][ERROR][/bold red] File not found: {path.name}")
        return 1
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    findings = []
    if not any(l.strip().upper().startswith("USER ") and "root" not in l.lower() for l in lines):
        findings.append(("HIGH", "Missing non-root USER directive", "Add 'USER 10001:10001' before CMD"))
    if not any(l.strip().upper().startswith("HEALTHCHECK ") for l in lines):
        findings.append(("LOW", "Missing HEALTHCHECK instruction", "Add HEALTHCHECK probe"))
    for idx, line in enumerate(lines, 1):
        s = line.strip()
        if s.upper().startswith("FROM ") and ":latest" in s.lower():
            findings.append(("MEDIUM", f"Line {idx}: Unpinned ':latest' tag", "Pin explicit version/digest"))
        if SECRET_RE.search(s):
            findings.append(("CRITICAL", f"Line {idx}: Potential secret in ENV/ARG", "Use BuildKit --secret mount"))
        if "chmod 777" in s or "--privileged" in s:
            findings.append(("HIGH", f"Line {idx}: Overly permissive mode", "Enforce 0750/0640 least privilege"))

    table = Table(title=f"SYSCALL.AEGIS · Container Hardening Audit ({path.name})")
    table.add_column("Severity", style="bold")
    table.add_column("Finding")
    table.add_column("Remediation")
    for sev, issue, fix in findings:
        color = "rgb(252,163,17)" if sev in ("CRITICAL", "HIGH") else "cyan"
        table.add_row(f"[{color}]{sev}[/{color}]", issue, fix)
    console.print(table if findings else "[bold green]PASS:[/bold green] Hardened baseline met.")
    console.print("\n[bold rgb(252,163,17)]Hardened Run Command:[/bold rgb(252,163,17)]")
    console.print("  docker run --rm --read-only --cap-drop=ALL --security-opt=no-new-privileges:true <image>")
    return 0

if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("action", choices=["audit"])
    p.add_argument("target")
    a = p.parse_args()
    sys.exit(audit_dockerfile(Path(a.target)))
