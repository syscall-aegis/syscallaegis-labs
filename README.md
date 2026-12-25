# SyscallAegis Labs (`syscallaegis-labs`)

**Open-Source Ring-0 Linux Telemetry, Python Runtime Defense & Reproducible Blue-Team Labs**  
Founded & Maintained by **Tariq Jameel** ([@tariq-jameel-2024](https://github.com)) · Organization: [@syscall-aegis](https://github.com)

---

## Quickstart

```bash
git clone https://github.com
cd syscallaegis-labs && pip install -r requirements.txt
sudo python3 tools/aegis-probe.py --attach sys_execve
```

---

## 6 Defensive Tool Modules (`tools/`)

| Module | Category | Command |
| :--- | :--- | :--- |
| **`aegis-probe.py`** | Kernel Telemetry | `sudo python3 tools/aegis-probe.py --attach sys_execve` |
| **`container-aegis.py`** | Container Hardening | `python3 tools/container-aegis.py audit labs/lab-03-docker-runtime-hardening/Dockerfile.insecure` |
| **`proc-snapshot.py`** | DFIR `/proc` Triage | `python3 tools/proc-snapshot.py --pid $$` |
| **`trace-replay.py`** | Audit Timeline Engine | `python3 tools/trace-replay.py --input labs/lab-06-container-escape-forensics/escape-incident.jsonl` |
| **`authlog-sentinel.py`** | SSH Brute-Force Guard | `python3 tools/authlog-sentinel.py --demo` |
| **`runtime-aegis.py`** | Trivy + Falco Bundle | `python3 tools/runtime-aegis.py --verify-rules` |

---

## 8 Reproducible Blue-Team Labs (`labs/`)

1. **`lab-01-strace-baselining`** — Strace & Linux Capability Baselining
2. **`lab-02-bcc-kprobe-execve`** — BCC `kprobe` Live `execve` & Protected-Path Telemetry
3. **`lab-03-docker-runtime-hardening`** — Dockerfile Auditing & Least-Privilege Runtime Flags
4. **`lab-04-proc-triage-dfir`** — Non-Invasive `/proc` Live Forensics with SHA-256 Sealing
5. **`lab-05-seccomp-profile-engineering`** — Minimal Default-Deny `seccomp` Syscall Allowlisting
6. **`lab-06-container-escape-forensics`** — Privileged Container Mount Escape Timeline Reconstruction
7. **`lab-07-python-authlog-bruteforce`** — Sliding-Window `auth.log` Brute-Force Sentinel
8. **`lab-08-trivy-falco-pipeline`** — Shift-Left Trivy + Curated Falco Runtime Rules

---

## Zero-Leak & Privacy Guarantee
All tools execute **100% offline/locally** with zero outbound network telemetry and automatic PII/home-path/token redaction.

## License
MIT License — Copyright (c) 2026 Tariq Jameel (`@tariq-jameel-2024`).
