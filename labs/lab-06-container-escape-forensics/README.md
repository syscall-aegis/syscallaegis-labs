# LAB-06 · Container Escape Forensics (Advanced)
## Objective
Reconstruct a privileged container `CAP_SYS_ADMIN` mount escape into a Markdown DFIR case report.
## Reproduction Commands
```bash
python3 ../../tools/trace-replay.py --input ./escape-incident.jsonl --export-md /tmp/escape-case-report.md
```
