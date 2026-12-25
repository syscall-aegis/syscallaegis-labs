# LAB-08 · Trivy + Falco Runtime Defense Pipeline (Advanced)
## Objective
Verify curated Falco eBPF container detection rules and shift-left Trivy CVE gating.
## Reproduction Commands
```bash
python3 ../../tools/runtime-aegis.py --verify-rules
python3 ../../tools/runtime-aegis.py --scan-image python:3.12-slim
```
