# LAB-03 · Docker Runtime Hardening (Intermediate)
## Objective
Audit an insecure Dockerfile vs. a hardened baseline using `container-aegis.py`.
## Reproduction Commands
```bash
python3 ../../tools/container-aegis.py audit ./Dockerfile.insecure
python3 ../../tools/container-aegis.py audit ./Dockerfile.hardened
```
