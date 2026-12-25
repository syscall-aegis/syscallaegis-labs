# LAB-04 · /proc Triage for DFIR Analysts (Beginner)
## Objective
Capture non-invasive `/proc` forensic metadata and seal with SHA-256 chain-of-custody.
## Reproduction Commands
```bash
python3 ../../tools/proc-snapshot.py --pid \$\$ --out /tmp/triage-bundle.json
cat /tmp/triage-bundle.sha256
```
