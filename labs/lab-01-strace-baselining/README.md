# LAB-01 · Strace & Syscall Baselining (Beginner)
## Objective
Establish a known-good syscall baseline and inspect process capabilities via `/proc`.
## Reproduction Commands
```bash
strace -c -f /usr/bin/id
grep -E "CapInh|CapPrm|CapEff|CapBnd" /proc/self/status
capsh --decode=\$(awk '/CapBnd/{print \$2}' /proc/self/status)
```
