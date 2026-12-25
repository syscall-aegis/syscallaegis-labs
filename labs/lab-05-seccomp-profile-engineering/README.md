# LAB-05 · seccomp Profile Engineering (Advanced)
## Objective
Enforce a default-deny (`SCMP_ACT_ERRNO`) syscall allowlist profile on a container workload.
## Reproduction Commands
```bash
docker run --rm --security-opt seccomp=./aegis-seccomp-minimal.json alpine:3.20 /bin/echo "SyscallAegis seccomp enforced"
```
